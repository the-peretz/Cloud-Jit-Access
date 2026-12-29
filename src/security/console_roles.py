"""Named console roles and per-request scope resolution. BOUNDARY ONLY.

Never import this from ``src/api/``: only the boundary can read the protected
policy authority table. The api sees the result as signed ``console:*`` scopes.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from src.core.flags import is_enabled
from src.security.admin_gate import AdminWriteRefused
from src.security.console_permissions import (
    ADMIN_EQUIVALENT,
    AREAS,
    LEVELS,
    SETTINGS_AREAS,
    VIEW_AREAS,
    is_console_human,
    levels_allowed,
    scopes_for_levels,
)
from src.security.policy_authority import CONSOLE_ROLES_KEY

logger = logging.getLogger(__name__)

FLAG = "console.roles"

MAX_ROLES = 50
MAX_MEMBERS = 200
MAX_NAME = 60
MAX_DESCRIPTION = 300
MAX_EMAIL = 254
MAX_RAW_MEMBERS = 1000
# Canonical document as compact UTF-8 JSON; keeps the stored item far below DynamoDB's 400 KB.
MAX_DOCUMENT_BYTES = 350_000
ROLE_ID_PATTERN = r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$"
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+$")
_ROLE_KEYS = frozenset({"id", "name", "description", "permissions", "members"})
# ``view_permissions`` never holds ``edit``: the release before Edit existed rejects the whole document on it.
_STORED_VIEW_LEVELS = ("none", "read")


class ConsoleRolesInvalid(ValueError):
    """The stored document is not a well-formed console roles document."""


@dataclass(frozen=True)
class ConsoleRole:
    id: str
    name: str
    description: str
    permissions: dict[str, str]
    members: tuple[str, ...]


def _norm(email: str) -> str:
    return email.strip().casefold()


def _str(value: Any, what: str) -> str:
    if not isinstance(value, str):
        raise ConsoleRolesInvalid(f"{what} must be a string")
    return value


def roles_from_document(value: Any) -> list[ConsoleRole]:
    if not isinstance(value, dict) or not isinstance(value.get("roles"), list):
        raise ConsoleRolesInvalid("document must be an object with a roles list")
    roles: list[ConsoleRole] = []
    for raw in value["roles"]:
        if not isinstance(raw, dict):
            raise ConsoleRolesInvalid("role must be an object")
        permissions = raw.get("permissions")
        view_permissions = raw.get("view_permissions", {})
        members = raw.get("members")
        if not isinstance(permissions, dict) or not isinstance(members, list):
            raise ConsoleRolesInvalid("role needs permissions and members")
        if not isinstance(view_permissions, dict):
            raise ConsoleRolesInvalid("view_permissions must be an object")
        for stored, areas, stored_levels in (
            (permissions, SETTINGS_AREAS, LEVELS),
            (view_permissions, VIEW_AREAS, _STORED_VIEW_LEVELS),
        ):
            for area, level in stored.items():
                if area not in areas:
                    raise ConsoleRolesInvalid(f"unknown area: {area!r}")
                if level not in stored_levels:
                    raise ConsoleRolesInvalid(f"unknown level: {level!r}")
        edit_areas = raw.get("edit_areas", [])
        # Strings first: a non-hashable entry must be ConsoleRolesInvalid, never a TypeError.
        if not isinstance(edit_areas, list) or not all(isinstance(area, str) for area in edit_areas):
            raise ConsoleRolesInvalid("edit_areas must be a list of areas")
        if len(set(edit_areas)) != len(edit_areas):
            raise ConsoleRolesInvalid("edit_areas must not repeat an area")
        if any(view_permissions.get(area) != "read" for area in edit_areas):
            raise ConsoleRolesInvalid("every edit area must be read in view_permissions")
        roles.append(
            ConsoleRole(
                id=_str(raw.get("id"), "id"),
                name=_str(raw.get("name"), "name"),
                description=_str(raw.get("description", ""), "description"),
                permissions={**permissions, **view_permissions, **dict.fromkeys(edit_areas, "edit")},
                members=tuple(_norm(_str(m, "member")) for m in members),
            )
        )
    return roles


def levels_for(roles: Sequence[ConsoleRole], email: str) -> dict[str, str]:
    who = _norm(email)
    rank = {level: i for i, level in enumerate(LEVELS)}
    out = {area: "none" for area in AREAS}
    for role in roles:
        if who not in role.members:
            continue
        for area, level in role.permissions.items():
            if rank[level] > rank[out[area]]:
                out[area] = level
    return out


def with_console_role_scopes(identity: Any, *, store: Any = None) -> Any:
    """Add the console scopes the person's roles grant. Never raises."""
    # Before any flag or store read: admins, keys, MCP/DCR and agents are never resolved.
    if not is_console_human(identity) or identity.is_admin:
        return identity
    if not is_enabled(FLAG):
        return identity
    try:
        if store is None:
            from src.security import web_ingress

            store = web_ingress._policy_authority()
        document = store.read_optional(CONSOLE_ROLES_KEY)
        if document is None:
            return identity
        granted = scopes_for_levels(levels_for(roles_from_document(document.value), identity.email))
    except ConsoleRolesInvalid:
        logger.error("security.console_roles.resolve_failed actor=%s reason=%s", identity.email, "invalid_document")
        return identity
    except Exception as error:
        logger.error("security.console_roles.resolve_failed actor=%s reason=%s", identity.email, type(error).__name__)
        return identity
    return dataclasses.replace(identity, scopes=tuple(sorted(set(identity.scopes) | granted)))


def _refuse(message: str) -> AdminWriteRefused:
    return AdminWriteRefused(message, code="invalid_request")


def _validate_role(raw: Any) -> dict:
    if not isinstance(raw, dict):
        raise _refuse("each role must be an object")
    unknown = set(raw) - _ROLE_KEYS
    if unknown:
        raise _refuse(f"unknown role keys: {sorted(map(str, unknown))}")
    role_id = raw.get("id")
    if not isinstance(role_id, str) or not re.fullmatch(ROLE_ID_PATTERN, role_id):
        raise _refuse("role id must be lowercase letters, digits and hyphens")
    name = raw.get("name")
    if not isinstance(name, str) or not name.strip() or len(name.strip()) > MAX_NAME:
        raise _refuse(f"role name must be 1-{MAX_NAME} characters")
    description = raw.get("description", "")
    if not isinstance(description, str) or len(description.strip()) > MAX_DESCRIPTION:
        raise _refuse(f"role description must be a string of at most {MAX_DESCRIPTION} characters")
    permissions = raw.get("permissions", {})
    if not isinstance(permissions, dict):
        raise _refuse("permissions must be an object")
    canonical_permissions: dict[str, str] = {}
    for area, level in permissions.items():
        if not isinstance(area, str) or area not in AREAS:
            raise _refuse(f"unknown area: {area!r}")
        if not isinstance(level, str) or level not in levels_allowed(area):
            raise _refuse(f"unknown level: {level!r}")
        if level != "none":
            canonical_permissions[area] = level
    members = raw.get("members", [])
    if not isinstance(members, list):
        raise _refuse("members must be a list")
    if len(members) > MAX_RAW_MEMBERS:
        raise _refuse(f"at most {MAX_RAW_MEMBERS} member entries per role")
    seen: dict[str, None] = {}
    for member in members:
        if not isinstance(member, str):
            raise _refuse("each member must be an email string")
        email = _norm(member)
        if len(email) > MAX_EMAIL or not _EMAIL.fullmatch(email):
            raise _refuse("each member must be an email address")
        seen.setdefault(email)
    if len(seen) > MAX_MEMBERS:
        raise _refuse(f"a role may have at most {MAX_MEMBERS} members")
    return {
        "id": role_id,
        "name": name.strip(),
        "description": description.strip(),
        "permissions": canonical_permissions,
        "members": list(seen),
    }


def validate_roles_payload(roles: Any) -> list[dict]:
    """Canonical role dicts for a submitted roles list, or ``invalid_request``."""
    if not isinstance(roles, list):
        raise _refuse("roles must be a list")
    if len(roles) > MAX_ROLES:
        raise _refuse(f"at most {MAX_ROLES} roles")
    out = [_validate_role(raw) for raw in roles]
    if len({r["id"] for r in out}) != len(out):
        raise _refuse("duplicate role id")
    if len({r["name"].casefold() for r in out}) != len(out):
        raise _refuse("duplicate role name")
    if len(json.dumps(out, separators=(",", ":"), ensure_ascii=False).encode("utf-8")) > MAX_DOCUMENT_BYTES:
        raise _refuse("roles document is too large")
    return out


def _stored_form(role: dict) -> dict:
    """Split a canonical role into the stored keys.

    Releases before the view areas reject the whole document on an unknown area in ``permissions``,
    so those grants live in ``view_permissions``. The release before Edit on them rejects ``edit``
    there, so Edit is stored as ``read`` plus the area in ``edit_areas``. Both ignore unknown role
    keys, so a rollback reads Edit as Read.
    """
    permissions = role["permissions"]
    stored = {**role, "permissions": {a: lv for a, lv in permissions.items() if a in SETTINGS_AREAS}}
    views = [a for a, lv in permissions.items() if a in VIEW_AREAS and lv != "none"]
    if views:
        stored["view_permissions"] = dict.fromkeys(views, "read")
    edit_areas = sorted(a for a in views if permissions[a] == "edit")
    if edit_areas:
        stored["edit_areas"] = edit_areas
    return stored


def diff_roles(old: list[dict], new: list[dict]) -> dict:
    """What a roles write changed, for the audit row. Both sides are canonical."""
    before = {r["id"]: r for r in old}
    after = {r["id"]: r for r in new}
    changed = sorted(
        rid
        for rid in before.keys() & after.keys()
        if any(before[rid].get(k) != after[rid].get(k) for k in ("name", "description", "permissions"))
    )
    added: dict[str, list[str]] = {}
    removed: dict[str, list[str]] = {}
    for rid in sorted(before.keys() | after.keys()):
        was = list(before.get(rid, {}).get("members", []))
        now = list(after.get(rid, {}).get("members", []))
        gained = [m for m in now if m not in was]
        lost = [m for m in was if m not in now]
        if gained:
            added[rid] = gained
        if lost:
            removed[rid] = lost
    return {
        "roles_added": sorted(after.keys() - before.keys()),
        "roles_removed": sorted(before.keys() - after.keys()),
        "roles_changed": changed,
        "members_added": added,
        "members_removed": removed,
    }


CONSOLE_ROLES_ROUTE = "/v1/console-roles"


def is_console_roles_path(path: Any) -> bool:
    """Exact match on the normalised route: ``/v1/console-roles/x`` is not this route."""
    from src.security.web_ingress import normalize_route

    return isinstance(path, str) and normalize_route(path) == CONSOLE_ROLES_ROUTE


def _respond(status: int, body: dict) -> dict:
    return {"statusCode": status, "headers": {"content-type": "application/json"}, "body": json.dumps(body)}


def _error(status: int, code: str, message: str) -> dict:
    from src.api.errors import error_body

    return _respond(status, error_body(code, message, "boundary"))


def _stored_roles(document: Any) -> list[dict]:
    """The stored roles as canonical dicts, or ``[]`` when absent or malformed."""
    if document is None:
        return []
    try:
        return [
            {
                "id": r.id,
                "name": r.name,
                "description": r.description,
                "permissions": dict(r.permissions),
                "members": list(r.members),
            }
            for r in roles_from_document(document.value)
        ]
    except ConsoleRolesInvalid:
        logger.error("security.console_roles.stored_document_invalid version=%s", document.version)
        return []


def _view(roles: list[dict], version: int, full_admins: list[str]) -> dict:
    return {
        "roles": roles,
        "version": version,
        "areas": [
            {
                "key": area,
                "levels": list(levels_allowed(area)),
                "admin_equivalent_level": "edit" if (area, "edit") in ADMIN_EQUIVALENT else None,
            }
            for area in AREAS
        ],
        "full_admins": full_admins,
    }


def _parse_put_body(raw: bytes) -> tuple[list, int]:
    """``(roles, version)`` from exactly ``{"roles": [...], "version": <int >= 0>}``."""
    try:
        body = json.loads(raw)
    except (ValueError, RecursionError) as error:
        raise _refuse("request body must be valid JSON") from error
    if not isinstance(body, dict) or set(body) != {"roles", "version"}:
        raise _refuse('request body must be exactly {"roles": [...], "version": <integer>}')
    version = body["version"]
    if isinstance(version, bool) or not isinstance(version, int) or version < 0:
        raise _refuse("version must be a non-negative integer")
    return body["roles"], version


def handle_console_roles_request(event: dict, identity: Any) -> dict:
    """``GET``/``PUT /v1/console-roles``. Only a full admin on a first-party console session."""
    from src.security.policy_authority import PolicyAuthorityError, VersionConflict
    from src.security.web_ingress import IngressRejected, _policy_authority, raw_body_bytes, request_method

    # 1. Admin only. Role holders (even with every area at edit) never manage roles.
    if not (is_console_human(identity) and getattr(identity, "is_admin", False)):
        return _error(403, "not_authorized", "Only an administrator can manage console roles.")
    # 2. Dark until the flag is on.
    if not is_enabled(FLAG):
        return _error(404, "feature_disabled", "Console roles are not enabled.")
    # 3. Method.
    method = (request_method(event) or "").upper()
    if method not in ("GET", "PUT"):
        return _error(405, "method_not_allowed", "Use GET or PUT.")

    try:
        store = _policy_authority()
        current = store.read_optional(CONSOLE_ROLES_KEY)
        current_version = current.version if current is not None else 0
        # Same source as admin_gate; read before any write so a failure here never follows a commit.
        full_admins = sorted(store.admin_emails())
        old_roles = _stored_roles(current)

        if method == "GET":
            return _respond(200, _view(old_roles, current_version, full_admins))

        try:
            submitted, version = _parse_put_body(raw_body_bytes(event))
            canonical = validate_roles_payload(submitted)
        except IngressRejected as error:
            raise _refuse("request body could not be read") from error
        if version != current_version:
            return _error(409, "conflict", "The roles changed since you loaded them; reload and re-apply your edits.")
        try:
            written = store.put(
                CONSOLE_ROLES_KEY,
                {"roles": [_stored_form(role) for role in canonical]},
                expected_version=None if current is None else current.version,
                updated_by=identity.email,
                now=datetime.now(UTC),
            )
        except VersionConflict:
            return _error(409, "conflict", "The roles changed since you loaded them; reload and re-apply your edits.")
    except AdminWriteRefused as error:
        return _error(400, error.code, str(error))
    except PolicyAuthorityError as error:
        logger.error("security.console_roles.store_unavailable reason=%s", type(error).__name__)
        return _error(503, "store_unavailable", "The protected policy store is unavailable.")

    # Best effort, after commit: a failure must not tell the admin a committed save failed.
    try:
        from src.core.audit import emit

        emit(
            "console_roles.updated",
            identity.email,
            "oauth_user",
            details={
                "old_version": current_version,
                "new_version": written.version,
                **diff_roles(old_roles, canonical),
            },
        )
    except Exception:  # noqa: BLE001
        logger.error(
            "security.console_roles.audit_emit_failed version=%s actor=%s -- the change COMMITTED but is not in the audit trail",
            written.version,
            identity.email,
        )
    return _respond(200, _view(canonical, written.version, full_admins))
