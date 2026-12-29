"""The lane's four Google actions, plus ``hold``. Each is ``(payload, *, deadline) -> dict`` with ``deadline`` in monotonic seconds.

The lane enforces its invariants on every add, whoever calls it: the member must be a user on an allowed domain,
the role may not be a legacy basic role, the expiry may not pass the ceiling, and a write may add or remove only
the bot's own tagged binding. Nothing here logs a member, an email, a binding or an access list.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from dataclasses import dataclass

from src.core.flags import is_enabled
from src.core.gcp import LEGACY_BASIC_ROLES, is_request_id
from src.core.lane_contract import (
    ADD_REFUSALS,
    ERR_BAD_PAYLOAD,
    ERR_CLOUD_REJECTED,
    ERR_CLOUD_UNAVAILABLE,
    ERR_CREDENTIALS_MISSING,
    ERR_DEADLINE_PASSED,
    ERR_GRANT_EXPIRED,
    ERR_PROVIDER_DISABLED,
)
from src.lanes.gcp import client as gcp_client
from src.lanes.gcp.client import DeadlinePassed, EtagConflict, GcpApiError, GcpClient
from src.lanes.gcp.policy import (
    GuardRefused,
    check_one_binding_change,
    check_prune_one_leftover,
    entries,
    expired_leftover_indexes,
    held,
    matches,
    tagged_indexes,
    with_binding,
    without_binding,
)

logger = logging.getLogger(__name__)

# is_enabled's call-site scan resolves only literals and same-file module constants.
_GCP_FLAG_NAME = "provider.gcp"
#: ON: an add refused at Google's 20-bindings-per-role-and-member limit first deletes expired bot leftovers.
_PRUNE_FLAG_NAME = "lanes.gcp_prune_expired_bindings"
#: Only bindings expired longer ago than this are pruned: by then every removal retry ladder has finished.
PRUNE_MIN_AGE_SECONDS = 86400
PRUNE_MAX_PER_ADD = 5

#: Whether a remove that finds nothing first writes the unchanged policy back, so an absent answer is confirmed
#: against the live etag. Probe P6: reads reflect writes at once (10/10), so no write-back is needed.
CONFIRM_ABSENT_WITH_WRITE = False
MAX_REPLY_BYTES = 5_000_000
REQUIRED_POLICY_VERSION = 3


PROJECT_ID_RE = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]")
ROLE_RE = re.compile(r"roles/[A-Za-z0-9_.]+")


class LaneRefusal(Exception):
    def __init__(self, error_code: str, *, pruned: int = 0):
        super().__init__(error_code)
        self.error_code = error_code
        #: IAM bindings this add deleted before it failed; the caller cannot otherwise see them.
        self.pruned = pruned


class _AddRefused(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class LaneSettings:
    organization_id: str
    audience: str
    service_account: str
    allowed_domains: tuple[str, ...]
    ceiling_hours: int


def load_settings() -> LaneSettings:
    def env(name: str) -> str:
        value = os.environ.get(name, "").strip()
        if not value:
            raise LaneRefusal(ERR_CREDENTIALS_MISSING)
        return value

    domains = tuple(d.strip().lower() for d in env("GCP_ALLOWED_MEMBER_DOMAINS").split(",") if d.strip())
    try:
        ceiling = int(env("GCP_EXPIRY_CEILING_HOURS"))
    except ValueError:
        raise LaneRefusal(ERR_CREDENTIALS_MISSING) from None
    if not domains or ceiling <= 0:
        raise LaneRefusal(ERR_CREDENTIALS_MISSING)
    return LaneSettings(
        organization_id=env("GCP_ORGANIZATION_ID"),
        audience=env("GCP_WIF_AUDIENCE"),
        service_account=env("GCP_SERVICE_ACCOUNT_EMAIL"),
        allowed_domains=domains,
        ceiling_hours=ceiling,
    )


def _client_for(deadline: float) -> GcpClient:
    return GcpClient(load_settings(), deadline=deadline)


def _require_str(payload: dict, key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value:
        raise LaneRefusal(ERR_BAD_PAYLOAD)
    return value


def _require_project_id(payload: dict) -> str:
    value = payload.get("project_id")
    if not isinstance(value, str) or PROJECT_ID_RE.fullmatch(value) is None:
        raise LaneRefusal(ERR_BAD_PAYLOAD)
    return value


def _require_request_id(payload: dict) -> str:
    value = payload.get("request_id")
    if not is_request_id(value):
        raise LaneRefusal(ERR_BAD_PAYLOAD)
    return value


def _google_call(fn, *, adds: bool = False):
    """Run one Google call and map its failures. ``EtagConflict`` propagates for the caller's retry loop."""
    try:
        return fn()
    except DeadlinePassed:
        raise LaneRefusal(ERR_DEADLINE_PASSED) from None
    except EtagConflict:
        raise
    except GcpApiError as exc:
        if adds:
            code = gcp_client.refusal_for(exc)
            if code in ADD_REFUSALS:
                raise _AddRefused(code) from None
        raise LaneRefusal(ERR_CLOUD_UNAVAILABLE if exc.retryable else ERR_CLOUD_REJECTED) from None
    except GuardRefused:
        logger.error("lane.guard_refused")
        raise LaneRefusal(ERR_CLOUD_REJECTED) from None


def _bindings_ok(policy: object) -> dict:
    """Google omits ``bindings`` when a policy has none: that is an empty list, normalised before any policy
    function or the guard sees it. A present but non-list value is a typed failure."""
    if not isinstance(policy, dict):
        raise LaneRefusal(ERR_CLOUD_REJECTED)
    if "bindings" not in policy:
        return {**policy, "bindings": []}
    if not isinstance(policy["bindings"], list):
        raise LaneRefusal(ERR_CLOUD_REJECTED)
    return policy


def _read(client: GcpClient, project_id: str, *, adds: bool = False) -> dict:
    return _bindings_ok(_google_call(lambda: client.get_policy(project_id), adds=adds))


def _guarded_write(
    client: GcpClient, project_id: str, before: dict, after: dict, request_id: str, *, adds: bool = False
) -> dict:
    _google_call(lambda: check_one_binding_change(before, after, request_id=request_id))
    return _google_call(lambda: client.set_policy(project_id, after), adds=adds)


def _check_deadline(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise LaneRefusal(ERR_DEADLINE_PASSED)


def _bounded(entry_list: list[dict]) -> list[dict]:
    if len(json.dumps(entry_list)) > MAX_REPLY_BYTES:
        raise LaneRefusal(ERR_CLOUD_REJECTED)
    return entry_list


def list_accounts(payload: dict, *, deadline: float) -> dict:
    excluded = payload.get("excluded_folder_ids")
    if not isinstance(excluded, list) or not all(isinstance(f, str) and f for f in excluded):
        raise LaneRefusal(ERR_BAD_PAYLOAD)
    excluded_ids = {f.removeprefix("folders/") for f in excluded}
    client = _client_for(deadline)
    own_org = f"organizations/{load_settings().organization_id}"
    projects = _google_call(client.list_projects)
    folders = _google_call(client.list_folders)

    def under_excluded(parent: object) -> bool:
        seen: set[str] = set()
        while True:
            if not isinstance(parent, str):
                raise LaneRefusal(ERR_CLOUD_REJECTED)
            if parent.startswith("organizations/"):
                # A root other than the configured organization is not ours: dropped, never an account.
                return parent != own_org
            if not parent.startswith("folders/"):
                raise LaneRefusal(ERR_CLOUD_REJECTED)
            folder = parent.removeprefix("folders/")
            if folder in excluded_ids:
                return True
            if folder in seen or folder not in folders:
                raise LaneRefusal(ERR_CLOUD_REJECTED)  # unknown parent or a cycle: never a shorter list
            seen.add(folder)
            parent = folders[folder]

    accounts = [
        {
            "account_id": p["project_id"],
            "account_name": _display_name(p),
            "project_number": p.get("project_number"),
        }
        for p in projects
        if not under_excluded(p.get("parent"))
    ]
    return {"accounts": accounts}


def _display_name(project: dict) -> str:
    """Google allows leading/trailing spaces in display names; the account picker drops such names, hiding the project."""
    name = project.get("display_name")
    trimmed = name.strip() if isinstance(name, str) else ""
    return trimmed or project["project_id"]


def list_members(payload: dict, *, deadline: float) -> dict:
    project_id = _require_project_id(payload)
    client = _client_for(deadline)
    return {"entries": _bounded(entries(_read(client, project_id)))}


def _member_allowed(member: str, domains: tuple[str, ...]) -> bool:
    lowered = member.lower()
    if not lowered.startswith("user:"):
        return False
    email = lowered[len("user:") :]
    if email.count("@") != 1 or email != email.strip() or any(c.isspace() for c in email):
        return False
    local, _, domain = email.rpartition("@")
    return bool(local) and all(33 <= ord(c) <= 126 for c in local) and domain in domains


def add_member(payload: dict, *, deadline: float) -> dict:
    project_id = _require_project_id(payload)
    role = _require_str(payload, "role")
    member = _require_str(payload, "member")
    request_id = _require_request_id(payload)
    expires_epoch = payload.get("expires_epoch")
    if not isinstance(expires_epoch, int) or isinstance(expires_epoch, bool):
        raise LaneRefusal(ERR_BAD_PAYLOAD)
    settings = load_settings()
    if not _member_allowed(member, settings.allowed_domains):
        return {"added": False, "refused": "member_refused"}
    if ROLE_RE.fullmatch(role) is None or role in LEGACY_BASIC_ROLES:
        return {"added": False, "refused": "role_refused"}
    if expires_epoch > time.time() + settings.ceiling_hours * 3600:
        return {"added": False, "refused": "expiry_refused"}
    if not is_enabled(_GCP_FLAG_NAME):
        raise LaneRefusal(ERR_PROVIDER_DISABLED)
    if time.time() > expires_epoch:
        raise LaneRefusal(ERR_GRANT_EXPIRED)

    client = _client_for(deadline)
    try:
        return _add_once(client, project_id, role, member, request_id, expires_epoch, deadline)
    except _AddRefused as refused:
        if refused.code != "binding_limit" or not is_enabled(_PRUNE_FLAG_NAME):
            return {"added": False, "refused": refused.code}
    done = [0]
    try:
        _prune_expired_leftovers(client, project_id, role, member, deadline, done)
        if not done[0]:
            return {"added": False, "refused": "binding_limit"}
        return {**_add_once(client, project_id, role, member, request_id, expires_epoch, deadline), "pruned": done[0]}
    except _AddRefused as refused:
        return {"added": False, "refused": refused.code, "pruned": done[0]}
    except LaneRefusal as refusal:
        if done[0] and not refusal.pruned:
            raise LaneRefusal(refusal.error_code, pruned=done[0]) from None
        raise


def _add_once(
    client: GcpClient, project_id: str, role: str, member: str, request_id: str, expires_epoch: int, deadline: float
) -> dict:
    while True:
        _check_deadline(deadline)
        before = _read(client, project_id, adds=True)
        tagged = tagged_indexes(before, request_id)
        if not tagged:
            after = with_binding(
                before, role=role, member=member.lower(), request_id=request_id, expires_epoch=expires_epoch
            )
            try:
                stored = _guarded_write(client, project_id, before, after, request_id, adds=True)
            except EtagConflict:
                continue
            stored = _bindings_ok(stored)
            bindings = stored["bindings"]
            indexes = tagged_indexes(stored, request_id)
            if len(indexes) != 1 or not matches(bindings[indexes[0]], role=role, expires_epoch=expires_epoch):
                raise LaneRefusal(ERR_CLOUD_REJECTED)
            return {"added": True, "member": bindings[indexes[0]]["members"][0]}
        if len(tagged) == 1 and matches(before["bindings"][tagged[0]], role=role, expires_epoch=expires_epoch):
            return {"added": True, "member": before["bindings"][tagged[0]]["members"][0]}
        return {"added": False, "refused": "binding_edited"}


def _prune_expired_leftovers(
    client: GcpClient, project_id: str, role: str, member: str, deadline: float, done: list[int]
) -> None:
    """Delete up to PRUNE_MAX_PER_ADD expired bot leftovers for this role and member, one guarded write each.

    Every attempt (a conflict re-read included) spends the bound, re-checks the deadline, and writes with the
    freshly read etag; ``done[0]`` is the running count of deletions, so a concurrent change aborts the write instead of being overwritten.
    """
    for _ in range(PRUNE_MAX_PER_ADD):
        _check_deadline(deadline)
        before = _read(client, project_id)
        now_epoch = int(time.time())
        found = expired_leftover_indexes(
            before, role=role, member=member, now_epoch=now_epoch, min_age_seconds=PRUNE_MIN_AGE_SECONDS
        )
        if not found:
            break
        after = without_binding(before, found[0])
        after["version"] = REQUIRED_POLICY_VERSION
        _google_call(
            lambda: check_prune_one_leftover(
                before, after, role=role, member=member, now_epoch=now_epoch, min_age_seconds=PRUNE_MIN_AGE_SECONDS
            )
        )
        try:
            _google_call(lambda: client.set_policy(project_id, after))
        except EtagConflict:
            continue
        done[0] += 1
        # Logged per write: an abort later in the loop must not hide a deletion that already happened.
        logger.info("cloud_access.gcp.pruned_expired_binding role=%s count=%d", role, done[0])


def remove_member(payload: dict, *, deadline: float) -> dict:
    """Never reads the flag: removes run when the provider is off or killed."""
    project_id = _require_project_id(payload)
    request_id = _require_request_id(payload)
    client = _client_for(deadline)
    first_held: dict | None = None
    removed = 0
    latest: dict | None = None
    while True:
        _check_deadline(deadline)
        before = _read(client, project_id)
        tagged = tagged_indexes(before, request_id)
        if not tagged:
            if CONFIRM_ABSENT_WITH_WRITE:
                # Google returns version 1 for a policy with no conditional binding even when 3 was requested.
                confirm = {**before, "version": REQUIRED_POLICY_VERSION}
                try:
                    latest = _guarded_write(client, project_id, before, confirm, request_id)
                except EtagConflict:
                    continue
                before = _bindings_ok(latest)
            return _remove_result(first_held, removed, before)
        index = tagged[0]
        binding_held = held(before["bindings"][index])
        after = without_binding(before, index)
        after["version"] = REQUIRED_POLICY_VERSION
        try:
            latest = _bindings_ok(_guarded_write(client, project_id, before, after, request_id))
        except EtagConflict:
            continue
        if first_held is None:
            first_held = binding_held
        removed += 1
        if not tagged_indexes(latest, request_id):
            return _remove_result(first_held, removed, latest)


def _remove_result(first_held: dict | None, removed: int, policy: dict) -> dict:
    listing = entries(policy)
    out: dict = {"entries": listing}
    if len(json.dumps(listing)) > MAX_REPLY_BYTES:
        # The removal already happened; failing now would only make the retry see "absent" and fail again.
        out = {"entries": [], "entries_truncated": True}
    if first_held is None:
        out["absent"] = True
    else:
        out.update({"removed": True, "held": first_held, "duplicates": removed})
    return out


def hold(payload: dict, *, deadline: float) -> dict:
    """Wait until ``deadline`` (monotonic seconds) and return. No cloud call, no credential read, no flag read: the
    saturation drill's stand-in for a cloud that has stopped answering."""
    wait = max(0.0, deadline - time.monotonic())
    time.sleep(wait)
    return {"held_ms": int(wait * 1000)}
