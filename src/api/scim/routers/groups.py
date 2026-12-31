"""SCIM 2.0 ``/Groups``: the six operations JumpCloud's connector drives.

Group sync is gated on create + update + delete ALL being supported -- if any is
missing, JumpCloud's activation fails outright and the admin has to switch off
"Enable management of User Groups and Group Membership". So all six routes exist
here even though only PATCH carries the interesting logic.

Every route follows ``users.py``'s five beats: authorize (dependency) -> parse
-> store mutation(s) -> audit -> optionally enqueue inside try/except ->
serialize with ``media_type=application/scim+json``.

The five decisions worth knowing before reading the code
========================================================

**1. The parse is tolerant; the application is exact.**
``patchops.parse_member_operations`` accepts all four PatchOp shapes observed in
the wild (JumpCloud's own is UNVERIFIED -- see that module's docstring). What
comes back is *intent*: ``added``/``removed``/``replaced``. This router resolves
that intent against the group's CURRENT ``member_ids`` into a concrete diff, and
everything downstream (audit rows, de-provision enqueues) is driven off the
**diff the store actually applied**, never off the parsed intent. That is what
makes the idempotency cases honest: re-adding an existing member or removing a
non-member changes nothing, so it audits nothing and enqueues nothing.

**2. ``replaced`` is resolved here, not in the store.** ``replaced == ()`` -- the
bare ``{"op":"remove","path":"members"}`` full clear -- means "membership is
exactly empty", so every current member is a removal. Treating that as a no-op
would leave every member of a cleared group eligible, which is the single
highest-consequence bug available in this task.

**3. An unknown member id is a loud 400, not a silent drop.** The store's
``_known_member_ids`` skips ids with no user row (it must: an orphaned reference
in the authoritative list is exactly what the delete ordering exists to
prevent). But a *client* naming a nonexistent user is a client bug, and
answering 200 with a ``members`` list that silently differs from what was asked
would make an IdP believe a membership exists that does not. So every id we are
about to admit is resolved to a ScimUser first, and a miss is
``400``/``invalidValue``.

**4. Every dropped member enqueues a de-provision sweep; additions never do.**
Applied uniformly across the three ways a member can be dropped -- a PATCH
remove, a PUT that shrinks membership, and a DELETE of the whole group -- with
``reason="group_membership_removed"``. The plan names the reason only for PATCH;
extending it to PUT and DELETE is a deliberate choice, because Task 12's worker
recomputes eligibility from scratch (so a redundant sweep is harmless) while a
missing sweep leaves a departed user's grants live, which is the bug this phase
exists to close.

**5. A failed enqueue NEVER fails the SCIM response.** Same rule and same
reasoning as ``users.py``: the IdP's answer is already decided by the time the
enqueue is attempted, and a 500 makes JumpCloud retry the whole mutation or
suspend the connector, losing the identity signal entirely. The audit rows are
written BEFORE the enqueues for the same reason.
"""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, Query, Request, Response

from src.api.scim import store
from src.api.scim.auth import require_scim_principal
from src.api.scim.errors import ScimError
from src.api.scim.patchops import (
    iter_operations,
    parse_group_attribute_operations,
    parse_member_operations,
)
from src.api.scim.responses import scim_json
from src.api.scim.schemas import (
    group_location,
    group_to_scim,
    list_response,
    parse_eq_filter,
)
from src.api.scim.wirelog import log_scim_operation
from src.core.audit import emit
from src.services.scim_deprovision import ALARM_TOKEN_EXTRA, DEPROVISION_LOST_EVENT, enqueue_scim_deprovision

logger = logging.getLogger(__name__)

router = APIRouter(tags=["scim"], include_in_schema=False)

SCIM_ACTOR_TYPE = "scim"

#: The one reason string a membership drop enqueues with. Must stay a member of
#: ``scim_deprovision.DEPROVISION_REASONS`` -- that module validates it, so an
#: invented fourth reason raises rather than being silently dropped by Task 12's
#: worker.
MEMBERSHIP_REMOVED_REASON = "group_membership_removed"

DEFAULT_COUNT = 100
MAX_COUNT = 200


def _require_object(payload) -> dict:
    if not isinstance(payload, dict):
        raise ScimError(400, "request body must be a JSON object", "invalidSyntax")
    return payload


async def _json_body(request: Request) -> dict:
    """Raw dict, not a Pydantic model -- see ``users.py::_json_body``."""
    try:
        payload = await request.json()
    except Exception:
        raise ScimError(400, "request body is not valid JSON", "invalidSyntax") from None
    return _require_object(payload)


def _require_display_name(payload: dict) -> str:
    """``displayName`` is the one Group attribute we cannot proceed without.

    It is the human-facing identity of the group and the only thing the Settings
    UI can render a rule's ``principal.groups`` with, so its absence is
    ``400``/``invalidValue`` rather than something to default.
    """
    display_name = payload.get("displayName")
    if not isinstance(display_name, str) or not display_name.strip():
        raise ScimError(400, "displayName is required", "invalidValue")
    return display_name.strip()


def _optional_text(payload: dict, key: str) -> str | None:
    value = payload.get(key)
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _member_ids_from_payload(payload: dict) -> list[str]:
    """The ``members`` array of a POST/PUT body, as a list of ids.

    Reuses nothing from the PatchOp parser except its intent: entries may be
    ``{"value": id}`` objects or bare strings, an id must be a non-empty string,
    and anything else is ``invalidValue`` rather than skipped.
    """
    members = payload.get("members")
    if members is None:
        return []
    if not isinstance(members, list):
        raise ScimError(400, "members must be an array", "invalidValue")
    ids: list[str] = []
    for entry in members:
        if isinstance(entry, str):
            candidate = entry
        elif isinstance(entry, dict):
            candidate = entry.get("value")
        else:
            raise ScimError(400, "member entry must be an object or a string", "invalidValue")
        if not isinstance(candidate, str) or not candidate.strip():
            raise ScimError(400, "member entry requires a non-empty string 'value'", "invalidValue")
        candidate = candidate.strip()
        if candidate not in ids:
            ids.append(candidate)
    return ids


def _require_known_users(member_ids) -> None:
    """Every id must resolve to a ScimUser, or ``400``/``invalidValue``.

    Decision 3 in the module docstring: the store would silently drop an unknown
    id, which is the right behavior for the authoritative list and the wrong
    answer to give a client.
    """
    found = store.get_users(member_ids)
    for member_id in member_ids:
        if member_id not in found:
            raise ScimError(400, "members references a user that does not exist", "invalidValue")


def _audit(action: str, principal, *, group_id: str, details: dict | None = None) -> None:
    """One audit row. ``actor_type="scim"``: the IdP did this."""
    payload: dict = {"group_id": group_id}
    if details:
        payload.update(details)
    emit(action, principal.actor, SCIM_ACTOR_TYPE, details=payload)


def _audit_membership(action: str, principal, *, group_id: str, user_id: str) -> None:
    """One row PER affected member, each carrying both ids.

    Per-member rather than one row listing everyone: the audit log is queried by
    "what happened to this user", and a single row with an ids array is
    unfindable that way.
    """
    _audit(action, principal, group_id=group_id, details={"user_id": user_id})


def _enqueue_membership_removed(user_id: str) -> None:
    """Fire the async sweep for one removed member. NEVER propagates.

    The sweep judges each grant by the directory as it now is, so running it again takes nothing extra away.
    """
    try:
        user = store.get_user(user_id)
        if user is None:
            return
        previous = user.get("previous_emails")
        extra = {"previous_emails": previous} if previous else {}
        enqueue_scim_deprovision(user_id, reason=MEMBERSHIP_REMOVED_REASON, email=user.get("email"), **extra)
    except Exception:
        # Keep exception details and directory identifiers out of the alarm.
        logger.error(
            "%s stage=enqueue reason=%s; failed to enqueue SCIM de-provisioning after a group "
            "membership removal; the SCIM response is unaffected",
            DEPROVISION_LOST_EVENT,
            MEMBERSHIP_REMOVED_REASON,
            extra=ALARM_TOKEN_EXTRA,
        )


def _normalize_paging(start_index: int | None, count: int | None) -> tuple[int, int]:
    """RFC 7644 3.4.2.4 paging -- identical rules to ``users.py``."""
    resolved_index = 1 if start_index is None or start_index < 1 else int(start_index)
    if count is None:
        resolved_count = DEFAULT_COUNT
    else:
        resolved_count = max(0, min(int(count), MAX_COUNT))
    return resolved_index, resolved_count


def _resolve_target_membership(current: list[str], ops) -> tuple[list[str], list[str]]:
    """Turn parsed PatchOp intent into ``(to_add, to_remove)``.

    ``ops.replaced is not None`` states ABSOLUTE membership, so it is applied
    first and then the post-replace adds/removes are layered on top (the parser
    already discarded anything staged BEFORE the replace). ``replaced == ()``
    therefore drops every current member -- see decision 2.

    Every member the request names is returned, including an addition the group
    already lists and a removal it does not: the member's own row may disagree.
    A current member the request does not name is never re-added.
    """
    removed = set(ops.removed)
    named = [*(ops.replaced or ()), *ops.added]
    to_add = [member_id for member_id in dict.fromkeys(named) if member_id not in removed]
    to_remove = list(dict.fromkeys(ops.removed))
    if ops.replaced is not None:
        to_remove += [member_id for member_id in current if member_id not in to_add and member_id not in removed]
    return to_add, to_remove


def _apply_membership(group: dict, to_add: list[str], to_remove: list[str], principal) -> bool:
    """Apply the request one store call per member whose rows disagree with it, auditing what changed.

    ``to_add`` and ``to_remove`` are what the request names, whether or not the
    group row already agrees: the store completes a member's own row either way
    and returns ``False`` only when both rows already did. True if anything changed.

    Every named removal is enqueued at once, also when nothing changed here or
    the store call failed: an earlier attempt may have removed the member and
    failed before enqueueing.
    """
    group_id = group["scim_id"]
    listed = set(group.get("member_ids") or [])
    users = store.get_users([*to_add, *to_remove])

    def _indexed(member_id: str) -> bool:
        return group_id in ((users.get(member_id) or {}).get("group_ids") or [])

    changed = False
    for member_id in to_add:
        if member_id in listed and _indexed(member_id):
            continue
        if store.add_group_member(group_id, member_id):
            changed = True
            _audit_membership(
                "scim.group_member_added",
                principal,
                group_id=group_id,
                user_id=member_id,
            )

    for member_id in to_remove:
        try:
            if (member_id in listed or _indexed(member_id)) and store.remove_group_member(group_id, member_id):
                _audit_membership(
                    "scim.group_member_removed",
                    principal,
                    group_id=group_id,
                    user_id=member_id,
                )
                changed = True
        finally:
            _enqueue_membership_removed(member_id)
    return changed


@router.post("/scim/v2/Groups", status_code=201)
async def create_group(request: Request, principal=Depends(require_scim_principal)):
    payload = await _json_body(request)
    log_scim_operation("POST", "Groups")
    display_name = _require_display_name(payload)
    member_ids = _member_ids_from_payload(payload)
    _require_known_users(member_ids)

    try:
        row = store.create_group(
            display_name=display_name,
            external_id=_optional_text(payload, "externalId"),
            member_ids=member_ids,
        )
    except ValueError as error:
        raise ScimError(400, str(error), "invalidValue") from None

    _audit("scim.group_created", principal, group_id=row["scim_id"])
    for member_id in row.get("member_ids") or []:
        _audit_membership(
            "scim.group_member_added",
            principal,
            group_id=row["scim_id"],
            user_id=member_id,
        )
    document = group_to_scim(row)
    return scim_json(
        document,
        status_code=201,
        headers={"Location": group_location(document["id"])},
    )


@router.get("/scim/v2/Groups")
def list_groups(
    _principal=Depends(require_scim_principal),
    filter: str | None = Query(default=None),
    startIndex: int | None = Query(default=None),
    count: int | None = Query(default=None),
):
    # Only `displayName eq "..."`; anything else is 400/invalidFilter rather
    # than silently widened to "list everything".
    display_name = parse_eq_filter(filter, "displayName")
    start_index, page_size = _normalize_paging(startIndex, count)
    rows, total = store.list_groups(display_name=display_name, start_index=start_index, count=page_size)
    resources = [group_to_scim(row) for row in rows]
    return scim_json(list_response(resources, total, start_index, page_size))


@router.get("/scim/v2/Groups/{scim_id}")
def get_group(scim_id: str, _principal=Depends(require_scim_principal)):
    row = store.get_group(scim_id)
    if row is None:
        raise ScimError(404, "group not found")
    return scim_json(group_to_scim(row))


@router.put("/scim/v2/Groups/{scim_id}")
async def replace_group(scim_id: str, request: Request, principal=Depends(require_scim_principal)):
    """PUT states the group's attributes AND its exact membership.

    Membership goes through the same per-member store calls PATCH uses rather
    than ``replace_group_members``: the audit log needs one row per affected
    member and the sweep needs the removed ids, and both are derived from the
    per-member return values. The ordering property is identical either way --
    each member's derived-index write is sequenced by the store.
    """
    payload = await _json_body(request)
    log_scim_operation("PUT", "Groups")
    existing = store.get_group(scim_id)
    if existing is None:
        raise ScimError(404, "group not found")

    display_name = _require_display_name(payload)
    desired = _member_ids_from_payload(payload)
    _require_known_users(desired)

    try:
        row = store.replace_group_attributes(
            scim_id,
            display_name=display_name,
            external_id=_optional_text(payload, "externalId"),
        )
    except ValueError as error:
        raise ScimError(400, str(error), "invalidValue") from None
    if row is None:
        # Raced with a delete between the read and the write.
        raise ScimError(404, "group not found")

    current = list(existing.get("member_ids") or [])
    to_remove = [member_id for member_id in current if member_id not in desired]

    _audit("scim.group_updated", principal, group_id=scim_id)

    refreshed = row
    if _apply_membership(existing, desired, to_remove, principal):
        refreshed = store.get_group(scim_id)
    if refreshed is None:
        raise ScimError(404, "group not found")
    return scim_json(group_to_scim(refreshed))


@router.patch("/scim/v2/Groups/{scim_id}")
async def patch_group(scim_id: str, request: Request, principal=Depends(require_scim_principal)):
    """Returns 200 with the full resource, always (legal per RFC 7644 3.5.2)."""
    payload = await _json_body(request)
    log_scim_operation("PATCH", "Groups")
    existing = store.get_group(scim_id)
    if existing is None:
        raise ScimError(404, "group not found")

    # iter_operations validates the envelope (Operations present, a list, every
    # element an object); parse_member_operations folds the list into intent.
    ops = parse_member_operations(iter_operations(payload))
    attributes = {
        name: value
        for name, value in parse_group_attribute_operations(payload).items()
        if value != existing.get(name)
    }
    current = list(existing.get("member_ids") or [])
    to_add, to_remove = _resolve_target_membership(current, ops)

    _require_known_users([member_id for member_id in to_add if member_id not in current])

    if attributes and store.replace_group_attributes(scim_id, **attributes) is None:
        raise ScimError(404, "group not found")

    if _apply_membership(existing, to_add, to_remove, principal) or attributes:
        _audit("scim.group_updated", principal, group_id=scim_id)

    refreshed = store.get_group(scim_id)
    if refreshed is None:
        raise ScimError(404, "group not found")
    return scim_json(group_to_scim(refreshed))


@router.delete("/scim/v2/Groups/{scim_id}", status_code=204)
def delete_group(scim_id: str, principal=Depends(require_scim_principal)):
    """204 with a genuinely empty body (RFC 7644 3.6).

    The member list is read BEFORE the delete: deleting a group makes every one
    of its members newly ineligible for anything that group gated, and the ids
    are unrecoverable afterwards.
    """
    existing = store.get_group(scim_id)
    if existing is None:
        raise ScimError(404, "group not found")
    member_ids = list(existing.get("member_ids") or [])

    if not store.delete_group(scim_id):
        raise ScimError(404, "group not found")

    _audit("scim.group_deleted", principal, group_id=scim_id)
    for member_id in member_ids:
        _audit_membership(
            "scim.group_member_removed",
            principal,
            group_id=scim_id,
            user_id=member_id,
        )
        _enqueue_membership_removed(member_id)
    # Response, not scim_json: a 204 must carry no body at all.
    return Response(status_code=204)
