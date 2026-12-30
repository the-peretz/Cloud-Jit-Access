"""Storage layer for SCIM Users and Groups.

Two additive tables: ``CloudAccess-ScimUsers`` (PK ``scim_id``, plus an
``email-index`` GSI on ``email``) and ``CloudAccess-ScimGroups`` (PK
``scim_id``).

**``scim_id`` is a ``str(uuid.uuid4())`` -- a STRING, always.** JumpCloud
rejects a non-string resource ``id``: *"We only support the id as type string
in adherence with the SCIM schema definition"*
(https://jumpcloud.com/support/troubleshoot-custom-scim-integrations), and an
integer id surfaces as an unmarshal error at the connector. Nothing here may
ever coerce an id to a number.

**``email`` is stored lowercased.** It is the ``email-index`` GSI hash key, and
a GSI lookup is exact-match only, so a mixed-case write would be unfindable by
a differently-cased query. This also happens to be the correct SCIM semantics:
``userName`` matching is case-insensitive (RFC 7643), and JumpCloud sends
``userName`` == the user's email. Lowercasing on the way in makes the GSI both
the index and the case-folding mechanism. ``get_user_by_email`` and the
``user_name`` filter in ``list_users`` lowercase their argument to match.

Fail-closed write order -- the load-bearing property
=====================================================

``ScimGroup.member_ids`` is **authoritative**. ``ScimUser.group_ids`` is a
**derived index**; it exists only so an eligibility check is one ``GetItem``
instead of a table scan. Both must be maintained on every group mutation, and
there is no transaction spanning them, so the ordering is chosen from one
principle -- not memorized:

    Order the two writes so a crash between them leaves the derived index NO
    MORE PERMISSIVE than the authoritative row.

| Mutation | Writes | Order and why |
|---|---|---|
| ``add_group_member(g, u)`` | append ``u`` to ``g.member_ids``; append ``g`` to ``u.group_ids`` | **Group row FIRST.** A crash between writes leaves the user *not yet* eligible (fail-closed) while the authoritative row already holds the truth a reconcile can repair from. |
| ``remove_group_member(g, u)`` | remove ``g`` from ``u.group_ids``; remove ``u`` from ``g.member_ids`` | **User row FIRST.** A crash leaves the user denied (fail-closed) while the group row still lists them, again repairable. |
| ``replace_group_members(g, new)`` | for each user in ``added`` then each in ``removed``, apply the per-direction rule; then write ``g.member_ids = new`` | Additions' user-row writes happen before the group write; removals' user-row writes also happen before it. The single group write is last, so any crash leaves the derived index no more permissive than the authoritative row. |
| ``delete_group(g)`` | remove ``g`` from every member's ``group_ids``; then delete the group row | **Members FIRST.** A crash leaves the group row present but some users already denied -- fail-closed. Deleting the group first would orphan ``group_ids`` entries pointing at a nonexistent group, which is exactly the stale-reference case ``check_eligibility`` must fail-closed on (Task 7) but should never be *created* by our own writes. |
| ``delete_user(u)`` | remove ``u`` from every group in ``u.group_ids``; then delete the user row | Same principle: the user row is the thing whose absence denies. |

Get a direction backwards and you open a window in which a departed user stays
eligible. ``_write_group_member_ids`` and ``set_user_group_ids`` are kept as
module-level functions precisely so the two crash tests can patch them by name
and prove the order; do not inline them.

Idempotency: ``add_group_member`` and ``remove_group_member`` return ``False``
and write nothing only when BOTH rows already agree with the request. A row
left behind by an interrupted change is completed by repeating the request.

Every list write is conditional on the list that was read and retried on a
conflict, so overlapping changes do not undo each other.

**Unknown member ids are never admitted to ``member_ids``.** One rule, applied
in all three admitting paths (``add_group_member``, ``create_group``'s seed
list, ``replace_group_members``): an id with no user row is skipped. Admitting
one would put a reference in the authoritative row that no user row backs --
the same orphaned-reference shape the delete ordering above exists to prevent,
and which ``check_eligibility`` (Task 7) must fail closed on. Failing closed is
also why the derived index is never the thing consulted to decide whether an id
is real.

Layering
========
``src/api/`` never writes or scans DynamoDB (``tests/api/test_api_layering.py``
enforces it), so all raw I/O is delegated to ``src/core/scim_store.py`` ->
``src/services/dynamo.py``. Every *ordering* decision above stays in this file:
the sequencing is the correctness property, so it belongs where it is visible
and testable.
"""

from __future__ import annotations

import random
import time
import uuid
from datetime import datetime, timezone

from src.core import scim_store as _scim_store_core


class DuplicateUserName(Exception):
    """A user with this ``userName``/email already exists.

    Surfaces as an RFC 7644 ``409`` with ``scimType: "uniqueness"``. Enforced
    on BOTH ``create_user`` and ``replace_user`` -- JumpCloud sends a full
    ``PUT`` on any profile edit, so the replace path is how a collision would
    realistically arrive.

    KNOWN LIMIT: the check is read-then-write, not a DynamoDB conditional
    expression, because uniqueness is on the GSI key rather than the primary
    key and a condition expression cannot span an index. Two concurrent
    provisioning calls for the same new email could therefore both pass the
    read. Accepted deliberately: a single IdP connector serializes its own
    provisioning, and the blast radius is a duplicate row that
    ``get_user_by_email`` resolves arbitrarily -- not a privilege escalation
    (the derived index is per-row, so neither duplicate inherits the other's
    groups). Revisit if a second IdP is ever pointed at this tenant.
    """


class ConcurrentUpdate(RuntimeError):
    """A row kept changing under us. Nothing is lost: the client's retry applies the request again."""


#: Conditional-write attempts before giving up, and the backoff step between them.
_WRITE_ATTEMPTS = 10
_BACKOFF_SECONDS = 0.01


def _back_off(attempt: int) -> None:
    time.sleep(random.uniform(0, _BACKOFF_SECONDS * (attempt + 1)))


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_scim_id() -> str:
    """A UUID4 rendered as a STRING -- JumpCloud rejects any other type."""
    return str(uuid.uuid4())


def _normalize_email(email) -> str | None:
    """Lowercase and strip, or ``None`` if it is not usable as a GSI key."""
    if not isinstance(email, str):
        return None
    normalized = email.strip().lower()
    return normalized or None


def _require_text(value, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} is required")
    return value.strip()


def _paginate(rows: list[dict], start_index: int, count: int) -> tuple[list[dict], int]:
    """Apply RFC 7644 1-based ``startIndex``/``count`` to an ordered list.

    ``startIndex`` below 1 clamps to 1 -- RFC 7644 3.4.2.4: *"a value less
    than 1 SHALL be interpreted as 1"*. The returned total is the true
    pre-pagination count, independent of the page. Capping ``count`` to a
    maximum is the router's job, not the store's.
    """
    total = len(rows)
    if start_index is None or start_index < 1:
        start_index = 1
    if count is None or count < 0:
        count = 0
    offset = start_index - 1
    return rows[offset : offset + count], total


def _known_member_ids(member_ids) -> list[str]:
    """De-duplicate, preserve order, and DROP any id with no user row.

    The one rule shared by every path that admits ids into the authoritative
    ``member_ids`` list (``add_group_member`` applies it via its own explicit
    guard). Admitting an id no user row backs would put an orphaned reference
    in the authoritative row -- the shape the delete ordering exists to prevent
    and that ``check_eligibility`` must fail closed on.
    """
    known: list[str] = []
    for member_id in member_ids or ():
        if not isinstance(member_id, str) or not member_id or member_id in known:
            continue
        if _scim_store_core.get_user_record(member_id) is None:
            continue
        known.append(member_id)
    return known


def _sorted_by_created_at(rows: list[dict]) -> list[dict]:
    """A stable, deterministic order so pagination is repeatable."""
    return sorted(rows, key=lambda row: (row.get("created_at") or "", row["scim_id"]))


# --- the two named write seams the crash tests patch -------------------------
#
# These MUST stay module-level functions. TestWriteOrderIsFailClosed patches
# them by name to simulate a crash between the two writes of a membership
# mutation, which is how the fail-closed ordering is proved.


def set_user_group_ids(scim_id: str, group_ids: list[str], *, expected: list[str] | None) -> bool:
    """Write the DERIVED ``group_ids`` index on one user row.

    The only legal writer of that attribute. ``replace_user`` deliberately
    refuses to touch it, because group membership is not a User-resource
    attribute -- it is owned by the Group resource. False if the list no longer
    equals ``expected``.
    """
    return _scim_store_core.write_user_group_ids(scim_id, list(group_ids), _now(), expected=expected)


def _write_group_member_ids(group_id: str, member_ids: list[str], *, expected: list[str] | None) -> bool:
    """Write the AUTHORITATIVE ``member_ids`` list on one group row, if it still equals ``expected``."""
    return _scim_store_core.write_group_member_ids(group_id, list(member_ids), _now(), expected=expected)


def _edit_user_groups(user_id: str, edit) -> bool:
    """Apply ``edit`` to one user's ``group_ids``. True if the row changed."""
    for attempt in range(_WRITE_ATTEMPTS):
        user = _scim_store_core.get_user_record(user_id)
        if user is None:
            return False
        stored = user.get("group_ids")
        updated = edit(list(stored or []))
        if updated == list(stored or []):
            return False
        if set_user_group_ids(user_id, updated, expected=stored):
            return True
        _back_off(attempt)
    raise ConcurrentUpdate("user row kept changing")


def _edit_group_members(group_id: str, edit) -> bool:
    """Apply ``edit`` to one group's ``member_ids``. True if the row changed."""
    for attempt in range(_WRITE_ATTEMPTS):
        group = _scim_store_core.get_group_record(group_id)
        if group is None:
            return False
        stored = group.get("member_ids")
        updated = edit(list(stored or []))
        if updated == list(stored or []):
            return False
        if _write_group_member_ids(group_id, updated, expected=stored):
            return True
        _back_off(attempt)
    raise ConcurrentUpdate("group row kept changing")


def _group_lists(group_id: str, user_id: str) -> bool:
    group = _scim_store_core.get_group_record(group_id)
    return group is not None and user_id in (group.get("member_ids") or [])


def _delete_group_row(group_id: str) -> bool:
    """Delete the group row itself. Separated so the members-first ordering of
    :func:`delete_group` is patchable and therefore testable."""
    return _scim_store_core.delete_group_record(group_id)


def _delete_user_row(scim_id: str) -> bool:
    """Delete the user row itself. Separated so the groups-first ordering of
    :func:`delete_user` is patchable and therefore testable."""
    return _scim_store_core.delete_user_record(scim_id)


# --- users ------------------------------------------------------------------


def create_user(
    *,
    user_name: str,
    email: str,
    active: bool = True,
    external_id: str | None = None,
    display_name: str | None = None,
    given_name: str | None = None,
    family_name: str | None = None,
) -> dict:
    """Provision a new user. Raises :class:`DuplicateUserName` if the email is
    already present (case-insensitively), :class:`ValueError` if malformed."""
    user_name = _require_text(user_name, "user_name")
    normalized_email = _normalize_email(email)
    if normalized_email is None:
        raise ValueError("email is required")

    if _scim_store_core.get_user_record_by_email(normalized_email) is not None:
        raise DuplicateUserName(normalized_email)

    timestamp = _now()
    item = {
        "scim_id": _new_scim_id(),
        "email": normalized_email,
        "user_name": user_name,
        "active": bool(active),
        "external_id": external_id,
        "display_name": display_name,
        "given_name": given_name,
        "family_name": family_name,
        "group_ids": [],
        "created_at": timestamp,
        "updated_at": timestamp,
    }
    _scim_store_core.put_user_record(item)
    return item


def get_user(scim_id: str) -> dict | None:
    """One user by ``scim_id``, or ``None``."""
    if not isinstance(scim_id, str) or not scim_id:
        return None
    return _scim_store_core.get_user_record(scim_id)


def get_users(scim_ids) -> dict[str, dict]:
    """``{scim_id: row}`` for those of ``scim_ids`` which have a user row, read in batches."""
    return _scim_store_core.get_user_records(scim_ids)


def get_user_by_email(email: str) -> dict | None:
    """One user by email, via the ``email-index`` GSI. Case-insensitive.

    A Query, never a Scan -- ``test_lookup_is_a_query_not_a_scan`` pins that,
    because a Scan would be functionally identical and degrade linearly with
    directory size.
    """
    normalized = _normalize_email(email)
    if normalized is None:
        return None
    return _scim_store_core.get_user_record_by_email(normalized)


def earlier_ownership(row: dict) -> list:
    """What the directory knows about ``row``'s earlier addresses (see ``core.scim_store``)."""
    return _scim_store_core.earlier_ownership(row["scim_id"], row.get("email"), row.get("previous_emails"))


def current_ownership(row: dict):
    """The history of ``row``'s current address if another row had it before (see ``core.scim_store``)."""
    return _scim_store_core.current_ownership(
        row["scim_id"],
        row.get("email"),
        row.get("previous_emails"),
        lambda: _scim_store_core.held_since(row),
    )


def write_user_tombstone(email) -> None:
    """Leave a marker that this email was deleted (no-op without a usable email)."""
    normalized = _normalize_email(email)
    if normalized is not None:
        _scim_store_core.put_user_tombstone(normalized, _now())


def get_user_tombstone(email) -> dict | None:
    normalized = _normalize_email(email)
    return None if normalized is None else _scim_store_core.get_user_tombstone(normalized)


#: How many ownership periods of earlier addresses a user row keeps for offboarding.
MAX_PREVIOUS_EMAILS = 20

_REPLACEABLE_USER_ATTRS = (
    "user_name",
    "email",
    "external_id",
    "display_name",
    "given_name",
    "family_name",
    "active",
)


def replace_user(scim_id: str, **attrs) -> dict | None:
    """PUT semantics over the User resource's own attributes.

    **``group_ids`` is never written here**, even if passed: group membership
    is a Group-resource attribute, and the derived index's only legal writer is
    :func:`set_user_group_ids` driven by a group mutation. JumpCloud sends a
    full ``PUT`` on any profile edit, so clobbering the index here would
    silently de-provision eligibility on every name change.

    A change of address records the old one in ``previous_emails``, with when it
    was held, in the same write, so offboarding can still find what this person
    created under it. ``email_since`` is when the current address was taken up.

    Returns the updated row, or ``None`` if the user is unknown.
    """
    for attempt in range(_WRITE_ATTEMPTS):
        existing = get_user(scim_id)
        if existing is None:
            return None
        updates = _user_updates(scim_id, existing, attrs)
        expected_email = None
        if "email" in updates:
            expected_email = existing.get("email")
            if expected_email and updates["email"] != expected_email:
                ended = {"address": expected_email, "until": updates["updated_at"]}
                if existing.get("email_since"):
                    ended["since"] = existing["email_since"]
                earlier = [e for e in existing.get("previous_emails") or [] if isinstance(e, dict)]
                updates["previous_emails"] = [ended, *earlier][:MAX_PREVIOUS_EMAILS]
                updates["email_since"] = updates["updated_at"]
        if _scim_store_core.update_user_attributes(scim_id, updates, expected_email=expected_email):
            return {**existing, **updates}
        if expected_email is None:
            return None
        _back_off(attempt)
    raise ConcurrentUpdate("user row kept changing")


def _user_updates(scim_id: str, existing: dict, attrs: dict) -> dict:
    """The validated attributes to write for ``replace_user``."""
    updates: dict = {}
    for name in _REPLACEABLE_USER_ATTRS:
        if name not in attrs:
            continue
        value = attrs[name]
        if name == "email":
            normalized = _normalize_email(value)
            if normalized is None:
                raise ValueError("email is required")
            # Uniqueness must hold on replace, not only on create. email is
            # the email-index hash key AND the join key to the platform's
            # user_email, so two rows sharing it would make get_user_by_email
            # (Limit=1) return whichever row the GSI hands back first --
            # eligibility could then resolve against the wrong user's
            # group_ids. JumpCloud sends a full PUT on any profile edit, so
            # this path is live. A self-replace (same row, possibly recased)
            # stays legal: the connector re-PUTs the unchanged email routinely.
            if normalized != existing.get("email"):
                clash = _scim_store_core.get_user_record_by_email(normalized)
                if clash is not None and clash.get("scim_id") != scim_id:
                    raise DuplicateUserName(normalized)
            value = normalized
        elif name == "user_name":
            value = _require_text(value, "user_name")
        elif name == "active":
            value = bool(value)
        updates[name] = value

    updates["updated_at"] = _now()
    return updates


def set_user_active(scim_id: str, active: bool) -> dict | None:
    """Flip ``active``. This is how JumpCloud deactivates (``PATCH
    active=false``), rather than issuing a DELETE."""
    existing = get_user(scim_id)
    if existing is None:
        return None
    updates = {"active": bool(active), "updated_at": _now()}
    if not _scim_store_core.update_user_attributes(scim_id, updates):
        return None
    merged = dict(existing)
    merged.update(updates)
    return merged


def delete_user(scim_id: str) -> bool:
    """Hard-delete a user, cleaning every group that lists them FIRST.

    Groups first, user row last: the user row's absence is what denies, so a
    crash mid-way leaves the user still present but already removed from the
    groups -- fail-closed and repairable. Returns ``False`` if unknown.
    """
    existing = get_user(scim_id)
    if existing is None:
        return False

    for group_id in list(existing.get("group_ids") or []):
        _edit_group_members(group_id, lambda members: [member for member in members if member != scim_id])

    return _delete_user_row(scim_id)


def list_users(*, user_name: str | None = None, start_index: int = 1, count: int = 100) -> tuple[list[dict], int]:
    """``(page, total)``. ``start_index`` is 1-based; ``user_name`` is an exact,
    case-insensitive match (SCIM ``eq``), never a substring match."""
    rows = _sorted_by_created_at(_scim_store_core.list_user_records())
    if user_name is not None:
        needle = _normalize_email(user_name)
        rows = [row for row in rows if needle is not None and _normalize_email(row.get("user_name")) == needle]
    return _paginate(rows, start_index, count)


# --- groups -----------------------------------------------------------------


def create_group(*, display_name: str, external_id: str | None = None, member_ids=()) -> dict:
    """Create a group. Seed members get the derived index written for them,
    group row first, per the addition rule."""
    display_name = _require_text(display_name, "display_name")

    timestamp = _now()
    seeds = _known_member_ids(member_ids)

    group_id = _new_scim_id()
    item = {
        "scim_id": group_id,
        "display_name": display_name,
        "external_id": external_id,
        "member_ids": seeds,
        "created_at": timestamp,
        "updated_at": timestamp,
    }
    # Authoritative row first, then the derived index -- the addition rule.
    _scim_store_core.put_group_record(item)
    for member_id in seeds:
        _add_group_to_user_index(member_id, group_id)
    return item


def get_group(scim_id: str) -> dict | None:
    """One group by ``scim_id``, or ``None``."""
    if not isinstance(scim_id, str) or not scim_id:
        return None
    return _scim_store_core.get_group_record(scim_id)


def list_groups(*, display_name: str | None = None, start_index: int = 1, count: int = 100) -> tuple[list[dict], int]:
    """``(page, total)``. ``display_name`` is an exact, case-insensitive match."""
    rows = _sorted_by_created_at(_scim_store_core.list_group_records())
    if display_name is not None:
        needle = display_name.strip().lower() if isinstance(display_name, str) else None
        rows = [row for row in rows if needle is not None and (row.get("display_name") or "").strip().lower() == needle]
    return _paginate(rows, start_index, count)


def replace_group_attributes(scim_id: str, **attrs) -> dict | None:
    """PUT semantics over a group's OWN attributes (``display_name``,
    ``external_id``) -- never its membership.

    Membership is deliberately not writable here: the PUT route applies it via
    :func:`replace_group_members`, which owns the fail-closed write ordering.
    Two writers of ``member_ids`` would mean two places to get that ordering
    right. Returns the updated row, or ``None`` if the group is unknown.
    """
    existing = get_group(scim_id)
    if existing is None:
        return None

    updates: dict = {}
    if "display_name" in attrs:
        updates["display_name"] = _require_text(attrs["display_name"], "display_name")
    if "external_id" in attrs:
        updates["external_id"] = attrs["external_id"]

    updates["updated_at"] = _now()
    if not _scim_store_core.update_group_attributes(scim_id, updates):
        return None

    merged = dict(existing)
    merged.update(updates)
    return merged


def delete_group(scim_id: str) -> bool:
    """Delete a group, clearing it from every member's derived index FIRST.

    Members first, group row last. Deleting the group row first would orphan
    every ``group_ids`` entry pointing at it -- the stale-reference case
    ``check_eligibility`` must fail closed on, and which our own writes must
    never manufacture. Returns ``False`` if unknown.
    """
    group = get_group(scim_id)
    if group is None:
        return False

    for member_id in list(group.get("member_ids") or []):
        _remove_group_from_user_index(member_id, scim_id)

    return _delete_group_row(scim_id)


# --- membership -------------------------------------------------------------


def _add_group_to_user_index(user_id: str, group_id: str) -> bool:
    """Append ``group_id`` to one user's derived index, if not already there."""
    return _edit_user_groups(user_id, lambda ids: ids if group_id in ids else [*ids, group_id])


def _remove_group_from_user_index(user_id: str, group_id: str) -> bool:
    """Drop ``group_id`` from one user's derived index, if present."""
    return _edit_user_groups(user_id, lambda ids: [existing for existing in ids if existing != group_id])


def add_group_member(group_id: str, user_id: str) -> bool:
    """Add ``user_id`` to ``group_id``. ``True`` if either row changed; ``False``
    if both already held it, or if either resource is unknown.

    **Group row FIRST, then the user row.** A crash between them leaves the
    user not yet eligible -- fail-closed -- and a retry completes the user row,
    also when the group already lists them. Writing the user row first would
    make a departed-mid-write user eligible against a group that does not list
    them.

    The group is read again after the user row is written: a removal that ran
    in between wins, so the user row is cleaned again.

    The unknown-user guard matters for the same reason: writing the group row
    for a phantom user would manufacture exactly the orphaned reference the
    delete ordering exists to prevent.
    """
    if get_group(group_id) is None:
        return False
    if _scim_store_core.get_user_record(user_id) is None:
        return False

    listed = _edit_group_members(  # authoritative
        group_id, lambda members: members if user_id in members else [*members, user_id]
    )
    indexed = _add_group_to_user_index(user_id, group_id)  # derived
    if (listed or indexed) and not _group_lists(group_id, user_id):
        _remove_group_from_user_index(user_id, group_id)
    return listed or indexed


def remove_group_member(group_id: str, user_id: str) -> bool:
    """Remove ``user_id`` from ``group_id``. ``True`` if either row changed;
    ``False`` if neither held it, or if the group is unknown.

    **User row FIRST, then the group row.** A crash between them leaves the
    user already denied -- fail-closed -- while the group row still lists them.
    The user row is cleaned also when the group does not list them, so a
    repeated removal repairs it.

    The user row is cleaned once more after the group write: an addition that
    ran in between must not leave the user eligible through a group that does
    not list them.
    """
    if get_group(group_id) is None:
        return False

    indexed = _remove_group_from_user_index(user_id, group_id)  # derived
    listed = _edit_group_members(  # authoritative
        group_id, lambda members: [member for member in members if member != user_id]
    )
    if not _group_lists(group_id, user_id):
        indexed = _remove_group_from_user_index(user_id, group_id) or indexed
    return listed or indexed


def replace_group_members(scim_id: str, member_ids) -> dict | None:
    """PUT semantics over a group's membership.

    Every per-user derived-index write happens BEFORE the single group-row
    write, so any crash leaves the derived index no more permissive than the
    authoritative row. Unchanged members are not written at all -- a large
    group replace must not rewrite every row, and their untouched
    ``updated_at`` is the observable proof.

    Returns the updated group, or ``None`` if unknown.
    """
    group = get_group(scim_id)
    if group is None:
        return None

    desired = _known_member_ids(member_ids)
    current = list(group.get("member_ids") or [])
    added = [member_id for member_id in desired if member_id not in current]
    removed = [member_id for member_id in current if member_id not in desired]

    # All per-user (derived) writes first...
    for member_id in added:
        _add_group_to_user_index(member_id, scim_id)
    for member_id in removed:
        _remove_group_from_user_index(member_id, scim_id)

    # ...then the single authoritative group write, last. Routed through the
    # _write_group_member_ids seam like every other authoritative write, so it
    # is the module's ONE writer of member_ids and the crash tests can reach
    # this path too.
    _edit_group_members(scim_id, lambda _members: desired)

    refreshed = get_group(scim_id)
    if refreshed is None:
        return None
    return refreshed
