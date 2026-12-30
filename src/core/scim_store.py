"""Persistence delegation for the SCIM user/group store, sitting between
``src/api/scim/store.py`` and the raw DynamoDB operations in
``src/services/dynamo.py``.

This module exists to satisfy the Global Constraint enforced by
``tests/api/test_api_layering.py``: ``src/api/`` must never write or scan
DynamoDB directly. Every function below DELEGATES to a named
``src.services.dynamo`` function rather than calling a boto3 write/scan API in
its own body -- the same shape ``src/core/api_keys.py`` (Phase 5) and
``src/core/scim_tokens.py`` (Phase 6 Task 2) already use. Keeping the
delegation this thin (no inline ``.put_item(``/``.update_item(``/
``.delete_item(``/``.scan(`` text here) is what keeps these functions off the
layering guard's forbidden-writer list, so ``src/api/scim/store.py`` may
import them.

**What deliberately does NOT live here.** All *ordering* logic -- the
fail-closed sequencing of the authoritative group row against the derived
user-row index -- stays in ``src/api/scim/store.py``, because that ordering is
the phase's load-bearing correctness property and its two seams
(``set_user_group_ids`` and ``_write_group_member_ids``) are what the crash
tests patch. This module is pure I/O plumbing: it knows nothing about which
write comes first.
"""

from __future__ import annotations

from src.services import dynamo


# --- users ------------------------------------------------------------------


def put_user_record(item: dict) -> None:
    """Persist a freshly created user row. Raises if scim_id already exists."""
    dynamo.put_scim_user_item(item)


def get_user_record(scim_id: str) -> dict | None:
    """One user row by primary key, or None."""
    return dynamo.get_scim_user_item(scim_id)


def get_user_record_by_email(email: str) -> dict | None:
    """One user row via the ``email-index`` GSI (a Query, never a Scan)."""
    return dynamo.query_scim_user_item_by_email(email)


def put_user_tombstone(email: str, deleted_at: str) -> None:
    """Mark a SCIM-deleted user (read only by the API-key mint check)."""
    dynamo.put_scim_user_tombstone(email, deleted_at)


def get_user_tombstone(email: str) -> dict | None:
    return dynamo.get_scim_user_tombstone(email)


def list_user_records() -> list[dict]:
    """Every user row. The SCIM list route pages over this in memory."""
    return dynamo.scan_scim_user_items()


def update_user_attributes(scim_id: str, attributes: dict, *, expected_email: str | None = None) -> bool:
    """SET top-level attributes on an existing user row. False if unknown, or if
    ``expected_email`` is given and the row no longer holds it."""
    return dynamo.update_scim_user_attributes(scim_id, attributes, expected_email=expected_email)


def _address(email) -> str:
    return email.strip().lower() if isinstance(email, str) else ""


def held_by_another_row(email: str, scim_id: str) -> bool:
    """Whether a different directory row's CURRENT address is ``email``."""
    found = get_user_record_by_email(_address(email))
    if found is None or found.get("scim_id") == scim_id:
        return False
    # The index can lag behind a rename, so confirm on the row itself.
    row = get_user_record(found["scim_id"])
    return row is not None and _address(row.get("email")) == _address(email)


def earlier_addresses(scim_id: str, current: str | None, candidates) -> list[str]:
    """The addresses among ``candidates`` that still belong to this person besides ``current``.

    An earlier address which has since been given to another directory row is
    that person's now, and is left out.
    """
    found: list[str] = []
    for candidate in candidates or ():
        address = _address(candidate)
        if not address or address == _address(current) or address in found:
            continue
        if not held_by_another_row(address, scim_id):
            found.append(address)
    return found


def write_user_group_ids(scim_id: str, group_ids: list, updated_at: str, *, expected: list | None) -> bool:
    """Replace the derived ``group_ids`` index if it still equals ``expected``."""
    return dynamo.update_scim_user_group_ids(scim_id, group_ids, updated_at, expected=expected)


def delete_user_record(scim_id: str) -> bool:
    """Delete a user row. False if it was already absent (idempotent)."""
    return dynamo.delete_scim_user_item(scim_id)


# --- groups -----------------------------------------------------------------


def put_group_record(item: dict) -> None:
    """Persist a freshly created group row. Raises if scim_id already exists."""
    dynamo.put_scim_group_item(item)


def get_group_record(scim_id: str) -> dict | None:
    """One group row by primary key, or None."""
    return dynamo.get_scim_group_item(scim_id)


def list_group_records() -> list[dict]:
    """Every group row."""
    return dynamo.scan_scim_group_items()


def existing_group_ids(candidates) -> set[str]:
    """The subset of ``candidates`` that name an existing group (keyed read, not a Scan)."""
    return dynamo.batch_get_scim_group_ids(candidates)


def write_group_member_ids(scim_id: str, member_ids: list, updated_at: str, *, expected: list | None) -> bool:
    """Replace the authoritative ``member_ids`` list if it still equals ``expected``."""
    return dynamo.update_scim_group_member_ids(scim_id, member_ids, updated_at, expected=expected)


def update_group_attributes(scim_id: str, attributes: dict) -> bool:
    """SET top-level attributes on an existing group row. False if unknown.

    Never passed ``member_ids``: the authoritative membership list has its own
    writer above, so the ordering logic in ``src/api/scim/store.py`` keeps one
    seam per row rather than two ways to write the same attribute.
    """
    return dynamo.update_scim_group_attributes(scim_id, attributes)


def delete_group_record(scim_id: str) -> bool:
    """Delete a group row. False if it was already absent (idempotent)."""
    return dynamo.delete_scim_group_item(scim_id)
