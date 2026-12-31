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

from dataclasses import dataclass
from datetime import datetime, timezone

from src.services import dynamo


# --- users ------------------------------------------------------------------


def put_user_record(item: dict) -> None:
    """Persist a freshly created user row. Raises if scim_id already exists."""
    dynamo.put_scim_user_item(item)


def get_user_record(scim_id: str) -> dict | None:
    """One user row by primary key, or None."""
    return dynamo.get_scim_user_item(scim_id)


def get_user_records(scim_ids) -> dict[str, dict]:
    """User rows by primary key, keyed by ``scim_id``; unknown ids are absent."""
    return dynamo.batch_get_scim_user_items(scim_ids)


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


def _instant(value) -> datetime | None:
    """``value`` as an aware UTC time, or ``None`` when it is missing or unreadable."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)


#: The ``until`` of the period of a person's current address.
_STILL_HELD = datetime.max.replace(tzinfo=timezone.utc)


@dataclass(frozen=True)
class AddressHistory:
    """What the directory knows about one address of a person which another row also has or had.

    A period is ``(since, until)``. ``since`` is ``None`` when it was not recorded. In ``others``, ``until`` is
    ``None`` for an address which is still held. ``current`` marks the address the person holds now, whose own
    period comes last and does not end.
    """

    address: str
    periods: tuple  # this person's: (since, until)
    others: tuple  # other rows': (scim_id, since, until)
    current: bool = False

    @property
    def held_since(self) -> str | None:
        """When the person took up the current address, if known."""
        since = self.periods[-1][0]
        return None if since is None else since.isoformat()

    @property
    def shared(self) -> bool:
        """Whether another directory row holds or held the address."""
        return bool(self.others)

    @property
    def held_now(self) -> bool:
        return any(until is None for _, _, until in self.others)

    @property
    def other_ids(self) -> list[str]:
        return sorted({scim_id for scim_id, _, _ in self.others})

    @property
    def ended_at(self) -> str:
        """When this person last stopped holding the address."""
        return max(until for _, until in self.periods).isoformat()

    def covers(self, created_at) -> bool | None:
        """Whether something created at ``created_at`` under this address is this person's.

        ``False``: it is somebody else's. ``None``: its time does not tell, so it is
        left alone and reported.
        """
        moment = _instant(created_at)
        if moment is None:
            return None if self.others else True
        if any(since is not None and since <= moment <= until for since, until in self.periods):
            return True
        if any(since is None and moment <= until for since, until in self.periods):
            possibly_another = any(
                (since is None or since <= moment) and (until is None or moment <= until)
                for _, since, until in self.others
            )
            return None if possibly_another else True
        return False if self.others else None


def _entries(row_or_entries) -> list[tuple[str, datetime | None, datetime]]:
    """The readable ``(address, since, until)`` entries of a previous-address list."""
    found = []
    for entry in row_or_entries or ():
        if not isinstance(entry, dict):
            continue
        address, until = _address(entry.get("address")), _instant(entry.get("until"))
        if address and until is not None:
            found.append((address, _instant(entry.get("since")), until))
    return found


def _other_holders(scim_id: str, addresses) -> dict[str, list]:
    """``(scim_id, since, until)`` of every other row which holds or held each of ``addresses``."""
    others: dict[str, list] = {address: [] for address in addresses}
    for row in list_user_records():
        other_id = row.get("scim_id")
        if other_id == scim_id:
            continue
        # No row held anything before it existed, which bounds an unrecorded start.
        created = _instant(row.get("created_at"))
        held = _address(row.get("email"))
        if held in others:
            others[held].append((other_id, _instant(row.get("email_since")) or created, None))
        for address, since, until in _entries(row.get("previous_emails")):
            if address in others:
                others[address].append((other_id, since or created, until))
    return others


def earlier_ownership(scim_id: str, current: str | None, previous) -> list[AddressHistory]:
    """One :class:`AddressHistory` per address in ``previous`` other than ``current``."""
    mine: dict[str, list] = {}
    for address, since, until in _entries(previous):
        if address != _address(current):
            mine.setdefault(address, []).append((since, until))
    if not mine:
        return []
    others = _other_holders(scim_id, mine)
    return [AddressHistory(address, tuple(periods), tuple(others[address])) for address, periods in mine.items()]


def held_since(row: dict) -> str | None:
    """When ``row`` took up its current address: a row never renamed has had it since it was created."""
    return row.get("email_since") or row.get("created_at")


def current_ownership(scim_id: str, current: str | None, previous, since) -> AddressHistory | None:
    """The history of the current address if another row had it before, else ``None``: all under it is theirs.

    ``since`` is called, only when needed, for when this person took the address up (see :func:`held_since`).
    """
    address = _address(current)
    if not address:
        return None
    # A current holder is this person: only an earlier holder narrows what is theirs.
    others = tuple(entry for entry in _other_holders(scim_id, [address])[address] if entry[2] is not None)
    if not others:
        return None
    mine = [(start, until) for found, start, until in _entries(previous) if found == address]
    return AddressHistory(address, (*mine, (_instant(since()), _STILL_HELD)), others, current=True)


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
