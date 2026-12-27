"""Shared Oracle Cloud constants and pure helpers.

No I/O. Imports nothing from ``src`` (``core.lanes`` imports this module and builds its registry from it), never ``src.services`` or ``src.lanes``,
so every entrypoint (and the lane) can share one definition.
"""

from __future__ import annotations

import os

# Stable credential slots with operator-selected labels for the account picker.
OCI_TENANCIES = {"DEFAULT": "DEFAULT", "TEST": "TEST"}


def tenancy_label(key: str) -> str:
    return os.environ.get(f"OCI_{key}_LABEL", "").strip() or OCI_TENANCIES[key]


#: Role name -> JIT group name in the tenancy's identity domain.
OCI_ROLES = {"Admin": "JIT-Admin", "ReadOnly": "JIT-ReadOnly", "Billing": "JIT-Billing"}

#: Flat ceiling for every OCI role (like AWS). Per-role times live in workflows, which can only shorten it.
OCI_ROLE_DURATION_HOURS = 12

ADD_WINDOW_SECONDS = 120
STAMP_MARGIN_SECONDS = 300
FOLLOWUP_DELAY_SECONDS = 30
SECOND_PASS_DELAY_SECONDS = ADD_WINDOW_SECONDS + 60
CONFIRMED_GRANT_MIN_AGE_SECONDS = 300

#: A row in one of these statuses with ``expires_at > now`` still holds (or is about to hold) access.
OCI_LIVE_STATUSES = ("processing", "grant_pending", "granted", "finalizing", "approved")

_OP_PREFIX = "oci"


def users_cache_key(tenancy: str, email: str) -> str:
    return f"{tenancy}#{email.strip().lower()}"


def marker_key(email: str) -> str:
    return email.strip().casefold()


def operation_id(tenancy: str, group_id: str, user_id: str, expires_epoch: int) -> str:
    return f"{_OP_PREFIX}:{tenancy}:{group_id}:{user_id}:{expires_epoch}"


def parse_operation_id(op: str) -> tuple[str, str, str, int] | None:
    if not isinstance(op, str):
        return None
    parts = op.split(":")
    if len(parts) != 5 or parts[0] != _OP_PREFIX or not all(parts[1:4]):
        return None
    try:
        expires_epoch = int(parts[4])
    except ValueError:
        return None
    return parts[1], parts[2], parts[3], expires_epoch


def expected_tenancies(group_ids: dict) -> tuple[str, ...]:
    """Sorted union of the tenancy keys across every role's group map."""
    found: set[str] = set()
    for by_tenancy in group_ids.values():
        for tenancy in by_tenancy:
            if tenancy not in OCI_TENANCIES:
                raise ValueError(f"Unknown OCI tenancy: {tenancy}")
            found.add(tenancy)
    return tuple(sorted(found))


def clamp_oci_role(account_id: str, role: dict) -> dict | None:
    """Copy of ``role`` with ``duration_hours`` capped at the flat ceiling; None for an unknown tenancy or role."""
    if account_id not in OCI_TENANCIES or role.get("name") not in OCI_ROLES:
        return None
    clamped = dict(role)
    clamped["duration_hours"] = min(role["duration_hours"], OCI_ROLE_DURATION_HOURS)
    return clamped


def build_lane_operation_id(
    *, account_id: str, permission_id: str, principal_id: str, expires_epoch: int, request_id: str | None = None
) -> str:
    """Lane-neutral part names: account = tenancy, permission = group id, principal = user id.

    ``request_id`` is accepted and ignored: Oracle's operation id is not keyed by request.
    """
    return operation_id(account_id, permission_id, principal_id, expires_epoch)


def parse_lane_operation_parts(op: str) -> dict | None:
    parsed = parse_operation_id(op)
    if parsed is None:
        return None
    tenancy, group_id, user_id, expires_epoch = parsed
    return {
        "account_id": tenancy,
        "permission_id": group_id,
        "principal_id": user_id,
        "expires_epoch": expires_epoch,
    }


#: How Oracle's own copy names the cloud in running text ("Oracle work email").
LANE_SHORT_NAME = "Oracle"
