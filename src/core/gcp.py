"""Shared Google Cloud constants and pure helpers.

No I/O. Imports nothing from ``src`` (``core.lanes`` imports this module and builds its registry from it), so
every entrypoint (and the lane) can share one definition.
"""

from __future__ import annotations

import logging
import math
import re
from datetime import datetime, timezone
from decimal import Decimal

logger = logging.getLogger(__name__)

#: Every grant is one binding titled ``cab-jit <request id>`` carrying an expiry condition.
BINDING_TITLE_PREFIX = "cab-jit "

REQUEST_ID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
_REQUEST_ID_RE = re.compile(REQUEST_ID_PATTERN)

#: Roles the lane refuses to grant: the legacy primitive roles.
LEGACY_BASIC_ROLES = frozenset({"roles/owner", "roles/editor", "roles/viewer"})

#: Probe P7: an abandoned write is still applied (visible within 1 s; writes take 1.2-1.9 s); 120 s covers it.
ADD_WINDOW_SECONDS = 120
STAMP_MARGIN_SECONDS = 300
FOLLOWUP_DELAY_SECONDS = 30
SECOND_PASS_DELAY_SECONDS = ADD_WINDOW_SECONDS + 60
CONFIRMED_GRANT_MIN_AGE_SECONDS = 600

#: How Google's own copy names the cloud in running text ("Google work email").
LANE_SHORT_NAME = "Google"

_OP_PREFIX = "gcp"


def member_for(email: str) -> str:
    return "user:" + email.strip().lower()


def binding_title(request_id: str) -> str:
    return BINDING_TITLE_PREFIX + request_id


def is_request_id(value: object) -> bool:
    return isinstance(value, str) and _REQUEST_ID_RE.fullmatch(value) is not None


def expiry_expression(expires_epoch: int) -> str:
    stamp = datetime.fromtimestamp(expires_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return f'request.time < timestamp("{stamp}")'


def build_lane_operation_id(*, account_id: str, permission_id: str, request_id: str, **_ignored) -> str:
    """Lane-neutral part names: account = project id, permission = role, keyed by request id."""
    return f"{_OP_PREFIX}:{account_id}:{permission_id}:{request_id}"


def parse_lane_operation_parts(op: str) -> dict | None:
    if not isinstance(op, str):
        return None
    parts = op.split(":")
    if len(parts) != 4 or parts[0] != _OP_PREFIX or not all(parts[1:3]) or not is_request_id(parts[3]):
        return None
    return {"account_id": parts[1], "permission_id": parts[2], "request_id": parts[3]}


def clamp_gcp_role(role: dict, role_ids: dict, role_limits: dict) -> dict | None:
    """Copy of ``role`` with ``duration_hours`` capped at its limit; None for a role the lane may not grant.

    None when the role has no limits entry, no id, a legacy basic role id, or a limits entry that is malformed
    (not a map, or a ``max_hours`` that is not a positive number): such a role is not offered, with an error log.
    """
    name = role.get("name")
    limits = role_limits.get(name)
    role_id = role_ids.get(name)
    if not isinstance(limits, dict) or not role_id or role_id in LEGACY_BASIC_ROLES:
        return None
    max_hours = _plain_number(limits.get("max_hours"))
    if max_hours is None or not math.isfinite(max_hours) or max_hours <= 0:
        logger.error("gcp_role_limits entry for role %r has no positive numeric max_hours; not offering it", name)
        return None
    clamped = dict(role)
    clamped["duration_hours"] = min(role["duration_hours"], max_hours)
    return clamped


def _plain_number(value: object) -> int | float | None:
    """``value`` as an int or float, or None if it is not a number. boto3 reads every DynamoDB number as ``Decimal``,
    so config values arrive that way in Lambda while tests usually pass ints."""
    if isinstance(value, bool):
        return None
    if isinstance(value, Decimal):
        if not value.is_finite():
            return float(value)
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, (int, float)):
        return value
    return None


def is_elevated(role_name: str, role_limits: dict) -> bool:
    """Whether the role needs the elevated path; a role with no limits entry counts as elevated."""
    limits = role_limits.get(role_name)
    if not isinstance(limits, dict):
        return True
    return limits.get("elevated") is not False
