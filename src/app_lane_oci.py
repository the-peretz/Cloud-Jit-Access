"""Oracle Cloud lane Lambda: a pure executor of OCI identity-domain calls.

Only grant_worker and revoke invoke it. It holds no DynamoDB, Slack or decision logic. Never raises; logs
only the exception class, the action and the tenancy.
"""

import logging
import time

from src.core import lane_contract as lc
from src.core.manifest import EntrypointManifest
from src.core.readiness import READINESS_ACTION, readiness
from src.lanes.oci import actions

logging.basicConfig(level=logging.INFO)
logging.getLogger().setLevel(logging.INFO)

logger = logging.getLogger(__name__)

MANIFEST = EntrypointManifest(
    required_env=("KILL_SWITCHES_TABLE", "SSM_OCI_TENANCY_DEFAULT", "SSM_OCI_TENANCY_TEST"),
    required_protected_docs=(),
    flags_read=("provider.oci",),
)

_HANDLERS = {
    lc.ACTION_LIST_ACCOUNTS: actions.list_accounts,
    lc.ACTION_LIST_USERS: actions.list_users,
    lc.ACTION_LIST_MEMBERS: actions.list_members,
    lc.ACTION_ADD_MEMBER: actions.add_member,
    lc.ACTION_REMOVE_MEMBER: actions.remove_member,
    lc.ACTION_HOLD: actions.hold,
}


def _fail(code: str) -> dict:
    return {"ok": False, "error_code": code}


def _remaining_ms(context) -> int | None:
    try:
        return int(context.get_remaining_time_in_millis())
    except Exception:  # noqa: BLE001 -- no/odd context: fall back to payload and cap
        return None


def lambda_handler(event, context) -> dict:
    action = None
    tenancy = None
    try:
        if not isinstance(event, dict):
            return _fail(lc.ERR_BAD_PAYLOAD)
        action = event.get("action")
        if action == READINESS_ACTION:
            return readiness(MANIFEST)
        if event.get("v") != lc.LANE_PAYLOAD_VERSION:
            return _fail(lc.ERR_UNKNOWN_VERSION)
        if action not in _HANDLERS:
            return _fail(lc.ERR_UNKNOWN_ACTION)
        tenancy = event.get("tenancy") if isinstance(event.get("tenancy"), str) else None
        outer = event.get("deadline_ms")
        if not isinstance(outer, int) or isinstance(outer, bool):
            return _fail(lc.ERR_BAD_PAYLOAD)

        now_ms = int(time.time() * 1000)
        # The proxy already took its 2 s margin off the payload deadline; only clamp to the cap here.
        deadline_ms = min(outer, now_ms + lc.cap_for(action) * 1000)
        remaining = _remaining_ms(context)
        if remaining is not None:
            deadline_ms = min(deadline_ms, now_ms + remaining - lc.DEADLINE_MARGIN_SECONDS * 1000)
        if action in lc.WRITE_ACTIONS and now_ms >= deadline_ms:
            return _fail(lc.ERR_DEADLINE_PASSED)

        deadline_mono = time.monotonic() + (deadline_ms - now_ms) / 1000
        result = _HANDLERS[action](event, deadline=deadline_mono)
        return {"ok": True, "result": result}
    except actions.LaneRefusal as refusal:
        logger.warning("lane.refused action=%s tenancy=%s error_code=%s", action, tenancy, refusal.error_code)
        return _fail(refusal.error_code)
    except Exception as exc:  # noqa: BLE001 -- the handler never raises
        logger.error("lane.failed action=%s tenancy=%s exception_class=%s", action, tenancy, type(exc).__name__)
        return _fail(lc.ERR_ORACLE_UNAVAILABLE)
