"""Google Cloud lane Lambda: a pure executor of Google IAM calls.

Only grant_worker and revoke invoke it. It holds no DynamoDB, Slack or decision logic. Never raises; logs
only the exception class and the action. Dispatches the four Google actions and ``hold`` (the drill's wait, no Google call); ``list_users`` is not a Google
action and stays unknown.
"""

import logging
import time

from src.core import lane_contract as lc
from src.core.manifest import EntrypointManifest
from src.core.readiness import READINESS_ACTION, readiness
from src.lanes.gcp import actions

logging.basicConfig(level=logging.INFO)
logging.getLogger().setLevel(logging.INFO)

logger = logging.getLogger(__name__)

MANIFEST = EntrypointManifest(
    required_env=(
        "KILL_SWITCHES_TABLE",
        "GCP_ORGANIZATION_ID",
        "GCP_WIF_AUDIENCE",
        "GCP_SERVICE_ACCOUNT_EMAIL",
        "GCP_ALLOWED_MEMBER_DOMAINS",
        "GCP_EXPIRY_CEILING_HOURS",
    ),
    required_protected_docs=(),
    flags_read=("provider.gcp", "lanes.gcp_prune_expired_bindings"),
)

_HANDLERS: dict = {
    "list_accounts": actions.list_accounts,
    "list_members": actions.list_members,
    "add_member": actions.add_member,
    "remove_member": actions.remove_member,
    "hold": actions.hold,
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
        return {"ok": True, "result": _HANDLERS[action](event, deadline=deadline_mono)}
    except actions.LaneRefusal as refusal:
        project = event.get("project_id")
        shown = project if isinstance(project, str) and actions.PROJECT_ID_RE.fullmatch(project) else "-"
        logger.warning("lane.refused action=%s project=%s error_code=%s", action, shown, refusal.error_code)
        failed = _fail(refusal.error_code)
        if refusal.pruned:
            failed["pruned"] = refusal.pruned
        return failed
    except Exception as exc:  # noqa: BLE001 -- the handler never raises
        logger.error("lane.failed action=%s exception_class=%s", action, type(exc).__name__)
        return _fail(lc.ERR_CLOUD_UNAVAILABLE)
