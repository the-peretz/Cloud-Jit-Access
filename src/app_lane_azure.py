"""Azure lane Lambda."""

import logging
import time

from src.core import lane_contract as lc
from src.core.azure import TENANT_IDS, is_guid, is_request_id
from src.core.manifest import EntrypointManifest
from src.core.readiness import READINESS_ACTION, readiness
from src.lanes.azure import actions
from src.lanes.azure.settings import tenant_map_problems

logging.basicConfig(level=logging.INFO)
logging.getLogger().setLevel(logging.INFO)

logger = logging.getLogger(__name__)

MANIFEST = EntrypointManifest(
    required_env=(
        "KILL_SWITCHES_TABLE",
        "AZURE_TENANTS",
        "AZURE_TENANT_IDS",
        "AZURE_SOURCE_DOMAINS",
        "POLICY_AUTHORITY_TABLE",
    ),
    required_protected_docs=(),
    flags_read=("provider.azure_primary", "provider.azure_dev", "provider.azure_research"),
)

_HANDLERS = {
    lc.ACTION_LIST_ACCOUNTS: actions.list_accounts,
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
    try:
        if not isinstance(event, dict):
            return _fail(lc.ERR_BAD_PAYLOAD)
        action = event.get("action")
        if action == READINESS_ACTION:
            answer = readiness(MANIFEST)
            if problems := tenant_map_problems():
                answer.update(ok=False, tenant_map_problems=problems)
            return answer
        if event.get("v") != lc.LANE_PAYLOAD_VERSION:
            return _fail(lc.ERR_UNKNOWN_VERSION)
        if not isinstance(action, str) or action not in _HANDLERS:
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
    except actions.LaneRefusal as exc:
        return _fail(exc.error_code)
    except Exception as exc:  # noqa: BLE001 -- the handler never raises
        provider = event.get("provider_id")
        subscription = event.get("subscription_id")
        request = event.get("request_id")
        logger.error(
            "lane.failed action=%s provider_id=%s subscription_id=%s request_id=%s exception_class=%s",
            action if isinstance(action, str) and action in _HANDLERS else "-",
            provider if isinstance(provider, str) and provider in TENANT_IDS else "-",
            subscription if is_guid(subscription) else "-",
            request if is_request_id(request) else "-",
            type(exc).__name__,
        )
        return _fail(lc.ERR_CLOUD_UNAVAILABLE)
