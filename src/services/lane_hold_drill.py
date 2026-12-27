"""The caller side of the saturation drill: one bounded ``hold`` call to a named lane.

grant_worker and revoke route ``lane_hold_drill`` here, before any code that needs a ``request_id``. The wait is
exactly what a real add or removal would do on a lane that has stopped answering, so the drill measures real
reserved-concurrency slots. A provider that is not a lane is refused and no lane is called. The lane's rollout flag is
not read: the drill must work while a provider is dark.
"""

import logging
import time

from src.core.lanes import is_lane_provider
from src.services.providers import get_provider

logger = logging.getLogger(__name__)

DRILL_ACTION = "lane_hold_drill"
#: The lane's own 2 s margin, as the follow-up branch takes it off the invoke's remaining time.
_MARGIN_MS = 2000


def process_lane_hold_drill(event: dict, *, remaining_ms: int) -> dict:
    provider_id = event.get("provider")
    if not isinstance(provider_id, str) or not is_lane_provider(provider_id):
        return {"ok": False, "error_code": "not_a_lane"}
    # The factory's lane proxy; it reads no rollout flag, so a dark provider can still be held.
    provider = get_provider(provider_id)
    started = time.monotonic()
    held = provider.hold(deadline_ms=int(time.time() * 1000) + remaining_ms - _MARGIN_MS)
    return {"ok": True, "result": {"held": held, "waited_ms": int((time.monotonic() - started) * 1000)}}
