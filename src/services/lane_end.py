"""One bookkeeping wrapper around every lane removal.

A lane that registers an end handler gets three things around each removal it sends: the first removal for a request
is marked on the row (so the handler knows whether this is the first attempt), the removal's outcome is recorded on
the row, and the handler receives the full result. A lane with no handler (Oracle today) gets a plain call.

The wrapper never changes whether a removal succeeded: a failing mark or handler is logged, and an exception from the
removal itself propagates untouched.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime, timezone

from src.services.lane_request_store import mark_lane_remove_sent, record_lane_end_outcome
from src.services.ops_notify import notify_operators

logger = logging.getLogger(__name__)

#: provider id -> handler(request_id, result, *, first_attempt, client)
_END_HANDLERS: dict[str, Callable] = {}

#: Result keys that may be large; the handler sees them, nothing past the wrapper does.
_WRAPPER_ONLY_KEYS = ("lane_entries", "lane_held")


def register_end_handler(provider_id: str, handler: Callable) -> None:
    _END_HANDLERS[provider_id] = handler


def revoke_with_bookkeeping(provider_id: str, request_id: str | None, call: Callable[[], dict], *, client) -> dict:
    handler = _END_HANDLERS.get(provider_id)
    if handler is None or not request_id:
        return call()
    first_attempt = False
    try:
        first_attempt = mark_lane_remove_sent(request_id, sent_at=datetime.now(timezone.utc).isoformat())
    except Exception as error:
        logger.error("lane_end.mark_failed exception_class=%s", type(error).__name__)
    result = call()
    if not isinstance(result, dict) or result.get("success") is not True:
        return result
    outcome = result.get("lane_outcome")
    if isinstance(outcome, str) and outcome:
        try:
            record_lane_end_outcome(request_id, outcome=outcome)
        except Exception as error:
            logger.error("lane_end.record_failed exception_class=%s", type(error).__name__)
    try:
        handler(request_id, result, first_attempt=first_attempt, client=client)
    except Exception as error:
        logger.error(
            "lane_end.handler_failed provider=%s request_id=%s exception_class=%s",
            provider_id,
            request_id,
            type(error).__name__,
        )
        if client is not None:
            try:
                notify_operators(
                    client,
                    reason="end_handler_failed",
                    detail=f"End handler failed for provider {provider_id}, request {request_id} "
                    f"({type(error).__name__}). Check that request's access-change alert was delivered.",
                )
            except Exception as alert_error:
                logger.error("lane_end.alert_failed exception_class=%s", type(alert_error).__name__)
    return {key: value for key, value in result.items() if key not in _WRAPPER_ONLY_KEYS}
