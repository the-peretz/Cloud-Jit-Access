"""Wait out a Slack 429 on a background walk, within a budget.

No first-party imports, on purpose: this module sleeps, so it must be importable
only by background code (the users.list walk in the 6-hourly sync). A handler
under the 3 s Slack ack budget must report ``ratelimited`` and return instead;
tests/core/test_slack_ratelimit.py pins that no ack-path module imports this.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import TypeVar

from slack_sdk.errors import SlackApiError

logger = logging.getLogger(__name__)

T = TypeVar("T")

DEFAULT_RETRY_AFTER_SECONDS = 1.0


@dataclass
class RateLimitBudget:
    """Seconds this walk may still spend sleeping, shared across its calls."""

    remaining_seconds: float
    max_attempts_per_call: int = 3


def _is_ratelimited(error: SlackApiError) -> bool:
    try:
        return error.response.get("error") == "ratelimited"
    except Exception:
        return False


def _retry_after(error: SlackApiError) -> float:
    """Gateway body ``retry_after`` first, then the direct client's header, else 1."""
    response = error.response
    candidates = []
    try:
        candidates.append(response.get("retry_after"))
    except Exception:
        pass
    headers = getattr(response, "headers", None) or {}
    candidates.extend(value for key, value in headers.items() if str(key).lower() == "retry-after")
    for value in candidates:
        try:
            wait = float(value)
        except (TypeError, ValueError):
            continue
        if wait > 0:
            return wait
    return DEFAULT_RETRY_AFTER_SECONDS


def call_with_ratelimit_retry(
    call: Callable[[], T], *, budget: RateLimitBudget, sleep: Callable[[float], None] | None = None
) -> T:
    """Run ``call``; on a ratelimited ``SlackApiError`` sleep Retry-After and retry.

    Re-raises once ``max_attempts_per_call`` is reached or the wait would exceed
    ``budget.remaining_seconds``. Every other exception propagates at once.
    """
    do_sleep = sleep if sleep is not None else time.sleep
    attempt = 0
    while True:
        attempt += 1
        try:
            return call()
        except SlackApiError as error:
            if not _is_ratelimited(error) or attempt >= budget.max_attempts_per_call:
                raise
            wait = _retry_after(error)
            if wait > budget.remaining_seconds:
                raise
            logger.warning("slack_ratelimit.wait seconds=%s attempt=%d", wait, attempt)
            budget.remaining_seconds -= wait
            do_sleep(wait)
