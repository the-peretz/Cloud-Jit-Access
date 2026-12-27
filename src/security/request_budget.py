"""The caller's remaining time, carried to synchronous child invokes (F5).

An entrypoint installs one budget for the whole invocation; the grant seam
reads it through ``current_budget()`` and fits its worker invokes inside what
is left. The budget is a monotonic DEADLINE, not a fixed number of seconds, so
several sequential invokes in one request share it instead of each claiming
a fresh allowance.

Stdlib only, no environment reads, no import-time side effects: this module
sits in the closure of every worker and API entrypoint that reaches the grant
seam, and the env-closure pins walk it from each of them.
"""

import contextlib
import logging
import math
import time
from contextvars import ContextVar

logger = logging.getLogger(__name__)

#: The API's Lambda remaining time, capped. The trusted boundary forwards
#: browser-facing requests with a 26 s read ceiling; 25 s leaves it a margin.
API_CALLER_CAP_SECONDS = 25.0


class CallerBudget:
    """An absolute deadline on an injectable monotonic clock."""

    __slots__ = ("_clock", "_deadline_at")

    def __init__(self, seconds: float, *, clock=time.monotonic):
        self._clock = clock
        self._deadline_at = clock() + seconds

    def remaining(self) -> float:
        left = self._deadline_at - self._clock()
        return left if left > 0.0 else 0.0


_CURRENT: ContextVar[CallerBudget | None] = ContextVar("caller_budget", default=None)


def current_budget() -> CallerBudget | None:
    """The budget installed for this context, or None for a non-Lambda or
    untagged caller. None means the seam keeps its original fixed timeouts."""
    return _CURRENT.get()


@contextlib.contextmanager
def caller_budget(seconds: float | None, *, clock=time.monotonic):
    """Install a budget for the enclosed work and restore the outer one on
    every exit. ``None`` installs an explicit "no budget" for the block."""
    token = _CURRENT.set(None if seconds is None else CallerBudget(seconds, clock=clock))
    try:
        yield _CURRENT.get()
    finally:
        _CURRENT.reset(token)


def _lambda_remaining_seconds(context) -> float | None:
    getter = getattr(context, "get_remaining_time_in_millis", None)
    if not callable(getter):
        return None
    try:
        millis = getter()
    except Exception:  # noqa: BLE001 -- an untrusted getter must never crash the entrypoint
        logger.warning("caller budget: remaining-time getter raised; running without a budget")
        return None
    if isinstance(millis, bool) or not isinstance(millis, (int, float)) or not math.isfinite(millis):
        logger.warning("caller budget: remaining-time getter returned a non-numeric value; running without a budget")
        return None
    return millis / 1000.0


def caller_budget_from_context(context, *, cap_seconds: float | None = None, clock=time.monotonic):
    """Context manager installing the Lambda invocation's remaining time as the
    caller budget, optionally capped. An absent or untrusted value installs
    no budget rather than a guessed one."""
    seconds = _lambda_remaining_seconds(context)
    if seconds is not None and cap_seconds is not None:
        seconds = min(seconds, cap_seconds)
    return caller_budget(seconds, clock=clock)
