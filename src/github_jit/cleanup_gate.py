"""The gate which holds back new repository grants while removals are behind.

Apart from ``reconcile``, which publishes the status read here, so that the dispatcher does not import the sweep and
its operator notifications.
"""

from __future__ import annotations

from datetime import datetime

from src.github_jit.entitlement_store import EntitlementStore
from src.github_jit.policy import PolicyBlocked

#: How many stalled entitlements pause every new repository grant. Fewer pause
#: only their own, through ``EntitlementStore._refuse_grant_admission``.
CLEANUP_STALL_THRESHOLD = 3

#: How long admission tolerates silence from the sweep before it stops
#: trusting the published backlog. TWO INTERVALS: one missed run (a cold
#: start, a throttle, a deploy) must not stop the feature, while a sweep that
#: has genuinely died must.
CLEANUP_STATUS_MAX_AGE_SECONDS = 600


def assert_cleanup_healthy(entitlement_store: EntitlementStore, *, now: datetime) -> None:
    """Refuse new grants while cleanup is widely stalled or unknown.

    THE ARGUMENT FOR THIS GATE, from design section 7: a system that cannot
    reliably TAKE ACCESS BACK has no business handing more out. Every grant
    admitted into a backlog the system is already failing to clear deepens the
    exposure the backlog represents.

    THREE REFUSALS, deliberately distinct, because they need different
    operator responses:

    * ``cleanup_overdue`` -- the sweep is running and reports at least
      ``CLEANUP_STALL_THRESHOLD`` stalled removals (see ``_is_stalled``).
    * ``cleanup_status_stale`` -- the sweep has stopped publishing. A stale
      row reports a clean backlog forever, so trusting ``stalled_count``
      alone would make a DEAD sweep look permanently healthy.
    * ``cleanup_status_unknown`` -- no sweep has ever published. Absent is not
      healthy; uncertainty denies (design section 7).
    """
    status = entitlement_store.read_cleanup_status()
    if status is None:
        raise PolicyBlocked(
            "cleanup_status_unknown",
            "no reconciliation sweep has reported yet, so the cleanup backlog is unknown",
        )
    age = (now - status.last_sweep_at).total_seconds()
    if age > CLEANUP_STATUS_MAX_AGE_SECONDS:
        raise PolicyBlocked(
            "cleanup_status_stale",
            f"the reconciliation sweep last reported {int(age)}s ago; cleanup may have stopped",
        )
    if status.stalled_count >= CLEANUP_STALL_THRESHOLD:
        raise PolicyBlocked(
            "cleanup_overdue",
            f"{status.stalled_count} removals are stalled; new grants are suspended until they clear",
        )
