"""The duplicate-request guard's per-row blocking rule.

Split out of ``core.requests`` so ``core.request_replacement`` can share it
without importing ``core.requests`` (which imports ``request_replacement``).
``core.requests`` re-exports both names.

``processing_lease_is_live`` is called through ``core_approvals`` BY ATTRIBUTE:
tests patch ``src.core.approvals.processing_lease_is_live`` and must keep
reaching this predicate. Do not import ``processing_lease`` directly.
"""

from src.core import approvals as core_approvals
from src.models.request import AccessRequest

#: Statuses in which an earlier request refuses a new one for the same
#: (requester, account), queried in this order with one bounded by_status walk
#: each. pending = an unanswered ask; processing = an approve attempt holds the
#: lease (only while it is live -- core_approvals.processing_lease_is_live);
#: grant_pending = an async provider accepted the create and reconciliation owns
#: it. NOT here, deliberately: approved (terminal success -- the expiry-window
#: re-request flow depends on it), granted/finalizing (the provider already
#: succeeded; decision D2 in docs/superpowers/plans/2026-09-30-duplicate-inflight-requests.md),
#: failed (an admin retries or denies it).
DUPLICATE_BLOCKING_STATUSES = ("pending", "processing", "grant_pending")


def row_blocks_new_request(candidate: AccessRequest) -> bool:
    """The guard's per-row blocking rule, status only (identity is the walk's job).

    Shared with core.request_replacement, which classifies the row that beat a
    lost replacement write: the two MUST agree, or a lost race could let a new
    request through past a row this guard would have refused on.
    """
    status = getattr(candidate, "status", None)
    if status not in DUPLICATE_BLOCKING_STATUSES:
        return False
    if status == "processing" and not core_approvals.processing_lease_is_live(candidate):
        return False
    # An alerted or manual-review grant_pending row is owned by an operator:
    # reconciliation no longer re-drives it and deny only accepts
    # pending/failed, so blocking on it would lock the requester out of the
    # account with nothing that ever clears it.
    if status == "grant_pending" and (candidate.reconciliation_alerted_at or candidate.reconciliation_manual_review_at):
        return False
    return True
