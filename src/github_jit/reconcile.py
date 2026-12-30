"""TASK 19. The reconciliation sweep: concurrent and ambiguous provider
writes.

WHAT THIS MODULE IS FOR, and the limit it accepts
=================================================

GitHub offers NO COMPARE-AND-SET across the operations this feature performs
(spec section 6, stated as a known limit). A DynamoDB generation fences our
own writers against each other; it fences NOTHING against GitHub. So a worker
that times out mid-PUT has issued a mutation whose fate cannot be established
locally, and -- this is the part no amount of engineering removes -- NO FINITE
QUARANTINE CAN PROVE THAT MUTATION WILL NEVER LATER APPLY.

The invariant this module therefore provides is DURABLE CONTINUED CONVERGENCE
AND ALERTING: the system keeps re-reading authoritative state and re-driving
cleanup until observed access matches desired access, and it pages an operator
for as long as the situation is unresolved. It is NOT instantaneous
exactly-once GitHub writes, and nothing here should be read as claiming that.

WHAT THE SWEEP DOES NOT DO
==========================

IT NEVER TALKS TO GITHUB. It holds no broker-invoke permission (exactly one
worker role may invoke each broker lane -- see
``test_exactly_one_worker_role_may_invoke_each_broker_lane``), no installation
token, and no signing key. It decides from DURABLE STATE ALONE and hands the
actual convergence to the revoke lane, which already owns the scoped token,
the reserved concurrency, the pre-write drift check, the independent
verification and the settle transaction.

"After bounded quarantine, re-read provider and converge to current desired
state" is therefore satisfied in TWO PROCESSES rather than one: this sweep
decides WHEN an uncertain operation is eligible, and ``execute_revoke``
performs the provider re-read and the convergence. Doing the re-read here
would need a fourth broker invoker and a second implementation of the drift
and verification logic.

THE LEASE IS THE QUARANTINE CLOCK
=================================

There is no separate quarantine timer, and that is deliberate.
``advance_generation`` REMOVEs the due-index attributes whenever no lease is
passed, so a quarantine recorded as a plain attribute would drop the operation
out of ``find_due(LEASE)`` and no sweep would ever see it again. Carrying the
window AS the lease keeps the row sweepable and reuses Task 18's existing
predicates verbatim:

* ``lease_live`` -- a predecessor may still be executing, or the quarantine
  is still open. OBSERVE ONLY. The write is itself the hazard here: a
  "helpful" write releases the lease and bumps the generation, which lets the
  next delivery match the abandoned signature and run alongside a live worker.
* ``lease_dead`` -- the holder is gone, or the quarantine has closed.

Note ``lease_live`` is defined independently of ``lease_dead`` rather than as
its negation: an ABSENT lease is neither.
"""

from __future__ import annotations

import dataclasses
import json
import logging
from datetime import datetime, timedelta

from botocore.exceptions import ClientError

from src.github_jit.config import GitHubJitConfig
from src.github_jit.entitlement_store import (
    DueKind,
    EntitlementStore,
    EntitlementStoreError,
    StaleGeneration,
    StoredOperation,
    is_stuck_in_flight,
)
from src.github_jit.models import TERMINAL_STATES, OperationLifecycleState, ProviderOutcome
from src.github_jit.policy import PolicyBlocked
from src.github_jit.target_kinds import REPOSITORY, TEAM, target_kind_of

logger = logging.getLogger(__name__)

#: Reason codes, fixed so metric filters and alarms can key on them. Renaming
#: one must break a test rather than silently mute an alarm.
UNCERTAIN_CALL_QUARANTINED = "uncertain_call_quarantined"
ABANDONED_BEFORE_CALL = "abandoned_before_call"
CLEANUP_REDRIVEN = "cleanup_redriven"
OVERDUE_EXPIRY = "overdue_expiry"
EXPIRY_SWEEP_GRACE = timedelta(minutes=2)
#: A hand-off that did not land. Distinct from the quarantine alert on
#: purpose: an operator reading ``uncertain_call_quarantined`` would believe
#: the operation had been moved when it had not.
HAND_OFF_FAILED = "hand_off_failed"
#: An administrator resolution whose expected generation no longer matches --
#: the row moved on after the approver looked at it.
RESOLUTION_STALE = "resolution_stale"
#: An in-flight operation with NO due row, no live lease and no transition for
#: ``STUCK_IN_FLIGHT_AGE``. The due index cannot find it, so only the detector
#: Scan can; it pages once per operation and writes nothing.
STUCK_IN_FLIGHT = "stuck_in_flight"

#: TASK 22b (spec 7.2, PF13). The normal worker-refusal path: the worker
#: leaves the operation ``GRANT_PENDING``+``NOT_ATTEMPTED`` with one of these
#: two ``resolution_reason``s (``record_refusal_reason``, Task 8/10) and the
#: authority closes ``handed_to_reconcile`` without ever re-observing the
#: operation as ``FAILED`` -- this sweep's own NOT_ATTEMPTED->FAILED move,
#: below, is therefore the ONLY place that ever transitions the row, and the
#: ONLY place that can ever alert on it. Matches
#: ``src/app_github_authority.py``'s ``_ALERTED_GRANT_FAILED_RESOLUTIONS``
#: (same two reasons) -- that set gates the DIFFERENT case where the
#: authority DOES re-observe a row already ``FAILED``; the two are mutually
#: exclusive by construction (a row this sweep has not yet failed cannot
#: classify as ``definitive_failure`` there) and this constant is not the
#: same object only because the two modules do not import each other.
#:
#: THE SWEEP REACHES THESE ROWS BECAUSE THE CLAIM TAKES THE LEASE.
#: ``find_due`` is the sweep's only way in and only a lease puts a row in the
#: due index. ``authority.consume_authorization`` therefore begins the
#: operation under the worker's lease and invocation deadline; before that it
#: did not, so any refusal ahead of the worker's own lease write (including
#: ``baseline_unresolved``, refused at step 4) left a row nothing could see,
#: and this page could never fire for it.
#:
#: IN PRACTICE ONLY ``baseline_unresolved`` REACHES THIS PATH TODAY.
#: ``entitlement_frozen`` is refused BEFORE the claim (``grant.py``'s
#: ``except GrantAdmissionRefused`` uses plain ``_refused``), so no operation
#: row exists to record it on. It stays in the set because it mirrors the
#: authority's ``_ALERTED_GRANT_FAILED_RESOLUTIONS``, which still gates the
#: re-observed-FAILED case.
_ALERTED_ABANDONED_REFUSAL_REASONS = frozenset({"baseline_unresolved", "entitlement_frozen"})


@dataclasses.dataclass(frozen=True)
class SweepResult:
    """What one pass did. Counters rather than a bare success flag: "the
    sweep ran" is not information, and Task 20's alarms need the shape of the
    backlog, not just its existence."""

    observed_live: int = 0
    handed_off: int = 0
    failed_unattempted: int = 0
    enqueued: int = 0
    errors: int = 0


def _lease_dead(operation: StoredOperation, now: datetime) -> bool:
    """Task 18's predicate, reused verbatim. A lease in the PAST means its
    holder is gone."""
    return operation.lease_expires_at is not None and operation.lease_expires_at <= now


def _lease_live(operation: StoredOperation, now: datetime) -> bool:
    """DEFINED INDEPENDENTLY, not as ``not _lease_dead``: an ABSENT lease is
    neither live nor dead, and conflating them would treat a lease-less row as
    though a worker held it."""
    return operation.lease_expires_at is not None and operation.lease_expires_at > now


def _revoked_grant_id(operation: StoredOperation) -> str | None:
    """The grant a REVOCATION_PENDING operation is cleaning up, read from its
    own nonce.

    ``revoke_operation_nonce`` builds ``revoke-<grant_id>``; this is its
    inverse. Deriving it rather than trusting ``call_grant_id`` is what keeps
    overlapping grants straight -- see the call sites for the stranding bug
    that motivated it.
    """
    from src.github_jit.revoke import revoke_operation_nonce

    nonce = operation.nonce
    prefix = revoke_operation_nonce("")
    if not nonce or not nonce.startswith(prefix):
        return None
    return nonce[len(prefix) :] or None


def _default_alert(**fields) -> None:
    """The operator alert: a FIXED log event a metric filter matches, then Slack.

    LOG FIRST, SLACK SECOND. Unlike the revoke lane this RAISES on delivery
    failure, deliberately: ``_deduplicated`` claims the incident before calling
    us and only an exception makes it roll that claim back (``_undeliver``),
    so the next sweep retries. Returning normally after a failed post would
    leave ``notified_at`` set and silence the incident for good. The raised
    error is sanitised and unchained: a Slack or SSM error body can carry
    tokens, and the wrapper logs the exception it receives.

    TASK 22b. ``operator_reason`` picks WHICH ``OPERATOR_MESSAGES`` key
    ``notify_operators`` posts under -- the reason a caller wants an
    operator to read is not always ``reason`` (the incident-dedup key
    component, fixed to the sweep's own internal vocabulary:
    ``uncertain_call_quarantined``, ``abandoned_before_call``, and so on).
    Every existing call site omits it and keeps posting the ORIGINAL
    ``"github_reconcile_sweep"`` message unchanged -- this is purely
    additive. The LOG LINE ITSELF is unchanged in its existing fields (the
    metric filter that matches ``github_jit.reconcile.sweep_alert`` keeps
    matching) and gains ``operator_reason`` as a trailing field.

    ``resolution_reason`` (optional, supplied only by the generic abandoned
    branch) is the reason the worker itself recorded on the refused row, e.g.
    ``corporate_identity_unknown``. It is NOT part of the incident key; it
    only lets the log and the Slack page say why, instead of the bare
    ``abandoned_before_call``.
    """
    operator_reason = fields.get("operator_reason") or "github_reconcile_sweep"
    resolution_reason = fields.get("resolution_reason")
    logger.error(
        "github_jit.reconcile.sweep_alert entitlement_key=%s grant_id=%s reason=%s operator_reason=%s"
        " resolution_reason=%s",
        fields.get("entitlement_key"),
        fields.get("grant_id"),
        fields.get("reason"),
        operator_reason,
        resolution_reason,
    )
    delivered = False
    try:
        from src.services.ops_notify import notify_operators
        from src.services.slack_client import get_slack_client

        detail = (
            f"GitHub sweep needs review: entitlement_key={fields.get('entitlement_key')} "
            f"grant_id={fields.get('grant_id')} reason={fields.get('reason')}"
        )
        if resolution_reason:
            detail += f" resolution_reason={resolution_reason}"
        delivered = notify_operators(get_slack_client(), reason=operator_reason, detail=detail)
    except Exception as error:
        # Exception CLASS only: a Slack or SSM error body can carry tokens.
        logger.error(
            "github_jit.reconcile.ops_slack_failed entitlement_key=%s exception_class=%s",
            fields.get("entitlement_key"),
            type(error).__name__,
        )
    if not delivered:
        raise RuntimeError("GitHub sweep operator notification failed") from None


def _incident_key(entitlement_key: str, grant_id: str | None, reason: str) -> str:
    """The identity of an ONGOING incident.

    All three parts, and each earns its place. Dropping ``reason`` would let
    an overdue expiry silence a later hand-off failure on the same grant --
    two different operator actions. Dropping ``grant_id`` would let one
    overdue grant silence a second on the same entitlement, which is the
    over-broad key the tests pin against. ``entitlement_key`` is already the
    partition, and is included so the value is self-describing in a log line.
    """
    return f"{entitlement_key}|{grant_id or '-'}|{reason}"


def _undeliver(entitlement_store: EntitlementStore, entitlement_key: str, incident_key: str) -> None:
    """Return a claimed incident to UNDELIVERED after a failed delivery.

    Best-effort by design: if this write also fails there is nothing further
    to try, and the incident stays marked delivered. That degrades to the
    OLD behaviour (one lost page for an incident whose notification channel
    was down at exactly the wrong moment) rather than to a crash inside the
    sweep, which would abandon every remaining due item in the pass.
    """
    try:
        entitlement_store.reopen_incident_for_delivery(entitlement_key, incident_key=incident_key)
    except Exception:  # see the docstring: nothing further to try
        logger.exception(
            "github_jit.reconcile.incident_rollback_failed entitlement_key=%s incident_key=%s",
            entitlement_key,
            incident_key,
        )


def _deduplicated(alert, *, entitlement_store: EntitlementStore, now: datetime):
    """Wrap ``alert`` so an ONGOING incident pages once, not every five
    minutes (spec section 7: "deduplicate ongoing incidents").

    FAILS OPEN, DELIBERATELY. If the incident row cannot be written, the
    alert is delivered rather than dropped: a duplicate page is an
    annoyance, a silently swallowed one is the failure mode this whole
    module exists to prevent.

    RETURNS ``bool`` (final wave, group C, I2/ruling T22b-R2): ``True`` when
    the page is DURABLY accounted for -- either this call's own delivery
    succeeded, or the incident was already open and still being worked
    (``first`` is ``False``, so nothing needed sending). ``False`` only when
    THIS call attempted delivery and it raised -- the claim was rolled back
    to UNDELIVERED (``_undeliver``) so a later attempt on the SAME incident
    key will see ``first=True`` again and retry.

    A caller that also commits a TERMINAL state transition for the same
    operation (``_handle_abandoned_grant``'s ABANDONED_BEFORE_CALL branch)
    MUST alert first and check this return value before committing: once
    that transition lands, the operation leaves every due index and no
    later sweep pass ever calls this alert again for it, so a swallowed
    delivery failure at that point would be lost forever, not merely
    retried next sweep -- exactly the gap this return value exists to let a
    caller refuse to create.
    """

    def _alert(**fields) -> bool:
        entitlement_key = fields.get("entitlement_key")
        reason = fields.get("reason")
        incident_key = _incident_key(entitlement_key, fields.get("grant_id"), reason)
        try:
            first = entitlement_store.claim_incident_notification(
                entitlement_key,
                incident_key=incident_key,
                reason=reason,
                now=now,
            )
        except (EntitlementStoreError, ClientError) as error:
            logger.error(
                "github_jit.reconcile.incident_write_failed entitlement_key=%s reason=%s error=%s",
                entitlement_key,
                reason,
                type(error).__name__,
            )
            first = True
        if first:
            # DELIVERY IS RECORDED BY THE CLAIM ABOVE, and a raising delivery
            # is deliberately NOT swallowed into "delivered": the claim marks
            # ``notified_at``, so a crash here would strand the page. The
            # rollback below returns the incident to UNDELIVERED so the next
            # sweep retries it, which is what makes a Slack outage recoverable
            # rather than a permanently lost alert.
            try:
                alert(**fields)
            except Exception:
                logger.exception(
                    "github_jit.reconcile.incident_delivery_failed entitlement_key=%s reason=%s",
                    entitlement_key,
                    reason,
                )
                _undeliver(entitlement_store, entitlement_key, incident_key)
                return False
            return True
        # STILL OPEN, AND STILL BEING WORKED. Logged at INFO under its own
        # event name so an operator can see the incident persisting without
        # it re-paging -- silence in the log would be indistinguishable from
        # the sweep having stopped looking. Already durably accounted for
        # (either a prior call delivered it, or a prior call's own
        # in-progress claim is what "not first" means here), so this is
        # ``True``, not a failure.
        logger.info(
            "github_jit.reconcile.incident_still_open entitlement_key=%s reason=%s",
            entitlement_key,
            reason,
        )
        return True

    return _alert


def reconcile_due_work(
    *,
    entitlement_store: EntitlementStore,
    sqs_client,
    revoke_queue_url: str,
    config: GitHubJitConfig,
    sweep_id: str,
    now: datetime,
    alert=None,
) -> SweepResult:
    """One reconciliation pass over both due streams.

    Every AWS client is a parameter; nothing here constructs one, reads a
    credential or assumes a role.
    """
    # TASK 20. DEDUPLICATION IS APPLIED ONCE, HERE, by wrapping the alert
    # callable -- not by editing each of the nine call sites below.
    #
    # Both properties follow from the wrapper's position. Every alert in this
    # module is deduplicated, including any a later task adds (a call site
    # that forgot to dedup is not expressible). And because the wrapper sits
    # on the ALERT and nothing else, the surrounding convergence -- the
    # re-read, the hand-off, the re-enqueue -- runs unchanged on every pass,
    # which is the property that keeps dedup from turning a paging problem
    # into a stuck grant.
    alert = _deduplicated(alert or _default_alert, entitlement_store=entitlement_store, now=now)
    totals = SweepResult()

    # ONE PASS PER ENTITLEMENT. An entitlement can appear in the LEASE stream
    # more than once -- its operation lease AND each resolution marker carry
    # their own due row -- and every branch below re-reads the operation and
    # acts on the WHOLE partition. Processing it twice would re-drive the same
    # cleanup twice in one pass: the second is refused by the generation
    # fence, but it still burns a queue message and a generation bump.
    seen: set[str] = set()
    for item in entitlement_store.find_due(DueKind.LEASE, now=now):
        if item.entitlement_key in seen:
            continue
        seen.add(item.entitlement_key)
        totals = _merge(
            totals,
            _reconcile_lease(
                entitlement_store,
                sqs_client=sqs_client,
                revoke_queue_url=revoke_queue_url,
                config=config,
                sweep_id=sweep_id,
                entitlement_key=item.entitlement_key,
                now=now,
                alert=alert,
            ),
        )

    # THE DETECTOR. ``find_due`` reaches only rows that carry due attributes,
    # and an in-flight operation can exist without any (a legacy claim that
    # never took a lease, an invitation held for manual review, a revoke
    # released for review). Such a row blocks every later grant AND revoke on
    # its entitlement, so it is found by a Scan of the base table instead.
    totals = _merge(
        totals,
        _reconcile_stuck(
            entitlement_store,
            config=config,
            sweep_id=sweep_id,
            seen=seen,
            now=now,
            alert=alert,
        ),
    )

    for item in entitlement_store.find_due(DueKind.EXPIRY, now=now - EXPIRY_SWEEP_GRACE):
        totals = _merge(
            totals,
            _reconcile_expiry(
                entitlement_store,
                sqs_client=sqs_client,
                revoke_queue_url=revoke_queue_url,
                entitlement_key=item.entitlement_key,
                grant_id=item.grant_id,
                reservation_pending=item.reservation_pending,
                now=now,
                alert=alert,
            ),
        )

    # PUBLISH WHAT THIS PASS FOUND, so grant admission can apply backpressure
    # (design section 7: "suspend new writes when overdue revocations or rate
    # exhaustion threaten cleanup"). The authority runs in a different
    # process, so the backlog has to travel through durable state.
    #
    # PUBLISHED EVEN ON A CLEAN PASS, and that is the important half: the row
    # carries ``last_sweep_at``, which is what makes a sweep that has STOPPED
    # RUNNING detectable. Publishing only when something was wrong would make
    # "no row" mean both "healthy" and "never ran".
    #
    # BEST EFFORT. A failure here must not abandon a pass whose convergence
    # work already happened; the stale timestamp then trips the admission
    # gate on its own, which is the safe direction.
    try:
        entitlement_store.publish_cleanup_status(
            overdue_count=_backlog(totals),
            now=now,
        )
    except (EntitlementStoreError, ClientError) as error:
        logger.error(
            "github_jit.reconcile.status_publish_failed error=%s",
            type(error).__name__,
        )

    return totals


def _backlog(totals: SweepResult) -> int:
    """The part of a sweep's result that means CLEANUP IS NOT KEEPING UP.

    ``errors`` and ``enqueued`` count, and ``observed_live`` deliberately does
    NOT: a live lease is a worker doing its job inside its own window, which
    is health rather than backlog. Counting it would make every busy period
    look like a cleanup failure and suspend grants for no reason.
    """
    return totals.errors + totals.enqueued


#: How long admission tolerates silence from the sweep before it stops
#: trusting the published backlog. TWO INTERVALS: one missed run (a cold
#: start, a throttle, a deploy) must not stop the feature, while a sweep that
#: has genuinely died must.
CLEANUP_STATUS_MAX_AGE_SECONDS = 600


def assert_cleanup_healthy(entitlement_store: EntitlementStore, *, now: datetime) -> None:
    """Refuse new grants while cleanup is overdue, stalled or unknown.

    THE ARGUMENT FOR THIS GATE, from design section 7: a system that cannot
    reliably TAKE ACCESS BACK has no business handing more out. Every grant
    admitted into a backlog the system is already failing to clear deepens the
    exposure the backlog represents.

    THREE REFUSALS, deliberately distinct, because they need different
    operator responses:

    * ``cleanup_overdue`` -- the sweep is running and reports work it could
      not clear.
    * ``cleanup_status_stale`` -- the sweep has stopped publishing. A stale
      row reports a clean backlog forever, so trusting ``overdue_count``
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
    if status.overdue_count > 0:
        raise PolicyBlocked(
            "cleanup_overdue",
            f"{status.overdue_count} cleanup item(s) are overdue; new grants are suspended until they clear",
        )


def _reconcile_lease(
    entitlement_store: EntitlementStore,
    *,
    sqs_client,
    revoke_queue_url: str,
    config: GitHubJitConfig,
    sweep_id: str,
    entitlement_key: str,
    now: datetime,
    alert,
) -> SweepResult:
    """One overdue LEASE row: an operation whose worker lease, or whose
    quarantine window, has run out."""
    # AUTHORITATIVE RE-READ. The due index is KEYS_ONLY and eventually
    # consistent, so it can only ever say "go and look at this row" -- never
    # what to do about it.
    operation = entitlement_store.read_operation_for_action(entitlement_key)
    if operation is None:
        return SweepResult()

    # ADMINISTRATOR RESOLUTIONS FIRST. A resolution is a human decision about
    # this exact operation, and applying it may settle the entitlement -- in
    # which case the ordinary branches below have nothing left to do. It is
    # attempted BEFORE the live-lease check only in the sense of being read
    # here; _apply_resolutions itself refuses to write against a live lease.
    resolved, settled = _apply_resolutions(
        entitlement_store,
        operation=operation,
        entitlement_key=entitlement_key,
        now=now,
        alert=alert,
    )
    if settled:
        # A verification (or a live worker, or a stale marker) has decided
        # this pass. A RESUME deliberately does NOT settle: it retires its
        # marker and falls through, so the dead-lease branches below re-drive
        # the cleanup IN THIS PASS rather than an interval later -- "try
        # again" should not mean "try again in five minutes".
        return resolved

    if _lease_live(operation, now):
        # OBSERVE, AND WRITE NOTHING AT ALL -- not even a review flag. The
        # write is the hazard: releasing a live worker's lease is precisely
        # how a successor comes to execute alongside it (Task 18). The index
        # entry stays, so the next pass reconsiders this row for free.
        logger.info(
            "github_jit.reconcile.observed_live entitlement_key=%s owner=%s",
            entitlement_key,
            operation.lease_owner,
        )
        return SweepResult(observed_live=1)

    if operation.state is OperationLifecycleState.GRANT_PENDING:
        return _handle_abandoned_grant(
            entitlement_store,
            config=config,
            sweep_id=sweep_id,
            operation=operation,
            entitlement_key=entitlement_key,
            now=now,
            alert=alert,
        )

    if operation.state is OperationLifecycleState.REVOCATION_PENDING:
        # THE QUARANTINE HAS CLOSED (or a revoke worker died). Hand the
        # cleanup to the revoke lane, whose resume path adopts an operation
        # whose lease is dead. RE-DRIVEN ON EVERY LATER PASS until the
        # operation settles: with no API-side CAS, one attempt is never proof
        # the mutation is gone.
        #
        # THE NONCE, NOT ``call_grant_id``. A revocation's nonce is
        # ``revoke-<grant_id>`` (``revoke_operation_nonce``), so it names the
        # exact grant this cleanup is for -- including an adopted one, whose
        # hand-off writes the same shape. ``call_grant_id`` records whichever
        # grant a CALL was last creating and would, with overlapping grants,
        # name a DIFFERENT and still-live grant: the revoke worker would
        # refuse that as ``grant_not_due`` and ACK, while the genuinely
        # overdue grant went un-driven until its redeliveries ran out.
        grant_id = _revoked_grant_id(operation)
        if grant_id is None:
            # Not identifiable from the operation row. The EXPIRY stream
            # owns this entitlement instead (see _reconcile_expiry's
            # deferral, which is keyed on the same derivation), so returning
            # silently hands it over rather than dropping it.
            return SweepResult()
        return _enqueue_cleanup(
            sqs_client,
            revoke_queue_url=revoke_queue_url,
            entitlement_key=entitlement_key,
            grant_id=grant_id,
            reason=CLEANUP_REDRIVEN,
            alert=alert,
        )

    # Terminal, or a state with no lease semantics. Nothing to do -- and
    # nothing to alert about, or a settled entitlement would page forever.
    return SweepResult()


def _apply_resolutions(
    entitlement_store: EntitlementStore,
    *,
    operation: StoredOperation,
    entitlement_key: str,
    now: datetime,
    alert,
) -> tuple[SweepResult, bool]:
    """Apply any administrator resolution recorded for this entitlement.

    Returns ``(result, settled)``. ``settled`` is True when this pass is
    finished with the entitlement -- a verification decided it, a live worker
    holds it, or a stale marker was retired. It is False for a RESUME, whose
    entire purpose is to let the ordinary dead-lease branches re-drive the
    cleanup in the SAME pass.

    THE LIVE-LEASE REFUSAL IS THE POINT. Applying a transition against a live
    lease releases it and bumps the generation, which is precisely how a
    successor comes to execute alongside a worker still running (Task 18). The
    marker is LEFT IN PLACE rather than discarded, so the next pass
    reconsiders it for free once the worker is gone -- refuse-and-retry, with
    no write at all.
    """
    try:
        markers = entitlement_store.read_resolutions(entitlement_key)
    except (EntitlementStoreError, ClientError) as error:
        logger.error(
            "github_jit.reconcile.resolution_read_failed entitlement_key=%s error=%s",
            entitlement_key,
            type(error).__name__,
        )
        return SweepResult(), False
    if not markers:
        return SweepResult(), False

    if _lease_live(operation, now):
        # OBSERVE ONLY. See the docstring: the write is the hazard.
        logger.info(
            "github_jit.reconcile.resolution_deferred entitlement_key=%s owner=%s",
            entitlement_key,
            operation.lease_owner,
        )
        return SweepResult(observed_live=1), True

    totals = SweepResult()
    settled = False
    for marker in markers:
        result, marker_settled = _apply_one_resolution(
            entitlement_store,
            marker=marker,
            operation=operation,
            entitlement_key=entitlement_key,
            now=now,
            alert=alert,
        )
        totals = _merge(totals, result)
        settled = settled or marker_settled
    return totals, settled


def _apply_one_resolution(
    entitlement_store: EntitlementStore,
    *,
    marker: dict,
    operation: StoredOperation,
    entitlement_key: str,
    now: datetime,
    alert,
) -> tuple[SweepResult, bool]:
    """One recorded resolution. Returns ``(result, settled)``.

    ``verify`` settles the operation on the approver's observed evidence.
    ``resume`` retires the marker and lets the ordinary dead-lease branches
    re-drive the cleanup on the next pass -- it asks for another attempt, it
    does not itself decide the outcome.
    """
    action = marker.get("action")
    resolution_id = marker.get("resolution_id")
    expected_generation = int(marker.get("expected_generation", -1))

    if action == "resume":
        # NOTHING TO DECIDE. Retiring the marker is the whole effect: the
        # dead-lease branches below already re-drive the cleanup, and that is
        # what a resume asks for.
        entitlement_store.consume_resolution(entitlement_key, resolution_id=resolution_id, now=now)
        logger.warning(
            "github_jit.reconcile.resolution_resumed entitlement_key=%s approver=%s",
            entitlement_key,
            marker.get("approver"),
        )
        return SweepResult(), False

    if action != "verify":
        logger.error(
            "github_jit.reconcile.resolution_unknown_action entitlement_key=%s action=%s",
            entitlement_key,
            action,
        )
        entitlement_store.consume_resolution(entitlement_key, resolution_id=resolution_id, now=now)
        return SweepResult(errors=1), True

    # SETTLE THE GRANT AND THE OPERATION IN ONE TRANSACTION.
    #
    # ``revoke_grant(resolve_to=REVOKED)`` rather than ``advance_generation``,
    # and the difference is a defect this had before a test drove a REAL
    # landed grant through it. Settling only the operation leaves the GRANT#
    # row ``revoked=False`` with its EXPIRY due attributes intact -- so the
    # very next pass finds it overdue, re-enqueues cleanup and RE-OPENS the
    # incident the verification just closed, forever. It would also keep the
    # role in ``outstanding_grant_roles``, permanently refusing a later
    # legitimate adoption on that entitlement.
    #
    # The store's own docstring names why this cannot be two writes: between
    # them the operation reads terminal while a live grant sits outside the
    # due index -- silent permanent access.
    #
    # REVOKED's only legal outcome is OBSERVED_SUCCESS
    # (models._ALLOWED_OUTCOMES), and it is the right one here: the
    # approver's evidence IS the observation. ``revoke_grant`` validates the
    # pair through the domain model rather than trusting this caller.
    grants = [g for g in entitlement_store.read_active_grants_for_action(entitlement_key) if not g.revoked]
    if not grants:
        # Nothing left to settle on the grant side; the operation alone is
        # the whole state. This is the manual-review shape, whose row never
        # had a grant of its own.
        return _verify_operation_only(
            entitlement_store,
            operation=operation,
            entitlement_key=entitlement_key,
            expected_generation=expected_generation,
            resolution_id=resolution_id,
            marker=marker,
            now=now,
            alert=alert,
        )

    try:
        generation = expected_generation
        for index, grant in enumerate(grants):
            # The LAST grant resolves the operation; earlier ones only clear
            # their own row, because the operation may not go terminal while
            # a managed grant is still live.
            last = index == len(grants) - 1
            settled = entitlement_store.revoke_grant(
                entitlement_key,
                grant.grant_id,
                expected_generation=generation,
                now=now,
                resolve_to=OperationLifecycleState.REVOKED if last else None,
            )
            generation = settled.generation
    except StaleGeneration:
        # DECIDED AGAINST A STATE THAT HAS SINCE MOVED ON. Refused by
        # DynamoDB, not by a local read -- and the marker is retired rather
        # than retried forever, because the approver's evidence described a
        # row that no longer exists.
        logger.error(
            "github_jit.reconcile.resolution_stale entitlement_key=%s expected_generation=%s",
            entitlement_key,
            expected_generation,
        )
        # THE RESOLUTION ID, not None. ``_incident_key`` folds a None grant to
        # "-", so every stale resolution on one entitlement would collapse to
        # a single incident and the SECOND one would be deduplicated into an
        # INFO log -- silencing a distinct administrator's distinct refused
        # decision, which is exactly the over-broad key that function's own
        # docstring warns against.
        alert(entitlement_key=entitlement_key, grant_id=resolution_id, reason=RESOLUTION_STALE)
        entitlement_store.consume_resolution(entitlement_key, resolution_id=resolution_id, now=now)
        return SweepResult(errors=1), True

    entitlement_store.consume_resolution(entitlement_key, resolution_id=resolution_id, now=now)
    _close_incidents(entitlement_store, entitlement_key=entitlement_key, now=now)
    logger.warning(
        "github_jit.reconcile.resolution_verified entitlement_key=%s approver=%s",
        entitlement_key,
        marker.get("approver"),
    )
    # TASK 21 CARRY (progress.md): "a revocation that settles later via
    # reconcile must nudge F (the worker only nudges its own `revoked`)."
    # THIS is that later settlement -- an administrator's evidence, applied
    # here rather than by the revoke worker, is exactly the case the CARRY
    # names. `followup_nudge.nudge` is best-effort and never raises, so a
    # nudge failure cannot unwind a resolution that has already committed.
    #
    # EVERY GRANT IN `grants`, not just the last. The loop above revokes ALL
    # of them (only the LAST one's `revoke_grant` call also carries
    # `resolve_to=REVOKED` to settle the operation) -- an overlapping-grants
    # entitlement can hold grants for MULTIPLE distinct intents at once
    # (design section 8), and each one's own requester is owed a re-render,
    # not only the one whose grant happened to resolve the operation.
    # `grant_id_for`'s "g-<intent_id>" convention (the same derivation
    # `app_github_revoke.py` uses) recovers each intent id from its grant id.
    for grant in grants:
        if grant.grant_id.startswith("g-"):
            _nudge_followup(grant.grant_id.removeprefix("g-"))
    return SweepResult(), True


def _verify_operation_only(
    entitlement_store: EntitlementStore,
    *,
    operation: StoredOperation,
    entitlement_key: str,
    expected_generation: int,
    resolution_id: str,
    marker: dict,
    now: datetime,
    alert,
) -> tuple[SweepResult, bool]:
    """Verify an entitlement with no unrevoked grant left to settle.

    The manual-review shape: ``_flag_for_review`` moved an operation to
    REVOCATION_PENDING with ``manual_review=True`` and no grant of its own.
    Here the operation IS the whole state, so one fenced write settles it --
    and ``manual_review`` must be cleared IN THAT SAME WRITE, because
    ``Operation.__post_init__`` refuses a terminal row that is still flagged.

    THE INTENT ID IS RECOVERABLE FROM ``operation_id``, not from any
    ``intent_id`` field (``StoredOperation`` has none). Its ONLY producer is
    ``_flag_for_review`` (revoke.py), which never opens a fresh operation --
    it only re-writes the row ``execute_revoke`` already opened via
    ``begin_operation(operation_id=f"op_{revoke_operation_nonce(grant_id)}")``
    (revoke.py:312), and ``revoke_operation_nonce`` is the deterministic
    ``f"revoke-{grant_id}"`` (revoke.py:146). So this shape's own
    ``operation_id`` is ALWAYS ``f"op_revoke-{grant_id}"`` for the grant the
    revocation was opened against -- a manual-review row is never reached any
    other way. Composed with ``grant_id_for``'s ``f"g-{intent_id}"``
    convention, the full deterministic prefix is ``"op_revoke-g-"``; an id
    that does not start with it names no known intent and is left un-nudged
    rather than guessed at.
    """
    try:
        entitlement_store.advance_generation(
            entitlement_key,
            operation_id=operation.operation_id,
            expected_generation=expected_generation,
            state=OperationLifecycleState.REVOKED,
            outcome=ProviderOutcome.OBSERVED_SUCCESS,
            manual_review=False,
            now=now,
        )
    except StaleGeneration:
        logger.error(
            "github_jit.reconcile.resolution_stale entitlement_key=%s expected_generation=%s",
            entitlement_key,
            expected_generation,
        )
        # THE RESOLUTION ID, not None. ``_incident_key`` folds a None grant to
        # "-", so every stale resolution on one entitlement would collapse to
        # a single incident and the SECOND one would be deduplicated into an
        # INFO log -- silencing a distinct administrator's distinct refused
        # decision, which is exactly the over-broad key that function's own
        # docstring warns against.
        alert(entitlement_key=entitlement_key, grant_id=resolution_id, reason=RESOLUTION_STALE)
        entitlement_store.consume_resolution(entitlement_key, resolution_id=resolution_id, now=now)
        return SweepResult(errors=1), True

    entitlement_store.consume_resolution(entitlement_key, resolution_id=resolution_id, now=now)
    _close_incidents(entitlement_store, entitlement_key=entitlement_key, now=now)
    logger.warning(
        "github_jit.reconcile.resolution_verified entitlement_key=%s approver=%s",
        entitlement_key,
        marker.get("approver"),
    )
    # THE DETERMINISTIC PREFIX, per this function's own docstring: this
    # manual-review row's ``operation_id`` is always ``f"op_revoke-{grant_id}"``
    # for the grant the revocation was opened against, and ``grant_id_for``
    # names every grant ``f"g-{intent_id}"`` -- so ``"op_revoke-g-"`` is the
    # composed prefix. An id from any other source (there is none in
    # production today) is left un-nudged rather than guessed at.
    # THE DETERMINISTIC PREFIX, per this function's own docstring: this
    # manual-review row's ``operation_id`` is always ``f"op_revoke-{grant_id}"``
    # for the grant the revocation was opened against, and ``grant_id_for``
    # names every grant ``f"g-{intent_id}"`` -- so ``"op_revoke-g-"`` is the
    # composed prefix. An id from any other source (there is none in
    # production today) is left un-nudged rather than guessed at.
    prefix = "op_revoke-g-"
    if operation.operation_id.startswith(prefix):
        _nudge_followup(operation.operation_id.removeprefix(prefix))
    return SweepResult(), True


def _close_incidents(entitlement_store: EntitlementStore, *, entitlement_key: str, now: datetime) -> None:
    """Close every open incident on a verified entitlement.

    THIS is where "overdue incidents stay open until verification" becomes
    true: nothing else in this module closes one, so an incident survives
    every re-drive and every quiet dedup pass until an administrator's
    evidence settles the operation.
    """
    try:
        for incident in entitlement_store.read_incidents(entitlement_key):
            entitlement_store.close_incident(
                entitlement_key,
                incident_key=incident["incident_key"],
                now=now,
            )
    except (EntitlementStoreError, ClientError) as error:
        # Best effort: the operation is already settled, and a stale open
        # incident is a paging annoyance rather than a live-access risk.
        logger.error(
            "github_jit.reconcile.incident_close_failed entitlement_key=%s error=%s",
            entitlement_key,
            type(error).__name__,
        )


def _reconcile_stuck(
    entitlement_store: EntitlementStore,
    *,
    config: GitHubJitConfig,
    sweep_id: str,
    seen: set[str],
    now: datetime,
    alert,
) -> SweepResult:
    """Find in-flight operations the due index cannot, and settle or page them.

    Never aborts the pass: a failed Scan or a failed per-row re-read is counted
    and logged, and the EXPIRY stream and the status publish still run.

    THE SCAN ONLY NOMINATES. It is eventually consistent, so each key is
    re-read consistently and judged by ``is_stuck_in_flight`` on that read.
    Keys the LEASE pass already handled this pass (``seen``) are skipped: that
    pass owns them, and handling one twice would page twice.

    TWO OUTCOMES, deliberately asymmetric:

    * A lease-less ``GRANT_PENDING`` / ``NOT_ATTEMPTED`` row that is not held
      for review is a claim whose worker is provably gone (it is older than
      every Lambda timeout) and no provider call was ever issued. It goes
      through the SAME alert-then-fail path as a dead-lease abandonment, so it
      pages once and frees the entitlement. This heals rows written before the
      claim took a lease.
    * Anything else (an UNKNOWN outcome, a manual-review row, a stale
      revocation) is a decision for a human: an UNKNOWN outcome must never be
      auto-failed. It is paged once per operation and NOT written.
    """
    totals = SweepResult()
    try:
        keys = entitlement_store.scan_in_flight_operation_keys()
    except (EntitlementStoreError, ClientError) as error:
        logger.error("github_jit.reconcile.stuck_scan_failed error=%s", type(error).__name__)
        return SweepResult(errors=1)

    for entitlement_key in keys:
        if entitlement_key in seen:
            continue
        seen.add(entitlement_key)
        try:
            totals = _merge(
                totals,
                _judge_stuck_row(
                    entitlement_store,
                    config=config,
                    sweep_id=sweep_id,
                    entitlement_key=entitlement_key,
                    now=now,
                    alert=alert,
                ),
            )
        except (EntitlementStoreError, ClientError) as error:
            logger.error(
                "github_jit.reconcile.stuck_read_failed entitlement_key=%s error=%s",
                entitlement_key,
                type(error).__name__,
            )
            totals = _merge(totals, SweepResult(errors=1))
        except Exception as error:  # noqa: BLE001 - one corrupt row must not abort the pass
            logger.exception(
                "github_jit.reconcile.stuck_row_failed entitlement_key=%s error=%s",
                entitlement_key,
                type(error).__name__,
            )
            totals = _merge(totals, SweepResult(errors=1))
    return totals


def _judge_stuck_row(
    entitlement_store: EntitlementStore,
    *,
    config: GitHubJitConfig,
    sweep_id: str,
    entitlement_key: str,
    now: datetime,
    alert,
) -> SweepResult:
    """Re-read one nominated key consistently and settle or page it."""
    operation = entitlement_store.read_operation_for_action(entitlement_key)
    if operation is None or not is_stuck_in_flight(operation, now):
        return SweepResult()

    if (
        operation.state is OperationLifecycleState.GRANT_PENDING
        and operation.outcome is ProviderOutcome.NOT_ATTEMPTED
        # Defence in depth (no test can distinguish it today): an expired-lease
        # row belongs to the LEASE pass, so this reaper never takes one.
        and operation.lease_expires_at is None
        and not operation.manual_review
    ):
        return _handle_abandoned_grant(
            entitlement_store,
            config=config,
            sweep_id=sweep_id,
            operation=operation,
            entitlement_key=entitlement_key,
            now=now,
            alert=alert,
        )

    logger.error(
        "github_jit.reconcile.operation_stuck entitlement_key=%s operation_id=%s state=%s outcome=%s "
        "manual_review=%s lease=%s age_s=%d resolution_reason=%s",
        entitlement_key,
        operation.operation_id,
        operation.state.value,
        operation.outcome.value,
        operation.manual_review,
        "absent" if operation.lease_expires_at is None else "expired",
        int((now - operation.updated_at).total_seconds()),
        operation.resolution_reason,
    )
    alert(entitlement_key=entitlement_key, grant_id=operation.operation_id, reason=STUCK_IN_FLIGHT)
    return SweepResult(errors=1)


def _handle_abandoned_grant(
    entitlement_store: EntitlementStore,
    *,
    config: GitHubJitConfig,
    sweep_id: str,
    operation: StoredOperation,
    entitlement_key: str,
    now: datetime,
    alert,
) -> SweepResult:
    """A GRANT_PENDING operation whose worker is gone.

    THE BRANCH THAT MATTERS: whether a provider call was ever ISSUED. The
    active-call record (``record_call_in_flight``, written immediately before
    the PUT) is what makes the two distinguishable, and they need OPPOSITE
    handling:

    * ``UNKNOWN`` -- a call was issued and its effect is not established.
      Quarantine it and adopt the grant it may have created, so the revoke
      lane can converge whatever actually happened.
    * ``NOT_ATTEMPTED`` -- no call happened at all. FAIL the operation.
      Adopting a grant here would manufacture cleanup for access that never
      existed and, because an adopted row is unrevoked and past due, would
      block every future grant on this entitlement until an operator
      intervened.
    """
    if operation.outcome is ProviderOutcome.UNKNOWN:
        grant_id = operation.call_grant_id
        if grant_id is None:
            # UNKNOWN without a recorded grant id cannot be converged: there
            # is nothing to name in the hand-off. Alert rather than guess.
            logger.error(
                "github_jit.reconcile.uncertain_call_unidentified entitlement_key=%s",
                entitlement_key,
            )
            alert(entitlement_key=entitlement_key, grant_id=None, reason=UNCERTAIN_CALL_QUARANTINED)
            return SweepResult(errors=1)
        try:
            entitlement_store.hand_off_to_revocation(
                entitlement_key,
                grant_id=grant_id,
                expected_generation=operation.generation,
                now=now,
                # THE QUARANTINE WINDOW, from validated configuration -- it is
                # required to exceed worker timeout + network timeout + clock
                # allowance, so a call that is merely slow cannot be
                # converged out from under the worker still making it.
                quarantine_until=now + timedelta(seconds=config.ambiguous_call_quarantine_seconds),
                owner=f"reconcile:{sweep_id}",
                adopt_role=operation.call_role,
            )
        except (EntitlementStoreError, ClientError) as error:
            # ALERTED, even though the commonest cause is a harmless race.
            #
            # "A concurrent sweep won, so the winner owns it" is true for a
            # StaleGeneration and FALSE for a transaction that can never
            # succeed. The two are not distinguishable from here, and the
            # costs are wildly asymmetric: a spurious page for a race, versus
            # an operation stuck GRANT_PENDING with an UNKNOWN mutation
            # outstanding and NOTHING pointing at it -- the exact shape this
            # module exists to prevent. The invariant is convergence AND
            # ALERTING, so a hand-off that cannot happen must page.
            #
            # A DISTINCT REASON from the quarantine alert: an operator
            # reading ``uncertain_call_quarantined`` would believe the
            # hand-off succeeded.
            logger.error(
                "github_jit.reconcile.hand_off_failed entitlement_key=%s grant_id=%s error=%s",
                entitlement_key,
                grant_id,
                type(error).__name__,
            )
            alert(entitlement_key=entitlement_key, grant_id=grant_id, reason=HAND_OFF_FAILED)
            return SweepResult(errors=1)
        logger.error(
            "github_jit.reconcile.uncertain_call_quarantined entitlement_key=%s grant_id=%s",
            entitlement_key,
            grant_id,
        )
        # TASK 22b (PF13, T22a CARRY): this IS the "authority never observes
        # it" shape's UNKNOWN case -- an outcome that never resolves reads,
        # from an operator's chair, exactly like a grant nobody can confirm.
        # ``operator_reason`` alone changes; the incident key (entitlement_key,
        # grant_id, UNCERTAIN_CALL_QUARANTINED) is UNCHANGED, so this keeps
        # paging exactly ONCE per incident through the same ``_deduplicated``
        # claim the quarantine alert already used before this task.
        alert(
            entitlement_key=entitlement_key,
            grant_id=grant_id,
            reason=UNCERTAIN_CALL_QUARANTINED,
            operator_reason="github_grant_unresolved",
        )
        return SweepResult(handed_off=1)

    # NO CALL WAS EVER ISSUED. FAILED with NOT_ATTEMPTED is legal for this
    # state and is the honest record. Any expiry RESERVATION the dead worker
    # left behind is released by the expiry stream once it falls due.
    #
    # FINAL WAVE, GROUP C (I2 / ruling T22b-R2): ALERT BEFORE ADVANCING, not
    # after. ``advance_generation`` below commits a TERMINAL state
    # (``FAILED``) -- ``advance_generation``'s own docstring: reaching it
    # REMOVES this operation's due-index attributes. Once that commit lands,
    # no later sweep pass ever finds this operation again, so alerting AFTER
    # it (the old order) meant a failed delivery for this exact refusal page
    # was lost forever: ``_undeliver`` only reopens the incident CLAIM,
    # which nothing then acts on for an operation that is already terminal
    # and out of every due index (see the docstring this task updates on
    # ``test_the_same_operation_alerted_twice_still_dedupes_to_one_page``,
    # tests/github_jit/test_reconcile.py). Alerting first means a failed
    # delivery leaves the operation UNCHANGED -- still GRANT_PENDING, still
    # due -- so the VERY NEXT sweep re-finds it, re-attempts the (now
    # reopened) incident claim, and only advances to FAILED once delivery is
    # durably accounted for (``_deduplicated``'s return value: either this
    # attempt delivered, or a concurrent sweep's own claim is still open and
    # being worked). This cannot double-page: the SAME incident key
    # deduplicates across sweeps exactly as before. It cannot livelock: the
    # operation stays due only while delivery keeps failing, and a genuine,
    # durable Slack outage is the one case where "keep re-trying every
    # sweep" is the correct, honest behaviour -- the alternative (advancing
    # anyway) is exactly the lost-page bug this fixes.
    #
    # TASK 22b (fix round 1): a refused-before-call operation names WHY
    # through ``resolution_reason`` (Task 8's ``record_refusal_reason``), and
    # an operator reading a bare "abandoned before any call" alert for what
    # was actually a definite policy refusal would go looking for a dead
    # worker that never existed. Gated on the reason, not on the state/outcome
    # pair alone: an ordinary abandoned operation with NO recorded reason
    # keeps the existing ``github_reconcile_sweep`` message on the
    # ``ABANDONED_BEFORE_CALL`` reason, but its incident key now carries the
    # operation id (see the generic branch below).
    #
    # THE INCIDENT KEY ITSELF CARRIES ``resolution_reason`` (spec 8.1's
    # ``grant_refused:<intent>`` shape, generalised here to
    # ``grant_refused:<resolution_reason>``) rather than reusing
    # ``ABANDONED_BEFORE_CALL`` -- reviewer fix round 1. Two refusals on the
    # SAME entitlement for TWO DIFFERENT reasons (``baseline_unresolved`` then
    # later ``entitlement_frozen``) must page TWICE: sharing one incident key
    # would let the first, already-delivered refusal silence the second,
    # distinct one -- an operator who resolved the baseline problem would
    # never learn the entitlement was ALSO frozen.
    #
    # FIX ROUND 2: ``grant_id=operation.operation_id``, NOT ``None``. Round
    # 1 left this ``None`` (folding to ``"-"`` in ``_incident_key``), which
    # keys the incident on ``(entitlement_key, reason)`` alone -- so a SECOND
    # requester refused for the SAME reason on the SAME entitlement
    # (``grant-1`` then, later, an unrelated ``grant-2``, both
    # ``baseline_unresolved``) would be silenced by the first, already
    # delivered page. There is no per-INTENT field on ``StoredOperation`` to
    # key on instead (``call_grant_id`` is ``None`` on this exact branch --
    # see the docstring above: NO CALL WAS EVER ISSUED, so it was never
    # recorded), so ``operation_id`` (``op_<nonce>``, unique per admitted
    # operation on this entitlement -- ``begin_operation``'s own nonce
    # fencing) is the closest per-request discriminator actually available.
    # A worker resuming its OWN abandoned operation still keys identically
    # (this branch's ``operation`` is read fresh each pass, same id, same
    # reason -> same incident, still deduplicated); only a GENUINELY NEW
    # operation on the entitlement gets a fresh page, which is the intended
    # direction -- an extra page on re-authorization is an acceptable cost,
    # silencing a distinct requester's refusal is not.
    if operation.resolution_reason in _ALERTED_ABANDONED_REFUSAL_REASONS:
        delivered = alert(
            entitlement_key=entitlement_key,
            grant_id=operation.operation_id,
            reason=f"grant_refused:{operation.resolution_reason}",
            operator_reason="github_grant_refused",
        )
    else:
        # KEYED ON THE OPERATION, not ``None``. Incidents close only on a
        # ``verify`` resolution, so ``(entitlement, "-", abandoned_before_call)``
        # would let the first delivered page silence EVERY later abandonment
        # on this entitlement forever (the same reasoning as fix round 2
        # above). The same operation still dedupes across sweeps: its id is
        # stable for as long as the row stays due.
        delivered = alert(
            entitlement_key=entitlement_key,
            grant_id=operation.operation_id,
            reason=ABANDONED_BEFORE_CALL,
            resolution_reason=operation.resolution_reason,
        )

    if not delivered:
        logger.warning("github_jit.reconcile.refusal_page_undelivered entitlement_key=%s", entitlement_key)
        return SweepResult(errors=1)

    try:
        entitlement_store.advance_generation(
            entitlement_key,
            operation_id=operation.operation_id,
            expected_generation=operation.generation,
            state=OperationLifecycleState.FAILED,
            outcome=ProviderOutcome.NOT_ATTEMPTED,
            now=now,
        )
    except (EntitlementStoreError, ClientError) as error:
        logger.warning(
            "github_jit.reconcile.fail_lost entitlement_key=%s error=%s",
            entitlement_key,
            type(error).__name__,
        )
        return SweepResult(errors=1)
    logger.error(
        "github_jit.reconcile.abandoned_before_call entitlement_key=%s operation_id=%s resolution_reason=%s",
        entitlement_key,
        operation.operation_id,
        operation.resolution_reason,
    )
    return SweepResult(failed_unattempted=1)


def _reconcile_expiry(
    entitlement_store: EntitlementStore,
    *,
    sqs_client,
    revoke_queue_url: str,
    entitlement_key: str,
    grant_id: str | None,
    reservation_pending: bool,
    now: datetime,
    alert,
) -> SweepResult:
    """One overdue EXPIRY row -- a grant past its deadline by more than
    EXPIRY_SWEEP_GRACE that nothing has cleaned up. This is the
    lost-one-shot-schedule case (spec section 7).
    """
    if grant_id is None:  # pragma: no cover - every expiry row carries one
        return SweepResult()

    if reservation_pending:
        # A RESERVATION whose grant never landed. There is no managed access
        # to remove, and enqueueing a revocation for a grant row that does
        # not exist would return ``grant_not_found`` forever. Once nothing
        # can still land it, it leaves the due index; until then this pass
        # keeps it visible.
        if _release_dead_reservation(entitlement_store, entitlement_key=entitlement_key, grant_id=grant_id, now=now):
            return SweepResult()
        alert(entitlement_key=entitlement_key, grant_id=grant_id, reason=OVERDUE_EXPIRY)
        return SweepResult(errors=1)

    operation = entitlement_store.read_operation_for_action(entitlement_key)
    if operation is not None and _lease_live(operation, now):
        # A worker is already on this entitlement, or its quarantine is still
        # open. Observe.
        return SweepResult(observed_live=1)

    # ALREADY OWNED BY THE LEASE PASS -- DO NOT DOUBLE-DRIVE.
    #
    # An adopted grant is due on BOTH streams at once: its operation is
    # REVOCATION_PENDING with a dead quarantine lease (the LEASE stream), and
    # the synthetic grant row is past due (the EXPIRY stream). Handled
    # independently, every pass would enqueue the SAME cleanup twice.
    #
    # That is not merely noisy. Two deliveries for one grant race in the
    # revoke lane: one resumes the abandoned operation and the other loses
    # the conditional write, so each pass burns a redelivery and logs a
    # spurious ``resume_race_lost``. The LEASE pass is the authoritative
    # owner of any entitlement whose operation is in flight, because only it
    # can see the quarantine window; this pass defers to it.
    #
    # An operation with NO lease at all is a different case and is NOT
    # deferred: nothing owns it, and the lost-schedule grant this stream
    # exists for looks exactly like that.
    if operation is not None and operation.lease_expires_at is not None:
        if operation.state is OperationLifecycleState.GRANT_PENDING:
            return SweepResult()
        if (
            operation.state is OperationLifecycleState.REVOCATION_PENDING
            # KEYED ON *THIS* GRANT, not merely on "a revocation is running".
            # A revocation of a DIFFERENT grant tells this one nothing: with
            # overlapping grants, deferring to it would leave the overdue
            # grant with nothing driving it at all.
            #
            # REACHABILITY-PINNED, NOT COVERAGE-PINNED. Mutating this conjunct
            # alone (``and True``) currently survives the suite, and that is
            # an EQUIVALENT MUTANT rather than a coverage gap -- do not "fix"
            # it by adding a test:
            #
            #   * lease LIVE  -> the ``_lease_live`` check above already
            #     returned, so control never arrives here;
            #   * lease DEAD  -> the LEASE pass ran first in this same sweep
            #     and enqueued THIS grant by its nonce, so both branches
            #     produce one message either way.
            #
            # It is kept because the equivalence depends entirely on those two
            # guards: reorder the streams, or let the LEASE pass skip a row,
            # and a mismatched revocation would silently swallow an overdue
            # grant again. The conjunct is what makes that safe rather than
            # accidental.
            and _revoked_grant_id(operation) == grant_id
        ):
            return SweepResult()

    grants = entitlement_store.read_active_grants_for_action(entitlement_key)
    target = next((grant for grant in grants if grant.grant_id == grant_id), None)
    if target is None or target.revoked:
        # Already cleaned up between the index read and now.
        return SweepResult()

    return _enqueue_cleanup(
        sqs_client,
        revoke_queue_url=revoke_queue_url,
        entitlement_key=entitlement_key,
        grant_id=grant_id,
        reason=OVERDUE_EXPIRY,
        alert=alert,
    )


def _release_dead_reservation(
    entitlement_store: EntitlementStore, *, entitlement_key: str, grant_id: str, now: datetime
) -> bool:
    """True when a reservation had nothing left to wait for and was released.

    An entitlement runs one operation at a time, and a grant call whose effect
    is unknown stays unresolved until it is handed to removal, which writes the
    grant row. So a finished operation with no unrevoked row for this grant
    means no access from it remains to remove.
    """
    operation = entitlement_store.read_operation_for_action(entitlement_key)
    if operation is None or operation.state not in TERMINAL_STATES:
        return False
    if operation.outcome is ProviderOutcome.UNKNOWN:
        return False
    grants = entitlement_store.read_active_grants_for_action(entitlement_key)
    if any(grant.grant_id == grant_id and not grant.revoked for grant in grants):
        return False
    try:
        entitlement_store.release_reservation_due(
            entitlement_key, grant_id=grant_id, expected_generation=operation.generation, now=now
        )
    except (EntitlementStoreError, ClientError) as error:
        logger.warning(
            "github_jit.reconcile.reservation_release_failed entitlement_key=%s grant_id=%s error=%s",
            entitlement_key,
            grant_id,
            type(error).__name__,
        )
        return False
    logger.info(
        "github_jit.reconcile.reservation_released entitlement_key=%s grant_id=%s", entitlement_key, grant_id
    )
    return True


def _enqueue_cleanup(
    sqs_client,
    *,
    revoke_queue_url: str,
    entitlement_key: str,
    grant_id: str | None,
    reason: str,
    alert,
) -> SweepResult:
    """Ask the revoke lane to converge one grant.

    THE MESSAGE CARRIES IDENTITY AND NOTHING ELSE, and NO ACTION FIELD. The
    revoke handler defaults to the expiry action, which is the safe one: the
    DEADLINE is the authority. Naming the de-provision action here would
    TRUNCATE the grant's lease, and a sweep that could do that could end a
    still-valid grant early.
    """
    if grant_id is None:
        logger.error(
            "github_jit.reconcile.unidentified_cleanup entitlement_key=%s reason=%s",
            entitlement_key,
            reason,
        )
        alert(entitlement_key=entitlement_key, grant_id=None, reason=reason)
        return SweepResult(errors=1)
    try:
        sqs_client.send_message(
            QueueUrl=revoke_queue_url,
            MessageBody=json.dumps({"entitlement_key": entitlement_key, "grant_id": grant_id}),
        )
    except ClientError as error:
        logger.error(
            "github_jit.reconcile.enqueue_failed entitlement_key=%s grant_id=%s error=%s",
            entitlement_key,
            grant_id,
            type(error).__name__,
        )
        alert(entitlement_key=entitlement_key, grant_id=grant_id, reason=reason)
        return SweepResult(errors=1)
    logger.warning(
        "github_jit.reconcile.cleanup_enqueued entitlement_key=%s grant_id=%s reason=%s",
        entitlement_key,
        grant_id,
        reason,
    )
    alert(entitlement_key=entitlement_key, grant_id=grant_id, reason=reason)
    return SweepResult(enqueued=1)


def _merge(left: SweepResult, right: SweepResult) -> SweepResult:
    return SweepResult(
        observed_live=left.observed_live + right.observed_live,
        handed_off=left.handed_off + right.handed_off,
        failed_unattempted=left.failed_unattempted + right.failed_unattempted,
        enqueued=left.enqueued + right.enqueued,
        errors=left.errors + right.errors,
    )


# ===========================================================================
# TASK 22a. The `PENDING`-row sweep (design section 6.4/6.4a, Task 7's
# `pending-index`).
#
# This is a SECOND, INDEPENDENT due-time stream from the one above:
# `reconcile_due_work` reads the entitlement table's `due-index`, this pass
# reads the AUTHORITY table's `pending-index`. They share nothing but the
# module and the alert plumbing, which is why `app_github_reconcile.lambda_handler`
# runs them in separate `try` blocks rather than one combined pass -- a
# failure in either must never starve the other (see that handler's
# docstring).
#
# WHAT "DUE" MEANS HERE, and why the sweep does not branch on
# `sent_generation` at all (Task 20 CARRY, progress.md): F's own
# `should_invoke_authority` gate (PF3) refuses to re-invoke the authority a
# second time once a dispatch row shows `last_reason="sent"` -- that is
# F's contract, not this sweep's. So the ONLY thing standing between a sent
# envelope that nobody ever consumed and an intent stuck forever is a sweep
# that re-invokes the authority whenever the row's OWN due time says so,
# regardless of what it last sent. Re-invoking the authority is safe to do
# blindly: step 5 of its own gate order (`app_github_authority.py`) is
# EXACTLY "already sent this generation and not yet expired -> push_due
# and skip" -- so a spurious re-invoke of a row that is still safely inside
# its sent envelope's lifetime costs nothing but one more Lambda invocation.
# ===========================================================================

#: One pass processes at most this many due rows. A `pending_query` backed by
#: a real GSI page can, in principle, hand back an unbounded backlog; without
#: a cap a single invocation of this sweep could run until the scheduling
#: Lambda's own timeout, taking every OTHER due row in the same pass down
#: with it. The next scheduled pass picks up wherever this one stopped --
#: nothing here claims one pass drains the whole backlog.
PENDING_PASS_ITEM_CAP = 200

#: TASK 22b (spec 8.1, the brief; reviewer fix round 1: replaces a deny-list).
#: THE EXHAUSTIVE SET of ``last_reason`` values a dispatch-phase row can carry
#: when the authority's own configuration-refusal exit put it there --
#: ``app_github_authority.py``'s ``_installation_refused`` (its
#: installation-resolution gate, for repository and team requests alike), which
#: passes on the reason of the ``AuthorityRefused`` that
#: ``resolve_installation`` (``authority.py``) raised. Its raise sites name
#: exactly these reasons (``organization_not_configured`` joined them with the
#: per-org allow-list). A POSITIVE ALLOWLIST, not a deny-list
#: of the "safe" values: a deny-list pages on EVERY OTHER ``last_reason``,
#: including ``authority_error`` (Task 19b's transient-fault backoff,
#: `AUTHORITY_ERROR_BACKOFF`) -- a DynamoDB blip retried a few minutes later
#: is not an operator incident, and paging on it would duplicate the existing
#: transient-fault handling and, sharing one incident key with a genuine
#: config refusal, could silence a LATER real one. ``team_unavailable`` (the
#: team list cannot be read or does not offer the team) is left out on purpose:
#: a failing team list has its own alarm, and a lasting outage ends as
#: ``dispatch_exhausted``, which pages. A configuration reason added to
#: ``resolve_installation`` without updating this set fails safe (no page, not
#: a false one) rather than paging on an unrelated future reason.
_DISPATCH_CONFIGURATION_REFUSAL_REASONS = frozenset(
    {"installation_unconfigured", "installation_organization_mismatch", "organization_not_configured"}
)

#: TASK 22b (T16-R3 CARRY). How long an APPROVAL_POST claim may sit
#: pending/ambiguous/unresolved -- gated on ``EVIDENCE#submission``'s own
#: ``submitted_at``, never on a re-annotated ``attempt_started_at`` -- before
#: this pass treats the missing prompt as an incident. Comfortably past F's
#: own first due time (``APPROVAL_FIRST_DUE`` = 2 minutes) so an ordinary,
#: still-in-flight first attempt never pages.
APPROVAL_POST_ALERT_AFTER = timedelta(minutes=10)


@dataclasses.dataclass(frozen=True)
class PendingSweepResult:
    """What one PENDING-row pass did. Mirrors `SweepResult`'s shape
    (counters, not a bare flag) for the same reason: Task 22b's alarms need
    to see the shape of the backlog."""

    processed: int = 0
    dispatched: int = 0
    nudged: int = 0
    skipped: int = 0
    errors: int = 0
    #: Rows of a kind this code does not know. Not part of ``processed``.
    unsupported: int = 0


def reconcile_pending_work(
    *,
    authority_store,
    entitlement_store: EntitlementStore,
    pending_query,
    lambda_client,
    authority_function_name: str,
    now: datetime,
    alert=None,
) -> PendingSweepResult:
    """One pass over the `PENDING` rows Task 7's sparse `pending-index` names
    as due.

    `pending_query(now)` is an ITERABLE OF INTENT IDS -- the caller (production:
    `app_github_reconcile.py`; tests: a fixture) owns paging the index itself
    (`pending_shard = "1" AND pending_due_at <= iso(now)`, following
    `LastEvaluatedKey` to exhaustion) and yielding one id per KEYS_ONLY row.
    This function then does ONE CONSISTENT re-read of each row
    (`authority_store.read_pending`) before acting -- the index is eventually
    consistent and KEYS_ONLY, so it can only ever say "go and look at this
    row", never what to do about it (the same discipline
    `reconcile_due_work`'s lease pass already follows).

    KINDS: repository and team rows are handled alike. A row of any other
    ``target_kind`` (a newer release that was rolled back may leave some) is
    left alone and counted in ``unsupported`` only: it is never the head and
    does not use up the cap. The pass still stops after twice the cap in rows
    read, because other rows may be waiting behind the backlog: it counts one
    error, logs ``pass_degraded`` (which has an alarm) and runs the starvation
    check below, as a capped pass does.

    ROUTING (spec 6.3/6.4, the brief, T16-R3/T19b CARRY):
      * `phase="dispatch"` -> invoke the authority (`Event`, no qualifier,
        the SAME shape the boundary's own `_invoke_authority_if_budget_allows`
        uses) THEN nudge F. Re-invoking the authority is always safe: its own
        gate order refuses (and merely pushes the due time) when the sent
        envelope has not yet expired.
      * `phase="approval"` -> nudge F only. F runs the approval-expiry
        transaction itself (`pending.closed_put(condition="expiry")`); this
        sweep never writes the authority table (it holds no such IAM grant --
        see the module docstring above and CLAUDE.md's binding on this task).
      * `phase="closed"`, or a row that has vanished between the index read
        and this consistent re-read -- a STALE index entry, since a `closed`
        Put removes both index attributes and there is no separate delete
        step. Skip: nothing to drive, and nudging F for an already-closed
        intent would just have it re-render a status it already rendered.

    IDEMPOTENT BY CONSTRUCTION: this function only ever INVOKES (the
    authority asynchronously, F asynchronously via `followup_nudge`) -- it
    never writes the authority table itself. Running it twice against the
    same due row before either invocation lands merely double-invokes two
    handlers that are themselves idempotent (the authority's own dispatch
    lease; F's own re-render-from-current-state).

    `alert` (TASK 22b): this pass now DOES alert, but only for the two OPEN-row
    incidents spec 8.1/the brief name -- a missing/unconfirmed approval prompt
    (`approval_post:<intent>`) and a dispatch row stuck on a configuration
    refusal (`dispatch:<intent>`). Both go through the SAME `_deduplicated`
    wrapper `reconcile_due_work` uses, keyed on `stored.intent.entitlement_key()`
    (the incident partition is per ENTITLEMENT, matching every other alert in
    this module) -- never on a bare failed-invoke/failed-nudge, which stays
    logged-and-counted-in-`errors` exactly as before: a row that merely failed
    to invoke THIS pass simply stays due and is retried next pass, which is
    not an incident in the sense the other two are.

    BOUNDED per `PENDING_PASS_ITEM_CAP`, so a `pending_query` backlog cannot
    make one invocation of the scheduled sweep run indefinitely.

    EACH ROW IS ISOLATED (TASK 22a CARRY, fix round 1, Important 5): one
    poisoned row (an `authority_store.read_pending` that raises, a
    malformed `pending_due_at` some other writer left behind) is caught,
    logged and counted into `errors` -- NEVER allowed to abort the whole
    pass and strand every OTHER due row behind it for a full sweep
    interval. This mirrors `reconcile_due_work`'s own per-entitlement
    isolation (each `_reconcile_lease`/`_reconcile_expiry` call is already
    independent there).

    HEAD-OF-LINE STARVATION (TASK 22a CARRY, fix round 1, Important 5): when
    this pass hits `PENDING_PASS_ITEM_CAP` or stops at the read limit, the FIRST
    row of a known kind that `pending_query` yielded (the oldest due, since the
    GSI sorts by `pending_due_at`) is
    compared against the head the PREVIOUS capped pass published
    (`entitlement_store.read_pending_head_status`). An UNCHANGED head across
    two consecutive capped passes means nothing ahead of it ever cleared --
    every re-drive of that one row failed identically both times, which an
    ordinary large backlog does not do (an ordinary backlog's head moves
    forward every pass). That, not "the cap was hit" alone (a large but
    healthy backlog hits the cap on every pass too, without being stuck), is
    the alerted condition.
    """
    alert = _deduplicated(alert or _default_alert, entitlement_store=entitlement_store, now=now)
    totals = PendingSweepResult()
    head_intent_id: str | None = None
    head_due_at: str | None = None
    stopped_early = False
    rows_read = 0

    for intent_id in pending_query(now):
        if totals.processed >= PENDING_PASS_ITEM_CAP:
            stopped_early = True
            break
        if rows_read >= 2 * PENDING_PASS_ITEM_CAP:
            logger.error(
                "github_jit.reconcile.unsupported_backlog rows_read=%s unsupported=%s",
                rows_read,
                totals.unsupported,
            )
            # The token the degraded-pass metric filter matches.
            logger.error("github_jit.reconcile.pass_degraded unsupported_backlog=1")
            totals = _merge_pending(totals, PendingSweepResult(errors=1))
            stopped_early = True
            break
        rows_read += 1
        try:
            # THE HEAD READ IS INSIDE THE SAME ISOLATION BOUNDARY as the row's
            # own processing below -- a poisoned HEAD row (the exact case
            # starvation detection exists for) must not ALSO break isolation
            # by raising outside the try.
            row = authority_store.read_pending(intent_id)
            if row is not None and target_kind_of(row) not in (REPOSITORY, TEAM):
                totals = _merge_pending(totals, PendingSweepResult(unsupported=1))
                continue
            if head_intent_id is None:
                head_intent_id = intent_id
                head_due_at = row.get("pending_due_at") if row else None
            row_result = _reconcile_pending_row(
                authority_store,
                row,
                pending_query_intent_id=intent_id,
                lambda_client=lambda_client,
                authority_function_name=authority_function_name,
                now=now,
                alert=alert,
            )
        except Exception as error:
            # ISOLATION: a single poisoned row must not abort the pass and
            # strand every OTHER due row behind it. Logged with BOTH the
            # exception CLASS (never the message -- this module's other
            # error logging keeps the same discipline) and the intent id, so
            # an operator can find the row without this pass ever alerting
            # on it directly (a row that keeps raising stays due and is
            # retried next pass; if it also happens to be the HEAD, the
            # starvation check below is what eventually pages on it).
            logger.error(
                "github_jit.reconcile.pending_row_failed intent_id=%s exception_class=%s",
                intent_id,
                type(error).__name__,
            )
            # A head whose read raised keeps the slot, with no due time.
            head_intent_id = head_intent_id or intent_id
            row_result = PendingSweepResult(errors=1)
        totals = _merge_pending(totals, dataclasses.replace(row_result, processed=1))

    if stopped_early and head_intent_id is not None and head_due_at is not None:
        # FIX ROUND 2 (reviewer minor): ISOLATED THE SAME WAY every per-row
        # step above already is -- a failure reading/writing the head-of-line
        # status (a throttle, a transient DynamoDB fault) must not raise OUT
        # of the whole pass. The pass's own convergence work (every row's
        # invoke/nudge above) has ALREADY happened by the time this runs, so
        # there is nothing left here to protect by letting an exception
        # propagate; there IS something to lose by doing so -- the caller
        # (`app_github_reconcile.lambda_handler`) treats ANY exception from
        # this function as "the whole pending pass failed" and re-raises it
        # into the function's own error metric, which is the correct
        # response to a genuinely broken pass but the wrong one for "the
        # starvation bookkeeping had one bad read".
        try:
            _alert_if_pending_head_starved(
                entitlement_store,
                authority_store,
                head_intent_id=head_intent_id,
                head_due_at=head_due_at,
                alert=alert,
            )
            entitlement_store.publish_pending_head_status(
                head_intent_id=head_intent_id, head_pending_due_at=head_due_at
            )
        except Exception as error:
            logger.error(
                "github_jit.reconcile.pending_head_status_failed intent_id=%s exception_class=%s",
                head_intent_id,
                type(error).__name__,
            )
            totals = _merge_pending(totals, PendingSweepResult(errors=1))

    return totals


def _alert_if_pending_head_starved(
    entitlement_store: EntitlementStore, authority_store, *, head_intent_id: str, head_due_at: str, alert
) -> None:
    """TASK 22b (fix round 1, Important 5). Compare THIS capped pass's head
    against the PREVIOUS capped pass's published head; page once per
    incident (through the same `_deduplicated` wrapper) when both the intent
    id AND its `pending_due_at` are IDENTICAL -- the id alone is not enough:
    a row that closed and was replaced at the front by ANOTHER due row that
    happens to share an id would be an impossible but not a case worth
    trusting on id alone, and comparing `pending_due_at` too is what proves
    the row's OWN due time never advanced, not merely that something with
    the same id is still at the front.

    NO PUBLISHED STATUS YET (`read_pending_head_status() is None`) is the
    first-ever capped pass, or one after a long healthy stretch this
    function never saw -- there is nothing to compare against, so no alert
    fires on the FIRST capped pass alone, only once a SECOND one shows the
    same head unmoved.
    """
    previous = entitlement_store.read_pending_head_status()
    if previous is None:
        return
    if previous.head_intent_id != head_intent_id or previous.head_pending_due_at != head_due_at:
        return
    alert(
        entitlement_key=_pending_row_entitlement_key(authority_store, head_intent_id),
        grant_id=head_intent_id,
        reason="pending_pass_head_of_line_starved",
        operator_reason="github_pending_pass_starved",
    )


def _pending_row_entitlement_key(authority_store, intent_id: str) -> str:
    """`stored.intent.entitlement_key()`, the same derivation the brief
    specifies for every alert in this pass -- the incident partition is per
    ENTITLEMENT, not per intent, matching `reconcile_due_work`'s alerts.

    FALLS BACK TO THE BARE `intent_id`, LOGGED (fix round 1 minor), when this
    pass cannot resolve the intent (an inconsistency it cannot repair by
    guessing): alerting under the intent id rather than silently skipping
    the page is still the safe direction, but a silent fallback would leave
    an operator staring at a `entitlement_key` value that looks like an
    ordinary one and never learn the intent itself could not be read.
    """
    stored = authority_store.read_intent_for_action(intent_id)
    if stored is None:
        logger.warning(
            "github_jit.reconcile.pending_entitlement_key_fallback intent_id=%s",
            intent_id,
        )
        return intent_id
    return stored.intent.entitlement_key()


def _reconcile_pending_row(
    authority_store,
    row: dict | None,
    *,
    pending_query_intent_id: str,
    lambda_client,
    authority_function_name: str,
    now: datetime,
    alert,
) -> PendingSweepResult:
    """One due row, as just re-read consistently, routed by its CURRENT phase."""
    from src.github_jit import pending as pending_mod

    if row is None or row.get("phase") == pending_mod.PHASE_CLOSED:
        # STALE INDEX READ. See `reconcile_pending_work`'s docstring: a
        # closed row has already had both index attributes removed by the
        # writer that closed it, so this can only be observed if the index
        # entry was read before that removal landed (eventual consistency)
        # or if a future caller feeds this function a key by some other
        # route. Either way there is nothing left to drive.
        return PendingSweepResult(skipped=1)

    phase = row.get("phase")
    if phase == pending_mod.PHASE_DISPATCH:
        last_reason = row.get("last_reason")
        if last_reason in _DISPATCH_CONFIGURATION_REFUSAL_REASONS:
            # TASK 22b (the brief; reviewer fix round 1): an OPEN dispatch row
            # whose last recorded reason is the authority's own
            # configuration-refusal exit (`app_github_authority.py`'s
            # `push_due(..., last_reason=refused.reason)`). UNLIKE
            # `dispatch_exhausted`/`dispatch_expired` (which CLOSE the row --
            # P5's fixed authority log token + Task 24's metric filter cover
            # those), this row stays open and due FOREVER until an operator
            # fixes the configuration, so THIS pass -- the only reader of the
            # open-row index -- is the sole reliable alert path.
            #
            # ``last_reason`` RIDES IN THE INCIDENT ``reason`` itself, not
            # just in the log line: an installation-unconfigured incident and
            # a later installation-mismatch incident on the SAME intent are
            # DIFFERENT operator causes with different fixes, and sharing one
            # incident key would let the first, already-delivered page
            # silence the second.
            alert(
                entitlement_key=_pending_row_entitlement_key(authority_store, pending_query_intent_id),
                grant_id=pending_query_intent_id,
                reason=f"pending_dispatch_configuration_refused:{last_reason}",
                operator_reason="github_dispatch_failed",
            )
        try:
            lambda_client.invoke(
                FunctionName=authority_function_name,
                InvocationType="Event",
                Payload=json.dumps({"intent_id": pending_query_intent_id}),
            )
        except Exception as error:
            logger.error(
                "github_jit.reconcile.pending_authority_invoke_failed intent_id=%s exception_class=%s",
                pending_query_intent_id,
                type(error).__name__,
            )
            return PendingSweepResult(errors=1)
        # THE ORDER MATTERS: the authority invoke happens FIRST, and the
        # nudge to F only after it (mirrors the brief's own assertion shape
        # -- one recording client, authority then boundary). A dead-lease or
        # already-sent authority invocation is always safe (its own gate
        # order refuses and re-pushes), so there is no reason to reorder
        # these to save a call.
        nudged = _nudge_followup(pending_query_intent_id, lambda_client=lambda_client)
        return PendingSweepResult(dispatched=1, nudged=1 if nudged else 0, errors=0 if nudged else 1)

    if phase == pending_mod.PHASE_APPROVAL:
        _alert_if_approval_post_missing(authority_store, pending_query_intent_id, now=now, alert=alert)
        nudged = _nudge_followup(pending_query_intent_id, lambda_client=lambda_client)
        return PendingSweepResult(nudged=1 if nudged else 0, errors=0 if nudged else 1)

    # An unrecognised phase is treated the same as stale/closed: there is no
    # routing rule for it, and guessing would risk driving a row this sweep
    # does not understand.
    return PendingSweepResult(skipped=1)


def _alert_if_approval_post_missing(authority_store, intent_id: str, *, now: datetime, alert) -> None:
    """`approval_post:<intent>` (spec 8.1, the brief): a `phase=approval` row
    that has had no `EVIDENCE#slack_approval` recorded within
    `APPROVAL_POST_ALERT_AFTER` of its OWN `EVIDENCE#submission.submitted_at`.

    THE SAME CONDITION COVERS AN `unresolved` CLAIM, DELIBERATELY (the
    brief): a claim `github_followup.py` gave up searching for
    (`unresolved=True` on the claim row, `github_jit.followup.
    approval_post_unresolved` already logged there) never records
    `slack_approval` either, so it is invisible to `read_evidence` and
    reaches THIS exact same branch -- no separate read of the followup
    claim's own `unresolved` flag is needed, and this pass holds no grant on
    whatever table that claim lives in.

    GATED ON THE ROW STILL BEING IN THE APPROVAL PHASE (T16-R3 CARRY): a row
    that has moved on (approved, denied, expired) is not this incident, and
    `read_pending`'s caller already checked `phase == PHASE_APPROVAL` before
    calling this -- re-read here anyway is unnecessary since this function
    runs inside the SAME pass, immediately after that check, with nothing in
    between that could move the row.

    `submitted_at` MISSING (no `EVIDENCE#submission` at all) is a distinct,
    worse invariant violation than "just not old enough yet" -- but is left
    to `not_submitted`'s own existing handling (the authority's own STEP 2)
    rather than guessed at here; this function simply does not alert when it
    cannot establish an age, which is the safe direction (never a false
    page, at the cost of a missed one that a separate structural gap would
    already need its own fix for).
    """
    submission = authority_store.read_evidence(intent_id, "submission")
    submitted_at_raw = submission.get("submitted_at") if submission else None
    if not submitted_at_raw:
        return
    submitted_at = datetime.fromisoformat(str(submitted_at_raw))
    if now - submitted_at < APPROVAL_POST_ALERT_AFTER:
        return
    if authority_store.read_evidence(intent_id, "slack_approval") is not None:
        return
    alert(
        entitlement_key=_pending_row_entitlement_key(authority_store, intent_id),
        grant_id=intent_id,
        reason="pending_approval_post_missing",
        operator_reason="github_approval_post_failed",
    )


def _nudge_followup(intent_id: str, *, lambda_client=None) -> bool:
    """`followup_nudge.nudge`, called THROUGH THE MODULE (PF13, binding call
    style) so a test can `monkeypatch.setattr(followup_nudge, "nudge", ...)`
    and intercept this call the same way it intercepts every other caller's.

    `lambda_client` is threaded through so a test's single recording fake
    sees BOTH the authority invoke and the follow-up nudge on one client, in
    the order they actually happened -- production passes its own real
    client the same way every other `nudge` caller does.
    """
    from src.github_jit import followup_nudge

    return followup_nudge.nudge(intent_id, lambda_client=lambda_client)


def _merge_pending(left: PendingSweepResult, right: PendingSweepResult) -> PendingSweepResult:
    return PendingSweepResult(
        processed=left.processed + right.processed,
        dispatched=left.dispatched + right.dispatched,
        nudged=left.nudged + right.nudged,
        skipped=left.skipped + right.skipped,
        errors=left.errors + right.errors,
        unsupported=left.unsupported + right.unsupported,
    )


__all__ = [
    "ABANDONED_BEFORE_CALL",
    "CLEANUP_REDRIVEN",
    "HAND_OFF_FAILED",
    "OVERDUE_EXPIRY",
    "PENDING_PASS_ITEM_CAP",
    "UNCERTAIN_CALL_QUARANTINED",
    "PendingSweepResult",
    "SweepResult",
    "reconcile_due_work",
    "reconcile_pending_work",
]
