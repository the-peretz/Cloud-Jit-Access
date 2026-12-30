"""Task 18: TAKING ACCESS AWAY, AND LEAVING THE PERSON EXACTLY AS WE FOUND THEM.

Task 15 captured what access a person already had. Task 17 granted temporary
access on top. This module removes the temporary part -- and the whole design
turns on ONE rule:

    RECOMPUTE THE STRONGEST REMAINING UNEXPIRED DIRECT ROLE AND **PUT** IT.
    **DELETE** ONLY WHEN THE BASELINE WAS PROVEN ABSENT AND THE RECOMPUTED
    TARGET IS ``None``.

Never on the strength of a missing membership, a ``204``, or a ``404``. Get it
wrong and this system permanently deletes access it never granted.

``models.desired_direct_role`` IS THE AUTHORITY on precedence and is not
reimplemented here. It raises ``baseline_unresolved`` when the baseline is not
known, and otherwise returns the maximum of the baseline role and every
unexpired unrevoked grant by ``ROLE_ORDER``. That is the same helper the grant
path's already-sufficient check uses, so "sufficient" there and "restore to"
here cannot drift.

THE ORDER, AND WHY EACH STEP IS WHERE IT IS
--------------------------------------------
 1. **Read the grant row FIRST, and stop if it is already revoked.** The
    idempotency key is the GRANT, not the operation state. A manual
    cancellation's original schedule still fires later (``ActionAfterCompletion
    = DELETE`` self-cleans only when it fires), and by then the entitlement may
    be ACTIVE for a DIFFERENT grant. Opening an operation on that would take a
    live follow-on lease hostage.
 2. **Claim the operation** -- ``begin_operation`` with a DETERMINISTIC nonce,
    so a redelivery replays instead of starting a second cleanup. This is what
    marks the revocation durably BEFORE any GitHub call, and it is also the
    broker's entire authority: ``REVOCATION_PENDING`` is what the revoke lane
    checks and nothing else.
 3. **Mint the scoped token** over the REVOKE lane and build ONE client.
 4. **Re-resolve the saved numeric id to a CURRENT login.**
 5. **Compute the target** from the stored baseline and the surviving grants.
 6. **Pre-read the live direct role and COMPARE it** -- against EXPECTED-LIVE,
    not against the target.
 7. **PUT the target, or DELETE when it is ``None``.**
 8. **Verify independently, on the DIRECT view only.**
 9. **Settle the grant and the operation in ONE transaction.**

WHAT IS COMPARED AT STEP 6, AND WHY IT IS NOT THE TARGET
----------------------------------------------------------
Task 17 took a pre-write read and DISCARDED it, so an out-of-band ``admin``
was silently downgraded. The symmetric bug here is worse: it DELETES. But the
comparison has to be against the right thing.

    ``expected_live = max(target, role_of_the_grant_being_revoked)``

* Comparing against ``target`` alone would make EVERY OVERLAPPING LEASE look
  like drift -- at the admin deadline the live role is legitimately still
  ``admin`` while the target is ``write``.
* Comparing against ``baseline.direct_role`` alone is the defect Task 17
  fixed, from the other direction.

``pre != expected_live`` is DRIFT and REFUSES. One refusal covers three real
conditions -- an out-of-band elevation, an out-of-band downgrade, and a
membership already stripped by hand -- and that is deliberate: what the drift
MEANS is not knowable from here, and writing over it destroys the evidence.
"Never mark expired on the strength of a missing membership" falls out of this
rather than being a special case.

VERIFICATION IS **DIRECT-ONLY**, AND THAT IS NOT AN OMISSION
--------------------------------------------------------------
``get_collaborator_permission`` returns the HIGHEST EFFECTIVE role and is
never called here. INHERITED REMAINING ACCESS IS NOT A FAILURE: expiry removes
the managed DIRECT assignment, not every source of effective access. Requiring
effective access to drop would make every team-inherited user permanently
un-expirable -- and would eventually push someone to delete the team grant to
make the check pass.

WHAT NEVER BECOMES TERMINAL
-----------------------------
A failed revocation leaves managed access LIVE, so it never becomes ``FAILED``
(the model refuses ``FAILED`` + ``UNKNOWN`` outright). It stays
``REVOCATION_PENDING`` with ``manual_review``, its due-index entry intact, and
an operator alert -- which is what the sweep re-finds.

THE REVOKE LANE AND ``members:read``
--------------------------------------
This module NEVER calls ``resolve_identity_fresh``. That resolver enumerates
organization SAML external identities. A DEPARTED member has no external
identity left, so the call would block exactly when cleanup matters most:
Task 15's rule that no non-success read may yield an ABSENT baseline would
convert that failure into a PERMANENTLY STUCK LEASE: access that never ends,
arriving through the one call meant to identify who to remove it from.
(The revoke token DOES hold ``members:read`` since 2026-10-08 -- see
``BASELINE_READ_PERMISSIONS`` -- but only so the direct-collaborator walk reads
``permissionSources``; this module still never enumerates identities.)

``client.get_user_by_id`` resolves the saved immutable id instead, over
``metadata: read``. See the task report for the full answer.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import re
from collections.abc import Mapping
from datetime import datetime, timedelta
from functools import partial

from botocore.exceptions import ClientError

from src.github_jit.baseline import observe_direct_baseline
from src.github_jit.client import CallOutcome, GitHubApiClient
from src.github_jit.config import GitHubJitConfig
from src.github_jit.entitlement_store import (
    EntitlementStore,
    EntitlementStoreError,
    OperationInFlight,
    blocked_by_stale,
)
from src.github_jit.incidents import _deduplicated
from src.github_jit.models import (
    ROLE_ORDER,
    OperationLifecycleState,
    ProviderOutcome,
    desired_direct_role,
)
from src.github_jit.operation_ids import revoke_operation_nonce

logger = logging.getLogger(__name__)


@dataclasses.dataclass(frozen=True)
class RevokeResult:
    """The worker's verdict.

    * ``"revoked"``         -- the target role is in place and VERIFIED. The
      only success.
    * ``"already_revoked"`` -- a replay. Nothing was said to GitHub.
    * ``"pending"``         -- cleanup did not complete. The operation stays
      ``REVOCATION_PENDING`` with its due-index entry, and an operator was
      alerted. There is deliberately NO ``"failed"``: a failed revocation
      leaves access live and must never look resolved.
    """

    outcome: str
    reason: str | None = None
    grant_id: str | None = None
    entitlement_key: str | None = None
    target_role: str | None = None

    @property
    def wrote_to_github(self) -> bool:
        return self.outcome in {"revoked", "pending"}


def _stronger(left: str | None, right: str | None) -> str | None:
    """The stronger of two roles on the SHARED ordering, ``None`` meaning
    "no direct role". Never a string comparison."""
    if left is None:
        return right
    if right is None:
        return left
    return max(left, right, key=ROLE_ORDER.index)


def execute_revoke(
    *,
    entitlement_key: str,
    grant_id: str,
    entitlement_store: EntitlementStore,
    lambda_client,
    broker_function_name: str,
    organization_logins: Mapping[str, str],
    config: GitHubJitConfig,
    worker_id: str,
    invocation_deadline: datetime,
    now: datetime,
    opener=None,
    alert=None,
    cancel_first: bool = False,
    cancellation_reason: str = "manual_revoke",
) -> RevokeResult:
    """Revoke ONE managed grant. See the module docstring for the order.

    ``cancel_first`` is the DEPARTURE-CLEANUP entry (SCIM de-provisioning,
    manual revocation): before anything else, the lease is TRUNCATED
    (``expires_at := now``) so it is no longer in ``desired_direct_role``'s
    unexpired set and is DUE NOW in the index. That is the brief's "mark
    cancellation irrevocably BEFORE cleanup" -- if the GitHub call then fails,
    the cancellation still stands and the sweep re-drives it, rather than the
    lease quietly running on to its original deadline.

    IT DEFAULTS TO FALSE, and that is the safe default: for an ordinary expiry
    the DEADLINE is the authority, and letting a replayed expiry message
    truncate a lease would let it end a different, still-valid grant early.

    Every AWS client is a parameter; nothing here constructs one, reads a
    credential, or assumes a role.
    """
    alert = alert or partial(_default_alert, entitlement_store=entitlement_store, now=now)

    def _pending(
        reason: str,
        *,
        target_role: str | None = None,
        outcome: ProviderOutcome = ProviderOutcome.NOT_ATTEMPTED,
        manual_review: bool = True,
    ) -> RevokeResult:
        """Cleanup did not complete. STAYS REVOCATION_PENDING WITH ITS
        DUE-INDEX ENTRY -- the grant row's due attributes are untouched by
        every path that reaches here, so the sweep re-finds it -- plus an
        operator alert. Never terminal: managed access may still be live.

        ``outcome`` DEFAULTS TO ``NOT_ATTEMPTED`` and every caller downstream
        of the write passes ``UNKNOWN`` explicitly. The distinction is Task
        3's Critical 1 seen from this side: ``NOT_ATTEMPTED`` means no
        provider call happened AT ALL, ``UNKNOWN`` that one was made and its
        effect is not established. Recording UNKNOWN for a refusal that never
        reached GitHub would tell Task 19 to quarantine a mutation that
        provably never occurred; recording NOT_ATTEMPTED after a real DELETE
        would claim innocence a timed-out call has not earned.
        """
        logger.error(
            "github_jit.revoke.pending entitlement_key=%s grant_id=%s reason=%s",
            entitlement_key,
            grant_id,
            reason,
        )
        _flag_for_review(
            entitlement_store,
            entitlement_key=entitlement_key,
            reason=reason,
            outcome=outcome,
            now=now,
        )
        alert(entitlement_key=entitlement_key, grant_id=grant_id, reason=reason)
        return RevokeResult(
            "pending", reason=reason, grant_id=grant_id, entitlement_key=entitlement_key, target_role=target_role
        )

    # -- 1. THE GRANT ROW IS THE IDEMPOTENCY KEY, AND IT IS READ FIRST -----
    # BEFORE any operation is opened. A manual cancellation's original
    # schedule still fires later, and by then this entitlement may be ACTIVE
    # for a DIFFERENT grant -- opening an operation on that would take a live
    # follow-on lease hostage for a grant that is already finished.
    grants = entitlement_store.read_active_grants_for_action(entitlement_key)
    target_grant = next((grant for grant in grants if grant.grant_id == grant_id), None)
    if target_grant is None:
        # Not "proceed anyway". Nothing names what to revoke, and the role a
        # revocation would restore is not computable without it.
        return RevokeResult("pending", reason="grant_not_found", grant_id=grant_id, entitlement_key=entitlement_key)
    if target_grant.revoked:
        logger.info(
            "github_jit.revoke.replay entitlement_key=%s grant_id=%s",
            entitlement_key,
            grant_id,
        )
        return RevokeResult("already_revoked", grant_id=grant_id, entitlement_key=entitlement_key)

    # -- 1b. DEPARTURE CLEANUP: MARK THE CANCELLATION, IRREVOCABLY, FIRST ---
    # Before the due check below (which the still-running lease would
    # otherwise fail) and before any GitHub call. The truncation is what makes
    # the cancellation durable: if everything after this dies, the grant is
    # already out of the desired-role computation and already due in the
    # index, so the sweep finishes the job.
    if cancel_first:
        try:
            entitlement_store.cancel_grant(entitlement_key, grant_id, now=now, reason=cancellation_reason)
        except EntitlementStoreError as error:
            # A grant that is already revoked or already expired is refused
            # here, and both are fine: the desired-role computation ALREADY
            # excludes it, which is everything the mark promises. Re-read
            # below rather than trusting this exception's class.
            logger.info(
                "github_jit.revoke.cancel_noop entitlement_key=%s grant_id=%s error=%s",
                entitlement_key,
                grant_id,
                type(error).__name__,
            )
        # RE-READ, so every later step sees the truncated deadline rather than
        # the stale in-memory copy captured before the write.
        grants = entitlement_store.read_active_grants_for_action(entitlement_key)
        target_grant = next((grant for grant in grants if grant.grant_id == grant_id), None)
        if target_grant is None:  # pragma: no cover - the row cannot vanish mid-invocation
            return RevokeResult("pending", reason="grant_not_found", grant_id=grant_id, entitlement_key=entitlement_key)

    # THE MESSAGE IS NOT THE AUTHORITY -- THE DURABLE MARK IS.
    #
    # Without this, a delivery naming an unexpired, uncancelled grant would
    # revoke it EARLY, and the revoke queue is reachable by anything holding
    # SendMessage on it. With it, ``cancel_grant``'s truncation
    # (``expires_at := now``) is the ONLY route to early revocation -- which is
    # precisely the brief's "mark cancellation irrevocably BEFORE cleanup".
    #
    # The clock allowance is the same one every other deadline comparison in
    # this feature uses: EventBridge may fire fractionally early, and refusing
    # a legitimately-due expiry over sub-second skew would strand the lease.
    #
    # BEFORE ``begin_operation``, deliberately: a spurious delivery must not
    # take an ACTIVE entitlement's operation row hostage.
    if target_grant.expires_at > now + timedelta(seconds=config.clock_allowance_seconds):
        logger.warning(
            "github_jit.revoke.not_due entitlement_key=%s grant_id=%s expires_at=%s",
            entitlement_key,
            grant_id,
            target_grant.expires_at.isoformat(),
        )
        return RevokeResult("pending", reason="grant_not_due", grant_id=grant_id, entitlement_key=entitlement_key)

    # -- 2. CLAIM THE OPERATION -- THE DURABLE MARK, BEFORE ANY CLEANUP ----
    # This is also the broker's ENTIRE authority: the revoke lane checks
    # REVOCATION_PENDING and nothing else (no cancellation check, no deadline,
    # no envelope -- all of which are expired or set by the time cleanup is
    # due). So the transition must land before the token is requested.
    try:
        begun = entitlement_store.begin_operation(
            entitlement_key,
            operation_id=f"op_{revoke_operation_nonce(grant_id)}",
            nonce=revoke_operation_nonce(grant_id),
            state=OperationLifecycleState.REVOCATION_PENDING,
            now=now,
            lease_owner=worker_id,
            lease_expires_at=invocation_deadline,
        )
    except OperationInFlight as blocked:
        # Serializing is the point, so this is not retried into a concurrent
        # cleanup. But a blocker with no live lease that nothing will release
        # (a stranded grant row) refuses this revoke on EVERY delivery, and an
        # overdue grant stays live past its expiry with no other signal. That
        # case is logged at ERROR under a fixed token a metric filter keys on.
        current = blocked.current
        if blocked_by_stale(current, now):
            logger.error(
                "github_jit.revoke.blocked_by_stale_operation entitlement_key=%s grant_id=%s "
                "blocking_operation_id=%s state=%s outcome=%s manual_review=%s lease=%s age_s=%d",
                entitlement_key,
                grant_id,
                current.operation_id,
                current.state.value,
                current.outcome.value,
                current.manual_review,
                "absent" if current.lease_expires_at is None else "expired",
                int((now - current.updated_at).total_seconds()),
            )
        else:
            logger.warning("github_jit.revoke.not_serializable error=%s", type(blocked).__name__)
        return RevokeResult("pending", reason="operation_in_flight", grant_id=grant_id, entitlement_key=entitlement_key)
    except EntitlementStoreError as error:
        # Any other store refusal while opening the operation.
        logger.warning("github_jit.revoke.not_serializable error=%s", type(error).__name__)
        return RevokeResult("pending", reason="operation_in_flight", grant_id=grant_id, entitlement_key=entitlement_key)

    if not begun.created:
        # A REDELIVERY OBSERVES; IT DOES NOT ACT -- UNLESS THE PREVIOUS
        # ATTEMPT PROVABLY GAVE UP.
        #
        # WITHOUT THE RESUMPTION BELOW, "STAYS PENDING FOR THE SWEEP" IS AN
        # EMPTY PROMISE. A pending revocation is ACKed, so its SQS message is
        # deleted; the operation is left REVOCATION_PENDING with a
        # deterministic nonce already consumed. Every later delivery then hits
        # a dead end -- the same nonce replays here, and a different nonce is
        # refused by ``begin_operation`` because REVOCATION_PENDING is an
        # in-flight state. No role holds DeleteItem to clear the marker, so
        # nothing could ever finish the cleanup.
        #
        # ABANDONMENT HAS **TWO** SIGNATURES, and an earlier cut of this
        # predicate saw only one:
        #
        #  (a) A PREVIOUS ATTEMPT GAVE UP. ``manual_review`` says it reached a
        #      verdict and stopped, and ``_flag_for_review`` released the
        #      lease -- so ``lease_owner is None``. Both are needed:
        #      manual_review alone would run a second worker alongside a live
        #      one (the double-execution the nonce exists to prevent), and no
        #      lease alone would treat a freshly-claimed operation as dead.
        #
        #  (b) A WORKER CRASHED. It died after ``begin_operation`` and before
        #      any verdict, so ``manual_review`` IS STILL FALSE and the
        #      ``lease_owner`` it wrote is never cleared by anything. Signature
        #      (a) can never match it, and the redelivery used to return
        #      ``redelivery_observed`` DIRECTLY -- bypassing ``_pending``, so
        #      no flag and NO ALERT -- and then get ACKed. Managed access
        #      lingering past expiry with nothing anywhere pointing at it:
        #      the worst shape this module can produce.
        #
        # ``lease_expires_at`` is what separates a dead holder from a live
        # one. It was written on every claim and, until this fix, READ BY
        # NOTHING. A lease in the PAST means its holder is gone -- the same
        # signal Task 19 quarantines grants on.
        previous = begun.operation
        gave_up = previous.manual_review and previous.lease_owner is None
        lease_dead = previous.lease_expires_at is not None and previous.lease_expires_at <= now
        # A LIVE holder: a lease exists AND its deadline has not passed. Not
        # simply ``not lease_dead`` -- an ABSENT lease is not a live one, and
        # conflating them would deny the flag to the very rows that need it.
        lease_live = previous.lease_expires_at is not None and previous.lease_expires_at > now
        resumable = previous.state is OperationLifecycleState.REVOCATION_PENDING and (gave_up or lease_dead)
        if not resumable:
            # NOT ALERTED-AND-FLAGGED UNIFORMLY -- SPLIT ON WHETHER A LIVE
            # WORKER HOLDS THE LEASE, because ``_pending`` WRITES.
            #
            # ``_pending`` calls ``_flag_for_review`` -> ``advance_generation``
            # with no lease argument, which takes the store's "no lease held"
            # branch: it REMOVEs ``lease_owner``/``lease_expires_at`` and bumps
            # the generation. Against a redelivery arriving while a worker is
            # STILL ALIVE that STRIPS THE LIVE LEASE -- and the next delivery
            # then matches the gave-up signature and writes to GitHub
            # alongside that worker. Exactly the double-execution the nonce
            # exists to prevent, introduced by the very call added to make
            # this path visible.
            #
            # Passing the existing lease through would not fix it either: the
            # generation bump alone fences the live worker out of its own
            # settle.
            #
            # A LIVE LEASE THEREFORE GETS AN ALERT AND NO ROW WRITE AT ALL.
            # There is nothing to record: the operation is already claimed,
            # already in flight, and the only thing missing is operator
            # visibility. A DEAD or ABSENT lease has no holder to disturb, so
            # it keeps the full ``_pending`` treatment.
            if lease_live:
                logger.warning(
                    "github_jit.revoke.redelivery_observed_live_lease entitlement_key=%s owner=%s",
                    entitlement_key,
                    previous.lease_owner,
                )
                alert(entitlement_key=entitlement_key, grant_id=grant_id, reason="redelivery_observed")
                return RevokeResult(
                    "pending",
                    reason="redelivery_observed",
                    grant_id=grant_id,
                    entitlement_key=entitlement_key,
                )
            return _pending("redelivery_observed", outcome=previous.outcome)
        # RE-TAKE THE LEASE under the stored generation, so a concurrent
        # resumer loses the race at DynamoDB rather than in application code.
        try:
            resumed = entitlement_store.advance_generation(
                entitlement_key,
                operation_id=previous.operation_id,
                expected_generation=previous.generation,
                state=OperationLifecycleState.REVOCATION_PENDING,
                outcome=ProviderOutcome.NOT_ATTEMPTED,
                now=now,
                lease_owner=worker_id,
                lease_expires_at=invocation_deadline,
            )
        except EntitlementStoreError as error:
            # A DISTINCT REASON, not ``redelivery_observed``. Two deliveries
            # raced to resume the same abandoned attempt and this one lost the
            # conditional write -- so a resumption IS under way, which is the
            # opposite situation from observing a live lease, even though both
            # decline to act. One reason string covering two conditions that
            # alert differently is a debugging trap: an operator reading
            # ``redelivery_observed`` could not tell which happened.
            #
            # No alert: the WINNER of the race is now running, so there is
            # nothing stuck and nobody to page.
            logger.warning("github_jit.revoke.resume_lost error=%s", type(error).__name__)
            return RevokeResult(
                "pending", reason="resume_race_lost", grant_id=grant_id, entitlement_key=entitlement_key
            )
        logger.info(
            "github_jit.revoke.resumed_abandoned_cleanup entitlement_key=%s grant_id=%s",
            entitlement_key,
            grant_id,
        )
        begun = dataclasses.replace(begun, operation=resumed)

    # READ AFTER the resume branch, never before: a resumption ADVANCES the
    # generation, and fencing later writes on the pre-resume number would lose
    # every conditional write to a StaleGeneration.
    generation = begun.operation.generation

    # THE LOGIN IS THE KEY'S ORG, from config. An org that is no longer
    # configured STAYS REVOCATION_PENDING (flagged and alerted, due-index entry
    # intact) so the sweep re-drives it once the org is back. Never dropped,
    # never marked done, and no token is minted for it.
    organization_login = organization_logins.get(entitlement_key.split("/")[0])
    if organization_login is None:
        return _pending("organization_not_configured")

    # -- 3. THE SCOPED TOKEN, AND EXACTLY ONE CLIENT -----------------------
    # THE LANE IS THE ENDPOINT -- fixed by WHICH function is invoked, never by
    # a payload field. The event carries an identifier and nothing else.
    issued = _mint(lambda_client, broker_function_name=broker_function_name, entitlement_key=entitlement_key)
    if issued is None:
        return _pending("broker_unavailable")
    if issued.get("outcome") != "issued":
        # The broker NEVER raises for a refusal, so branching on the outcome
        # is the only correct read. The reason is a fixed code.
        return _pending(f"broker_{issued.get('reason', 'refused')}")
    installation_token = issued.get("token")
    if not isinstance(installation_token, str) or not installation_token:
        return _pending("broker_token_missing")

    # ONE CLIENT PER INVOCATION: the deadline budget is anchored HERE, once.
    # The token is never stored on this module and never logged.
    client = GitHubApiClient(config=config, token=installation_token, opener=opener)

    # -- 4. RE-RESOLVE THE SAVED STABLE ID TO A CURRENT LOGIN --------------
    # The brief: "Re-resolve saved stable IDs even after identity-mapping
    # deletion." Both the GraphQL filter and the REST path address a user by
    # LOGIN, and a login is renameable -- a stale one produces a FALSE ABSENT
    # from the walk and a 404 from the write.
    login = _resolve_login(client, entitlement_key=entitlement_key)
    if login is None:
        if _account_is_gone(client, entitlement_key=entitlement_key, organization_login=organization_login):
            # Nothing is left to remove, and there is no login to address.
            return _settle(
                entitlement_store,
                entitlement_key=entitlement_key,
                grant_id=grant_id,
                generation=generation,
                surviving=[grant for grant in grants if grant.grant_id != grant_id],
                now=now,
                reason="account_gone",
                target=None,
                pending=_pending,
            )
        # A 404 is UNKNOWN. Falling back to a stored login would address
        # whoever holds that NAME today, possibly a different person.
        return _pending("identity_unresolvable")

    # THE REPOSITORY, RESOLVED BY ITS IMMUTABLE ID. The message carries only
    # the entitlement key, whose middle segment is the repository id; the
    # NAME the write endpoints need is current state, so it is read now.
    repository = _resolve_repository(client, entitlement_key=entitlement_key, organization_login=organization_login)
    if repository is None:
        return _pending("repository_unresolvable")
    repository_name, repository_node_id = repository

    # -- 5. THE TARGET: THE STRONGEST REMAINING UNEXPIRED DIRECT ROLE ------
    baseline = entitlement_store.read_baseline_for_action(entitlement_key)
    if baseline is None:
        # NOT an absence. ``read_baseline_for_action`` returns None when
        # NOTHING is saved -- no history at all -- and collapsing that into
        # "no access" is the single most dangerous move available here.
        return _pending("baseline_missing")
    if not baseline.known:
        # ``desired_direct_role`` would raise. An unresolved baseline means
        # expiry has nothing to restore TO, so acting would make the guess
        # permanent.
        return _pending("baseline_unresolved")

    # THE GRANT BEING REVOKED IS EXCLUDED BY IDENTITY, not by trusting its
    # deadline: a MANUAL cancellation is revoked before its ``expires_at``
    # (``cancel_grant`` truncates it, but a caller may also reach here at the
    # instant of truncation), so filtering on time alone could keep it.
    surviving = [grant for grant in grants if grant.grant_id != grant_id]
    target = desired_direct_role(baseline, surviving, now)

    # -- 6. THE PRE-WRITE COMPARISON ---------------------------------------
    pre = observe_direct_baseline(
        client=client,
        repository_node_id=repository_node_id,
        github_user_id=_user_id_from(entitlement_key),
        github_login=login,
        now=now,
    )
    if not pre.known:
        logger.warning(
            "github_jit.revoke.pre_write_state_unknown entitlement_key=%s reason=%s", entitlement_key, pre.reason
        )
        return _pending("pre_write_state_unknown", target_role=target)

    # ALREADY AT THE TARGET -- CHECKED FIRST, AND THE ORDER IS LOAD-BEARING.
    #
    # The live role equals what this revocation is trying to achieve, so there
    # is NOTHING TO DO: a PUT would be a no-op and a DELETE would be
    # catastrophic. Two very different situations arrive here:
    #
    #  * a WEAKER lease expiring under a stronger one (the ordinary overlap);
    #  * TWO OVERDUE SIBLINGS. A user holds ONE direct role, so the first
    #    delivery's write already produced the second's target too. Below the
    #    drift check this read as ``pre_write_state_drifted`` and the second
    #    lease was refused FOREVER -- re-driving gave the same answer while
    #    its access was in fact already gone. A sweep backlog or a deprovision
    #    cancelling both leases at once produces it routinely.
    #
    # THIS IS NOT A HOLE IN "NEVER ON A MISSING MEMBERSHIP ALONE". Reaching
    # here needs a COMPLETE direct-role walk (never a 204 or a 404 -- those
    # are UNKNOWN and refused above) AND a target that the walk already
    # matches. When the target is None that means the baseline was proven
    # ABSENT, so there is nothing to restore and nothing to destroy. An
    # out-of-band elevation still fails the check below, because ``admin``
    # does not equal a ``read`` target.
    if pre.direct_role == target:
        return _settle(
            entitlement_store,
            entitlement_key=entitlement_key,
            grant_id=grant_id,
            generation=generation,
            surviving=surviving,
            now=now,
            reason="already_at_target",
            target=target,
            pending=_pending,
        )

    # -- 6b. THE DRIFT CHECK -----------------------------------------------
    # EXPECTED-LIVE, not the target: the grant being revoked is still in force
    # at this instant, so the live role legitimately includes it. Comparing
    # against the target alone would make every overlapping lease read as
    # drift and refuse every second expiry.
    expected_live = _stronger(target, target_grant.role)
    if pre.direct_role != expected_live:
        # REFUSED, NOT RECONCILED. What the drift means -- a hand grant, a
        # competing tool, a membership stripped by hand -- is not knowable
        # from here, and writing over it would destroy the evidence. This is
        # also where "never mark expired on a missing membership alone"
        # lands: an absent pre-read against a still-expected role is drift.
        logger.error(
            "github_jit.revoke.pre_write_drift entitlement_key=%s expected=%s observed=%s",
            entitlement_key,
            expected_live,
            pre.direct_role,
        )
        # TASK 19. SUSPEND NEW GRANTS, the same spec section 6 clause the
        # grant lane applies to its own drift check. Cleanup is NOT
        # suspended: ``_refuse_grant_admission`` gates GRANT_PENDING only, so
        # this operation stays revocation-pending and re-drivable -- freezing
        # cleanup would strand exactly the access the drift makes worrying.
        #
        # BEFORE ``_pending``, and that order is load-bearing: ``_pending``
        # runs ``_flag_for_review`` -> ``advance_generation``, which BUMPS THE
        # GENERATION, and ``freeze_entitlement`` fences on the generation this
        # frame is holding. Reversed, the freeze would lose its conditional
        # write every time.
        try:
            entitlement_store.freeze_entitlement(
                entitlement_key,
                expected_generation=generation,
                now=now,
                reason="pre_write_state_drifted",
            )
        except (EntitlementStoreError, ClientError) as error:
            logger.warning(
                "github_jit.revoke.freeze_failed entitlement_key=%s error=%s",
                entitlement_key,
                type(error).__name__,
            )
        return _pending("pre_write_state_drifted", target_role=target)

    # -- 7. WRITE, OR DELETE ONLY ON A PROVEN ABSENCE ----------------------
    if target is None:
        # THE ONLY ROUTE TO A DELETE. Reachable only because the baseline is
        # KNOWN ABSENT (an UNKNOWN one raised above) and no unexpired managed
        # grant survives.
        result = client.delete_collaborator(owner=organization_login, repo=repository_name, username=login)
    else:
        result = client.put_collaborator_permission(
            owner=organization_login, repo=repository_name, username=login, role=target
        )

    if result.outcome is not CallOutcome.SUCCESS:
        # A DEFINITE_REJECTION is definite about the REQUEST, never the STATE;
        # an UNKNOWN may have applied remotely. Neither is retried and neither
        # is undone -- and neither is terminal, because managed access may
        # still be live.
        # POST-WRITE: the call WAS made. A DEFINITE_REJECTION is definite
        # about the request and an UNKNOWN may have applied remotely, and
        # neither is a state this worker established -- so both are recorded
        # as UNKNOWN rather than as "nothing happened".
        return _pending(result.reason or result.outcome.value, target_role=target, outcome=ProviderOutcome.UNKNOWN)

    # -- 8. INDEPENDENT VERIFICATION, ON THE DIRECT VIEW ONLY --------------
    # A 204 is IDEMPOTENCY, not proof: DELETE answers the same way when the
    # user was never a direct collaborator. The EFFECTIVE endpoint is NEVER
    # consulted -- inherited access surviving is expected, not a failure.
    verified = observe_direct_baseline(
        client=client,
        repository_node_id=repository_node_id,
        github_user_id=_user_id_from(entitlement_key),
        github_login=login,
        now=now,
    )
    if not verified.known:
        logger.warning(
            "github_jit.revoke.verification_unresolved entitlement_key=%s reason=%s", entitlement_key, verified.reason
        )
        return _pending("verification_unresolved", target_role=target, outcome=ProviderOutcome.UNKNOWN)
    if verified.direct_role != target:
        logger.error(
            "github_jit.revoke.verification_mismatch entitlement_key=%s observed=%s target=%s",
            entitlement_key,
            verified.direct_role,
            target,
        )
        return _pending("verification_mismatch", target_role=target, outcome=ProviderOutcome.UNKNOWN)

    # -- 9. SETTLE THE GRANT AND THE OPERATION IN ONE TRANSACTION ----------
    return _settle(
        entitlement_store,
        entitlement_key=entitlement_key,
        grant_id=grant_id,
        generation=generation,
        surviving=surviving,
        now=now,
        reason=None,
        target=target,
        pending=_pending,
    )


def _settle(
    entitlement_store: EntitlementStore,
    *,
    entitlement_key: str,
    grant_id: str,
    generation: int,
    surviving,
    now: datetime,
    reason: str | None,
    target: str | None,
    pending,
) -> RevokeResult:
    """Flag the grant and resolve the operation ATOMICALLY.

    The resolution depends on whether a managed lease survives:

    * one does -- back to ACTIVE, naming it so the store can CONDITION-CHECK
      that it is still unrevoked, unexpired and in the due index. The
      entitlement must stay sweepable.
    * none does -- EXPIRED, and the operation's lease and due attributes go.

    Two writes instead of one would leave a window in which the operation
    reads terminal while a live grant sits outside the due index.
    """
    survivor = next(
        (grant for grant in surviving if not grant.revoked and grant.expires_at > now),
        None,
    )
    try:
        if survivor is not None:
            entitlement_store.revoke_grant(
                entitlement_key,
                grant_id,
                expected_generation=generation,
                now=now,
                resolve_to=OperationLifecycleState.ACTIVE,
                surviving_grant_id=survivor.grant_id,
            )
        else:
            entitlement_store.revoke_grant(
                entitlement_key,
                grant_id,
                expected_generation=generation,
                now=now,
                resolve_to=OperationLifecycleState.EXPIRED,
            )
    except (EntitlementStoreError, ClientError) as error:
        # THE ROLE IS ALREADY CORRECT ON GITHUB but the record did not land.
        # Pending, and emphatically not undone: re-writing the role from here
        # would act on a state nobody has established.
        logger.error(
            "github_jit.revoke.settle_failed entitlement_key=%s grant_id=%s error=%s",
            entitlement_key,
            grant_id,
            type(error).__name__,
        )
        # OBSERVED_SUCCESS, and that is not optimism: this point is reached
        # only AFTER the independent direct re-read confirmed the target role
        # is in place. GitHub is correct; only the RECORD did not land. Saying
        # UNKNOWN here would send Task 19 to quarantine a mutation that has
        # already been verified.
        return pending("settle_failed", target_role=target, outcome=ProviderOutcome.OBSERVED_SUCCESS)

    logger.info(
        "github_jit.revoke.revoked entitlement_key=%s grant_id=%s target=%s reason=%s",
        entitlement_key,
        grant_id,
        target,
        reason,
    )
    return RevokeResult(
        "revoked", reason=reason, grant_id=grant_id, entitlement_key=entitlement_key, target_role=target
    )


def _flag_for_review(
    entitlement_store: EntitlementStore,
    *,
    entitlement_key: str,
    reason: str,
    outcome: ProviderOutcome,
    now: datetime,
) -> None:
    """Mark the stuck operation for an operator WITHOUT resolving it.

    Stays ``REVOCATION_PENDING``: that is the only state that admits an
    UNKNOWN provider outcome, and it is also the honest one -- managed access
    may still be live. ``manual_review`` cannot coexist with a terminal state,
    which is the same rule seen from the other side.

    Best-effort: a failure to record the flag must not change the verdict the
    caller already reached, and the grant's due-index entry survives either
    way, so the sweep still re-finds it.
    """
    try:
        operation = entitlement_store.read_operation_for_action(entitlement_key)
        if operation is None or operation.state is not OperationLifecycleState.REVOCATION_PENDING:
            return
        entitlement_store.advance_generation(
            entitlement_key,
            operation_id=operation.operation_id,
            expected_generation=operation.generation,
            state=OperationLifecycleState.REVOCATION_PENDING,
            outcome=outcome,
            now=now,
            manual_review=True,
        )
    except (EntitlementStoreError, ClientError) as error:
        logger.warning(
            "github_jit.revoke.review_flag_failed entitlement_key=%s reason=%s error=%s",
            entitlement_key,
            reason,
            type(error).__name__,
        )


def _default_alert(*, entitlement_store: EntitlementStore | None = None, now: datetime | None = None, **fields) -> None:
    """The operator alert: a FIXED log event a metric filter matches, then Slack.

    LOG FIRST, SLACK SECOND, never the reverse. The Terraform metric filter and
    its alarm key on the exact token below, so the log line is the guaranteed
    channel; the Slack post is the convenient one and may fail without
    consequence to cleanup state.

    The log line is written on every attempt. With a store, the Slack message
    goes once per grant and reason, through the sweep's incident filter.
    """
    logger.error(
        "github_jit.revoke.cleanup_alert entitlement_key=%s grant_id=%s reason=%s",
        fields.get("entitlement_key"),
        fields.get("grant_id"),
        fields.get("reason"),
    )
    post = _post_to_operators
    if entitlement_store is not None:
        post = _deduplicated(post, entitlement_store=entitlement_store, now=now)
    try:
        post(**fields)
    except _OperatorsNotNotified:
        pass  # already logged


class _OperatorsNotNotified(RuntimeError):
    """Raised so the incident filter releases its claim and a later attempt posts."""


def _post_to_operators(**fields) -> None:
    """Imports and client construction are lazy and inside the guard so a worker
    missing the gateway variable fails HERE with a logged error, never at cold
    start."""
    try:
        from src.services.ops_notify import notify_operators
        from src.services.slack_client import get_slack_client

        detail = (
            f"GitHub revocation needs review: entitlement_key={fields.get('entitlement_key')} "
            f"grant_id={fields.get('grant_id')} reason={fields.get('reason')}"
        )
        if notify_operators(get_slack_client(), reason="github_revoke_gave_up", detail=detail):
            return
        logger.error("github_jit.revoke.ops_slack_failed entitlement_key=%s", fields.get("entitlement_key"))
    except Exception as error:
        # Exception CLASS only: a Slack or SSM error body can carry tokens.
        logger.error(
            "github_jit.revoke.ops_slack_failed entitlement_key=%s exception_class=%s",
            fields.get("entitlement_key"),
            type(error).__name__,
        )
    raise _OperatorsNotNotified from None


def _user_id_from(entitlement_key: str) -> str:
    """``<organization_id>/<repository_id>/<github_user_id>`` -> the user id.

    The key is built from immutable IDs only (``GrantIntent.entitlement_key``)
    and is stable across a GitHub login rename -- which is exactly why the
    user id is read from here rather than from any stored login.
    """
    return str(entitlement_key).split("/")[2]


def _account_is_gone(client: GitHubApiClient, *, entitlement_key: str, organization_login: str) -> bool:
    """Whether GitHub proves the account no longer holds anything on the repository.

    Both are needed: a 404 for the immutable id, and a complete, non-empty
    collaborator list of the repository (itself read by id) without that id.
    """
    user_id = _user_id_from(entitlement_key)
    if client.get_user_by_id(user_id=user_id).status != 404:
        return False
    repository = _resolve_repository(client, entitlement_key=entitlement_key, organization_login=organization_login)
    if repository is None:
        return False
    walk = client.list_paginated(path=f"/repos/{organization_login}/{repository[0]}/collaborators?affiliation=all")
    # Organization owners are always listed, so an empty list was not shown to us.
    if walk.outcome is not CallOutcome.SUCCESS or not walk.complete or not walk.items:
        return False
    ids = [row.get("id") if isinstance(row, dict) else None for row in walk.items]
    return all(type(value) is int for value in ids) and int(user_id) not in ids


def _resolve_login(client: GitHubApiClient, *, entitlement_key: str) -> str | None:
    """The CURRENT login for the saved immutable user id, or ``None``.

    Bound back to the id that was asked for: a response naming a different
    account is refused rather than used, the same binding the grant path makes
    on its fresh identity resolution.
    """
    user_id = _user_id_from(entitlement_key)
    result = client.get_user_by_id(user_id=user_id)
    if result.outcome is not CallOutcome.SUCCESS or not isinstance(result.data, dict):
        return None
    if str(result.data.get("id")) != str(user_id):
        logger.error("github_jit.revoke.identity_binding_failed entitlement_key=%s", entitlement_key)
        return None
    login = result.data.get("login")
    if not isinstance(login, str) or not login:
        return None
    return login


#: GitHub's repository-name alphabet. The name goes into a URL path, so
#: anything else (``..``, separators) is refused rather than escaped.
_REPOSITORY_NAME = re.compile(r"[A-Za-z0-9._-]+")


def _resolve_repository(
    client: GitHubApiClient, *, entitlement_key: str, organization_login: str
) -> tuple[str, str] | None:
    """``(current name, GraphQL node id)`` for the entitlement's repository,
    or ``None`` when it cannot be established.

    Keyed on the immutable id in the entitlement key and VALIDATED before the
    name is trusted: the response must name the same repository id and be
    owned by the same organization id the key carries (both immutable, so a
    rename cannot confuse it, and a transferred-away repository is refused
    rather than written to). The owner LOGIN must also equal the configured
    organization login, because that login -- not the id -- is what the write
    URL is built from. Any non-success -- 404 included, which is UNKNOWN -- is
    ``None``; there is no fallback name.

    A failed binding names WHICH check failed (``check=`` one of ``id``,
    ``owner``, ``owner_login``, ``node_id``, ``name``) and nothing from the
    response.
    """
    organization_id, repository_id, _user_id = str(entitlement_key).split("/")[:3]
    result = client.get_repository_by_id(repository_id=repository_id)
    if result.outcome is not CallOutcome.SUCCESS or not isinstance(result.data, dict):
        return None
    data = result.data

    def _failed(check: str) -> None:
        logger.error("github_jit.revoke.repository_binding_failed check=%s entitlement_key=%s", check, entitlement_key)

    owner = data.get("owner")
    if str(data.get("id")) != str(repository_id):
        return _failed("id")
    if not isinstance(owner, dict) or str(owner.get("id")) != str(organization_id):
        return _failed("owner")
    owner_login = owner.get("login")
    if not isinstance(owner_login, str) or owner_login.casefold() != str(organization_login).casefold():
        return _failed("owner_login")
    node_id = data.get("node_id")
    if not isinstance(node_id, str) or not node_id:
        return _failed("node_id")
    name = data.get("name")
    if not isinstance(name, str) or not _REPOSITORY_NAME.fullmatch(name) or name in {".", ".."}:
        return _failed("name")
    return name, node_id


def _mint(lambda_client, *, broker_function_name: str, entitlement_key: str) -> dict | None:
    """Invoke the REVOKE broker lane.

    THE LANE IS THE ENDPOINT, fixed by which function is invoked. The event
    carries ``{"entitlement_key": ...}`` and nothing else; every value that
    ends up in the token's scope is read from the durable operation row inside
    the broker, so a forged key finds no row and refuses.

    The response is NEVER logged wholesale: it carries the token.
    """
    payload = json.dumps({"entitlement_key": entitlement_key}).encode("utf-8")
    try:
        response = lambda_client.invoke(
            FunctionName=broker_function_name,
            InvocationType="RequestResponse",
            Payload=payload,
        )
        body = json.loads(response["Payload"].read())
    except Exception as error:  # noqa: BLE001 -- any invoke failure is "no token", never a partial one
        # Exception CLASS only: a botocore error message can embed the
        # response body, which on a success path contains the token.
        logger.warning("github_jit.revoke.broker_invoke_failed exception_class=%s", type(error).__name__)
        return None
    if not isinstance(body, dict):
        return None
    return body


__all__ = [
    "RevokeResult",
    "execute_revoke",
    "revoke_operation_nonce",
]
