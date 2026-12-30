"""Task 17: THE FIRST CODE IN THIS FEATURE THAT WRITES TO GITHUB.

Every task before this one read, authorized, scheduled or refused. This module
calls ``PUT /repos/{owner}/{repo}/collaborators/{username}`` and changes a real
person's access. So it is written as an ORDER, and the order is the security
property -- not the individual checks, which upstream modules already own.

THE ORDER, AND WHAT IS DURABLE AT EACH STEP
--------------------------------------------
 1. **Claim the signed operation** -- ``authority.consume_authorization``:
    verify the envelope against the pinned KMS key, re-read CURRENT authority
    state (both cancellation channels, the standing decision, the live
    generation and nonce, the durable deadline), then consume the nonce
    atomically into an operation. Leaves the operation ``GRANT_PENDING``
    UNDER THIS INVOCATION'S LEASE (``worker_id`` and ``invocation_deadline``),
    so from the instant it exists the sweep can find and reap it.
 2. **Obtain the scoped token** and build ONE client (see THE TOKEN ORDER).
 3. **Fresh identity / member / repository checks** -- LIVE calls, never the
    600-second picker snapshot.
 4. **Capture or read the baseline** -- what expiry will restore.
 5. **Already-sufficient short-circuit** -- and NO managed lease is created.
 6. **Advance the generation and re-stamp this invocation's lease** -- the
    claim already took the lease; this write makes the new generation the
    fencing token for steps 7-10 and keeps the deadline on record, so a
    successor can quarantine an unknown call rather than guess (Task 19
    depends on it).
 7. **Reserve, create and VERIFY expiry delivery** -- ``scheduling`` does all
    three in order. After this a crash is recoverable; before it, a grant
    cannot land at all.
 8. **PUT the explicit desired role.**
 9. **Independently verify** direct AND effective evidence.
10. **Mark active** -- ``record_active_grant``, whose own transaction re-proves
    step 7 rather than trusting this module.

A REFUSAL AT ANY STEP BEFORE 8 MEANS NO GITHUB WRITE HAPPENED. That is why
every early return here is a refusal and never a partial success.

THE TOKEN ORDER -- A RESOLVED AMBIGUITY, NOT A DEVIATION
---------------------------------------------------------
The plan lists "obtain scoped token" late, but the mint cannot go there.
``broker._grant_authority`` refuses unless the operation is ALREADY
``GRANT_PENDING`` (``operation_not_grant_pending``) AND the operation row's
nonce still EQUALS the live authorization's nonce (``operation_superseded`` --
a renewal mints a new nonce). It does NOT compare generations: the operation
row's generation is a per-entitlement fencing counter that only climbs, the
authorization's is per intent, and they agree only on an entitlement's first
operation. ``consume_authorization`` establishes exactly that state by
beginning the operation under the live nonce. There is also no other legal
source of a client: steps 3 and 4 need one, and the broker is the only token
source. So the mint sits at the ONLY point that satisfies every constraint. It
is listed late in the plan because that is where it becomes load-bearing for
the WRITE, not because a token can be deferred.

ONE CLIENT PER WORKER INVOCATION (Task 12). The transport anchors its deadline
budget at construction, so a reused client silently inherits an expired budget.
Exactly one is built here and threaded through every call. This module also
NEVER caches the token: the broker's own cache owns reuse and early-expiry
discard, and a second cache would outlive the budget the first one respects.

WHAT THIS MODULE DELIBERATELY DOES NOT DO
------------------------------------------
* **No shared provider factory, no direct provider fallback.** The GitHub
  transport is reached only through the client this module constructs from a
  brokered token. There is no path here to ``src/services/`` provider code.
* **No AWS credential reads and no role assumption.** Every AWS client is a
  PARAMETER. Nothing here calls ``boto3.client``, reads a key out of the
  environment, or calls ``sts:AssumeRole``; the Lambda's own execution role is
  the only identity involved, and ``src/app_github_grant.py`` is the only place
  a client is constructed.
* **No retry of the mutation.** Task 12 attempts a PUT at most once because a
  mutation that timed out may still have applied. Retrying is Task 19's
  decision under quarantine, never this module's.
* **No revoke on failure.** An unknown outcome leaves the operation
  ``GRANT_PENDING`` with the invocation deadline recorded. "Undoing" an
  ambiguous write from here would be acting on a state nobody has established.

AN INVITATION IS NOT A GRANT
-----------------------------
GitHub answers ``201`` with a repository-invitation body when the target is
not yet a collaborator it can add directly. The user holds NO role until they
accept, so this is never success: the operation stays pending and the
invitation is CANCELLED under the same durable intent (spec section 7). The
cancel is attempted once, and ``invitation_id`` may be ``None`` even on a valid
invitation -- an invitation that exists and cannot be addressed is recorded as
``invitation_unaddressable`` for an operator, never silently dropped.
"""

from __future__ import annotations

import dataclasses
import json
import logging
from collections.abc import Callable, Mapping
from datetime import datetime

from botocore.exceptions import ClientError

from src.github_jit.authority import AuthorityRefused, consume_authorization
from src.github_jit.authority_store import AuthorityStore
from src.github_jit.baseline import capture_first_baseline, observe_direct_baseline
from src.github_jit.catalog import check_repository_fresh
from src.github_jit.client import CallOutcome, GitHubApiClient, provider_outcome_for
from src.github_jit.config import GitHubJitConfig
from src.github_jit.entitlement_store import (
    EntitlementFrozen,
    EntitlementStore,
    EntitlementStoreError,
    GrantAdmissionRefused,
    OperationInFlight,
    blocked_by_stale,
)
from src.github_jit.identity import resolve_identity_fresh
from src.github_jit.models import (
    ROLE_ORDER,
    ManagedGrant,
    OperationLifecycleState,
    ProviderOutcome,
    desired_direct_role,
)
from src.github_jit.scheduling import SchedulingError, reserve_expiry_delivery
from src.github_jit.signing import AuthorizationRejected

logger = logging.getLogger(__name__)

#: The audit event Task 13's report deferred to this task ("token issuance
#: metadata"). Identity and expiry ONLY -- never the token itself.
TOKEN_ISSUANCE_AUDIT_EVENT = "github_jit.token_issued"


@dataclasses.dataclass(frozen=True)
class GrantResult:
    """The worker's own verdict.

    ``outcome`` is one of:

    * ``"active"``     -- the role is held and verified. THE ONLY SUCCESS.
    * ``"sufficient"`` -- access already met the request; NO managed lease was
      created and nothing was written to GitHub.
    * ``"refused"``    -- a gate declined BEFORE any GitHub write. After the
      claim the operation stays ``GRANT_PENDING``/``NOT_ATTEMPTED`` under the
      claim's lease, and the reconcile sweep pages once and moves it to
      ``FAILED`` after the invocation deadline.
    * ``"pending"``    -- a GitHub call was made and its effect is NOT
      established. The operation stays ``GRANT_PENDING`` for Task 19.

    ``refused`` and ``pending`` are kept apart for the same reason Task 12
    separates ``NOT_ATTEMPTED`` from ``UNKNOWN``: one means nothing happened,
    the other means something might have.
    """

    outcome: str
    reason: str | None = None
    grant_id: str | None = None
    entitlement_key: str | None = None
    invitation_id: int | None = None

    @property
    def wrote_to_github(self) -> bool:
        return self.outcome in {"active", "pending"}


def grant_id_for(intent_id: str) -> str:
    """DERIVED FROM THE INTENT, and deliberately NOT from the nonce.

    Task 16 requires a redelivery to re-find the SAME reservation row -- its
    ``if_not_exists`` anchoring exists for the worker that reserved, created a
    schedule, died, and came back re-authorized at a NEW generation after the
    envelope's 120s TTL. The operation id is ``op_<nonce>`` and the nonce
    changes on every re-authorization, so a nonce-derived grant id would orphan
    the first reservation AND its schedule on every retry, leaving a
    sweep-visible row per attempt.

    One intent authorizes one grant; overlapping grants are separate intents
    with separate ids. Reuse after a grant has LANDED is refused by the store
    (``attribute_not_exists(grant_landed_at)``), which is the guarantee behind
    Task 16's "mint a fresh grant id per operation".
    """
    return f"g-{intent_id}"


def _aws_error_code(error: BaseException | None) -> str:
    """``Error.Code`` of a botocore ``ClientError``, else ``-``. For logs."""
    if isinstance(error, ClientError):
        return str(error.response.get("Error", {}).get("Code") or "-")
    return "-"


def _refused(reason: str, entitlement_key: str | None = None, grant_id: str | None = None) -> GrantResult:
    logger.warning("github_jit.grant.refused reason=%s entitlement_key=%s", reason, entitlement_key)
    return GrantResult("refused", reason=reason, entitlement_key=entitlement_key, grant_id=grant_id)


def _refused_after_claim(
    entitlement_store: EntitlementStore,
    *,
    operation_id: str,
    expected_generation: int,
    reason: str,
    entitlement_key: str,
    now: datetime,
    grant_id: str | None = None,
) -> GrantResult:
    """``_refused``, plus recording WHY on the operation row (Task 8, Ruling
    P2). Used at every post-claim refusal site, i.e. every ``_refused(...)``
    reached AFTER ``consume_authorization`` has left an operation row to
    write against -- ``_refused`` alone remains correct for the sites BEFORE
    the claim, where no such row exists yet.

    THE ROW IS NOT STRANDED, because the claim holds this invocation's lease.
    ``consume_authorization`` begins the operation under ``worker_id`` and
    ``invocation_deadline``, so it is in the due index from the moment it
    exists. The reconcile sweep pages once and moves it to ``FAILED`` after
    the deadline, keeping the reason recorded here (``baseline_unresolved`` gets
    its own ``grant_refused`` page; ``entitlement_frozen`` is refused before the
    claim, so it never reaches this path). Without that
    lease a refusal here would leave a row the sweep cannot see, blocking
    every later operation on the entitlement.

    ``expected_generation`` is the CURRENT generation at the call site, which
    is ``claim.generation`` before step 6's lease write and the local
    ``generation`` afterward -- the two are not interchangeable, so this
    takes the value explicitly rather than assuming one source.

    Best effort, but not exception-free: ``record_refusal_reason`` itself
    only returns ``False`` on a losing race (conditional failure) -- it
    re-raises any OTHER ``ClientError`` (throttling, an AWS-side fault) by
    the same store convention every other best-effort call site in this
    module follows (see the expiry and freeze sites above). Both exception
    types are caught here for the same reason they are caught there: an
    escape would propagate out of ``execute_grant``, the handler would treat
    it as pre-claim and REPORT the record, and a decided refusal would be
    redelivered and burned toward the DLQ.
    """
    try:
        entitlement_store.record_refusal_reason(
            entitlement_key,
            operation_id=operation_id,
            expected_generation=expected_generation,
            reason=reason,
            now=now,
        )
    except (EntitlementStoreError, ClientError) as error:
        logger.warning(
            "github_jit.grant.refusal_reason_failed entitlement_key=%s reason=%s error=%s",
            entitlement_key,
            reason,
            type(error).__name__,
        )
    return _refused(reason, entitlement_key, grant_id=grant_id)


def execute_grant(
    token: str,
    *,
    config: GitHubJitConfig,
    verifier,
    authority_store: AuthorityStore,
    entitlement_store: EntitlementStore,
    catalog_store,
    scheduler_client,
    lambda_client,
    broker_function_name: str,
    organization_logins: Mapping[str, str],
    admit_organization: Callable[[str], str | None],
    revoke_queue_arn: str,
    scheduler_role_arn: str,
    worker_id: str,
    invocation_deadline: datetime,
    now: datetime,
    opener=None,
) -> GrantResult:
    """Execute ONE authorized grant. See the module docstring for the order.

    ``invocation_deadline`` is an ABSOLUTE time and comes from the Lambda
    context's remaining-time budget, NOT from ``config.worker_timeout_seconds``.
    It is persisted as the operation lease so a successor can tell "this worker
    is still running" from "this worker is gone and left an unknown call
    behind" -- Task 19 quarantines on exactly that.

    Every AWS client is a parameter. Nothing here constructs one, reads a
    credential, or assumes a role.
    """
    # -- 1. CLAIM THE SIGNED OPERATION -------------------------------------
    try:
        claim = consume_authorization(
            token,
            verifier=verifier,
            authority_store=authority_store,
            entitlement_store=entitlement_store,
            now=now,
            # THE CLAIM TAKES THIS INVOCATION'S LEASE. The sweep finds a row
            # only through the due index, and only a lease puts it there, so a
            # claim without one is invisible: any exit before step 6 (a
            # refusal, a throttle, a crash, the Lambda timeout) would leave a
            # GRANT_PENDING row that nothing reaps and that blocks every later
            # grant AND revoke on the entitlement.
            lease_owner=worker_id,
            lease_expires_at=invocation_deadline,
            # A refused org is refused BEFORE the claim, so it leaves no
            # operation row and mints no token.
            admit_organization=admit_organization,
        )
    except (AuthorityRefused, AuthorizationRejected) as refused:
        # BOTH refusal types, and they are genuinely distinct classes:
        # ``AuthorizationRejected`` comes from the ENVELOPE check (bad
        # signature, non-canonical bytes, expired window) and
        # ``AuthorityRefused`` from the CURRENT-STATE re-read. Catching only
        # the latter would let a forged envelope escape as an unhandled
        # exception, which the worker cannot tell from an infrastructure
        # failure: it reports the record as a batch item failure, so the
        # forgery is REDELIVERED until maxReceiveCount and lands in the DLQ
        # with no fixed reason code, instead of being refused once as
        # ``invalid_signature``. (It is not retried into a WRITE -- nothing
        # durable exists at this point -- but a decided refusal must be
        # decided here, not left to the queue.)
        # ``.reason`` is a fixed code; ``str(exc)`` is never logged.
        return _refused(refused.reason)
    except GrantAdmissionRefused as refused:
        # TASK 19. NOT "operation in flight" -- CAUGHT FIRST, and the order
        # matters. These two say the entitlement is unfit to take on more
        # managed access (frozen pending manual reconciliation, or with
        # cleanup still undrained), which is a different operator action from
        # "wait for a call to finish". Collapsing them into the generic code
        # below would send someone looking for an in-flight call that does
        # not exist.
        reason = "entitlement_frozen" if isinstance(refused, EntitlementFrozen) else "expired_work_undrained"
        logger.warning("github_jit.grant.admission_refused reason=%s", reason)
        return _refused(reason)
    except OperationInFlight as blocked:
        # NORMAL SERIALIZATION unless the blocker has no live lease and
        # nothing will release it (the stranded-row incident: lease-less and
        # four days old, refusing every grant AND revoke on the entitlement).
        # That case is logged at ERROR under a fixed token a metric filter
        # keys on, so the FIRST blocked request pages rather than waiting for
        # the sweep's detector. The refusal is identical either way.
        current = blocked.current
        if blocked_by_stale(current, now):
            logger.error(
                "github_jit.grant.blocked_by_stale_operation entitlement_key=%s blocking_operation_id=%s "
                "state=%s outcome=%s manual_review=%s lease=%s age_s=%d",
                current.entitlement_key,
                current.operation_id,
                current.state.value,
                current.outcome.value,
                current.manual_review,
                "absent" if current.lease_expires_at is None else "expired",
                int((now - current.updated_at).total_seconds()),
            )
        else:
            logger.warning("github_jit.grant.not_serializable error=%s", type(blocked).__name__)
        return _refused("operation_in_flight")
    except EntitlementStoreError as error:
        # An operation already in flight for this entitlement. Serialization
        # is the point, so this is a refusal and NOT an error to retry into.
        logger.warning("github_jit.grant.not_serializable error=%s", type(error).__name__)
        return _refused("operation_in_flight")

    entitlement_key = claim.entitlement_key
    intent_id = claim.authorization.request_id

    # A REDELIVERY OBSERVES; IT DOES NOT ACT. ``replayed`` comes from the
    # store's own transaction, the only place that knows it. Re-running the
    # grant because "my message said grant_pending" is precisely the
    # double-grant the nonce exists to prevent -- and a predecessor's PUT may
    # still be in flight.
    if claim.replayed:
        logger.info(
            "github_jit.grant.redelivery_observed entitlement_key=%s state=%s",
            entitlement_key,
            claim.state.value,
        )
        if claim.state is OperationLifecycleState.ACTIVE:
            return GrantResult("active", reason="already_active", entitlement_key=entitlement_key)
        return GrantResult("pending", reason="redelivery_observed", entitlement_key=entitlement_key)

    stored_intent = authority_store.read_intent_for_action(intent_id)
    if stored_intent is None:  # pragma: no cover - consume_authorization already proved it exists
        return _refused_after_claim(
            entitlement_store,
            operation_id=claim.operation_id,
            expected_generation=claim.generation,
            reason="unknown_intent",
            entitlement_key=entitlement_key,
            now=now,
        )
    intent = stored_intent.intent

    # THE LOGIN IS THIS INTENT'S ORG, from config -- never one fleet-wide
    # value. ``admit_organization`` already refused an org outside the list,
    # so a miss here is a wiring defect and fails closed after the claim.
    organization_login = organization_logins.get(intent.organization_id)
    if organization_login is None:
        return _refused_after_claim(
            entitlement_store,
            operation_id=claim.operation_id,
            expected_generation=claim.generation,
            reason="organization_not_configured",
            entitlement_key=entitlement_key,
            now=now,
        )

    # -- 2. THE SCOPED TOKEN, AND EXACTLY ONE CLIENT -----------------------
    issued = _mint(lambda_client, broker_function_name=broker_function_name, intent_id=intent_id)
    if issued is None:
        return _refused_after_claim(
            entitlement_store,
            operation_id=claim.operation_id,
            expected_generation=claim.generation,
            reason="broker_unavailable",
            entitlement_key=entitlement_key,
            now=now,
        )
    if issued.get("outcome") != "issued":
        # The broker NEVER raises for a malformed event, so branching on the
        # outcome is the only correct read. The reason is a fixed code.
        return _refused_after_claim(
            entitlement_store,
            operation_id=claim.operation_id,
            expected_generation=claim.generation,
            reason=f"broker_{issued.get('reason', 'refused')}",
            entitlement_key=entitlement_key,
            now=now,
        )

    installation_token = issued.get("token")
    if not isinstance(installation_token, str) or not installation_token:
        return _refused_after_claim(
            entitlement_store,
            operation_id=claim.operation_id,
            expected_generation=claim.generation,
            reason="broker_token_missing",
            entitlement_key=entitlement_key,
            now=now,
        )

    _audit_token_issued(authority_store, intent_id=intent_id, issued=issued, now=now)

    # ONE CLIENT. Its deadline budget is anchored HERE, once, for the whole
    # invocation (Task 12). The token is NOT stored anywhere on this module.
    client = GitHubApiClient(config=config, token=installation_token, opener=opener)

    # -- 3. FRESH IDENTITY / MEMBER / REPOSITORY CHECKS --------------------
    # THE SNAPSHOT SUPPLIES A LOOKUP KEY; THE LIVE CALL SUPPLIES THE EVIDENCE.
    # GrantIntent carries immutable IDs only, while the fresh readers address
    # GitHub by NAME, so the published snapshot is read for the name -- and is
    # then made untrusted by binding the FRESH answer back to the intent's id
    # (see _resolve_repository_path / _resolve_corporate_identity).
    try:
        repo_name = _resolve_repository_path(catalog_store, intent=intent)
        corporate_identity = _resolve_corporate_identity(catalog_store, intent=intent)
    except _Blocked as blocked:
        return _refused_after_claim(
            entitlement_store,
            operation_id=claim.operation_id,
            expected_generation=claim.generation,
            reason=blocked.reason,
            entitlement_key=entitlement_key,
            now=now,
        )

    # This token's OWN minted capability, from the SAME broker envelope
    # minted above -- not from the repository payload the fresh check reads.
    # The grant lane's token is minted ``administration: write``
    # (LANE_PERMISSIONS in broker.py); anything else, or an unreadable
    # envelope, fails closed.
    granted_permissions = issued.get("permissions")
    token_can_administer = (
        isinstance(granted_permissions, dict) and granted_permissions.get("administration") == "write"
    )

    repository = check_repository_fresh(
        client=client,
        organization_id=intent.organization_id,
        owner=organization_login,
        repo=repo_name,
        token_can_administer=token_can_administer,
    )
    if repository.blocked_reason is not None:
        return _refused_after_claim(
            entitlement_store,
            operation_id=claim.operation_id,
            expected_generation=claim.generation,
            reason=repository.blocked_reason,
            entitlement_key=entitlement_key,
            now=now,
        )
    # TRI-STATE. ``is not True``, never ``not exists``: None means UNKNOWN
    # (a 301 moved or a 404 unverifiable), and folding that in with a definite
    # False would let a blocking-unverifiable repository read as an absence.
    if repository.exists is not True:
        return _refused_after_claim(
            entitlement_store,
            operation_id=claim.operation_id,
            expected_generation=claim.generation,
            reason="repository_unverifiable",
            entitlement_key=entitlement_key,
            now=now,
        )
    # BOUND BY ID. A repository renamed, transferred or replaced since the
    # intent was authorized answers to the same owner/name pair while being a
    # DIFFERENT repository -- which is exactly what the snapshot cannot know.
    if str(repository.repository_id) != str(intent.repository_id):
        return _refused_after_claim(
            entitlement_store,
            operation_id=claim.operation_id,
            expected_generation=claim.generation,
            reason="repository_identity_changed",
            entitlement_key=entitlement_key,
            now=now,
        )

    identity = resolve_identity_fresh(
        client=client,
        organization_login=organization_login,
        organization_id=intent.organization_id,
        corporate_identity=corporate_identity,
    )
    if identity.blocked_reason is not None:
        # MEMBERSHIP LOSS lands here: a user removed from the organization no
        # longer has a SAML external identity to resolve.
        return _refused_after_claim(
            entitlement_store,
            operation_id=claim.operation_id,
            expected_generation=claim.generation,
            reason=identity.blocked_reason,
            entitlement_key=entitlement_key,
            now=now,
        )
    # THE IDENTITY BINDING. The fresh resolution must still name the SAME
    # GitHub user the intent was authorized for; a corporate identity now
    # mapping to a different account is not this entitlement.
    if str(identity.github_user_id) != str(intent.identity.github_user_id):
        return _refused_after_claim(
            entitlement_store,
            operation_id=claim.operation_id,
            expected_generation=claim.generation,
            reason="identity_changed",
            entitlement_key=entitlement_key,
            now=now,
        )

    # -- 4. CAPTURE / READ THE BASELINE ------------------------------------
    # What expiry will RESTORE. Safe on a redelivery (``reused=True`` means no
    # live read happened), and never re-observed while a grant is live -- the
    # bot's own role is itself a Repository-typed direct source, so
    # re-observing would record the ELEVATED role as permanent.
    capture = capture_first_baseline(
        client=client,
        store=entitlement_store,
        entitlement_key=entitlement_key,
        repository=repository,
        identity=identity,
        now=now,
    )
    if capture.blocked_reason is not None:
        # BOTH ``baseline_unresolved`` and ``baseline_conflict`` are hard
        # blocks. Granting on an unresolved baseline means expiry has nothing
        # to restore TO, so the elevation would become permanent.
        return _refused_after_claim(
            entitlement_store,
            operation_id=claim.operation_id,
            expected_generation=claim.generation,
            reason=capture.blocked_reason,
            entitlement_key=entitlement_key,
            now=now,
        )
    baseline = capture.baseline

    # -- 5. ALREADY-SUFFICIENT ACCESS CREATES NO MANAGED LEASE -------------
    # Computed from the DIRECT baseline plus the grants this system already
    # manages -- the same helper expiry uses, so "sufficient" here and
    # "restore to" there cannot drift.
    #
    # NO LEASE, NO RESERVATION, NO SCHEDULE, NO WRITE. Creating a managed
    # grant that changes nothing would give expiry a role to "restore" that
    # the user held independently of us -- i.e. this system would eventually
    # REMOVE access it never granted.
    #
    # A STORED BASELINE IS NOT PROOF OF ACCESS TODAY. It is kept from the first
    # request, and the role can be removed or lowered on GitHub at any time
    # after. So a reused baseline is compared with the live direct role: with
    # no unrevoked grant in the way, a weaker live role replaces it, which is
    # also what expiry will then restore. A stronger live role is left to the
    # pre-write comparison below. With an unrevoked grant, the read happens only
    # when the baseline alone would answer "sufficient".
    existing_grants = entitlement_store.read_active_grants_for_action(entitlement_key)
    all_revoked = all(grant.revoked for grant in existing_grants)
    if (
        capture.reused
        and baseline.direct_role is not None
        and (all_revoked or _at_least(baseline.direct_role, intent.role))
    ):
        live = observe_direct_baseline(
            client=client,
            repository_node_id=repository.node_id,
            github_user_id=identity.github_user_id,
            github_login=identity.github_login,
            now=now,
        )
        if not live.known:
            # Unread is not "no access": refuse, and a later request reads again.
            return _refused_after_claim(
                entitlement_store,
                operation_id=claim.operation_id,
                expected_generation=claim.generation,
                reason="baseline_recheck_unknown",
                entitlement_key=entitlement_key,
                now=now,
            )
        weaker = live.direct_role is None or not _at_least(live.direct_role, baseline.direct_role)
        if weaker and all_revoked:
            try:
                entitlement_store.refresh_baseline(
                    entitlement_key,
                    stored_baseline=baseline,
                    observed_baseline=live,
                    expected_generation=claim.generation,
                    now=now,
                )
            except (EntitlementStoreError, ClientError) as error:
                logger.warning(
                    "github_jit.grant.baseline_refresh_failed entitlement_key=%s error=%s",
                    entitlement_key,
                    type(error).__name__,
                )
                return _refused_after_claim(
                    entitlement_store,
                    operation_id=claim.operation_id,
                    expected_generation=claim.generation,
                    reason="baseline_refresh_failed",
                    entitlement_key=entitlement_key,
                    now=now,
                )
            _record_evidence(
                authority_store,
                intent_id=intent_id,
                evidence_id=f"baseline-refreshed-{grant_id_for(intent_id)}",
                payload={
                    "entitlement_key": entitlement_key,
                    "previous_role": baseline.direct_role,
                    "observed_role": live.direct_role,
                },
                now=now,
            )
            baseline = live
    current_role = desired_direct_role(baseline, existing_grants, now)
    if current_role is not None and _at_least(current_role, intent.role):
        logger.info(
            "github_jit.grant.already_sufficient entitlement_key=%s current=%s requested=%s",
            entitlement_key,
            current_role,
            intent.role,
        )
        _resolve_operation(
            entitlement_store,
            entitlement_key=entitlement_key,
            operation_id=claim.operation_id,
            generation=claim.generation,
            state=OperationLifecycleState.FAILED,
            outcome=ProviderOutcome.NOT_ATTEMPTED,
            now=now,
            reason="already_sufficient",
        )
        return GrantResult("sufficient", reason="already_sufficient", entitlement_key=entitlement_key)

    grant_id = grant_id_for(intent_id)

    # -- 6. ADVANCE THE GENERATION; RE-STAMP THIS INVOCATION'S LEASE -------
    # The claim in step 1 already took this invocation's lease, so the row has
    # been visible to the sweep since it existed. What this step adds is the
    # generation bump: the new generation is the fencing token for steps 7-10,
    # and a sweep that reaped the row after the lease lapsed makes this write
    # lose its condition, so a worker that outlived its lease cannot reach the
    # PUT. The lease is what lets a SUCCESSOR reason about an unknown call: it
    # records WHO is running and WHEN THAT INVOCATION STOPS. The deadline is
    # the Lambda context's own, not now + worker_timeout_seconds -- a local
    # constant cannot know how much of the budget this invocation already
    # spent, and a lease that expires while its holder still runs is how the
    # same decision gets executed twice.
    try:
        in_flight = entitlement_store.advance_generation(
            entitlement_key,
            operation_id=claim.operation_id,
            expected_generation=claim.generation,
            state=OperationLifecycleState.GRANT_PENDING,
            outcome=ProviderOutcome.NOT_ATTEMPTED,
            now=now,
            lease_owner=worker_id,
            lease_expires_at=invocation_deadline,
        )
    except EntitlementStoreError as error:
        logger.warning("github_jit.grant.lease_refused error=%s", type(error).__name__)
        return _refused("operation_superseded", entitlement_key)
    except ClientError as error:
        # A throttle here is a decidable refusal. Letting it escape made the
        # handler report a batch failure for a claim that already exists (the
        # redelivery only observes the replay and is ACKed -- a burned attempt,
        # nothing re-run). The row keeps the claim's lease, so the sweep reaps
        # it after the deadline; the reason is annotated for that page.
        logger.warning("github_jit.grant.lease_refused error=%s", _aws_error_code(error))
        return _refused_after_claim(
            entitlement_store,
            operation_id=claim.operation_id,
            expected_generation=claim.generation,
            reason="lease_write_failed",
            entitlement_key=entitlement_key,
            now=now,
        )
    generation = in_flight.generation

    # -- 7. EXPIRY DELIVERY: DURABLE, THEN VERIFIED, BEFORE ANY WRITE ------
    # Re-reads BOTH cancellation channels itself, so a cancellation landing
    # after step 1 still wins here -- the last gate before GitHub.
    #
    # ``ClientError`` is caught alongside the module's own exceptions on
    # purpose. A raw AWS failure (throttling on the ready-marking UpdateItem,
    # say) that escaped here would propagate out of the worker AFTER the
    # reservation exists but BEFORE it is ready. This is POST-CLAIM, but the
    # worker cannot see that: it treats any escape as pre-claim and REPORTS
    # the record, so the message is redelivered against an operation row that
    # already exists. The redelivery only OBSERVES (``claim.replayed``) and
    # cannot repeat the write, so nothing is executed twice -- but the attempt
    # is burned toward the DLQ for a case the sweep already owns. Catching it
    # here keeps the outcome a decided refusal: no expiry proof, no write.
    try:
        delivery = reserve_expiry_delivery(
            authority_store=authority_store,
            entitlement_store=entitlement_store,
            scheduler_client=scheduler_client,
            intent_id=intent_id,
            entitlement_key=entitlement_key,
            organization_id=intent.organization_id,
            grant_id=grant_id,
            expected_generation=generation,
            revoke_queue_arn=revoke_queue_arn,
            scheduler_role_arn=scheduler_role_arn,
            now=now,
        )
    except (SchedulingError, EntitlementStoreError, ClientError) as error:
        # EVERY refusal from that module guarantees no GitHub write is
        # permitted, so failing the delivery is safe. The reservation row it
        # may have left is what the sweep finds.
        # The reason string alone is only the exception CLASS, which hid a
        # Scheduler ValidationException behind a bare SchedulingError. Add the
        # AWS error code (and the wrapped cause's) -- codes and class names
        # only, never a message or payload.
        cause = error.__cause__ if isinstance(error.__cause__, BaseException) else None
        logger.warning(
            "github_jit.grant.expiry_not_ready entitlement_key=%s error=%s error_code=%s cause=%s cause_code=%s",
            entitlement_key,
            type(error).__name__,
            _aws_error_code(error),
            type(cause).__name__ if cause is not None else "-",
            _aws_error_code(cause),
        )
        return _refused_after_claim(
            entitlement_store,
            operation_id=claim.operation_id,
            expected_generation=generation,
            reason=f"expiry_{type(error).__name__}",
            entitlement_key=entitlement_key,
            now=now,
            grant_id=grant_id,
        )

    # -- 8. READ THE EXPECTED DIRECT STATE, THEN PUT -----------------------
    # THE LAST GATE. A direct read immediately before the write, and its ROLE
    # IS COMPARED -- not merely its readability.
    #
    # WHAT THIS CATCHES, concretely. Baseline captured as ``read``; somebody
    # grants ``admin`` BY HAND; a ``write`` request arrives. Without the
    # comparison the PUT DOWNGRADES that admin to write, post-write
    # verification passes (write is exactly what was asked for), and at expiry
    # ``desired_direct_role`` restores the stale ``read`` -- so this system
    # PERMANENTLY REMOVES AN ADMIN ROLE IT NEVER GRANTED. That is the same
    # harm the already-sufficient check exists to prevent, arriving through
    # the one step meant to guard it.
    #
    # THE WINDOW IS NOT SECONDS. ``capture_first_baseline`` returns the STORED
    # baseline WITHOUT a live read whenever a row exists, so this spans the
    # entire lifetime of that row -- every gap between grants -- which is why
    # a pre-write comparison is the only thing that can see it.
    #
    # COMPARED AGAINST ``current_role``, NOT ``baseline.direct_role``.
    # ``current_role`` is the baseline COMBINED WITH live managed grants, so
    # an overlapping managed grant (design section 8 requires those to work)
    # reads as EXPECTED rather than as drift. Comparing against the baseline
    # alone would refuse every second overlapping grant.
    pre = observe_direct_baseline(
        client=client,
        repository_node_id=repository.node_id,
        github_user_id=identity.github_user_id,
        github_login=identity.github_login,
        now=now,
    )
    if not pre.known:
        logger.warning(
            "github_jit.grant.pre_write_state_unknown entitlement_key=%s reason=%s", entitlement_key, pre.reason
        )
        return _refused_after_claim(
            entitlement_store,
            operation_id=claim.operation_id,
            expected_generation=generation,
            reason="pre_write_state_unknown",
            entitlement_key=entitlement_key,
            now=now,
            grant_id=grant_id,
        )
    if pre.direct_role != current_role:
        # REFUSED, not reconciled. What the drift MEANS -- a hand grant, a
        # competing tool, a revoke we missed -- is not knowable from here, and
        # writing over it would destroy the evidence. The reservation this
        # leaves behind is what Task 19 finds, exactly as the expiry_*
        # refusals already do.
        logger.error(
            "github_jit.grant.pre_write_drift entitlement_key=%s expected=%s observed=%s",
            entitlement_key,
            current_role,
            pre.direct_role,
        )
        # TASK 19. SUSPEND THE ENTITLEMENT, don't merely refuse this request.
        #
        # Spec section 6: known unexpected direct-access changes "suspend new
        # grants for the entitlement and enter urgent manual reconciliation".
        # A bare refusal is not a suspension: the next authorized request
        # re-reads the same drift and refuses again, forever, with nothing
        # anywhere recording that a human needs to look. The freeze turns a
        # silently repeating refusal into a raised incident, and it outlives
        # this operation.
        #
        # BEST-EFFORT: the refusal stands either way. Failing to record the
        # freeze must not turn a safe refusal into an exception the worker
        # reports as a retryable delivery.
        try:
            entitlement_store.freeze_entitlement(
                entitlement_key,
                expected_generation=generation,
                now=now,
                reason="pre_write_state_drifted",
            )
        except (EntitlementStoreError, ClientError) as error:
            logger.warning(
                "github_jit.grant.freeze_failed entitlement_key=%s error=%s",
                entitlement_key,
                type(error).__name__,
            )
        return _refused_after_claim(
            entitlement_store,
            operation_id=claim.operation_id,
            expected_generation=generation,
            reason="pre_write_state_drifted",
            entitlement_key=entitlement_key,
            now=now,
            grant_id=grant_id,
        )

    # -- 8b. ANNOUNCE THE CALL BEFORE MAKING IT ----------------------------
    # TASK 19. THE ACTIVE-CALL RECORD, and its position is the mechanism.
    #
    # Until this existed, a worker that died mid-PUT left the operation
    # GRANT_PENDING with outcome NOT_ATTEMPTED -- indistinguishable from a
    # worker that died BEFORE the PUT, even though the two need opposite
    # handling (converge an outstanding mutation, versus fail an operation
    # that never touched GitHub). NOT_ATTEMPTED means "no provider call has
    # happened at all", so leaving it here was a false claim of innocence,
    # and the sweep acting on it would leave live access behind.
    #
    # WRITTEN BEFORE, NEVER AFTER: a record written after the call is exactly
    # useless for the case it exists for, because the worker that dies during
    # the call never reaches it. A REFUSAL IS THEREFORE FATAL -- a lost fence
    # means some other writer owns this operation, and issuing the PUT anyway
    # would produce a mutation no row anywhere accounts for.
    try:
        announced = entitlement_store.record_call_in_flight(
            entitlement_key,
            operation_id=claim.operation_id,
            expected_generation=generation,
            grant_id=grant_id,
            role=intent.role,
            now=now,
            lease_owner=worker_id,
            lease_expires_at=invocation_deadline,
        )
    except (EntitlementStoreError, ClientError) as error:
        logger.error(
            "github_jit.grant.call_record_failed entitlement_key=%s grant_id=%s error=%s",
            entitlement_key,
            grant_id,
            type(error).__name__,
        )
        return _refused_after_claim(
            entitlement_store,
            operation_id=claim.operation_id,
            expected_generation=generation,
            reason="call_record_failed",
            entitlement_key=entitlement_key,
            now=now,
            grant_id=grant_id,
        )
    # RE-READ AFTER the fenced write, never before: it ADVANCED the
    # generation, and every later conditional write must name the new one.
    generation = announced.generation

    result = client.put_collaborator_permission(
        owner=organization_login, repo=repo_name, username=identity.github_login, role=intent.role
    )

    # AN INVITATION IS NOT SUCCESS. The user holds no role until they accept,
    # so the operation must NOT be marked active -- and the artefact we
    # created has to be cleaned up under this same durable intent.
    if result.outcome is CallOutcome.INVITATION:
        return _handle_invitation(
            client,
            entitlement_store=entitlement_store,
            authority_store=authority_store,
            result=result,
            entitlement_key=entitlement_key,
            intent_id=intent_id,
            operation_id=claim.operation_id,
            generation=generation,
            owner=organization_login,
            repo=repo_name,
            grant_id=grant_id,
            now=now,
        )

    if result.outcome is not CallOutcome.SUCCESS:
        # A DEFINITE_REJECTION here is definite about the REQUEST. An UNKNOWN
        # may have applied remotely. NEITHER is retried and NEITHER is undone.
        #
        # AND THE DISTINCTION IS NOW WRITTEN BACK, which is the whole point of
        # naming it. Task 19's active-call record (step 8b) stores UNKNOWN
        # BEFORE the call, because that is the honest value while a call is in
        # flight. If the call then comes back PROVABLY REFUSED -- 401/403/422,
        # "the server demonstrably understood and refused, so the mutation
        # provably did not take effect" -- leaving UNKNOWN on the row claims an
        # uncertainty that no longer exists, and the sweep acts on it: it
        # quarantines the operation, ADOPTS a grant for access that never
        # existed, and pages an operator. That is the same harm the sweep's
        # NOT_ATTEMPTED branch exists to avoid, reached through the one case
        # where innocence was ESTABLISHED rather than merely likely.
        #
        # FAILED + DEFINITE_REJECTION is legal (``_ALLOWED_OUTCOMES``) and
        # terminal, and terminal is correct here: the request was refused, no
        # mutation is outstanding, and nothing needs converging. An UNKNOWN
        # still stays GRANT_PENDING with its lease, which is what Task 19
        # quarantines on.
        #
        # ``provider_outcome_for`` rather than a local branch: it is the
        # single total transport -> lifecycle mapping, asserted exhaustive at
        # import, so a CallOutcome added later cannot silently miss this path.
        if result.outcome is CallOutcome.REJECTED:
            try:
                entitlement_store.advance_generation(
                    entitlement_key,
                    operation_id=claim.operation_id,
                    expected_generation=generation,
                    state=OperationLifecycleState.FAILED,
                    outcome=provider_outcome_for(result.outcome),
                    now=now,
                    resolution_reason=result.reason or "github_rejected",
                )
            except (EntitlementStoreError, ClientError) as error:
                # BEST-EFFORT, and safe to leave: the row keeps UNKNOWN, so
                # the sweep quarantines and the revoke lane finds
                # ``already_at_target``. A false page beats a lost refusal.
                logger.warning(
                    "github_jit.grant.rejection_record_failed entitlement_key=%s error=%s",
                    entitlement_key,
                    type(error).__name__,
                )
        logger.warning(
            "github_jit.grant.write_unresolved entitlement_key=%s outcome=%s reason=%s",
            entitlement_key,
            result.outcome.value,
            result.reason,
        )
        return GrantResult(
            "pending",
            reason=result.reason or result.outcome.value,
            entitlement_key=entitlement_key,
            grant_id=grant_id,
        )

    # -- 9. INDEPENDENT VERIFICATION: DIRECT *AND* EFFECTIVE ---------------
    # A 204 is IDEMPOTENCY, not proof -- the endpoint answers the same way
    # whether or not it changed anything. So the role is re-read from the
    # source-specific DIRECT view, and corroborated by the EFFECTIVE view.
    verified = observe_direct_baseline(
        client=client,
        repository_node_id=repository.node_id,
        github_user_id=identity.github_user_id,
        github_login=identity.github_login,
        now=now,
    )
    if not verified.known:
        logger.warning(
            "github_jit.grant.verification_unresolved entitlement_key=%s reason=%s", entitlement_key, verified.reason
        )
        return GrantResult(
            "pending", reason="verification_unresolved", entitlement_key=entitlement_key, grant_id=grant_id
        )
    if verified.direct_role != intent.role:
        # The write reported success and the direct role is NOT what was
        # asked for. Never marked active on the strength of the 204.
        logger.error(
            "github_jit.grant.verification_mismatch entitlement_key=%s observed=%s requested=%s",
            entitlement_key,
            verified.direct_role,
            intent.role,
        )
        return GrantResult(
            "pending", reason="verification_mismatch", entitlement_key=entitlement_key, grant_id=grant_id
        )

    effective = client.get_collaborator_permission(
        owner=organization_login, repo=repo_name, username=identity.github_login
    )
    if effective.outcome is not CallOutcome.SUCCESS:
        return GrantResult("pending", reason="effective_unverified", entitlement_key=entitlement_key, grant_id=grant_id)
    # The EFFECTIVE role is the HIGHEST the user holds, so it must be at
    # least the direct role just set. It can legitimately be HIGHER
    # (inherited org/team access), which is why this is an inequality and
    # never an equality -- and why it can never stand in for the direct read.
    effective_role = _effective_role(effective.data)
    if effective_role is None or not _at_least(effective_role, intent.role):
        return GrantResult(
            "pending", reason="effective_below_requested", entitlement_key=entitlement_key, grant_id=grant_id
        )

    # -- 10. MARK ACTIVE ----------------------------------------------------
    # ONE transaction: the grant row, the operation -> ACTIVE, and the expiry
    # due-row handover. Its own ConditionExpression RE-PROVES that verified
    # expiry delivery exists for exactly this deadline, so this module cannot
    # land a grant by forgetting step 7.
    try:
        entitlement_store.record_active_grant(
            entitlement_key,
            ManagedGrant(
                grant_id=grant_id,
                role=intent.role,
                granted_at=delivery.granted_at,
                expires_at=delivery.expires_at,
                revoked=False,
            ),
            expected_generation=generation,
            now=now,
        )
    except EntitlementStoreError as error:
        # THE ROLE IS LIVE ON GITHUB but the record did not land. Pending, and
        # emphatically not undone from here: the expiry schedule already
        # exists and will revoke it.
        logger.error(
            "github_jit.grant.record_failed entitlement_key=%s grant_id=%s error=%s",
            entitlement_key,
            grant_id,
            type(error).__name__,
        )
        return GrantResult("pending", reason="record_failed", entitlement_key=entitlement_key, grant_id=grant_id)

    logger.info(
        "github_jit.grant.active entitlement_key=%s grant_id=%s role=%s expires_at=%s",
        entitlement_key,
        grant_id,
        intent.role,
        delivery.expires_at.isoformat(),
    )
    return GrantResult("active", grant_id=grant_id, entitlement_key=entitlement_key)


class _Blocked(Exception):
    """A snapshot lookup could not produce a trustworthy key."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _resolve_repository_path(catalog_store, *, intent) -> str:
    """The repository NAME for an immutable id, from the published catalog.

    A LOOKUP KEY, NEVER EVIDENCE. The live ``check_repository_fresh`` call is
    the evidence, and its answer is bound back to ``intent.repository_id`` by
    the caller -- so a stale or swapped name produces a 301 (blocking) or an
    id mismatch (refused), never a grant on the wrong repository.

    ``is_stale`` is deliberately NOT consulted: the id binding makes staleness
    harmless, and refusing on it would fail every grant whenever sync lags.
    """
    from src.github_jit.catalog import SnapshotOrganizationMismatch, read_catalog_snapshot

    try:
        snapshot = read_catalog_snapshot(catalog_store, organization_id=intent.organization_id)
    except SnapshotOrganizationMismatch as error:
        # THE READ-SIDE ORGANIZATION BINDING. The reader selects the pointer by
        # the intent's organization; a per-org pointer that itself names
        # another organization is corruption and must not serve.
        raise _Blocked("catalog_organization_mismatch") from error
    except LookupError as error:
        # "Nothing published yet" (for THIS organization) is a ROLLOUT GATE
        # that must block -- it is deliberately a different value from "the
        # catalog is empty".
        raise _Blocked("catalog_unpublished") from error
    for record in snapshot.repositories:
        if str(record.repository_id) == str(intent.repository_id):
            if not record.name:
                raise _Blocked("repository_not_in_catalog")
            return record.name
    raise _Blocked("repository_not_in_catalog")


def _resolve_corporate_identity(catalog_store, *, intent) -> str:
    """The SAML ``nameId`` for the intent's immutable GitHub user id.

    ``VerifiedGitHubIdentity.evidence_ref`` is a provenance pointer with no
    guaranteed format -- there is no construction site for it anywhere in
    ``src/`` -- so parsing a corporate identity out of it would be a guess.
    The published identity snapshot stores ``name_id`` beside the immutable
    user id, so the key is read from there and the LIVE resolver is the
    evidence. A wrong key fails CLOSED: no SAML match means a blocked
    resolution, never a match on somebody else.
    """
    from src.github_jit.catalog import SnapshotOrganizationMismatch
    from src.github_jit.identity import read_identity_snapshot

    try:
        snapshot = read_identity_snapshot(catalog_store, organization_id=intent.organization_id)
    except SnapshotOrganizationMismatch as error:
        raise _Blocked("identity_snapshot_organization_mismatch") from error
    except LookupError as error:
        raise _Blocked("identity_snapshot_unpublished") from error
    matches = [
        identity
        for identity in snapshot.identities
        if identity.github_user_id is not None
        and str(identity.github_user_id) == str(intent.identity.github_user_id)
        and identity.name_id
    ]
    if not matches:
        raise _Blocked("corporate_identity_unknown")
    if len({identity.name_id for identity in matches}) > 1:
        # One GitHub account linked to two corporate identities. Picking
        # either would authorize under an ambiguous binding -- the same
        # refusal ``identity._resolve`` makes in the other direction.
        raise _Blocked("duplicate_user_identity")
    return matches[0].name_id


def _at_least(role: str, required: str) -> bool:
    """Role comparison on the SHARED ordering, never a string compare."""
    return ROLE_ORDER.index(role) >= ROLE_ORDER.index(required)


#: ``GET .../collaborators/{user}/permission``'s legacy ``permission`` field
#: is a FOUR-value READ vocabulary (admin / write / read / none) that folds
#: maintain into write and triage into read. It is NOT the PUT vocabulary
#: (pull / push) that ``client.ROLE_TO_PERMISSION`` writes with, so that table
#: must not be inverted here. ``none`` and anything unrecognised map to no role.
_GET_PERMISSION_TO_ROLE = {"admin": "admin", "write": "write", "read": "read"}


def _effective_role(data) -> str | None:
    """The effective role from ``GET .../permission``.

    ``role_name`` is preferred because it names the built-in role directly
    (maintain and triage included); the legacy ``permission`` field is the
    fallback, in that endpoint's own read vocabulary.
    """
    if not isinstance(data, dict):
        return None
    role_name = data.get("role_name")
    if isinstance(role_name, str) and role_name in ROLE_ORDER:
        return role_name
    permission = data.get("permission")
    if not isinstance(permission, str):
        return None
    return _GET_PERMISSION_TO_ROLE.get(permission)


def _mint(lambda_client, *, broker_function_name: str, intent_id: str) -> dict | None:
    """Invoke the GRANT broker lane.

    THE LANE IS THE ENDPOINT. It is fixed by WHICH FUNCTION is invoked, never
    by a payload field -- the event carries an identifier and nothing else,
    and every value that ends up in the token's scope is read from durable
    state inside the broker.

    The response is NEVER logged wholesale: it carries the token.
    """
    payload = json.dumps({"intent_id": intent_id}).encode("utf-8")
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
        logger.warning("github_jit.grant.broker_invoke_failed exception_class=%s", type(error).__name__)
        return None
    if not isinstance(body, dict):
        return None
    return body


def _audit_token_issued(authority_store: AuthorityStore, *, intent_id: str, issued: dict, now: datetime) -> None:
    """Task 13's report deferred "token issuance metadata" to this task.

    METADATA ONLY -- installation, expiry, scope. The token itself is never
    read out of ``issued`` here, so it cannot reach the audit table even by
    accident. Audit failure never blocks the grant.
    """
    try:
        authority_store.append_audit_event(
            intent_id=intent_id,
            event_id=f"token-{now.isoformat()}",
            event={
                "event": TOKEN_ISSUANCE_AUDIT_EVENT,
                "lane": "grant",
                "installation_id": str(issued.get("installation_id") or ""),
                "expires_at": str(issued.get("expires_at") or ""),
                "repository_ids": [str(value) for value in (issued.get("repository_ids") or [])],
                "permissions": sorted(str(name) for name in (issued.get("permissions") or {})),
            },
            now=now,
        )
    except Exception as error:  # noqa: BLE001 -- an audit write must never decide whether access is granted
        logger.warning("github_jit.grant.audit_failed exception_class=%s", type(error).__name__)


#: The reasons an operation is left pending, for review, after GitHub answered
#: with an invitation. ``scripts/github_jit_resolve.py`` can close these.
INVITATION_CREATED = "invitation_created"
INVITATION_UNADDRESSABLE = "invitation_unaddressable"
INVITATION_REASONS = frozenset({INVITATION_CREATED, INVITATION_UNADDRESSABLE})


def _handle_invitation(
    client: GitHubApiClient,
    *,
    entitlement_store: EntitlementStore,
    authority_store: AuthorityStore,
    result,
    entitlement_key: str,
    intent_id: str,
    operation_id: str,
    generation: int,
    owner: str,
    repo: str,
    grant_id: str,
    now: datetime,
) -> GrantResult:
    """A ``201`` created an INVITATION, which is not access.

    Spec section 7: do not mark active; reconcile and cancel the created
    invitation under the same durable intent. The order here matters:

    1. RECORD IT DURABLY FIRST. If the cancel fails, or this invocation dies
       mid-cleanup, the artefact is still on record for Task 19 -- cleaning up
       something nobody wrote down is not cleanup.
    2. THEN attempt the cancel, ONCE. A 404 from it is UNKNOWN, never
       confirmed cancellation, so its result refines the record but never
       resolves the operation.

    ``invitation_id`` can be ``None`` on a perfectly valid invitation (the
    status decides, the body only refines the id). That case is recorded as
    ``invitation_unaddressable`` -- an invitation that exists and cannot be
    cancelled automatically is an operator's problem, not a silent drop.
    """
    invitation_id = result.invitation_id
    reason = INVITATION_CREATED if invitation_id is not None else INVITATION_UNADDRESSABLE

    _record_evidence(
        authority_store,
        intent_id=intent_id,
        evidence_id=f"invitation-{grant_id}",
        payload={
            "entitlement_key": entitlement_key,
            "grant_id": grant_id,
            "invitation_id": invitation_id,
            "owner": owner,
            "repo": repo,
            "reason": reason,
        },
        now=now,
    )

    cancelled = False
    if invitation_id is not None:
        cancel = client.delete_repository_invitation(owner=owner, repo=repo, invitation_id=invitation_id)
        # SUCCESS is the only shape that proves cancellation. A 404 is
        # UNKNOWN -- it means "no such invitation OR this installation cannot
        # see it", and those are indistinguishable.
        cancelled = cancel.outcome is CallOutcome.SUCCESS
        _record_evidence(
            authority_store,
            intent_id=intent_id,
            evidence_id=f"invitation-cleanup-{grant_id}",
            payload={
                "invitation_id": invitation_id,
                "cancelled": cancelled,
                "outcome": cancel.outcome.value,
                "reason": cancel.reason,
            },
            now=now,
        )

    logger.warning(
        "github_jit.grant.invitation entitlement_key=%s invitation_id=%s cancelled=%s",
        entitlement_key,
        invitation_id,
        cancelled,
    )
    # STAYS GRANT_PENDING WITH ``manual_review``, and that is not a
    # near-miss for FAILED. An invitation is a genuinely UNKNOWN provider
    # outcome, and the model REFUSES ``FAILED`` + ``UNKNOWN`` outright
    # (``_ALLOWED_OUTCOMES``: "FAILED ... never UNKNOWN"). GRANT_PENDING is
    # the only state that admits UNKNOWN, and it is also the honest one: an
    # invitation may still be accepted, so the entitlement is not resolved.
    # ``manual_review`` cannot coexist with a terminal state either, which is
    # the same rule seen from the other side.
    _resolve_operation(
        entitlement_store,
        entitlement_key=entitlement_key,
        operation_id=operation_id,
        generation=generation,
        state=OperationLifecycleState.GRANT_PENDING,
        outcome=ProviderOutcome.UNKNOWN,
        now=now,
        reason=reason,
        manual_review=True,
    )
    return GrantResult(
        "pending",
        reason=reason,
        entitlement_key=entitlement_key,
        grant_id=grant_id,
        invitation_id=invitation_id,
    )


def _record_evidence(authority_store: AuthorityStore, *, intent_id: str, evidence_id: str, payload, now) -> None:
    """M11. Writes to the AUDIT table, never the authority table.

    ``save_evidence`` (the authority table) is a PROTECTED write reserved for
    the boundary and authority processes -- the grant worker's IAM role holds
    ``PutItem`` on the audit table ONLY (``github_jit.tf``), never on the
    authority table (``tests/terraform/test_github_jit.py::
    test_the_worker_roles_cannot_write_the_authority_table`` pins that). The
    OLD call here (``save_evidence``) was therefore ``AccessDenied`` in
    production, on every invitation, and this method's own best-effort
    ``except Exception`` swallowed it silently -- no error anywhere, only a
    missing row. ``append_audit_event`` is the write this worker actually
    holds.

    The event id is suffixed with this write's own timestamp
    (``f"{evidence_id}#{now.isoformat()}"``) rather than reusing
    ``evidence_id`` as the bare key: the audit table is append-only
    (``append_audit_event`` raises ``IntentConflict`` on a repeat key), and
    ``_handle_invitation`` writes two DIFFERENT evidence ids that must not
    collide with an unrelated audit event recorded under the same id for a
    different call elsewhere.
    """
    try:
        authority_store.append_audit_event(
            intent_id=intent_id,
            event_id=f"{evidence_id}#{now.isoformat()}",
            event={"type": evidence_id, **payload},
            now=now,
        )
    except Exception as error:  # noqa: BLE001 -- best-effort; the caller's own verdict must still be returned
        logger.error("github_jit.grant.evidence_failed id=%s exception_class=%s", evidence_id, type(error).__name__)


def _resolve_operation(
    entitlement_store: EntitlementStore,
    *,
    entitlement_key: str,
    operation_id: str,
    generation: int,
    state: OperationLifecycleState,
    outcome: ProviderOutcome,
    now: datetime,
    reason: str,
    manual_review: bool = False,
) -> None:
    """Move the operation out of GRANT_PENDING, releasing its lease.

    Used ONLY where nothing is in flight: the already-sufficient
    short-circuit (no call was made) and the invitation path (the call
    completed and its artefact has been recorded). An UNKNOWN mutation is
    deliberately NOT resolved here -- it stays GRANT_PENDING with its lease,
    which is what Task 19 quarantines on.

    Fix round 1 (M2, Opus review). Catches ``(EntitlementStoreError,
    ClientError)``, matching every other best-effort call site in this
    module (the expiry and freeze sites above). ``advance_generation``
    re-raises a non-conditional ``ClientError`` (throttling, an AWS-side
    fault) by design; catching only ``EntitlementStoreError`` let that
    escape ``execute_grant`` on the already-sufficient resolve -- the
    already-sufficient row would then stay unresolved with NO reason
    recorded, and the sweep would later fail it with nothing to say why
    (the exact P2 hazard this whole task exists to close).
    """
    try:
        entitlement_store.advance_generation(
            entitlement_key,
            operation_id=operation_id,
            expected_generation=generation,
            state=state,
            outcome=outcome,
            now=now,
            manual_review=manual_review,
            resolution_reason=reason,
        )
    except (EntitlementStoreError, ClientError) as error:
        logger.warning(
            "github_jit.grant.resolve_failed entitlement_key=%s reason=%s error=%s",
            entitlement_key,
            reason,
            type(error).__name__,
        )


__all__ = [
    "TOKEN_ISSUANCE_AUDIT_EVENT",
    "GrantResult",
    "execute_grant",
    "grant_id_for",
]
