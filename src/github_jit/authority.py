"""The GitHub AUTHORITY: immutable requests, binding approval, re-evaluation.

Design section 4 points 3 and 4 in executable form. Four responsibilities, and
the reason each has to live HERE rather than in an adapter:

1. **It creates the snapshot.** The principal is resolved from evidence the
   trusted boundary already verified; a claimed actor on the submission is
   never consulted. Signing an existing request row or accepting
   ``approved=true`` is explicitly insufficient (section 4's opening).

2. **It computes the decision.** For automatic approval the authority reruns
   the same trusted policy logic and never accepts a caller's claimed
   approval mode. A submission asserting ``approval_mode: "global"`` gets
   whatever the toggle the AUTHORITY read actually says.

3. **It binds approval to the snapshot** -- Task 8's ``bind_action`` already
   recomputes the digest from stored state, so a modified role/subject/
   repository/duration cannot reuse an approval. What Task 8 did NOT do is
   re-check ELIGIBILITY at approval time: its dispatch verified WHO clicked,
   and would record "approve" on an intent whose stored evaluation was DENY.
   :class:`GitHubRequestPolicy` closes that, and the AWS path's own
   approval-time re-check ("the approval-time re-check will refuse it",
   ``submission_delivery``) is the parity argument for doing so.

4. **It re-evaluates before execution** and NEVER extends the approved limit.

WHY EVERY EVALUATION TAKES AN EXPLICIT INPUT BUNDLE. ``evaluate`` in
``core.workflows`` and ``evaluate_ruleset`` in ``core.policies`` are both pure
for the same reason this module is: an authorization decision that reads
storage inside itself cannot be REPLAYED, and re-evaluation is exactly a
replay of the original decision against fresh inputs. The caller assembles the
inputs, the authority decides, and the versions of everything consumed are
stamped on the snapshot so the comparison at execution time is exact rather
than approximate.

THE STORAGE CONSTRAINT, AND WHY CANCELLATION IS A ROW
------------------------------------------------------
Task 8 gave the trusted boundary ``GetItem`` and ``PutItem`` ONLY on the
authority table -- no ``UpdateItem``, no ``DeleteItem`` -- deliberately, so
that a future edit dropping an in-process condition still could not rewrite a
stored decision. ``AuthorityStore.cancel_intent`` uses ``UpdateItem``, so the
boundary cannot call it.

So a cancellation from the boundary is an append-only PUT at ONE FIXED KEY,
``EVIDENCE#cancellation``. A fixed key rather than ``CANCELLATION#<n>``
because DynamoDB cannot ``ConditionCheck`` a prefix, and the worker's claim
must be able to refuse a cancelled intent ATOMICALLY -- a cancellation landing
between the worker's read and its claim has to lose. ``claim_intent_for_
execution`` therefore became a transaction: the ``Update`` on the intent plus a
``ConditionCheck`` that this one key does not exist. The original
``cancel_intent`` path is untouched and still works; the Put row is an
additional channel for the Put-only boundary, not a replacement.

Being one fixed key also makes replay idempotent for free: the second
cancellation's condition fails, the FIRST one stands, and the audit continues
to say when authority was actually withdrawn rather than when the last
duplicate arrived -- the same semantics ``cancel_intent``'s ``if_not_exists``
gave.
"""

from __future__ import annotations

import dataclasses
import logging
import uuid
from collections.abc import Callable, Collection
from datetime import datetime, timedelta
from typing import Any

from src.core.provider_catalog import GITHUB_TEAM_RULE_PROVIDER
from src.core.risk import requires_manual_review
from src.github_jit.authority_store import AuthorityStore
from src.github_jit.cancellation_reasons import CANCELLATION_REASONS
from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity
from src.github_jit.requester_ids import requires_manual_approval
from src.github_jit.policy import (
    GITHUB_PROVIDER,
    ApprovalMode,
    PolicyBlocked,
    approved_duration_hours,
    evaluate_github_eligibility,
    github_workflow_decision,
    resolve_approval_mode,
    resolve_duration_policy,
    validate_requested_duration,
)
from src.security.policy_authority import PolicyAuthorityError
from src.github_jit.signing import SCHEMA_VERSION as SIGNING_SCHEMA_VERSION
from src.github_jit.target_kinds import TEAM
from src.github_jit.team_models import TeamIntent, is_team_id, kind_of_intent

logger = logging.getLogger(__name__)

#: The single fixed evidence key a cancellation is recorded at. See the module
#: docstring for why it is fixed rather than per-event.
CANCELLATION_EVIDENCE_ID = "cancellation"

#: The evaluation recorded at creation -- the authority's own answer, which
#: the approval-time re-check and the execution-time re-evaluation both read.
EVALUATION_EVIDENCE_ID = "evaluation"

#: Recorded when execution-time re-evaluation refuses to proceed.
REEVALUATION_EVIDENCE_ID = "reevaluation"

#: The CURRENT authorization for an intent -- generation, nonce, anchored
#: durable deadline, and which generation it superseded. Unlike every other
#: evidence row this one is REWRITTEN on renewal, because "which
#: authorization is live" is a question with exactly one answer at a time and
#: a worker must be able to ask it in one GetItem. The append-only history is
#: not lost: each issue also writes an immutable
#: ``EVIDENCE#authorization#<generation>`` row.
AUTHORIZATION_EVIDENCE_ID = "authorization"

#: The protected documents naming which GitHub App installation covers an
#: organization: ``github_installation#<organization_id>``. There is
#: deliberately no default and no fallback: an installation id is a GitHub-side
#: fact this system cannot infer, and a placeholder would mint envelopes naming
#: an installation that does not exist while every test stayed green. The bare
#: ``github_installation`` key was the old single-org document; nothing reads
#: or writes it any more, and its deletion is a later human data step.
INSTALLATION_DOCUMENT_PREFIX = "github_installation#"


def installation_document_key(organization_id: str) -> str:
    return f"{INSTALLATION_DOCUMENT_PREFIX}{organization_id}"


#: Re-exported from ``cancellation_reasons.py`` (T9-R2): every existing
#: caller of ``src.github_jit.authority.CANCELLATION_REASONS`` keeps working
#: unchanged; the definition itself lives in the lean, stdlib-only module so
#: pure code (``decision_status.py``) can see the vocabulary without
#: importing this module's heavy chain (authority_store, policy, signing).


def cancellation_payload(reason: str, *, actor_id: str) -> dict:
    """The ONE builder of a cancellation row's payload.

    The Put-only boundary writes cancellations inside its own transactions
    (evidence_transact_item), so it cannot call record_cancellation. Routing
    every writer through this function keeps the membership check in one
    place for both channels.
    """
    if reason not in CANCELLATION_REASONS:
        raise AuthorityRefused("unknown_cancellation_reason", f"{reason!r} is not a cancellation reason")
    return {"reason": reason, "actor_id": actor_id}


#: The approver recorded for a decision the AUTHORITY made rather than a human.
#: Not a Slack user id shape, deliberately: it can never collide with one, so
#: an audit reader can always tell an automatic approval from a human click.
AUTHORITY_APPROVER = "authority:auto"


class AuthorityRefused(Exception):
    """The authority refused, with a stable machine reason."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message


class RequesterIdentityInconsistent(ValueError):
    """``create_request`` was called with an internally-inconsistent
    requester identity: a missing/blank ``requester_email``, or one that
    does not match the SAML-prefixed ``identity.evidence_ref`` it was
    resolved alongside.

    A ``ValueError`` SUBCLASS, not a bare ``ValueError`` -- deliberately, so
    existing ``pytest.raises((TypeError, ValueError))`` fail-closed tests
    stay green, while a caller (``app_identity_boundary``) that wants to
    catch ONLY this specific class of caller bug -- and not every other
    ``ValueError`` ``create_request``/``GrantIntent``/``VerifiedGitHubIdentity``
    can raise (a bad duration, an empty organization id, a replay-store
    misconfiguration) -- can do so narrowly. A bare ``except ValueError``
    in the boundary would silently reclassify all of those as "identity
    could not be verified", hiding real bugs behind a misleading message.

    THIS IS A CALLER BUG, NEVER THE REQUESTER'S FAULT. It means the handler
    computed two different values for what should be the same person's
    email, and must never be confused with ``PolicyBlocked("requester_
    inactive", ...)``, which is a genuine, expected refusal for someone
    who left the company. The two must never share a reason code an
    operator would read as "eligibility, not to blame".
    """


def _is_listed_approver(slack_user_id: str | None, approver_slack_ids) -> bool:
    """Whether ``slack_user_id`` is in the protected ``admin_users`` list, ignoring stray whitespace and case.

    ``load_policy_inputs`` strips each entry; the id arrives from a Slack lookup that strips too, but neither
    is guaranteed, so both sides are normalised here. Slack ids are upper-case and unique, so ignoring case
    matches the same person and no one else: this never widens who is an approver. ``ApproverPolicy.authorize``
    is untouched and stays an exact match, so an exemption never grants a decision right.
    """
    if not isinstance(slack_user_id, str) or not slack_user_id.strip().isascii():
        return False
    wanted = slack_user_id.strip().upper()
    if not wanted:
        return False
    return any(
        isinstance(entry, str) and entry.strip().isascii() and entry.strip().upper() == wanted
        for entry in (approver_slack_ids or ())
    )


@dataclasses.dataclass(frozen=True)
class RequestRecord:
    """What creation produced: the immutable intent plus its evaluation.

    ``eligible`` is always ``True`` since 2026-09-24: ``create_request`` now
    raises ``PolicyBlocked("ineligible_request", ...)`` before any write when
    the ruleset denies, so a ``RequestRecord`` is only ever returned for a
    request that was NOT denied. The field is kept only for compatibility with
    existing callers/test doubles that still construct or read it.
    """

    intent: GrantIntent
    evaluation: dict
    eligible: bool


@dataclasses.dataclass(frozen=True)
class ReevaluationVerdict:
    """The execution-time answer.

    ``outcome`` is one of ``"proceed"``, ``"requires_reapproval"``,
    ``"deny"``. ``approved_duration_hours`` is meaningful only for
    ``"proceed"`` and is never larger than what was originally approved.
    """

    outcome: str
    reason: str | None
    approved_duration_hours: int | None


def _versions(inputs) -> dict[str, str]:
    """Every policy version consumed, as STRINGS.

    Strings because DynamoDB returns numbers as ``Decimal``, so a replayed
    result would differ from the original by delivery count -- Task 8's
    evidence store refuses numeric versions for exactly this reason and Task
    8's report states the contract explicitly.

    PLURAL because the requirement is "evaluate protected policies and SAVE
    THEIR VERSIONS". Re-evaluation needs to say WHICH input changed, which one
    conflated version cannot express.
    """
    ruleset_version = inputs.ruleset.get("version") if isinstance(inputs.ruleset, dict) else None
    catalog_version = getattr(inputs.duration_catalog, "version", None)
    # The workflow set has no document version of its own -- the rows are
    # independent items. Its fingerprint is the (id, updated_at) pairs, which
    # is what actually decides whether routing could have changed.
    workflow_fingerprint = ";".join(
        sorted(
            f"{row.get('workflow_id')}@{row.get('updated_at')}"
            for row in (inputs.workflows or [])
            if isinstance(row, dict)
        )
    )
    return {
        "ruleset": str(ruleset_version),
        "duration_catalog": str(catalog_version),
        "workflows": workflow_fingerprint,
        "auto_approve": str(bool(inputs.auto_approve_enabled)),
    }


def _evaluate(
    inputs,
    *,
    actor_id: str,
    requester_slack_user_id: str | None,
    email,
    repository_id: str,
    role: str,
    requested_duration_hours,
):
    """The repository form of :func:`_evaluate_target`."""
    return _evaluate_target(
        inputs,
        actor_id=actor_id,
        requester_slack_user_id=requester_slack_user_id,
        email=email,
        provider=GITHUB_PROVIDER,
        account_id=repository_id,
        permission=role,
        requested_duration_hours=requested_duration_hours,
        permanent=False,
    )


def _evaluate_target(
    inputs,
    *,
    actor_id: str,
    requester_slack_user_id: str | None,
    email,
    provider: str,
    account_id: str,
    permission: str,
    requested_duration_hours,
    permanent: bool,
) -> dict:
    """The shared evaluation, run identically at creation and at execution.

    ONE function for both, deliberately: re-evaluation that used a
    second implementation would compare the original decision against a
    different engine's opinion, and every difference would look like a policy
    change.

    A ``permanent`` request has no duration and always needs a human: that
    floor is decided before the MCP exemption, the workflow and
    ``auto_approve``, none of which is consulted. A deny stays a deny.
    """
    # Both fail open on a wrong type: a falsy non-bool would skip the permanent
    # floor, and a team id in another form would miss the rules that list it.
    if not isinstance(permanent, bool):
        raise PolicyBlocked("invalid_target", "permanent must be true or false")
    if provider == GITHUB_TEAM_RULE_PROVIDER and not is_team_id(account_id):
        raise PolicyBlocked("invalid_target", "a team id must be a positive number in text form")
    duration_policy = resolve_duration_policy(
        role=permission,
        catalog_document=inputs.duration_catalog,
        provider=provider,
    )
    if not permanent:
        validated = validate_requested_duration(requested_duration_hours, duration_policy)
    elif requested_duration_hours is None:
        validated = None
    else:
        raise PolicyBlocked("invalid_duration", "a permanent request has no duration")

    # THE OFFBOARDING GATE, AND IT IS RUN AT EVERY ONE OF THE THREE CALL
    # SITES -- creation, the approval re-check, and the execution
    # re-evaluation -- because this function IS all three.
    #
    # ``inputs.group_ids is None`` comes from the STRICT resolver
    # (``load_policy_inputs`` -> ``RulesetSnapshot.group_ids_for``) and means
    # exactly one thing: the directory was read cleanly and this requester has
    # no ACTIVE SCIM row. A read failure never reaches here -- it raised in
    # the loader -- so this can be a terminal refusal without ever converting
    # a transient fault into one.
    #
    # ITS OWN REASON CODE, deliberately not folded into the rule walk's
    # ``ineligible_request``: "this person left the company" and "policy does
    # not cover this repository" call for different operator responses, and
    # the execution path's log line is the audit surface for the first.
    # ``evaluate_github_eligibility`` ALSO refuses a ``None`` on its own, as
    # defence-in-depth for any future caller that reaches the evaluator
    # without coming through here.
    #
    # THIS IS WHAT STOPS A PENDING REQUEST GRANTING AFTER OFFBOARDING:
    # ``reevaluate_before_execution`` re-runs this against a FRESHLY loaded
    # bundle immediately before the authority signs an execution envelope, so
    # a request approved while the requester was employed refuses here once
    # SCIM deactivates them, and no envelope is ever minted.
    if inputs.group_ids is None:
        raise PolicyBlocked(
            "requester_inactive",
            "the requester has no active directory identity",
        )

    rule_decision = evaluate_github_eligibility(
        ruleset=inputs.ruleset,
        email=email,
        group_ids=inputs.group_ids,
        live_group_ids=inputs.live_group_ids,
        repository_id=account_id,
        role=permission,
        provider=provider,
    )

    approval_floor = None
    if permanent:
        mode = ApprovalMode(approval_mode="manual", requires_human=True)
        if rule_decision.action != "deny":
            approval_floor = "permanent"
        approved = None
    else:
        workflow_decision = None
        manual_review = requires_manual_review(permission, account_id, validated)
        if rule_decision.action == "allow" and not manual_review:
            # Only consulted for an ALLOW, matching the AWS ladder: the rule floor
            # short-circuits above the workflow rung, so evaluating a workflow for
            # a denied request would be work whose answer can never be used.
            workflow_decision = github_workflow_decision(
                workflows=inputs.workflows or [],
                requester_email=email,
                group_ids=inputs.group_ids,
                repository_id=account_id,
                role=permission,
                requested_duration_hours=validated,
                provider=provider,
            )

        # The MCP floor, unless the requester is a configured approver. No Slack
        # id (None) is never in the set, so it fails closed to the floor. A team
        # request has no exemption: over MCP another person always approves it.
        is_mcp = requires_manual_approval(actor_id)
        approver_exempt = bool(
            is_mcp
            and provider != GITHUB_TEAM_RULE_PROVIDER
            and requester_slack_user_id
            and _is_listed_approver(requester_slack_user_id, inputs.approver_slack_ids)
        )
        mode = resolve_approval_mode(
            rule_action=rule_decision.action,
            workflow_decision=workflow_decision,
            auto_approve_enabled=bool(inputs.auto_approve_enabled),
            manual_floor=manual_review or (is_mcp and not approver_exempt),
        )
        if is_mcp and rule_decision.action == "allow":
            approval_floor = "skipped_approver" if approver_exempt else "mcp"
        approved = approved_duration_hours(
            requested=validated,
            workflow_hours=mode.workflow_duration_hours,
            policy=duration_policy,
        )
    evaluation = {
        "requester_email": email,
        "requester_slack_user_id": requester_slack_user_id,
        "rule_action": rule_decision.action,
        "rule_id": rule_decision.rule_id,
        "approval_mode": mode.approval_mode,
        "requires_human": mode.requires_human,
        "workflow_id": mode.workflow_id,
        "validated_duration_hours": validated,
        "approved_duration_hours": approved,
        "maximum_hours": duration_policy.maximum_hours,
        "default_hours": duration_policy.default_hours,
        "duration_provider": duration_policy.provider,
        "duration_catalog_version": duration_policy.catalog_version,
        "policy_versions": _versions(inputs),
    }
    if approval_floor is not None:
        evaluation["approval_floor"] = approval_floor
    return evaluation


def _check_requester(requester_email, identity) -> None:
    """The caller-bug checks every creation runs before anything else."""
    if not isinstance(requester_email, str) or not requester_email.strip():
        raise RequesterIdentityInconsistent(
            "create_request requires a non-empty requester_email (the caller's real corporate "
            "email) -- never omitted, never blank, and never the SAML evidence_ref"
        )

    # THE GITHUB SUBJECT (``identity``, resolved via ``evidence_ref``'s email)
    # AND THE SCIM SUBJECT (``requester_email``) MUST BE THE SAME PERSON.
    # ``evidence_ref`` is ``f"saml:{email}"`` by construction at BOTH
    # production resolvers (``_production_identity_resolver``,
    # ``_web_identity_resolver``), so a caller that resolved the GitHub
    # identity for one email and then evaluated eligibility for another
    # has a real bug, not a policy question -- this would otherwise let a
    # request bind ONE person's GitHub account while checking a DIFFERENT
    # person's directory membership. Scoped to the ``saml:`` prefix
    # deliberately: ``evidence_ref``'s format is not guaranteed elsewhere
    # (see ``grant.py``'s docstring), so a caller with a differently-shaped
    # provenance string is not this check's business.
    if identity.evidence_ref.startswith("saml:") and identity.evidence_ref != f"saml:{requester_email}":
        raise RequesterIdentityInconsistent(
            "create_request's identity.evidence_ref does not match requester_email -- the GitHub "
            "subject and the SCIM subject must be resolved from the same corporate email"
        )


def _record_request(*, store, replay_store, intent, evaluation: dict, now: datetime) -> RequestRecord:
    """Store an evaluated request, and commit its approval if it needs no human."""
    # A DENY IS A REFUSAL, NOT A RECORD. Creation's contract is
    # that a refused request leaves the table untouched; a stored deny intent
    # was then handed a Submit button by the Slack path. Both callers catch
    # PolicyBlocked and answer with the per-reason text.
    if evaluation["rule_action"] == "deny":
        raise PolicyBlocked("ineligible_request", "no access rule permits this request")

    store.save_intent(intent, now=now)
    store.save_evidence(intent.intent_id, evidence_id=EVALUATION_EVIDENCE_ID, payload=evaluation, now=now)

    # AUTOMATIC APPROVAL COMMITS ITS DECISION HERE, through the SAME atom a
    # human click uses. "Approved" has exactly one representation in this
    # system -- a decision evidence row whose decision is "approve" -- and the
    # execution gate requires it. Recording only approval_mode="global" on the
    # evaluation row would make an auto-approved request a DEAD path: it could
    # never execute, and it could never be approved either, because an
    # auto-approved notice carries no buttons.
    #
    # Taking the DECISION# claim also makes the invariant hold in the other
    # direction: the key is consumed, so a later human click REPLAYS this
    # result rather than recording a second, conflicting decision.
    if evaluation["requires_human"] is False:
        if replay_store is None:
            # Loud, not silent. A caller that omits the store for an
            # auto-approvable request would otherwise create an intent that
            # can never run while telling the requester it was approved.
            raise ValueError(
                "create_request needs a replay_store to commit an automatic approval; "
                f"intent {intent.intent_id} evaluated to {evaluation['approval_mode']}"
            )
        _commit_automatic_approval(
            store=store,
            replay_store=replay_store,
            intent_id=intent.intent_id,
            evaluation=evaluation,
            now=now,
        )

    logger.info(
        "github_jit.authority.request_created intent_id=%s action=%s mode=%s floor=%s hours=%s",
        intent.intent_id,
        evaluation["rule_action"],
        evaluation["approval_mode"],
        evaluation.get("approval_floor"),
        evaluation["approved_duration_hours"],
    )
    return RequestRecord(
        intent=intent,
        evaluation=evaluation,
        # Always True: a deny raised PolicyBlocked above, before this point.
        # See the docstring on RequestRecord.eligible.
        eligible=True,
    )


def create_request(
    *,
    store: AuthorityStore,
    verified_actor_id: str,
    identity: VerifiedGitHubIdentity,
    organization_id: str,
    repository_id: str,
    role: str,
    requested_duration_hours,
    justification: str,
    inputs,
    now: datetime,
    intent_id: str | None = None,
    requester_email: str | None = None,
    requester_slack_user_id: str | None = None,
    claimed_actor_id: str | None = None,
    claimed_approval_mode: str | None = None,
    replay_store=None,
) -> RequestRecord:
    """Create the IMMUTABLE snapshot from verified submission evidence.

    ``claimed_actor_id`` and ``claimed_approval_mode`` are accepted only so
    that a caller CAN pass what the submission asserted -- and they are
    deliberately never read for a decision. They exist as named parameters
    rather than being silently dropped so that a reader of a call site can see
    the claim was handed over and ignored, rather than wondering whether it
    was forgotten. Logging a mismatch is the only thing they are used for.

    Evaluation happens BEFORE any write. A refused request must leave the
    table untouched -- never a half-written intent whose evaluation row never
    arrived, which a later reader could not tell from a genuine pending one.

    ``requester_email`` MUST be the caller's real corporate email, not an
    absent/blank value silently folded into ``""``. A 2026-09-27 production
    incident had every Slack/web call site pass either the SAML
    ``evidence_ref`` (``"saml:<email>"``, which matches no SCIM row) or
    nothing at all -- and ``email = requester_email or ""`` let that reach
    ``_evaluate`` and get stored on the evaluation row regardless, so every
    later re-evaluation (SUBMIT, approval, execution) inherited the same
    unresolvable value. This is the ONE writer of the evaluation row (the only
    ``save_evidence(..., evidence_id=EVALUATION_EVIDENCE_ID, ...)`` call site
    in the codebase), so it is the one choke point that can catch every
    caller, present and future. The guard fires BEFORE ``_evaluate`` and
    before any write, and raises a caller-bug error distinct from
    ``PolicyBlocked("requester_inactive", ...)``: an empty email here is a
    programming error at the call site, never the same thing as a genuinely
    offboarded requester, and the two must never share a reason code an
    operator would read as "eligibility, not to blame".
    """
    if claimed_actor_id and claimed_actor_id != verified_actor_id:
        # Not an error: an adapter may legitimately forward what the client
        # sent. It is a security-relevant event, so it is logged and dropped.
        logger.warning(
            "github_jit.authority.claimed_actor_ignored verified=%s claimed=%s",
            verified_actor_id,
            claimed_actor_id,
        )

    _check_requester(requester_email, identity)

    resolved_id = intent_id or f"gh_{uuid.uuid4().hex}"
    email = requester_email

    intent = GrantIntent(
        intent_id=resolved_id,
        identity=identity,
        actor_id=verified_actor_id,
        organization_id=organization_id,
        repository_id=repository_id,
        role=role,
        # The MODEL requires a positive int, so an absent duration must be
        # resolved to the role default before construction. Doing it here
        # rather than defaulting inside the model keeps "what the requester
        # asked for" and "what policy decided" from being the same field.
        requested_duration_hours=(
            requested_duration_hours
            if isinstance(requested_duration_hours, int) and not isinstance(requested_duration_hours, bool)
            else _default_hours(inputs, role)
        ),
        justification=justification,
        requested_at=now,
    )

    evaluation = _evaluate(
        inputs,
        actor_id=verified_actor_id,
        requester_slack_user_id=requester_slack_user_id,
        email=email,
        repository_id=repository_id,
        role=role,
        requested_duration_hours=requested_duration_hours,
    )
    if claimed_approval_mode and claimed_approval_mode != evaluation["approval_mode"]:
        logger.warning(
            "github_jit.authority.claimed_mode_ignored computed=%s claimed=%s intent_id=%s",
            evaluation["approval_mode"],
            claimed_approval_mode,
            resolved_id,
        )

    return _record_request(store=store, replay_store=replay_store, intent=intent, evaluation=evaluation, now=now)


def _commit_automatic_approval(*, store, replay_store, intent_id: str, evaluation: dict, now: datetime) -> None:
    """Record the authority's own approval, as ONE atom.

    Mirrors ``decision_dispatch``'s steps 5-7 exactly -- ``begin_claim`` on the
    action-agnostic ``DECISION#<intent_id>`` key, then ``complete_claim``
    co-committing the evidence -- rather than writing the evidence row
    directly. Two reasons: "this delivery is decided" and "here is what was
    decided" must share one atomic fate, and consuming the key is what makes a
    later human click a replay instead of a second decision.

    Result values are STRINGIFIED on the same contract that forces
    ``policy_version`` to a string: the result round-trips through DynamoDB,
    which returns numbers as ``Decimal``, so a replayed delivery must not
    return a value that differs by type from the original.
    """
    from src.security.decision_keys import DECISION_EVIDENCE_ID, decision_replay_key
    from src.security.store import ClaimInProgress

    approved_hours = evaluation["approved_duration_hours"]
    versions = evaluation["policy_versions"]
    claimant = f"authority-{uuid.uuid4()}"
    try:
        outcome = replay_store.begin_claim(decision_replay_key(intent_id), claimant=claimant, now=now)
    except ClaimInProgress:
        logger.info("github_jit.authority.auto_approval_in_progress intent_id=%s", intent_id)
        return
    if outcome.replayed:
        logger.info("github_jit.authority.auto_approval_replayed intent_id=%s", intent_id)
        return

    replay_store.complete_claim(
        decision_replay_key(intent_id),
        claimant=claimant,
        result={
            "decision": "approve",
            "intent_id": intent_id,
            "approver_id": AUTHORITY_APPROVER,
            "approved_duration_hours": str(approved_hours),
        },
        now=now,
        extra_transact_items=[
            store.evidence_transact_item(
                intent_id,
                evidence_id=DECISION_EVIDENCE_ID,
                payload={
                    "decision": "approve",
                    "approver_id": AUTHORITY_APPROVER,
                    "approval_mode": evaluation["approval_mode"],
                    # An INT here, unlike in the replay result: the execution
                    # gate reads this row and needs the number, and an evidence
                    # row is written once and never compared to a replay.
                    "approved_duration_hours": approved_hours,
                    "policy_version": versions["ruleset"],
                    "request_policy_versions": versions,
                },
                now=now,
            )
        ],
    )
    logger.info(
        "github_jit.authority.auto_approved intent_id=%s mode=%s hours=%s",
        intent_id,
        evaluation["approval_mode"],
        approved_hours,
    )


def _default_hours(inputs, role: str, *, provider: str = GITHUB_PROVIDER) -> int:
    """The role's configured default, or BLOCK. Never a guessed number."""
    return resolve_duration_policy(
        role=role,
        catalog_document=inputs.duration_catalog,
        provider=provider,
    ).default_hours


#: The SUBMIT-time cancellation reason each TERMINAL ``PolicyBlocked`` reason
#: becomes, per ``CANCELLATION_REASONS``. This is the single source of truth:
#: ``TERMINAL_SUBMIT_REASONS`` below is DERIVED from these keys rather than
#: listed separately, so there is exactly one place that decides "is this
#: reason terminal" and what it is cancelled AS.
#:
#: ``team_blocked`` is the one team refusal that is terminal: the block list
#: is code, so no operator setting will let the request through later. It is
#: cancelled as ``ineligible_request``.
#:
#: T10-R1 (controller ruling, overrides the original brief/spec wording "the
#: request's own duration errors"): ``duration_above_maximum`` and
#: ``invalid_duration`` are NOT here. ``create_request`` validates the
#: requested duration BEFORE ``save_intent`` (Task 2), so a stored intent's
#: duration was already valid at creation time; if the approval-time
#: re-check raises either of those, it can only be because the DURATION
#: CATALOG was edited between submission and approval (a smaller
#: ``maximum_hours``, for instance) -- an operator action, not something
#: wrong with the request. That is CONFIGURATION, not terminal: SUBMIT must
#: not cancel a live request over an operator's catalog edit.
#: ``invalid_duration`` can also mean a permanent team request that carries
#: hours; the stored-request model refuses those, and it is not terminal either.
SUBMIT_CANCELLATION_REASON = {
    "ineligible_request": "ineligible_request",
    "requester_inactive": "requester_inactive",
    "team_blocked": "ineligible_request",
}

#: Only the keys of the map above are TERMINAL:
#: the request itself is bad (denied by the current ruleset, or the
#: requester is no longer active), and cancelling is safe because
#: resubmission is the correct next step. Derived from
#: ``SUBMIT_CANCELLATION_REASON`` so there is exactly one mapping to keep in
#: sync, per ``test_the_terminal_set_is_derived_from_the_cancellation_map``.
TERMINAL_SUBMIT_REASONS = frozenset(SUBMIT_CANCELLATION_REASON)

#: Every OTHER ``PolicyBlocked``/``DurationCatalogBlocked`` reason this
#: module and its collaborators are known to raise, reachable from
#: ``authorize_request`` -- an unseeded or invalid duration catalog, an
#: unknown role, the request's OWN duration being invalid after a catalog
#: edit (T10-R1), and an unreadable protected baseline. All CONFIGURATION:
#: operator problems, not the requester's, so SUBMIT refuses WITHOUT writing
#: a cancellation and alerts ops instead -- the request stays live for a
#: retry once the configuration is fixed.
#:
#: Listed explicitly (rather than "everything not terminal") so the SCAN
#: test below (``test_every_known_policy_blocked_reason_is_classified``) can
#: assert every reason literal actually raised in ``src/github_jit/`` and
#: ``src/core/duration_catalog.py`` is accounted for by ONE of the two sets
#: -- not merely swallowed by the default.
KNOWN_CONFIGURATION_REASONS = frozenset(
    {
        "duration_above_maximum",
        "invalid_duration",
        "invalid_target",
        "duration_catalog_unconfigured",
        "duration_catalog_invalid",
        "unknown_role",
        "baseline_missing",
        "team_unavailable",
        "team_requests_unavailable",
    }
)


def _classify_refusal(reason: str) -> str:
    """``"terminal"`` or ``"configuration"``, fail-safe to the latter.

    AN UNKNOWN REASON DEFAULTS TO CONFIGURATION. This is the fail-safe
    direction: a new ``PolicyBlocked`` reason nobody has classified yet must
    not silently start cancelling requests just because it is absent from
    the terminal set -- it falls through to configuration whether or not it
    is also in ``KNOWN_CONFIGURATION_REASONS``, exactly like a truly novel
    reason no one has seen yet.
    """
    return "terminal" if reason in TERMINAL_SUBMIT_REASONS else "configuration"


class GitHubRequestPolicy:
    """The approval-time re-check: is this REQUEST still allowed to proceed?

    Distinct from ``ApproverPolicy``, which asks whether the CLICKER may
    decide. Both must pass. Task 8 shipped only the second, so an
    administrator could approve a request the ruleset denies -- the click was
    legitimate and the request was not.

    Plugged into ``dispatch_decision`` as the optional ``request_policy``
    argument, invoked after the approver check and BEFORE the replay claim,
    for the reason every other verification precedes the claim: a refused
    approval must leave no pending claim that would lock out a later
    legitimate one.
    THE INPUTS ARE LOADED LAZILY, per call, and that is a production
    constraint rather than a style choice: the boundary constructs this object
    at its ``dispatch_decision`` call site, BEFORE the intent has been read,
    so it cannot yet know the role whose duration catalog row must be fetched.
    ``load_inputs(role=..., requester_email=...)`` is therefore called once
    the intent is in hand. Tests pass a lambda returning a fixture bundle;
    production passes ``github_jit.inputs.load_policy_inputs``.
    """

    def __init__(self, *, store: AuthorityStore, load_inputs=None, inputs=None, team_policy=None) -> None:
        if load_inputs is None and inputs is None:
            raise ValueError("GitHubRequestPolicy needs either load_inputs or inputs")
        self._store = store
        self._load_inputs = load_inputs
        self._inputs = inputs
        self._team_policy = team_policy

    def authorize_request(self, intent: GrantIntent | TeamIntent) -> tuple[bool, dict]:
        """Re-evaluate against CURRENT inputs. ``(authorized, detail)``.

        THE REQUESTER'S EMAIL COMES FROM THE STORED EVALUATION ROW, not from
        the intent -- ``GrantIntent`` deliberately carries actor and GitHub
        identity, not a corporate email. Re-evaluating with an empty email
        would match no ``principal.users`` rule, so every user-scoped allow
        would pass creation and then refuse its own approval.

        A team request is decided by ``team_policy``
        (``team_authority.authorize_team_request``), never by what follows.
        """
        if kind_of_intent(intent) == TEAM:
            if self._team_policy is None:
                return _approval_refusal("team_requests_unavailable", intent.intent_id)
            return self._team_policy(intent)
        stored = self._store.read_evidence(intent.intent_id, EVALUATION_EVIDENCE_ID) or {}
        email = stored.get("requester_email") or ""
        inputs = self._inputs
        if inputs is None:
            inputs, refusal = _load_for_approval(
                lambda: self._load_inputs(role=intent.role, requester_email=email), intent.intent_id
            )
            if refusal is not None:
                return refusal
        try:
            evaluation = _evaluate(
                inputs,
                actor_id=intent.actor_id,
                requester_slack_user_id=stored.get("requester_slack_user_id"),
                email=email,
                repository_id=intent.repository_id,
                role=intent.role,
                requested_duration_hours=intent.requested_duration_hours,
            )
        except PolicyBlocked as blocked:
            return _approval_refusal(blocked.reason, intent.intent_id)

        return _approval_answer(evaluation, intent.intent_id)


def _approval_refusal(reason: str, intent_id: str) -> tuple[bool, dict]:
    logger.warning("github_jit.authority.approval_blocked reason=%s intent_id=%s", reason, intent_id)
    return False, {"reason": reason, "classification": _classify_refusal(reason)}


def _load_for_approval(load: Callable[[], Any], intent_id: str) -> tuple[Any, tuple[bool, dict] | None]:
    """``(inputs, None)``, or ``(None, refusal)`` when they cannot be loaded."""
    try:
        return load(), None
    except PolicyBlocked as blocked:
        return None, _approval_refusal(blocked.reason, intent_id)
    except PolicyAuthorityError as error:
        # BaselineMissing (an unreadable protected document) or any
        # other PolicyAuthorityError: today this propagates out of
        # the ack path as an unhandled exception. It is not the
        # REQUEST's fault -- it is a configuration/storage problem --
        # so it refuses exactly like an unconfigured duration catalog
        # rather than crashing the caller.
        logger.warning(
            "github_jit.authority.approval_baseline_missing error=%s intent_id=%s",
            type(error).__name__,
            intent_id,
        )
        return None, (False, {"reason": "baseline_missing", "classification": "configuration"})


def _approval_answer(evaluation: dict, intent_id: str) -> tuple[bool, dict]:
    if evaluation["rule_action"] == "deny":
        logger.warning("github_jit.authority.approval_ineligible intent_id=%s", intent_id)
        return False, {"reason": "ineligible_request", "classification": "terminal"}

    return True, {
        "approved_duration_hours": evaluation["approved_duration_hours"],
        "policy_versions": evaluation["policy_versions"],
        "rule_id": evaluation["rule_id"],
        "requires_human": evaluation["requires_human"],
    }


def reevaluate_before_execution(
    *,
    store: AuthorityStore,
    intent: GrantIntent,
    approved_duration_hours: int,
    stored_evaluation: dict,
    inputs,
    now: datetime,
) -> ReevaluationVerdict:
    """Re-run the decision against CURRENT policy, just before execution.

    Design section 4 point 3's replay rule made concrete. Three outcomes:

    * **deny** -- eligibility is gone, or the duration catalog the grant
      depended on was removed. Nothing may execute.
    * **requires_reapproval** -- routing TIGHTENED. A request that was
      automatically approved under a rule that now demands a human must not
      execute on the strength of the automatic decision. Note the asymmetry:
      routing that LOOSENED (manual -> auto) changes nothing, because the
      human approval already obtained is strictly stronger than the automatic
      one that would now suffice.
    * **proceed** -- with a duration that is the MINIMUM of what was approved
      and what current policy permits.

    THE DURATION RULE IS ONE-DIRECTIONAL AND THAT IS THE POINT. A ceiling that
    SHRANK binds, because policy is now stricter than the approval. A ceiling
    that GREW does not, because the human approved four hours and an
    administrator raising a limit afterwards is not that human approving more.
    ``min`` here, never ``max``; the tests mutate it to prove the difference
    is real.
    """
    try:
        current = _evaluate(
            inputs,
            actor_id=intent.actor_id,
            requester_slack_user_id=stored_evaluation.get("requester_slack_user_id"),
            # From the STORED evaluation, for the same reason
            # GitHubRequestPolicy reads it there: the intent has no email, and
            # an empty one silently unmatches every user-scoped rule.
            email=stored_evaluation.get("requester_email") or "",
            repository_id=intent.repository_id,
            role=intent.role,
            requested_duration_hours=intent.requested_duration_hours,
        )
    except PolicyBlocked as blocked:
        return _deny(store, intent.intent_id, reason=blocked.reason, now=now)

    refused = _refused_reevaluation(store, intent.intent_id, current, stored_evaluation, now=now)
    if refused is not None:
        return refused

    # NEVER extend. min(), not max(). Unreachable by design -- a ceiling that
    # fell below the approved limit already denied above, via
    # validate_requested_duration inside _evaluate -- so this is
    # defence-in-depth against a future edit that loosened that check, in the
    # same spirit as maybe_schedule_revocation's own min().
    effective = min(approved_duration_hours, current["maximum_hours"])
    return ReevaluationVerdict(outcome="proceed", reason=None, approved_duration_hours=effective)


def _refused_reevaluation(
    store: AuthorityStore, intent_id: str, current: dict, stored_evaluation: dict, *, now: datetime
) -> ReevaluationVerdict | None:
    """Record why today's decision stops this request, or ``None`` when it does not."""
    if current["rule_action"] == "deny":
        return _deny(store, intent_id, reason="eligibility_revoked", now=now)

    was_automatic = stored_evaluation.get("requires_human") is False
    if was_automatic and current["requires_human"] is True:
        # AND CANCELLED, which needs justifying because "requires
        # reapproval" sounds like a state this intent can recover from.
        #
        # It cannot. The DECISION# key is action-agnostic and already consumed
        # by the automatic approval, so a human clicking approve on THIS
        # intent replays the automatic decision rather than recording a new
        # one -- Task 8's "one decision per intent, ever". Re-approval of the
        # same intent is therefore structurally impossible, and leaving the
        # intent uncancelled would leave it neither executable nor decidable,
        # forever. So re-approval means a NEW intent: this one is cancelled
        # and the requester resubmits, which now routes to manual.
        _record_reevaluation(store, intent_id, outcome="requires_reapproval", reason="routing_tightened", now=now)
        record_cancellation(
            store=store,
            intent_id=intent_id,
            reason="routing_tightened",
            actor_id="authority",
            now=now,
        )
        return ReevaluationVerdict(
            outcome="requires_reapproval", reason="routing_tightened", approved_duration_hours=None
        )
    return None


@dataclasses.dataclass(frozen=True)
class IssuedAuthorization:
    """One signed envelope and the durable facts that outlive it.

    ``token`` is short-lived (``execution_authorization_ttl_seconds``).
    ``grant_deadline`` is NOT: it is when the GitHub access ends, anchored at
    the FIRST authorization and unchanged by every renewal after it. Keeping
    the two on one object rather than returning only the token is deliberate
    -- a caller that never sees the deadline cannot accidentally recompute
    one, and recomputing it is exactly how a dispatch delay buys extra
    access.
    """

    token: str
    generation: int
    nonce: str
    grant_deadline: datetime
    supersedes: int | None


def resolve_installation(policy_store, *, organization_id: str, configured_organizations: Collection[str]) -> str:
    """The GitHub App installation covering ``organization_id``, or REFUSE.

    Read from PROTECTED storage (``PolicyAuthorityStore``), not an
    environment variable and certainly not a constant. Three reasons:

    * An installation id is a GitHub-side fact discovered after the App is
      installed. Putting it in Terraform makes Task 24 hand-maintain a value
      Terraform cannot verify.
    * The document is versioned and writable only through the trusted
      administrator boundary, which design section 4 point 4 requires of
      anything that affects a GitHub authorization decision.
    * Task 14's credential broker needs the same value and must read it from
      the same place, or the two can disagree about which installation a
      token was minted for.

    TWO INDEPENDENT SOURCES FOR THE ORGANIZATION: the protected document AND
    membership in ``configured_organizations`` (``GITHUB_ORGANIZATIONS``,
    which the caller reads). An organization outside the list refuses BEFORE
    any read, so a request for an unconfigured org cannot probe the store.

    Lookup: ONLY the per-org document ``github_installation#<org>``. An absent
    or unreadable document is ``installation_unconfigured``; the bare legacy
    ``github_installation`` document is never read. A per-org document naming
    another organization is corruption and is
    ``installation_organization_mismatch``.

    ``read``, never ``read_optional``: absence is not "no installation
    configured, proceed without one". It is a rollout gate that must block.

    THE ORGANIZATION IS CHECKED, not merely recorded. A document naming a
    different organization would otherwise let one organization's
    installation be aimed at another organization's repository, which is a
    cross-tenant grant with a perfectly valid signature on it.
    """
    from src.security.policy_authority import BaselineMissing

    # A str would substring-match ("6262" or "" passes) and silently drop half
    # of the cross-tenant guard; it is a wiring defect, so raise, don't refuse.
    if isinstance(configured_organizations, (str, bytes)):
        raise TypeError("configured_organizations must be a collection of organization ids, not a string")
    if organization_id not in configured_organizations:
        raise AuthorityRefused(
            "organization_not_configured",
            "this organization is not in the configured organization list",
        )

    per_org_key = installation_document_key(organization_id)
    try:
        document = policy_store.read(per_org_key)
    except BaselineMissing as error:
        raise AuthorityRefused(
            "installation_unconfigured",
            f"no protected {per_org_key} document; GitHub grants are blocked until one is seeded",
        ) from error
    except PolicyAuthorityError as error:
        raise AuthorityRefused(
            "installation_unconfigured",
            f"the protected {per_org_key} document could not be read",
        ) from error

    value = document.value if isinstance(document.value, dict) else {}
    document_organization = value.get("organization_id")
    installation_id = value.get("installation_id")
    if not isinstance(installation_id, str) or not installation_id:
        raise AuthorityRefused(
            "installation_unconfigured",
            f"the {per_org_key} document carries no installation_id",
        )
    if document_organization != organization_id:
        raise AuthorityRefused(
            "installation_organization_mismatch",
            "the configured installation does not cover this intent's organization",
        )
    return installation_id


def authorize_execution(
    *,
    store: AuthorityStore,
    signer,
    intent: GrantIntent,
    approved_duration_hours: int,
    policy_version: str,
    installation_id: str,
    action: str,
    audience: str,
    ttl_seconds: int,
    now: datetime,
) -> IssuedAuthorization:
    """Mint the signed envelope that lets a worker touch GitHub. THE LAST GATE.

    Called only after the caller has established, in this order, that the
    intent exists, that a decision row approves it, and that current policy
    still permits it. This function does not re-establish any of that: it is
    the step that turns an already-made decision into something a different
    principal can act on.

    ORDER INSIDE THIS FUNCTION IS ALSO LOAD-BEARING. The generation and the
    durable deadline are taken FIRST, through a conditional write that
    refuses a cancelled intent, and only then is anything signed. Signing
    first and recording afterwards would leave a valid envelope in a worker's
    hands with no authority-side record that it was ever issued -- which is
    precisely the state a worker's supersession check reads to decide whether
    to obey.

    RENEWAL IS THE SAME CALL. There is no separate ``renew``: a second
    invocation for the same approved intent takes the next generation, mints
    a new nonce, and records the predecessor it supersedes. Having one code
    path is what makes "renewal cannot extend the deadline" true by
    construction rather than by a check somebody has to remember -- the
    deadline is anchored with ``if_not_exists`` on the first call and every
    later call reads back the anchored value.
    """
    from src.github_jit.models import ExecutionAuthorization
    from src.github_jit.signing import envelope_from_authorization

    def sign(generation: int, nonce: str) -> tuple[str, datetime]:
        authorization = ExecutionAuthorization(
            schema_version=SIGNING_SCHEMA_VERSION,
            audience=audience,
            action=action,
            request_id=intent.intent_id,
            organization_id=intent.organization_id,
            installation_id=installation_id,
            repository_id=intent.repository_id,
            # THE IMMUTABLE GITHUB USER ID, never the login. A rename changes the
            # login without changing who was approved, and a login is
            # re-registrable by somebody else once released.
            user_id=intent.identity.github_user_id,
            role=intent.role,
            approved_duration_hours=approved_duration_hours,
            policy_version=policy_version,
            operation_generation=generation,
            nonce=nonce,
            issued_at=now,
            expires_at=now + timedelta(seconds=ttl_seconds),
        )
        return signer.sign(envelope_from_authorization(authorization)), authorization.expires_at

    return _issue_authorization(
        store=store,
        intent_id=intent.intent_id,
        window=timedelta(hours=approved_duration_hours),
        sign=sign,
        evidence={
            "action": action,
            "audience": audience,
            "policy_version": policy_version,
            "approved_duration_hours": approved_duration_hours,
        },
        now=now,
    )


def _issue_authorization(
    *,
    store: AuthorityStore,
    intent_id: str,
    window: timedelta,
    sign: Callable[[int, str], tuple[str, datetime]],
    evidence: dict,
    now: datetime,
) -> IssuedAuthorization:
    """Take the next generation, sign, then record. ``window`` runs from the
    first authorization to the durable deadline; ``sign(generation, nonce)``
    returns the token and when it stops being redeemable.
    """
    nonce = f"n_{uuid.uuid4().hex}"
    # What the deadline WOULD be if this were the first authorization. On a
    # renewal the store returns the ALREADY-ANCHORED one instead and this
    # value is discarded -- see AuthorityStore.issue_authorization_generation.
    generation, grant_deadline = store.issue_authorization_generation(
        intent_id,
        nonce=nonce,
        grant_deadline=now + window,
        now=now,
    )
    supersedes = generation - 1 if generation > 1 else None

    token, expires_at = sign(generation, nonce)

    store.record_authorization(
        intent_id,
        evidence_id=AUTHORIZATION_EVIDENCE_ID,
        payload={
            "generation": generation,
            "nonce": nonce,
            **evidence,
            # THE DURABLE DEADLINE, recorded as the anchored value rather than
            # the proposed one. A reader of this row must see when access
            # actually ends, not when this particular renewal thought it
            # would.
            "grant_deadline": grant_deadline.isoformat(),
            "anchored_at": (grant_deadline - window).isoformat(),
            "issued_at": now.isoformat(),
            "expires_at": expires_at.isoformat(),
            "supersedes": supersedes,
        },
        now=now,
    )
    logger.info(
        "github_jit.authority.authorization_issued intent_id=%s generation=%s supersedes=%s deadline=%s",
        intent_id,
        generation,
        supersedes,
        grant_deadline.isoformat(),
    )
    return IssuedAuthorization(
        token=token,
        generation=generation,
        nonce=nonce,
        grant_deadline=grant_deadline,
        supersedes=supersedes,
    )


@dataclasses.dataclass(frozen=True)
class OperationClaim:
    """What a worker gets back from consuming an authorization.

    ``replayed`` is the field a caller must not ignore: ``False`` means this
    worker claimed the operation and must perform it, ``True`` means the
    operation already exists and this delivery is a redelivery that should
    OBSERVE rather than act. ``state`` is the operation's CURRENT state, not
    the state this delivery would have set -- a redelivery arriving after the
    grant succeeded sees ACTIVE, and re-running the grant on the strength of
    "my message said grant_pending" is exactly the double-grant this exists to
    prevent.
    """

    authorization: Any
    entitlement_key: str
    operation_id: str
    nonce: str
    generation: int
    state: Any
    replayed: bool


def consume_authorization(
    token: str,
    *,
    verifier,
    authority_store: AuthorityStore,
    entitlement_store,
    now: datetime,
    lease_owner: str,
    lease_expires_at: datetime,
    admit_organization: Callable[[str], str | None] | None = None,
) -> OperationClaim:
    """The WORKER's half of the last gate: verify, re-check, consume.

    THE ORDER IS THE SECURITY PROPERTY, and it is stated in the brief:
    validate the envelope FIRST, then read CURRENT intent / cancellation /
    policy state. A signature proves the envelope was minted; it does not
    prove the world has not changed since. Concretely:

    1. **Verify the envelope** -- pinned key, pinned algorithm, canonical
       bytes, unexpired. Everything here is cheap and attacker-independent,
       so an attacker cannot make this process do storage work by presenting
       rubbish.
    2. **Read CURRENT authority state** -- the intent exists, is not
       cancelled, its decision row still says approve, this generation is the
       LIVE one, and the durable grant deadline has not passed.
    3. **Consume the nonce ATOMICALLY** into an operation UNDER THIS
       INVOCATION'S LEASE, via ``EntitlementStore.begin_operation``, which
       writes the operation row, the lease and its due row, and the nonce
       marker in ONE transaction. A repeat delivery finds the marker and
       OBSERVES the existing operation at its current state; it never
       rewrites the first worker's lease.

    WHY THE LEASE IS TAKEN AT THE CLAIM AND NOT LATER. The reconciliation
    sweep reaches a row only through the due index, and only a lease puts a
    row there. A claim without one is a ``GRANT_PENDING`` row the sweep can
    never see: any exit between the claim and the grant worker's own lease
    write (a refusal, a throttle, a crash, a timeout) would leave it blocking
    every later operation on the entitlement, grant AND revoke, with nothing
    to page anyone. ``lease_owner`` and ``lease_expires_at`` are therefore
    required, with no default, so a caller cannot forget them.

    WHY SUPERSESSION IS CHECKED HERE AND NOT ONLY IN THE ENVELOPE. A renewal
    mints a higher generation but cannot reach into a worker's memory and
    invalidate the envelope it already holds. Both envelopes verify; both may
    be unexpired. The only thing that distinguishes them is authority state,
    which is why the worker reads it.

    THE CROSS-TABLE WINDOW, NAMED RATHER THAN HIDDEN. Step 2 reads the
    AUTHORITY table and step 3 writes the ENTITLEMENT table. The worker role
    holds no ``dynamodb:ConditionCheckItem`` on the authority table, so these
    cannot be one transaction: a cancellation landing between them is not
    refused by this call. That window is bounded and it is covered, not
    ignored:

    * The authority's own ``claim_intent_for_execution`` DOES condition on
      the cancellation row atomically, and runs before any envelope is
      minted, so a cancellation before issuance never yields an envelope at
      all.
    * A cancellation after issuance is caught here on any subsequent
      delivery, and by the reconciliation sweep (Tasks 19/20) for the one
      in-flight operation.
    * Closing it fully would require granting the worker
      ``dynamodb:ConditionCheckItem`` on the authority table so that the
      begin_operation transaction could include a ConditionCheck on
      ``EVIDENCE#cancellation``. That is a read-class action and does not
      widen the writer set. **Task 17 must decide this explicitly** -- see
      this task's report.
    """
    from src.github_jit.authority_store import CANCELLATION_EVIDENCE_SK

    # -- 1. THE ENVELOPE. Nothing is read from storage until this returns.
    authorization = verifier.verify(token, now=now)

    intent_id = authorization.request_id
    stored = authority_store.read_intent_for_action(intent_id)
    if stored is None:
        raise AuthorityRefused("unknown_intent", "the authorization names an intent that does not exist")

    # THE ENVELOPE'S ORGANIZATION MUST BE THE STORED INTENT'S. The signature
    # proves the authority minted the envelope, not that it names the org the
    # intent lives in; consuming org B's envelope against org A's intent would
    # run org A's grant under the wrong installation. ``admit_organization``
    # is the caller's hook (e.g. a paused-org check) and runs after the
    # mismatch check, before anything is claimed.
    if authorization.organization_id != stored.intent.organization_id:
        raise AuthorityRefused(
            "authorization_organization_mismatch",
            "the authorization names a different organization than the stored intent",
        )
    if admit_organization is not None:
        refusal = admit_organization(stored.intent.organization_id)
        if refusal is not None:
            raise AuthorityRefused(refusal, "the organization is not admitted for this operation")

    # -- 2. CURRENT STATE. A cancelled intent must NEVER yield a usable
    # authorization, and it is recorded through TWO channels: the boundary's
    # append-only evidence row, and the authority's own cancelled_at
    # attribute. Both are checked, because either alone would miss half the
    # cancellations this system can record.
    if stored.cancelled_at is not None:
        raise AuthorityRefused("intent_cancelled", "the intent was cancelled")
    if authority_store.read_evidence(intent_id, CANCELLATION_EVIDENCE_SK) is not None:
        raise AuthorityRefused("intent_cancelled", "the intent was cancelled")

    decision = authority_store.read_evidence(intent_id, "decision") or {}
    if decision.get("decision") != "approve":
        raise AuthorityRefused("not_approved", "no approval decision stands for this intent")

    # NO DEFAULTS ON EITHER OF THESE. An intent with no authorization row was
    # never authorized; defaulting the generation to 0 would still refuse, but
    # as "superseded", which tells an operator a renewal happened when nothing
    # was ever issued.
    current = authority_store.read_evidence(intent_id, AUTHORIZATION_EVIDENCE_ID)
    if not current or "generation" not in current:
        raise AuthorityRefused("no_authorization_issued", "no authorization has been issued for this intent")
    live_generation = int(current["generation"])
    if authorization.operation_generation != live_generation:
        raise AuthorityRefused(
            "authorization_superseded",
            "a newer authorization generation has been issued for this intent",
        )
    # DEFENCE IN DEPTH, and still unreachable through today's code paths --
    # but by a DIFFERENT route than before, and the old reasoning is dead.
    #
    # It used to be that issue_authorization_generation wrote the generation
    # and the nonce in ONE UpdateItem whose ALL_NEW return echoed the caller's
    # own write, so no caller could ever observe another's nonce. That is no
    # longer how it works: it is a transact_write_items now (to ConditionCheck
    # the boundary's cancellation row), transactions return no attributes, and
    # the post-state is re-read -- so two racing renewals CAN read the same
    # row and one of them does see the other's nonce.
    #
    # What keeps a mismatched nonce off a PUBLISHED authorization is one step
    # earlier: that race loser raises IntentConflict inside
    # issue_authorization_generation and never reaches record_authorization.
    # So no live authorization row is ever written with a nonce other than its
    # own generation's, and an envelope matching the live generation still
    # necessarily matches the live nonce.
    #
    # Kept for the same reason reevaluate_before_execution keeps its min():
    # that invariant now lives in a different function from this check, so an
    # edit to the store's conflict handling could break it here without
    # touching this file.
    if current.get("nonce") != authorization.nonce:
        raise AuthorityRefused("authorization_superseded", "this authorization is not the live one")

    # THE DURABLE DEADLINE, which is NOT the envelope's expiry. An envelope
    # renewed past this point still verifies and is still unexpired -- and
    # must still not execute, or renewal would buy extra access by the back
    # door.
    # ``if deadline and ...`` would make a row without one SKIP this check
    # entirely -- unbounded access, the exact failure this task exists to
    # prevent. A missing deadline refuses.
    deadline = current.get("grant_deadline")
    if not deadline:
        raise AuthorityRefused("no_grant_deadline", "the authorization row carries no durable grant deadline")
    if datetime.fromisoformat(deadline) <= now:
        raise AuthorityRefused("grant_deadline_passed", "the durable grant deadline has passed")

    # -- 3. ATOMIC CONSUMPTION. begin_operation writes the operation row and
    # the nonce marker in ONE transaction and returns the EXISTING operation
    # for a replayed nonce, so single-consumption and repeat-delivery
    # observation are one primitive rather than two racing checks.
    from src.github_jit.models import OperationLifecycleState

    entitlement_key = stored.intent.entitlement_key()
    begun = entitlement_store.begin_operation(
        entitlement_key,
        operation_id=f"op_{authorization.nonce}",
        nonce=authorization.nonce,
        state=OperationLifecycleState.GRANT_PENDING,
        now=now,
        lease_owner=lease_owner,
        lease_expires_at=lease_expires_at,
    )
    operation = begun.operation
    # ``created`` COMES FROM THE STORE, which is the only place that knows it.
    #
    # This was previously derived from a read taken BEFORE begin_operation,
    # and that is wrong under concurrency: two first deliveries both read an
    # absent entitlement, one creates the row and one receives it back, and
    # BOTH would conclude they created it -- so both would act on a claim this
    # module documents as "not advisory". begin_operation either completes its
    # transaction or lands in the ConditionalCheckFailed branch and finds the
    # existing nonce marker; that branch IS the answer. Taking it from there
    # also drops a round trip.
    replayed = not begun.created

    logger.info(
        "github_jit.authority.authorization_consumed intent_id=%s generation=%s replayed=%s state=%s",
        intent_id,
        authorization.operation_generation,
        replayed,
        operation.state.value,
    )
    return OperationClaim(
        authorization=authorization,
        entitlement_key=entitlement_key,
        operation_id=operation.operation_id,
        nonce=authorization.nonce,
        generation=operation.generation,
        state=operation.state,
        replayed=replayed,
    )


def _deny(store: AuthorityStore, intent_id: str, *, reason: str, now: datetime) -> ReevaluationVerdict:
    """Record the refusal AND cancel the intent. Denied is TERMINAL.

    The cancellation is the load-bearing half. Without it a retried worker
    could re-run this re-evaluation against restored policy and proceed --
    which would make the denial advisory rather than a decision, and design
    section 6 states that denied is terminal. The cancellation row is what the
    claim's ConditionCheck refuses on, forever.
    """
    _record_reevaluation(store, intent_id, outcome="deny", reason=reason, now=now)
    record_cancellation(
        store=store,
        intent_id=intent_id,
        reason="reevaluation_denied",
        actor_id="authority",
        now=now,
    )
    return ReevaluationVerdict(outcome="deny", reason=reason, approved_duration_hours=None)


def _record_reevaluation(store: AuthorityStore, intent_id: str, *, outcome: str, reason: str, now: datetime) -> None:
    """Append the refusal, tolerating a replay.

    A refused re-evaluation that is retried must not raise on the second
    attempt: the row already says what happened, and the FIRST verdict stands
    for the same reason the first cancellation does.
    """
    from src.github_jit.authority_store import AuthorityStoreError

    try:
        store.save_evidence(
            intent_id,
            evidence_id=REEVALUATION_EVIDENCE_ID,
            payload={"outcome": outcome, "reason": reason},
            now=now,
        )
    except AuthorityStoreError:
        logger.info("github_jit.authority.reevaluation_already_recorded intent_id=%s", intent_id)


def record_cancellation(
    *,
    store: AuthorityStore,
    intent_id: str,
    reason: str,
    actor_id: str,
    now: datetime,
) -> None:
    """Record a one-way, immutable CANCELLATION intent.

    Deny, withdraw and manual revoke all land here: each is a decision that
    this authorization must never execute, and the design requires all three
    to become immutable cancellation intents rather than status edits.

    Written as an append-only PUT at a single fixed key, so the Put-only
    trusted boundary can perform it and so ``claim_intent_for_execution`` can
    ``ConditionCheck`` it atomically. A replay is a no-op that leaves the
    FIRST cancellation in place.
    """
    from src.github_jit.authority_store import AuthorityStoreError

    payload = cancellation_payload(reason, actor_id=actor_id)

    try:
        store.save_evidence(
            intent_id,
            evidence_id=CANCELLATION_EVIDENCE_ID,
            payload=payload,
            now=now,
        )
    except AuthorityStoreError:
        # Already cancelled. One-way and idempotent by construction.
        logger.info("github_jit.authority.already_cancelled intent_id=%s", intent_id)
        return

    logger.info("github_jit.authority.cancelled intent_id=%s reason=%s actor=%s", intent_id, reason, actor_id)


def resolve_entitlement_review(
    *,
    entitlement_store,
    entitlement_key: str,
    action: str,
    evidence,
    reason: str,
    expected_generation: int,
    approver,
    now: datetime,
):
    """TASK 20. The authority's entry point for a protected administrator
    resolution.

    WHY IT LIVES HERE rather than callers reaching into
    ``src.github_jit.audit`` directly: ``resolve_review`` is a PRIVILEGED
    action, and privileged actions on this feature are reached through the
    authority so there is exactly one place an approver check can be added and
    audited. A Slack or web adapter that imported the audit module itself
    would be a second door, and the next one would forget the check.

    ``approver`` IS THE AUTHENTICATED IDENTITY OBJECT, not an email string --
    what ``web_ingress.authenticate_human`` returned. The type is the control:
    an email string can be substituted by anything that can put a string in a
    request body (this repo has shipped the alice/malice substitution bug
    before), whereas there is no field in a body that becomes a session. It is
    the same rule ``create_request`` applies to ``claimed_actor_id`` and the
    reason ``updated_by`` is trustworthy in ``admin_authoring``.

    APPROVER ELIGIBILITY IS NOW CHECKED HERE. Design section 4.4 requires the
    authority to verify eligible approver identity itself; Task 20 recorded
    the approver without checking it, on the ground that no roster existed.
    One does: ``security.admin_authoring.require_admin``, the guard the
    ruleset PUT already uses. This calls THAT function rather than restating
    its rules -- four separate refusals (no session, not an admin, an
    agent-marked session, a non-first-party credential), each of which the
    escape hatch was previously open to. A second implementation of "who is
    an administrator" is how the two drift apart, and the copy that drifts
    permissive is the one nobody notices.

    WHY THE FIRST-PARTY CHECK MATTERS ON THIS DOOR SPECIFICALLY: resolving a
    review is strictly larger than ``approvals:write`` -- it settles an
    entitlement the automated paths could not -- so a DCR/MCP oauth client
    carrying ``is_admin`` must not reach it, exactly as it must not reach
    rules authoring.

    NO PRODUCTION CALLER WIRES THIS DOOR YET. The Slack and web adapters do
    not expose a resolution action, so today the only callers are tests. The
    plumbing an adapter owes is one thing and nothing more: pass the
    ``WebIdentity`` that ``authenticate_human`` returned straight through as
    ``approver``. It must never construct an identity from the request body,
    and must never pass an email string.
    """
    from src.github_jit.audit import APPROVER_UNAUTHORIZED, ResolveReviewRefused, resolve_review
    from src.security import admin_gate
    from src.security.admin_gate import AdminWriteRefused

    # THE AUTHORIZATION GATE, AT THE DOOR. Before any store read, so an
    # ineligible caller cannot use the privileged action to probe entitlement
    # state either. Looked up through the MODULE rather than imported by name
    # so the shared guard is the one thing that decides -- and so a test that
    # patches it observes this call site too.
    #
    # ``admin_gate``, NOT ``admin_authoring``, AND THE DISTINCTION IS LOAD-
    # BEARING. Both expose the same guard -- admin_authoring re-exports it --
    # but importing it from the AUTHORING module pulls that module's closure
    # into this Lambda: core.audit for the ruleset audit row, and core.
    # oauth_store via web_ingress. This function then needs AUDIT_LOG_TABLE and
    # three OAUTH_* variables that github_jit.tf does not set on it, and
    # get_table_name answers a missing variable with a DEFAULT table name
    # instead of raising -- an authority that refuses every request while
    # reporting the intent does not exist. admin_gate is a leaf that imports
    # nothing first-party, so the guard arrives without the store layer.
    try:
        approver_email = admin_gate.require_admin(approver)
    except AdminWriteRefused as error:
        raise ResolveReviewRefused(APPROVER_UNAUTHORIZED, str(error)) from error

    return resolve_review(
        entitlement_store=entitlement_store,
        entitlement_key=entitlement_key,
        action=action,
        evidence=evidence,
        reason=reason,
        expected_generation=expected_generation,
        approver=approver_email,
        now=now,
    )
