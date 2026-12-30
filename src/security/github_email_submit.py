"""The email-surface submit core: web console and MCP create a GitHub request here.

It is the orchestration of ``app_identity_boundary.handle_github_jit_submission``
from the claim onwards, minus everything Slack-shaped (modal, metadata MAC,
receipt DM), and it answers with an :class:`EmailSubmitOutcome` instead of a
Slack response. The surfaces differ only in how they report the outcome.

ORDER: gates (intake, surface, organization), the claim, the Slack lookup, the
create, a consistent read-back of the stored decision and evaluation, ONE
transaction that completes the claim and records the submission, then a tail
that can never fail the request. Every exit between the claim and the commit
releases the claim, except where the Slack path does not (see below).

EVERY DEPENDENCY ON THE BOUNDARY IS INJECTED (:class:`EmailSubmitServices`).
The boundary imports this module, never the other way round, and the injected
callables are the boundary's own helpers, so no Slack-path logic moves.

RELEASE RULES, mirrored from the Slack path: a refusal or a transport fault
before the commit releases the claim; ``ClaimInProgress`` is someone else's
claim and is never released; an unknown commit outcome that did not land, and a
``busy`` commit, are not released (the lease lapses and the retry replays).
A replayed claim is complete and is never released.

NO RECEIPT DM (owner O9): the requester hears the outcome through the follow-up
result DM only.

Messages are code-authored. They never carry caller text or an exception's text.
"""

from __future__ import annotations

import dataclasses
import logging
import uuid
from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any, Literal

from src.github_jit.target_kinds import REPOSITORY, TEAM

logger = logging.getLogger(__name__)

Surface = Literal["web", "mcp"]

#: Outcome codes. Kept as literals (not imported from ``web_github``) so this
#: module never depends on the routes that call it; a test pins the two
#: spellings together and pins that every code has an HTTP status.
CREATED = "created"
REPLAYED = "replayed"
INTAKE_PAUSED = "github_intake_paused"
CONFIRM_IN_SLACK = "github_confirm_in_slack"
MCP_DISABLED = "github_mcp_requests_disabled"
ORGANIZATION_UNKNOWN = "github_organization_unknown"
ORGANIZATION_PAUSED = "github_organization_paused"
REPOSITORY_UNAVAILABLE = "github_repository_unavailable"
CATALOG_UNAVAILABLE = "github_catalog_unavailable"
IDENTITY_UNRESOLVED = "github_identity_unresolved"
SUBJECT_MISMATCH = "github_subject_mismatch"
IDENTITY_INCONSISTENT = "github_identity_inconsistent"
REQUEST_REFUSED = "github_request_refused"
SUBMIT_IN_PROGRESS = "github_submit_in_progress"
BUSY = "github_busy"
IDEMPOTENCY_KEY_REUSED = "idempotency_key_reused"
INCONSISTENT_STATE = "inconsistent_state"
TEAM_DISABLED = "github_team_requests_disabled"

#: Every FIXED code this core can answer. The preflight reasons
#: (``already_has_access`` ...), the ``TeamRefused`` reasons and the
#: ``PolicyBlocked`` reasons are an open
#: set that comes from the exception, so they are not listed here.
FIXED_CODES = (
    CREATED,
    REPLAYED,
    INTAKE_PAUSED,
    CONFIRM_IN_SLACK,
    MCP_DISABLED,
    ORGANIZATION_UNKNOWN,
    ORGANIZATION_PAUSED,
    REPOSITORY_UNAVAILABLE,
    CATALOG_UNAVAILABLE,
    IDENTITY_UNRESOLVED,
    SUBJECT_MISMATCH,
    IDENTITY_INCONSISTENT,
    REQUEST_REFUSED,
    SUBMIT_IN_PROGRESS,
    BUSY,
    IDEMPOTENCY_KEY_REUSED,
    INCONSISTENT_STATE,
    TEAM_DISABLED,
)

_MESSAGES: Mapping[str, str] = {
    INTAKE_PAUSED: (
        "GitHub access requests are paused right now. Existing grants are unaffected "
        "and will still expire and be revoked on schedule."
    ),
    CONFIRM_IN_SLACK: "GitHub repository access is requested in Slack. Open the Cloud Access app in Slack.",
    MCP_DISABLED: "GitHub access requests over MCP are not available yet. Request access in Slack instead.",
    ORGANIZATION_UNKNOWN: "That GitHub organization is not one this system manages.",
    ORGANIZATION_PAUSED: "Requests for that GitHub organization are paused right now.",
    REPOSITORY_UNAVAILABLE: "That repository is not available to request. Pick a different repository.",
    CATALOG_UNAVAILABLE: "The repository catalog has not been published yet. An operator needs to run the sync.",
    IDENTITY_UNRESOLVED: (
        "Your GitHub identity could not be resolved from your corporate account. "
        "An operator needs to fix the SAML link before you can request repository access."
    ),
    SUBJECT_MISMATCH: (
        "The GitHub account shown to you no longer matches the one linked to your corporate account. "
        "Reload and review the request."
    ),
    IDENTITY_INCONSISTENT: (
        "We could not verify your identity for this request. Please try again or contact "
        "an operator if this keeps happening."
    ),
    REQUEST_REFUSED: "This request was refused.",
    SUBMIT_IN_PROGRESS: "This request is already being submitted. Please wait a moment.",
    BUSY: "GitHub access requests are busy right now. Please try again in a moment.",
    IDEMPOTENCY_KEY_REUSED: "That Idempotency-Key was already used for a different request.",
    INCONSISTENT_STATE: "This request could not be completed. Please try again or contact an operator.",
    TEAM_DISABLED: "GitHub team requests are not available right now.",
}

#: The texts that would otherwise speak of repositories to a team requester.
_TEAM_MESSAGES: Mapping[str, str] = {
    CONFIRM_IN_SLACK: "GitHub team membership is requested in Slack. Open the Cloud Access app in Slack.",
    MCP_DISABLED: "GitHub team requests over MCP are not available yet. Request access in Slack instead.",
}

#: The Slack lookup's own budget slice: at most this, and only what is left
#: after reserving the rest of the request (create, commit, tail).
_LOOKUP_MAX_SECONDS = 2.0
_LOOKUP_RESERVED_SECONDS = 8.0


@dataclasses.dataclass(frozen=True)
class EmailSubmitRequest:
    surface: Surface
    email: str
    #: ``organization_id``, ``repository_id``, ``role``, ``justification``, ``requested_duration_hours``.
    #: A team request holds ``target_kind="team"``, ``organization_id``, ``team_id``, ``grant_mode``,
    #: ``justification`` and ``requested_duration_hours``; a repository request names no kind.
    fields: dict
    shown_subject: Mapping[str, str] | None
    claim_key: str
    body_sha256: str


@dataclasses.dataclass(frozen=True)
class EmailSubmitOutcome:
    code: str
    message: str
    intent_id: str | None = None
    route: Literal["approval", "execute"] | None = None
    record: Any = None
    github_login: str | None = None
    status: str | None = None


@dataclasses.dataclass(frozen=True)
class TeamSubmitServices:
    """What a team request needs beside the rest. ``enabled`` is the team flag, and
    ``create`` takes the keyword arguments of ``create_from_email_boundary``.
    """

    enabled: Callable[[], bool]
    create: Callable[..., Any]


@dataclasses.dataclass(frozen=True)
class EmailSubmitServices:
    """Everything the core needs from its host, injected.

    ``deps`` is the email-surface ``Deps`` bundle (``web_boundary_deps``) and
    ``get_stores`` returns the boundary's email-surface store dict (a
    ``view_claim_store`` on the 35 s lease and the ``authority_store``).
    ``slack_gateway`` takes a SUB-deadline and returns a gateway or ``None``.
    ``read_snapshot`` is ``github_followup.read_snapshot`` over the
    email-surface stores. ``create`` and ``commit`` default to
    ``create_from_email_boundary`` and ``commit_submission``. Without ``teams``
    a team request is refused.
    """

    deps: Any
    deadline: Any
    now: Callable[[], datetime]
    intake_open: Callable[[], bool]
    non_primary_orgs_allowed: Callable[[Any], bool]
    get_stores: Callable[[], Mapping[str, Any]]
    release_claim: Callable[..., None]
    commit_landed: Callable[..., bool]
    invoke_followup: Callable[[str, Any], None]
    invoke_authority: Callable[[str, Any], None]
    slack_gateway: Callable[[Any], Any]
    read_snapshot: Callable[[str], Any]
    create: Callable[..., Any] | None = None
    commit: Callable[..., Any] | None = None
    teams: TeamSubmitServices | None = None


def web_claim_key(actor_id: str, idempotency_key: str) -> str:
    return "GHWEB#" + str(uuid.uuid5(uuid.NAMESPACE_URL, "github-web-submit:" + actor_id + "\x1f" + idempotency_key))


def web_claim_key_for_email(email: str, idempotency_key: str) -> str:
    """The web claim key for a verified email: binds the key to the ``web:`` actor id."""
    from src.github_jit.requester_ids import web_actor_id

    return web_claim_key(web_actor_id(email), idempotency_key)


def mcp_claim_key(
    *,
    email: str,
    organization_id: str,
    repository_id: str,
    role: str,
    duration_hours: int | None,
    justification: str,
    hour: str,
) -> str:
    """``hour`` is the UTC hour, ``"%Y-%m-%dT%H"``: the same call within the hour replays."""
    parts = [email, organization_id, repository_id, role, str(duration_hours or ""), justification, hour]
    return "GHMCP#" + str(uuid.uuid5(uuid.NAMESPACE_URL, "github-mcp-submit:" + "\x1f".join(parts)))


def mcp_team_claim_key(
    *,
    email: str,
    organization_id: str,
    team_id: str,
    grant_mode: str,
    duration_hours: int | None,
    justification: str,
    hour: str,
) -> str:
    """:func:`mcp_claim_key` for a team, under its own prefix and name space."""
    parts = [email, organization_id, team_id, grant_mode, str(duration_hours or ""), justification, hour]
    return "GHMCPT#" + str(uuid.uuid5(uuid.NAMESPACE_URL, "github-mcp-team-submit:" + "\x1f".join(parts)))


def _is_team(request: EmailSubmitRequest) -> bool:
    return request.fields.get("target_kind") == TEAM


def _refusal(code: str, message: str | None = None) -> EmailSubmitOutcome:
    return EmailSubmitOutcome(code=code, message=message or _MESSAGES[code])


def _lookup_slack_user_id(request: EmailSubmitRequest, services: EmailSubmitServices) -> str | None:
    """The requester's Slack id, or ``None``. NEVER FAILS THE REQUEST.

    Bounded by a sub-deadline of ``min(2.0, remaining - 8.0)`` seconds, built
    through the injected gateway factory. No budget, no gateway, no such user or
    any error is ``None``, which for MCP means the manual floor applies.
    """
    budget = min(_LOOKUP_MAX_SECONDS, services.deadline.remaining() - _LOOKUP_RESERVED_SECONDS)
    if budget <= 0.0:
        logger.info("github_jit.email_submission.slack_lookup_skipped_budget surface=%s", request.surface)
        return None
    try:
        from src.security.deadline import Deadline

        gateway = services.slack_gateway(Deadline.start(budget_seconds=budget))
        if gateway is None:
            return None
        user_id = gateway.lookup_user_by_email(email=request.email)
    except Exception as error:  # noqa: BLE001 -- a lookup failure must never refuse the request
        logger.warning(
            "github_jit.email_submission.slack_lookup_failed surface=%s exception_class=%s",
            request.surface,
            type(error).__name__,
        )
        return None
    if not isinstance(user_id, str) or not user_id.strip():
        return None
    return user_id.strip()


def unusable_email_outcome() -> EmailSubmitOutcome:
    """The refusal for a verified email that cannot become an actor id (a control character)."""
    return _refusal(IDENTITY_UNRESOLVED)


def submit_email_request(
    request: EmailSubmitRequest,
    *,
    surface_enabled: Callable[[], bool],
    services: EmailSubmitServices,
) -> EmailSubmitOutcome:
    from botocore.exceptions import BotoCoreError, ClientError

    from src.security.deadline import CLAIM_FLOOR_SECONDS
    from src.security.store import ClaimInProgress, ReplayStoreError

    surface = request.surface
    deps = services.deps
    deadline = services.deadline

    from src.github_jit.requester_ids import mcp_actor_id, web_actor_id

    try:
        (web_actor_id if surface == "web" else mcp_actor_id)(request.email)
    except ValueError:
        logger.warning("github_jit.email_submission.email_unusable surface=%s", surface)
        return unusable_email_outcome()

    if not services.intake_open():
        logger.warning("github_jit.email_submission.intake_paused surface=%s", surface)
        return _refusal(INTAKE_PAUSED)
    if not surface_enabled():
        logger.info("github_jit.email_submission.surface_disabled surface=%s", surface)
        code = CONFIRM_IN_SLACK if surface == "web" else MCP_DISABLED
        return _refusal(code, _TEAM_MESSAGES[code] if _is_team(request) else None)
    if _is_team(request) and (services.teams is None or not services.teams.enabled()):
        logger.info("github_jit.email_submission.teams_disabled surface=%s", surface)
        return _refusal(TEAM_DISABLED)

    organization_id = request.fields.get("organization_id")
    if organization_id not in deps.organizations:
        logger.warning("github_jit.email_submission.organization_unknown surface=%s", surface)
        return _refusal(ORGANIZATION_UNKNOWN)
    if organization_id != deps.organizations.primary.organization_id and not services.non_primary_orgs_allowed(deps):
        logger.warning("github_jit.email_submission.non_primary_paused surface=%s", surface)
        return _refusal(ORGANIZATION_PAUSED)

    if not deadline.allows(CLAIM_FLOOR_SECONDS):
        logger.info("github_jit.email_submission.busy_before_claim surface=%s", surface)
        return _refusal(BUSY)

    stores = services.get_stores()
    view_claim_store = stores["view_claim_store"]
    authority_store = stores["authority_store"]
    key = request.claim_key
    claimant = f"boundary-{uuid.uuid4()}"

    def release(reason: str) -> None:
        services.release_claim(view_claim_store, key, claimant=claimant, reason=reason)

    def transport_busy(stage: str, error: Exception, intent_id: str | None) -> EmailSubmitOutcome:
        from src.security.dispatch_common import error_code

        logger.warning(
            "github_jit.email_submission.transport_failure stage=%s exception_class=%s error_code=%s intent_id=%s",
            stage,
            type(error).__name__,
            error_code(error),
            intent_id,
            exc_info=error,
        )
        release(f"transport_{stage}")
        return _refusal(BUSY)

    try:
        claim = view_claim_store.begin_claim(key, claimant=claimant, now=services.now())
    except ClaimInProgress:
        logger.info("github_jit.email_submission.in_progress surface=%s", surface)
        return _refusal(SUBMIT_IN_PROGRESS)
    except (BotoCoreError, ClientError, ReplayStoreError) as error:
        return transport_busy("begin_claim", error, None)

    if claim.replayed:
        return _replayed(request, claim, services)

    slack_user_id = _lookup_slack_user_id(request, services)

    create = services.teams.create if _is_team(request) else services.create
    if create is None:
        from src.handlers.github_jit import create_from_email_boundary as create

    outcome = _create_and_refuse(request, services, create, slack_user_id, release, transport_busy)
    if isinstance(outcome, EmailSubmitOutcome):
        return outcome
    record = outcome

    from src.github_jit.authority import EVALUATION_EVIDENCE_ID
    from src.security.decision_keys import DECISION_EVIDENCE_ID

    intent_id = record.intent.intent_id
    try:
        decision = authority_store.read_evidence(intent_id, DECISION_EVIDENCE_ID)
        evaluation = authority_store.read_evidence(intent_id, EVALUATION_EVIDENCE_ID) or {}
    except (BotoCoreError, ClientError, ReplayStoreError) as error:
        return transport_busy("read_back", error, intent_id)
    except Exception:
        release("unexpected_exception")
        raise

    from src.security.evidence import Action, action_binding_digest, intent_digest
    from src.security.store import _isoformat
    from src.security.submission_dispatch import SubmissionRefused, commit_submission, route_from_stored

    try:
        route = route_from_stored(intent_id=intent_id, decision=decision, evaluation=evaluation)
        # Defence in depth, read from the STORED evaluation: an MCP request may only take the execute
        # route when the approver exemption decided it. Anything else means the floor was bypassed.
        if surface == "mcp" and route == "execute" and evaluation.get("approval_floor") != "skipped_approver":
            logger.error("github_jit.email_submission.mcp_execute_without_exemption intent_id=%s", intent_id)
            release("mcp_execute_without_exemption")
            return _refusal(INCONSISTENT_STATE)
        if not deadline.allows(CLAIM_FLOOR_SECONDS):
            logger.info("github_jit.email_submission.busy_before_commit intent_id=%s", intent_id)
            release("busy_before_commit")
            return _refusal(BUSY)
        from src.github_jit.requester_ids import mcp_actor_id, web_actor_id

        expected_actor = (web_actor_id if surface == "web" else mcp_actor_id)(request.email)
        if record.intent.actor_id != expected_actor:
            logger.error("github_jit.email_submission.actor_mismatch intent_id=%s", intent_id)
            release("actor_mismatch")
            return _refusal(INCONSISTENT_STATE)
        commit_now = services.now()
        submission_payload: dict = {
            "source": surface,
            "actor_id": record.intent.actor_id,
            "binding_digest": action_binding_digest(
                action=Action.SUBMIT, intent_id=intent_id, intent_digest_value=intent_digest(record.intent)
            ),
            "body_sha256": request.body_sha256,
            "route": route,
            "submitted_at": _isoformat(commit_now),
            "claim_key": key,
        }
        if surface == "web" and request.shown_subject is not None:
            submission_payload["shown_subject"] = {
                "github_user_id": str(request.shown_subject["github_user_id"]),
                "github_login": str(request.shown_subject["github_login"]),
            }
    except SubmissionRefused as refused:
        logger.error("github_jit.email_submission.route_refused intent_id=%s reason=%s", intent_id, refused.reason)
        release(refused.reason)
        return _refusal(INCONSISTENT_STATE)
    except Exception:
        release("unexpected_exception")
        raise

    commit = services.commit or commit_submission
    try:
        commit(
            authority_store=authority_store,
            replay_store=view_claim_store,
            claim_key=key,
            claimant=claimant,
            intent_id=intent_id,
            route=route,
            submission_payload=submission_payload,
            now=commit_now,
            # Named for a team only: a repository's call stays as it was.
            **({"target_kind": TEAM} if _is_team(request) else {}),
        )
    except SubmissionRefused as refused:
        if refused.outcome_unknown:
            if not services.commit_landed(view_claim_store, key, intent_id=intent_id):
                logger.warning("github_jit.email_submission.commit_unknown_not_landed intent_id=%s", intent_id)
                return _refusal(BUSY)
            logger.warning("github_jit.email_submission.commit_unknown_landed intent_id=%s", intent_id)
        elif refused.reason == "busy":
            logger.warning("github_jit.email_submission.commit_busy intent_id=%s", intent_id)
            return _refusal(BUSY)
        else:
            logger.error("github_jit.email_submission.commit_refused intent_id=%s reason=%s", intent_id, refused.reason)
            return _refusal(INCONSISTENT_STATE)
    except (BotoCoreError, ClientError, ReplayStoreError) as error:
        return transport_busy("commit", error, intent_id)
    except Exception:
        release("commit_unexpected_exception")
        raise

    logger.info("github_jit.email_submission.committed surface=%s route=%s intent_id=%s", surface, route, intent_id)
    _tail(request, services, authority_store, intent_id, route, slack_user_id, commit_now)
    return EmailSubmitOutcome(
        code=CREATED,
        message="Request submitted.",
        intent_id=intent_id,
        route=route,
        record=record,
        github_login=record.intent.identity.github_login,
        status="awaiting_approval" if route == "approval" else "approved_dispatching",
    )


def _create_and_refuse(request, services, create, slack_user_id, release, transport_busy):
    """Run the create. Returns the record, or an outcome for every refusal (claim released)."""
    from botocore.exceptions import BotoCoreError, ClientError

    from src.core.errors import CoreError
    from src.github_jit.authority import AuthorityRefused, RequesterIdentityInconsistent
    from src.github_jit.policy import PolicyBlocked
    from src.github_jit.policy_messages import policy_blocked_message
    from src.github_jit.team_authority import TeamRefused
    from src.github_jit.team_models import TEAM_LIST_UNAVAILABLE
    from src.handlers import github_jit, github_team
    from src.security.store import ReplayStoreError

    surface = request.surface
    try:
        return create(
            fields=request.fields,
            verified_email=request.email,
            surface=surface,
            shown_subject=request.shown_subject,
            requester_slack_user_id=slack_user_id,
            deps=services.deps,
            now=services.now(),
            deadline=services.deadline,
        )
    except github_jit.SubmitBusy as busy:
        logger.warning("github_jit.email_submission.busy reason=%s surface=%s", busy.reason, surface)
        release(f"busy_{busy.reason}")
        return _refusal(BUSY)
    except github_jit.IdentityUnresolved as unresolved:
        logger.warning("github_jit.email_submission.identity_unresolved reason=%s", unresolved.reason)
        release("identity_unresolved")
        if _is_team(request):
            return _refusal(IDENTITY_UNRESOLVED, github_team.identity_message(unresolved.reason))
        return _refusal(
            IDENTITY_UNRESOLVED,
            f"{_MESSAGES[IDENTITY_UNRESOLVED]} ({unresolved.reason})",
        )
    except github_jit.SubjectMismatch:
        release("subject_mismatch")
        return _refusal(SUBJECT_MISMATCH)
    except RequesterIdentityInconsistent:
        logger.error("github_jit.email_submission.identity_inconsistent surface=%s", surface)
        release("identity_inconsistent")
        return _refusal(IDENTITY_INCONSISTENT)
    except (github_jit.RepositoryNotInOrganization, github_jit.RepositoryNotRequestable) as error:
        release(type(error).__name__)
        return _refusal(REPOSITORY_UNAVAILABLE)
    except github_team.TeamListUnavailable as unavailable:
        logger.warning(
            "github_jit.email_submission.team_list_unavailable surface=%s cause=%s", surface, unavailable.cause
        )
        release("team_list_unavailable")
        return _refusal(CATALOG_UNAVAILABLE, TEAM_LIST_UNAVAILABLE)
    except TeamRefused as refused:
        logger.info("github_jit.email_submission.team_refused reason=%s", refused.reason)
        release("team_refused")
        message = refused.message
        # An end that has passed means the removal is still running.
        if refused.reason == "temporary_active" and (refused.until is None or refused.until <= services.now()):
            message = github_team.STILL_REMOVING_MESSAGE
        return _refusal(refused.reason, message)
    except LookupError as error:
        if not github_jit.is_catalog_not_published(error):
            release("unexpected_exception")
            raise
        logger.warning("github_jit.email_submission.catalog_unavailable surface=%s", surface)
        release("catalog_unavailable")
        return _refusal(CATALOG_UNAVAILABLE)
    except github_jit.PreflightRefused as refused:
        logger.info("github_jit.email_submission.refused reason=%s", refused.refusal.reason)
        release("preflight")
        return _refusal(refused.refusal.reason, refused.refusal.message)
    except PolicyBlocked as blocked:
        # Before AuthorityRefused/CoreError: the reason is per-blocked-reason, never "request_refused".
        logger.info("github_jit.email_submission.policy_blocked reason=%s", blocked.reason)
        release("policy_blocked")
        kind = TEAM if _is_team(request) else REPOSITORY
        return _refusal(blocked.reason, policy_blocked_message(blocked.reason, target_kind=kind, maximum_hours=blocked.maximum_hours))
    except (AuthorityRefused, CoreError):
        logger.warning("github_jit.email_submission.authority_refused surface=%s", surface)
        release("authority_refused")
        return _refusal(REQUEST_REFUSED)
    except (BotoCoreError, ClientError, ReplayStoreError) as error:
        return transport_busy("create", error, None)
    except Exception:
        release("unexpected_exception")
        raise


def _replayed(request: EmailSubmitRequest, claim, services: EmailSubmitServices) -> EmailSubmitOutcome:
    """A completed claim: answer with the original intent and its CURRENT status. Never releases."""
    from botocore.exceptions import BotoCoreError, ClientError

    from src.github_jit.authority import RequestRecord
    from src.github_jit.authority_store import IntentNotFound, UnsupportedTargetKind
    from src.github_jit.requester_ids import mcp_actor_id, web_actor_id
    from src.github_jit.team_models import kind_of_intent
    from src.security.store import ReplayStoreError

    surface = request.surface
    intent_id = (claim.result or {}).get("intent_id")
    if not isinstance(intent_id, str) or not intent_id:
        logger.error("github_jit.email_submission.replayed_without_intent surface=%s", surface)
        return _refusal(INCONSISTENT_STATE)
    try:
        snapshot = services.read_snapshot(intent_id)
    except IntentNotFound:
        logger.error("github_jit.email_submission.replayed_intent_missing intent_id=%s", intent_id)
        return _refusal(INCONSISTENT_STATE)
    except UnsupportedTargetKind:
        logger.error("github_jit.email_submission.replayed_kind_unsupported intent_id=%s", intent_id)
        return _refusal(INCONSISTENT_STATE)
    except (BotoCoreError, ClientError, ReplayStoreError) as error:
        logger.warning(
            "github_jit.email_submission.replay_read_failed intent_id=%s exception_class=%s",
            intent_id,
            type(error).__name__,
        )
        return _refusal(BUSY)

    submission = snapshot.submission or {}
    expected_actor = (web_actor_id if surface == "web" else mcp_actor_id)(request.email)
    if snapshot.intent.actor_id != expected_actor:
        logger.error("github_jit.email_submission.replay_actor_mismatch intent_id=%s", intent_id)
        return _refusal(INCONSISTENT_STATE)
    # The digest check (spec 6.3). Web only: an MCP key already hashes the arguments.
    if surface == "web" and submission.get("body_sha256") != request.body_sha256:
        logger.info("github_jit.email_submission.idempotency_key_reused intent_id=%s", intent_id)
        return _refusal(IDEMPOTENCY_KEY_REUSED)
    if kind_of_intent(snapshot.intent) != (TEAM if _is_team(request) else REPOSITORY):
        logger.error("github_jit.email_submission.replay_kind_mismatch intent_id=%s", intent_id)
        return _refusal(INCONSISTENT_STATE)

    logger.info("github_jit.email_submission.replayed surface=%s intent_id=%s", surface, intent_id)
    try:
        services.invoke_followup(intent_id, services.deadline)
    except Exception as error:  # noqa: BLE001 -- the replay answer never depends on the nudge
        logger.warning("github_jit.email_submission.followup_failed exception_class=%s", type(error).__name__)
    route = (claim.result or {}).get("route") or submission.get("route")
    return EmailSubmitOutcome(
        code=REPLAYED,
        message="Request already submitted.",
        intent_id=intent_id,
        route=route if route in ("approval", "execute") else None,
        record=RequestRecord(intent=snapshot.intent, evaluation=snapshot.evaluation or {}, eligible=True),
        github_login=snapshot.intent.identity.github_login,
        status=snapshot.status[0],
    )


def _tail(request, services, authority_store, intent_id, route, slack_user_id, now) -> None:
    """Post-commit steps. NONE of them can fail the request: each catches and logs its class."""
    if slack_user_id is not None:
        try:
            from src.security.github_followup import REQUESTER_SLACK_USER_EVIDENCE_ID

            authority_store.save_evidence(
                intent_id,
                evidence_id=REQUESTER_SLACK_USER_EVIDENCE_ID,
                payload={"user_id": slack_user_id},
                now=now,
            )
        except Exception as error:  # noqa: BLE001
            logger.warning(
                "github_jit.email_submission.slack_user_save_failed intent_id=%s exception_class=%s",
                intent_id,
                type(error).__name__,
            )
    try:
        services.invoke_followup(intent_id, services.deadline)
    except Exception as error:  # noqa: BLE001
        logger.warning(
            "github_jit.email_submission.followup_failed intent_id=%s exception_class=%s",
            intent_id,
            type(error).__name__,
        )
    if route == "execute":
        try:
            services.invoke_authority(intent_id, services.deadline)
        except Exception as error:  # noqa: BLE001
            logger.warning(
                "github_jit.email_submission.authority_invoke_failed intent_id=%s exception_class=%s",
                intent_id,
                type(error).__name__,
            )
