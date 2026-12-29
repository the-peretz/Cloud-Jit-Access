"""The authority's decisions on team requests: create, approve, re-evaluate, sign.

The repository counterpart is ``authority.py``, whose evaluation and records
are used here. What differs: the team block list is checked at creation,
approval and execution; a permanent request has no hours anywhere and is never
approved automatically; and the signed deadline only limits when the work may
start, not when the access ends.
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from src.core.provider_catalog import GITHUB_TEAM_RULE_PROVIDER
from src.github_jit.authority import (
    EVALUATION_EVIDENCE_ID,
    IssuedAuthorization,
    ReevaluationVerdict,
    RequestRecord,
    _approval_answer,
    _approval_refusal,
    _check_requester,
    _default_hours,
    _deny,
    _evaluate_target,
    _issue_authorization,
    _load_for_approval,
    _record_reevaluation,
    _record_request,
    _refused_reevaluation,
    record_cancellation,
)
from src.github_jit.policy import TEAM_ROLE, PolicyBlocked
from src.github_jit.policy_messages import TEAM_POLICY_BLOCKED_MESSAGES
from src.github_jit.team_catalog import list_failure_cause
from src.github_jit.team_models import PERMANENT, TEMPORARY, TeamIntent, format_access_end, is_team_id
from src.github_jit.team_policy import TEAM_ORGANIZATION_ID
from src.github_jit.team_signing import (
    ADD_TEAM_MEMBER_ACTION,
    TEAM_ENVELOPE_SCHEMA_VERSION,
    TEAM_GRANT_AUDIENCE,
    TeamExecutionAuthorization,
    sign_team_authorization,
)

if TYPE_CHECKING:
    from src.github_jit.team_catalog import TeamSnapshot
    from src.github_jit.team_entitlement_store import TeamGrant

logger = logging.getLogger(__name__)

#: How long after the first authorization an approved request may still be
#: started. Access expiry is counted separately, by the grant worker.
EXECUTION_WINDOW = timedelta(hours=24)

_REFUSALS = {
    "team_blocked": TEAM_POLICY_BLOCKED_MESSAGES["team_blocked"],
    "already_member": "You're already in this team.",
    "temporary_active": "You already have access until {date}.",
    "not_org_member": "You need to be a member of the GitHub organization first.",
    "team_unavailable": "That team isn't available. Pick one from the list.",
    "add_running": "A request for this team is already being applied. Please wait a moment.",
}


class TeamRefused(Exception):
    """A team request that cannot go on, with the text for the requester."""

    def __init__(self, reason: str, *, until: datetime | None = None) -> None:
        message = _REFUSALS[reason]
        if until is not None:
            message = message.format(date=format_access_end(until))
        super().__init__(message)
        self.reason = reason
        self.message = message
        #: When the temporary membership that refused this ends.
        self.until = until


def check_team(
    snapshot: TeamSnapshot,
    *,
    team_id: str,
    github_user_id: str | None,
    grant_mode: str,
    current: dict,
    grant: TeamGrant | None,
    now: datetime,
    config,
) -> None:
    """Raise ``TeamRefused`` when this team cannot be requested.

    ``current`` is the person's ``CURRENT`` row for the team and ``grant`` the
    temporary grant it names. A request that is already waiting passes neither
    them nor the person: only the block list and availability apply to it, and
    the broker checks membership live.
    """
    if not is_team_id(team_id):
        raise TeamRefused("team_unavailable")
    refusal = snapshot.refusal(int(team_id), github_user_id=github_user_id, now=now, config=config)
    if refusal not in (None, "already_member"):
        raise TeamRefused(refusal)
    if current.get("busy_kind") == "add":
        raise TeamRefused("add_running")
    if current.get("temporary_grant_id") and grant is not None:
        if grant_mode == TEMPORARY:
            raise TeamRefused("temporary_active", until=grant.expires_at)
        if grant_mode == PERMANENT:
            # They are in the team because of that grant.
            return
    if refusal is not None:
        raise TeamRefused(refusal)


def _check_waiting_team(snapshot: TeamSnapshot, intent: TeamIntent, *, now: datetime, config) -> None:
    check_team(
        snapshot,
        team_id=intent.team_id,
        github_user_id=None,
        grant_mode=intent.grant_mode,
        current={},
        grant=None,
        now=now,
        config=config,
    )


def _evaluate_team(inputs, intent: TeamIntent, *, email: str, requester_slack_user_id: str | None) -> dict:
    """The one evaluation of a team request. The team, mode and hours are the
    request's own, never an argument or a stored evaluation.
    """
    return _evaluate_target(
        inputs,
        actor_id=intent.actor_id,
        requester_slack_user_id=requester_slack_user_id,
        email=email,
        provider=GITHUB_TEAM_RULE_PROVIDER,
        account_id=intent.team_id,
        permission=TEAM_ROLE,
        requested_duration_hours=intent.requested_duration_hours,
        permanent=intent.grant_mode == PERMANENT,
    )


def create_team_request(
    *,
    store,
    team_store,
    snapshot: TeamSnapshot,
    config,
    verified_actor_id: str,
    identity,
    team_id: str,
    grant_mode: str,
    requested_duration_hours,
    justification: str,
    inputs,
    now: datetime,
    requester_email: str | None,
    requester_slack_user_id: str | None = None,
    intent_id: str | None = None,
    replay_store=None,
) -> RequestRecord:
    """``authority.create_request`` for a team: the same checks and records.
    A refusal writes nothing.
    """
    github_user_id = getattr(identity, "github_user_id", None)
    if not github_user_id:
        # The list cannot say anything about a person it cannot name.
        raise TeamRefused("not_org_member")
    _check_requester(requester_email, identity)

    current: dict = {}
    grant = None
    if is_team_id(team_id):
        # ``TeamIntent.entitlement_key``, needed before there is an intent.
        key = f"team/{TEAM_ORGANIZATION_ID}/{team_id}/{github_user_id}"
        current = team_store.read_current(key)
        if temporary_grant_id := current.get("temporary_grant_id"):
            grant = team_store.read_grant(key, temporary_grant_id)
    check_team(
        snapshot,
        team_id=team_id,
        github_user_id=str(github_user_id),
        grant_mode=grant_mode,
        current=current,
        grant=grant,
        now=now,
        config=config,
    )

    hours = requested_duration_hours
    if grant_mode == TEMPORARY and hours is None:
        hours = _default_hours(inputs, TEAM_ROLE, provider=GITHUB_TEAM_RULE_PROVIDER)
    intent = TeamIntent(
        intent_id=intent_id or f"gh_{uuid.uuid4().hex}",
        identity=identity,
        actor_id=verified_actor_id,
        organization_id=TEAM_ORGANIZATION_ID,
        team_id=team_id,
        grant_mode=grant_mode,
        requested_duration_hours=hours,
        justification=justification,
        requested_at=now,
    )
    evaluation = _evaluate_team(inputs, intent, email=requester_email, requester_slack_user_id=requester_slack_user_id)
    return _record_request(store=store, replay_store=replay_store, intent=intent, evaluation=evaluation, now=now)


def authorize_team_request(
    intent: TeamIntent,
    *,
    store,
    load_inputs: Callable,
    read_snapshot: Callable[[], TeamSnapshot],
    config,
    now: datetime,
) -> tuple[bool, dict]:
    """The approval-time re-check, answering as
    ``GitHubRequestPolicy.authorize_request`` does. ``team_gone`` is set when a
    usable list no longer holds the team, which shares its reason code with a
    list that cannot be used.
    """
    unavailable = "github_jit.team_approval.team_list_unavailable intent_id=%s cause=%s"
    try:
        snapshot = read_snapshot()
        if cause := snapshot.unusable_cause(now=now, config=config):
            logger.warning(unavailable, intent.intent_id, cause)
        _check_waiting_team(snapshot, intent, now=now, config=config)
    except TeamRefused as refused:
        allowed, detail = _approval_refusal(refused.reason, intent.intent_id)
        if (
            refused.reason == "team_unavailable"
            and snapshot.usable(now=now, config=config)
            and int(intent.team_id) not in snapshot.teams
        ):
            detail["team_gone"] = True
        return allowed, detail
    except LookupError as error:
        logger.warning(unavailable, intent.intent_id, list_failure_cause(error))
        return _approval_refusal("team_unavailable", intent.intent_id)

    stored = store.read_evidence(intent.intent_id, EVALUATION_EVIDENCE_ID) or {}
    email = stored.get("requester_email") or ""
    inputs, refusal = _load_for_approval(
        lambda: load_inputs(role=TEAM_ROLE, requester_email=email, provider=GITHUB_TEAM_RULE_PROVIDER),
        intent.intent_id,
    )
    if refusal is not None:
        return refusal
    try:
        evaluation = _evaluate_team(
            inputs, intent, email=email, requester_slack_user_id=stored.get("requester_slack_user_id")
        )
    except PolicyBlocked as blocked:
        return _approval_refusal(blocked.reason, intent.intent_id)
    return _approval_answer(evaluation, intent.intent_id)


def reevaluate_team(
    *,
    store,
    intent: TeamIntent,
    approved_duration_hours: int | None,
    stored_evaluation: dict,
    inputs,
    snapshot: TeamSnapshot,
    config,
    now: datetime,
) -> ReevaluationVerdict:
    """``authority.reevaluate_before_execution`` for a team.

    One difference: ``deny`` with ``team_unavailable`` is not cancelled, since
    the list is at fault and not the request. The caller must keep the request
    to try again.
    """
    try:
        _check_waiting_team(snapshot, intent, now=now, config=config)
    except TeamRefused as refused:
        return _refuse_team(store, intent.intent_id, refused.reason, now=now)
    try:
        current = _evaluate_team(
            inputs,
            intent,
            email=stored_evaluation.get("requester_email") or "",
            requester_slack_user_id=stored_evaluation.get("requester_slack_user_id"),
        )
    except PolicyBlocked as blocked:
        return _deny(store, intent.intent_id, reason=blocked.reason, now=now)

    refused = _refused_reevaluation(store, intent.intent_id, current, stored_evaluation, now=now)
    if refused is not None:
        return refused

    hours = None
    if intent.grant_mode == TEMPORARY:
        hours = min(approved_duration_hours, current["maximum_hours"])
    return ReevaluationVerdict(outcome="proceed", reason=None, approved_duration_hours=hours)


def _refuse_team(store, intent_id: str, reason: str, *, now: datetime) -> ReevaluationVerdict:
    if reason == "team_blocked":
        _record_reevaluation(store, intent_id, outcome="deny", reason=reason, now=now)
        record_cancellation(
            store=store, intent_id=intent_id, reason="ineligible_request", actor_id="authority", now=now
        )
    else:
        logger.warning("github_jit.team_authority.reevaluation_blocked reason=%s intent_id=%s", reason, intent_id)
    return ReevaluationVerdict(outcome="deny", reason=reason, approved_duration_hours=None)


def authorize_team_execution(
    *,
    store,
    signer,
    intent: TeamIntent,
    approved_duration_hours: int | None,
    policy_version: str,
    installation_id: str,
    ttl_seconds: int,
    now: datetime,
) -> IssuedAuthorization:
    """``authority.authorize_execution`` for a team. The durable deadline is
    ``EXECUTION_WINDOW`` after the first authorization, whatever the hours.
    """

    def sign(generation: int, nonce: str) -> tuple[str, datetime]:
        authorization = TeamExecutionAuthorization(
            schema_version=TEAM_ENVELOPE_SCHEMA_VERSION,
            audience=TEAM_GRANT_AUDIENCE,
            action=ADD_TEAM_MEMBER_ACTION,
            request_id=intent.intent_id,
            organization_id=intent.organization_id,
            installation_id=installation_id,
            team_id=intent.team_id,
            user_id=intent.identity.github_user_id,
            grant_mode=intent.grant_mode,
            approved_duration_hours=approved_duration_hours,
            policy_version=policy_version,
            operation_generation=generation,
            nonce=nonce,
            issued_at=now,
            expires_at=now + timedelta(seconds=ttl_seconds),
        )
        return sign_team_authorization(signer, authorization), authorization.expires_at

    evidence = {"action": ADD_TEAM_MEMBER_ACTION, "audience": TEAM_GRANT_AUDIENCE, "policy_version": policy_version}
    if approved_duration_hours is not None:
        evidence["approved_duration_hours"] = approved_duration_hours
    return _issue_authorization(
        store=store, intent_id=intent.intent_id, window=EXECUTION_WINDOW, sign=sign, evidence=evidence, now=now
    )
