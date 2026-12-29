"""Adding one approved person to one GitHub team, and settling an add that got
no answer.

This module owns the order. It records the grant, schedules its end and only
then asks the grant broker to add the person. It holds no GitHub credential.

What is stored before the add decides what may happen after it. A grant left
``adding`` may be cleaned up or verified later, so only an answer that does not
say whether GitHub was written to leaves it there.

No log line carries an email, a token, an envelope or a broker's raw answer,
and of an exception only its class is logged.
"""

from __future__ import annotations

import dataclasses
import json
import logging
from collections.abc import Callable
from datetime import datetime, timedelta
from functools import partial
from typing import Any

from botocore.exceptions import ClientError, ConnectTimeoutError, EndpointConnectionError

from src.github_jit import followup_nudge
from src.github_jit.authority import AUTHORIZATION_EVIDENCE_ID
from src.github_jit.authority_store import CANCELLATION_EVIDENCE_SK
from src.github_jit.scheduling import create_and_verify_schedule
from src.github_jit.signing import AuthorizationRejected
from src.github_jit.team_entitlement_store import TeamStateConflict
from src.github_jit.team_models import PERMANENT, TEMPORARY, TeamIntent, team_grant_id
from src.github_jit.team_signing import verify_team_authorization
from src.github_jit.team_writes import read_answer, written

logger = logging.getLogger(__name__)
#: ``written`` with this worker's log lines. These writes end a grant, and they
#: matter: the person is in the team and the row must say so, or they are not and
#: a row left ``adding`` would later be cleaned up, taking out someone who joined
#: by hand.
_written = partial(written, logger=logger, event="github_jit.team_grant")

ACTIVE = "active"
FAILED = "failed"
PENDING = "pending"
REFUSED = "refused"

EXPIRY_ACTION = "expire_team_grant"
EXPIRY_PAYLOAD_SCHEMA_VERSION = 1

_OUTCOMES = {
    "check": frozenset({"clear", "refused", "unknown"}),
    "add": frozenset(
        {"added", "refused", "not_sent", "rejected", "invitation_cancelled", "invitation_open", "unknown"}
    ),
    "verify": frozenset({"member", "absent", "unknown"}),
}
# Answers after which GitHub holds no membership from this add, and no
# invitation of ours either.
_ADD_NOT_MADE = frozenset({"refused", "not_sent", "rejected", "invitation_cancelled"})
# Lambda refuses these before the function runs.
_INVOKE_NEVER_RAN = frozenset(
    {"TooManyRequestsException", "AccessDeniedException", "ResourceNotFoundException", "ResourceConflictException"}
)
_VERIFY_WAIT = timedelta(minutes=5)
_UNKNOWN_ATTEMPTS = 11
_ABSENT_ONCE = "absent_once"
# The clock that reads a grant may be behind the one that reserved it. A real
# shortening is of whole hours, so this cannot hide one.
_CLOCK_SKEW = timedelta(minutes=1)


@dataclasses.dataclass(frozen=True)
class TeamGrantResult:
    """``pending`` means the work is not finished and someone else brings it
    back: the authority with a fresh envelope, or reconcile."""

    outcome: str
    reason: str | None
    intent_id: str | None


def expiry_schedule_name(grant_id: str) -> str:
    return f"github-team-expiry-{grant_id}"


def execute_team_grant(
    token: str,
    *,
    kms_client: Any,
    key_id: str,
    authority_store: Any,
    store: Any,
    lambda_client: Any,
    broker_function_name: str,
    scheduler_client: Any,
    revoke_queue_arn: str,
    scheduler_role_arn: str,
    clock: Callable[[], datetime],
    sleep: Callable[[float], None],
) -> TeamGrantResult:
    """Redeem one signed authorization. The flags are the caller's."""
    try:
        authorization = verify_team_authorization(token, kms_client=kms_client, key_id=key_id, now=clock())
    except AuthorizationRejected as rejected:
        # A KMS outage lands here too, so nothing is written: the authority
        # sends a fresh envelope.
        logger.warning("github_jit.team_grant.envelope_refused reason=%s", rejected.reason)
        return TeamGrantResult(REFUSED, rejected.reason, None)

    intent_id = authorization.request_id
    intent, reason = _stored_request(authority_store, authorization, now=clock())
    if reason is not None:
        logger.warning("github_jit.team_grant.refused intent_id=%s reason=%s", intent_id, reason)
        return TeamGrantResult(REFUSED, reason, intent_id)

    def ask(action: str):
        return _ask(lambda_client, broker_function_name, action, intent_id)

    key, grant_id = intent.entitlement_key(), team_grant_id(intent_id)
    try:
        grant, _ = store.reserve(intent=intent, hours=authorization.approved_duration_hours, now=clock())
    except TeamStateConflict as conflict:
        if conflict.reason != "temporary_active":
            return TeamGrantResult(PENDING, conflict.reason, intent_id)
        return _finished(_refuse_second_temporary(store, intent, now=clock()))
    # A ``reserved`` row is a delivery that stopped before anything reached
    # GitHub. Anything later belongs to whoever moved it on.
    if grant.state != "reserved":
        return TeamGrantResult(PENDING, "already_" + grant.state, intent_id)

    def fail(from_state: str, why: str) -> TeamGrantResult:
        store.record_failed(key, grant_id, from_state=from_state, reason=why, now=clock())
        return TeamGrantResult(FAILED, why, intent_id)

    def record_active() -> None:
        # Superseding the temporary grant cancels its scheduled removal. Check
        # the signed request again on every attempt, including write retries.
        if over_temporary:
            current, refusal = _stored_request(authority_store, authorization, now=clock())
            if refusal or current != intent:
                raise TeamStateConflict(refusal or "request_mismatch")
        store.record_active(key, grant_id, now=clock())

    def read():
        return store.read_grant(key, grant_id)

    try:
        # The row keeps the end of the delivery that made it. An approval of
        # fewer hours since then is not stretched to it.
        approved = authorization.approved_duration_hours
        if grant.expires_at and grant.expires_at > clock() + timedelta(hours=approved) + _CLOCK_SKEW:
            return _finished(fail("reserved", "approval_shortened"))

        answer = ask("check")
        if answer is None:
            return _finished(fail("reserved", "broker_no_answer"))
        outcome, why = answer
        if outcome != "clear":
            return _finished(fail("reserved", why or "check_" + outcome))

        if intent.grant_mode == TEMPORARY:
            try:
                _schedule_expiry(
                    scheduler_client,
                    grant,
                    revoke_queue_arn=revoke_queue_arn,
                    scheduler_role_arn=scheduler_role_arn,
                    now=clock(),
                )
                store.record_schedule(key, grant_id, schedule_name=expiry_schedule_name(grant_id), now=clock())
            except TeamStateConflict:
                raise
            except Exception as error:  # noqa: BLE001 -- without a proven schedule there is no add
                logger.error(
                    "github_jit.team_grant.schedule_failed intent_id=%s exception_class=%s",
                    intent_id,
                    type(error).__name__,
                )
                return _finished(fail("reserved", "schedule_failed"))

        # A permanent request over an active temporary one is for a person who
        # may already be in the team.
        over_temporary = intent.grant_mode == PERMANENT and bool(store.read_current(key).get("temporary_grant_id"))
        store.mark_adding(key, grant_id, observed_absent=not over_temporary, now=clock())

        outcome, why = ask("add") or ("unknown", None)
        if outcome.startswith("invitation_"):
            logger.error("github_jit.team_grant.invitation_detected intent_id=%s outcome=%s", intent_id, outcome)
        try:
            if outcome == "added":
                if _written(record_active, what="active", read=read, grant_id=grant_id, sleep=sleep):
                    result = TeamGrantResult(ACTIVE, None, intent_id)
                else:
                    result = TeamGrantResult(PENDING, "record_active_failed", intent_id)
            elif outcome in _ADD_NOT_MADE:
                reason = why or outcome
                if _written(lambda: fail("adding", reason), what="failed", read=read, grant_id=grant_id, sleep=sleep):
                    result = TeamGrantResult(FAILED, reason, intent_id)
                else:
                    result = TeamGrantResult(PENDING, "record_failed_failed", intent_id)
            elif outcome == "invitation_open" and intent.grant_mode == PERMANENT:
                result = _record_unclear(store, intent, now=clock())
            else:
                result = TeamGrantResult(PENDING, why or outcome, intent_id)
        finally:
            _audit(authority_store, authorization, grant_id, outcome, why, now=clock())
    except TeamStateConflict as conflict:
        logger.warning("github_jit.team_grant.overtaken intent_id=%s reason=%s", intent_id, conflict.reason)
        return TeamGrantResult(PENDING, conflict.reason, intent_id)
    return _finished(result)


def verify_team_grant(
    intent_id: str,
    *,
    authority_store: Any,
    store: Any,
    lambda_client: Any,
    broker_function_name: str,
    clock: Callable[[], datetime],
    sleep: Callable[[float], None],
) -> TeamGrantResult:
    """Settle a permanent add that got no answer. It reads no flag."""
    stored = authority_store.read_intent_for_action(intent_id)
    if stored is None or not isinstance(stored.intent, TeamIntent):
        reason = "unknown_intent" if stored is None else "wrong_target"
        logger.warning("github_jit.team_grant.verify_refused reason=%s", reason)
        return TeamGrantResult(REFUSED, reason, intent_id)

    intent = stored.intent
    key, grant_id = intent.entitlement_key(), team_grant_id(intent_id)
    grant = store.read_grant(key, grant_id)
    # A temporary add is settled by removing it, and its due time is what that
    # removal waits for.
    if grant is None or grant.state != "adding" or grant.grant_mode != PERMANENT:
        # The delivery that ended it may have stopped before its nudge.
        if grant is not None and grant.state in (ACTIVE, FAILED):
            followup_nudge.nudge(grant.intent_id)
        return TeamGrantResult(PENDING, "nothing_to_verify", intent_id)
    if grant.due_at is None or clock() < grant.due_at:
        return TeamGrantResult(PENDING, "not_due", intent_id)

    outcome, _ = _ask(lambda_client, broker_function_name, "verify", intent_id) or ("unknown", None)

    def wait(reason: str | None = None) -> TeamGrantResult:
        now = clock()  # after the answer, and rounded up: the wait is never short
        due_at = (now + _VERIFY_WAIT + timedelta(microseconds=999_999)).replace(microsecond=0)
        store.defer(key, grant_id, due_at=due_at, now=now, reason=reason)
        return TeamGrantResult(PENDING, outcome, intent_id)

    def read():
        return store.read_grant(key, grant_id)

    try:
        if grant.observed_absent_at is None:
            # A promotion starts with an existing temporary membership. Even
            # a fresh member read cannot prove that the broker approved the
            # promotion. Release the lock and preserve scheduled cleanup.
            live = authority_store.read_intent_for_action(intent_id)
            if (
                live is None
                or live.intent != intent
                or live.cancelled_at is not None
                or (authority_store.read_evidence(intent_id, CANCELLATION_EVIDENCE_SK) is not None)
            ):
                reason = "intent_cancelled" if live and live.intent == intent else "request_mismatch"
                store.record_failed(key, grant_id, from_state="adding", reason=reason, now=clock())
                return _finished(TeamGrantResult(FAILED, reason, intent_id))
            if outcome == "member":
                return _finished(_record_unclear(store, intent, now=clock()))
        if outcome == "member":

            def record_active() -> None:
                store.record_active(key, grant_id, now=clock())

            if not _written(record_active, what="active", read=read, grant_id=grant_id, sleep=sleep):
                return TeamGrantResult(PENDING, "record_active_failed", intent_id)
            result = TeamGrantResult(ACTIVE, None, intent_id)
        elif outcome == "absent" and grant.reason == _ABSENT_ONCE:

            def record_absent() -> None:
                store.record_failed(key, grant_id, from_state="adding", reason="absent", now=clock())

            # An error that lasts is raised, so that the queue delivers again.
            _written(record_absent, what="failed", read=read, grant_id=grant_id, sleep=sleep, raise_last=True)
            result = TeamGrantResult(FAILED, "absent", intent_id)
        elif outcome == "absent":
            # One early read can miss a PUT that timed out.
            return wait(_ABSENT_ONCE)
        elif grant.attempts < _UNKNOWN_ATTEMPTS:
            return wait()
        else:
            result = _record_unclear(store, intent, now=clock())
    except TeamStateConflict as conflict:
        logger.warning("github_jit.team_grant.overtaken intent_id=%s reason=%s", intent_id, conflict.reason)
        return TeamGrantResult(PENDING, conflict.reason, intent_id)
    return _finished(result)


def _finished(result: TeamGrantResult) -> TeamGrantResult:
    """Tell the follow-up to look again once a request has an end."""
    if result.outcome in (ACTIVE, FAILED):
        followup_nudge.nudge(result.intent_id)
    return result


def _stored_request(authority_store: Any, authorization: Any, *, now: datetime) -> tuple[TeamIntent | None, str | None]:
    """The stored team request this envelope authorizes, or why it does not: the
    checks of ``authority.consume_authorization``, then the request's own
    fields."""
    intent_id = authorization.request_id
    stored = authority_store.read_intent_for_action(intent_id)
    if stored is None:
        return None, "unknown_intent"
    intent = stored.intent
    if not isinstance(intent, TeamIntent):
        return None, "wrong_target"
    if authorization.organization_id != intent.organization_id:
        return None, "authorization_organization_mismatch"
    if stored.cancelled_at is not None:
        return None, "intent_cancelled"
    if authority_store.read_evidence(intent_id, CANCELLATION_EVIDENCE_SK) is not None:
        return None, "intent_cancelled"
    if (authority_store.read_evidence(intent_id, "decision") or {}).get("decision") != "approve":
        return None, "not_approved"
    current = authority_store.read_evidence(intent_id, AUTHORIZATION_EVIDENCE_ID)
    if not current or "generation" not in current:
        return None, "no_authorization_issued"
    if authorization.operation_generation != int(current["generation"]) or current.get("nonce") != authorization.nonce:
        return None, "authorization_superseded"
    deadline = current.get("grant_deadline")
    if not deadline:
        return None, "no_grant_deadline"
    if datetime.fromisoformat(deadline) <= now:
        return None, "grant_deadline_passed"
    if (authorization.request_id, authorization.team_id, authorization.user_id, authorization.grant_mode) != (
        intent.intent_id,
        intent.team_id,
        intent.identity.github_user_id,
        intent.grant_mode,
    ):
        return None, "request_mismatch"
    return intent, None


def _refuse_second_temporary(store: Any, intent: TeamIntent, *, now: datetime) -> TeamGrantResult:
    """Kept as a failed grant, so that the authority can close the request."""
    try:
        grant = store.record_refused(intent=intent, reason="temporary_active", now=now)
    except TeamStateConflict as conflict:
        return TeamGrantResult(PENDING, conflict.reason, intent.intent_id)
    if grant.state != "failed":
        return TeamGrantResult(PENDING, "already_" + grant.state, intent.intent_id)
    return TeamGrantResult(FAILED, "temporary_active", intent.intent_id)


def _schedule_expiry(
    scheduler_client: Any, grant: Any, *, revoke_queue_arn: str, scheduler_role_arn: str, now: datetime
) -> None:
    if grant.expires_at <= now:
        raise ValueError("the grant has already expired")
    create_and_verify_schedule(
        scheduler_client,
        schedule_name=expiry_schedule_name(grant.grant_id),
        expires_at=grant.expires_at,
        revoke_queue_arn=revoke_queue_arn,
        scheduler_role_arn=scheduler_role_arn,
        payload={
            "schema_version": EXPIRY_PAYLOAD_SCHEMA_VERSION,
            "action": EXPIRY_ACTION,
            "entitlement_key": grant.entitlement_key,
            "grant_id": grant.grant_id,
            "expires_at": grant.expires_at.isoformat(),
        },
    )


def _ask(lambda_client: Any, function_name: str, action: str, intent_id: str) -> tuple[str, str | None] | None:
    """``(outcome, reason)``, or ``None`` when there is no answer to trust."""
    try:
        response = lambda_client.invoke(
            FunctionName=function_name,
            InvocationType="RequestResponse",
            Payload=json.dumps({"action": action, "intent_id": intent_id}),
        )
        answer = read_answer(response, _OUTCOMES[action])
        if answer is not None:
            return answer
        logger.warning("github_jit.team_grant.broker_answer_refused operation=%s intent_id=%s", action, intent_id)
    except ClientError as error:
        code = error.response.get("Error", {}).get("Code")
        logger.warning(
            "github_jit.team_grant.broker_invoke_failed operation=%s intent_id=%s error_code=%s",
            action,
            intent_id,
            code,
        )
        if action == "add" and code in _INVOKE_NEVER_RAN:
            return "not_sent", "broker_invoke_refused"
    except Exception as error:  # noqa: BLE001 -- a timeout or an unreadable payload is no answer
        logger.warning(
            "github_jit.team_grant.broker_invoke_failed operation=%s intent_id=%s exception_class=%s",
            action,
            intent_id,
            type(error).__name__,
        )
        # No connection was made. A read timeout or a dropped one proves nothing.
        if action == "add" and isinstance(error, (ConnectTimeoutError, EndpointConnectionError)):
            return "not_sent", "broker_unreachable"
    return None


def _record_unclear(store: Any, intent: TeamIntent, *, now: datetime) -> TeamGrantResult:
    """A permanent add nothing will settle. A temporary grant of the same person
    still ends on time and takes them out of the team, so the alert names it.

    The alert comes before the write: nothing returns to an ``unclear`` row, so
    a function killed between the two must have logged it already."""
    key, grant_id = intent.entitlement_key(), team_grant_id(intent.intent_id)
    temporary, expires_at = None, None
    try:
        temporary = store.read_current(key).get("temporary_grant_id")
        if temporary:
            expires_at = store.read_grant(key, temporary).expires_at.isoformat()
    except Exception as error:  # noqa: BLE001 -- the alert must still be logged
        logger.warning("github_jit.team_grant.temporary_grant_unread exception_class=%s", type(error).__name__)
    logger.error(
        "github_jit.team_grant.unclear intent_id=%s grant_id=%s temporary_grant_id=%s temporary_expires_at=%s",
        intent.intent_id,
        grant_id,
        temporary,
        expires_at,
    )
    store.record_unclear(key, grant_id, now=now)
    return TeamGrantResult(FAILED, "unclear", intent.intent_id)


def _audit(
    authority_store: Any, authorization: Any, grant_id: str, outcome: str, reason: str | None, *, now: datetime
) -> None:
    """One event per ``add``. Best effort: it follows the stored change and
    must not undo or repeat it."""
    try:
        authority_store.append_audit_event(
            intent_id=authorization.request_id,
            event_id=f"github-team-add-{authorization.operation_generation}",
            event={
                "event": "github_jit.team_add",
                "outcome": outcome,
                "reason": reason,
                "grant_id": grant_id,
                "team_id": authorization.team_id,
                "github_user_id": authorization.user_id,
                "grant_mode": authorization.grant_mode,
                "operation_generation": authorization.operation_generation,
            },
            now=now,
        )
    except Exception as error:  # noqa: BLE001 -- see the docstring
        logger.warning(
            "github_jit.team_grant.audit_failed intent_id=%s exception_class=%s",
            authorization.request_id,
            type(error).__name__,
        )
