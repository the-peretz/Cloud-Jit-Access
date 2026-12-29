"""Ending one temporary GitHub team membership: at expiry, after an add that got
no answer, or when the person leaves.

This module owns the order. ``begin_removal`` in the store decides whether the
grant may be removed at all, and only then is the revoke broker asked. It holds
no GitHub credential and reads no flag.

The stored row decides everything. A message only names the grant and says why.

The due time that ``begin_removal`` and ``defer`` set is the lease that keeps a
second removal of the grant out, so it is never shorter than five minutes.

No log line carries an email, a token or a broker's raw answer, and of an
exception only its class is logged.
"""

from __future__ import annotations

import dataclasses
import json
import logging
from collections.abc import Callable
from datetime import datetime, timedelta
from functools import partial
from typing import Any

from botocore.exceptions import ClientError

from src.github_jit import followup_nudge
from src.github_jit.team_entitlement_store import TeamStateConflict
from src.github_jit.team_writes import is_in_state, read_answer, written

logger = logging.getLogger(__name__)
_written = partial(written, logger=logger, event="github_jit.team_revoke")

ENDED = "ended"
DROPPED = "dropped"
RETRY = "retry"
DEFERRED = "deferred"
PENDING = "pending"

_DEPROVISION = "deprovision_team_grant"
ACTIONS = frozenset({"expire_team_grant", "remove_team_grant", _DEPROVISION})

# The answers after which the person is not in the team through this grant.
_FINISHED = frozenset({"removed", "absent", "team_gone"})
_OUTCOMES = _FINISHED | {"refused", "unknown"}

# The refusals of ``begin_removal``. A reason in none of these is raised.
_GONE = frozenset({"superseded", "not_found", "already_finished"})
# These can pass. The due time brings unfinished work back, except for a leaver:
# once an add succeeds it is the full expiry.
_NOT_YET = frozenset({"not_due", "wrong_state", "add_running", "removal_running", "contention"})
# Trying again cannot help, so a person has to look.
_NEVER = frozenset({"permanent", "unknown_mode", "not_observed_absent"})

_RETRY_WAIT = timedelta(minutes=5)
# ``begin_removal`` and ``defer`` each add one attempt: this is the third removal.
_ALERT_ATTEMPTS = 5
# The same, when the answer was final and only the record of it failed. Nothing
# is deferred then, so this too is the third removal.
_UNRECORDED_ALERT_ATTEMPTS = 3


@dataclasses.dataclass(frozen=True)
class TeamRevokeResult:
    """``retry`` asks for the message to be delivered again. ``intent_id`` is the
    stored row's, and ``None`` when no row was read."""

    outcome: str
    reason: str | None
    intent_id: str | None


def execute_team_revoke(
    action: str,
    entitlement_key: str,
    grant_id: str,
    *,
    store: Any,
    lambda_client: Any,
    broker_function_name: str,
    clock: Callable[[], datetime],
    sleep: Callable[[float], None],
) -> TeamRevokeResult:
    """Handle one message. An AWS error before the removal starts is raised."""
    try:
        grant = store.begin_removal(entitlement_key, grant_id, reason=action, early=action == _DEPROVISION, now=clock())
    except TeamStateConflict as conflict:
        return _refused(conflict, action, partial(store.read_grant, entitlement_key, grant_id))

    key, grant_id, intent_id = grant.entitlement_key, grant.grant_id, grant.intent_id
    outcome, why = _ask(lambda_client, broker_function_name, key, grant_id, intent_id) or (
        "unknown",
        "broker_no_answer",
    )

    if outcome in _FINISHED:
        what, failed, result = "ended", "record_ended_failed", TeamRevokeResult(ENDED, outcome, intent_id)

        def write() -> None:
            store.record_ended(key, grant_id, reason=outcome, now=clock())

    else:
        if grant.attempts >= _ALERT_ATTEMPTS:
            _alert(intent_id, grant_id, why or outcome)
        # ``deferred`` is no stored state, so a refusal is never read as written.
        what, failed, result = "deferred", "defer_failed", TeamRevokeResult(DEFERRED, why or outcome, intent_id)

        def write() -> None:
            now = clock()  # after the answer, and rounded up: the lease is never short
            due_at = (now + _RETRY_WAIT + timedelta(microseconds=999_999)).replace(microsecond=0)
            store.defer(key, grant_id, due_at=due_at, now=now)

    read = partial(store.read_grant, key, grant_id)
    try:
        if _written(write, what=what, read=read, grant_id=grant_id, sleep=sleep):
            if result.outcome == ENDED:
                followup_nudge.nudge(intent_id)
            return result
        # The row stays ``removing``: its due time brings it back.
        unmade = TeamRevokeResult(PENDING, failed, intent_id)
    except TeamStateConflict as conflict:
        logger.warning("github_jit.team_revoke.overtaken intent_id=%s reason=%s", intent_id, conflict.reason)
        unmade = TeamRevokeResult(PENDING, conflict.reason, intent_id)
    # An end that is never recorded sends the same removal again every round.
    if (
        result.outcome == ENDED
        and grant.attempts >= _UNRECORDED_ALERT_ATTEMPTS
        and not is_in_state(read, "ended", grant_id, logger=logger, event="github_jit.team_revoke")
    ):
        _alert(intent_id, grant_id, "record_ended_failed")
    return unmade


def _refused(conflict: TeamStateConflict, action: str, read: Callable[[], Any]) -> TeamRevokeResult:
    reason = conflict.reason
    if reason in _NEVER:
        grant = read()
        intent_id = None if grant is None else grant.intent_id
        _alert(intent_id, None if grant is None else grant.grant_id, reason)
        return TeamRevokeResult(DROPPED, reason, intent_id)
    if reason == "already_finished":
        # The delivery that ended it may have stopped before its nudge.
        return TeamRevokeResult(DROPPED, reason, _nudge_again(read))
    if reason in _GONE:
        return TeamRevokeResult(DROPPED, reason, None)
    if reason in _NOT_YET:
        return TeamRevokeResult(RETRY if action == _DEPROVISION else DROPPED, reason, None)
    raise conflict


def _nudge_again(read: Callable[[], Any]) -> str | None:
    """Best effort: the row's ``intent_id``, or ``None`` when it cannot be read."""
    try:
        intent_id = read().intent_id
    except Exception as error:  # noqa: BLE001 -- the message is dropped either way
        logger.warning("github_jit.team_revoke.finished_grant_unread exception_class=%s", type(error).__name__)
        return None
    followup_nudge.nudge(intent_id)
    return intent_id


def _alert(intent_id: str | None, grant_id: str | None, reason: str) -> None:
    logger.error("github_jit.team_revoke.cleanup_alert intent_id=%s grant_id=%s reason=%s", intent_id, grant_id, reason)


def _ask(
    lambda_client: Any, function_name: str, entitlement_key: str, grant_id: str, intent_id: str
) -> tuple[str, str | None] | None:
    """``(outcome, reason)``, or ``None`` when there is no answer to trust."""
    try:
        response = lambda_client.invoke(
            FunctionName=function_name,
            InvocationType="RequestResponse",
            Payload=json.dumps({"action": "remove", "entitlement_key": entitlement_key, "grant_id": grant_id}),
        )
        answer = read_answer(response, _OUTCOMES)
        if answer is not None:
            return answer
        logger.warning("github_jit.team_revoke.broker_answer_refused intent_id=%s", intent_id)
    except ClientError as error:
        logger.warning(
            "github_jit.team_revoke.broker_invoke_failed intent_id=%s error_code=%s",
            intent_id,
            error.response.get("Error", {}).get("Code"),
        )
    except Exception as error:  # noqa: BLE001 -- a timeout or an unreadable payload is no answer
        logger.warning(
            "github_jit.team_revoke.broker_invoke_failed intent_id=%s exception_class=%s",
            intent_id,
            type(error).__name__,
        )
    return None
