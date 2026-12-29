"""The reconcile pass for GitHub team grants: bring back the work that was lost.

Every unfinished grant carries a due time, so one index query finds what is
overdue. The pass only records a failure or asks a worker. It never calls
GitHub and reads no flag.

A removal is sent for a ``temporary`` grant and for nothing else: any other
mode, known or not, can at most be verified or reported.

No log line carries more of a row than its grant id and state, and of an
exception only its class is logged.
"""

from __future__ import annotations

import dataclasses
import json
import logging
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

from botocore.exceptions import BotoCoreError

from src.github_jit.team_entitlement_store import TeamGrant, TeamStateConflict
from src.github_jit.team_models import PERMANENT, TEMPORARY

logger = logging.getLogger(__name__)

_OVERDUE = timedelta(minutes=30)
# No query and no row starts with fewer seconds left. The dearest row, a
# reservation that lost a race, makes four calls of up to 17 s each with the
# handler's client settings.
MIN_SECONDS_PER_ROW = 75
# What ``_parse`` raises for a row that is damaged. A botocore timeout is an
# ``OSError`` too, so AWS errors are told apart first.
_UNREADABLE = (KeyError, TypeError, ValueError, OverflowError, OSError)


@dataclasses.dataclass
class TeamSweepResult:
    """``failed`` counts the reservations this pass gave up on, ``errors`` the
    rows it could not handle."""

    examined: int = 0
    failed: int = 0
    removals: int = 0
    verifications: int = 0
    alerts: int = 0
    errors: int = 0


def sweep_team_grants(
    *,
    store: Any,
    sqs_client: Any,
    grant_queue_url: str,
    revoke_queue_url: str,
    now: datetime,
    limit: int = 100,
    seconds_left: Callable[[], float | None] | None = None,
) -> TeamSweepResult:
    """One pass over the overdue grants, the oldest due time first. A failure
    on one row does not stop the others; a failed query is raised. The pass
    stops when ``seconds_left`` runs low, and the next one takes the rest.
    ``None`` from it means unknown, and the pass carries on.
    """
    result = TeamSweepResult()
    stopped = False

    def out_of_time() -> bool:
        left = None if seconds_left is None else seconds_left()
        return left is not None and left < MIN_SECONDS_PER_ROW

    def send(queue_url: str, **body: str) -> None:
        sqs_client.send_message(QueueUrl=queue_url, MessageBody=json.dumps(body))

    if out_of_time():
        stopped, due = True, []
    else:
        due = store.due(now, limit=limit)

    for key, grant_id in due:
        if out_of_time():
            stopped = True
            break
        result.examined += 1
        try:
            try:
                grant = store.read_grant(key, grant_id)
            except BotoCoreError:
                raise
            except _UNREADABLE:
                _invalid(result, grant_id)
                continue
            # The index is eventually consistent: the row may be gone, finished
            # or due later by now.
            if grant is None or grant.due_at is None or grant.due_at > now:
                continue
            if _is_overdue(grant, now):
                result.alerts += 1
                logger.error("github_jit.reconcile.team_overdue grant_id=%s state=%s", grant_id, grant.state)
            mode, state = grant.grant_mode, grant.state
            if state == "reserved":
                # Nothing reached GitHub, so the mode does not matter.
                store.record_failed(key, grant_id, from_state="reserved", reason="worker_lost", now=now)
                result.failed += 1
            elif mode not in (TEMPORARY, PERMANENT):
                _invalid(result, grant_id)
            elif mode == TEMPORARY and state in ("adding", "active", "removing"):
                send(revoke_queue_url, action="remove_team_grant", entitlement_key=key, grant_id=grant_id)
                result.removals += 1
            elif mode == PERMANENT and state == "adding":
                send(grant_queue_url, action="verify_team_grant", intent_id=grant.intent_id)
                result.verifications += 1
            else:
                _invalid(result, grant_id)
        except TeamStateConflict:
            # A late delivery is ahead of this pass.
            continue
        except Exception as error:  # noqa: BLE001 -- one row must not stop the rest
            result.errors += 1
            logger.error(
                "github_jit.reconcile.team_row_failed grant_id=%s exception_class=%s",
                grant_id,
                type(error).__name__,
            )

    if result.errors or result.alerts or stopped:
        # The token the sustained-backlog alarm filters on.
        logger.error(
            "github_jit.reconcile.pass_degraded team_errors=%d team_alerts=%d stopped=%s",
            result.errors,
            result.alerts,
            "time_budget" if stopped else "no",
        )
    return result


def _is_overdue(grant: TeamGrant, now: datetime) -> bool:
    """Access has outlasted its end, or the row's messages have no effect."""
    if now - grant.due_at > _OVERDUE:
        return True
    return (
        grant.grant_mode == TEMPORARY
        and grant.state in ("adding", "active", "removing")
        and grant.expires_at is not None
        and now - grant.expires_at > _OVERDUE
    )


def _invalid(result: TeamSweepResult, grant_id: str) -> None:
    result.errors += 1
    logger.error("github_jit.reconcile.team_row_invalid grant_id=%s", grant_id)
