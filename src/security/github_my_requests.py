"""The "my GitHub requests" read core, shared by the web route and (R2) the MCP tools.

A list is built from the GitHub subject index (eventually consistent, keys only), then every
intent is RE-READ from the authority's tables, and a row is shown only when the intent's
requester is the caller's verified email. The subject id alone never proves ownership: a GitHub
account re-linked from person A to person B would otherwise show A's requests to B.

Every dependency is a callable, so this module does no I/O and imports nothing from the handlers.
"""

from __future__ import annotations

import dataclasses
import logging
from collections.abc import Callable

from src.github_jit.authority_store import IntentNotFound, UnsupportedTargetKind
from src.github_jit.models import OperationLifecycleState
from src.github_jit.org_config import OrganizationConfig
from src.github_jit.requester_ids import Surface, surface_of
from src.github_jit.self_approval import norm_email, requester_emails
from src.github_jit.target_kinds import TEAM
from src.github_jit.team_models import TeamIntent
from src.security.deadline import Deadline
from src.security.github_followup import FollowupState

logger = logging.getLogger(__name__)

MIN_LIMIT = 1
MAX_LIMIT = 50
DEFAULT_LIMIT = 20

#: Time one intent read needs at least; below this the page is cut and marked truncated.
_ROW_BUDGET_SECONDS = 1.0


class IdentityUnresolved(Exception):
    """No organization could resolve the caller's GitHub identity. ``reason`` is a stable code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class IdentityLookupUnavailable(Exception):
    """No organization could be read because identity lookups failed transiently (retryable, not a SAML fault)."""


@dataclasses.dataclass(frozen=True)
class MyRequest:
    request_id: str
    organization_id: str
    organization_login: str | None
    repository_id: str
    repository_name: str | None
    role: str
    status: str
    status_reason: str | None
    source: Surface
    requested_at: str
    requested_duration_hours: int
    approved_duration_hours: int | None
    expires_at: str | None

    def as_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class MyTeamRequest:
    """A team membership request. ``requested_duration_hours`` and
    ``approved_duration_hours`` are ``None`` for a permanent one.
    """

    target_kind: str
    request_id: str
    organization_id: str
    organization_login: str | None
    team_id: str
    team_name: str | None
    grant_mode: str
    status: str
    status_reason: str | None
    source: Surface
    requested_at: str
    requested_duration_hours: int | None
    approved_duration_hours: int | None
    #: When the membership ends, only while it is a live temporary one.
    expires_at: str | None

    def as_dict(self) -> dict:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class MyRequestPage:
    requests: list[MyRequest | MyTeamRequest]
    truncated: bool


def _expires_at(state: FollowupState) -> str | None:
    """The grant deadline, only while the intent's own operation is a live grant."""
    operation = state.operation
    if operation is None or operation.state is not OperationLifecycleState.ACTIVE:
        return None
    deadline = getattr(state.stored_intent, "grant_deadline", None)
    return deadline.isoformat() if deadline is not None else None


def _approved_hours(state: FollowupState) -> int | None:
    raw = (state.evaluation or {}).get("approved_duration_hours")
    return int(raw) if raw is not None else None


def _owned_by(state: FollowupState, email: str) -> bool:
    wanted = norm_email(email)
    return bool(wanted) and wanted in requester_emails(state.intent, state.evaluation)


def _to_team_request(
    state: FollowupState,
    *,
    login_for: Callable[[str], str | None],
    team_name: Callable[[str], str | None],
) -> MyTeamRequest:
    intent = state.intent
    try:
        name = team_name(intent.team_id)
    except Exception as error:  # noqa: BLE001 -- display-only read; the row is still true without it
        logger.warning("github_jit.my_requests.team_name_failed exception_class=%s", type(error).__name__)
        name = None
    status, reason = state.status
    grant = state.team_grant
    expires_at = grant.expires_at if grant is not None and grant.state == "active" else None
    hours = intent.requested_duration_hours
    return MyTeamRequest(
        target_kind=TEAM,
        request_id=intent.intent_id,
        organization_id=intent.organization_id,
        organization_login=login_for(intent.organization_id),
        team_id=intent.team_id,
        team_name=name,
        grant_mode=intent.grant_mode,
        status=status,
        status_reason=reason,
        source=surface_of(intent.actor_id),
        requested_at=intent.requested_at.isoformat(),
        requested_duration_hours=hours,
        approved_duration_hours=None if hours is None else _approved_hours(state),
        expires_at=None if expires_at is None else expires_at.isoformat(),
    )


def _to_request(
    state: FollowupState,
    *,
    login_for: Callable[[str], str | None],
    repository_name: Callable[[str, str], str | None],
    team_name: Callable[[str], str | None] | None,
) -> MyRequest | MyTeamRequest | None:
    """``None`` is a team request for a caller that shows no teams (no ``team_name``)."""
    intent = state.intent
    if isinstance(intent, TeamIntent):
        if team_name is None:
            return None
        return _to_team_request(state, login_for=login_for, team_name=team_name)
    try:
        name = repository_name(intent.organization_id, intent.repository_id)
    except Exception as error:  # noqa: BLE001 -- display-only read; the row is still true without it
        logger.warning("github_jit.my_requests.repository_name_failed exception_class=%s", type(error).__name__)
        name = None
    status, reason = state.status
    return MyRequest(
        request_id=intent.intent_id,
        organization_id=intent.organization_id,
        organization_login=login_for(intent.organization_id),
        repository_id=intent.repository_id,
        repository_name=name,
        role=intent.role,
        status=status,
        status_reason=reason,
        source=surface_of(intent.actor_id),
        requested_at=intent.requested_at.isoformat(),
        requested_duration_hours=intent.requested_duration_hours,
        approved_duration_hours=_approved_hours(state),
        expires_at=_expires_at(state),
    )


def list_my_requests(
    email: str,
    *,
    limit: int,
    deadline: Deadline,
    organizations: OrganizationConfig,
    resolve_subject: Callable[[str, str], str],
    query_subject: Callable[[str, int], list[tuple[str, str]]],
    read_state: Callable[[str], FollowupState],
    login_for: Callable[[str], str | None],
    repository_name: Callable[[str, str], str | None],
    team_name: Callable[[str], str | None] | None = None,
) -> MyRequestPage:
    """The caller's newest requests across every organization, newest first.

    ``resolve_subject`` raises :class:`IdentityUnresolved` for a genuine refusal (the org is skipped); any
    other exception is treated as a transient fault (the org's rows are unknown, so the page is truncated).
    Rows hidden by the ownership filter never set ``truncated`` (that would reveal they exist), so a
    re-linked subject can yield a short page.

    Raises ``ValueError`` for a ``limit`` outside 1..50, :class:`IdentityUnresolved` (first org's reason)
    when EVERY organization is genuinely unresolved, and :class:`IdentityLookupUnavailable` when no
    organization could be read and at least one failed transiently. A per-intent read failure skips that row and marks the
    page truncated; a spent deadline stops early, also truncated. ``limit`` applies before unsupported rows are
    skipped, so the list can be shorter than ``limit`` without being marked truncated.
    Team requests are listed only when ``team_name`` is given.
    """
    if not MIN_LIMIT <= limit <= MAX_LIMIT:
        raise ValueError(f"limit must be between {MIN_LIMIT} and {MAX_LIMIT}")

    candidates: dict[str, str] = {}
    first_reason: str | None = None
    resolved_any = False
    truncated = False
    for organization in organizations.organizations:
        try:
            subject = resolve_subject(email, organization.organization_id)
        except IdentityUnresolved as unresolved:
            # A genuine refusal: this person has no identity in that org, so there are no rows to hide.
            first_reason = first_reason or unresolved.reason
            continue
        except Exception as error:  # noqa: BLE001 -- unknown, not "unresolved": that org's rows are missing
            logger.warning(
                "github_jit.my_requests.identity_failed org=%s exception_class=%s",
                organization.organization_id,
                type(error).__name__,
            )
            truncated = True
            continue
        resolved_any = True
        for intent_id, requested_at in query_subject(subject, limit):
            candidates.setdefault(intent_id, requested_at)
    if not resolved_any:
        if truncated:
            raise IdentityLookupUnavailable
        raise IdentityUnresolved(first_reason or "identity_unavailable")

    ordered = sorted(candidates.items(), key=lambda pair: pair[1], reverse=True)[:limit]
    rows: list[MyRequest | MyTeamRequest] = []
    for intent_id, _requested_at in ordered:
        if not deadline.allows(_ROW_BUDGET_SECONDS):
            truncated = True
            break
        try:
            state = read_state(intent_id)
        except UnsupportedTargetKind:
            # Not a row this list can show; nothing is missing from it. It still took a place under
            # ``limit``, so the list can be shorter than that without being marked truncated.
            logger.warning("github_jit.my_requests.kind_unsupported intent_id=%s", intent_id)
            continue
        except Exception as error:  # noqa: BLE001 -- one unreadable row must not fail the list
            logger.warning(
                "github_jit.my_requests.row_unreadable intent_id=%s exception_class=%s",
                intent_id,
                type(error).__name__,
            )
            truncated = True
            continue
        if not _owned_by(state, email):
            continue
        row = _to_request(state, login_for=login_for, repository_name=repository_name, team_name=team_name)
        if row is not None:
            rows.append(row)
    rows.sort(key=lambda row: row.requested_at, reverse=True)
    return MyRequestPage(requests=rows, truncated=truncated)


def get_my_request(
    email: str,
    intent_id: str,
    *,
    read_state: Callable[[str], FollowupState],
    login_for: Callable[[str], str | None],
    repository_name: Callable[[str, str], str | None],
    team_name: Callable[[str], str | None] | None = None,
) -> MyRequest | MyTeamRequest | None:
    """One request, or ``None`` when it does not exist OR is not the caller's (the same answer)."""
    try:
        state = read_state(intent_id)
    except (IntentNotFound, UnsupportedTargetKind):
        return None
    if not _owned_by(state, email):
        return None
    return _to_request(state, login_for=login_for, repository_name=repository_name, team_name=team_name)
