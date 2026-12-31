"""What the team brokers do: check, add, verify and remove.

GitHub cannot limit a token to one team, and ``members: write`` also covers
removing people from the organization. So the write token never leaves this
module: it makes every GitHub call itself and returns ``{"outcome", "reason"}``
and nothing else.

``check``, ``add`` and ``verify`` act on a stored request and ``remove`` on a
stored grant row. Nothing that names a team or a person comes from the caller.

No log line or return value carries a token, the App JWT, a response body or
exception text.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

from src.github_jit.broker import (
    CAPABILITY_LOOKUP_SECONDS,
    BrokerRefused,
    CredentialBroker,
    Lane,
    _parse_iso,
    _TokenScope,
    clear_token_cache,
)
from src.github_jit.client import CallOutcome, GitHubApiClient
from src.github_jit.config import GitHubJitConfig
from src.github_jit.identity import ORGANIZATION_MISMATCH, resolve_identity_fresh
from src.github_jit.org_config import GitHubApp, OrganizationConfig
from src.github_jit.team_client import is_direct_member, list_teams, membership_state, parse_team, team_with_ancestors
from src.github_jit.team_models import PERMANENT, TEMPORARY, TeamIntent, team_grant_id
from src.github_jit.team_policy import TEAM_ORGANIZATION_ID, TeamFacts, block_reason

logger = logging.getLogger(__name__)

ADD_PERMISSIONS: dict[str, str] = {"members": "write", "metadata": "read", "organization_administration": "read"}
READ_PERMISSIONS: dict[str, str] = {**ADD_PERMISSIONS, "members": "read"}
REMOVE_PERMISSIONS: dict[str, str] = {"members": "write", "metadata": "read"}

# Reasons that mean the identity could not be read, not that it says no.
_IDENTITY_UNREAD = ("identity_enumeration_incomplete", "no_saml_provider", ORGANIZATION_MISMATCH)

# Time needed on top of a second membership read before an add is sent: the PUT
# itself, and a read-back slower than the first read.
_READ_BACK_MARGIN_SECONDS = 5


class _Refused(Exception):
    """A check says no."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class _Unavailable(Exception):
    """The answer cannot be had."""


def _result(outcome: str, reason: str | None = None) -> dict[str, str | None]:
    return {"outcome": outcome, "reason": reason}


def _unavailable() -> tuple[str, str]:
    return "unknown", "github_unavailable"


class _TeamCredentials(CredentialBroker):
    """The App key, the token and the App's own name, for the team organization."""

    def token(self, *, lane: Lane, permissions: Mapping[str, str]) -> str:
        self._app_for(TEAM_ORGANIZATION_ID)
        scope = _TokenScope(
            organization_id=TEAM_ORGANIZATION_ID,
            installation_id=self._installation_for(TEAM_ORGANIZATION_ID),
            repository_ids=None,
            permissions=dict(permissions),
        )
        deadline = self._monotonic() + self._config.worker_timeout_seconds
        return self._issue(lane=lane, scope=scope, invocation_deadline=deadline).token

    def app_slug(self) -> str | None:
        """The App's own slug as GitHub reports it, or ``None`` when unknown."""
        try:
            app = self._app_for(TEAM_ORGANIZATION_ID)
            installation_id = self._installation_for(TEAM_ORGANIZATION_ID)
            for pem in self._app_keys(app.secret_arn):
                result = self._new_capability_client(pem, app.app_id).get_installation(
                    installation_id=installation_id, deadline=self._monotonic() + CAPABILITY_LOOKUP_SECONDS
                )
                if result.status != 401:
                    break
            data = result.data
            if result.outcome is CallOutcome.SUCCESS and isinstance(data, dict):
                slug = data.get("app_slug")
                if str(data.get("app_id")) == app.app_id and isinstance(slug, str) and slug:
                    return slug
            logger.warning(
                "github_jit.team_broker.app_identity_unavailable outcome=%s status=%s",
                result.outcome.value,
                result.status,
            )
        except Exception as error:  # noqa: BLE001 -- unknown identity: nothing gets cancelled
            logger.warning("github_jit.team_broker.app_identity_unavailable exception_class=%s", type(error).__name__)
        return None


class _TeamBroker:
    def __init__(
        self,
        *,
        config: GitHubJitConfig,
        apps: Mapping[str, GitHubApp],
        organizations: OrganizationConfig,
        secrets_client: Any,
        policy_store: Any,
        entitlement_store: Any,
        opener: Callable[..., Any] | None = None,
        now: Callable[[], datetime] | None = None,
        monotonic: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        self._config = config
        self._organizations = organizations
        self._entitlements = entitlement_store
        self._opener = opener
        self._now = now or (lambda: datetime.now(UTC))
        self._monotonic = monotonic or time.monotonic
        self._sleep = sleep
        self._credentials = _TeamCredentials(
            config=config,
            apps=apps,
            organizations=organizations,
            secrets_client=secrets_client,
            authority_store=None,
            entitlement_store=None,
            policy_store=policy_store,
            opener=opener,
            now=self._now,
            monotonic=self._monotonic,
        )

    def __repr__(self) -> str:
        return f"{type(self).__name__}()"

    def _run(
        self, operation: str, work: Callable[[], tuple[str, str | None]], *, unanswered: Callable[[], str]
    ) -> dict[str, str | None]:
        """Turn every way ``work`` can end into the result. ``unanswered`` names
        the outcome when there is no answer to give."""
        try:
            outcome, reason = work()
        except _Refused as refusal:
            outcome, reason = "refused", refusal.reason
        except _Unavailable:
            outcome, reason = unanswered(), "github_unavailable"
        except BrokerRefused as refusal:
            logger.warning("github_jit.team_broker.no_token operation=%s cause=%s", operation, refusal.reason)
            outcome, reason = unanswered(), "github_unavailable"
        except Exception as error:  # noqa: BLE001 -- class only: the text can quote stored or returned data
            logger.error(
                "github_jit.team_broker.failed operation=%s exception_class=%s", operation, type(error).__name__
            )
            outcome, reason = unanswered(), "internal_error"
        finally:
            clear_token_cache()
        logger.info("github_jit.team_broker.done operation=%s outcome=%s reason=%s", operation, outcome, reason)
        return _result(outcome, reason)

    # -- GitHub --------------------------------------------------------------

    def _client(self, lane: Lane, permissions: Mapping[str, str]) -> tuple[GitHubApiClient, str]:
        organization_login = self._organizations.login_for(TEAM_ORGANIZATION_ID)
        if not organization_login:
            raise _Unavailable
        client = GitHubApiClient(
            config=self._config,
            token=self._credentials.token(lane=lane, permissions=permissions),
            opener=self._opener,
            monotonic=self._monotonic,
            sleep=self._sleep,
        )
        return client, organization_login

    @staticmethod
    def _current_login(client: GitHubApiClient, user_id: str) -> str:
        """A login can be renamed, and a stale one reads as absent."""
        result = client.get_user_by_id(user_id=user_id)
        data = result.data
        if result.outcome is not CallOutcome.SUCCESS or not isinstance(data, dict) or str(data.get("id")) != user_id:
            raise _Unavailable
        login = data.get("login")
        if not isinstance(login, str) or not login:
            raise _Unavailable
        return login

    @staticmethod
    def _read_team(client: GitHubApiClient, team_id: int) -> tuple[int | None, TeamFacts | None]:
        """The HTTP status and the team, which is ``None`` when unknown."""
        result = client.get_team(organization_id=TEAM_ORGANIZATION_ID, team_id=team_id)
        team = parse_team(result.data) if result.outcome is CallOutcome.SUCCESS else None
        return result.status, team if team is not None and team.team_id == team_id else None

    def _invitations(
        self, client: GitHubApiClient, *, organization_login: str, team_id: int, username: str, cancel: bool
    ) -> tuple[bool, int]:
        """The invitation rule. Returns ``(clean, cancelled)``.

        Only an invitation this App sent is ever cancelled. ``clean`` is False
        when the list is incomplete, an inviter cannot be read or one of the
        App's own invitations is still open. It never raises, so that a removal
        always goes on to its ``DELETE``.
        """
        try:
            walk = client.list_paginated(path=f"/organizations/{TEAM_ORGANIZATION_ID}/team/{team_id:d}/invitations")
            if walk.outcome is not CallOutcome.SUCCESS or not walk.complete:
                return False, 0
            clean, cancelled = True, 0
            looked_up, slug = False, None
            for row in walk.items:
                if not isinstance(row, dict) or "login" not in row or not isinstance(row["login"], str | None):
                    clean = False
                    continue
                # An invitation by email address has no login.
                if row["login"] is None or row["login"].casefold() != username.casefold():
                    continue
                inviter = row.get("inviter")
                kind = inviter.get("type") if isinstance(inviter, dict) else None
                name = inviter.get("login") if isinstance(inviter, dict) else None
                if not isinstance(name, str) or not name:
                    clean = False
                    continue
                if kind == "User":
                    continue
                if cancel and kind == "Bot":
                    if not looked_up:
                        looked_up, slug = True, self._credentials.app_slug()
                    if slug and name.casefold() == f"{slug}[bot]".casefold():
                        answer = client.cancel_org_invitation(
                            organization_login=organization_login, invitation_id=row.get("id")
                        )
                        if answer.outcome is CallOutcome.SUCCESS:
                            cancelled += 1
                            continue
                clean = False
            return clean, cancelled
        except Exception as error:  # noqa: BLE001 -- see the docstring
            logger.warning("github_jit.team_broker.invitations_unread exception_class=%s", type(error).__name__)
            return False, 0


class TeamGrantBroker(_TeamBroker):
    """``check``, ``add`` and ``verify`` for one stored request.

    ``authority_store`` must be built with ``accept_teams=True``.
    """

    def __init__(
        self,
        *,
        config: GitHubJitConfig,
        apps: Mapping[str, GitHubApp],
        organizations: OrganizationConfig,
        secrets_client: Any,
        authority_store: Any,
        entitlement_store: Any,
        policy_store: Any,
        opener: Callable[..., Any] | None = None,
        now: Callable[[], datetime] | None = None,
        monotonic: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        super().__init__(
            config=config,
            apps=apps,
            organizations=organizations,
            secrets_client=secrets_client,
            policy_store=policy_store,
            entitlement_store=entitlement_store,
            opener=opener,
            now=now,
            monotonic=monotonic,
            sleep=sleep,
        )
        self._authority = authority_store

    def check(self, intent_id: str) -> dict[str, str | None]:
        """Whether ``add`` would go ahead. Reads only."""

        def work():
            self._checks(intent_id, adding=False)
            return "clear", None

        return self._run("check", work, unanswered=lambda: "unknown")

    def add(self, intent_id: str) -> dict[str, str | None]:
        sent = False

        def work():
            nonlocal sent
            client, organization_login, team, intent, username, member, authorization, read_seconds = self._checks(
                intent_id, adding=True
            )
            self._recheck_add(intent, authorization, promotion=member)
            # An add that cannot be read back ends unknown, and unconfirmed
            # access is removed again. So it is not sent without time for that.
            if not member and client.remaining_budget() < read_seconds + _READ_BACK_MARGIN_SECONDS:
                logger.warning("github_jit.team_broker.no_time_to_confirm team_id=%s", team.team_id)
                return "not_sent", "github_unavailable"
            sent = not member
            # Someone already in the team is not written: the PUT would set a
            # maintainer back to member. The read-back decides either way.
            if not member:
                answer = client.add_team_member(
                    organization_id=TEAM_ORGANIZATION_ID, team_id=team.team_id, username=username
                )
                if answer.outcome is CallOutcome.NOT_ATTEMPTED:
                    return "not_sent", "github_unavailable"
                if answer.outcome is CallOutcome.REJECTED:
                    return "rejected", "rejected_by_github"
                state = membership_state(answer)
                if state == "pending":
                    clean, cancelled = self._invitations(
                        client,
                        organization_login=organization_login,
                        team_id=team.team_id,
                        username=username,
                        cancel=True,
                    )
                    return "invitation_cancelled" if clean and cancelled else "invitation_open", "invitation_pending"
                if state != "active":
                    return _unavailable()
            confirmed = is_direct_member(
                client,
                organization_id=TEAM_ORGANIZATION_ID,
                organization_login=organization_login,
                team=team,
                user_id=intent.identity.github_user_id,
                username=username,
            )
            if member:
                # A promotion makes the temporary membership permanent without
                # a PUT. Its final read can also outlast the authorization.
                self._recheck_add(intent, authorization, promotion=True)
            if confirmed is True:
                return "added", None
            return _unavailable()

        return self._run("add", work, unanswered=lambda: "unknown" if sent else "not_sent")

    def verify(self, intent_id: str) -> dict[str, str | None]:
        """Whether an add of unknown outcome happened. Reads only. It needs no
        live authorization, and a cancelled request is still looked up: its add
        may have landed first."""

        def work():
            try:
                intent = self._stored_request(intent_id).intent
            except _Refused as refusal:
                return "unknown", refusal.reason
            grant = self._entitlements.read_grant(intent.entitlement_key(), team_grant_id(intent_id))
            if intent.grant_mode != PERMANENT or grant is None or grant.state != "adding":
                return "unknown", "wrong_state"

            team_id, user_id = int(intent.team_id), intent.identity.github_user_id
            # The revoke lane for a read, on purpose: the grant lane refuses below
            # the removal reserve without asking GitHub again, and an add left
            # unconfirmed lets an older temporary grant's expiry remove the person.
            client, organization_login = self._client(Lane.REVOKE, READ_PERMISSIONS)
            username = self._current_login(client, user_id)
            _, team = self._read_team(client, team_id)
            if team is None:
                raise _Unavailable
            # Invitations first: someone who accepts in between is then a member.
            clean, _ = self._invitations(
                client, organization_login=organization_login, team_id=team_id, username=username, cancel=False
            )
            member = is_direct_member(
                client,
                organization_id=TEAM_ORGANIZATION_ID,
                organization_login=organization_login,
                team=team,
                user_id=user_id,
                username=username,
            )
            if member is True:
                return "member", None
            if member is False and clean:
                return "absent", None
            return _unavailable()

        return self._run("verify", work, unanswered=lambda: "unknown")

    # -- the checks ----------------------------------------------------------

    def _stored_request(self, intent_id: str):
        stored = self._authority.read_intent_for_action(intent_id) if intent_id else None
        if stored is None:
            raise _Refused("unknown_intent")
        if not isinstance(stored.intent, TeamIntent) or stored.intent.organization_id != TEAM_ORGANIZATION_ID:
            raise _Refused("wrong_target")
        return stored

    def _live_intent(self, intent_id: str) -> TeamIntent:
        """The stored request, refused when either channel says it is cancelled."""
        # Function-local, as in broker.py.
        from src.github_jit.authority_store import CANCELLATION_EVIDENCE_SK

        stored = self._stored_request(intent_id)
        if stored.cancelled_at is not None:
            raise _Refused("intent_cancelled")
        if self._authority.read_evidence(intent_id, CANCELLATION_EVIDENCE_SK) is not None:
            raise _Refused("intent_cancelled")
        return stored.intent

    def _live_authorization(self, intent_id: str) -> tuple[TeamIntent, dict]:
        from src.github_jit.authority import AUTHORIZATION_EVIDENCE_ID

        intent = self._live_intent(intent_id)
        authorization = self._authority.read_evidence(intent_id, AUTHORIZATION_EVIDENCE_ID)
        if not authorization:
            raise _Refused("no_authorization_issued")
        deadline = authorization.get("grant_deadline")
        if not deadline:
            raise _Refused("no_grant_deadline")
        if _parse_iso(deadline) <= self._now():
            raise _Refused("grant_deadline_passed")
        return intent, authorization

    def _require_adding(self, intent_id: str, key: str, *, promotion: bool = False) -> None:
        grant_id = team_grant_id(intent_id)
        grant = self._entitlements.read_grant(key, grant_id)
        current = self._entitlements.read_current(key)
        if promotion and not current.get("temporary_grant_id"):
            raise _Refused("wrong_state")
        busy = current.get("busy_grant_id")
        if grant is None or grant.state != "adding" or busy != grant_id:
            raise _Refused("wrong_state")

    def _recheck_add(self, intent: TeamIntent, authorization: dict, *, promotion: bool) -> None:
        self._require_adding(intent.intent_id, intent.entitlement_key(), promotion=promotion)
        if self._live_authorization(intent.intent_id) != (intent, authorization):
            raise _Refused("wrong_state")

    def _checks(
        self, intent_id: str, *, adding: bool
    ) -> tuple[GitHubApiClient, str, TeamFacts, TeamIntent, str, bool, dict, float]:
        """Steps 1 to 7, in order. Returns ``(client, organization_login, team,
        intent, username, member, authorization, read_seconds)``, all read now.
        ``member`` is True only for a permanent request over a temporary grant.
        ``read_seconds`` is how long the membership read took."""
        from src.github_jit.authority import EVALUATION_EVIDENCE_ID

        intent, authorization = self._live_authorization(intent_id)
        key = intent.entitlement_key()
        if adding:
            self._require_adding(intent_id, key)

        client, organization_login = self._client(Lane.GRANT, ADD_PERMISSIONS if adding else READ_PERMISSIONS)

        email = (self._authority.read_evidence(intent_id, EVALUATION_EVIDENCE_ID) or {}).get("requester_email")
        if not isinstance(email, str) or not email.strip():
            raise ValueError("the evaluation names no requester")
        identity = resolve_identity_fresh(
            client=client,
            organization_login=organization_login,
            organization_id=TEAM_ORGANIZATION_ID,
            corporate_identity=email,
        )
        if identity.blocked_reason in _IDENTITY_UNREAD:
            raise _Unavailable
        if identity.blocked_reason is not None:
            raise _Refused(identity.blocked_reason)
        user_id, username = intent.identity.github_user_id, identity.github_login
        if identity.github_user_id != user_id:
            raise _Refused("identity_changed")

        team_id = int(intent.team_id)
        teams = team_with_ancestors(client, organization_id=TEAM_ORGANIZATION_ID, team_id=team_id)
        if teams is None:
            raise _Unavailable
        blocked = block_reason(team_id, teams)
        if blocked is not None:
            logger.warning("github_jit.team_broker.team_blocked team_id=%s block_reason=%s", team_id, blocked)
            raise _Refused("team_blocked")

        membership = client.get_org_membership(organization_login=organization_login, username=username)
        state = membership_state(membership)
        if state != "active":
            if state == "pending" or membership.status == 404:
                raise _Refused("not_org_member")
            raise _Unavailable

        read_started = self._monotonic()
        member = is_direct_member(
            client,
            organization_id=TEAM_ORGANIZATION_ID,
            organization_login=organization_login,
            team=teams[team_id],
            user_id=user_id,
            username=username,
        )
        read_seconds = self._monotonic() - read_started
        if member is None:
            raise _Unavailable
        if member and not (
            intent.grant_mode == PERMANENT and self._entitlements.read_current(key).get("temporary_grant_id")
        ):
            raise _Refused("already_direct_member")
        return client, organization_login, teams[team_id], intent, username, member, authorization, read_seconds


class TeamRevokeBroker(_TeamBroker):
    """``remove`` for one stored grant row. It reads no request and applies no
    block policy."""

    def remove(self, entitlement_key: str, grant_id: str) -> dict[str, str | None]:
        def work():
            grant = self._entitlements.read_grant(entitlement_key, grant_id)
            if (
                grant is None
                or grant.grant_mode != TEMPORARY
                or grant.state != "removing"
                or grant.superseded_by is not None
                or grant.observed_absent_at is None
            ):
                return "refused", "wrong_state"
            if grant.organization_id != TEAM_ORGANIZATION_ID:
                return "refused", "wrong_target"

            team_id = int(grant.team_id)
            client, organization_login = self._client(Lane.REVOKE, REMOVE_PERMISSIONS)
            username = self._current_login(client, grant.github_user_id)
            # Invitations before the DELETE: someone who accepts in between is
            # then still seen as a member.
            clean, _ = self._invitations(
                client, organization_login=organization_login, team_id=team_id, username=username, cancel=True
            )
            delete = client.remove_team_member(organization_id=TEAM_ORGANIZATION_ID, team_id=team_id, username=username)

            status, team = self._read_team(client, team_id)
            if status == 404:
                teams = list_teams(client, organization_login=organization_login)
                if teams is not None and team_id not in teams:
                    return "team_gone", None
            if not clean or team is None:
                return _unavailable()
            member = is_direct_member(
                client,
                organization_id=TEAM_ORGANIZATION_ID,
                organization_login=organization_login,
                team=team,
                user_id=grant.github_user_id,
                username=username,
            )
            if member is True and delete.outcome is CallOutcome.REJECTED:
                return "refused", "rejected_by_github"
            if member is False:
                return "removed" if delete.outcome is CallOutcome.SUCCESS else "absent", None
            return _unavailable()

        return self._run("remove", work, unanswered=lambda: "unknown")
