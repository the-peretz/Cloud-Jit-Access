"""The team brokers: what they check, what they send and what they answer.

The real stores run against moto and the real client runs against a fake
GitHub behind the ``opener`` seam, so assertions are on the requests that
would have left the process. ``FakeGitHub`` routes by method and path and
records every request.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import urllib.parse
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws
from src.github_jit import broker as broker_module
from src.github_jit import team_broker
from src.github_jit.authority import AUTHORIZATION_EVIDENCE_ID, CANCELLATION_EVIDENCE_ID, EVALUATION_EVIDENCE_ID
from src.github_jit.authority_store import AuthorityStore
from src.github_jit.config import GitHubJitConfig
from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity
from src.github_jit.org_config import GitHubApp, GitHubOrganization, OrganizationConfig
from src.github_jit.team_entitlement_store import TeamEntitlementStore
from src.github_jit.team_models import PERMANENT, TEMPORARY, TeamIntent

from tests.github_jit.test_broker import (
    KEY_SENTINEL,
    FakePolicyStore,
    FakeSecretsClient,
    _secret_payload,
    rsa_key,  # noqa: F401 -- fixture
)
from tests.github_jit.test_client import http_error, json_response

ORG = "10000001"
LOGIN = "acme"
INSTALLATION = "9911"
APP_ID = "654321"
TOKEN = "ghs_SENTINELteamTOKEN456"
EMAIL = "dana@corp.example"
USER = "42"
NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)
AUTHORITY, AUDIT, GRANTS = "authority", "audit", "team-grants"
INTENT_ID = "gh_team"
GRANT_ID = "g-gh_team"
BOT = "cab-bot"

IDENTITY = VerifiedGitHubIdentity(
    actor_id="U1", github_user_id=USER, github_login="old-login", evidence_ref=f"saml:{EMAIL}"
)
INTENT = TeamIntent(
    intent_id=INTENT_ID,
    identity=IDENTITY,
    actor_id="U1",
    organization_id=ORG,
    team_id="7",
    grant_mode=TEMPORARY,
    requested_duration_hours=4,
    justification="need it",
    requested_at=NOW,
)


def team_row(team_id=7, *, name="FinOps", slug="finops", privacy="closed", team_type="organization", parent=None):
    return {
        "id": team_id,
        "name": name,
        "slug": slug,
        "privacy": privacy,
        "type": team_type,
        "parent": None if parent is None else {"id": parent},
    }


def invitation(number=900, login="octo", inviter=None):
    return {"id": number, "login": login, "inviter": inviter or {"type": "Bot", "login": f"{BOT}[bot]"}}


def colleague(number=901, login="octo"):
    return invitation(number, login, {"type": "User", "login": "a-colleague"})


@dataclasses.dataclass
class Sent:
    method: str
    path: str
    body: dict | None
    authorization: str


class FakeGitHub:
    """One organization, as GitHub would answer about it. ``override`` maps a
    route name to a response, an exception or a callable giving either."""

    def __init__(self):
        self.requests: list[Sent] = []
        self.teams = {7: team_row()}
        self.direct: set[int] = set()
        self.others: set[int] = {5}
        self.org_state = "active"
        self.login = "octo"
        self.identity_user = 42
        self.invitations: list = []
        self.app = {"app_id": int(APP_ID), "app_slug": BOT}
        self.put_state = "active"
        self.role = "member"
        self.put_adds = True
        self.delete_removes = True
        self.override: dict = {}

    def __call__(self, request, timeout):
        path = urllib.parse.urlsplit(request.full_url).path
        body = json.loads(request.data) if request.data else None
        method = request.get_method()
        self.requests.append(Sent(method, path, body, request.get_header("Authorization")))
        name = self._route(method, path, body)
        if name in self.override:
            answer = self.override[name]
            if callable(answer):
                answer = answer()
        else:
            answer = getattr(self, f"_{name}")(path, body)
        if isinstance(answer, BaseException):
            raise answer
        return answer

    @staticmethod
    def _route(method, path, body) -> str:
        parts = path.strip("/").split("/")
        if parts[0] == "app":
            return "token" if method == "POST" else "installation"
        if path == "/graphql":
            return "saml" if "externalIdentities" in body["query"] else "members"
        if parts[0] == "user":
            return "user"
        if parts[0] == "orgs":
            if parts[2] == "teams":
                return "team_list"
            if parts[2] == "memberships":
                return "org_membership"
            return "cancel"
        if parts[-1] == "invitations":
            return "invitations"
        if "memberships" in parts:
            return {"PUT": "put", "DELETE": "delete", "GET": "team_membership"}[method]
        return "team"

    def _token(self, path, body):
        expires = (NOW + timedelta(hours=1)).isoformat()
        return json_response(201, {"token": TOKEN, "expires_at": expires, "permissions": body["permissions"]})

    def _installation(self, path, body):
        return json_response(200, self.app)

    def _saml(self, path, body):
        node = {
            "guid": "g1",
            "samlIdentity": {"nameId": EMAIL},
            "user": {"id": "U_1", "databaseId": self.identity_user, "login": self.login},
        }
        provider = {"externalIdentities": {"edges": [{"node": node}], "pageInfo": {"hasNextPage": False}}}
        return json_response(
            200, {"data": {"organization": {"databaseId": int(ORG), "samlIdentityProvider": provider}}}
        )

    def _members(self, path, body):
        team_id = next(t["id"] for t in self.teams.values() if t["slug"] == body["variables"]["slug"])
        ids = sorted(self.direct)
        connection = {
            "totalCount": len(ids),
            "nodes": [{"databaseId": i} for i in ids],
            "pageInfo": {"hasNextPage": False, "endCursor": None},
        }
        everyone = {"totalCount": len(self.direct | self.others)}
        team = {"databaseId": team_id, "everyone": everyone, "members": connection}
        return json_response(200, {"data": {"organization": {"team": team}}})

    def _user(self, path, body):
        return json_response(200, {"id": int(path.rsplit("/", 1)[1]), "login": self.login})

    def _team(self, path, body):
        row = self.teams.get(int(path.rsplit("/", 1)[1]))
        return http_error(404) if row is None else json_response(200, row)

    def _team_list(self, path, body):
        return json_response(200, list(self.teams.values()))

    def _org_membership(self, path, body):
        return http_error(404) if self.org_state is None else json_response(200, {"state": self.org_state})

    def _team_membership(self, path, body):
        return http_error(404)

    def _invitations(self, path, body):
        return json_response(200, self.invitations)

    def _cancel(self, path, body):
        return _no_content()

    def _put(self, path, body):
        if self.put_adds and self.put_state == "active":
            self.direct.add(42)
        self.role = body["role"]
        return json_response(200, {"state": self.put_state, "role": self.role})

    def _delete(self, path, body):
        if self.delete_removes:
            self.direct.discard(42)
        return _no_content()

    # -- what was sent ------------------------------------------------------

    def named(self, name: str) -> list[Sent]:
        return [r for r in self.requests if self._route(r.method, r.path, r.body) == name]

    def writes(self) -> list[str]:
        """Every request that changes something, in order."""
        names = [self._route(r.method, r.path, r.body) for r in self.requests]
        return [name for name in names if name in ("put", "delete", "cancel")]


def _no_content():
    response = json_response(204, None)
    response.seek(0)
    response.truncate()
    return response


class Clock:
    def __init__(self):
        self.value = 1000.0

    def __call__(self) -> float:
        return self.value


class World:
    def __init__(self, client, pem_key):
        self.dynamodb = client
        self.github = FakeGitHub()
        self.clock = Clock()
        self.secrets = FakeSecretsClient(_secret_payload(pem_key))
        self.policy = FakePolicyStore(installation_id=INSTALLATION, organization_id=ORG)
        self.authority = AuthorityStore(
            table_name=AUTHORITY, audit_table_name=AUDIT, region_name="us-east-1", accept_teams=True
        )
        self.entitlements = TeamEntitlementStore(table_name=GRANTS, dynamodb_client=client)

    def _arguments(self) -> dict:
        return {
            "config": GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
            "apps": {ORG: GitHubApp(ORG, APP_ID, self.secrets.arn)},
            "organizations": OrganizationConfig((GitHubOrganization(ORG, LOGIN),)),
            "secrets_client": self.secrets,
            "policy_store": self.policy,
            "entitlement_store": self.entitlements,
            "opener": self.github,
            "now": lambda: NOW,
            "monotonic": self.clock,
            "sleep": lambda seconds: None,
        }

    def grant(self) -> team_broker.TeamGrantBroker:
        return team_broker.TeamGrantBroker(authority_store=self.authority, **self._arguments())

    def revoke(self) -> team_broker.TeamRevokeBroker:
        return team_broker.TeamRevokeBroker(**self._arguments())

    # -- durable state ------------------------------------------------------

    def request(self, intent: TeamIntent = INTENT, *, deadline: datetime | None = NOW + timedelta(hours=4)):
        self.authority.save_intent(intent, now=NOW)
        self.evidence(intent.intent_id, EVALUATION_EVIDENCE_ID, {"requester_email": EMAIL})
        if deadline is not None:
            authorization = {"generation": 1, "grant_deadline": deadline.isoformat()}
            self.evidence(intent.intent_id, AUTHORIZATION_EVIDENCE_ID, authorization)
        return intent

    def evidence(self, intent_id, evidence_id, payload):
        self.authority.save_evidence(intent_id, evidence_id=evidence_id, payload=payload, now=NOW)

    def row(self, *, state="adding", mode=TEMPORARY, key=None, grant_id=GRANT_ID, **extra):
        """One stored grant row. ``None`` leaves an attribute out."""
        key = key or INTENT.entitlement_key()
        values = {
            "entitlement_key": key,
            "grant_id": grant_id,
            "intent_id": INTENT_ID,
            "organization_id": ORG,
            "team_id": key.split("/")[2],
            "github_user_id": USER,
            "grant_mode": mode,
            "state": state,
            "updated_at": NOW.isoformat(),
            "observed_absent_at": NOW.isoformat(),
            **extra,
        }
        item = {"pk": {"S": key}, "sk": {"S": f"GRANT#{grant_id}"}, "attempts": {"N": "1"}}
        item.update({name: {"S": value} for name, value in values.items() if value is not None})
        self.dynamodb.put_item(TableName=GRANTS, Item=item)
        return key

    def current(self, key=None, **values):
        key = key or INTENT.entitlement_key()
        item = {"pk": {"S": key}, "sk": {"S": "CURRENT"}}
        item.update({name: {"S": value} for name, value in values.items()})
        self.dynamodb.put_item(TableName=GRANTS, Item=item)

    def adding(self, intent: TeamIntent = INTENT, **request):
        """A request ready for ``add``: authorized, ``adding`` and locked."""
        self.request(intent, **request)
        key = self.row(mode=intent.grant_mode, key=intent.entitlement_key())
        self.current(key, busy_grant_id=GRANT_ID, busy_kind="add")

    def removing(self):
        self.github.direct.add(42)
        return self.row(state="removing")


@pytest.fixture(autouse=True)
def _clean_broker_state(monkeypatch):
    broker_module.clear_token_cache()
    monkeypatch.setattr(broker_module, "_LAST_RATE_LIMIT_REMAINING", {})
    yield
    broker_module.clear_token_cache()


@pytest.fixture
def world(rsa_key):  # noqa: F811 -- the imported fixture
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        for name in (AUTHORITY, AUDIT, GRANTS):
            client.create_table(
                TableName=name,
                BillingMode="PAY_PER_REQUEST",
                KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
                AttributeDefinitions=[
                    {"AttributeName": "pk", "AttributeType": "S"},
                    {"AttributeName": "sk", "AttributeType": "S"},
                ],
            )
        yield World(client, rsa_key[1])


def answer(outcome, reason=None):
    return {"outcome": outcome, "reason": reason}


def boom(*args, **kwargs):
    raise RuntimeError(f"boom {TOKEN}")


# ---------------------------------------------------------------------------
# The token
# ---------------------------------------------------------------------------


def test_the_permission_sets_are_exactly_these():
    add = {"members": "write", "metadata": "read", "organization_administration": "read"}
    assert team_broker.ADD_PERMISSIONS == add
    assert team_broker.READ_PERMISSIONS == {**add, "members": "read"}
    assert team_broker.REMOVE_PERMISSIONS == {"members": "write", "metadata": "read"}


@pytest.mark.parametrize(
    ("operation", "permissions"),
    [
        ("check", "READ_PERMISSIONS"),
        ("add", "ADD_PERMISSIONS"),
        ("verify", "READ_PERMISSIONS"),
        ("remove", "REMOVE_PERMISSIONS"),
    ],
)
def test_exact_permissions_per_call(world, operation, permissions):
    _perform(world, operation)

    [sent] = world.github.named("token")
    assert sent.body == {"permissions": getattr(team_broker, permissions)}


def _perform(world, operation) -> dict:
    """One operation from a state in which it goes all the way through."""
    if operation == "check":
        world.request()
        return world.grant().check(INTENT_ID)
    if operation == "add":
        world.adding()
        return world.grant().add(INTENT_ID)
    if operation == "verify":
        world.adding(dataclasses.replace(INTENT, grant_mode=PERMANENT, requested_duration_hours=None))
        return world.grant().verify(INTENT_ID)
    return world.revoke().remove(world.removing(), GRANT_ID)


def test_repository_lanes_never_ask_for_members_write():
    for permissions in broker_module.LANE_PERMISSIONS.values():
        assert permissions.get("members", "read") == "read"


def test_the_token_uses_the_protected_installation(world):
    world.request()

    world.grant().check(INTENT_ID)

    [sent] = world.github.named("token")
    assert sent.path == f"/app/installations/{INSTALLATION}/access_tokens"


@pytest.mark.parametrize("operation", ["check", "add", "verify", "remove"])
@pytest.mark.parametrize("failure", [None, "exception", "refused"])
def test_the_token_never_leaves(world, caplog, monkeypatch, operation, failure):
    caplog.set_level(logging.DEBUG)
    world.github.invitations = [invitation()]
    if operation == "add":
        world.github.put_state = "pending"
    if failure == "exception":
        monkeypatch.setattr(team_broker, "is_direct_member", boom)
    if failure == "refused":
        world.github.override["token"] = http_error(403, {"message": TOKEN})

    result = _perform(world, operation)

    jwts = [r.authorization.removeprefix("Bearer ") for r in world.github.named("installation")]
    jwts += [r.authorization.removeprefix("Bearer ") for r in world.github.named("token")]
    assert jwts and all(len(jwt) > 100 for jwt in jwts)
    for secret in (TOKEN, KEY_SENTINEL, *jwts):
        assert secret not in repr(result)
        assert secret not in caplog.text
        assert secret not in repr(world.grant())
        assert secret not in repr(world.revoke())
    assert broker_module._TOKEN_CACHE == {}
    assert set(result) == {"outcome", "reason"}


@pytest.mark.parametrize("operation", ["check", "add", "verify", "remove"])
def test_each_operation_succeeds_from_its_ready_state(world, operation):
    expected = {
        "check": answer("clear"),
        "add": answer("added"),
        "verify": answer("absent"),
        "remove": answer("removed"),
    }
    assert _perform(world, operation) == expected[operation]


# ---------------------------------------------------------------------------
# The checks before an add
# ---------------------------------------------------------------------------


def _repository_request(world):
    intent = GrantIntent(
        intent_id=INTENT_ID,
        identity=IDENTITY,
        actor_id="U1",
        organization_id=ORG,
        repository_id="123",
        role="read",
        requested_duration_hours=4,
        justification="need it",
        requested_at=NOW,
    )
    world.authority.save_intent(intent, now=NOW)


def _without_request(world):
    pass


def _cancelled_attribute(world):
    world.adding()
    world.authority.cancel_intent(INTENT_ID, reason="withdrawn", now=NOW)


def _cancelled_evidence(world):
    world.adding()
    world.evidence(INTENT_ID, CANCELLATION_EVIDENCE_ID, {"reason": "denied"})


def _unauthorized(world):
    world.adding(deadline=None)


def _no_deadline(world):
    world.adding(deadline=None)
    world.evidence(INTENT_ID, AUTHORIZATION_EVIDENCE_ID, {"generation": 1})


def _expired(world):
    world.adding(deadline=NOW)


def _says_no(change):
    def arrange(world):
        world.adding()
        change(world.github)

    return arrange


def _set(**values):
    def change(github):
        for name, value in values.items():
            setattr(github, name, value)

    return _says_no(change)


def _answers(route, response):
    return _says_no(lambda github: github.override.__setitem__(route, response))


@pytest.mark.parametrize(
    ("arrange", "reason"),
    [
        pytest.param(_without_request, "unknown_intent", id="1-unknown"),
        pytest.param(_repository_request, "wrong_target", id="1-repository"),
        pytest.param(_cancelled_attribute, "intent_cancelled", id="1-cancelled"),
        pytest.param(_cancelled_evidence, "intent_cancelled", id="1-cancelled-row"),
        pytest.param(_unauthorized, "no_authorization_issued", id="2-none"),
        pytest.param(_no_deadline, "no_grant_deadline", id="2-no-deadline"),
        pytest.param(_expired, "grant_deadline_passed", id="2-expired"),
        pytest.param(_set(identity_user=43), "identity_changed", id="4-changed"),
        pytest.param(_answers("saml", None), "identity_not_linked", id="4-blocked"),
        pytest.param(_set(teams={7: team_row(privacy="secret")}), "team_blocked", id="5-blocked"),
        pytest.param(_set(org_state="pending"), "not_org_member", id="6-pending"),
        pytest.param(_set(org_state=None), "not_org_member", id="6-404"),
        pytest.param(_set(direct={42}), "already_direct_member", id="7-member"),
    ],
)
def test_each_check_refuses(world, arrange, reason):
    arrange(world)
    if "saml" in world.github.override:
        empty = {"externalIdentities": {"edges": [], "pageInfo": {"hasNextPage": False}}}
        organization = {"databaseId": int(ORG), "samlIdentityProvider": empty}
        world.github.override["saml"] = lambda: json_response(200, {"data": {"organization": organization}})

    assert world.grant().check(INTENT_ID) == answer("refused", reason)
    assert world.grant().add(INTENT_ID) == answer("refused", reason)
    assert world.github.writes() == []


STEP_REASONS = (
    "intent_cancelled",
    "grant_deadline_passed",
    "wrong_state",
    "identity_changed",
    "team_blocked",
    "not_org_member",
    "already_direct_member",
)
# The routes a step is the first to read.
STEP_ROUTES = {4: ("token", "saml"), 5: ("team",), 6: ("org_membership",), 7: ("members",)}


@pytest.mark.parametrize("first", range(1, 8))
def test_add_checks_in_order(world, first):
    """Every step from ``first`` on fails at once: ``first`` answers, and
    nothing a later step reads is asked for."""
    failing = set(range(first, 8))
    world.adding(deadline=NOW if 2 in failing else NOW + timedelta(hours=4))
    if 1 in failing:
        world.authority.cancel_intent(INTENT_ID, reason="withdrawn", now=NOW)
    if 3 in failing:
        world.row(state="reserved")
    if 4 in failing:
        world.github.identity_user = 43
    if 5 in failing:
        world.github.teams = {7: team_row(privacy="secret")}
    if 6 in failing:
        world.github.org_state = "pending"
    if 7 in failing:
        world.github.direct.add(42)

    assert world.grant().add(INTENT_ID) == answer("refused", STEP_REASONS[first - 1])

    later = [route for step, routes in STEP_ROUTES.items() if step > first for route in routes]
    assert [route for route in later if world.github.named(route)] == []
    assert world.github.writes() == []


@pytest.mark.parametrize(
    ("state", "lock"),
    [("reserved", GRANT_ID), ("active", GRANT_ID), (None, GRANT_ID), ("adding", "g-other"), ("adding", None)],
)
def test_add_needs_the_row_adding_and_the_lock(world, state, lock):
    world.request()
    if state is not None:
        world.row(state=state)
    if lock is not None:
        world.current(busy_grant_id=lock, busy_kind="add")

    assert world.grant().add(INTENT_ID) == answer("refused", "wrong_state")
    assert world.github.requests == []


def _secrets_fail(world):
    world.adding()
    world.secrets.payload = "not json"


def _saml_page(provider, database_id=int(ORG)):
    organization = {"databaseId": database_id, "samlIdentityProvider": provider}
    return lambda: json_response(200, {"data": {"organization": organization}})


@pytest.mark.parametrize(
    "arrange",
    [
        pytest.param(_answers("token", http_error(500)), id="no-token"),
        pytest.param(_secrets_fail, id="no-key"),
        pytest.param(_answers("saml", lambda: http_error(500)), id="identity-incomplete"),
        pytest.param(_answers("saml", _saml_page(None)), id="no-saml-provider"),
        pytest.param(_answers("saml", _saml_page(None, 1)), id="organization-mismatch"),
        pytest.param(_answers("team", lambda: http_error(500)), id="team-unread"),
        pytest.param(_answers("team", lambda: http_error(404)), id="team-gone"),
        pytest.param(_answers("org_membership", lambda: http_error(500)), id="membership-unread"),
        pytest.param(_answers("members", lambda: http_error(500)), id="members-unread"),
    ],
)
def test_an_answer_that_cannot_be_had(world, arrange):
    arrange(world)

    assert world.grant().check(INTENT_ID) == answer("unknown", "github_unavailable")
    assert world.grant().add(INTENT_ID) == answer("not_sent", "github_unavailable")
    assert world.github.writes() == []


# ---------------------------------------------------------------------------
# Was the PUT sent?
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "broken",
    [
        ("authority", "read_intent_for_action"),
        ("authority", "read_evidence"),
        ("entitlements", "read_grant"),
        (None, "resolve_identity_fresh"),
        (None, "team_with_ancestors"),
        (None, "membership_state"),
        (None, "is_direct_member"),
    ],
)
def test_an_exception_before_the_put_says_not_sent(world, monkeypatch, broken):
    world.adding()
    owner, name = broken
    monkeypatch.setattr(team_broker if owner is None else getattr(world, owner), name, boom)

    assert world.grant().add(INTENT_ID) == answer("not_sent", "internal_error")
    assert world.github.writes() == []
    if owner != "entitlements":  # ``check`` never reads the grant row
        assert world.grant().check(INTENT_ID) == answer("unknown", "internal_error")


def test_add_says_not_sent_without_a_token(world):
    world.adding()
    world.github.override["token"] = http_error(403)

    assert world.grant().add(INTENT_ID) == answer("not_sent", "github_unavailable")
    assert world.github.writes() == []


def test_the_reserve_for_removals_stops_an_add(world):
    world.adding()
    broker_module._LAST_RATE_LIMIT_REMAINING[INSTALLATION] = 99

    assert world.grant().add(INTENT_ID) == answer("not_sent", "github_unavailable")
    assert world.github.requests == []


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ("cancel", "intent_cancelled"),
        ("evidence", "intent_cancelled"),
        ("expire", "grant_deadline_passed"),
        ("authorization", "no_authorization_issued"),
        ("lock", "wrong_state"),
    ],
)
def test_add_rechecks_authority_after_github_lookups(world, monkeypatch, change, reason):
    deadline = NOW + timedelta(minutes=1)
    world.adding(deadline=deadline)
    broker = world.grant()

    def membership_lookup():
        if change == "cancel":
            world.authority.cancel_intent(INTENT_ID, reason="withdrawn", now=NOW)
        elif change == "evidence":
            world.evidence(INTENT_ID, CANCELLATION_EVIDENCE_ID, {"reason": "denied"})
        elif change == "expire":
            monkeypatch.setattr(broker, "_now", lambda: deadline)
        elif change == "authorization":
            read = world.authority.read_evidence
            monkeypatch.setattr(
                world.authority,
                "read_evidence",
                lambda i, k: None if k == AUTHORIZATION_EVIDENCE_ID else read(i, k),
            )
        elif change == "lock":
            world.current(busy_grant_id="other", busy_kind="add")
        return world.github._members("/graphql", {"variables": {"slug": "finops"}})

    world.github.override["members"] = membership_lookup
    assert broker.add(INTENT_ID) == answer("refused", reason)
    assert world.github.writes() == []


def test_a_put_that_was_not_attempted_says_not_sent(world):
    world.adding()
    members = world.github._members

    def use_up_the_budget():
        world.clock.value += 3600
        return members("/graphql", {"variables": {"slug": "finops"}})

    world.github.override["members"] = use_up_the_budget

    assert world.grant().add(INTENT_ID) == answer("not_sent", "github_unavailable")
    assert world.github.writes() == []


@pytest.mark.parametrize(
    ("read_seconds", "expected", "writes"),
    [(12, answer("added"), ["put"]), (13, answer("not_sent", "github_unavailable"), [])],
)
def test_nothing_is_added_without_time_to_read_the_members_back(world, read_seconds, expected, writes):
    world.adding()

    def slow_read():
        world.clock.value += read_seconds
        return world.github._members("/graphql", {"variables": {"slug": "finops"}})

    world.github.override["members"] = slow_read

    assert world.grant().add(INTENT_ID) == expected
    assert world.github.writes() == writes


def test_an_exception_after_the_put_is_unknown(world, monkeypatch):
    world.adding()
    real = team_broker.is_direct_member

    def second_call_fails(*args, **kwargs):
        return boom() if world.github.writes() else real(*args, **kwargs)

    monkeypatch.setattr(team_broker, "is_direct_member", second_call_fails)

    assert world.grant().add(INTENT_ID) == answer("unknown", "internal_error")
    assert world.github.writes() == ["put"]


@pytest.mark.parametrize("status", [403, 422])
def test_a_put_github_refuses_is_rejected(world, status):
    world.adding()
    world.github.override["put"] = http_error(status)

    assert world.grant().add(INTENT_ID) == answer("rejected", "rejected_by_github")


@pytest.mark.parametrize(
    "arrange",
    [
        pytest.param(_answers("put", lambda: http_error(500)), id="server-error"),
        pytest.param(_answers("put", lambda: json_response(200, {"state": "other"})), id="odd-state"),
        pytest.param(_set(put_adds=False), id="not-found-on-read-back"),
    ],
)
def test_anything_else_after_the_put_is_unknown(world, arrange):
    arrange(world)

    assert world.grant().add(INTENT_ID) == answer("unknown", "github_unavailable")
    assert world.github.writes() == ["put"]


def test_the_add_sends_one_put_for_the_current_login(world):
    world.adding()

    assert world.grant().add(INTENT_ID) == answer("added")

    [put] = world.github.named("put")
    assert put.path == f"/organizations/{ORG}/team/7/memberships/octo"
    assert put.body == {"role": "member"}


# ---------------------------------------------------------------------------
# The block policy and direct membership
# ---------------------------------------------------------------------------


def test_stored_string_ids_reach_the_policy_as_numbers(world):
    world.github.teams[80000003] = team_row(80000003)
    pinned = dataclasses.replace(INTENT, team_id="80000003")
    world.request(pinned)

    assert world.grant().check(INTENT_ID) == answer("refused", "team_blocked")


def test_an_open_team_is_clear(world):
    world.request()

    assert world.grant().check(INTENT_ID) == answer("clear")


BLOCKED_LATER = [
    pytest.param({7: team_row(name="Team-X", slug="team-x")}, id="renamed"),
    pytest.param(
        {7: team_row(parent=80000004), 80000004: team_row(80000004, name="Managed Teams", slug="managed-teams")},
        id="moved",
    ),
    pytest.param({7: team_row(privacy="secret")}, id="secret"),
]


@pytest.mark.parametrize("teams", BLOCKED_LATER)
def test_a_team_blocked_after_approval_is_not_added(world, caplog, teams):
    world.adding()
    world.github.teams = teams

    assert world.grant().add(INTENT_ID) == answer("refused", "team_blocked")
    assert world.github.writes() == []
    assert "block_reason=" in caplog.text


@pytest.mark.parametrize("teams", BLOCKED_LATER)
def test_removal_ignores_the_block_policy(world, teams):
    key = world.removing()
    world.github.teams = teams

    assert world.revoke().remove(key, GRANT_ID) == answer("removed")


def test_nested_membership_is_not_direct(world):
    world.request()
    world.github.override["team_membership"] = lambda: json_response(200, {"state": "active"})
    world.github.others.add(42)

    assert world.grant().check(INTENT_ID) == answer("clear")


def test_joined_by_hand_between_check_and_add(world):
    world.adding()
    assert world.grant().check(INTENT_ID) == answer("clear")
    world.github.direct.add(42)

    assert world.grant().add(INTENT_ID) == answer("refused", "already_direct_member")
    assert world.github.writes() == []


PERMANENT_INTENT = dataclasses.replace(INTENT, grant_mode=PERMANENT, requested_duration_hours=None)


def test_permanent_during_temporary_may_add_a_member(world):
    world.adding(PERMANENT_INTENT)
    world.current(busy_grant_id=GRANT_ID, busy_kind="add", temporary_grant_id="g-temporary")
    world.github.direct.add(42)

    assert world.grant().check(INTENT_ID) == answer("clear")
    assert world.grant().add(INTENT_ID) == answer("added")


def _over_temporary(world):
    world.adding(PERMANENT_INTENT)
    world.current(busy_grant_id=GRANT_ID, busy_kind="add", temporary_grant_id="g-temporary")


@pytest.mark.parametrize("cancel_on_read", [1, 2])
def test_a_cancelled_promotion_keeps_the_temporary_grant(world, cancel_on_read):
    _over_temporary(world)
    world.github.direct.add(42)
    reads = 0

    def membership_lookup():
        nonlocal reads
        reads += 1
        if reads == cancel_on_read:
            world.authority.cancel_intent(INTENT_ID, reason="withdrawn", now=NOW)
        return world.github._members("/graphql", {"variables": {"slug": "finops"}})

    world.github.override["members"] = membership_lookup
    assert world.grant().add(INTENT_ID) == answer("refused", "intent_cancelled")
    assert reads == cancel_on_read
    assert world.github.writes() == []
    assert world.entitlements.read_current(INTENT.entitlement_key())["temporary_grant_id"] == "g-temporary"


@pytest.mark.parametrize("member_at_check", [True, False])
def test_a_maintainer_is_not_set_back_to_member(world, member_at_check):
    """``add`` reads again just before the write, and that read decides."""
    _over_temporary(world)
    world.github.role = "maintainer"
    if member_at_check:
        world.github.direct.add(42)
    assert world.grant().check(INTENT_ID) == answer("clear")
    world.github.direct.add(42)

    assert world.grant().add(INTENT_ID) == answer("added")
    assert world.github.writes() == []
    assert world.github.role == "maintainer"


def test_someone_gone_since_check_still_gets_the_put(world):
    _over_temporary(world)
    world.github.direct.add(42)
    assert world.grant().check(INTENT_ID) == answer("clear")
    world.github.direct.clear()

    assert world.grant().add(INTENT_ID) == answer("added")
    assert world.github.writes() == ["put"]


@pytest.mark.parametrize(
    ("read_back", "expected"),
    [
        pytest.param(lambda: http_error(500), answer("unknown", "github_unavailable"), id="unread"),
        pytest.param(lambda: TimeoutError("slow"), answer("unknown", "github_unavailable"), id="timeout"),
    ],
)
def test_without_a_put_the_read_back_still_decides(world, read_back, expected):
    _over_temporary(world)
    world.github.direct.add(42)
    members = world.github._members
    reads = []

    def first_read_only():
        reads.append(1)
        return read_back() if len(reads) > 1 else members("/graphql", {"variables": {"slug": "finops"}})

    world.github.override["members"] = first_read_only

    assert world.grant().add(INTENT_ID) == expected
    assert len(reads) > 1
    assert world.github.writes() == []


def test_a_temporary_request_is_never_given_to_a_member(world):
    world.adding()
    world.current(busy_grant_id=GRANT_ID, busy_kind="add", temporary_grant_id="g-temporary")
    world.github.direct.add(42)

    assert world.grant().add(INTENT_ID) == answer("refused", "already_direct_member")


def test_an_empty_member_list_is_not_proof(world):
    """No member visible anywhere and the lookup by login fails: unknown."""
    world.adding()
    world.github.others.clear()
    world.github.override["team_membership"] = lambda: http_error(500)

    assert world.grant().check(INTENT_ID) == answer("unknown", "github_unavailable")
    assert world.grant().add(INTENT_ID) == answer("not_sent", "github_unavailable")
    assert world.github.writes() == []


def test_an_empty_member_list_keeps_a_removal_and_a_verify_open(world):
    key = world.removing()
    world.github.direct.clear()
    world.github.others.clear()
    world.github.override["team_membership"] = lambda: http_error(500)

    assert world.revoke().remove(key, GRANT_ID) == answer("unknown", "github_unavailable")

    world.adding(PERMANENT_INTENT)
    assert world.grant().verify(INTENT_ID) == answer("unknown", "github_unavailable")


# ---------------------------------------------------------------------------
# Removal
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "row",
    [
        *(
            pytest.param({"mode": PERMANENT, "state": state}, id=f"permanent-{state}")
            for state in ("reserved", "adding", "active", "removing", "ended", "failed", "superseded", "unclear")
        ),
        pytest.param({"superseded_by": "g-other", "state": "removing"}, id="superseded-by"),
        pytest.param({"state": "superseded"}, id="superseded-state"),
        pytest.param({"mode": None, "state": "removing"}, id="no-mode"),
        pytest.param({"observed_absent_at": None, "state": "removing"}, id="never-seen-absent"),
        pytest.param({"state": "active"}, id="active"),
        pytest.param(None, id="no-row"),
    ],
)
def test_the_broker_refuses_to_remove_a_permanent_grant(world, row):
    world.github.direct.add(42)
    key = INTENT.entitlement_key()
    if row is not None:
        world.row(**row)

    assert world.revoke().remove(key, GRANT_ID) == answer("refused", "wrong_state")
    assert world.github.requests == []
    assert world.secrets.calls == 0


def test_a_grant_of_another_organization_is_not_removed(world):
    key = world.row(state="removing", organization_id="1")

    assert world.revoke().remove(key, GRANT_ID) == answer("refused", "wrong_target")
    assert world.github.requests == []


def test_an_absent_person_is_reported_absent_when_the_delete_fails(world):
    key = world.removing()
    world.github.direct.clear()
    world.github.override["delete"] = http_error(404)

    assert world.revoke().remove(key, GRANT_ID) == answer("absent")


def test_a_refused_removal_is_reported(world):
    key = world.removing()
    world.github.override["delete"] = http_error(403)

    assert world.revoke().remove(key, GRANT_ID) == answer("refused", "rejected_by_github")


def test_a_member_who_survives_an_accepted_delete_is_unknown(world):
    key = world.removing()
    world.github.delete_removes = False

    assert world.revoke().remove(key, GRANT_ID) == answer("unknown", "github_unavailable")


def test_a_delete_that_timed_out_but_landed_is_absent(world):
    key = world.removing()

    def land_then_time_out():
        world.github.direct.discard(42)
        return TimeoutError("slow")

    world.github.override["delete"] = land_then_time_out

    assert world.revoke().remove(key, GRANT_ID) == answer("absent")
    assert world.github.writes() == ["delete"]


def test_unclean_invitations_outrank_a_rejected_delete(world):
    """The invitation rule comes first: the removal is retried, not given up."""
    key = world.removing()
    world.github.override["invitations"] = lambda: http_error(500)
    world.github.override["delete"] = http_error(403)

    assert world.revoke().remove(key, GRANT_ID) == answer("unknown", "github_unavailable")
    assert world.github.writes() == ["delete"]


@pytest.mark.parametrize(
    "response",
    [
        pytest.param(http_error(404), id="404"),
        pytest.param(json_response(200, {"login": "octo"}), id="no-id"),
        pytest.param(json_response(200, {"id": 43, "login": "octo"}), id="another-user"),
        pytest.param(json_response(200, {"id": 42}), id="no-login"),
    ],
)
def test_without_the_current_login_nothing_is_sent(world, response):
    key = world.removing()
    world.github.override["user"] = response

    assert world.revoke().remove(key, GRANT_ID) == answer("unknown", "github_unavailable")
    assert world.github.writes() == []


@pytest.mark.parametrize("operation", ["remove", "verify"])
def test_removal_and_verify_use_the_current_login(world, operation):
    world.github.login = "renamed"
    world.github.invitations = [invitation(login="renamed")]

    result = _perform(world, operation)

    paths = [r.path for r in world.github.requests if r.path != "/graphql" and not r.path.startswith("/app/")]
    assert paths[0] == f"/user/{USER}"
    assert world.github.named("invitations")
    if operation == "remove":
        [delete] = world.github.named("delete")
        assert delete.path.endswith("/memberships/renamed")
        assert world.github.named("cancel")
    else:
        assert result == answer("unknown", "github_unavailable")


@pytest.mark.parametrize(
    ("team_list", "invitations", "expected"),
    [
        pytest.param(None, None, answer("team_gone"), id="complete"),
        pytest.param(None, http_error(404), answer("team_gone"), id="invitations-404-too"),
        pytest.param(http_error(500), None, answer("unknown", "github_unavailable"), id="incomplete"),
    ],
)
def test_team_404_needs_a_complete_list(world, team_list, invitations, expected):
    key = world.removing()
    world.github.teams = {8: team_row(8, name="Other", slug="other")}
    if team_list is not None:
        world.github.override["team_list"] = team_list
    if invitations is not None:
        world.github.override["invitations"] = invitations

    assert world.revoke().remove(key, GRANT_ID) == expected


def test_team_404_that_the_list_still_shows_is_unknown(world):
    key = world.removing()
    world.github.override["team"] = lambda: http_error(404)

    assert world.revoke().remove(key, GRANT_ID) == answer("unknown", "github_unavailable")


# ---------------------------------------------------------------------------
# Invitations
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cancel", "expected"),
    [
        pytest.param(None, "invitation_cancelled", id="confirmed"),
        pytest.param(TimeoutError("slow"), "invitation_open", id="timeout"),
        pytest.param(http_error(404), "invitation_open", id="404"),
    ],
)
def test_pending_is_never_success(world, cancel, expected):
    world.adding()
    world.github.put_state = "pending"
    world.github.invitations = [invitation()]
    if cancel is not None:
        world.github.override["cancel"] = cancel

    assert world.grant().add(INTENT_ID) == answer(expected, "invitation_pending")
    [sent] = world.github.named("cancel")
    assert sent.path == f"/orgs/{LOGIN}/invitations/900"
    [listed] = world.github.named("invitations")
    assert listed.path == f"/organizations/{ORG}/team/7/invitations"


@pytest.mark.parametrize(
    "invitations",
    [
        pytest.param([], id="nothing-found"),
        pytest.param([invitation(login="someone-else")], id="another-person"),
        pytest.param([invitation(login=None)], id="by-email"),
    ],
)
def test_pending_with_nothing_of_ours_to_cancel_is_open(world, invitations):
    world.adding()
    world.github.put_state = "pending"
    world.github.invitations = invitations

    assert world.grant().add(INTENT_ID) == answer("invitation_open", "invitation_pending")
    assert world.github.writes() == ["put"]
    assert world.github.named("installation") == []


def test_every_one_of_the_bots_invitations_is_cancelled(world):
    world.adding()
    world.github.put_state = "pending"
    world.github.invitations = [invitation(900), invitation(902)]

    assert world.grant().add(INTENT_ID) == answer("invitation_cancelled", "invitation_pending")
    assert [r.path.rsplit("/", 1)[1] for r in world.github.named("cancel")] == ["900", "902"]


@pytest.mark.parametrize("member", [True, False])
def test_removal_ends_the_bots_own_invitation(world, member):
    key = world.removing()
    if not member:
        world.github.direct.clear()
        world.github.override["delete"] = http_error(404)
    world.github.invitations = [invitation(login="OCTO", inviter={"type": "Bot", "login": "CAB-Bot[BOT]"})]

    assert world.revoke().remove(key, GRANT_ID) == answer("removed" if member else "absent")
    assert world.github.writes() == ["cancel", "delete"]


@pytest.mark.parametrize(
    ("route", "response"),
    [
        pytest.param("invitations", lambda: http_error(500), id="incomplete-list"),
        pytest.param("invitations", lambda: json_response(200, ["?"]), id="malformed-row"),
        pytest.param("invitations", lambda: json_response(200, [{"id": 1}]), id="row-without-login"),
        pytest.param("cancel", lambda: TimeoutError("slow"), id="cancel-timeout"),
        pytest.param("cancel", lambda: http_error(404), id="cancel-404"),
    ],
)
def test_a_removal_is_not_finished_until_the_invitation_is(world, route, response):
    key = world.removing()
    world.github.invitations = [invitation()]
    world.github.override[route] = response

    assert world.revoke().remove(key, GRANT_ID) == answer("unknown", "github_unavailable")
    assert len(world.github.named("delete")) == 1


def test_an_exception_reading_invitations_still_sends_the_delete(world, monkeypatch):
    key = world.removing()
    monkeypatch.setattr(team_broker.GitHubApiClient, "list_paginated", boom)

    assert world.revoke().remove(key, GRANT_ID) == answer("unknown", "github_unavailable")
    assert world.github.writes() == ["delete"]


def test_a_colleagues_invitation_is_left_alone(world):
    key = world.removing()
    world.github.invitations = [colleague()]

    assert world.revoke().remove(key, GRANT_ID) == answer("removed")

    world.adding(PERMANENT_INTENT)
    assert world.grant().verify(INTENT_ID) == answer("absent")

    world.github.put_state = "pending"
    assert world.grant().add(INTENT_ID) == answer("invitation_open", "invitation_pending")
    assert world.github.named("cancel") == []
    assert world.github.named("installation") == []


@pytest.mark.parametrize(("operation", "expected"), [("remove", "removed"), ("add", "invitation_cancelled")])
def test_both_invitations_at_once(world, operation, expected):
    world.github.invitations = [colleague(), invitation(900)]
    world.github.put_state = "pending"

    result = _perform(world, operation)

    assert result["outcome"] == expected
    assert [r.path for r in world.github.named("cancel")] == [f"/orgs/{LOGIN}/invitations/900"]


UNREADABLE = [
    pytest.param({"inviter": "missing"}, {}, id="inviter-missing"),
    pytest.param({"inviter": None}, {}, id="inviter-null"),
    pytest.param({"inviter": {"type": "Bot"}}, {}, id="no-login"),
    pytest.param({"inviter": {"login": f"{BOT}[bot]"}}, {}, id="no-type"),
    pytest.param({"inviter": {"type": "User", "login": None}}, {}, id="user-without-login"),
    pytest.param({"inviter": {"type": "Bot", "login": "other[bot]"}}, {}, id="another-bot"),
    pytest.param({}, {"installation": lambda: http_error(500)}, id="app-lookup-fails"),
    pytest.param({}, {"installation": lambda: json_response(200, {"app_id": int(APP_ID)})}, id="no-slug"),
    pytest.param({}, {"installation": lambda: json_response(200, {"app_id": 1, "app_slug": BOT})}, id="another-app-id"),
]


@pytest.mark.parametrize(("change", "override"), UNREADABLE)
def test_an_unreadable_inviter_is_never_cancelled(world, change, override):
    row = {**invitation(), **change}
    if row["inviter"] == "missing":
        del row["inviter"]
    world.github.invitations = [row]
    world.github.override.update(override)
    key = world.removing()

    assert world.revoke().remove(key, GRANT_ID) == answer("unknown", "github_unavailable")

    world.github.direct.clear()
    world.adding(PERMANENT_INTENT)
    assert world.grant().verify(INTENT_ID) == answer("unknown", "github_unavailable")

    world.github.put_state = "pending"
    assert world.grant().add(INTENT_ID) == answer("invitation_open", "invitation_pending")
    assert world.github.named("cancel") == []


def test_the_app_is_only_looked_up_for_a_match(world, caplog):
    caplog.set_level(logging.DEBUG)
    key = world.removing()
    world.github.invitations = [invitation(login="someone-else")]
    world.revoke().remove(key, GRANT_ID)
    assert world.github.named("installation") == []

    world.github.invitations = [invitation()]
    result = world.revoke().remove(key, GRANT_ID)

    [lookup] = world.github.named("installation")
    jwt = lookup.authorization.removeprefix("Bearer ")
    assert lookup.path == f"/app/installations/{INSTALLATION}"
    assert jwt != TOKEN and jwt.count(".") == 2
    assert jwt not in repr(result)
    assert jwt not in caplog.text


def test_the_retiring_key_is_tried_only_after_a_401(world, rsa_key):  # noqa: F811 -- the imported fixture
    world.secrets.payload = _secret_payload(
        rsa_key[1], retiring_pem=rsa_key[1], retire_after=(NOW + timedelta(days=1)).isoformat()
    )
    key = world.removing()
    world.github.invitations = [invitation()]
    answers = iter([http_error(401), json_response(200, {"app_id": int(APP_ID), "app_slug": BOT})])
    world.github.override["installation"] = lambda: next(answers)

    assert world.revoke().remove(key, GRANT_ID) == answer("removed")
    assert len(world.github.named("installation")) == 2


# ---------------------------------------------------------------------------
# Timeouts
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("operation", "route"), [("add", "put"), ("remove", "delete")])
def test_a_write_that_times_out_is_unknown_and_sent_once(world, operation, route):
    world.github.override[route] = TimeoutError("slow")

    result = _perform(world, operation)

    assert result["outcome"] == "unknown"
    assert world.github.writes() == [route]


@pytest.mark.parametrize(("operation", "route"), [("add", "put"), ("remove", "delete")])
def test_a_read_back_that_times_out_is_unknown(world, operation, route):
    members = world.github._members

    def time_out_after_the_write():
        if world.github.writes():
            return TimeoutError("slow")
        return members("/graphql", {"variables": {"slug": "finops"}})

    world.github.override["members"] = time_out_after_the_write

    result = _perform(world, operation)

    assert result == answer("unknown", "github_unavailable")
    assert world.github.writes() == [route]


# ---------------------------------------------------------------------------
# Verify
# ---------------------------------------------------------------------------


def test_verify_sends_only_reads(world):
    world.adding(PERMANENT_INTENT, deadline=NOW - timedelta(hours=1))
    world.github.direct.add(42)

    assert world.grant().verify(INTENT_ID) == answer("member")
    rest = [r.method for r in world.github.requests if r.path != "/graphql" and not r.path.startswith("/app/")]
    assert rest and set(rest) == {"GET"}


@pytest.mark.parametrize(
    ("route", "response"),
    [
        pytest.param("invitations", lambda: json_response(200, [invitation()]), id="the-bots-own"),
        pytest.param("invitations", lambda: http_error(500), id="incomplete"),
    ],
)
def test_verify_does_not_call_an_invited_person_absent(world, route, response):
    world.adding(PERMANENT_INTENT)
    world.github.override[route] = response

    assert world.grant().verify(INTENT_ID) == answer("unknown", "github_unavailable")
    assert world.github.writes() == []


@pytest.mark.parametrize(
    ("intent", "state"),
    [
        pytest.param(INTENT, "adding", id="temporary"),
        pytest.param(PERMANENT_INTENT, "active", id="not-adding"),
        pytest.param(PERMANENT_INTENT, None, id="no-row"),
    ],
)
def test_verify_needs_a_permanent_request_that_is_adding(world, intent, state):
    world.request(intent)
    if state is not None:
        world.row(state=state, mode=intent.grant_mode)

    assert world.grant().verify(INTENT_ID) == answer("unknown", "wrong_state")
    assert world.github.requests == []


def test_verify_of_no_request_is_unknown(world):
    assert world.grant().verify(INTENT_ID) == answer("unknown", "unknown_intent")
    assert world.grant().verify("") == answer("unknown", "unknown_intent")


@pytest.mark.parametrize("cancel", [_cancelled_attribute, _cancelled_evidence], ids=["attribute", "evidence-row"])
@pytest.mark.parametrize(("member", "outcome"), [(True, "member"), (False, "absent")])
def test_verify_still_answers_for_a_cancelled_request(world, monkeypatch, cancel, member, outcome):
    """A PUT can land before the request is cancelled. It must still be found."""
    monkeypatch.setattr(world, "adding", lambda: World.adding(world, PERMANENT_INTENT))
    cancel(world)
    if member:
        world.github.direct.add(42)

    assert world.grant().verify(INTENT_ID) == answer(outcome)


# ---------------------------------------------------------------------------
# The removal reserve
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("member", "outcome"), [(True, "member"), (False, "absent")])
def test_the_removal_reserve_never_blocks_a_verify(world, member, outcome):
    """An add that timed out must still be confirmed: the observed budget is
    only refreshed by a mint, so a refusal here would outlast GitHub's reset."""
    world.adding(PERMANENT_INTENT)
    if member:
        world.github.direct.add(42)
    broker_module._LAST_RATE_LIMIT_REMAINING[INSTALLATION] = 99

    assert world.grant().verify(INTENT_ID) == answer(outcome)
    [sent] = world.github.named("token")
    assert sent.body == {"permissions": team_broker.READ_PERMISSIONS}


def test_the_removal_reserve_stops_check_and_add(world):
    world.adding()
    broker_module._LAST_RATE_LIMIT_REMAINING[INSTALLATION] = 99

    assert world.grant().check(INTENT_ID) == answer("unknown", "github_unavailable")
    assert world.grant().add(INTENT_ID) == answer("not_sent", "github_unavailable")
    assert world.github.named("token") == []


def test_missing_block_list_stops_adds(world, monkeypatch):
    from src.github_jit import team_policy

    world.adding()
    monkeypatch.setattr(team_policy, "PINNED_TEAM_IDS", {})
    assert world.grant().add(INTENT_ID) == answer("refused", "team_blocked")
    assert world.github.writes() == []


def test_removal_works_without_block_list(world, monkeypatch):
    from src.github_jit import team_policy

    key = world.removing()
    monkeypatch.setattr(team_policy, "PINNED_TEAM_IDS", {})
    assert world.revoke().remove(key, GRANT_ID) == answer("removed")


def test_a_deleted_account_is_left_for_an_operator(world):
    """An account GitHub does not show may only be hidden or suspended."""
    key = world.removing()
    world.github.override["user"] = http_error(404)
    world.github.direct, world.github.others = {7}, set()

    assert world.revoke().remove(key, GRANT_ID) == answer("unknown", "github_unavailable")
    assert world.github.writes() == []
