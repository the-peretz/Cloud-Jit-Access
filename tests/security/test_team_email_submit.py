"""Team requests made by email identity (web and MCP), through the boundary's own services.

The stores, the published team list and the submit core are the real ones, on moto. The identity
resolver, the Slack lookup, the two Lambda invokes and the policy documents are stood in for.
"""

from __future__ import annotations

import dataclasses
import hashlib
import types
from datetime import timedelta

import boto3
import pytest
from moto import mock_aws
from src.core import kill_switches
from src.core.flags import env_var_name
from src.github_jit.authority_store import UnsupportedTargetKind
from src.github_jit.models import VerifiedGitHubIdentity
from src.github_jit.requester_ids import mcp_actor_id, web_actor_id
from src.github_jit.team_models import PERMANENT, TEMPORARY
from src.github_jit.team_policy import TEAM_ORGANIZATION_ID
from src.handlers import github_jit as handler
from src.handlers import github_team
from src.security import github_email_submit as core
from src.security.deadline import Deadline

from tests.github_jit.test_team_catalog import FakeGitHub, run, standard_teams, team_row
from tests.github_jit.test_team_policy_evaluation import _inputs, _rule
from tests.security.test_team_boundary_wiring import TEAM, TEAM_FLAG, Boundary
from tests.security.test_team_modal_flow import CAUSES, _break_list, assert_log_holds_no_names, assert_log_says

EMAIL = "dana@corp.example"
USER_ID = "42"
LOGIN = "octo"
BLOCKED_TEXT = "This team can't be requested through the bot."
KEY = "a" * 16  # Synthetic idempotency key.


class EmailHarness(Boundary):
    """The boundary harness, plus what the web and MCP surfaces need."""

    def __init__(self, monkeypatch):
        super().__init__(monkeypatch)
        import src.app_identity_boundary as boundary

        monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")
        monkeypatch.setenv(env_var_name("github_jit.web_requests"), "true")
        self.resolved: list[tuple] = []
        self.unresolved: str | None = None
        self.invoked: list[tuple] = []
        monkeypatch.setattr(handler, "_web_identity_resolver", lambda catalog_store: self.resolve)
        monkeypatch.setattr(boundary, "_email_lookup_gateway", lambda *a, **k: None)
        monkeypatch.setattr(boundary, "_invoke_followup", lambda i, d: self.invoked.append(("followup", i)))
        monkeypatch.setattr(
            boundary, "_invoke_authority_if_budget_allows", lambda i, d: self.invoked.append(("authority", i))
        )
        self.publish()
        self._add_subject_indexes()

    def _add_subject_indexes(self):
        """The two subject indexes, as terraform declares them."""
        client = boto3.client("dynamodb", region_name="us-east-1")
        for table, index, hash_key, range_key in (
            ("authority", "github-subject-index", "identity_github_user_id", "requested_at"),
            ("team-grants", "subject-index", "github_user_id", "grant_id"),
        ):
            client.update_table(
                TableName=table,
                AttributeDefinitions=[{"AttributeName": name, "AttributeType": "S"} for name in (hash_key, range_key)],
                GlobalSecondaryIndexUpdates=[
                    {
                        "Create": {
                            "IndexName": index,
                            "KeySchema": [
                                {"AttributeName": hash_key, "KeyType": "HASH"},
                                {"AttributeName": range_key, "KeyType": "RANGE"},
                            ],
                            "Projection": {"ProjectionType": "KEYS_ONLY"},
                        }
                    }
                ],
            )

    def resolve(self, *, corporate_identity, organization_id, surface):
        self.resolved.append((corporate_identity, organization_id, surface))
        if self.unresolved:
            raise handler.IdentityUnresolved(self.unresolved)
        actor = (web_actor_id if surface == "web" else mcp_actor_id)(corporate_identity)
        return VerifiedGitHubIdentity(
            actor_id=actor, github_user_id=USER_ID, github_login=LOGIN, evidence_ref=f"saml:{corporate_identity}"
        )

    def services(self):
        deadline = Deadline.start(budget_seconds=12.0)
        deps = handler.web_boundary_deps(deadline=deadline)
        return self.boundary._email_submit_services(deps=deps, deadline=deadline)

    def send(self, *, surface="web", key=KEY, body=b"one", shown=None, enabled=True, **changes):
        fields = {
            "target_kind": "team",
            "organization_id": TEAM_ORGANIZATION_ID,
            "team_id": TEAM,
            "grant_mode": TEMPORARY,
            "requested_duration_hours": 4,
            "justification": "need it",
        }
        fields.update(changes)
        claim_key = core.web_claim_key_for_email(EMAIL, key) if surface == "web" else "GHMCPT#" + key
        request = core.EmailSubmitRequest(
            surface=surface,
            email=EMAIL,
            fields=fields,
            shown_subject=shown,
            claim_key=claim_key,
            body_sha256=hashlib.sha256(body).hexdigest(),
        )
        return core.submit_email_request(request, surface_enabled=lambda: enabled, services=self.services())

    def stored_intents(self) -> int:
        items = boto3.resource("dynamodb", region_name="us-east-1").Table("authority").scan()["Items"]
        return sum(1 for item in items if item["sk"] == "INTENT")

    def unpublish(self):
        table = boto3.resource("dynamodb", region_name="us-east-1").Table("catalog")
        for item in table.scan()["Items"]:
            table.delete_item(Key={"pk": item["pk"], "sk": item["sk"]})

    def kill(self, name):
        boto3.client("dynamodb", region_name="us-east-1").put_item(
            TableName="switches", Item={"flag_name": {"S": name}, "killed": {"BOOL": True}}
        )
        kill_switches.reset_cache()

    def turn_off(self, how):
        if how == "never_enabled":
            self.monkeypatch.delenv(TEAM_FLAG)
            kill_switches.reset_cache()
        else:
            self.kill("github_jit.team_requests")

    def hold_temporary(self):
        """An active temporary membership of TEAM, given by an earlier request."""
        intent = dataclasses.replace(self.request(TEMPORARY), intent_id="gh_held")
        store = self.world.real_store
        key = intent.entitlement_key()
        store.reserve(intent=intent, hours=4, now=self.now)
        store.record_schedule(key, "g-gh_held", schedule_name="s", now=self.now)
        store.mark_adding(key, "g-gh_held", observed_absent=True, now=self.now)
        return store.record_active(key, "g-gh_held", now=self.now)


@pytest.fixture
def web(monkeypatch):
    kill_switches.reset_cache()
    with mock_aws():
        yield EmailHarness(monkeypatch)
    kill_switches.reset_cache()


@pytest.fixture(autouse=True)
def _real_kill_switch_seam():
    yield


# -- creating ------------------------------------------------------------------


@pytest.mark.parametrize("surface", ["web", "mcp"])
def test_a_team_request_is_stored_and_committed_as_a_team(web, surface):
    outcome = web.send(surface=surface)

    assert (outcome.code, outcome.status, outcome.route) == ("created", "awaiting_approval", "approval")
    intent = outcome.record.intent
    assert (intent.team_id, intent.grant_mode, intent.requested_duration_hours) == (TEAM, TEMPORARY, 4)
    assert web.raw_row(outcome.intent_id)["target_kind"] == "team"
    assert web.raw_row(outcome.intent_id, "INTENT")["target_kind"] == "team"
    assert web.loaded[-1]["provider"] == "github-team"
    assert web.loaded[-1]["requester_email"] == EMAIL
    assert web.resolved[-1] == (EMAIL, TEAM_ORGANIZATION_ID, surface)
    assert web.invoked == [("followup", outcome.intent_id)]


def test_omitted_hours_take_the_catalog_default(web):
    outcome = web.send(requested_duration_hours=None)

    assert outcome.record.intent.requested_duration_hours == 9


def test_permanent_from_web_waits_for_a_human(web):
    web.team_inputs = _inputs(rules=[_rule(accounts=[TEAM])], auto_approve=True)

    outcome = web.send(grant_mode=PERMANENT, requested_duration_hours=None)

    assert (outcome.status, outcome.route) == ("awaiting_approval", "approval")
    assert outcome.record.intent.requested_duration_hours is None
    assert web.invoked == [("followup", outcome.intent_id)]


def test_a_temporary_request_approved_at_once_is_dispatched(web):
    web.team_inputs = _inputs(rules=[_rule(accounts=[TEAM])], auto_approve=True)

    outcome = web.send()

    assert (outcome.status, outcome.route) == ("approved_dispatching", "execute")
    assert web.raw_row(outcome.intent_id)["target_kind"] == "team"
    assert web.invoked[-1] == ("authority", outcome.intent_id)


# -- the flag ------------------------------------------------------------------


@pytest.mark.parametrize("how", ["never_enabled", "killed"])
def test_with_teams_off_nothing_is_stored(web, how):
    web.turn_off(how)

    outcome = web.send()

    assert outcome.code == "github_team_requests_disabled"
    assert web.stored_intents() == 0
    assert web.resolved == []


def test_paused_intake_answers_before_the_team_flag(web):
    web.kill("github_jit.accept_requests")

    assert web.send().code == "github_intake_paused"


def test_a_bundle_without_teams_refuses_them(web):
    services = dataclasses.replace(web.services(), teams=None)
    request = core.EmailSubmitRequest(
        surface="web",
        email=EMAIL,
        fields={"target_kind": "team", "organization_id": TEAM_ORGANIZATION_ID},
        shown_subject=None,
        claim_key="GHWEB#x",
        body_sha256="0" * 64,
    )

    outcome = core.submit_email_request(request, surface_enabled=lambda: True, services=services)

    assert outcome.code == "github_team_requests_disabled"


def test_the_confirm_in_slack_text_speaks_of_teams(web):
    outcome = web.send(enabled=False)

    assert outcome.code == "github_confirm_in_slack"
    assert "team" in outcome.message
    assert "repository" not in outcome.message


# -- refusals ------------------------------------------------------------------


def _refused(web, outcome, code, message=None):
    assert outcome.code == code, outcome
    if message is not None:
        assert outcome.message == message
    assert web.stored_intents() == 0


def test_blocked_team_by_id(web):
    others = [row for row in standard_teams() if row["id"] != int(TEAM)]
    web.publish(*others, team_row(int(TEAM), team_type="enterprise"), at=web.now + timedelta(seconds=1))

    _refused(web, web.send(), "team_blocked", BLOCKED_TEXT)


def _make_secret(web):
    others = [row for row in standard_teams() if row["id"] != int(TEAM)]
    web.publish(*others, team_row(int(TEAM), privacy="secret"), at=web.now + timedelta(seconds=1))


@pytest.mark.parametrize("surface", ["web", "mcp"])
def test_a_secret_team_answers_as_an_unknown_one(web, surface):
    _make_secret(web)

    outcome = web.send(surface=surface, key="a" * 16)

    assert outcome == web.send(surface=surface, key="b" * 16, team_id="999999")
    _refused(web, outcome, "team_unavailable")


@pytest.mark.parametrize("surface", ["web", "mcp"])
def test_a_retry_with_the_same_key_after_a_secret_refusal(web, surface):
    _make_secret(web)
    first = web.send(surface=surface)

    again = web.send(surface=surface)

    assert again == first
    _refused(web, again, "team_unavailable")


@pytest.mark.parametrize("how", ["missing", "stale", "cannot_write"])
def test_an_unusable_list_is_answered_before_the_team_lookup(web, how):
    if how == "missing":
        web.unpublish()
    elif how == "stale":
        later = dataclasses.replace(web.services(), now=lambda: web.now + timedelta(days=30))
        web.services = lambda: later
    else:
        run(web.catalog, FakeGitHub(), now=web.now + timedelta(seconds=1), members_write=False)

    # An unknown team: a usable list would answer ``team_unavailable``.
    _refused(web, web.send(team_id="999999"), "github_catalog_unavailable")
    assert web.resolved == []


def test_a_team_not_in_a_usable_list_is_unavailable(web):
    _refused(web, web.send(team_id="999999"), "team_unavailable")


def test_already_member(web):
    members = {row["id"]: [1000 + row["id"] % 1000] for row in standard_teams()}
    members[int(TEAM)] = [int(USER_ID)]
    run(web.catalog, FakeGitHub(members=members), now=web.now + timedelta(seconds=1))

    _refused(web, web.send(), "already_member", "You're already in this team.")


def test_temporary_active(web):
    web.hold_temporary()
    before = web.stored_intents()

    outcome = web.send()

    assert outcome.code == "temporary_active"
    assert outcome.message.startswith("You already have access until ")
    assert web.stored_intents() == before


def test_temporary_active_past_its_end_is_still_being_removed(web, monkeypatch):
    web.hold_temporary()
    later = web.now + timedelta(hours=5)
    services = dataclasses.replace(web.services(), now=lambda: later)
    web.publish(at=later)
    monkeypatch.setattr(web, "services", lambda: services)

    outcome = web.send()

    assert (outcome.code, outcome.message) == ("temporary_active", github_team.STILL_REMOVING_MESSAGE)


def test_a_policy_refusal_speaks_of_teams(web):
    web.team_inputs = _inputs(rules=[_rule(action="deny", accounts=[TEAM])])

    outcome = web.send()

    _refused(web, outcome, "ineligible_request")
    assert "membership of this team" in outcome.message


def test_an_unresolved_identity_speaks_of_teams(web):
    web.unresolved = "no_saml_identity"

    _refused(web, web.send(), "github_identity_unresolved", github_team.IDENTITY_UNRESOLVED_MESSAGE)


def test_another_shown_account_is_refused(web):
    outcome = web.send(shown={"github_user_id": "1", "github_login": LOGIN})

    _refused(web, outcome, "github_subject_mismatch")


def test_another_organization_is_never_a_team_request(web):
    _refused(web, web.send(organization_id="4242"), "github_organization_unknown")


def test_a_refusal_releases_the_claim(web):
    assert web.send(team_id="999999").code == "team_unavailable"

    assert web.send().code == "created"


# -- replays -------------------------------------------------------------------


def test_replay_returns_the_same_team_request(web):
    first = web.send()

    second = web.send()

    assert (second.code, second.intent_id, second.status) == ("replayed", first.intent_id, "awaiting_approval")
    assert web.stored_intents() == 1


def test_another_body_with_the_same_key_is_refused(web):
    web.send()

    assert web.send(body=b"two").code == "idempotency_key_reused"
    assert web.send(body=b"two", target_kind="repository").code == "idempotency_key_reused"


def test_replay_of_an_unreadable_kind_is_refused(web):
    web.send()

    def read(intent_id):
        raise UnsupportedTargetKind(intent_id, "team")

    services = dataclasses.replace(web.services(), read_snapshot=read)
    web.services = lambda: services

    assert web.send().code == "inconsistent_state"


def test_replay_of_another_kind_is_refused(web):
    first = web.send()
    repository = web.repository_request()
    real = web.services()

    def read(intent_id):
        intent = dataclasses.replace(
            repository,
            intent_id=intent_id,
            actor_id=web_actor_id(EMAIL),
            identity=web.resolve(corporate_identity=EMAIL, organization_id=TEAM_ORGANIZATION_ID, surface="web"),
        )
        return types.SimpleNamespace(
            intent=intent,
            submission={"body_sha256": hashlib.sha256(b"one").hexdigest()},
            evaluation={},
            status=("awaiting_approval", None),
        )

    web.services = lambda: dataclasses.replace(real, read_snapshot=read)

    outcome = web.send()

    assert first.code == "created"
    assert outcome.code == "inconsistent_state"


# -- claim keys ----------------------------------------------------------------


def test_claims_do_not_collide():
    shared = {"email": EMAIL, "organization_id": TEAM_ORGANIZATION_ID, "justification": "why", "hour": "2026-12-24T10"}
    keys = {
        core.mcp_claim_key(repository_id="7", role="member", duration_hours=4, **shared),
        core.mcp_team_claim_key(team_id="7", grant_mode=TEMPORARY, duration_hours=4, **shared),
        core.mcp_team_claim_key(team_id="7", grant_mode=PERMANENT, duration_hours=None, **shared),
    }

    assert len(keys) == 3
    assert sorted(key.split("#")[0] for key in keys) == ["GHMCP", "GHMCPT", "GHMCPT"]


def test_the_team_claim_key_is_pinned():
    import uuid

    key = core.mcp_team_claim_key(
        email="e",
        organization_id="o",
        team_id="t",
        grant_mode="permanent",
        duration_hours=None,
        justification="j",
        hour="h",
    )

    parts = "\x1f".join(["e", "o", "t", "permanent", "", "j", "h"])
    assert key == "GHMCPT#" + str(uuid.uuid5(uuid.NAMESPACE_URL, "github-mcp-team-submit:" + parts))


# -- the clients ---------------------------------------------------------------


def assert_no_ordinary_team_clients():
    """Neither the ordinary nor the Slack ack-path builders were used."""
    assert handler._team_entitlement_store.cache_info().currsize == 0
    assert handler._bounded_team_entitlement_store.cache_info().currsize == 0
    assert handler._boundary_stores.cache_info().currsize == 0


def test_the_team_reads_use_the_email_surface_clients(web):
    import src.app_identity_boundary as boundary

    web.send()
    assert web.send().code == "replayed"
    followup = boundary._followup_deps(email_surface_deps=web.services().deps)
    assert followup.team_name(TEAM) == f"team{TEAM}"

    assert handler._email_surface_team_entitlement_store.cache_info().currsize == 1
    assert_no_ordinary_team_clients()
    boundary._reset_warm_state()
    assert handler._email_surface_team_entitlement_store.cache_info().currsize == 0


@pytest.mark.parametrize("cause", CAUSES)
def test_a_web_submit_logs_why_the_list_is_unavailable(web, monkeypatch, caplog, cause):
    with monkeypatch.context() as broken:
        _break_list(web, broken, CAUSES[cause])
        caplog.clear()

        _refused(web, web.send(), "github_catalog_unavailable")

    assert_log_says(caplog, f"github_jit.email_submission.team_list_unavailable surface=web cause={cause}")
    assert_log_holds_no_names(caplog)
