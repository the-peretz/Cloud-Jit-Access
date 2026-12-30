"""The Slack team form, driven through the boundary with signed Slack events.

The stores, team list, rules engine, claim, commit and receipt renderer are the
real ones, on moto. Slack, the identity lookup, the policy documents and the
Lambda invokes are stood in for. Flag states come from the ``FLAG_*`` variables
and a real kill row.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import json
import os
import time
from datetime import datetime, timedelta
from urllib.parse import urlencode

import boto3
import pytest
import slack_sdk
from botocore.exceptions import ClientError
from moto import mock_aws
from slack_sdk.errors import SlackApiError
from src.core import kill_switches
from src.github_jit.authority_store import AuthorityStore
from src.github_jit.catalog import CatalogStore
from src.github_jit.team_entitlement_store import TeamEntitlementStore
from src.github_jit.team_models import PERMANENT, TEMPORARY, TeamIntent, format_access_end
from src.handlers import github_jit
from src.security.deadline import Deadline
from src.security.decision_dispatch import DecisionRefused
from src.security.evidence import Action
from src.security.modal_metadata import derive_metadata_key, mint_metadata
from src.security.slack_gateway import SlackGateway
from src.services.slack_client import get_slack_client  # noqa: F401 -- loaded before patching

from tests.github_jit.test_app_authority_teams import EMAIL, IDENTITY, TEAM
from tests.github_jit.test_team_catalog import FakeGitHub, run, standard_members, standard_teams, team_row
from tests.github_jit.test_team_grant import GRANTS, ORG, make_intent
from tests.github_jit.test_team_policy_evaluation import _inputs, _rule
from tests.security.test_github_followup_teams import CHANNEL, Slack
from tests.security.test_team_boundary_wiring import Boundary, _count_list_reads

USER = "U1"
VIEW = "V1"
OTHER_ORG = "100000002"
TEAM_FLAG = "FLAG_GITHUB_JIT_TEAM_REQUESTS"
EMPTY_200 = {"statusCode": 200, "body": "", "headers": {}}
PAUSED = (
    "GitHub access requests are paused right now. Existing grants are unaffected "
    "and will still expire and be revoked on schedule."
)
LIST_UNAVAILABLE = "The team list can't be checked right now. Please try again in a few minutes."
NOT_AVAILABLE = "That team isn't available. Pick one from the list."
TEAM_PAUSED = (
    "GitHub team requests are paused right now. Existing memberships are unaffected, "
    "and temporary ones will still end on schedule."
)
TEAM_GONE = "This team is no longer available, so the request can't be approved."
CANNOT_CHECK_IDENTITY = "Your GitHub account can't be checked right now. Please try again in a few minutes."
BLOCKED = "This team can't be requested through the bot."
STILL_REMOVING = "Your earlier access to this team is still being removed. Please try again in a few minutes."
INELIGIBLE = "not eligible for membership of this team"

#: One team opened outright, one that needs approval, one denied; "902" has no rule.
RULED = [
    _rule(accounts=[TEAM]),
    _rule(action="require_approval", accounts=["8"]),
    _rule(action="deny", accounts=["901"]),
]
RULED_TEAMS = (TEAM, "8", "901", "902")
EVERY_TEAM = [_rule(accounts=["*"])]


def ruled_teams():
    return standard_teams(team_row(901), team_row(902))


def _sign(body: bytes) -> dict:
    stamp = str(int(time.time()))
    digest = hmac.new(os.environ["SLACK_SIGNING_SECRET"].encode(), f"v0:{stamp}:".encode() + body, hashlib.sha256)
    return {
        "requestContext": {"http": {"method": "POST"}},
        "headers": {
            "x-slack-signature": f"v0={digest.hexdigest()}",
            "x-slack-request-timestamp": stamp,
            "content-type": "application/x-www-form-urlencoded",
        },
        "body": base64.b64encode(body).decode(),
        "isBase64Encoded": True,
    }


def _subject_index():
    """``subject-index`` of the team table, as terraform declares it."""
    boto3.client("dynamodb", region_name="us-east-1").update_table(
        TableName=GRANTS,
        AttributeDefinitions=[
            {"AttributeName": "github_user_id", "AttributeType": "S"},
            {"AttributeName": "grant_id", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexUpdates=[
            {
                "Create": {
                    "IndexName": "subject-index",
                    "KeySchema": [
                        {"AttributeName": "github_user_id", "KeyType": "HASH"},
                        {"AttributeName": "grant_id", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "KEYS_ONLY"},
                }
            }
        ],
    )


class Flow(Boundary):
    def __init__(self, monkeypatch):
        super().__init__(monkeypatch)
        _subject_index()
        self.slack = Slack()
        self.followups: list[str] = []
        self.invoked: list[str] = []
        self.forwarded: list = []
        monkeypatch.setenv("FLAG_GITHUB_JIT_ACCEPT_REQUESTS", "true")
        boundary = self.boundary
        monkeypatch.setattr(boundary, "_invoke_followup", lambda intent_id, deadline: self.followups.append(intent_id))
        monkeypatch.setattr(
            boundary, "_invoke_authority_if_budget_allows", lambda intent_id, deadline: self.invoked.append(intent_id)
        )
        monkeypatch.setattr(boundary, "_forward", lambda event, envelope: self.forwarded.append(event) or EMPTY_200)
        monkeypatch.setattr(boundary, "_get_signer", lambda: type("S", (), {"sign": lambda self, a: "signed"})())
        monkeypatch.setattr(boundary, "_ack_gateway", lambda deadline: self.gateway())
        monkeypatch.setattr(
            "src.services.dynamo.get_config_value", lambda key, *a, **k: {"approval_channel": CHANNEL}.get(key)
        )

        real = github_jit.boundary_deps

        def resolve(*, slack_user_id, organization_id):
            identity = dataclasses.replace(IDENTITY, actor_id=slack_user_id)
            return github_jit.SlackRequesterResolution(identity, EMAIL)

        monkeypatch.setattr(
            github_jit, "boundary_deps", lambda **kw: dataclasses.replace(real(**kw), resolve_identity=resolve)
        )
        #: ``users.info`` calls: who was asked about, and on what client.
        self.lookups: list[tuple] = []

        def users_info(client, *, user, **kwargs):
            self.lookups.append((user, client.timeout, client.retry_handlers))
            return {"ok": True, "user": {"profile": {"email": EMAIL}}}

        monkeypatch.setattr(slack_sdk.WebClient, "users_info", users_info)

    def gateway(self):
        return SlackGateway(slack_client=self.slack, protected_store=self.stores()["protected_store"])

    def publish_members(self, members_of=(), *, teams=None, at=None):
        """The standard list, with the requester a direct member of ``members_of``."""
        teams = teams or standard_teams()
        members = standard_members(teams)
        for team_id in members_of:
            members[int(team_id)] = [int(IDENTITY.github_user_id)]
        outcome = run(self.catalog, FakeGitHub(teams, members), now=at or self.now).outcome
        assert outcome.value == "published"

    def send(self, document, *, deadline=None) -> dict:
        body = urlencode({"payload": json.dumps(document)}).encode()
        deadline = deadline or Deadline.start(0.0, clock=lambda: 0.0)
        return self.boundary.handle_slack_request(_sign(body), deadline=deadline)

    def metadata(self, *, organization_id=ORG, actor=USER, view_id=VIEW, target_kind=None, email=EMAIL) -> dict:
        subject = {"github_user_id": IDENTITY.github_user_id, "github_login": IDENTITY.github_login}
        # As the real team form carries it, for the picker.
        if target_kind == "team" and email is not None:
            subject["email"] = email
        return mint_metadata(
            key=derive_metadata_key(os.environ["SLACK_SIGNING_SECRET"]),
            organization_id=organization_id,
            shown_subject=subject,
            actor_id=actor,
            view_id=view_id,
            issued_at=int(self.boundary._now().timestamp()),
            target_kind=target_kind,
        )

    def submission(self, callback_id, values, *, metadata=None, actor=USER, view_id=VIEW) -> dict:
        view = {"id": view_id, "callback_id": callback_id, "state": {"values": values}}
        if metadata is not None:
            view["private_metadata"] = json.dumps(metadata)
        return {
            "type": "view_submission",
            "team": {"id": "T1"},
            "api_app_id": "A1",
            "user": {"id": actor, "team_id": "T1"},
            "view": view,
        }

    def pick_provider(self) -> dict:
        values = {"system_block": {"system_select": {"selected_option": {"value": "github"}}}}
        return self.send(self.submission("system_select_modal", values))

    def pick_organization(self, organization_id=ORG) -> dict:
        values = {"github_org_block": {"github_org_select": {"selected_option": {"value": organization_id}}}}
        return self.send(self.submission("github_org_select_modal", values))

    def pick_kind(self, kind, *, metadata=None, **changes) -> dict:
        values = {"github_kind_block": {"github_kind_select": {"selected_option": {"value": kind}}}}
        metadata = self.metadata() if metadata is None else metadata
        return self.send(self.submission("github_kind_select_modal", values, metadata=metadata, **changes))

    def submit_team(self, team_id=TEAM, duration="4", *, metadata=None, **changes) -> dict:
        values = {
            "team_block": {"github_team_select": {"selected_option": {"value": team_id}}},
            "team_duration_block": {"team_duration_select": {"selected_option": {"value": duration}}},
            "justification_block": {"justification_input": {"value": "on call"}},
        }
        if metadata is None:
            metadata = self.metadata(target_kind="team", view_id=changes.get("view_id", VIEW))
        return self.send(self.submission("github_team_details_modal", values, metadata=metadata, **changes))

    def options(self, *, query="", metadata=None, actor=USER, deadline=None) -> list[str]:
        metadata = self.metadata(target_kind="team") if metadata is None else metadata
        response = self.send(
            {
                "type": "block_suggestion",
                "action_id": "github_team_select",
                "value": query,
                "team": {"id": "T1"},
                "api_app_id": "A1",
                "user": {"id": actor, "team_id": "T1"},
                "view": {
                    "id": VIEW,
                    "callback_id": "github_team_details_modal",
                    "private_metadata": json.dumps(metadata),
                },
            },
            deadline=deadline,
        )
        return [option["value"] for option in json.loads(response["body"])["options"]]

    # -- what was stored and said -------------------------------------------

    def stored_intents(self) -> list[str]:
        table = boto3.resource("dynamodb", region_name="us-east-1").Table("authority")
        return sorted(item["intent_id"] for item in table.scan()["Items"] if item["sk"] == "INTENT")

    def only_intent(self) -> str:
        (intent_id,) = self.stored_intents()
        return intent_id

    def intent(self) -> TeamIntent:
        return self.stores()["authority_store"].read_intent_for_action(self.only_intent()).intent

    def receipt(self) -> str:
        (post,) = self.slack.posts(USER)
        return json.dumps(post, ensure_ascii=False)

    def held_temporary(self, *, expires_in: timedelta):
        """The bot's temporary membership of TEAM, as the grant worker records it."""
        intent = dataclasses.replace(make_intent("gh_earlier", team_id=TEAM), identity=IDENTITY)
        store = self.world.real_store
        key = intent.entitlement_key()
        # The end is counted from the reservation.
        granted = self.now + expires_in - timedelta(hours=4)
        grant, _ = store.reserve(intent=intent, hours=4, now=granted)
        store.record_schedule(key, grant.grant_id, schedule_name="s", now=granted)
        store.mark_adding(key, grant.grant_id, observed_absent=True, now=granted)
        return store.record_active(key, grant.grant_id, now=granted)


@pytest.fixture
def flow(monkeypatch):
    kill_switches.reset_cache()
    with mock_aws():
        made = Flow(monkeypatch)
        made.publish_members()
        yield made
    kill_switches.reset_cache()


@pytest.fixture(autouse=True)
def _real_kill_switch_seam():
    yield


def _view(response) -> dict:
    document = json.loads(response["body"])
    assert document["response_action"] == "update", document
    return document["view"]


def _text(response) -> str:
    return _view(response)["blocks"][0]["text"]["text"]


def _error(response, block="team_block") -> str:
    document = json.loads(response["body"])
    assert document["response_action"] == "errors", document
    assert list(document["errors"]) == [block]
    return document["errors"][block]


def _turn_off(flow, monkeypatch, how):
    if how == "never_enabled":
        monkeypatch.setenv(TEAM_FLAG, "false")
    else:
        boto3.client("dynamodb", region_name="us-east-1").put_item(
            TableName="switches", Item={"flag_name": {"S": "github_jit.team_requests"}, "killed": {"BOOL": True}}
        )
    kill_switches.reset_cache()


def _two_organizations(monkeypatch):
    monkeypatch.setenv("GITHUB_ORGANIZATIONS", f"{ORG}:acmesecurity,{OTHER_ORG}:acme-playground")
    monkeypatch.setenv("FLAG_GITHUB_JIT_MULTI_ORG_PICKER", "true")


def _todays_form(view, organization_id=ORG):
    from src.handlers.modals import _DURATION_OPTIONS

    metadata = json.loads(view["private_metadata"])
    assert "target_kind" not in metadata
    assert metadata["organization_id"] == organization_id
    assert view == {
        "type": "modal",
        "callback_id": "details_submit_modal",
        "title": {"type": "plain_text", "text": "GitHub Access Request"},
        "submit": {"type": "plain_text", "text": "Submit"},
        "close": {"type": "plain_text", "text": "Cancel"},
        "private_metadata": view["private_metadata"],
        "blocks": github_jit.build_details_blocks(identity=IDENTITY, duration_options=_DURATION_OPTIONS),
    }


# -- which screen is shown -----------------------------------------------------


@pytest.mark.parametrize("state", ["on", "never_enabled", "killed"])
@pytest.mark.parametrize("step", ["provider", "organization"])
def test_flag_states(flow, monkeypatch, state, step):
    if step == "organization":
        _two_organizations(monkeypatch)
    if state != "on":
        _turn_off(flow, monkeypatch, state)

    view = _view(flow.pick_provider() if step == "provider" else flow.pick_organization())

    if state != "on":
        _todays_form(view)
        return
    assert view["callback_id"] == "github_kind_select_modal"
    metadata = json.loads(view["private_metadata"])
    assert metadata["organization_id"] == ORG
    assert "target_kind" not in metadata


def test_two_organizations_ask_which_one_first(flow, monkeypatch):
    _two_organizations(monkeypatch)

    assert _view(flow.pick_provider())["callback_id"] == "github_org_select_modal"


def test_another_organization_never_shows_the_kind_step(flow, monkeypatch):
    _two_organizations(monkeypatch)
    real = github_jit.boundary_deps
    identity = IDENTITY
    monkeypatch.setattr(
        github_jit,
        "boundary_deps",
        lambda **kw: dataclasses.replace(
            real(**kw),
            resolve_identity=lambda *, slack_user_id, organization_id: github_jit.SlackRequesterResolution(
                identity, EMAIL
            ),
        ),
    )

    _todays_form(_view(flow.pick_organization(OTHER_ORG)), OTHER_ORG)


@pytest.mark.parametrize("state", ["on", "killed"])
def test_repository_choice_opens_todays_form(flow, monkeypatch, state):
    if state == "killed":
        _turn_off(flow, monkeypatch, state)

    _todays_form(_view(flow.pick_kind("repository")))


def test_team_choice_opens_the_team_form(flow):
    view = _view(flow.pick_kind("team"))

    assert view["callback_id"] == "github_team_details_modal"
    metadata = json.loads(view["private_metadata"])
    assert (metadata["organization_id"], metadata["target_kind"]) == (ORG, "team")
    assert "`octo` (GitHub id `42`)" in json.dumps(view)


def test_the_team_form_offers_what_the_stored_policy_allows(flow):
    flow.policy.put(
        "duration_catalog#github-team",
        {"member": {"maximum_hours": 4, "default_hours": 2}},
        expected_version=None,
        updated_by="admin",
        now=flow.now,
    )

    view = _view(flow.pick_kind("team"))

    element = next(b for b in view["blocks"] if b.get("block_id") == "team_duration_block")["element"]
    assert [option["value"] for option in element["options"]] == ["1", "2", "4", "permanent"]
    assert element["initial_option"]["value"] == "2"


@pytest.mark.parametrize("state", ["never_enabled", "killed"])
@pytest.mark.parametrize("step", ["kind", "options", "submit"])
def test_a_form_opened_before_the_kill_is_refused(flow, monkeypatch, state, step):
    _turn_off(flow, monkeypatch, state)

    if step == "options":
        assert flow.options() == []
        return
    response = flow.pick_kind("team") if step == "kind" else flow.submit_team()

    assert _text(response) == TEAM_PAUSED
    assert flow.stored_intents() == []


@pytest.mark.parametrize("step", ["kind", "submit"])
def test_with_all_requests_paused_the_general_text_stays(flow, monkeypatch, step):
    monkeypatch.setenv("FLAG_GITHUB_JIT_ACCEPT_REQUESTS", "false")

    response = flow.pick_kind("team") if step == "kind" else flow.submit_team()

    assert _text(response) == PAUSED
    assert flow.stored_intents() == []


@pytest.mark.parametrize("step", ["kind", "options", "submit"])
def test_every_step_checks_the_organization(flow, monkeypatch, step):
    _two_organizations(monkeypatch)
    metadata = flow.metadata(organization_id=OTHER_ORG, target_kind=None if step == "kind" else "team")

    if step == "options":
        assert flow.options(metadata=metadata) == []
        return
    response = flow.pick_kind("team", metadata=metadata) if step == "kind" else flow.submit_team(metadata=metadata)

    assert "out of date" in _text(response)
    assert flow.stored_intents() == []


@pytest.mark.parametrize("forgery", ["kind_added", "kind_removed", "other_person", "other_view", "repository_blob"])
def test_forged_metadata_is_refused(flow, forgery):
    metadata = flow.metadata(target_kind="team")
    if forgery == "kind_added":
        metadata = {**flow.metadata(), "target_kind": "team"}
    elif forgery == "kind_removed":
        del metadata["target_kind"]
    elif forgery == "other_person":
        metadata = flow.metadata(target_kind="team", actor="U2")
    elif forgery == "other_view":
        metadata = flow.metadata(target_kind="team", view_id="V2")
    else:
        metadata = flow.metadata()

    assert "out of date" in _text(flow.submit_team(metadata=metadata))
    assert flow.options(metadata=metadata) == []
    assert flow.stored_intents() == []


@pytest.mark.parametrize("metadata", ["team_blob", "other_person"])
def test_the_kind_step_refuses_metadata_it_did_not_mint(flow, metadata):
    blob = flow.metadata(target_kind="team") if metadata == "team_blob" else flow.metadata(actor="U2")

    assert "out of date" in _text(flow.pick_kind("team", metadata=blob))


def test_an_unknown_kind_is_refused(flow):
    assert "out of date" in _text(flow.pick_kind("organization"))


# -- the picker ------------------------------------------------------------------


def test_blocked_teams_are_not_listed(flow):
    teams = standard_teams(
        team_row(9, privacy="secret"), team_row(10, "team-x"), team_row(11), team_row(12), team_row(13)
    )
    members = standard_members(teams)
    members[11] = [int(IDENTITY.github_user_id)]
    del members[12]
    assert run(flow.catalog, FakeGitHub(teams, members), now=flow.now + timedelta(seconds=1)).outcome.value == (
        "published"
    )

    flow.team_inputs = _inputs(rules=EVERY_TEAM)

    # Team 12 has unknown members, so it stays listed.
    assert flow.options() == ["12", "13", "7", "8"]
    assert flow.options(query="team8") == ["8"]


def test_a_team_held_temporarily_stays_listed(flow):
    flow.publish_members([TEAM, "8"], at=flow.now + timedelta(seconds=1))
    flow.held_temporary(expires_in=timedelta(hours=1))

    assert flow.options() == [TEAM]


def test_the_picker_reads_the_list_once(flow, monkeypatch):
    flow.team_inputs = _inputs(rules=EVERY_TEAM)
    reads = _count_list_reads(monkeypatch)

    assert flow.options() == ["7", "8"]
    assert len(reads) == 1


def test_an_unreadable_list_offers_nothing(flow, monkeypatch):
    def broken(self, **kwargs):
        raise RuntimeError("table gone")

    monkeypatch.setattr(CatalogStore, "read_pointer", broken)

    assert flow.options() == []


# -- submitting ------------------------------------------------------------------


@pytest.mark.parametrize(("auto", "route", "phase"), [(False, "approval", "approval"), (True, "execute", "dispatch")])
def test_the_pending_row_is_a_team_row(flow, monkeypatch, auto, route, phase):
    flow.team_inputs = _inputs(rules=[_rule(accounts=[TEAM])], auto_approve=auto)
    reads = _count_list_reads(monkeypatch)

    assert flow.submit_team() == EMPTY_200

    intent_id = flow.only_intent()
    row = flow.raw_row(intent_id)
    assert (row["phase"], row["target_kind"]) == (phase, "team")
    submission = flow.store.read_evidence(intent_id, "submission")
    assert (submission["route"], submission["source"]) == (route, "modal")
    intent = flow.intent()
    assert (intent.team_id, intent.grant_mode, intent.requested_duration_hours) == (TEAM, TEMPORARY, 4)
    assert flow.followups == [intent_id]
    assert flow.invoked == ([intent_id] if auto else [])
    assert len(reads) == 1
    words = "approved automatically" if auto else "notifying reviewers"
    assert words in flow.receipt()


def test_double_submit_creates_one_request(flow):
    assert flow.submit_team() == EMPTY_200
    intent_id = flow.only_intent()

    assert flow.submit_team() == EMPTY_200

    assert flow.stored_intents() == [intent_id]
    assert flow.followups == [intent_id, intent_id]
    assert len(flow.slack.posts(USER)) == 1


def test_the_receipt_names_the_team_and_permanent(flow):
    flow.submit_team(duration="permanent")

    assert flow.intent().grant_mode == PERMANENT
    receipt = flow.receipt()
    assert f"`team{TEAM}` (id `{TEAM}`)" in receipt
    assert "*Membership: Permanent*" in receipt
    assert "up to" not in receipt
    assert "repositor" not in receipt.lower()


def test_the_receipt_and_the_approval_card_give_the_same_maximum(flow, monkeypatch):
    flow.submit_team(duration="4")
    monkeypatch.setattr(flow.boundary, "_get_gateway", flow.gateway)

    flow.boundary.handle_github_jit_followup({"intent_id": flow.only_intent()})

    (card,) = flow.slack.posts(CHANNEL)
    line = "*Duration:* 4 h requested · up to 168 h by policy"
    assert line in card["blocks"][1]["text"]["text"]
    assert line in flow.receipt()


@pytest.mark.parametrize("team_id", ["9", "999999", "07", "team7"])
def test_a_forged_team_id_is_refused(flow, team_id):
    flow.publish_members(teams=standard_teams(team_row(9, privacy="secret")), at=flow.now + timedelta(seconds=1))

    text = _error(flow.submit_team(team_id))

    assert text == (BLOCKED if team_id == "9" else NOT_AVAILABLE)
    assert flow.stored_intents() == []
    # The claim was given back: the same form works with another team.
    assert flow.submit_team() == EMPTY_200


def _refusal(flow, monkeypatch, case):
    """Set up one refusal; return the expected text."""
    later = flow.now + timedelta(seconds=1)
    if case == "already_member":
        flow.publish_members([TEAM], at=later)
        return "You're already in this team."
    if case == "temporary_active":
        grant = flow.held_temporary(expires_in=timedelta(hours=1))
        return f"You already have access until {format_access_end(grant.expires_at)}."
    if case == "still_removing":
        flow.held_temporary(expires_in=timedelta(minutes=-1))
        return STILL_REMOVING
    if case == "add_running":
        intent = dataclasses.replace(make_intent("gh_earlier", team_id=TEAM), identity=IDENTITY)
        flow.world.real_store.reserve(intent=intent, hours=4, now=flow.now)
        return "A request for this team is already being applied. Please wait a moment."
    if case == "list_missing":
        monkeypatch.setattr(CatalogStore, "read_pointer", lambda self, *a, **k: None)
        return LIST_UNAVAILABLE
    if case == "ineligible":
        flow.team_inputs = _inputs(rules=[_rule(accounts=["999"])])
    elif case == "inactive":
        flow.team_inputs = _inputs(group_ids=None)
    elif case == "no_catalog":
        flow.team_inputs = _inputs(catalog=None)
    elif case == "bad_catalog":
        flow.team_inputs = _inputs(catalog={"member": {"maximum_hours": "x"}})
    else:
        flow.team_inputs = _inputs(
            rules=[_rule(accounts=[TEAM])], catalog={"member": {"maximum_hours": 2, "default_hours": 1}}
        )
    from src.handlers.github_team import policy_message

    reason = {
        "ineligible": "ineligible_request",
        "inactive": "requester_inactive",
        "no_catalog": "duration_catalog_unconfigured",
        "bad_catalog": "duration_catalog_invalid",
        "above_maximum": "duration_above_maximum",
    }[case]
    return policy_message(reason, maximum_hours=2 if case == "above_maximum" else None)


@pytest.mark.parametrize(
    "case",
    [
        "already_member",
        "temporary_active",
        "still_removing",
        "add_running",
        "list_missing",
        "ineligible",
        "inactive",
        "no_catalog",
        "bad_catalog",
        "above_maximum",
    ],
)
def test_refusal_texts_fit_a_team(flow, monkeypatch, case):
    expected = _refusal(flow, monkeypatch, case)

    field = "team_duration_block" if case == "above_maximum" else "team_block"
    text = _error(flow.submit_team(), field)

    assert text == expected
    assert "repositor" not in text.lower()
    assert "_" not in text
    assert flow.stored_intents() == []
    assert flow.slack.posts(USER) == []


def test_an_unresolved_identity_speaks_of_no_repository(flow, monkeypatch):
    real = github_jit.boundary_deps

    def refuse(**kwargs):
        raise github_jit.IdentityUnresolved("identity_not_linked")

    monkeypatch.setattr(
        github_jit, "boundary_deps", lambda **kw: dataclasses.replace(real(**kw), resolve_identity=refuse)
    )

    for response in (flow.pick_provider(), flow.pick_kind("team"), flow.submit_team()):
        text = _text(response)
        assert "company single sign-on" in text
        assert "repositor" not in text.lower()
        assert "identity_not_linked" not in text
    assert flow.stored_intents() == []


def test_a_changed_identity_is_refused(flow, monkeypatch):
    real = github_jit.boundary_deps
    other = dataclasses.replace(IDENTITY, github_user_id="43", github_login="other")
    monkeypatch.setattr(
        github_jit,
        "boundary_deps",
        lambda **kw: dataclasses.replace(
            real(**kw),
            resolve_identity=lambda **_: github_jit.SlackRequesterResolution(other, EMAIL),
        ),
    )

    assert "identity changed" in _text(flow.submit_team())
    assert flow.stored_intents() == []


@pytest.mark.parametrize("duration", ["default", "169", "Permanent", None])
def test_an_unknown_duration_is_refused(flow, duration):
    assert "could not be read" in _text(flow.submit_team(duration=duration))
    assert flow.stored_intents() == []


def test_a_failed_write_answers_busy_on_the_team_field(flow, monkeypatch):
    from botocore.exceptions import ClientError

    def throttled(self, *args, **kwargs):
        raise ClientError({"Error": {"Code": "ThrottlingException"}}, "PutItem")

    with monkeypatch.context() as broken:
        broken.setattr(AuthorityStore, "save_intent", throttled)
        assert _error(flow.submit_team()) == "Busy, please submit again"

    assert flow.submit_team() == EMPTY_200


def test_a_short_deadline_answers_busy_on_the_team_field(flow, monkeypatch):
    monkeypatch.setattr(Deadline, "allows", lambda self, seconds: False)

    assert _error(flow.submit_team()) == "Busy, please submit again"
    assert flow.stored_intents() == []


# -- routing -----------------------------------------------------------------


@pytest.mark.parametrize("action_id", ["github_kind_select", "github_team_select", "team_duration_select"])
def test_no_view_goes_to_the_general_lambda(flow, action_id):
    click = {
        "type": "block_actions",
        "team": {"id": "T1"},
        "user": {"id": USER, "team_id": "T1"},
        "actions": [{"action_id": action_id}],
    }
    assert flow.send(click) == EMPTY_200
    # Callback ids are answered here with or without metadata the labeller knows.
    values = {}
    for callback in ("github_kind_select_modal", "github_team_details_modal"):
        flow.send(flow.submission(callback, values))
    flow.pick_kind("team")
    flow.options()
    flow.submit_team()

    assert flow.forwarded == []


# -- a list that cannot be used, and a team that is gone -----------------------

UNUSABLE = ["missing", "damaged", "stale", "no_members_write"]


def _break_list(flow, broken, cause):
    """Make the published team list be ``cause``, until ``broken`` is left."""
    if cause in ("no_members_write", "gone"):
        teams = [row for row in standard_teams() if cause != "gone" or row["id"] != int(TEAM)]
        outcome = run(
            flow.catalog,
            FakeGitHub(teams),
            now=flow.now + timedelta(seconds=1),
            members_write=cause == "gone",
        ).outcome
        assert outcome.value == "published"
        return
    if cause == "damaged":
        # One row short of what the pointer counted.
        real = CatalogStore.query_generation
        broken.setattr(CatalogStore, "query_generation", lambda self, **kw: real(self, **kw)[1:])
        return
    real = CatalogStore.read_pointer

    def read(self, kind, **kwargs):
        pointer = real(self, kind, **kwargs)
        if kind != "TEAMS":
            return pointer
        if cause == "missing":
            return None
        published = datetime.fromisoformat(pointer["published_at"]) - timedelta(days=2)
        return {**pointer, "published_at": published.isoformat()}

    broken.setattr(CatalogStore, "read_pointer", read)


@pytest.mark.parametrize(
    ("cause", "expected"), [*[(cause, LIST_UNAVAILABLE) for cause in UNUSABLE], ("gone", NOT_AVAILABLE)]
)
def test_an_unusable_list_and_a_missing_team_differ_on_submit(flow, monkeypatch, cause, expected):
    with monkeypatch.context() as broken:
        _break_list(flow, broken, cause)

        assert _error(flow.submit_team()) == expected
        if cause != "gone":
            assert flow.options(metadata=flow.metadata(target_kind="team")) == []

    assert flow.stored_intents() == []
    if cause in ("missing", "damaged", "stale"):
        # The claim was given back: the same submit works once the list is.
        assert flow.submit_team() == EMPTY_200


@pytest.mark.parametrize(
    ("cause", "expected"), [*[(cause, LIST_UNAVAILABLE) for cause in UNUSABLE], ("gone", TEAM_GONE)]
)
def test_an_unusable_list_and_a_missing_team_differ_on_approve(flow, monkeypatch, cause, expected):
    flow.submit_team()
    intent = flow.intent()
    with monkeypatch.context() as broken:
        _break_list(flow, broken, cause)

        with pytest.raises(DecisionRefused) as refused:
            flow.decide(intent, Action.APPROVE)

        assert (refused.value.reason, refused.value.message) == ("team_unavailable", expected)
        assert flow.decision(intent.intent_id) is None
        assert flow.raw_row(intent.intent_id)["phase"] == "approval"

    if cause in ("missing", "damaged", "stale"):
        # The same click works once the list is back.
        flow.decide(intent, Action.APPROVE)
        assert flow.decision(intent.intent_id)["decision"] == "approve"


@pytest.mark.parametrize("cause", UNUSABLE)
def test_choosing_team_with_an_unusable_list_says_so_at_once(flow, monkeypatch, cause):
    with monkeypatch.context() as broken:
        _break_list(flow, broken, cause)

        document = json.loads(flow.pick_kind("team")["body"])

        assert document == {"response_action": "errors", "errors": {"github_kind_block": LIST_UNAVAILABLE}}
        assert _view(flow.pick_kind("repository"))["callback_id"] == "details_submit_modal"


@pytest.mark.parametrize(
    ("reason", "expected"),
    [
        ("identity_snapshot_stale", CANNOT_CHECK_IDENTITY),
        ("identity_snapshot_unavailable", CANNOT_CHECK_IDENTITY),
        ("corporate_identity_unavailable", CANNOT_CHECK_IDENTITY),
        ("identity_not_linked", None),
    ],
)
def test_an_identity_that_cannot_be_checked_says_so(flow, monkeypatch, reason, expected):
    real = github_jit.boundary_deps

    def refuse(**kwargs):
        raise github_jit.IdentityUnresolved(reason)

    monkeypatch.setattr(
        github_jit, "boundary_deps", lambda **kw: dataclasses.replace(real(**kw), resolve_identity=refuse)
    )

    for response in (flow.pick_provider(), flow.pick_kind("team"), flow.submit_team()):
        text = _text(response)
        if expected is None:
            assert "could not be matched" in text
        else:
            assert text == expected
    assert flow.stored_intents() == []


# -- the minor findings -------------------------------------------------------


def test_the_repository_form_refuses_metadata_signed_for_a_team(flow):
    values = {
        "repository_block": {"repository_select": {"selected_option": {"value": "R_1"}}},
        "role_block": {"role_select": {"selected_option": {"value": "write"}}},
        "justification_block": {"justification_input": {"value": "on call"}},
    }

    response = flow.send(flow.submission("details_submit_modal", values, metadata=flow.metadata(target_kind="team")))

    assert "out of date or was not issued" in _text(response)
    assert flow.stored_intents() == []


def test_a_failed_membership_lookup_leaves_out_only_held_teams(flow, monkeypatch):
    flow.publish_members([TEAM], at=flow.now + timedelta(seconds=1))
    flow.held_temporary(expires_in=timedelta(hours=1))
    flow.team_inputs = _inputs(rules=EVERY_TEAM)
    assert flow.options() == [TEAM, "8"]

    def broken(self, github_user_id):
        raise RuntimeError("index gone")

    monkeypatch.setattr(TeamEntitlementStore, "held_temporary_for_user", broken)

    assert flow.options() == ["8"]


def test_the_team_busy_line_names_the_cause(flow, monkeypatch, caplog):
    real = github_jit.boundary_deps
    reported = []
    monkeypatch.setattr(flow.boundary, "_on_slack_token_error", reported.append)

    def refuse(**kwargs):
        try:
            raise SlackApiError(message="no", response={"error": "invalid_auth"})
        except SlackApiError as error:
            raise github_jit.SubmitBusy("users_info_failed") from error

    monkeypatch.setattr(
        github_jit, "boundary_deps", lambda **kw: dataclasses.replace(real(**kw), resolve_identity=refuse)
    )

    assert _error(flow.submit_team()) == "Busy, please submit again"

    (line,) = [r.getMessage() for r in caplog.records if "github_jit.submission.busy " in r.getMessage()]
    assert line == (
        "github_jit.submission.busy reason=users_info_failed cause_class=SlackApiError slack_error=invalid_auth"
    )
    assert [type(cause) for cause in reported] == [SlackApiError]


def test_a_repository_approval_keeps_its_refusal_text(flow):
    intent = flow.repository_request()
    flow.submit(intent)
    stores = flow.stores()
    stores["request_policy"].authorize_request = lambda intent: (False, {"reason": "team_unavailable"})

    with pytest.raises(DecisionRefused) as refused:
        flow.decide(intent, Action.APPROVE)

    assert refused.value.message == "this request is no longer authorized"


# -- the log says why ----------------------------------------------------------

#: Each logged cause, and the way ``_break_list`` makes the list be it.
CAUSES = {
    "not_published": "missing",
    "damaged": "damaged",
    "stale": "stale",
    "members_write_missing": "no_members_write",
}


def assert_log_says(caplog, line: str) -> None:
    """Exactly this line about the team list, at WARNING."""
    found = [r for r in caplog.records if ".team_list_unavailable" in r.getMessage()]
    assert [(r.levelname, r.getMessage()) for r in found] == [("WARNING", line)]


def assert_log_holds_no_names(caplog) -> None:
    """No team name, variable name, exception text or traceback."""
    ours = [r for r in caplog.records if not r.name.startswith(("botocore", "boto3", "urllib3", "moto"))]
    text = "\n".join(r.getMessage() for r in ours)
    for name in (*(row["name"] for row in standard_teams()), "GITHUB_CATALOG_TABLE", "the team list is damaged"):
        assert name not in text
    assert "snapshot has been published" not in text
    assert [r.getMessage() for r in ours if r.exc_info] == []


@pytest.mark.parametrize("cause", CAUSES)
def test_the_kind_choice_logs_the_cause(flow, monkeypatch, caplog, cause):
    with monkeypatch.context() as broken:
        _break_list(flow, broken, CAUSES[cause])
        caplog.clear()

        document = json.loads(flow.pick_kind("team")["body"])

    assert document == {"response_action": "errors", "errors": {"github_kind_block": LIST_UNAVAILABLE}}
    assert_log_says(caplog, f"github_jit.kind_selection.team_list_unavailable cause={cause}")
    assert_log_holds_no_names(caplog)


@pytest.mark.parametrize("cause", CAUSES)
def test_the_team_submit_logs_the_cause(flow, monkeypatch, caplog, cause):
    with monkeypatch.context() as broken:
        _break_list(flow, broken, CAUSES[cause])
        caplog.clear()

        assert _error(flow.submit_team()) == LIST_UNAVAILABLE

    assert_log_says(caplog, f"github_jit.team_submission.team_list_unavailable cause={cause}")
    assert_log_holds_no_names(caplog)


@pytest.mark.parametrize("cause", CAUSES)
def test_the_team_picker_logs_the_cause(flow, monkeypatch, caplog, cause):
    with monkeypatch.context() as broken:
        _break_list(flow, broken, CAUSES[cause])
        caplog.clear()

        assert flow.options() == []

    assert_log_says(caplog, f"github_jit.team_picker.team_list_unavailable cause={cause}")
    assert_log_holds_no_names(caplog)


@pytest.mark.parametrize("cause", [*CAUSES, "configuration"])
def test_the_approval_check_logs_the_cause(flow, monkeypatch, caplog, cause):
    flow.submit_team()
    intent = flow.intent()
    with monkeypatch.context() as broken:
        if cause == "configuration":
            broken.delenv("GITHUB_CATALOG_TABLE")
        else:
            _break_list(flow, broken, CAUSES[cause])
        caplog.clear()

        with pytest.raises(DecisionRefused) as refused:
            flow.decide(intent, Action.APPROVE)

    assert (refused.value.reason, refused.value.message) == ("team_unavailable", LIST_UNAVAILABLE)
    assert_log_says(
        caplog, f"github_jit.team_approval.team_list_unavailable intent_id={intent.intent_id} cause={cause}"
    )
    assert_log_holds_no_names(caplog)


def test_a_dynamodb_error_in_the_picker_is_logged_as_a_failure(flow, monkeypatch, caplog):
    def throttled(self, *args, **kwargs):
        raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow down"}}, "GetItem")

    with monkeypatch.context() as broken:
        broken.setattr(CatalogStore, "read_pointer", throttled)
        caplog.clear()

        assert flow.options() == []

    found = [r for r in caplog.records if "github_jit.team_picker." in r.getMessage()]
    assert [(r.levelname, r.getMessage()) for r in found] == [
        ("ERROR", "github_jit.team_picker.failed exception_class=ClientError")
    ]


def test_a_dynamodb_error_is_still_busy(flow, monkeypatch, caplog):
    def throttled(self, *args, **kwargs):
        raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow down"}}, "GetItem")

    with monkeypatch.context() as broken:
        broken.setattr(CatalogStore, "read_pointer", throttled)

        assert _error(flow.submit_team()) == "Busy, please submit again"

    assert "team_list_unavailable" not in caplog.text
    assert flow.submit_team() == EMPTY_200


# -- the picker follows the access rules -----------------------------------------


def _picker_lines(caplog) -> list[str]:
    return [r.getMessage() for r in caplog.records if "github_jit.team_picker." in r.getMessage()]


def _publish_ruled(flow):
    flow.publish_members(teams=ruled_teams(), at=flow.now + timedelta(seconds=1))


@pytest.mark.parametrize(
    ("rules", "listed"), [(RULED, [TEAM, "8"]), (EVERY_TEAM, list(RULED_TEAMS))], ids=["ruled", "every_team"]
)
def test_the_list_follows_the_rules(flow, rules, listed):
    _publish_ruled(flow)
    flow.team_inputs = _inputs(rules=rules)

    assert flow.options() == listed


def test_the_list_agrees_with_the_submit(flow):
    _publish_ruled(flow)
    flow.team_inputs = _inputs(rules=RULED)
    listed = set(flow.options())

    for number, team_id in enumerate(RULED_TEAMS):
        answer = flow.submit_team(team_id, view_id=f"V{number + 10}")

        assert (team_id in listed) == (INELIGIBLE not in answer["body"]), (team_id, answer)
    assert len(flow.stored_intents()) == len(listed)


def test_an_inactive_person_sees_no_teams(flow, caplog):
    flow.team_inputs = _inputs(rules=EVERY_TEAM, group_ids=None)

    assert flow.options() == []
    assert [r for r in caplog.records if r.levelname in ("WARNING", "ERROR")] == []


@pytest.mark.parametrize("error", [RuntimeError, LookupError, KeyError])
def test_unreadable_rules_never_show_an_unfiltered_list(flow, monkeypatch, caplog, error):
    def broken(**kwargs):
        raise error("secret-detail")

    monkeypatch.setattr("src.github_jit.inputs.load_policy_inputs", broken)

    assert flow.options() == []
    assert _picker_lines(caplog) == [f"github_jit.team_picker.rules_unavailable exception_class={error.__name__}"]
    assert "secret-detail" not in caplog.text
    assert "team_list_unavailable" not in caplog.text
    assert_log_holds_no_names(caplog)


def test_a_held_team_no_rule_opens_is_left_out(flow):
    flow.publish_members([TEAM], at=flow.now + timedelta(seconds=1))
    flow.held_temporary(expires_in=timedelta(hours=1))
    flow.team_inputs = _inputs(rules=[_rule(accounts=["8"])])

    assert flow.options() == ["8"]


def test_the_rules_are_loaded_once(flow):
    _publish_ruled(flow)
    flow.team_inputs = _inputs(rules=EVERY_TEAM)
    flow.loaded.clear()

    assert len(flow.options()) == 4

    (load,) = flow.loaded
    assert (load["role"], load["requester_email"], load["provider"]) == ("member", EMAIL, "github-team")
    # The bounded policy store, not the default one.
    assert load["store"] is not None


def test_a_search_asks_slack_nothing(flow):
    assert flow.options(query="") == [TEAM]
    assert flow.options(query="team7") == [TEAM]

    assert flow.lookups == []


def test_the_team_form_carries_the_email_to_the_picker(flow):
    view = _view(flow.pick_kind("team"))
    metadata = json.loads(view["private_metadata"])
    assert metadata["shown_subject"] == {"github_user_id": "42", "github_login": "octo", "email": EMAIL}
    flow.loaded.clear()

    assert flow.options(metadata=metadata) == [TEAM]
    assert flow.loaded[0]["requester_email"] == EMAIL


@pytest.mark.parametrize("step", ["kind_choice", "repository_form"])
def test_no_other_screen_carries_the_email(flow, step):
    response = flow.pick_provider() if step == "kind_choice" else flow.pick_kind("repository")

    subject = json.loads(_view(response)["private_metadata"])["shown_subject"]
    assert set(subject) == {"github_user_id", "github_login"}


def test_a_changed_email_is_refused(flow):
    metadata = flow.metadata(target_kind="team")
    metadata["shown_subject"] = {**metadata["shown_subject"], "email": "other@corp.example"}
    flow.loaded.clear()

    assert flow.options(metadata=metadata) == []
    assert flow.loaded == []


def test_the_submit_never_reads_the_carried_email(flow):
    flow.loaded.clear()

    assert flow.submit_team(metadata=flow.metadata(target_kind="team", email="other@corp.example")) == EMPTY_200

    assert {load["requester_email"] for load in flow.loaded} == {EMAIL}


@pytest.mark.parametrize("email", [None, "", "  ", 7], ids=["absent", "empty", "blank", "not_text"])
def test_without_the_email_the_picker_offers_nothing(flow, caplog, email):
    flow.loaded.clear()

    assert flow.options(metadata=flow.metadata(target_kind="team", email=email)) == []

    assert flow.loaded == []
    assert _picker_lines(caplog) == ["github_jit.team_picker.email_missing"]


def test_a_form_without_an_email_reads_no_team(flow, monkeypatch):
    reads = _count_list_reads(monkeypatch)
    held = []
    monkeypatch.setattr(TeamEntitlementStore, "held_temporary_for_user", lambda self, user: held.append(user) or [])

    assert flow.options(metadata=flow.metadata(target_kind="team", email=None)) == []

    assert (reads, held) == ([], [])


@pytest.mark.parametrize("failure", ["variable", "dynamodb"])
def test_a_failed_kind_choice_logs_only_the_class(flow, monkeypatch, caplog, failure):
    if failure == "variable":
        monkeypatch.delenv("GITHUB_CATALOG_TABLE")
        expected = "KeyError"
    else:

        def throttled(self, *args, **kwargs):
            raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "secret-detail"}}, "GetItem")

        monkeypatch.setattr(CatalogStore, "read_pointer", throttled)
        expected = "ClientError"

    assert "could not be loaded just now" in _text(flow.pick_kind("team"))

    found = [r for r in caplog.records if "github_jit.kind_selection." in r.getMessage()]
    assert [(r.levelname, r.getMessage()) for r in found] == [
        ("ERROR", f"github_jit.kind_selection.failed exception_class={expected}")
    ]
    assert_log_holds_no_names(caplog)
    assert "secret-detail" not in caplog.text


def _resolving_as(flow, monkeypatch, email):
    real = github_jit.boundary_deps

    def resolve(*, slack_user_id, organization_id):
        # GitHub's longest login, so the form holds its largest state.
        identity = dataclasses.replace(IDENTITY, actor_id=slack_user_id, github_login="o" * 39)
        return github_jit.SlackRequesterResolution(identity, email)

    monkeypatch.setattr(
        github_jit, "boundary_deps", lambda **kw: dataclasses.replace(real(**kw), resolve_identity=resolve)
    )


#: The longest address mail allows, plain and in characters JSON escapes to six.
LONG_EMAILS = {"plain": "a" * 242 + "@example.com", "escaped": "\u00e9" * 242 + "@example.com"}


@pytest.mark.parametrize("email", LONG_EMAILS.values(), ids=LONG_EMAILS)
def test_the_form_metadata_stays_within_slacks_limit(flow, monkeypatch, caplog, email):
    assert len(email) == 254
    _resolving_as(flow, monkeypatch, email)

    private_metadata = _view(flow.pick_kind("team"))["private_metadata"]

    assert json.loads(private_metadata)["shown_subject"]["email"] == email
    assert len(private_metadata) <= 3000
    assert "email_not_carried" not in caplog.text


@pytest.mark.parametrize(
    "email", ["a" * 4000 + "@example.com", "\U0001f600" * 242 + "@example.com"], ids=["too_long", "escaped_to_twelve"]
)
def test_an_email_that_would_overrun_the_limit_is_not_carried(flow, monkeypatch, caplog, email):
    _resolving_as(flow, monkeypatch, email)

    private_metadata = _view(flow.pick_kind("team"))["private_metadata"]

    metadata = json.loads(private_metadata)
    assert "email" not in metadata["shown_subject"]
    assert len(private_metadata) <= 3000
    # Told apart from a form that never carried one, and says nothing of the address.
    (line,) = [r for r in caplog.records if "email_not_carried" in r.getMessage()]
    assert (line.levelname, line.getMessage()) == ("WARNING", "github_jit.team_form.email_not_carried")
    assert flow.options(metadata=metadata) == []
    assert _picker_lines(caplog) == ["github_jit.team_picker.email_missing"]


def _clocked_deadline():
    now = [0.0]
    return now, Deadline.start(0.0, clock=lambda: now[0])


@pytest.mark.parametrize(("spent", "listed"), [(1.9, [TEAM]), (2.1, [])], ids=["just_enough", "too_late"])
def test_the_time_needed_for_the_rule_load(flow, caplog, spent, listed):
    now, deadline = _clocked_deadline()
    now[0] = spent
    flow.loaded.clear()

    assert flow.options(deadline=deadline) == listed

    assert len(flow.loaded) == len(listed)
    assert _picker_lines(caplog) == ([] if listed else ["github_jit.team_picker.out_of_time"])


def test_the_picker_reads_on_the_bounded_stores(flow, monkeypatch):
    used = []
    for name in ("_bounded_catalog_store", "_bounded_team_entitlement_store"):
        real = getattr(github_jit, name)
        monkeypatch.setattr(github_jit, name, lambda *a, _n=name, _r=real: used.append(_n) or _r(*a))

    assert flow.options() == [TEAM]

    assert set(used) == {"_bounded_catalog_store", "_bounded_team_entitlement_store"}


def _assert_only_the_class_is_logged(caplog, exception_class: str, *secrets: str):
    found = [r for r in caplog.records if "github_jit.team_picker." in r.getMessage()]
    assert [(r.levelname, r.getMessage()) for r in found] == [
        ("ERROR", f"github_jit.team_picker.failed exception_class={exception_class}")
    ]
    assert_log_holds_no_names(caplog)
    for secret in secrets:
        assert secret not in caplog.text


def test_a_malformed_stored_rule_offers_nothing(flow, caplog):
    flow.team_inputs = _inputs(rules=[{**_rule(accounts=["*"]), "enabled": "yes"}])

    assert flow.options() == []

    _assert_only_the_class_is_logged(caplog, "ValueError", "must be a boolean", "r_allow")


@pytest.mark.parametrize("variable", ["POLICY_AUTHORITY_TABLE", "GITHUB_CATALOG_TABLE"])
def test_a_missing_variable_offers_nothing(flow, monkeypatch, caplog, variable):
    monkeypatch.delenv(variable)

    assert flow.options() == []

    _assert_only_the_class_is_logged(caplog, "KeyError", variable)


@pytest.mark.parametrize("how", ["never_enabled", "killed", "forged"])
def test_a_refused_picker_looks_nothing_up(flow, monkeypatch, how):
    metadata = flow.metadata(target_kind="team", actor="U2" if how == "forged" else USER)
    if how != "forged":
        _turn_off(flow, monkeypatch, how)
    flow.loaded.clear()

    assert flow.options(metadata=metadata) == []
    assert (flow.lookups, flow.loaded) == ([], [])
