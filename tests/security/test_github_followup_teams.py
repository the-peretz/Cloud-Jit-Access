"""The follow-up composer for team requests, on moto, with a recording Slack."""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws
from slack_sdk.errors import SlackApiError
from src.github_jit import pending
from src.github_jit.authority_store import AuthorityStore
from src.github_jit.models import VerifiedGitHubIdentity
from src.github_jit.team_entitlement_store import TeamGrant
from src.github_jit.team_models import PERMANENT, TEMPORARY, TeamIntent
from src.security.github_followup import (
    FollowupDeps,
    approval_post_claim_key,
    authorize_repost,
    read_snapshot,
    resolve_unresolved_by_ts,
    run_followup,
)
from src.security.protected_messages import ProtectedMessageStore
from src.security.slack_gateway import APPROVAL_POST_EVENT_TYPE, SlackGateway
from src.security.store import EvidenceReplayStore

INTENT_ID = "gh_team"
CHANNEL = "C0APPROVALS1"
REQUESTER = "U1"
NOW = datetime(2026, 12, 15, 14, 5, tzinfo=UTC)
ACCESS_END = datetime(2026, 12, 22, 9, 30, tzinfo=UTC)
GRANT_DEADLINE = NOW + timedelta(hours=24)
INTENT = TeamIntent(
    intent_id=INTENT_ID,
    identity=VerifiedGitHubIdentity(actor_id=REQUESTER, github_user_id="42", github_login="octo", evidence_ref="s:1"),
    actor_id=REQUESTER,
    organization_id="10000001",
    team_id="123",
    grant_mode=TEMPORARY,
    requested_duration_hours=9,
    justification="need it",
    requested_at=NOW,
)


class Slack:
    """The WebClient: records calls; a post can be scripted to time out."""

    def __init__(self):
        self.calls = []
        self.script = {"fail_post": False, "history": []}

    def api_call(self, method, **kwargs):
        body = kwargs.get("json") or kwargs.get("params") or {}
        self.calls.append((method, body))
        if method == "auth.test":
            return {"ok": True, "bot_id": "B_OURS", "app_id": "A_OURS"}
        if method == "conversations.history":
            return {"ok": True, "messages": list(self.script["history"]), "response_metadata": {}}
        if method == "chat.postMessage" and self.script["fail_post"]:
            self.script["fail_post"] = False
            raise SlackApiError(message="timeout", response={})
        return {"ok": True, "ts": f"100.{len(self.calls):06d}", "channel": body.get("channel")}

    def posts(self, channel):
        return [body for method, body in self.calls if method == "chat.postMessage" and body["channel"] == channel]

    def dms(self):
        return [body["text"] for body in self.posts(REQUESTER)]

    def updates(self):
        return [body["text"] for method, body in self.calls if method == "chat.update"]


def _table(client, name, *keys):
    client.create_table(
        TableName=name,
        BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": key, "KeyType": kind} for key, kind in zip(keys, ("HASH", "RANGE"))],
        AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"} for key in keys],
    )


class Harness:
    def __init__(self, intent=INTENT):
        client = boto3.client("dynamodb", region_name="us-east-1")
        _table(client, "authority", "pk", "sk")
        _table(client, "audit", "pk", "sk")
        _table(client, "replay", "replay_key")
        _table(client, "protected", "message_key")
        self.intent = intent
        self.authority = self.store(accept_teams=True)
        self.replay = EvidenceReplayStore(table_name="replay", region_name="us-east-1")
        self.slack = Slack()
        protected = ProtectedMessageStore(table=boto3.resource("dynamodb", region_name="us-east-1").Table("protected"))
        self.gateway = SlackGateway(slack_client=self.slack, protected_store=protected)
        self.grant = None
        self.grant_reads = []
        self.operation_reads = []
        self.now = NOW
        self.authority.save_intent(intent, now=NOW)
        self.evidence("evaluation", {"approved_duration_hours": 9, "maximum_hours": 168})

    def store(self, **options):
        return AuthorityStore(table_name="authority", audit_table_name="audit", region_name="us-east-1", **options)

    def evidence(self, evidence_id, payload):
        self.authority.save_evidence(INTENT_ID, evidence_id=evidence_id, payload=payload, now=NOW)

    def submit(self):
        self.evidence("submission", {"route": "approval", "actor_id": REQUESTER})
        self.authority.transact_write(
            [pending.approval_put("authority", INTENT_ID, submitted_at=NOW, target_kind="team")]
        )

    def approve(self, approver="U2"):
        self.submit()
        self.evidence("decision", {"decision": "approve", "approver_id": approver})
        self.evidence("authorization", {"nonce": "n", "generation": 1, "grant_deadline": GRANT_DEADLINE.isoformat()})

    def give(self, state, *, granted=False, reason=None):
        self.grant = TeamGrant(
            entitlement_key=self.intent.entitlement_key(),
            grant_id=f"g-{INTENT_ID}",
            intent_id=INTENT_ID,
            organization_id="10000001",
            team_id="123",
            github_user_id="42",
            grant_mode=self.intent.grant_mode,
            state=state,
            reason=reason,
            granted_at=NOW if granted else None,
            expires_at=ACCESS_END if self.intent.grant_mode == TEMPORARY else None,
            observed_absent_at=None,
            schedule_name=None,
            superseded_by=None,
            attempts=0,
            due_at=None,
            updated_at=self.now,
        )

    def deps(self, **changes):
        def read_team_grant(key, grant_id):
            self.grant_reads.append((key, grant_id))
            return self.grant

        return FollowupDeps(
            **{
                "authority_store": self.authority,
                "replay_store": self.replay,
                "gateway": self.gateway,
                "read_operation": self.operation_reads.append,
                "read_config": {"approval_channel": CHANNEL}.get,
                "repository_name": pytest.fail,
                "invoke_authority": lambda intent_id: None,
                "now": self.now,
                "read_team_grant": read_team_grant,
                "team_name": {"123": "DevOps"}.get,
                **changes,
            }
        )

    def run(self):
        return run_followup(INTENT_ID, self.deps())

    def pending_row(self):
        return self.authority.read_pending(INTENT_ID)


@pytest.fixture
def harness():
    with mock_aws():
        yield Harness()


@pytest.fixture
def permanent():
    with mock_aws():
        yield Harness(dataclasses.replace(INTENT, grant_mode=PERMANENT, requested_duration_hours=None))


def test_the_approval_post(harness):
    harness.submit()

    assert harness.run()["status"] == "awaiting_approval"
    harness.run()

    (post,) = harness.slack.posts(CHANNEL)
    assert post["blocks"][0]["text"]["text"] == "GitHub team membership request"
    assert "*Team:* `DevOps` (id `123`)" in post["blocks"][1]["text"]["text"]
    assert "9 h requested · up to 168 h by policy" in post["blocks"][1]["text"]["text"]
    assert harness.pending_row()["target_kind"] == "team"
    assert harness.operation_reads == []
    assert set(harness.grant_reads) == {("team/10000001/123/42", "g-gh_team")}


@pytest.mark.parametrize(("approved", "expected"), [(4, "up to 4 h by policy"), (9, "up to 168 h by policy")])
def test_a_shorter_approved_time_is_what_the_approver_sees(approved, expected):
    with mock_aws():
        harness = Harness()
        harness.authority._table.delete_item(Key={"pk": f"INTENT#{INTENT_ID}", "sk": "EVIDENCE#evaluation"})
        harness.evidence("evaluation", {"approved_duration_hours": approved, "maximum_hours": 168})
        harness.submit()

        harness.run()

        assert expected in harness.slack.posts(CHANNEL)[0]["blocks"][1]["text"]["text"]


def test_the_date_is_the_access_end(harness):
    harness.approve()
    harness.run()
    harness.give("active", granted=True)

    harness.run()
    harness.run()

    (granted,) = [text for text in harness.slack.dms() if "member" in text and "until" in text]
    assert granted == "You're now a member of `DevOps` until 22 Dec 2026, 09:30 UTC; removed automatically."
    everything = str(harness.slack.calls)
    assert "Granted until 22 Dec 2026, 09:30 UTC" in everything
    assert "16 Dec 2026" not in everything
    assert "14:05 UTC" not in everything


def test_each_direct_message_is_sent_once(harness):
    harness.approve()
    harness.run()
    harness.give("active", granted=True)
    harness.run()
    harness.run()

    assert len(harness.slack.dms()) == len(set(harness.slack.dms())) == 2


def test_a_permanent_grant_has_no_date(permanent):
    permanent.approve()
    permanent.run()
    permanent.give("active", granted=True)

    permanent.run()

    assert permanent.slack.dms()[-1] == "You're now a permanent member of `DevOps`."
    for forbidden in ("until", "0 h", "'None"):
        assert forbidden not in str([body.get("text") for _, body in permanent.slack.calls])


def test_superseded_sends_no_ended_message(harness):
    harness.approve()
    harness.give("active", granted=True)
    harness.run()
    before = harness.slack.dms()
    harness.give("superseded", granted=True)

    assert harness.run() == {"intent_id": INTENT_ID, "status": "access_ended", "reason": "superseded"}

    assert harness.slack.dms() == before
    assert "Replaced by a permanent membership" in harness.slack.updates()[-1]
    assert "ended" not in str(harness.slack.calls).lower()


def test_an_ended_membership_is_reported(harness):
    harness.approve()
    harness.give("ended", granted=True, reason="removed")

    harness.run()

    assert harness.slack.dms() == ["Your membership in `DevOps` has ended."]


def test_the_auto_route_reply_of_a_superseded_request_does_not_say_ended(harness):
    harness.approve(approver="authority:auto")
    harness.give("active", granted=True)
    harness.run()
    harness.give("superseded", granted=True)

    harness.run()

    replies = [body["text"] for body in harness.slack.posts(CHANNEL) if body.get("thread_ts")]
    assert replies == ["Granted until 22 Dec 2026, 09:30 UTC", "Replaced by a permanent membership"]


def test_an_unanswered_request_expires(harness):
    harness.submit()
    harness.run()
    harness.now = NOW + timedelta(hours=49)

    assert harness.run()["status"] == "expired"

    row = harness.pending_row()
    assert (row["phase"], row["target_kind"]) == ("closed", "team")
    assert harness.slack.dms() == ["Your request to join `DevOps` expired: not approved within 48 hours."]


def _unresolved(harness) -> str:
    """One post that got no answer and was not found by the search."""
    harness.submit()
    harness.slack.script["fail_post"] = True
    harness.run()
    harness.now = NOW + timedelta(minutes=10)
    harness.run()
    key = approval_post_claim_key(INTENT_ID)
    assert harness.replay.read_claim(key)["unresolved"]
    return key


def _landed(ts="555.000001"):
    metadata = {"event_type": APPROVAL_POST_EVENT_TYPE, "event_payload": {"intent_id": INTENT_ID}}
    return {"ts": ts, "bot_id": "B_OURS", "app_id": "A_OURS", "metadata": metadata}


def test_repost_and_resolve_work_for_teams(harness):
    key = _unresolved(harness)
    harness.now += timedelta(minutes=1)

    assert authorize_repost(INTENT_ID, harness.deps())["status"] == "awaiting_approval"

    assert harness.replay.read_claim(key)["state"] == "complete"
    assert len(harness.slack.posts(CHANNEL)) == 2  # the lost one and the authorized one


def test_repost_records_a_post_it_finds_for_teams(harness):
    key = _unresolved(harness)
    harness.slack.script["history"] = [_landed()]
    harness.now += timedelta(minutes=1)

    authorize_repost(INTENT_ID, harness.deps())

    assert harness.replay.read_claim(key)["state"] == "complete"
    assert harness.authority.read_evidence(INTENT_ID, "slack_approval")["ts"] == "555.000001"
    assert harness.pending_row()["target_kind"] == "team"


def test_resolve_by_ts_works_for_teams(harness):
    key = _unresolved(harness)
    harness.slack.script["history"] = [_landed()]

    assert resolve_unresolved_by_ts(INTENT_ID, "555.000001", harness.deps()) == "resolved"
    assert harness.replay.read_claim(key)["state"] == "complete"


@pytest.mark.parametrize("refusing", ["store", "unwired"])
def test_repost_checks_before_releasing(harness, refusing, caplog):
    key = _unresolved(harness)
    harness.slack.script["history"] = [_landed()]
    before, calls = harness.replay.read_claim(key), len(harness.slack.calls)
    changes = {"authority_store": harness.store()} if refusing == "store" else {"read_team_grant": None}
    deps = harness.deps(**changes)
    caplog.clear()

    assert authorize_repost(INTENT_ID, deps) == "unsupported"
    assert resolve_unresolved_by_ts(INTENT_ID, "555.000001", deps) == "unsupported"

    assert harness.replay.read_claim(key) == before
    assert len(harness.slack.calls) == calls
    assert run_followup(INTENT_ID, deps) == {"status": "unsupported_kind"}
    assert caplog.messages.count("github_jit.followup.kind_unsupported") == 3
    assert INTENT_ID not in caplog.text


def test_the_snapshot_holds_the_grant(harness):
    harness.approve()
    harness.give("active", granted=True)

    state = read_snapshot(INTENT_ID, harness.deps())

    assert (state.team_grant, state.operation, state.status) == (harness.grant, None, ("granted", None))


UNCLEAR_DM = (
    "Your request to join `DevOps` could not be confirmed. An operator has been alerted and will check it by hand."
)
CHECKING_DM = "Your request to join `DevOps` could not be confirmed yet; it is being checked."


def test_unclear_is_told_apart_from_adding(permanent):
    permanent.approve()
    permanent.give("adding")
    permanent.run()
    permanent.run()
    assert permanent.slack.dms() == [CHECKING_DM]

    permanent.give("unclear")
    permanent.run()
    permanent.run()

    assert permanent.slack.dms() == [CHECKING_DM, UNCLEAR_DM]
    assert "an operator has been alerted" in permanent.slack.updates()[-1]


def test_a_cancelled_reserved_grant_shows_the_cancellation(harness):
    harness.approve()
    harness.give("reserved")
    harness.run()
    harness.evidence("cancellation", {"reason": "granting_paused"})

    assert harness.run()["status"] == "expired"

    assert harness.slack.dms()[-1] == "Your request to join `DevOps` expired: granting paused."
    assert harness.slack.updates()[-1].startswith("Expired (granting paused)")


def test_an_add_being_undone_is_not_called_refused(harness):
    harness.approve()
    harness.give("adding")
    harness.run()
    harness.give("removing", reason="remove_team_grant")

    assert harness.run()["status"] == "unconfirmed"
    assert harness.slack.dms() == [CHECKING_DM]

    harness.give("ended", reason="removed")
    harness.run()
    harness.run()

    assert harness.slack.dms() == [
        CHECKING_DM,
        "Your request to join `DevOps` was not granted: "
        "The change could not be confirmed, so it was undone. Please ask again.",
    ]


def test_an_ended_row_that_never_granted_is_not_called_ended(harness):
    harness.approve()
    harness.give("ended", reason="absent")

    assert harness.run()["status"] == "not_granted"

    assert harness.slack.dms() == ["Your request to join `DevOps` was not granted: The request could not be completed."]


def test_a_failed_name_lookup_does_not_block(harness, caplog):
    def unreadable(team_id):
        raise LookupError("the team list holds Secret Name")

    harness.submit()
    run_followup(INTENT_ID, harness.deps(team_name=unreadable))

    (post,) = harness.slack.posts(CHANNEL)
    assert "(id `123`)" in post["blocks"][1]["text"]["text"]
    assert harness.replay.read_claim(approval_post_claim_key(INTENT_ID))["state"] == "complete"

    harness.evidence("decision", {"decision": "approve", "approver_id": "U2"})
    harness.give("active", granted=True)
    run_followup(INTENT_ID, harness.deps(team_name=unreadable))

    assert harness.slack.dms() == ["You're now a member of `123` until 22 Dec 2026, 09:30 UTC; removed automatically."]
    assert "exception_class=LookupError" in caplog.text
    assert "Secret Name" not in caplog.text
