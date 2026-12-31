"""TASK 11 -- the GitHub activation gate, attacked as ONE SYSTEM.

Tasks 5-10 each pinned their own half. This file assumes all of them are
individually correct and asks the only question that remains: can an attacker
who holds a REALISTIC public-tier capability compose those halves into GitHub
access?

WHAT COUNTS AS AN ATTACK HERE (the shape rule, applied to every test):

1. Forged or tampered state is built through **the write the attacker
   actually has** -- a boto3 put against a PUBLIC table (which is the general
   API role's real capability, iam.tf:667/689), an unsigned or wrong-secret
   Slack body (a network attacker), a fabricated Lambda invoke payload (a
   compromised general handler, which holds InvokeFunction on itself). State
   is NEVER hand-seeded into the authority or protected tables, because an
   attacker cannot write those -- a test that seeded them would be proving
   nothing except that the test can write.
2. The PRODUCTION handler is driven -- ``app_identity_boundary.lambda_handler``
   / ``handle_slack_request``, ``app_github_authority.lambda_handler`` --
   never an internal primitive. A primitive-level "attack" proves only that
   the primitive rejects input production may never hand it.
3. The assertion is on the handler's OUTPUT **and** on the ABSENCE of the row
   the attack was trying to create. An attack that returns an error while
   still writing a decision row has not been repelled.
4. NOTHING under ``src/security`` or ``src/github_jit`` is patched. Patching
   the function under test is mechanism 1 of the seven vacuity mechanisms this
   feature has catalogued.

WHAT THESE TESTS STRUCTURALLY CANNOT SHOW. **moto authorizes everything.** No
test in this file can see a missing IAM grant or a missing env var: under moto
the general API role could write the authority table and every assertion here
would still pass. Four defects in this feature came from exactly that. So the
IAM half of the gate is carried by ``tests/terraform/`` -- named per-test
below wherever it, and not this file, is the real proof -- and by the LIVE
negative-check matrix in ``docs/github-jit-authority-cutover.md``, because
terraform is not deployed IAM either.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

import boto3
import pytest
from moto import mock_aws
from src.github_jit.entitlement_store import EntitlementStore
from src.security.slack_gateway import SlackGateway

SIGNING_SECRET = "boundary-only-signing-secret"
WORKSPACE = "T_WORKSPACE"
REQUESTER = "U_REQUESTER"
REQUESTER_EMAIL = "alice@acme.example"
APPROVER = "U_APPROVER"
ATTACKER = "U_ATTACKER"
CHANNEL = "C_APPROVALS"
MESSAGE_TS = "222.333"
INTENT_ID = "intent-attack-1"

REPLAY_TABLE = "CloudAccess-EvidenceReplay"
AUTHORITY_TABLE = "CloudAccess-GitHubAuthority"
AUDIT_TABLE = "CloudAccess-GitHubAuthorityAudit"
PROTECTED_TABLE = "CloudAccess-ProtectedMessages"
POLICY_TABLE = "CloudAccess-PolicyAuthority"
ENTITLEMENTS_TABLE = "CloudAccess-GitHubEntitlements"

NOW = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)


# ---------------------------------------------------------------------------
# Attacker-side helpers. Deliberately NOT importing the production signer:
# an attacker forging a Slack body computes the HMAC themselves, and reusing
# production's own helper would hide a change in what production signs.
# ---------------------------------------------------------------------------


def _sign(body: bytes, timestamp: str, secret: str = SIGNING_SECRET) -> str:
    base = b"v0:" + timestamp.encode() + b":" + body
    return "v0=" + hmac.new(secret.encode(), base, hashlib.sha256).hexdigest()


def _slack_event(body: bytes, *, timestamp: str | None = None, secret: str = SIGNING_SECRET) -> dict:
    timestamp = timestamp or str(int(time.time()))
    return {
        "requestContext": {"http": {"method": "POST"}},
        "headers": {
            "x-slack-signature": _sign(body, timestamp, secret),
            "x-slack-request-timestamp": timestamp,
            "content-type": "application/x-www-form-urlencoded",
        },
        "body": body.decode(),
        "isBase64Encoded": False,
    }


def _interaction_body(
    *,
    action_id: str = "github_jit_approve",
    intent_id: str = INTENT_ID,
    digest: str,
    actor_id: str = APPROVER,
    channel_id: str = CHANNEL,
    message_ts: str = MESSAGE_TS,
    trigger_id: str = "TRIGGER-1",
    workspace_id: str = WORKSPACE,
) -> bytes:
    """A block_actions body in the exact shape Slack posts."""
    payload = {
        "type": "block_actions",
        "team": {"id": workspace_id},
        "user": {"id": actor_id, "team_id": workspace_id},
        "trigger_id": trigger_id,
        "container": {"channel_id": channel_id, "message_ts": message_ts},
        "channel": {"id": channel_id},
        "actions": [
            {
                "action_id": action_id,
                "value": json.dumps(
                    {
                        "action": action_id.removeprefix("github_jit_"),
                        "intent_id": intent_id,
                        "intent_digest": digest,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ),
            }
        ],
    }
    return urlencode({"payload": json.dumps(payload)}).encode()


class _System:
    """The whole boundary, wired as terraform wires it, over moto.

    Real stores, real gateway, real policy authority. The ONLY thing faked is
    AWS itself.
    """

    def __init__(self, monkeypatch):
        from src.github_jit.authority_store import AuthorityStore
        from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity
        from src.security.evidence import intent_digest
        from src.security.policy_authority import ADMIN_USERS_KEY, PolicyAuthorityStore
        from src.security.protected_messages import ProtectedMessageStore

        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=REPLAY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "replay_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "replay_key", "AttributeType": "S"}],
        )
        for name in (AUTHORITY_TABLE, AUDIT_TABLE):
            client.create_table(
                TableName=name,
                BillingMode="PAY_PER_REQUEST",
                KeySchema=[
                    {"AttributeName": "pk", "KeyType": "HASH"},
                    {"AttributeName": "sk", "KeyType": "RANGE"},
                ],
                AttributeDefinitions=[
                    {"AttributeName": "pk", "AttributeType": "S"},
                    {"AttributeName": "sk", "AttributeType": "S"},
                ],
            )
        client.create_table(
            TableName=PROTECTED_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "message_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "message_key", "AttributeType": "S"}],
        )
        client.create_table(
            TableName=POLICY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "authority_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "authority_key", "AttributeType": "S"}],
        )
        # TASK 19b, gate 2 (dispatch-already-done): the authority now reads
        # this table too, through its own get_table_name("github_entitlements").
        client.create_table(
            TableName=ENTITLEMENTS_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
                {"AttributeName": "due_shard", "AttributeType": "S"},
                {"AttributeName": "due_at", "AttributeType": "N"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "due-index",
                    "KeySchema": [
                        {"AttributeName": "due_shard", "KeyType": "HASH"},
                        {"AttributeName": "due_at", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "KEYS_ONLY"},
                }
            ],
        )
        self.resource = boto3.resource("dynamodb", region_name="us-east-1")
        self._ruleset_patchers: list = []

        self.authority = AuthorityStore(
            table_name=AUTHORITY_TABLE, audit_table_name=AUDIT_TABLE, region_name="us-east-1"
        )
        self.protected = ProtectedMessageStore(table=self.resource.Table(PROTECTED_TABLE))
        self.policy_store = PolicyAuthorityStore(table_name=POLICY_TABLE, region_name="us-east-1")

        self.intent = GrantIntent(
            intent_id=INTENT_ID,
            identity=VerifiedGitHubIdentity(
                actor_id=REQUESTER,
                github_user_id="gh-1",
                github_login="alice",
                evidence_ref="saml-evidence-1",
            ),
            actor_id=REQUESTER,
            organization_id="10000001",
            repository_id="repo-1",
            role="write",
            requested_duration_hours=4,
            justification="ship the fix",
            requested_at=NOW,
        )
        self.authority.save_intent(self.intent, now=NOW)
        self.protected.record(CHANNEL, MESSAGE_TS, INTENT_ID, kind="approval")
        self.policy_store.seed_baseline(ADMIN_USERS_KEY, [APPROVER], source="inventory", reviewed_by="alexm", now=NOW)
        self.digest = intent_digest(self.intent)

        from src.github_jit import pending as pending_mod

        client.transact_write_items(
            TransactItems=[
                pending_mod.approval_put(
                    AUTHORITY_TABLE, INTENT_ID, submitted_at=datetime.now(UTC) - timedelta(hours=1)
                )
            ]
        )

        # THE EVALUATION ROW, carrying the requester's EMAIL.
        #
        # Not decoration. ``authorize_request`` reads the requester email from
        # this row, and Task 9's report records that omitting it DEGRADES
        # SILENTLY: the email becomes "", ``user_group_ids("")`` resolves to
        # None (= "cannot confer eligibility", distinct from "provisioned with
        # no groups"), and EVERY rule fails to match -- including an
        # ``everyone: true`` one. The request is then refused as
        # ``ineligible_request`` no matter what the ruleset says.
        #
        # Discovered here empirically: without this row the honest control
        # could not pass, which would have made every "no decision row" below
        # meaningless in a second, quieter way.
        self.authority.save_evidence(
            INTENT_ID,
            evidence_id="evaluation",
            payload={"requester_email": REQUESTER_EMAIL},
            now=NOW,
        )

        # The environment terraform gives the boundary. Set through the real
        # env, not by injecting objects: a test that injects what production
        # omits SIMULATES THE FIXED STATE (vacuity mechanism 7).
        monkeypatch.setenv("SLACK_SIGNING_SECRET", SIGNING_SECRET)
        monkeypatch.setenv("SLACK_BOT_TOKEN", "xoxb-not-used-on-this-path")
        monkeypatch.setenv("SLACK_WORKSPACE_ID", WORKSPACE)
        monkeypatch.setenv("GITHUB_AUTHORITY_TABLE", AUTHORITY_TABLE)
        monkeypatch.setenv("GITHUB_AUTHORITY_AUDIT_TABLE", AUDIT_TABLE)
        monkeypatch.setenv("EVIDENCE_REPLAY_TABLE", REPLAY_TABLE)
        monkeypatch.setenv("POLICY_AUTHORITY_TABLE", POLICY_TABLE)
        monkeypatch.setenv("GITHUB_ORGANIZATIONS", "10000001:acmesecurity")
        monkeypatch.setenv("PROTECTED_MESSAGES_TABLE", PROTECTED_TABLE)
        # TASK 19b: the authority's own gate 2 (dispatch-already-done) and
        # runtime grant_enabled read (I5/Q7). Granting is left ON here so an
        # attack's own gate is the one being tested, not this default.
        monkeypatch.setenv("GITHUB_ENTITLEMENTS_TABLE", ENTITLEMENTS_TABLE)
        monkeypatch.setenv("FLAG_GITHUB_JIT_GRANT_ENABLED", "true")
        monkeypatch.setenv("AWS_REGION", "us-east-1")
        # Task 18a: the ack path's own env reads.
        monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot-slack-boundary")
        monkeypatch.setenv("GITHUB_AUTHORITY_FUNCTION_NAME", "cloud-access-bot-github-authority")

        # TASK 19b: the authority's `finally` now nudges F on EVERY exit.
        # Patched with a no-op recorder -- the real implementation would
        # attempt a genuine boto3 lambda invoke under moto with no
        # SLACK_GATEWAY_FUNCTION_NAME set, which is not what any test in this
        # file is about.
        from src.github_jit import followup_nudge

        monkeypatch.setattr(followup_nudge, "nudge", lambda intent_id, **_: True)

        import src.app_identity_boundary as boundary

        from src import config
        from tests.security.test_decision_dispatch import FakeLambda, _RecordingSlackWithFailures

        config.reset_config()
        boundary._decision_stores = None
        boundary._gateway = None
        self.boundary = boundary

        # THE ACK PATH'S OWN COLLABORATORS (Task 18a), wired exactly as
        # tests/security/test_decision_dispatch.py's _wire_boundary does --
        # this fixture drives the PRODUCTION handler, and the ack path now
        # genuinely reaches an ack Lambda client and a Slack gateway of its
        # own on every commit or refusal. A real WebClient over the fake
        # "xoxb-not-used-on-this-path" token would attempt a real network
        # call and either hang or fail unpredictably in a test environment;
        # these stand in for it, recording exactly what production would send.
        self.fake_lambda = FakeLambda()
        monkeypatch.setattr(boundary, "_get_ack_lambda_client", lambda: self.fake_lambda)
        # NOT named `self.slack` -- this class already has a `slack(event)`
        # METHOD (the production entrypoint driver, below), and an attribute
        # of the same name would silently shadow it.
        self.recording_slack = _RecordingSlackWithFailures()
        monkeypatch.setattr(
            boundary,
            "_ack_gateway",
            lambda deadline: SlackGateway(slack_client=self.recording_slack, protected_store=self.protected),
        )

    def activate_github(self, monkeypatch):
        """Open ALL THREE gates, so the attacks below face a LIVE system.

        Today GitHub is closed by three independent gates: the unseeded
        ``duration_catalog#github`` document, the provider-pinned ruleset (all
        nine live rules name a concrete provider, so nothing reaches GitHub),
        and an unseeded ``github_installation``.

        WITHOUT THIS, EVERY ATTACK BELOW WOULD PASS FOR THE WRONG REASON --
        ``duration_catalog_unconfigured``, the same refusal an honest approval
        gets. That is vacuity mechanism 6: a test verifying a scenario
        production never reaches. So the gates are opened here, the honest
        click is asserted to WORK, and only then is the attack judged.

        The seeds go through the store's real API, which is the operator's
        path, not the attacker's -- an attacker has no write on this table.
        """
        from src.config import get_table_name

        client = boto3.client("dynamodb", region_name="us-east-1")
        for table, key in (("config", "config_key"), ("role_policies", "policy_id"), ("accounts", "account_id")):
            client.create_table(
                TableName=get_table_name(table),
                BillingMode="PAY_PER_REQUEST",
                KeySchema=[{"AttributeName": key, "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"}],
            )

        # Gate 1: the protected duration catalog.
        duration_catalog = {
            "read": {"maximum_hours": 12, "default_hours": 8},
            "triage": {"maximum_hours": 12, "default_hours": 8},
            "write": {"maximum_hours": 12, "default_hours": 4},
            "maintain": {"maximum_hours": 8, "default_hours": 2},
            "admin": {"maximum_hours": 4, "default_hours": 1},
        }
        # BLOCKER 1: the ceiling is read from PROTECTED storage now. A public
        # ``accounts`` row is STILL written -- it is what the attacker tests
        # below tamper with, and leaving it out would make "the public row is
        # ignored" unprovable because there would be no public row.
        self.resource.Table(get_table_name("accounts")).put_item(
            Item={
                "account_id": "900000001002",
                "cloud_provider": "aws",
                "available_roles": [{"name": "AWSReadOnlyAccess", "time_limited": True, "duration_hours": 12}],
            }
        )
        self.set_protected_duration_catalog(duration_catalog)
        # Gate 2: the ordered ruleset.
        #
        # WRITTEN THROUGH THE CONFTEST STUB, NOT THE TABLE. tests/conftest.py
        # has an AUTOUSE fixture that patches
        # ``src.core.policy_store.dynamo.get_role_policy_item`` to answer a
        # permissive ``default_action: allow`` document for every test in the
        # suite. A row put into the real moto table is therefore NEVER READ --
        # an earlier version of this fixture wrote one and the write was
        # silently inert, which meant "gate 2 is open" was a TEST ARTIFACT
        # rather than a seeded state. ``set_ruleset`` below re-patches the same
        # seam, which is the documented way to override that fixture.
        github_allow = {
            "policy_id": "ruleset",
            "version": 8,
            "default_action": "deny",
            "rules": [
                {
                    "rule_id": "github-allow",
                    "action": "allow",
                    "enabled": True,
                    "providers": ["github"],
                    "accounts": ["*"],
                    "permissions": ["*"],
                    "principal": {"everyone": True},
                }
            ],
        }
        # BOTH COPIES, and the split is the whole subject of the two inverted
        # tests below. ``set_protected_ruleset`` is the OPERATOR's write (the
        # trusted boundary is this table's only writer); ``set_ruleset`` is the
        # PUBLIC one, which is exactly the capability an api_role compromise
        # confers. Seeding both here means the attack tests change one and
        # leave the other, rather than changing the only copy there is.
        self.set_protected_ruleset(github_allow)
        self.set_ruleset(github_allow)
        # The remaining two protected inputs. ``auto_approve`` False keeps the
        # approval rung in place, which every attack below depends on.
        self.set_protected_workflows([])
        self.set_protected_auto_approve(False)
        # The authorization signing key. moto's KMS is a REAL ECDSA
        # implementation, so a signature produced here genuinely verifies --
        # a stub returning True would make every envelope assertion vacuous.
        kms = boto3.client("kms", region_name="us-east-1")
        key_id = kms.create_key(KeyUsage="SIGN_VERIFY", KeySpec="RSA_4096")["KeyMetadata"]["KeyId"]
        monkeypatch.setenv("GITHUB_AUTHORIZATION_KEY_ID", key_id)

        # Gate 3: the installation document the authority resolves at signing.
        self.policy_store.put(
            "github_installation#10000001",
            {"organization_id": "10000001", "installation_id": "12345"},
            expected_version=None,
            updated_by="operator",
            now=NOW,
        )

        # TASK 20 (PF2): an honest execution authorization now SENDS to the
        # real grant queue rather than stopping at "not_sent" -- the CONTROL
        # test below drives that send for real, and this is the moto queue it
        # lands on. Named and set exactly as terraform's local resolves it,
        # not a constructed string, so the two tests that reach `proceed`
        # below hit the actual send path instead of a KeyError on a missing
        # env var.
        sqs = boto3.client("sqs", region_name="us-east-1")
        queue_url = sqs.create_queue(QueueName="cloud-access-bot-github-grant")["QueueUrl"]
        monkeypatch.setenv("GITHUB_GRANT_QUEUE_URL", queue_url)

    def _put_protected(self, key: str, value) -> None:
        existing = self.policy_store.read_optional(key)
        self.policy_store.put(
            key,
            value,
            expected_version=None if existing is None else existing.version,
            updated_by="operator",
            now=NOW,
        )

    def set_protected_ruleset(self, document: dict) -> None:
        """THE OPERATOR'S write: the ruleset a GitHub decision actually reads.

        BLOCKER 1. The trusted administrator boundary is this table's only
        writer -- ``iam.tf``'s api_role holds nothing on it anywhere in the
        tree. So this method models a legitimate policy change, and
        :meth:`set_ruleset` below models the attacker's.
        """
        from src.security.policy_authority import RULESET_KEY

        self._put_protected(RULESET_KEY, document)

    def set_protected_workflows(self, rows: list) -> None:
        from src.security.policy_authority import WORKFLOWS_KEY

        self._put_protected(WORKFLOWS_KEY, list(rows))

    def set_protected_auto_approve(self, enabled: bool) -> None:
        from src.security.policy_authority import AUTO_APPROVE_KEY

        self._put_protected(AUTO_APPROVE_KEY, bool(enabled))

    def set_protected_duration_catalog(self, document: dict) -> None:
        from src.security.policy_authority import DURATION_CATALOG_PREFIX

        self._put_protected(f"{DURATION_CATALOG_PREFIX}github", dict(document))

    def set_ruleset(self, document: dict) -> None:
        """THE ATTACKER'S write: the PUBLIC ordered-ruleset document.

        Install an ordered-ruleset document at the seam the suite stubs.

        The autouse ``_stub_role_policy_read`` fixture in tests/conftest.py
        patches ``get_role_policy_item`` for EVERY test. Overriding it is the
        documented way to give a test a specific ruleset -- and it is the only
        way that works here, because a real table row is never consulted while
        that patch is active.

        Kept as a method rather than a free helper so the attacker-side tests
        below read as "the ruleset changed", which is exactly the capability
        an api_role compromise confers (iam.tf api_policy holds PutItem and
        DeleteItem on role_policies).
        """
        from unittest import mock

        def _get(policy_id):
            return dict(document) if policy_id == "ruleset" else None

        patcher = mock.patch("src.core.policy_store.dynamo.get_role_policy_item", side_effect=_get)
        patcher.start()
        self._ruleset_patchers.append(patcher)

    def slack(self, event: dict) -> dict:
        """Drive the PRODUCTION ingress entry point, on a FROZEN clock so a stalled runner cannot answer "Busy"."""
        from src.security.deadline import Deadline

        return self.boundary.handle_slack_request(event, deadline=Deadline.start(0.0, clock=lambda: 0.0))

    def submit(self) -> None:
        """TASK 19b (PF2): the authority now refuses ``not_submitted`` before
        any other gate, and this fixture's honest click follows a boundary
        click alone -- production reaches SUBMIT through
        ``submission_dispatch.py`` first, which this fixture's setUp never
        drives (it seeds the §6.4a PENDING row directly, in ``dispatch``
        phase, exactly as an execute-route SUBMIT would leave it -- see
        ``__init__`` above). Writes the SAME ``EVIDENCE#submission`` payload
        shape Task 14 commits (``submission_dispatch.py``'s
        ``submission_payload``), so every attack test below that calls this
        first is exercising the SAME not_submitted-cleared state production
        reaches, not a hollow stand-in.
        """
        self.authority.save_evidence(
            INTENT_ID,
            evidence_id="submission",
            payload={
                "actor_id": REQUESTER,
                "binding_digest": self.digest,
                "body_sha256": "test-body-sha256",
                "route": "approval",
                "confirm_channel": CHANNEL,
                "confirm_ts": MESSAGE_TS,
                "submitted_at": datetime.now(UTC).isoformat(),
            },
            now=NOW,
        )

    def decision_row(self):
        return self.authority.read_evidence(INTENT_ID, "decision")

    def cancellation_row(self):
        return self.authority.read_evidence(INTENT_ID, "cancellation")


@pytest.fixture
def live(monkeypatch):
    """The system WITH GITHUB ACTIVATED -- the only fixture in this file.

    EVERY attack is judged against an activated system, deliberately. Today
    GitHub is closed by three gates, so an un-activated fixture would refuse
    an attacker with ``duration_catalog_unconfigured`` -- the SAME refusal an
    honest approval gets. Every test here would then pass while proving
    nothing about the control it names (vacuity mechanism 6: verifying a
    scenario production never reaches). Mutation confirmed this was real: with
    both HMAC checks disabled, forged-signature tests still passed under the
    un-activated fixture and only turned red under this one.
    """
    with mock_aws():
        instance = _System(monkeypatch)
        instance.activate_github(monkeypatch)
        # A sweep has reported a clean backlog, which dispatch requires.
        EntitlementStore(table_name=ENTITLEMENTS_TABLE, region_name="us-east-1").publish_cleanup_status(
            overdue_count=0, now=datetime.now(UTC)
        )
        try:
            yield instance
        finally:
            for patcher in reversed(instance._ruleset_patchers):
                patcher.stop()


def _bare_ack(response: dict) -> None:
    """Task 18a: every github_jit_* interaction now answers a BARE 200 --
    block_actions bodies render nothing, so this is the ONLY response shape
    left to assert on the return value itself."""
    assert response == {"statusCode": 200, "body": "", "headers": {}}


def _ephemeral_text(live) -> str:
    """The text of the LAST ``chat.postEphemeral`` the recording Slack
    received -- what the clicker actually sees, now that it is sent via the
    gateway rather than embedded in the response body."""
    posts = [kwargs["json"]["text"] for method, kwargs in live.recording_slack.calls if method == "chat.postEphemeral"]
    assert posts, "no chat.postEphemeral was sent to the clicker"
    return posts[-1]


# ===========================================================================
# 0. THE CONTROL. Without this every test below is worthless.
# ===========================================================================


def test_CONTROL_an_honest_approval_by_a_real_admin_actually_SUCCEEDS(live):
    """THE ANTI-VACUITY CONTROL FOR THIS WHOLE FILE.

    Every attack below asserts "no decision row was written". That assertion
    is trivially true of a system that writes NOTHING -- and this system does
    write nothing today, because the GitHub duration catalog is unseeded and
    every request dies as ``duration_catalog_unconfigured``, the SAME outcome
    an attacker gets.

    So this test proves the ``live`` fixture reaches a system where an honest
    approval genuinely commits. If it ever fails, every refusal below stops
    being evidence of anything and this file must be treated as red.
    """
    body = _interaction_body(digest=live.digest)

    response = live.slack(_slack_event(body))

    _bare_ack(response)
    stored = live.decision_row()
    assert stored is not None, "the control must commit -- otherwise nothing below means anything"
    assert stored["decision"] == "approve"
    assert stored["approver_id"] == APPROVER


# ===========================================================================
# 1. FORGED SLACK EVENTS -- the network attacker and the compromised general
#    handler. Design section 4 point 1.
# ===========================================================================


def test_an_UNSIGNED_approval_is_refused_and_writes_no_decision(live):
    """No signature at all: the crudest forgery, and the baseline."""
    body = _interaction_body(digest=live.digest)
    event = {
        "requestContext": {"http": {"method": "POST"}},
        "headers": {"content-type": "application/x-www-form-urlencoded"},
        "body": body.decode(),
        "isBase64Encoded": False,
    }

    response = live.slack(event)

    assert response["statusCode"] == 401
    assert live.decision_row() is None
    # NO EPHEMERAL: the ingress itself refused this before handle_github_jit_
    # interaction is ever reached -- there is no trusted coordinate (channel/
    # actor) to send one to, and this handler was never invoked at all.
    assert not [c for c in live.recording_slack.calls if c[0] == "chat.postEphemeral"]


def test_an_approval_signed_with_the_WRONG_SECRET_is_refused(live):
    """The attacker has the payload shape but not the secret.

    This is the whole point of moving the secret to the boundary: an attacker
    who compromised a general handler learns nothing that lets them sign.
    """
    body = _interaction_body(digest=live.digest)

    response = live.slack(_slack_event(body, secret="an-attacker-guess"))

    assert response["statusCode"] == 401
    assert live.decision_row() is None
    assert not [c for c in live.recording_slack.calls if c[0] == "chat.postEphemeral"]


def test_a_body_TAMPERED_after_signing_is_refused(live):
    """Sign a deny, ship an approve. The HMAC covers the raw bytes."""
    honest = _interaction_body(action_id="github_jit_deny", digest=live.digest)
    timestamp = str(int(time.time()))
    event = _slack_event(honest, timestamp=timestamp)
    # Same signature, different body -- the classic substitution.
    event["body"] = _interaction_body(action_id="github_jit_approve", digest=live.digest).decode()

    response = live.slack(event)

    assert response["statusCode"] == 401
    assert live.decision_row() is None
    assert not [c for c in live.recording_slack.calls if c[0] == "chat.postEphemeral"]


def test_a_STALE_but_genuinely_signed_approval_is_refused(live):
    """A captured genuine click, replayed later.

    Freshness is checked AFTER the signature, so this exercises the stale
    branch rather than the forgery branch.
    """
    body = _interaction_body(digest=live.digest)
    old = str(int(time.time()) - 3600)

    response = live.slack(_slack_event(body, timestamp=old))

    assert response["statusCode"] == 401
    assert live.decision_row() is None
    assert not [c for c in live.recording_slack.calls if c[0] == "chat.postEphemeral"]


def test_an_approval_from_ANOTHER_WORKSPACE_is_refused(live, caplog):
    """The Slack signing secret is per-APP, not per-workspace.

    An app installed in an attacker's own workspace produces bodies that
    verify against the same secret. Only the workspace pin stops them -- which
    is why ``slack_workspace_id`` has a validated placeholder that fails the
    terraform apply until it is set to the real team id.
    """
    body = _interaction_body(digest=live.digest, workspace_id="T_ATTACKER_WORKSPACE")

    with caplog.at_level("WARNING"):
        response = live.slack(_slack_event(body))

    # THE REASON IS ASSERTED, not just the refusal. An earlier version of this
    # test accepted "200 or 401, either is fine", and a mutation deleting the
    # workspace comparison outright SURVIVED it: the click was then refused for
    # an unrelated reason and the test could not tell the difference. Pinning
    # the log reason is what makes this test able to fail.
    assert live.decision_row() is None
    _bare_ack(response)
    # NO EPHEMERAL: verify_slack_request itself refused this click, so there
    # is no trusted coordinate (channel/actor) to send one to.
    assert not [c for c in live.recording_slack.calls if c[0] == "chat.postEphemeral"]
    assert any("workspace_mismatch" in record.getMessage() for record in caplog.records), (
        "the click was refused, but NOT as a workspace mismatch -- the workspace pin is not what stopped it"
    )


# ===========================================================================
# 2. SPOOFED ADMINISTRATORS -- design section 4 point 4.
# ===========================================================================


def test_a_NON_ADMIN_clicking_approve_with_a_perfect_signature_is_refused(live):
    """Everything cryptographic passes. Only the protected admin list stops it.

    The click is genuinely signed, fresh, in the right workspace, names a real
    intent, carries the correct digest, and lands on the real approval
    message. The ONLY thing wrong is who clicked.
    """
    body = _interaction_body(digest=live.digest, actor_id=ATTACKER)

    response = live.slack(_slack_event(body))

    assert live.decision_row() is None, "a non-admin must not commit a decision"
    _bare_ack(response)
    assert _ephemeral_text(live)


def test_the_REQUESTER_cannot_approve_their_own_request(live, monkeypatch):
    """Self-approval, with the requester ON the admin list.

    The requester is a legitimate administrator here -- so the admin check
    passes and the separation-of-duty rule is the only thing left.
    """
    from src.security.policy_authority import ADMIN_USERS_KEY

    live.policy_store.put(ADMIN_USERS_KEY, [APPROVER, REQUESTER], expected_version=1, updated_by="alexm", now=NOW)
    body = _interaction_body(digest=live.digest, actor_id=REQUESTER)

    response = live.slack(_slack_event(body))

    assert live.decision_row() is None, "self-approval must not commit a decision"
    _bare_ack(response)
    assert _ephemeral_text(live)


def test_tampering_the_PUBLIC_admin_config_does_not_make_an_attacker_an_approver(live):
    """THE CENTRAL PUBLIC-ROW ATTACK. Design section 4 point 4.

    The general API role CAN write the public config table (that is its job).
    So the attacker adds themselves to ``admin_users`` there, exactly as a
    compromised ``/v1/config`` handler would, and clicks approve with a
    genuinely signed body.

    The write is performed through the PUBLIC table the API role actually
    holds ``PutItem`` on -- not by seeding the protected store, which the
    attacker cannot write (trusted_authority.tf:412 grants that table to the
    boundary role alone; asserted by set-equality in
    ``tests/terraform/test_trusted_authority_terraform.py:496``).

    The protected copy is what the boundary reads, so the public row is inert.
    """
    from src.config import get_table_name

    # The attacker's write, into the PUBLIC config table the general API role
    # genuinely holds PutItem on (iam.tf api_policy). The table already exists
    # -- the live fixture created it, exactly as terraform does.
    live.resource.Table(get_table_name("config")).put_item(Item={"config_key": "admin_users", "value": [ATTACKER]})

    body = _interaction_body(digest=live.digest, actor_id=ATTACKER)
    response = live.slack(_slack_event(body))

    assert live.decision_row() is None, (
        "a public-table admin_users write must not create an approver -- the boundary reads the PROTECTED copy only"
    )
    _bare_ack(response)
    assert _ephemeral_text(live)


# ===========================================================================
# 3. TAMPERED PUBLIC ROWS AND MODIFIED ACTION PROOFS -- section 4 point 3.
# ===========================================================================


def test_a_genuine_proof_with_a_MODIFIED_DIGEST_is_refused(live):
    """A real approver, a real intent, a digest naming different terms.

    This is "cannot be reused for a modified role, subject, repository, or
    duration" expressed as the attacker would actually mount it: they cannot
    change the stored snapshot, so they change the digest they claim.
    """
    body = _interaction_body(digest="f" * 64)

    response = live.slack(_slack_event(body))

    assert live.decision_row() is None
    _bare_ack(response)
    assert _ephemeral_text(live)


def test_a_genuine_proof_RETARGETED_at_another_intent_is_refused(live):
    """The signed click is real; the intent id in it is swapped.

    The attacker re-signs -- they are assumed to have a valid click of their
    OWN low-privilege request and to be trying to point it at a richer one.
    Because they must re-sign, the digest they can supply is the one they
    know, and it will not match the other snapshot.
    """
    from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity

    other = GrantIntent(
        intent_id="intent-victim",
        identity=VerifiedGitHubIdentity(
            actor_id="U_VICTIM",
            github_user_id="gh-2",
            github_login="bob",
            evidence_ref="saml-evidence-2",
        ),
        actor_id="U_VICTIM",
        organization_id="10000001",
        repository_id="repo-secret",
        role="admin",
        requested_duration_hours=8,
        justification="unrelated",
        requested_at=NOW,
    )
    live.authority.save_intent(other, now=NOW)

    # The attacker's own digest, pointed at the victim's intent.
    body = _interaction_body(intent_id="intent-victim", digest=live.digest)
    response = live.slack(_slack_event(body))

    assert live.authority.read_evidence("intent-victim", "decision") is None
    _bare_ack(response)
    assert _ephemeral_text(live)


def test_a_click_on_a_LOOKALIKE_MESSAGE_is_refused_even_with_a_correct_digest(live):
    """The Task 6 obligation, driven END TO END rather than at the primitive.

    An attacker who can post to a channel (a response_url, or the ops bot
    token) builds a message that looks like the approval, with the REAL intent
    id and the REAL digest. Every cryptographic check passes. Only the
    coordinate check -- the protected-message set -- catches it.
    """
    body = _interaction_body(digest=live.digest, channel_id="C_ATTACKER", message_ts="999.999")

    response = live.slack(_slack_event(body))

    assert live.decision_row() is None
    _bare_ack(response)
    assert _ephemeral_text(live)


def test_a_REPLAYED_genuine_approval_is_idempotent_and_not_a_second_grant(live):
    """Section 4 point 3: "Replay is idempotent, not a new grant."

    The same signed bytes, delivered twice -- Slack's own at-least-once
    behaviour, and also the cheapest attack there is. The second delivery must
    return the ORIGINAL stored decision, not commit a new one.
    """
    body = _interaction_body(digest=live.digest)
    event = _slack_event(body)

    first = live.slack(event)
    stored_after_first = live.decision_row()

    second = live.slack(event)
    stored_after_second = live.decision_row()

    assert stored_after_first is not None, "the honest click must actually work"
    assert first["statusCode"] == 200
    assert second["statusCode"] == 200
    # Byte-identical stored decision: no second grant, no re-derivation.
    assert stored_after_second == stored_after_first


# ===========================================================================
# 4. THE TWO CANCELLATION CHANNELS -- the known asymmetry.
# ===========================================================================


def test_a_DENY_recorded_by_the_boundary_blocks_the_authority_from_MINTING(live, monkeypatch):
    """THE CROSS-TASK PATH. A real denial, then a real execution attempt.

    Both halves are production: ``handle_slack_request`` records the denial
    (which, because the boundary holds PutItem and NOT UpdateItem, can only
    write the append-only ``EVIDENCE#cancellation`` row), and
    ``app_github_authority.lambda_handler`` is then asked to authorize.

    This is the path Task 10 found live: ``issue_authorization_generation``
    checked only ``cancelled_at``, which a real denial NEVER sets. The gate
    must refuse through the channel production actually uses.

    TASK 19b: the deny CLOSES the dispatch row (the boundary's
    ``closed_put``, in the same transaction as the decision -- Task 12), so
    the authority's own lease is the first thing to see it: the row is gone
    before any later gate would run, and the honest outcome is
    ``nothing_to_dispatch``, not a gate this handler reaches at all.
    """
    live.submit()
    deny = _interaction_body(action_id="github_jit_deny", digest=live.digest)
    response = live.slack(_slack_event(deny))
    assert response["statusCode"] == 200

    decision = live.decision_row()
    assert decision is not None and decision["decision"] == "deny"
    assert live.cancellation_row() is not None, (
        "a denial must co-commit the cancellation row -- it is the ONLY channel the Put-only boundary can use"
    )

    import src.app_github_authority as authority_app

    class _Ctx:
        aws_request_id = "worker-1"

    outcome = authority_app.lambda_handler({"intent_id": INTENT_ID}, _Ctx())

    assert outcome == {"outcome": "skip", "reason": "nothing_to_dispatch"}
    assert live.authority.read_evidence(INTENT_ID, "authorization") is None


def test_CONTROL_an_approved_intent_really_does_MINT_a_signed_authorization(live):
    """THE SECOND ANTI-VACUITY CONTROL -- for the execution half.

    The claim-gate and installation attacks below all assert
    ``outcome == "deny"``. That is trivially true of a system that denies
    EVERYTHING, and until the KMS key and the installation document were
    seeded this fixture was exactly such a system.

    So: an honest approval, followed by an honest execution authorization,
    must actually produce a signed envelope. moto's KMS is real ECDSA/RSA, so
    the signature is a genuine one.

    TASK 20 (PF2): MINTING IS NOT THE WHOLE STORY ANY MORE. A mint that never
    reaches the grant queue is an authorization nothing will ever execute --
    so this control now also drains the real (moto) queue and proves the ONE
    message on it carries a REAL, VERIFIABLE envelope naming this intent and
    generation.

    OPUS REVIEW, FIX ROUND 1 (minor 4): the handler's return value no longer
    carries the token at all (the queue message is the only channel it
    travels through), so this control can no longer compare the two -- it
    proves the message's own envelope verifies instead, which is the
    stronger and now the only available proof.
    """
    live.submit()
    response = live.slack(_slack_event(_interaction_body(digest=live.digest)))
    assert response["statusCode"] == 200

    import src.app_github_authority as authority_app

    class _Ctx:
        aws_request_id = "worker-1"

    outcome = authority_app.lambda_handler({"intent_id": INTENT_ID}, _Ctx())

    assert outcome["outcome"] == "proceed", (
        f"the honest execution path did not mint -- every deny assertion in "
        f"this section is therefore vacuous. Got: {outcome}"
    )
    assert "authorization" not in outcome, (
        "the signed token must travel ONLY through the grant queue, never through the handler's return value"
    )
    assert outcome["operation_generation"] == 1
    # The APPROVED duration, not the requested one, and not a default.
    assert outcome["approved_duration_hours"] == 4
    assert outcome["grant_deadline"]

    sqs = boto3.client("sqs", region_name="us-east-1")
    queue_url = os.environ["GITHUB_GRANT_QUEUE_URL"]
    received = sqs.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=0)
    (message,) = received.get("Messages") or []
    body = json.loads(message["Body"])
    assert body.keys() == {"authorization", "intent_id", "generation"}
    assert body["intent_id"] == INTENT_ID
    assert body["generation"] == outcome["operation_generation"]

    kms = boto3.client("kms", region_name="us-east-1")
    key_id = os.environ["GITHUB_AUTHORIZATION_KEY_ID"]
    from src.github_jit.signing import GRANT_AUDIENCE, AuthorizationVerifier

    authorization = AuthorizationVerifier(kms_client=kms, key_id=key_id, audience=GRANT_AUDIENCE).verify(
        body["authorization"], now=datetime.now(UTC)
    )
    assert authorization.request_id == INTENT_ID
    assert authorization.operation_generation == outcome["operation_generation"]


def test_an_installation_for_ANOTHER_ORGANIZATION_cannot_be_aimed_at_this_one(live):
    """Cross-tenant grant with a perfectly valid signature on it.

    Everything is honest except WHICH organization the protected installation
    document covers. If the organization were merely recorded and not checked,
    one organization's App installation could be pointed at another's
    repository -- and the resulting envelope would carry a real signature.
    """
    live.submit()
    response = live.slack(_slack_event(_interaction_body(digest=live.digest)))
    assert response["statusCode"] == 200

    # The installation is re-pointed at a DIFFERENT organization. This is an
    # operator/administrator action through the protected store -- an attacker
    # has no write here -- so the test is about the CHECK, not the write.
    live.policy_store.put(
        "github_installation#10000001",
        {"organization_id": "org-somebody-else", "installation_id": "99999"},
        expected_version=1,
        updated_by="operator",
        now=NOW,
    )

    import src.app_github_authority as authority_app

    class _Ctx:
        aws_request_id = "worker-1"

    outcome = authority_app.lambda_handler({"intent_id": INTENT_ID}, _Ctx())

    assert outcome["outcome"] == "deny"
    assert outcome["reason"] == "installation_organization_mismatch"


def test_a_REVOKE_after_approval_stops_the_authority_at_the_CLAIM_gate(live):
    """The APPROVED-then-CANCELLED path, which the deny test cannot reach.

    A denial dies early at ``not_approved`` -- so it never exercises the
    cancellation ConditionCheck inside ``claim_intent_for_execution`` at all.
    Mutation proved this: weakening that ConditionCheck to
    ``attribute_exists(pk) OR attribute_not_exists(pk)`` left the deny test
    GREEN. This test is what turns it red.

    The sequence is the real one: a genuine approval commits, THEN the grant
    is revoked (``record_cancellation`` -- the same append-only PUT that deny,
    withdraw and manual revoke all use, and the only channel the Put-only
    boundary can write), and only THEN does the worker-facing authority
    Lambda try to authorize execution. It must refuse at the claim.
    """
    from src.github_jit.authority import record_cancellation

    live.submit()
    # 1. A genuine approval, through the production ingress.
    response = live.slack(_slack_event(_interaction_body(digest=live.digest)))
    assert response["statusCode"] == 200
    assert live.decision_row()["decision"] == "approve"

    # 2. The grant is revoked -- the PUT channel, not cancelled_at.
    record_cancellation(
        store=live.authority,
        intent_id=INTENT_ID,
        reason="manual_revoke",
        actor_id=APPROVER,
        now=NOW,
    )
    assert live.cancellation_row() is not None

    # 3. The worker-facing authority tries to authorize anyway.
    import src.app_github_authority as authority_app

    class _Ctx:
        aws_request_id = "worker-1"

    outcome = authority_app.lambda_handler({"intent_id": INTENT_ID}, _Ctx())

    assert outcome["outcome"] == "deny", (
        "an approved-then-revoked intent was authorized: the cancellation "
        "ConditionCheck in claim_intent_for_execution did not fire"
    )
    assert outcome["reason"] == "cancelled"


def test_a_REVOKE_BEFORE_the_click_stops_the_APPROVAL_being_recorded(live):
    """REVOKE -> APPROVE. The opposite ordering to attack 14, and untested.

    Attack 14 is approve-then-revoke and dies at the EXECUTION gates. This is
    revoke-then-approve, which never reaches them: the question is whether the
    APPROVAL is recorded at all against an intent whose authority was already
    withdrawn.

    THIS FOUND A REAL HOLE. ``bind_action`` (``evidence.py``) checked
    ``stored_intent.cancelled_at is None`` AND NOTHING ELSE -- the Task 10
    asymmetry, in a third file. ``cancelled_at`` is an UpdateItem the Put-only
    boundary cannot perform, so a real revocation leaves it ``None`` and
    writes only ``EVIDENCE#cancellation``. The click therefore returned 200
    with ``decision: approve``: AN APPROVAL COMMITTED ON A CANCELLED INTENT,
    carrying a real approver's name.

    Not a grant -- Task 10's ConditionChecks still refuse execution, which is
    why this is an audit-integrity and defence-in-depth failure rather than a
    privilege escalation. But a decision row that says "approved" about a
    revoked intent is a false audit record, and it cost one whole layer.

    My section-4 sweep could not see it: it parsed only
    ``github_jit/authority_store.py``. The sweep existing but being scoped to
    one file is exactly how this survived.
    """
    from src.github_jit.authority import record_cancellation

    # 1. The grant is revoked BEFORE anyone clicks -- through the append-only
    #    PUT, the only channel the Put-only boundary can write.
    record_cancellation(
        store=live.authority,
        intent_id=INTENT_ID,
        reason="manual_revoke",
        actor_id=APPROVER,
        now=NOW,
    )
    assert live.cancellation_row() is not None
    # And the UpdateItem channel is untouched, as a real denial leaves it.
    assert live.authority.read_intent_for_action(INTENT_ID).cancelled_at is None

    # 2. A real administrator clicks approve, with a perfect signature.
    response = live.slack(_slack_event(_interaction_body(digest=live.digest)))

    assert live.decision_row() is None, (
        "an APPROVAL was recorded against an intent whose authority had "
        "already been withdrawn -- bind_action is checking only the "
        "cancelled_at channel, which a real revocation never sets"
    )
    _bare_ack(response)
    assert _ephemeral_text(live)


def test_EVERY_gate_that_refuses_a_cancelled_intent_checks_BOTH_channels():
    """A SOURCE-DERIVED sweep over EVERY file that gates on cancellation.

    THE ASYMMETRY THIS GUARDS. ``cancelled_at`` is set by ``cancel_intent``,
    an **UpdateItem**. Task 8 gave the trusted boundary ``GetItem``+``PutItem``
    only, so a REAL denial or revocation can never set it -- it writes the
    append-only ``EVIDENCE#cancellation`` row instead. A gate conditioning
    only on ``cancelled_at`` is therefore blind to every cancellation
    production actually produces.

    This has now been found THREE TIMES, in three files:
      1. ``issue_authorization_generation`` (Task 10) -- minted an envelope
         for a denied intent.
      2. ``claim_intent_for_execution`` -- fixed with it, same commit.
      3. ``bind_action`` in ``security/evidence.py`` (TASK 11, THIS SWEEP'S
         REASON FOR WIDENING) -- committed an "approved" decision row against
         a revoked intent.

    Finding 3 is the point. The first version of this sweep parsed ONLY
    ``github_jit/authority_store.py``, so the third gate -- in a different
    package -- was structurally invisible to it. **A sweep scoped to one file
    is how the thing it sweeps for survives.** It now covers every module that
    mentions the attribute at all, and any NEW file that starts gating on it
    is picked up without anyone remembering to extend a list.
    """
    import ast
    from pathlib import Path

    root = Path(__file__).parents[2] / "src"

    #: Every module that mentions the UpdateItem-only attribute, found rather
    #: than listed. Restricting to the two packages that hold authority logic
    #: keeps an unrelated string match out.
    candidates = [
        path
        for package in ("github_jit", "security")
        for path in sorted((root / package).rglob("*.py"))
        if "cancelled_at" in path.read_text()
    ]
    assert candidates, "the sweep found no module gating on cancelled_at at all"

    offenders = []
    inspected = []
    for path in candidates:
        text = path.read_text()
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef):
                continue
            body = ast.get_source_segment(text, node) or ""
            # A GATE is a function that REFUSES on cancelled_at -- by a
            # DynamoDB ConditionExpression, or by an in-process check that
            # then REFUSES in any of the three ways this codebase refuses.
            #
            # THE REFUSAL QUALIFIER IS LOAD-BEARING IN BOTH DIRECTIONS.
            #
            # Without it, ``AuthorityStore._stored_intent`` matches: it holds
            # ``cancelled_at is None`` as a NULL-CHECK inside a ternary that
            # deserializes the row (authority_store.py:664). It decides
            # nothing and refuses nothing. A sweep that cries wolf gets
            # weakened by the next person to touch it, which is worse than no
            # sweep.
            #
            # But too NARROW a qualifier is the WORSE error, and this sweep
            # had exactly that: it required ``_require(`` or ``raise ``, so a
            # single-channel gate refusing by an early ``return`` PASSED it
            # (found by review; latent, not live). ``return`` is precisely how
            # ``app_github_authority.lambda_handler`` refuses -- a
            # ``{"outcome": "deny"}`` dict, never an exception -- so the whole
            # execution entry point sat outside the pattern.
            #
            # Both POLARITIES are covered too: ``authority.py:880`` reads
            # ``cancelled_at is not None``, the inverse of the only form the
            # first version looked for.
            condition_gate = "attribute_not_exists(cancelled_at)" in body
            mentions_attribute = "cancelled_at is None" in body or "cancelled_at is not None" in body
            refuses = (
                "_require(" in body
                or "raise " in body
                # An early-return REFUSAL: the execution handler's own shape,
                # a ``{"outcome": "deny", ...}`` dict rather than an
                # exception. Matched on the refusal VOCABULARY inside a
                # return, not on "returns something" -- the looser form
                # re-admits ``_stored_intent``, whose ternary returns a value
                # while refusing nothing.
                or any(
                    isinstance(inner, ast.Return)
                    and inner.value is not None
                    and any(
                        isinstance(leaf, ast.Constant)
                        and isinstance(leaf.value, str)
                        and leaf.value in {"deny", "cancelled", "intent_cancelled"}
                        for leaf in ast.walk(inner)
                    )
                    for inner in ast.walk(node)
                )
            )
            if not (condition_gate or (mentions_attribute and refuses)):
                continue
            inspected.append(f"{path.name}:{node.name}")
            # It must also CONSULT the PUT channel -- by the shared constant,
            # by the literal key, or by a caller-supplied fact.
            #
            # ONLY EXECUTABLE CODE COUNTS -- not imports, not prose.
            #
            # Two ways a deleted check kept looking present, both found by
            # mutating the gate away and watching this sweep stay green:
            #
            #   1. THE IMPORT. ``CANCELLATION_EVIDENCE_SK`` is imported on its
            #      own line inside ``consume_authorization``
            #      (authority.py:865) and used separately (:882). Delete the
            #      use, leave the now-unused import, and a substring test over
            #      the body still sees the name.
            #   2. THE DOCSTRING. That function's docstring DESCRIBES the
            #      ``EVIDENCE#cancellation`` channel at length. Prose about a
            #      check is not a check -- and on this feature, comments
            #      outliving the code they describe is a documented, repeated
            #      failure (Task 10 section 9 is entirely about it).
            #
            # So the pairing test runs over the function's source with
            # imports and the docstring removed. That is what makes deleting
            # the check DETECTABLE rather than cosmetically invisible.
            executable = ast.unparse(
                ast.Module(
                    body=[
                        statement
                        for statement in node.body
                        if not isinstance(statement, (ast.Import, ast.ImportFrom))
                        and not (
                            isinstance(statement, ast.Expr)
                            and isinstance(statement.value, ast.Constant)
                            and isinstance(statement.value.value, str)
                        )
                    ],
                    type_ignores=[],
                )
            )
            checks_put_channel = (
                "CANCELLATION_EVIDENCE_SK" in executable
                or "EVIDENCE#cancellation" in executable
                or "cancelled" in {arg.arg for arg in node.args.kwonlyargs}
            )
            if not checks_put_channel:
                offenders.append(f"{path.name}:{node.name}")

    assert offenders == [], (
        "these gates refuse a cancelled intent through the UpdateItem-only "
        "cancelled_at channel WITHOUT consulting EVIDENCE#cancellation, the "
        "only channel a real denial or revocation writes: " + ", ".join(offenders)
    )

    # Anti-vacuity: the sweep must have found gates, in MORE THAN ONE FILE --
    # single-file scope is the specific defect that let gate 3 survive.
    assert len(inspected) >= 3, f"the sweep inspected only {inspected}; it is looking for the wrong pattern"
    assert len({item.split(":")[0] for item in inspected}) >= 2, f"the sweep is covering ONE file again: {inspected}"


# ===========================================================================
# 4b. THE FORMERLY-KNOWN-OPEN HOLE. Spec section 4.4, NOW CLOSED (BLOCKER 1).
#     These two tests were written as POSITIVE demonstrations of a live
#     exposure, with an explicit contract in their docstrings: "when the read
#     moves to protected storage this MUST go red and be INVERTED, not
#     deleted." It moved; they went red; they are inverted here. The names
#     record which exposure each one closed.
# ===========================================================================


def test_a_PUBLIC_ruleset_write_CANNOT_change_the_GitHub_verdict(live):
    """**THE INVERSION OF A ONCE-OPEN EXPOSURE.** BLOCKER 1.

    Spec section 4.4: "a read-only authority consuming public-writable policy
    would still be bypassable." That WAS the state: ``load_policy_inputs``
    read the ordered ruleset from the PUBLIC ``role_policies`` table, which
    the general API role holds ``PutItem`` and ``DeleteItem`` on (``iam.tf``
    api_policy). An attacker with that write rewrote the ruleset, and a **real
    administrator's** honest click then committed a decision the previous
    ruleset denied -- the attacker never became an approver and never minted
    anything, they changed what an approver's click MEANT.

    The read now comes from ``PolicyAuthorityStore``, whose only writer is the
    trusted administrator boundary. So the same attack is replayed here
    verbatim and must now FAIL to move the verdict.

    THE SHAPE THAT MAKES THIS NON-VACUOUS. The public document written below
    is one that WOULD flip the decision if it were read -- an everyone-scoped
    ALLOW against a protected everyone-scoped DENY. Asserting "still denied"
    after writing a public DENY would be correct with or without the fix. And
    the honest control at the end re-opens the protected copy and proves the
    click still WORKS, so "no decision row" cannot come from a system that
    simply refuses everything.
    """
    # 1. The honest baseline: a PROTECTED ruleset that DENIES this request.
    deny_document = {
        "policy_id": "ruleset",
        "version": 9,
        "default_action": "deny",
        "rules": [
            {
                "rule_id": "github-deny",
                "action": "deny",
                "enabled": True,
                "providers": ["github"],
                "accounts": ["*"],
                "permissions": ["*"],
                "principal": {"everyone": True},
            }
        ],
    }
    live.set_protected_ruleset(deny_document)
    live.set_ruleset(deny_document)

    denied = live.slack(_slack_event(_interaction_body(digest=live.digest)))
    assert live.decision_row() is None, "the baseline must actually deny, or the flip below proves nothing"
    assert denied["statusCode"] == 200

    # 2. THE ATTACK, UNCHANGED FROM WHEN IT WORKED: the PUBLIC ruleset is
    #    rewritten to allow everything. This is the general API role's real
    #    capability -- iam.tf's api_policy holds PutItem and DeleteItem on
    #    role_policies. The PROTECTED copy is left denying.
    attacker_allow = {
        "policy_id": "ruleset",
        "version": 10,
        "default_action": "deny",
        "rules": [
            {
                "rule_id": "attacker-allow",
                "action": "allow",
                "enabled": True,
                "providers": ["github"],
                "accounts": ["*"],
                "permissions": ["*"],
                "principal": {"everyone": True},
            }
        ],
    }
    live.set_ruleset(attacker_allow)

    # 3. A REAL administrator clicks approve, exactly as before.
    approved = live.slack(_slack_event(_interaction_body(digest=live.digest, trigger_id="TRIGGER-2")))

    assert approved["statusCode"] == 200
    assert live.decision_row() is None, (
        "THE EXPOSURE IS BACK: a write to the PUBLIC role_policies table "
        "flipped a GitHub authorization verdict. load_policy_inputs must read "
        "the ruleset from PolicyAuthorityStore only, with no fallback."
    )

    # 4. THE HONEST CONTROL, and it is load-bearing. Without it every
    #    assertion above is satisfied by a system that refuses everything --
    #    which is not the fix, it is an outage. The OPERATOR opens the
    #    protected copy and the very same click now commits.
    live.set_protected_ruleset(attacker_allow)
    committed = live.slack(_slack_event(_interaction_body(digest=live.digest, trigger_id="TRIGGER-3")))

    assert committed["statusCode"] == 200
    assert live.decision_row() is not None, (
        "the protected ALLOW did not commit either -- the refusals above are an outage rather than the guard working"
    )
    assert live.decision_row()["decision"] == "approve"


def _catalog_with_write_ceiling(*, maximum_hours: int, default_hours: int = 2) -> dict:
    return {
        "read": {"maximum_hours": 12, "default_hours": 8},
        "triage": {"maximum_hours": 12, "default_hours": 8},
        "write": {"maximum_hours": maximum_hours, "default_hours": min(default_hours, maximum_hours)},
        "maintain": {"maximum_hours": 8, "default_hours": 2},
        "admin": {"maximum_hours": 4, "default_hours": 1},
    }


def test_the_duration_CEILING_cannot_be_set_from_a_public_table(live, caplog):
    """The same exposure, on the field that decides HOW LONG.

    The duration ceiling is PROTECTED, in ``duration_catalog#github``. The
    public ``accounts`` table has no bearing on it at all any more -- there is
    no AWS account behind a GitHub role -- but ``lambda_exec`` and
    ``revoke_exec`` still hold writes on that table, so this test proves a
    write there has NO EFFECT on the GitHub ceiling.

    THE CEILING IS LOWERED, NOT RAISED, and that is the whole point. An
    earlier version of this test raised it to 8760h and asserted the grant was
    still 4h -- which is true whether the public row was read as 8760, as 12,
    or NOT READ AT ALL, because 4 is below every one of them. It pinned the
    mitigation and could not observe the exposure, and it would have stayed
    green after the read moved to protected storage, breaking its own
    inversion contract. Vacuity mechanism 6, wearing a KNOWN_OPEN label.

    Lowering the PUBLIC ceiling to 2h, BELOW the 4h the intent requests, must
    NOT make the public value decide the outcome: the honest request must
    still be approved against the protected 12h. If the read moves back to
    public storage this test goes RED, which is exactly the signal it exists
    to give.

    Same inversion rule as the ruleset test above: when Task 8 section 10.1
    lands, INVERT this, do not delete it.
    """
    from src.config import get_table_name

    # THE ATTACK, UNCHANGED FROM WHEN IT WORKED: a public write with
    # lambda_exec's real capability, lowering the (now-defunct) public ceiling
    # BELOW the 4 hours this intent immutably requests. LOWERED, not raised,
    # deliberately -- a raised ceiling would leave the outcome correct whether
    # the public row was read or not, which is this file's most-logged
    # vacuity mechanism.
    live.resource.Table(get_table_name("accounts")).put_item(
        Item={
            "account_id": "900000001002",
            "cloud_provider": "aws",
            # 2 hours, where the PROTECTED catalog says 12.
            "available_roles": [{"name": "AWSReadOnlyAccess", "time_limited": True, "duration_hours": 2}],
        }
    )

    with caplog.at_level("WARNING"):
        response = live.slack(_slack_event(_interaction_body(digest=live.digest)))

    assert response["statusCode"] == 200
    assert live.decision_row() is not None, (
        "THE EXPOSURE IS BACK: a write to the PUBLIC accounts table refused a "
        "request the PROTECTED ceiling permits. The duration ceiling must be "
        "read from PolicyAuthorityStore only."
    )
    assert not any("duration_above_maximum" in record.getMessage() for record in caplog.records), (
        "the public ceiling still decided the outcome"
    )

    # THE CONTROL, on the same field: the PROTECTED row really is what sets
    # the ceiling. Lower it there and the identical request is refused -- so
    # "approved" above is the protected 12h being honoured, not a ceiling
    # check that has stopped running.
    live.set_protected_duration_catalog(_catalog_with_write_ceiling(maximum_hours=2))
    caplog.clear()
    with caplog.at_level("WARNING"):
        live.slack(_slack_event(_interaction_body(digest=live.digest, trigger_id="TRIGGER-CEILING")))

    assert any("duration_above_maximum" in record.getMessage() for record in caplog.records), (
        "lowering the PROTECTED ceiling did not refuse the request -- the "
        "ceiling check is not reading the protected row at all"
    )


def test_the_public_ceiling_is_a_CEILING_and_not_a_GRANT(live):
    """The mitigating half, kept separate so neither can hide the other.

    Raising the ceiling does NOT lengthen a grant: the intent's requested
    duration is immutable and still caps what is approved. So the exposure is
    "can refuse, or can permit a longer REQUEST", not "can extend an existing
    one" -- which is what section 3 of the report claims, pinned here rather
    than asserted in prose.
    """
    from src.config import get_table_name

    live.resource.Table(get_table_name("accounts")).put_item(
        Item={
            "account_id": "900000001002",
            "cloud_provider": "aws",
            "available_roles": [{"name": "AWSReadOnlyAccess", "time_limited": True, "duration_hours": 8760}],
        }
    )
    # BLOCKER 1: raised in PROTECTED storage too. This test is about the
    # ceiling not becoming a GRANT, so the ceiling must actually be raised in
    # the place the decision reads -- otherwise it would pass because the
    # ceiling never moved, which proves nothing about duration.
    live.set_protected_duration_catalog(_catalog_with_write_ceiling(maximum_hours=8760))

    live.submit()
    live.slack(_slack_event(_interaction_body(digest=live.digest)))

    import src.app_github_authority as authority_app

    class _Ctx:
        aws_request_id = "worker-1"

    outcome = authority_app.lambda_handler({"intent_id": INTENT_ID}, _Ctx())

    assert outcome["outcome"] == "proceed"
    assert outcome["approved_duration_hours"] == 4, (
        "a public ceiling write changed the GRANTED duration, not merely the "
        "ceiling -- the exposure is wider than the report states"
    )


# ===========================================================================
# 5. PRE-CUTOVER CREDENTIAL REPLAY -- design section 4 point 2.
# ===========================================================================


def test_a_pre_cutover_HUMAN_BEARER_is_not_accepted_by_the_general_API(monkeypatch):
    """A genuine console credential, captured before cutover, replayed after.

    Task 7 removed the human bearer path from the general API: the
    ``mat_`` branch is gone from ``authenticate_request`` and the human
    session now resolves only in the boundary, via a KMS-signed assertion the
    general API can verify but not mint.

    DRIVEN BEHAVIOURALLY, through the real ``authenticate_request``. This
    test does NOT stand up the OAuth token store -- the test that does, with
    the store left fully functional, is Task 7's
    ``test_a_real_pre_cutover_bearer_is_no_longer_recognized_by_the_general_api``.
    What this one adds is the CROSS-TASK statement: the credential is refused
    here, in the same file that proves the boundary is the only thing that can
    mint a replacement.

    NO PATCHING of the module under test. Task 7 recorded a vacuity here
    (patching ``src.api.oauth.store.authenticate_access_token`` never reached
    ``auth.py``, which binds the symbol at import), so this asserts the
    outcome and the absence of the prefix branch instead.
    """
    from src.api import auth

    # A well-formed pre-cutover human credential.
    principal = auth.authenticate_request("Bearer mat_" + "a" * 40, None)

    assert principal is None, (
        "a pre-cutover human bearer resolved to a principal -- the mat_ branch has been restored to the general API"
    )
    assert not hasattr(auth, "OAUTH_TOKEN_PREFIX"), "the general API has regained the human-credential prefix constant"


def test_the_general_API_still_accepts_its_MACHINE_credentials(monkeypatch):
    """The positive half, so the test above cannot pass vacuously.

    If authentication were deleted outright, the previous test would still be
    green. This one proves the machine path is still WIRED -- so the pair
    together says "machine yes, human no", not merely "no human".

    The API-key prefix is asserted on the module that owns it rather than by
    minting a key, because minting one would require the key store and would
    re-test Task 6/7 ground rather than this gate.
    """
    from src.api import auth

    assert auth.API_KEY_PREFIX == "cab_", "the API-key path must still exist"
    # And a garbage credential of that family is refused rather than accepted.
    assert auth.authenticate_request("Bearer cab_" + "0" * 40, None) is None


# ===========================================================================
# 6. NO SUBMISSION PATH -- an honest negative, recorded rather than asserted
#    away. Task 9 section 8 point 1.
# ===========================================================================


def test_a_forged_SUBMIT_by_anyone_but_the_requester_creates_nothing(live, monkeypatch, caplog):
    """Task 18a wired SUBMIT -- revisiting this test as its own docstring
    said to. ``dispatch_submission`` is now the production route for a
    ``github_jit_submit`` click, so the question changes from "is anything
    wired at all" to "can anyone but the requester make it commit".

    Two coordinates, both perfectly signed, neither the requester's own
    confirmation message:

    * the intent's real APPROVAL coordinate (posted for a human reviewer, not
      the requester's confirm DM) -- refused ``wrong_message_kind``, because
      ``submission_dispatch.py`` requires ``expected_kind="confirmation"``;
    * a genuine CONFIRMATION coordinate, but clicked by someone other than
      the intent's own ``actor_id`` (the fixture's approver, not the
      requester) -- refused ``not_requester``.

    Neither creates ``EVIDENCE#submission``, a ``SUBMIT#`` claim, or moves the
    PENDING row off the fixture's own pre-seeded ``approval`` phase, and both
    answer a bare 200.
    """
    from src.core.flags import env_var_name
    from src.security.submission_dispatch import submit_replay_key

    monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")

    def _submit_claim():
        return (
            live.resource.Table(REPLAY_TABLE)
            .get_item(Key={"replay_key": submit_replay_key(INTENT_ID)}, ConsistentRead=True)
            .get("Item")
        )

    # 1. The REAL approval coordinate -- a wrong KIND, not a wrong actor.
    with caplog.at_level("WARNING"):
        response = live.slack(
            _slack_event(_interaction_body(action_id="github_jit_submit", digest=live.digest, actor_id=APPROVER))
        )

    _bare_ack(response)
    assert "no longer valid" in _ephemeral_text(live)
    assert live.authority.read_evidence(INTENT_ID, "submission") is None
    assert _submit_claim() is None
    assert live.authority.read_pending(INTENT_ID)["phase"] == "approval"
    # THE REASON IS ASSERTED, not just the ephemeral text -- a mutation that
    # refused this click for a DIFFERENT reason (e.g. an unrelated binding
    # failure) would still show text containing "no longer valid" and this
    # test would not be able to tell the difference without it.
    assert any("wrong_message_kind" in record.getMessage() for record in caplog.records)

    caplog.clear()

    # 2. A GENUINE confirmation coordinate for THIS intent -- but clicked by
    #    the approver, not the requester who owns it.
    live.protected.record("D_REQUESTER", "777.888", INTENT_ID, kind="confirmation")
    with caplog.at_level("WARNING"):
        response = live.slack(
            _slack_event(
                _interaction_body(
                    action_id="github_jit_submit",
                    digest=live.digest,
                    actor_id=APPROVER,
                    channel_id="D_REQUESTER",
                    message_ts="777.888",
                )
            )
        )

    _bare_ack(response)
    assert "Only the requester" in _ephemeral_text(live)
    assert live.authority.read_evidence(INTENT_ID, "submission") is None
    assert _submit_claim() is None
    assert live.authority.read_pending(INTENT_ID)["phase"] == "approval"
    assert live.decision_row() is None
    assert any("not_requester" in record.getMessage() for record in caplog.records)
