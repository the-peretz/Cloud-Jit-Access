"""TASK 26: THE WHOLE DECISION FLOW, EVERY HOP, ONE MOTO CONTEXT.

Boundary ack -> follow-up composer F -> authority A -> grant queue -> worker
-> broker -> GitHub -> F. Every task from 1 through 25 built one hop of this
chain against its own harness; this file is the integration proof that the
hops actually line up -- the row one process writes is the row the next
process reads, under the SAME moto context, with no shortcuts taken between
them.

WHAT IS FAKED, and only this: the requester resolver, the policy inputs
(``load_inputs``), the repository-name reader and the approval-channel reader
in the boundary's submit ``Deps`` (Slack, SSM and policy storage are not under
test; ``create_request``, the entitlement read and the metadata minter are
real), the two broker Lambda invokes (``LaneLambda``,
reused from ``test_end_to_end.py``), the GitHub HTTP transport
(``RouteOpener``, reused from ``test_grant.py``), and the "self-invoke"
Lambda boundary itself -- a single ``FakeLambda`` that QUEUES every
``Event`` invoke made anywhere in the flow (the boundary's own self-invoke of
F, the authority's nudge of F, the grant worker's nudge of F) and dispatches
them only when ``flow.drain_invokes()`` is called. A synchronous dispatch
would recurse forever (ack -> F -> A -> nudge F -> ...), so the queue/drain
split is what makes the chain observable one hop at a time.

Everything else -- DynamoDB (authority, audit, entitlements, catalog,
replay, protected messages, policy authority), KMS (the signer/verifier),
and SQS (the grant queue) -- is real, under one ``moto`` context, using the
SAME table names production's ``TABLE_DEFAULTS`` resolve to (the config
table is the one exception: ``tests/conftest.py`` overrides its name process-
wide, so it is created under WHATEVER ``get_table_name("config")`` actually
resolves to, never a hardcoded default), so the boundary's stores and the
worker's stores and the authority's stores are all the SAME tables rather
than three test doubles that happen to agree.
"""

from __future__ import annotations

import json
import urllib.parse
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws

from src import app_github_reconcile
from src.github_jit import pending as pending_mod
from src.github_jit.authority_store import AuthorityStore
from src.github_jit.catalog import CatalogStore, SnapshotLayout
from src.github_jit.entitlement_store import EntitlementStore
from src.github_jit.models import VerifiedGitHubIdentity
from src.github_jit.org_config import GitHubOrganization, OrganizationConfig
from src.security.deadline import HANDLER_BUDGET_SECONDS, Deadline
from src.security.evidence import intent_digest
from src.security.protected_messages import ProtectedMessageStore
from src.security.slack_gateway import SlackGateway
from src.security.slack_rendering import STATUS_TEXT
from src.security.store import EvidenceReplayStore
from src.security.view_submission_identity import VIEW_CLAIM_LEASE_SECONDS, view_claim_key

# REUSED, NOT REBUILT -- test_end_to_end.py's own docstring states the
# discipline this file follows too: these harnesses/helpers already wire the
# real stores, the real signer/verifier and the real catalog against moto,
# and a fresh definition here would be a second "what production looks like"
# free to drift from the one the stage tests pin.
from tests.github_jit.policy_fixtures import allow_all_inputs
from tests.github_jit.test_end_to_end import GRANT_BROKER, REVOKE_BROKER, LaneLambda
from tests.github_jit.test_grant import (
    ORG_ID,
    ORG_LOGIN,
    REPO_ID,
    REPO_NAME,
    REPO_NODE_ID,
    GH_LOGIN,
    GH_USER_ID,
    RouteOpener,
    _collaborators_page,
    _direct_edge,
    _json,
    _permission_route,
    _put_route,
    _repo_payload,
    _repo_route,
    _saml_page,
)
from tests.security.test_decision_dispatch import (
    SIGNING_SECRET,
    WORKSPACE,
    _signed_interaction_event,
)
from tests.security.test_github_authority_attack_paths import _sign
from tests.security.test_github_followup import _ScriptedSlack
from tests.security.test_slack_boundary import _slack_event

AUTHORITY_TABLE = "CloudAccess-GitHubAuthority"
AUDIT_TABLE = "CloudAccess-GitHubAuthorityAudit"
ENTITLEMENT_TABLE = "CloudAccess-GitHubEntitlements"
CATALOG_TABLE = "CloudAccess-GitHubCatalog"
REPLAY_TABLE = "CloudAccess-EvidenceReplay"
PROTECTED_TABLE = "CloudAccess-ProtectedMessages"
POLICY_TABLE = "CloudAccess-PolicyAuthority"
SCHEDULE_GROUP = "cloud-access-bot"
GRANT_QUEUE_NAME = "cloud-access-bot-github-grant"
SCHEDULER_ROLE_ARN = "arn:aws:iam::123456789012:role/cloud-access-bot-github-expiry-scheduler"
REVOKE_QUEUE_ARN = "arn:aws:sqs:us-east-1:123456789012:cloud-access-bot-github-revoke"

BOUNDARY_FUNCTION_NAME = "cloud-access-bot-slack-boundary"
AUTHORITY_FUNCTION_NAME = "cloud-access-bot-github-authority"

REQUESTER = "U_REQUESTER"
#: The corporate email the `VerifiedGitHubIdentity` built below is bound to
#: (matches `identities[0].name_id` in `publish_snapshots`). Named so the
#: email-strict `_inputs` stub and every `create_request` call agree on the
#: one value that must resolve an active identity.
REQUESTER_EMAIL = "alice@acme.example"
SECOND_ADMIN = "U_APPROVER"
APPROVAL_CHANNEL = "C0APPROVALS1"
INSTALLATION_ID = "82000002"
API_APP_ID = "A_CLOUDACCESS"
FORM_VIEW_ID = "V_FLOW"

DRAIN_CAP = 200


class _Ctx:
    """A minimal Lambda context: only `aws_request_id` is read (the
    authority's dispatch-lease owner; the grant worker's `worker_id`)."""

    def __init__(self, request_id: str):
        self.aws_request_id = request_id

    def get_remaining_time_in_millis(self):
        return 25_000


class Flow:
    """One moto context wired for the WHOLE chain: boundary ack, F, A, the
    grant queue, the grant worker, the broker, GitHub, and back to F.

    Every store is built ONCE and shared by every hop -- the point of this
    file. The three Lambda-invoke seams (the boundary's own self-invoke of
    F, the authority's `followup_nudge.nudge` call in its `finally`, and the
    grant worker's own `followup_nudge.nudge` call) all resolve to ONE
    `FakeLambda` that queues `Event` invokes rather than dispatching them
    inline -- a synchronous dispatch would recurse (ack -> F -> A -> nudge F
    -> ...) forever.
    """

    def __init__(self, monkeypatch):
        self.monkeypatch = monkeypatch
        # Every handler deadline built while this fixture is live runs on a FROZEN clock. The clicks enter through
        # `lambda_handler`, which anchors its deadline to the real `time.monotonic()`, so on a stalled runner the
        # 2.5 s budget went on moto and the floors answered "Busy, please click again." instead of the outcome.
        real_start = Deadline.start.__func__
        monkeypatch.setattr(
            Deadline,
            "start",
            classmethod(
                lambda cls, received_at=None, *, clock=None, budget_seconds=HANDLER_BUDGET_SECONDS: real_start(
                    cls, 0.0, clock=lambda: 0.0, budget_seconds=budget_seconds
                )
            ),
        )
        # `datetime.now(UTC)` is read by the real clock in three places
        # downstream of the ack path (the boundary's own `_now()`, the
        # authority Lambda's `datetime.now(UTC)`, and the grant worker's own
        # `datetime.now(UTC)`), so every durable timestamp this fixture
        # seeds is anchored to ONE real "now" captured HERE, at construction
        # -- never a fixed historical constant like test_grant.py's `NOW`,
        # and never a module-import-time constant either (a long-running
        # test session could then seed timestamps stale relative to the
        # clock these handlers actually read) -- or the 24h confirm window /
        # 48h approval window would already be expired by the time a real
        # clock read reaches them.
        self.now = datetime.now(UTC)
        self._request_counter = 0
        self._dispatch_names: list[str] = []

        from src.handlers.github_jit import _entitlement_store

        # `_entitlement_store` is an `@lru_cache` keyed on (table, region) --
        # cleared at CONSTRUCTION too, not only teardown, so a stale entry
        # left by an earlier test in the same process (which cached a
        # `boto3.resource` bound to a moto context that has since torn down)
        # can never leak into this fresh one.
        _entitlement_store.cache_clear()

        self._create_tables()
        self._seed_env()

        self.authority = AuthorityStore(
            table_name=AUTHORITY_TABLE, audit_table_name=AUDIT_TABLE, region_name="us-east-1"
        )
        self.replay = EvidenceReplayStore(
            table_name=REPLAY_TABLE,
            region_name="us-east-1",
            dynamodb_resource=self._resource,
            dynamodb_client=self._client,
        )
        self.protected = ProtectedMessageStore(table=self._resource.Table(PROTECTED_TABLE))
        self.entitlements = EntitlementStore(table_name=ENTITLEMENT_TABLE, region_name="us-east-1")
        # A sweep has reported a clean backlog, which dispatch requires.
        self.entitlements.publish_cleanup_status(overdue_count=0, now=datetime.now(UTC))
        self.catalog = CatalogStore(table_name=CATALOG_TABLE, region_name="us-east-1")

        from src.security.policy_authority import PolicyAuthorityStore

        self.policy_store = PolicyAuthorityStore(table_name=POLICY_TABLE, region_name="us-east-1")

        self.slack = _ScriptedSlack()
        self.gateway = SlackGateway(slack_client=self.slack, protected_store=self.protected)

        kms = boto3.client("kms", region_name="us-east-1")
        self.kms = kms
        self.key_id = kms.create_key(KeyUsage="SIGN_VERIFY", KeySpec="RSA_4096")["KeyMetadata"]["KeyId"]
        self.monkeypatch.setenv("GITHUB_AUTHORIZATION_KEY_ID", self.key_id)

        sqs = boto3.client("sqs", region_name="us-east-1")
        self.sqs = sqs
        self.queue_url = sqs.create_queue(QueueName=GRANT_QUEUE_NAME)["QueueUrl"]
        self.monkeypatch.setenv("GITHUB_GRANT_QUEUE_URL", self.queue_url)

        self.fake_lambda = _FakeSelfInvokeLambda(self)

        self._seed_policy_inputs()
        self._wire_boundary()
        self._wire_authority()
        self._wire_grant_worker()

        self.intent_id: str | None = None
        self.confirm: tuple[str, str] | None = None
        self.approval: tuple[str, str] | None = None
        #: The buttonless receipt's ts as POSTED, whether or not its coordinate
        #: was recorded; `requester_dms` leaves it out so it counts outcome DMs only.
        self.receipt_ts: str | None = None
        self._requires_human = False
        self._real_minter = None

    # -- setup ---------------------------------------------------------------

    def _create_tables(self) -> None:
        self._client = boto3.client("dynamodb", region_name="us-east-1")
        self._resource = boto3.resource("dynamodb", region_name="us-east-1")

        self._client.create_table(
            TableName=AUTHORITY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
                {
                    "AttributeName": pending_mod.PENDING_INDEX_HASH[0],
                    "AttributeType": pending_mod.PENDING_INDEX_HASH[1],
                },
                {
                    "AttributeName": pending_mod.PENDING_INDEX_RANGE[0],
                    "AttributeType": pending_mod.PENDING_INDEX_RANGE[1],
                },
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": pending_mod.PENDING_INDEX_NAME,
                    "KeySchema": [
                        {"AttributeName": pending_mod.PENDING_INDEX_HASH[0], "KeyType": "HASH"},
                        {"AttributeName": pending_mod.PENDING_INDEX_RANGE[0], "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "KEYS_ONLY"},
                }
            ],
        )
        for name in (AUDIT_TABLE,):
            self._client.create_table(
                TableName=name,
                BillingMode="PAY_PER_REQUEST",
                KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
                AttributeDefinitions=[
                    {"AttributeName": "pk", "AttributeType": "S"},
                    {"AttributeName": "sk", "AttributeType": "S"},
                ],
            )
        self._client.create_table(
            TableName=ENTITLEMENT_TABLE,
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
        self._client.create_table(
            TableName=CATALOG_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
            ],
        )
        self._client.create_table(
            TableName=REPLAY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "replay_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "replay_key", "AttributeType": "S"}],
        )
        self._client.create_table(
            TableName=PROTECTED_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "message_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "message_key", "AttributeType": "S"}],
        )
        self._client.create_table(
            TableName=POLICY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "authority_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "authority_key", "AttributeType": "S"}],
        )
        # `CONFIG_TABLE` is preset by tests/conftest.py (`"test-config"`),
        # directly on `os.environ` rather than via `monkeypatch` -- it
        # persists for the whole process, so the table is created under
        # WHATEVER `get_table_name("config")` actually resolves to, never a
        # hardcoded name that would silently miss it (ResourceNotFoundException
        # on the very first `set_config_value` below, which is how this was
        # first discovered).
        from src.config import get_table_name

        self._client.create_table(
            TableName=get_table_name("config"),
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "config_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "config_key", "AttributeType": "S"}],
        )
        boto3.client("scheduler", region_name="us-east-1").create_schedule_group(Name=SCHEDULE_GROUP)

        from src.services.dynamo import reset_dynamodb, set_config_value

        # `_get_dynamodb()` caches a `boto3.resource` at module scope -- a
        # STALE resource built by an earlier test (in this process, before
        # THIS moto context existed) would 404 against these fresh tables.
        # Reset here (construction) and in teardown (the isolation fixture
        # below), matching `src.config.reset_config`/`kill_switches.reset_
        # cache`'s own test-hook contract.
        reset_dynamodb()
        set_config_value("approval_channel", APPROVAL_CHANNEL)

    def _seed_env(self) -> None:
        mp = self.monkeypatch
        mp.setenv("SLACK_WORKSPACE_ID", WORKSPACE)
        mp.setenv("AWS_LAMBDA_FUNCTION_NAME", BOUNDARY_FUNCTION_NAME)
        mp.setenv("GITHUB_AUTHORITY_FUNCTION_NAME", AUTHORITY_FUNCTION_NAME)
        # `followup_nudge.nudge` (the authority's and the grant worker's own
        # re-invoke of F, in their `finally`/post-delivery steps) reads THIS
        # var to resolve F's function name -- never
        # `GITHUB_AUTHORITY_FUNCTION_NAME`/`AWS_LAMBDA_FUNCTION_NAME`. Its
        # REAL body now runs (see `_wire_authority`'s own note): only the
        # `boto3.client("lambda")` construction inside it is redirected.
        mp.setenv("SLACK_GATEWAY_FUNCTION_NAME", BOUNDARY_FUNCTION_NAME)
        mp.setenv("AWS_REGION", "us-east-1")
        mp.setenv("POLICY_AUTHORITY_TABLE", POLICY_TABLE)
        mp.setenv("GITHUB_ENTITLEMENTS_TABLE", ENTITLEMENT_TABLE)
        mp.setenv("GITHUB_CATALOG_TABLE", CATALOG_TABLE)
        mp.setenv("GITHUB_AUTHORITY_TABLE", AUTHORITY_TABLE)
        mp.setenv("GITHUB_AUTHORITY_AUDIT_TABLE", AUDIT_TABLE)
        mp.setenv("EVIDENCE_REPLAY_TABLE", REPLAY_TABLE)
        mp.setenv("GITHUB_ORGANIZATIONS", f"{ORG_ID}:{ORG_LOGIN}")
        mp.setenv("GITHUB_REVOKE_QUEUE_ARN", REVOKE_QUEUE_ARN)
        mp.setenv("GITHUB_EXPIRY_SCHEDULER_ROLE_ARN", SCHEDULER_ROLE_ARN)
        mp.setenv("GITHUB_GRANT_BROKER_FUNCTION_NAME", GRANT_BROKER)

        # The three rollout flags this flow needs, ALL on -- flipped
        # individually by the tests that need one off (the paused-granting
        # scenario turns only FLAG_GITHUB_JIT_GRANT_ENABLED off).
        for name in ("accept_requests", "workers_enabled", "grant_enabled"):
            mp.setenv(f"FLAG_GITHUB_JIT_{name.upper()}", "true")

    def set_flag(self, env_var: str, value: str) -> None:
        self.monkeypatch.setenv(env_var, value)

    def _seed_policy_inputs(self) -> None:
        """The protected installation document -- ``resolve_installation``
        (the authority's own last gate before signing) reads it live on
        every dispatch; without it every manual/auto approval stalls at
        ``installation_unconfigured`` and F is never re-invoked before its
        own 10-minute push-out, which the drain cap would catch as a hang
        rather than explain."""
        self.policy_store.put(
            f"github_installation#{ORG_ID}",
            {"organization_id": ORG_ID, "installation_id": INSTALLATION_ID},
            expected_version=None,
            updated_by="test-fixture",
            now=self.now,
        )

    def _inputs(self, *, requires_human: bool, requester_email: str | None = None):
        """The allow-everything policy bundle `load_policy_inputs` is
        monkeypatched to return, for BOTH `create_request` (SUBMIT-time) and
        the authority's own execution-time re-evaluation. Email-strict: only
        `REQUESTER_EMAIL` resolves an active identity (see
        ``tests.github_jit.policy_fixtures.allow_all_inputs``), so a stub that
        ignores its own argument cannot hide a caller passing the wrong one."""
        return allow_all_inputs(
            policy_store=self.policy_store,
            requires_human=requires_human,
            requester_email=requester_email,
            expected_email=REQUESTER_EMAIL,
            repository_id=REPO_ID,
            now=self.now,
        )

    # -- the invoke seams ------------------------------------------------------

    def _wire_boundary(self) -> None:
        import src.app_identity_boundary as boundary

        mp = self.monkeypatch
        mp.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})
        mp.setattr(boundary, "_get_gateway", lambda: self.gateway)
        mp.setattr(boundary, "_get_ack_lambda_client", lambda: self.fake_lambda)

        def _fake_get_decision_stores(*, bounded=False):
            return {
                "authority_store": self.authority,
                "replay_store": self.replay,
                "policy_authority": self._approver_policy(),
                "protected_store": self.protected,
                "request_policy": self._request_policy(),
                "view_claim_store": EvidenceReplayStore(
                    table_name=REPLAY_TABLE, region_name="us-east-1", lease_seconds=VIEW_CLAIM_LEASE_SECONDS
                ),
            }

        mp.setattr(boundary, "_get_decision_stores", _fake_get_decision_stores)
        mp.setattr(boundary, "_ack_gateway", lambda deadline: self.gateway)
        mp.setattr(boundary, "_get_ack_verify_gateway", lambda: self.gateway)

        # Every `boundary_deps()` caller on the boundary (the provider-selection
        # render, the modal submit, F's `read_repository_name`) gets ONE full
        # bundle. Only the seams that need Slack or SSM are replaced; the minter
        # is production's own closure, so the metadata a render mints is what
        # the submit verifies.
        import src.handlers.github_jit as github_jit_handlers

        self._production_boundary_deps = github_jit_handlers.boundary_deps
        mp.setattr(github_jit_handlers, "boundary_deps", lambda **_: self._submit_deps())

        # `_followup_deps._invoke_authority` (F's own re-invoke of A) now
        # goes through `_get_ack_lambda_client()` too (final wave, group D,
        # Task 26 parked item) -- the SAME cached, bounded client
        # `_invoke_authority_if_budget_allows` (the ack path's own authority
        # invoke) already uses, patched above (line ~428) to `self.fake_lambda`.
        # No separate seam is needed any more: a prior version of this
        # method patched `src.security.deadline.invoke_event` at the module
        # level instead, to route around `_invoke_authority` building a
        # fresh, real (and here 404-ing) `boto3.client("lambda")` per call --
        # that workaround is gone now that production itself reuses the
        # already-faked getter.

    def _approver_policy(self):
        from src.security.decision_dispatch import ApproverPolicy
        from src.security.policy_authority import ADMIN_USERS_KEY

        existing = self.policy_store.read_optional(ADMIN_USERS_KEY)
        if existing is None:
            self.policy_store.seed_baseline(
                ADMIN_USERS_KEY, [SECOND_ADMIN], source="inventory", reviewed_by="alexm", now=self.now
            )
        return ApproverPolicy(self.policy_store)

    def _request_policy(self):
        from src.github_jit.authority import GitHubRequestPolicy

        # `load_inputs=`, NOT a prebuilt static `inputs=` bundle. A static
        # bundle ignores whatever email SUBMIT re-evaluation reads back from
        # the STORED evaluation row -- which is exactly how bug 2 (no
        # `requester_email` ever reached `create_request`, so the row stored
        # `""`) could pass creation and then pass its own SUBMIT re-check too:
        # a fixed bundle that already has `group_ids={"g1"}` never notices the
        # email argument was empty. `load_inputs=` routes through the SAME
        # email-strict `_inputs` this harness's `create_request` calls do, so
        # a request whose stored email is wrong or empty now fails HERE with
        # `requester_inactive`, not silently.
        def _load_inputs(*, role, requester_email):
            del role
            return self._inputs(requires_human=self._requires_human, requester_email=requester_email)

        return GitHubRequestPolicy(store=self.authority, load_inputs=_load_inputs)

    def _wire_authority(self) -> None:
        from src.github_jit import followup_nudge

        mp = self.monkeypatch
        mp.setattr(
            "src.github_jit.inputs.load_policy_inputs",
            lambda *, role, requester_email: self._inputs(
                requires_human=self._requires_human, requester_email=requester_email
            ),
        )

        # `followup_nudge.nudge`'s REAL BODY now runs (its own module
        # docstring's "CALL STYLE" note is exactly why this is safe to patch
        # at ONE seam: every caller -- the authority's `finally`, the grant
        # worker's post-delivery step -- goes through `followup_nudge.nudge`
        # by module attribute, never a direct import of the function, so
        # patching THIS module's `boto3` name reaches all of them). Only the
        # client CONSTRUCTION is redirected, onto the SAME queueing
        # `FakeLambda` every other invoke seam uses -- `nudge`'s own
        # `Qualifier="live"`/`InvocationType="Event"`/action-shape are real,
        # unpatched code, and the fake asserts on exactly those fields.
        # `followup_nudge`'s module-level `boto3` name is swapped for a
        # stand-in whose `.client(...)` returns the shared fake -- NOT the
        # real `boto3` module's own `.client` attribute, which every other
        # seam in this fixture (`boto3.client("scheduler", ...)`, etc.)
        # still needs to work normally.
        class _StubBoto3:
            @staticmethod
            def client(*_a, **_k):
                return self.fake_lambda

        mp.setattr(followup_nudge, "boto3", _StubBoto3())

    def _wire_grant_worker(self) -> None:
        import src.app_github_grant as grant_module

        # The BROKER invoke (a synchronous RequestResponse call the grant
        # worker actually waits on) is a REAL cross-function boundary --
        # `LaneLambda`, never the queueing self-invoke `FakeLambda`, which
        # only understands `Event`. Reset to a fresh healthy lane before
        # every request; `github_put_times_out`/individual tests may replace
        # `self.broker_lane` with a differently-scripted one.
        self.broker_lane = LaneLambda(
            responses={GRANT_BROKER: self._grant_broker_response(), REVOKE_BROKER: self._revoke_broker_response()}
        )
        # The GitHub HTTP transport the grant worker's `execute_grant` calls
        # through -- `app_github_grant.lambda_handler` never passes `opener`
        # itself, but forwards every key in `_build_clients()`'s dict via
        # `**clients`, so `"opener"` here reaches `execute_grant` the same
        # way `"lambda_client"` does. Defaults to a route script that lands
        # the grant cleanly; `github_put_times_out` overwrites it.
        self.grant_opener = self._default_grant_opener()

        def _clients():
            return {
                "config": self._grant_config(),
                "verifier": self._verifier(),
                "authority_store": self.authority,
                "entitlement_store": self.entitlements,
                "catalog_store": self.catalog,
                "lambda_client": self.broker_lane,
                "scheduler_client": boto3.client("scheduler", region_name="us-east-1"),
                "broker_function_name": GRANT_BROKER,
                "organization_logins": {ORG_ID: ORG_LOGIN},
                "admit_organization": lambda org: None if org == ORG_ID else "organization_not_configured",
                "revoke_queue_arn": REVOKE_QUEUE_ARN,
                "scheduler_role_arn": SCHEDULER_ROLE_ARN,
                "opener": self.grant_opener,
            }

        self.monkeypatch.setattr(grant_module, "_build_clients", _clients)

    def _grant_broker_response(self) -> dict:
        return {
            "outcome": "issued",
            "token": "ghs_grantlane",
            "expires_at": (self.now + timedelta(minutes=30)).isoformat(),
            "installation_id": INSTALLATION_ID,
            "permissions": {"administration": "write", "metadata": "read", "members": "read"},
        }

    def _revoke_broker_response(self) -> dict:
        return {"outcome": "issued", "token": "ghs_revokelane", "installation_id": INSTALLATION_ID}

    def _grant_config(self):
        from src.github_jit.config import GitHubJitConfig

        return GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180)

    def _verifier(self):
        from src.github_jit.signing import GRANT_AUDIENCE, AuthorizationVerifier

        return AuthorizationVerifier(kms_client=self.kms, key_id=self.key_id, audience=GRANT_AUDIENCE)

    # -- the request itself ----------------------------------------------------

    def publish_snapshots(self) -> None:
        """The two lookup-key pointers `execute_grant` binds the fresh
        repository/identity snapshots through (module docstring of
        `test_end_to_end.py`: "these are LOOKUP KEYS ONLY"). Mirrors
        `test_grant.Harness.publish_snapshots` -- same two-phase stage/
        publish real store calls, same generation-offset discipline."""
        from src.github_jit.catalog import CATALOG_POINTER_SK, IDENTITY_POINTER_SK, RepositoryRecord
        from src.github_jit.identity import VerifiedIdentity

        repositories = [
            RepositoryRecord(
                repository_id=REPO_ID,
                node_id=REPO_NODE_ID,
                name=REPO_NAME,
                organization_id=ORG_ID,
                organization_login=ORG_LOGIN,
                private=True,
                archived=False,
                writable=True,
            )
        ]
        identities = [
            VerifiedIdentity(
                name_id="alice@acme.example",
                guid="guid-1",
                github_user_id=GH_USER_ID,
                github_node_id="U_kg1",
                github_login=GH_LOGIN,
                active=True,
            )
        ]
        publications = getattr(self, "_publications", 0) + 1
        self._publications = publications
        for offset, (kind, records) in enumerate(
            ((CATALOG_POINTER_SK, repositories), (IDENTITY_POINTER_SK, identities))
        ):
            generation = self.catalog.next_generation(now=self.now) + offset + (publications * 10)
            layout = SnapshotLayout(ORG_ID)
            assert self.catalog.stage_items(items=[r.to_item(layout=layout, generation=generation) for r in records])
            assert self.catalog.publish_pointer(
                layout=layout, kind=kind, generation=generation, item_count=len(records), published_at=self.now
            )

    def create_request(self, *, requires_human: bool) -> None:
        """The LEGACY entry: what OLD code left behind -- an unsubmitted intent
        with a buttoned confirm DM. New flows start at `submit_modal`."""
        from src.github_jit.authority import create_request

        self._requires_human = requires_human
        self.publish_snapshots()

        record = create_request(
            store=self.authority,
            verified_actor_id=REQUESTER,
            identity=VerifiedGitHubIdentity(
                actor_id=REQUESTER,
                github_user_id=GH_USER_ID,
                github_login=GH_LOGIN,
                evidence_ref=f"saml:{REQUESTER_EMAIL}",
            ),
            organization_id=ORG_ID,
            repository_id=REPO_ID,
            role="write",
            requested_duration_hours=4,
            justification="incident 4821",
            # THE PLAIN CORPORATE EMAIL, never `identity.evidence_ref`
            # (`"saml:<email>"`) -- the exact live handler bug this harness now
            # catches via the email-strict `_inputs` stub above.
            requester_email=REQUESTER_EMAIL,
            inputs=self._inputs(requires_human=requires_human, requester_email=REQUESTER_EMAIL),
            now=self.now,
            replay_store=self.replay,
        )
        self.intent_id = record.intent.intent_id

        # The confirm coordinate -- recorded directly, as `_FollowupHarness`
        # does, never through a real `chat.postMessage`: this fixture is
        # about the DECISION FLOW, and a confirm DM production would send
        # through `boundary_deps().post_confirmation` is orthogonal to it.
        confirm_ts = "1.000001"
        self.protected.record(REQUESTER, confirm_ts, self.intent_id, kind="confirmation")
        self.authority.save_evidence(
            self.intent_id,
            evidence_id="slack_confirmation",
            payload={"channel": REQUESTER, "ts": confirm_ts},
            now=self.now,
        )
        self.confirm = (REQUESTER, confirm_ts)

    # -- the modal submit -----------------------------------------------------

    def _submit_deps(self):
        """A full submit `Deps` over this flow's stores. Resolver, policy inputs
        and the repository-name reader are faked (Slack, SSM); the entitlement
        read, `create_request` and, above all, the minter are real."""
        from src.github_jit import authority
        from src.handlers import github_jit as handlers

        if self._real_minter is None:
            self._real_minter = self._production_boundary_deps().mint_modal_metadata

        def _resolve(*, slack_user_id, organization_id):
            identity = VerifiedGitHubIdentity(
                actor_id=slack_user_id,
                github_user_id=GH_USER_ID,
                github_login=GH_LOGIN,
                evidence_ref=f"saml:{REQUESTER_EMAIL}",
            )
            return handlers.SlackRequesterResolution(identity, REQUESTER_EMAIL)

        return handlers.Deps(
            resolve_identity=_resolve,
            read_catalog=None,
            load_inputs=lambda **kw: self._inputs(
                requires_human=self._requires_human, requester_email=kw["requester_email"]
            ),
            create_request=lambda **kw: authority.create_request(store=self.authority, replay_store=self.replay, **kw),
            post_confirmation=None,
            read_entitlement=handlers._production_entitlement_reader("us-east-1"),
            read_prior=None,
            organization_id=ORG_ID,
            organizations=OrganizationConfig((GitHubOrganization(ORG_ID, ORG_LOGIN),)),
            now=datetime.now(UTC),
            read_approval_channel=lambda: APPROVAL_CHANNEL,
            read_repository_name=lambda _id, *, organization_id: REPO_NAME,
            mint_modal_metadata=self._real_minter,
            repository_in_catalog=lambda *, organization_id, repository_id: (
                (organization_id, repository_id) == (ORG_ID, REPO_ID)
            ),
        )

    def _signed_view_submission(self, document: dict) -> dict:
        body = urllib.parse.urlencode({"payload": json.dumps(document)}).encode()
        return _slack_event(body)

    def render_details_modal(self, *, view_id: str = FORM_VIEW_ID) -> str:
        """Pick GitHub on the first screen through the boundary and return the
        details modal's `private_metadata` exactly as the boundary minted it."""
        import src.app_identity_boundary as boundary

        document = {
            "type": "view_submission",
            "team": {"id": WORKSPACE},
            "user": {"id": REQUESTER, "team_id": WORKSPACE},
            "trigger_id": "TRIGGER-SYSTEM",
            "view": {
                "id": view_id,
                "callback_id": "system_select_modal",
                "private_metadata": "",
                "state": {"values": {"system_block": {"system_select": {"selected_option": {"value": "github"}}}}},
            },
        }
        response = boundary.handle_slack_request(self._signed_view_submission(document))
        assert response["statusCode"] == 200, response
        answer = json.loads(response["body"])
        assert answer["response_action"] == "update", answer
        assert answer["view"]["callback_id"] == "details_submit_modal", answer["view"]["callback_id"]
        return answer["view"]["private_metadata"]

    def details_document(self, *, private_metadata: str, view_id: str = FORM_VIEW_ID) -> dict:
        return {
            "type": "view_submission",
            "team": {"id": WORKSPACE},
            "api_app_id": API_APP_ID,
            "user": {"id": REQUESTER, "team_id": WORKSPACE},
            "trigger_id": "TRIGGER-SUBMIT",
            "view": {
                "id": view_id,
                "callback_id": "details_submit_modal",
                "private_metadata": private_metadata,
                "state": {
                    "values": {
                        "repository_block": {"repository_select": {"selected_option": {"value": REPO_ID}}},
                        "role_block": {"role_select": {"selected_option": {"value": "write"}}},
                        "duration_block": {"duration_select": {"selected_option": {"value": "4"}}},
                        "justification_block": {"justification_input": {"value": "incident 4821"}},
                    }
                },
            },
        }

    def submit_modal(self, *, requires_human: bool, view_id: str = FORM_VIEW_ID) -> dict:
        """The whole new entry: render the form, submit it, no click.

        Leaves `intent_id` and `confirm` (the receipt's recorded coordinate)
        set, also when the handler raised after the commit."""
        import src.app_identity_boundary as boundary

        self._requires_human = requires_human
        self.publish_snapshots()
        private_metadata = self.render_details_modal(view_id=view_id)
        document = self.details_document(private_metadata=private_metadata, view_id=view_id)
        self._last_document = document
        posted_before = len(self.slack.calls)
        try:
            return boundary.handle_slack_request(self._signed_view_submission(document))
        finally:
            self._capture_submitted_request(document, calls_before=posted_before)

    def _capture_submitted_request(self, document: dict, *, calls_before: int) -> None:
        claim = self.replay.read_claim(view_claim_key(document, actor_id=REQUESTER))
        if claim is not None and claim.get("state") == "complete":
            self.intent_id = claim["result"]["intent_id"]
            recorded = self.authority.read_evidence(self.intent_id, "slack_confirmation")
            self.confirm = (recorded["channel"], recorded["ts"]) if recorded else None
        for method, kwargs in self.slack.calls[calls_before:]:
            if method == "chat.postMessage" and kwargs.get("json", {}).get("channel") == REQUESTER:
                self.receipt_ts = kwargs.get("_ts")
                break

    # -- clicks and coordinates --------------------------------------------

    def _stored_digest(self) -> str:
        stored = self.authority.read_intent_for_action(self.intent_id)
        return intent_digest(stored.intent)

    def click(self, *, action: str, user: str, coordinate: tuple[str, str]) -> dict:
        import src.app_identity_boundary as boundary

        channel_id, message_ts = coordinate
        action_id = {"submit": "github_jit_submit", "approve": "github_jit_approve", "deny": "github_jit_deny"}[action]
        event = _signed_interaction_event(
            action_id=action_id,
            intent_id=self.intent_id,
            digest=self._stored_digest(),
            user_id=user,
        )
        # `_signed_interaction_event` hardcodes the coordinate onto the
        # container/channel it builds -- overwritten here so a click can be
        # placed on the confirm DM (SUBMIT) or the approval post
        # (APPROVE/DENY), each a different message from the other.
        payload_actions = event["body"]
        import urllib.parse as _url

        parsed = dict(_url.parse_qsl(payload_actions))
        body = json.loads(parsed["payload"])
        body["channel"] = {"id": channel_id}
        body["container"] = {"type": "message", "message_ts": message_ts, "channel_id": channel_id}
        new_body = _url.urlencode({"payload": json.dumps(body)}).encode()

        import time

        # Re-signed with the SAME shared helper `test_github_authority_
        # attack_paths.py` uses (`_sign`), rather than a third inlined HMAC
        # implementation -- one fewer place a signing-scheme drift could
        # hide.
        timestamp = str(int(time.time()))
        event["body"] = new_body.decode()
        event["headers"]["x-slack-request-timestamp"] = timestamp
        event["headers"]["x-slack-signature"] = _sign(new_body, timestamp, SIGNING_SECRET)

        return boundary.lambda_handler(event, None)

    def submit_and_approve(self) -> None:
        """Manual route, from the modal submit to the approver's click."""
        self.submit_modal(requires_human=True)
        self.drain_invokes()
        self.approve()

    def approve(self) -> None:
        assert self.approval is not None, "F never recorded the approval coordinate; the manual route did not prompt"
        self.click(action="approve", user=SECOND_ADMIN, coordinate=self.approval)
        self.drain_invokes()

    # -- the queue and the drain --------------------------------------------

    def drain_invokes(self) -> None:
        dispatched: list[str] = []
        while self.fake_lambda.queue:
            if len(dispatched) >= DRAIN_CAP:
                pytest.fail(f"drain_invokes exceeded {DRAIN_CAP} dispatches; last 5: {dispatched[-5:]}")
            function_name, payload = self.fake_lambda.queue.pop(0)
            dispatched.append(function_name)
            self._dispatch_names.append(function_name)
            self._dispatch_one(function_name, payload)
        self._record_approval_coordinate_if_new()
        # Fix round 2, Important 1: `_FakeSelfInvokeLambda.invoke` RECORDS a
        # qualifier/invocation-type violation rather than raising (its own
        # class docstring explains why raising is swallowed silently by
        # `invoke_event`'s/`nudge`'s never-raise contracts). This is the
        # actual assertion -- checked after every drain, not only at
        # teardown, so a violation is attributed to the call that produced
        # it rather than surfacing generically at the end of the test.
        #
        # FINAL WAVE, GROUP E: the violations list is CLEARED before
        # `pytest.fail` raises, not left populated. `pytest.fail` here is a
        # TEST FAILURE, not a process exit -- the fixture's own teardown
        # (the `assert not instance.fake_lambda.violations` backstop at the
        # bottom of the `flow` fixture) still runs afterward regardless, and
        # without clearing here it would re-report the SAME already-reported
        # violation a second time as a teardown error, obscuring which of the
        # two failures is the original one a reader should act on.
        if self.fake_lambda.violations:
            violations = list(self.fake_lambda.violations)
            self.fake_lambda.violations.clear()
            pytest.fail("invoke violations recorded:\n" + "\n".join(violations))

    def _dispatch_one(self, function_name: str, payload: dict) -> None:
        """Dispatch the QUEUED payload VERBATIM -- never rebuilt from just
        `payload["intent_id"]`. Rebuilding would silently accept a payload
        missing/renaming its `action` key (I4): the whole point of asserting
        on this payload is that it is the one a real caller actually sent."""
        import src.app_github_authority as authority_module
        import src.app_identity_boundary as boundary

        if function_name == BOUNDARY_FUNCTION_NAME:
            if payload.get("action") != "github_jit_followup":
                raise AssertionError(f"a self-invoke of F carried the wrong action: {payload!r}")
            # DELIVERED TWICE (I1): Lambda's own async-invoke contract is
            # AT-LEAST-once, and `handle_github_jit_followup`'s docstring
            # says exactly that -- "F must tolerate a duplicate delivery...
            # a retried Event invoke is always safe to fire again". A single
            # delivery per queued event can never exercise that, and lets a
            # dropped `_mark_once` guard (github_followup.py's own
            # at-most-once marker) pass unnoticed.
            boundary.lambda_handler(payload, None)
            boundary.lambda_handler(payload, None)
            self._record_approval_coordinate_if_new()
        elif function_name == AUTHORITY_FUNCTION_NAME:
            self._request_counter += 1
            authority_module.lambda_handler(payload, _Ctx(f"req-{self._request_counter}"))
        elif function_name in (GRANT_BROKER, REVOKE_BROKER):
            raise AssertionError(f"a broker name reached the self-invoke queue: {function_name!r}")
        else:
            raise AssertionError(f"UNROUTED SELF-INVOKE {function_name!r}")

    def _record_approval_coordinate_if_new(self) -> None:
        """F posts the approval prompt as a `chat.postMessage` to
        `APPROVAL_CHANNEL` with a metadata block (`_ScriptedSlack`'s own
        `_OUR_APPROVAL_METADATA` shape) -- picked up here so `flow.approval`
        is populated the moment F actually posts it, without the test body
        needing to know which drain pass did it."""
        if self.approval is not None:
            return
        for method, kwargs in self.slack.calls:
            if method != "chat.postMessage":
                continue
            body = kwargs.get("json", {})
            if body.get("channel") == APPROVAL_CHANNEL and body.get("metadata") is not None:
                self.approval = (APPROVAL_CHANNEL, kwargs["_ts"])
                return

    def deliver_grant_queue(self) -> None:
        """W: receive from the REAL SQS queue A sent to, and hand each
        message to the REAL grant worker handler -- an actual SQS event
        shape, actual `execute_grant`, actual broker invoke through
        `LaneLambda`."""
        import src.app_github_grant as grant_module

        response = self.sqs.receive_message(QueueUrl=self.queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=0)
        messages = response.get("Messages", [])
        if not messages:
            return
        event = {
            "Records": [
                {"messageId": m["MessageId"], "body": m["Body"], "receiptHandle": m["ReceiptHandle"]} for m in messages
            ]
        }
        # The broker invoke this delivery makes is a SYNCHRONOUS
        # (RequestResponse) call to the grant/revoke broker -- routed
        # through `LaneLambda`, never the queueing self-invoke `FakeLambda`,
        # because a broker call is a real cross-function boundary the
        # worker actually waits on.
        self._request_counter += 1
        grant_module.lambda_handler(event, _Ctx(f"grant-worker-{self._request_counter}"))
        for m in messages:
            self.sqs.delete_message(QueueUrl=self.queue_url, ReceiptHandle=m["ReceiptHandle"])

    def grant_queue_depth(self) -> int:
        attributes = self.sqs.get_queue_attributes(
            QueueUrl=self.queue_url, AttributeNames=["ApproximateNumberOfMessages"]
        )
        return int(attributes["Attributes"]["ApproximateNumberOfMessages"])

    def submit_claim(self, intent_id: str) -> dict | None:
        """The legacy click path's own claim row; a new-path intent has none."""
        return self.replay.read_claim(f"SUBMIT#{intent_id}")

    def receipt_blocks(self) -> list:
        assert self.receipt_ts is not None, "no receipt was posted"
        for method, kwargs in self.slack.calls:
            if method == "chat.postMessage" and kwargs.get("_ts") == self.receipt_ts:
                return kwargs["json"]["blocks"]
        raise AssertionError("the receipt post is not in the recorded calls")

    def github_put_times_out(self) -> None:
        """Script the grant lane's GitHub opener so the PUT raises AFTER
        being issued -- a real transport ambiguity (Task 17/`test_fault_
        matrix.py`'s own model), not a flag the worker reads. Replaces
        `self.grant_opener`, which `_wire_grant_worker`'s `_clients()`
        closure reads FRESH on every `deliver_grant_queue` call."""
        self.grant_opener = RouteOpener(
            {
                _repo_route(): [_repo_payload(), _repo_payload()],
                _put_route(): TimeoutError("connection reset mid-PUT"),
            },
            graphql=[_saml_page(), _collaborators_page([]), _collaborators_page([])],
        )

    def _default_grant_opener(self) -> RouteOpener:
        return RouteOpener(
            {
                _repo_route(): [_repo_payload(), _repo_payload()],
                _put_route(): _json(204, {}),
                _permission_route(): _json(200, {"permission": "write", "role_name": "write"}),
            },
            graphql=[
                _saml_page(),
                _collaborators_page([]),
                _collaborators_page([]),
                _collaborators_page([_direct_edge("write")]),
            ],
        )

    # -- assertions ----------------------------------------------------------

    def operation(self):
        key = self.authority.read_intent_for_action(self.intent_id).intent.entitlement_key()
        return self.entitlements.read_operation_for_action(key)

    def last_render(self, coordinate: tuple[str, str]) -> str:
        _, ts = coordinate
        updates = [c for c in self.slack.calls if c[0] == "chat.update" and c[1]["json"].get("ts") == ts]
        assert updates, f"no chat.update recorded for ts={ts!r}"
        return updates[-1][1]["json"]["text"]

    def last_render_blocks(self, coordinate: tuple[str, str]) -> list:
        """The BLOCKS of the latest re-render at ``coordinate`` -- companion
        to ``last_render`` (text only), for group A's assertion that the
        Approve/Deny actions block survives every F pass while a request is
        still awaiting a decision. Falls back to the ORIGINAL post's own
        blocks when no ``chat.update`` has landed on this coordinate at all
        (e.g. immediately after F posts the prompt and before any nudge has
        re-rendered it), so a caller does not need to special-case "not
        re-rendered yet" -- that is exactly the state under test."""
        _, ts = coordinate
        updates = [c for c in self.slack.calls if c[0] == "chat.update" and c[1]["json"].get("ts") == ts]
        if updates:
            return updates[-1][1]["json"]["blocks"]
        posts = [c for c in self.slack.calls if c[0] == "chat.postMessage" and c[1].get("_ts") == ts]
        assert posts, f"no chat.postMessage or chat.update recorded for ts={ts!r}"
        return posts[-1][1]["json"]["blocks"]

    def requester_dms(self) -> list[str]:
        """Every requester DM, as its STATUS_TEXT key (never the raw text --
        `.count("granted")` on prose would be an equality check that can
        never match, which is exactly the vacuity this file's brief warns
        against). A DM whose text matches no known template is kept as the
        raw text, so an unexpected DM still shows up rather than vanishing
        from the count."""
        from src.security.slack_rendering import DM_TEXT

        prefixes = {key: template.split("{")[0] for key, template in DM_TEXT.items()}
        out = []
        for method, kwargs in self.slack.calls:
            if method != "chat.postMessage":
                continue
            body = kwargs.get("json", {})
            if body.get("channel") != REQUESTER:
                continue
            if self.receipt_ts is not None and kwargs.get("_ts") == self.receipt_ts:
                continue
            text = body.get("text", "")
            matched = next((key for key, prefix in prefixes.items() if prefix and text.startswith(prefix)), text)
            out.append(matched)
        return out

    def channel_posts(self) -> tuple[dict, dict]:
        """The auto route's buttonless audit notice plus its one thread
        reply, as the raw JSON bodies posted to `APPROVAL_CHANNEL`."""
        posts = [
            kwargs["json"]
            for method, kwargs in self.slack.calls
            if method == "chat.postMessage" and kwargs.get("json", {}).get("channel") == APPROVAL_CHANNEL
        ]
        assert len(posts) >= 2, f"expected an audit notice and a thread reply, got {posts!r}"
        notice_ts = next(
            kwargs["_ts"]
            for method, kwargs in self.slack.calls
            if method == "chat.postMessage" and kwargs.get("json") is posts[0]
        )
        notice = dict(posts[0])
        notice["ts"] = notice_ts
        reply = posts[1]
        return notice, reply

    def approval_post_count(self) -> int:
        """Every `chat.postMessage` to `APPROVAL_CHANNEL` carrying a
        metadata block -- the approval PROMPT's own shape
        (`_ScriptedSlack._OUR_APPROVAL_METADATA`), distinct from the
        buttonless auto-route audit notice (`channel_posts`'s own notice,
        which carries no metadata). Companion to I2: a double post from
        `resolve_approval_post` would show up here as `2`, never masked by
        `flow.approval` only ever remembering the FIRST one it saw
        (`_record_approval_coordinate_if_new`)."""
        return len(
            [
                c
                for c in self.slack.calls
                if c[0] == "chat.postMessage"
                and c[1]["json"].get("channel") == APPROVAL_CHANNEL
                and c[1]["json"].get("metadata") is not None
            ]
        )

    def all_texts(self) -> list[str]:
        out = []
        for method, kwargs in self.slack.calls:
            if method not in ("chat.postMessage", "chat.update"):
                continue
            text = kwargs.get("json", {}).get("text")
            if text:
                out.append(text)
        return out


class _FakeSelfInvokeLambda:
    """QUEUES every `Event` invoke (the boundary's self-invoke of F, A's
    nudge, W's nudge); dispatches nothing itself. `flow.drain_invokes()`
    pops and runs each one until the queue is empty.

    VIOLATIONS ARE RECORDED, NEVER RAISED (fix round 2, Important 1). Every
    real caller of `invoke(...)` reaches it through `src.security.deadline.
    invoke_event` (the boundary's own self-invoke and its direct authority
    invoke) or through `followup_nudge.nudge` -- and BOTH of those wrap the
    call in a try/except that NEVER RAISES (`invoke_event`'s own docstring;
    `nudge`'s own "NEVER RAISES" contract), logging the failure and
    returning `False`/reporting nothing to its own caller. A `raise` here
    would therefore be swallowed by that wrapper and have NO observable
    effect on the rest of the run -- exactly why round 1's qualifier checks
    on the authority branch, and (indirectly) on the boundary branch, could
    never actually fail a test: losing one best-effort invoke changes
    nothing downstream (the ack path's own authority invoke is redundant
    with F's; F itself is delivered twice per `_dispatch_one`, so losing one
    self-invoke is invisible too). Recording the violation and asserting on
    the list SEPARATELY -- outside the swallowed exception's own call stack
    -- is what actually surfaces it.
    """

    def __init__(self, flow: Flow):
        self._flow = flow
        self.queue: list[tuple[str, dict]] = []
        self.violations: list[str] = []

    def queue_event(self, function_name: str, payload: dict) -> bool:
        self.queue.append((function_name, payload))
        return True

    def invoke(self, *, FunctionName, InvocationType=None, Qualifier=None, Payload=None, **_):
        payload = json.loads(Payload) if Payload else {}
        if InvocationType != "Event":
            self.violations.append(
                f"a synchronous invoke reached the self-invoke FakeLambda: FunctionName={FunctionName!r} "
                f"InvocationType={InvocationType!r}. Broker calls must go through LaneLambda, never this one."
            )
            return {"StatusCode": 202}
        # THE QUALIFIER PINS WHAT PRODUCTION ACTUALLY SETS (I4), read from
        # the real call sites rather than guessed: the boundary's own self-
        # invoke of F (`_invoke_followup`) and `followup_nudge.nudge` (the
        # authority's and the grant worker's re-invoke of F) BOTH pass
        # `Qualifier="live"` -- F only ever runs on its published alias. The
        # boundary's own direct authority invoke
        # (`_invoke_authority_if_budget_allows`) passes `qualifier=None` --
        # the authority has no alias concept here, so `invoke_event` omits
        # the kwarg entirely and this fake never receives it. RECORDED, not
        # raised (see the class docstring) -- `invoke(...)` always returns a
        # normal-looking response, and `drain_invokes()`/the fixture
        # teardown are what actually fail the test on a non-empty
        # `violations` list.
        if FunctionName == BOUNDARY_FUNCTION_NAME:
            if Qualifier != "live":
                self.violations.append(f"a self-invoke of F did not target its 'live' alias: Qualifier={Qualifier!r}")
        elif FunctionName == AUTHORITY_FUNCTION_NAME:
            if Qualifier is not None:
                self.violations.append(f"the authority invoke carried an unexpected Qualifier={Qualifier!r}")
        self.queue.append((FunctionName, payload))
        return {"StatusCode": 202}


@pytest.fixture
def flow(monkeypatch):
    from src.core import kill_switches
    from src.config import reset_config
    from src.handlers.github_jit import _entitlement_store
    from src.services.dynamo import reset_dynamodb

    with mock_aws():
        instance = Flow(monkeypatch)
        yield instance

    # BACKSTOP for `_FakeSelfInvokeLambda`'s recorded violations (fix round
    # 2, Important 1): every test body already asserts through `drain_
    # invokes()` after each drain, but a violation recorded on an invoke
    # that a test never drains (unlikely, but not structurally impossible --
    # e.g. a test that inspects `flow.fake_lambda.queue` directly without
    # draining) would otherwise pass silently. This runs even if the test
    # body already raised, so it never masks the ORIGINAL failure -- pytest
    # reports both, teardown errors are always secondary to a test failure.
    #
    # FINAL WAVE, GROUP E: wrapped in try/finally so the ISOLATION resets
    # below ALWAYS run, even when this backstop assert itself fails. Before
    # this fix, a raising assert here skipped every reset that follows it --
    # `_entitlement_store.cache_clear()`, `kill_switches.reset_cache()`,
    # `reset_config()`, `reset_dynamodb()` -- leaving stale module-level
    # caches for every LATER test in the same process, which is exactly the
    # cross-test contamination this teardown exists to prevent. A single
    # test hitting the backstop would otherwise cascade into unrelated
    # failures elsewhere in the same run.
    try:
        assert not instance.fake_lambda.violations, (
            "invoke violations recorded but never checked by drain_invokes: "
            + "\n".join(instance.fake_lambda.violations)
        )
    finally:
        # ISOLATION (run WITHOUT `-p no:randomly` as well as with it): every
        # module-level cache a hop in this flow touches, reset so a later
        # test in the same process cannot see a resource this moto context
        # tore down.
        _entitlement_store.cache_clear()
        kill_switches.reset_cache()
        reset_config()
        reset_dynamodb()


# ===========================================================================
# The brief's four flows (manual, auto, timed-out grant, granting paused),
# rewritten to start at the modal submit instead of the Submit click.
# ===========================================================================


def test_manual_route_submit_approve_grant_render_and_one_dm(flow):
    flow.submit_modal(requires_human=True)  # no click: the modal submit is the request
    flow.drain_invokes()  # F posts the prompt
    assert flow.approval is not None
    flow.click(action="approve", user=SECOND_ADMIN, coordinate=flow.approval)  # boundary ack
    flow.drain_invokes()  # A signs + enqueues, F renders
    flow.deliver_grant_queue()  # W -> broker -> GitHub (LaneLambda)
    flow.drain_invokes()  # F composes the outcome

    assert flow.operation().state.value == "active"
    assert STATUS_TEXT["granted"] + " until" in flow.last_render(flow.confirm)
    assert STATUS_TEXT["granted"] + " until" in flow.last_render(flow.approval)
    assert flow.requester_dms().count("granted") <= 1


def test_auto_route_posts_a_buttonless_audit_notice_and_grants(flow):
    flow.submit_modal(requires_human=False)
    flow.drain_invokes()
    flow.deliver_grant_queue()
    flow.drain_invokes()
    notice, reply = flow.channel_posts()
    assert "actions" not in str(notice["blocks"])
    assert reply["thread_ts"] == notice["ts"]
    assert flow.operation().state.value == "active"


def test_a_timed_out_grant_call_stays_confirmation_delayed_and_never_not_granted(flow):
    """Spec 10.5 / 7.1, forced in a real seam: the PUT times out after send."""
    flow.submit_and_approve()
    flow.github_put_times_out()
    flow.deliver_grant_queue()
    flow.drain_invokes()
    assert flow.operation().state.value == "grant_pending"
    assert flow.authority.read_evidence(flow.intent_id, "cancellation") is None
    assert all(STATUS_TEXT["not_granted"] not in text for text in flow.all_texts())
    assert STATUS_TEXT["unconfirmed"] in flow.last_render(flow.confirm)


def test_granting_paused_expires_the_approved_request_with_one_dm(flow):
    """The dry pilot (spec 10.2 step 3)."""
    flow.set_flag("FLAG_GITHUB_JIT_GRANT_ENABLED", "false")
    flow.submit_and_approve()
    flow.drain_invokes()
    assert flow.authority.read_evidence(flow.intent_id, "cancellation")["reason"] == "granting_paused"
    assert STATUS_TEXT["expired"] in flow.last_render(flow.confirm)
    assert len(flow.requester_dms()) == 2  # "approved" then "expired", each once


# ===========================================================================
# Fix round 1 (Opus review) companion tests. Each assertion this
# round required lives here, in its own test or its own helper, rather than in
# the four flows above (whose entry point moved to the modal submit).
# ===========================================================================


def test_manual_route_posts_exactly_one_approval_prompt_despite_a_redelivered_f(flow):
    """I2: a companion count for the manual route's approval post, plus I1's
    at-least-once delivery -- `_dispatch_one` now runs every boundary F
    event TWICE (module docstring), so this is also the test that would
    catch a dropped one-post guard in `resolve_approval_post` (mutation (f),
    a double `post_github_approval` call) AND a dropped DM marker
    (mutation (a), `github_followup.py:404`'s `_mark_once` check) in the
    SAME real scenario the manual route already exercises."""
    flow.submit_modal(requires_human=True)
    flow.drain_invokes()
    assert flow.approval is not None
    flow.click(action="approve", user=SECOND_ADMIN, coordinate=flow.approval)
    flow.drain_invokes()
    flow.deliver_grant_queue()
    flow.drain_invokes()

    assert flow.approval_post_count() == 1, "the approval prompt was posted more than once"
    # P10 exempts ONLY the auto route's own "approved_dispatching" DM -- a
    # human-approved (manual route) request still gets it, once, before
    # "granted" (github_followup.py's `DM_STATUSES`/`is_auto_route` guard).
    assert flow.requester_dms() == ["approved_dispatching", "granted"], flow.requester_dms()


def test_paused_route_dms_are_exactly_approved_then_expired(flow):
    """Companion to the brief's `test_granting_paused_expires_the_approved_
    request_with_one_dm`: that test only counts the DMs; this one names them,
    using the SAME `DM_TEXT`/`STATUS_TEXT` keys `requester_dms()` maps onto,
    so a wrong-status DM (e.g. two `expired`s, or `denied` instead of
    `approved_dispatching`) fails here even though the brief's own `len(...)
    == 2` would not distinguish it."""
    flow.set_flag("FLAG_GITHUB_JIT_GRANT_ENABLED", "false")
    flow.submit_and_approve()
    flow.drain_invokes()

    assert flow.requester_dms() == ["approved_dispatching", "expired"]


# ===========================================================================
# Fix round 2 (Opus review) companion test. Same discipline: the four flows
# above keep only their entry-point change.
# ===========================================================================


def test_auto_route_posts_exactly_one_audit_notice_and_one_thread_reply(flow):
    """Important 2: `channel_posts()` (the brief's own
    `test_auto_route_posts_a_buttonless_audit_notice_and_grants` helper)
    asserts `len(posts) >= 2` and reads indexes `[0]`/`[1]` -- so a dropped
    `notified#channel#{status}` marker (`github_followup.py`'s own
    `_mark_once` guard around the thread reply, ~439-440) that let a SECOND
    reply through would leave `posts` at length 3, and neither the `>= 2`
    nor the `[0]`/`[1]` indexing would ever see it. This test's whole job is
    the exact count `>=` cannot express, run through the SAME auto-route
    scenario (F delivered twice per drain, per I1) so a duplicate-post bug
    has two chances to show up, not one."""
    flow.submit_modal(requires_human=False)
    flow.drain_invokes()
    flow.deliver_grant_queue()
    flow.drain_invokes()

    posts = [
        kwargs["json"]
        for method, kwargs in flow.slack.calls
        if method == "chat.postMessage" and kwargs.get("json", {}).get("channel") == APPROVAL_CHANNEL
    ]
    assert len(posts) == 2, f"expected exactly one audit notice and one thread reply, got {posts!r}"


# ===========================================================================
# Final wave, group A (Critical, whole-branch Opus review): rerender_all must
# never clobber a live, buttoned approval prompt with the buttonless status
# re-render. Same discipline as the fix-round sections above: the four
# flows keep only their entry-point change; this is a companion test in its own right.
# ===========================================================================


def test_the_approval_message_keeps_its_buttons_through_a_redelivered_f_and_a_later_sweep_nudge(flow):
    """The manual route's approval prompt must still carry an `actions`
    block with the approve/deny action_ids after F has run (redelivered
    twice per `drain_invokes`, per I1) and BEFORE the approve click -- and
    still after a LATER sweep-style nudge (a bare `github_jit_followup`
    dispatch with no new decision), which models the reconcile sweep or an
    operator retry re-invoking F on a request nobody has decided yet."""
    import src.app_identity_boundary as boundary

    flow.submit_modal(requires_human=True)
    flow.drain_invokes()  # F posts the prompt (delivered twice, I1)
    assert flow.approval is not None

    blocks = flow.last_render_blocks(flow.approval)
    assert "github_jit_approve" in str(blocks) and "github_jit_deny" in str(blocks), (
        "the approval prompt lost its Approve/Deny actions block after F's redelivered pass"
    )

    # A later, independent nudge (e.g. a reconcile sweep) -- not part of the
    # ordinary click flow, and not yet a decision.
    boundary.lambda_handler({"action": "github_jit_followup", "intent_id": flow.intent_id}, None)

    blocks = flow.last_render_blocks(flow.approval)
    assert "github_jit_approve" in str(blocks) and "github_jit_deny" in str(blocks), (
        "the approval prompt lost its Approve/Deny actions block after a later sweep nudge"
    )

    # Still clickable: approving now must succeed exactly as the brief's own
    # manual-route test expects, proving the buttons were not just visually
    # present but the coordinate is still the one the authority recorded.
    flow.click(action="approve", user=SECOND_ADMIN, coordinate=flow.approval)
    flow.drain_invokes()
    assert flow.authority.read_evidence(flow.intent_id, "decision")["decision"] == "approve"


# ===========================================================================
# Submit-on-create (spec 12.2 #10, #11b, #18, rows 13/14/18 of the failure matrix).
# Every test below starts at the signed modal submit: the form is rendered
# through `handle_provider_selection` and `boundary_deps()`'s own minter, and the
# metadata the submit carries is the blob that render returned.
# ===========================================================================


def test_the_submitted_metadata_is_the_one_the_boundary_minted_at_render(flow):
    """The real mint seam: a blob minted for one view id is refused under
    another, and the render's own blob is accepted."""
    flow.publish_snapshots()
    flow._requires_human = False
    other_forms_metadata = flow.render_details_modal(view_id="V_OTHER")
    own_metadata = flow.render_details_modal(view_id=FORM_VIEW_ID)
    assert json.loads(own_metadata)["mac"] != json.loads(other_forms_metadata)["mac"]

    import src.app_identity_boundary as boundary

    forged = flow.details_document(private_metadata=other_forms_metadata)
    refused = boundary.handle_slack_request(flow._signed_view_submission(forged))
    assert json.loads(refused["body"])["view"]["blocks"][0]["text"]["text"] == boundary.GITHUB_FORM_STALE_MESSAGE
    assert flow.replay.read_claim(view_claim_key(forged, actor_id=REQUESTER)) is None
    assert not any(method == "chat.postMessage" for method, _ in flow.slack.calls)

    accepted = boundary.handle_slack_request(
        flow._signed_view_submission(flow.details_document(private_metadata=own_metadata))
    )
    assert accepted["body"] == ""


def test_modal_submit_auto_route_grants_and_rerenders_the_receipt(flow):  # spec 12.2 #18
    response = flow.submit_modal(requires_human=False)
    assert response["body"] == ""
    assert flow.confirm is not None
    flow.drain_invokes()
    flow.deliver_grant_queue()
    flow.drain_invokes()

    assert flow.operation().state.value == "active"
    assert STATUS_TEXT["granted"] + " until" in flow.last_render(flow.confirm)
    assert flow.requester_dms() == ["granted"]


def test_the_receipt_is_buttonless_and_the_request_is_already_submitted(flow):
    flow.submit_modal(requires_human=False)

    assert "github_jit_" not in json.dumps(flow.receipt_blocks())
    submission = flow.authority.read_evidence(flow.intent_id, "submission")
    assert submission["source"] == "modal"
    assert flow.submit_claim(flow.intent_id) is None


def test_modal_submit_with_granting_paused_rerenders_the_receipt_expired(flow):  # dry-run shape, spec 11.3 step 2
    flow.set_flag("FLAG_GITHUB_JIT_GRANT_ENABLED", "false")
    flow.submit_modal(requires_human=False)
    flow.drain_invokes()

    assert flow.authority.read_evidence(flow.intent_id, "cancellation")["reason"] == "granting_paused"
    assert STATUS_TEXT["expired"] in flow.last_render(flow.confirm)
    assert flow.requester_dms() == ["expired"]


def test_modal_submit_approval_route_posts_exactly_one_prompt(flow):  # spec 12.2 #11b, second half
    flow.submit_modal(requires_human=True)
    assert [name for name, _ in flow.fake_lambda.queue] == [BOUNDARY_FUNCTION_NAME], (
        "the approval route invokes F and never A before an approver decides"
    )
    flow.drain_invokes()
    assert flow.approval_post_count() == 1

    flow.approve()
    flow.deliver_grant_queue()
    flow.drain_invokes()

    assert flow.approval_post_count() == 1
    assert flow.operation().state.value == "active"
    assert STATUS_TEXT["granted"] + " until" in flow.last_render(flow.confirm)


def test_an_unrecorded_receipt_is_never_rerendered_but_outcome_dms_arrive(flow, monkeypatch):  # spec 12.2 #10
    from botocore.exceptions import ClientError

    real_record = flow.protected.record
    failures = []

    def record_fails_once(*args, **kwargs):
        if not failures:
            failures.append(1)
            raise ClientError({"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "x"}}, "PutItem")
        return real_record(*args, **kwargs)

    monkeypatch.setattr(flow.protected, "record", record_fails_once)

    flow.submit_modal(requires_human=False)

    assert failures == [1]
    assert flow.confirm is None
    assert flow.receipt_ts is not None
    assert flow.authority.read_evidence(flow.intent_id, "slack_confirmation") is None

    def updates_of_receipt() -> list:
        return [c for c in flow.slack.calls if c[0] == "chat.update" and c[1]["json"].get("ts") == flow.receipt_ts]

    assert len(updates_of_receipt()) == 1, "the one neutralising rewrite"
    flow.drain_invokes()
    flow.deliver_grant_queue()
    flow.drain_invokes()

    assert flow.operation().state.value == "active"
    assert len(updates_of_receipt()) == 1, "F must not re-render a message whose coordinate was never recorded"
    assert flow.requester_dms() == ["granted"]


def test_a_crash_after_commit_before_the_receipt_is_recovered_by_f(flow, monkeypatch):  # spec row 18
    import src.app_identity_boundary as boundary

    real_hook = boundary._post_commit_deadline_hook

    def lambda_dies_after_the_commit(deadline):
        raise RuntimeError("the boundary died after the commit")

    monkeypatch.setattr(boundary, "_post_commit_deadline_hook", lambda_dies_after_the_commit)
    with pytest.raises(RuntimeError, match="died after the commit"):
        flow.submit_modal(requires_human=False)
    monkeypatch.setattr(boundary, "_post_commit_deadline_hook", real_hook)

    assert flow.intent_id is not None, "the view claim completed: the request is committed"
    assert flow.authority.read_pending(flow.intent_id)["phase"] == "dispatch"
    assert flow.authority.read_evidence(flow.intent_id, "submission")["source"] == "modal"
    assert flow.receipt_ts is None and flow.confirm is None
    assert flow.fake_lambda.queue == [], "nothing invoked F: the process died first"

    # The REAL reconcile sweep (production pager, real `followup_nudge`) over the modal-path row.
    # Routing is by the row's current phase, so a committed-on-create row with no receipt
    # coordinate is driven exactly like a click-originated one: the authority first, then F.
    from src.github_jit import reconcile

    def sweep(now):
        return reconcile.reconcile_pending_work(
            authority_store=flow.authority,
            entitlement_store=flow.entitlements,
            pending_query=app_github_reconcile._pending_query,  # noqa: SLF001 -- the production pager, as test_reconcile does
            lambda_client=flow.fake_lambda,
            authority_function_name=AUTHORITY_FUNCTION_NAME,
            now=now,
        )

    due = datetime.fromisoformat(flow.authority.read_pending(flow.intent_id)["pending_due_at"])
    sweep(due - timedelta(seconds=1))
    assert flow.fake_lambda.queue == [], "a row that is not yet due is left alone"

    sweep(due + timedelta(seconds=1))
    assert [(name, payload["intent_id"]) for name, payload in flow.fake_lambda.queue] == [
        (AUTHORITY_FUNCTION_NAME, flow.intent_id),
        (BOUNDARY_FUNCTION_NAME, flow.intent_id),
    ], "the sweep invokes the authority, then nudges F on the boundary's live alias"
    flow.drain_invokes()
    flow.deliver_grant_queue()
    flow.drain_invokes()

    assert flow.operation().state.value == "active"
    assert flow.requester_dms() == ["granted"]


# ===========================================================================
# Legacy coexistence (spec 4.6 / 11.2): the click path stays for one release.
# ===========================================================================


def test_a_legacy_buttoned_request_still_submits_by_click(flow):
    """A request created by OLD code: legacy intent, confirm DM, Submit click,
    approval prompt, approve, grant."""
    flow.create_request(requires_human=True)
    flow.click(action="submit", user=REQUESTER, coordinate=flow.confirm)
    flow.drain_invokes()
    assert flow.approval is not None
    flow.click(action="approve", user=SECOND_ADMIN, coordinate=flow.approval)
    flow.drain_invokes()
    flow.deliver_grant_queue()
    flow.drain_invokes()

    assert flow.authority.read_evidence(flow.intent_id, "submission").get("source") is None
    assert flow.submit_claim(flow.intent_id)["state"] == "complete"
    assert flow.operation().state.value == "active"
    assert STATUS_TEXT["granted"] + " until" in flow.last_render(flow.confirm)
    assert STATUS_TEXT["granted"] + " until" in flow.last_render(flow.approval)
    assert flow.requester_dms() == ["approved_dispatching", "granted"]


def test_a_legacy_buttoned_request_ends_expired_while_granting_is_paused(flow):
    """The flow that runs in the dark rollout (`grant_enabled=false`) for every
    buttoned DM old code posted: click, approve, `granting_paused`, and F
    re-renders the buttoned confirm DM to "expired"."""
    flow.set_flag("FLAG_GITHUB_JIT_GRANT_ENABLED", "false")
    flow.create_request(requires_human=True)
    flow.click(action="submit", user=REQUESTER, coordinate=flow.confirm)
    flow.drain_invokes()
    flow.approve()
    flow.drain_invokes()

    assert flow.authority.read_evidence(flow.intent_id, "cancellation")["reason"] == "granting_paused"
    assert STATUS_TEXT["expired"] in flow.last_render(flow.confirm)
    assert flow.requester_dms() == ["approved_dispatching", "expired"]


def test_pressing_a_legacy_submit_button_twice_grants_once(flow):
    flow.create_request(requires_human=False)
    flow.click(action="submit", user=REQUESTER, coordinate=flow.confirm)
    flow.click(action="submit", user=REQUESTER, coordinate=flow.confirm)
    flow.drain_invokes()

    assert flow.grant_queue_depth() == 1
    flow.deliver_grant_queue()
    flow.drain_invokes()
    assert flow.operation().state.value == "active"
    assert STATUS_TEXT["granted"] + " until" in flow.last_render(flow.confirm)
    assert flow.requester_dms() == ["granted"]


def test_a_stale_legacy_button_after_a_new_path_commit_submits_only_its_own_intent(flow):
    """Spec 11.2's crossed resubmit: the first press committed on the new
    version, the second landed on old code, which posted a buttoned legacy
    intent for the same form. Its click is the legacy intent's own SUBMIT and
    touches nothing of the new-path request. The two are separate requests
    by design (no shared key, spec 11.2): each gets its own approval prompt."""
    flow.submit_modal(requires_human=True)
    new_intent = flow.intent_id
    flow.drain_invokes()
    new_submission = flow.authority.read_evidence(new_intent, "submission")
    new_pending = flow.authority.read_pending(new_intent)
    view_claim = flow.replay.read_claim(view_claim_key(flow._last_document, actor_id=REQUESTER))

    flow.create_request(requires_human=True)
    legacy_intent, legacy_confirm = flow.intent_id, flow.confirm
    assert legacy_intent != new_intent
    flow.click(action="submit", user=REQUESTER, coordinate=legacy_confirm)
    flow.click(action="submit", user=REQUESTER, coordinate=legacy_confirm)
    flow.drain_invokes()

    assert flow.authority.read_evidence(new_intent, "submission") == new_submission
    assert flow.authority.read_pending(new_intent) == new_pending
    assert flow.replay.read_claim(view_claim_key(flow._last_document, actor_id=REQUESTER)) == view_claim
    assert flow.submit_claim(new_intent) is None
    assert flow.submit_claim(legacy_intent)["state"] == "complete"
    assert flow.authority.read_pending(legacy_intent)["phase"] == "approval"
    assert flow.approval_post_count() == 2, "one approval prompt per intent, not one per press"
    assert flow.grant_queue_depth() == 0


def test_a_new_path_receipt_has_no_button_and_a_forged_submit_click_on_it_writes_nothing(flow, caplog):
    flow.submit_modal(requires_human=False)
    flow.drain_invokes()
    assert "github_jit_submit" not in json.dumps(flow.receipt_blocks())

    intent_id = flow.intent_id
    submission = flow.authority.read_evidence(intent_id, "submission")
    pending = flow.authority.read_pending(intent_id)
    queued = list(flow.fake_lambda.queue)
    queue_depth = flow.grant_queue_depth()
    keys_before = {item["replay_key"] for item in flow._resource.Table(REPLAY_TABLE).scan()["Items"]}

    with caplog.at_level("WARNING"):
        flow.click(action="submit", user=REQUESTER, coordinate=flow.confirm)

    assert "Refused a GitHub JIT submission: inconsistent_state" in caplog.text
    assert "reason=submit_claim_retention_elapsed" in caplog.text, "refused at check 5b, not by a commit rejection"
    assert "co_commit_rejected" not in caplog.text
    assert flow.submit_claim(intent_id) is None
    assert flow.authority.read_evidence(intent_id, "submission") == submission
    assert flow.authority.read_pending(intent_id) == pending
    assert flow.fake_lambda.queue == queued
    assert flow.grant_queue_depth() == queue_depth
    assert {item["replay_key"] for item in flow._resource.Table(REPLAY_TABLE).scan()["Items"]} == keys_before
