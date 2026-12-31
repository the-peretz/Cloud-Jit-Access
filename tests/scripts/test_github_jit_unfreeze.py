"""scripts/github_jit_unfreeze.py -- the operator command that clears a freeze.

Real store methods over moto seed the state; GitHub, the sync broker and STS
are fakes. Nothing here reaches AWS or GitHub.
"""

import ast
import io
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from boto3.dynamodb.types import TypeDeserializer
from scripts import github_jit_unfreeze as unfreeze
from src.github_jit.broker import BASELINE_READ_PERMISSIONS, LANE_PERMISSIONS, Lane
from src.github_jit.entitlement_store import (
    BaselineConflict,
    GrantStillInForce,
    StaleGeneration,
    StaleObservation,
)
from src.github_jit.models import DirectBaseline, ManagedGrant, OperationLifecycleState, ProviderOutcome

from tests.github_jit.test_baseline import _edge, _source, collaborators_page
from tests.github_jit.test_client import FakeOpener, http_error, json_response
from tests.github_jit.test_reconcile import (
    ENTITLEMENT_TABLE,
    dynamodb,  # noqa: F401 -- a pytest fixture, used by injection
    entitlements,  # noqa: F401 -- a pytest fixture, used by injection
)

KEY = "77/9/4242"
NOW = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)
SEEDED_AT = NOW - timedelta(hours=1)
FREEZE_REASON = "pre_write_state_drifted"


def _baseline(role, observed_at):
    return DirectBaseline(
        state=DirectBaseline.State.ABSENT if role is None else DirectBaseline.State.PRESENT,
        direct_role=role,
        source=DirectBaseline.Source.PERMISSION_SOURCES,
        observed_at=observed_at,
        evidence_ref="evidence://github/permission-sources",
    )


class FakeSts:
    def __init__(self, arn):
        self.arn = arn
        self.error = None

    def get_caller_identity(self):
        if self.error:
            raise self.error
        return {"Arn": self.arn} if self.arn else {}


class FakeLambda:
    """The sync broker's envelope, as ``src/app_github_broker.py`` returns it."""

    def __init__(self, token, permissions, log):
        self.calls = []
        self.token = token
        self.permissions = permissions
        self.log = log
        self.error = None
        self.envelope = None
        self.response_extra = {}

    def invoke(self, **kwargs):
        self.calls.append(kwargs)
        self.log.append("lambda")
        if self.error:
            raise self.error
        envelope = self.envelope or {"outcome": "issued", "token": self.token, "permissions": self.permissions}
        return {"StatusCode": 200, "Payload": io.BytesIO(json.dumps(envelope).encode()), **self.response_extra}


class RoutedOpener(FakeOpener):
    """``FakeOpener``'s request recording, answering by URL instead of by order."""

    def __init__(self, log):
        super().__init__()
        self.log = log
        self.repository = (200, {"id": 9, "owner": {"id": 77}, "node_id": "R_node"})
        self.user = (200, {"id": 4242, "login": "someone"})
        self.graphql = (200, None)
        self.live_role = "write"

    def __call__(self, request, timeout):
        self.requests.append(request)
        self.log.append("github")
        if request.full_url.endswith("/repositories/9"):
            status, body = self.repository
        elif request.full_url.endswith("/user/4242"):
            status, body = self.user
        else:
            assert request.full_url.endswith("/graphql")
            status, body = self.graphql
            if body is None:
                sources = [] if self.live_role is None else [_source("Repository", self.live_role)]
                body = collaborators_page([_edge(sources=sources)] if sources else [])
        if status >= 400:
            raise http_error(status, body)
        return json_response(status, body)


class RecordingStore:
    def __init__(self, store, log):
        self._store = store
        self._log = log

    def __getattr__(self, name):
        method = getattr(self._store, name)

        def recorded(*args, **kwargs):
            self._log.append(name)
            return method(*args, **kwargs)

        return recorded


class World:
    def __init__(self, dynamodb_client, store):
        self.dynamodb = dynamodb_client
        self.store = store
        self.log = []
        self.token = "sentinel-read-token-value"
        self.token_permissions = dict(LANE_PERMISSIONS[Lane.SYNC])
        self.lambda_client = FakeLambda(self.token, self.token_permissions, self.log)
        self.opener = RoutedOpener(self.log)
        self.caller_arn = "arn:aws:iam::123456789012:user/operator"
        self.sts = FakeSts(self.caller_arn)
        self.key = KEY
        self.reason = "ticket 1"
        self.seed()

    # -- state -------------------------------------------------------------

    def clear(self):
        for item in self.all_items():
            self.dynamodb.delete_item(TableName=ENTITLEMENT_TABLE, Key={"pk": item["pk"], "sk": item["sk"]})

    def begin(self, nonce, state=OperationLifecycleState.GRANT_PENDING, at=SEEDED_AT):
        return self.store.begin_operation(
            KEY,
            operation_id=f"op_{nonce}",
            nonce=nonce,
            state=state,
            now=at,
        ).operation

    def fail(self, operation, at=SEEDED_AT):
        return self.store.advance_generation(
            KEY,
            operation_id=operation.operation_id,
            expected_generation=operation.generation,
            state=OperationLifecycleState.FAILED,
            outcome=ProviderOutcome.DEFINITE_REJECTION,
            now=at,
        )

    def freeze(self, operation, at=SEEDED_AT, reason=FREEZE_REASON):
        return self.store.freeze_entitlement(KEY, expected_generation=operation.generation, now=at, reason=reason)

    def land(self, *, role="write", at=SEEDED_AT, expires_at=None, grant_id="grant-1"):
        """A landed grant through the real reserve / ready / record path."""
        operation = self.begin(grant_id, at=at)
        grant = ManagedGrant(
            grant_id=grant_id,
            role=role,
            granted_at=at,
            expires_at=expires_at or NOW + timedelta(hours=1),
            revoked=False,
        )
        self.store.reserve_expiry(
            KEY,
            grant_id=grant_id,
            intent_id="intent-1",
            organization_id="77",
            granted_at=grant.granted_at,
            expires_at=grant.expires_at,
            authorization_generation=1,
            expected_generation=operation.generation,
            now=at,
        )
        self.store.mark_expiry_delivery_ready(
            KEY,
            grant_id=grant_id,
            expires_at=grant.expires_at,
            schedule_name=f"github-expiry-intent-1-{grant_id}",
            schedule_arn=f"arn:aws:scheduler:us-east-1:123456789012:schedule/g/{grant_id}",
            now=at,
        )
        return self.store.record_active_grant(KEY, grant, expected_generation=operation.generation, now=at)

    def seed(self, *, baseline="read"):
        """The ordinary case: a finished operation, frozen an hour ago."""
        self.clear()
        if baseline is not False:
            self.store.save_first_baseline(KEY, _baseline(baseline, NOW - timedelta(days=1)), now=SEEDED_AT)
        return self.freeze(self.fail(self.begin("grant-1")))

    def add_revoked_grants(self, *roles):
        """Grant and revoke each role in turn, then freeze."""
        self.clear()
        self.store.save_first_baseline(KEY, _baseline("read", NOW - timedelta(days=1)), now=SEEDED_AT)
        operation = None
        for number, role in enumerate(roles, start=1):
            self.land(role=role, grant_id=f"grant-{number}")
            revoking = self.begin(f"revoke-{number}", state=OperationLifecycleState.REVOCATION_PENDING)
            operation = self.store.revoke_grant(
                KEY,
                f"grant-{number}",
                expected_generation=revoking.generation,
                now=SEEDED_AT,
                resolve_to=OperationLifecycleState.REVOKED,
            )
        self.freeze(operation or self.fail(self.begin("grant-1")))

    def arrange(self, scenario):
        getattr(self, f"_{scenario}")()

    # -- local scenarios ---------------------------------------------------

    def _blank_reason(self):
        self.reason = "   "

    def _team_key(self):
        self.key = "team/77/9/4242"

    def _two_segment_key(self):
        self.key = "77/9"

    def _no_operation_row(self):
        self.key = "77/9/1"

    def _not_frozen(self):
        self.clear()
        self.fail(self.begin("grant-1"))

    def _other_freeze_reason(self):
        self.clear()
        self.freeze(self.fail(self.begin("grant-1")), reason="something_else")

    def _state_grant_pending(self):
        self.clear()
        self.freeze(self.begin("grant-1"))

    def _state_active(self):
        self.clear()
        self.freeze(self.land())

    def _state_revocation_pending(self):
        self.clear()
        self.freeze(self.begin("revoke-1", state=OperationLifecycleState.REVOCATION_PENDING))

    def _unexpired_grant(self):
        self.clear()
        self.land()
        self.freeze(self.fail(self.begin("grant-2")))

    def _expired_unrevoked_grant(self):
        self.clear()
        earlier = NOW - timedelta(hours=3)
        self.land(at=earlier, expires_at=NOW - timedelta(hours=2))
        self.freeze(self.fail(self.begin("grant-2", at=earlier), at=earlier))

    def _changed_899_seconds_ago(self):
        self.clear()
        self.freeze(self.fail(self.begin("grant-1")), at=NOW - timedelta(seconds=899))

    def _no_baseline(self):
        self.seed(baseline=False)

    def _unknown_baseline(self):
        self.seed(baseline=False)
        unknown = DirectBaseline(
            state=DirectBaseline.State.UNKNOWN,
            direct_role=None,
            source=None,
            observed_at=SEEDED_AT,
            evidence_ref=None,
            reason="x",
        )
        self.store.save_first_baseline(KEY, unknown, now=SEEDED_AT)

    # -- GitHub scenarios --------------------------------------------------

    def _invoke_raises(self):
        self.lambda_client.error = RuntimeError(self.token)

    def _broker_refused(self):
        self.lambda_client.envelope = {"outcome": "refused", "reason": "installation_unconfigured"}

    def _function_error(self):
        self.lambda_client.response_extra = {"FunctionError": "Unhandled"}

    def _issued_without_token(self):
        self.lambda_client.envelope = {"outcome": "issued", "permissions": self.token_permissions}

    def _repository_404(self):
        self.opener.repository = (404, {"message": "Not Found"})

    def _repository_other_id(self):
        self.opener.repository = (200, {"id": 10, "owner": {"id": 77}, "node_id": "R_node"})

    def _repository_other_owner_id(self):
        self.opener.repository = (200, {"id": 9, "owner": {"id": 78}, "node_id": "R_node"})

    def _repository_without_node_id(self):
        self.opener.repository = (200, {"id": 9, "owner": {"id": 77}})

    def _user_404(self):
        self.opener.user = (404, {"message": "Not Found"})

    def _user_other_id(self):
        self.opener.user = (200, {"id": 4243, "login": "someone"})

    def _user_without_login(self):
        self.opener.user = (200, {"id": 4242})

    def _empty_permission_sources(self):
        self.opener.graphql = (200, collaborators_page([_edge(sources=[])]))

    def _graphql_error(self):
        self.opener.graphql = (200, {"errors": [{"message": "nope"}]})

    def set_live_role(self, role):
        self.opener.live_role = role

    # -- running -----------------------------------------------------------

    def run(self, *extra, store=None, now=NOW):
        return unfreeze.main(
            ["--key", self.key, "--reason", self.reason, *extra],
            store=store or self.store,
            lambda_client=self.lambda_client,
            sts_client=self.sts,
            opener=self.opener,
            now=now,
        )

    def fingerprint(self):
        return unfreeze.build_plan(
            store=self.store, lambda_client=self.lambda_client, entitlement_key=KEY, now=NOW, opener=self.opener
        ).fingerprint

    def apply(self, **kwargs):
        fingerprint = self.fingerprint()
        return self.run("--confirm", fingerprint, "--accept-role-change", **kwargs)

    def all_items(self):
        return self.dynamodb.scan(TableName=ENTITLEMENT_TABLE, ConsistentRead=True)["Items"]

    def audit_rows(self):
        deserializer = TypeDeserializer()
        return [
            {name: deserializer.deserialize(value) for name, value in item.items()}
            for item in self.all_items()
            if item["sk"]["S"].startswith("UNFREEZE#")
        ]


@pytest.fixture
def world(dynamodb, entitlements):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    return World(dynamodb, entitlements)


def _refused(capsys, reason):
    captured = capsys.readouterr()
    assert captured.err.startswith(f"refused: {reason}"), captured.err
    assert captured.out == ""
    return captured.err


LOCAL_REFUSALS = [
    ("blank_reason", "reason_required"),
    ("team_key", "team_key_has_no_freeze"),
    ("two_segment_key", "invalid_entitlement_key"),
    ("no_operation_row", "entitlement_not_found"),
    ("not_frozen", "not_frozen"),
    ("other_freeze_reason", "unsupported_freeze_reason"),
    ("state_grant_pending", "operation_active"),
    ("state_active", "operation_active"),
    ("state_revocation_pending", "operation_active"),
    ("unexpired_grant", "grant_active"),
    ("expired_unrevoked_grant", "grant_active"),
    ("changed_899_seconds_ago", "recently_changed"),
    ("no_baseline", "baseline_missing"),
    ("unknown_baseline", "baseline_unresolved"),
]
GITHUB_REFUSALS = [
    ("invoke_raises", "token_unavailable"),
    ("broker_refused", "token_unavailable"),
    ("function_error", "token_unavailable"),
    ("issued_without_token", "token_unavailable"),
    ("repository_404", "repository_unresolved"),
    ("repository_other_id", "repository_unresolved"),
    ("repository_other_owner_id", "repository_unresolved"),
    ("repository_without_node_id", "repository_unresolved"),
    ("user_404", "user_unresolved"),
    ("user_other_id", "user_unresolved"),
    ("user_without_login", "user_unresolved"),
    ("empty_permission_sources", "live_role_unresolved"),
    ("graphql_error", "live_role_unresolved"),
]


def test_dry_run_is_the_default_and_writes_nothing(world, capsys):
    before = world.all_items()
    assert world.run() == 0
    assert world.all_items() == before
    out = json.loads(capsys.readouterr().out)
    assert re.fullmatch(r"[0-9a-f]{16}", out.pop("fingerprint"))
    assert out == {
        "applied": False,
        "entitlement_key": KEY,
        "generation": world.store.read_operation_for_action(KEY).generation,
        "frozen_reason": FREEZE_REASON,
        "frozen_at": SEEDED_AT.isoformat(),
        "saved_role": "read",
        "live_role": "write",
        "role_changes": True,
        "possible_leftover_grant": False,
    }


def test_apply_clears_the_freeze_and_saves_the_live_role(world, capsys):
    assert world.apply() == 0
    assert world.store.read_operation_for_action(KEY).frozen is False
    assert world.store.read_baseline_for_action(KEY).direct_role == "write"
    [audit] = world.audit_rows()
    assert audit["actor"] == world.caller_arn
    assert audit["reason"] == "ticket 1"
    out = json.loads(capsys.readouterr().out)
    assert out["applied"] is True
    assert audit["sk"] == f"UNFREEZE#{out['unfreeze_id']}"


def test_no_direct_role_is_reported_as_null_and_saved_as_absent(world, capsys):
    world.set_live_role(None)
    assert world.apply() == 0
    out = json.loads(capsys.readouterr().out)
    assert out["live_role"] is None
    assert out["possible_leftover_grant"] is False
    assert world.store.read_baseline_for_action(KEY).state is DirectBaseline.State.ABSENT


def test_an_unchanged_role_needs_no_second_confirmation(world):
    world.set_live_role("read")
    assert world.run("--confirm", world.fingerprint()) == 0
    assert world.store.read_operation_for_action(KEY).frozen is False


def test_the_fingerprint_ignores_when_github_was_read(world):
    first = world.fingerprint()
    later = unfreeze.build_plan(
        store=world.store,
        lambda_client=world.lambda_client,
        entitlement_key=KEY,
        now=NOW + timedelta(minutes=5),
        opener=world.opener,
    )
    assert later.fingerprint == first


def test_apply_refuses_when_the_live_role_changed_since_the_dry_run(world, capsys):
    fingerprint = world.fingerprint()
    world.set_live_role("admin")
    before = world.all_items()
    assert world.run("--confirm", fingerprint, "--accept-role-change") == 2
    _refused(capsys, "plan_changed")
    assert world.all_items() == before


def test_apply_refuses_when_the_entitlement_was_frozen_again_since_the_dry_run(world, capsys):
    """A second freeze moves only ``frozen_at``, not the generation."""
    fingerprint = world.fingerprint()
    world.freeze(world.store.read_operation_for_action(KEY), at=NOW - timedelta(minutes=30))
    before = world.all_items()
    assert world.run("--confirm", fingerprint, "--accept-role-change") == 2
    _refused(capsys, "plan_changed")
    assert world.all_items() == before


def test_a_role_change_needs_its_own_confirmation(world, capsys):
    before = world.all_items()
    assert world.run("--confirm", world.fingerprint()) == 2
    _refused(capsys, "role_change_not_accepted")
    assert world.all_items() == before


@pytest.mark.parametrize("scenario, reason", LOCAL_REFUSALS)
def test_local_refusals_make_no_remote_call(world, capsys, scenario, reason):
    world.arrange(scenario)
    before = world.all_items()
    assert world.run() == 2
    _refused(capsys, reason)
    assert world.lambda_client.calls == [] and world.opener.requests == []
    assert world.all_items() == before


@pytest.mark.parametrize("key", ["77/9/0", "77/9/-1", "77/9/4242/1", "77/9/x", "77/9/\u0664", "77/9/4242\n", ""])
def test_a_key_that_is_not_three_positive_numbers_is_refused(world, capsys, key):
    world.key = key
    assert world.run() == 2
    _refused(capsys, "invalid_entitlement_key")
    assert world.lambda_client.calls == []


def test_a_change_exactly_fifteen_minutes_old_is_old_enough(world):
    world.clear()
    world.store.save_first_baseline(KEY, _baseline("read", NOW - timedelta(days=1)), now=SEEDED_AT)
    world.freeze(world.fail(world.begin("grant-1")), at=NOW - timedelta(seconds=900))
    assert world.apply() == 0


@pytest.mark.parametrize("scenario, reason", GITHUB_REFUSALS)
def test_an_unclear_github_answer_refuses_and_writes_nothing(world, capsys, scenario, reason):
    before = world.all_items()
    world.arrange(scenario)
    assert world.run() == 2
    err = _refused(capsys, reason)
    assert world.token not in err
    assert world.all_items() == before


def test_an_unresolved_live_role_prints_its_reason_code(world, capsys):
    world.arrange("graphql_error")
    world.run()
    assert "graphql_errors" in capsys.readouterr().err


@pytest.mark.parametrize("scenario", ["repository_404", "user_404"])
def test_a_failed_lookup_prints_the_client_reason_code(world, capsys, scenario):
    world.arrange(scenario)
    assert world.run() == 2
    assert re.search(r"_unresolved \([a-z0-9_]+\)", capsys.readouterr().err)


def test_token_minting_can_be_replaced_on_its_own(world, monkeypatch):
    monkeypatch.setattr(unfreeze, "mint_read_only_token", lambda client, organization_id: "replacement")
    assert world.run() == 0
    assert world.lambda_client.calls == []
    assert world.opener.requests[0].get_header("Authorization") == "Bearer replacement"


def test_a_dry_run_says_what_the_apply_will_need(world, capsys):
    world.add_revoked_grants("write")
    assert world.run() == 0
    err = capsys.readouterr().err
    assert "saved role: read, live role: write" in err
    assert "--accept-role-change" in err
    assert "may be left over from a grant" in err


def test_a_dry_run_with_no_role_change_asks_only_for_the_fingerprint(world, capsys):
    world.set_live_role("read")
    assert world.run() == 0
    err = capsys.readouterr().err
    assert "--accept-role-change" not in err and "left over" not in err


def test_a_failed_invoke_prints_only_the_exception_class(world, capsys):
    world.arrange("invoke_raises")
    world.run()
    err = capsys.readouterr().err
    assert "RuntimeError" in err and world.token not in err


@pytest.mark.parametrize(
    "permissions",
    [
        {**LANE_PERMISSIONS[Lane.SYNC], "administration": "write"},
        {name: value for name, value in LANE_PERMISSIONS[Lane.SYNC].items() if name != "members"},
        {},
        None,
    ],
)
def test_a_token_without_exactly_read_access_is_refused_before_any_github_call(world, capsys, permissions):
    world.lambda_client.permissions = permissions
    assert world.run() == 2
    _refused(capsys, "token_not_read_only")
    assert world.opener.requests == []


@pytest.mark.parametrize("variable", ["JIT_RELEASE_PROJECT", "TF_VAR_project_name"])
def test_the_sync_broker_name_follows_the_project_name(world, monkeypatch, variable):
    monkeypatch.delenv("JIT_RELEASE_PROJECT", raising=False)
    monkeypatch.setenv(variable, "acme-access")

    world.run()

    assert [call["FunctionName"] for call in world.lambda_client.calls] == ["acme-access-github-broker-sync"]


def test_the_sync_broker_is_invoked_unqualified_for_the_key_organization(world):
    world.run()
    [call] = world.lambda_client.calls
    assert call == {
        "FunctionName": "cloud-access-bot-github-broker-sync",
        "InvocationType": "RequestResponse",
        "Payload": json.dumps({"organization_id": "77"}).encode(),
    }


def test_the_lambda_client_waits_and_never_retries(world, monkeypatch):
    built = {}

    def client(service, **kwargs):
        built[service] = kwargs
        return world.lambda_client

    monkeypatch.setattr(unfreeze.boto3, "client", client)
    assert unfreeze.main(["--key", KEY, "--reason", "r"], store=world.store, opener=world.opener, now=NOW) == 0
    config = built["lambda"]["config"]
    assert config.read_timeout == 35
    assert config.retries == {"max_attempts": 0}


def test_an_apply_reads_in_order_and_reads_github_again(world):
    fingerprint = world.fingerprint()
    world.log.clear()
    assert (
        world.run("--confirm", fingerprint, "--accept-role-change", store=RecordingStore(world.store, world.log)) == 0
    )
    assert world.log == [
        "read_operation_for_action",
        "refuse_unrevoked_grants",
        "read_active_grants_for_action",
        "read_baseline_for_action",
        "lambda",
        "github",
        "github",
        "github",
        "unfreeze_entitlement",
    ]


@pytest.mark.parametrize(
    "error, reason",
    [
        (GrantStillInForce, "grant_active"),
        (StaleObservation, "recently_changed"),
        (StaleGeneration, "plan_changed"),
        (BaselineConflict, "plan_changed"),
        (lambda _: ValueError("actor_and_reason_required"), "actor_and_reason_required"),
        (lambda _: ValueError("baseline_unresolved"), "baseline_unresolved"),
    ],
)
def test_a_store_refusal_is_named_and_never_a_traceback(world, capsys, monkeypatch, error, reason):
    def refuse(*args, **kwargs):
        raise error("sentinel-exception-text")

    monkeypatch.setattr(world.store, "unfreeze_entitlement", refuse)
    assert world.apply() == 2
    err = _refused(capsys, reason)
    assert "sentinel-exception-text" not in err and "Traceback" not in err


@pytest.mark.parametrize("failure", ["sts_raises", "no_arn"])
def test_an_unknown_caller_is_refused_before_any_write(world, capsys, failure):
    if failure == "sts_raises":
        world.sts.error = RuntimeError("sentinel-exception-text")
    else:
        world.sts.arn = None
    before = world.all_items()
    assert world.apply() == 2
    assert "sentinel-exception-text" not in _refused(capsys, "actor_and_reason_required")
    assert world.all_items() == before


def test_an_unexpected_error_shows_only_its_class(world, capsys, monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError(world.token)

    monkeypatch.setattr(world.store, "unfreeze_entitlement", fail)
    assert world.apply() == 1
    err = capsys.readouterr().err
    assert "RuntimeError" in err and "dry run" in err
    assert world.token not in err and "Traceback" not in err


def test_an_unreadable_grant_row_counts_as_a_grant_in_force(world, capsys):
    world.dynamodb.put_item(TableName=ENTITLEMENT_TABLE, Item={"pk": {"S": f"ENT#{KEY}"}, "sk": {"S": "GRANT#broken"}})
    assert world.run() == 2
    _refused(capsys, "grant_active")
    assert world.lambda_client.calls == []


def test_a_full_apply_only_reads_from_github(world):
    assert world.apply() == 0
    assert world.opener.requests
    for request in world.opener.requests:
        if request.get_method() == "GET":
            continue
        assert request.get_method() == "POST" and request.full_url.endswith("/graphql")
        assert "mutation" not in json.loads(request.data)["query"]
    assert {c["FunctionName"] for c in world.lambda_client.calls} == {"cloud-access-bot-github-broker-sync"}


def test_the_token_is_never_printed(world, capsys, caplog):
    assert world.apply() == 0
    captured = capsys.readouterr()
    assert world.token not in captured.out + captured.err + caplog.text


@pytest.mark.parametrize(
    "grant_roles, live, flagged",
    [
        (("write",), "write", True),
        (("write",), "admin", True),
        (("admin",), "write", False),
        (("write",), "read", False),
        # An older, stronger row must not hide a weaker leftover.
        (("admin", "write"), "write", True),
        (("admin", "maintain"), "write", False),
        ((), "admin", False),
    ],
)
def test_a_role_at_or_above_an_old_grant_is_flagged(world, capsys, grant_roles, live, flagged):
    world.add_revoked_grants(*grant_roles)
    world.set_live_role(live)
    assert world.run() == 0
    assert json.loads(capsys.readouterr().out)["possible_leftover_grant"] is flagged


@pytest.mark.parametrize("revoked", [{"S": "false"}, {"S": "true"}, {"N": "1"}, {"BOOL": False}])
def test_only_a_real_true_counts_as_revoked(world, capsys, revoked):
    world.add_revoked_grants("write")
    world.dynamodb.update_item(
        TableName=ENTITLEMENT_TABLE,
        Key={"pk": {"S": f"ENT#{KEY}"}, "sk": {"S": "GRANT#grant-1"}},
        UpdateExpression="SET revoked = :revoked",
        ExpressionAttributeValues={":revoked": revoked},
    )
    assert world.run() == 2
    _refused(capsys, "grant_active")
    assert world.lambda_client.calls == []


@pytest.mark.parametrize(
    "damage",
    [
        "REMOVE baseline_observed_at",
        "REMOVE baseline_state",
        "SET baseline_observed_at = :junk",
        "SET baseline_source = :junk",
    ],
)
def test_a_saved_baseline_that_cannot_be_read_is_refused(world, capsys, damage):
    values = {"ExpressionAttributeValues": {":junk": {"S": "junk"}}} if ":junk" in damage else {}
    world.dynamodb.update_item(
        TableName=ENTITLEMENT_TABLE,
        Key={"pk": {"S": f"ENT#{KEY}"}, "sk": {"S": "BASELINE"}},
        UpdateExpression=damage,
        **values,
    )
    assert world.run() == 2
    _refused(capsys, "baseline_unresolved")
    assert world.lambda_client.calls == []


@pytest.mark.parametrize("shortened", ["--accept-role", "--acc"])
def test_a_shortened_flag_is_rejected(world, capsys, shortened):
    fingerprint = world.fingerprint()
    before = world.all_items()
    with pytest.raises(SystemExit) as exited:
        world.run("--confirm", fingerprint, shortened)
    assert exited.value.code == 2
    assert "unrecognized arguments" in capsys.readouterr().err
    assert world.all_items() == before


def test_the_token_set_seen_live_is_accepted(world):
    world.lambda_client.permissions = {
        "metadata": "read",
        "administration": "read",
        "members": "read",
        "organization_administration": "read",
    }
    assert world.run() == 0


def test_an_empty_confirm_is_a_dry_run(world, capsys):
    before = world.all_items()
    assert world.run("--confirm", "") == 0
    assert json.loads(capsys.readouterr().out)["applied"] is False
    assert world.all_items() == before


@pytest.mark.parametrize("error", [KeyError, TypeError, ValueError])
def test_a_grant_row_that_breaks_between_the_two_reads_is_refused(world, capsys, monkeypatch, error):
    def fail(entitlement_key):
        raise error("sentinel-exception-text")

    monkeypatch.setattr(world.store, "read_active_grants_for_action", fail)
    assert world.run() == 2
    assert "sentinel-exception-text" not in _refused(capsys, "grant_active")
    assert world.lambda_client.calls == []


def test_the_exported_reasons_are_exactly_the_ones_the_script_raises():
    tree = ast.parse(Path(unfreeze.__file__).read_text())
    raised = {
        node.args[0].value
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and getattr(node.func, "id", None) == "UnfreezeRefused"
        and isinstance(node.args[0], ast.Constant)
    }
    assert raised == set(unfreeze.REFUSAL_REASONS)
    assert len(unfreeze.REFUSAL_REASONS) == len(raised)


def test_an_unknown_refusal_reason_is_rejected():
    with pytest.raises(ValueError):
        unfreeze.UnfreezeRefused("not_a_reason")


def test_the_sync_lane_holds_the_baseline_read_set():
    lane = LANE_PERMISSIONS[Lane.SYNC]
    assert set(BASELINE_READ_PERMISSIONS.items()) <= set(lane.items())
    assert set(lane.values()) == {"read"}
