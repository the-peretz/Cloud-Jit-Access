"""The scheduled sync Lambda's handler.

TWO PROPERTIES DOMINATE THIS FILE, and neither is visible to any other test.

**The scope cannot be supplied by the caller.** The handler reads the
organization from its environment and cross-checks it against the protected
``github_installation`` document. An event carrying an organization is not
rejected -- it is never consulted -- so the assertion that matters is on the
payload actually SENT to the broker (``b"{}"``) and on which organization was
enumerated, not on a validation branch that could be removed without any test
noticing.

**The token never escapes.** The broker's response carries a live installation
token. Asserting "we did not log it" is only meaningful if something was
logged at all, so the token test asserts on captured records AND that records
exist.

Note what these tests can and cannot see: moto authorizes everything, so no
test here can observe a missing IAM grant, a missing environment variable, or
a schedule that does not exist. Those live in
``tests/terraform/test_github_jit.py`` and are derived from source.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime

import boto3
import pytest
from moto import mock_aws
from src.github_jit.catalog import SnapshotLayout

POLICY_TABLE = "test-gh-sync-policy"
CATALOG_TABLE = "test-gh-sync-catalog"
BROKER_FUNCTION = "cloud-access-bot-github-broker-sync"

ORG_ID = "1234567"
ORG_LOGIN = "acme-test"
INSTALLATION_ID = "82000002"
TOKEN = "ghs_liveSyncTokenMustNeverBeLogged0001"

NOW = datetime(2026, 9, 7, 12, 0, tzinfo=UTC)


class _Context:
    aws_request_id = "sched-1"


@pytest.fixture
def env(monkeypatch):
    """Real DynamoDB semantics via moto, the seeded installation document, and
    the four environment variables terraform sets."""
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=POLICY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "authority_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "authority_key", "AttributeType": "S"}],
        )
        client.create_table(
            TableName=CATALOG_TABLE,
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
        monkeypatch.setenv("POLICY_AUTHORITY_TABLE", POLICY_TABLE)
        monkeypatch.setenv("GITHUB_CATALOG_TABLE", CATALOG_TABLE)
        monkeypatch.setenv("GITHUB_ORGANIZATIONS", f"{ORG_ID}:{ORG_LOGIN}")
        monkeypatch.setenv("GITHUB_SYNC_BROKER_FUNCTION_NAME", BROKER_FUNCTION)
        monkeypatch.setenv("AWS_REGION", "us-east-1")

        from src.security.policy_authority import PolicyAuthorityStore

        policy_store = PolicyAuthorityStore(table_name=POLICY_TABLE, region_name="us-east-1")
        policy_store.put(
            f"github_installation#{ORG_ID}",
            {"organization_id": ORG_ID, "installation_id": INSTALLATION_ID},
            expected_version=None,
            updated_by="admin",
            now=NOW,
        )
        yield policy_store, monkeypatch


class _FakeLambdaClient:
    """Captures the invoke so the PAYLOAD can be asserted on."""

    def __init__(self, envelope, *, status=200, function_error=None):
        self.envelope = envelope
        self.status = status
        self.function_error = function_error
        self.calls: list[dict] = []

    def invoke(self, *, FunctionName, **kwargs):
        call = {"FunctionName": FunctionName, **kwargs}
        self.calls.append(call)
        response = {"StatusCode": self.status, "Payload": _Body(json.dumps(self.envelope).encode())}
        if self.function_error:
            response["FunctionError"] = self.function_error
        return response


class _Body:
    def __init__(self, raw):
        self._raw = raw

    def read(self):
        return self._raw


def _issued(**overrides):
    envelope = {
        "outcome": "issued",
        "token": TOKEN,
        "expires_at": "2026-09-07T13:00:00+00:00",
        "installation_id": INSTALLATION_ID,
        "repository_ids": None,
        "permissions": {"metadata": "read", "administration": "read", "members": "read"},
    }
    envelope.update(overrides)
    return envelope


def _install(monkeypatch, fake_lambda, *, repos=None, identities=None):
    """Wire the broker invoke and both enumerations.

    The two sync seams are stubbed rather than driven through a fake GitHub
    transport: this file is about the HANDLER's orchestration and refusal
    ordering. What each sync does with a real response is covered exhaustively
    in test_catalog.py / test_identity.py.
    """
    import src.app_github_sync as handler

    monkeypatch.setattr(handler.boto3, "client", lambda *a, **k: fake_lambda)

    seen: dict = {}

    def fake_sync_catalog(**kwargs):
        from src.github_jit.catalog import CatalogSyncOutcome, SyncResult

        seen["catalog"] = kwargs
        return SyncResult(CatalogSyncOutcome.PUBLISHED, generation=1, item_count=len(repos or []))

    def fake_sync_identities(**kwargs):
        from src.github_jit.identity import IdentitySyncOutcome, IdentitySyncResult

        seen["identity"] = kwargs
        return IdentitySyncResult(IdentitySyncOutcome.PUBLISHED, generation=1, item_count=len(identities or []))

    monkeypatch.setattr("src.github_jit.catalog.sync_catalog", fake_sync_catalog)
    monkeypatch.setattr("src.github_jit.identity.sync_identities", fake_sync_identities)
    return seen


# ---------------------------------------------------------------------------
# The scope is configured, never caller-supplied
# ---------------------------------------------------------------------------


def test_the_broker_payload_is_exactly_one_allow_listed_org(env):
    """The only thing in the payload is the organization to mint for, taken
    from the configured list. No ``lane``, no installation: every scope value
    is read from durable state, and the lane is a property of which function
    was invoked."""
    _policy_store, monkeypatch = env
    fake = _FakeLambdaClient(_issued())
    _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert result["outcome"] == "completed"
    assert len(fake.calls) == 1
    assert fake.calls[0]["Payload"] == json.dumps({"organization_id": ORG_ID}).encode()
    assert fake.calls[0]["InvocationType"] == "RequestResponse"
    assert fake.calls[0]["FunctionName"] == BROKER_FUNCTION


def test_an_event_cannot_redirect_the_sync_at_another_organization(env):
    """THE AUTHORIZATION PROPERTY. A forged event naming another organization
    changes nothing: the enumerated scope still comes from configuration.

    Asserted on what the sync seams were actually CALLED WITH, because a
    handler that read the event would differ only there -- a test that merely
    checked the outcome would pass either way.
    """
    _policy_store, monkeypatch = env
    fake = _FakeLambdaClient(_issued())
    seen = _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    hostile = {
        "organization_id": "999666",
        "organization_login": "attacker-org",
        "lane": "grant",
        "repository_ids": ["1"],
    }
    result = lambda_handler(hostile, _Context())

    assert result["outcome"] == "completed"
    for lane in ("catalog", "identity"):
        assert seen[lane]["organization_id"] == ORG_ID, f"{lane} used a caller-supplied organization"
        assert seen[lane]["organization_login"] == ORG_LOGIN
    # And neither the forged organization nor the forged lane reached the
    # broker: its payload is the CONFIGURED organization, nothing else.
    assert fake.calls[0]["Payload"] == json.dumps({"organization_id": ORG_ID}).encode()


def test_a_configured_organization_that_the_document_does_not_cover_refuses(env):
    """Task 13 section 11's deferred cross-check, landing here.

    A stale or compromised installation document must not be able to define
    its own scope, and configuration must not be able to point at an
    organization the installation does not cover. They must AGREE.
    """
    policy_store, monkeypatch = env
    monkeypatch.setenv("GITHUB_ORGANIZATIONS", "77777:acme-test")
    policy_store.put(
        "github_installation#77777",
        {"organization_id": ORG_ID, "installation_id": INSTALLATION_ID},
        expected_version=None,
        updated_by="admin",
        now=NOW,
    )
    fake = _FakeLambdaClient(_issued())
    _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert _top(result) == {"outcome": "refused", "reason": "installation_organization_mismatch"}
    # REFUSED BEFORE MINTING. No credential is obtained for work that is about
    # to be refused.
    assert fake.calls == []


def test_no_installation_document_at_all_refuses_rather_than_proceeding(env):
    """Absence is a rollout gate that blocks, never "proceed without one"."""
    _policy_store, monkeypatch = env
    boto3.client("dynamodb", region_name="us-east-1").delete_item(
        TableName=POLICY_TABLE, Key={"authority_key": {"S": f"github_installation#{ORG_ID}"}}
    )
    fake = _FakeLambdaClient(_issued())
    _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert _top(result) == {"outcome": "refused", "reason": "installation_unconfigured"}
    assert fake.calls == []


@pytest.mark.parametrize("value", ["", "   ", "1234567", "1234567:acme-test,", "abc:acme-test"])
def test_an_empty_configured_organization_is_not_every_organization(env, value):
    """An empty or malformed list must REFUSE, not widen."""
    _policy_store, monkeypatch = env
    monkeypatch.setenv("GITHUB_ORGANIZATIONS", value)
    fake = _FakeLambdaClient(_issued())
    _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert _top(result) == {"outcome": "refused", "reason": "organization_unconfigured"}
    assert fake.calls == []


@pytest.mark.parametrize(
    "absent",
    ["GITHUB_ORGANIZATIONS", "POLICY_AUTHORITY_TABLE"],
)
def test_an_ABSENT_scope_variable_refuses_exactly_like_an_empty_one(env, absent):
    """An unset variable must REFUSE, not raise.

    The distinction matters because of what an escaping exception costs. A
    ``KeyError`` out of ``lambda_handler`` is a Lambda FUNCTION ERROR, and
    EventBridge Scheduler's default retry policy is ~185 attempts over 24
    hours -- the retry storm ``_mint_sync_token``'s own comment already guards
    against for the broker invoke. Worse, the refusal path is what writes the
    STATUS row, so an escaping exception leaves ``read_status`` still
    reporting the last GREEN sync while nothing has been refreshed for a day.
    Silent staleness is the failure mode, not a crash somebody notices.

    Both shapes are tested for all three variables because the behaviour was
    inconsistent WITHIN one function: ``GITHUB_SYNC_BROKER_FUNCTION_NAME``'s
    ``KeyError`` was already caught, and these three were not.
    """
    _policy_store, monkeypatch = env
    monkeypatch.delenv(absent, raising=False)
    fake = _FakeLambdaClient(_issued())
    _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert result["outcome"] == "refused"
    assert result["reason"] in {"organization_unconfigured", "policy_table_unconfigured"}
    assert fake.calls == [], "a token was minted despite an unconfigured scope"


def test_an_EMPTY_policy_table_name_refuses_rather_than_reaching_dynamodb(env):
    """``POLICY_AUTHORITY_TABLE=""`` is not a table. Empty was as broken as
    absent here: an empty name reaches botocore and raises from inside
    ``resolve_installation``, which is the same escaping-exception failure."""
    _policy_store, monkeypatch = env
    monkeypatch.setenv("POLICY_AUTHORITY_TABLE", "")
    fake = _FakeLambdaClient(_issued())
    _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert _top(result) == {"outcome": "refused", "reason": "policy_table_unconfigured"}
    assert fake.calls == []


def _status_items() -> list[dict]:
    from boto3.dynamodb.conditions import Key

    table = boto3.resource("dynamodb", region_name="us-east-1").Table(CATALOG_TABLE)
    return table.query(KeyConditionExpression=Key("pk").eq("STATUS"), ConsistentRead=True)["Items"]


def test_an_unset_scope_refuses_with_the_alarm_log_line_and_writes_no_status_row(env, caplog):
    """No organization is known, so there is no per-org STATUS key to write and
    the legacy unsuffixed key is retired. The ``github_jit.sync.refused`` log
    line is what the refusal alarm's metric filter keys on."""
    _policy_store, monkeypatch = env
    monkeypatch.delenv("GITHUB_ORGANIZATIONS", raising=False)
    _install(monkeypatch, _FakeLambdaClient(_issued()))
    caplog.set_level(logging.ERROR)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert result == {"outcome": "refused", "reason": "organization_unconfigured"}
    assert any(
        record.getMessage() == "github_jit.sync.refused reason=organization_unconfigured" for record in caplog.records
    )
    assert _status_items() == [], "an org-less refusal must not write any STATUS row, least of all the legacy key"


# ---------------------------------------------------------------------------
# The token never escapes
# ---------------------------------------------------------------------------


def test_the_token_never_appears_in_anything_logged(env, caplog):
    """The broker response contains a live credential. Nothing may log it,
    and the response must never be logged wholesale."""
    _policy_store, monkeypatch = env
    fake = _FakeLambdaClient(_issued())
    _install(monkeypatch, fake)
    caplog.set_level(logging.DEBUG)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    # A "nothing was logged" pass would be vacuous.
    assert caplog.records, "no log records captured -- this test would assert nothing"
    for record in caplog.records:
        assert TOKEN not in record.getMessage(), f"the token was logged: {record.name}"
        assert TOKEN not in str(record.args)
    assert TOKEN not in json.dumps(result), "the token was returned to the caller"


def test_the_handler_returns_outcomes_and_never_the_broker_envelope(env):
    """The return value is what the Scheduler records. It carries outcomes
    only -- no token, no expiry, no permissions map."""
    _policy_store, monkeypatch = env
    fake = _FakeLambdaClient(_issued())
    _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert _top(result) == {"outcome": "completed", "catalog": "published", "identity": "published"}


# ---------------------------------------------------------------------------
# Broker refusals: structured, never a crash, never a retry storm
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "reason",
    [
        "installation_unconfigured",
        "app_key_unavailable",
        "app_authentication_rejected",
        "token_mint_failed",
        "token_response_malformed",
        "permissions_not_as_requested",
    ],
)
def test_every_sync_lane_refusal_is_returned_structured(env, reason):
    """The six sync-lane reasons. A refusal carries a reason and NO token, and
    must not raise: an exception would become a Scheduler retry, and under the
    default retry policy a GitHub outage becomes a retry storm.

    Note there is deliberately no ``api_reserve_exhausted`` for sync -- that
    reserve belongs to the revocation lane.
    """
    _policy_store, monkeypatch = env
    fake = _FakeLambdaClient({"outcome": "refused", "reason": reason})
    seen = _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert _top(result) == {"outcome": "refused", "reason": f"broker_{reason}"}
    # Namespaced, so an operator can tell a credential failure from an
    # enumeration failure.
    assert result["reason"].startswith("broker_")
    # NOTHING was synced, so no snapshot was disturbed.
    assert seen == {}


@pytest.mark.parametrize(
    "envelope",
    [
        {"outcome": "issued"},  # issued with no token
        {"outcome": "issued", "token": ""},  # issued with an empty token
        {"outcome": "something_else", "token": TOKEN},  # neither documented outcome
        {},  # no outcome at all
    ],
)
def test_a_malformed_broker_envelope_is_refused_not_assumed_successful(env, envelope):
    """Anything that is not a well-formed ``issued`` is refused. An "issued"
    with nothing in it must never be treated as success."""
    _policy_store, monkeypatch = env
    fake = _FakeLambdaClient(envelope)
    seen = _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    # A handler that assumed success would raise KeyError reaching for the
    # token rather than fail an assertion, and a red for the wrong reason
    # proves nothing. Converted here so the assertion below is what reports.
    try:
        result = lambda_handler({}, _Context())
    except Exception as error:  # noqa: BLE001 -- see above
        result = {"outcome": f"RAISED {type(error).__name__}", "reason": str(error)}

    assert result["outcome"] == "refused", (
        f"a malformed broker envelope must be REFUSED, not assumed successful; got {result}"
    )
    assert result["reason"] in {"broker_response_malformed", "broker_unknown"}
    # Nothing was synced, so no snapshot was disturbed by a credential that
    # may not exist.
    assert seen == {}


def test_a_broker_function_error_does_not_reach_the_sync(env):
    """A broker crash is ambiguous, never a decision. Its FunctionError
    payload is a traceback from a process that had the token in scope, so it
    is not logged either."""
    _policy_store, monkeypatch = env
    fake = _FakeLambdaClient({"errorMessage": TOKEN}, function_error="Unhandled")
    seen = _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert _top(result) == {"outcome": "refused", "reason": "broker_unavailable"}
    assert seen == {}


# ---------------------------------------------------------------------------
# The two lanes are independent
# ---------------------------------------------------------------------------


def test_a_catalog_failure_does_not_skip_the_identity_sync(env):
    """They fail for different reasons, and a stale identity set blocks every
    grant -- so skipping identity because the catalog failed widens one
    outage into two."""
    _policy_store, monkeypatch = env
    fake = _FakeLambdaClient(_issued())
    _install(monkeypatch, fake)

    from src.github_jit.catalog import CatalogSyncOutcome, SyncResult

    identity_ran = {}

    def failing_catalog(**kwargs):
        return SyncResult(CatalogSyncOutcome.FAILED_INCOMPLETE, reason="rate_limited")

    def recording_identity(**kwargs):
        from src.github_jit.identity import IdentitySyncOutcome, IdentitySyncResult

        identity_ran["yes"] = True
        return IdentitySyncResult(IdentitySyncOutcome.PUBLISHED, generation=2, item_count=3)

    monkeypatch.setattr("src.github_jit.catalog.sync_catalog", failing_catalog)
    monkeypatch.setattr("src.github_jit.identity.sync_identities", recording_identity)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert identity_ran == {"yes": True}, "the identity sync was skipped because the catalog failed"
    assert _top(result) == {"outcome": "completed", "catalog": "failed_incomplete", "identity": "published"}


def test_each_lane_gets_its_own_client_and_therefore_its_own_time_budget(env):
    """The identity walk used to run on whatever the catalog left of ONE shared
    ~30s budget (19 github-sync-partial-failure alarms). Each lane now gets a
    client of its own, built at that lane's start so its budget anchors then,
    while the store stays shared. Still one client PER LANE per invocation:
    a client reused across invocations would hand later work an expired
    budget."""
    _policy_store, monkeypatch = env
    fake = _FakeLambdaClient(_issued())
    seen = _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    lambda_handler({}, _Context())

    assert seen["catalog"]["client"] is not seen["identity"]["client"], "the lanes share one budget"
    assert seen["catalog"]["store"] is seen["identity"]["store"]


def test_the_sync_lanes_get_a_60_second_budget(env):
    """30 s was a cliff for a growing org; 60 s per lane is at most 120 s inside
    the function's 240 s timeout."""
    _policy_store, monkeypatch = env
    fake = _FakeLambdaClient(_issued())
    seen = _install(monkeypatch, fake)
    configs: list = []

    import src.github_jit.client as client_module

    real_client = client_module.GitHubApiClient

    def recording_client(**kwargs):
        configs.append(kwargs["config"])
        return real_client(**kwargs)

    monkeypatch.setattr(client_module, "GitHubApiClient", recording_client)

    from src.app_github_sync import lambda_handler

    lambda_handler({}, _Context())

    assert [c.worker_timeout_seconds for c in configs] == [60, 60]
    assert seen["catalog"]["config"].worker_timeout_seconds == 60
    assert seen["identity"]["config"].worker_timeout_seconds == 60
    assert seen["catalog"]["config"].ambiguous_call_quarantine_seconds == 180


def test_the_identity_client_is_built_after_the_catalog_lane_finishes(env):
    """Budget split proof: the identity client's deadline anchors when it is
    CONSTRUCTED, so it must not be constructed before the catalog sync runs."""
    _policy_store, monkeypatch = env
    fake = _FakeLambdaClient(_issued())
    _install(monkeypatch, fake)
    order: list[str] = []

    import src.github_jit.client as client_module

    real_client = client_module.GitHubApiClient

    def recording_client(**kwargs):
        order.append("client")
        return real_client(**kwargs)

    monkeypatch.setattr(client_module, "GitHubApiClient", recording_client)
    stub_catalog = __import__("src.github_jit.catalog", fromlist=["x"]).sync_catalog

    def catalog(**kwargs):
        order.append("catalog")
        return stub_catalog(**kwargs)

    monkeypatch.setattr("src.github_jit.catalog.sync_catalog", catalog)

    from src.app_github_sync import lambda_handler

    lambda_handler({}, _Context())

    assert order == ["client", "catalog", "client"]


def test_an_identity_failure_does_not_unpublish_the_catalog(env):
    """The catalog is persisted by its own lane before identity starts, so an
    identity failure only surfaces in the identity outcome."""
    _policy_store, monkeypatch = env
    fake = _FakeLambdaClient(_issued())
    _install(monkeypatch, fake)

    def failing_identity(**kwargs):
        from src.github_jit.identity import IdentitySyncOutcome, IdentitySyncResult

        return IdentitySyncResult(IdentitySyncOutcome.FAILED_INCOMPLETE, reason="transport_failure")

    monkeypatch.setattr("src.github_jit.identity.sync_identities", failing_identity)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert _top(result) == {"outcome": "completed", "catalog": "published", "identity": "failed_incomplete"}


def test_the_handler_sets_the_root_log_level_explicitly():
    """logging.basicConfig is a NO-OP in Lambda -- awslambdaric pre-installs a
    WARNING root handler, so an INFO line is silently discarded unless the
    level is set explicitly. A documented incident in this repo."""
    import ast

    source = (__import__("pathlib").Path(__file__).parents[2] / "src" / "app_github_sync.py").read_text()

    tree = ast.parse(source)
    # Checked on CALLS, not on the text: the module comment legitimately names
    # basicConfig to record why it is not used, and a substring pin would
    # forbid explaining the trap.
    called = {
        node.func.attr for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    assert "basicConfig" not in called, "basicConfig does nothing in Lambda"
    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "setLevel"
    ]
    assert calls, "the root log level is never set explicitly, so every logger.info is discarded in Lambda"


# ---------------------------------------------------------------------------
# The invoke itself can raise, and a refusal must leave a DURABLE signal
# ---------------------------------------------------------------------------


class _RaisingLambdaClient:
    """The shape of a first-deploy failure: AccessDenied from IAM drift, or
    ResourceNotFoundException when the broker is gated off but this schedule
    is on."""

    def __init__(self, error):
        self.error = error
        self.calls: list[dict] = []

    def invoke(self, **kwargs):
        self.calls.append(kwargs)
        raise self.error


@pytest.mark.parametrize(
    "error",
    [
        Exception("AccessDeniedException: not authorized to perform lambda:InvokeFunction"),
        RuntimeError("ResourceNotFoundException: Function not found"),
        TimeoutError("read timeout"),
    ],
)
def test_an_invoke_that_RAISES_becomes_a_structured_refusal(env, error):
    """THE MOST LIKELY FAILURE AT FIRST DEPLOY, and the one that must not
    escape.

    An exception leaving this handler is a Lambda function error, and
    EventBridge Scheduler's DEFAULT retry policy is ~185 attempts over 24
    hours -- so an IAM misconfiguration or a gated-off broker would become a
    24-hour retry storm against the credential broker rather than one
    alertable failed cycle.
    """
    _policy_store, monkeypatch = env
    fake = _RaisingLambdaClient(error)
    seen = _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    # An ESCAPING exception is the defect itself, so it is converted here
    # rather than allowed to be the test's red: pytest reporting the raw
    # exception would be a crash-nearby, and the assertion below names what
    # is actually wrong (Scheduler retries a function error ~185 times).
    try:
        result = lambda_handler({}, _Context())
    except Exception as escaped:  # noqa: BLE001 -- see above
        result = {"outcome": f"RAISED {type(escaped).__name__}"}

    assert _top(result) == {"outcome": "refused", "reason": "broker_unavailable"}, (
        f"the invoke failure escaped instead of becoming a structured refusal: {result}"
    )
    assert seen == {}, "a sync ran without a credential"


def test_the_raised_exceptions_text_is_never_logged(env, caplog):
    """A botocore error string carries AWS-composed text; only the exception
    CLASS is logged. The house pattern in src/services/grant_execution.py."""
    _policy_store, monkeypatch = env
    secret_text = "AccessDenied for arn:aws:iam::900000001001:role/secret-detail"
    _install(monkeypatch, _RaisingLambdaClient(Exception(secret_text)))
    caplog.set_level(logging.DEBUG)

    from src.app_github_sync import lambda_handler

    escaped = None
    try:
        lambda_handler({}, _Context())
    except Exception as error:  # noqa: BLE001 -- the escape itself is asserted by the test above
        escaped = error
    # Recorded rather than swallowed, so a reader can see this test tolerates
    # the escape ONLY because its sibling above is what pins it.
    assert escaped is None or isinstance(escaped, Exception)

    assert caplog.records, "no log records captured -- this test would assert nothing"
    for record in caplog.records:
        assert secret_text not in record.getMessage(), "the AWS-composed error text was logged"


def test_a_broker_refusal_records_a_durable_per_org_status_row_for_both_kinds(env):
    """A log line is not an operator-facing signal.

    Without a STATUS row, a broker refusing every five minutes for a day
    leaves ``read_status`` still reporting the last GREEN sync -- the durable
    record disagrees with reality. Recorded for BOTH kinds, because a
    credential or scope failure stops both lanes. Per-org keys only.
    """
    _policy_store, monkeypatch = env
    fake = _FakeLambdaClient({"outcome": "refused", "reason": "token_mint_failed"})
    _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler
    from src.github_jit.catalog import CatalogStore

    result = lambda_handler({}, _Context())
    assert result["outcome"] == "refused"

    store = CatalogStore(table_name=CATALOG_TABLE, region_name="us-east-1")
    for kind in ("CATALOG", "IDENTITY"):
        status = store.read_status(kind, layout=SnapshotLayout(ORG_ID))
        assert status is not None, f"no STATUS row recorded for {kind} -- the failure is invisible to an operator"
        assert status["last_failure_reason"] == "broker_token_mint_failed"
    assert sorted(item["sk"] for item in _status_items()) == [f"CATALOG#{ORG_ID}", f"IDENTITY#{ORG_ID}"]


def test_a_legacy_only_installation_document_no_longer_serves_the_primary_org(env):
    """Contract release 1: the bare ``github_installation`` document is not read,
    even when it names the requested org."""
    policy_store, monkeypatch = env
    boto3.client("dynamodb", region_name="us-east-1").delete_item(
        TableName=POLICY_TABLE, Key={"authority_key": {"S": f"github_installation#{ORG_ID}"}}
    )
    policy_store.put(
        "github_installation",
        {"organization_id": ORG_ID, "installation_id": INSTALLATION_ID},
        expected_version=None,
        updated_by="admin",
        now=NOW,
    )
    fake = _FakeLambdaClient(_issued())
    _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert _top(result) == {"outcome": "refused", "reason": "installation_unconfigured"}
    assert fake.calls == [], "the bare legacy document must not let the primary org through to the mint"


def test_a_legacy_document_naming_another_org_is_unconfigured_not_a_mismatch(env):
    """Controller ruling F2: a second org that is primary here has no document
    of its own, and the legacy one names a different org -- that is the
    pre-seed state, so it must read as unconfigured."""
    policy_store, monkeypatch = env
    boto3.client("dynamodb", region_name="us-east-1").delete_item(
        TableName=POLICY_TABLE, Key={"authority_key": {"S": f"github_installation#{ORG_ID}"}}
    )
    policy_store.put(
        "github_installation",
        {"organization_id": "77777", "installation_id": INSTALLATION_ID},
        expected_version=None,
        updated_by="admin",
        now=NOW,
    )
    fake = _FakeLambdaClient(_issued())
    _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert _top(result) == {"outcome": "refused", "reason": "installation_unconfigured"}
    assert fake.calls == []


# ---------------------------------------------------------------------------
# Task 6: the sync runs over every configured organization, each isolated
# ---------------------------------------------------------------------------

PG_ID = "100000002"
PG_LOGIN = "acme-playground"


def _top(result: dict) -> dict:
    """The primary-mirroring top-level keys, without the per-org map."""
    return {key: value for key, value in result.items() if key != "organizations"}


@pytest.fixture
def two_orgs(env):
    """The primary org from ``env`` plus a second one, both with documents."""
    policy_store, monkeypatch = env
    monkeypatch.setenv("GITHUB_ORGANIZATIONS", f"{ORG_ID}:{ORG_LOGIN},{PG_ID}:{PG_LOGIN}")
    policy_store.put(
        f"github_installation#{PG_ID}",
        {"organization_id": PG_ID, "installation_id": "99100200"},
        expected_version=None,
        updated_by="admin",
        now=NOW,
    )
    return policy_store, monkeypatch


class _PerOrgLambdaClient:
    """A broker double that answers per requested organization and records the
    order of the calls."""

    def __init__(self, envelopes: dict):
        self.envelopes = envelopes
        self.calls: list[dict] = []

    def invoke(self, *, FunctionName, Payload, **kwargs):
        organization_id = json.loads(Payload)["organization_id"]
        self.calls.append({"FunctionName": FunctionName, "organization_id": organization_id})
        return {"StatusCode": 200, "Payload": _Body(json.dumps(self.envelopes[organization_id]).encode())}

    @property
    def order(self) -> list[str]:
        return [call["organization_id"] for call in self.calls]


def _install_two(monkeypatch, fake_lambda, *, publish=True):
    """Both sync seams recorded in call order. With ``publish`` the catalog
    double really flips each layout's pointer, so a test can read the pointer
    generation back."""
    import src.app_github_sync as handler
    from src.github_jit.catalog import CatalogStore, CatalogSyncOutcome, SyncResult
    from src.github_jit.identity import IdentitySyncOutcome, IdentitySyncResult

    monkeypatch.setattr(handler.boto3, "client", lambda *a, **k: fake_lambda)
    # The projection is covered in test_sync_projection.py; this file has no accounts table.
    monkeypatch.setattr("src.services.dynamo.replace_provider_accounts", lambda *a, **k: 0)
    seen = {"catalog": [], "identity": []}
    generations = iter(range(1, 100))

    def fake_sync_catalog(**kwargs):
        seen["catalog"].append(kwargs)
        generation = next(generations)
        if publish:
            store = kwargs["store"]
            assert isinstance(store, CatalogStore)
            for layout in kwargs["layouts"]:
                store.publish_pointer(
                    layout=layout, kind="CATALOG", generation=generation, item_count=0, published_at=NOW
                )
        return SyncResult(CatalogSyncOutcome.PUBLISHED, generation=generation, item_count=0)

    def fake_sync_identities(**kwargs):
        seen["identity"].append(kwargs)
        return IdentitySyncResult(IdentitySyncOutcome.PUBLISHED, generation=1, item_count=0)

    monkeypatch.setattr("src.github_jit.catalog.sync_catalog", fake_sync_catalog)
    monkeypatch.setattr("src.github_jit.identity.sync_identities", fake_sync_identities)
    return seen


def _both_issued():
    return _PerOrgLambdaClient({ORG_ID: _issued(), PG_ID: _issued(installation_id="99100200")})


def test_orgs_run_in_list_order_primary_first(two_orgs):
    _policy_store, monkeypatch = two_orgs
    fake = _both_issued()
    seen = _install_two(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert fake.order == [ORG_ID, PG_ID]
    assert [kwargs["organization_id"] for kwargs in seen["catalog"]] == [ORG_ID, PG_ID]
    assert [kwargs["organization_login"] for kwargs in seen["identity"]] == [ORG_LOGIN, PG_LOGIN]
    assert result["outcome"] == "completed"
    assert result["organizations"] == {
        ORG_ID: {"catalog": "published", "identity": "published"},
        PG_ID: {"catalog": "published", "identity": "published"},
    }
    assert (result["catalog"], result["identity"]) == ("published", "published"), "top level mirrors the primary"


def test_every_org_publishes_only_the_per_org_layout(two_orgs):
    _policy_store, monkeypatch = two_orgs
    seen = _install_two(monkeypatch, _both_issued())

    from src.app_github_sync import lambda_handler

    lambda_handler({}, _Context())

    by_org = {kwargs["organization_id"]: kwargs["layouts"] for kwargs in seen["catalog"]}
    assert [layout.legacy for layout in by_org[ORG_ID]] == [False]
    assert [layout.legacy for layout in by_org[PG_ID]] == [False]


class _TimedContext:
    """``get_remaining_time_in_millis`` answers from a script, one per call."""

    aws_request_id = "sched-timed"

    def __init__(self, *seconds):
        self._millis = [int(value * 1000) for value in seconds]

    def get_remaining_time_in_millis(self):
        return self._millis.pop(0) if len(self._millis) > 1 else self._millis[0]


def test_an_org_that_cannot_fit_is_skipped_with_status_skipped_budget(two_orgs):
    _policy_store, monkeypatch = two_orgs
    fake = _both_issued()
    _install_two(monkeypatch, fake)

    from src.app_github_sync import lambda_handler
    from src.github_jit.catalog import CatalogStore

    result = lambda_handler({}, _TimedContext(200, 100))

    assert fake.order == [ORG_ID], "a skipped org must not reach the broker"
    assert result["organizations"][PG_ID] == {"outcome": "skipped_budget"}
    store = CatalogStore(table_name=CATALOG_TABLE, region_name="us-east-1")
    for kind in ("CATALOG", "IDENTITY"):
        status = store.read_status(kind, layout=SnapshotLayout(PG_ID))
        assert status["last_failure_reason"] == "skipped_budget"


def test_the_primary_org_is_never_skipped_while_the_lambda_has_its_full_timeout(two_orgs):
    _policy_store, monkeypatch = two_orgs
    fake = _both_issued()
    _install_two(monkeypatch, fake)

    from src.app_github_sync import SYNC_ORG_BUDGET_SECONDS, lambda_handler

    assert 240 >= SYNC_ORG_BUDGET_SECONDS
    result = lambda_handler({}, _TimedContext(240, 240))

    assert fake.order == [ORG_ID, PG_ID]
    assert result["organizations"][ORG_ID] == {"catalog": "published", "identity": "published"}


def test_a_missing_context_never_skips(two_orgs):
    _policy_store, monkeypatch = two_orgs
    fake = _both_issued()
    _install_two(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    lambda_handler({}, None)

    assert fake.order == [ORG_ID, PG_ID]


@pytest.mark.parametrize(
    "context",
    [object(), type("C", (), {"get_remaining_time_in_millis": lambda self: "soon"})()],
    ids=["no_getter", "non_number"],
)
def test_an_unreadable_remaining_time_is_none_and_skips_nothing(context):
    from src.app_github_sync import _remaining_seconds

    assert _remaining_seconds(context) is None


def test_a_raising_remaining_time_getter_is_none():
    from src.app_github_sync import _remaining_seconds

    def boom(self):
        raise RuntimeError("no clock")

    assert _remaining_seconds(type("C", (), {"get_remaining_time_in_millis": boom})()) is None
    assert _remaining_seconds(_TimedContext(120)) == 120.0


def test_the_org_budget_is_derived_from_the_clients_timeouts():
    """165 = one broker invoke (35) + two lanes' clients (60 each) + 10."""
    from src.app_github_sync import _INVOKE_CONFIG, SYNC_ORG_BUDGET_SECONDS, SYNC_WORKER_TIMEOUT_SECONDS

    assert SYNC_ORG_BUDGET_SECONDS == _INVOKE_CONFIG.read_timeout + 2 * SYNC_WORKER_TIMEOUT_SECONDS + 10


def test_a_playground_refusal_leaves_the_acmesecurity_pointer_and_projection_untouched(two_orgs):
    _policy_store, monkeypatch = two_orgs
    fake = _PerOrgLambdaClient({ORG_ID: _issued(), PG_ID: {"outcome": "refused", "reason": "app_not_installed"}})
    seen = _install_two(monkeypatch, fake)

    from src.app_github_sync import lambda_handler
    from src.github_jit.catalog import CatalogStore

    result = lambda_handler({}, _Context())

    assert result["outcome"] == "completed", "the loop completes"
    assert result["organizations"][PG_ID] == {"outcome": "refused", "reason": "broker_app_not_installed"}
    assert result["organizations"][ORG_ID] == {"catalog": "published", "identity": "published"}
    assert len(seen["catalog"]) == 1, "the refused org never reaches the enumeration"
    store = CatalogStore(table_name=CATALOG_TABLE, region_name="us-east-1")
    assert int(store.read_pointer("CATALOG", layout=SnapshotLayout(ORG_ID))["generation"]) == 1
    assert store.read_pointer("CATALOG", layout=SnapshotLayout(PG_ID)) is None
    for kind in ("CATALOG", "IDENTITY"):
        status = store.read_status(kind, layout=SnapshotLayout(PG_ID))
        assert status["last_failure_reason"] == "broker_app_not_installed"
        # The primary's status is not a failure.
        assert "last_failure_reason" not in (store.read_status(kind, layout=SnapshotLayout(ORG_ID)) or {})


def test_a_missing_playground_installation_document_does_not_stop_the_primary(two_orgs):
    _policy_store, monkeypatch = two_orgs
    boto3.client("dynamodb", region_name="us-east-1").delete_item(
        TableName=POLICY_TABLE, Key={"authority_key": {"S": f"github_installation#{PG_ID}"}}
    )
    fake = _both_issued()
    seen = _install_two(monkeypatch, fake)

    from src.app_github_sync import lambda_handler
    from src.github_jit.catalog import CatalogStore

    result = lambda_handler({}, _Context())

    assert fake.order == [ORG_ID], "no token is minted for an org without a document"
    assert result["organizations"][PG_ID] == {"outcome": "refused", "reason": "installation_unconfigured"}
    assert result["organizations"][ORG_ID] == {"catalog": "published", "identity": "published"}
    assert [kwargs["organization_id"] for kwargs in seen["catalog"]] == [ORG_ID]
    store = CatalogStore(table_name=CATALOG_TABLE, region_name="us-east-1")
    assert (
        store.read_status("CATALOG", layout=SnapshotLayout(PG_ID))["last_failure_reason"] == "installation_unconfigured"
    )


def test_a_primary_refusal_is_the_top_level_result_and_does_not_stop_the_second_org(two_orgs):
    """The top level mirrors the primary org, refusals included."""
    _policy_store, monkeypatch = two_orgs
    fake = _PerOrgLambdaClient(
        {ORG_ID: {"outcome": "refused", "reason": "app_not_installed"}, PG_ID: _issued(installation_id="99100200")}
    )
    seen = _install_two(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert (result["outcome"], result["reason"]) == ("refused", "broker_app_not_installed")
    assert result["organizations"][PG_ID] == {"catalog": "published", "identity": "published"}
    assert [kwargs["organization_id"] for kwargs in seen["catalog"]] == [PG_ID]


def test_token_can_administer_is_computed_per_org(two_orgs):
    _policy_store, monkeypatch = two_orgs
    fake = _PerOrgLambdaClient(
        {
            ORG_ID: _issued(installation_permissions={"administration": "write"}),
            PG_ID: _issued(installation_id="99100200", installation_permissions={"administration": "read"}),
        }
    )
    seen = _install_two(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    lambda_handler({}, _Context())

    assert [kwargs["token_can_administer"] for kwargs in seen["catalog"]] == [True, False]


def test_each_org_gets_fresh_clients_for_both_lanes(two_orgs):
    _policy_store, monkeypatch = two_orgs
    seen = _install_two(monkeypatch, _both_issued())

    from src.app_github_sync import lambda_handler

    lambda_handler({}, _Context())

    clients = [kwargs["client"] for kwargs in seen["catalog"] + seen["identity"]]
    assert len({id(client) for client in clients}) == 4


def test_failure_tokens_carry_the_organization(two_orgs, caplog):
    """Each alarmed token stays the FIRST word (the terraform metric-filter
    patterns match the token as a quoted term) and gains ``organization=<id>``
    right after it."""
    import src.github_jit.catalog as catalog
    import src.github_jit.identity as identity
    from src.github_jit.config import GitHubJitConfig

    class _Walk:
        pages = 1
        max_page_bytes = catalog.MAX_RESPONSE_BYTES
        elapsed_seconds = 0.0
        complete = False
        outcome = type("O", (), {"value": "failed"})()
        reason = "walk_failed"
        status = 500
        items = ()

    class _Client:
        budget_seconds = 60

        def list_paginated(self, **kwargs):
            return _Walk()

        paginate_graphql = list_paginated

    config = GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180)
    store = catalog.CatalogStore(table_name=CATALOG_TABLE, region_name="us-east-1")
    caplog.set_level(logging.INFO)

    catalog.sync_catalog(
        client=_Client(),
        store=store,
        organization_id=PG_ID,
        organization_login=PG_LOGIN,
        config=config,
        now=NOW,
        token_can_administer=True,
        layouts=catalog.layouts_for(PG_ID),
    )
    identity.sync_identities(
        client=_Client(),
        store=store,
        organization_id=PG_ID,
        organization_login=PG_LOGIN,
        config=config,
        now=NOW,
        layouts=catalog.layouts_for(PG_ID),
    )
    lines = [record.getMessage() for record in caplog.records]
    for token in (
        "github_jit.catalog.walk_headroom_low",
        "github_jit.catalog.sync_failed",
        "github_jit.identity.sync_failed",
    ):
        matching = [line for line in lines if line.startswith(token)]
        assert matching, f"{token} was never logged"
        assert all(line.startswith(f"{token} organization={PG_ID} ") for line in matching), matching


def test_published_and_prune_tokens_carry_the_organization(env, caplog):
    import src.github_jit.catalog as catalog

    store = catalog.CatalogStore(table_name=CATALOG_TABLE, region_name="us-east-1")
    caplog.set_level(logging.INFO)

    class _FailingStore:
        def delete_generation_rows(self, **kwargs):
            return False

    layout = catalog.SnapshotLayout(PG_ID)
    result = catalog._publish_catalog_layout(
        store=store,
        layout=layout,
        repositories=(),
        config=type("C", (), {"catalog_retained_generations": 1})(),
        now=NOW,
        generation=5,
    )
    assert result.outcome is catalog.CatalogSyncOutcome.PUBLISHED
    catalog.prune_generations(_FailingStore(), [3], layout=layout, sk_prefix="REPO#", kind="catalog")
    catalog.prune_generations(_FailingStore(), [3], layout=layout, sk_prefix="IDENTITY#", kind="identity")

    lines = [record.getMessage() for record in caplog.records]
    for token in (
        "github_jit.catalog.published",
        "github_jit.catalog.prune_failed",
        "github_jit.identity.prune_failed",
    ):
        matching = [line for line in lines if line.startswith(token)]
        assert matching and all(line.startswith(f"{token} organization={PG_ID} ") for line in matching), (token, lines)


def test_the_refused_and_completed_lines_carry_the_organization(two_orgs, caplog):
    _policy_store, monkeypatch = two_orgs
    fake = _PerOrgLambdaClient({ORG_ID: _issued(), PG_ID: {"outcome": "refused", "reason": "app_not_installed"}})
    _install_two(monkeypatch, fake)
    caplog.set_level(logging.INFO)

    from src.app_github_sync import lambda_handler

    lambda_handler({}, _Context())

    lines = [record.getMessage() for record in caplog.records]
    assert f"github_jit.sync.refused organization={PG_ID} reason=broker_app_not_installed" in lines
    assert f"github_jit.sync.completed organization={ORG_ID} catalog=published identity=published" in lines


def test_the_metric_filter_terms_still_match_the_new_lines():
    """The terraform patterns are quoted terms (and ORs of them); a quoted
    term matches as a substring of the message, so the token must survive
    verbatim in every new line."""
    import re
    from pathlib import Path

    text = (Path(__file__).resolve().parents[2] / "infrastructure/terraform/github_jit.tf").read_text()
    patterns = [
        '?"github_jit.catalog.sync_failed" ?"github_jit.identity.sync_failed"',
        '"github_jit.catalog.walk_headroom_low"',
        '?"github_jit.catalog.prune_failed" ?"github_jit.identity.prune_failed" ?"github_jit.catalog.prune_incomplete"',
    ]
    for pattern in patterns:
        assert pattern in text.replace('\\"', '"'), f"filter pattern changed: {pattern}"
    lines = [
        f"github_jit.catalog.sync_failed organization={PG_ID} reason=x -- last good snapshot retained",
        f"github_jit.identity.sync_failed organization={PG_ID} reason=x -- last good snapshot retained",
        f"github_jit.catalog.walk_headroom_low organization={PG_ID} pages=1",
        f"github_jit.catalog.prune_failed organization={PG_ID} generation=3 -- orphaned",
        f"github_jit.identity.prune_failed organization={PG_ID} generation=3 -- orphaned",
        f"github_jit.catalog.prune_incomplete organization={PG_ID} generation=3 unprocessed=1",
    ]
    terms = {term for pattern in patterns for term in re.findall(r'"([^"]+)"', pattern)}
    for line in lines:
        assert any(term in line for term in terms), line


def _raising_catalog_for(monkeypatch, bad_org_id, fake_lambda):
    """``_install_two`` with ``sync_catalog`` raising a ClientError for one org."""
    from botocore.exceptions import ClientError

    seen = _install_two(monkeypatch, fake_lambda)
    real = __import__("src.github_jit.catalog", fromlist=["sync_catalog"]).sync_catalog  # the recording double

    def maybe_raise(**kwargs):
        if kwargs["organization_id"] == bad_org_id:
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": TOKEN}}, "PutItem")
        return real(**kwargs)

    monkeypatch.setattr("src.github_jit.catalog.sync_catalog", maybe_raise)
    return seen


def test_a_second_org_that_raises_is_contained_and_the_projection_still_runs(two_orgs, caplog):
    _policy_store, monkeypatch = two_orgs
    fake = _both_issued()
    _raising_catalog_for(monkeypatch, PG_ID, fake)
    projected: list = []
    monkeypatch.setattr("src.services.dynamo.replace_provider_accounts", lambda *a, **k: projected.append(a) or 0)
    caplog.set_level(logging.INFO)

    from src.app_github_sync import lambda_handler
    from src.github_jit.catalog import CatalogStore

    result = lambda_handler({}, _Context())

    assert result["organizations"][ORG_ID] == {"catalog": "published", "identity": "published"}
    assert result["organizations"][PG_ID] == {"outcome": "refused", "reason": "unexpected_ClientError"}
    assert len(projected) == 1, "the projection ran for what is published"
    store = CatalogStore(table_name=CATALOG_TABLE, region_name="us-east-1")
    for kind in ("CATALOG", "IDENTITY"):
        assert store.read_status(kind, layout=SnapshotLayout(PG_ID))["last_failure_reason"] == "unexpected_ClientError"
    lines = [record.getMessage() for record in caplog.records]
    assert any(
        line.startswith(f"github_jit.catalog.sync_failed organization={PG_ID} reason=unexpected_ClientError")
        for line in lines
    )
    assert not any(TOKEN in line for line in lines), "exception text must never be logged"


def test_a_primary_that_raises_is_contained_and_the_second_org_still_syncs(two_orgs, caplog):
    _policy_store, monkeypatch = two_orgs
    fake = _both_issued()
    seen = _raising_catalog_for(monkeypatch, ORG_ID, fake)
    projected: list = []
    monkeypatch.setattr("src.services.dynamo.replace_provider_accounts", lambda *a, **k: projected.append(a) or 0)
    caplog.set_level(logging.INFO)

    from src.app_github_sync import lambda_handler
    from src.github_jit.catalog import CatalogStore

    result = lambda_handler({}, _Context())

    assert (result["outcome"], result["reason"]) == ("refused", "unexpected_ClientError")
    assert result["organizations"][PG_ID] == {"catalog": "published", "identity": "published"}
    assert [kwargs["organization_id"] for kwargs in seen["catalog"]] == [PG_ID]
    assert len(projected) == 1
    store = CatalogStore(table_name=CATALOG_TABLE, region_name="us-east-1")
    assert store.read_status("CATALOG", layout=SnapshotLayout(ORG_ID))["last_failure_reason"] == (
        "unexpected_ClientError"
    )
    assert any(
        record.getMessage().startswith(f"github_jit.catalog.sync_failed organization={ORG_ID} ")
        for record in caplog.records
    )
