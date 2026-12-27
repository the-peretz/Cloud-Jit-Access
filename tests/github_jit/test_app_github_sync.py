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
        monkeypatch.setenv("GITHUB_ORGANIZATION_ID", ORG_ID)
        monkeypatch.setenv("GITHUB_ORGANIZATION_LOGIN", ORG_LOGIN)
        monkeypatch.setenv("GITHUB_SYNC_BROKER_FUNCTION_NAME", BROKER_FUNCTION)
        monkeypatch.setenv("AWS_REGION", "us-east-1")

        from src.security.policy_authority import PolicyAuthorityStore

        policy_store = PolicyAuthorityStore(table_name=POLICY_TABLE, region_name="us-east-1")
        policy_store.put(
            "github_installation",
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


def test_the_broker_is_invoked_with_an_EMPTY_payload(env):
    """Spec/plan: no identifiers and no ``lane``. Every scope value is read
    from durable state, and the lane is a property of which function was
    invoked -- so there is nothing in the payload to forge."""
    _policy_store, monkeypatch = env
    fake = _FakeLambdaClient(_issued())
    _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert result["outcome"] == "completed"
    assert len(fake.calls) == 1
    assert fake.calls[0]["Payload"] == b"{}"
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
    # And the forged lane never reached the broker.
    assert fake.calls[0]["Payload"] == b"{}"


def test_a_configured_organization_that_the_document_does_not_cover_refuses(env):
    """Task 13 section 11's deferred cross-check, landing here.

    A stale or compromised installation document must not be able to define
    its own scope, and configuration must not be able to point at an
    organization the installation does not cover. They must AGREE.
    """
    _policy_store, monkeypatch = env
    monkeypatch.setenv("GITHUB_ORGANIZATION_ID", "77777")
    fake = _FakeLambdaClient(_issued())
    _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert result == {"outcome": "refused", "reason": "installation_organization_mismatch"}
    # REFUSED BEFORE MINTING. No credential is obtained for work that is about
    # to be refused.
    assert fake.calls == []


def test_no_installation_document_at_all_refuses_rather_than_proceeding(env):
    """Absence is a rollout gate that blocks, never "proceed without one"."""
    _policy_store, monkeypatch = env
    boto3.client("dynamodb", region_name="us-east-1").delete_item(
        TableName=POLICY_TABLE, Key={"authority_key": {"S": "github_installation"}}
    )
    fake = _FakeLambdaClient(_issued())
    _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert result == {"outcome": "refused", "reason": "installation_unconfigured"}
    assert fake.calls == []


@pytest.mark.parametrize("unset", ["GITHUB_ORGANIZATION_ID", "GITHUB_ORGANIZATION_LOGIN"])
def test_an_empty_configured_organization_is_not_every_organization(env, unset):
    """Both variables default to "" in terraform so a gated-off deployment
    stays valid. An empty scope must therefore REFUSE, not widen."""
    _policy_store, monkeypatch = env
    monkeypatch.setenv(unset, "")
    fake = _FakeLambdaClient(_issued())
    _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert result == {"outcome": "refused", "reason": "organization_unconfigured"}
    assert fake.calls == []


@pytest.mark.parametrize(
    "absent",
    ["GITHUB_ORGANIZATION_ID", "GITHUB_ORGANIZATION_LOGIN", "POLICY_AUTHORITY_TABLE"],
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

    assert result == {"outcome": "refused", "reason": "policy_table_unconfigured"}
    assert fake.calls == []


def test_a_refusal_on_an_absent_variable_still_records_the_durable_status_row(env):
    """The whole point of refusing instead of raising: without a STATUS row,
    ``read_status`` keeps reporting the last green sync forever."""
    _policy_store, monkeypatch = env
    monkeypatch.delenv("GITHUB_ORGANIZATION_LOGIN", raising=False)
    _install(monkeypatch, _FakeLambdaClient(_issued()))

    from src.app_github_sync import lambda_handler
    from src.github_jit.catalog import CatalogStore

    lambda_handler({}, _Context())

    store = CatalogStore(table_name=CATALOG_TABLE, region_name="us-east-1")
    for kind in ("CATALOG", "IDENTITY"):
        status = store.read_status(kind)
        assert status is not None, f"no STATUS row for {kind} -- staleness would be invisible"
        assert status["last_failure_reason"] == "organization_unconfigured"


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

    assert result == {"outcome": "completed", "catalog": "published", "identity": "published"}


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

    assert result == {"outcome": "refused", "reason": f"broker_{reason}"}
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

    assert result == {"outcome": "refused", "reason": "broker_unavailable"}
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
    assert result == {"outcome": "completed", "catalog": "failed_incomplete", "identity": "published"}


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

    assert result == {"outcome": "completed", "catalog": "published", "identity": "failed_incomplete"}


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

    assert result == {"outcome": "refused", "reason": "broker_unavailable"}, (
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


@pytest.mark.parametrize(
    ("setup", "expected_reason"),
    [
        ("empty_scope", "organization_unconfigured"),
        ("broker_refuses", "broker_token_mint_failed"),
    ],
)
def test_a_refusal_records_a_durable_status_row_for_both_kinds(env, setup, expected_reason):
    """A log line is not an operator-facing signal.

    Without a STATUS row, a broker refusing every five minutes for a day
    leaves ``read_status`` still reporting the last GREEN sync -- the durable
    record disagrees with reality. Recorded for BOTH kinds, because a
    credential or scope failure stops both lanes.
    """
    _policy_store, monkeypatch = env
    if setup == "empty_scope":
        monkeypatch.setenv("GITHUB_ORGANIZATION_ID", "")
        fake = _FakeLambdaClient(_issued())
    else:
        fake = _FakeLambdaClient({"outcome": "refused", "reason": "token_mint_failed"})
    _install(monkeypatch, fake)

    from src.app_github_sync import lambda_handler
    from src.github_jit.catalog import CatalogStore

    result = lambda_handler({}, _Context())
    assert result["outcome"] == "refused"

    store = CatalogStore(table_name=CATALOG_TABLE, region_name="us-east-1")
    for kind in ("CATALOG", "IDENTITY"):
        status = store.read_status(kind)
        assert status is not None, f"no STATUS row recorded for {kind} -- the failure is invisible to an operator"
        assert status["last_failure_reason"] == expected_reason
