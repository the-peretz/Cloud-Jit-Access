"""Task 4: the sandbox gate, at request time.

An AWS account the sync marked ``sandbox_pool`` is never requestable through
the normal door. Every case below pins one way that guarantee could leak.
"""

import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError, ReadTimeoutError

from src.core import requests as core_requests
from src.core import sandbox_gate
from src.core.errors import PolicyViolation, Transient
from src.core.sandbox_gate import (
    SANDBOX_GATED_PROVIDER,
    SANDBOX_NOT_LEASED,
    is_sandbox_pool_account,
    require_sandbox_access_allowed,
)

POOL = "222222222222"
NORMAL = "111111111111"
MESSAGE = (
    "This account is in the AWS sandbox pool and is not leased to anyone right now. "
    "Request a sandbox from the console's Sandbox section."
)


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override the suite-wide stub (tests/conftest.py): this file tests the real lookup."""
    yield


LEASE_TABLE = "test-sandbox-leases-gate"


@pytest.fixture(autouse=True)
def lease_table(monkeypatch):
    """A real (moto) lease table: the gate reads the authoritative pointer, not a stub."""
    import boto3
    from moto import mock_aws

    monkeypatch.setenv("SANDBOX_LEASES_TABLE", LEASE_TABLE)
    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName=LEASE_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        )
        from src.services import sandbox_lease_store

        sandbox_lease_store.reset_dynamodb()
        yield boto3.resource("dynamodb", region_name="us-east-1").Table(LEASE_TABLE)
        sandbox_lease_store.reset_dynamodb()


def _iso(moment):
    return moment.astimezone(UTC).isoformat(timespec="microseconds")


def _put_lease(table, lease_id, *, status="active", expires_at="future", account_id=POOL, point=True, **extra):
    """Write a lease item and (by default) the account pointer that names it."""
    if expires_at == "future":
        expires_at = _iso(datetime.now(UTC) + timedelta(days=3))
    item = {"pk": f"lease#{lease_id}", "kind": "lease", "lease_id": lease_id, "status": status, **extra}
    if account_id is not None:
        item["account_id"] = account_id
    if expires_at is not None:
        item["expires_at"] = expires_at
    table.put_item(Item=item)
    if point:
        table.put_item(
            Item={"pk": f"account#{account_id}", "kind": "account", "current_lease_id": lease_id, "generation": 1}
        )


@pytest.fixture
def fake_account_rows():
    rows = {
        NORMAL: {"account_id": NORMAL, "cloud_provider": "aws"},
        POOL: {"account_id": POOL, "cloud_provider": "aws", "sandbox_pool": True},
        "333333333333": {"account_id": "333333333333", "cloud_provider": "aws", "sandbox_pool": False},
    }
    calls = []

    def _get_account(account_id, *, consistent=False, dynamodb_resource=None):
        calls.append((account_id, consistent))
        return rows.get(account_id)

    with patch("src.services.dynamo.get_account", side_effect=_get_account):
        yield calls


@pytest.fixture
def mock_get_account():
    with patch("src.services.dynamo.get_account") as mock:
        yield mock


def _throttle():
    return ClientError({"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "slow"}}, "GetItem")


def test_constants():
    assert SANDBOX_NOT_LEASED == "sandbox_not_leased"
    assert SANDBOX_GATED_PROVIDER == "aws"


def test_non_pool_aws_account_is_allowed(fake_account_rows):
    require_sandbox_access_allowed("aws", NORMAL)
    require_sandbox_access_allowed("aws", "333333333333")  # explicit False


def test_pool_account_is_refused_with_reason_code(fake_account_rows):
    with pytest.raises(PolicyViolation, match="^sandbox_not_leased: This account is in the AWS sandbox pool") as exc:
        require_sandbox_access_allowed("aws", POOL)
    assert str(exc.value) == f"sandbox_not_leased: {MESSAGE}"


def test_the_read_is_consistent(fake_account_rows):
    is_sandbox_pool_account(POOL)
    assert fake_account_rows == [(POOL, True)]


def test_missing_row_is_not_pool(fake_account_rows):
    assert is_sandbox_pool_account("999999999999") is False
    require_sandbox_access_allowed("aws", "999999999999")


def test_only_a_true_flag_is_pool(mock_get_account):
    for value, expected in ((True, True), (False, False), (None, False)):
        mock_get_account.return_value = {"account_id": POOL, "sandbox_pool": value}
        assert is_sandbox_pool_account(POOL) is expected


def test_other_providers_never_read_the_catalog(mock_get_account):
    for provider in ("aws-gov", "tencent", "alicloud"):
        require_sandbox_access_allowed(provider, POOL)
    mock_get_account.assert_not_called()


def test_catalog_read_failure_refuses_retryably(mock_get_account):
    mock_get_account.side_effect = _throttle()
    with pytest.raises(Transient) as exc:
        require_sandbox_access_allowed("aws", POOL)
    assert exc.value.reason_code == "sandbox_gate_unavailable"
    assert isinstance(exc.value.__cause__, ClientError)


def test_any_read_error_fails_closed(mock_get_account):
    # NoCredentialsError, RuntimeError and friends are not ClientErrors; none may fall through to "allowed".
    mock_get_account.side_effect = RuntimeError("boom")
    with pytest.raises(Transient) as exc:
        is_sandbox_pool_account(POOL)
    assert exc.value.reason_code == "sandbox_gate_unavailable"


def test_gate_imports_only_dynamo_errors_and_the_lease_store():
    import ast
    from pathlib import Path

    tree = ast.parse(Path(sandbox_gate.__file__).read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("src."):
            imported.add(node.module if node.module != "src.services" else f"src.services.{node.names[0].name}")
        elif isinstance(node, ast.Import):
            imported.update(a.name for a in node.names if a.name.startswith("src."))
    # Plan 2 Task 2: the gate also reads the authoritative lease (the store is a leaf: boto3 + src.config only).
    assert imported <= {"src.core.errors", "src.services.dynamo", "src.services.sandbox_lease_store"}


def _create_kwargs(**overrides):
    fields = {
        "requester_email": "a@acme.example",
        "provider": "aws",
        "account_id": POOL,
        "role": "ReadOnly",
        "justification": "j",
        "source": "api",
        "idempotency_token": "tok-1",
        "client": MagicMock(),
    }
    fields.update(overrides)
    return fields


def test_create_request_refuses_pool_account_before_eligibility(fake_account_rows):
    with (
        patch("src.core.requests.require_provider_enabled"),
        patch("src.core.requests.check_eligibility") as eligibility,
        patch("src.core.requests.begin_submission") as begin,
        patch("src.services.dynamo.create_or_get_submission_request") as raw_write,
    ):
        with pytest.raises(PolicyViolation, match="^sandbox_not_leased: "):
            core_requests.create_request(**_create_kwargs())
    eligibility.assert_not_called()
    begin.assert_not_called()
    raw_write.assert_not_called()


def test_create_request_allows_non_pool_account(fake_account_rows):
    with (
        patch("src.core.requests.require_provider_enabled"),
        patch("src.core.requests.check_eligibility") as eligibility,
        patch("src.core.requests.begin_submission"),
        patch("src.core.requests.resume_submission"),
        patch("src.core.requests.route_approval"),
    ):
        core_requests.create_request(**_create_kwargs(account_id=NORMAL, slack_user_id="U12345678"))
    eligibility.assert_called_once()


def test_create_request_gate_failure_is_retryable_and_writes_nothing(mock_get_account):
    mock_get_account.side_effect = _throttle()
    with (
        patch("src.core.requests.require_provider_enabled"),
        patch("src.core.requests.check_eligibility") as eligibility,
        patch("src.core.requests.begin_submission") as begin,
    ):
        with pytest.raises(Transient):
            core_requests.create_request(**_create_kwargs())
    eligibility.assert_not_called()
    begin.assert_not_called()


def _begin_fields(**overrides):
    fields = {
        "request_id": str(uuid.uuid5(uuid.NAMESPACE_URL, "identity-sbx")),
        "submission_identity": "identity-sbx",
        "slack_user_id": "U12345678",
        "provider": "aws",
        "account_id": POOL,
        "role": "ReadOnly",
        "justification": "j",
    }
    fields.update(overrides)
    return fields


def test_begin_submission_refuses_pool_account(fake_account_rows):
    persist = MagicMock()
    with patch("src.core.requests.require_provider_enabled"):
        with pytest.raises(PolicyViolation, match="^sandbox_not_leased: "):
            core_requests.begin_submission(**_begin_fields(), _persist=persist)
    persist.assert_not_called()


def test_begin_submission_gate_failure_persists_nothing(mock_get_account):
    mock_get_account.side_effect = _throttle()
    persist = MagicMock()
    with patch("src.core.requests.require_provider_enabled"):
        with pytest.raises(Transient):
            core_requests.begin_submission(**_begin_fields(), _persist=persist)
    persist.assert_not_called()


def test_begin_submission_persists_for_non_pool_account(fake_account_rows):
    persist = MagicMock(side_effect=lambda request: (request, True))
    with patch("src.core.requests.require_provider_enabled"):
        core_requests.begin_submission(**_begin_fields(account_id=NORMAL), _persist=persist)
    persist.assert_called_once()


@pytest.mark.parametrize(
    "error",
    [
        ReadTimeoutError(endpoint_url="https://dynamodb.us-east-1.amazonaws.com"),
        EndpointConnectionError(endpoint_url="https://dynamodb.us-east-1.amazonaws.com"),
    ],
    ids=["read_timeout", "connection_error"],
)
def test_review_focus_2_a_catalog_timeout_refuses_retryably(mock_get_account, error):
    mock_get_account.side_effect = error
    with pytest.raises(Transient) as exc:
        require_sandbox_access_allowed("aws", POOL)
    assert exc.value.reason_code == "sandbox_gate_unavailable"


def test_review_focus_3_marked_rows_stay_refused_while_the_root_ou_key_is_unset(fake_account_rows):
    """The gate reads only the account row. Unsetting ``sandbox_pool_root_ou_id``
    (production today, or a removed key) never unmarks an already-marked account,
    and the gate never consults CloudAccess-Config."""
    with patch("src.services.dynamo.get_config_value", return_value=None) as config:
        with pytest.raises(PolicyViolation, match="^sandbox_not_leased: "):
            require_sandbox_access_allowed("aws", POOL)
        require_sandbox_access_allowed("aws", NORMAL)
    config.assert_not_called()


def test_the_resource_is_passed_through_to_the_read(mock_get_account):
    mock_get_account.return_value = None
    resource = object()
    require_sandbox_access_allowed("aws", NORMAL, dynamodb_resource=resource)
    mock_get_account.assert_called_once_with(NORMAL, consistent=True, dynamodb_resource=resource)


def test_display_message_strips_only_the_reason_prefix():
    with pytest.raises(PolicyViolation) as exc:
        with patch("src.services.dynamo.get_account", return_value={"sandbox_pool": True}):
            require_sandbox_access_allowed("aws", POOL)
    assert sandbox_gate.display_message(exc.value) == MESSAGE
    assert sandbox_gate.refusal_reason(exc.value) == SANDBOX_NOT_LEASED
    assert sandbox_gate.display_message(PolicyViolation("other")) == "other"
    assert sandbox_gate.refusal_reason(PolicyViolation("other")) == "policy_violation"
    assert sandbox_gate.refusal_reason(Transient("x", reason_code="sandbox_gate_unavailable")) == (
        "sandbox_gate_unavailable"
    )


# --- Plan 2 Task 2: the gate opens for an active, unexpired, authoritative lease ----------------


def test_gate_allows_active_unexpired(fake_account_rows, lease_table):
    _put_lease(lease_table, "L1")
    assert require_sandbox_access_allowed("aws", POOL) == "L1"


def test_gate_returns_none_for_non_pool_and_other_providers(fake_account_rows):
    with patch("src.services.sandbox_lease_store.current_lease_for_account") as lease_read:
        assert require_sandbox_access_allowed("aws", NORMAL) is None
        for provider in ("aws-gov", "tencent", "alicloud"):
            assert require_sandbox_access_allowed(provider, POOL) is None
    lease_read.assert_not_called()


def test_gate_refuses_when_index_says_active_but_item_is_frozen(fake_account_rows, lease_table):
    """A GSI row can lag a freeze. The decision reads the item, never an index."""
    _put_lease(lease_table, "L1", status="frozen")
    with (
        patch("src.services.sandbox_lease_store.leases_by_status") as by_status,
        pytest.raises(PolicyViolation, match="^sandbox_not_leased: "),
    ):
        require_sandbox_access_allowed("aws", POOL)
    by_status.assert_not_called()


@pytest.mark.parametrize("status", ["requested", "provisioning", "activating", "frozen", "ended", "failed"])
def test_gate_refuses_every_non_active_status(fake_account_rows, lease_table, status):
    _put_lease(lease_table, "L1", status=status)
    with pytest.raises(PolicyViolation, match="^sandbox_not_leased: "):
        require_sandbox_access_allowed("aws", POOL)


def test_gate_refuses_expired_active_lease(fake_account_rows, lease_table):
    _put_lease(lease_table, "L1", expires_at=_iso(datetime.now(UTC) - timedelta(seconds=1)))
    with pytest.raises(PolicyViolation, match="^sandbox_not_leased: "):
        require_sandbox_access_allowed("aws", POOL)


def test_gate_refuses_a_lease_expiring_exactly_now(fake_account_rows, lease_table):
    boundary = datetime(2026, 10, 25, 12, 0, tzinfo=UTC)
    _put_lease(lease_table, "L1", expires_at=_iso(boundary))
    with pytest.raises(PolicyViolation):
        require_sandbox_access_allowed("aws", POOL, now=boundary)
    assert require_sandbox_access_allowed("aws", POOL, now=boundary - timedelta(seconds=1)) == "L1"


@pytest.mark.parametrize(
    "expires_at",
    [None, "", "garbage", "2099-01-01T00:00:00", 4102444800, ["2099-01-01T00:00:00Z"]],
    ids=["missing", "empty", "garbage", "naive", "number", "list"],
)
def test_gate_refuses_malformed_expiry(fake_account_rows, lease_table, expires_at):
    _put_lease(lease_table, "L1", expires_at=expires_at)
    with pytest.raises(PolicyViolation, match="^sandbox_not_leased: "):
        require_sandbox_access_allowed("aws", POOL)


def test_gate_accepts_the_isb_z_suffix(fake_account_rows, lease_table):
    _put_lease(lease_table, "L1", expires_at="2099-01-01T00:00:00Z")
    assert require_sandbox_access_allowed("aws", POOL) == "L1"


def test_gate_refuses_a_pool_account_with_no_pointer(fake_account_rows):
    with pytest.raises(PolicyViolation, match="^sandbox_not_leased: "):
        require_sandbox_access_allowed("aws", POOL)


def test_gate_follows_pointer_to_newest_lease(fake_account_rows, lease_table):
    _put_lease(lease_table, "L1", status="ended", point=False)
    _put_lease(lease_table, "L2")
    assert require_sandbox_access_allowed("aws", POOL) == "L2"


def test_gate_trusts_the_pointer_not_a_newer_lease_the_pointer_does_not_name(fake_account_rows, lease_table):
    """The pointer still names the ended lease: an active lease it does not name cannot authorize."""
    _put_lease(lease_table, "L2", point=False)
    _put_lease(lease_table, "L1", status="ended")  # pointer -> L1
    with pytest.raises(PolicyViolation):
        require_sandbox_access_allowed("aws", POOL)


def test_gate_refuses_when_the_lease_belongs_to_another_account(fake_account_rows, lease_table):
    _put_lease(lease_table, "L1", account_id="999999999999", point=False)
    lease_table.put_item(Item={"pk": f"account#{POOL}", "kind": "account", "current_lease_id": "L1", "generation": 1})
    with pytest.raises(PolicyViolation):
        require_sandbox_access_allowed("aws", POOL)


def test_gate_read_error_is_transient(fake_account_rows):
    with patch("src.services.sandbox_lease_store.current_lease_for_account", side_effect=_throttle()):
        with pytest.raises(Transient) as exc:
            require_sandbox_access_allowed("aws", POOL)
    assert exc.value.reason_code == "sandbox_gate_unavailable"
    assert isinstance(exc.value.__cause__, ClientError)


def test_gate_fails_closed_on_any_store_exception(fake_account_rows):
    with patch("src.services.sandbox_lease_store.current_lease_for_account", side_effect=RuntimeError("boom")):
        with pytest.raises(Transient) as exc:
            require_sandbox_access_allowed("aws", POOL)
    assert exc.value.reason_code == "sandbox_gate_unavailable"


def test_gate_threads_the_resource_into_the_lease_read(fake_account_rows):
    resource = object()
    with patch("src.services.sandbox_lease_store.current_lease_for_account", return_value=None) as lease_read:
        with pytest.raises(PolicyViolation):
            require_sandbox_access_allowed("aws", POOL, dynamodb_resource=resource)
    lease_read.assert_called_once_with(POOL, dynamodb_resource=resource)


def test_lease_end_for_grant_returns_the_lease_expiry(fake_account_rows, lease_table):
    end = datetime.now(UTC).replace(microsecond=0) + timedelta(days=2)
    _put_lease(lease_table, "L1", expires_at=_iso(end))
    assert sandbox_gate.lease_end_for_grant("aws", POOL) == end
    assert sandbox_gate.lease_end_for_grant("aws", POOL, expected_lease_id="L1") == end


def test_lease_end_for_grant_is_none_when_nothing_is_leased_out(fake_account_rows):
    with patch("src.services.sandbox_lease_store.current_lease_for_account") as lease_read:
        assert sandbox_gate.lease_end_for_grant("aws", NORMAL) is None
        assert sandbox_gate.lease_end_for_grant("aws-gov", POOL) is None
    lease_read.assert_not_called()


def test_lease_end_for_grant_raises_instead_of_returning_uncapped(fake_account_rows, lease_table):
    with pytest.raises(PolicyViolation):  # pool, no lease
        sandbox_gate.lease_end_for_grant("aws", POOL)
    _put_lease(lease_table, "L1")
    with pytest.raises(PolicyViolation, match="^sandbox_not_leased: "):  # a different lease than the one stamped
        sandbox_gate.lease_end_for_grant("aws", POOL, expected_lease_id="L0")
    with patch("src.services.sandbox_lease_store.current_lease_for_account", side_effect=RuntimeError("x")):
        with pytest.raises(Transient) as exc:
            sandbox_gate.lease_end_for_grant("aws", POOL)
    assert exc.value.reason_code == "sandbox_gate_unavailable"


def test_a_naive_now_is_refused_loudly_not_compared(fake_account_rows, lease_table):
    _put_lease(lease_table, "L1")
    with pytest.raises(ValueError, match="timezone-aware"):
        require_sandbox_access_allowed("aws", POOL, now=datetime(2026, 10, 25, 12, 0))
