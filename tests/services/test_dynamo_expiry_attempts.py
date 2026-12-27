import pytest

from src.models.request import AccessRequest
from src.services.dynamo import claim_expiry_attempt


def _request(status="approved"):
    return AccessRequest(
        request_id="retry-request",
        user_email="u@example.com",
        slack_user_id="U1",
        account_id="123",
        cloud_provider="aws",
        permission="Role",
        justification="test",
        status=status,
        created_at="now",
        expires_at="later",
        scheduler_name="revoke-retry-request",
    )


def _put(table, request):
    table.put_item(Item=request.to_item())


def test_claim_increments_from_absent_to_one_and_reports_claimed(moto_access_requests_table):
    from src.config import get_table_name
    from src.services.dynamo import _get_dynamodb

    table = _get_dynamodb().Table(get_table_name("access_requests"))
    _put(table, _request())
    result = claim_expiry_attempt("retry-request", schedule_name="revoke-retry-request", expires_at="later")

    assert result._asdict() == {"outcome": "claimed", "attempts": 1}
    assert type(result.attempts) is int


def test_claim_refuses_after_budget_and_reports_exhausted(moto_access_requests_table):
    from src.config import get_table_name
    from src.services.dynamo import _get_dynamodb

    table = _get_dynamodb().Table(get_table_name("access_requests"))
    _put(table, _request())
    for _ in range(3):
        claim_expiry_attempt("retry-request", schedule_name="revoke-retry-request", expires_at="later")
    result = claim_expiry_attempt("retry-request", schedule_name="revoke-retry-request", expires_at="later")
    assert result.outcome == "exhausted" and result.attempts == 3


def test_claim_on_missing_row_reports_stale(moto_access_requests_table):
    result = claim_expiry_attempt("missing", schedule_name="revoke-missing", expires_at="later")
    assert result.outcome == "stale"


@pytest.mark.parametrize(
    ("schedule_name", "expires_at"),
    [("revoke-new-generation", "later"), ("revoke-retry-request", "new-expiry")],
)
def test_claim_on_changed_fence_reports_stale(moto_access_requests_table, schedule_name, expires_at):
    from src.config import get_table_name
    from src.services.dynamo import _get_dynamodb

    table = _get_dynamodb().Table(get_table_name("access_requests"))
    request = _request()
    request.expiry_attempts = 3
    _put(table, request)

    result = claim_expiry_attempt("retry-request", schedule_name=schedule_name, expires_at=expires_at)

    assert result.outcome == "stale"


@pytest.mark.parametrize("status", ["grant_pending", "failed", "denied"])
def test_claim_succeeds_for_grant_pending_failed_and_denied(moto_access_requests_table, status):
    from src.config import get_table_name
    from src.services.dynamo import _get_dynamodb

    table = _get_dynamodb().Table(get_table_name("access_requests"))
    _put(table, _request(status))
    assert (
        claim_expiry_attempt("retry-request", schedule_name="revoke-retry-request", expires_at="later").outcome
        == "claimed"
    )


@pytest.mark.parametrize("status", ["expired", "revoked"])
def test_claim_on_closed_row_reports_stale(moto_access_requests_table, status):
    from src.config import get_table_name
    from src.services.dynamo import _get_dynamodb

    table = _get_dynamodb().Table(get_table_name("access_requests"))
    request = _request(status)
    request.expiry_attempts = 3
    _put(table, request)
    assert (
        claim_expiry_attempt("retry-request", schedule_name="revoke-retry-request", expires_at="later").outcome
        == "stale"
    )
