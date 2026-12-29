"""query_requests_by_status_oldest_first and close_expired_agent_session against the real by_status GSI."""

from src.config import get_table_name
from src.models.request import AccessRequest
from src.services import dynamo
from src.services.dynamo import _get_dynamodb, save_access_request

E1 = "2026-12-08T09:00:00+00:00"
E2 = "2026-12-08T10:00:00+00:00"
NOW = "2026-12-09T00:00:00+00:00"


def _put(request_id, *, created_at="2026-12-08T08:00:00+00:00", grant_kind="agent_session", expires_at=E1):
    save_access_request(
        AccessRequest(
            request_id=request_id,
            user_email="u@example.test",
            slack_user_id="U1",
            account_id="111111111111",
            cloud_provider="aws",
            permission="ReadOnly",
            justification="j",
            status="approved",
            created_at=created_at,
            expires_at=expires_at,
            grant_kind=grant_kind,
        )
    )


def _item(request_id):
    table = _get_dynamodb().Table(get_table_name("access_requests"))
    return table.get_item(Key={"request_id": request_id}, ConsistentRead=True)["Item"]


def test_oldest_first_returns_ascending_created_at(moto_access_requests_table):
    _put("b", created_at="2026-12-08T08:30:00+00:00")
    _put("a", created_at="2026-12-08T08:00:00+00:00")
    _put("c", created_at="2026-12-08T09:00:00+00:00")
    rows, key = dynamo.query_requests_by_status_oldest_first("approved")
    assert [r.request_id for r in rows] == ["a", "b", "c"]
    assert key is None


def test_oldest_first_pages_with_a_cursor(moto_access_requests_table):
    for i in range(3):
        _put(f"r{i}", created_at=f"2026-12-08T08:0{i}:00+00:00")
    first, key = dynamo.query_requests_by_status_oldest_first("approved", limit=2)
    assert [r.request_id for r in first] == ["r0", "r1"]
    assert key is not None
    second, key = dynamo.query_requests_by_status_oldest_first("approved", limit=2, start_key=key)
    assert [r.request_id for r in second] == ["r2"]


def test_close_moves_an_expired_agent_row_to_expired(moto_access_requests_table):
    _put("x")
    assert dynamo.close_expired_agent_session("x", expires_at=E1, closed_at=NOW) is True
    item = _item("x")
    assert item["status"] == "expired"
    assert item["status_updated_at"] == NOW


def test_close_is_conditional_on_the_expiry_read(moto_access_requests_table):
    _put("x", expires_at=E2)
    assert dynamo.close_expired_agent_session("x", expires_at=E1, closed_at=NOW) is False
    assert _item("x")["status"] == "approved"


def test_close_never_touches_a_human_row(moto_access_requests_table):
    _put("h", grant_kind=None)
    assert dynamo.close_expired_agent_session("h", expires_at=E1, closed_at=NOW) is False
    assert _item("h")["status"] == "approved"


def test_close_never_touches_a_row_that_already_left_approved(moto_access_requests_table):
    _put("x")
    table = _get_dynamodb().Table(get_table_name("access_requests"))
    table.update_item(
        Key={"request_id": "x"},
        UpdateExpression="SET #s = :r",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={":r": "revoked"},
    )
    assert dynamo.close_expired_agent_session("x", expires_at=E1, closed_at=NOW) is False
    assert _item("x")["status"] == "revoked"


def test_expired_agent_rows_count_toward_rolling_limits():
    assert "expired" in dynamo.AGENT_REQUEST_COUNTABLE_STATUSES
