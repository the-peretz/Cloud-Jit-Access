"""mark_expiry_failed: one durable mark per (row, expires_at); False on a repeat or a stale expiry."""

import pytest
from botocore.exceptions import ClientError

from src.config import get_table_name
from src.models.request import AccessRequest
from src.services.dynamo import _get_dynamodb, mark_expiry_failed

E1 = "2026-12-08T09:00:00+00:00"
E2 = "2026-12-08T11:00:00+00:00"


def _table():
    return _get_dynamodb().Table(get_table_name("access_requests"))


def _put(expires_at=E1):
    from src.services.dynamo import save_access_request

    save_access_request(
        AccessRequest(
            request_id="ef-1",
            user_email="u@example.test",
            slack_user_id="U1",
            account_id="111111111111",
            cloud_provider="aws",
            permission="ReadOnly",
            justification="j",
            status="approved",
            created_at="2026-12-08T08:00:00+00:00",
            expires_at=expires_at,
        )
    )


def _item():
    return _table().get_item(Key={"request_id": "ef-1"}, ConsistentRead=True)["Item"]


def test_first_mark_wins_and_records_fields(moto_access_requests_table):
    _put()
    assert mark_expiry_failed("ef-1", expires_at=E1, failed_at="2026-12-08T10:00:00+00:00") is True
    item = _item()
    assert item["expiry_failed_for"] == E1
    assert item["expiry_failed_at"] == "2026-12-08T10:00:00+00:00"


def test_second_mark_for_the_same_expiry_is_false(moto_access_requests_table):
    _put()
    assert mark_expiry_failed("ef-1", expires_at=E1, failed_at="a") is True
    assert mark_expiry_failed("ef-1", expires_at=E1, failed_at="b") is False
    assert _item()["expiry_failed_at"] == "a"


def test_a_new_expiry_marks_again(moto_access_requests_table):
    _put()
    assert mark_expiry_failed("ef-1", expires_at=E1, failed_at="a") is True
    _table().update_item(
        Key={"request_id": "ef-1"},
        UpdateExpression="SET expires_at = :e",
        ExpressionAttributeValues={":e": E2},
    )
    assert mark_expiry_failed("ef-1", expires_at=E2, failed_at="b") is True
    assert _item()["expiry_failed_for"] == E2


def test_stale_expiry_is_false(moto_access_requests_table):
    _put(E2)
    assert mark_expiry_failed("ef-1", expires_at=E1, failed_at="a") is False
    assert "expiry_failed_for" not in _item()


def test_missing_row_is_false_and_never_created(moto_access_requests_table):
    assert mark_expiry_failed("nope", expires_at=E1, failed_at="a") is False
    assert "Item" not in _table().get_item(Key={"request_id": "nope"})


def test_other_errors_raise(monkeypatch):
    class _T:
        def update_item(self, **_):
            raise ClientError({"Error": {"Code": "ProvisionedThroughputExceededException"}}, "UpdateItem")

    class _D:
        def Table(self, _):
            return _T()

    monkeypatch.setattr("src.services.dynamo._get_dynamodb", lambda: _D())
    with pytest.raises(ClientError):
        mark_expiry_failed("ef-1", expires_at=E1, failed_at="a")
