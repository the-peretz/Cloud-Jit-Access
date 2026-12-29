"""claim_sweep_redrive: a per-row, per-interval claim fenced to the schedule, independent of PR1's retry budget."""

from datetime import datetime, timedelta, timezone

import pytest

from src.config import get_table_name
from src.models.request import AccessRequest
from src.services.dynamo import _get_dynamodb, claim_sweep_redrive

NOW = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
INTERVAL = timedelta(minutes=30)
EXPIRES = "2026-12-08T09:00:00+00:00"


def _request(**overrides):
    values = dict(
        request_id="sweep-1",
        user_email="u@example.test",
        slack_user_id="U1",
        account_id="111111111111",
        cloud_provider="aws",
        permission="ReadOnly",
        justification="j",
        status="approved",
        created_at="2026-12-08T08:00:00+00:00",
        expires_at=EXPIRES,
        scheduler_name="revoke-sweep-1",
        scheduler_arn="arn:aws:scheduler:us-east-1:1:schedule/g/revoke-sweep-1",
    )
    values.update(overrides)
    return AccessRequest(**values)


def _table():
    return _get_dynamodb().Table(get_table_name("access_requests"))


def _claim(now, **overrides):
    kwargs = dict(
        schedule_name="revoke-sweep-1",
        expires_at=EXPIRES,
        claimed_at=now.isoformat(),
        not_before=(now - INTERVAL).isoformat(),
    )
    kwargs.update(overrides)
    return claim_sweep_redrive("sweep-1", **kwargs)


def test_first_claim_wins_and_records_time_and_count(moto_access_requests_table):
    _table().put_item(Item=_request().to_item())

    assert _claim(NOW) is True

    item = _table().get_item(Key={"request_id": "sweep-1"})["Item"]
    assert item["sweep_redrive_at"] == NOW.isoformat()
    assert int(item["sweep_redrive_count"]) == 1
    assert "expiry_attempts" not in item


def test_claim_refuses_inside_the_interval_and_allows_after(moto_access_requests_table):
    _table().put_item(Item=_request().to_item())
    assert _claim(NOW) is True

    assert _claim(NOW + timedelta(minutes=15)) is False
    assert _claim(NOW + timedelta(minutes=29)) is False
    assert _claim(NOW + timedelta(minutes=31)) is True

    item = _table().get_item(Key={"request_id": "sweep-1"})["Item"]
    assert int(item["sweep_redrive_count"]) == 2


@pytest.mark.parametrize(
    "overrides",
    [
        {"schedule_name": "revoke-new-generation"},
        {"expires_at": "2026-12-08T10:00:00+00:00"},
    ],
)
def test_claim_refuses_a_changed_fence(moto_access_requests_table, overrides):
    _table().put_item(Item=_request().to_item())

    assert _claim(NOW, **overrides) is False

    assert "sweep_redrive_at" not in _table().get_item(Key={"request_id": "sweep-1"})["Item"]


@pytest.mark.parametrize("status", ["expired", "revoked", "granted", "grant_pending"])
def test_claim_refuses_a_row_that_is_not_approved(moto_access_requests_table, status):
    _table().put_item(Item=_request(status=status).to_item())

    assert _claim(NOW) is False


def test_claim_on_missing_row_is_false_and_creates_nothing(moto_access_requests_table):
    assert _claim(NOW) is False

    assert _table().get_item(Key={"request_id": "sweep-1"}).get("Item") is None


def test_other_dynamo_errors_raise(moto_access_requests_table, monkeypatch):
    from botocore.exceptions import ClientError

    class Boom:
        def Table(self, name):
            return self

        def update_item(self, **kwargs):
            raise ClientError({"Error": {"Code": "ProvisionedThroughputExceededException"}}, "UpdateItem")

    monkeypatch.setattr("src.services.dynamo._get_dynamodb", lambda: Boom())
    with pytest.raises(ClientError):
        _claim(NOW)


def test_the_model_round_trips_the_claim_fields():
    from decimal import Decimal

    item = _request().to_item()
    item["sweep_redrive_at"] = NOW.isoformat()
    item["sweep_redrive_count"] = Decimal("2")

    request = AccessRequest.from_item(item)

    assert request.sweep_redrive_at == NOW.isoformat()
    assert request.sweep_redrive_count == 2 and type(request.sweep_redrive_count) is int
    assert AccessRequest.from_item(request.to_item()).sweep_redrive_count == 2
    assert _request().sweep_redrive_at is None and "sweep_redrive_at" not in _request().to_item()
