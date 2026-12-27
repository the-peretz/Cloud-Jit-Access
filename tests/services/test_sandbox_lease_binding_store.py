"""Plan 2 Task 2 (F2): a request carries the sandbox lease it was authorized under.

The stamp is a conditional write: it sets the lease id when none is recorded and
accepts the same id again, so a second lease can never silently take over a
request that was approved under the first.
"""

import pytest

from src.models.request import AccessRequest
from src.services import dynamo


def _request(**overrides):
    fields = {
        "request_id": "req-1",
        "user_email": "u@example.com",
        "slack_user_id": "U1",
        "account_id": "222222222222",
        "cloud_provider": "aws",
        "permission": "DevAdminAccess",
        "justification": "j",
        "status": "pending",
        "created_at": "2026-10-25T00:00:00+00:00",
    }
    fields.update(overrides)
    return AccessRequest(**fields)


def test_the_model_round_trips_the_lease_binding():
    request = _request(sandbox_lease_id="L1")
    assert request.to_item()["sandbox_lease_id"] == "L1"
    assert AccessRequest.from_item(request.to_item()).sandbox_lease_id == "L1"


def test_an_unbound_request_has_no_binding_attribute():
    assert "sandbox_lease_id" not in _request().to_item()
    assert AccessRequest.from_item(_request().to_item()).sandbox_lease_id is None


def test_stamp_sets_the_lease_when_none_is_recorded(moto_access_requests_table):
    moto_access_requests_table.put_item(Item=_request().to_item())
    assert dynamo.stamp_sandbox_lease_id("req-1", "L1") is True
    assert moto_access_requests_table.get_item(Key={"request_id": "req-1"})["Item"]["sandbox_lease_id"] == "L1"


def test_stamp_accepts_the_same_lease_again(moto_access_requests_table):
    moto_access_requests_table.put_item(Item=_request(sandbox_lease_id="L1").to_item())
    assert dynamo.stamp_sandbox_lease_id("req-1", "L1") is True


def test_stamp_refuses_a_different_lease_and_leaves_the_binding(moto_access_requests_table):
    moto_access_requests_table.put_item(Item=_request(sandbox_lease_id="L1").to_item())
    assert dynamo.stamp_sandbox_lease_id("req-1", "L2") is False
    assert moto_access_requests_table.get_item(Key={"request_id": "req-1"})["Item"]["sandbox_lease_id"] == "L1"


def test_stamp_never_creates_a_row_for_a_missing_request(moto_access_requests_table):
    assert dynamo.stamp_sandbox_lease_id("ghost", "L1") is False
    assert "Item" not in moto_access_requests_table.get_item(Key={"request_id": "ghost"})


@pytest.mark.parametrize("bad", [None, "", 5])
def test_stamp_requires_a_real_lease_id(moto_access_requests_table, bad):
    with pytest.raises(ValueError):
        dynamo.stamp_sandbox_lease_id("req-1", bad)
    with pytest.raises(ValueError):
        dynamo.stamp_sandbox_lease_id("", "L1")
