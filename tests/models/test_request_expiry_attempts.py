from decimal import Decimal

from src.models.request import AccessRequest


def test_expiry_attempts_round_trips_and_decimal_becomes_int():
    item = {
        "request_id": "req1",
        "user_email": "user@example.com",
        "slack_user_id": "U1",
        "account_id": "123",
        "cloud_provider": "aws",
        "permission": "Role",
        "justification": "test",
        "status": "approved",
        "created_at": "now",
        "expiry_attempts": Decimal("2"),
    }
    request = AccessRequest.from_item(item)
    assert request.expiry_attempts == 2
    assert type(request.expiry_attempts) is int
    assert AccessRequest.from_item(request.to_item()).expiry_attempts == 2


def test_missing_expiry_attempts_stays_none_and_is_omitted_from_item():
    item = {
        "request_id": "req1",
        "user_email": "user@example.com",
        "slack_user_id": "U1",
        "account_id": "123",
        "cloud_provider": "aws",
        "permission": "Role",
        "justification": "test",
        "status": "approved",
        "created_at": "now",
    }

    request = AccessRequest.from_item(item)

    assert request.expiry_attempts is None
    assert "expiry_attempts" not in request.to_item()
