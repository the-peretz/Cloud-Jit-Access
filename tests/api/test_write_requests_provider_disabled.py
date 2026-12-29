from unittest.mock import patch

from src.core.errors import ProviderDisabled


def test_api_submit_returns_409_provider_disabled_and_stores_nothing(make_client):
    client = make_client(email="alice@example.test", is_admin=False, actor_type="oauth_user", first_party=True)
    with (
        patch("src.api.routers.write_requests.get_slack_client"),
        patch(
            "src.api.routers.write_requests.create_request",
            side_effect=ProviderDisabled("aws-gov", "request", "AWS GovCloud"),
        ) as create,
    ):
        response = client.post(
            "/v1/requests",
            json={"provider": "aws-gov", "account_id": "123456789012", "role": "ReadOnly", "justification": "testing"},
            headers={"Idempotency-Key": "provider-disabled-test"},
        )
    assert response.status_code == 409
    assert response.json()["code"] == "provider_disabled"
    assert response.json()["message"] == "AWS GovCloud is currently unavailable"
    create.assert_called_once()
