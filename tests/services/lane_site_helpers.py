"""Drivers shared by the lane call-site tests (a row builder and the scheduled-expiry handler run)."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from src import app_revoke
from src.models.request import AccessRequest

NOW = datetime.now(timezone.utc)
EXPIRES_AT = (NOW + timedelta(hours=2)).replace(microsecond=0).isoformat()


def _row(provider="oci", request_id="r-123", **extra):
    return AccessRequest(
        request_id=request_id,
        user_email="user@example.com",
        slack_user_id="U1",
        account_id="DEFAULT",
        cloud_provider=provider,
        permission="Admin",
        justification="j",
        status="granted",
        created_at=NOW.isoformat(),
        provider_principal_id="u1",
        provider_permission_id="g1",
        expires_at=EXPIRES_AT,
        **extra,
    )


def _run_scheduled_expiry(provider, request_id, provider_id="oci"):
    request = _row(provider_id, request_id, scheduler_name=f"revoke-{request_id}")
    event = {
        "request_id": request_id,
        "account_id": "DEFAULT",
        "user_email": "user@example.com",
        "role_name": "Admin",
        "cloud_provider": provider_id,
        "schedule_name": f"revoke-{request_id}",
        "expires_at": EXPIRES_AT,
        "provider_principal_id": "u1",
        "provider_permission_id": "g1",
    }
    with (
        patch("src.app_revoke.get_access_request", return_value=request),
        patch("src.app_revoke.get_provider", return_value=provider),
        patch("src.app_revoke.expire_request_for_matching_schedule", return_value=True),
        patch("src.app_revoke._get_slack_client", return_value=MagicMock()),
        patch(
            "src.core.grants.get_account",
            return_value={"account_id": "DEFAULT", "account_name": "n", "cloud_provider": provider_id},
        ),
    ):
        app_revoke.lambda_handler(event, SimpleNamespace(get_remaining_time_in_millis=lambda: 60000))
