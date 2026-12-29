import logging
from contextlib import ExitStack
from unittest.mock import MagicMock, patch

import src.app_revoke as revoke_module
from src.models.request import AccessRequest

TOKEN = "cloud_access.revoke.expiry_delete_failed"
SLACK_FAILED = "cloud_access.revoke.ops_slack_failed"
REASON = "scheduled_expiry_revoke_failed"
REQUEST_ID = "req-secret-46"
EMAIL = "secret-user@example.com"
ACCOUNT = "900000001003"
ROLE = "DevAdministratorAccess"
EXPIRES_AT = "2026-10-01T09:00:00+00:00"
FAILED = {"statusCode": 500, "body": "revocation failed"}


def _row():
    return AccessRequest(
        request_id=REQUEST_ID,
        user_email=EMAIL,
        slack_user_id="U046",
        account_id=ACCOUNT,
        cloud_provider="aws",
        permission=ROLE,
        justification="issue 46",
        status="approved",
        created_at="2026-10-01T08:00:00+00:00",
        expires_at=EXPIRES_AT,
        scheduler_name=f"revoke-{REQUEST_ID}",
        scheduler_arn=f"arn:aws:scheduler:us-east-1:900000001001:schedule/cloud-access/revoke-{REQUEST_ID}",
    )


def _event():
    return {
        "request_id": REQUEST_ID,
        "account_id": ACCOUNT,
        "user_email": EMAIL,
        "role_name": ROLE,
        "cloud_provider": "aws",
        "duration_hours": 1,
        "schedule_name": f"revoke-{REQUEST_ID}",
        "expires_at": EXPIRES_AT,
    }


def _provider(result=None, *, raises=None):
    provider = MagicMock()
    if raises is not None:
        provider.revoke_role.side_effect = raises
    else:
        provider.revoke_role.return_value = result
    return provider


def _fire(
    caplog,
    *,
    provider=None,
    get_provider_raises=None,
    notify=None,
    slack=None,
    slack_raises=None,
    context=None,
    event=None,
    row=None,
    audit=None,
    get_access_request_side_effect=None,
    origin="schedule",
    expire_side_effect=None,
):
    """Run the scheduled path. ``notify=None`` uses the REAL notifier."""
    slack = slack if slack is not None else MagicMock()
    with ExitStack() as stack:
        stack.enter_context(caplog.at_level(logging.INFO))
        if get_access_request_side_effect is None:
            stack.enter_context(
                patch("src.app_revoke.get_access_request", return_value=row if row is not None else _row())
            )
        else:
            stack.enter_context(patch("src.app_revoke.get_access_request", side_effect=get_access_request_side_effect))
        if get_provider_raises is not None:
            stack.enter_context(patch("src.app_revoke.get_provider", side_effect=get_provider_raises))
        else:
            stack.enter_context(patch("src.app_revoke.get_provider", return_value=provider))
        expire = stack.enter_context(
            patch(
                "src.app_revoke.expire_request_for_matching_schedule",
                return_value=True,
                side_effect=expire_side_effect,
            )
        )
        if slack_raises is not None:
            stack.enter_context(patch("src.app_revoke._get_slack_client", side_effect=slack_raises))
        else:
            stack.enter_context(patch("src.app_revoke._get_slack_client", return_value=slack))
        if notify is not None:
            stack.enter_context(patch("src.app_revoke.notify_reconciliation_operators", notify))
        stack.enter_context(
            patch(
                "src.services.ops_notify.get_config_value",
                side_effect=lambda key: {"ops_channel": "C_OPS", "admin_users": ["U_ADMIN"]}[key],
            )
        )
        stack.enter_context(
            patch(
                "src.core.grants.get_account",
                return_value={"account_id": ACCOUNT, "account_name": "dev", "cloud_provider": "aws"},
            )
        )
        stack.enter_context(patch("src.core.audit.emit") if audit is None else patch("src.core.audit.emit", audit))
        run = (
            revoke_module.lambda_handler
            if origin == "schedule"
            else lambda e, c: revoke_module.run_scheduled_expiry(e, c, origin=origin)
        )
        result = run(
            event if event is not None else _event(),
            context if context is not None else {},
        )
    return result, expire, slack


def _assert_no_leak(text):
    assert REQUEST_ID not in text
    assert EMAIL not in text
    assert "@example.com" not in text
