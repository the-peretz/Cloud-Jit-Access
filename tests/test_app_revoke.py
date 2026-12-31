from unittest.mock import MagicMock, patch
from datetime import datetime, timezone

import pytest

from src.models.request import AccessRequest


def _make_request(request_id="req-123", permission="AdminPermissions", cloud_provider="tencent", status="approved"):
    return AccessRequest(
        request_id=request_id,
        user_email="user@example.com",
        slack_user_id="U123",
        account_id="900000001000",
        cloud_provider=cloud_provider,
        permission=permission,
        justification="testing",
        status=status,
        created_at=datetime.now(timezone.utc).isoformat(),
    )


@patch(
    "src.core.grants.get_account",
    return_value={"account_id": "900000001000", "account_name": "test-account", "cloud_provider": "tencent"},
)
@patch("src.services.slack_client.slack_sdk")
@patch("src.services.slack_client._get_ssm_secret", return_value="xoxb-test")
@patch("src.app_revoke.get_provider")
@patch("src.app_revoke.expire_request_for_matching_schedule", create=True)
@patch("src.app_revoke.get_access_request")
@patch("src.app_revoke.get_config")
def test_revoke_handler_success_tencent(
    mock_config, mock_get_request, mock_expire, mock_get_provider, mock_get_secret, mock_slack_sdk, mock_get_account
):
    """_get_slack_client is a re-export of src.services.slack_client.get_slack_client
    -- patch its globals, not app_revoke's (now-unused) slack_sdk import.
    get_account is also patched: lambda_handler's notification path
    (emit_access_ended) reaches it for real otherwise, which is an
    unrelated pre-existing DynamoDB-isolation gap (present at baseline
    e0f513f too) surfaced by the same measurement used for the slack_sdk
    finding -- fixed here since it also produces a real outbound connect
    (an IMDS credential probe to 169.254.169.254)."""
    import src.app_revoke as revoke_module

    mock_config.return_value = {"SLACK_BOT_TOKEN": "xoxb-test"}
    mock_get_request.return_value = _make_request()
    mock_expire.return_value = True
    mock_provider = MagicMock()
    mock_provider.revoke_role.return_value = {"success": True}
    mock_get_provider.return_value = mock_provider
    mock_slack_sdk.WebClient.return_value = MagicMock()

    event = {
        "request_id": "req-123",
        "account_id": "900000001000",
        "user_email": "user@example.com",
        "role_name": "AdminPermissions",
        "schedule_name": "revoke-req-123",
        "expires_at": "2026-07-14T08:00:00+00:00",
    }
    result = revoke_module.lambda_handler(event, {})

    mock_get_provider.assert_called_once_with("tencent")
    mock_provider.revoke_role.assert_called_once_with("user@example.com", "900000001000", "AdminPermissions")
    mock_expire.assert_called_once_with(
        "req-123",
        schedule_name="revoke-req-123",
        expires_at="2026-07-14T08:00:00+00:00",
    )
    assert result["statusCode"] == 200
    mock_slack_sdk.WebClient.assert_called_once()


def test_get_slack_client_loads_only_bot_token_secret():
    """_get_slack_client is now a thin re-export of
    src.services.slack_client.get_slack_client (promoted in Task 4 so
    src.services.sync can share the same SSM read). The token read and the
    WebClient construction both happen inside that module, so this test
    patches its globals, not app_revoke's."""
    import src.app_revoke as revoke_module

    with (
        patch(
            "src.config.get_config",
            side_effect=AssertionError("full config must not be loaded"),
        ),
        patch(
            "src.services.slack_client._get_ssm_secret",
            return_value="xoxb-runtime",
        ) as get_secret,
        patch("src.services.slack_client.slack_sdk.WebClient") as web_client,
    ):
        revoke_module._get_slack_client()

    get_secret.assert_called_once_with("SSM_SLACK_BOT_TOKEN", "SLACK_BOT_TOKEN")
    web_client.assert_called_once_with(token="xoxb-runtime")


def test_scheduled_revoke_uses_provider_identity_snapshot_from_event():
    import src.app_revoke as revoke_module

    request = _make_request(request_id="req-snapshot")
    request.scheduler_name = "revoke-req-snapshot"
    request.expires_at = "2026-07-14T08:00:00+00:00"
    provider = MagicMock()
    provider.revoke_role.return_value = {"success": True}
    event = {
        "request_id": request.request_id,
        "account_id": request.account_id,
        "user_email": "new-user@example.com",
        "role_name": request.permission,
        "cloud_provider": request.cloud_provider,
        "schedule_name": request.scheduler_name,
        "expires_at": request.expires_at,
        "provider_principal_id": "uid-original",
        "provider_permission_id": "rc-original",
    }

    with (
        patch(
            "src.app_revoke.get_access_request",
            return_value=request,
        ),
        patch(
            "src.app_revoke.get_provider",
            return_value=provider,
        ),
        patch(
            "src.app_revoke.expire_request_for_matching_schedule",
            return_value=True,
        ),
        patch(
            "src.app_revoke._get_slack_client",
            return_value=MagicMock(),
        ),
        patch(
            "src.core.grants.get_account",
            return_value={
                "account_id": request.account_id,
                "account_name": "test-account",
                "cloud_provider": request.cloud_provider,
            },
        ),
    ):
        result = revoke_module.lambda_handler(event, {})

    provider.revoke_role.assert_called_once_with(
        "new-user@example.com",
        request.account_id,
        request.permission,
        provider_principal_id="uid-original",
        provider_permission_id="rc-original",
    )
    assert result == {"statusCode": 200, "body": "ok"}


@patch(
    "src.core.grants.get_account",
    return_value={"account_id": "9000000010067262", "account_name": "test-account", "cloud_provider": "alicloud"},
)
@patch("src.services.slack_client.slack_sdk")
@patch("src.services.slack_client._get_ssm_secret", return_value="xoxb-test")
@patch("src.app_revoke.get_provider")
@patch("src.app_revoke.expire_request_for_matching_schedule", create=True)
@patch("src.app_revoke.get_access_request")
@patch("src.app_revoke.get_config")
def test_revoke_handler_alicloud_with_cloud_provider(
    mock_config, mock_get_request, mock_expire, mock_get_provider, mock_get_secret, mock_slack_sdk, mock_get_account
):
    import src.app_revoke as revoke_module

    mock_config.return_value = {"SLACK_BOT_TOKEN": "xoxb-test"}
    mock_get_request.return_value = _make_request(cloud_provider="alicloud")
    mock_expire.return_value = True
    mock_provider = MagicMock()
    mock_provider.revoke_role.return_value = {"success": True}
    mock_get_provider.return_value = mock_provider
    mock_slack_sdk.WebClient.return_value = MagicMock()

    event = {
        "request_id": "req-789",
        "account_id": "9000000010067262",
        "user_email": "user@example.com",
        "role_name": "AdminAccess",
        "cloud_provider": "alicloud",
        "duration_hours": 12,
        "schedule_name": "revoke-req-789",
        "expires_at": "2026-07-14T08:00:00+00:00",
    }
    result = revoke_module.lambda_handler(event, {})

    mock_get_provider.assert_called_once_with("alicloud")
    mock_provider.revoke_role.assert_called_once_with("user@example.com", "9000000010067262", "AdminAccess")
    assert result["statusCode"] == 200
    mock_slack_sdk.WebClient.assert_called_once()
    mock_slack_sdk.WebClient.assert_called_once()


@patch("src.app_revoke.notify_reconciliation_operators", return_value=True)
@patch("src.services.slack_client.slack_sdk")
@patch("src.services.slack_client._get_ssm_secret", return_value="xoxb-test")
@patch("src.app_revoke.get_provider")
@patch("src.app_revoke.get_access_request")
@patch("src.app_revoke.get_config")
def test_revoke_handler_failure_returns_500(
    mock_config, mock_get_request, mock_get_provider, mock_get_secret, mock_slack_sdk, mock_notify
):
    import src.app_revoke as revoke_module

    mock_config.return_value = {"SLACK_BOT_TOKEN": "xoxb-test"}
    mock_get_request.return_value = _make_request(request_id="req-456")
    mock_provider = MagicMock()
    mock_provider.revoke_role.return_value = {"success": False, "error": "API error"}
    mock_get_provider.return_value = mock_provider

    event = {
        "request_id": "req-456",
        "account_id": "900000001000",
        "user_email": "user@example.com",
        "role_name": "AdminPermissions",
        "cloud_provider": "tencent",
    }
    result = revoke_module.lambda_handler(event, {})
    assert result["statusCode"] == 500
    # Issue #46: the requester is not told their access ended (that DM path
    # never runs on failure); operators ARE told, exactly once.
    mock_provider.revoke_role.assert_called_once()
    mock_notify.assert_called_once()
    assert mock_notify.call_args.kwargs["reason"] == "scheduled_expiry_revoke_failed"


@patch("src.app_revoke.sync_slack_users")
@patch("src.app_revoke.sync_accounts_for_all_providers")
def test_revoke_handler_dispatches_sync_accounts(mock_sync, mock_sync_slack):
    import src.app_revoke as revoke_module

    event = {"action": "sync_accounts"}
    result = revoke_module.lambda_handler(event, {})
    mock_sync.assert_called_once()
    mock_sync_slack.assert_called_once()
    assert result["statusCode"] == 200


@patch("src.app_revoke.sync_slack_users")
@patch(
    "src.app_revoke.sync_accounts_for_all_providers",
    side_effect=RuntimeError("provider sync exploded"),
)
def test_revoke_handler_slack_sync_runs_even_if_provider_sync_explodes(mock_sync, mock_sync_slack):
    """sync_slack_users runs first and unconditionally -- a provider-sync
    explosion after it must not prevent it from having already run."""
    import src.app_revoke as revoke_module

    event = {"action": "sync_accounts"}
    with pytest.raises(RuntimeError):
        revoke_module.lambda_handler(event, {})
    mock_sync_slack.assert_called_once()


@patch(
    "src.core.grants.get_account",
    return_value={"account_id": "111", "account_name": "test-account", "cloud_provider": "tencent"},
)
@patch("src.services.slack_client.slack_sdk")
@patch("src.services.slack_client._get_ssm_secret", return_value="xoxb-test")
@patch("src.app_revoke.get_provider")
@patch("src.app_revoke.expire_request_for_matching_schedule", create=True)
@patch("src.app_revoke.get_access_request")
@patch("src.app_revoke.get_config")
def test_revoke_handler_still_works_for_revoke_events(
    mock_config, mock_get_request, mock_expire, mock_get_provider, mock_get_secret, mock_slack_sdk, mock_get_account
):
    """Existing revoke logic must be unaffected by the new dispatch."""
    from src.models.request import AccessRequest
    from datetime import datetime, timezone
    import src.app_revoke as revoke_module

    mock_config.return_value = {"SLACK_BOT_TOKEN": "xoxb-test"}
    req = AccessRequest(
        request_id="req-999",
        user_email="user@example.com",
        slack_user_id="U123",
        account_id="111",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="test",
        status="approved",
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    mock_get_request.return_value = req
    mock_expire.return_value = True
    mock_provider = MagicMock()
    mock_provider.revoke_role.return_value = {"success": True}
    mock_get_provider.return_value = mock_provider
    mock_slack_sdk.WebClient.return_value = MagicMock()

    event = {
        "request_id": "req-999",
        "account_id": "111",
        "user_email": "user@example.com",
        "role_name": "AdminPermissions",
        "schedule_name": "revoke-req-999",
        "expires_at": "2026-07-14T08:00:00+00:00",
    }
    result = revoke_module.lambda_handler(event, {})
    assert result["statusCode"] == 200
    mock_provider.revoke_role.assert_called_once()
    mock_slack_sdk.WebClient.assert_called_once()


@patch("src.app_revoke._get_slack_client")
@patch("src.app_revoke.get_provider")
@patch("src.app_revoke.expire_request_for_matching_schedule", create=True)
@patch("src.app_revoke.get_access_request")
def test_late_revoke_still_revokes_but_does_not_overwrite_or_notify(
    mock_get_request,
    mock_expire,
    mock_get_provider,
    mock_get_slack_client,
):
    """Asserts the seam app_revoke actually calls for notification
    (_get_slack_client, now a re-export of
    src.services.slack_client.get_slack_client) was never reached -- patching
    the long-gone src.app_revoke.slack_sdk.WebClient here would no longer be
    able to fail, since that name is no longer on the construction path."""
    import src.app_revoke as revoke_module

    provider = MagicMock()
    provider.revoke_role.return_value = {"success": True}
    mock_get_provider.return_value = provider
    mock_expire.return_value = False
    event = {
        "request_id": "req-late",
        "account_id": "111",
        "user_email": "user@example.com",
        "role_name": "AdminPermissions",
        "schedule_name": "revoke-req-late",
        "expires_at": "2026-07-14T08:00:00+00:00",
    }

    result = revoke_module.lambda_handler(event, {})

    provider.revoke_role.assert_called_once()
    assert mock_get_request.call_count == 2
    assert all(call.kwargs == {"consistent": True} for call in mock_get_request.call_args_list)
    mock_get_slack_client.assert_not_called()
    assert result == {"statusCode": 200, "body": "stale"}


def test_missing_request_still_revokes_and_returns_stale():
    import src.app_revoke as revoke_module

    provider = MagicMock()
    provider.revoke_role.return_value = {"success": True}
    event = {
        "request_id": "req-missing",
        "account_id": "111",
        "user_email": "user@example.com",
        "role_name": "AdminPermissions",
        "schedule_name": "revoke-req-missing",
        "expires_at": "2026-07-14T08:00:00+00:00",
    }
    with (
        patch("src.app_revoke.get_access_request", return_value=None) as get_request,
        patch("src.app_revoke.get_provider", return_value=provider),
        patch("src.app_revoke.expire_request_for_matching_schedule", return_value=False) as expire,
    ):
        result = revoke_module.lambda_handler(event, {})

    assert get_request.call_count == 2
    provider.revoke_role.assert_called_once()
    expire.assert_called_once_with(
        "req-missing",
        schedule_name="revoke-req-missing",
        expires_at="2026-07-14T08:00:00+00:00",
    )
    assert result == {"statusCode": 200, "body": "stale"}


def test_legacy_approved_event_derives_deterministic_stored_fence_and_notifies():
    import src.app_revoke as revoke_module

    request = _make_request(request_id="req-legacy")
    request.scheduler_arn = "arn:aws:scheduler:us-east-1:123:schedule/cloud-access-bot/revoke-req-legacy"
    request.scheduler_name = None
    request.expires_at = "2026-07-14T08:00:00+00:00"
    provider = MagicMock()
    provider.revoke_role.return_value = {"success": True}
    slack_client = MagicMock()
    event = {
        "request_id": "req-legacy",
        "account_id": request.account_id,
        "user_email": request.user_email,
        "role_name": request.permission,
        "cloud_provider": request.cloud_provider,
        "duration_hours": 12,
    }
    with (
        patch("src.app_revoke.get_access_request", return_value=request) as get_request,
        patch("src.app_revoke.get_provider", return_value=provider),
        patch("src.app_revoke.ensure_legacy_schedule_name", return_value=True, create=True) as ensure_name,
        patch("src.app_revoke.expire_request_for_matching_schedule", return_value=True) as expire,
        patch("src.app_revoke._get_slack_client", return_value=slack_client),
        patch(
            "src.core.grants.get_account",
            return_value={
                "account_id": request.account_id,
                "account_name": "Prod",
                "cloud_provider": request.cloud_provider,
            },
        ),
    ):
        result = revoke_module.lambda_handler(event, {})

    assert get_request.call_count == 2
    assert all(call.kwargs == {"consistent": True} for call in get_request.call_args_list)
    expire.assert_called_once_with(
        "req-legacy",
        schedule_name="revoke-req-legacy",
        expires_at="2026-07-14T08:00:00+00:00",
    )
    ensure_name.assert_called_once_with(
        "req-legacy",
        scheduler_arn=request.scheduler_arn,
        schedule_name="revoke-req-legacy",
        expires_at="2026-07-14T08:00:00+00:00",
    )
    slack_client.chat_postMessage.assert_called_once()
    assert result == {"statusCode": 200, "body": "ok"}


def test_legacy_event_with_mismatched_identity_cannot_expire_request():
    import src.app_revoke as revoke_module

    request = _make_request(request_id="req-stale-legacy")
    request.scheduler_arn = "arn:schedule/group/revoke-req-stale-legacy"
    request.scheduler_name = "revoke-req-stale-legacy"
    request.expires_at = "2026-07-14T08:00:00+00:00"
    provider = MagicMock()
    provider.revoke_role.return_value = {"success": True}
    event = {
        "request_id": request.request_id,
        "account_id": "different-account",
        "user_email": request.user_email,
        "role_name": request.permission,
        "cloud_provider": request.cloud_provider,
        "duration_hours": 12,
    }
    with (
        patch("src.app_revoke.get_access_request", return_value=request),
        patch("src.app_revoke.get_provider", return_value=provider),
        patch("src.app_revoke.expire_request_for_matching_schedule") as expire,
        patch("src.app_revoke._get_slack_client") as get_slack,
    ):
        result = revoke_module.lambda_handler(event, {})

    provider.revoke_role.assert_called_once()
    expire.assert_not_called()
    get_slack.assert_not_called()
    assert result == {"statusCode": 200, "body": "stale"}


def test_partial_new_schedule_fence_never_uses_legacy_fallback():
    import src.app_revoke as revoke_module

    request = _make_request(request_id="req-malformed")
    request.scheduler_arn = "arn:schedule/group/revoke-req-malformed"
    request.scheduler_name = "revoke-req-malformed"
    request.expires_at = "2026-07-14T08:00:00+00:00"
    provider = MagicMock()
    provider.revoke_role.return_value = {"success": True}
    event = {
        "request_id": request.request_id,
        "account_id": request.account_id,
        "user_email": request.user_email,
        "role_name": request.permission,
        "cloud_provider": request.cloud_provider,
        "duration_hours": 12,
        "schedule_name": request.scheduler_name,
    }
    with (
        patch("src.app_revoke.get_access_request", return_value=request),
        patch("src.app_revoke.get_provider", return_value=provider),
        patch("src.app_revoke.expire_request_for_matching_schedule") as expire,
    ):
        result = revoke_module.lambda_handler(event, {})

    expire.assert_not_called()
    assert result == {"statusCode": 200, "body": "stale"}


def test_scheduled_fire_while_create_pending_marks_due_and_enqueues_reconciliation():
    import src.app_revoke as revoke_module

    request = _make_request(request_id="req-pending")
    request.status = "grant_pending"
    request.processing_attempt_id = "attempt-1"
    request.provider_operation_id = "task-1"
    request.reconciliation_generation = 3
    request.scheduler_name = "revoke-req-pending"
    request.expires_at = "2026-07-14T08:00:00+00:00"
    provider = MagicMock()
    provider.revoke_role.return_value = {"success": True}

    def mark_due(*_args, **_kwargs):
        request.grant_expiry_due_at = "2026-07-14T08:00:01+00:00"
        return True

    event = {
        "request_id": "req-pending",
        "account_id": "111",
        "user_email": "user@example.com",
        "role_name": "AdminPermissions",
        "schedule_name": "revoke-req-pending",
        "expires_at": request.expires_at,
    }
    with (
        patch("src.app_revoke.get_access_request", side_effect=[request, request, request]) as get_request,
        patch("src.app_revoke.get_provider", return_value=provider),
        patch(
            "src.app_revoke.mark_grant_expiry_due",
            side_effect=mark_due,
            create=True,
        ) as mark_due_call,
        patch("src.app_revoke.enqueue_grant_reconciliation", create=True) as enqueue,
        patch("src.app_revoke.expire_request_for_matching_schedule") as expire,
    ):
        result = revoke_module.lambda_handler(event, {})

    assert get_request.call_args_list[0].kwargs == {"consistent": True}
    assert get_request.call_args_list[1].kwargs == {"consistent": True}
    assert get_request.call_args_list[2].kwargs == {"consistent": True}
    provider.revoke_role.assert_called_once()
    mark_due_call.assert_called_once_with(
        "req-pending",
        schedule_name="revoke-req-pending",
        expires_at=request.expires_at,
    )
    enqueue.assert_called_once_with("req-pending", expected_generation=3)
    expire.assert_not_called()
    assert request.status == "grant_pending"
    assert request.grant_expiry_due_at is not None
    assert result == {"statusCode": 202, "body": "pending_reconciliation"}


def test_pending_expiry_enqueue_failure_alerts_without_identifier_leak(caplog):
    import src.app_revoke as revoke_module

    request = _make_request(request_id="secret-request-id")
    request.status = "grant_pending"
    request.processing_attempt_id = "attempt-1"
    request.provider_operation_id = "secret-task-id"
    request.reconciliation_generation = 1
    request.scheduler_name = "revoke-secret-request-id"
    request.expires_at = "2026-07-14T08:00:00+00:00"
    request.grant_expiry_due_at = "2026-07-14T08:00:01+00:00"
    provider = MagicMock()
    provider.revoke_role.return_value = {"success": True}
    slack_client = MagicMock()
    event = {
        "request_id": request.request_id,
        "account_id": "111",
        "user_email": "secret-user@example.com",
        "role_name": "AdminPermissions",
        "schedule_name": request.scheduler_name,
        "expires_at": request.expires_at,
    }
    with (
        patch("src.app_revoke.get_access_request", side_effect=[request, request, request]),
        patch("src.app_revoke.get_provider", return_value=provider),
        patch("src.app_revoke.mark_grant_expiry_due", return_value=True, create=True),
        patch(
            "src.app_revoke.enqueue_grant_reconciliation",
            side_effect=RuntimeError("queue failed"),
            create=True,
        ),
        patch(
            "src.app_revoke._get_slack_client",
            return_value=slack_client,
            create=True,
        ),
        patch(
            "src.app_revoke.notify_reconciliation_operators",
            create=True,
        ) as notify,
    ):
        result = revoke_module.lambda_handler(event, {})

    notify.assert_called_once_with(slack_client, reason="enqueue_failed")
    assert "secret-request-id" not in caplog.text
    assert "secret-task-id" not in caplog.text
    assert "secret-user@example.com" not in caplog.text
    assert result == {"statusCode": 202, "body": "pending_reconciliation"}


@patch("src.core.grants.get_account")
@patch("src.services.slack_client.slack_sdk")
@patch("src.services.slack_client._get_ssm_secret", return_value="xoxb-test")
@patch("src.app_revoke.get_provider")
@patch("src.app_revoke.expire_request_for_matching_schedule", create=True)
@patch("src.app_revoke.get_access_request")
@patch("src.app_revoke.get_config")
def test_expiry_dm_uses_blocks_with_re_request_button(
    mock_config, mock_get_request, mock_expire, mock_get_provider, mock_get_secret, mock_slack_sdk, mock_get_account
):
    """_get_slack_client is now a re-export of
    src.services.slack_client.get_slack_client, so the token read and the
    WebClient construction both happen inside that module -- patch its
    globals, not app_revoke's slack_sdk (which is now unused for this)."""
    import src.app_revoke as revoke_module

    mock_config.return_value = {"SLACK_BOT_TOKEN": "xoxb-test"}
    mock_get_request.return_value = _make_request()
    mock_expire.return_value = True
    mock_provider = MagicMock()
    mock_provider.revoke_role.return_value = {"success": True}
    mock_get_provider.return_value = mock_provider
    slack_client = MagicMock()
    mock_slack_sdk.WebClient.return_value = slack_client
    mock_get_account.return_value = {
        "account_id": "900000001000",
        "account_name": "Prod",
        "cloud_provider": "tencent",
    }

    event = {
        "request_id": "req-123",
        "account_id": "900000001000",
        "user_email": "user@example.com",
        "role_name": "AdminPermissions",
        "cloud_provider": "tencent",
        "duration_hours": 12,
        "schedule_name": "revoke-req-123",
        "expires_at": "2026-07-14T08:00:00+00:00",
    }
    revoke_module.lambda_handler(event, {})

    slack_client.chat_postMessage.assert_called_once()
    kwargs = slack_client.chat_postMessage.call_args[1]
    assert kwargs["channel"] == "U123"
    assert kwargs["text"]  # plain-text fallback still present
    blocks = kwargs["blocks"]
    button = blocks[1]["elements"][0]
    assert button["action_id"] == "re_request_access"
    assert button["value"] == "req-123"
    assert "Prod (900000001000)" in blocks[0]["text"]["text"]


@patch("src.core.grants.get_account")
@patch("src.services.slack_client.slack_sdk")
@patch("src.services.slack_client._get_ssm_secret", return_value="xoxb-test")
@patch("src.app_revoke.get_provider")
@patch("src.app_revoke.expire_request_for_matching_schedule", create=True)
@patch("src.app_revoke.get_access_request")
@patch("src.app_revoke.get_config")
def test_expiry_dm_falls_back_to_account_id_when_account_name_is_none(
    mock_config, mock_get_request, mock_expire, mock_get_provider, mock_get_secret, mock_slack_sdk, mock_get_account
):
    """account_name present in the row but None (not merely missing) must still fall back.

    _get_slack_client is now a re-export of
    src.services.slack_client.get_slack_client -- patch its globals, not
    app_revoke's slack_sdk."""
    import src.app_revoke as revoke_module

    mock_config.return_value = {"SLACK_BOT_TOKEN": "xoxb-test"}
    mock_get_request.return_value = _make_request()
    mock_expire.return_value = True
    mock_provider = MagicMock()
    mock_provider.revoke_role.return_value = {"success": True}
    mock_get_provider.return_value = mock_provider
    slack_client = MagicMock()
    mock_slack_sdk.WebClient.return_value = slack_client
    mock_get_account.return_value = {
        "account_id": "900000001000",
        "account_name": None,
        "cloud_provider": "tencent",
    }

    event = {
        "request_id": "req-123",
        "account_id": "900000001000",
        "user_email": "user@example.com",
        "role_name": "AdminPermissions",
        "cloud_provider": "tencent",
        "duration_hours": 12,
        "schedule_name": "revoke-req-123",
        "expires_at": "2026-07-14T08:00:00+00:00",
    }
    revoke_module.lambda_handler(event, {})

    kwargs = slack_client.chat_postMessage.call_args[1]
    blocks = kwargs["blocks"]
    assert "900000001000 (900000001000)" in blocks[0]["text"]["text"]


# --- Phase 6 Task 12: the scim_deprovision dispatch branch -------------------
#
# The branch must sit IMMEDIATELY after the sync_accounts block: the handler
# does `request_id = event["request_id"]` unconditionally right afterwards, so
# a branch placed any later would KeyError on a de-provision payload before it
# was ever reached.


@patch("src.app_revoke._get_slack_client")
@patch("src.app_revoke.process_scim_deprovision")
def test_revoke_handler_dispatches_scim_deprovision(mock_process, mock_client):
    import src.app_revoke as revoke_module

    mock_process.return_value = {
        "revoked": 2,
        "skipped": 0,
        "failed": 0,
        "truncated": False,
        "unresolved": False,
    }
    slack_client = MagicMock()
    mock_client.return_value = slack_client
    event = {
        "action": "scim_deprovision",
        "user_scim_id": "u-1",
        "reason": "deactivated",
        "email": "dana@acme.example",
    }

    result = revoke_module.lambda_handler(event, {})

    assert result == mock_process.return_value
    # No ``:live`` ARN on this context, so there is no follow-up target (the remove must still run).
    # The revoke Lambda cannot invoke itself, so it passes in_revoke_worker=True; no clock on this context.
    mock_process.assert_called_once_with(
        event, client=slack_client, followup_target_arn=None, in_revoke_worker=True, deadline_ms=None
    )


@patch("src.app_revoke._get_slack_client")
@patch("src.app_revoke.process_scim_deprovision")
def test_scim_deprovision_branch_runs_before_the_request_id_read(mock_process, mock_client):
    """A de-provision payload has no request_id. If the branch were placed
    after the scheduled-expiry field reads, this would raise KeyError."""
    import src.app_revoke as revoke_module

    mock_process.return_value = {"revoked": 0, "skipped": 0, "failed": 0}
    event = {"action": "scim_deprovision", "user_scim_id": "u-1", "reason": "deleted"}

    revoke_module.lambda_handler(event, {})

    assert mock_process.call_count == 1


@patch("src.app_revoke._get_slack_client")
@patch("src.app_revoke.process_scim_deprovision")
def test_scim_deprovision_worker_exceptions_propagate_for_retry(mock_process, mock_client):
    """A genuinely transient worker failure must reach Lambda so it retries."""
    import src.app_revoke as revoke_module

    mock_process.side_effect = RuntimeError("dynamo down")
    with pytest.raises(RuntimeError):
        revoke_module.lambda_handler(
            {"action": "scim_deprovision", "user_scim_id": "u-1", "reason": "deleted"},
            {},
        )


@patch("src.app_revoke._get_slack_client")
@patch("src.app_revoke.process_scim_deprovision")
def test_a_malformed_scim_deprovision_payload_is_swallowed_not_retried(mock_process, mock_client, caplog):
    """A poison payload can never succeed, so retrying it forever is worse than
    dropping it. ValueError (the worker's malformed-event signal) is the only
    exception swallowed."""
    import src.app_revoke as revoke_module

    mock_process.side_effect = ValueError("invalid deprovision event")
    with caplog.at_level("ERROR"):
        result = revoke_module.lambda_handler({"action": "scim_deprovision", "reason": "deleted"}, {})
    assert result["statusCode"] == 400
    assert any("cloud_access.scim.deprovision_lost stage=malformed_event" in r.getMessage() for r in caplog.records)


@patch("src.app_revoke.sync_slack_users")
@patch("src.app_revoke.sync_accounts_for_all_providers")
@patch("src.app_revoke.process_scim_deprovision")
def test_the_sync_accounts_branch_is_unaffected_by_the_new_branch(mock_process, mock_sync, mock_sync_slack):
    import src.app_revoke as revoke_module

    result = revoke_module.lambda_handler({"action": "sync_accounts"}, {})

    assert result == {"statusCode": 200}
    mock_process.assert_not_called()


@patch("src.app_revoke.process_scim_deprovision")
def test_an_unknown_action_still_falls_through_to_the_scheduled_path(mock_process):
    """An event with no action (the scheduled-expiry shape) must not be
    intercepted -- it has no request_id here, so a KeyError proves it fell
    through rather than being swallowed by the new branch."""
    import src.app_revoke as revoke_module

    with pytest.raises(KeyError):
        revoke_module.lambda_handler({"action": "something_else"}, {})
    mock_process.assert_not_called()


# --- Task 8: the agent_confirmation_timeout dispatch branch ------------------
#
# Like scim_deprovision, this branch must sit before the unconditional
# event["account_id"] read -- the scheduler payload carries only
# {"action": ..., "request_id": ...}.


@patch("src.handlers.agent_confirmation.render_owner_confirmation_timeout")
@patch("src.core.agent_grants.timeout_owner_confirmation")
@patch("src.app_revoke.get_access_request")
def test_revoke_handler_dispatches_agent_confirmation_timeout(mock_get_request, mock_timeout, mock_render):
    """timeout_owner_confirmation and render_owner_confirmation_timeout are
    both imported function-locally inside the agent_confirmation_timeout
    branch (mirroring the grant.expired audit import further down this same
    module) -- patched at their real source modules, not on src.app_revoke,
    which never binds either name at module scope."""
    import src.app_revoke as revoke_module

    request = _make_request(request_id="agent-1", status="owner_confirmation_timeout")
    mock_get_request.return_value = request
    mock_timeout.return_value = True

    event = {"action": "agent_confirmation_timeout", "request_id": "agent-1"}
    result = revoke_module.lambda_handler(event, {})

    mock_timeout.assert_called_once_with("agent-1")
    mock_render.assert_called_once_with(request)
    assert result["statusCode"] == 200


@patch("src.handlers.agent_confirmation.render_owner_confirmation_timeout")
@patch("src.core.agent_grants.timeout_owner_confirmation")
@patch("src.app_revoke.get_access_request")
def test_agent_confirmation_timeout_skips_rerender_when_the_owner_click_already_won(
    mock_get_request, mock_timeout, mock_render
):
    """timeout_owner_confirmation returning False means the owner's click won
    the race -- re-rendering the message to a timed-out state here would
    overwrite their genuine approved/denied outcome with a wrong render."""
    import src.app_revoke as revoke_module

    mock_get_request.return_value = _make_request(request_id="agent-1", status="approved")
    mock_timeout.return_value = False

    event = {"action": "agent_confirmation_timeout", "request_id": "agent-1"}
    result = revoke_module.lambda_handler(event, {})

    mock_timeout.assert_called_once_with("agent-1")
    mock_render.assert_not_called()
    assert result["statusCode"] == 200


@patch("src.handlers.agent_confirmation.render_owner_confirmation_timeout")
@patch("src.core.agent_grants.timeout_owner_confirmation")
@patch("src.app_revoke.get_access_request")
def test_agent_confirmation_timeout_rerenders_when_a_status_read_closed_the_window_first(
    mock_get_request, mock_timeout, mock_render
):
    """The row is already timed out, so this call changes nothing, but the message still has its buttons."""
    import src.app_revoke as revoke_module

    request = _make_request(request_id="agent-1", status="owner_confirmation_timeout")
    mock_get_request.return_value = request
    mock_timeout.return_value = False

    revoke_module.lambda_handler({"action": "agent_confirmation_timeout", "request_id": "agent-1"}, {})

    mock_render.assert_called_once_with(request)
    mock_get_request.assert_called_once_with("agent-1", consistent=True)


@patch("src.app_revoke.sync_slack_users")
@patch("src.app_revoke.sync_accounts_for_all_providers")
@patch("src.app_revoke.process_scim_deprovision")
def test_agent_confirmation_timeout_branch_is_unaffected_by_other_branches(mock_process, mock_sync, mock_sync_slack):
    import src.app_revoke as revoke_module

    result = revoke_module.lambda_handler({"action": "sync_accounts"}, {})

    assert result == {"statusCode": 200}
    mock_process.assert_not_called()


# --- AWS sandbox: the sandbox_idle_check dispatch branch ----------------------


@patch("src.app_revoke._get_slack_client")
@patch("src.app_revoke.run_convergence")
def test_revoke_handler_dispatches_sandbox_idle_check_before_legacy_path(mock_run, mock_client):
    """The payload carries no request_id: a branch after the legacy reads would KeyError."""
    import src.app_revoke as revoke_module

    mock_run.return_value = {"accounts": 2, "grants_revoked": 0, "stray_found": 0, "stray_deleted": 0, "mode": "report"}
    slack_client = MagicMock()
    mock_client.return_value = slack_client

    result = revoke_module.lambda_handler({"action": "sandbox_idle_check"}, None)

    assert result == {"statusCode": 200, "result": mock_run.return_value}
    mock_run.assert_called_once_with(client=slack_client)
    assert revoke_module.SANDBOX_IDLE_CHECK_ACTION == "sandbox_idle_check"


@patch("src.app_revoke._get_slack_client")
@patch("src.app_revoke.run_convergence", side_effect=RuntimeError("table down"))
def test_sandbox_idle_check_exceptions_propagate_so_the_invoke_fails_loudly(mock_run, mock_client):
    import src.app_revoke as revoke_module

    with pytest.raises(RuntimeError):
        revoke_module.lambda_handler({"action": "sandbox_idle_check"}, None)
