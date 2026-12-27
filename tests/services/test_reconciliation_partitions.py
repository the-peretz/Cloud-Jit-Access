from unittest.mock import patch


def test_verification_reads_gov_key_for_gov():
    from src.services.grant_reconciliation import verification_enabled

    with patch("src.services.grant_reconciliation.get_config_value", return_value=True) as config:
        assert verification_enabled("aws-gov") is True
    config.assert_called_once_with("aws_gov_verify_assignments")


def test_verification_reads_legacy_key_for_tencent():
    from src.services.grant_reconciliation import verification_enabled

    with patch("src.services.grant_reconciliation.get_config_value", return_value=True) as config:
        assert verification_enabled("tencent") is True
    config.assert_called_once_with("aws_verify_assignments")


def test_verify_provider_assignment_uses_request_partition_key():
    from types import SimpleNamespace

    from src.services.grant_reconciliation import verify_provider_assignment

    provider = SimpleNamespace(verify_role_assignment=lambda **_kwargs: {"verified": True})
    request = SimpleNamespace(
        cloud_provider="aws-gov",
        request_id="req-gov",
        account_id="123456789012",
        provider_principal_id="principal",
        provider_permission_id="permission",
    )
    values = {"aws_gov_verify_assignments": True, "aws_verify_assignments": False}
    with patch("src.services.grant_reconciliation.get_config_value", side_effect=values.get) as config:
        assert verify_provider_assignment(request, provider) is True
    config.assert_called_once_with("aws_gov_verify_assignments")


def test_fast_poll_is_aws_family():
    from src.services.grant_reconciliation import _fast_poll_eligible

    assert _fast_poll_eligible(type("Request", (), {"cloud_provider": "aws"})(), 1)
    assert _fast_poll_eligible(type("Request", (), {"cloud_provider": "aws-gov"})(), 1)
    assert not _fast_poll_eligible(type("Request", (), {"cloud_provider": "tencent"})(), 1)


def test_reconciliation_and_verify_run_with_flag_off():
    from datetime import datetime, timezone
    from unittest.mock import MagicMock

    from src.models.request import AccessRequest
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = AccessRequest(
        request_id="req-gov",
        user_email="gov@example.com",
        slack_user_id="U_GOV",
        account_id="123456789012",
        cloud_provider="aws-gov",
        permission="ReadOnly",
        justification="Test",
        status="grant_pending",
        created_at="2026-07-13T08:00:00+00:00",
        approver_id="U_ADMIN",
    )
    request.processing_attempt_id = "attempt-gov"
    request.provider_operation_id = "operation-gov"
    request.scheduler_arn = "arn:schedule/original"
    request.expires_at = "2026-07-13T20:00:00+00:00"
    request.reconciliation_generation = 0
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "success",
        "success": True,
        "operation_id": "operation-gov",
    }
    event = {"action": "reconcile_grant", "request_id": "req-gov", "generation": 0}
    with (
        patch("src.core.provider_registry.is_enabled", return_value=False),
        patch(
            "src.services.grant_reconciliation._utc_now", return_value=datetime(2026, 7, 13, 12, tzinfo=timezone.utc)
        ),
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch(
            "src.services.grant_reconciliation.execute_check_role_assignment",
            return_value={"status": "success", "success": True, "operation_id": "operation-gov"},
        ) as check,
        patch("src.services.grant_reconciliation.claim_grant_reconciliation", return_value=True),
        patch("src.services.grant_reconciliation.transition_grant_pending_request", return_value=True),
        patch("src.services.grant_reconciliation.get_config_value", return_value=True),
        patch("src.services.grant_reconciliation.verify_provider_assignment", return_value=True) as verify,
        patch("src.core.approvals.finalize_approval") as finalize,
    ):
        result = handle_grant_reconciliation_event(event, MagicMock(), owner_id="lambda-gov")
    check.assert_called_once_with(provider, request)
    verify.assert_called_once_with(request, provider)
    assert result == {"statusCode": 200, "result": "granted"}
    finalized = finalize.call_args.args[0]
    assert finalized.scheduler_arn == "arn:schedule/original"
    assert finalized.expires_at == "2026-07-13T20:00:00+00:00"
