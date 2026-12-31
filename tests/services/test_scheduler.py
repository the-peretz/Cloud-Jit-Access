import json

import pytest
from unittest.mock import MagicMock, patch
from datetime import datetime, timezone, timedelta


EXPECTED_REVOKE_LAMBDA_ARN = "arn:aws:lambda:us-east-1:123:function:revoke"
EXPECTED_SCHEDULER_ROLE_ARN = "arn:aws:iam::123:role/scheduler"
EXPECTED_FIRE_AT = datetime(2026, 7, 14, 8, 0, tzinfo=timezone.utc)
REFERENCE_NOW = datetime(2026, 7, 13, 8, 0, tzinfo=timezone.utc)
EXPECTED_PAYLOAD = {
    "request_id": "req-1",
    "account_id": "123",
    "user_email": "user@example.com",
    "role_name": "AdminPermissions",
    "cloud_provider": "tencent",
    "duration_hours": 12,
    "schedule_name": "revoke-req-1",
    "expires_at": "2026-07-14T08:00:00+00:00",
}


def _recovered_schedule(**overrides):
    schedule_expression = overrides.get(
        "ScheduleExpression",
        "at(2026-07-14T08:00:00)",
    )
    payload = dict(EXPECTED_PAYLOAD)
    if schedule_expression.startswith("at(") and schedule_expression.endswith(")"):
        payload["expires_at"] = (
            datetime.strptime(schedule_expression[3:-1], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc).isoformat()
        )
    response = {
        "Arn": "arn:aws:scheduler:us-east-1:123:schedule/cloud-access-bot/revoke-req-1",
        "ScheduleExpression": schedule_expression,
        "ScheduleExpressionTimezone": "UTC",
        "State": "ENABLED",
        "ActionAfterCompletion": "DELETE",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": {
            "Arn": EXPECTED_REVOKE_LAMBDA_ARN,
            "RoleArn": EXPECTED_SCHEDULER_ROLE_ARN,
            "Input": json.dumps(dict(reversed(list(payload.items()))), indent=2),
        },
    }
    response.update(overrides)
    return response


def _mock_schedule_conflict(mock_boto3, response):
    from botocore.exceptions import ClientError

    mock_client = MagicMock()
    mock_client.create_schedule.side_effect = ClientError(
        {"Error": {"Code": "ConflictException", "Message": "already exists"}},
        "CreateSchedule",
    )
    mock_client.get_schedule.return_value = response
    mock_boto3.client.return_value = mock_client
    return mock_client


def _create_schedule():
    from src.services.scheduler import create_revocation_schedule

    with patch("src.services.scheduler._utc_now", return_value=REFERENCE_NOW):
        return create_revocation_schedule(
            request_id="req-1",
            account_id="123",
            user_email="user@example.com",
            role_name="AdminPermissions",
            cloud_provider="tencent",
            duration_hours=12,
            execute_at=EXPECTED_FIRE_AT,
            revoke_lambda_arn=EXPECTED_REVOKE_LAMBDA_ARN,
            scheduler_role_arn=EXPECTED_SCHEDULER_ROLE_ARN,
        )


@patch("src.services.scheduler.boto3")
@patch("src.services.scheduler.os")
def test_create_revocation_schedule_creates_scheduler(mock_os, mock_boto3):
    from src.services.scheduler import create_revocation_schedule

    mock_os.environ.get.side_effect = {"AWS_REGION": "us-east-1"}.get
    mock_client = MagicMock()
    mock_client.create_schedule.return_value = {
        "ScheduleArn": "arn:aws:scheduler:us-east-1:900000001001:schedule/cloud-access-bot/revoke-req-123"
    }
    mock_boto3.client.return_value = mock_client

    arn, expires_at = create_revocation_schedule(
        request_id="req-123",
        account_id="900000001000",
        user_email="user@example.com",
        role_name="AdminPermissions",
        cloud_provider="tencent",
        duration_hours=12,
        revoke_lambda_arn="arn:aws:lambda:us-east-1:900000001001:function:cloud-access-bot-revoke",
        scheduler_role_arn="arn:aws:iam::900000001001:role/cloud-access-bot-scheduler-role",
    )

    assert arn == "arn:aws:scheduler:us-east-1:900000001001:schedule/cloud-access-bot/revoke-req-123"
    assert expires_at is not None  # ISO timestamp string
    mock_client.create_schedule.assert_called_once()
    call_kwargs = mock_client.create_schedule.call_args[1]
    assert call_kwargs["Name"] == "revoke-req-123"
    assert call_kwargs["GroupName"] == "cloud-access-bot"
    assert call_kwargs["ActionAfterCompletion"] == "DELETE"
    assert "AdminPermissions" in call_kwargs["Target"]["Input"]


@patch("src.services.scheduler.boto3")
def test_create_revocation_schedule_includes_immutable_provider_snapshot(mock_boto3):
    from src.services.scheduler import create_revocation_schedule

    mock_client = MagicMock()
    mock_client.create_schedule.return_value = {"ScheduleArn": "arn:schedule"}
    mock_boto3.client.return_value = mock_client

    create_revocation_schedule(
        request_id="req-snapshot",
        account_id="123",
        user_email="user@example.com",
        role_name="AdminPermissions",
        cloud_provider="tencent",
        duration_hours=12,
        revoke_lambda_arn=EXPECTED_REVOKE_LAMBDA_ARN,
        scheduler_role_arn=EXPECTED_SCHEDULER_ROLE_ARN,
        provider_principal_id="uid-original",
        provider_permission_id="rc-original",
    )

    payload = json.loads(mock_client.create_schedule.call_args.kwargs["Target"]["Input"])
    assert payload["provider_principal_id"] == "uid-original"
    assert payload["provider_permission_id"] == "rc-original"


@patch("src.services.scheduler.boto3")
def test_create_revocation_schedule_recovers_existing_schedule(mock_boto3):
    mock_client = _mock_schedule_conflict(mock_boto3, _recovered_schedule())

    arn, expires_at = _create_schedule()

    mock_client.get_schedule.assert_called_once_with(
        Name="revoke-req-1",
        GroupName="cloud-access-bot",
    )
    assert arn == "arn:aws:scheduler:us-east-1:123:schedule/cloud-access-bot/revoke-req-1"
    assert expires_at == "2026-07-14T08:00:00+00:00"


@patch("src.services.scheduler.boto3")
def test_create_revocation_schedule_rejects_conflict_with_wrong_fire_time(mock_boto3):
    _mock_schedule_conflict(
        mock_boto3,
        _recovered_schedule(ScheduleExpression="at(2026-07-14T09:00:00)"),
    )

    with pytest.raises(
        ValueError,
        match="Recovered schedule does not match requested configuration: fire time",
    ):
        _create_schedule()


@patch("src.services.scheduler.boto3")
def test_retry_recovers_earlier_schedule_without_extending_deadline(mock_boto3):
    earlier_fire_at = EXPECTED_FIRE_AT - timedelta(minutes=5)
    _mock_schedule_conflict(
        mock_boto3,
        _recovered_schedule(ScheduleExpression=f"at({earlier_fire_at.strftime('%Y-%m-%dT%H:%M:%S')})"),
    )

    arn, expires_at = _create_schedule()

    assert arn.endswith("/revoke-req-1")
    assert expires_at == earlier_fire_at.isoformat()


@patch("src.services.scheduler.boto3")
def test_overdue_deadline_uses_earliest_safe_near_future_time(mock_boto3, monkeypatch):
    import src.services.scheduler as scheduler

    now = datetime(2026, 7, 13, 12, 0, 30, tzinfo=timezone.utc)
    monkeypatch.setattr(scheduler, "_utc_now", lambda: now)
    mock_client = MagicMock()
    mock_client.create_schedule.return_value = {"ScheduleArn": "arn:schedule"}
    mock_boto3.client.return_value = mock_client

    _, expires_at = scheduler.create_revocation_schedule(
        request_id="req-overdue",
        account_id="123",
        user_email="user@example.com",
        role_name="AdminPermissions",
        cloud_provider="tencent",
        duration_hours=12,
        execute_at=now - timedelta(hours=2),
        revoke_lambda_arn=EXPECTED_REVOKE_LAMBDA_ARN,
        scheduler_role_arn=EXPECTED_SCHEDULER_ROLE_ARN,
    )

    expected = now + timedelta(seconds=scheduler.MIN_SCHEDULE_DELAY_SECONDS)
    expected = expected.replace(microsecond=0)
    call_kwargs = mock_client.create_schedule.call_args.kwargs
    assert call_kwargs["ScheduleExpression"] == f"at({expected.strftime('%Y-%m-%dT%H:%M:%S')})"
    assert expires_at == expected.isoformat()
    assert expected < now + timedelta(hours=12)


@patch("src.services.scheduler.boto3")
def test_overdue_retry_recovers_earlier_still_pending_safe_schedule(
    mock_boto3,
    monkeypatch,
):
    import src.services.scheduler as scheduler

    now = datetime(2026, 7, 13, 12, 0, 31, tzinfo=timezone.utc)
    existing_fire_at = datetime(2026, 7, 13, 12, 1, 30, tzinfo=timezone.utc)
    monkeypatch.setattr(scheduler, "_utc_now", lambda: now)
    response = _recovered_schedule(ScheduleExpression=f"at({existing_fire_at.strftime('%Y-%m-%dT%H:%M:%S')})")
    mock_client = _mock_schedule_conflict(mock_boto3, response)

    arn, expires_at = scheduler.create_revocation_schedule(
        request_id="req-1",
        account_id="123",
        user_email="user@example.com",
        role_name="AdminPermissions",
        cloud_provider="tencent",
        duration_hours=12,
        execute_at=now - timedelta(hours=2),
        revoke_lambda_arn=EXPECTED_REVOKE_LAMBDA_ARN,
        scheduler_role_arn=EXPECTED_SCHEDULER_ROLE_ARN,
    )

    mock_client.get_schedule.assert_called_once()
    assert arn.endswith("/revoke-req-1")
    assert expires_at == existing_fire_at.isoformat()


@pytest.mark.parametrize(
    ("field", "mismatched_value"),
    [
        ("ScheduleExpressionTimezone", "America/Los_Angeles"),
        ("State", "DISABLED"),
        ("ActionAfterCompletion", "NONE"),
        ("FlexibleTimeWindow", {"Mode": "FLEXIBLE", "MaximumWindowInMinutes": 5}),
    ],
)
@patch("src.services.scheduler.boto3")
def test_create_revocation_schedule_rejects_mismatched_recovered_configuration(
    mock_boto3,
    field,
    mismatched_value,
):
    _mock_schedule_conflict(
        mock_boto3,
        _recovered_schedule(**{field: mismatched_value}),
    )

    with pytest.raises(ValueError, match="Recovered schedule does not match requested configuration"):
        _create_schedule()


@pytest.mark.parametrize(
    ("target_field", "mismatched_value"),
    [
        ("Arn", "arn:aws:lambda:us-east-1:123:function:other"),
        ("RoleArn", "arn:aws:iam::123:role/other"),
        ("Input", json.dumps({**EXPECTED_PAYLOAD, "duration_hours": 24, "role_name": "Other"})),
        ("Input", "not-json"),
    ],
)
@patch("src.services.scheduler.boto3")
def test_create_revocation_schedule_rejects_mismatched_recovered_target(
    mock_boto3,
    target_field,
    mismatched_value,
):
    target = _recovered_schedule()["Target"]
    target[target_field] = mismatched_value
    _mock_schedule_conflict(mock_boto3, _recovered_schedule(Target=target))

    with pytest.raises(ValueError, match="Recovered schedule does not match requested configuration"):
        _create_schedule()


@pytest.mark.parametrize(
    "missing_field",
    [
        "Arn",
        "ScheduleExpression",
        "ScheduleExpressionTimezone",
        "State",
        "ActionAfterCompletion",
        "FlexibleTimeWindow",
        "Target",
    ],
)
@patch("src.services.scheduler.boto3")
def test_create_revocation_schedule_rejects_missing_recovered_configuration(
    mock_boto3,
    missing_field,
):
    response = _recovered_schedule()
    del response[missing_field]
    _mock_schedule_conflict(mock_boto3, response)

    with pytest.raises(ValueError, match="Recovered schedule does not match requested configuration"):
        _create_schedule()


@pytest.mark.parametrize("missing_field", ["Arn", "RoleArn", "Input"])
@patch("src.services.scheduler.boto3")
def test_create_revocation_schedule_rejects_missing_recovered_target_field(
    mock_boto3,
    missing_field,
):
    target = _recovered_schedule()["Target"]
    del target[missing_field]
    _mock_schedule_conflict(mock_boto3, _recovered_schedule(Target=target))

    with pytest.raises(ValueError, match="Recovered schedule does not match requested configuration"):
        _create_schedule()


@patch("src.services.scheduler.boto3")
def test_create_revocation_schedule_rejects_malformed_recovered_expression(mock_boto3):
    _mock_schedule_conflict(
        mock_boto3,
        _recovered_schedule(ScheduleExpression="xxx2026-07-14T08:00:00x"),
    )

    with pytest.raises(ValueError, match="Invalid recovered schedule expression"):
        _create_schedule()


@patch("src.services.scheduler.boto3")
def test_create_revocation_schedule_reraises_non_conflict_client_error(mock_boto3):
    from botocore.exceptions import ClientError
    from src.services.scheduler import create_revocation_schedule

    error = ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "denied"}},
        "CreateSchedule",
    )
    mock_client = MagicMock()
    mock_client.create_schedule.side_effect = error
    mock_boto3.client.return_value = mock_client

    with pytest.raises(ClientError) as raised:
        create_revocation_schedule(
            request_id="req-1",
            account_id="123",
            user_email="user@example.com",
            role_name="AdminPermissions",
            cloud_provider="tencent",
            duration_hours=12,
            revoke_lambda_arn="arn:aws:lambda:us-east-1:123:function:revoke",
            scheduler_role_arn="arn:aws:iam::123:role/scheduler",
        )

    assert raised.value is error
    mock_client.get_schedule.assert_not_called()


@patch("src.services.scheduler.boto3")
def test_create_one_shot_schedule_creates_delayed_schedule(mock_boto3):
    from src.services.scheduler import create_one_shot_schedule

    now = datetime(2026, 8, 16, 12, 0, tzinfo=timezone.utc)
    mock_client = MagicMock()
    mock_client.create_schedule.return_value = {"ScheduleArn": "arn:schedule"}
    mock_boto3.client.return_value = mock_client

    with patch("src.services.scheduler._utc_now", return_value=now):
        create_one_shot_schedule(
            name="reconcile-req-1-g2",
            delay_seconds=60,
            target_arn="arn:aws:lambda:us-east-1:123:function:main:live",
            scheduler_role_arn="arn:aws:iam::123:role/scheduler",
            payload={"action": "reconcile_grant", "request_id": "req-1", "generation": 1},
        )

    mock_client.create_schedule.assert_called_once()
    call_kwargs = mock_client.create_schedule.call_args.kwargs
    assert call_kwargs["Name"] == "reconcile-req-1-g2"
    assert call_kwargs["GroupName"] == "cloud-access-bot"
    assert call_kwargs["ScheduleExpression"] == "at(2026-08-16T12:01:00)"
    assert call_kwargs["ScheduleExpressionTimezone"] == "UTC"
    assert call_kwargs["ActionAfterCompletion"] == "DELETE"
    assert call_kwargs["FlexibleTimeWindow"] == {"Mode": "OFF"}
    assert call_kwargs["Target"]["Arn"] == "arn:aws:lambda:us-east-1:123:function:main:live"
    assert call_kwargs["Target"]["RoleArn"] == "arn:aws:iam::123:role/scheduler"
    assert json.loads(call_kwargs["Target"]["Input"]) == {
        "action": "reconcile_grant",
        "request_id": "req-1",
        "generation": 1,
    }


@patch("src.services.scheduler.boto3")
def test_create_one_shot_schedule_treats_conflict_as_idempotent_noop(mock_boto3):
    from botocore.exceptions import ClientError
    from src.services.scheduler import create_one_shot_schedule

    mock_client = MagicMock()
    mock_client.create_schedule.side_effect = ClientError(
        {"Error": {"Code": "ConflictException", "Message": "already exists"}},
        "CreateSchedule",
    )
    mock_boto3.client.return_value = mock_client

    # Must not raise.
    create_one_shot_schedule(
        name="reconcile-req-1-g2",
        delay_seconds=60,
        target_arn="arn:aws:lambda:us-east-1:123:function:main:live",
        scheduler_role_arn="arn:aws:iam::123:role/scheduler",
        payload={"action": "reconcile_grant", "request_id": "req-1", "generation": 1},
    )


@patch("src.services.scheduler.boto3")
def test_create_one_shot_schedule_default_caller_label_preserves_original_log_text(mock_boto3, caplog):
    """caller defaults to "reconciliation" so every call site that predates
    this parameter (grant_reconciliation.enqueue_grant_reconciliation) keeps
    its exact original "Created delayed reconciliation schedule" log text."""
    from src.services.scheduler import create_one_shot_schedule

    mock_client = MagicMock()
    mock_client.create_schedule.return_value = {"ScheduleArn": "arn:schedule"}
    mock_boto3.client.return_value = mock_client

    with caplog.at_level("INFO"):
        create_one_shot_schedule(
            name="reconcile-req-1-g2",
            delay_seconds=60,
            target_arn="arn:aws:lambda:us-east-1:123:function:main:live",
            scheduler_role_arn="arn:aws:iam::123:role/scheduler",
            payload={"action": "reconcile_grant", "request_id": "req-1", "generation": 1},
        )

    assert any(
        "Created delayed reconciliation schedule" in record.message and "reconcile-req-1-g2" in record.message
        for record in caplog.records
    )


@patch("src.services.scheduler.boto3")
def test_create_one_shot_schedule_labels_the_log_lines_with_the_given_caller(mock_boto3, caplog):
    """A distinct caller (e.g. Task 8's agent-confirmation timeout) must show
    up in the log line instead of the generic "reconciliation" text, so
    CloudWatch can distinguish which feature actually scheduled/queued an
    entry -- both the create-success and the conflict/already-queued
    branches carry the label and the schedule name."""
    from src.services.scheduler import create_one_shot_schedule

    mock_client = MagicMock()
    mock_client.create_schedule.return_value = {"ScheduleArn": "arn:schedule"}
    mock_boto3.client.return_value = mock_client

    with caplog.at_level("INFO"):
        create_one_shot_schedule(
            name="agent-confirm-timeout-agent-1",
            delay_seconds=900,
            target_arn="arn:aws:lambda:us-east-1:123:function:revoke",
            scheduler_role_arn="arn:aws:iam::123:role/scheduler",
            payload={"action": "agent_confirmation_timeout", "request_id": "agent-1"},
            caller="agent-confirmation-timeout",
        )

    assert any(
        "agent-confirmation-timeout" in record.message and "agent-confirm-timeout-agent-1" in record.message
        for record in caplog.records
    )


@patch("src.services.scheduler.boto3")
def test_create_one_shot_schedule_conflict_branch_also_labels_the_caller(mock_boto3, caplog):
    from botocore.exceptions import ClientError
    from src.services.scheduler import create_one_shot_schedule

    mock_client = MagicMock()
    mock_client.create_schedule.side_effect = ClientError(
        {"Error": {"Code": "ConflictException", "Message": "already exists"}},
        "CreateSchedule",
    )
    mock_boto3.client.return_value = mock_client

    with caplog.at_level("INFO"):
        create_one_shot_schedule(
            name="agent-confirm-timeout-agent-1",
            delay_seconds=900,
            target_arn="arn:aws:lambda:us-east-1:123:function:revoke",
            scheduler_role_arn="arn:aws:iam::123:role/scheduler",
            payload={"action": "agent_confirmation_timeout", "request_id": "agent-1"},
            caller="agent-confirmation-timeout",
        )

    assert any(
        "agent-confirmation-timeout" in record.message and "agent-confirm-timeout-agent-1" in record.message
        for record in caplog.records
    )


@patch("src.services.scheduler.boto3")
def test_create_one_shot_schedule_reraises_non_conflict_client_error(mock_boto3):
    from botocore.exceptions import ClientError
    from src.services.scheduler import create_one_shot_schedule

    error = ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "denied"}},
        "CreateSchedule",
    )
    mock_client = MagicMock()
    mock_client.create_schedule.side_effect = error
    mock_boto3.client.return_value = mock_client

    with pytest.raises(ClientError) as raised:
        create_one_shot_schedule(
            name="reconcile-req-1-g2",
            delay_seconds=60,
            target_arn="arn:aws:lambda:us-east-1:123:function:main:live",
            scheduler_role_arn="arn:aws:iam::123:role/scheduler",
            payload={"action": "reconcile_grant", "request_id": "req-1", "generation": 1},
        )

    assert raised.value is error


@patch("src.services.scheduler.boto3")
def test_cancel_revocation_schedule_deletes_schedule(mock_boto3):
    from src.services.scheduler import cancel_revocation_schedule

    mock_client = MagicMock()
    mock_boto3.client.return_value = mock_client

    assert (
        cancel_revocation_schedule("arn:aws:scheduler:us-east-1:900000001001:schedule/cloud-access-bot/revoke-req-123")
        is True
    )

    mock_client.delete_schedule.assert_called_once_with(
        Name="revoke-req-123",
        GroupName="cloud-access-bot",
    )


@patch("src.services.scheduler.boto3")
def test_cancel_revocation_schedule_not_found_is_noop(mock_boto3):
    from src.services.scheduler import cancel_revocation_schedule
    from botocore.exceptions import ClientError

    mock_client = MagicMock()
    mock_client.delete_schedule.side_effect = ClientError(
        {"Error": {"Code": "ResourceNotFoundException", "Message": "not found"}}, "DeleteSchedule"
    )
    mock_boto3.client.return_value = mock_client

    # Should not raise
    assert (
        cancel_revocation_schedule("arn:aws:scheduler:us-east-1:900000001001:schedule/cloud-access-bot/revoke-req-123")
        is True
    )


# --- Plan 2 Task 2 fix round 2: update_revocation_schedule (re-cap a reused schedule in place) ------------


def _schedule_args(**overrides):
    args = {
        "request_id": "req-1",
        "account_id": "123",
        "user_email": "user@example.com",
        "role_name": "AdminPermissions",
        "cloud_provider": "tencent",
        "duration_hours": 12,
        "execute_at": EXPECTED_FIRE_AT,
        "revoke_lambda_arn": EXPECTED_REVOKE_LAMBDA_ARN,
        "scheduler_role_arn": EXPECTED_SCHEDULER_ROLE_ARN,
    }
    args.update(overrides)
    return args


@patch("src.services.scheduler.boto3")
def test_update_revocation_schedule_replaces_the_whole_definition_under_the_same_name(mock_boto3):
    from src.services.scheduler import update_revocation_schedule

    client = MagicMock()
    client.update_schedule.return_value = {
        "ScheduleArn": "arn:aws:scheduler:us-east-1:123:schedule/cloud-access-bot/revoke-req-1"
    }
    mock_boto3.client.return_value = client
    with patch("src.services.scheduler._utc_now", return_value=REFERENCE_NOW):
        arn, expires_at = update_revocation_schedule(**_schedule_args())

    assert arn.endswith("schedule/cloud-access-bot/revoke-req-1")
    assert expires_at == EXPECTED_FIRE_AT.isoformat()
    kwargs = client.update_schedule.call_args.kwargs
    assert kwargs["Name"] == "revoke-req-1" and kwargs["GroupName"] == "cloud-access-bot"
    # UpdateSchedule replaces everything: the full definition must be present, or the rest is reset.
    assert kwargs["ScheduleExpression"] == "at(2026-07-14T08:00:00)"
    assert kwargs["ScheduleExpressionTimezone"] == "UTC"
    assert kwargs["FlexibleTimeWindow"] == {"Mode": "OFF"}
    assert kwargs["ActionAfterCompletion"] == "DELETE"
    assert kwargs["Target"]["Arn"] == EXPECTED_REVOKE_LAMBDA_ARN
    assert kwargs["Target"]["RoleArn"] == EXPECTED_SCHEDULER_ROLE_ARN
    assert json.loads(kwargs["Target"]["Input"]) == EXPECTED_PAYLOAD
    client.create_schedule.assert_not_called()
    client.delete_schedule.assert_not_called()


@patch("src.services.scheduler.boto3")
def test_create_and_update_build_the_identical_definition(mock_boto3):
    """One shared builder: the two calls cannot drift apart."""
    from src.services.scheduler import create_revocation_schedule, update_revocation_schedule

    client = MagicMock()
    client.create_schedule.return_value = {"ScheduleArn": "arn:c"}
    client.update_schedule.return_value = {"ScheduleArn": "arn:u"}
    mock_boto3.client.return_value = client
    args = _schedule_args(provider_principal_id="user-1", provider_permission_id="arn:ps")
    with patch("src.services.scheduler._utc_now", return_value=REFERENCE_NOW):
        create_revocation_schedule(**args)
        update_revocation_schedule(**args)

    assert client.create_schedule.call_args.kwargs == client.update_schedule.call_args.kwargs


@patch("src.services.scheduler.boto3")
def test_update_revocation_schedule_falls_back_to_create_when_the_schedule_is_gone(mock_boto3):
    from botocore.exceptions import ClientError

    from src.services.scheduler import update_revocation_schedule

    client = MagicMock()
    client.update_schedule.side_effect = ClientError(
        {"Error": {"Code": "ResourceNotFoundException", "Message": "gone"}}, "UpdateSchedule"
    )
    client.create_schedule.return_value = {"ScheduleArn": "arn:created"}
    mock_boto3.client.return_value = client
    with patch("src.services.scheduler._utc_now", return_value=REFERENCE_NOW):
        arn, expires_at = update_revocation_schedule(**_schedule_args())

    assert arn == "arn:created" and expires_at == EXPECTED_FIRE_AT.isoformat()
    client.create_schedule.assert_called_once()


@patch("src.services.scheduler.boto3")
def test_update_revocation_schedule_does_not_swallow_other_errors(mock_boto3):
    from botocore.exceptions import ClientError

    from src.services.scheduler import update_revocation_schedule

    client = MagicMock()
    error = ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow"}}, "UpdateSchedule")
    client.update_schedule.side_effect = error
    mock_boto3.client.return_value = client
    with pytest.raises(ClientError) as raised:
        update_revocation_schedule(**_schedule_args())

    assert raised.value is error
    client.create_schedule.assert_not_called()


@patch("src.services.scheduler.boto3")
def test_update_revocation_schedule_floors_the_fire_time_like_create(mock_boto3):
    from src.services.scheduler import MIN_SCHEDULE_DELAY_SECONDS, update_revocation_schedule

    client = MagicMock()
    client.update_schedule.return_value = {"ScheduleArn": "arn:u"}
    mock_boto3.client.return_value = client
    with patch("src.services.scheduler._utc_now", return_value=REFERENCE_NOW):
        _, expires_at = update_revocation_schedule(**_schedule_args(execute_at=REFERENCE_NOW - timedelta(hours=1)))

    assert datetime.fromisoformat(expires_at) == REFERENCE_NOW + timedelta(seconds=MIN_SCHEDULE_DELAY_SECONDS)


@pytest.mark.parametrize(
    ("first_end_in", "expected_end_in"),
    [
        (12, 4),  # the recorded end is later than the new one: brought forward
        (2, 2),  # the recorded end is already earlier: kept
    ],
)
def test_retry_with_a_shorter_duration_retimes_the_existing_schedule_without_extending_it(
    monkeypatch, first_end_in, expected_end_in
):
    import boto3
    from moto import mock_aws

    from src.services import scheduler

    monkeypatch.setenv("AWS_REGION", "us-east-1")
    now = datetime.now(timezone.utc).replace(microsecond=0)
    arguments = dict(
        request_id="req-1",
        account_id="123",
        user_email="user@example.com",
        role_name="AdminPermissions",
        cloud_provider="tencent",
        revoke_lambda_arn=EXPECTED_REVOKE_LAMBDA_ARN,
        scheduler_role_arn=EXPECTED_SCHEDULER_ROLE_ARN,
    )
    with mock_aws():
        client = boto3.client("scheduler", region_name="us-east-1")
        client.create_schedule_group(Name=scheduler.schedule_group())
        scheduler.create_revocation_schedule(
            **arguments, duration_hours=12, execute_at=now + timedelta(hours=first_end_in)
        )

        _arn, expires_at = scheduler.create_revocation_schedule(
            **arguments, duration_hours=4, execute_at=now + timedelta(hours=4)
        )

        stored = client.get_schedule(Name="revoke-req-1", GroupName=scheduler.schedule_group())

    expected = now + timedelta(hours=expected_end_in)
    assert expires_at == expected.isoformat()
    assert stored["ScheduleExpression"] == f"at({expected.strftime('%Y-%m-%dT%H:%M:%S')})"
    assert json.loads(stored["Target"]["Input"])["duration_hours"] == 4
