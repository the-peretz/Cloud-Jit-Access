import json
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest


ENV = {
    "AWS_LAMBDA_FUNCTION_NAME": "cloud-access",
    "MAIN_LAMBDA_ALIAS_ARN": "arn:aws:lambda:us-east-1:123:function:cloud-access:live",
    "SCHEDULER_ROLE_ARN": "arn:aws:iam::123:role/cloud-access-bot-scheduler-role",
}


@patch("src.services.grant_reconciliation.boto3")
def test_generation_zero_enqueues_immediate_async_invoke(mock_boto3):
    """expected_generation=0 means the next worker claims generation 1 --
    fast providers confirm fast, so the happy path stays a direct invoke with
    no delay."""
    from src.services.grant_reconciliation import enqueue_grant_reconciliation

    lambda_client = MagicMock()
    lambda_client.invoke.return_value = {"StatusCode": 202}
    mock_boto3.client.return_value = lambda_client

    with patch.dict("os.environ", {"AWS_LAMBDA_FUNCTION_NAME": "cloud-access"}, clear=False):
        enqueue_grant_reconciliation("secret-request-id", expected_generation=0)

    mock_boto3.client.assert_any_call("lambda")
    kwargs = lambda_client.invoke.call_args.kwargs
    assert kwargs["FunctionName"] == "cloud-access"
    assert kwargs["Qualifier"] == "live"
    assert kwargs["InvocationType"] == "Event"
    assert json.loads(kwargs["Payload"]) == {
        "action": "reconcile_grant",
        "request_id": "secret-request-id",
        "generation": 0,
    }
    lambda_client.create_schedule.assert_not_called()


@patch("src.services.scheduler.boto3")
def test_generation_at_least_one_schedules_delayed_reconcile(mock_scheduler_boto3):
    """expected_generation>=1 means the next worker claims generation>=2 --
    those must be delayed ~60s via a one-shot EventBridge Scheduler schedule
    instead of an immediate invoke."""
    from src.services.grant_reconciliation import enqueue_grant_reconciliation

    scheduler_client = MagicMock()
    scheduler_client.create_schedule.return_value = {
        "ScheduleArn": "arn:aws:scheduler:us-east-1:123:schedule/cloud-access-bot/reconcile-secret-request-id-g2"
    }
    mock_scheduler_boto3.client.return_value = scheduler_client

    with (
        patch.dict("os.environ", ENV, clear=False),
        patch(
            "src.services.scheduler._utc_now",
            return_value=datetime(2026, 8, 16, 12, 0, tzinfo=timezone.utc),
        ),
    ):
        enqueue_grant_reconciliation("secret-request-id", expected_generation=1)

    scheduler_client.create_schedule.assert_called_once()
    call_kwargs = scheduler_client.create_schedule.call_args.kwargs
    # Claimed generation is expected_generation + 1 = 2; the schedule name
    # reflects the generation that will actually be claimed, while the
    # payload preserves expected_generation (the same contract the immediate
    # invoke path uses), so the worker on the other end re-derives the same
    # claimed generation either way.
    assert call_kwargs["Name"] == "reconcile-secret-request-id-g2"
    assert call_kwargs["GroupName"] == "cloud-access-bot"
    assert call_kwargs["ActionAfterCompletion"] == "DELETE"
    assert call_kwargs["Target"]["Arn"] == "arn:aws:lambda:us-east-1:123:function:cloud-access:live"
    assert call_kwargs["Target"]["RoleArn"] == "arn:aws:iam::123:role/cloud-access-bot-scheduler-role"
    payload = json.loads(call_kwargs["Target"]["Input"])
    assert payload == {
        "action": "reconcile_grant",
        "request_id": "secret-request-id",
        "generation": 1,
    }
    schedule_expression = call_kwargs["ScheduleExpression"]
    assert schedule_expression == "at(2026-08-16T12:01:00)"


@patch("src.services.grant_reconciliation.boto3")
@patch("src.services.scheduler.boto3")
def test_generation_at_least_one_never_invokes_lambda_directly(mock_scheduler_boto3, mock_reconciliation_boto3):
    from src.services.grant_reconciliation import enqueue_grant_reconciliation

    scheduler_client = MagicMock()
    scheduler_client.create_schedule.return_value = {"ScheduleArn": "arn:schedule"}
    mock_scheduler_boto3.client.return_value = scheduler_client

    with patch.dict("os.environ", ENV, clear=False):
        enqueue_grant_reconciliation("secret-request-id", expected_generation=1)

    mock_reconciliation_boto3.client.assert_not_called()


@patch("src.services.scheduler.boto3")
def test_scheduler_already_exists_is_treated_as_idempotent_success(mock_scheduler_boto3):
    """A redrive can legitimately try to (re)enqueue a generation that already
    has a schedule outstanding -- ConflictException must be a no-op, not an
    error that trips manual review."""
    from botocore.exceptions import ClientError
    from src.services.grant_reconciliation import enqueue_grant_reconciliation

    scheduler_client = MagicMock()
    scheduler_client.create_schedule.side_effect = ClientError(
        {"Error": {"Code": "ConflictException", "Message": "already exists"}},
        "CreateSchedule",
    )
    mock_scheduler_boto3.client.return_value = scheduler_client

    with patch.dict("os.environ", ENV, clear=False):
        # Must not raise.
        enqueue_grant_reconciliation("secret-request-id", expected_generation=1)

    scheduler_client.create_schedule.assert_called_once()


@patch("src.services.grant_reconciliation.boto3")
@patch("src.services.scheduler.boto3")
def test_scheduler_conflict_does_not_fall_back_to_invoke(mock_scheduler_boto3, mock_reconciliation_boto3):
    """The already-exists no-op must not also trigger the fail-open fallback
    invoke -- that would double-queue the same generation."""
    from botocore.exceptions import ClientError
    from src.services.grant_reconciliation import enqueue_grant_reconciliation

    scheduler_client = MagicMock()
    scheduler_client.create_schedule.side_effect = ClientError(
        {"Error": {"Code": "ConflictException", "Message": "already exists"}},
        "CreateSchedule",
    )
    mock_scheduler_boto3.client.return_value = scheduler_client

    with patch.dict("os.environ", ENV, clear=False):
        enqueue_grant_reconciliation("secret-request-id", expected_generation=1)

    mock_reconciliation_boto3.client.assert_not_called()


@patch("src.services.scheduler.boto3")
def test_scheduler_other_client_error_falls_back_to_invoke(mock_scheduler_boto3):
    """A non-conflict ClientError (e.g. AccessDenied) is an unexpected
    scheduler failure like any other -- fail-open to the immediate invoke
    rather than losing the reconciliation."""
    from botocore.exceptions import ClientError
    from src.services.grant_reconciliation import enqueue_grant_reconciliation

    scheduler_client = MagicMock()
    scheduler_client.create_schedule.side_effect = ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "denied"}},
        "CreateSchedule",
    )
    mock_scheduler_boto3.client.return_value = scheduler_client

    lambda_client = MagicMock()
    lambda_client.invoke.return_value = {"StatusCode": 202}
    with (
        patch.dict("os.environ", ENV, clear=False),
        patch("src.services.grant_reconciliation.boto3.client", return_value=lambda_client),
    ):
        # Must not raise -- falls back to the immediate invoke.
        enqueue_grant_reconciliation("secret-request-id", expected_generation=1)

    lambda_client.invoke.assert_called_once()
    fallback_kwargs = lambda_client.invoke.call_args.kwargs
    assert json.loads(fallback_kwargs["Payload"]) == {
        "action": "reconcile_grant",
        "request_id": "secret-request-id",
        "generation": 1,
    }


@patch("src.services.scheduler.boto3")
def test_scheduler_create_failure_falls_back_to_immediate_invoke(mock_scheduler_boto3, caplog):
    """Fail-open: a broken scheduler (e.g. unexpected exception) must never
    kill reconciliation entirely -- fall back to the original immediate async
    invoke path."""
    from src.services.grant_reconciliation import enqueue_grant_reconciliation

    scheduler_client = MagicMock()
    scheduler_client.create_schedule.side_effect = RuntimeError("scheduler is unavailable")
    mock_scheduler_boto3.client.return_value = scheduler_client

    lambda_client = MagicMock()
    lambda_client.invoke.return_value = {"StatusCode": 202}
    with (
        patch.dict("os.environ", ENV, clear=False),
        patch("src.services.grant_reconciliation.boto3.client", return_value=lambda_client),
        caplog.at_level("ERROR", logger="src.services.grant_reconciliation"),
    ):
        enqueue_grant_reconciliation("secret-request-id", expected_generation=1)

    scheduler_client.create_schedule.assert_called_once()
    lambda_client.invoke.assert_called_once()
    fallback_kwargs = lambda_client.invoke.call_args.kwargs
    assert json.loads(fallback_kwargs["Payload"]) == {
        "action": "reconcile_grant",
        "request_id": "secret-request-id",
        "generation": 1,
    }
    assert any("schedule" in record.getMessage().lower() for record in caplog.records), caplog.text


@patch("src.services.scheduler.boto3")
def test_scheduler_failure_and_invoke_failure_both_raise(mock_scheduler_boto3):
    """If the scheduler AND the fallback invoke both fail, the caller must
    still see a RuntimeError so it reaches manual review -- the fallback must
    not swallow a genuine invoke failure."""
    from src.services.grant_reconciliation import enqueue_grant_reconciliation

    scheduler_client = MagicMock()
    scheduler_client.create_schedule.side_effect = RuntimeError("scheduler is unavailable")
    mock_scheduler_boto3.client.return_value = scheduler_client

    lambda_client = MagicMock()
    lambda_client.invoke.return_value = {"StatusCode": 500}
    with (
        patch.dict("os.environ", ENV, clear=False),
        patch("src.services.grant_reconciliation.boto3.client", return_value=lambda_client),
    ):
        with pytest.raises(RuntimeError):
            enqueue_grant_reconciliation("secret-request-id", expected_generation=1)


@patch("src.services.grant_reconciliation.boto3")
def test_missing_scheduler_env_falls_back_to_immediate_invoke(mock_boto3):
    """If MAIN_LAMBDA_ALIAS_ARN or SCHEDULER_ROLE_ARN is unset (e.g. a
    misconfigured deploy), fail open to the immediate invoke rather than
    raising for something schedulable."""
    from src.services.grant_reconciliation import enqueue_grant_reconciliation

    lambda_client = MagicMock()
    lambda_client.invoke.return_value = {"StatusCode": 202}
    mock_boto3.client.return_value = lambda_client

    with patch.dict(
        "os.environ",
        {"AWS_LAMBDA_FUNCTION_NAME": "cloud-access"},
        clear=False,
    ):
        import os as _os

        _os.environ.pop("MAIN_LAMBDA_ALIAS_ARN", None)
        _os.environ.pop("SCHEDULER_ROLE_ARN", None)
        enqueue_grant_reconciliation("secret-request-id", expected_generation=1)

    lambda_client.invoke.assert_called_once()


@patch("src.services.scheduler.boto3")
def test_redrive_of_generation_two_or_later_candidate_uses_delayed_schedule(mock_scheduler_boto3):
    """redrive_grant_reconciliations must route through the same enqueue path
    as the normal reconciliation loop, so a sweep re-queuing a request stuck
    at generation>=2 gets the same ~60s delay rather than bursting an
    immediate invoke."""
    from src.services.grant_reconciliation import redrive_grant_reconciliations
    from src.models.request import AccessRequest

    request = AccessRequest(
        request_id="redrive-delayed",
        user_email="user@example.com",
        slack_user_id="U_REQUESTER",
        account_id="100012345678",
        cloud_provider="aws",
        permission="ReadOnly",
        justification="Need access",
        status="grant_pending",
        created_at="2026-08-16T08:00:00+00:00",
    )
    scheduler_client = MagicMock()
    scheduler_client.create_schedule.return_value = {"ScheduleArn": "arn:schedule"}
    mock_scheduler_boto3.client.return_value = scheduler_client

    with (
        patch.dict("os.environ", ENV, clear=False),
        patch(
            "src.services.grant_reconciliation.get_grant_reconciliation_redrive_cursor",
            return_value=None,
        ),
        patch(
            "src.services.grant_reconciliation.list_grant_reconciliations_for_redrive",
            return_value=([(request, 2)], None),
        ),
        patch("src.services.grant_reconciliation.save_grant_reconciliation_redrive_cursor"),
    ):
        result = redrive_grant_reconciliations()

    assert result == {"statusCode": 200, "result": "redriven", "queued": 1}
    scheduler_client.create_schedule.assert_called_once()
    call_kwargs = scheduler_client.create_schedule.call_args.kwargs
    assert call_kwargs["Name"] == "reconcile-redrive-delayed-g3"
