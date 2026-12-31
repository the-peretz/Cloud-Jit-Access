import json
import logging
import os
from datetime import datetime, timezone, timedelta
import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)

SCHEDULE_GROUP = "cloud-access-bot"


def schedule_group() -> str:
    return os.environ.get("SCHEDULE_GROUP") or SCHEDULE_GROUP



MIN_SCHEDULE_DELAY_SECONDS = 60


def revocation_schedule_exists(schedule_name: str) -> bool | None:
    """Return presence, absence, or uncertainty for one revoke schedule."""
    try:
        boto3.client("scheduler", region_name=os.environ.get("AWS_REGION", "us-east-1")).get_schedule(
            Name=schedule_name, GroupName=schedule_group()
        )
        return True
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
            return False
        logger.warning("cloud_access.scheduler.schedule_exists_unknown exception_class=%s", type(error).__name__)
        return None
    except Exception as error:
        logger.warning("cloud_access.scheduler.schedule_exists_unknown exception_class=%s", type(error).__name__)
        return None


#: ``validate_recovered_schedule`` below has an EXTERNAL CONSUMER: it is
#: imported and called by ``src.github_jit.scheduling`` across a package
#: boundary. It is public for that reason -- changing its signature, its
#: tolerances (it deliberately ACCEPTS an earlier fire time) or the text of
#: the reasons it raises affects that module too, and its tests pin those
#: reasons.


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def validate_recovered_schedule(
    response: dict,
    revoke_lambda_arn: str,
    scheduler_role_arn: str,
    expected_payload: dict,
    expected_fire_at: datetime,
) -> tuple[str, str]:
    mismatch_message = "Recovered schedule does not match requested configuration"

    if not isinstance(response, dict):
        raise ValueError(f"{mismatch_message}: response")

    arn = response.get("Arn")
    if not isinstance(arn, str) or not arn:
        raise ValueError(f"{mismatch_message}: Arn")

    if "ScheduleExpression" not in response:
        raise ValueError(f"{mismatch_message}: ScheduleExpression")
    schedule_expression = response["ScheduleExpression"]
    timestamp_format = "%Y-%m-%dT%H:%M:%S"
    if not isinstance(schedule_expression, str) or not (
        schedule_expression.startswith("at(") and schedule_expression.endswith(")")
    ):
        raise ValueError(
            f"Invalid recovered schedule expression: {schedule_expression!r}; expected at({timestamp_format})"
        )

    timestamp = schedule_expression[3:-1]
    try:
        fire_at = datetime.strptime(timestamp, timestamp_format)
    except ValueError as error:
        raise ValueError(
            f"Invalid recovered schedule expression: {schedule_expression!r}; expected at({timestamp_format})"
        ) from error
    if fire_at.strftime(timestamp_format) != timestamp:
        raise ValueError(
            f"Invalid recovered schedule expression: {schedule_expression!r}; expected at({timestamp_format})"
        )

    expected_fields = {
        "ScheduleExpressionTimezone": "UTC",
        "State": "ENABLED",
        "ActionAfterCompletion": "DELETE",
        "FlexibleTimeWindow": {"Mode": "OFF"},
    }
    for field, expected_value in expected_fields.items():
        if response.get(field) != expected_value:
            raise ValueError(f"{mismatch_message}: {field}")

    target = response.get("Target")
    if not isinstance(target, dict):
        raise ValueError(f"{mismatch_message}: Target")
    if target.get("Arn") != revoke_lambda_arn:
        raise ValueError(f"{mismatch_message}: Target.Arn")
    if target.get("RoleArn") != scheduler_role_arn:
        raise ValueError(f"{mismatch_message}: Target.RoleArn")
    try:
        recovered_payload = json.loads(target["Input"])
    except (KeyError, TypeError, json.JSONDecodeError) as error:
        raise ValueError(f"{mismatch_message}: Target.Input") from error
    fire_at = fire_at.replace(tzinfo=timezone.utc)
    recovered_expires_at = recovered_payload.get("expires_at")
    comparable_recovered_payload = {key: value for key, value in recovered_payload.items() if key != "expires_at"}
    comparable_expected_payload = {key: value for key, value in expected_payload.items() if key != "expires_at"}
    if comparable_recovered_payload != comparable_expected_payload or recovered_expires_at != fire_at.isoformat():
        raise ValueError(f"{mismatch_message}: Target.Input")

    safe_earlier_fire_time = fire_at <= expected_fire_at
    if not safe_earlier_fire_time:
        raise ValueError(f"{mismatch_message}: fire time")

    expires_at = fire_at.isoformat()
    return arn, expires_at


def _end_of_schedule_with_other_duration(
    response: dict, revoke_lambda_arn: str, scheduler_role_arn: str, expected_payload: dict
) -> datetime | None:
    """The fire time of a schedule that differs from the expected one only in its duration, else None.

    An earlier release could schedule a longer duration for the same request.
    """
    try:
        recovered_hours = json.loads(response["Target"]["Input"])["duration_hours"]
        if type(recovered_hours) is not int or recovered_hours == expected_payload["duration_hours"]:
            return None
        _arn, expires_at = validate_recovered_schedule(
            response,
            revoke_lambda_arn,
            scheduler_role_arn,
            {**expected_payload, "duration_hours": recovered_hours},
            datetime.max.replace(tzinfo=timezone.utc),
        )
    except (KeyError, TypeError, ValueError):
        return None
    return datetime.fromisoformat(expires_at)


def _revocation_schedule_definition(
    request_id: str,
    account_id: str,
    user_email: str,
    role_name: str,
    cloud_provider: str,
    duration_hours: int,
    revoke_lambda_arn: str,
    scheduler_role_arn: str,
    execute_at: datetime | None,
    provider_principal_id: str | None,
    provider_permission_id: str | None,
) -> tuple[dict, dict, datetime]:
    """``(definition, payload, fire_at)`` for the deterministic ``revoke-<request_id>`` schedule.

    The ONE place the definition is built: ``create_schedule`` and ``update_schedule`` both take
    ``definition`` as their keyword arguments, so creating and re-capping a schedule cannot drift.
    ``UpdateSchedule`` replaces the whole schedule, which is why the update needs every field.
    """
    if (provider_principal_id is None) != (provider_permission_id is None):
        raise ValueError("provider_principal_id and provider_permission_id must be provided together")
    if provider_principal_id is not None and (
        not isinstance(provider_principal_id, str)
        or not provider_principal_id
        or not isinstance(provider_permission_id, str)
        or not provider_permission_id
    ):
        raise ValueError("provider identity snapshot must contain non-empty strings")

    now = _utc_now()
    if execute_at is None:
        fire_at = now + timedelta(hours=int(duration_hours))
    else:
        if not isinstance(execute_at, datetime):
            raise ValueError("execute_at must be a datetime")
        if execute_at.tzinfo is None or execute_at.utcoffset() is None:
            raise ValueError("execute_at must include a timezone")
        fire_at = execute_at.astimezone(timezone.utc)
        earliest_safe = now + timedelta(seconds=MIN_SCHEDULE_DELAY_SECONDS)
        if fire_at < earliest_safe:
            fire_at = earliest_safe
    fire_at = fire_at.replace(microsecond=0)
    schedule_expression = f"at({fire_at.strftime('%Y-%m-%dT%H:%M:%S')})"
    expires_at = fire_at.isoformat()

    payload_data = {
        "request_id": request_id,
        "account_id": account_id,
        "user_email": user_email,
        "role_name": role_name,
        "cloud_provider": cloud_provider,
        "duration_hours": int(duration_hours),
        "schedule_name": f"revoke-{request_id}",
        "expires_at": expires_at,
    }
    if provider_principal_id is not None:
        payload_data["provider_principal_id"] = provider_principal_id
        payload_data["provider_permission_id"] = provider_permission_id

    definition = {
        "Name": f"revoke-{request_id}",
        "GroupName": schedule_group(),
        "ScheduleExpression": schedule_expression,
        "ScheduleExpressionTimezone": "UTC",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": {
            "Arn": revoke_lambda_arn,
            "RoleArn": scheduler_role_arn,
            "Input": json.dumps(payload_data),
        },
        "ActionAfterCompletion": "DELETE",
    }
    return definition, payload_data, fire_at


def create_revocation_schedule(
    request_id: str,
    account_id: str,
    user_email: str,
    role_name: str,
    cloud_provider: str,
    duration_hours: int,
    revoke_lambda_arn: str,
    scheduler_role_arn: str,
    execute_at: datetime | None = None,
    provider_principal_id: str | None = None,
    provider_permission_id: str | None = None,
) -> tuple[str, str]:
    """Create a one-time EventBridge schedule to revoke access after duration_hours.

    Returns (schedule_arn, expires_at_iso) tuple.
    """
    definition, payload_data, fire_at = _revocation_schedule_definition(
        request_id,
        account_id,
        user_email,
        role_name,
        cloud_provider,
        duration_hours,
        revoke_lambda_arn,
        scheduler_role_arn,
        execute_at,
        provider_principal_id,
        provider_permission_id,
    )
    expires_at = fire_at.isoformat()
    client = boto3.client("scheduler", region_name=os.environ.get("AWS_REGION", "us-east-1"))

    try:
        response = client.create_schedule(**definition)
    except ClientError as error:
        if error.response["Error"]["Code"] != "ConflictException":
            raise

        response = client.get_schedule(
            Name=f"revoke-{request_id}",
            GroupName=schedule_group(),
        )
        try:
            arn, expires_at = validate_recovered_schedule(
                response,
                revoke_lambda_arn,
                scheduler_role_arn,
                payload_data,
                fire_at,
            )
        except ValueError:
            current_end = _end_of_schedule_with_other_duration(
                response, revoke_lambda_arn, scheduler_role_arn, payload_data
            )
            if current_end is None:
                raise
            if current_end <= _utc_now() + timedelta(seconds=MIN_SCHEDULE_DELAY_SECONDS):
                # About to fire: rewriting it could only push the end later.
                return response["Arn"], current_end.isoformat()
            logger.info("Re-timing a revocation schedule recorded with a different duration")
            return update_revocation_schedule(
                request_id,
                account_id,
                user_email,
                role_name,
                cloud_provider,
                duration_hours,
                revoke_lambda_arn,
                scheduler_role_arn,
                min(current_end, fire_at),
                provider_principal_id,
                provider_permission_id,
            )
        logger.info("Recovered deterministic revocation schedule")
        return arn, expires_at

    arn = response["ScheduleArn"]
    logger.info("Created deterministic revocation schedule")
    return arn, expires_at


def update_revocation_schedule(
    request_id: str,
    account_id: str,
    user_email: str,
    role_name: str,
    cloud_provider: str,
    duration_hours: int,
    revoke_lambda_arn: str,
    scheduler_role_arn: str,
    execute_at: datetime | None = None,
    provider_principal_id: str | None = None,
    provider_permission_id: str | None = None,
) -> tuple[str, str]:
    """Re-time an existing ``revoke-<request_id>`` schedule IN PLACE (never cancel-then-create).

    ``UpdateSchedule`` swaps the definition atomically, so at every moment either the old schedule or
    the new one exists: there is no window in which live access has no end. When the schedule is gone
    (it already fired, or was never created) it falls back to ``create_revocation_schedule``. Takes the
    same arguments and returns the same ``(schedule_arn, expires_at_iso)`` as the create.
    """
    definition, _payload, fire_at = _revocation_schedule_definition(
        request_id,
        account_id,
        user_email,
        role_name,
        cloud_provider,
        duration_hours,
        revoke_lambda_arn,
        scheduler_role_arn,
        execute_at,
        provider_principal_id,
        provider_permission_id,
    )
    client = boto3.client("scheduler", region_name=os.environ.get("AWS_REGION", "us-east-1"))
    try:
        response = client.update_schedule(**definition)
    except ClientError as error:
        if error.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        logger.info("Revocation schedule to update is absent; creating it")
        return create_revocation_schedule(
            request_id,
            account_id,
            user_email,
            role_name,
            cloud_provider,
            duration_hours,
            revoke_lambda_arn,
            scheduler_role_arn,
            execute_at,
            provider_principal_id,
            provider_permission_id,
        )
    logger.info("Updated deterministic revocation schedule")
    return response["ScheduleArn"], fire_at.isoformat()


def create_one_shot_schedule(
    *,
    name: str,
    delay_seconds: int,
    target_arn: str,
    scheduler_role_arn: str,
    payload: dict,
    caller: str = "reconciliation",
) -> None:
    """Create a one-shot EventBridge Scheduler schedule that invokes
    ``target_arn`` with ``payload`` after ``delay_seconds``.

    Unlike ``create_revocation_schedule``, the fire time here is never a
    caller-chosen deadline recovered from a durable record -- it is always
    "now + delay_seconds" -- and nothing downstream needs to cancel this
    schedule by ARN, so an already-exists conflict is treated as a plain
    idempotent no-op rather than requiring the revoke path's fire-time
    reconciliation (``validate_recovered_schedule``).

    ``ActionAfterCompletion=DELETE`` makes the one-shot self-clean once it
    fires, same as the revocation schedule.

    ``caller`` labels the two log lines below -- this helper is shared by
    every one-shot scheduling use case (grant reconciliation retries, Task
    8's agent-confirmation timeout, and any future caller), and a log line
    that always says "reconciliation" regardless of who actually called is
    misleading once a second caller exists. Defaults to ``"reconciliation"``
    so every call site that predates this parameter keeps its exact original
    log text.
    """
    client = boto3.client("scheduler", region_name=os.environ.get("AWS_REGION", "us-east-1"))

    fire_at = (_utc_now() + timedelta(seconds=delay_seconds)).replace(microsecond=0)
    schedule_expression = f"at({fire_at.strftime('%Y-%m-%dT%H:%M:%S')})"

    try:
        client.create_schedule(
            Name=name,
            GroupName=schedule_group(),
            ScheduleExpression=schedule_expression,
            ScheduleExpressionTimezone="UTC",
            FlexibleTimeWindow={"Mode": "OFF"},
            Target={
                "Arn": target_arn,
                "RoleArn": scheduler_role_arn,
                "Input": json.dumps(payload),
            },
            ActionAfterCompletion="DELETE",
        )
    except ClientError as error:
        if error.response["Error"]["Code"] != "ConflictException":
            raise
        logger.info("Delayed %s schedule already exists; treating as queued (name=%s)", caller, name)
        return

    logger.info("Created delayed %s schedule (name=%s)", caller, name)


def cancel_revocation_schedule(scheduler_arn: str) -> bool:
    """Cancel a pending revocation schedule. No-op if already fired or deleted."""
    parts = scheduler_arn.split("/")
    schedule_name = parts[-1]
    group_name = parts[-2] if len(parts) >= 2 else schedule_group()

    client = boto3.client("scheduler", region_name=os.environ.get("AWS_REGION", "us-east-1"))
    try:
        client.delete_schedule(Name=schedule_name, GroupName=group_name)
        logger.info("Cancelled revocation schedule")
        return True
    except ClientError as e:
        if e.response["Error"]["Code"] == "ResourceNotFoundException":
            logger.info("Revocation schedule is already absent")
            return True
        else:
            raise
