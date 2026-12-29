"""``cloud-access-bot-github-team-grant-worker``: the queue adapter for
``src/github_jit/team_grant.py``.

A message is ``add_team_member`` with a signed authorization, or
``verify_team_grant`` with an intent id. Only an add reads the flags.

WHICH MESSAGES ARE DELIVERED AGAIN. An unreadable one, so that it reaches the
dead-letter queue, and a verification that raised. An add never is: the queue's
visibility timeout outlives the envelope, so a redelivery could only be refused.
The authority sends a fresh envelope, and reconcile settles a stored row.
"""

from __future__ import annotations

import json
import logging
import os
import time
from datetime import UTC, datetime

# logging.basicConfig is a no-op in Lambda: awslambdaric pre-installs a
# WARNING-level root handler, so the level must be set explicitly.
logging.getLogger().setLevel(logging.INFO)
logger = logging.getLogger(__name__)

_ADD = "add_team_member"
_VERIFY = "verify_team_grant"
#: The one string field each action carries.
_FIELDS = {_ADD: "authorization", _VERIFY: "intent_id"}


def _build_wiring() -> dict:
    """Built once per invocation. Every client uses the function's own role."""
    import boto3
    from botocore.config import Config

    from src.config import get_table_name
    from src.github_jit.authority_store import AuthorityStore
    from src.github_jit.team_entitlement_store import TeamEntitlementStore

    region = os.environ.get("AWS_REGION")
    # A hung call must not use up the function: there has to be time left to
    # record what the broker answered. The mode is set here because the image
    # sets legacy retries; a call with no answer is given up after about 17 s.
    short = Config(connect_timeout=3, read_timeout=5, retries={"mode": "standard", "total_max_attempts": 2})
    dynamodb = boto3.client("dynamodb", region_name=region, config=short)
    return {
        "kms_client": boto3.client("kms", region_name=region, config=short),
        "key_id": os.environ["GITHUB_AUTHORIZATION_KEY_ID"],
        "authority_store": AuthorityStore(
            table_name=get_table_name("github_authority"),
            audit_table_name=get_table_name("github_authority_audit"),
            region_name=region,
            dynamodb_resource=boto3.resource("dynamodb", region_name=region, config=short),
            dynamodb_client=dynamodb,
            accept_teams=True,
        ),
        "store": TeamEntitlementStore(table_name=get_table_name("github_team_entitlements"), dynamodb_client=dynamodb),
        # Longer than the broker's own timeout, and one attempt only: a second
        # add could reach GitHub after the first was given up on.
        "lambda_client": boto3.client(
            "lambda",
            region_name=region,
            config=Config(connect_timeout=3, read_timeout=46, retries={"max_attempts": 0}),
        ),
        "broker_function_name": os.environ["GITHUB_TEAM_GRANT_BROKER_FUNCTION_NAME"],
        "scheduler_client": boto3.client("scheduler", region_name=region, config=short),
        "revoke_queue_arn": os.environ["GITHUB_TEAM_REVOKE_QUEUE_ARN"],
        "scheduler_role_arn": os.environ["GITHUB_TEAM_EXPIRY_SCHEDULER_ROLE_ARN"],
        "clock": lambda: datetime.now(UTC),
        "sleep": time.sleep,
    }


def _read(body: str) -> tuple[str, str] | None:
    """``(action, value)``, or ``None`` for anything but the two exact bodies."""
    try:
        message = json.loads(body)
        action = message["action"]
        field = _FIELDS[action]
        value = message[field]
        if set(message) == {"action", field} and isinstance(value, str) and value:
            return action, value
    except (ValueError, TypeError, KeyError):
        pass
    return None


def lambda_handler(event, context):
    """One SQS batch, answering ``ReportBatchItemFailures``."""
    from src.core.flags import is_enabled
    from src.github_jit.team_grant import execute_team_grant, verify_team_grant

    wiring = _build_wiring()
    verify_wiring = {
        name: wiring[name]
        for name in ("authority_store", "store", "lambda_client", "broker_function_name", "clock", "sleep")
    }

    failures: list[dict] = []
    for record in (event or {}).get("Records") or []:
        message_id = record.get("messageId")
        message = _read(record.get("body") or "")
        if message is None:
            logger.error("github_jit.team_grant_handler.malformed_delivery message_id=%s", message_id)
            failures.append({"itemIdentifier": message_id})
            continue
        action, value = message
        try:
            if action == _VERIFY:
                result = verify_team_grant(value, **verify_wiring)
            elif is_enabled("github_jit.team_requests") and is_enabled("github_jit.grant_enabled"):
                result = execute_team_grant(value, **wiring)
            else:
                logger.info("github_jit.team_grant_handler.disabled message_id=%s", message_id)
                continue
        except Exception as error:  # noqa: BLE001 -- class only: the text can quote stored or returned data
            logger.error(
                "github_jit.team_grant_handler.failed operation=%s message_id=%s exception_class=%s",
                action,
                message_id,
                type(error).__name__,
            )
            if action == _VERIFY:
                failures.append({"itemIdentifier": message_id})
            continue
        logger.info(
            "github_jit.team_grant_handler.done operation=%s intent_id=%s outcome=%s reason=%s",
            action,
            result.intent_id,
            result.outcome,
            result.reason,
        )

    return {"batchItemFailures": failures}
