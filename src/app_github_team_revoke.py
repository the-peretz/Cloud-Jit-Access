"""``cloud-access-bot-github-team-revoke-worker``: the queue adapter for
``src/github_jit/team_revoke.py``.

A message is ``expire_team_grant`` (from the expiry schedule),
``remove_team_grant`` or ``deprovision_team_grant``, with the grant it names.

WHICH MESSAGES ARE DELIVERED AGAIN. An unreadable one and one that raised, so
that both reach the dead-letter queue if they keep failing, and a deprovision
that cannot act yet. Every other message is deleted: the stored due time brings
unfinished work back.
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

_FIELDS = frozenset({"action", "entitlement_key", "grant_id"})
# Sent by the expiry schedule and ignored: the stored row decides.
_IGNORED = frozenset({"schema_version", "expires_at"})


def _build_wiring() -> dict:
    """Built once per invocation. Every client uses the function's own role."""
    import boto3
    from botocore.config import Config

    from src.config import get_table_name
    from src.github_jit.team_entitlement_store import TeamEntitlementStore

    region = os.environ.get("AWS_REGION")
    # A hung call must not use up the function: there has to be time left to
    # record what the broker answered. The mode is set here because the image
    # sets legacy retries; a call with no answer is given up after about 17 s.
    short = Config(connect_timeout=3, read_timeout=5, retries={"mode": "standard", "total_max_attempts": 2})
    dynamodb = boto3.client("dynamodb", region_name=region, config=short)
    return {
        "store": TeamEntitlementStore(table_name=get_table_name("github_team_entitlements"), dynamodb_client=dynamodb),
        # Longer than the broker's own timeout, and one attempt only: a second
        # removal waits for the lease.
        "lambda_client": boto3.client(
            "lambda",
            region_name=region,
            config=Config(connect_timeout=3, read_timeout=46, retries={"max_attempts": 0}),
        ),
        "broker_function_name": os.environ["GITHUB_TEAM_REVOKE_BROKER_FUNCTION_NAME"],
        "clock": lambda: datetime.now(UTC),
        "sleep": time.sleep,
    }


def _read(body: str, actions: frozenset[str]) -> tuple[str, str, str] | None:
    """``(action, entitlement_key, grant_id)``, or ``None`` for any other body."""
    try:
        message = json.loads(body)
        if set(message) - _IGNORED != _FIELDS:
            return None
        values = (message["action"], message["entitlement_key"], message["grant_id"])
        if all(isinstance(value, str) and value for value in values) and values[0] in actions:
            return values
    except (ValueError, TypeError, KeyError):
        pass
    return None


def lambda_handler(event, context):
    """One SQS batch, answering ``ReportBatchItemFailures``."""
    from src.github_jit.team_revoke import ACTIONS, RETRY, execute_team_revoke

    wiring = _build_wiring()

    failures: list[dict] = []
    for record in (event or {}).get("Records") or []:
        message_id = record.get("messageId")
        message = _read(record.get("body") or "", ACTIONS)
        if message is None:
            logger.error("github_jit.team_revoke_handler.malformed_delivery message_id=%s", message_id)
            failures.append({"itemIdentifier": message_id})
            continue
        try:
            result = execute_team_revoke(*message, **wiring)
        except Exception as error:  # noqa: BLE001 -- class only: the text can quote stored or returned data
            logger.error(
                "github_jit.team_revoke_handler.failed operation=%s message_id=%s exception_class=%s",
                message[0],
                message_id,
                type(error).__name__,
            )
            failures.append({"itemIdentifier": message_id})
            continue
        logger.info(
            "github_jit.team_revoke_handler.done operation=%s message_id=%s intent_id=%s outcome=%s reason=%s",
            message[0],
            message_id,
            result.intent_id,
            result.outcome,
            result.reason,
        )
        if result.outcome == RETRY:
            failures.append({"itemIdentifier": message_id})

    return {"batchItemFailures": failures}
