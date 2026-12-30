"""Standalone DynamoDB Streams worker. Each mapping supplies exactly one record."""

import json
import os
import re
from datetime import datetime
from http.client import HTTPSConnection
from urllib.parse import urlsplit
from uuid import UUID

import boto3
from botocore.config import Config

from src.core.provider_catalog import registered_ids

# The worker packages only the stdlib provider catalog alongside this module.
# Tests pin the action list to core.audit, which depends on application services.
ACTIONS = frozenset(
    {
        "agent.admin.approved",
        "agent.admin.denied",
        "agent.owner.approved",
        "agent.owner.denied",
        "agent.request.created",
        "agent.request.create_failed",
        "agent.request.deduped",
        "agent.request.rate_limit_degraded",
        "agent.request.rate_limited",
        "agent.request.timeout",
        "api_key.created",
        "api_key.revoked",
        "config.auto_approve_changed",
        "config.identity_changed",
        "console_roles.updated",
        "grant.created",
        "grant.expired",
        "grant.expire_failed",
        "grant.revoke_failed",
        "grant.revoked",
        "policy.created",
        "policy.deleted",
        "policy.updated",
        "request.approve_blocked",
        "request.approve_failed",
        "request.approved",
        "request.auto_approved",
        "request.create_failed",
        "request.created",
        "request.denied",
        "request.deny_failed",
        "request.duplicate_refused",
        "request.eligibility_denied",
        "request.replaced",
        "ruleset.updated",
        "sandbox.grant_retired_local",
        "sandbox.grants_swept",
        "sandbox.lease_activated",
        "sandbox.lease_ended",
        "sandbox.lease_extend_failed",
        "sandbox.lease_extended",
        "sandbox.lease_extension_requested",
        "sandbox.lease_failed",
        "sandbox.lease_frozen",
        "sandbox.lease_operator_resolved",
        "sandbox.lease_refused",
        "sandbox.lease_requested",
        "sandbox.lease_unfrozen",
        "sandbox.stale_processing_failed",
        "scim.group_created",
        "scim.group_deleted",
        "scim.group_member_added",
        "scim.group_member_removed",
        "scim.group_updated",
        "scim.token_created",
        "scim.token_revoked",
        "scim.user_deactivated",
        "scim.user_deleted",
        "scim.user_provisioned",
        "scim.user_updated",
        "sync.completed",
        "sync.failed",
        "sync.requested",
        "workflow.created",
        "workflow.deleted",
        "workflow.updated",
    }
)
PROVIDERS = frozenset(registered_ids()) | {"github"}


def _payload(image):
    event_id = image["event_id"]["S"]
    action = image["action"]["S"]
    event_time = image["event_time"]["S"]
    if str(UUID(event_id, version=4)) != event_id or action not in ACTIONS:
        raise ValueError
    instant = datetime.fromisoformat(event_time)
    if instant.isoformat() != event_time or not event_time.endswith("+00:00"):
        raise ValueError
    payload = {"event_id": event_id, "action": action, "event_time": event_time}
    provider = image.get("provider", {}).get("S")
    if provider in PROVIDERS:
        payload["provider"] = provider
    return payload


def _deliver(payload):
    host = os.environ["HOST"]
    secrets = boto3.client(
        "secretsmanager", config=Config(connect_timeout=2, read_timeout=3, retries={"total_max_attempts": 2})
    )
    secret = json.loads(secrets.get_secret_value(SecretId=os.environ["SECRET_ARN"])["SecretString"])
    url = secret["url"]
    auth = secret["authorization"]
    if not re.fullmatch(r"[!-~]+", url) or "#" in url or "\\" in url or not re.fullmatch(r"[!-~][ -~]*", auth):
        raise ValueError
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.netloc != host:
        raise ValueError

    # Connect directly to the Terraform-configured hostname. No redirects or proxy discovery.
    connection = HTTPSConnection(host, timeout=4)
    try:
        target = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        connection.request(
            "POST",
            target,
            body=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json", "Authorization": auth, "Idempotency-Key": payload["event_id"]},
        )
        if not 200 <= connection.getresponse().status < 300:
            raise ValueError
    finally:
        connection.close()


def handler(event, context):
    try:
        (record,) = event["Records"]
        if record["eventName"] == "INSERT":
            _deliver(_payload(record["dynamodb"]["NewImage"]))
        return
    except Exception:
        # Discard SDK, URL and HTTP exception context before Lambda logs the failure.
        pass
    raise RuntimeError("SIEM delivery failed")
