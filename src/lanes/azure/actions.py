"""Azure lane actions. Deadlines are absolute monotonic seconds."""

import logging
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from functools import wraps

import boto3
from botocore.config import Config

from src.core import azure, lane_contract as lc
from src.core.flags import is_enabled
from src.lanes.azure.auth import DeadlinePassed, SignInFailed
from src.lanes.azure.client import (
    AssignmentExists,
    AssignmentForbidden,
    AssignmentNameTaken,
    AzureApiError,
    AzureClient,
)
from src.lanes.azure.settings import SettingsMissing, TenantSettings, load_tenant

logger = logging.getLogger(__name__)
MIN_SECONDS_BEFORE_PUT = 2
LIST_WORKERS = 16

# The flag call-site scan resolves literal constants in this module.
AZURE_PRIMARY_FLAG = "provider.azure_primary"
AZURE_DEV_FLAG = "provider.azure_dev"
AZURE_RESEARCH_FLAG = "provider.azure_research"


def tenant_enabled(provider_id: str) -> bool:
    if provider_id == "azure-primary":
        return is_enabled(AZURE_PRIMARY_FLAG)
    elif provider_id == "azure-dev":
        return is_enabled(AZURE_DEV_FLAG)
    elif provider_id == "azure-research":
        return is_enabled(AZURE_RESEARCH_FLAG)
    return False


class LaneRefusal(Exception):
    def __init__(self, error_code: str):
        super().__init__(error_code)
        self.error_code = error_code


def _map_errors(action):
    @wraps(action)
    def run(payload: dict, *, deadline: float) -> dict:
        try:
            return action(payload, deadline=deadline)
        except SettingsMissing:
            raise LaneRefusal(lc.ERR_CREDENTIALS_MISSING) from None
        except DeadlinePassed:
            raise LaneRefusal(lc.ERR_DEADLINE_PASSED) from None
        except (SignInFailed, AzureApiError) as exc:
            raise LaneRefusal(lc.ERR_CLOUD_UNAVAILABLE if exc.retryable else lc.ERR_CLOUD_REJECTED) from None

    return run


def _client_for(tenant: TenantSettings, deadline: float) -> AzureClient:
    return AzureClient(tenant, deadline=deadline)


def _provider_id(payload: dict) -> str:
    provider = payload.get("provider_id")
    if not isinstance(provider, str) or not re.fullmatch(r"azure-[a-z0-9]+(?:-[a-z0-9]+)*", provider):
        raise LaneRefusal(lc.ERR_BAD_PAYLOAD)
    return provider


def _validate_membership(payload: dict) -> str:
    if not (
        azure.is_guid(payload.get("subscription_id"))
        and azure.is_guid(payload.get("role_definition_id"))
        and azure.is_request_id(payload.get("request_id"))
    ):
        raise LaneRefusal(lc.ERR_BAD_PAYLOAD)
    return _provider_id(payload)


def _owns_subscription(
    client: AzureClient, tenant: TenantSettings, subscription_id: str, *, require_enabled: bool
) -> bool:
    row = client.get_subscription(subscription_id)
    if row is None or row["tenant_id"] != tenant.tenant_id:
        return False
    return not require_enabled or row.get("state") == "Enabled"


def _refused(code: str) -> dict:
    return {"added": False, "refused": code}


def _current_rule_version() -> int:
    """Read only the protected revision after ARM lookups, just before the PUT."""
    client = boto3.client(
        "dynamodb", config=Config(connect_timeout=1, read_timeout=1, retries={"total_max_attempts": 1})
    )
    response = client.get_item(
        TableName=os.environ["POLICY_AUTHORITY_TABLE"],
        Key={"authority_key": {"S": "ruleset"}},
        ConsistentRead=True,
        ProjectionExpression="#v",
        ExpressionAttributeNames={"#v": "version"},
    )
    return int(response["Item"]["version"]["N"])


@_map_errors
def add_member(payload: dict, *, deadline: float) -> dict:
    provider = _validate_membership(payload)
    expiry = payload.get("expires_epoch")
    if not isinstance(expiry, int) or isinstance(expiry, bool):
        raise LaneRefusal(lc.ERR_BAD_PAYLOAD)
    role = payload["role_definition_id"]
    if not azure.role_definition_allowed(role):
        return _refused("role_refused")
    tenant = load_tenant(provider)
    upn = azure.tenant_upn(payload.get("email"), tenant.user_domain)
    if upn is None:
        return _refused("member_refused")
    if not tenant_enabled(provider):
        raise LaneRefusal(lc.ERR_PROVIDER_DISABLED)
    if time.time() >= expiry:
        raise LaneRefusal(lc.ERR_GRANT_EXPIRED)

    client = _client_for(tenant, deadline)
    subscription = payload["subscription_id"]
    if not _owns_subscription(client, tenant, subscription, require_enabled=True):
        return _refused("subscription_refused")
    user = client.get_user(upn)
    if user is None:
        return _refused("user_not_found")
    if user["user_type"] != "Member":
        return _refused("user_not_member")
    if user["account_enabled"] is not True:
        return _refused("user_disabled")
    # Checked on add only: removal must stay possible whatever the directory says later.
    if not azure.belongs_to_requester(payload.get("email"), upn, user.get("addresses", ())):
        return _refused("user_email_mismatch")

    # A repeated PUT could overwrite a hand-edited description.
    name = azure.assignment_name(subscription, upn, role)
    current = client.get_role_assignment(subscription, name)
    if current is not None:
        if current["principal_id"] != user["id"]:
            return _refused("assignment_name_taken")
        if current["role_definition_id"] != role or current["description"] != azure.ASSIGNMENT_TAG:
            return _refused("assignment_exists")
        return {"added": True}

    if role in {azure.ROLE_DEFINITION_IDS[name] for name in azure.RULE_TIMED_ROLES}:
        version = payload.get("azure_ruleset_version")
        if type(version) is not int or version < 1 or version != _current_rule_version():
            return _refused("role_refused")
    if time.time() >= expiry:
        raise LaneRefusal(lc.ERR_GRANT_EXPIRED)
    if deadline - time.monotonic() < MIN_SECONDS_BEFORE_PUT:
        raise LaneRefusal(lc.ERR_DEADLINE_PASSED)
    try:
        client.put_role_assignment(subscription, name, role_definition_id=role, principal_id=user["id"])
    except AssignmentExists:
        return _refused("assignment_exists")
    except AssignmentNameTaken:
        return _refused("assignment_name_taken")
    except AssignmentForbidden as exc:
        return _refused("role_refused" if exc.status == 403 else "user_not_member")
    return {"added": True}


@_map_errors
def remove_member(payload: dict, *, deadline: float) -> dict:
    tenant = load_tenant(_validate_membership(payload))
    upn = azure.tenant_upn(payload.get("email"), tenant.user_domain)
    if upn is None:
        raise LaneRefusal(lc.ERR_BAD_PAYLOAD)
    client = _client_for(tenant, deadline)
    subscription = payload["subscription_id"]
    if not _owns_subscription(client, tenant, subscription, require_enabled=False):
        raise LaneRefusal("subscription_refused")

    # The name binds the UPN even if the directory account no longer exists.
    role = payload["role_definition_id"]
    name = azure.assignment_name(subscription, upn, role)
    current = client.get_role_assignment(subscription, name)
    if current is None:
        return {"absent": True}
    if current["description"] != azure.ASSIGNMENT_TAG or current["role_definition_id"] != role:
        logger.error("lane.untagged_assignment subscription_id=%s request_id=%s", subscription, payload["request_id"])
        raise LaneRefusal(lc.ERR_CLOUD_REJECTED)
    return {"removed": True} if client.delete_role_assignment(subscription, name) else {"absent": True}


@_map_errors
def list_accounts(payload: dict, *, deadline: float) -> dict:
    tenant = load_tenant(_provider_id(payload))
    accounts = []
    dropped = 0
    for row in _client_for(tenant, deadline).list_subscriptions():
        if row["tenant_id"] != tenant.tenant_id:
            dropped += 1
        elif row["state"] == "Enabled":
            accounts.append({"account_id": row["subscription_id"], "account_name": row["display_name"]})
    if dropped:
        logger.warning("lane.foreign_subscriptions count=%d", dropped)
    return {"accounts": accounts}


@_map_errors
def list_members(payload: dict, *, deadline: float) -> dict:
    ids = payload.get("subscription_ids")
    if not (
        isinstance(ids, list)
        and 0 < len(ids) <= azure.DRIFT_SUBSCRIPTIONS_PER_CALL
        and all(azure.is_guid(sub) for sub in ids)
    ):
        raise LaneRefusal(lc.ERR_BAD_PAYLOAD)
    tenant = load_tenant(_provider_id(payload))
    client = _client_for(tenant, deadline)

    def list_subscription(sub):
        if time.monotonic() >= deadline:
            raise DeadlinePassed
        return client.list_tagged_assignments(sub)

    def resolve(principal):
        if time.monotonic() >= deadline:
            raise DeadlinePassed
        upn = client.principal_name(principal)
        if upn is None:
            return "object:" + principal
        if upn.partition("@")[2].lower() == tenant.user_domain.lower():
            return azure.user_key(upn)
        return "upn:" + upn

    with ThreadPoolExecutor(LIST_WORKERS) as pool:
        rows = [(sub, row) for sub, group in zip(ids, pool.map(list_subscription, ids), strict=True) for row in group]
        principals = {row["principal_id"] for _, row in rows}
        users = dict(zip(principals, pool.map(resolve, principals), strict=True))
    if time.monotonic() >= deadline:
        raise DeadlinePassed
    return {
        "assignments": [
            {
                "subscription_id": sub,
                "role_definition_id": row["role_definition_id"],
                "user": users[row["principal_id"]],
            }
            for sub, row in rows
        ]
    }


def hold(payload: dict, *, deadline: float) -> dict:
    """Wait until the drill deadline without reading credentials or flags."""
    wait = max(0.0, deadline - time.monotonic())
    time.sleep(wait)
    return {"held_ms": int(wait * 1000)}
