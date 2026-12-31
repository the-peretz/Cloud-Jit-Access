"""Pure Azure values shared by callers and the isolated lane."""

import json
import os
import re
import uuid
from decimal import Decimal

AZURE_PROVIDERS = frozenset(f"azure-{tenant}" for tenant in ("primary", "dev", "research"))


def _tenant_ids(raw: str) -> dict[str, str]:
    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError
        return dict(pairs)

    try:
        bindings = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, RecursionError):
        return {}
    if not isinstance(bindings, dict) or not bindings.keys() <= AZURE_PROVIDERS:
        return {}
    if not all(is_guid(value) and uuid.UUID(value).int for value in bindings.values()):
        return {}
    return bindings if len(set(bindings.values())) == len(bindings) else {}


def _source_domains(raw: str) -> tuple[str, ...]:
    domains = tuple(item.strip().lower() for item in raw.split(","))
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if not all(len(d) <= 253 and re.fullmatch(rf"{label}(?:[.]{label})+", d) for d in domains):
        return ()
    return domains


USER_ACCESS_ADMINISTRATOR_ROLE_ID = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"
VAULT_VALUE_READER_ROLE_ID = "4633458b-17de-408a-b874-0445c86b69e6"

ROLE_DEFINITION_IDS = {
    "Reader": "acdd72a7-3385-48ef-bd42-f606fba81ae7",
    "Contributor": "b24988ac-6180-42a0-ab88-20f7382dd24c",
    "Owner": "8e3af657-a8ff-443c-a75c-2fe8c4bcb635",
    "User Access Administrator": USER_ACCESS_ADMINISTRATOR_ROLE_ID,
    "Storage Blob Data Reader": "2a2b9908-6ea1-4ae2-8e65-a410df84e7d1",
    "Key Vault Secrets User": VAULT_VALUE_READER_ROLE_ID,
}
# These roles require a named access rule, including a duration. The catalog's
# technical maximum is never a grant default for them.
RULE_TIMED_ROLES = frozenset(ROLE_DEFINITION_IDS) - {"Reader", "Contributor"}
ALLOWED_ROLE_DEFINITION_IDS = frozenset(ROLE_DEFINITION_IDS.values())
FORBIDDEN_ROLE_DEFINITION_IDS = frozenset(
    {
        "f58310d9-a9f6-439a-9e8d-f62e7b41a168",  # Role Based Access Control Administrator
    }
)
ASSIGNMENT_TAG = "cab-jit"
ASSIGNMENT_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://cloud-access-bot/azure/role-assignment")
SOURCE_EMAIL_DOMAINS = _source_domains(os.getenv("AZURE_SOURCE_DOMAINS", ""))
GUID_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
REQUEST_ID_PATTERN = GUID_PATTERN

DRIFT_SUBSCRIPTIONS_PER_CALL = 32
ADD_WINDOW_SECONDS = 120
STAMP_MARGIN_SECONDS = 300
FOLLOWUP_DELAY_SECONDS = 30
SECOND_PASS_DELAY_SECONDS = ADD_WINDOW_SECONDS + 60
CONFIRMED_GRANT_MIN_AGE_SECONDS = 600
LANE_SHORT_NAME = "Azure"


def is_guid(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(GUID_PATTERN, value) is not None


TENANT_IDS = _tenant_ids(os.getenv("AZURE_TENANT_IDS", ""))


def is_request_id(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(REQUEST_ID_PATTERN, value) is not None


def source_email(email: object) -> str | None:
    if not isinstance(email, str):
        return None
    normalized = email.strip().lower()
    local, _, domain = normalized.partition("@")
    return normalized if local and domain in SOURCE_EMAIL_DOMAINS else None


def tenant_upn(email: object, tenant_domain: str) -> str | None:
    source = source_email(email)
    return f"{user_key(source)}@{tenant_domain.lower()}" if source else None


def belongs_to_requester(email: object, upn: str, addresses) -> bool:
    """Whether the directory user found under ``upn`` is the person who signed in as ``email``.

    With one source domain the name before the @ identifies them. With several, equal names on different domains
    are different people, so the address must be the account's UPN, mail or one of its other mail addresses.
    """
    if len(set(SOURCE_EMAIL_DOMAINS)) < 2:
        return True
    requester = source_email(email)
    known = {value.strip().lower() for value in (upn, *addresses) if isinstance(value, str)}
    return requester is not None and requester in known


def user_key(upn_or_email: str) -> str:
    return upn_or_email.partition("@")[0].lower()


def assignment_name(subscription_id: str, tenant_upn: str, role_definition_id: str) -> str:
    """Use the UPN so removal can still find the assignment after directory deletion."""
    key = f"{subscription_id}|{tenant_upn}|{role_definition_id}".lower()
    return str(uuid.uuid5(ASSIGNMENT_NAMESPACE, key))


def role_definition_allowed(role_definition_id: object) -> bool:
    return (
        isinstance(role_definition_id, str)
        and role_definition_id in ALLOWED_ROLE_DEFINITION_IDS
        and role_definition_id not in FORBIDDEN_ROLE_DEFINITION_IDS
    )


def role_definition_matches(name: str, role_definition_id: object) -> bool:
    """Prevent tenant configuration from substituting another allowed role."""
    return role_definition_allowed(role_definition_id) and ROLE_DEFINITION_IDS.get(name) == role_definition_id


def build_lane_operation_id(
    *, provider_id: str, account_id: str, permission_id: str, request_id: str, **_ignored
) -> str:
    return f"azure:{provider_id}:{account_id}:{permission_id}:{request_id}"


def parse_lane_operation_parts(op: str) -> dict | None:
    parts = op.split(":")
    if len(parts) != 5:
        return None
    lane, provider_id, account_id, permission_id, request_id = parts
    if lane != "azure" or not provider_id.startswith("azure-"):
        return None
    if not is_guid(account_id) or not is_guid(permission_id) or not is_request_id(request_id):
        return None
    return {
        "provider_id": provider_id,
        "account_id": account_id,
        "permission_id": permission_id,
        "request_id": request_id,
    }


def clamp_azure_role(role: dict, role_ids: dict, role_limits: dict) -> dict | None:
    """Offer only permitted roles with a positive whole-hour duration cap."""
    name = role.get("name")
    limits = role_limits.get(name)
    if not isinstance(limits, dict) or not role_definition_matches(name, role_ids.get(name)):
        return None
    hours = limits.get("max_hours")
    # DynamoDB reads numbers as Decimal and will not accept floats on write.
    if isinstance(hours, Decimal):
        if not hours.is_finite() or hours != hours.to_integral_value():
            return None
        hours = int(hours)
    if isinstance(hours, bool) or not isinstance(hours, int) or hours <= 0:
        return None
    return {**role, "duration_hours": min(role["duration_hours"], hours)}
