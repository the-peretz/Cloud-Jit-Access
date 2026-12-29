"""Validate the lane's provider-to-tenant bindings on every call."""

import json
import os
from dataclasses import dataclass

from src.core.azure import TENANT_IDS, is_guid


@dataclass(frozen=True)
class TenantSettings:
    provider_id: str
    tenant_id: str
    user_domain: str
    client_id: str


class SettingsMissing(Exception):
    pass


def _read_map() -> tuple[dict[str, TenantSettings], list[str]]:
    try:
        entries = json.loads(os.environ.get("AZURE_TENANTS", ""))
    except (ValueError, RecursionError):
        return {}, ["unparseable"]
    if not isinstance(entries, dict):
        return {}, ["unparseable"]

    valid = {}
    problems = []
    seen = set()
    for provider_id, entry in entries.items():
        tenant_id = entry.get("tenant_id") if isinstance(entry, dict) else None
        if is_guid(tenant_id):
            if tenant_id in seen and "duplicate_tenant" not in problems:
                problems.append("duplicate_tenant")
            seen.add(tenant_id)
        if provider_id not in TENANT_IDS:
            problems.append(f"unknown_provider:{provider_id}")
            continue
        if not is_guid(tenant_id) or not is_guid(entry.get("client_id")):
            problems.append(f"malformed:{provider_id}")
            continue
        domain = entry.get("user_domain")
        if not isinstance(domain, str) or not domain.strip():
            problems.append(f"malformed:{provider_id}")
        elif tenant_id != TENANT_IDS[provider_id]:
            problems.append(f"tenant_mismatch:{provider_id}")
        else:
            valid[provider_id] = TenantSettings(provider_id, tenant_id, domain.strip(), entry["client_id"])
    return valid, problems


def tenant_map_problems() -> list[str]:
    return _read_map()[1]


def load_tenant(provider_id: str) -> TenantSettings:
    valid, problems = _read_map()
    if provider_id not in valid or "duplicate_tenant" in problems:
        raise SettingsMissing
    return valid[provider_id]
