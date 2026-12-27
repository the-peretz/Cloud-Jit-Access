"""Immutable authorization_request_facts (spec v7 §3.5, hash-bound interim form).

The facts NEVER contain decisions — decisions are separate envelopes that
reference this digest. That is what makes the digest stable across the owner
and admin clicks (review §16.2).
"""

import hashlib
import json
import os


def canonical_json(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def build_request_facts(
    *,
    request_id: str,
    owner_subject: str,
    owner_slack_user_id: str,
    provider: str,
    account_id: str,
    scopes: list[str],
    selectors: dict,
    shown_descriptions: list[str],
    compiled_session_policy: str,
    catalog_version: str,
    definition_hashes: dict,
    grant_expiry: str,
    credential_ttl_class: str,
    vending_generation: str,
) -> tuple[str, str]:
    facts = {
        "schema_version": "1",
        "artifact_type": "agent_session_grant",
        "environment": os.environ.get("CAB_ENVIRONMENT", "prod"),
        "request_id": request_id,
        "owner_subject": owner_subject,
        "owner_slack_user_id": owner_slack_user_id,
        "provider": provider,
        "account_id": account_id,
        "scopes": sorted(scopes),
        "selectors": selectors,
        "shown_descriptions": shown_descriptions,
        "compiled_session_policy": compiled_session_policy,
        "compiled_session_policy_sha256": sha256_hex(compiled_session_policy),
        "catalog_version": catalog_version,
        "definition_hashes": definition_hashes,
        "grant_expiry": grant_expiry,
        "credential_ttl_class": credential_ttl_class,
        "vending_generation": vending_generation,
    }
    text = canonical_json(facts)
    return text, sha256_hex(text)
