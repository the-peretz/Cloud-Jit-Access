"""The lane's five Oracle actions. Each is ``(payload, *, deadline) -> dict`` with ``deadline`` in monotonic seconds.

Nothing here logs identities. A retryable Oracle failure maps to ``oracle_unavailable`` (an unknown outcome for
the caller), a definitive one to ``oracle_rejected``.
"""

from __future__ import annotations

import json
import logging
import time

from src.config import _get_ssm_secret
from src.core.flags import is_enabled
from src.core.lane_contract import (
    ERR_CREDENTIALS_MISSING,
    ERR_DEADLINE_PASSED,
    ERR_GRANT_EXPIRED,
    ERR_ORACLE_REJECTED,
    ERR_ORACLE_UNAVAILABLE,
    ERR_PROVIDER_DISABLED,
)
from src.core.oci import OCI_TENANCIES, tenancy_label, users_cache_key
from src.lanes.oci.client import DeadlinePassed, OciApiError, OciCredentials, OciScimClient

logger = logging.getLogger(__name__)

# is_enabled's call-site scan resolves only literals and same-file module constants.
_OCI_FLAG_NAME = "provider.oci"

_CREDENTIAL_FIELDS = ("tenancy_ocid", "user_ocid", "fingerprint", "private_key", "domain_url")


class LaneRefusal(Exception):
    def __init__(self, error_code: str):
        super().__init__(error_code)
        self.error_code = error_code


def load_credentials(tenancy: str) -> OciCredentials:
    if tenancy not in OCI_TENANCIES:
        raise LaneRefusal(ERR_CREDENTIALS_MISSING)
    try:
        raw = _get_ssm_secret(f"SSM_OCI_TENANCY_{tenancy}", f"OCI_TENANCY_{tenancy}")
    except KeyError:
        raise LaneRefusal(ERR_CREDENTIALS_MISSING) from None
    except Exception as exc:  # noqa: BLE001 -- only a missing parameter is a typed refusal
        if getattr(exc, "response", {}).get("Error", {}).get("Code") == "ParameterNotFound":
            raise LaneRefusal(ERR_CREDENTIALS_MISSING) from None
        raise
    try:
        data = json.loads(raw)
    except (TypeError, ValueError):
        raise LaneRefusal(ERR_CREDENTIALS_MISSING) from None
    if not isinstance(data, dict) or not all(isinstance(data.get(f), str) and data[f] for f in _CREDENTIAL_FIELDS):
        raise LaneRefusal(ERR_CREDENTIALS_MISSING)
    return OciCredentials(**{f: data[f] for f in _CREDENTIAL_FIELDS})


def _client_for(tenancy: str, deadline: float) -> OciScimClient:
    return OciScimClient(load_credentials(tenancy), deadline=deadline)


def _require_str(payload: dict, key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value:
        raise LaneRefusal("bad_payload")
    return value


def _oracle_call(fn):
    try:
        return fn()
    except DeadlinePassed:
        raise LaneRefusal(ERR_DEADLINE_PASSED) from None
    except OciApiError as exc:
        raise LaneRefusal(ERR_ORACLE_UNAVAILABLE if exc.retryable else ERR_ORACLE_REJECTED) from None
    except ValueError:  # malformed SCIM id rejected by the client before any send
        raise LaneRefusal("bad_payload") from None


def list_accounts(payload: dict, *, deadline: float) -> dict:
    expected = payload.get("expected_tenancies")
    if not isinstance(expected, list) or not expected or not all(isinstance(t, str) for t in expected):
        raise LaneRefusal("bad_payload")
    for tenancy in expected:
        load_credentials(tenancy)  # every expected tenancy must be complete; never a skip
    return {"accounts": [{"account_id": t, "account_name": tenancy_label(t)} for t in expected]}


def _username_key(user: dict) -> str | None:
    name = user.get("userName")
    return name if isinstance(name, str) and "@" in name else None


def _work_email(user: dict) -> str | None:
    emails = user.get("emails")
    if isinstance(emails, list):
        for entry in emails:
            if isinstance(entry, dict) and entry.get("type") == "work" and entry.get("primary"):
                value = entry.get("value")
                if isinstance(value, str) and "@" in value:
                    return value
    return None


def list_users(payload: dict, *, deadline: float) -> dict:
    tenancy = _require_str(payload, "tenancy")
    client = _client_for(tenancy, deadline)

    def run():
        by_name: dict[str, list[str]] = {}
        by_email: dict[str, list[str]] = {}
        for user in client.iter_users():
            user_id = user.get("id")
            if not isinstance(user_id, str) or not user_id:
                continue
            name = _username_key(user)
            if name:
                by_name.setdefault(users_cache_key(tenancy, name), []).append(user_id)
                continue
            email = _work_email(user)
            if email:
                by_email.setdefault(users_cache_key(tenancy, email), []).append(user_id)
        # A userName-derived key beats an email-derived one; a key still shared is ambiguous and dropped.
        keyed = {**{k: v for k, v in by_email.items() if k not in by_name}, **by_name}
        dropped = sum(1 for ids in keyed.values() if len(ids) > 1)
        if dropped:
            logger.warning("lane.list_users dropped_ambiguous_keys=%d tenancy=%s", dropped, tenancy)
        return [{"email": k, "user_id": ids[0]} for k, ids in keyed.items() if len(ids) == 1]

    return {"users": _oracle_call(run)}


def list_members(payload: dict, *, deadline: float) -> dict:
    tenancy = _require_str(payload, "tenancy")
    group_id = _require_str(payload, "group_id")
    client = _client_for(tenancy, deadline)
    return {"user_ids": _oracle_call(lambda: client.list_members(group_id))}


def _work_email_verified(client: OciScimClient, user_id: str) -> bool | None:
    try:
        user = client.get_user(user_id)
    except (OciApiError, DeadlinePassed, ValueError):
        return None
    emails = user.get("emails")
    if not isinstance(emails, list):
        return None
    for entry in emails:
        if isinstance(entry, dict) and entry.get("type") == "work" and entry.get("primary"):
            verified = entry.get("verified")
            return verified if isinstance(verified, bool) else None
    return None


def add_member(payload: dict, *, deadline: float) -> dict:
    tenancy = _require_str(payload, "tenancy")
    group_id = _require_str(payload, "group_id")
    user_id = _require_str(payload, "user_id")
    expires_epoch = payload.get("expires_epoch")
    if not isinstance(expires_epoch, int) or isinstance(expires_epoch, bool):
        raise LaneRefusal("bad_payload")
    if not is_enabled(_OCI_FLAG_NAME):
        raise LaneRefusal(ERR_PROVIDER_DISABLED)
    if time.time() > expires_epoch:
        raise LaneRefusal(ERR_GRANT_EXPIRED)
    client = _client_for(tenancy, deadline)
    _oracle_call(lambda: client.add_member(group_id, user_id))
    return {"added": True, "work_email_verified": _work_email_verified(client, user_id)}


def remove_member(payload: dict, *, deadline: float) -> dict:
    """Never reads the flag: removes run when the provider is off or killed."""
    tenancy = _require_str(payload, "tenancy")
    group_id = _require_str(payload, "group_id")
    user_id = _require_str(payload, "user_id")
    client = _client_for(tenancy, deadline)
    removed = _oracle_call(lambda: client.remove_member(group_id, user_id))
    return {"removed": True} if removed else {"absent": True}


def hold(payload: dict, *, deadline: float) -> dict:
    """Wait until ``deadline`` (monotonic seconds) and return. No cloud call, no credential read, no flag read: the
    saturation drill's stand-in for a cloud that has stopped answering."""
    wait = max(0.0, deadline - time.monotonic())
    time.sleep(wait)
    return {"held_ms": int(wait * 1000)}
