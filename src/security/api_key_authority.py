"""Boundary-owned API keys; public legacy rows never confer policy authority.

New key secrets are returned directly by trusted ingress. Existing keys keep
their ordinary scopes, but config:write requires a new protected record.
"""

import json
import logging
import os
from datetime import datetime, timezone, timedelta

import boto3
from botocore.exceptions import ClientError
from pydantic import ValidationError

from src.api.keys import generate_key, parse_key, validate_scopes, verify_secret
from src.core.api_keys import _aware_instant, api_key_expires_at, api_key_is_expired
from src.core.audit import emit
from src.core.flags import is_enabled
from src.security.console_permissions import DELEGATED_KEY_SCOPES, role_allows

logger = logging.getLogger(__name__)

#: ``last_used`` is rewritten at most once per interval per key.
LAST_USED_WRITE_INTERVAL = timedelta(hours=1)

#: Audit actor for revokes driven by SCIM offboarding; equal to the deprovision
#: worker's actor so one audit query finds everything an offboarding did.
OFFBOARDING_ACTOR = "scim-deprovision"

_PUBLIC = (
    "key_id",
    "owner_email",
    "scopes",
    "created_at",
    "last_used",
    "revoked",
    "first_party",
    "created_by",
    "expires_at",
)


def _table(*, legacy=False):
    name = os.environ["API_KEYS_TABLE" if legacy else "BOUNDARY_API_KEYS_TABLE"]
    return boto3.resource("dynamodb", region_name=os.environ.get("AWS_REGION", "us-east-1")).Table(name)


def _utc_now():
    return datetime.now(timezone.utc)


def _public(record):
    public = {name: record[name] for name in _PUBLIC if name in record}
    # Report the effective expiry, never the stored value: legacy rows carry none.
    expiry = api_key_expires_at(record)
    public["expires_at"] = expiry.isoformat() if expiry is not None else None
    return public


def authenticate(credential):
    parsed = parse_key(credential)
    if parsed is None:
        return None
    key_id, secret = parsed
    # A protected lookup failure is never a reason to use the legacy table.
    record = _table().get_item(Key={"key_id": key_id}, ConsistentRead=True).get("Item")
    if record is None:
        record = _table(legacy=True).get_item(Key={"key_id": key_id}, ConsistentRead=True).get("Item")
        if record is not None:
            record = {
                **record,
                "first_party": False,
                "scopes": [s for s in record.get("scopes", []) if s != "config:write"],
            }
    if not record or record.get("revoked"):
        return None
    if not verify_secret(secret, record.get("salt", ""), record.get("hashed_secret", "")):
        return None
    if api_key_is_expired(record, _utc_now()):
        logger.warning("api key expired")
        return None
    return _public(record)


def handles(path):
    return path == "/v1/api-keys" or path.startswith("/v1/api-keys/")


def _response(status, body=None):
    return {
        "statusCode": status,
        "headers": {"content-type": "application/json", "cache-control": "no-store"},
        "body": "" if body is None else json.dumps(body, default=str),
    }


def _error(status, code, message):
    return _response(status, {"code": code, "message": message})


def _all(table):
    kwargs = {}
    while True:
        result = table.scan(**kwargs)
        yield from result.get("Items", [])
        if not result.get("LastEvaluatedKey"):
            return
        kwargs["ExclusiveStartKey"] = result["LastEvaluatedKey"]


def _is_full_admin(identity):
    return bool(
        getattr(identity, "actor_type", None) == "oauth_user"
        and getattr(identity, "first_party", False)
        and getattr(identity, "is_admin", False)
        and not getattr(identity, "agent_context", False)
    )


def _same_email(a, b) -> bool:
    """Fail closed: a missing, blank or non-string email matches nothing."""
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    a, b = a.strip().casefold(), b.strip().casefold()
    return bool(a) and a == b


def _owns(record, identity):
    return _same_email(record.get("owner_email"), getattr(identity, "email", None))


def _revoke_record(table, key_id: str, *, actor: str, actor_type: str, details: dict) -> None:
    """The one revoke write, shared by the DELETE route and SCIM offboarding."""
    table.update_item(
        Key={"key_id": key_id},
        UpdateExpression="SET revoked = :yes",
        ConditionExpression="attribute_exists(key_id)",
        ExpressionAttributeValues={":yes": True},
    )
    emit(actor=actor, actor_type=actor_type, action="api_key.revoked", details={"key_id": key_id, **details})


def revoke_keys_for_owner(owner_email: str, *, reason: str, covers=None, unclear: list | None = None) -> list[str]:
    """Revoke every live key of an offboarded user, in both tables. Idempotent.

    Two rules select a key: the user owns it, or the user created it (they saw
    its secret, whoever owns it now). Each table is processed independently: a
    failure in one never skips the other, and is logged with the lost-event
    token. Keys are never un-revoked, so a reactivated user does not get them back.

    For an earlier address, ``covers`` is asked for each key's ``created_at``:
    only ``True`` revokes, and ids it cannot place (``None``) go to ``unclear``.
    """
    from src.services.scim_deprovision import ALARM_TOKEN_EXTRA, DEPROVISION_LOST_EVENT

    if not isinstance(owner_email, str) or not owner_email.strip():
        raise ValueError("owner_email is required")
    revoked_ids: list[str] = []
    failures = 0
    for table_getter in (_table, lambda: _table(legacy=True)):
        try:
            table = table_getter()
            rows = [r for r in _all(table) if not r.get("revoked")]
        except Exception:
            failures += 1
            logger.error(
                "%s stage=api_keys reason=%s; API-key table scan failed; its keys were not revoked",
                DEPROVISION_LOST_EVENT,
                reason,
                extra=ALARM_TOKEN_EXTRA,
            )
            continue
        for row in rows:
            if _same_email(row.get("owner_email"), owner_email):
                why = "owner_offboarded"
            elif _same_email(row.get("created_by"), owner_email):
                why = "creator_offboarded"
            else:
                continue
            if covers is not None:
                covered = covers(row.get("created_at"))
                if covered is not True:
                    if covered is None and unclear is not None:
                        unclear.append(row["key_id"])
                    continue
            try:
                _revoke_record(
                    table,
                    row["key_id"],
                    actor=OFFBOARDING_ACTOR,
                    actor_type="system",
                    details={"owner_email": row.get("owner_email"), "reason": why, "scim_reason": reason},
                )
            except Exception:
                failures += 1
                logger.error(
                    "%s stage=api_keys reason=%s; revoke failed",
                    DEPROVISION_LOST_EVENT,
                    reason,
                    extra=ALARM_TOKEN_EXTRA,
                )
            else:
                revoked_ids.append(row["key_id"])
    if failures:
        raise RuntimeError(f"{failures} API key revoke(s) failed")
    return revoked_ids


def _scim_refuses(email) -> bool:
    """True when the SCIM directory holds this user INACTIVE, or cannot be read.

    A user absent from the directory is allowed (break-glass admins and CI bot
    owners are not provisioned); a lookup error fails closed.
    """
    from src.api.scim import store

    try:
        user = store.get_user_by_email(str(email))
    except Exception:
        logger.error("api key mint: SCIM directory lookup failed; refusing")
        return True
    if user is not None:
        return not user.get("active")
    try:
        # A SCIM-deleted user is gone from the directory but is not "absent".
        return store.get_user_tombstone(str(email)) is not None
    except Exception:
        logger.error("api key mint: SCIM tombstone lookup failed; refusing")
        return True


def _route_key(method, path):
    if path == "/v1/api-keys" and method in ("GET", "POST"):
        return f"{method} /v1/api-keys"
    if method == "DELETE" and path.startswith("/v1/api-keys/"):
        return "DELETE /v1/api-keys/{key_id}"
    return None


def handle(event, identity):
    from src.security.web_request import raw_body_bytes, request_method, request_route

    method, path = request_method(event), request_route(event)
    # A config writer must never become a credential issuer, even if it also
    # owns approval privileges. Match the console's existing human-admin gate.
    full_admin = _is_full_admin(identity)
    if not full_admin:
        route_key = _route_key(method, path)
        if route_key is None or not role_allows(identity, route_key):
            return _error(403, "not_authorized", "Only console administrators can manage API keys")
    if method == "GET" and path == "/v1/api-keys":
        records = {
            r["key_id"]: _public(
                {**r, "first_party": False, "scopes": [s for s in r.get("scopes", []) if s != "config:write"]}
            )
            for r in _all(_table(legacy=True))
        }
        records.update({r["key_id"]: _public(r) for r in _all(_table())})
        return _response(200, {"api_keys": sorted(records.values(), key=lambda r: r.get("created_at", ""))})
    if method == "POST" and path == "/v1/api-keys":
        from src.api.api_key_requests import ApiKeyCreateRequest

        try:
            body = ApiKeyCreateRequest.model_validate_json(raw_body_bytes(event))
            scopes = validate_scopes(body.scopes)
        except (ValueError, ValidationError):
            return _error(400, "invalid_request", "Invalid API-key owner or scopes")
        if not full_admin and (
            body.owner_email.strip().casefold() != str(identity.email).strip().casefold()
            or not set(scopes) <= DELEGATED_KEY_SCOPES
        ):
            return _error(
                403,
                "not_authorized",
                "Only full administrators can create keys for another owner or with approvals:write, "
                "config:write or audit:read",
            )
        if is_enabled("api_keys.revoke_on_offboarding") and (
            _scim_refuses(identity.email) or _scim_refuses(body.owner_email)
        ):
            return _error(403, "not_authorized", "Keys cannot be created by or for a deactivated user")
        # A role holder's owner already matched identity.email case-insensitively;
        # store the canonical spelling. Full admins keep the body's spelling.
        owner_email = body.owner_email if full_admin else str(identity.email)
        key = generate_key()
        record = {
            "key_id": key.key_id,
            "owner_email": owner_email,
            "scopes": scopes,
            "salt": key.salt,
            "hashed_secret": key.hashed_secret,
            "created_at": _utc_now().isoformat(),
            "revoked": False,
            "first_party": True,
            "created_by": identity.email,
        }
        record["expires_at"] = api_key_expires_at(record).isoformat()
        _table().put_item(Item=record, ConditionExpression="attribute_not_exists(key_id)")
        emit(
            actor=identity.email,
            actor_type="user",
            action="api_key.created",
            details={"key_id": key.key_id, "owner_email": owner_email, "scopes": scopes},
        )
        return _response(201, {**_public(record), "api_key": key.full_key})
    if method == "DELETE" and path.startswith("/v1/api-keys/"):
        key_id = path.removeprefix("/v1/api-keys/")
        if parse_key(f"cab_{key_id}_placeholder") is None:
            return _error(404, "not_found", "API key not found")
        for table in (_table(), _table(legacy=True)):
            # Never fall through to a legacy shadow of a protected key.
            record = table.get_item(Key={"key_id": key_id}, ConsistentRead=True).get("Item")
            if record is None:
                continue
            if not full_admin and not _owns(record, identity):
                return _error(403, "not_authorized", "Only full administrators can revoke keys owned by someone else")
            _revoke_record(table, key_id, actor=identity.email, actor_type="user", details={})
            return _response(204)
        return _error(404, "not_found", "API key not found")
    return _error(405, "method_not_allowed", "Method not allowed")


def _last_used_is_fresh(record, now) -> bool:
    last_used = _aware_instant((record or {}).get("last_used"))
    return last_used is not None and last_used > now - LAST_USED_WRITE_INTERVAL


def consume_rate_limit(key_id):
    """Preserve the existing limiter's best-effort telemetry/fault behavior.

    Authentication has already succeeded before this is called. Only rate
    accounting fails open on infrastructure errors; key verification never does.
    """
    from src.core.api_keys import consume_bucket_token

    now = datetime.now(timezone.utc)
    try:
        protected = _table()
        record = protected.get_item(Key={"key_id": key_id}, ConsistentRead=True).get("Item")
        if record is not None:
            table = protected
        else:
            table = _table(legacy=True)
            record = table.get_item(Key={"key_id": key_id}, ConsistentRead=True).get("Item")
        allowed = consume_bucket_token(key_id, table_name=table.name, now=now, capacity=60, refill_per_second=1.0)
    except Exception as error:
        logger.warning("api key rate limit unavailable (exception_class=%s)", type(error).__name__)
        return True
    if _last_used_is_fresh(record, now):
        return allowed
    try:
        table.update_item(
            Key={"key_id": key_id},
            UpdateExpression="SET last_used = :now",
            ConditionExpression="attribute_exists(key_id) AND (attribute_not_exists(last_used) OR last_used < :cutoff)",
            ExpressionAttributeValues={
                ":now": now.isoformat(),
                ":cutoff": (now - LAST_USED_WRITE_INTERVAL).isoformat(),
            },
        )
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
            logger.warning("api key usage update unavailable (exception_class=%s)", type(error).__name__)
    except Exception as error:
        logger.warning("api key usage update unavailable (exception_class=%s)", type(error).__name__)
    return allowed
