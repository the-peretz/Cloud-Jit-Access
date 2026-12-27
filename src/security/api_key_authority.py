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
from src.core.audit import emit
from src.security.console_permissions import DELEGATED_KEY_SCOPES, role_allows

logger = logging.getLogger(__name__)

_PUBLIC = ("key_id", "owner_email", "scopes", "created_at", "last_used", "revoked", "first_party", "created_by")


def _table(*, legacy=False):
    name = os.environ["API_KEYS_TABLE" if legacy else "BOUNDARY_API_KEYS_TABLE"]
    return boto3.resource("dynamodb", region_name=os.environ.get("AWS_REGION", "us-east-1")).Table(name)


def _public(record):
    return {name: record[name] for name in _PUBLIC if name in record}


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


def _owns(record, identity):
    """Fail closed: a missing or non-string owner or caller email owns nothing."""
    owner, caller = record.get("owner_email"), getattr(identity, "email", None)
    if not isinstance(owner, str) or not isinstance(caller, str):
        return False
    owner, caller = owner.strip().casefold(), caller.strip().casefold()
    return bool(owner) and owner == caller


def _route_key(method, path):
    if path == "/v1/api-keys" and method in ("GET", "POST"):
        return f"{method} /v1/api-keys"
    if method == "DELETE" and path.startswith("/v1/api-keys/"):
        return "DELETE /v1/api-keys/{key_id}"
    return None


def handle(event, identity):
    from src.security.web_ingress import request_method, request_route, raw_body_bytes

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
        from src.api.routers.api_keys import ApiKeyCreateRequest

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
            "created_at": datetime.now(timezone.utc).isoformat(),
            "revoked": False,
            "first_party": True,
            "created_by": identity.email,
        }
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
            table.update_item(
                Key={"key_id": key_id},
                UpdateExpression="SET revoked = :yes",
                ConditionExpression="attribute_exists(key_id)",
                ExpressionAttributeValues={":yes": True},
            )
            emit(actor=identity.email, actor_type="user", action="api_key.revoked", details={"key_id": key_id})
            return _response(204)
        return _error(404, "not_found", "API key not found")
    return _error(405, "method_not_allowed", "Method not allowed")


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
        table = protected if record is not None else _table(legacy=True)
        allowed = consume_bucket_token(key_id, table_name=table.name, now=now, capacity=60, refill_per_second=1.0)
    except Exception as error:
        logger.warning("api key rate limit unavailable (exception_class=%s)", type(error).__name__)
        return True
    try:
        table.update_item(
            Key={"key_id": key_id},
            UpdateExpression="SET last_used = :now",
            ConditionExpression="attribute_exists(key_id) AND (attribute_not_exists(last_used) OR last_used < :cutoff)",
            ExpressionAttributeValues={":now": now.isoformat(), ":cutoff": (now - timedelta(seconds=60)).isoformat()},
        )
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") != "ConditionalCheckFailedException":
            logger.warning("api key usage update unavailable (exception_class=%s)", type(error).__name__)
    except Exception as error:
        logger.warning("api key usage update unavailable (exception_class=%s)", type(error).__name__)
    return allowed
