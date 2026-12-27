"""First-party administrator identity setup, served only at the trusted boundary."""

import json
import os
import secrets
import time
import urllib.request
from urllib.parse import urlencode, urlsplit

import boto3

from src.api.errors import error_body
from src.core import audit
from src.core.safe_url import require_https
from src.security.web_github import is_console_human

ROOT = "/v1/identity"
TEST_PREFIX = "setup."


def _issuers():
    return json.loads(os.environ.get("CONSOLE_OIDC_ISSUERS", "{}"))


def _read(slot):
    client = boto3.client("ssm")
    try:
        value = client.get_parameter(Name=f"{os.environ['CONSOLE_OIDC_PATH']}/{slot}", WithDecryption=True)
    except client.exceptions.ParameterNotFound:
        return None
    parameter = value["Parameter"]
    if parameter["Type"] != "SecureString":
        raise ValueError
    return json.loads(parameter["Value"])


def _save(slot, value):
    encoded = json.dumps(value, separators=(",", ":"))
    if len(encoded.encode()) > 4096:
        raise ValueError
    boto3.client("ssm").put_parameter(
        Name=f"{os.environ['CONSOLE_OIDC_PATH']}/{slot}", Value=encoded, Type="SecureString", Overwrite=True
    )


def _validate(broker):
    issuer = broker["issuer"]
    hosts = {urlsplit(issuer).hostname, *_issuers()[issuer]}
    for key in ("authorization_endpoint", "jwks_url", "token_endpoint"):
        endpoint = broker[key]
        url = urlsplit(require_https(endpoint))
        if url.netloc.lower() not in hosts or any(c in endpoint for c in ("?", "#", chr(92), "@")):
            raise ValueError


def active_broker(*, secret=False):
    """Only the OAuth exchange may request the secret. Never merge two different revisions."""
    if not _issuers():
        return None
    row = _read("active")
    if not row or row.get("reset"):
        return None
    broker = row["broker"]
    _validate(broker)
    if not secret:
        broker = {k: v for k, v in broker.items() if k != "client_secret"}
    return {**broker, "console_revision": row["revision"]}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError


def _discover(issuer):
    # The administrator selects an exact operator-approved URL. Never fetch a user-supplied host.
    if issuer not in _issuers():
        raise ValueError
    url = require_https(issuer.rstrip("/") + "/.well-known/openid-configuration")
    with urllib.request.build_opener(_NoRedirect()).open(url, timeout=5) as response:
        raw = response.read(131073)
    if len(raw) > 131072:
        raise ValueError
    doc = json.loads(raw)
    if doc["issuer"] != issuer or "RS256" not in doc["id_token_signing_alg_values_supported"]:
        raise ValueError
    if "client_secret_post" not in doc.get("token_endpoint_auth_methods_supported", ["client_secret_post"]):
        raise ValueError
    return doc


def _begin(body, actor, redirect_uri):
    from src.api.oauth.config import _oidc_config

    client_id, secret = body["client_id"], body["client_secret"]
    if not all(isinstance(x, str) and x.strip() and x == x.strip() and len(x) <= 1024 for x in (client_id, secret)):
        raise ValueError
    doc = _discover(body["issuer"])
    broker = _oidc_config(
        {**doc, "client_id": client_id, "email_claim": "email", "email_verified_claim": "email_verified"}
    )
    _validate(broker)
    state = TEST_PREFIX + secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    revision = secrets.token_hex(16)
    previous = (_read("active") or {}).get("revision")
    _save(
        "pending",
        {
            "actor": actor,
            "previous": previous,
            "expires": int(time.time()) + 600,
            "revision": revision,
            "state": state,
            "nonce": nonce,
            "broker": {**broker, "client_secret": secret},
        },
    )
    query = urlencode(
        dict(
            response_type="code",
            client_id=client_id,
            redirect_uri=redirect_uri,
            scope="openid email profile",
            state=state,
            nonce=nonce,
            prompt="login",
        )
    )
    return {"url": broker["authorization_endpoint"] + "?" + query, "revision": revision}


def finish_test(state, code):
    """A setup callback verifies the same administrator. It never issues a session or activates a provider."""
    from src.api.oauth.config import get_api_base_url
    from src.api.oauth.jumpcloud import exchange_code, verify_id_token

    pending = _read("pending")
    if (
        not pending
        or pending["expires"] <= time.time()
        or not pending.get("state")
        or not secrets.compare_digest(state, pending["state"])
    ):
        return False
    broker = pending["broker"]
    _validate(broker)
    tokens = exchange_code(code, broker=broker, redirect_uri=get_api_base_url() + "/oauth/callback")
    email = verify_id_token((tokens or {}).get("id_token"), broker=broker, nonce=pending["nonce"])
    if not email or email.strip().casefold() != pending["actor"].casefold():
        return False
    if (_read("pending") or {}).get("revision") != pending["revision"]:
        return False
    del pending["nonce"], pending["state"]
    pending["verified"] = True
    _save("pending", pending)
    return True


def _directory():
    from src.core.scim_store import list_group_records, list_user_records

    users = [
        {
            "id": row["scim_id"],
            "email": row.get("email"),
            "name": row.get("display_name"),
            "active": row.get("active") is True,
        }
        for row in list_user_records()
        if row.get("scim_id")
    ]
    groups = [
        {"id": row["scim_id"], "name": row.get("display_name"), "members": row.get("member_ids") or []}
        for row in list_group_records()
        if row.get("scim_id")
    ]
    return {"users": users, "groups": groups}


def _reply(status, body):
    return {
        "statusCode": status,
        "headers": {"content-type": "application/json", "cache-control": "no-store"},
        "body": json.dumps(body),
    }


def _error(status, message):
    return _reply(status, error_body("identity_setup_failed", message, "boundary"))


def handle(event, identity, path):
    from src.api.oauth.config import get_api_base_url, get_broker_public_config
    from src.security.web_ingress import raw_body_bytes, request_method

    if not is_console_human(identity) or not getattr(identity, "is_admin", False) or not identity.email:
        return _error(403, "A signed-in console administrator is required.")
    actor = identity.email
    method = request_method(event)
    try:
        if method == "GET" and path == ROOT + "/directory":
            return _reply(200, _directory())
        redirect = get_api_base_url() + "/oauth/callback"
        issuers = _issuers()
        if method == "GET" and path == ROOT:
            active = get_broker_public_config()
            pending = _read("pending") if issuers else None
            candidate = None
            if (
                pending
                and pending.get("actor") == actor
                and pending.get("expires", 0) > time.time()
                and pending.get("previous") == (_read("active") or {}).get("revision")
            ):
                candidate = {
                    "issuer": pending["broker"]["issuer"],
                    "client_id": pending["broker"]["client_id"],
                    "revision": pending["revision"],
                    "verified": pending.get("verified", False),
                }
            return _reply(
                200,
                {
                    "issuer": active["issuer"],
                    "client_id": active["client_id"],
                    "revision": active.get("console_revision"),
                    "issuers": sorted(issuers),
                    "redirect": redirect,
                    "pending": candidate,
                },
            )
        if not issuers or method != "POST":
            return _error(403, "Console-managed sign-in is disabled.")
        raw = raw_body_bytes(event)
        if len(raw) > 8192:
            raise ValueError
        body = json.loads(raw)
        if path == ROOT + "/test":
            return _reply(200, _begin(body, actor, redirect))
        if path not in (ROOT + "/activate", ROOT + "/reset"):
            return _error(404, "Unknown action.")
        current = active_broker()
        if body["current"] != (current or {}).get("console_revision"):
            return _error(409, "Settings changed. Refresh before continuing.")
        if path == ROOT + "/activate":
            pending = _read("pending")
            if (
                not pending
                or pending["previous"] != (_read("active") or {}).get("revision")
                or not pending.get("verified")
                or pending["actor"] != actor
                or (pending["revision"] != body["revision"] or pending["expires"] <= time.time())
            ):
                return _error(409, "Test sign-in again before activation.")
            _validate(pending["broker"])
            _save("active", {"broker": pending["broker"], "revision": pending["revision"], "actor": actor})
        else:
            if not current or body.get("confirm") != "RESTORE":
                raise ValueError
            _save("active", {"reset": True, "actor": actor, "revision": secrets.token_hex(16)})
        audit.emit("config.identity_changed", actor, "oauth_user", details={"operation": path.split("/")[-1]})
        return _reply(200, {"ok": True})
    except Exception:
        # Never echo request bodies, provider errors, credential material or directory data.
        return _error(
            400, "Identity operation failed. Check the approved issuer, discovery metadata and configuration."
        )
