"""Exchange a short-lived AWS lane identity for a tenant-scoped Entra app token."""

import json
import os
import time
from http.client import HTTPException
from threading import TIMEOUT_MAX, Lock
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, urlopen as _urlopen

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError

from src.lanes.azure.settings import TenantSettings

ARM_SCOPE = "https://management.azure.com/.default"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"
AUDIENCE = "api://AzureADTokenExchange"
SIGNING_ALGORITHM = "RS256"
DURATION_SECONDS = 300
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
REFRESH_MARGIN_SECONDS = 300

_TokenKey = tuple[str, str, str]
_cache: dict[_TokenKey, tuple[str, float]] = {}
_refresh_locks: dict[_TokenKey, Lock] = {}


class SignInFailed(Exception):
    def __init__(self, *, retryable: bool):
        super().__init__("Azure sign-in failed")
        self.retryable = retryable


class DeadlinePassed(Exception):
    pass


def reset_cache() -> None:
    _cache.clear()
    _refresh_locks.clear()


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise DeadlinePassed
    return remaining


def _sts_client():
    region = os.environ["AWS_REGION"]
    return boto3.client(
        "sts",
        region_name=region,
        endpoint_url=f"https://sts.{region}.amazonaws.com",
        config=BotoConfig(connect_timeout=1, read_timeout=3, retries={"max_attempts": 0}),
    )


def aws_identity_token(*, deadline: float) -> str:
    _remaining(deadline)
    try:
        response = _sts_client().get_web_identity_token(
            Audience=[AUDIENCE], SigningAlgorithm=SIGNING_ALGORITHM, DurationSeconds=DURATION_SECONDS
        )
    except ClientError as exc:
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
        code = exc.response.get("Error", {}).get("Code")
        raise SignInFailed(
            retryable=status >= 500 or status == 429 or code in {"Throttling", "ThrottlingException"}
        ) from None
    except BotoCoreError:
        raise SignInFailed(retryable=True) from None
    token = response.get("WebIdentityToken")
    if not isinstance(token, str) or not token:
        raise SignInFailed(retryable=True)
    return token


def bearer_token(tenant: TenantSettings, scope: str, *, deadline: float) -> str:
    key = (tenant.tenant_id, tenant.client_id, scope)
    # Parallel drift workers share a refresh, but each has its own deadline.
    lock = _refresh_locks.setdefault(key, Lock())
    if not lock.acquire(timeout=min(_remaining(deadline), TIMEOUT_MAX)):
        raise DeadlinePassed
    try:
        _remaining(deadline)
        cached = _cache.get(key)
        if cached and time.monotonic() < cached[1]:
            return cached[0]
        token, refresh_at = _exchange(tenant, scope, deadline=deadline)
        _cache[key] = (token, refresh_at)
        _remaining(deadline)
        return token
    finally:
        lock.release()


def _exchange(tenant: TenantSettings, scope: str, *, deadline: float) -> tuple[str, float]:
    form = urlencode(
        {
            "grant_type": "client_credentials",
            "client_id": tenant.client_id,
            "scope": scope,
            "client_assertion_type": ASSERTION_TYPE,
            "client_assertion": aws_identity_token(deadline=deadline),
        }
    )
    request = Request(
        f"https://login.microsoftonline.com/{tenant.tenant_id}/oauth2/v2.0/token",
        data=form.encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    started = time.monotonic()
    try:
        with _urlopen(request, timeout=min(5, _remaining(deadline))) as response:
            result = json.load(response)
    except HTTPError as exc:
        exc.close()
        raise SignInFailed(retryable=exc.code == 429 or exc.code >= 500) from None
    except (OSError, HTTPException, ValueError):
        raise SignInFailed(retryable=True) from None

    if not isinstance(result, dict):
        raise SignInFailed(retryable=True)
    token = result.get("access_token")
    lifetime = result.get("expires_in")
    if not isinstance(token, str) or not token or type(lifetime) is not int or lifetime <= 0:
        raise SignInFailed(retryable=True)
    return token, started + lifetime - REFRESH_MARGIN_SECONDS
