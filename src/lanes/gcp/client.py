"""Keyless Google IAM / Resource Manager client for the GCP lane (lane-only).

Sign-in is three requests, none of which carries a stored key: a SigV4-signed ``GetCallerIdentity`` request built
with botocore (never sent to AWS; it is serialised into the STS subject token), the workload-identity exchange at
``sts.googleapis.com``, and ``generateAccessToken`` for the bot's service account. Transport rules are the OCI
client's. Shapes are the probe fixtures' (tests/lanes/gcp/fixtures/google); ``sts_token.json`` is synthetic.

Every Google refusal is HTTP 400 INVALID_ARGUMENT with no ErrorInfo reason, so refusals are classified by the
stable leading phrase of the message. The message carries member addresses, so it is never kept on the error or
logged. Nothing here logs a token, member, email, binding or access list.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

SOCKET_TIMEOUT_SECONDS = 4.0
MAX_429_ATTEMPTS = 3
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
MAX_PAGES = 200
TOKEN_REFRESH_MARGIN_SECONDS = 300
PAGE_SIZE = 500
POLICY_VERSION = 3
TOKEN_LIFETIME_SECONDS = 3600

_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
_STS_URL = "https://sts.googleapis.com/v1/token"
_IAMCREDENTIALS = "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/"
_RESOURCE_MANAGER = "https://cloudresourcemanager.googleapis.com/v3"
_PROJECT_ID = re.compile(r"[a-z][a-z0-9-]{4,28}[a-z0-9]")

#: (access token, wall-clock expiry epoch). One cache per lane container. Wall clock, not monotonic: a frozen
#: Lambda container's monotonic clock is not a reliable reference.
_TOKEN: tuple[str, float] | None = None
_wall: Callable[[], float] = time.time


class GcpApiError(Exception):
    def __init__(
        self,
        message: str = "",
        *,
        status: int | None = None,
        reason: str | None = None,
        retryable: bool = False,
        refusal: str | None = None,
    ):
        super().__init__(message)
        self.status = status
        self.reason = reason
        self.retryable = retryable
        self.refusal = refusal


class EtagConflict(GcpApiError):
    """The policy changed between the read and the write (HTTP 409/412 on setIamPolicy)."""


class DeadlinePassed(Exception):
    """The call's deadline passed before a request could start."""


# Leading phrases recorded by probes P2-P7 (README table); the domain-restricted one is synthetic.
_REFUSAL_PHRASES = (
    (re.compile(r"^user .+ does not exist\."), "user_not_found"),
    (re.compile(r"^role .+ is not supported for this resource\."), "role_refused"),
    (re.compile(r"conditions can't be set on primitive roles"), "role_refused"),
    (
        re.compile(r"^the number of the bindings with same role, same member and different condition is over max"),
        "binding_limit",
    ),
    (re.compile(r"do not belong to a permitted customer"), "member_refused"),
)


def _classify(status: int, message: str) -> str | None:
    if status != 400:
        return None
    lowered = message.strip().lower()
    for pattern, code in _REFUSAL_PHRASES:
        if pattern.search(lowered):
            return code
    return None


def refusal_for(error: GcpApiError) -> str | None:
    """A definite add refusal code for a Google error, or None (an unrecognised 4xx is never a refusal)."""
    return error.refusal


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _default_opener():
    return urllib.request.build_opener(_NoRedirect)


def _aws_credentials():
    import botocore.session

    return botocore.session.get_session().get_credentials()


def aws_subject_token(audience: str) -> str:
    """The STS subject token: a SigV4-signed GetCallerIdentity request, URL-encoded JSON (Google's documented shape)."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest

    credentials = _aws_credentials()
    if credentials is None:
        raise GcpApiError("no AWS credentials to sign the identity request")
    region = os.environ.get("AWS_REGION") or "us-east-1"
    host = f"sts.{region}.amazonaws.com"
    url = f"https://{host}/?Action=GetCallerIdentity&Version=2011-06-15"
    request = AWSRequest(method="POST", url=url, headers={"Host": host, "x-goog-cloud-target-resource": audience})
    SigV4Auth(credentials.get_frozen_credentials(), "sts", region).add_auth(request)
    headers = [{"key": k, "value": v} for k, v in request.headers.items()]
    return urllib.parse.quote(
        json.dumps({"url": url, "method": "POST", "headers": headers}, separators=(",", ":")), safe=""
    )


def _retry_after(headers) -> float:
    try:
        raw = headers.get("Retry-After") if headers is not None else None
        return max(0.0, float(raw)) if raw is not None else 1.0
    except (TypeError, ValueError):
        return 1.0


def _error_fields(body: bytes) -> tuple[str, str | None]:
    """(message, reason) from a Google error body; reason is ErrorInfo.reason, else the status string."""
    try:
        error = json.loads(body).get("error")
    except (ValueError, AttributeError):
        return "", None
    if not isinstance(error, dict):
        return "", None
    message = error.get("message")
    reason = None
    for detail in error.get("details") or []:
        if isinstance(detail, dict) and isinstance(detail.get("reason"), str):
            reason = detail["reason"]
            break
    if reason is None and isinstance(error.get("status"), str):
        reason = error["status"]
    return message if isinstance(message, str) else "", reason


def _log_reason(reason: str | None) -> str:
    if not reason:
        return "none"
    return re.sub(r"[^A-Za-z0-9_.-]", "?", reason)[:64]


def _check_project(project_id: str) -> str:
    if not isinstance(project_id, str) or _PROJECT_ID.fullmatch(project_id) is None:
        raise ValueError("malformed project id")
    return project_id


class GcpClient:
    def __init__(
        self,
        settings,
        *,
        deadline: float,
        opener=None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
        signer: Callable[[str], str] | None = None,
    ):
        self.settings = settings
        self.deadline = deadline
        self._opener = opener or _default_opener()
        self._clock = clock
        self._sleep = sleep
        self._signer = signer or aws_subject_token

    def _send(
        self,
        method: str,
        url: str,
        body: dict | None = None,
        *,
        token: str | None = None,
        log_unclassified: bool = True,
    ) -> dict:
        data = json.dumps(body, separators=(",", ":")).encode() if body is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        if token:
            headers["Authorization"] = "Bearer " + token
        for attempt in range(1, MAX_429_ATTEMPTS + 1):
            remaining = self.deadline - self._clock()
            if remaining <= 0:
                raise DeadlinePassed("deadline passed before send")
            req = urllib.request.Request(url, data=data, method=method, headers=headers)
            try:
                with self._opener.open(req, timeout=min(SOCKET_TIMEOUT_SECONDS, remaining)) as resp:
                    raw = resp.read(MAX_RESPONSE_BYTES + 1)
            except urllib.error.HTTPError as exc:
                status = exc.code
                try:
                    err_body = exc.read(MAX_RESPONSE_BYTES)
                except Exception:  # noqa: BLE001 -- the status alone classifies the failure
                    err_body = b""
                if status == 429:
                    wait = _retry_after(exc.headers)
                    if attempt >= MAX_429_ATTEMPTS:
                        raise GcpApiError("throttled", status=429, retryable=True) from None
                    if self._clock() + wait >= self.deadline:
                        raise DeadlinePassed("deadline would pass before 429 retry") from None
                    self._sleep(wait)
                    continue
                message, reason = _error_fields(err_body)
                if status in (409, 412):
                    raise EtagConflict(f"google returned {status}", status=status, reason=reason) from None
                refusal = _classify(status, message)
                if log_unclassified and status == 400 and refusal is None:
                    # Status, sanitised reason and method only: never the message text or the URL.
                    logger.warning(
                        "lane.gcp.unclassified_refusal status=%d reason=%s method=%s",
                        status,
                        _log_reason(reason),
                        method,
                    )
                raise GcpApiError(
                    f"google returned {status}",
                    status=status,
                    reason=reason,
                    retryable=status >= 500,
                    refusal=refusal,
                ) from None
            except Exception as exc:  # noqa: BLE001 -- timeouts, URLError, TLS, resets, HTTPException, short reads
                raise GcpApiError(f"google unreachable ({type(exc).__name__})", retryable=True) from None
            if len(raw) > MAX_RESPONSE_BYTES:
                raise GcpApiError("google response too large", retryable=True)
            if not raw:
                return {}
            try:
                parsed = json.loads(raw)
            except ValueError:
                raise GcpApiError("google returned a non-JSON body", retryable=True) from None
            if not isinstance(parsed, dict):
                raise GcpApiError("google returned an unexpected body", retryable=True)
            return parsed
        raise GcpApiError("throttled", status=429, retryable=True)  # unreachable: the loop returns or raises

    def _token(self) -> str:
        global _TOKEN
        cached = _TOKEN
        if cached is not None and _wall() < cached[1] - TOKEN_REFRESH_MARGIN_SECONDS:
            return cached[0]
        audience = self.settings.audience
        try:
            subject = self._signer(audience)
        except GcpApiError:
            raise
        except Exception as exc:  # noqa: BLE001 -- botocore signing failures never carry a retry
            raise GcpApiError(f"could not sign the identity request ({type(exc).__name__})") from None
        federated = self._send(
            "POST",
            _STS_URL,
            {
                "audience": audience,
                "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
                "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
                "scope": _SCOPE,
                "subjectToken": subject,
                "subjectTokenType": "urn:ietf:params:aws:token-type:aws4_request",
            },
            log_unclassified=False,
        ).get("access_token")
        if not isinstance(federated, str) or not federated:
            raise GcpApiError("token exchange returned no access token")
        issued = self._send(
            "POST",
            f"{_IAMCREDENTIALS}{self.settings.service_account}:generateAccessToken",
            {"lifetime": f"{TOKEN_LIFETIME_SECONDS}s", "scope": [_SCOPE]},
            token=federated,
            log_unclassified=False,
        )
        access, expire = issued.get("accessToken"), issued.get("expireTime")
        if not isinstance(access, str) or not access or not isinstance(expire, str):
            raise GcpApiError("impersonation returned no access token")
        try:
            expires_at = datetime.fromisoformat(expire.replace("Z", "+00:00")).astimezone(timezone.utc).timestamp()
        except ValueError:
            raise GcpApiError("impersonation returned a malformed expiry") from None
        _TOKEN = (access, expires_at)
        return access

    def _call(self, method: str, url: str, body: dict | None = None) -> dict:
        global _TOKEN
        try:
            return self._send(method, url, body, token=self._token())
        except GcpApiError as exc:
            if exc.status != 401:
                raise
        # A 401 on a cached token (revoked, or stale after a freeze): refetch once; a second 401 is final.
        _TOKEN = None
        try:
            return self._send(method, url, body, token=self._token())
        except GcpApiError as exc:
            if exc.status == 401:
                _TOKEN = None
            raise

    def get_policy(self, project_id: str) -> dict:
        url = f"{_RESOURCE_MANAGER}/projects/{_check_project(project_id)}:getIamPolicy"
        return self._call("POST", url, {"options": {"requestedPolicyVersion": POLICY_VERSION}})

    def set_policy(self, project_id: str, policy: dict) -> dict:
        """Replace the policy; returns the stored policy."""
        url = f"{_RESOURCE_MANAGER}/projects/{_check_project(project_id)}:setIamPolicy"
        body = {"policy": {**policy, "version": POLICY_VERSION}, "updateMask": "bindings,etag"}
        return self._call("POST", url, body)

    def _pages(self, path: str, key: str):
        token: str | None = None
        seen: set[str] = set()
        for _ in range(MAX_PAGES):
            query = {"pageSize": PAGE_SIZE, **({"pageToken": token} if token else {})}
            page = self._call("GET", f"{_RESOURCE_MANAGER}/{path}?{urllib.parse.urlencode(query)}")
            items = page.get(key) or []
            if not isinstance(items, list) or any(not isinstance(i, dict) for i in items):
                raise GcpApiError("listing returned a malformed page")
            yield from items
            token = page.get("nextPageToken")
            if not token:
                return
            if not isinstance(token, str) or token in seen:
                raise GcpApiError("listing returned a repeated or malformed page token")
            seen.add(token)
        raise GcpApiError("listing exceeded the page cap")

    def list_projects(self) -> list[dict]:
        """Active projects: ``project_id``, ``display_name``, ``project_number``, ``parent`` ("folders/ID" or
        "organizations/ID")."""
        out = []
        for p in self._pages("projects:search", "projects"):
            if p.get("state") != "ACTIVE" or not isinstance(p.get("parent"), str):
                continue  # a project with no parent cannot be in the organization
            project_id, name = p.get("projectId"), p.get("name")
            if not isinstance(project_id, str) or not isinstance(name, str):
                raise GcpApiError("project listing returned a malformed entry")
            out.append(
                {
                    "project_id": project_id,
                    "display_name": p.get("displayName") or project_id,
                    "project_number": name.removeprefix("projects/"),
                    "parent": p["parent"],
                }
            )
        return out

    def list_folders(self) -> dict[str, str]:
        """Folder id -> parent resource name ("folders/ID" or "organizations/ID")."""
        out: dict[str, str] = {}
        for f in self._pages("folders:search", "folders"):
            name, parent = f.get("name"), f.get("parent")
            if not isinstance(name, str) or not name.startswith("folders/") or not isinstance(parent, str):
                raise GcpApiError("folder listing returned a malformed entry")
            out[name.removeprefix("folders/")] = parent
        return out
