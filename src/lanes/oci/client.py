"""Signed OCI identity-domain SCIM client (lane-only; no shared entrypoint may import it).

Requests are signed per Oracle's "Request Signatures" (draft-cavage-http-signatures-08, rsa-sha256) with
``cryptography`` only; the ``oci`` SDK is deliberately not a dependency. PATCH signs the body headers
(content-length, content-type, x-content-sha256) like POST/PUT, as the public oci-python-sdk signer does.

Nothing here logs key material, signatures, emails, user ids, group ids, URLs or response bodies.

Membership PATCH semantics (TEST-domain probes, 2026-11-20): a repeat add and a remove of a non-member are both a
plain 200 with the group resource, so neither needs special handling. A 404 (resourceDoesNotExist) stays an error:
it can mean a nonexistent user id or a wrong group id.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import format_datetime

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

logger = logging.getLogger(__name__)

SOCKET_TIMEOUT_SECONDS = 4.0
MAX_429_ATTEMPTS = 3
# Both list calls use 100: full User resources are large and 500 per page risks the 4 MiB read cap.
PAGE_SIZE = 100
MEMBER_PAGE_SIZE = 100
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_PAGES = 200

_GENERIC_HEADERS = ["date", "(request-target)", "host"]
_BODY_HEADERS = ["content-length", "content-type", "x-content-sha256"]
_BODY_METHODS = {"put", "post", "patch"}
_SCIM_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
_PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"


@dataclass(frozen=True)
class OciCredentials:
    tenancy_ocid: str
    user_ocid: str
    fingerprint: str
    private_key: str = field(repr=False)
    domain_url: str


class OciApiError(Exception):
    def __init__(
        self, message: str, *, status: int | None = None, scim_type: str | None = None, retryable: bool = False
    ):
        super().__init__(message)
        self.status = status
        self.scim_type = scim_type
        self.retryable = retryable


class DeadlinePassed(Exception):
    """Raised before a send or a 429 retry when the lane deadline has passed."""


def _request_target(method: str, url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    return f"{method.lower()} {path}"


def signing_string(method: str, url: str, headers: dict, signed_header_names: list[str]) -> str:
    lowered = {k.lower(): v for k, v in headers.items()}
    lines = []
    for name in signed_header_names:
        if name == "(request-target)":
            lines.append(f"(request-target): {_request_target(method, url)}")
        else:
            lines.append(f"{name}: {lowered[name]}")
    return "\n".join(lines)


def sign_request(
    method: str, url: str, headers: dict, body: bytes | None, credentials: OciCredentials, *, now: datetime
) -> dict:
    out = {k.lower(): v for k, v in headers.items()}
    out["date"] = format_datetime(now.astimezone(timezone.utc), usegmt=True)
    out["host"] = urllib.parse.urlsplit(url).netloc
    names = list(_GENERIC_HEADERS)
    if method.lower() in _BODY_METHODS:
        payload = body or b""
        out["content-length"] = str(len(payload))
        out.setdefault("content-type", "application/json")
        out["x-content-sha256"] = base64.b64encode(hashlib.sha256(payload).digest()).decode()
        names += _BODY_HEADERS
    key = serialization.load_pem_private_key(credentials.private_key.encode(), password=None)
    signature = key.sign(signing_string(method, url, out, names).encode(), padding.PKCS1v15(), hashes.SHA256())
    key_id = f"{credentials.tenancy_ocid}/{credentials.user_ocid}/{credentials.fingerprint}"
    out["authorization"] = (
        f'Signature version="1",keyId="{key_id}",algorithm="rsa-sha256",'
        f'headers="{" ".join(names)}",signature="{base64.b64encode(signature).decode()}"'
    )
    return out


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _default_opener():
    return urllib.request.build_opener(_NoRedirect)


def _check_id(value: str) -> str:
    if not isinstance(value, str) or not _SCIM_ID.fullmatch(value):
        raise ValueError("malformed SCIM id")
    return value


def _retry_after(headers) -> float:
    try:
        raw = headers.get("Retry-After") if headers is not None else None
        return max(0.0, float(raw)) if raw is not None else 1.0
    except (TypeError, ValueError):
        return 1.0


def _scim_type(body: bytes) -> str | None:
    try:
        value = json.loads(body).get("scimType")
    except (ValueError, AttributeError):
        return None
    return value if isinstance(value, str) else None


class OciScimClient:
    def __init__(
        self,
        credentials: OciCredentials,
        *,
        deadline: float,
        opener=None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ):
        self._creds = credentials
        self._base = credentials.domain_url.rstrip("/")
        self._deadline = deadline
        self._opener = opener or _default_opener()
        self._sleep = sleep
        self._clock = clock

    def _send(self, method: str, path: str, body: dict | None = None) -> dict:
        url = self._base + path
        data = json.dumps(body, separators=(",", ":")).encode() if body is not None else None
        for attempt in range(1, MAX_429_ATTEMPTS + 1):
            remaining = self._deadline - self._clock()
            if remaining <= 0:
                raise DeadlinePassed("deadline passed before send")
            headers = sign_request(method, url, {}, data, self._creds, now=datetime.now(timezone.utc))
            req = urllib.request.Request(url, data=data, method=method, headers=headers)
            try:
                with self._opener.open(req, timeout=min(SOCKET_TIMEOUT_SECONDS, remaining)) as resp:
                    raw = resp.read(MAX_RESPONSE_BYTES)
            except urllib.error.HTTPError as exc:
                status = exc.code
                try:
                    err_body = exc.read(MAX_RESPONSE_BYTES)
                except Exception:  # noqa: BLE001 -- the status alone classifies the failure
                    err_body = b""
                if status == 429:
                    wait = _retry_after(exc.headers)
                    if attempt >= MAX_429_ATTEMPTS:
                        raise OciApiError("throttled", status=429, retryable=True) from None
                    if self._clock() + wait >= self._deadline:
                        raise DeadlinePassed("deadline would pass before 429 retry") from None
                    self._sleep(wait)
                    continue
                raise OciApiError(
                    f"identity domain returned {status}",
                    status=status,
                    scim_type=_scim_type(err_body),
                    retryable=status >= 500,
                ) from None
            except Exception as exc:  # noqa: BLE001 -- timeouts, URLError, TLS, resets, HTTPException, short reads
                raise OciApiError(f"identity domain unreachable ({type(exc).__name__})", retryable=True) from None
            if not raw:
                return {}
            try:
                parsed = json.loads(raw)
            except ValueError:
                raise OciApiError("identity domain returned a non-JSON body", retryable=True) from None
            if not isinstance(parsed, dict):
                raise OciApiError("identity domain returned an unexpected body", retryable=True)
            return parsed
        raise OciApiError("throttled", status=429, retryable=True)  # unreachable: loop always returns/raises

    def iter_users(self) -> Iterator[dict]:
        start = 1
        pinned: int | None = None
        for _ in range(MAX_PAGES):
            page = self._send("GET", f"/admin/v1/Users?count={PAGE_SIZE}&startIndex={start}")
            resources = page.get("Resources") or []
            total = page.get("totalResults")
            if isinstance(total, bool) or not isinstance(total, int) or total < 0:
                raise OciApiError("user listing returned no usable totalResults", retryable=True)
            if pinned is None:
                pinned = total
            elif total != pinned:
                raise OciApiError("user listing changed while paging", retryable=True)
            if not resources:
                if start - 1 == pinned:
                    return
                raise OciApiError("user listing ended before totalResults", retryable=True)
            yield from resources
            start += len(resources)
            if start - 1 >= pinned:
                if start - 1 == pinned:
                    return
                raise OciApiError("user listing returned more users than totalResults", retryable=True)
        raise OciApiError("user listing exceeded the page cap", retryable=True)

    def get_user(self, user_id: str) -> dict:
        return self._send("GET", f"/admin/v1/Users/{_check_id(user_id)}")

    def list_members(self, group_id: str) -> list[str]:
        """User ids in the group, via the paged Users filter (verified complete in TEST, 2026-11-20).

        The Groups GET with ``attributes=members`` ignores paging and may cap embedded members at scale, so it is
        not used. Advance by the Resources actually returned (the server may clamp ``count``); any page that makes
        no progress, or a ``totalResults`` that moves mid-walk, raises retryable so the caller sees an incomplete
        list rather than a partial one.
        """
        flt = urllib.parse.quote(f'groups.value eq "{_check_id(group_id)}"', safe="")
        ids: list[str] = []
        start = 1
        total: int | None = None
        max_pages = MAX_PAGES
        pages = 0
        seen: set[str] = set()
        while True:
            page = self._send("GET", f"/admin/v1/Users?filter={flt}&count={MEMBER_PAGE_SIZE}&startIndex={start}")
            pages += 1
            page_total = page.get("totalResults")
            resources = page.get("Resources") or []
            if isinstance(page_total, bool) or not isinstance(page_total, int) or page_total < 0:
                raise OciApiError("member listing returned no usable totalResults", retryable=True)
            if total is None:
                total = page_total
                per_page = page.get("itemsPerPage")
                if not isinstance(per_page, int) or isinstance(per_page, bool) or per_page < 1:
                    per_page = max(len(resources), 1)
                max_pages = min(MAX_PAGES, -(-total // per_page) + 2)
            elif page_total != total:
                raise OciApiError("member listing changed while paging", retryable=True)
            if not isinstance(resources, list) or any(not isinstance(r, dict) or not r.get("id") for r in resources):
                raise OciApiError("member listing returned a malformed page", retryable=True)
            if total == 0:
                if resources:
                    raise OciApiError("member listing is inconsistent with totalResults", retryable=True)
                return []
            if not resources:
                raise OciApiError("member listing ended before totalResults", retryable=True)
            for r in resources:
                if r["id"] in seen:  # overlapping pages could reach totalResults while a real member is missing
                    raise OciApiError("member listing returned a repeated user", retryable=True)
                seen.add(r["id"])
                ids.append(r["id"])
            start += len(resources)
            if len(ids) > total:
                raise OciApiError("member listing returned more users than totalResults", retryable=True)
            if len(ids) == total:
                return ids
            if pages >= max_pages:
                raise OciApiError("member listing exceeded the page cap", retryable=True)

    def add_member(self, group_id: str, user_id: str) -> None:
        op = {"op": "add", "path": "members", "value": [{"value": _check_id(user_id), "type": "User"}]}
        self._send("PATCH", f"/admin/v1/Groups/{_check_id(group_id)}", {"schemas": [_PATCH_SCHEMA], "Operations": [op]})

    def remove_member(self, group_id: str, user_id: str) -> bool:
        """Always True on 2xx: Oracle answers 200 for a non-member too, so removed vs already-absent is unknowable."""
        op = {"op": "remove", "path": f'members[value eq "{_check_id(user_id)}"]'}
        self._send("PATCH", f"/admin/v1/Groups/{_check_id(group_id)}", {"schemas": [_PATCH_SCHEMA], "Operations": [op]})
        return True
