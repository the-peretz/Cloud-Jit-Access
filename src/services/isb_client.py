"""Signed client for the Innovation Sandbox on AWS (ISB) leases API.

Written against ISB v1.3.6 (source/api-model/src/main/smithy/{leases,common}.smithy,
source/common/data/encoding.ts, source/lambdas/api/leases/src/smithy/lease-operations.ts).

AMBIGUITY IS THE CENTRAL INVARIANT. ``RequestLease`` is not idempotent: a retry creates a second
lease, and a timeout says nothing about whether the first one exists. So a timeout, a 5xx, a 429, a
connection error, a redirect (never followed), or a 2xx whose body is not a well-formed JSend lease
all raise ``IsbError("unavailable")``, and nothing here ever retries. Only a definite 4xx is
``rejected``/``not_found``/``pool_empty``. A request that NEVER LEFT the process (the role could not be assumed, the
target is not the pinned host) is ``not_sent``, a different thing from "sent, outcome unknown": it is safe to try
again, and ``ensure_credentials`` lets a caller find out before it commits to a call it must not repeat.
Callers recover from an ambiguous POST through ``find_by_correlation`` (the ``cab-lease:<lease_id>`` tag the bot
puts in ``comments``).

OPEN [V3] ASSUMPTIONS (Phase 0 must confirm each against a live ISB; each is isolated below):

* ``POOL_EMPTY_STATUS`` / ``POOL_EMPTY_MESSAGE`` / ``is_pool_empty_response``: ISB's own source maps
  ``NoAccountsAvailableError`` to 409 "No accounts are available to lease.".
* ``CORRELATION_PATTERN`` / ``parse_correlation``: ``comments`` round-trips unchanged on
  GetLease/ListLeases (the Smithy ``Lease`` output carries ``comments``).
* ``STATUS_END_REASON``: which ``end_reason`` each ended ISB status becomes (the four statuses with no
  obvious equivalent are ApprovalDenied, ManuallyTerminated, AccountQuarantined, Ejected).
* ``_wire_email``: the casing ISB stores/filters ``userEmail`` by (it persists IDC's own casing). The correlation
  lookup never uses the filter (it lists everything and matches locally), which needs list-all permission.
* The M2M caller must hold an ISB Admin/Manager group to request a lease on behalf of a user.

Nothing secret is logged: not credentials, not the ExternalId, not a URL (it carries an email), not a
response body (``HTTPError.__str__`` embeds the URL, so it is never formatted either).
"""

from __future__ import annotations

import base64
import json
import logging
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Literal, TypedDict

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.credentials import Credentials

from src.config import _get_ssm_secret
from src.services.dynamo import get_config_value

logger = logging.getLogger(__name__)

REQUEST_TIMEOUT_SECONDS = 10
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
LIST_PAGE_SIZE = 100
MAX_LIST_PAGES = 200

ASSUME_ROLE_SESSION_NAME = "cab-isb-client"
ASSUME_ROLE_DURATION_SECONDS = 900
CREDENTIAL_REFRESH_MARGIN_SECONDS = 120

#: The terraform seed value of aws_ssm_parameter.isb_external_id; never a real ExternalId.
EXTERNAL_ID_PLACEHOLDER = "REPLACE_ME_OUT_OF_BAND"

# [V3] The pool-empty matcher. lease-operations.ts: NoAccountsAvailableError -> HTTP 409 with
# data.errors[0].message "No accounts are available to lease.". The other 409 on RequestLease
# (MaxNumberOfLeasesExceededError) has a different message and is a plain rejection.
POOL_EMPTY_STATUS = 409
POOL_EMPTY_MESSAGE = "No accounts are available to lease."

# [V3] The correlation tag the bot puts in `comments` (FreeTextSchema: a string of at most 1000 chars).
CORRELATION_PREFIX = "cab-lease:"
CORRELATION_PATTERN = re.compile(r"cab-lease:[A-Za-z0-9._-]{1,128}")

_EXECUTE_API_HOST = re.compile(r"[A-Za-z0-9-]+\.execute-api\.([a-z0-9-]+)\.amazonaws\.com")
#: LeaseId in leases.smithy: ``@pattern("^[A-Za-z0-9_-]+$")`` (base64url, no padding).
_LEASE_ID = re.compile(r"[A-Za-z0-9_-]+")

IsbErrorCode = Literal[
    "pool_empty", "rejected", "not_found", "unavailable", "unknown_status", "not_sent", "unauthorized"
]
StatusClass = Literal["pending", "active", "frozen", "ended"]

# [V3] The twelve values of `enum LeaseStatus` (leases.smithy v1.3.6), mapped to the four status classes.
STATUS_CLASS: dict[str, str] = {
    "PendingApproval": "pending",
    "Provisioning": "pending",
    "Active": "active",
    "Frozen": "frozen",
    "ApprovalDenied": "ended",
    "Expired": "ended",
    "BudgetExceeded": "ended",
    "ManuallyTerminated": "ended",
    "UserTerminated": "ended",
    "AccountQuarantined": "ended",
    "Ejected": "ended",
    "ProvisioningFailed": "ended",
}

# [V3] Why an ended lease ended, in the lease lane's own vocabulary. ``provisioning_failed`` is the one
# that makes the bot's lease ``failed`` rather than ``ended``.
STATUS_END_REASON: dict[str, str] = {
    "Expired": "expired",
    "BudgetExceeded": "budget_exceeded",
    "UserTerminated": "terminated",
    "ManuallyTerminated": "admin",
    "ApprovalDenied": "admin",
    "AccountQuarantined": "admin",
    "Ejected": "admin",
    "ProvisioningFailed": "provisioning_failed",
}


class IsbError(Exception):
    """A failed ISB call. ``code`` is the contract; ``http_status`` is for diagnostics only.

    The message never carries a URL, a body, or a credential.
    """

    def __init__(self, code: IsbErrorCode, detail: str = "", *, http_status: int | None = None) -> None:
        self.code = code
        self.detail = detail
        self.http_status = http_status
        super().__init__(f"{code}: {detail}" if detail else code)


class IsbLease(TypedDict):
    isb_lease_id: str
    user_email: str  # casefolded
    status_class: StatusClass
    isb_status: str
    end_reason: str | None
    account_id: str | None
    expires_at: str | None
    total_cost_usd: Decimal | None
    correlation: str | None  # the whole `cab-lease:<lease_id>` tag found in `comments`, else None


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disables redirect following outright (copied from src/github_jit/client.py).

    Returning ``None`` from ``redirect_request`` makes urllib raise the 3xx as an ``HTTPError``, so the
    SigV4 headers can never be replayed to a redirect target.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # urllib's fixed signature
        return None


def derive_lease_id(user_email: str, uuid: str) -> str:
    """ISB's ``leaseId`` for a lease: ``base64url(JSON.stringify({userEmail, uuid}))``, no padding.

    Confirmed in ISB's own source at v1.3.6: encoding.ts ``base64EncodeCompositeKey`` and
    lease-operations.ts, which builds every ``leaseId`` as ``{userEmail: lease.userEmail, uuid: lease.uuid}``.
    ``RequestLease``/``UpdateLease`` return no ``leaseId`` (leases.smithy), so this is the only way to get one
    without a list call. ``user_email`` must be exactly what ISB returned: casefolding changes the id.
    """
    compact = json.dumps({"userEmail": user_email, "uuid": uuid}, separators=(",", ":"), ensure_ascii=False)
    return base64.urlsafe_b64encode(compact.encode("utf-8")).decode("ascii").rstrip("=")


def parse_correlation(comments: Any) -> str | None:
    """The ``cab-lease:<id>`` tag when the WHOLE comment is that tag, else None."""
    if not isinstance(comments, str):
        return None
    text = comments.strip()
    return text if CORRELATION_PATTERN.fullmatch(text) else None


def is_pool_empty_response(http_status: int, messages: list[str]) -> bool:
    """[V3] Whether a RequestLease error response means "no account is available"."""
    return http_status == POOL_EMPTY_STATUS and any(m.strip() == POOL_EMPTY_MESSAGE for m in messages)


def _refuse_constant(name: str):
    """``json.loads`` hook: NaN and the infinities are not JSON, and a Decimal NaN fails far from here (in boto3)."""
    raise ValueError(f"{name} is not valid JSON")


def _wire_email(email: str) -> str:
    """[V3] The email as sent to ISB (body and ``userEmail`` filter). ISB stores IDC's own casing, so this
    does NOT casefold; the one caller (``provision``) passes the bot's casefolded ``holder_email`` (spec F5), and
    every read is compared casefolded. Phase 0 must test a mixed-case Identity Center user."""
    return email.strip()


def _error_messages(body: Any) -> list[str]:
    messages: list[str] = []
    if isinstance(body, dict):
        if isinstance(body.get("message"), str):
            messages.append(body["message"])
        data = body.get("data")
        errors = data.get("errors") if isinstance(data, dict) else None
        if isinstance(errors, list):
            messages.extend(e["message"] for e in errors if isinstance(e, dict) and isinstance(e.get("message"), str))
    return messages


def _parse_base_url(base_url: str) -> tuple[str, str, str]:
    """(origin, path prefix, region) for a trusted base URL, or IsbError("unavailable")."""
    try:
        parts = urllib.parse.urlsplit(base_url)
        hostname = parts.hostname
        port = parts.port
    except ValueError:
        raise IsbError("unavailable", "isb_api_url is malformed") from None
    if (
        parts.scheme != "https"
        or not hostname
        or "@" in parts.netloc
        or port is not None
        or parts.query
        or parts.fragment
    ):
        raise IsbError("unavailable", "isb_api_url must be a bare https URL")
    match = _EXECUTE_API_HOST.fullmatch(hostname)
    if not match:
        raise IsbError("unavailable", "isb_api_url host is not an execute-api host")
    return f"https://{hostname}", parts.path.rstrip("/"), match.group(1)


class IsbClient:
    def __init__(
        self,
        *,
        base_url: str,
        role_arn: str,
        external_id: str,
        opener: Callable[[urllib.request.Request, float], Any] | None = None,
        sts_client: Any = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._origin, self._path_prefix, self._region = _parse_base_url(base_url)
        self._host = urllib.parse.urlsplit(self._origin).hostname
        if not role_arn or not external_id or not external_id.strip():
            raise IsbError("unavailable", "role arn and external id are required")
        self._role_arn = role_arn
        self._external_id = external_id
        self._opener = opener or self._build_default_opener()
        self._sts = sts_client
        self._clock = clock
        self._credentials: Credentials | None = None
        self._credentials_valid_until = 0.0
        self._lock = threading.Lock()

    @classmethod
    def from_config(cls) -> IsbClient:
        """Build from CloudAccess-Config and SSM. Fails closed: any missing piece is ``unavailable``."""
        try:
            base_url = get_config_value("isb_api_url")
            role_arn = get_config_value("isb_m2m_role_arn")
        except Exception as exc:  # noqa: BLE001 -- a config read failure must fail closed, not leak
            logger.error("isb.config_error exception_class=%s", type(exc).__name__)
            raise IsbError("unavailable", "isb config unreadable") from None
        if not isinstance(base_url, str) or not base_url or not isinstance(role_arn, str) or not role_arn:
            raise IsbError("unavailable", "isb_api_url or isb_m2m_role_arn is not configured")
        try:
            external_id = _get_ssm_secret("SSM_ISB_EXTERNAL_ID", "ISB_EXTERNAL_ID")
        except Exception as exc:  # noqa: BLE001 -- KeyError, ClientError, anything: fail closed
            logger.error("isb.external_id_error exception_class=%s", type(exc).__name__)
            raise IsbError("unavailable", "isb external id unreadable") from None
        if not isinstance(external_id, str) or not external_id.strip() or external_id == EXTERNAL_ID_PLACEHOLDER:
            raise IsbError("unavailable", "isb external id is not set")
        return cls(base_url=base_url, role_arn=role_arn, external_id=external_id)

    def __repr__(self) -> str:
        return f"IsbClient(host={self._host!r})"

    # -- transport ---------------------------------------------------------------------------------

    @staticmethod
    def default_opener_handlers() -> list[Any]:
        """The handler chain the production opener is built from, exposed so the redirect suppression
        can be asserted without a network call."""
        return list(urllib.request.build_opener(_NoRedirectHandler).handlers)

    @staticmethod
    def _build_default_opener() -> Callable[[urllib.request.Request, float], Any]:
        opener = urllib.request.build_opener(_NoRedirectHandler)
        return lambda request, timeout: opener.open(request, timeout=timeout)

    def ensure_credentials(self) -> None:
        """Assume the ISB role now (cached for the 13 minutes that follow), so a caller about to make a call that
        must not be repeated can find out BEFORE it commits to it that the request can be sent at all."""
        self._get_credentials()

    def _get_credentials(self) -> Credentials:
        with self._lock:
            now = self._clock()
            if self._credentials is not None and now < self._credentials_valid_until:
                return self._credentials
            try:
                sts = self._sts or boto3.client(
                    "sts",
                    region_name=self._region,
                    config=Config(
                        connect_timeout=2, read_timeout=5, retries={"mode": "standard", "total_max_attempts": 2}
                    ),
                )
                issued = sts.assume_role(
                    RoleArn=self._role_arn,
                    RoleSessionName=ASSUME_ROLE_SESSION_NAME,
                    ExternalId=self._external_id,
                    DurationSeconds=ASSUME_ROLE_DURATION_SECONDS,
                )["Credentials"]
                credentials = Credentials(issued["AccessKeyId"], issued["SecretAccessKey"], issued["SessionToken"])
            except Exception as exc:  # noqa: BLE001 -- never let AWS text (it can embed the role ARN) escape
                logger.error("isb.assume_role_error exception_class=%s", type(exc).__name__)
                raise IsbError("not_sent", "could not assume the ISB role") from None
            self._credentials = credentials
            self._credentials_valid_until = now + ASSUME_ROLE_DURATION_SECONDS - CREDENTIAL_REFRESH_MARGIN_SECONDS
            return credentials

    def _url(self, path: str, query: dict[str, str] | None) -> str:
        url = f"{self._origin}{self._path_prefix}{path}"
        if query:
            pairs = sorted((k, v) for k, v in query.items())
            # Sign exactly what is sent: botocore canonicalises the query verbatim from the URL.
            url += "?" + "&".join(
                f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}" for k, v in pairs
            )
        return url

    def _call(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
        operation: str,
        pool_empty_check: bool = False,
    ) -> dict[str, Any]:
        """One signed call; returns the JSend ``data`` object. Never retries."""
        url = self._url(path, query)
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https" or parts.hostname != self._host or parts.port is not None:
            raise IsbError("not_sent", "request target is not the configured ISB host")
        payload = json.dumps(body, separators=(",", ":")).encode() if body is not None else None
        headers = {"Content-Type": "application/json"} if payload is not None else {}
        aws_request = AWSRequest(method=method, url=url, data=payload, headers=headers)
        SigV4Auth(self._get_credentials(), "execute-api", self._region).add_auth(aws_request)
        request = urllib.request.Request(  # noqa: S310 -- scheme and host are pinned above
            url, data=payload, headers=dict(aws_request.headers.items()), method=method
        )

        status, raw = self._send(request, operation)
        parsed = self._parse_json(raw)
        if 200 <= status < 300:
            return self._unwrap_success(parsed, operation, status)
        raise self._classify(status, parsed, operation, pool_empty_check)

    def _send(self, request: urllib.request.Request, operation: str) -> tuple[int, bytes]:
        try:
            response = self._opener(request, REQUEST_TIMEOUT_SECONDS)
            try:
                return int(response.status), response.read(MAX_RESPONSE_BYTES + 1)
            finally:
                _close(response)
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, exc.read(MAX_RESPONSE_BYTES + 1)
            except Exception:  # noqa: BLE001 -- the status alone classifies the failure
                return exc.code, b""
            finally:
                _close(exc)
        except Exception as exc:  # noqa: BLE001 -- timeouts, URLError, TLS, resets, short reads: all ambiguous
            logger.warning("isb.request_failed op=%s exception_class=%s", operation, type(exc).__name__)
            raise IsbError("unavailable", f"{operation} transport failure") from None

    @staticmethod
    def _parse_json(raw: bytes) -> Any:
        if not raw or len(raw) > MAX_RESPONSE_BYTES:
            return None
        try:
            return json.loads(raw, parse_float=Decimal, parse_constant=_refuse_constant)
        except ValueError:
            return None

    @staticmethod
    def _unwrap_success(parsed: Any, operation: str, status: int) -> dict[str, Any]:
        if (
            not isinstance(parsed, dict)
            or parsed.get("status") != "success"
            or not isinstance(parsed.get("data"), dict)
        ):
            logger.warning("isb.malformed_success op=%s http_status=%s", operation, status)
            raise IsbError("unavailable", f"{operation} returned a malformed response", http_status=status)
        return parsed["data"]

    @staticmethod
    def _classify(status: int, parsed: Any, operation: str, pool_empty_check: bool) -> IsbError:
        logger.warning("isb.request_rejected op=%s http_status=%s", operation, status)
        if pool_empty_check and is_pool_empty_response(status, _error_messages(parsed)):
            return IsbError("pool_empty", http_status=status)
        if status == 404:
            return IsbError("not_found", http_status=status)
        if status in (408, 429) or not 400 <= status < 500:
            # Retryable or ambiguous: 3xx (never followed), 5xx, and rate limits. A rate limit is "not accepted",
            # but treating it as definite would fail a lease that a correlation lookup would simply retry.
            return IsbError("unavailable", http_status=status)
        return IsbError("rejected", http_status=status)

    # -- operations --------------------------------------------------------------------------------

    def request_lease(self, *, user_email: str, template_id: str, correlation: str) -> IsbLease:
        """POST /leases. NOT idempotent: never retry an ``unavailable`` result, look it up by correlation.

        An ``unknown_status`` (or any malformed 2xx) from here means the lease EXISTS but the caller has no id:
        recover it through ``find_by_correlation``, never treat it as a rejection.
        """
        if not CORRELATION_PATTERN.fullmatch(correlation or ""):
            raise IsbError("rejected", "correlation must be a cab-lease: tag")
        try:
            data = self._call(
                "POST",
                "/leases",
                body={"leaseTemplateUuid": template_id, "userEmail": _wire_email(user_email), "comments": correlation},
                operation="request_lease",
                pool_empty_check=True,
            )
        except IsbError as error:
            if error.code == "not_found":
                # A missing route or template: nothing was created. Ambiguity is for a request that may have landed.
                raise IsbError("rejected", "the lease request target was not found", http_status=404) from None
            raise
        return _lease_from_wire(data, derive_id=True)

    def get_lease(self, isb_lease_id: str) -> IsbLease:
        data = self._call("GET", f"/leases/{_checked_lease_id(isb_lease_id)}", operation="get_lease")
        return _lease_from_wire(data, derive_id=False)

    def list_leases(self, *, user_email: str | None = None) -> list[IsbLease]:
        leases: list[IsbLease] = []
        token: str | None = None
        seen: set[str] = set()
        for _ in range(MAX_LIST_PAGES):
            query = {"maxResults": str(LIST_PAGE_SIZE)}
            if user_email is not None:
                query["userEmail"] = _wire_email(user_email)
            if token is not None:
                query["pageIdentifier"] = token
            data = self._call("GET", "/leases", query=query, operation="list_leases")
            rows = data.get("result")
            if not isinstance(rows, list):
                raise IsbError("unavailable", "list_leases returned a malformed response")
            if data.get("error"):
                # utils.ts parseResults: a stored row that fails ISB's own schema is DROPPED from `result` and
                # reported only in this string ("N invalid records found: ..."). The page is incomplete, so a
                # partial list must never come back: it could hide a duplicate or fake an empty result.
                raise IsbError("unavailable", "list_leases dropped rows that failed ISB validation")
            for row in rows:
                if not isinstance(row, dict):
                    raise IsbError("unavailable", "list_leases returned a malformed row")
                leases.append(_lease_from_wire(row, derive_id=False))
            token = data.get("nextPageIdentifier")
            if not token:
                break
            if not isinstance(token, str) or token in seen:
                raise IsbError("unavailable", "list_leases pagination did not advance")
            seen.add(token)
        else:
            raise IsbError("unavailable", "list_leases exceeded its page budget")
        if user_email is not None:
            wanted = user_email.strip().casefold()
            leases = [lease for lease in leases if lease["user_email"] == wanted]
        return leases

    def find_by_correlation(self, *, user_email: str, correlation: str) -> list[IsbLease]:
        """Every lease of ``user_email`` whose comments are exactly ``correlation``. More than one means a
        duplicate POST got through: the caller must alert, not pick one.

        Lists WITHOUT ISB's ``userEmail`` filter: it is an exact-case DynamoDB key match and ISB stores IDC's own
        casing, so a casefolded filter would return a false empty and the caller would POST a duplicate. Matching
        is local, on the casefolded email and the tag. Needs the M2M role to be allowed to list all leases [V3].
        """
        wanted = user_email.strip().casefold()
        return [
            lease
            for lease in self.list_leases()
            if lease["user_email"] == wanted and lease["correlation"] == correlation
        ]

    def update_expiration(self, *, isb_lease_id: str, expires_at: datetime | str) -> None:
        """PATCH /leases/{id}. A timeout is ``unavailable``: the change may have landed. A 401/403 is
        ``unauthorized`` (the credential, not the change); any other 4xx is ``rejected``.

        ``expires_at`` is an aware datetime or an ISO string; it is sent as UTC ``YYYY-MM-DDTHH:MM:SSZ``. A naive
        or unparsable value raises ``ValueError`` before any request.
        """
        expiration = format_expiration(expires_at)
        try:
            self._call(
                "PATCH",
                f"/leases/{_checked_lease_id(isb_lease_id)}",
                body={"expirationDate": expiration},
                operation="update_expiration",
            )
        except IsbError as error:
            if error.code == "rejected" and error.http_status in (401, 403):
                # The CALLER may not patch (an unmapped or expired machine identity, an authorizer hiccup): ISB
                # never judged the new date, so this is not a refusal of the extension (gap review A G-3).
                raise IsbError("unauthorized", http_status=error.http_status) from None
            raise


def format_expiration(value: datetime | str) -> str:
    """ISB's ``expirationDate`` wire format: UTC, whole seconds, trailing ``Z``.

    ISB re-parses PATCH bodies with zod 4's ``z.iso.datetime()``, whose default accepts only a trailing ``Z``
    (never ``+00:00``) [V3]. Fractional seconds are dropped (floored), and a naive value is refused: guessing a
    zone would silently move the lease's end.
    """
    if isinstance(value, str):
        value = datetime.fromisoformat(value)  # ValueError on anything unparsable, including ""
    if not isinstance(value, datetime):
        raise ValueError("expiration must be a datetime or an ISO string")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("expiration must be timezone-aware")
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _close(response: Any) -> None:
    close = getattr(response, "close", None)
    if callable(close):
        try:
            close()
        except Exception:  # noqa: BLE001, S110 -- closing a finished response must never mask the result
            pass


def _checked_lease_id(isb_lease_id: str) -> str:
    if not isinstance(isb_lease_id, str) or not _LEASE_ID.fullmatch(isb_lease_id):
        raise IsbError("rejected", "malformed lease id")
    return isb_lease_id


def _optional_str(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _lease_from_wire(data: dict[str, Any], *, derive_id: bool) -> IsbLease:
    raw_email, uuid, status = data.get("userEmail"), data.get("uuid"), data.get("status")
    if not (isinstance(raw_email, str) and raw_email and isinstance(uuid, str) and uuid and isinstance(status, str)):
        raise IsbError("unavailable", "lease response is missing userEmail, uuid or status")
    if status not in STATUS_CLASS:
        raise IsbError("unknown_status", status)

    lease_id = data.get("leaseId")
    if not lease_id:
        if not derive_id:
            raise IsbError("unavailable", "lease response carries no leaseId")
        lease_id = derive_lease_id(raw_email, uuid)
    if not isinstance(lease_id, str) or not _LEASE_ID.fullmatch(lease_id):
        raise IsbError("unavailable", "lease response carries a malformed leaseId")

    cost = data.get("totalCostAccrued")
    if isinstance(cost, bool) or not isinstance(cost, int | Decimal | float | type(None)):
        raise IsbError("unavailable", "lease response carries a malformed totalCostAccrued")
    return IsbLease(
        isb_lease_id=lease_id,
        user_email=raw_email.strip().casefold(),
        status_class=STATUS_CLASS[status],  # type: ignore[typeddict-item]
        isb_status=status,
        end_reason=STATUS_END_REASON.get(status),
        account_id=_optional_str(data.get("awsAccountId")),
        expires_at=_optional_str(data.get("expirationDate")),
        total_cost_usd=None if cost is None else Decimal(str(cost)),
        correlation=parse_correlation(data.get("comments")),
    )
