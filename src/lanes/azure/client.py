"""Deadline-bound Azure Resource Manager and Microsoft Graph calls for one tenant."""

import json
import re
import time
from collections.abc import Iterator
from email.utils import parsedate_to_datetime
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen as _urlopen

from src.core.azure import ASSIGNMENT_TAG, is_guid
from src.lanes.azure.auth import ARM_SCOPE, GRAPH_SCOPE, DeadlinePassed, bearer_token
from src.lanes.azure.settings import TenantSettings

ARM = "https://management.azure.com"
GRAPH_USERS = "https://graph.microsoft.com/v1.0/users"
SUBSCRIPTION_API = "api-version=2022-12-01"
ASSIGNMENT_API = "api-version=2022-04-01"
EXISTS_ERROR_CODES = frozenset({"RoleAssignmentExists"})
NAME_TAKEN_ERROR_CODES = frozenset({"RoleAssignmentUpdateNotPermitted"})
MAX_RETRIES = 2


class AzureApiError(Exception):
    def __init__(self, status: int | None, code: str | None, retryable: bool):
        super().__init__("Azure API call failed")
        self.status = status
        self.code = code
        self.retryable = retryable


class AssignmentExists(AzureApiError):
    pass


class AssignmentForbidden(AzureApiError):
    pass


class AssignmentNameTaken(AzureApiError):
    pass


def _error(method: str, status: int, body: bytes) -> AzureApiError:
    try:
        data = json.loads(body)
    except ValueError:
        data = None
    error = data.get("error") if isinstance(data, dict) else None
    code = error.get("code") if isinstance(error, dict) else None
    if not isinstance(code, str):
        code = None
    if method == "PUT":
        if status == 409 and code in EXISTS_ERROR_CODES:
            return AssignmentExists(status, code, False)
        if status in (400, 409) and code in NAME_TAKEN_ERROR_CODES:
            return AssignmentNameTaken(status, code, False)
    if method in ("PUT", "DELETE") and (status, code) in {
        (403, "AuthorizationFailed"),
        (400, "UnmatchedPrincipalType"),
    }:
        return AssignmentForbidden(status, code, False)
    return AzureApiError(status, code, status == 429 or status >= 500)


def _retry_delay(header: str | None) -> float | None:
    if not header:
        return None
    if header.strip().isdecimal():
        return float(header)
    try:
        retry_at = parsedate_to_datetime(header)
        if retry_at.tzinfo is not None:
            return max(0, retry_at.timestamp() - time.time())
    except (ValueError, OverflowError, OSError):
        pass
    return None


def _field(row: dict, key: str) -> str:
    value = row.get(key)
    if not isinstance(value, str) or not value:
        raise AzureApiError(200, None, True)
    return value


def _subscription(row: dict, *, require_state: bool = True) -> dict:
    return {
        "subscription_id": _field(row, "subscriptionId"),
        "tenant_id": _field(row, "tenantId"),
        "state": _field(row, "state") if require_state else row.get("state"),
        "display_name": _field(row, "displayName"),
    }


def _authorization_path(subscription_id: str) -> str:
    return f"/subscriptions/{quote(subscription_id, safe='')}/providers/Microsoft.Authorization"


def _assignment_url(subscription_id: str, name: str) -> str:
    return f"{ARM}{_authorization_path(subscription_id)}/roleAssignments/{quote(name, safe='')}?{ASSIGNMENT_API}"


# ARM may return tenant-root, management-group or subscription-scoped definitions.
# A subscription scope can include a resource group and a nested resource path.
_ROLE_PATH = re.compile(
    r"(?:/providers/microsoft\.management/managementgroups/[^/?#]+"
    r"|/subscriptions/(?P<subscription>[^/]+)(?:/resourcegroups/[^/?#]+)?"
    r"(?:/providers/[^/?#]+(?:/[^/?#]+/[^/?#]+)+)?)?"
    r"/providers/microsoft\.authorization/roledefinitions/(?P<role>[^/]+)"
)


def _role_definition_id(path: str) -> str:
    match = _ROLE_PATH.fullmatch(path.lower())
    if not match or not is_guid(match["role"]):
        raise AzureApiError(200, None, True)
    if match["subscription"] and not is_guid(match["subscription"]):
        raise AzureApiError(200, None, True)
    return match["role"]


def _assignment(row: dict) -> dict:
    props = row.get("properties")
    if not isinstance(props, dict):
        raise AzureApiError(200, None, True)
    return {
        "name": _field(row, "name"),
        "role_definition_id": _role_definition_id(_field(props, "roleDefinitionId")),
        "principal_id": _field(props, "principalId"),
        "principal_type": props.get("principalType"),
        "description": props.get("description"),
        "scope": _field(props, "scope"),
    }


class AzureClient:
    def __init__(self, tenant: TenantSettings, *, deadline: float):
        self.tenant = tenant
        self.deadline = deadline

    def _remaining(self) -> float:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise DeadlinePassed
        return remaining

    def _request(self, method: str, url: str, body: dict | None = None) -> tuple[int, bytes]:
        scope = GRAPH_SCOPE if url.startswith(GRAPH_USERS + "/") else ARM_SCOPE
        for attempt in range(MAX_RETRIES + 1):
            self._remaining()
            token = bearer_token(self.tenant, scope, deadline=self.deadline)
            request = Request(url, method=method)
            request.add_unredirected_header("Authorization", f"Bearer {token}")
            if body is not None:
                request.data = json.dumps(body).encode()
                request.add_header("Content-Type", "application/json")
            try:
                response = _urlopen(request, timeout=self._remaining())
            except HTTPError as exc:
                response = exc
            except (OSError, HTTPException):
                raise AzureApiError(None, None, True) from None

            try:
                with response:
                    status = response.status
                    payload = response.read()
                    wait = response.headers.get("Retry-After") if status in (429, 503) else None
            except (OSError, HTTPException):
                raise AzureApiError(None, None, True) from None
            if 200 <= status < 300:
                return status, payload
            seconds = _retry_delay(wait)
            if attempt == MAX_RETRIES or seconds is None:
                raise _error(method, status, payload)
            if seconds >= self._remaining():
                raise DeadlinePassed
            time.sleep(seconds)
        raise AssertionError("unreachable")

    def _get(self, url: str) -> dict:
        status, payload = self._request("GET", url)
        try:
            result = json.loads(payload)
        except ValueError:
            raise AzureApiError(status, None, True) from None
        if status != 200 or not isinstance(result, dict):
            raise AzureApiError(status, None, True)
        return result

    def _lookup(self, url: str) -> dict | None:
        try:
            return self._get(url)
        except AzureApiError as exc:
            if exc.status == 404:
                return None
            raise

    def _pages(self, url: str) -> Iterator[dict]:
        seen = set()
        while True:
            if not isinstance(url, str) or not url.startswith(ARM + "/") or url in seen:
                raise AzureApiError(200, None, True)
            seen.add(url)
            page = self._get(url)
            rows = page.get("value")
            if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
                raise AzureApiError(200, None, True)
            yield from rows
            url = page.get("nextLink")
            if url is None:
                return

    def list_subscriptions(self) -> list[dict]:
        return [_subscription(row) for row in self._pages(f"{ARM}/subscriptions?{SUBSCRIPTION_API}")]

    def get_subscription(self, subscription_id: str) -> dict | None:
        row = self._lookup(f"{ARM}/subscriptions/{quote(subscription_id, safe='')}?{SUBSCRIPTION_API}")
        return _subscription(row, require_state=False) if row is not None else None

    def get_user(self, upn: str) -> dict | None:
        user = self._lookup(f"{GRAPH_USERS}/{quote(upn, safe='')}?$select=id,userType,accountEnabled,mail,otherMails")
        if user is None:
            return None
        return {
            "id": _field(user, "id"),
            "user_type": user.get("userType"),
            "account_enabled": user.get("accountEnabled"),
            "addresses": [user.get("mail"), *(user.get("otherMails") or [])],
        }

    def principal_name(self, object_id: str) -> str | None:
        user = self._lookup(f"{GRAPH_USERS}/{quote(object_id, safe='')}?$select=userPrincipalName")
        return _field(user, "userPrincipalName").lower() if user is not None else None

    def put_role_assignment(
        self, subscription_id: str, name: str, *, role_definition_id: str, principal_id: str
    ) -> None:
        properties = {
            "roleDefinitionId": f"{_authorization_path(subscription_id)}/roleDefinitions/{role_definition_id}",
            "principalId": principal_id,
            "principalType": "User",
            "description": ASSIGNMENT_TAG,
        }
        status, _ = self._request("PUT", _assignment_url(subscription_id, name), {"properties": properties})
        if status not in (200, 201):
            raise AzureApiError(status, None, True)

    def get_role_assignment(self, subscription_id: str, name: str) -> dict | None:
        row = self._lookup(_assignment_url(subscription_id, name))
        return _assignment(row) if row is not None else None

    def delete_role_assignment(self, subscription_id: str, name: str) -> bool:
        status, _ = self._request("DELETE", _assignment_url(subscription_id, name))
        if status not in (200, 204):
            raise AzureApiError(status, None, True)
        return status == 200

    def list_tagged_assignments(self, subscription_id: str) -> list[dict]:
        url = f"{ARM}{_authorization_path(subscription_id)}/roleAssignments?{ASSIGNMENT_API}&$filter=atScope()"
        result = []
        for row in self._pages(url):
            assignment = _assignment(row)
            if (
                assignment["scope"] == f"/subscriptions/{subscription_id}"
                and assignment["description"] == ASSIGNMENT_TAG
            ):
                result.append({k: assignment[k] for k in ("name", "role_definition_id", "principal_id")})
        return result
