import json
from io import BytesIO
from pathlib import Path
from unittest.mock import Mock
from urllib.error import HTTPError, URLError

import pytest

from src.core.azure import TENANT_IDS
from src.lanes.azure import client as api
from src.lanes.azure.auth import ARM_SCOPE, GRAPH_SCOPE, DeadlinePassed
from src.lanes.azure.settings import TenantSettings

DEV = TenantSettings("azure-dev", TENANT_IDS["azure-dev"], "example.net", "client")
SUB = "12345678-1234-1234-abcd-123456789abc"
BASE = f"https://management.azure.com/subscriptions/{SUB}/providers/Microsoft.Authorization"
READER = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
UPN = "a@example.net"


def fixture(name):
    return json.loads((Path(__file__).parent / "fixtures" / name).read_text())


class FakeHttp:
    def __init__(self):
        self.requests = []
        self.replies = []

    def reply(self, status, body=None, headers=None):
        self.replies.append((status, body, headers or {}))

    def reply_fixture(self, status, name):
        self.reply(status, fixture(name))

    def __call__(self, req, *, timeout):
        assert 0 < timeout <= 5
        self.requests.append(req)
        status, body, headers = self.replies.pop(0)
        stream = BytesIO(json.dumps(body).encode() if body is not None else b"")
        if status >= 400:
            raise HTTPError(req.full_url, status, "error", headers, stream)
        stream.status = status
        return stream


@pytest.fixture
def fake_clock(monkeypatch):
    clock = Mock()
    clock.monotonic.return_value = 10
    monkeypatch.setattr(api, "time", clock)
    return clock


@pytest.fixture
def fake_http(monkeypatch):
    http = FakeHttp()
    monkeypatch.setattr(api, "_urlopen", http)
    monkeypatch.setattr(api, "bearer_token", Mock(side_effect=lambda tenant, scope, deadline: scope))
    return http


@pytest.fixture
def client(fake_http, fake_clock):
    return api.AzureClient(DEV, deadline=15)


def put(client):
    client.put_role_assignment(SUB, "name", role_definition_id=READER, principal_id="object-id")


def test_put_sends_the_tagged_user_body(client, fake_http):
    fake_http.reply(201, {})
    put(client)
    (req,) = fake_http.requests
    assert req.method == "PUT"
    assert req.full_url == f"{BASE}/roleAssignments/name?api-version=2022-04-01"
    assert req.get_header("Authorization") == f"Bearer {ARM_SCOPE}"
    assert req.get_header("Content-type") == "application/json"
    assert json.loads(req.data) == {
        "properties": {
            "roleDefinitionId": f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleDefinitions/{READER}",
            "principalId": "object-id",
            "principalType": "User",
            "description": "cab-jit",
        }
    }


def test_409_role_assignment_exists_is_its_own_error(client, fake_http):
    fake_http.reply_fixture(409, "assignment_exists.json")
    with pytest.raises(api.AssignmentExists) as exc:
        put(client)
    assert exc.value.code == "RoleAssignmentExists"
    assert "private-id" not in repr(exc.value)


@pytest.mark.parametrize("status,name", [(403, "authorization_failed.json"), (400, "unmatched_principal_type.json")])
def test_delegation_condition_refusals_are_forbidden(status, name, client, fake_http):
    fake_http.reply_fixture(status, name)
    with pytest.raises(api.AssignmentForbidden) as exc:
        put(client)
    assert (exc.value.status, exc.value.retryable) == (status, False)


@pytest.mark.parametrize("status", [400, 409])
def test_a_put_onto_a_name_held_by_another_principal_is_name_taken(status, client, fake_http):
    fake_http.reply(status, {"error": {"code": "RoleAssignmentUpdateNotPermitted"}})
    with pytest.raises(api.AssignmentNameTaken):
        put(client)


def test_delete_tells_removed_from_gone(client, fake_http):
    fake_http.reply(200, {})
    fake_http.reply(204)
    assert client.delete_role_assignment(SUB, "name") is True
    assert client.delete_role_assignment(SUB, "name") is False
    assert all(r.method == "DELETE" for r in fake_http.requests)
    fake_http.reply_fixture(403, "authorization_failed.json")
    with pytest.raises(api.AssignmentForbidden):
        client.delete_role_assignment(SUB, "name")


def test_get_missing_assignment_is_none(client, fake_http):
    fake_http.reply_fixture(404, "assignment_not_found.json")
    assert client.get_role_assignment(SUB, "name") is None


def test_get_assignment_normalizes_guid(client, fake_http):
    fake_http.reply(200, fixture("assignments_mixed.json")["value"][-1])
    assert client.get_role_assignment(SUB, "tagged") == {
        "name": "tagged",
        "role_definition_id": READER,
        "principal_id": "object-id",
        "principal_type": "User",
        "description": "cab-jit",
        "scope": f"/subscriptions/{SUB}",
    }


def test_list_keeps_only_tagged_rows_at_subscription_scope(client, fake_http):
    fake_http.reply_fixture(200, "assignments_mixed.json")
    assert client.list_tagged_assignments(SUB) == [
        {"name": "tagged", "role_definition_id": READER, "principal_id": "object-id"}
    ]
    assert "$filter=atScope()" in fake_http.requests[0].full_url


def test_assignment_list_follows_next_link(client, fake_http):
    fake_http.reply_fixture(200, "assignments_page1.json")
    fake_http.reply_fixture(200, "assignments_page2.json")
    assert [a["name"] for a in client.list_tagged_assignments(SUB)] == ["one", "two"]
    assert fake_http.requests[1].full_url == fixture("assignments_page1.json")["nextLink"]


def test_subscriptions_follow_next_link(client, fake_http):
    fake_http.reply_fixture(200, "subscriptions_page1.json")
    fake_http.reply_fixture(200, "subscriptions_page2.json")
    rows = client.list_subscriptions()
    assert [r["state"] for r in rows] == ["Enabled", "Disabled", "Enabled"]
    assert rows[-1]["tenant_id"] == TENANT_IDS["azure-primary"]
    assert fake_http.requests[0].full_url == "https://management.azure.com/subscriptions?api-version=2022-12-01"
    assert fake_http.requests[1].full_url == fixture("subscriptions_page1.json")["nextLink"]


def test_get_subscription_preserves_missing_state_for_grant_check(client, fake_http):
    row = fixture("subscriptions_page1.json")["value"][0].copy()
    del row["state"]
    fake_http.reply(200, row)
    assert client.get_subscription("sub")["state"] is None


def test_get_subscription(client, fake_http):
    fake_http.reply(200, fixture("subscriptions_page1.json")["value"][0])
    assert client.get_subscription("sub") == {
        "subscription_id": "sub",
        "display_name": "Dev",
        "state": "Enabled",
        "tenant_id": DEV.tenant_id,
    }
    fake_http.reply(404)
    assert client.get_subscription("sub") is None


@pytest.mark.parametrize("page", [{}, {"value": [], "nextLink": "https://management.azure.com.evil.test"}])
def test_invalid_page_fails_instead_of_reporting_incomplete_list(page, client, fake_http):
    fake_http.reply(200, page)
    with pytest.raises(api.AzureApiError):
        client.list_subscriptions()
    assert len(fake_http.requests) == 1


@pytest.mark.parametrize("status", [429, 503])
def test_retry_after_inside_the_deadline_is_waited_out(status, client, fake_http, fake_clock):
    fake_http.reply(status, {}, {"Retry-After": "1"})
    fake_http.reply_fixture(200, "user.json")
    assert client.get_user(UPN)["id"] == "object-id"
    fake_clock.sleep.assert_called_once_with(1)


def test_retry_after_past_the_deadline_is_deadline_passed(client, fake_http, fake_clock):
    fake_http.reply(429, {}, {"Retry-After": "30"})
    with pytest.raises(DeadlinePassed):
        put(client)
    assert len(fake_http.requests) == 1
    fake_clock.sleep.assert_not_called()


def test_no_request_after_the_deadline(client, fake_http, fake_clock):
    fake_clock.monotonic.return_value = 15
    with pytest.raises(DeadlinePassed):
        client.get_subscription("sub")
    api.bearer_token.assert_not_called()
    assert fake_http.requests == []


def test_deadline_rechecked_after_sign_in(client, fake_http, fake_clock):
    def slow_token(*args, **kwargs):
        fake_clock.monotonic.return_value = 16
        return "token"

    api.bearer_token.side_effect = slow_token
    with pytest.raises(DeadlinePassed):
        put(client)
    assert fake_http.requests == []


def test_retries_are_bounded(client, fake_http, fake_clock):
    for _ in range(3):
        fake_http.reply(503, {}, {"Retry-After": "1"})
    with pytest.raises(api.AzureApiError) as exc:
        put(client)
    assert exc.value.retryable and fake_clock.sleep.call_count == 2


@pytest.mark.parametrize("status,retryable", [(429, True), (502, True), (403, False), (409, False)])
def test_no_retry_without_retry_after(status, retryable, client, fake_http, fake_clock):
    fake_http.reply(status, {"error": {"code": "AuthorizationFailed"}})
    with pytest.raises(api.AzureApiError) as exc:
        client.get_subscription("sub")
    assert type(exc.value) is api.AzureApiError
    assert exc.value.retryable is retryable
    fake_clock.sleep.assert_not_called()


def test_network_failure_is_retryable(client, monkeypatch):
    monkeypatch.setattr(api, "_urlopen", Mock(side_effect=URLError("offline")))
    with pytest.raises(api.AzureApiError) as exc:
        put(client)
    assert exc.value.retryable and exc.value.status is None


def test_principal_name_is_a_get_by_object_id(client, fake_http):
    fake_http.reply_fixture(200, "principal.json")
    assert client.principal_name("object-id") == "name@example.net"
    assert (
        fake_http.requests[-1].full_url == "https://graph.microsoft.com/v1.0/users/object-id?$select=userPrincipalName"
    )
    fake_http.reply(404, {})
    assert client.principal_name("object-id") is None


def test_get_user_selects_the_account_state_and_addresses(client, fake_http):
    fake_http.reply_fixture(200, "user.json")
    assert client.get_user("a+x@example.net") == {
        "id": "object-id",
        "user_type": "Member",
        "account_enabled": True,
        "addresses": [None],
    }
    (req,) = fake_http.requests
    assert (
        req.full_url
        == "https://graph.microsoft.com/v1.0/users/a%2Bx%40example.net?$select=id,userType,accountEnabled,mail,otherMails"
    )
    assert req.get_header("Authorization") == f"Bearer {GRAPH_SCOPE}"
    fake_http.reply(404)
    assert client.get_user(UPN) is None


def test_retry_after_http_date(client, fake_http, fake_clock):
    fake_clock.time.return_value = 0
    fake_http.reply(503, {}, {"Retry-After": "Thu, 01 Jan 1970 00:00:02 GMT"})
    fake_http.reply_fixture(200, "user.json")
    assert client.get_user(UPN)["id"] == "object-id"
    fake_clock.sleep.assert_called_once_with(2)


@pytest.mark.parametrize("method", ["PUT", "DELETE"])
def test_async_write_is_not_reported_as_success(method, client, fake_http):
    fake_http.reply(202)
    with pytest.raises(api.AzureApiError) as exc:
        if method == "PUT":
            put(client)
        else:
            client.delete_role_assignment(SUB, "name")
    assert exc.value.retryable


@pytest.mark.parametrize(
    "scope",
    [
        "",
        "/providers/Microsoft.Management/managementGroups/root",
        f"/subscriptions/{SUB}",
        f"/subscriptions/{SUB}/resourceGroups/team",
        f"/subscriptions/{SUB}/resourceGroups/team/providers/Microsoft.Storage/storageAccounts/storage",
    ],
)
def test_scoped_role_definition_id_is_normalized(client, fake_http, scope):
    row = fixture("assignments_mixed.json")["value"][-1]
    row["properties"]["roleDefinitionId"] = (
        f"{scope}/providers/Microsoft.Authorization/roleDefinitions/{READER}".upper()
    )
    fake_http.reply(200, row)
    assert client.get_role_assignment(SUB, "tagged")["role_definition_id"] == READER


@pytest.mark.parametrize("listing", [True, False])
@pytest.mark.parametrize(
    "role_id",
    [
        READER,
        f"/other/{READER}",
        f"/providers/Microsoft.Authorization/roleAssignments/{READER}",
        f"/providers/Other/roleDefinitions/{READER}",
        f"/wrong/providers/Microsoft.Authorization/roleDefinitions/{READER}",
        f"/subscriptions/bad/providers/Microsoft.Authorization/roleDefinitions/{READER}",
        f"/subscriptions/{SUB}/resourceGroups//providers/Microsoft.Authorization/roleDefinitions/{READER}",
        "/providers/Microsoft.Authorization/roleDefinitions/",
        "/providers/Microsoft.Authorization/roleDefinitions/not-a-guid",
    ],
)
def test_malformed_role_definition_id_fails_closed(client, fake_http, role_id, listing):
    page = fixture("assignments_mixed.json")
    row = page["value"][-1]
    row["properties"]["roleDefinitionId"] = role_id
    fake_http.reply(200, page if listing else row)
    with pytest.raises(api.AzureApiError):
        if listing:
            client.list_tagged_assignments(SUB)
        else:
            client.get_role_assignment(SUB, "tagged")
