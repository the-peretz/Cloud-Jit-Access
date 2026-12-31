import json
import time
from unittest.mock import create_autospec
from uuid import UUID

import pytest

from src import app_lane_azure as handler
from src.core import azure as core_azure
from src.core.azure import (
    ASSIGNMENT_TAG,
    DRIFT_SUBSCRIPTIONS_PER_CALL,
    FORBIDDEN_ROLE_DEFINITION_IDS,
    TENANT_IDS,
    assignment_name,
)
from src.lanes.azure import actions
from src.lanes.azure.actions import LaneRefusal, add_member, list_accounts, list_members, remove_member
from src.lanes.azure.auth import DeadlinePassed, SignInFailed
from src.lanes.azure.client import (
    AssignmentExists,
    AssignmentForbidden,
    AssignmentNameTaken,
    AzureApiError,
    AzureClient,
)
from tests.support.azure_roles import ROLES


def guid(i):
    return str(UUID(int=i))


SUB, SUB2, OID, OLD_OID, GONE_OID = map(guid, range(1, 6))
READER, OTHER = ROLES["Reader"], ROLES["Contributor"]
FAR = float("inf")
DEV = {"provider_id": "azure-dev"}
SUBSCRIPTION = {"subscription_id": SUB, "display_name": "Dev", "tenant_id": TENANT_IDS["azure-dev"], "state": "Enabled"}
USER = {"id": OID, "user_type": "Member", "account_enabled": True}
NAME = assignment_name(SUB, "name@example.net", READER)
TAGGED = {"principal_id": OID, "description": ASSIGNMENT_TAG, "role_definition_id": READER}


def remove_payload():
    return {
        **DEV,
        "subscription_id": SUB,
        "email": "name@acme.example",
        "role_definition_id": READER,
        "request_id": guid(6),
    }


def payload(**kwargs):
    return {**remove_payload(), "expires_epoch": int(time.time()) + 600, **kwargs}


@pytest.fixture
def fake_client(monkeypatch):
    domains = {"azure-dev": "example.net", "azure-primary": "acme.example", "azure-research": "research.example.org"}
    tenants = {
        pid: {"user_domain": domains[pid], "tenant_id": tid, "client_id": guid(9)} for pid, tid in TENANT_IDS.items()
    }
    monkeypatch.setenv("AZURE_TENANTS", json.dumps(tenants))
    client = create_autospec(AzureClient, instance=True)
    client.get_subscription.return_value = SUBSCRIPTION
    client.get_user.return_value = USER
    client.get_role_assignment.return_value = None
    client.delete_role_assignment.return_value = True
    monkeypatch.setattr(actions, "_client_for", lambda tenant, deadline: client)
    return client


@pytest.mark.parametrize("azure_flag_state", [("azure-dev", "on")], indirect=True)
@pytest.mark.usefixtures("azure_flag_state")
class TestSeveralSourceDomains:
    """Equal names on two trusted domains are two people; the tenant account must list the requester's address."""

    @pytest.fixture(autouse=True)
    def _two_domains(self, monkeypatch):
        monkeypatch.setattr(core_azure, "SOURCE_EMAIL_DOMAINS", ("acme.example", "beta.example", "example.net"))

    @pytest.mark.parametrize(
        "email, addresses",
        [
            ("name@acme.example", ["Name@ACME.example"]),
            ("name@acme.example", [None, "other@acme.example", "name@acme.example"]),
            ("name@example.net", [None]),  # the UPN itself
        ],
    )
    def test_the_owner_of_the_address_is_granted(self, email, addresses, fake_client):
        fake_client.get_user.return_value = {**USER, "addresses": addresses}
        assert add_member(payload(email=email), deadline=FAR) == {"added": True}

    @pytest.mark.parametrize("addresses", [["name@acme.example"], [None], []])
    def test_a_namesake_from_another_domain_is_refused(self, addresses, fake_client):
        fake_client.get_user.return_value = {**USER, "addresses": addresses}
        out = add_member(payload(email="name@beta.example"), deadline=FAR)
        assert out == {"added": False, "refused": "user_email_mismatch"}
        fake_client.put_role_assignment.assert_not_called()

    def test_removal_does_not_depend_on_the_address(self, fake_client):
        fake_client.get_role_assignment.return_value = TAGGED
        assert remove_member({**remove_payload(), "email": "name@beta.example"}, deadline=FAR) == {"removed": True}
        fake_client.get_user.assert_not_called()


@pytest.mark.parametrize("azure_flag_state", [("azure-dev", "on")], indirect=True)
@pytest.mark.usefixtures("azure_flag_state")
class TestAdd:
    @pytest.mark.parametrize("role", [*FORBIDDEN_ROLE_DEFINITION_IDS, guid(0)])
    def test_roles_outside_the_allowlist_are_refused_before_any_call(self, role, fake_client):
        assert add_member(payload(role_definition_id=role), deadline=FAR) == {"added": False, "refused": "role_refused"}
        assert not fake_client.method_calls

    @pytest.mark.parametrize("subscription", [None, {**SUBSCRIPTION, "tenant_id": TENANT_IDS["azure-primary"]}])
    def test_subscription_from_another_tenant_is_refused_without_a_write(self, subscription, fake_client):
        fake_client.get_subscription.return_value = subscription
        assert add_member(payload(), deadline=FAR) == {"added": False, "refused": "subscription_refused"}
        assert len(fake_client.method_calls) == 1

    @pytest.mark.parametrize(
        "user,code",
        [
            (None, "user_not_found"),
            ({**USER, "user_type": "Guest"}, "user_not_member"),
            ({**USER, "account_enabled": False}, "user_disabled"),
            ({**USER, "account_enabled": 1}, "user_disabled"),
        ],
    )
    def test_only_an_enabled_member_user_is_granted(self, user, code, fake_client):
        fake_client.get_user.return_value = user
        assert add_member(payload(), deadline=FAR) == {"added": False, "refused": code}
        fake_client.put_role_assignment.assert_not_called()

    @pytest.mark.parametrize("state", ["Disabled", "Warned", "PastDue", "Deleted", "Unknown", "enabled", None])
    def test_only_enabled_subscriptions_reach_directory_lookup(self, state, fake_client):
        subscription = SUBSCRIPTION.copy()
        if state is None:
            del subscription["state"]
        else:
            subscription["state"] = state
        fake_client.get_subscription.return_value = subscription
        assert add_member(payload(), deadline=FAR) == {"added": False, "refused": "subscription_refused"}
        fake_client.get_subscription.assert_called_once_with(SUB)
        assert len(fake_client.method_calls) == 1

    @pytest.mark.parametrize("role", ROLES.values(), ids=ROLES.keys())
    def test_add_writes_one_named_tagged_assignment(self, fake_client, caplog, role, monkeypatch):
        monkeypatch.setattr(actions, "_current_rule_version", lambda: 25)
        name = assignment_name(SUB, "name@example.net", role)
        assert add_member(payload(role_definition_id=role, azure_ruleset_version=25), deadline=FAR) == {"added": True}
        fake_client.get_user.assert_called_once_with("name@example.net")
        fake_client.get_role_assignment.assert_called_once_with(SUB, name)
        fake_client.put_role_assignment.assert_called_once_with(SUB, name, role_definition_id=role, principal_id=OID)
        assert "name@" not in caplog.text and OID not in caplog.text

    @pytest.mark.parametrize(
        "change,code",
        [
            ({"principal_id": OLD_OID}, "assignment_name_taken"),
            ({"description": "edited"}, "assignment_exists"),
            ({"role_definition_id": OTHER}, "assignment_exists"),
            ({}, None),
        ],
    )
    def test_existing_assignment_is_never_overwritten(self, change, code, fake_client):
        fake_client.get_role_assignment.return_value = {**TAGGED, **change}
        expected = {"added": False, "refused": code} if code else {"added": True}
        assert add_member(payload(), deadline=FAR) == expected
        fake_client.put_role_assignment.assert_not_called()

    @pytest.mark.parametrize(
        "error,refusal,failure",
        [
            (AssignmentExists(409, "RoleAssignmentExists", False), "assignment_exists", None),
            (AssignmentNameTaken(400, "RoleAssignmentUpdateNotPermitted", False), "assignment_name_taken", None),
            (AssignmentForbidden(403, "AuthorizationFailed", False), "role_refused", None),
            (AssignmentForbidden(400, "UnmatchedPrincipalType", False), "user_not_member", None),
            (AzureApiError(409, "Conflict", False), None, "cloud_rejected"),
            (AzureApiError(500, None, True), None, "cloud_unavailable"),
            (DeadlinePassed(), None, "deadline_passed"),
            (SignInFailed(retryable=True), None, "cloud_unavailable"),
            (SignInFailed(retryable=False), None, "cloud_rejected"),
        ],
    )
    def test_put_outcome_is_typed_and_never_conflict_exception(self, error, refusal, failure, fake_client):
        fake_client.put_role_assignment.side_effect = error
        event = {"v": 1, "action": "add_member", "deadline_ms": int(time.time() * 1000) + 9000, **payload()}
        result = handler.lambda_handler(event, None)
        if refusal:
            assert result == {"ok": True, "result": {"added": False, "refused": refusal}}
        else:
            assert result == {"ok": False, "error_code": failure}

    def test_grant_expires_during_lookup(self, fake_client, monkeypatch):
        request = payload()

        def expire(*args):
            monkeypatch.setattr(actions.time, "time", lambda: request["expires_epoch"])

        fake_client.get_role_assignment.side_effect = expire
        with pytest.raises(LaneRefusal, match="grant_expired"):
            add_member(request, deadline=FAR)
        fake_client.put_role_assignment.assert_not_called()

    def test_no_put_starts_with_less_than_two_seconds_left(self, fake_client):
        with pytest.raises(LaneRefusal, match="deadline_passed"):
            add_member(payload(), deadline=time.monotonic() + 1.9)
        fake_client.put_role_assignment.assert_not_called()

    @pytest.mark.parametrize(
        "change,code",
        [
            ({"provider_id": "aws"}, "bad_payload"),
            ({"subscription_id": 0}, "bad_payload"),
            ({"request_id": None}, "bad_payload"),
            ({"role_definition_id": "x"}, "bad_payload"),
            ({"expires_epoch": True}, "bad_payload"),
            ({"expires_epoch": 0}, "grant_expired"),
        ],
    )
    def test_invalid_grant(self, change, code, fake_client):
        with pytest.raises(LaneRefusal, match=code):
            add_member(payload(**change), deadline=FAR)
        assert not fake_client.method_calls

    def test_bad_source(self, fake_client):
        assert add_member(payload(email="name@example.net"), deadline=FAR) == {
            "added": False,
            "refused": "member_refused",
        }
        assert not fake_client.method_calls


@pytest.mark.parametrize(
    "azure_flag_state", [("azure-dev", "never_enabled"), ("azure-dev", "killed"), ("azure-primary", "on")], indirect=True
)
def test_add_requires_this_tenants_flag(azure_flag_state, fake_client):
    with pytest.raises(LaneRefusal, match="provider_disabled"):
        add_member(payload(), deadline=FAR)
    assert not fake_client.method_calls


@pytest.mark.parametrize("azure_flag_state", [("azure-dev", "killed")], indirect=True)
@pytest.mark.parametrize("deleted,expected", [(True, {"removed": True}), (False, {"absent": True})])
@pytest.mark.parametrize("role", ROLES.values(), ids=ROLES.keys())
def test_remove_works_for_a_deleted_account_when_killed(azure_flag_state, fake_client, deleted, expected, role):
    fake_client.get_role_assignment.return_value = {**TAGGED, "role_definition_id": role}
    fake_client.delete_role_assignment.return_value = deleted
    assert remove_member({**remove_payload(), "role_definition_id": role}, deadline=FAR) == expected
    name = assignment_name(SUB, "name@example.net", role)
    fake_client.delete_role_assignment.assert_called_once_with(SUB, name)
    fake_client.get_user.assert_not_called()
    fake_client.principal_name.assert_not_called()


def test_remove_cleans_up_a_disabled_subscription(fake_client):
    fake_client.get_subscription.return_value = {**SUBSCRIPTION, "state": "Disabled"}
    fake_client.get_role_assignment.return_value = TAGGED
    assert remove_member(remove_payload(), deadline=FAR) == {"removed": True}
    fake_client.delete_role_assignment.assert_called_once_with(SUB, NAME)


def test_a_refused_delete_is_a_typed_failure(fake_client):
    fake_client.get_role_assignment.return_value = TAGGED
    fake_client.delete_role_assignment.side_effect = AssignmentForbidden(403, "AuthorizationFailed", False)
    with pytest.raises(LaneRefusal, match="cloud_rejected"):
        remove_member(remove_payload(), deadline=FAR)


@pytest.mark.parametrize("change", [{"description": "edited"}, {"role_definition_id": OTHER}])
def test_remove_never_deletes_an_untagged_assignment(fake_client, change, caplog):
    fake_client.get_role_assignment.return_value = {**TAGGED, **change}
    with pytest.raises(LaneRefusal, match="cloud_rejected"):
        remove_member(remove_payload(), deadline=FAR)
    fake_client.delete_role_assignment.assert_not_called()
    assert "lane.untagged_assignment" in caplog.text and OID not in caplog.text and NAME not in caplog.text


def test_remove_of_a_missing_assignment_is_absent(fake_client):
    assert remove_member(remove_payload(), deadline=FAR) == {"absent": True}
    fake_client.delete_role_assignment.assert_not_called()


def test_remove_refuses_other_tenant(fake_client):
    fake_client.get_subscription.return_value = {**SUBSCRIPTION, "tenant_id": TENANT_IDS["azure-primary"]}
    with pytest.raises(LaneRefusal, match="subscription_refused"):
        remove_member(remove_payload(), deadline=FAR)
    fake_client.get_role_assignment.assert_not_called()


def test_list_accounts_keeps_enabled_subscriptions_of_this_tenant(fake_client, caplog):
    fake_client.list_subscriptions.return_value = [
        SUBSCRIPTION,
        {**SUBSCRIPTION, "state": "Disabled"},
        {**SUBSCRIPTION, "tenant_id": TENANT_IDS["azure-primary"], "display_name": "private"},
    ]
    assert list_accounts(DEV, deadline=FAR) == {"accounts": [{"account_id": SUB, "account_name": "Dev"}]}
    assert "1" in caplog.text and "private" not in caplog.text


def test_list_members_maps_principals_to_user_keys(fake_client):
    fake_client.list_tagged_assignments.return_value = [
        {**TAGGED, "principal_id": oid} for oid in (OID, OLD_OID, GONE_OID)
    ]
    fake_client.principal_name.side_effect = {OID: "name@example.net", OLD_OID: "x@other.com"}.get
    out = list_members({**DEV, "subscription_ids": [SUB, SUB2]}, deadline=FAR)
    assert out["assignments"] == [
        {"subscription_id": sub, "role_definition_id": READER, "user": key}
        for sub in (SUB, SUB2)
        for key in ("name", "upn:x@other.com", f"object:{GONE_OID}")
    ]
    assert fake_client.principal_name.call_count == 3


def test_list_members_with_one_failing_subscription_fails_whole(fake_client):
    fake_client.list_tagged_assignments.side_effect = [[TAGGED], AzureApiError(503, None, True)]
    with pytest.raises(LaneRefusal, match="cloud_unavailable"):
        list_members({**DEV, "subscription_ids": [SUB, SUB2]}, deadline=FAR)


@pytest.mark.parametrize("ids", [[], [guid(i) for i in range(DRIFT_SUBSCRIPTIONS_PER_CALL + 1)], ["bad"], None])
def test_list_members_requires_one_valid_chunk(fake_client, ids):
    with pytest.raises(LaneRefusal, match="bad_payload"):
        list_members({**DEV, "subscription_ids": ids}, deadline=FAR)
    assert not fake_client.method_calls


@pytest.mark.parametrize("slow", ["list_tagged_assignments", "principal_name"])
def test_list_members_never_returns_a_partial_list_at_the_deadline(fake_client, monkeypatch, slow):
    now = 1
    monkeypatch.setattr(actions.time, "monotonic", lambda: now)

    def late(_):
        nonlocal now
        now = 3
        return [] if slow == "list_tagged_assignments" else None

    fake_client.list_tagged_assignments.return_value = [TAGGED]
    getattr(fake_client, slow).side_effect = late
    with pytest.raises(LaneRefusal, match="deadline_passed"):
        list_members({**DEV, "subscription_ids": [SUB]}, deadline=2)


@pytest.mark.parametrize("azure_flag_state", [("azure-dev", "on")], indirect=True)
@pytest.mark.parametrize("version", [None, True, 24])
def test_changed_or_missing_rule_version_stops_put(azure_flag_state, fake_client, monkeypatch, version):
    monkeypatch.setattr(actions, "_current_rule_version", lambda: 25, raising=False)
    response = add_member(payload(role_definition_id=ROLES["Owner"], azure_ruleset_version=version), deadline=FAR)
    assert response == {"added": False, "refused": "role_refused"}
    fake_client.put_role_assignment.assert_not_called()
