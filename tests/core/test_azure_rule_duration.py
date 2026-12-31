from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.core import policies
from src.services.revocation import _schedule_arguments


def rule(**changes):
    return dict(
        {
            "rule_id": "new",
            "action": "require_approval",
            "providers": ["azure-dev"],
            "accounts": ["sub"],
            "permissions": ["Owner"],
            "principal": {"everyone": True},
            "enabled": True,
            "azure_max_hours": 3,
        },
        **changes,
    )


def decide(rules, **changes):
    args = dict(
        email="u@acme.example",
        group_ids=set(),
        live_group_ids=set(),
        provider="azure-dev",
        account_id="sub",
        permission="Owner",
    )
    return policies.evaluate_ruleset({"default_action": "deny", "rules": rules}, **(args | changes))


@pytest.mark.parametrize("bad", [0, -1, 721, 1.5, "6", True, None])
def test_invalid_rule_duration_never_grants(bad):
    with pytest.raises(ValueError, match="azure_max_hours"):
        policies.validate_ruleset("deny", [rule(azure_max_hours=bad)])
    assert decide([rule(azure_max_hours=bad)]).action == "deny"


def test_new_roles_need_an_explicit_azure_rule_with_hours():
    legacy = rule(permissions=["*"], providers=["*"], action="allow")
    del legacy["azure_max_hours"]
    assert decide([legacy]).action == "deny"
    assert decide([legacy], permission="Reader").action == "allow"
    assert decide([legacy], provider="aws").action == "allow"
    assert decide([rule()], account_id="elsewhere").action == "deny"
    assert decide([rule(azure_max_hours=Decimal("3"))]).azure_max_hours == 3
    assert decide([rule(action="deny"), rule()]).action == "deny"
    assert decide([legacy, rule()]).action == "require_approval"


@pytest.mark.parametrize(("requested", "approved", "expected"), [(None, None, 3), (2, None, 2), (6, 1, 1), (8, 9, 3)])
def test_schedule_rechecks_current_rule_and_never_extends(requested, approved, expected):
    req = SimpleNamespace(
        request_id="r",
        cloud_provider="azure-dev",
        user_email="u@acme.example",
        account_id="sub",
        requested_duration_hours=requested,
        approved_duration_hours=approved,
        provider_principal_id="p",
        provider_permission_id="i",
    )
    with (
        patch(
            "src.services.revocation.validate_role_policy", return_value={"time_limited": True, "duration_hours": 720}
        ),
        patch("src.services.revocation._revocation_deadline", return_value=None),
        patch("src.core.policies.evaluate_request", return_value=decide([rule()])) as check,
    ):
        assert _schedule_arguments(req, {}, "Owner", None)["duration_hours"] == expected
        check.return_value = decide([])
        with pytest.raises(ValueError):
            _schedule_arguments(req, {}, "Owner", None)


def test_worker_rechecks_role_mapping_rule_and_scheduled_window():
    from src.app_grant_worker import _azure_add_allowed
    from tests.support.azure_roles import ROLES

    req = SimpleNamespace(
        cloud_provider="azure-dev",
        user_email="u@acme.example",
        account_id="sub",
        permission="Owner",
        provider_permission_id=ROLES["Owner"],
        provider_principal_id="u@acme.example",
        grant_started_at="2026-01-01T00:00:00+00:00",
        approval_mode="manual",
        approved_duration_hours=None,
        requested_duration_hours=2,
    )
    start = 1767225600
    snapshot = {}
    with patch("src.app_grant_worker._azure_worker_rule", return_value=(decide([rule()]), 25)) as check:
        assert _azure_add_allowed(req, start + 7200, snapshot)
        assert snapshot["azure_ruleset_version"] == 25
        assert not _azure_add_allowed(req, start + 7201, snapshot)
        req.permission = "Reader"
        assert not _azure_add_allowed(req, start + 7200, snapshot)
        req.permission = "Owner"
        req.approval_mode = "global"
        assert not _azure_add_allowed(req, start + 7200, snapshot)
        req.approval_mode = "manual"
        check.return_value = decide([rule(azure_max_hours=1)]), 26
        assert not _azure_add_allowed(req, start + 7200, snapshot)
        check.return_value = decide([]), 27
        assert not _azure_add_allowed(req, start + 3600, snapshot)


def test_workflow_stored_as_dynamodb_numbers_shortens_new_azure_grants():
    from src.services import submission_delivery as delivery

    req = SimpleNamespace(cloud_provider="azure-dev", account_id="sub", permission="Owner", requested_duration_hours=3)
    rows = [
        {
            "workflow_id": "fallback",
            "enabled": True,
            "priority": Decimal("7"),
            "conditions": {"providers_in": ["azure-dev"]},
            "action": {"auto_approve": True},
        },
        {
            "workflow_id": "first",
            "enabled": True,
            "priority": Decimal("1"),
            "conditions": {"requested_duration_lte": Decimal("4")},
            "action": {"auto_approve": True, "duration_hours": Decimal("1")},
        },
    ]
    with (
        patch("src.services.dynamo.scan_workflow_items", return_value=rows),
        patch.object(delivery, "user_group_ids", return_value=set()),
    ):
        selected = delivery._workflow_decision(req, "u@acme.example")
    assert selected.workflow_id == "first"
    assert delivery._approved_duration(req, {"time_limited": True, "duration_hours": 3}, selected) == 1


def test_worker_uses_protected_rule_and_only_requesters_live_groups(monkeypatch):
    from src.app_grant_worker import _azure_worker_rule

    monkeypatch.setenv("POLICY_AUTHORITY_TABLE", "protected")
    req = SimpleNamespace(
        user_email="u@acme.example", cloud_provider="azure-dev", account_id="sub", permission="Owner"
    )
    doc = {
        "default_action": "deny",
        "rules": [rule(principal={"groups": ["g", "other"]}, azure_max_hours=Decimal("2"))],
    }
    with (
        patch("src.security.policy_authority.PolicyAuthorityStore") as store,
        patch("src.core.policies.get_ruleset", side_effect=AssertionError("public projection")),
        patch(
            "src.core.policies.get_scim_user_by_email",
            return_value={"active": True, "scim_id": "u", "group_ids": ["g", "unrelated"]},
        ),
        patch("src.core.scim_store.get_group_record", return_value={"scim_id": "g", "member_ids": ["u"]}) as lookup,
    ):
        store.return_value.read.return_value.value = doc
        assert _azure_worker_rule(req)[0].azure_max_hours == 2
        lookup.assert_called_once_with("g")
        store.return_value.read.assert_called_once_with("ruleset")
        lookup.return_value = {"scim_id": "g", "member_ids": []}
        assert _azure_worker_rule(req)[0].action == "deny"
        lookup.return_value = None
        assert _azure_worker_rule(req)[0].action == "deny"


def test_rule_cap_roundtrip_and_picker():
    from src.core.requestable import azure_picker_hours
    from src.core.ruleset_authoring import normalise_console_rules

    rows = normalise_console_rules([rule()])
    policies.validate_ruleset("deny", rows)
    with (
        patch("src.core.policies.get_ruleset", return_value={"rules": rows, "default_action": "deny"}),
        patch("src.core.policies.get_scim_user_by_email", return_value={"active": True}),
    ):
        assert azure_picker_hours("u@acme.example", "azure-dev", "sub", ["Owner", "User Access Administrator"]) == {
            "Owner": 3
        }
        assert not azure_picker_hours("u@acme.example", "azure-dev", "other", ["Owner"])


def test_picker_hides_timed_permissions_on_read_failure():
    from src.core.requestable import azure_picker_hours

    with patch("src.core.policies.load_ruleset_snapshot", side_effect=TimeoutError):
        assert azure_picker_hours("u@acme.example", "azure-dev", "sub", ["Owner"]) == {}
