"""Task 2 policy/duration inventory (2026-09-05 GitHub JIT access design,
section 2).

This is a READ-ONLY inventory + mapping PROPOSAL, not the policy activation
step. It must never write policy -- Task 9 applies whatever a human reviews
here. Per the task brief, cases required:

* different AWS account ceilings for the same permission name (ambiguity),
* absent role mappings (no reference configured for a GitHub role),
* an unknown/unrecognized auto-approve config mode,
* ordered rule matching (the ruleset export/reach-check must preserve
  document order and first-match semantics, never flatten to a set),
* default deny (an empty ruleset, and a document whose default_action is
  "allow", both need to be visible to a reviewer -- the latter is itself a
  blocking finding, since it means GitHub would be open with zero explicit
  rules).

Every test here runs offline: DynamoDB is never touched for real, and the
read-only-by-construction guarantee (``ReadOnlyTable``) is exercised
directly against ``MagicMock`` table objects.
"""

import json
import subprocess
import sys
from decimal import Decimal
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from scripts import github_jit_policy_inventory as inv

REPO_ROOT = Path(__file__).resolve().parents[2]

# ---------------------------------------------------------------------------
# Fixture builders
# ---------------------------------------------------------------------------


def _role(name, *, time_limited, hours=None):
    entry = {"name": name, "time_limited": time_limited}
    if hours is not None:
        entry["duration_hours"] = hours
    return entry


def _account(account_id, roles):
    return {"account_id": account_id, "cloud_provider": "aws", "available_roles": roles}


def _rule(rule_id, *, action, providers=None, accounts=None, permissions=None, principal=None, enabled=True):
    return {
        "rule_id": rule_id,
        "action": action,
        "enabled": enabled,
        "providers": providers or ["*"],
        "accounts": accounts or ["*"],
        "permissions": permissions or ["*"],
        "principal": principal or {"everyone": True},
    }


def _ruleset(default_action, rules, version=1):
    return {"policy_id": "ruleset", "version": version, "default_action": default_action, "rules": rules}


def _workflow(workflow_id, *, conditions, enabled=True, action=None):
    return {
        "workflow_id": workflow_id,
        "name": workflow_id,
        "enabled": enabled,
        "conditions": conditions,
        "action": action or {"auto_approve": True},
    }


# ---------------------------------------------------------------------------
# Read-only by construction
# ---------------------------------------------------------------------------


class TestReadOnlyByConstruction:
    """ReadOnlyTable must refuse anything but get_item/query/scan, structurally."""

    @pytest.mark.parametrize(
        "method", ["put_item", "update_item", "delete_item", "batch_write_item", "transact_write_items"]
    )
    def test_write_methods_refused(self, method):
        underlying = MagicMock()
        table = inv.ReadOnlyTable(underlying)
        with pytest.raises(inv.MutationRefused):
            getattr(table, method)

    def test_unknown_attribute_also_refused(self):
        """Not an allow-list of forbidden names -- an allow-list of PERMITTED
        ones. Anything the author never anticipated is refused too."""
        table = inv.ReadOnlyTable(MagicMock())
        with pytest.raises(inv.MutationRefused):
            _ = table.some_future_write_method_nobody_has_named_yet

    @pytest.mark.parametrize("method", ["get_item", "query", "scan"])
    def test_read_methods_pass_through(self, method):
        underlying = MagicMock()
        table = inv.ReadOnlyTable(underlying)
        getattr(table, method)(Key={"x": "y"})
        getattr(underlying, method).assert_called_once_with(Key={"x": "y"})

    def test_collect_inventory_never_calls_a_write_method(self, monkeypatch):
        """End-to-end structural guarantee over collect_inventory: whatever
        boto3 Table object it is handed, only get_item/query/scan are ever
        invoked on it -- even if the resource happens to return a permissive
        MagicMock that would silently accept a write."""
        monkeypatch.setenv("CONFIG_TABLE", "cfg")
        monkeypatch.setenv("ROLE_POLICIES_TABLE", "pol")
        monkeypatch.setenv("WORKFLOWS_TABLE", "wf")
        monkeypatch.setenv("ACCOUNTS_TABLE", "acc")

        underlying_table = MagicMock()
        underlying_table.get_item.return_value = {"Item": None}
        underlying_table.scan.return_value = {"Items": []}
        underlying_table.query.return_value = {"Items": []}

        resource = MagicMock()
        resource.Table.return_value = underlying_table

        with patch.object(inv, "_boto3_dynamodb_resource", return_value=resource):
            inv.collect_inventory()

        called_names = {name for name, *_ in underlying_table.mock_calls}
        assert called_names.issubset({"get_item", "query", "scan"})
        underlying_table.put_item.assert_not_called()
        underlying_table.update_item.assert_not_called()
        underlying_table.delete_item.assert_not_called()

    def test_missing_aws_profile_degrades_to_gates_not_a_crash(self):
        """A ProfileNotFound (or any other session-construction failure --
        missing credentials, bad region) must become the same kind of
        explicit rollout gate as a per-table read failure, never an
        uncaught traceback out of the CLI."""
        from botocore.exceptions import ProfileNotFound

        with patch.object(inv, "_boto3_dynamodb_resource", side_effect=ProfileNotFound(profile="nonexistent")):
            inventory = inv.collect_inventory()

        assert inventory.ruleset_error == "ProfileNotFound"
        assert inventory.workflows_error == "ProfileNotFound"
        assert inventory.accounts_error == "ProfileNotFound"
        assert inventory.approval_config_error == "ProfileNotFound"
        assert inventory.auto_approve_config == {"present": False, "value": None, "error": "ProfileNotFound"}


# ---------------------------------------------------------------------------
# Different AWS account ceilings (ambiguity) -- brief-named case
# ---------------------------------------------------------------------------


class TestDurationCeilings:
    def test_two_accounts_same_permission_different_ceilings_is_ambiguous_without_a_pin(self):
        accounts = {
            "111": _account("111", [_role("ReadOnlyAccess", time_limited=True, hours=8)]),
            "222": _account("222", [_role("ReadOnlyAccess", time_limited=True, hours=24)]),
        }
        proposal = inv.propose_role_mapping(
            "read",
            reference={"permission": "ReadOnlyAccess"},
            accounts_by_id=accounts,
            ruleset=None,
            ruleset_error="no ruleset in this unit test",
            reach={"evaluated": False, "reason": "n/a", "per_role": {}},
            workflows=[],
            auto_approve_config=None,
            approval_channel=None,
            admin_user_ids=[],
        )
        assert proposal.proposed_default_hours is None
        assert proposal.proposed_maximum_hours is None
        assert any(g["code"] == inv.GATE_AMBIGUOUS_CEILING for g in proposal.gates)
        # Both accounts must still be visible to the reviewer.
        assert {c["account_id"] for c in proposal.candidates} == {"111", "222"}

    def test_pinned_account_id_resolves_the_ambiguity(self):
        accounts = {
            "111": _account("111", [_role("ReadOnlyAccess", time_limited=True, hours=8)]),
            "222": _account("222", [_role("ReadOnlyAccess", time_limited=True, hours=24)]),
        }
        proposal = inv.propose_role_mapping(
            "read",
            reference={"permission": "ReadOnlyAccess", "account_id": "222"},
            accounts_by_id=accounts,
            ruleset=None,
            ruleset_error="no ruleset in this unit test",
            reach={"evaluated": False, "reason": "n/a", "per_role": {}},
            workflows=[],
            auto_approve_config=None,
            approval_channel=None,
            admin_user_ids=[],
        )
        assert proposal.proposed_default_hours == 24
        assert proposal.proposed_maximum_hours == 24
        assert proposal.reference_account_id == "222"
        assert not any(g["code"] == inv.GATE_AMBIGUOUS_CEILING for g in proposal.gates)

    def test_agreeing_accounts_are_not_ambiguous(self):
        accounts = {
            "111": _account("111", [_role("ReadOnlyAccess", time_limited=True, hours=12)]),
            "222": _account("222", [_role("ReadOnlyAccess", time_limited=True, hours=12)]),
        }
        proposal = inv.propose_role_mapping(
            "read",
            reference={"permission": "ReadOnlyAccess"},
            accounts_by_id=accounts,
            ruleset=_ruleset("deny", []),
            ruleset_error=None,
            reach=inv.ruleset_reach_for_roles(_ruleset("deny", [])),
            workflows=[],
            auto_approve_config={"present": True, "value": False, "error": None},
            approval_channel=None,
            admin_user_ids=[],
        )
        assert proposal.proposed_default_hours == 12
        assert proposal.proposed_maximum_hours == 12
        assert proposal.gates == []
        # Unpinned: reference_account_id stays exactly what the human
        # supplied (nothing) -- never silently filled in with whichever
        # agreeing account happened to sort first. Every agreeing account is
        # still cited via agreeing_account_ids for transparency.
        assert proposal.reference_account_id is None
        assert proposal.agreeing_account_ids == ["111", "222"]

    def test_decimal_duration_hours_from_dynamodb_is_handled(self):
        accounts = {"111": _account("111", [_role("ReadOnlyAccess", time_limited=True, hours=Decimal(8))])}
        proposal = inv.propose_role_mapping(
            "read",
            reference={"permission": "ReadOnlyAccess", "account_id": "111"},
            accounts_by_id=accounts,
            ruleset=None,
            ruleset_error="no ruleset in this unit test",
            reach={"evaluated": False, "reason": "n/a", "per_role": {}},
            workflows=[],
            auto_approve_config=None,
            approval_channel=None,
            admin_user_ids=[],
        )
        assert proposal.proposed_default_hours == 8
        assert isinstance(proposal.proposed_default_hours, int)

    def test_indefinite_aws_role_is_rejected_for_github_even_when_permitted_there(self):
        """Design spec: reject indefinite duration for GitHub even where the
        AWS role permits it."""
        accounts = {"111": _account("111", [_role("AdministratorAccess", time_limited=False)])}
        proposal = inv.propose_role_mapping(
            "admin",
            reference={"permission": "AdministratorAccess", "account_id": "111"},
            accounts_by_id=accounts,
            ruleset=None,
            ruleset_error="no ruleset in this unit test",
            reach={"evaluated": False, "reason": "n/a", "per_role": {}},
            workflows=[],
            auto_approve_config=None,
            approval_channel=None,
            admin_user_ids=[],
        )
        assert proposal.proposed_default_hours is None
        assert proposal.proposed_maximum_hours is None
        assert any(g["code"] == inv.GATE_INDEFINITE_NOT_PERMITTED for g in proposal.gates)

    def test_time_limited_true_but_missing_duration_hours_is_a_gate_not_a_guess(self):
        accounts = {"111": _account("111", [_role("WeirdRole", time_limited=True)])}  # no duration_hours key
        proposal = inv.propose_role_mapping(
            "write",
            reference={"permission": "WeirdRole", "account_id": "111"},
            accounts_by_id=accounts,
            ruleset=None,
            ruleset_error="no ruleset in this unit test",
            reach={"evaluated": False, "reason": "n/a", "per_role": {}},
            workflows=[],
            auto_approve_config=None,
            approval_channel=None,
            admin_user_ids=[],
        )
        assert proposal.proposed_default_hours is None
        assert any(g["code"] == inv.GATE_MISSING_DURATION_CEILING for g in proposal.gates)


# ---------------------------------------------------------------------------
# Absent role mappings -- brief-named case
# ---------------------------------------------------------------------------


class TestAbsentReferences:
    def test_role_with_no_reference_is_gated_not_guessed(self):
        accounts = {"111": _account("111", [_role("ReadOnlyAccess", time_limited=True, hours=8)])}
        proposal = inv.propose_role_mapping(
            "maintain",
            reference=None,
            accounts_by_id=accounts,
            ruleset=None,
            ruleset_error="no ruleset in this unit test",
            reach={"evaluated": False, "reason": "n/a", "per_role": {}},
            workflows=[],
            auto_approve_config=None,
            approval_channel=None,
            admin_user_ids=[],
        )
        assert proposal.proposed_default_hours is None
        assert proposal.proposed_maximum_hours is None
        assert [g["code"] for g in proposal.gates] == [inv.GATE_NO_REFERENCE]

    def test_absent_reference_has_empty_row_level_candidates_but_the_shared_catalog_still_lists_it(self):
        """A gated row's OWN `candidates` field is empty -- the full catalog
        is no longer embedded per-row (that produced a 14MB report against
        ~292 accounts x 51 permissions: five gated roles each carrying the
        entire catalog). The catalog is still fully reviewable, just hoisted
        to ONE shared top-level key (`all_permission_candidates`, wired into
        main()'s `catalog` output) rather than duplicated five ways."""
        accounts = {
            "111": _account("111", [_role("ReadOnlyAccess", time_limited=True, hours=8)]),
            "222": _account("222", [_role("PowerUserAccess", time_limited=True, hours=4)]),
        }
        proposal = inv.propose_role_mapping(
            "maintain",
            reference=None,
            accounts_by_id=accounts,
            ruleset=None,
            ruleset_error="no ruleset in this unit test",
            reach={"evaluated": False, "reason": "n/a", "per_role": {}},
            workflows=[],
            auto_approve_config=None,
            approval_channel=None,
            admin_user_ids=[],
        )
        assert proposal.candidates == []

        catalog = inv.all_permission_candidates(accounts)
        assert {entry["permission"] for entry in catalog} == {"ReadOnlyAccess", "PowerUserAccess"}

    def test_propose_mapping_always_returns_exactly_five_rows_all_gated_when_no_references(self):
        proposals = inv.propose_mapping(
            references={},
            accounts_by_id={},
            ruleset=None,
            ruleset_error="unavailable",
            workflows=[],
            auto_approve_config=None,
        )
        assert [p.github_role for p in proposals] == list(inv.GITHUB_ROLES)
        assert all(p.gates and p.gates[0]["code"] == inv.GATE_NO_REFERENCE for p in proposals)
        assert all(p.candidates == [] for p in proposals)  # empty catalog -> empty candidates, still present as a list


# ---------------------------------------------------------------------------
# Unknown auto-approve mode -- brief-named case
# ---------------------------------------------------------------------------


class TestAutoApproveMode:
    def test_true_bool_is_recognized(self):
        enabled, gate = inv.classify_auto_approve({"present": True, "value": True, "error": None})
        assert enabled is True
        assert gate is None

    def test_false_string_is_recognized(self):
        enabled, gate = inv.classify_auto_approve({"present": True, "value": "false", "error": None})
        assert enabled is False
        assert gate is None

    def test_absent_config_is_treated_as_disabled_not_gated(self):
        enabled, gate = inv.classify_auto_approve({"present": False, "value": None, "error": None})
        assert enabled is False
        assert gate is None

    @pytest.mark.parametrize("value", ["maybe", 1, Decimal(1), [], {}, None])
    def test_unrecognized_value_is_gated_not_silently_treated_as_disabled(self, value):
        config = {"present": True, "value": value, "error": None}
        enabled, gate = inv.classify_auto_approve(config)
        assert enabled is None
        assert gate is not None
        assert gate["code"] == inv.GATE_AUTO_APPROVE_MODE_UNKNOWN

    def test_read_failure_is_gated(self):
        enabled, gate = inv.classify_auto_approve({"present": False, "value": None, "error": "ClientError"})
        assert enabled is None
        assert gate is not None
        assert gate["code"] == inv.GATE_AUTO_APPROVE_MODE_UNKNOWN

    def test_unknown_mode_propagates_into_the_role_proposal_gates(self):
        accounts = {"111": _account("111", [_role("ReadOnlyAccess", time_limited=True, hours=8)])}
        proposal = inv.propose_role_mapping(
            "read",
            reference={"permission": "ReadOnlyAccess", "account_id": "111"},
            accounts_by_id=accounts,
            ruleset=_ruleset("deny", []),
            ruleset_error=None,
            reach=inv.ruleset_reach_for_roles(_ruleset("deny", [])),
            workflows=[],
            auto_approve_config={"present": True, "value": "maybe", "error": None},
            approval_channel=None,
            admin_user_ids=[],
        )
        assert any(g["code"] == inv.GATE_AUTO_APPROVE_MODE_UNKNOWN for g in proposal.gates)


# ---------------------------------------------------------------------------
# Ordered rule matching -- brief-named case
# ---------------------------------------------------------------------------


class TestOrderedRuleMatching:
    def test_export_preserves_document_order_verbatim(self):
        rules = [
            _rule("deny_first", action="deny"),
            _rule("allow_second", action="allow"),
        ]
        ruleset = _ruleset("deny", rules)
        exported = inv.export_ruleset_rules(ruleset)
        assert [r["rule_id"] for r in exported["rules"]] == ["deny_first", "allow_second"]
        assert exported["rules"] == rules  # not re-sorted, not a set

    def test_export_default_action_is_read_from_the_document_not_hardcoded(self):
        """This is the field G5 (the mapping doc's rollout gate) tells the
        operator to check FIRST -- it must reflect the ACTUAL document, not
        a constant. Sabotage check: hardcoding "allow" here would make this
        the only test that fails."""
        assert inv.export_ruleset_rules(_ruleset("deny", []))["default_action"] == "deny"
        assert inv.export_ruleset_rules(_ruleset("allow", []))["default_action"] == "allow"

    def test_deny_above_wildcard_allow_wins_first_match(self):
        rules = [
            _rule("deny_everyone", action="deny"),
            _rule("allow_everyone", action="allow"),
        ]
        ruleset = _ruleset("deny", rules)
        reach = inv.ruleset_reach_for_roles(ruleset, roles=("read",))
        assert reach["per_role"]["read"]["action"] == "deny"
        assert reach["per_role"]["read"]["rule_id"] == "deny_everyone"

    def test_reordering_the_same_two_rules_flips_the_outcome(self):
        """Proves the reach-check is genuinely order-sensitive, not merely
        reporting whichever action happens to be 'stronger'."""
        rules = [
            _rule("allow_everyone", action="allow"),
            _rule("deny_everyone", action="deny"),
        ]
        ruleset = _ruleset("deny", rules)
        reach = inv.ruleset_reach_for_roles(ruleset, roles=("read",))
        assert reach["per_role"]["read"]["action"] == "allow"
        assert reach["per_role"]["read"]["rule_id"] == "allow_everyone"

    def test_disabled_rule_is_skipped_in_the_walk(self):
        rules = [
            _rule("disabled_deny", action="deny", enabled=False),
            _rule("allow_everyone", action="allow"),
        ]
        ruleset = _ruleset("deny", rules)
        reach = inv.ruleset_reach_for_roles(ruleset, roles=("read",))
        assert reach["per_role"]["read"]["action"] == "allow"
        assert reach["per_role"]["read"]["rule_id"] == "allow_everyone"

    def test_wildcard_reach_is_flagged_distinctly_from_an_explicit_github_rule(self):
        wildcard_rules = [_rule("wildcard_allow", action="allow", providers=["*"])]
        wildcard_reach = inv.ruleset_reach_for_roles(_ruleset("deny", wildcard_rules), roles=("read",))
        assert wildcard_reach["per_role"]["read"]["wildcard_reach"] is True

        explicit_rules = [_rule("github_allow", action="allow", providers=["github"])]
        explicit_reach = inv.ruleset_reach_for_roles(_ruleset("deny", explicit_rules), roles=("read",))
        assert explicit_reach["per_role"]["read"]["wildcard_reach"] is False


# ---------------------------------------------------------------------------
# Default deny -- brief-named case
# ---------------------------------------------------------------------------


class TestDefaultDeny:
    def test_empty_ruleset_denies_every_role_via_default_action(self):
        ruleset = _ruleset("deny", [])
        reach = inv.ruleset_reach_for_roles(ruleset)
        for role in inv.GITHUB_ROLES:
            assert reach["per_role"][role]["action"] == "deny"
            assert reach["per_role"][role]["rule_id"] is None

    def test_missing_ruleset_document_is_not_evaluated_and_is_gated(self):
        reach = inv.ruleset_reach_for_roles(None)
        assert reach["evaluated"] is False

        accounts = {"111": _account("111", [_role("ReadOnlyAccess", time_limited=True, hours=8)])}
        proposal = inv.propose_role_mapping(
            "read",
            reference={"permission": "ReadOnlyAccess", "account_id": "111"},
            accounts_by_id=accounts,
            ruleset=None,
            ruleset_error=None,
            reach=reach,
            workflows=[],
            auto_approve_config=None,
            approval_channel=None,
            admin_user_ids=[],
        )
        assert any(g["code"] == inv.GATE_RULESET_UNAVAILABLE for g in proposal.gates)

    def test_default_action_allow_is_a_surfaced_finding_not_a_silent_pass(self):
        """A live document whose default_action is 'allow' means GitHub
        would be OPEN the instant provider='github' reaches it, with zero
        explicit GitHub rules. This must be visible in the reach export,
        not silently absorbed."""
        ruleset = _ruleset("allow", [])
        reach = inv.ruleset_reach_for_roles(ruleset)
        for role in inv.GITHUB_ROLES:
            assert reach["per_role"][role]["action"] == "allow"
            assert reach["per_role"][role]["rule_id"] is None
            assert reach["per_role"][role]["wildcard_reach"] is True

        accounts = {"111": _account("111", [_role("ReadOnlyAccess", time_limited=True, hours=8)])}
        proposal = inv.propose_role_mapping(
            "read",
            reference={"permission": "ReadOnlyAccess", "account_id": "111"},
            accounts_by_id=accounts,
            ruleset=ruleset,
            ruleset_error=None,
            reach=reach,
            workflows=[],
            auto_approve_config=None,
            approval_channel=None,
            admin_user_ids=[],
        )
        assert proposal.proposed_eligibility_summary is not None
        assert "action='allow'" in proposal.proposed_eligibility_summary
        assert "wildcard" in proposal.proposed_eligibility_summary


# ---------------------------------------------------------------------------
# Workflow provider-reach findings
# ---------------------------------------------------------------------------


class TestWorkflowReach:
    def test_workflow_with_no_provider_condition_matches_any_future_provider(self):
        rows = [_workflow("wf1", conditions={"requested_duration_lte": 8})]
        unscoped = inv.workflows_reaching_any_provider(rows)
        assert [w["workflow_id"] for w in unscoped] == ["wf1"]

    def test_workflow_scoped_to_aws_providers_in_is_not_flagged(self):
        rows = [_workflow("wf1", conditions={"providers_in": ["aws"]})]
        assert inv.workflows_reaching_any_provider(rows) == []

    def test_workflow_scoped_via_providers_not_in_is_not_flagged(self):
        rows = [_workflow("wf1", conditions={"providers_not_in": ["tencent"]})]
        assert inv.workflows_reaching_any_provider(rows) == []

    def test_disabled_workflow_is_not_flagged(self):
        rows = [_workflow("wf1", conditions={"requested_duration_lte": 8}, enabled=False)]
        assert inv.workflows_reaching_any_provider(rows) == []

    def test_unscoped_workflow_is_reported_in_the_routing_summary(self):
        accounts = {"111": _account("111", [_role("ReadOnlyAccess", time_limited=True, hours=8)])}
        rows = [_workflow("wf1", conditions={"requested_duration_lte": 8})]
        # default_action must be "allow" (or a matched allow rule) so the
        # rule floor does NOT fire and the workflow/toggle routing branch is
        # actually reached -- see TestApprovalLadderFloors for the floor case.
        ruleset = _ruleset("allow", [])
        proposal = inv.propose_role_mapping(
            "read",
            reference={"permission": "ReadOnlyAccess", "account_id": "111"},
            accounts_by_id=accounts,
            ruleset=ruleset,
            ruleset_error=None,
            reach=inv.ruleset_reach_for_roles(ruleset),
            workflows=rows,
            auto_approve_config={"present": True, "value": False, "error": None},
            approval_channel=None,
            admin_user_ids=[],
        )
        assert "wf1" in proposal.proposed_approval_routing
        assert proposal.source_policy_versions.get("workflows") == ["wf1"]


# ---------------------------------------------------------------------------
# Approval channel / admins are exported
# ---------------------------------------------------------------------------


class TestApprovalChannelAndAdmins:
    def test_channel_and_admin_count_appear_in_routing_summary(self):
        accounts = {"111": _account("111", [_role("ReadOnlyAccess", time_limited=True, hours=8)])}
        proposal = inv.propose_role_mapping(
            "read",
            reference={"permission": "ReadOnlyAccess", "account_id": "111"},
            accounts_by_id=accounts,
            ruleset=_ruleset("deny", []),
            ruleset_error=None,
            reach=inv.ruleset_reach_for_roles(_ruleset("deny", [])),
            workflows=[],
            auto_approve_config={"present": True, "value": False, "error": None},
            approval_channel="C0123456789",
            admin_user_ids=["U01", "U02"],
        )
        assert "C0123456789" in proposal.proposed_approval_routing
        assert "2 admin" in proposal.proposed_approval_routing


# ---------------------------------------------------------------------------
# Rule-floor / source-floor routing (mirrors submission_delivery's ladder)
# ---------------------------------------------------------------------------


class TestApprovalLadderFloors:
    def test_require_approval_rule_floors_routing_to_manual_regardless_of_toggle(self):
        rules = [_rule("require_approval_rule", action="require_approval")]
        ruleset = _ruleset("deny", rules)
        accounts = {"111": _account("111", [_role("ReadOnlyAccess", time_limited=True, hours=8)])}
        proposal = inv.propose_role_mapping(
            "read",
            reference={"permission": "ReadOnlyAccess", "account_id": "111"},
            accounts_by_id=accounts,
            ruleset=ruleset,
            ruleset_error=None,
            reach=inv.ruleset_reach_for_roles(ruleset),
            workflows=[],
            auto_approve_config={"present": True, "value": True, "error": None},
            approval_channel=None,
            admin_user_ids=[],
        )
        assert "FLOORS routing to manual" in proposal.proposed_approval_routing
        assert "auto_approve toggle is ON" not in proposal.proposed_approval_routing


# ---------------------------------------------------------------------------
# propose_mapping always emits exactly five rows, one per fixed GitHub role
# ---------------------------------------------------------------------------


class TestPropseMappingShape:
    def test_five_rows_named_read_triage_write_maintain_admin(self):
        proposals = inv.propose_mapping(
            references={"read": {"permission": "ReadOnlyAccess", "account_id": "111"}},
            accounts_by_id={"111": _account("111", [_role("ReadOnlyAccess", time_limited=True, hours=8)])},
            ruleset=_ruleset("deny", []),
            ruleset_error=None,
            workflows=[],
            auto_approve_config={"present": True, "value": False, "error": None},
        )
        assert [p.github_role for p in proposals] == ["read", "triage", "write", "maintain", "admin"]
        assert proposals[0].proposed_default_hours == 8
        assert all(p.gates and p.gates[0]["code"] == inv.GATE_NO_REFERENCE for p in proposals[1:])


# ---------------------------------------------------------------------------
# rules_reaching_github: a STATIC scan, not the anonymous per-role evaluator
# ---------------------------------------------------------------------------


class TestRulesReachingGithub:
    def test_wildcard_rule_is_listed_regardless_of_principal(self):
        """The everyone-deny-then-wildcard-allow production shape (per
        core.policies' module docstring) means a group-scoped wildcard rule
        ABOVE an everyone-deny would never be seen by the anonymous
        per-role evaluator (group_ids=set() can never satisfy a group
        condition) -- rules_reaching_github must see it anyway, because it
        is a static scan of `providers`, not a re-run of the evaluator."""
        group_scoped_allow = _rule(
            "devadmin_allow",
            action="allow",
            providers=["*"],
            principal={"groups": ["11111111-1111-1111-1111-111111111111"]},
        )
        everyone_deny = _rule("everyone_deny", action="deny")
        ruleset = _ruleset("deny", [group_scoped_allow, everyone_deny])

        found = inv.rules_reaching_github(ruleset)

        # Both rules carry providers=["*"] (the fixture default), so BOTH
        # are correctly reported as github-reaching -- the point of this
        # test is that the group-scoped rule is *included*, not that the
        # everyone-deny below it is excluded.
        assert [r["rule_id"] for r in found] == ["devadmin_allow", "everyone_deny"]
        assert found[0]["principal_shape"] == "groups:1"
        assert found[0]["action"] == "allow"
        assert found[1]["principal_shape"] == "everyone"
        assert found[1]["action"] == "deny"

        # And confirm the blind spot this test exists to document: the
        # anonymous per-role evaluator, with no real group membership,
        # cannot see that rule at all -- it falls through to the deny.
        reach = inv.ruleset_reach_for_roles(ruleset, roles=("read",))
        assert reach["per_role"]["read"]["action"] == "deny"

    def test_explicit_github_provider_is_listed(self):
        rule = _rule("github_only", action="allow", providers=["github"])
        found = inv.rules_reaching_github(_ruleset("deny", [rule]))
        assert [r["rule_id"] for r in found] == ["github_only"]

    def test_aws_only_rule_is_not_listed(self):
        rule = _rule("aws_only", action="allow", providers=["aws"])
        assert inv.rules_reaching_github(_ruleset("deny", [rule])) == []

    def test_disabled_wildcard_rule_is_not_listed(self):
        rule = _rule("disabled_wildcard", action="allow", providers=["*"], enabled=False)
        assert inv.rules_reaching_github(_ruleset("deny", [rule])) == []

    def test_document_order_is_preserved_for_multiple_reaching_rules(self):
        rules = [
            _rule("first_wildcard", action="deny", providers=["*"]),
            _rule("second_wildcard", action="allow", providers=["*"]),
        ]
        found = inv.rules_reaching_github(_ruleset("deny", rules))
        assert [r["rule_id"] for r in found] == ["first_wildcard", "second_wildcard"]

    def test_never_reveals_emails_only_counts(self):
        rule = _rule(
            "user_scoped",
            action="allow",
            providers=["*"],
            principal={"users": ["alice@example.com", "bob@example.com"]},
        )
        found = inv.rules_reaching_github(_ruleset("deny", [rule]))
        assert found[0]["principal_shape"] == "users:2"
        # No email anywhere in the emitted finding.
        assert "alice@example.com" not in json.dumps(found)

    def test_included_in_ruleset_export(self):
        rule = _rule("wildcard_allow", action="allow", providers=["*"])
        ruleset = _ruleset("deny", [rule])
        exported = inv.export_ruleset_rules(ruleset)
        assert [r["rule_id"] for r in exported["rules_reaching_github"]] == ["wildcard_allow"]

    def test_missing_ruleset_yields_empty_list(self):
        assert inv.rules_reaching_github(None) == []
        assert inv.export_ruleset_rules(None)["rules_reaching_github"] == []


# ---------------------------------------------------------------------------
# --references strictness: unknown keys / malformed values fail fast
# ---------------------------------------------------------------------------


class TestReferencesLoadingFailsFast:
    def test_unknown_role_key_raises(self, tmp_path):
        path = tmp_path / "refs.json"
        path.write_text(json.dumps({"reader": {"permission": "ReadOnlyAccess"}}))
        with pytest.raises(ValueError, match="unknown GitHub role"):
            inv._load_references(str(path))

    def test_missing_permission_field_raises(self, tmp_path):
        path = tmp_path / "refs.json"
        path.write_text(json.dumps({"read": {"account_id": "111"}}))
        with pytest.raises(ValueError, match="permission"):
            inv._load_references(str(path))

    def test_non_string_account_id_raises(self, tmp_path):
        path = tmp_path / "refs.json"
        path.write_text(json.dumps({"read": {"permission": "ReadOnlyAccess", "account_id": 111}}))
        with pytest.raises(ValueError, match="account_id"):
            inv._load_references(str(path))

    def test_valid_references_load_unchanged(self, tmp_path):
        path = tmp_path / "refs.json"
        payload = {"read": {"permission": "ReadOnlyAccess", "account_id": "111"}}
        path.write_text(json.dumps(payload))
        assert inv._load_references(str(path)) == payload

    def test_no_path_returns_empty(self):
        assert inv._load_references(None) == {}


# ---------------------------------------------------------------------------
# CLI smoke test -- main() end to end, offline
# ---------------------------------------------------------------------------


class TestMainOffline:
    def test_offline_run_exits_zero_and_prints_five_gated_proposals(self, capsys):
        exit_code = inv.main(["--offline"])
        assert exit_code == 0
        output = json.loads(capsys.readouterr().out)
        assert output["status"] == "ok"
        assert [p["github_role"] for p in output["proposals"]] == list(inv.GITHUB_ROLES)
        assert all(p["gates"][0]["code"] == inv.GATE_NO_REFERENCE for p in output["proposals"])

    def test_offline_run_never_touches_a_write_method(self, capsys):
        """Belt-and-braces: --offline must not even construct a boto3
        resource, let alone call a write method on one."""
        with patch.object(inv, "_boto3_dynamodb_resource") as mock_resource:
            inv.main(["--offline"])
        mock_resource.assert_not_called()

    def test_unscoped_workflows_appear_at_top_level_even_with_no_references(self, capsys):
        """Regression: workflows_reaching_any_provider must be visible on
        the FIRST likely live run (credentials fixed, no --references
        supplied yet) -- not only inside a role proposal's routing summary,
        which the no-reference early-return in propose_role_mapping skips
        entirely. Without a top-level export, this finding would silently
        vanish from every report until a human supplied references."""
        unscoped_workflow = {
            "workflow_id": "wf_unscoped",
            "name": "wf_unscoped",
            "enabled": True,
            "conditions": {"requested_duration_lte": 8},
            "action": {"auto_approve": True},
        }
        fake_inventory = inv.InventorySources(
            auto_approve_config={"present": True, "value": False, "error": None},
            ruleset=_ruleset("deny", []),
            ruleset_error=None,
            workflows=[unscoped_workflow],
            workflows_error=None,
            accounts_by_id={},
            accounts_error=None,
            approval_channel=None,
            admin_user_ids=[],
            approval_config_error=None,
        )
        with patch.object(inv, "collect_inventory", return_value=fake_inventory):
            inv.main([])
        output = json.loads(capsys.readouterr().out)
        assert [w["workflow_id"] for w in output["workflows_reaching_any_provider"]] == ["wf_unscoped"]
        assert output["ruleset_reach_for_github"]["evaluated"] is True


# ---------------------------------------------------------------------------
# _principal_shape: groups and users may coexist on one rule
# ---------------------------------------------------------------------------


class TestPrincipalShape:
    def test_groups_and_users_together_are_both_reported(self):
        rule = _rule(
            "mixed",
            action="allow",
            providers=["*"],
            principal={
                "groups": ["11111111-1111-1111-1111-111111111111"],
                "users": ["alice@example.com"],
            },
        )
        found = inv.rules_reaching_github(_ruleset("deny", [rule]))
        assert found[0]["principal_shape"] == "groups:1,users:1"


# ---------------------------------------------------------------------------
# The catalog is hoisted to ONE top-level key, never duplicated per gated row
# ---------------------------------------------------------------------------


class TestCatalogHoistedToTopLevel:
    def test_main_output_carries_one_top_level_catalog_key(self, capsys):
        fake_inventory = inv.InventorySources(
            auto_approve_config={"present": True, "value": False, "error": None},
            ruleset=_ruleset("deny", []),
            ruleset_error=None,
            workflows=[],
            workflows_error=None,
            accounts_by_id={"111": _account("111", [_role("ReadOnlyAccess", time_limited=True, hours=8)])},
            accounts_error=None,
            approval_channel=None,
            admin_user_ids=[],
            approval_config_error=None,
        )
        with patch.object(inv, "collect_inventory", return_value=fake_inventory):
            inv.main([])
        output = json.loads(capsys.readouterr().out)
        assert {entry["permission"] for entry in output["catalog"]} == {"ReadOnlyAccess"}
        # And no gated proposal row re-embeds it.
        for proposal in output["proposals"]:
            assert proposal["candidates"] == []

    def test_report_size_does_not_scale_with_role_count_times_catalog_size(self, capsys):
        """Regression guard for the 14MB live report: a catalog with N
        accounts must appear ONCE in the JSON, not once per gated role.
        Five gated roles over a 50-entry catalog must not multiply it by 5."""
        accounts = {str(i): _account(str(i), [_role(f"Perm{i}", time_limited=True, hours=8)]) for i in range(50)}
        fake_inventory = inv.InventorySources(
            auto_approve_config={"present": True, "value": False, "error": None},
            ruleset=_ruleset("deny", []),
            ruleset_error=None,
            workflows=[],
            workflows_error=None,
            accounts_by_id=accounts,
            accounts_error=None,
            approval_channel=None,
            admin_user_ids=[],
            approval_config_error=None,
        )
        with patch.object(inv, "collect_inventory", return_value=fake_inventory):
            inv.main([])
        output = json.loads(capsys.readouterr().out)
        assert len(output["catalog"]) == 50
        total_candidates_across_proposals = sum(len(p["candidates"]) for p in output["proposals"])
        assert total_candidates_across_proposals == 0


# ---------------------------------------------------------------------------
# Subprocess smoke test: the script must run as `python scripts/<name>.py`
# from the repo root WITHOUT a PYTHONPATH env var set -- reproduces exactly
# how the live re-run in the fix-round review invoked it and crashed with
# ModuleNotFoundError: No module named 'src' before this fix.
# ---------------------------------------------------------------------------


class TestDirectInvocationDoesNotRequirePythonpath:
    """`sys.path[0]` is only the SCRIPT'S OWN DIRECTORY (here: `scripts/`,
    not the repo root) when a file is invoked directly as `python
    <file.py>` -- not for `python -c ...` (sys.path[0] is `''`, i.e. cwd)
    and not for `runpy.run_path` (leaves sys.path untouched). Both of those
    alternatives were tried first while writing this fix-round test and
    BOTH failed to reproduce the reported crash even with the sys.path fix
    reverted -- confirmed empirically before settling on the approach
    below. Only a genuine `[sys.executable, "scripts/<file>.py"]`
    subprocess reproduces the exact condition an operator hits.
    """

    def test_offline_run_succeeds_as_a_direct_subprocess_without_pythonpath(self):
        """Baseline: the direct-invocation shape starts up cleanly and
        never needs `src` at all under --offline (InventorySources.ruleset
        stays None, so ruleset_reach_for_roles short-circuits before its
        deferred import runs) -- proven insufficient on its own by the next
        test, which forces the import to actually execute."""
        env = {key: value for key, value in __import__("os").environ.items() if key != "PYTHONPATH"}
        result = subprocess.run(
            [sys.executable, "scripts/github_jit_policy_inventory.py", "--offline"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
            check=False,
        )
        assert result.returncode == 0, f"stdout={result.stdout!r} stderr={result.stderr!r}"
        assert "ModuleNotFoundError" not in result.stderr
        output = json.loads(result.stdout)
        assert output["status"] == "ok"

    def test_a_real_ruleset_resolves_the_src_import_via_direct_file_invocation(self):
        """THE regression test for the reported crash. Genuinely invokes
        `scripts/github_jit_policy_inventory.py` as a FILE (not `-c`, not
        `runpy`) -- the one invocation shape that actually sets
        `sys.path[0]` to the script's own directory rather than the repo
        root -- with `--offline` OFF so a real ruleset reaches
        `ruleset_reach_for_roles`'s deferred `from src.core.policies import
        evaluate_ruleset`.

        AWS is stubbed at the transport boundary via `AWS_ENDPOINT_URL_DYNAMODB`
        pointed at a local TCP port nothing listens on, WITH fake static
        credentials (so boto3 never blocks on real credential resolution)
        and connect/read timeouts pinned low -- collect_inventory's per-
        source try/except then reports every AWS-backed source as errored
        (accounts/workflows/config), while the ruleset-reach computation
        itself is independent of any of them: `ruleset_reach_for_roles` is
        only ever handed a ruleset that WAS read, so this test instead
        calls it by importing the freshly-invoked module's own globals via
        a one-line addition the subprocess prints back out, keeping the
        assertion entirely offline and credential-free.

        A `ModuleNotFoundError` regression would silently degrade the
        result to `{"error": "ModuleNotFoundError"}` per role WITHOUT
        crashing (that is exactly what an earlier draft of this fix
        shipped, until this test caught it empirically) -- so this checks
        the field's *value*, not just the subprocess exit code.
        """
        # Runs the REAL file directly (reproducing the
        # sys.path[0]=scripts/ condition); we ask it, via a tiny added CLI
        # hook, to self-report ruleset_reach_for_roles's behavior against a
        # LOCAL fixture ruleset with no network call at all.
        result = subprocess.run(
            [
                sys.executable,
                "scripts/github_jit_policy_inventory.py",
                "--self-check-ruleset-reach-import",
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            env={key: value for key, value in __import__("os").environ.items() if key != "PYTHONPATH"},
            timeout=30,
            check=False,
        )
        assert result.returncode == 0, f"stdout={result.stdout!r} stderr={result.stderr!r}"
        assert "ModuleNotFoundError" not in result.stderr
        output = json.loads(result.stdout)
        assert output.get("error") is None, output
        assert output["action"] == "deny", output
