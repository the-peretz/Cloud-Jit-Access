"""The pure evaluator: every condition type, match and miss.

evaluate() performs NO I/O. Everything it needs -- including the requester's
group ids, which are a directory read -- is assembled by the caller into an
EvaluationContext. That is what makes this matrix exhaustive rather than
mock-heavy, and what lets the ladder call it without a second directory read.
"""

from __future__ import annotations

import pytest

from src.core.workflows import EvaluationContext, WorkflowDecision, evaluate


def _ctx(**overrides) -> EvaluationContext:
    base = {
        "requester_email": "dana@acme.example",
        "group_ids": {"g-dspm"},
        "provider": "aws",
        "account_id": "123456789012",
        "permission": "ReadOnly",
        "requested_duration_hours": 12,
    }
    base.update(overrides)
    return EvaluationContext(**base)


def _wf(conditions, **overrides) -> dict:
    row = {
        "workflow_id": "wf_abc123",
        "name": "dspm fast lane",
        "enabled": True,
        "priority": 10,
        "trigger": "request_created",
        "created_at": "2026-08-16T10:00:00+00:00",
        "conditions": conditions,
        "action": {"auto_approve": True, "duration_hours": 4},
    }
    row.update(overrides)
    return row


class TestNoWorkflows:
    def test_an_empty_list_decides_nothing(self):
        """The ships-dark case: until an admin authors a rule, the ladder's
        first rung is a no-op and everything below it behaves as today."""
        assert evaluate([], _ctx()) is None


class TestRequesterGroupCondition:
    def test_membership_in_any_listed_group_matches(self):
        workflows = [_wf({"requester_group_ids": ["g-dspm", "g-platform"]})]

        assert evaluate(workflows, _ctx(group_ids={"g-platform"})) is not None

    def test_membership_in_none_of_them_misses(self):
        workflows = [_wf({"requester_group_ids": ["g-dspm"]})]

        assert evaluate(workflows, _ctx(group_ids={"g-finance"})) is None

    def test_an_unresolvable_requester_can_never_match_a_group_condition(self):
        """Fail-closed, and the reasoning is core.policies._principal_matches's
        verbatim: group_ids is None for "no SCIM row", "inactive", or "the read
        failed". Treating that as "matches nothing in particular" would let a
        deprovisioned account be auto-approved by a rule whose group check
        never actually ran."""
        workflows = [_wf({"requester_group_ids": ["g-dspm"]})]

        assert evaluate(workflows, _ctx(group_ids=None)) is None

    def test_an_unresolvable_requester_can_still_match_a_group_free_rule(self):
        """A rule with no group condition never asks who the requester is, so
        an unresolvable identity is not a reason to skip it. The requester
        already passed check_eligibility to reach the evaluator at all."""
        workflows = [_wf({"providers_in": ["aws"]})]

        assert evaluate(workflows, _ctx(group_ids=None)) is not None

    def test_an_empty_group_set_misses_a_group_condition(self):
        workflows = [_wf({"requester_group_ids": ["g-dspm"]})]

        assert evaluate(workflows, _ctx(group_ids=set())) is None


class TestProviderConditions:
    def test_providers_in_matches(self):
        assert evaluate([_wf({"providers_in": ["aws", "tencent"]})], _ctx(provider="tencent")) is not None

    def test_providers_in_misses(self):
        assert evaluate([_wf({"providers_in": ["aws"]})], _ctx(provider="alicloud")) is None

    def test_providers_not_in_matches_when_absent_from_the_list(self):
        assert evaluate([_wf({"providers_not_in": ["tencent"]})], _ctx(provider="aws")) is not None

    def test_providers_not_in_misses_when_present_in_the_list(self):
        assert evaluate([_wf({"providers_not_in": ["aws"]})], _ctx(provider="aws")) is None

    def test_both_provider_conditions_are_anded(self):
        workflows = [_wf({"providers_in": ["aws", "tencent"], "providers_not_in": ["tencent"]})]

        assert evaluate(workflows, _ctx(provider="aws")) is not None
        assert evaluate(workflows, _ctx(provider="tencent")) is None


class TestAccountConditions:
    def test_account_ids_in_matches(self):
        assert evaluate([_wf({"account_ids_in": ["123456789012"]})], _ctx()) is not None

    def test_account_ids_in_misses(self):
        assert evaluate([_wf({"account_ids_in": ["999999999999"]})], _ctx()) is None

    def test_account_ids_not_in_matches(self):
        assert evaluate([_wf({"account_ids_not_in": ["999999999999"]})], _ctx()) is not None

    def test_account_ids_not_in_misses(self):
        assert evaluate([_wf({"account_ids_not_in": ["123456789012"]})], _ctx()) is None


class TestPermissionCondition:
    def test_permissions_in_matches(self):
        assert evaluate([_wf({"permissions_in": ["ReadOnly", "Billing"]})], _ctx()) is not None

    def test_permissions_in_misses(self):
        assert evaluate([_wf({"permissions_in": ["AdminPermissions"]})], _ctx()) is None

    def test_the_match_is_case_sensitive(self):
        """Permission names are catalog keys matched exactly by
        validate_role_policy. A case-insensitive match here would let a rule
        written as "readonly" auto-approve "ReadOnly" while the catalog treats
        them as different roles."""
        assert evaluate([_wf({"permissions_in": ["readonly"]})], _ctx(permission="ReadOnly")) is None


class TestDurationComparators:
    def test_gte_matches_at_the_boundary(self):
        assert evaluate([_wf({"requested_duration_gte": 12})], _ctx(requested_duration_hours=12)) is not None

    def test_gte_misses_below(self):
        assert evaluate([_wf({"requested_duration_gte": 12})], _ctx(requested_duration_hours=8)) is None

    def test_lte_matches_at_the_boundary(self):
        assert evaluate([_wf({"requested_duration_lte": 12})], _ctx(requested_duration_hours=12)) is not None

    def test_lte_misses_above(self):
        assert evaluate([_wf({"requested_duration_lte": 4})], _ctx(requested_duration_hours=8)) is None

    def test_both_comparators_form_a_range(self):
        workflows = [_wf({"requested_duration_gte": 4, "requested_duration_lte": 12})]

        assert evaluate(workflows, _ctx(requested_duration_hours=8)) is not None
        assert evaluate(workflows, _ctx(requested_duration_hours=24)) is None
        assert evaluate(workflows, _ctx(requested_duration_hours=1)) is None

    def test_an_absent_requested_duration_misses_any_duration_condition(self):
        """A requester who asked for nothing has no number to compare. Reading
        "absent" as the role default and comparing THAT would make the rule
        depend on the catalog rather than on what the requester actually did,
        and would silently change meaning when an admin edits duration_hours."""
        assert evaluate([_wf({"requested_duration_gte": 4})], _ctx(requested_duration_hours=None)) is None
        assert evaluate([_wf({"requested_duration_lte": 4})], _ctx(requested_duration_hours=None)) is None

    def test_an_absent_requested_duration_still_matches_a_duration_free_rule(self):
        assert evaluate([_wf({"providers_in": ["aws"]})], _ctx(requested_duration_hours=None)) is not None


class TestConditionsAreAnded:
    def test_every_present_condition_must_match(self):
        workflows = [
            _wf(
                {
                    "requester_group_ids": ["g-dspm"],
                    "providers_in": ["aws"],
                    "account_ids_in": ["123456789012"],
                    "permissions_in": ["ReadOnly"],
                    "requested_duration_gte": 8,
                }
            )
        ]

        assert evaluate(workflows, _ctx()) is not None
        assert evaluate(workflows, _ctx(permission="Billing")) is None
        assert evaluate(workflows, _ctx(provider="tencent")) is None
        assert evaluate(workflows, _ctx(requested_duration_hours=4)) is None


class TestEnabledFlag:
    def test_a_disabled_workflow_is_skipped(self):
        assert evaluate([_wf({"providers_in": ["aws"]}, enabled=False)], _ctx()) is None

    def test_a_disabled_workflow_does_not_shadow_a_lower_priority_enabled_one(self):
        """The specific bug an "is it enabled" check placed AFTER the sort
        would cause: a disabled rule at priority 1 must not consume the
        first-match short-circuit that priority 2 was supposed to win."""
        workflows = [
            _wf({"providers_in": ["aws"]}, workflow_id="wf_off", priority=1, enabled=False),
            _wf({"providers_in": ["aws"]}, workflow_id="wf_on", priority=2, name="second"),
        ]

        decision = evaluate(workflows, _ctx())

        assert decision is not None
        assert decision.workflow_id == "wf_on"

    def test_a_missing_enabled_field_is_treated_as_disabled(self):
        """`is True`, not truthiness, and absent means OFF. A hand-written or
        partially-migrated row must not auto-approve anything by omission."""
        row = _wf({"providers_in": ["aws"]})
        del row["enabled"]

        assert evaluate([row], _ctx()) is None


class TestPriorityAndTieBreak:
    def test_the_lowest_priority_number_wins(self):
        workflows = [
            _wf({"providers_in": ["aws"]}, workflow_id="wf_second", priority=20, name="second"),
            _wf({"providers_in": ["aws"]}, workflow_id="wf_first", priority=10, name="first"),
        ]

        assert evaluate(workflows, _ctx()).workflow_id == "wf_first"

    def test_a_tie_is_broken_by_created_at_oldest_first(self):
        workflows = [
            _wf(
                {"providers_in": ["aws"]},
                workflow_id="wf_newer",
                priority=10,
                created_at="2026-08-16T12:00:00+00:00",
            ),
            _wf(
                {"providers_in": ["aws"]},
                workflow_id="wf_older",
                priority=10,
                created_at="2026-08-16T09:00:00+00:00",
            ),
        ]

        assert evaluate(workflows, _ctx()).workflow_id == "wf_older"

    def test_a_higher_priority_rule_that_does_not_match_is_passed_over(self):
        """First MATCH wins, not first rule. A non-matching rule at the top of
        the list must not block the list."""
        workflows = [
            _wf({"permissions_in": ["AdminPermissions"]}, workflow_id="wf_top", priority=1),
            _wf({"providers_in": ["aws"]}, workflow_id="wf_next", priority=2),
        ]

        assert evaluate(workflows, _ctx()).workflow_id == "wf_next"

    def test_a_missing_priority_sorts_last(self):
        row = _wf({"providers_in": ["aws"]}, workflow_id="wf_unset")
        del row["priority"]
        workflows = [row, _wf({"providers_in": ["aws"]}, workflow_id="wf_set", priority=50)]

        assert evaluate(workflows, _ctx()).workflow_id == "wf_set"


class TestTheDecision:
    def test_it_carries_the_id_name_and_duration_override(self):
        decision = evaluate([_wf({"providers_in": ["aws"]})], _ctx())

        assert decision == WorkflowDecision(workflow_id="wf_abc123", name="dspm fast lane", duration_hours=4)

    def test_an_action_without_a_duration_override_carries_none(self):
        """ "Original duration" in the builder. None means the ladder falls back
        to min(requested, role max) with no workflow opinion -- distinct from a
        workflow that explicitly says 4."""
        workflows = [_wf({"providers_in": ["aws"]}, action={"auto_approve": True})]

        assert evaluate(workflows, _ctx()).duration_hours is None

    def test_an_action_that_does_not_auto_approve_decides_nothing(self):
        """v1 has exactly one action. A row whose action says otherwise -- a
        hand-edit, or a forward-compat row written by a later version -- must
        not be read as an approval by a version that does not understand it."""
        workflows = [_wf({"providers_in": ["aws"]}, action={"auto_approve": False})]

        assert evaluate(workflows, _ctx()) is None

    def test_a_missing_workflow_id_decides_nothing_rather_than_auto_approving_anonymously(self):
        """row.get("workflow_id") returning None used to still produce a
        WorkflowDecision(workflow_id=None, ...) that auto-approved the
        request -- fail-OPEN, the opposite direction from the module's other
        guards. A decision with no id is unattributable in the audit row and
        the channel notice, so a row lacking a usable workflow_id must be
        INERT, matching the docstring's promise."""
        row = _wf({"providers_in": ["aws"]})
        del row["workflow_id"]

        assert evaluate([row], _ctx()) is None

    def test_a_blank_workflow_id_decides_nothing(self):
        workflows = [_wf({"providers_in": ["aws"]}, workflow_id="   ")]

        assert evaluate(workflows, _ctx()) is None

    def test_a_missing_workflow_id_does_not_shadow_a_later_valid_row(self):
        workflows = [
            _wf({"providers_in": ["aws"]}, workflow_id="wf_broken", priority=1),
            _wf({"providers_in": ["aws"]}, workflow_id="wf_good", priority=2),
        ]
        del workflows[0]["workflow_id"]

        assert evaluate(workflows, _ctx()).workflow_id == "wf_good"


class TestMalformedRowsAreSkippedNotFatal:
    def test_a_row_with_no_conditions_never_matches(self):
        """The >=1-condition guard is enforced at both writers, so this row
        cannot be authored through the API. If one exists anyway (a hand-write,
        a restored backup), it must be INERT rather than auto-approving every
        request in the organization -- which is exactly what "all zero
        conditions matched" would otherwise mean."""
        assert evaluate([_wf({})], _ctx()) is None

    def test_a_row_with_a_non_dict_conditions_field_is_skipped(self):
        assert evaluate([_wf("not-a-dict")], _ctx()) is None

    def test_an_unknown_condition_key_makes_the_row_inert(self):
        """Fail-closed on the unknown. A row carrying a condition this version
        does not implement (written by a newer image mid-deploy) must not be
        approved on the strength of the conditions it DOES understand -- that
        would apply a narrowed version of a rule the admin never wrote."""
        workflows = [_wf({"providers_in": ["aws"], "justification_matches": "urgent"})]

        assert evaluate(workflows, _ctx()) is None

    def test_one_malformed_row_does_not_prevent_a_later_valid_one_from_matching(self):
        workflows = [
            _wf("not-a-dict", workflow_id="wf_broken", priority=1),
            _wf({"providers_in": ["aws"]}, workflow_id="wf_good", priority=2),
        ]

        assert evaluate(workflows, _ctx()).workflow_id == "wf_good"

    def test_a_string_duration_threshold_makes_the_row_inert_not_a_crash(self):
        """A malformed `requested_duration_gte`/`_lte` (hand-written, migrated,
        or written by a future code path that bypasses put_workflow) used to
        raise TypeError out of _matches -- and because evaluate() iterates
        every enabled row for every submission, ONE bad row broke every
        access request in the organization. The row must be inert instead."""
        assert evaluate([_wf({"requested_duration_gte": "12"})], _ctx(requested_duration_hours=12)) is None
        assert evaluate([_wf({"requested_duration_lte": "12"})], _ctx(requested_duration_hours=12)) is None

    @pytest.mark.parametrize("bad_threshold", ["12", None, 12.0, True, False])
    def test_a_non_int_duration_threshold_is_inert_for_every_bad_shape(self, bad_threshold):
        """int-excluding-bool is the module's own idiom (_sort_key,
        _validate_priority). A float slips past because _validate_conditions
        is int-only, so 12.0 can never be authored through put_workflow but
        must still be handled defensively if it reaches _matches some other
        way."""
        assert evaluate([_wf({"requested_duration_gte": bad_threshold})], _ctx(requested_duration_hours=12)) is None
        assert evaluate([_wf({"requested_duration_lte": bad_threshold})], _ctx(requested_duration_hours=12)) is None

    def test_a_malformed_duration_threshold_does_not_shadow_a_later_valid_row(self):
        """The org-wide blast radius, pinned directly: a bad row at a higher
        priority (lower number) must not stop evaluate() from reaching and
        matching a later, well-formed row for every OTHER submission."""
        workflows = [
            _wf({"requested_duration_gte": "12"}, workflow_id="wf_broken", priority=1),
            _wf({"providers_in": ["aws"]}, workflow_id="wf_good", priority=2),
        ]

        assert evaluate(workflows, _ctx()).workflow_id == "wf_good"


class TestMembershipConditionsAreHardened:
    """The DURATION comparators (above) were hardened in a prior commit; the
    six MEMBERSHIP condition keys (``requester_group_ids``, ``providers_in``,
    ``providers_not_in``, ``account_ids_in``, ``account_ids_not_in``,
    ``permissions_in``) had the identical class of bug: a malformed stored
    value either crashes ``_matches`` with a ``TypeError`` (a non-iterable
    int, or an unhashable dict inside the ``requester_group_ids`` list that
    feeds ``set(listed)``), or -- far more dangerous -- silently FAILS OPEN
    when the value is a bare string rather than a list, because
    ``x not in "some string"`` is Python's SUBSTRING test, not a list
    membership test. Every one of these malformed shapes must make the row
    INERT (never match), matching the module's own fail-closed docstring
    promise -- never crash, and never grant on the strength of a typo."""

    @pytest.mark.parametrize(
        "key",
        [
            "providers_in",
            "providers_not_in",
            "account_ids_in",
            "account_ids_not_in",
            "permissions_in",
            "requester_group_ids",
        ],
    )
    def test_a_non_iterable_value_is_inert_not_a_crash(self, key):
        """`5 not in 5` (or `in`) raises `TypeError: argument of type 'int' is
        not iterable` today -- reproduced directly against every one of these
        six keys. Because evaluate() iterates every enabled row for every
        submission, one row with an integer typo in a membership condition
        currently crashes every access request in the organization, exactly
        the blast radius the duration-comparator fix (2ab60b1) already closed
        for the range keys."""
        assert evaluate([_wf({key: 5})], _ctx()) is None

    def test_requester_group_ids_with_an_unhashable_list_element_is_inert(self):
        """`requester_group_ids` feeds `set(listed)` (to intersect against
        `ctx.group_ids`), so a list containing a dict -- e.g. a half-migrated
        row shaped like `[{"id": "x"}]` instead of `["x"]` -- raises
        `TypeError: unhashable type: 'dict'` out of `set(...)`. The element
        check (every entry must be a `str`) rejects this shape before it ever
        reaches `set()`, so the row is inert for the same reason as every
        other non-string-element list: it is not a valid list of ids, not
        because `set()` happens to raise on it."""
        assert evaluate([_wf({"requester_group_ids": [{"id": "x"}]})], _ctx(group_ids={"g-dspm"})) is None

    def test_account_ids_not_in_a_list_of_non_string_elements_does_not_silently_pass_the_exclusion(self):
        """The list-of-dicts shape the brief calls out by name, on the
        EXCLUSION operator specifically: `[{"id": "999999999999"}]` passes
        `isinstance(value, list)`, and `ctx.account_id in listed` is `False`
        (a string never equals a dict), so the exclusion check silently
        "passes" and the row auto-approves for the very account it was
        meant to exclude -- verified directly, this grants today. Every
        element of a well-formed membership list is a `str` (enforced by
        `put_workflow`, and boto3 gives back `str` for DynamoDB's `S` type),
        so a non-string element is exactly as malformed as a bare string or a
        non-iterable, and must make the row inert the same way."""
        workflows = [_wf({"account_ids_not_in": [{"id": "999999999999"}]})]

        assert evaluate(workflows, _ctx(account_id="999999999999")) is None

    def test_providers_not_in_a_list_of_non_string_elements_does_not_silently_pass_the_exclusion(self):
        """Same defect, same operator, the `providers_not_in` sibling."""
        workflows = [_wf({"providers_not_in": [{"name": "tencent"}]})]

        assert evaluate(workflows, _ctx(provider="tencent")) is None

    def test_providers_in_a_bare_string_does_not_substring_match(self):
        """THE dangerous one. `conditions["providers_in"]` is meant to be a
        list, but a bare string is also iterable, so
        `ctx.provider not in conditions["providers_in"]` silently becomes a
        SUBSTRING test instead of raising or missing. Verified directly:
        `providers_in: "aws-gov"` (a rule an admin wrote for the AWS GovCloud
        account) returns a MATCH for `provider="aws"`, because the substring
        "aws" IS contained in the string "aws-gov". A bare string is not a
        valid list and must be treated as malformed -- inert -- never
        "helpfully" interpreted as a one-element list or a substring pattern."""
        assert evaluate([_wf({"providers_in": "aws-gov"})], _ctx(provider="aws")) is None

    def test_providers_not_in_a_bare_string_grants_on_an_unevaluated_exclusion(self):
        """A bare string for a `_not_in` key cannot substring-match TO a fail-
        open the way `providers_in` does (a single-character string can only
        ever encode containment of itself, so it is always at least as broad
        as list-equality would be -- there is no input that makes the
        exclusion check MISS something equality would have caught). But the
        row still decides wrongly: it AUTO-APPROVES on the strength of an
        exclusion condition that was never evaluated as the list exclusion the
        admin authored, exactly the "an unrecognized condition key... make a
        row INERT rather than matching" promise the docstring makes for
        malformed shapes generally (mirroring
        `test_an_unknown_condition_key_makes_the_row_inert` below). Verified
        directly: `providers_not_in: "tencent"` with `provider="aws"` grants
        today, because `"aws" in "tencent"` is `False` so the (bare-string,
        not-a-list) exclusion silently "passes" -- the row must be inert
        instead, not decide based on an operator it cannot correctly apply."""
        assert evaluate([_wf({"providers_not_in": "tencent"})], _ctx(provider="aws")) is None

    def test_account_ids_in_a_bare_string_does_not_substring_match(self):
        assert evaluate([_wf({"account_ids_in": "123456789012999"})], _ctx(account_id="123456789012")) is None

    def test_account_ids_not_in_a_bare_string_grants_on_an_unevaluated_exclusion(self):
        """Same reasoning as the `providers_not_in` sibling above, pinned for
        `account_ids_not_in`: verified directly that
        `account_ids_not_in: "999999999999"` with `account_id="123456789012"`
        grants today (the account id is not a substring of the condition
        string), when the row must be inert instead of deciding on an
        exclusion check it never actually performed as a list exclusion."""
        assert evaluate([_wf({"account_ids_not_in": "999999999999"})], _ctx()) is None

    def test_permissions_in_a_bare_string_does_not_substring_match(self):
        assert evaluate([_wf({"permissions_in": "ReadOnlyPlus"})], _ctx(permission="ReadOnly")) is None

    def test_requester_group_ids_a_bare_string_does_not_character_match(self):
        """The naive test for this key (`group_ids={"g-dspm"}` against a bare
        string condition `"g-dspm"`) happens to still return None even before
        any fix, because `set(ctx.group_ids) & set("g-dspm")` intersects a
        one-element set of the FULL id against a set of INDIVIDUAL characters
        ('g','-','d','s','p','m') -- no overlap, so that shape is RED for the
        wrong reason. The genuine fail-open requires a requester group id that
        happens to be a single character occurring in the condition string:
        with `requester_group_ids: "g-dspm"` and `group_ids={"g"}`, the
        current code computes `{"g"} & {"g","-","d","s","p","m"}` = `{"g"}`,
        a truthy intersection -- MATCH -- even though the admin never
        authored a rule for the literal one-character group "g"."""
        assert evaluate([_wf({"requester_group_ids": "g-dspm"})], _ctx(group_ids={"g"})) is None

    def test_a_well_formed_membership_rule_still_matches(self):
        """No-regression anchor: the fix must not make well-formed list
        conditions inert."""
        workflows = [
            _wf(
                {
                    "requester_group_ids": ["g-dspm"],
                    "providers_in": ["aws"],
                    "providers_not_in": ["tencent"],
                    "account_ids_in": ["123456789012"],
                    "account_ids_not_in": ["999999999999"],
                    "permissions_in": ["ReadOnly"],
                }
            )
        ]

        assert evaluate(workflows, _ctx()) is not None

    def test_a_malformed_membership_condition_does_not_shadow_a_later_valid_row(self):
        """The org-wide blast radius, pinned directly for the membership keys
        too: a bad row at a higher priority must not stop evaluate() from
        reaching a later, well-formed row."""
        workflows = [
            _wf({"providers_in": 5}, workflow_id="wf_broken", priority=1),
            _wf({"providers_in": ["aws"]}, workflow_id="wf_good", priority=2),
        ]

        assert evaluate(workflows, _ctx()).workflow_id == "wf_good"


class TestPurity:
    def test_the_module_performs_no_io_during_evaluation(self):
        """evaluate() is called on the Slack submission path inside a Lambda
        budget, and its inputs are already in memory. A directory or DynamoDB
        read hidden in here would be a per-request round trip the ladder's
        caller cannot see or cache."""
        import ast
        import pathlib

        source = pathlib.Path("src/core/workflows.py").read_text()
        tree = ast.parse(source)
        evaluate_fn = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "evaluate")
        called = {
            node.func.id
            for node in ast.walk(evaluate_fn)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }

        assert "list_workflows" not in called
        assert "user_group_ids" not in called


@pytest.mark.parametrize(
    ("config", "hours", "expected"),
    [
        (None, None, False),
        ('{"permissions":["rEad*"]}', 1, True),
        ('{"permissions":["Read"]}', 1, False),
        ('{"accounts":["123456789012"]}', 1, True),
        ('{"accounts":["123"]}', 1, False),
        ('{"max_hours":4}', 4, False),
        ('{"max_hours":4}', 5, True),
        ('{"max_hours":4}', None, True),
        ('{"max_hours":4}', 0, True),
        ('{"max_hours":4}', True, True),
        ('{"accounts":["other"],"permissions":["*ONLY"],"max_hours":8}', 4, True),
    ],
)
def test_manual_review(monkeypatch, config, hours, expected):
    from src.core import risk

    monkeypatch.delenv("RISK_APPROVALS", raising=False)
    if config is not None:
        monkeypatch.setenv("RISK_APPROVALS", config)
    assert risk.requires_manual_review("ReadOnly", "123456789012", hours) is expected


@pytest.mark.parametrize(
    "config",
    [
        "",
        "oops",
        "[]",
        "null",
        "{}",
        '{"permission":["x"]}',
        '{"permissions":[]}',
        '{"permissions":["x",false]}',
        '{"accounts":[" "]}',
        '{"accounts":"123"}',
        '{"permissions":["[bad"]}',
        '{"max_hours":false}',
        '{"max_hours":"3"}',
        '{"max_hours":0}',
        '{"max_hours":1.5}',
        '{"max_hours":1,"max_hours":9}',
    ],
)
def test_invalid_guardrails_force_manual_review(monkeypatch, config):
    from src.core import risk

    monkeypatch.setenv("RISK_APPROVALS", config)
    assert risk.requires_manual_review("ReadOnly", "123456789012", 1)


@pytest.mark.parametrize("duration_hours", [1.5, "1", True, 0, -1, 721])
def test_an_unusable_duration_override_makes_the_rule_inert(duration_hours):
    workflows = [_wf({"providers_in": ["aws"]}, action={"auto_approve": True, "duration_hours": duration_hours})]

    assert evaluate(workflows, _ctx()) is None
