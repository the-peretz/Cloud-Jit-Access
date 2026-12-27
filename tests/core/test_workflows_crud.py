"""put_workflow is the authoritative writer; every guard lives here.

Mirrors core.policies.validate_ruleset's discipline (the ordered-ruleset
document's validating writer): the Pydantic edge (Task 10) rejects a bad
payload with 422 before core is reached, and THIS function rejects the same
conditions with ValueError as the writer of last resort -- so a migration, a
console script or a future caller inherits every guard.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from src.core import workflows

VALID_CONDITIONS = {"providers_in": ["aws"]}
VALID_ACTION = {"auto_approve": True, "duration_hours": 4}


def _put(**overrides):
    kwargs = {
        "name": "dspm fast lane",
        "priority": 10,
        "conditions": VALID_CONDITIONS,
        "action": VALID_ACTION,
        "updated_by": "admin@acme.example",
    }
    kwargs.update(overrides)
    with patch("src.core.workflows.workflow_store.put_workflow_record") as write:
        record = workflows.put_workflow(**kwargs)
    return record, write


class TestTheAtLeastOneConditionGuard:
    def test_empty_conditions_are_rejected(self):
        """THE guard. A workflow with no conditions matches every request, so
        authoring one would auto-approve the entire organization with a single
        careless save."""
        with pytest.raises(ValueError, match="at least one condition"):
            _put(conditions={})

    def test_a_non_dict_conditions_value_is_rejected(self):
        with pytest.raises(ValueError):
            _put(conditions=None)

    def test_a_condition_present_but_empty_does_not_count(self):
        """`{"providers_in": []}` is a condition key with nothing in it, which
        matches nothing -- or, read carelessly, everything. Requiring a
        NON-EMPTY condition closes the "I added a condition row and left it
        blank" path to an org-wide rule."""
        with pytest.raises(ValueError, match="at least one condition"):
            _put(conditions={"providers_in": []})

    def test_an_empty_condition_alongside_a_real_one_is_still_rejected(self):
        """A row with one real condition and one blank one must not slip
        through just because the blank key isn't the ONLY key. Silently
        dropping the blank key (rather than rejecting) would save a rule the
        admin believes has two conditions but which actually only checks one
        -- and, worse, the unvalidated blank value would be persisted verbatim
        into the stored row, e.g. `{"account_ids_in": []}`, which makes the
        rule permanently inert (`_matches` requires every present key's
        condition to hold, and nothing is ever "in" an empty list)."""
        with pytest.raises(ValueError, match="present but empty"):
            _put(conditions={"providers_in": ["aws"], "account_ids_in": []})


class TestConditionValidation:
    def test_an_unknown_condition_key_is_rejected(self):
        with pytest.raises(ValueError, match="unknown condition"):
            _put(conditions={"justification_matches": "urgent"})

    def test_a_non_scim_shaped_group_id_is_rejected(self):
        """Same reasoning as core.policies.validate_ruleset's identical guard
        on a rule's ``principal.groups``: a display name here creates a rule
        that matches nobody today and starts or stops matching after an
        unrelated rename in the IdP."""
        with pytest.raises(ValueError, match="SCIM group ids"):
            _put(conditions={"requester_group_ids": ["Platform Engineering"]})

    def test_a_uuid_shaped_group_id_is_accepted(self):
        record, _ = _put(conditions={"requester_group_ids": ["6f1e3a2b-7c4d-4e5f-8a9b-0c1d2e3f4a5b"]})

        assert record["conditions"]["requester_group_ids"] == ["6f1e3a2b-7c4d-4e5f-8a9b-0c1d2e3f4a5b"]

    def test_an_unsupported_provider_is_rejected(self):
        with pytest.raises(ValueError, match="provider"):
            _put(conditions={"providers_in": ["azure"]})

    def test_both_provider_lists_are_validated(self):
        with pytest.raises(ValueError, match="provider"):
            _put(conditions={"providers_not_in": ["azure"]})

    def test_a_non_integer_duration_comparator_is_rejected(self):
        with pytest.raises(ValueError, match="duration"):
            _put(conditions={"requested_duration_gte": "twelve"})

    def test_a_zero_duration_comparator_is_rejected(self):
        with pytest.raises(ValueError, match="duration"):
            _put(conditions={"requested_duration_gte": 0})

    def test_an_impossible_duration_range_is_rejected(self):
        """gte 12 AND lte 4 can never both hold. Saving it produces a rule
        that silently never fires, which an admin reads as "workflows are
        broken" rather than "I typed the bounds backwards"."""
        with pytest.raises(ValueError, match="range"):
            _put(conditions={"requested_duration_gte": 12, "requested_duration_lte": 4})

    def test_an_empty_account_id_entry_is_rejected(self):
        with pytest.raises(ValueError, match="account"):
            _put(conditions={"account_ids_in": ["  "]})

    def test_a_whitespace_only_permission_entry_is_rejected(self):
        """Matches the account_ids_in/requester_group_ids siblings, which both
        strip before the truthiness check. Without stripping, `["   "]` passes
        validation (whitespace is truthy) and persists a rule that can never
        fire -- ctx.permission is never equal to `"   "` -- which is exactly
        the silent-permanent-failure mode the gte/lte range guard exists to
        prevent."""
        with pytest.raises(ValueError, match="permissions_in"):
            _put(conditions={"permissions_in": ["   "]})

    def test_a_padded_permission_entry_is_stripped_before_it_is_stored(self):
        """`_validate_conditions` validates `entry.strip()` for truthiness but
        (before this fix) returned the ORIGINAL `conditions` object verbatim,
        so `["  ReadOnly  "]` passed validation and was persisted with its
        padding intact. Verified directly:
        `_validate_conditions({'permissions_in': ['  ReadOnly  ']})` returns
        the padded list unchanged. `_matches` then compares
        `ctx.permission not in conditions["permissions_in"]` with an EXACT
        string comparison, so a rule authored with accidental leading/trailing
        whitespace (an easy copy-paste mistake) is validated as fine but can
        never fire -- permanently inert, the same silent-failure class the
        whitespace-only rejection above exists to prevent, just one step
        further down the pipe. The fix must strip on persist, not merely at
        validation time."""
        record, _ = _put(conditions={"permissions_in": ["  ReadOnly  "]})

        assert record["conditions"]["permissions_in"] == ["ReadOnly"]

    def test_a_padded_account_id_entry_is_stripped_before_it_is_stored(self):
        record, _ = _put(conditions={"account_ids_in": ["  123456789012  "]})

        assert record["conditions"]["account_ids_in"] == ["123456789012"]

    def test_a_padded_account_id_exclusion_entry_is_stripped_before_it_is_stored(self):
        """`account_ids_not_in` shares the exact validation loop with
        `account_ids_in` (both check `entry.strip()` for truthiness), but
        (before this fix) only `account_ids_in` was stripped on persist. That
        asymmetry is a FAIL-OPEN rather than the fail-CLOSED (permanently
        inert) direction every other padding bug in this module produces: a
        padded exclusion like `["  999999999999  "]` validates, persists with
        its padding, and `_matches`' exact-equality exclusion check against
        `ctx.account_id` can never fire -- so the row silently auto-approves
        for the very account the admin explicitly tried to exclude, rather
        than merely failing to match a fast-lane rule. Found and fixed
        alongside the brief's three named keys because it lives in the same
        loop this task is already restructuring."""
        record, _ = _put(conditions={"account_ids_not_in": ["  999999999999  "]})

        assert record["conditions"]["account_ids_not_in"] == ["999999999999"]

    def test_a_padded_account_id_exclusion_actually_excludes_at_evaluation_time(self):
        """The round trip that proves the fail-open is closed: a request FOR
        the excluded account (once its stored condition is properly stripped)
        must be refused the fast lane, not auto-approved."""
        from src.core.workflows import EvaluationContext, evaluate

        record, _ = _put(conditions={"account_ids_not_in": ["  999999999999  "]})

        ctx = EvaluationContext(
            requester_email="dana@acme.example",
            group_ids={"g-dspm"},
            provider="aws",
            account_id="999999999999",
            permission="ReadOnly",
            requested_duration_hours=None,
        )

        assert evaluate([record], ctx) is None

    def test_a_padded_group_id_entry_is_stripped_before_it_is_stored(self):
        record, _ = _put(conditions={"requester_group_ids": ["  6f1e3a2b-7c4d-4e5f-8a9b-0c1d2e3f4a5b  "]})

        assert record["conditions"]["requester_group_ids"] == ["6f1e3a2b-7c4d-4e5f-8a9b-0c1d2e3f4a5b"]

    def test_the_stripped_persisted_value_actually_matches_at_evaluation_time(self):
        """The round trip that matters: validate-and-persist a padded
        permission entry, then confirm a request for the CLEAN permission name
        actually matches against the stored (stripped) condition. Before the
        fix this would fail -- the stored value still carried the padding, so
        `ctx.permission == "ReadOnly"` could never equal the stored
        `"  ReadOnly  "`."""
        from src.core.workflows import EvaluationContext, evaluate

        record, _ = _put(conditions={"permissions_in": ["  ReadOnly  "]})

        ctx = EvaluationContext(
            requester_email="dana@acme.example",
            group_ids={"g-dspm"},
            provider="aws",
            account_id="123456789012",
            permission="ReadOnly",
            requested_duration_hours=None,
        )

        assert evaluate([record], ctx) is not None


class TestActionValidation:
    def test_an_action_without_auto_approve_is_rejected(self):
        with pytest.raises(ValueError, match="auto_approve"):
            _put(action={"duration_hours": 4})

    def test_auto_approve_false_is_rejected(self):
        """v1 has exactly one action. A rule that does nothing is not a rule."""
        with pytest.raises(ValueError, match="auto_approve"):
            _put(action={"auto_approve": False})

    def test_a_duration_override_of_zero_is_rejected(self):
        with pytest.raises(ValueError, match="duration"):
            _put(action={"auto_approve": True, "duration_hours": 0})

    def test_a_duration_override_above_the_platform_ceiling_is_rejected(self):
        """A sanity bound, NOT the real ceiling: the role catalog's
        duration_hours is the real one, and it is enforced per-request by the
        min() at the ladder and again at maybe_schedule_revocation, because
        the catalog value is per-account and unknowable here."""
        with pytest.raises(ValueError, match="duration"):
            _put(action={"auto_approve": True, "duration_hours": 1000})

    def test_an_absent_duration_override_is_accepted(self):
        record, _ = _put(action={"auto_approve": True})

        assert "duration_hours" not in record["action"]


class TestNameAndPriority:
    def test_a_blank_name_is_rejected(self):
        with pytest.raises(ValueError, match="name"):
            _put(name="   ")

    def test_a_non_integer_priority_is_rejected(self):
        with pytest.raises(ValueError, match="priority"):
            _put(priority="first")

    def test_a_boolean_priority_is_rejected(self):
        with pytest.raises(ValueError, match="priority"):
            _put(priority=True)


class TestTheWrittenRow:
    def test_a_new_workflow_gets_a_server_generated_id(self):
        record, _ = _put()

        assert record["workflow_id"].startswith("wf_")
        assert len(record["workflow_id"]) > 3

    def test_two_creates_get_different_ids(self):
        first, _ = _put()
        second, _ = _put()

        assert first["workflow_id"] != second["workflow_id"]

    def test_the_trigger_is_stored_as_the_only_legal_value(self):
        record, _ = _put()

        assert record["trigger"] == workflows.TRIGGER_REQUEST_CREATED == "request_created"

    def test_enabled_defaults_to_true(self):
        record, _ = _put()

        assert record["enabled"] is True

    def test_the_row_is_handed_to_the_store_verbatim(self):
        record, write = _put()

        write.assert_called_once_with(record)

    def test_updating_preserves_the_original_created_at(self):
        """Same contract as core.policies.save_ruleset's created_at
        preservation for the ordered-ruleset document: an edit must not reset
        creation time, because created_at is the priority tie-break --
        resetting it would silently reorder a rule relative to its peers."""
        existing = {
            "workflow_id": "wf_abc123",
            "created_at": "2026-08-01T09:00:00+00:00",
        }
        with (
            patch("src.core.workflows.workflow_store.get_workflow", return_value=existing),
            patch("src.core.workflows.workflow_store.put_workflow_record"),
        ):
            record = workflows.put_workflow(
                workflow_id="wf_abc123",
                name="dspm fast lane",
                priority=10,
                conditions=VALID_CONDITIONS,
                action=VALID_ACTION,
                updated_by="admin@acme.example",
            )

        assert record["created_at"] == "2026-08-01T09:00:00+00:00"
        assert record["updated_at"] != "2026-08-01T09:00:00+00:00"

    def test_nothing_is_written_when_validation_fails(self):
        """A rejected payload must leave the table untouched -- not write a
        partial row and then raise."""
        with patch("src.core.workflows.workflow_store.put_workflow_record") as write, pytest.raises(ValueError):
            workflows.put_workflow(
                name="bad",
                priority=10,
                conditions={},
                action=VALID_ACTION,
                updated_by="admin@acme.example",
            )

        write.assert_not_called()


class TestListOrdering:
    def test_list_workflows_is_sorted_by_priority_then_created_at(self):
        rows = [
            {"workflow_id": "wf_c", "priority": 20, "created_at": "2026-08-01T00:00:00+00:00"},
            {"workflow_id": "wf_a", "priority": 10, "created_at": "2026-08-02T00:00:00+00:00"},
            {"workflow_id": "wf_b", "priority": 10, "created_at": "2026-08-01T00:00:00+00:00"},
        ]

        with patch("src.core.workflows.workflow_store.list_workflow_records", return_value=rows):
            ordered = workflows.list_workflows()

        assert [row["workflow_id"] for row in ordered] == ["wf_b", "wf_a", "wf_c"]

    def test_the_list_order_is_the_evaluation_order(self):
        """The admin's list view and the evaluator must agree, or the UI shows
        a precedence the platform does not honor."""
        rows = [
            {
                "workflow_id": "wf_second",
                "priority": 20,
                "enabled": True,
                "created_at": "2026-08-01T00:00:00+00:00",
                "conditions": {"providers_in": ["aws"]},
                "action": {"auto_approve": True},
            },
            {
                "workflow_id": "wf_first",
                "priority": 10,
                "enabled": True,
                "created_at": "2026-08-01T00:00:00+00:00",
                "conditions": {"providers_in": ["aws"]},
                "action": {"auto_approve": True},
            },
        ]

        with patch("src.core.workflows.workflow_store.list_workflow_records", return_value=rows):
            ordered = workflows.list_workflows()

        decision = workflows.evaluate(
            rows,
            workflows.EvaluationContext(
                requester_email="dana@acme.example",
                group_ids={"g-dspm"},
                provider="aws",
                account_id="123456789012",
                permission="ReadOnly",
                requested_duration_hours=None,
            ),
        )

        assert ordered[0]["workflow_id"] == decision.workflow_id


class TestReorder:
    def test_priorities_are_rewritten_in_the_given_order(self):
        rows = {
            "wf_a": {
                "workflow_id": "wf_a",
                "name": "a",
                "priority": 10,
                "enabled": True,
                "conditions": VALID_CONDITIONS,
                "action": VALID_ACTION,
                "created_at": "2026-08-01T00:00:00+00:00",
            },
            "wf_b": {
                "workflow_id": "wf_b",
                "name": "b",
                "priority": 20,
                "enabled": True,
                "conditions": VALID_CONDITIONS,
                "action": VALID_ACTION,
                "created_at": "2026-08-01T00:00:00+00:00",
            },
        }

        with (
            patch("src.core.workflows.workflow_store.get_workflow", side_effect=lambda i: rows.get(i)),
            patch("src.core.workflows.workflow_store.list_workflow_records", return_value=list(rows.values())),
            patch("src.core.workflows.workflow_store.put_workflow_record") as write,
        ):
            reordered = workflows.reorder_workflows(["wf_b", "wf_a"], updated_by="admin@acme.example")

        assert [row["workflow_id"] for row in reordered] == ["wf_b", "wf_a"]
        assert reordered[0]["priority"] < reordered[1]["priority"]
        assert write.call_count == 2

    def test_an_unknown_id_is_rejected_before_any_write(self):
        """A partial reorder is worse than a failed one: it leaves an ordering
        that is neither the old one nor the requested one, and the admin has no
        way to tell which rules moved."""
        with (
            patch("src.core.workflows.workflow_store.get_workflow", return_value=None),
            patch("src.core.workflows.workflow_store.list_workflow_records", return_value=[]),
            patch("src.core.workflows.workflow_store.put_workflow_record") as write,
        ):
            with pytest.raises(ValueError, match="unknown"):
                workflows.reorder_workflows(["wf_ghost"], updated_by="admin@acme.example")

        write.assert_not_called()

    def test_a_duplicate_id_is_rejected(self):
        with patch("src.core.workflows.workflow_store.put_workflow_record") as write:
            with pytest.raises(ValueError, match="duplicate"):
                workflows.reorder_workflows(["wf_a", "wf_a"], updated_by="admin@acme.example")

        write.assert_not_called()

    def test_an_empty_table_accepts_an_empty_list(self):
        """An empty ordered_ids list against zero stored rows DOES name every
        row -- there are none to omit -- so it must be accepted, not rejected
        by the new full-list guard (Ruling 26)."""
        with (
            patch("src.core.workflows.workflow_store.list_workflow_records", return_value=[]),
            patch("src.core.workflows.workflow_store.put_workflow_record") as write,
        ):
            reordered = workflows.reorder_workflows([], updated_by="admin@acme.example")

        assert reordered == []
        write.assert_not_called()

    def test_a_partial_list_that_omits_a_stored_row_is_rejected(self):
        """Ruling 26: the full-list contract is pinned SERVER-SIDE. Naming only
        a subset of the stored rows would renumber just the named rows to
        (index+1)*10, which can COLLIDE with an unnamed row's existing
        priority. Reject instead of silently under-writing."""
        rows = {
            "wf_a": {
                "workflow_id": "wf_a",
                "name": "a",
                "priority": 10,
                "enabled": True,
                "conditions": VALID_CONDITIONS,
                "action": VALID_ACTION,
                "created_at": "2026-08-01T00:00:00+00:00",
            },
            "wf_b": {
                "workflow_id": "wf_b",
                "name": "b",
                "priority": 20,
                "enabled": True,
                "conditions": VALID_CONDITIONS,
                "action": VALID_ACTION,
                "created_at": "2026-08-01T00:00:00+00:00",
            },
        }

        with (
            patch("src.core.workflows.workflow_store.get_workflow", side_effect=lambda i: rows.get(i)),
            patch("src.core.workflows.workflow_store.list_workflow_records", return_value=list(rows.values())),
            patch("src.core.workflows.workflow_store.put_workflow_record") as write,
        ):
            with pytest.raises(ValueError, match="every"):
                workflows.reorder_workflows(["wf_a"], updated_by="admin@acme.example")

        write.assert_not_called()

    def test_a_stored_row_with_no_usable_id_does_not_crash_the_reorder(self):
        """A hand-written row missing ``workflow_id`` must not turn an admin
        reorder into an unhandled 500.

        The full-list guard reads every stored row's id. Bracket access raises
        ``KeyError`` on such a row, and the router catches only ``ValueError``
        -- so the caller would get a 500 rather than any 4xx. The ``.get()`` +
        isinstance form (this module's ``_sort_key`` idiom) EXCLUDES the
        malformed row from the comparison instead, so a reorder naming every
        addressable row still succeeds.

        That exclusion is the deliberate half: an unaddressable row can never
        be named in ``ordered_ids``, so counting it as "missing" would make
        the reorder route permanently unusable until the table was hand-
        repaired. The real rows still get renumbered; the orphan is untouched
        and stays inert.
        """
        rows = {
            "wf_a": {
                "workflow_id": "wf_a",
                "name": "a",
                "priority": 10,
                "enabled": True,
                "conditions": VALID_CONDITIONS,
                "action": VALID_ACTION,
                "created_at": "2026-08-01T00:00:00+00:00",
            },
        }
        # The malformed neighbour: a row that never went through put_workflow.
        stored = [rows["wf_a"], {"name": "orphan", "priority": 20}]

        with (
            patch("src.core.workflows.workflow_store.get_workflow", side_effect=lambda i: rows.get(i)),
            patch("src.core.workflows.workflow_store.list_workflow_records", return_value=stored),
            patch("src.core.workflows.workflow_store.put_workflow_record") as write,
        ):
            # No KeyError, and no spurious ValueError either.
            result = workflows.reorder_workflows(["wf_a"], updated_by="admin@acme.example")

        assert [row["workflow_id"] for row in result] == ["wf_a"]
        # Only the addressable row is rewritten -- the orphan is never written.
        assert write.call_count == 1
        assert write.call_args[0][0]["workflow_id"] == "wf_a"

    def test_an_empty_list_against_a_populated_table_is_rejected(self):
        """The literal shape a UI bug would send: state not yet loaded (or
        loaded and then cleared) posting an empty ``workflow_ids`` while the
        table still holds rows. Unlike the empty/empty case above, an empty
        list here omits every stored row rather than naming all of them, so
        Ruling 26's full-list contract must still reject it. This also
        exercises the new guard on its own: with no ids in the request, the
        per-id ``get_workflow`` loop never runs, so only the
        ``list_workflow_records`` comparison can be what raises."""
        rows = {
            "wf_a": {
                "workflow_id": "wf_a",
                "name": "a",
                "priority": 10,
                "enabled": True,
                "conditions": VALID_CONDITIONS,
                "action": VALID_ACTION,
                "created_at": "2026-08-01T00:00:00+00:00",
            },
        }

        with (
            patch("src.core.workflows.workflow_store.list_workflow_records", return_value=list(rows.values())),
            patch("src.core.workflows.workflow_store.put_workflow_record") as write,
        ):
            with pytest.raises(ValueError, match="every"):
                workflows.reorder_workflows([], updated_by="admin@acme.example")

        write.assert_not_called()


class TestPurityOfAudit:
    def test_the_module_never_imports_audit(self):
        """Same discipline as core.policies: the acting principal is known at
        the router, and this module is also reachable from paths (evaluate on
        every submission) where an audit row per call would be noise."""
        import ast
        import pathlib

        source = pathlib.Path("src/core/workflows.py").read_text()
        modules = {
            node.module for node in ast.walk(ast.parse(source)) if isinstance(node, ast.ImportFrom) and node.module
        }

        assert not any("audit" in module for module in modules)
