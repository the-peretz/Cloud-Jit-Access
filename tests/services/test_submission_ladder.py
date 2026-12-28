"""The full approval ladder at the one decision seam.

Precedence: [MANUAL_APPROVAL_SOURCES floor ("mcp", "api")] > [require_approval
rule floor] > workflow > global toggle > manual. The rung taken is PERSISTED
(approval_mode) and the duration it decided is persisted with it
(approved_duration_hours), so core.approvals.auto_approve and
maybe_schedule_revocation both read a decision rather than re-deriving one.

"api" joined the floor as a deliberate behavior change (request-origin
classification-by-credential feature): an api_key caller must never
auto-approve, so ``source == "api"`` now floors to "manual" exactly like
``source == "mcp"`` -- see TestTheApiSourceFloorSitsAboveTheLadder below,
and the credential-classification tests in
tests/api/test_write_requests_source.py for why "api" and "mcp" are now
siblings under the same floor rather than "api" walking the full ladder.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from src.core.policies import RuleDecision
from src.core.workflows import WorkflowDecision
from src.models.request import AccessRequest
from src.services.submission_delivery import _resolve_submission_snapshot


ACCOUNT = {
    "account_id": "123456789012",
    "account_name": "prod-workloads",
    "cloud_provider": "aws",
    "available_roles": [{"name": "ReadOnly", "time_limited": True, "duration_hours": 8}],
}

PERMANENT_ACCOUNT = {
    "account_id": "123456789012",
    "account_name": "prod-workloads",
    "cloud_provider": "aws",
    "available_roles": [{"name": "Billing", "time_limited": False}],
}


class _Client:
    def users_info(self, *, user):
        return {"user": {"profile": {"email": "dana@acme.example"}}}


def _request(*, requested=None, permission="ReadOnly", source=None) -> AccessRequest:
    # source defaults to None -- what build_provisional stores for a legacy
    # record and what every pre-existing call here relies on, so adding the
    # kwarg leaves those calls byte-identical.
    record = AccessRequest.create(
        user_email="",
        slack_user_id="U01ABCDEFGH",
        account_id="123456789012",
        cloud_provider="aws",
        permission=permission,
        justification="investigating alert 4821",
        requested_duration_hours=requested,
        source=source,
    )
    record.submission_delivery_status = "initializing"
    return record


def _snapshot(
    request,
    *,
    decision=None,
    rule_action="allow",
    toggle=False,
    account=ACCOUNT,
    group_ids=frozenset({"g-dspm"}),
):
    with (
        patch("src.services.submission_delivery.get_account", return_value=account),
        patch("src.services.submission_delivery.check_eligibility"),
        # Non-empty so _workflow_decision's `if not workflows: return None`
        # short-circuit doesn't skip straight past the mocked `evaluate` below
        # -- the content is irrelevant because `evaluate` itself is stubbed.
        patch(
            "src.services.submission_delivery.list_workflows",
            return_value=[{"workflow_id": "wf_stub", "enabled": True}],
        ),
        patch("src.services.submission_delivery.evaluate", return_value=decision),
        patch(
            "src.services.submission_delivery.user_group_ids",
            return_value=set(group_ids) if group_ids is not None else None,
        ),
        patch(
            "src.services.submission_delivery.evaluate_request",
            return_value=RuleDecision(action=rule_action, rule_id=None),
        ),
        patch("src.services.submission_delivery._auto_approve_toggle_enabled", return_value=toggle),
        patch(
            "src.services.submission_delivery.get_config_value",
            side_effect=lambda key, consistent=False: "C01ABCDEFGH" if key == "approval_channel" else ["U09ADMIN123"],
        ),
    ):
        return _resolve_submission_snapshot(_Client(), request)


DSPM = WorkflowDecision(workflow_id="wf_abc123", name="dspm fast lane", duration_hours=4)
NO_OVERRIDE = WorkflowDecision(workflow_id="wf_plain", name="plain", duration_hours=None)


class TestPrecedence:
    def test_a_require_approval_rule_beats_an_auto_approve_workflow(self):
        """The ordering Task 4 locks: the rule floor sits ABOVE the whole
        ladder, so it beats even the top rung. A matched require_approval
        rule means an admin explicitly demanded a human for this shape,
        whatever any workflow says."""
        snapshot = _snapshot(_request(), decision=DSPM, rule_action="require_approval", toggle=False)

        assert snapshot["approval_mode"] == "manual"
        assert snapshot["message_kind"] == "approval"

    def test_a_workflow_beats_the_global_toggle_being_off(self):
        snapshot = _snapshot(_request(), decision=DSPM, rule_action="allow", toggle=False)

        assert snapshot["approval_mode"] == "workflow:wf_abc123"

    def test_no_matching_workflow_falls_through_to_the_toggle(self):
        snapshot = _snapshot(_request(), decision=None, rule_action="allow", toggle=True)

        assert snapshot["approval_mode"] == "global"

    def test_no_workflow_and_the_toggle_off_is_manual(self):
        snapshot = _snapshot(_request(), decision=None, rule_action="allow", toggle=False)

        assert snapshot["approval_mode"] == "manual"

    def test_nothing_says_yes_is_manual(self):
        snapshot = _snapshot(_request(), decision=None, rule_action="allow", toggle=False)

        assert snapshot["approval_mode"] == "manual"
        assert snapshot["message_kind"] == "approval"


class TestTheDurationMath:
    def test_the_workflow_override_caps_a_larger_request(self):
        """The canonical example: asked 12, workflow says 4, role allows 8."""
        snapshot = _snapshot(_request(requested=12), decision=DSPM)

        assert snapshot["approved_duration_hours"] == 4

    def test_a_smaller_request_is_not_raised_to_the_override(self):
        """A workflow override is a CEILING, not a grant. A requester who asked
        for 2 hours must not be handed 4 because a rule mentions 4 -- that
        would extend access nobody asked for."""
        snapshot = _snapshot(_request(requested=2), decision=DSPM)

        assert snapshot["approved_duration_hours"] == 2

    def test_an_override_above_the_role_maximum_is_clamped_to_the_role(self):
        """The catalog stays the ceiling even over a workflow typo. An admin
        who types 48 into a rule for a role capped at 8 gets 8, not 48."""
        typo = WorkflowDecision(workflow_id="wf_typo", name="typo", duration_hours=48)

        snapshot = _snapshot(_request(requested=48), decision=typo)

        assert snapshot["approved_duration_hours"] == 8

    def test_a_request_above_the_role_maximum_is_clamped(self):
        """Defense in depth: every door already refuses this at
        validate_requested_duration, so reaching here means something bypassed
        a door. It still must not produce a grant longer than the catalog."""
        snapshot = _snapshot(_request(requested=99), decision=None, toggle=True)

        assert snapshot["approved_duration_hours"] == 8

    def test_a_workflow_with_no_override_uses_the_request(self):
        snapshot = _snapshot(_request(requested=4), decision=NO_OVERRIDE)

        assert snapshot["approved_duration_hours"] == 4

    def test_no_request_and_no_override_decides_nothing(self):
        """The legacy path: approved_duration_hours stays None and
        maybe_schedule_revocation falls back to the catalog, exactly as today.
        This is what makes the whole feature ship dark."""
        snapshot = _snapshot(_request(), decision=None, toggle=True)

        assert snapshot.get("approved_duration_hours") is None

    def test_no_request_with_an_override_uses_the_override(self):
        snapshot = _snapshot(_request(), decision=DSPM)

        assert snapshot["approved_duration_hours"] == 4

    def test_a_permanent_role_decides_no_duration(self):
        """A non-time-limited role has no expiry to shorten, so no number here
        is meaningful -- and writing one would make the request row claim a
        limit the grant does not have."""
        snapshot = _snapshot(
            _request(permission="Billing"),
            decision=DSPM,
            account=PERMANENT_ACCOUNT,
        )

        assert snapshot.get("approved_duration_hours") is None

    def test_a_manual_decision_records_no_approved_duration(self):
        """Nothing was approved, so nothing was approved FOR any length of
        time. The human approver's click is what decides, and it reads
        requested_duration_hours."""
        snapshot = _snapshot(_request(requested=4), decision=None, toggle=False)

        assert snapshot["approval_mode"] == "manual"
        assert snapshot.get("approved_duration_hours") is None


class TestTheEvaluationContext:
    def test_the_resolved_slack_email_is_used_not_the_blank_record_field(self):
        """request.user_email is "" here -- build_provisional hardcodes it for
        every source, and the resolved address is a local computed a few lines
        above. Passing the record field would hand user_group_ids an empty
        string, resolve to None, and silently make every group condition
        unmatchable on the Slack path."""
        captured = {}

        with (
            patch("src.services.submission_delivery.get_account", return_value=ACCOUNT),
            patch("src.services.submission_delivery.check_eligibility"),
            # Non-empty: an empty list trips _workflow_decision's short-circuit
            # before user_group_ids (the collaborator under test here) is ever
            # called.
            patch(
                "src.services.submission_delivery.list_workflows",
                return_value=[{"workflow_id": "wf_stub", "enabled": True}],
            ),
            patch("src.services.submission_delivery.evaluate", return_value=None),
            patch(
                "src.services.submission_delivery.user_group_ids",
                side_effect=lambda email: captured.setdefault("email", email) and set(),
            ),
            patch(
                "src.services.submission_delivery.evaluate_request",
                return_value=RuleDecision(action="allow", rule_id=None),
            ),
            patch("src.services.submission_delivery._auto_approve_toggle_enabled", return_value=False),
            patch(
                "src.services.submission_delivery.get_config_value",
                side_effect=lambda key, consistent=False: (
                    "C01ABCDEFGH" if key == "approval_channel" else ["U09ADMIN123"]
                ),
            ),
        ):
            _resolve_submission_snapshot(_Client(), _request())

        assert captured["email"] == "dana@acme.example"

    def test_the_context_carries_the_requested_duration(self):
        captured = {}

        with (
            patch("src.services.submission_delivery.get_account", return_value=ACCOUNT),
            patch("src.services.submission_delivery.check_eligibility"),
            # Non-empty for the same reason as above: evaluate must actually be
            # reached so its ctx argument can be captured.
            patch(
                "src.services.submission_delivery.list_workflows",
                return_value=[{"workflow_id": "wf_stub", "enabled": True}],
            ),
            patch(
                "src.services.submission_delivery.evaluate",
                side_effect=lambda rows, ctx: captured.setdefault("ctx", ctx) and None,
            ),
            patch("src.services.submission_delivery.user_group_ids", return_value={"g-dspm"}),
            patch(
                "src.services.submission_delivery.evaluate_request",
                return_value=RuleDecision(action="allow", rule_id=None),
            ),
            patch("src.services.submission_delivery._auto_approve_toggle_enabled", return_value=False),
            patch(
                "src.services.submission_delivery.get_config_value",
                side_effect=lambda key, consistent=False: (
                    "C01ABCDEFGH" if key == "approval_channel" else ["U09ADMIN123"]
                ),
            ),
        ):
            _resolve_submission_snapshot(_Client(), _request(requested=12))

        ctx = captured["ctx"]
        assert ctx.requested_duration_hours == 12
        assert ctx.provider == "aws"
        assert ctx.account_id == "123456789012"
        assert ctx.permission == "ReadOnly"


class TestFailureIsFallThroughNotFailure:
    def test_a_workflow_read_failure_falls_through_to_the_toggle_rung(self):
        """A DynamoDB blip in the workflows table must not reject a valid
        request. Falling through means the request gets the treatment it would
        have had before workflows existed -- which is a human approver, the
        SAFE direction. Rejecting would turn an infrastructure blip into a
        denied access request."""
        with (
            patch("src.services.submission_delivery.get_account", return_value=ACCOUNT),
            patch("src.services.submission_delivery.check_eligibility"),
            patch(
                "src.services.submission_delivery.list_workflows",
                side_effect=RuntimeError("dynamo unavailable"),
            ),
            patch("src.services.submission_delivery.user_group_ids", return_value={"g-dspm"}),
            patch(
                "src.services.submission_delivery.evaluate_request",
                return_value=RuleDecision(action="allow", rule_id=None),
            ),
            patch("src.services.submission_delivery._auto_approve_toggle_enabled", return_value=False),
            patch(
                "src.services.submission_delivery.get_config_value",
                side_effect=lambda key, consistent=False: (
                    "C01ABCDEFGH" if key == "approval_channel" else ["U09ADMIN123"]
                ),
            ),
        ):
            snapshot = _resolve_submission_snapshot(_Client(), _request())

        assert snapshot["approval_mode"] == "manual"

    def test_a_group_lookup_failure_does_not_reject_the_request(self):
        """user_group_ids already fails closed to None internally; this pins
        that a raised exception (a shape it does not promise never to produce)
        is also survivable."""
        with (
            patch("src.services.submission_delivery.get_account", return_value=ACCOUNT),
            patch("src.services.submission_delivery.check_eligibility"),
            # Non-empty so the group lookup is actually reached (an empty list
            # trips _workflow_decision's short-circuit before user_group_ids is
            # ever called, which would make this test pass for the wrong
            # reason -- vacuously, not because the failure was survived).
            patch(
                "src.services.submission_delivery.list_workflows",
                return_value=[{"workflow_id": "wf_stub", "enabled": True}],
            ),
            patch("src.services.submission_delivery.evaluate", return_value=None),
            patch(
                "src.services.submission_delivery.user_group_ids",
                side_effect=RuntimeError("scim unavailable"),
            ),
            patch(
                "src.services.submission_delivery.evaluate_request",
                return_value=RuleDecision(action="allow", rule_id=None),
            ),
            patch("src.services.submission_delivery._auto_approve_toggle_enabled", return_value=True),
            patch(
                "src.services.submission_delivery.get_config_value",
                side_effect=lambda key, consistent=False: (
                    "C01ABCDEFGH" if key == "approval_channel" else ["U09ADMIN123"]
                ),
            ),
        ):
            snapshot = _resolve_submission_snapshot(_Client(), _request())

        assert snapshot["approval_mode"] == "global"

    def test_an_evaluate_raise_falls_through_to_the_toggle_rung(self):
        """The third leg of `_workflow_decision`'s defense-in-depth, sibling to
        the two above: `list_workflows()` raising and `user_group_ids()`
        raising are both already pinned as survivable. `evaluate()` itself is
        PURE (no I/O) so it should never legitimately raise, but the function
        wraps it in a try/except anyway -- and an unpinned except is exactly
        the kind of guard a future refactor can neuter (e.g. narrowing the
        `except Exception` to the wrong type, or deleting it because "evaluate
        can't raise") without any test noticing. If that guard is ever
        removed or narrowed, a raising evaluate (a malformed row this
        version's own defenses fail to fully anticipate) must still fall
        through to a human approver -- the safe direction -- not reject the
        request nor propagate an unhandled exception out of the submission
        path."""
        with (
            patch("src.services.submission_delivery.get_account", return_value=ACCOUNT),
            patch("src.services.submission_delivery.check_eligibility"),
            patch(
                "src.services.submission_delivery.list_workflows",
                return_value=[{"workflow_id": "wf_stub", "enabled": True}],
            ),
            patch("src.services.submission_delivery.user_group_ids", return_value={"g-dspm"}),
            patch(
                "src.services.submission_delivery.evaluate",
                side_effect=RuntimeError("malformed row this version cannot interpret"),
            ),
            patch(
                "src.services.submission_delivery.evaluate_request",
                return_value=RuleDecision(action="allow", rule_id=None),
            ),
            patch("src.services.submission_delivery._auto_approve_toggle_enabled", return_value=False),
            patch(
                "src.services.submission_delivery.get_config_value",
                side_effect=lambda key, consistent=False: (
                    "C01ABCDEFGH" if key == "approval_channel" else ["U09ADMIN123"]
                ),
            ),
        ):
            snapshot = _resolve_submission_snapshot(_Client(), _request())

        assert snapshot["approval_mode"] == "manual"

    def test_a_ruleset_read_failure_propagates(self):
        """The opposite direction from the workflow/group/evaluate failures
        above, and deliberately so: those decide whether a human looks at an
        otherwise-valid request, so failing open (falling through to the next
        rung) is safe. evaluate_request decides whether the request is
        PERMITTED at all -- core.policies.evaluate_request's own fail-closed
        doctrine raises on a ruleset read it cannot trust, and this seam must
        let that raise straight through as the transient, retryable path
        (redrive), not swallow it into a rung decision. A future edit that
        wraps this call in a try/except "for consistency" with
        _workflow_decision would silently convert fail-closed into fail-open
        here; this test exists so that edit fails loudly instead."""
        with (
            patch("src.services.submission_delivery.get_account", return_value=ACCOUNT),
            patch("src.services.submission_delivery.check_eligibility"),
            patch(
                "src.services.submission_delivery.evaluate_request",
                side_effect=RuntimeError("ruleset document unavailable"),
            ),
            patch(
                "src.services.submission_delivery.get_config_value",
                side_effect=lambda key, consistent=False: (
                    "C01ABCDEFGH" if key == "approval_channel" else ["U09ADMIN123"]
                ),
            ),
            pytest.raises(RuntimeError, match="ruleset document unavailable"),
        ):
            _resolve_submission_snapshot(_Client(), _request())


class TestTheMcpFloorSitsAboveTheLadder:
    """An MCP-originated request ALWAYS gets a human approver.

    This is a FLOOR, above the whole ladder, not another rung on it. As a rung
    it would lose to the top rung: this module's own
    ``test_a_workflow_beats_the_global_toggle_being_off`` pins that a workflow
    beats the toggle, so an auto-approve workflow would silently defeat an
    MCP-must-be-manual rung too. And the global auto_approve toggle is enabled
    in production today, so this is live behaviour.

    "mcp" shares this floor with "api" (see
    ``MANUAL_APPROVAL_SOURCES`` in submission_delivery.py and
    ``TestTheApiSourceFloorSitsAboveTheLadder`` below) -- both are credentials
    that must never self-complete a grant via auto-approval.
    """

    def test_mcp_is_manual_despite_an_auto_approve_workflow(self):
        """THE case the floor exists for -- the rung that would beat it."""
        snapshot = _snapshot(_request(source="mcp"), decision=DSPM, rule_action="allow", toggle=False)

        assert snapshot["approval_mode"] == "manual"
        assert snapshot["message_kind"] == "approval"

    def test_mcp_is_manual_despite_the_global_toggle(self):
        """The toggle is TRUE in production, so this is the live path."""
        snapshot = _snapshot(_request(source="mcp"), decision=None, rule_action="allow", toggle=True)

        assert snapshot["approval_mode"] == "manual"
        assert snapshot["message_kind"] == "approval"

    def test_mcp_is_manual_with_every_rung_saying_yes_at_once(self):
        snapshot = _snapshot(_request(source="mcp"), decision=DSPM, rule_action="allow", toggle=True)

        assert snapshot["approval_mode"] == "manual"

    def test_mcp_carries_no_approved_duration(self):
        """approval_mode == "manual" means the duration is the approver's
        click (which reads requested_duration_hours), not a pre-computed grant
        length. Writing one would make the row claim a limit no grant has."""
        snapshot = _snapshot(_request(requested=12, source="mcp"), decision=DSPM, rule_action="allow", toggle=True)

        assert "approved_duration_hours" not in snapshot

    def test_slack_source_ladder_is_unchanged(self):
        snapshot = _snapshot(_request(source="slack"), decision=None, rule_action="allow", toggle=True)

        assert snapshot["approval_mode"] == "global"

    def test_web_source_ladder_is_unchanged(self):
        snapshot = _snapshot(_request(source="web"), decision=None, rule_action="allow", toggle=True)

        assert snapshot["approval_mode"] == "global"

    def test_a_legacy_none_source_still_walks_the_ladder(self):
        """The shape every OTHER test in this module uses, and the shape of
        every record already in the live table (source is None for pre-Task-7
        rows; readers coerce it to "slack"). The floor must not swallow it.
        ``None not in MANUAL_APPROVAL_SOURCES`` keeps this true after the
        "api" floor addition too."""
        snapshot = _snapshot(_request(source=None), decision=DSPM, rule_action="allow", toggle=False)

        assert snapshot["approval_mode"] == "workflow:wf_abc123"
        assert snapshot["approved_duration_hours"] == 4


class TestTheApiSourceFloorSitsAboveTheLadder:
    """An api_key-originated request ALWAYS gets a human approver -- the
    operator decision behind the request-origin-classification feature: an
    API key must never auto-approve. Mirrors
    TestTheMcpFloorSitsAboveTheLadder's shape exactly, since "api" now shares
    its floor (MANUAL_APPROVAL_SOURCES = {"mcp", "api"}), not another rung.

    Renamed/replaced from the former ``test_api_source_ladder_is_unchanged``,
    which pinned the OLD (now-wrong) behavior of "api" walking the full
    ladder up to a matching workflow -- see the module docstring for why that
    changed.
    """

    def test_api_is_manual_despite_an_auto_approve_workflow(self):
        """THE case the floor exists for -- the rung that would beat it."""
        snapshot = _snapshot(_request(source="api"), decision=DSPM, rule_action="allow", toggle=False)

        assert snapshot["approval_mode"] == "manual"
        assert snapshot["message_kind"] == "approval"

    def test_api_is_manual_despite_the_global_toggle(self):
        """The toggle is TRUE in production, so this is the live path."""
        snapshot = _snapshot(_request(source="api"), decision=None, rule_action="allow", toggle=True)

        assert snapshot["approval_mode"] == "manual"
        assert snapshot["message_kind"] == "approval"

    def test_api_is_manual_with_every_rung_saying_yes_at_once(self):
        snapshot = _snapshot(_request(source="api"), decision=DSPM, rule_action="allow", toggle=True)

        assert snapshot["approval_mode"] == "manual"

    def test_api_carries_no_approved_duration(self):
        snapshot = _snapshot(_request(requested=12, source="api"), decision=DSPM, rule_action="allow", toggle=True)

        assert "approved_duration_hours" not in snapshot


class TestTheRuleFloorSitsAboveTheLadder:
    """A matched require_approval (or non-allow) rule ALWAYS gets a human
    approver, at the same rank as the MCP floor above -- see
    TestPrecedence.test_a_require_approval_rule_beats_an_auto_approve_workflow
    for the case that proves it must be a floor, not a rung."""

    def test_require_approval_is_manual_despite_an_auto_approve_workflow(self):
        snapshot = _snapshot(_request(), decision=DSPM, rule_action="require_approval", toggle=True)

        assert snapshot["approval_mode"] == "manual"
        assert snapshot["message_kind"] == "approval"

    def test_require_approval_carries_no_approved_duration(self):
        snapshot = _snapshot(_request(requested=12), decision=DSPM, rule_action="require_approval", toggle=True)

        assert "approved_duration_hours" not in snapshot

    def test_a_racing_deny_forces_manual_too(self):
        """check_eligibility already ran above; this pins that a deny
        surfacing here (a race, not the ordinary path) is treated the same as
        require_approval -- action != "allow", not == "require_approval"."""
        snapshot = _snapshot(_request(), decision=DSPM, rule_action="deny", toggle=True)

        assert snapshot["approval_mode"] == "manual"


class TestTheChannelNoticeNamesTheWorkflow:
    def test_the_deciding_workflow_name_is_rendered(self):
        from src.services.notifications import build_auto_approved_blocks

        request = _request(requested=12)
        request.approved_duration_hours = 4

        blocks = build_auto_approved_blocks(request, "prod-workloads", "123456789012", workflow_name="dspm fast lane")

        rendered = str(blocks)
        assert "dspm fast lane" in rendered
        assert "4 hours" in rendered

    def test_an_absent_workflow_name_renders_task_3_copy(self):
        from src.services.notifications import build_auto_approved_blocks

        request = _request()
        request.approved_duration_hours = 4

        blocks = build_auto_approved_blocks(request, "prod-workloads", "123456789012")

        rendered = str(blocks)
        assert "4 hours" in rendered
        assert "via workflow" not in rendered


class TestAReRequestClickIsNotFlooredByItsAncestorsOrigin:
    """The end-to-end consequence of recording the CLICK surface.

    A Slack re-request of an mcp-originated thread stores source="slack"
    (src.handlers.re_request), so it walks the ladder like any other human
    Slack submission instead of being floored to manual by an origin it only
    inherited. The floor is unchanged -- it still catches every request whose
    OWN submission was mcp/api.

    Live case this pins (2026-09-22): sammy@acme.example clicked "Request
    again" in Slack on Sep 15/16/22; each stored mcp and paged the sole
    admin, while the identical button on a web-originated thread
    auto-approved on Sep 10/11/14.
    """

    def test_a_slack_sourced_re_request_reaches_the_global_toggle(self):
        """THE fix: source="slack" is not on the floor, so the live toggle
        decides -- the auto-approve Sammy should have got."""
        snapshot = _snapshot(_request(source="slack"), decision=None, rule_action="allow", toggle=True)

        assert snapshot["approval_mode"] == "global"
        assert snapshot["message_kind"] == "auto_approved"

    def test_the_floor_still_catches_a_genuine_mcp_submission(self):
        """The mirror. Recording the click surface must not weaken the floor
        for a request whose OWN submission spoke MCP."""
        snapshot = _snapshot(_request(source="mcp"), decision=None, rule_action="allow", toggle=True)

        assert snapshot["approval_mode"] == "manual"
        assert snapshot["message_kind"] == "approval"

    def test_a_require_approval_rule_still_floors_a_slack_re_request(self):
        """Dropping the inherited-origin floor does not bypass the RULE
        floor: an admin who demanded a human for this shape still gets one."""
        snapshot = _snapshot(_request(source="slack"), decision=None, rule_action="require_approval", toggle=True)

        assert snapshot["approval_mode"] == "manual"
        assert snapshot["message_kind"] == "approval"


@pytest.mark.parametrize("decision", [DSPM, None])
@pytest.mark.parametrize("config", ['{"permissions":["READ*"]}', '{"max_hours":4}', "invalid"])
def test_guardrails_preempt_both_automatic_routes(monkeypatch, decision, config):
    monkeypatch.setenv("RISK_APPROVALS", config)
    snapshot = _snapshot(_request(requested=8), decision=decision, toggle=True)
    assert snapshot["approval_mode"] == "manual"
    assert snapshot["message_kind"] == "approval"
    assert "approved_duration_hours" not in snapshot
