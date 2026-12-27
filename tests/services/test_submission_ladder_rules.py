"""The require_approval floor: a matched require_approval rule forces manual,
above workflows and the global toggle -- the MCP floor's rank.
"""

from __future__ import annotations

from unittest.mock import patch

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


class _Client:
    def users_info(self, *, user):
        return {"user": {"profile": {"email": "dana@acme.example"}}}


def _request(*, source="slack") -> AccessRequest:
    record = AccessRequest.create(
        user_email="",
        slack_user_id="U01ABCDEFGH",
        account_id="123456789012",
        cloud_provider="aws",
        permission="ReadOnly",
        justification="investigating alert 4821",
        source=source,
    )
    record.submission_delivery_status = "initializing"
    return record


def _snapshot_with(action, monkeypatch, source="slack", workflow=None, global_toggle=True):
    """Drive _resolve_submission_snapshot far enough to read approval_mode.

    Reuses the fixture machinery from test_submission_ladder.py: a stubbed
    account, a no-op check_eligibility, and a non-empty list_workflows (so
    _workflow_decision's `if not workflows: return None` short-circuit
    doesn't skip past the mocked evaluate). The three patches this file adds
    on top of that shared shape are exactly the ones the docstring in the
    brief names: evaluate_request, _workflow_decision, and
    _auto_approve_toggle_enabled.
    """
    with (
        patch("src.services.submission_delivery.get_account", return_value=ACCOUNT),
        patch("src.services.submission_delivery.check_eligibility"),
        patch(
            "src.services.submission_delivery.evaluate_request",
            return_value=RuleDecision(action=action, rule_id="r_x"),
        ),
        patch("src.services.submission_delivery._workflow_decision", return_value=workflow),
        patch("src.services.submission_delivery._auto_approve_toggle_enabled", return_value=global_toggle),
        patch(
            "src.services.submission_delivery.get_config_value",
            side_effect=lambda key, consistent=False: "C01ABCDEFGH" if key == "approval_channel" else ["U09ADMIN123"],
        ),
    ):
        return _resolve_submission_snapshot(_Client(), _request(source=source))


class TestRequireApprovalFloor:
    def test_require_approval_forces_manual_over_an_auto_workflow(self, monkeypatch):
        workflow = WorkflowDecision(workflow_id="wf_1", name="wf one", duration_hours=None)
        snapshot = _snapshot_with("require_approval", monkeypatch, workflow=workflow)

        assert snapshot["approval_mode"] == "manual"
        assert snapshot["message_kind"] == "approval"

    def test_require_approval_forces_manual_over_the_global_toggle(self, monkeypatch):
        snapshot = _snapshot_with("require_approval", monkeypatch, global_toggle=True)

        assert snapshot["approval_mode"] == "manual"

    def test_plain_allow_keeps_the_workflow_rung(self, monkeypatch):
        workflow = WorkflowDecision(workflow_id="wf_1", name="wf one", duration_hours=None)
        snapshot = _snapshot_with("allow", monkeypatch, workflow=workflow)

        assert snapshot["approval_mode"] == "workflow:wf_1"

    def test_plain_allow_falls_to_the_global_toggle(self, monkeypatch):
        assert _snapshot_with("allow", monkeypatch, global_toggle=True)["approval_mode"] == "global"
        assert _snapshot_with("allow", monkeypatch, global_toggle=False)["approval_mode"] == "manual"

    def test_mcp_floor_still_beats_everything(self, monkeypatch):
        workflow = WorkflowDecision(workflow_id="wf_1", name="wf one", duration_hours=None)
        snapshot = _snapshot_with("allow", monkeypatch, source="mcp", workflow=workflow)

        assert snapshot["approval_mode"] == "manual"

    def test_defensive_deny_at_ladder_time_forces_manual(self, monkeypatch):
        # check_eligibility ran first, but if a deny races in between, the
        # ladder must not auto-approve it; approval-time re-check (Task 5)
        # then refuses the approval.
        assert _snapshot_with("deny", monkeypatch)["approval_mode"] == "manual"
