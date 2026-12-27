"""_resolve_submission_snapshot names the rung it took, and persists it.

The snapshot dict's keys ARE initialize_submission_request's keyword
arguments (process_submission_request calls it as **snapshot), so these tests
also pin that the two signatures stay in step.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from src.core.policies import RuleDecision
from src.models.request import AccessRequest
from src.services.submission_delivery import _resolve_submission_snapshot

ACCOUNT = {
    "account_id": "123456789012",
    "account_name": "prod-workloads",
    "cloud_provider": "aws",
    "available_roles": [{"name": "ReadOnly", "time_limited": True, "duration_hours": 8}],
}


@pytest.fixture()
def request_record() -> AccessRequest:
    record = AccessRequest.create(
        user_email="",
        slack_user_id="U01ABCDEFGH",
        account_id="123456789012",
        cloud_provider="aws",
        permission="ReadOnly",
        justification="investigating alert 4821",
    )
    record.submission_delivery_status = "initializing"
    return record


class _Client:
    def users_info(self, *, user):
        return {"user": {"profile": {"email": "dana@acme.example"}}}


def _snapshot(request_record, *, rule_action="allow", toggle):
    with (
        patch("src.services.submission_delivery.get_account", return_value=ACCOUNT),
        patch("src.services.submission_delivery.check_eligibility"),
        patch(
            "src.services.submission_delivery.evaluate_request",
            return_value=RuleDecision(action=rule_action, rule_id=None),
        ),
        patch("src.services.submission_delivery._workflow_decision", return_value=None),
        patch(
            "src.services.submission_delivery._auto_approve_toggle_enabled",
            return_value=toggle,
        ),
        patch(
            "src.services.submission_delivery.get_config_value",
            side_effect=lambda key, consistent=False: "C01ABCDEFGH" if key == "approval_channel" else ["U09ADMIN123"],
        ),
    ):
        return _resolve_submission_snapshot(_Client(), request_record)


class TestTheLadderNamesItsRung:
    def test_an_allow_with_the_toggle_on_is_recorded_as_global(self, request_record):
        snapshot = _snapshot(request_record, rule_action="allow", toggle=True)

        assert snapshot["approval_mode"] == "global"
        assert snapshot["message_kind"] == "auto_approved"

    def test_a_require_approval_rule_is_manual_even_with_the_toggle_on(self, request_record):
        """A matched require_approval rule beats a global toggle that is on.
        This is the rule floor: it is written down (approval_mode) rather
        than recomputed later from different inputs."""
        snapshot = _snapshot(request_record, rule_action="require_approval", toggle=True)

        assert snapshot["approval_mode"] == "manual"
        assert snapshot["message_kind"] == "approval"

    def test_no_rule_match_defers_to_the_global_toggle_on(self, request_record):
        snapshot = _snapshot(request_record, rule_action="allow", toggle=True)

        assert snapshot["approval_mode"] == "global"
        assert snapshot["message_kind"] == "auto_approved"

    def test_no_rule_match_and_the_toggle_off_is_manual(self, request_record):
        snapshot = _snapshot(request_record, rule_action="allow", toggle=False)

        assert snapshot["approval_mode"] == "manual"
        assert snapshot["message_kind"] == "approval"


class TestMessageKindAndModeCannotDisagree:
    @pytest.mark.parametrize(
        ("rule_action", "toggle"),
        [
            ("allow", False),
            ("allow", True),
            ("require_approval", True),
            ("require_approval", False),
            ("deny", True),
            ("deny", False),
        ],
    )
    def test_auto_approved_iff_the_mode_is_not_manual(self, request_record, rule_action, toggle):
        """The invariant the whole fix rests on. message_kind drives which
        Slack message is posted; approval_mode drives whether the grant runs.
        If they can ever disagree, the two-gate bug is back in a new costume."""
        snapshot = _snapshot(request_record, rule_action=rule_action, toggle=toggle)

        grants = snapshot["approval_mode"] != "manual"
        assert (snapshot["message_kind"] == "auto_approved") is grants


class TestSnapshotKeysMatchThePersistenceSignature:
    def test_every_snapshot_key_is_an_initialize_parameter(self, request_record):
        """process_submission_request calls
        initialize_submission_request(request, **snapshot). A key with no
        matching kwarg is a TypeError in production, on a path only reached
        after a durable write has already happened."""
        import inspect

        from src.services.dynamo import initialize_submission_request

        snapshot = _snapshot(request_record, rule_action="allow", toggle=False)
        parameters = set(inspect.signature(initialize_submission_request).parameters)

        assert set(snapshot) <= parameters
