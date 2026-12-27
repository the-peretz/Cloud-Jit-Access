"""The snapshot seam performs the ONLY replacement write, as its final act
(threat model M1), inside the created_at ordering guard (M11), and refuses
deterministically when an admin won the race (corrected M8)."""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.core.errors import PolicyViolation
from src.core.policies import RuleDecision
from src.models.request import AccessRequest
from src.services.submission_delivery import _resolve_submission_snapshot, _SubmissionInitializationRejected

ACCOUNT = {
    "account_id": "123456789012",
    "account_name": "prod-workloads",
    "cloud_provider": "aws",
    "available_roles": [{"name": "ReadOnly", "time_limited": True, "duration_hours": 8}],
}
REQUESTER = "dana@acme.example"


class _Client:
    def users_info(self, *, user):
        return {"user": {"profile": {"email": REQUESTER}}}


def _new(*, source="slack", self_submitted=None, created_at="2026-09-07T11:21:00+00:00"):
    record = AccessRequest.create(
        user_email="",
        slack_user_id="U01ABCDEFGH",
        account_id="123456789012",
        cloud_provider="aws",
        permission="ReadOnly",
        justification="j",
        source=source,
        self_submitted=self_submitted,
    )
    record.request_id = "req-new"
    record.submission_delivery_status = "initializing"
    record.created_at = created_at
    return record


def _old(*, request_id="req-old", status="pending", source="mcp", created_at="2026-09-06T11:02:00+00:00", **fields):
    record = AccessRequest.create(
        user_email=REQUESTER,
        slack_user_id="U01ABCDEFGH",
        account_id="123456789012",
        cloud_provider="aws",
        permission="AdministratorAccess",
        justification="renewal bot",
        source=source,
    )
    record.request_id = request_id
    record.status = status
    record.created_at = created_at
    for name, value in fields.items():
        setattr(record, name, value)
    return record


def _snapshot(new, rows, *, write_result=None, account=ACCOUNT, eligible=True, config=None, evaluate_error=None):
    """The REAL guard and REAL core resolution; only I/O edges are faked."""
    write_result = write_result or (True, _old(status="denied", replaced_by_request_id=new.request_id))
    presenter = MagicMock()

    def query(status, *, limit=25, start_key=None):
        return sorted([r for r in rows if r.status == status], key=lambda r: r.created_at, reverse=True), None

    config = config or (lambda key, consistent=False: "C01ABCDEFGH" if key == "approval_channel" else ["U09ADMIN123"])
    with (
        patch("src.services.submission_delivery.get_account", return_value=account),
        patch(
            "src.services.submission_delivery.check_eligibility",
            side_effect=None if eligible else PolicyViolation("no"),
        ),
        patch("src.core.requests.query_requests_by_status", query),
        patch(
            "src.services.submission_delivery.evaluate_request",
            **(
                {"side_effect": evaluate_error}
                if evaluate_error
                else {"return_value": RuleDecision(action="allow", rule_id=None)}
            ),
        ),
        patch("src.services.submission_delivery._auto_approve_toggle_enabled", return_value=True),
        patch("src.services.submission_delivery.get_config_value", side_effect=config),
        patch("src.core.request_replacement.replace_pending_request_row", return_value=write_result) as write,
        patch("src.core.request_replacement.send_request_replaced") as dm,
        # ONE patch on the shared module attribute: request_replacement and
        # submission_delivery both call src.core.audit.emit, so two stacked
        # patches on "<module>.audit.emit" would be the SAME attribute and the
        # inner mock would silently see nothing.
        patch("src.core.audit.emit") as emit,
        patch("src.services.approval_presenter.stored_copies_presenter", return_value=presenter),
    ):
        try:
            snapshot = _resolve_submission_snapshot(_Client(), new)
            error = None
        except (_SubmissionInitializationRejected, RuntimeError) as caught:
            snapshot, error = None, caught
    return snapshot, error, write, dm, emit, presenter


def _actions(emit, action):
    return [c for c in emit.call_args_list if c.args and c.args[0] == action]


@pytest.mark.parametrize("replace_flag_state", ["on"], indirect=True)
class TestTheSeamReplaces:
    def test_a_slack_request_replaces_an_older_pending_mcp_row(self, replace_flag_state):
        snapshot, error, write, dm, emit, presenter = _snapshot(_new(), [_old()])
        assert error is None
        write.assert_called_once_with("req-old", replaced_by_request_id="req-new")
        dm.assert_called_once()
        replaced_emits = _actions(emit, "request.replaced")
        assert len(replaced_emits) == 2
        # The audit actor is the requester (the principal that caused the
        # replacement), never "system" or an admin.
        assert [c.args[1] for c in replaced_emits] == [REQUESTER, REQUESTER]
        assert not _actions(emit, "request.duplicate_refused")
        presenter.sync_copies.assert_called_once()

    def test_the_new_request_keeps_its_own_ladder(self, replace_flag_state):
        """T1.1/T1.2: nothing inherited -- a slack request under an allow rule
        and the global toggle auto-approves on its OWN source."""
        snapshot, *_ = _snapshot(_new(), [_old()])
        assert snapshot["approval_mode"] == "global"

    def test_a_web_request_needs_the_stored_self_stamp(self, replace_flag_state):
        _, error, write, *_ = _snapshot(_new(source="web", self_submitted=None), [_old()])
        assert error.reason_code == "duplicate_request"
        write.assert_not_called()
        _, error, write, *_ = _snapshot(_new(source="web", self_submitted=True), [_old()])
        assert error is None
        write.assert_called_once()

    def test_an_mcp_request_never_replaces_a_human_row(self, replace_flag_state):
        _, error, write, *_ = _snapshot(_new(source="mcp"), [_old(source="web")])
        assert error.reason_code == "duplicate_request"
        write.assert_not_called()

    def test_a_newer_blocker_is_never_replaced(self, replace_flag_state):
        """Case 28 (M11): a redrive of an older request must not kill a newer one."""
        newer = _old(created_at="2026-09-08T00:00:00+00:00")
        _, error, write, *_ = _snapshot(_new(), [newer])
        assert error is None
        write.assert_not_called()

    def test_byte_identical_created_at_is_not_replaced(self, replace_flag_state):
        """Case 30: strict <."""
        same = _old(created_at="2026-09-07T11:21:00+00:00")
        _, _, write, *_ = _snapshot(_new(), [same])
        write.assert_not_called()

    def test_a_second_older_blocker_refuses_on_that_blocker(self, replace_flag_state):
        in_flight = _old(request_id="req-granting", status="grant_pending", source="web")
        _, error, write, _, emit, _ = _snapshot(_new(), [_old(), in_flight])
        assert error.reason_code == "duplicate_request"
        write.assert_not_called()
        (refusal,) = _actions(emit, "request.duplicate_refused")
        assert refusal.kwargs["details"]["blocking_request_id"] == "req-granting"

    def test_an_admin_who_claimed_first_wins_and_the_new_request_is_refused(self, replace_flag_state):
        winner = _old(status="processing", processing_started_at=datetime.now(timezone.utc).isoformat())
        _, error, write, dm, emit, presenter = _snapshot(_new(), [_old()], write_result=(False, winner))
        assert error.reason_code == "duplicate_request"
        write.assert_called_once()  # one write, no retry, no re-read
        dm.assert_not_called()
        presenter.sync_copies.assert_not_called()
        assert not _actions(emit, "request.replaced")
        (refusal,) = _actions(emit, "request.duplicate_refused")
        assert refusal.kwargs["details"]["blocking_request_id"] == "req-old"

    def test_an_admin_who_already_finished_lets_the_new_request_proceed(self, replace_flag_state):
        _, error, *_ = _snapshot(_new(), [_old()], write_result=(False, _old(status="approved")))
        assert error is None

    def test_a_redrive_after_this_request_already_replaced_is_silent(self, replace_flag_state):
        """Case 26 / T7.3: re-entering the seam never audits or DMs twice."""
        done = _old(status="denied", replaced_by_request_id="req-new")
        _, error, _, dm, emit, _ = _snapshot(_new(), [_old()], write_result=(False, done))
        assert error is None
        dm.assert_not_called()
        assert not _actions(emit, "request.replaced")

    def test_eligibility_failure_never_writes(self, replace_flag_state):
        """Case 30c / 19."""
        _, error, write, *_ = _snapshot(_new(), [_old()], eligible=False)
        assert error.reason_code == "eligibility_denied"
        write.assert_not_called()

    def test_policy_validation_failure_never_writes(self, replace_flag_state):
        """Case 30b."""
        broken = dict(ACCOUNT, available_roles=[])
        _, error, write, *_ = _snapshot(_new(), [_old()], account=broken)
        assert error.reason_code == "policy_validation_failed"
        write.assert_not_called()

    def test_a_rule_evaluation_failure_never_writes_and_leaves_the_old_row(self, replace_flag_state):
        """The write is the FINAL act: evaluate_request raising (a transient
        ruleset read failure -> redrive) must happen before it."""
        old = _old()
        snapshot, error, write, dm, emit, presenter = _snapshot(_new(), [old], evaluate_error=RuntimeError("ruleset"))
        assert isinstance(error, RuntimeError)
        write.assert_not_called()
        assert not _actions(emit, "request.replaced")
        assert old.replaced_by_request_id is None

    def test_delivery_config_failure_never_writes(self, replace_flag_state):
        """Case 30d: the rejection site latest in the function."""
        _, error, write, *_ = _snapshot(_new(), [_old()], config=lambda key, consistent=False: None)
        assert error.reason_code == "delivery_config_invalid"
        write.assert_not_called()


@pytest.mark.parametrize("replace_flag_state", ["never_enabled", "killed"], indirect=True)
def test_flag_off_is_todays_duplicate_refusal(replace_flag_state):
    _, error, write, *_ = _snapshot(_new(), [_old()])
    assert error.reason_code == "duplicate_request"
    write.assert_not_called()
