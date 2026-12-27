"""A create that conflicts with an in-flight provider delete is re-attempted a
bounded number of times inside the already-claimed approval.

Incident 2026-11-02 (request feba1748): the expiry Lambda deleted the previous
assignment 5 s before the Re-request; the async delete was still in flight, the
create hit ConflictException once and the row was abandoned."""

import contextlib
from unittest.mock import MagicMock, patch

import pytest

from src.core import approvals, flags, kill_switches
from src.models.request import AccessRequest
from src.services import grant_execution
from src.security.request_budget import caller_budget

FLAG_ENV = "FLAG_GRANTS_CREATE_CONFLICT_RETRY"
CONFLICT = {"status": "pending", "success": False, "error": None, "error_code": "ConflictException"}
SUCCESS = {"status": "success", "success": True, "error": None, "operation_id": "op-1"}
PENDING_OP = {"status": "pending", "success": False, "error": None, "operation_id": "op-2"}
FAILURE = {"status": "failure", "success": False, "error": "AccessDenied"}
ACCOUNT = {
    "account_id": "900000001003",
    "account_name": "dev",
    "cloud_provider": "aws",
    "available_roles": [{"name": "DevAdministratorAccess", "time_limited": True, "duration_hours": 12}],
}


def _row(request_id="req-b"):
    return AccessRequest(
        request_id=request_id,
        user_email="yana@acme.example",
        slack_user_id="U_Y",
        account_id="900000001003",
        cloud_provider="aws",
        permission="DevAdministratorAccess",
        justification="work",
        status="pending",
        created_at="2026-11-02T20:26:58+00:00",
    )


class Harness:
    def __init__(self, results, *, siblings_after=None):
        self.results = list(results)
        self.sleeps = []
        self.lookups = 0
        self.siblings_after = siblings_after  # lookup number (1-based) from which a sibling exists
        self.row = _row()

    def execute(self, *_a, **_k):
        item = self.results.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    def sibling(self, _request):
        self.lookups += 1
        if self.siblings_after is not None and self.lookups >= self.siblings_after:
            sib = _row("req-a")
            sib.status = "grant_pending"
            return sib
        return None

    def run_with_existing_sleep(self):
        return self.run(patch_sleep=False)

    def run(self, patch_sleep=True):
        self.client, self.presenter = MagicMock(), MagicMock()
        with (
            patch.object(approvals, "get_access_request", return_value=self.row),
            patch.object(approvals, "evaluate_request", return_value=MagicMock(action="allow")),
            patch.object(approvals, "claim_request_processing", return_value=True),
            patch.object(approvals, "get_account", return_value=ACCOUNT),
            patch.object(approvals, "get_provider", return_value=MagicMock()),
            patch.object(approvals, "maybe_schedule_revocation") as self.schedule,
            patch.object(approvals, "persist_processing_grant_safety", return_value=True),
            patch.object(approvals, "cancel_revocation_schedule") as self.cancel,
            patch.object(approvals, "transition_processing_request", return_value=True) as self.transition,
            patch.object(approvals, "_reconcile_provider_transition", return_value=(True, None)) as self.reconcile,
            patch.object(approvals, "enqueue_grant_reconciliation"),
            patch.object(approvals, "notify_reconciliation_operators"),
            patch.object(approvals, "finalize_approval") as self.finalize,
            patch.object(approvals, "verification_enabled", return_value=False),
            patch.object(approvals, "execute_assign_role", side_effect=self.execute) as self.execute_mock,
            patch.object(approvals, "_identical_assignment_sibling", side_effect=self.sibling),
            patch.object(approvals, "_supersede_identical_assignment") as self.supersede,
            patch.object(approvals, "_sleep", side_effect=self.sleeps.append)
            if patch_sleep
            else contextlib.nullcontext(),
        ):
            approvals.approve(
                request_id="req-b",
                approver_id=approvals.SYSTEM_APPROVER_ID,
                client=self.client,
                presenter=self.presenter,
                source="auto_approve",
            )
        return self


@pytest.fixture
def flag_on(monkeypatch):
    monkeypatch.setenv(FLAG_ENV, "true")


@pytest.fixture
def flag_off(monkeypatch):
    monkeypatch.delenv(FLAG_ENV, raising=False)


def test_flag_is_registered_dark_rollout():
    flag = flags.FLAGS["grants.create_conflict_retry"]
    assert flag.tier == "rollout" and flag.default is False


@pytest.mark.usefixtures("flag_on")
class TestFlagOn:
    def test_incident_conflict_then_success_is_granted_with_one_backoff(self):
        h = Harness([CONFLICT, SUCCESS]).run()
        assert h.sleeps == [3.0]
        assert h.execute_mock.call_count == 2
        assert h.reconcile.call_args.args[2] == "granted"
        assert h.reconcile.call_args.kwargs["operation_id"] == "op-1"
        h.finalize.assert_called_once()
        h.presenter.render_status.assert_not_called()

    def test_two_conflicts_then_success_uses_both_backoffs(self):
        h = Harness([CONFLICT, CONFLICT, SUCCESS]).run()
        assert h.sleeps == [3.0, 5.0]
        assert h.execute_mock.call_count == 3
        h.finalize.assert_called_once()

    def test_exhaustion_falls_through_to_todays_render_with_no_extra_calls(self, caplog):
        h = Harness([CONFLICT, CONFLICT, CONFLICT]).run()
        assert h.sleeps == [3.0, 5.0]
        assert h.execute_mock.call_count == 3  # 1 + 2 re-attempts, never a 4th
        h.presenter.render_status.assert_called_once_with(h.row)
        h.finalize.assert_not_called()
        h.reconcile.assert_not_called()
        h.cancel.assert_not_called()  # expiry schedule untouched
        h.transition.assert_not_called()
        assert "create_conflict_retry.exhausted request_id=req-b" in caplog.text
        assert caplog.text.count("create_conflict_retry.attempt request_id=req-b") == 2

    def test_pending_with_operation_id_flows_into_existing_handling(self):
        h = Harness([CONFLICT, PENDING_OP]).run()
        assert h.reconcile.call_args.args[2] == "grant_pending"
        assert h.reconcile.call_args.kwargs["operation_id"] == "op-2"

    def test_failure_after_conflict_flows_into_existing_failure_handling(self):
        with patch.object(approvals, "_record_provider_failure") as record:
            h = Harness([CONFLICT, FAILURE]).run()
        record.assert_called_once()
        h.finalize.assert_not_called()

    def test_sibling_appearing_between_attempts_supersedes_without_sleeping_again(self):
        # first lookup (before wait 1): none; second (after attempt 2 conflicts): present.
        h = Harness([CONFLICT, CONFLICT], siblings_after=2).run()
        assert h.lookups == 2  # the post-loop branch reuses the loop's lookup
        assert h.sleeps == [3.0]
        assert h.execute_mock.call_count == 2
        h.supersede.assert_called_once()

    def test_sibling_found_on_first_conflict_never_retries(self):
        h = Harness([CONFLICT], siblings_after=1).run()
        assert h.sleeps == []
        assert h.execute_mock.call_count == 1
        h.supersede.assert_called_once()

    def test_non_conflict_pending_is_not_retried(self):
        plain = {"status": "pending", "success": False, "error": None}
        h = Harness([plain]).run()
        assert h.sleeps == [] and h.execute_mock.call_count == 1
        h.presenter.render_status.assert_called_once()

    def test_exception_on_reattempt_uses_the_existing_ambiguous_handling(self):
        h = Harness([CONFLICT, grant_execution.GrantWorkerOutcomeUncertain("late")]).run()
        h.presenter.render_status.assert_called_once()
        h.finalize.assert_not_called()

    def test_budget_that_cannot_fit_a_full_invoke_after_the_wait_stops_retrying(self, caplog):
        now = [0.0]
        with caller_budget(10.0, clock=lambda: now[0]):
            h = Harness([CONFLICT]).run()
        assert h.sleeps == []
        assert h.execute_mock.call_count == 1
        h.presenter.render_status.assert_called_once()
        assert "create_conflict_retry.exhausted request_id=req-b reason=budget" in caplog.text

    def test_budget_is_rechecked_before_each_wait(self):
        # 15 s left: the 3 s wait fits (12 s -> a 6.75 s read), the 5 s wait after it does not.
        now = [0.0]
        h = Harness([CONFLICT, CONFLICT])
        h.sleeps = []

        def advance(seconds):
            h.sleeps.append(seconds)
            now[0] += seconds

        with caller_budget(15.0, clock=lambda: now[0]):
            with patch.object(approvals, "_sleep", side_effect=advance):
                h.run_with_existing_sleep()
        assert h.sleeps == [3.0]
        assert h.execute_mock.call_count == 2
        h.presenter.render_status.assert_called_once()

    def test_fits_helper_boundaries(self):
        assert grant_execution.create_retry_fits_after(3.0, remaining=15.0) is True
        assert grant_execution.create_retry_fits_after(5.0, remaining=12.0) is False
        assert grant_execution.create_retry_fits_after(3.0, remaining=None) is True

    def test_no_budget_installed_still_bounded_by_the_two_backoffs(self):
        h = Harness([CONFLICT, CONFLICT, CONFLICT]).run()
        assert h.execute_mock.call_count == 3


@pytest.mark.usefixtures("flag_off")
def test_flag_is_read_only_on_a_conflict_result(monkeypatch):
    reads = []
    monkeypatch.setattr(approvals, "_create_conflict_retry_enabled", lambda: reads.append(1) or False)
    Harness([SUCCESS]).run()
    assert reads == []
    Harness([CONFLICT]).run()
    assert reads == [1]


def test_flag_off_conflict_is_byte_identical_to_today():
    h = Harness([CONFLICT]).run()
    assert h.sleeps == []
    assert h.execute_mock.call_count == 1
    assert h.lookups == 1  # exactly today's single sibling lookup
    h.presenter.render_status.assert_called_once_with(h.row)
    h.finalize.assert_not_called()
    h.reconcile.assert_not_called()


@pytest.mark.parametrize("state", ["off", "killed"])
def test_off_and_killed_do_not_retry(monkeypatch, state):
    kill_switches.reset_cache()
    monkeypatch.setenv(FLAG_ENV, "false" if state == "off" else "true")
    monkeypatch.setattr(flags, "_killed", lambda name: state == "killed" and name == "grants.create_conflict_retry")
    try:
        h = Harness([CONFLICT]).run()
    finally:
        kill_switches.reset_cache()
    assert h.sleeps == [] and h.execute_mock.call_count == 1
    h.presenter.render_status.assert_called_once()


def test_mcp_origin_conflict_is_still_never_auto_granted(monkeypatch):
    """Regression guard: it also passes on master (the floor is upstream of the
    engine and this branch does not touch it).

    The floor is upstream of the engine: a manual-mode row never reaches
    approve() through auto_approve, so no re-attempt can ever grant it."""
    monkeypatch.setenv(FLAG_ENV, "true")
    row = _row()
    row.source = "mcp"
    row.approval_mode = "manual"
    with (
        patch.object(approvals, "get_access_request", return_value=row),
        patch.object(approvals, "approve") as approve,
        patch.object(approvals, "execute_assign_role") as execute,
    ):
        assert approvals.auto_approve(MagicMock(), "req-b") is False
    approve.assert_not_called()
    execute.assert_not_called()
