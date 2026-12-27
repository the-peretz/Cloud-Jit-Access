from unittest.mock import MagicMock, patch

from tests.core.test_approvals import _make_account, _make_request


class _NoSyncPresenter:
    """A test double that implements only part of the Presenter protocol."""

    def __init__(self):
        self.calls = []

    def notify_actor(self, actor_id, text):
        self.calls.append("notify_actor")

    def replace_source(self, text, blocks):
        self.calls.append("replace_source")

    def render_status(self, request):
        self.calls.append("render_status")

    def show_processing(self, request_id, approver_id):
        self.calls.append("show_processing")

    def show_finalizing(self, request_id, approver_id):
        self.calls.append("show_finalizing")

    def show_provider_failure(self, request_id):
        self.calls.append("show_provider_failure")

    def show_granted_pending_finalization(self, request_id):
        self.calls.append("show_granted_pending_finalization")

    def show_resolved(self, status, approver_id):
        self.calls.append("show_resolved")


def _finalize(presenter):
    from src.core.approvals import finalize_approval

    request = _make_request(status="granted")
    request.finalization_attempt_id = "attempt-1"

    def transition_request(_request_id, *, expected_statuses, status, **_kwargs):
        if request.status not in expected_statuses:
            return False
        request.status = status
        return True

    with (
        patch("src.core.approvals.uuid4", return_value="attempt-1"),
        patch("src.core.approvals.claim_request_finalization", return_value=True),
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.get_account", return_value=_make_account()),
        patch("src.core.approvals.transition_request_status", side_effect=transition_request),
        patch("src.core.approvals.send_request_result"),
    ):
        request.status = "finalizing"
        finalize_approval(request, "U_ADMIN", MagicMock(), presenter)
    return request


def _deny(presenter, *, claimed=True, status="pending"):
    from src.core.approvals import deny

    request = _make_request(status=status)
    with (
        patch("src.core.approvals.get_access_request", return_value=request),
        patch("src.core.approvals.deny_access_request", return_value=claimed),
        patch("src.core.approvals.get_account", return_value=_make_account()),
        patch("src.core.approvals.send_request_result"),
    ):
        deny(request_id="req-1", approver_id="U_ADMIN", reason="not allowed", client=MagicMock(), presenter=presenter)
    return request


class TestFinalizeSyncsCopies:
    def test_approved_request_is_synced_once_after_show_resolved(self):
        presenter = MagicMock()
        request = _finalize(presenter)

        assert request.status == "approved"
        presenter.sync_copies.assert_called_once_with(request)
        names = [c[0] for c in presenter.method_calls]
        assert names.index("sync_copies") == names.index("show_resolved") + 1
        assert names[-1] == "sync_copies"

    def test_a_presenter_without_sync_copies_does_not_break_the_approval(self):
        presenter = _NoSyncPresenter()
        request = _finalize(presenter)

        assert request.status == "approved"
        assert "show_resolved" in presenter.calls

    def test_a_raising_sync_copies_does_not_break_the_approval(self):
        presenter = MagicMock()
        presenter.sync_copies.side_effect = RuntimeError("slack down")
        request = _finalize(presenter)

        assert request.status == "approved"
        presenter.sync_copies.assert_called_once()


class TestDenySyncsCopies:
    def test_denied_request_is_synced_once_after_show_resolved(self):
        presenter = MagicMock()
        request = _deny(presenter)

        assert request.status == "denied"
        presenter.sync_copies.assert_called_once_with(request)
        names = [c[0] for c in presenter.method_calls]
        assert names.index("sync_copies") == names.index("show_resolved") + 1
        assert names[-1] == "sync_copies"

    def test_a_presenter_without_sync_copies_does_not_break_the_denial(self):
        presenter = _NoSyncPresenter()
        request = _deny(presenter)

        assert request.status == "denied"
        assert "show_resolved" in presenter.calls

    def test_a_raising_sync_copies_does_not_break_the_denial(self):
        presenter = MagicMock()
        presenter.sync_copies.side_effect = RuntimeError("slack down")
        request = _deny(presenter)

        assert request.status == "denied"
        presenter.sync_copies.assert_called_once()

    def test_a_lost_denial_claim_syncs_nothing(self):
        presenter = MagicMock()
        _deny(presenter, claimed=False, status="approved")

        presenter.sync_copies.assert_not_called()
