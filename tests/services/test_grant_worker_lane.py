"""Task 7: the grant worker's Oracle Cloud branch stamps the add window before every lane add (spec 5.1a)."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src import app_grant_worker
from src.services import lane_request_store as store

pytestmark = [
    pytest.mark.parametrize("oci_flag_state", ["on"], indirect=True),
    pytest.mark.usefixtures("oci_flag_state"),
]

EXPIRES = "2026-11-19T12:00:00+00:00"
EPOCH = 1795089600
OP = f"oci:DEFAULT:g1:u1:{EPOCH}"
CREATE = {"action": "grant_create", "request_id": "r1", "attempt_id": "att-1", "deadline_ms": 1234567}
CHECK = {
    "action": "grant_check",
    "request_id": "r1",
    "operation_id": OP,
    "reconciliation_generation": 2,
    "reconciliation_owner": "owner-1",
    "deadline_ms": 1234567,
}
ADDED = {"status": "success", "success": True, "error": None, "work_email_verified": True}


def _request(status="processing", provider="oci", **extra):
    row = dict(
        request_id="r1",
        status=status,
        processing_attempt_id="att-1",
        provider_operation_id=OP,
        cloud_provider=provider,
        user_email="a@example.com",
        created_at="2026-11-19T09:00:00+00:00",
        account_id="DEFAULT",
        permission="Admin",
        grant_expiry_due_at=None,
        provider_principal_id="u1",
        provider_permission_id="g1",
        expires_at=EXPIRES,
        sandbox_lease_id=None,
    )
    row.update(extra)
    return SimpleNamespace(**row)


class World:
    def __init__(self, request, stamp=store.STAMPED, tombstoned=False):
        self.request = request
        self.calls = []
        self.provider = MagicMock()
        self.provider.assign_role.side_effect = lambda *a, **k: (self.calls.append("invoke"), ADDED)[1]
        self.stamp_create = MagicMock(side_effect=lambda *a, **k: self._stamp(stamp))
        self.stamp_reensure = MagicMock(side_effect=lambda *a, **k: self._stamp(stamp))
        self.tombstoned = tombstoned

    def _stamp(self, outcome):
        self.calls.append("stamp")
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    def run(self, event):
        with (
            patch("src.app_grant_worker.get_access_request", return_value=self.request),
            patch("src.app_grant_worker.is_grant_tombstoned", return_value=self.tombstoned) as self.tomb,
            patch("src.app_grant_worker.require_sandbox_access_allowed", return_value=None),
            patch("src.app_grant_worker.get_provider", return_value=self.provider),
            patch.object(store, "stamp_add_window_for_create", self.stamp_create),
            patch.object(store, "stamp_add_window_for_reensure", self.stamp_reensure),
        ):
            return app_grant_worker.lambda_handler(event, None)


def test_create_stamps_before_add():
    world = World(_request())
    result = world.run(CREATE)
    assert world.calls == ["stamp", "invoke"]
    assert result == {"ok": True, "result": ADDED}
    assert world.stamp_create.call_args.kwargs["attempt_id"] == "att-1"
    kwargs = world.provider.assign_role.call_args.kwargs
    assert kwargs["expires_epoch"] == EPOCH
    assert kwargs["provider_principal_id"] == "u1" and kwargs["provider_permission_id"] == "g1"


@pytest.mark.parametrize(
    "outcome,code",
    [
        (store.ENDED, "lane_add_refused"),
        (store.MARGIN, "lane_add_refused"),
        (store.EXPIRY_DUE, "lane_add_refused"),
        (store.NO_EXPIRY, "lane_add_refused"),
        (store.STALE, "stale"),
    ],
)
def test_create_refused_stamp_sends_no_add(outcome, code):
    world = World(_request(), stamp=outcome)
    assert world.run(CREATE) == {"ok": False, "error_code": code}
    world.provider.assign_role.assert_not_called()


def test_create_stamp_write_raising_sends_no_add():
    world = World(_request(), stamp=RuntimeError("boom"))
    assert world.run(CREATE) == {"ok": False, "error_code": "internal_error"}
    world.provider.assign_role.assert_not_called()


@pytest.mark.parametrize(
    "extra", [{"provider_principal_id": None}, {"provider_permission_id": ""}, {"expires_at": None}]
)
def test_create_missing_snapshot_or_expiry(extra):
    world = World(_request(**extra))
    assert world.run(CREATE) == {"ok": False, "error_code": "lane_snapshot_missing"}
    world.stamp_create.assert_not_called()
    world.provider.assign_role.assert_not_called()


def test_check_stamps_with_fence_then_readds():
    world = World(_request("grant_pending"))
    result = world.run(CHECK)
    assert world.calls == ["stamp", "invoke"]
    assert result == {"ok": True, "result": ADDED}
    kwargs = world.stamp_reensure.call_args.kwargs
    assert kwargs["reconciliation_generation"] == 2
    assert kwargs["reconciliation_owner"] == "owner-1"
    assert kwargs["operation_id"] == OP
    assert world.provider.assign_role.call_args.kwargs["expires_epoch"] == EPOCH


def test_check_after_end_mark_sends_no_add_even_if_revoke_remove_failed():
    world = World(_request("grant_pending", lane_end_requested_at="2026-11-19T10:00:00+00:00"), stamp=store.ENDED)
    result = world.run(CHECK)
    assert result["result"]["lane_stamp"] == "ended"
    assert result["result"]["status"] == "pending"
    world.provider.assign_role.assert_not_called()


@pytest.mark.parametrize("outcome", [store.STALE, store.ENDED, store.MARGIN, store.EXPIRY_DUE, store.NO_EXPIRY])
def test_check_reports_each_stamp_outcome(outcome):
    world = World(_request("grant_pending"), stamp=outcome)
    result = world.run(CHECK)
    assert result == {
        "ok": True,
        "result": {"status": "pending", "success": False, "error": None, "lane_stamp": outcome},
    }
    world.provider.assign_role.assert_not_called()


def test_check_stamp_write_raising_is_pending_without_stamp():
    world = World(_request("grant_pending"), stamp=RuntimeError("boom"))
    assert world.run(CHECK) == {"ok": True, "result": {"status": "pending", "success": False, "error": None}}
    world.provider.assign_role.assert_not_called()


def test_check_missing_fence_is_bad_request():
    event = {k: v for k, v in CHECK.items() if k != "reconciliation_owner"}
    world = World(_request("grant_pending"))
    assert world.run(event) == {"ok": False, "error_code": "bad_request"}
    world.stamp_reensure.assert_not_called()


def test_check_tombstone_fails_closed_to_pending():
    world = World(_request("grant_pending"))
    with patch("src.app_grant_worker.is_grant_tombstoned", side_effect=RuntimeError("x")):
        with (
            patch("src.app_grant_worker.get_access_request", return_value=world.request),
            patch("src.app_grant_worker.get_provider", return_value=world.provider),
        ):
            result = app_grant_worker.lambda_handler(CHECK, None)
    assert result == {"ok": True, "result": {"status": "pending", "success": False, "error": None}}
    world.provider.assign_role.assert_not_called()


def test_success_passes_work_email_verified_back():
    assert World(_request()).run(CREATE)["result"]["work_email_verified"] is True
    assert World(_request("grant_pending")).run(CHECK)["result"]["work_email_verified"] is True


def test_unknown_lane_outcome_returns_pending_with_op_id():
    world = World(_request())
    world.provider.assign_role.side_effect = RuntimeError("boom")
    result = world.run(CREATE)
    assert result == {
        "ok": True,
        "result": {"status": "pending", "success": False, "error": None, "operation_id": OP},
    }
    pending = {"status": "pending", "success": False, "error": None, "operation_id": OP}
    world = World(_request())
    world.provider.assign_role.side_effect = lambda *a, **k: pending
    assert world.run(CREATE) == {"ok": True, "result": pending}


def test_worker_never_lists_members():
    for event, request in ((CREATE, _request()), (CHECK, _request("grant_pending"))):
        world = World(request)
        world.run(event)
        world.provider.list_members.assert_not_called()


def test_deadline_ms_reaches_proxy():
    for event, request in ((CREATE, _request()), (CHECK, _request("grant_pending"))):
        world = World(request)
        world.run(event)
        assert world.provider.assign_role.call_args.kwargs["deadline_ms"] == 1234567


def test_non_lane_create_and_check_unchanged():
    world = World(_request(provider="aws", account_id="111111111111"))
    world.provider.assign_role.side_effect = None
    world.provider.assign_role.return_value = {"status": "success", "success": True}
    world.provider.check_role_assignment.return_value = {"status": "pending", "success": False}
    assert world.run(CREATE) == {"ok": True, "result": {"status": "success", "success": True}}
    kwargs = world.provider.assign_role.call_args.kwargs
    assert "expires_epoch" not in kwargs and "deadline_ms" not in kwargs
    world.stamp_create.assert_not_called()
    world.request = _request("grant_pending", provider="aws")
    assert world.run(CHECK) == {"ok": True, "result": {"status": "pending", "success": False}}
    world.provider.check_role_assignment.assert_called_once_with(OP)
    world.stamp_reensure.assert_not_called()
