"""GCP plan Task 10: an elevated grant reads the project's access list once, before the add, in both worker paths."""

import os
import time
from types import SimpleNamespace
from unittest.mock import patch

import boto3
import pytest

from src import app_grant_worker
from src.services import lane_baseline, lane_request_store as store
from src.services.providers.lane_proxy import LaneUnavailable

pytestmark = [
    pytest.mark.parametrize("gcp_flag_state", ["on"], indirect=True),
    pytest.mark.usefixtures("gcp_flag_state"),
]

TABLE = "test-lane-baselines"
EXPIRES = "2026-11-19T12:00:00+00:00"
EPOCH = 1795089600
RID = "11111111-1111-4111-8111-111111111111"
OP = f"gcp:proj-a:roles/admin:{RID}"
CREATE = {"action": "grant_create", "request_id": RID, "attempt_id": "att-1"}
CHECK = {
    "action": "grant_check",
    "request_id": RID,
    "operation_id": OP,
    "reconciliation_generation": 2,
    "reconciliation_owner": "owner-1",
}
ADDED = {"status": "success", "success": True, "error": None, "work_email_verified": True}
LISTED = [{"role": "roles/admin", "member": "user:x@acme.example", "title": "t", "expression": None}]


def _request(status="processing", permission="Admin"):
    return SimpleNamespace(
        request_id=RID,
        status=status,
        processing_attempt_id="att-1",
        provider_operation_id=OP,
        cloud_provider="gcp",
        user_email="a@example.com",
        created_at="2026-11-19T09:00:00+00:00",
        account_id="proj-a",
        permission=permission,
        grant_expiry_due_at=None,
        provider_principal_id="user:a@example.com",
        provider_permission_id="roles/admin",
        expires_at=EXPIRES,
        sandbox_lease_id=None,
    )


class LaneFake:
    """A lane proxy that records the actions it was sent, in order."""

    def __init__(self, elevated=True, listing=None, list_error=None, list_seconds=0.0):
        self.actions = []
        self.elevated = elevated
        self.listing = LISTED if listing is None else listing
        self.list_error = list_error
        self.list_seconds = list_seconds

    def needs_baseline(self, request):
        return self.elevated

    def list_entries(self, account_id, *, deadline_ms):
        self.actions.append("list_members")
        self.deadline_ms = deadline_ms
        if self.list_error:
            raise self.list_error
        if self.list_seconds:
            time.sleep(self.list_seconds)
        return self.listing

    def assign_role(self, *args, **kwargs):
        self.actions.append("add_member")
        return ADDED


@pytest.fixture
def table(monkeypatch):
    from moto import mock_aws

    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test")
    monkeypatch.setenv("LANE_BASELINES_TABLE", TABLE)
    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "request_id", "AttributeType": "S"}],
        )
        from src.services import dynamo

        dynamo._dynamodb = None
        yield
        dynamo._dynamodb = None


def _run(event, lane, request, *, stamp=store.STAMPED, deadline_ms=None):
    event = dict(event, **({"deadline_ms": deadline_ms} if deadline_ms is not None else {}))
    with (
        patch("src.app_grant_worker.get_access_request", return_value=request),
        patch("src.app_grant_worker.is_grant_tombstoned", return_value=False),
        patch("src.app_grant_worker.require_sandbox_access_allowed", return_value=None),
        patch("src.app_grant_worker.get_provider", return_value=lane),
        patch.object(store, "stamp_add_window_for_create", return_value=stamp),
        patch.object(store, "stamp_add_window_for_reensure", return_value=stamp),
    ):
        return app_grant_worker.lambda_handler(event, None)


def _now_ms():
    return int(time.time() * 1000)


@pytest.mark.parametrize("path", ["create", "check"])
def test_an_elevated_grant_reads_and_saves_before_the_add(table, path):
    lane = LaneFake()
    event, request = (CREATE, _request()) if path == "create" else (CHECK, _request("grant_pending"))
    result = _run(event, lane, request)
    assert result == {"ok": True, "result": ADDED}
    assert lane.actions == ["list_members", "add_member"]
    assert lane_baseline.load_baseline(RID) == LISTED
    # TTL is the request's expiry plus seven days.
    from src.services import dynamo

    item = dynamo._get_dynamodb().Table(TABLE).get_item(Key={"request_id": RID})["Item"]
    assert item["expires_at_epoch"] == EPOCH + 7 * 86400


@pytest.mark.parametrize("path", ["create", "check"])
def test_an_ordinary_grant_takes_no_baseline(table, path):
    lane = LaneFake(elevated=False)
    event, request = (CREATE, _request()) if path == "create" else (CHECK, _request("grant_pending"))
    _run(event, lane, request)
    assert lane.actions == ["add_member"]
    assert lane_baseline.has_baseline(RID) is False


def test_a_provider_without_the_hook_takes_no_baseline(table):
    from unittest.mock import MagicMock

    provider = MagicMock()
    provider.assign_role.return_value = ADDED
    _run(CREATE, provider, _request())
    provider.list_entries.assert_not_called()
    provider.assign_role.assert_called_once()


def test_a_retry_does_not_read_again(table):
    lane = LaneFake()
    _run(CREATE, lane, _request())
    _run(CHECK, lane, _request("grant_pending"))
    assert lane.actions.count("list_members") == 1
    assert lane.actions == ["list_members", "add_member", "add_member"]


def test_nothing_is_read_before_the_stamp(table):
    lane = LaneFake()
    result = _run(CREATE, lane, _request(), stamp=store.ENDED)
    assert result == {"ok": False, "error_code": "lane_add_refused"}
    assert lane.actions == []


def test_too_little_time_after_the_read_returns_pending_without_an_add(table):
    lane = LaneFake()
    result = _run(CREATE, lane, _request(), deadline_ms=_now_ms() + 5_000)
    assert result["result"]["status"] == "pending"
    assert result["result"]["operation_id"] == OP
    assert "add_member" not in lane.actions
    assert lane_baseline.has_baseline(RID) is True


def test_a_check_with_too_little_time_is_pending_without_an_add(table):
    lane = LaneFake()
    result = _run(CHECK, lane, _request("grant_pending"), deadline_ms=_now_ms() + 5_000)
    assert result["result"]["status"] == "pending"
    assert "add_member" not in lane.actions


def test_enough_time_after_the_read_sends_the_add(table):
    lane = LaneFake()
    _run(CREATE, lane, _request(), deadline_ms=_now_ms() + 60_000)
    assert lane.actions == ["list_members", "add_member"]


@pytest.mark.parametrize("path", ["create", "check"])
def test_a_failed_read_returns_pending_and_sends_no_add(table, path):
    lane = LaneFake(list_error=LaneUnavailable("boom"))
    event, request = (CREATE, _request()) if path == "create" else (CHECK, _request("grant_pending"))
    result = _run(event, lane, request)
    assert result["ok"] is True and result["result"]["status"] == "pending"
    assert lane.actions == ["list_members"]
    assert lane_baseline.has_baseline(RID) is False


def test_an_unreadable_role_config_returns_pending_and_sends_no_add(table):
    lane = LaneFake()
    lane.needs_baseline = lambda request: (_ for _ in ()).throw(RuntimeError("config down"))
    result = _run(CREATE, lane, _request())
    assert result["result"]["status"] == "pending"
    assert lane.actions == []


def test_a_failed_save_returns_pending_and_sends_no_add(table):
    lane = LaneFake()
    with patch.object(lane_baseline, "save_baseline", side_effect=RuntimeError("ddb down")):
        result = _run(CREATE, lane, _request())
    assert result["result"]["status"] == "pending"
    assert "add_member" not in lane.actions


@pytest.mark.parametrize("path", ["create", "check"])
def test_a_too_large_baseline_is_a_definite_failure(table, path):
    huge = [{"role": "r", "member": "m", "title": "t", "expression": os.urandom(400_000).hex()}]
    lane = LaneFake(listing=huge)
    event, request = (CREATE, _request()) if path == "create" else (CHECK, _request("grant_pending"))
    result = _run(event, lane, request)
    assert result["result"]["status"] == "failure"
    assert result["result"]["error_code"] == "lane_baseline_too_large"
    assert result["result"]["error"] == "lane_baseline_too_large"
    assert lane.actions == ["list_members"]


def test_a_retry_with_a_stored_baseline_and_little_time_still_sends_the_add(table):
    """The time check follows a read; a retry that read nothing goes straight to the add."""
    lane = LaneFake()
    _run(CREATE, lane, _request(), deadline_ms=_now_ms() + 60_000)
    result = _run(CHECK, lane, _request("grant_pending"), deadline_ms=_now_ms() + 5_000)
    assert result == {"ok": True, "result": ADDED}
    assert lane.actions == ["list_members", "add_member", "add_member"]


@pytest.mark.parametrize("provider", ["gcp", "oci"])
@pytest.mark.parametrize("path", ["create", "check"])
def test_get_provider_raising_after_the_stamp_is_pending_and_sends_no_add(table, monkeypatch, provider, path):
    monkeypatch.setenv("FLAG_PROVIDER_OCI", "true")
    request = _request() if path == "create" else _request("grant_pending")
    request.cloud_provider = provider
    lane = LaneFake()
    event = CREATE if path == "create" else CHECK
    with (
        patch("src.app_grant_worker.get_access_request", return_value=request),
        patch("src.app_grant_worker.is_grant_tombstoned", return_value=False),
        patch("src.app_grant_worker.require_sandbox_access_allowed", return_value=None),
        patch("src.app_grant_worker.get_provider", side_effect=RuntimeError("no provider")),
        patch.object(store, "stamp_add_window_for_create", return_value=store.STAMPED),
        patch.object(store, "stamp_add_window_for_reensure", return_value=store.STAMPED),
    ):
        result = app_grant_worker.lambda_handler(event, None)
    assert result["ok"] is True and result["result"]["status"] == "pending"
    assert lane.actions == []
