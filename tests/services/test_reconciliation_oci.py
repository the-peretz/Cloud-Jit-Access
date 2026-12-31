"""Reconciliation for Oracle Cloud (spec 5.1a): guarded re-ensure, fenced ``granted``, once-only alert, adoption.

Unit tests stub the worker seam (``execute_check_role_assignment``) and the store calls; two tests drive the real
store through moto. Tests marked REGRESSION PIN pass before Task 8: they pin behaviour the OCI path relies on.
"""

import ast
import pathlib
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import boto3
import pytest

from src.models.request import AccessRequest
from src.services import grant_reconciliation as gr
from src.services import lane_request_store as store
from src.services.grant_execution import GrantWorkerRefused

NOW = datetime(2026, 11, 19, 10, 0, 0, tzinfo=timezone.utc)
OP = "oci:DEFAULT:g1:u1:1790000000"
REQUESTS_TABLE = "test-access-requests"
MARKERS_TABLE = "test-deprovision-markers"
SRC = pathlib.Path(__file__).resolve().parents[2] / "src"


def _row(**extra) -> dict:
    row = {
        "request_id": "r1",
        "user_email": "alice@example.com",
        "slack_user_id": "U1",
        "account_id": "DEFAULT",
        "cloud_provider": "oci",
        "permission": "Admin",
        "justification": "j",
        "status": "grant_pending",
        "created_at": "2026-11-19T09:00:00+00:00",
        "processing_attempt_id": "attempt-1",
        "provider_operation_id": OP,
        "provider_principal_id": "u1",
        "provider_permission_id": "g1",
        "reconciliation_generation": 1,
        "reconciliation_owner": "owner-1",
        "reconciliation_claimed_at": NOW.isoformat(),
        "scheduler_arn": "arn:scheduler",
        "scheduler_name": "revoke-r1",
        "grant_started_at": "2026-11-19T09:30:00+00:00",
        "expires_at": "2026-11-19T11:00:00+00:00",
    }
    row.update(extra)
    return row


def _request(**extra) -> AccessRequest:
    return AccessRequest.from_item(_row(**extra))


def _pending(stamp=None) -> dict:
    result = {"status": "pending", "success": False, "error": None}
    if stamp is not None:
        result["lane_stamp"] = stamp
    return result


@pytest.fixture
def seams():
    """Patch the worker seam, the provider lookup, the store, the alert claims and the notifier."""
    with (
        patch.object(gr, "execute_check_role_assignment") as check,
        patch.object(gr, "get_provider") as provider,
        patch.object(gr, "enqueue_grant_reconciliation") as enqueue,
        patch.object(gr, "_release_claim_after_handoff") as release,
        patch.object(gr, "cancel_revocation_schedule") as cancel,
        patch.object(gr, "transition_grant_pending_request") as plain,
        patch.object(gr, "claim_row_alert", return_value=True) as row_alert,
        patch.object(gr, "notify_reconciliation_operators", return_value=True) as notify,
        patch.object(gr, "_expire_reconciled_grant", return_value={"statusCode": 200, "result": "expired"}) as expire,
        patch.object(gr.lane_request_store, "claim_lane_alert", return_value=True) as oci_alert,
        patch.object(gr.lane_request_store, "transition_lane_grant_pending_to_granted", return_value=True) as granted,
    ):
        yield MagicMock(
            check=check,
            provider=provider,
            enqueue=enqueue,
            release=release,
            cancel=cancel,
            plain=plain,
            row_alert=row_alert,
            notify=notify,
            expire=expire,
            oci_alert=oci_alert,
            granted=granted,
        )


def _reconcile(seams, request, result, generation=1, client=None):
    seams.check.return_value = result
    return gr._reconcile_lane_result(
        request, result, client or MagicMock(), claimed_generation=generation, presenter_factory=None
    )


# --- the three alert stops and the failure branch -----------------------------------------------------------------


@pytest.mark.parametrize("failure", [{"status": "failure", "success": False, "error": "boom"}, _pending("ended")])
def test_lane_pending_never_takes_failure_branch(seams, failure):
    result = _reconcile(seams, _request(), failure)

    assert result == {"statusCode": 202, "result": "pending"}
    seams.enqueue.assert_called_once_with("r1", expected_generation=1)
    seams.cancel.assert_not_called()
    seams.plain.assert_not_called()


def test_alert_once_then_requeue_same_invocation(seams):
    _reconcile(seams, _request(), _pending(), generation=4)

    assert seams.oci_alert.call_count == 1
    assert seams.notify.call_args.kwargs["reason"] == "lane_grant_pending"
    seams.enqueue.assert_called_once_with("r1", expected_generation=4)

    seams.oci_alert.return_value = False
    seams.notify.reset_mock()
    seams.enqueue.reset_mock()
    _reconcile(seams, _request(), _pending(), generation=8)

    seams.notify.assert_not_called()
    seams.enqueue.assert_called_once_with("r1", expected_generation=8)


def test_no_alert_off_the_threshold(seams):
    _reconcile(seams, _request(), _pending(), generation=3)

    seams.oci_alert.assert_not_called()
    seams.notify.assert_not_called()


def test_alert_never_writes_reconciliation_alerted_at(seams):
    with patch.object(gr, "mark_grant_reconciliation_alerted") as marked:
        _reconcile(seams, _request(), _pending(), generation=4)
    marked.assert_not_called()


def test_enqueue_failure_raises_so_the_claim_lease_lapses(seams):
    seams.enqueue.side_effect = RuntimeError("scheduler down")

    with pytest.raises(RuntimeError):
        _reconcile(seams, _request(), _pending(), generation=1)

    seams.release.assert_not_called()


def test_revoke_schedule_kept_through_alert_threshold(seams):
    for generation in (4, 8, 12):
        _reconcile(seams, _request(), _pending("margin"), generation=generation)

    seams.cancel.assert_not_called()
    seams.plain.assert_not_called()


# --- stamp outcomes -------------------------------------------------------------------------------------------------


def test_stamp_stale_maps_to_stale_with_no_write(seams):
    result = _reconcile(seams, _request(), _pending("stale"), generation=4)

    assert result == {"statusCode": 200, "result": "stale"}
    seams.enqueue.assert_not_called()
    seams.oci_alert.assert_not_called()
    seams.granted.assert_not_called()


@pytest.mark.parametrize("stamp", ["ended", "margin", "tombstoned", None])
def test_stamp_ended_margin_requeue_with_schedule_kept(seams, stamp):
    result = _reconcile(seams, _request(), _pending(stamp))

    assert result == {"statusCode": 202, "result": "pending"}
    seams.enqueue.assert_called_once()
    seams.cancel.assert_not_called()


def test_stamp_expiry_due_runs_the_expiry(seams):
    request = _request()

    result = _reconcile(seams, request, _pending("expiry_due"))

    assert result == {"statusCode": 200, "result": "expired"}
    assert seams.expire.call_args.args[0] is request
    seams.enqueue.assert_not_called()


def test_stamp_no_expiry_alerts_once_then_stale(seams):
    result = _reconcile(seams, _request(), _pending("no_expiry"))

    assert result == {"statusCode": 200, "result": "stale"}
    assert seams.row_alert.call_args.kwargs["kind"] == "lane_no_expiry"
    assert seams.row_alert.call_args.kwargs["window"] is None
    assert seams.notify.call_args.kwargs["reason"] == "lane_no_expiry"
    assert "alice" not in seams.notify.call_args.kwargs["detail"]

    seams.row_alert.return_value = False
    seams.notify.reset_mock()
    _reconcile(seams, _request(), _pending("no_expiry"))
    seams.notify.assert_not_called()


# --- success --------------------------------------------------------------------------------------------------------


def test_success_writes_granted_through_the_fenced_transaction(seams):
    request = _request()
    success = {"status": "success", "success": True, "error": None}

    with patch("src.core.approvals.finalize_approval") as finalize:
        result = _reconcile(seams, request, success, generation=2)

    assert result == {"statusCode": 200, "result": "granted"}
    kwargs = seams.granted.call_args.kwargs
    assert seams.granted.call_args.args == ("r1",)
    assert kwargs["attempt_id"] == "attempt-1"
    assert kwargs["operation_id"] == OP
    assert kwargs["reconciliation_generation"] == 1
    assert kwargs["reconciliation_owner"] == "owner-1"
    assert kwargs["user_email"] == "alice@example.com"
    assert kwargs["request_created_at"] == "2026-11-19T09:00:00+00:00"
    seams.plain.assert_not_called()
    finalize.assert_called_once()


def test_success_refusal_is_not_transitioned_never_success(seams):
    seams.granted.return_value = False

    with (
        patch("src.core.approvals.finalize_approval") as finalize,
        patch.object(gr, "_requeue_late_expiry_tombstone", return_value=None),
    ):
        result = _reconcile(seams, _request(), {"status": "success", "success": True})

    assert result == {"statusCode": 200, "result": "stale"}
    finalize.assert_not_called()
    seams.plain.assert_not_called()


def test_success_refusal_with_an_expiry_tombstone_requeues(seams):
    seams.granted.return_value = False
    raced = {"statusCode": 202, "result": "pending"}

    with patch.object(gr, "_requeue_late_expiry_tombstone", return_value=raced):
        assert _reconcile(seams, _request(), {"status": "success", "success": True}) == raced


def test_success_with_a_conflict_error_and_unproven_row_is_pending_never_success(seams):
    seams.granted.side_effect = RuntimeError("TransactionConflict")

    with (
        patch("src.core.approvals.finalize_approval") as finalize,
        patch.object(gr, "get_access_request", return_value=None),
    ):
        result = _reconcile(seams, _request(), {"status": "success", "success": True}, generation=2)

    assert result == {"statusCode": 202, "result": "pending"}
    seams.enqueue.assert_called_once_with("r1", expected_generation=2)
    finalize.assert_not_called()
    seams.cancel.assert_not_called()


def test_success_with_a_conflict_error_but_a_proven_row_finalizes(seams):
    seams.granted.side_effect = RuntimeError("TransactionConflict")
    landed = _request(status="granted")

    with (
        patch("src.core.approvals.finalize_approval") as finalize,
        patch.object(gr, "get_access_request", return_value=landed),
    ):
        result = _reconcile(seams, _request(), {"status": "success", "success": True})

    assert result == {"statusCode": 200, "result": "granted"}
    finalize.assert_called_once()


@pytest.mark.parametrize("oci_flag_state", ["on", "never_enabled", "killed"], indirect=True)
def test_expiry_runs_under_every_flag_state_without_patching_get_provider(oci_flag_state):
    """The provider lookup is real here: the expiry path must run whatever the flag says."""
    request = _request()
    with patch.object(gr, "_expire_reconciled_grant", return_value={"statusCode": 200, "result": "expired"}) as expire:
        result = gr._reconcile_lane_result(
            request, _pending("expiry_due"), MagicMock(), claimed_generation=1, presenter_factory=None
        )

    assert result == {"statusCode": 200, "result": "expired"}
    expire.assert_called_once()


def test_expiry_runs_even_when_the_provider_lookup_raises():
    request = _request()
    with (
        patch.object(gr, "get_provider", side_effect=RuntimeError("no provider")),
        patch.object(gr, "_expire_reconciled_grant", return_value={"statusCode": 200, "result": "expired"}) as expire,
    ):
        result = gr._reconcile_lane_result(
            request, _pending("expiry_due"), MagicMock(), claimed_generation=1, presenter_factory=None
        )

    assert result == {"statusCode": 200, "result": "expired"}
    assert expire.call_args.args[1] is None


def test_success_with_grant_expiry_due_expires_instead(seams):
    request = _request(grant_expiry_due_at="2026-11-19T09:59:00+00:00")

    result = _reconcile(seams, request, {"status": "success", "success": True})

    assert result == {"statusCode": 200, "result": "expired"}
    seams.granted.assert_not_called()


def test_uncertain_grant_pending_at_expiry_is_removed():
    """REGRESSION PIN. (l) a due, uncertain OCI grant is removed through the provider revoke and the row ends ``expired``."""
    request = _request(grant_expiry_due_at="2026-11-19T09:59:00+00:00")
    with (
        patch.object(gr, "execute_revoke_role", return_value={"success": True}) as revoke,
        patch.object(gr, "_covering_grant_for", return_value=None),
        patch.object(gr, "expire_grant_pending_after_reconciliation", return_value=True) as expired,
        patch("src.core.grants.emit_access_ended"),
        patch("src.core.audit.emit"),
    ):
        result = gr._expire_reconciled_grant(request, MagicMock(), MagicMock())

    assert result == {"statusCode": 200, "result": "expired"}
    revoke.assert_called_once()
    expired.assert_called_once()
    assert request.status == "expired"


def test_fast_poll_stays_aws_only():
    """REGRESSION PIN: passes before Task 8."""
    assert gr._fast_poll_eligible(_request(), 1) is False


def test_pool_handoff_unreachable_for_oci():
    """REGRESSION PIN: passes before Task 8."""
    with patch.object(gr, "hand_off_due_grant_pending_to_granted") as handoff:
        assert gr._queue_pool_row_expiry(_request(), MagicMock()) is None
    handoff.assert_not_called()


# --- the event handler ----------------------------------------------------------------------------------------------


def _event_world(request):
    return (
        patch.object(gr, "get_access_request", return_value=request),
        patch.object(gr, "claim_grant_reconciliation", return_value=True),
        patch.object(gr, "get_provider"),
        patch.object(gr, "enqueue_grant_reconciliation"),
        patch.object(gr, "notify_reconciliation_operators"),
    )


@pytest.mark.parametrize("code", ["stale", "not_found"])
def test_worker_stale_refusal_is_stale_not_pending(code):
    request = _request(reconciliation_generation=0)
    patches = _event_world(request)
    with (
        patches[0],
        patches[1],
        patches[2],
        patches[3] as enqueue,
        patches[4] as notify,
        patch.object(gr, "execute_check_role_assignment", side_effect=GrantWorkerRefused(code)),
    ):
        result = gr.handle_grant_reconciliation_event(
            {"action": "reconcile_grant", "request_id": "r1", "generation": 0}, MagicMock(), owner_id="o"
        )

    assert result == {"statusCode": 200, "result": "stale"}
    enqueue.assert_not_called()
    notify.assert_not_called()


def test_lane_event_at_the_threshold_alerts_through_oci_and_still_requeues():
    """Stop 1 through the real handler: claimed generation 4 must not take ``_handle_alert_threshold``."""
    request = _request(reconciliation_generation=3)
    patches = _event_world(request)
    with (
        patches[0],
        patches[1],
        patches[2],
        patches[3] as enqueue,
        patches[4] as notify,
        patch.object(gr, "execute_check_role_assignment", return_value=_pending("margin")),
        patch.object(gr, "_release_claim_after_handoff"),
        patch.object(gr, "_handle_alert_threshold") as generic_alert,
        patch.object(gr.lane_request_store, "claim_lane_alert", return_value=True) as oci_alert,
    ):
        result = gr.handle_grant_reconciliation_event(
            {"action": "reconcile_grant", "request_id": "r1", "generation": 3}, MagicMock(), owner_id="o"
        )

    assert result == {"statusCode": 202, "result": "pending"}
    generic_alert.assert_not_called()
    oci_alert.assert_called_once()
    assert notify.call_args.kwargs["reason"] == "lane_grant_pending"
    enqueue.assert_called_once_with("r1", expected_generation=4)


def test_non_lane_reconciliation_unchanged():
    request = _request(cloud_provider="aws", reconciliation_generation=3)
    patches = _event_world(request)
    with (
        patches[0],
        patches[1],
        patches[2],
        patches[3],
        patches[4],
        patch.object(gr, "execute_check_role_assignment", return_value=_pending()),
        patch.object(
            gr, "_handle_alert_threshold", return_value={"statusCode": 202, "result": "pending_alerted"}
        ) as alert,
        patch.object(gr.lane_request_store, "claim_lane_alert") as oci_alert,
        patch.object(gr, "_reconcile_lane_result") as lane_path,
    ):
        result = gr.handle_grant_reconciliation_event(
            {"action": "reconcile_grant", "request_id": "r1", "generation": 3}, MagicMock(), owner_id="o"
        )

    assert result == {"statusCode": 202, "result": "pending_alerted"}
    alert.assert_called_once()
    oci_alert.assert_not_called()
    lane_path.assert_not_called()


def test_non_lane_granted_still_uses_the_plain_transition():
    request = _request(cloud_provider="aws")
    with (
        patch.object(gr, "transition_grant_pending_request", return_value=True) as plain,
        patch.object(store, "transition_lane_grant_pending_to_granted") as fenced,
    ):
        assert gr._transition_reconciled(request, "granted") is True
    plain.assert_called_once()
    fenced.assert_not_called()


def test_transition_reconciled_routes_oci_granted_through_the_fenced_transaction():
    """HARD requirement: the plain transition must never write OCI ``granted`` (fails against the pre-Task-8 code)."""
    request = _request()
    with (
        patch.object(gr, "transition_grant_pending_request", return_value=True) as plain,
        patch.object(store, "transition_lane_grant_pending_to_granted", return_value=False) as fenced,
    ):
        assert gr._transition_reconciled(request, "granted") is False
    plain.assert_not_called()
    assert fenced.call_args.kwargs["reconciliation_generation"] == 1
    assert fenced.call_args.kwargs["operation_id"] == OP


# --- adoption -------------------------------------------------------------------------------------------------------


LAPSED = (NOW - timedelta(seconds=700)).isoformat()


def _processing(**extra) -> AccessRequest:
    base = {
        "status": "processing",
        "processing_started_at": LAPSED,
        "provider_operation_id": None,
        "reconciliation_generation": None,
        "reconciliation_owner": None,
        "reconciliation_claimed_at": None,
    }
    base.update(extra)
    return _request(**base)


@pytest.fixture
def adoption():
    with (
        patch.object(gr, "_utc_now", return_value=NOW),
        patch.object(gr, "list_requests_by_status") as listing,
        patch.object(gr, "get_lane_adoption_cursor", return_value=None),
        patch.object(gr, "save_lane_adoption_cursor"),
        patch.object(gr.lane_request_store, "adopt_lapsed_lane_row", return_value=True) as adopt,
        patch.object(gr, "enqueue_grant_reconciliation") as enqueue,
        patch.object(gr, "claim_row_alert", return_value=True) as row_alert,
        patch.object(gr, "notify_reconciliation_operators", return_value=True) as notify,
    ):
        yield MagicMock(listing=listing, adopt=adopt, enqueue=enqueue, row_alert=row_alert, notify=notify)


def test_failed_worker_hop_row_is_adopted_after_lease(adoption):
    adoption.listing.return_value = ([_processing()], None)

    counts = gr.adopt_lapsed_lane_processing(client=MagicMock())

    assert counts == {"adopted": 1, "refused": 0}
    kwargs = adoption.adopt.call_args.kwargs
    assert kwargs["operation_id"].startswith("oci:DEFAULT:g1:u1:")
    assert kwargs["stale_before"] == (NOW - timedelta(seconds=600)).isoformat()
    adoption.enqueue.assert_called_once_with("r1", expected_generation=0)
    adoption.row_alert.assert_not_called()


def test_adoption_operation_id_uses_the_expiry_epoch(adoption):
    adoption.listing.return_value = ([_processing()], None)

    gr.adopt_lapsed_lane_processing(client=MagicMock())

    expected = int(datetime(2026, 11, 19, 11, 0, tzinfo=timezone.utc).timestamp())
    assert adoption.adopt.call_args.kwargs["operation_id"] == f"oci:DEFAULT:g1:u1:{expected}"


def test_adoption_skips_live_leases_and_non_lane_rows(adoption):
    fresh = _processing(processing_started_at=(NOW - timedelta(seconds=30)).isoformat())
    other = _processing(request_id="r2", cloud_provider="aws")
    adoption.listing.return_value = ([fresh, other], None)

    assert gr.adopt_lapsed_lane_processing(client=MagicMock()) == {"adopted": 0, "refused": 0}
    adoption.adopt.assert_not_called()


def test_adoption_refused_without_safety_metadata_alerts_once(adoption):
    adoption.listing.return_value = ([_processing(scheduler_arn=None)], None)

    counts = gr.adopt_lapsed_lane_processing(client=MagicMock())

    assert counts == {"adopted": 0, "refused": 1}
    adoption.adopt.assert_not_called()
    adoption.enqueue.assert_not_called()
    assert adoption.row_alert.call_args.kwargs["kind"] == "lane_adoption_refused"
    assert adoption.row_alert.call_args.kwargs["window"] is None
    assert adoption.notify.call_args.kwargs["reason"] == "lane_adoption_refused"

    adoption.row_alert.return_value = False
    adoption.notify.reset_mock()
    gr.adopt_lapsed_lane_processing(client=MagicMock())
    adoption.notify.assert_not_called()


def test_adoption_without_a_client_adopts_but_skips_alerts(adoption, caplog):
    adoption.listing.return_value = ([_processing(), _processing(request_id="r2", grant_started_at=None)], None)

    counts = gr.adopt_lapsed_lane_processing(client=None)

    assert counts == {"adopted": 1, "refused": 1}
    adoption.notify.assert_not_called()
    adoption.row_alert.assert_not_called()
    assert any(record.levelname == "ERROR" for record in caplog.records)


def test_adoption_treats_a_naive_start_as_utc_and_never_poisons_the_page(adoption):
    naive = _processing(processing_started_at=(NOW - timedelta(seconds=700)).replace(tzinfo=None).isoformat())
    junk = _processing(request_id="r2", processing_started_at="not-a-time")
    adoption.listing.return_value = ([junk, naive], None)

    assert gr.adopt_lapsed_lane_processing(client=MagicMock()) == {"adopted": 1, "refused": 0}


def test_adoption_lost_race_is_silent(adoption):
    adoption.adopt.return_value = False
    adoption.listing.return_value = ([_processing()], None)

    assert gr.adopt_lapsed_lane_processing(client=MagicMock()) == {"adopted": 0, "refused": 0}
    adoption.enqueue.assert_not_called()


def test_redrive_runs_adoption_with_the_client_before_its_batch():
    order = []
    client = MagicMock()
    with (
        patch.object(gr, "adopt_lapsed_lane_processing", side_effect=lambda **kw: order.append(("adopt", kw))) as adopt,
        patch.object(gr, "get_grant_reconciliation_redrive_cursor", side_effect=lambda: order.append("batch")),
        patch.object(gr, "list_grant_reconciliations_for_redrive", return_value=([], None)),
        patch.object(gr, "save_grant_reconciliation_redrive_cursor"),
    ):
        result = gr.redrive_grant_reconciliations(client=client)

    assert result["result"] == "redriven"
    assert order[0] == ("adopt", {"client": client})
    assert order[1] == "batch"
    adopt.assert_called_once()


def test_adoption_failure_neither_blocks_nor_fails_the_redrive_batch():
    request = _request()
    with (
        patch.object(gr, "adopt_lapsed_lane_processing", side_effect=RuntimeError("table gone")),
        patch.object(gr, "get_grant_reconciliation_redrive_cursor", return_value=None),
        patch.object(gr, "list_grant_reconciliations_for_redrive", return_value=([(request, 0)], None)),
        patch.object(gr, "enqueue_grant_reconciliation") as enqueue,
        patch.object(gr, "save_grant_reconciliation_redrive_cursor"),
    ):
        result = gr.redrive_grant_reconciliations()

    assert result == {"statusCode": 200, "result": "redriven", "queued": 1}
    enqueue.assert_called_once_with("r1", expected_generation=0)


# --- ops copy -------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("reason", ["lane_grant_pending", "lane_no_expiry", "lane_adoption_refused"])
def test_ops_copy_is_registered_and_names_no_user(reason):
    from src.services.ops_notify import OPERATOR_MESSAGES

    assert reason in OPERATOR_MESSAGES
    assert "@" not in OPERATOR_MESSAGES[reason]


# --- real DynamoDB (moto): the fence the reconciliation relies on ---------------------------------------------------


@pytest.fixture
def world(monkeypatch):
    from moto import mock_aws

    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test")
    monkeypatch.setenv("ACCESS_REQUESTS_TABLE", REQUESTS_TABLE)
    monkeypatch.setenv("DEPROVISION_MARKERS_TABLE", MARKERS_TABLE)
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=REQUESTS_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "request_id", "AttributeType": "S"}],
        )
        client.create_table(
            TableName=MARKERS_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "email", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "email", "AttributeType": "S"}],
        )
        from src.services import dynamo

        dynamo._dynamodb = None
        store.reset_client()
        yield dynamo._get_dynamodb().Table(REQUESTS_TABLE)
        dynamo._dynamodb = None
        store.reset_client()


def test_success_writes_granted_through_transaction(world):
    """The real fenced transaction: the row ends ``granted`` and records the confirmation; no plain write."""
    row = _row()
    row.pop("reconciliation_claimed_at")
    world.put_item(Item=row)

    assert gr._transition_reconciled(_request(), "granted") is True

    item = world.get_item(Key={"request_id": "r1"}, ConsistentRead=True)["Item"]
    assert item["status"] == "granted"
    assert "lane_add_confirmed_at" in item


def test_end_intent_blocks_the_reconciled_granted_write(world):
    world.put_item(Item=_row(lane_end_requested_at="2026-11-19T09:59:00+00:00"))

    assert gr._transition_reconciled(_request(), "granted") is False

    assert world.get_item(Key={"request_id": "r1"}, ConsistentRead=True)["Item"]["status"] == "grant_pending"


def test_claim_accepts_oci_alerted_row(world):
    """REGRESSION PIN (stop 2): only ``reconciliation_alerted_at`` fences a claim; ``lane_alerted_at`` does not."""
    from src.services import dynamo

    row = _row(reconciliation_generation=0, lane_alerted_at="2026-11-19T09:58:00+00:00")
    row.pop("reconciliation_owner")
    row.pop("reconciliation_claimed_at")
    twin = dict(row, request_id="r2", reconciliation_alerted_at="2026-11-19T09:58:00+00:00")
    del twin["lane_alerted_at"]
    world.put_item(Item=row)
    world.put_item(Item=twin)

    def claim(request_id):
        return dynamo.claim_grant_reconciliation(
            request_id,
            attempt_id="attempt-1",
            operation_id=OP,
            expected_generation=0,
            owner_id="o",
            lease_seconds=60,
            claimed_at=NOW.isoformat(),
        )

    assert claim("r1") is True
    assert claim("r2") is False


def test_redrive_includes_oci_alerted_row():
    """REGRESSION PIN (stop 3): the redrive generation skips only ``reconciliation_alerted_at`` rows."""
    from src.services import dynamo

    alerted = _request(lane_alerted_at="2026-11-19T09:58:00+00:00")
    assert dynamo._grant_reconciliation_redrive_generation(alerted, stale_before=NOW) is not None
    twin = _request(reconciliation_alerted_at="2026-11-19T09:58:00+00:00")
    assert dynamo._grant_reconciliation_redrive_generation(twin, stale_before=NOW) is None


# --- only two sites may write granted ---------------------------------------------------------------------------------


def _granted_writer_functions() -> dict[str, set[str]]:
    """Map function qualname -> file for every call of a plain provider transition that may pass ``granted``."""
    found: dict[str, set[str]] = {}
    for path in SRC.rglob("*.py"):
        if path == SRC / "services" / "grant_writes.py":
            continue  # it composes the marker-checked write which the call sites below ask for
        tree = ast.parse(path.read_text())
        for function in ast.walk(tree):
            if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for call in ast.walk(function):
                if not isinstance(call, ast.Call):
                    continue
                name = call.func.id if isinstance(call.func, ast.Name) else getattr(call.func, "attr", None)
                if name not in ("transition_processing_request", "transition_grant_pending_request"):
                    continue
                statuses = [keyword.value for keyword in call.keywords if keyword.arg == "status"]
                has_splat = any(keyword.arg is None for keyword in call.keywords)
                # No ``status=`` keyword but a ``**kwargs`` splat: the splat can carry it.
                may_grant = (
                    has_splat
                    if not statuses
                    else not (isinstance(statuses[0], ast.Constant) and statuses[0].value != "granted")
                )
                if may_grant:
                    found.setdefault(function.name, set()).add(str(path.relative_to(SRC)))
    return found


def _references_oci_transition(path: str, function_name: str) -> bool:
    tree = ast.parse((SRC / path).read_text())
    for function in ast.walk(tree):
        if isinstance(function, ast.FunctionDef) and function.name == function_name:
            return any(
                isinstance(node, ast.Attribute) and node.attr.startswith("transition_lane_")
                for node in ast.walk(function)
            )
    return False


def test_only_two_sites_can_write_granted():
    """REGRESSION PIN on the scan, but it fails before Tasks 7/8: each known site must carry a lane branch."""
    found = _granted_writer_functions()

    assert found == {
        "_reconcile_provider_transition": {"core/approvals.py"},
        "_transition_reconciled": {"services/grant_reconciliation.py"},
    }
    assert _references_oci_transition("core/approvals.py", "_reconcile_provider_transition")
    assert _references_oci_transition("services/grant_reconciliation.py", "_transition_reconciled")


def test_grant_redrive_dispatch_survives_a_slack_client_failure():
    import src.app as app_module

    with (
        patch("src.app.redrive_grant_reconciliations", return_value={"queued": 0}) as redrive,
        patch("src.app._get_app", side_effect=RuntimeError("slack down")),
    ):
        app_module.lambda_handler({"action": "redrive_grants"}, MagicMock())

    redrive.assert_called_once_with(client=None)


# --- the adoption walk (moto: a real status-index, a real config table) ---------------------------------------------


@pytest.fixture
def walk_world(monkeypatch):
    from moto import mock_aws

    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test")
    monkeypatch.setenv("ACCESS_REQUESTS_TABLE", REQUESTS_TABLE)
    monkeypatch.setenv("CONFIG_TABLE", "test-config")
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=REQUESTS_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": "request_id", "AttributeType": "S"},
                {"AttributeName": "status", "AttributeType": "S"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "status-index",
                    "KeySchema": [{"AttributeName": "status", "KeyType": "HASH"}],
                    "Projection": {"ProjectionType": "ALL"},
                }
            ],
        )
        client.create_table(
            TableName="test-config",
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "config_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "config_key", "AttributeType": "S"}],
        )
        from src.services import dynamo

        dynamo._dynamodb = None
        store.reset_client()
        yield dynamo._get_dynamodb()
        dynamo._dynamodb = None
        store.reset_client()


def _seed_processing(db, *, other: int, oci: int) -> list[str]:
    table = db.Table(REQUESTS_TABLE)
    for index in range(other):
        table.put_item(Item=_row(request_id=f"aws-{index:03d}", cloud_provider="aws", status="processing"))
    ids = []
    for index in range(oci):
        row = _row(
            request_id=f"oci-{index:03d}",
            status="processing",
            processing_started_at=LAPSED,
        )
        for field in ("provider_operation_id", "reconciliation_generation", "reconciliation_owner"):
            row.pop(field, None)
        table.put_item(Item=row)
        ids.append(row["request_id"])
    return ids


def _statuses(db, ids):
    table = db.Table(REQUESTS_TABLE)
    return {i: table.get_item(Key={"request_id": i}, ConsistentRead=True)["Item"]["status"] for i in ids}


def test_oci_rows_beyond_the_first_page_are_adopted_within_bounded_passes(walk_world):
    """Starvation: the single cursorless page of 100 never reached rows behind non-OCI ``processing`` rows."""
    ids = _seed_processing(walk_world, other=150, oci=40)
    with (
        patch.object(gr, "_utc_now", return_value=NOW),
        patch.object(gr, "enqueue_grant_reconciliation"),
        patch.object(gr, "ADOPTION_MAX_PAGES", 1),
    ):
        for _ in range(3):  # 190 rows = 2 pages of 100 at one page per pass, plus the wrap
            gr.adopt_lapsed_lane_processing(client=MagicMock())

    assert set(_statuses(walk_world, ids).values()) == {"grant_pending"}


def test_adoption_cursor_advances_and_wraps(walk_world):
    from src.services import dynamo

    _seed_processing(walk_world, other=150, oci=0)
    with patch.object(gr, "_utc_now", return_value=NOW), patch.object(gr, "ADOPTION_MAX_PAGES", 1):
        gr.adopt_lapsed_lane_processing(client=MagicMock())
        first = dynamo.get_lane_adoption_cursor("oci")
        assert first and "request_id" in first
        gr.adopt_lapsed_lane_processing(client=MagicMock())  # the second page reaches the end
        assert dynamo.get_lane_adoption_cursor("oci") is None
        gr.adopt_lapsed_lane_processing(client=MagicMock())  # wrapped: back at the start
        assert dynamo.get_lane_adoption_cursor("oci") == first


def test_adoption_cursor_write_failure_does_not_break_the_redrive(walk_world):
    ids = _seed_processing(walk_world, other=0, oci=1)
    with (
        patch.object(gr, "_utc_now", return_value=NOW),
        patch.object(gr, "enqueue_grant_reconciliation"),
        patch.object(gr, "save_lane_adoption_cursor", side_effect=RuntimeError("config down")),
        patch.object(gr, "get_grant_reconciliation_redrive_cursor", return_value=None),
        patch.object(gr, "list_grant_reconciliations_for_redrive", return_value=([], None)),
        patch.object(gr, "save_grant_reconciliation_redrive_cursor"),
    ):
        result = gr.redrive_grant_reconciliations(client=MagicMock())

    assert result == {"statusCode": 200, "result": "redriven", "queued": 0}
    assert _statuses(walk_world, ids) == {"oci-000": "grant_pending"}


def test_adoption_cursor_read_failure_starts_from_the_beginning(walk_world):
    ids = _seed_processing(walk_world, other=0, oci=1)
    with (
        patch.object(gr, "_utc_now", return_value=NOW),
        patch.object(gr, "enqueue_grant_reconciliation"),
        patch.object(gr, "get_lane_adoption_cursor", side_effect=RuntimeError("config down")),
    ):
        counts = gr.adopt_lapsed_lane_processing(client=MagicMock())

    assert counts == {"adopted": 1, "refused": 0}
    assert _statuses(walk_world, ids) == {"oci-000": "grant_pending"}


# --- an undelivered once-only alert releases its claim (final-review I-1), real DynamoDB ---------------------------


def _passes():
    """kind -> (claim attribute, one reconciliation pass for the row ``r1``)."""
    client = MagicMock()

    def pending():
        with patch.object(gr, "enqueue_grant_reconciliation"):
            gr._requeue_lane(_request(), client, 4)

    def no_expiry():
        gr._reconcile_lane_result(
            _request(), _pending("no_expiry"), client, claimed_generation=1, presenter_factory=None
        )

    def adoption():
        gr._alert_adoption_refused(client, _request(), NOW)

    return {
        "lane_grant_pending": ("lane_alerted_at", pending),
        "lane_no_expiry": ("alert_lane_no_expiry_at", no_expiry),
        "lane_adoption_refused": ("alert_lane_adoption_refused_at", adoption),
    }


@pytest.mark.parametrize("kind", ["lane_grant_pending", "lane_no_expiry", "lane_adoption_refused"])
def test_undelivered_lane_alert_releases_its_claim_and_the_next_pass_re_alerts(world, kind, caplog):
    attribute, one_pass = _passes()[kind]
    world.put_item(Item=_row())

    def item():
        return world.get_item(Key={"request_id": "r1"}, ConsistentRead=True)["Item"]

    with patch.object(gr, "notify_reconciliation_operators", return_value=False) as notify:
        one_pass()
    assert notify.call_args.kwargs["reason"] == kind
    assert attribute not in item()
    assert "alice" not in caplog.text and "not delivered" in caplog.text

    with patch.object(gr, "notify_reconciliation_operators", return_value=True) as notify:
        one_pass()
    notify.assert_called_once()
    assert attribute in item()

    with patch.object(gr, "notify_reconciliation_operators", return_value=True) as notify:
        one_pass()
    notify.assert_not_called()
    assert attribute in item()


@pytest.mark.parametrize("kind", ["lane_grant_pending", "lane_no_expiry", "lane_adoption_refused"])
def test_release_never_clears_a_different_claim(world, kind):
    """A concurrent pass's successful claim is not clobbered by this pass's release."""
    attribute, one_pass = _passes()[kind]
    world.put_item(Item=_row())

    def rival_claims_then_ours_fails(*args, **kwargs):
        world.update_item(
            Key={"request_id": "r1"},
            UpdateExpression="SET #a = :v",
            ExpressionAttributeNames={"#a": attribute},
            ExpressionAttributeValues={":v": "rival-claim"},
        )
        return False

    with patch.object(gr, "notify_reconciliation_operators", side_effect=rival_claims_then_ours_fails):
        one_pass()

    assert world.get_item(Key={"request_id": "r1"}, ConsistentRead=True)["Item"][attribute] == "rival-claim"
