"""The OCI request-row fence (spec 5.1a): add-window stamp, fenced ``-> granted``, end-intent mark, alert claim.

Real DynamoDB semantics through moto, ``TransactWriteItems`` included. moto cannot produce a ``TransactionConflict``
reason, so that case uses a stubbed client raising a hand-built ``ClientError``.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import boto3
import pytest
from botocore.exceptions import ClientError

from src.core.errors import FinalWriteUnavailable
from src.core.oci import ADD_WINDOW_SECONDS, STAMP_MARGIN_SECONDS, marker_key

REQUESTS_TABLE = "test-access-requests"
MARKERS_TABLE = "test-deprovision-markers"
NOW = datetime(2026, 11, 19, 10, 0, 0, tzinfo=timezone.utc)
CREATED_AT = "2026-11-19T09:00:00+00:00"
EMAIL = "Alice@Example.com"
ATTEMPT = "attempt-1"
OP = "oci:DEFAULT:g1:u1:1790000000"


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
        from src.services import dynamo, lane_request_store

        dynamo._dynamodb = None
        lane_request_store.reset_client()
        yield lane_request_store
        dynamo._dynamodb = None
        lane_request_store.reset_client()


def _iso(moment: datetime) -> str:
    # The shape scheduler.py writes expires_at in: UTC, whole seconds, +00:00.
    return moment.replace(microsecond=0).astimezone(timezone.utc).isoformat()


def _row(**extra) -> dict:
    row = {
        "request_id": "r1",
        "user_email": EMAIL,
        "slack_user_id": "U1",
        "account_id": "DEFAULT",
        "cloud_provider": "oci",
        "permission": "Admin",
        "justification": "j",
        "status": "processing",
        "created_at": CREATED_AT,
        "processing_attempt_id": ATTEMPT,
        "expires_at": _iso(NOW + timedelta(hours=1)),
    }
    row.update(extra)
    return row


def _grant_pending(**extra) -> dict:
    return _row(
        status="grant_pending",
        provider_operation_id=OP,
        reconciliation_generation=2,
        reconciliation_owner="owner-1",
        **extra,
    )


def _seed(row: dict) -> None:
    from src.services import dynamo

    dynamo._get_dynamodb().Table(REQUESTS_TABLE).put_item(Item=row)


def _raw(request_id="r1") -> dict:
    from src.services import dynamo

    return (
        dynamo._get_dynamodb()
        .Table(REQUESTS_TABLE)
        .get_item(Key={"request_id": request_id}, ConsistentRead=True)["Item"]
    )


def _marker(deprovisioned_at: str, email: str = EMAIL) -> None:
    from src.services import dynamo

    dynamo._get_dynamodb().Table(MARKERS_TABLE).put_item(
        Item={"email": marker_key(email), "deprovisioned_at": deprovisioned_at}
    )


def _request(store, row: dict):
    from src.models.request import AccessRequest

    return AccessRequest.from_item(row)


def _create_stamp(store, row=None, **kwargs):
    row = row or _raw()
    return store.stamp_add_window_for_create(
        _request(store, row), attempt_id=kwargs.pop("attempt_id", ATTEMPT), now=kwargs.pop("now", NOW)
    )


def _reensure_stamp(store, row=None, **kwargs):
    row = row or _raw()
    params = {"reconciliation_generation": 2, "reconciliation_owner": "owner-1", "operation_id": OP, "now": NOW}
    params.update(kwargs)
    return store.stamp_add_window_for_reensure(_request(store, row), **params)


def _granted_create(store, **kwargs):
    params = {
        "attempt_id": ATTEMPT,
        "user_email": EMAIL,
        "request_created_at": CREATED_AT,
        "confirmed_at": "2026-11-19T10:01:00+00:00",
    }
    params.update(kwargs)
    return store.transition_lane_processing_to_granted("r1", **params)


def _granted_reconcile(store, **kwargs):
    params = {
        "attempt_id": ATTEMPT,
        "operation_id": OP,
        "reconciliation_generation": 2,
        "reconciliation_owner": "owner-1",
        "user_email": EMAIL,
        "request_created_at": CREATED_AT,
        "confirmed_at": "2026-11-19T10:01:00+00:00",
    }
    params.update(kwargs)
    return store.transition_lane_grant_pending_to_granted("r1", **params)


# --- the add-window stamp ---------------------------------------------------------------------------------------


def test_create_stamp_commits_with_window(world):
    _seed(_row())

    assert _create_stamp(world) == world.STAMPED

    assert _raw()["lane_add_until"] == (NOW + timedelta(seconds=ADD_WINDOW_SECONDS)).isoformat()
    assert _raw()["lane_add_until"].endswith("+00:00")


def test_create_stamp_refuses_stale_attempt(world):
    _seed(_row(processing_attempt_id="attempt-2"))

    assert _create_stamp(world, attempt_id=ATTEMPT) == world.STALE

    assert "lane_add_until" not in _raw()


def test_create_stamp_on_a_row_that_moved_on_is_stale(world):
    _seed(_grant_pending())

    assert _create_stamp(world, row=_row()) == world.STALE
    assert "lane_add_until" not in _raw()


def test_create_stamp_on_a_missing_row_is_stale(world):
    assert _create_stamp(world, row=_row()) == world.STALE


def test_reensure_stamp_commits_under_the_claim_fence(world):
    _seed(_grant_pending())

    assert _reensure_stamp(world) == world.STAMPED

    assert _raw()["lane_add_until"] == (NOW + timedelta(seconds=ADD_WINDOW_SECONDS)).isoformat()


@pytest.mark.parametrize(
    "override",
    [{"reconciliation_generation": 3}, {"reconciliation_owner": "owner-2"}, {"operation_id": OP + "x"}],
    ids=["generation", "owner", "operation_id"],
)
def test_reensure_stamp_needs_claim_fence(world, override):
    _seed(_grant_pending())

    assert _reensure_stamp(world, **override) == world.STALE

    assert "lane_add_until" not in _raw()


def test_stamp_margin_compare_uses_isoformat_utc(world):
    near = _iso(NOW + timedelta(seconds=STAMP_MARGIN_SECONDS - 1))
    far = _iso(NOW + timedelta(seconds=STAMP_MARGIN_SECONDS + 1))

    _seed(_row(expires_at=near))
    assert _create_stamp(world) == world.MARGIN
    assert "lane_add_until" not in _raw()

    _seed(_row(expires_at=far))
    assert _create_stamp(world) == world.STAMPED


def test_stamp_margin_is_compared_in_the_same_isoformat_the_rows_use(world):
    """expires_at is written by scheduler.py as ``fire_at.isoformat()``; a non-UTC ``now`` must not change the shape."""
    plus_two = timezone(timedelta(hours=2))
    _seed(_row(expires_at=_iso(NOW + timedelta(seconds=STAMP_MARGIN_SECONDS + 1))))

    assert _create_stamp(world, now=NOW.astimezone(plus_two)) == world.STAMPED
    assert _raw()["lane_add_until"].endswith("+00:00")


def test_stamp_expiry_due_and_no_expiry_outcomes(world):
    # The stamp's own conditions are the spec's (no grant_expiry_due_at fence): an expiry that is due has an
    # expires_at inside the margin, so the stamp is refused on that and the re-read classifies it.
    _seed(_row(grant_expiry_due_at="2026-11-19T09:59:00+00:00", expires_at=_iso(NOW - timedelta(minutes=1))))
    assert _create_stamp(world) == world.EXPIRY_DUE

    row = _row()
    del row["expires_at"]
    _seed(row)
    assert _create_stamp(world, row=_row()) == world.NO_EXPIRY
    assert "lane_add_until" not in _raw()


def test_end_mark_blocks_stamp(world):
    _seed(_row(lane_end_requested_at="2026-11-19T09:59:00+00:00", lane_add_until="2026-11-19T09:58:00+00:00"))

    assert _create_stamp(world) == world.ENDED

    assert _raw()["lane_add_until"] == "2026-11-19T09:58:00+00:00"


def test_newer_marker_blocks_stamp(world):
    _seed(_row())
    _marker("2026-11-19T09:30:00+00:00")  # after CREATED_AT

    assert _create_stamp(world) == world.ENDED

    assert "lane_add_until" not in _raw()


def test_marker_equal_to_created_at_blocks_stamp(world):
    """The comparison is strict ``<``: a marker written at the request's own creation time still blocks."""
    _seed(_row())
    _marker(CREATED_AT)

    assert _create_stamp(world) == world.ENDED


def test_older_marker_does_not_block_reactivated_user(world):
    _seed(_row())
    _marker("2026-11-18T09:00:00+00:00")  # before CREATED_AT: the user was reactivated since

    assert _create_stamp(world) == world.STAMPED


def test_marker_for_a_different_email_spelling_still_blocks(world):
    _seed(_row())
    _marker("2026-11-19T09:30:00+00:00", email="  ALICE@example.COM ")

    assert _create_stamp(world) == world.ENDED


def test_the_stamp_is_one_transaction_with_the_marker_check_second(world, monkeypatch):
    _seed(_row())
    calls = []
    real = world._get_client()
    spy = MagicMock(wraps=real)
    spy.transact_write_items.side_effect = lambda **kw: calls.append(kw) or real.transact_write_items(**kw)
    monkeypatch.setattr(world, "_get_client", lambda: spy)

    assert _create_stamp(world) == world.STAMPED

    (call,) = calls
    update, check = call["TransactItems"]
    assert update["Update"]["TableName"] == REQUESTS_TABLE
    assert update["Update"]["Key"] == {"request_id": {"S": "r1"}}
    assert update["Update"]["UpdateExpression"] == "SET lane_add_until = :until"
    condition = update["Update"]["ConditionExpression"]
    assert "attribute_not_exists(lane_end_requested_at)" in condition
    assert "expires_at > :t" in condition
    assert update["Update"]["ExpressionAttributeValues"][":t"] == {"S": (NOW + timedelta(seconds=300)).isoformat()}
    assert check["ConditionCheck"]["TableName"] == MARKERS_TABLE
    assert check["ConditionCheck"]["Key"] == {"email": {"S": "alice@example.com"}}
    assert check["ConditionCheck"]["ConditionExpression"] == (
        "attribute_not_exists(email) OR deprovisioned_at < :created_at"
    )
    assert check["ConditionCheck"]["ExpressionAttributeValues"] == {":created_at": {"S": CREATED_AT}}


@pytest.mark.parametrize("bad_now", [datetime(2026, 11, 19, 10, 0, 0), "2026-11-19T10:00:00+00:00", None])
def test_stamp_requires_a_timezone_aware_now(world, bad_now):
    _seed(_row())

    with pytest.raises(ValueError, match="now"):
        _create_stamp(world, now=bad_now)

    assert "lane_add_until" not in _raw()


def test_reensure_stamp_validates_its_arguments(world):
    _seed(_grant_pending())

    for override in (
        {"reconciliation_generation": 0},
        {"reconciliation_generation": True},
        {"reconciliation_owner": ""},
    ):
        with pytest.raises(ValueError):
            _reensure_stamp(world, **override)


def test_a_transaction_conflict_during_a_stamp_propagates(world, monkeypatch):
    _seed(_row())
    client = MagicMock()
    client.transact_write_items.side_effect = _cancel("TransactionConflict", "None")
    monkeypatch.setattr(world, "_get_client", lambda: client)

    with pytest.raises(ClientError):
        _create_stamp(world)


def test_a_throttle_during_a_stamp_propagates(world, monkeypatch):
    _seed(_row())
    client = MagicMock()
    client.transact_write_items.side_effect = ClientError(
        {"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "slow down"}}, "TransactWriteItems"
    )
    monkeypatch.setattr(world, "_get_client", lambda: client)

    with pytest.raises(ClientError):
        _create_stamp(world)


# --- classify_stamp_refusal (pure, the spec's order) ------------------------------------------------------------


def _current(**extra):
    from src.models.request import AccessRequest

    return AccessRequest.from_item(_row(**extra))


def test_classification_order(world):
    classify = world.classify_stamp_refusal
    common = {"mode": "create", "marker_refused": False, "attempt_id": ATTEMPT}

    assert classify(None, **common) == world.STALE
    assert classify(_current(status="granted"), **common) == world.STALE
    assert classify(_current(processing_attempt_id="other"), **common) == world.STALE
    # 2 before 3: another claimant owns the row even though an expiry is due
    assert classify(_current(processing_attempt_id="other", grant_expiry_due_at="x"), **common) == world.STALE
    # 3 before 4 and 5
    assert classify(_current(grant_expiry_due_at="x", lane_end_requested_at="y"), **common) == world.EXPIRY_DUE
    row = _row(lane_end_requested_at="y")
    del row["expires_at"]
    from src.models.request import AccessRequest

    assert classify(AccessRequest.from_item(row), **common) == world.NO_EXPIRY
    assert classify(_current(lane_end_requested_at="y"), **common) == world.ENDED
    assert classify(_current(), **{**common, "marker_refused": True}) == world.ENDED
    assert classify(_current(), **common) == world.MARGIN


# --- the fenced -> granted transitions --------------------------------------------------------------------------


def test_processing_to_granted_matches_the_plain_transition(world):
    _seed(_row(processing_started_at="2026-11-19T09:59:00+00:00", resolved_at="x"))

    assert _granted_create(world) is True

    item = _raw()
    assert item["status"] == "granted"
    assert "granted_at" in item
    assert "resolved_at" not in item
    assert item["processing_attempt_id"] == ATTEMPT  # the plain transition keeps it too


def test_grant_pending_to_granted_matches_the_plain_transition(world):
    _seed(_grant_pending(reconciliation_claimed_at="x"))

    assert _granted_reconcile(world) is True

    assert _raw()["status"] == "granted"


def test_processing_to_granted_records_an_unverified_email_only_when_told(world):
    _seed(_row(processing_started_at="2026-11-19T09:59:00+00:00"))
    assert _granted_create(world, email_unverified=True) is True
    assert _raw()["lane_email_unverified"] is True


def test_processing_to_granted_writes_no_attribute_by_default(world):
    _seed(_row(processing_started_at="2026-11-19T09:59:00+00:00"))
    assert _granted_create(world) is True
    assert "lane_email_unverified" not in _raw()


def test_grant_pending_to_granted_records_an_unverified_email_only_when_told(world):
    _seed(_grant_pending(reconciliation_claimed_at="x"))
    assert _granted_reconcile(world, email_unverified=True) is True
    assert _raw()["lane_email_unverified"] is True


def test_grant_pending_to_granted_writes_no_attribute_by_default(world):
    _seed(_grant_pending(reconciliation_claimed_at="x"))
    assert _granted_reconcile(world) is True
    assert "lane_email_unverified" not in _raw()


def test_grant_pending_to_granted_keeps_the_expiry_due_fence(world):
    _seed(_grant_pending(grant_expiry_due_at="2026-11-19T09:59:00+00:00"))

    assert _granted_reconcile(world) is False

    assert _raw()["status"] == "grant_pending"


@pytest.mark.parametrize(
    "override",
    [
        {"attempt_id": "other"},
        {"operation_id": OP + "x"},
        {"reconciliation_generation": 3},
        {"reconciliation_owner": "o"},
    ],
    ids=["attempt", "operation_id", "generation", "owner"],
)
def test_grant_pending_to_granted_keeps_the_claim_fence(world, override):
    _seed(_grant_pending())

    assert _granted_reconcile(world, **override) is False


def test_processing_to_granted_keeps_the_attempt_fence(world):
    _seed(_row())

    assert _granted_create(world, attempt_id="other") is False
    assert _raw()["status"] == "processing"


def test_granted_transitions_write_add_confirmed_at(world):
    _seed(_row())
    assert _granted_create(world, confirmed_at="2026-11-19T10:01:30+00:00") is True
    assert _raw()["lane_add_confirmed_at"] == "2026-11-19T10:01:30+00:00"

    _seed(_grant_pending(request_id="r2"))
    assert _granted_reconcile_for(world, "r2", confirmed_at="2026-11-19T10:02:30+00:00") is True
    assert _raw("r2")["lane_add_confirmed_at"] == "2026-11-19T10:02:30+00:00"


def _granted_reconcile_for(store, request_id, **kwargs):
    params = {
        "attempt_id": ATTEMPT,
        "operation_id": OP,
        "reconciliation_generation": 2,
        "reconciliation_owner": "owner-1",
        "user_email": EMAIL,
        "request_created_at": CREATED_AT,
        "confirmed_at": "2026-11-19T10:01:00+00:00",
    }
    params.update(kwargs)
    return store.transition_lane_grant_pending_to_granted(request_id, **params)


def test_end_mark_blocks_both_granted_transitions(world):
    _seed(_row(lane_end_requested_at="2026-11-19T09:59:00+00:00"))
    _seed(_grant_pending(request_id="r2", lane_end_requested_at="2026-11-19T09:59:00+00:00"))

    assert _granted_create(world) is False
    assert _granted_reconcile_for(world, "r2") is False

    assert _raw()["status"] == "processing"
    assert _raw("r2")["status"] == "grant_pending"
    assert "lane_add_confirmed_at" not in _raw()


def test_marker_blocks_both_granted_transitions(world):
    _seed(_row())
    _seed(_grant_pending(request_id="r2"))
    _marker("2026-11-19T09:30:00+00:00")

    assert _granted_create(world) is False
    assert _granted_reconcile_for(world, "r2") is False

    assert _raw()["status"] == "processing"
    assert _raw("r2")["status"] == "grant_pending"


def test_an_older_marker_does_not_block_the_granted_transitions(world):
    _seed(_row())
    _seed(_grant_pending(request_id="r2"))
    _marker("2026-11-18T09:30:00+00:00")

    assert _granted_create(world) is True
    assert _granted_reconcile_for(world, "r2") is True


def _cancel(*codes: str) -> ClientError:
    return ClientError(
        {
            "Error": {"Code": "TransactionCanceledException", "Message": "cancelled"},
            "CancellationReasons": [{"Code": code} for code in codes],
        },
        "TransactWriteItems",
    )


def test_transaction_cancel_maps_to_false_not_ambiguous(world, monkeypatch):
    client = MagicMock()
    monkeypatch.setattr(world, "_get_client", lambda: client)

    client.transact_write_items.side_effect = _cancel("ConditionalCheckFailed", "None")
    assert _granted_create(world) is False
    client.transact_write_items.side_effect = _cancel("None", "ConditionalCheckFailed")
    assert _granted_create(world) is False

    monkeypatch.setattr(world.time, "sleep", lambda _seconds: None)
    for codes, error in (
        (("TransactionConflict", "None"), FinalWriteUnavailable),
        (("ConditionalCheckFailed", "TransactionConflict"), ClientError),
        (("None", "None"), ClientError),
    ):
        client.transact_write_items.side_effect = _cancel(*codes)
        with pytest.raises(error):
            _granted_create(world)


def test_a_cancellation_with_no_reasons_is_not_a_refusal(world, monkeypatch):
    client = MagicMock()
    client.transact_write_items.side_effect = ClientError(
        {"Error": {"Code": "TransactionCanceledException", "Message": "cancelled"}}, "TransactWriteItems"
    )
    monkeypatch.setattr(world, "_get_client", lambda: client)

    with pytest.raises(ClientError):
        _granted_create(world)


def test_other_errors_on_the_granted_transitions_propagate(world, monkeypatch):
    client = MagicMock()
    client.transact_write_items.side_effect = ClientError(
        {"Error": {"Code": "InternalServerError", "Message": "boom"}}, "TransactWriteItems"
    )
    monkeypatch.setattr(world, "_get_client", lambda: client)

    with pytest.raises(ClientError):
        _granted_reconcile(world)


def test_is_condition_refusal(world):
    refusal = world.is_condition_refusal
    plain = ClientError({"Error": {"Code": "ConditionalCheckFailedException", "Message": "x"}}, "UpdateItem")

    assert refusal(plain) is True
    assert refusal(_cancel("ConditionalCheckFailed")) is True
    assert refusal(_cancel("None", "ConditionalCheckFailed")) is True
    assert refusal(_cancel("TransactionConflict")) is False
    assert refusal(_cancel("ConditionalCheckFailed", "ValidationError")) is False
    assert refusal(_cancel("None", "None")) is False
    assert refusal(ClientError({"Error": {"Code": "Throttling", "Message": "x"}}, "UpdateItem")) is False
    assert refusal(RuntimeError("x")) is False


def test_the_granted_transitions_validate_their_arguments(world):
    for override in ({"attempt_id": ""}, {"confirmed_at": ""}, {"user_email": ""}):
        with pytest.raises(ValueError):
            _granted_create(world, **override)
    for override in ({"reconciliation_generation": 0}, {"reconciliation_generation": True}, {"operation_id": ""}):
        with pytest.raises(ValueError):
            _granted_reconcile(world, **override)


# --- end-intent mark and alert claim ----------------------------------------------------------------------------


def test_end_mark_is_idempotent_and_returns_add_until(world):
    _seed(_row(status="granted", lane_add_until="2026-11-19T10:02:00+00:00"))

    first = world.mark_lane_end_requested(
        "r1", requested_at="2026-11-19T10:05:00+00:00", expected_statuses=("granted",)
    )
    second = world.mark_lane_end_requested(
        "r1", requested_at="2026-11-19T10:09:00+00:00", expected_statuses=("granted",)
    )

    assert first.lane_end_requested_at == "2026-11-19T10:05:00+00:00"
    assert first.lane_add_until == "2026-11-19T10:02:00+00:00"
    assert second.lane_end_requested_at == "2026-11-19T10:05:00+00:00"
    assert second.lane_add_until == "2026-11-19T10:02:00+00:00"
    assert _raw()["lane_end_requested_at"] == "2026-11-19T10:05:00+00:00"


def test_end_mark_refused_when_status_moved(world):
    _seed(_row(status="revoked"))

    assert (
        world.mark_lane_end_requested("r1", requested_at="2026-11-19T10:05:00+00:00", expected_statuses=("granted",))
        is None
    )

    assert "lane_end_requested_at" not in _raw()


def test_end_mark_covers_every_expected_status(world):
    for status in ("processing", "grant_pending", "granted"):
        _seed(_row(status=status))
        marked = world.mark_lane_end_requested(
            "r1", requested_at="2026-11-19T10:05:00+00:00", expected_statuses=("processing", "grant_pending", "granted")
        )
        assert marked is not None and marked.status == status


def test_end_mark_validates_its_arguments(world):
    with pytest.raises(ValueError):
        world.mark_lane_end_requested("r1", requested_at="2026-11-19T10:05:00+00:00", expected_statuses=())


def test_claim_lane_alert_once(world):
    _seed(_row())

    assert world.claim_lane_alert("r1", alerted_at="2026-11-19T10:05:00+00:00") is True
    assert world.claim_lane_alert("r1", alerted_at="2026-11-19T10:06:00+00:00") is False

    assert _raw()["lane_alerted_at"] == "2026-11-19T10:05:00+00:00"


def test_claim_lane_alert_does_not_create_a_missing_row(world):
    assert world.claim_lane_alert("ghost", alerted_at="2026-11-19T10:05:00+00:00") is False

    from src.services import dynamo

    assert "Item" not in dynamo._get_dynamodb().Table(REQUESTS_TABLE).get_item(Key={"request_id": "ghost"})


# --- adopting a lapsed processing row ---------------------------------------------------------------------------

STALE_BEFORE = "2026-11-19T09:55:00+00:00"


def _lapsed(**extra) -> dict:
    fields = {
        "processing_started_at": "2026-11-19T09:50:00+00:00",
        "scheduler_arn": "arn:aws:scheduler:us-east-1:1:schedule/g/revoke-r1",
        "scheduler_name": "revoke-r1",
        "grant_started_at": "2026-11-19T09:50:00+00:00",
    }
    return _row(**{**fields, **extra})


def test_adoption_moves_processing_to_grant_pending(world):
    _seed(_lapsed())

    assert world.adopt_lapsed_lane_row(_request(world, _raw()), operation_id=OP, stale_before=STALE_BEFORE)

    item = _raw()
    assert item["status"] == "grant_pending"
    assert item["provider_operation_id"] == OP
    assert item["reconciliation_generation"] == 0


@pytest.mark.parametrize("missing", ["scheduler_arn", "expires_at", "grant_started_at"])
def test_adoption_requires_safety_metadata(world, missing):
    row = _lapsed()
    del row[missing]
    _seed(row)
    before = _raw()

    assert world.adopt_lapsed_lane_row(_request(world, before), operation_id=OP, stale_before=STALE_BEFORE) is False

    assert _raw() == before


def test_adoption_requires_lapsed_lease_and_attempt(world):
    _seed(_lapsed(processing_started_at="2026-11-19T09:58:00+00:00"))  # lease still live
    before = _raw()
    assert not world.adopt_lapsed_lane_row(_request(world, before), operation_id=OP, stale_before=STALE_BEFORE)
    assert _raw() == before

    _seed(_lapsed())
    other_attempt = _request(world, {**_raw(), "processing_attempt_id": "someone-else"})
    assert not world.adopt_lapsed_lane_row(other_attempt, operation_id=OP, stale_before=STALE_BEFORE)
    assert _raw()["status"] == "processing"

    _seed(_lapsed(status="granted"))
    assert not world.adopt_lapsed_lane_row(_request(world, _raw()), operation_id=OP, stale_before=STALE_BEFORE)


# --- the de-provision marker ------------------------------------------------------------------------------------


def test_put_marker_overwrites_with_casefolded_key(world):
    from src.services import dynamo

    world.put_deprovision_marker("  Alice@EXAMPLE.com ", deprovisioned_at="2026-11-19T09:00:00+00:00")
    world.put_deprovision_marker("ALICE@example.com", deprovisioned_at="2026-11-19T11:00:00+00:00")

    table = dynamo._get_dynamodb().Table(MARKERS_TABLE)
    items = table.scan()["Items"]
    assert items == [{"email": "alice@example.com", "deprovisioned_at": "2026-11-19T11:00:00+00:00"}]


def test_put_marker_normalises_the_timestamp_to_utc_isoformat(world):
    from src.services import dynamo

    world.put_deprovision_marker("a@example.com", deprovisioned_at="2026-11-19T12:00:00+02:00")
    world.put_deprovision_marker("b@example.com", deprovisioned_at="2026-11-19T10:00:00Z")

    table = dynamo._get_dynamodb().Table(MARKERS_TABLE)
    assert table.get_item(Key={"email": "a@example.com"})["Item"]["deprovisioned_at"] == "2026-11-19T10:00:00+00:00"
    assert table.get_item(Key={"email": "b@example.com"})["Item"]["deprovisioned_at"] == "2026-11-19T10:00:00+00:00"


@pytest.mark.parametrize("bad", ["", "not-a-date", "2026-11-19T10:00:00"])
def test_put_marker_rejects_a_bad_timestamp(world, bad):
    with pytest.raises(ValueError):
        world.put_deprovision_marker("a@example.com", deprovisioned_at=bad)


def test_put_marker_rejects_a_blank_email(world):
    with pytest.raises(ValueError):
        world.put_deprovision_marker("   ", deprovisioned_at="2026-11-19T10:00:00+00:00")


# --- D-1: the shared builder keeps the plain transition identical -----------------------------------------------


def test_the_plain_transition_is_rendered_from_the_shared_builder(world):
    """The OCI granted update is the plain one plus exactly ``lane_add_confirmed_at`` and the end-intent fence."""
    from src.services import dynamo

    parts = dynamo._provider_transition_parts(
        expected_status="grant_pending",
        attempt_id=ATTEMPT,
        status="granted",
        now="2026-11-19T10:00:00+00:00",
        expected_operation_id=OP,
        reconciliation_generation=2,
        reconciliation_owner="owner-1",
    )

    assert parts.update_expression == (
        "SET #status = :status, status_updated_at = :now, granted_at = if_not_exists(granted_at, :now) "
        "REMOVE resolved_at"
    )
    assert parts.condition == (
        "#status = :expected_status AND processing_attempt_id = :attempt_id AND provider_operation_id = "
        ":expected_operation_id AND reconciliation_generation = :reconciliation_generation AND "
        "reconciliation_owner = :reconciliation_owner AND attribute_not_exists(grant_expiry_due_at)"
    )


def test_failed_reclaim_clears_the_previous_attempts_alert_and_confirmation_but_keeps_the_fences(world):
    """M1: a re-approved ``failed`` row drops the spent alert claim and stale confirmation; the end-intent fence and
    the late-add bound stay, so an ended request can never be re-added."""
    from src.services import dynamo

    table = dynamo._get_dynamodb().Table(REQUESTS_TABLE)
    table.put_item(
        Item={
            "request_id": "r1",
            "status": "failed",
            "cloud_provider": "oci",
            "lane_alerted_at": "2026-11-19T09:00:00+00:00",
            "lane_add_confirmed_at": "2026-11-19T09:01:00+00:00",
            "lane_add_until": "2026-11-19T09:02:00+00:00",
            "lane_end_requested_at": "2026-11-19T09:03:00+00:00",
        }
    )

    assert dynamo.claim_request_processing("r1", approver_id="A1", attempt_id="a2", lease_seconds=600) is True

    item = table.get_item(Key={"request_id": "r1"}, ConsistentRead=True)["Item"]
    assert item["status"] == "processing"
    assert "lane_alerted_at" not in item and "lane_add_confirmed_at" not in item
    assert item["lane_add_until"] == "2026-11-19T09:02:00+00:00"
    assert item["lane_end_requested_at"] == "2026-11-19T09:03:00+00:00"


@pytest.mark.parametrize(
    "refusal",
    [
        _cancel("TransactionConflict", "None"),
        _cancel("None", "ThrottlingError"),
        ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, "TransactWriteItems"),
    ],
)
def test_a_contended_final_write_is_tried_again(world, monkeypatch, refusal):
    client = MagicMock()
    client.transact_write_items.side_effect = [refusal, refusal, {}]
    monkeypatch.setattr(world, "_get_client", lambda: client)
    monkeypatch.setattr(world.time, "sleep", lambda _seconds: None)

    assert _granted_create(world) is True
    assert client.transact_write_items.call_count == 3


def test_a_final_write_gives_up_after_a_bounded_number_of_tries_but_never_retries_a_refusal(world, monkeypatch):
    client = MagicMock()
    monkeypatch.setattr(world, "_get_client", lambda: client)
    sleeps = []
    monkeypatch.setattr(world.time, "sleep", sleeps.append)

    client.transact_write_items.side_effect = _cancel("TransactionConflict", "None")
    with pytest.raises(FinalWriteUnavailable):
        _granted_create(world)
    assert client.transact_write_items.call_count == 5
    assert len(sleeps) == 4 and sum(sleeps) <= 0.75

    client.transact_write_items.reset_mock()
    client.transact_write_items.side_effect = _cancel("ConditionalCheckFailed", "None")
    assert _granted_create(world) is False
    assert client.transact_write_items.call_count == 1
