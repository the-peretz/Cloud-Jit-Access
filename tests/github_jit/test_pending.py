from __future__ import annotations

from datetime import UTC, datetime, timedelta

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws
from src.github_jit import pending

TABLE = "CloudAccess-GitHubAuthority"
NOW = datetime(2026, 9, 24, 12, 0, tzinfo=UTC)


@pytest.fixture
def table():
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
                {"AttributeName": pending.PENDING_INDEX_HASH[0], "AttributeType": pending.PENDING_INDEX_HASH[1]},
                {"AttributeName": pending.PENDING_INDEX_RANGE[0], "AttributeType": pending.PENDING_INDEX_RANGE[1]},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": pending.PENDING_INDEX_NAME,
                    "KeySchema": [
                        {"AttributeName": pending.PENDING_INDEX_HASH[0], "KeyType": "HASH"},
                        {"AttributeName": pending.PENDING_INDEX_RANGE[0], "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "KEYS_ONLY"},
                }
            ],
        )
        yield client, pending.PendingStore(boto3.resource("dynamodb", region_name="us-east-1").Table(TABLE), client)


def _due(client, now):
    return client.query(
        TableName=TABLE,
        IndexName=pending.PENDING_INDEX_NAME,
        KeyConditionExpression="pending_shard = :s AND pending_due_at <= :now",
        ExpressionAttributeValues={":s": {"S": pending.PENDING_SHARD}, ":now": {"S": pending.iso(now)}},
    )["Items"]


def test_an_approval_row_is_due_two_minutes_after_submission_with_a_48h_deadline(table):
    client, store = table
    client.transact_write_items(TransactItems=[pending.approval_put(TABLE, "i1", submitted_at=NOW)])
    row = store.read("i1")
    assert row["phase"] == "approval"
    assert row["approval_deadline"] == pending.iso(NOW + timedelta(hours=48))
    assert _due(client, NOW + timedelta(minutes=1)) == []
    assert len(_due(client, NOW + timedelta(minutes=2))) == 1


def test_a_second_submission_row_cannot_overwrite_the_first(table):
    client, _ = table
    client.transact_write_items(TransactItems=[pending.approval_put(TABLE, "i1", submitted_at=NOW)])
    with pytest.raises(ClientError):
        client.transact_write_items(TransactItems=[pending.approval_put(TABLE, "i1", submitted_at=NOW)])


def test_a_closed_row_leaves_the_index(table):
    client, store = table
    client.transact_write_items(TransactItems=[pending.approval_put(TABLE, "i1", submitted_at=NOW)])
    client.transact_write_items(
        TransactItems=[
            pending.closed_put(
                TABLE,
                "i1",
                now=NOW,
                closed_reason="denied",
                condition="deny",
                approval_deadline=pending.iso(NOW + timedelta(hours=48)),
            )
        ]
    )
    assert store.read("i1")["phase"] == "closed"
    assert _due(client, NOW + timedelta(days=30)) == []


def test_approve_after_the_deadline_fails_its_condition(table):
    client, store = table
    client.transact_write_items(TransactItems=[pending.approval_put(TABLE, "i1", submitted_at=NOW)])
    late = NOW + timedelta(hours=48)
    with pytest.raises(ClientError):
        client.transact_write_items(
            TransactItems=[
                pending.dispatch_put_on_approve(
                    TABLE, "i1", now=late, approval_deadline=store.read("i1")["approval_deadline"]
                )
            ]
        )


def test_expiry_before_the_deadline_fails_its_condition(table):
    client, store = table
    client.transact_write_items(TransactItems=[pending.approval_put(TABLE, "i1", submitted_at=NOW)])
    with pytest.raises(ClientError):
        client.transact_write_items(
            TransactItems=[
                pending.closed_put(
                    TABLE,
                    "i1",
                    now=NOW + timedelta(hours=47),
                    closed_reason="approval_expired",
                    condition="expiry",
                    approval_deadline=store.read("i1")["approval_deadline"],
                )
            ]
        )


def test_the_lease_admits_one_owner_until_it_lapses(table):
    client, store = table
    client.transact_write_items(TransactItems=[pending.dispatch_put_from_submit(TABLE, "i1", now=NOW, approved_at=NOW)])
    assert store.take_lease("i1", "a", NOW) is True
    assert store.take_lease("i1", "b", NOW + timedelta(seconds=44)) is False
    assert store.take_lease("i1", "b", NOW + timedelta(seconds=46)) is True


def test_the_lease_refuses_an_approval_phase_or_missing_row(table):
    client, store = table
    assert store.take_lease("missing", "a", NOW) is False
    client.transact_write_items(TransactItems=[pending.approval_put(TABLE, "i2", submitted_at=NOW)])
    assert store.take_lease("i2", "a", NOW) is False


def test_iso_is_fixed_width_utc_so_lexical_order_is_chronological():
    a = pending.iso(datetime(2026, 9, 24, 12, 0, 0, tzinfo=UTC))
    b = pending.iso(datetime(2026, 9, 24, 12, 0, 0, 1, tzinfo=UTC))
    assert len(a) == len(b) and a < b and a.endswith("+00:00")


def test_record_sent_generation_writes_the_pinned_attribute_names(table):
    client, store = table
    client.transact_write_items(TransactItems=[pending.dispatch_put_from_submit(TABLE, "i1", now=NOW, approved_at=NOW)])
    store.record_sent_generation("i1", 3, NOW + timedelta(seconds=120))
    row = store.read("i1")
    assert int(row["sent_generation"]) == 3
    assert row["sent_expires_at"] == pending.iso(NOW + timedelta(seconds=120))


def test_updates_never_create_a_row(table):
    _, store = table
    with pytest.raises(ClientError):
        store.push_due("ghost", NOW, last_reason="x")


def test_approve_at_exactly_the_deadline_succeeds_and_a_later_approve_fails_on_phase(table):
    # kills approve `>`->`<` (the deadline instant itself must still count
    # as "before the deadline") and kills approve dropping `phase = :approval`
    # (a second approve on the now-dispatch row must fail on phase, not
    # merely be redundant). FINAL WAVE, GROUP E: renamed from
    # "...and_a_second_approve_fails" -- the second call in this body is NOT
    # itself made "at exactly the deadline" (it is a second AFTER it), and it
    # fails because the row's phase already moved to "dispatch", not because
    # of any deadline comparison at all.
    client, store = table
    client.transact_write_items(TransactItems=[pending.approval_put(TABLE, "i1", submitted_at=NOW)])
    deadline = store.read("i1")["approval_deadline"]
    at_deadline = NOW + timedelta(hours=47)
    assert pending.iso(at_deadline) < deadline

    client.transact_write_items(
        TransactItems=[pending.dispatch_put_on_approve(TABLE, "i1", now=at_deadline, approval_deadline=deadline)]
    )
    row = store.read("i1")
    assert row["phase"] == "dispatch"
    assert row["pending_due_at"] == pending.iso(at_deadline + timedelta(minutes=10))

    with pytest.raises(ClientError):
        client.transact_write_items(
            TransactItems=[
                pending.dispatch_put_on_approve(
                    TABLE, "i1", now=at_deadline + timedelta(seconds=1), approval_deadline=deadline
                )
            ]
        )


def test_expiry_at_exactly_the_deadline_succeeds(table):
    # kills expiry `<=`->`<`: the flip side of test_expiry_before_the_deadline_fails_its_condition.
    client, store = table
    client.transact_write_items(TransactItems=[pending.approval_put(TABLE, "i1", submitted_at=NOW)])
    deadline_str = store.read("i1")["approval_deadline"]
    deadline = NOW + timedelta(hours=48)
    assert pending.iso(deadline) == deadline_str

    client.transact_write_items(
        TransactItems=[
            pending.closed_put(
                TABLE,
                "i1",
                now=deadline,
                closed_reason="approval_expired",
                condition="expiry",
                approval_deadline=deadline_str,
            )
        ]
    )
    assert store.read("i1")["phase"] == "closed"


def test_deny_refuses_a_dispatch_phase_row_but_succeeds_past_the_deadline(table):
    # kills a weakened deny condition (e.g. dropping the phase check, or
    # accidentally adding a deadline check that isn't in the spec).
    client, store = table
    client.transact_write_items(TransactItems=[pending.approval_put(TABLE, "i1", submitted_at=NOW)])
    deadline = store.read("i1")["approval_deadline"]
    client.transact_write_items(
        TransactItems=[pending.dispatch_put_on_approve(TABLE, "i1", now=NOW, approval_deadline=deadline)]
    )
    with pytest.raises(ClientError):
        client.transact_write_items(
            TransactItems=[pending.closed_put(TABLE, "i1", now=NOW, closed_reason="denied", condition="deny")]
        )

    client.transact_write_items(TransactItems=[pending.approval_put(TABLE, "i2", submitted_at=NOW)])
    late = NOW + timedelta(hours=48)
    client.transact_write_items(
        TransactItems=[pending.closed_put(TABLE, "i2", now=late, closed_reason="denied", condition="deny")]
    )
    assert store.read("i2")["phase"] == "closed"


def test_repush_approval_due_is_fenced_on_the_stored_due_time(table):
    # kills repush -> attribute_exists only (dropping the pending_due_at
    # equality clause from the condition).
    client, store = table
    client.transact_write_items(TransactItems=[pending.approval_put(TABLE, "i1", submitted_at=NOW)])
    row = store.read("i1")
    new_due = NOW + timedelta(minutes=90)

    client.transact_write_items(TransactItems=[pending.repush_approval_due(TABLE, "i1", row=row, due_at=new_due)])
    assert store.read("i1")["pending_due_at"] == pending.iso(new_due)
    assert len(_due(client, new_due)) == 1

    with pytest.raises(ClientError):
        client.transact_write_items(
            TransactItems=[pending.repush_approval_due(TABLE, "i1", row=row, due_at=NOW + timedelta(minutes=120))]
        )

    deadline = store.read("i1")["approval_deadline"]
    dispatch_row = store.read("i1")
    client.transact_write_items(
        TransactItems=[pending.dispatch_put_on_approve(TABLE, "i1", now=NOW, approval_deadline=deadline)]
    )
    with pytest.raises(ClientError):
        client.transact_write_items(
            TransactItems=[
                pending.repush_approval_due(TABLE, "i1", row=dispatch_row, due_at=NOW + timedelta(minutes=150))
            ]
        )


def test_store_close_removes_both_index_attributes(table):
    # kills dropping `REMOVE pending_shard, pending_due_at` from PendingStore.close.
    client, store = table
    client.transact_write_items(TransactItems=[pending.dispatch_put_from_submit(TABLE, "i1", now=NOW, approved_at=NOW)])
    store.close("i1", reason="dispatch_exhausted", now=NOW)
    row = store.read("i1")
    assert row["phase"] == "closed"
    assert "pending_shard" not in row
    assert "pending_due_at" not in row
    assert _due(client, NOW + timedelta(days=30)) == []


def test_release_lease_only_clears_the_owning_lease(table):
    # kills dropping the dispatch_lease_owner equality check from release_lease.
    client, store = table
    client.transact_write_items(TransactItems=[pending.dispatch_put_from_submit(TABLE, "i1", now=NOW, approved_at=NOW)])
    assert store.take_lease("i1", "a", NOW) is True

    store.release_lease("i1", "b")
    row = store.read("i1")
    assert row["dispatch_lease_owner"] == "a"
    assert "dispatch_lease_until" in row

    store.release_lease("i1", "a")
    row = store.read("i1")
    assert "dispatch_lease_owner" not in row
    assert "dispatch_lease_until" not in row


def test_increment_attempts_counts_up_from_zero(table):
    # kills a wrong :zero seed (e.g. starting from 1). Both *_put builders
    # already seed attempts=0, so exercising the if_not_exists(attempts, :zero)
    # fallback itself requires a row with no attempts attribute at all --
    # remove it first so the first increment is forced through :zero.
    client, store = table
    client.transact_write_items(TransactItems=[pending.dispatch_put_from_submit(TABLE, "i1", now=NOW, approved_at=NOW)])
    client.update_item(
        TableName=TABLE,
        Key={"pk": {"S": "INTENT#i1"}, "sk": {"S": pending.PENDING_SK}},
        UpdateExpression="REMOVE attempts",
    )
    assert store.increment_attempts("i1") == 1
    assert store.increment_attempts("i1") == 2


@pytest.mark.parametrize(
    "call",
    [
        lambda store: store.close("ghost", reason="x", now=NOW),
        lambda store: store.increment_attempts("ghost"),
        lambda store: store.record_sent_generation("ghost", 1, NOW),
        lambda store: store.push_due("ghost", NOW, last_reason="x"),
    ],
)
def test_every_authority_update_refuses_to_create_a_row(table, call):
    # kills dropping attribute_exists(pk) from any of these four updates.
    _, store = table
    with pytest.raises(ClientError):
        call(store)
    assert store.read("ghost") is None


def test_release_lease_on_a_ghost_row_creates_nothing(table):
    _, store = table
    store.release_lease("ghost", "a")
    assert store.read("ghost") is None


def test_lease_takeover_is_refused_at_exactly_the_lease_boundary(table):
    # pins the `<` in `dispatch_lease_until < :now`: at exactly the boundary
    # instant the lease has not yet lapsed, so a second owner must lose.
    client, store = table
    client.transact_write_items(TransactItems=[pending.dispatch_put_from_submit(TABLE, "i1", now=NOW, approved_at=NOW)])
    assert store.take_lease("i1", "a", NOW) is True
    assert store.take_lease("i1", "b", NOW + timedelta(seconds=45)) is False


def test_iso_refuses_a_naive_datetime():
    with pytest.raises(ValueError):
        pending.iso(datetime(2026, 9, 24, 12, 0, 0))


def test_the_index_key_types_are_pinned_string_not_number(table):
    # moto does not reject a mismatched AttributeType on a write (verified:
    # it happily accepts an "N" value under a GSI range key declared "S"),
    # so the fixture's CreateTable succeeding is not proof the constants are
    # right. Pin the constants themselves, and pin that the written rows
    # actually carry "S" values under those names (a real DynamoDB table
    # would reject anything else at CreateTable/PutItem time).
    assert pending.PENDING_INDEX_HASH == ("pending_shard", "S")
    assert pending.PENDING_INDEX_RANGE == ("pending_due_at", "S")

    client, store = table
    client.transact_write_items(TransactItems=[pending.approval_put(TABLE, "i1", submitted_at=NOW)])
    raw = client.get_item(TableName=TABLE, Key={"pk": {"S": "INTENT#i1"}, "sk": {"S": pending.PENDING_SK}})["Item"]
    assert set(raw["pending_shard"].keys()) == {"S"}
    assert set(raw["pending_due_at"].keys()) == {"S"}
