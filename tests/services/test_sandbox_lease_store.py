"""The sandbox lease store (Plan 2, Task 1): one single-table design, real
DynamoDB semantics through moto (``TransactWriteItems`` included).

moto accepts ``ConsistentRead`` silently, so the consistent-read contract is
also pinned on call kwargs against a patched seam, the way test_tombstones.py
does it. GSI queries are the opposite: real DynamoDB REJECTS ``ConsistentRead``
on a global secondary index, so those are pinned to never pass it.
"""

import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError

TABLE = "test-sandbox-leases"
SRC = Path(__file__).parents[2] / "src" / "services" / "sandbox_lease_store.py"


@pytest.fixture
def store():
    import boto3
    from moto import mock_aws

    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "kind", "AttributeType": "S"},
                {"AttributeName": "status", "AttributeType": "S"},
                {"AttributeName": "created_at", "AttributeType": "S"},
                {"AttributeName": "isb_lease_id", "AttributeType": "S"},
                {"AttributeName": "pending_notice", "AttributeType": "S"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "kind-status-index",
                    "KeySchema": [
                        {"AttributeName": "kind", "KeyType": "HASH"},
                        {"AttributeName": "status", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                },
                {
                    "IndexName": "kind-created-index",
                    "KeySchema": [
                        {"AttributeName": "kind", "KeyType": "HASH"},
                        {"AttributeName": "created_at", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                },
                {
                    "IndexName": "isb-lease-index",
                    "KeySchema": [{"AttributeName": "isb_lease_id", "KeyType": "HASH"}],
                    "Projection": {"ProjectionType": "ALL"},
                },
                {
                    "IndexName": "pending-notice-index",
                    "KeySchema": [{"AttributeName": "pending_notice", "KeyType": "HASH"}],
                    "Projection": {"ProjectionType": "ALL"},
                },
            ],
        )
        from src.services import sandbox_lease_store

        sandbox_lease_store.reset_dynamodb()
        yield sandbox_lease_store
        sandbox_lease_store.reset_dynamodb()


@pytest.fixture(autouse=True)
def _table_env(monkeypatch):
    monkeypatch.setenv("SANDBOX_LEASES_TABLE", TABLE)


def _lease(lease_id="L1", *, email="Alice@Example.com", created_at="2026-10-01T00:00:00+00:00", **extra):
    return {
        "lease_id": lease_id,
        "holder_email": email,
        "status": "requested",
        "created_at": created_at,
        "team": "platform",
        **extra,
    }


def _create(store, lease_id="L1", *, email="alice@example.com", key=None, fingerprint="fp1", **extra):
    key = key or f"key-{lease_id}"
    store.create_lease_with_reservation(
        _lease(lease_id, email=email, **extra),
        holder_email=email,
        idempotency={"key": key, "fingerprint": fingerprint},
    )


def _raw(store, pk):
    return store._table().get_item(Key={"pk": pk}, ConsistentRead=True).get("Item")


class TestStatusSets:
    def test_open_and_terminal_partition_the_statuses(self, store):
        assert store.OPEN_STATUSES == frozenset({"requested", "provisioning", "activating", "active", "frozen"})
        assert store.TERMINAL_STATUSES == frozenset({"ended", "failed"})
        assert isinstance(store.OPEN_STATUSES, frozenset)
        assert isinstance(store.TERMINAL_STATUSES, frozenset)
        assert not store.OPEN_STATUSES & store.TERMINAL_STATUSES


class TestCreateWithReservation:
    def test_writes_lease_holder_and_idempotency_in_one_step(self, store):
        _create(store, "L1", email="  Alice@Example.COM ")

        lease = store.get_lease("L1")
        assert lease["lease_id"] == "L1"
        assert lease["kind"] == "lease"
        assert lease["holder_email"] == "alice@example.com"
        assert lease["notices"] == {}

        holder = store.get_holder("ALICE@example.com")
        assert holder["open_lease_id"] == "L1"
        assert holder["idempotency_key"] == "key-L1"
        assert holder["fingerprint"] == "fp1"
        assert holder["last_lease_id"] == "L1"
        assert holder["last_lease_at"] == "2026-10-01T00:00:00+00:00"
        assert holder["kind"] == "holder"

        idem = store.get_idempotency("alice@example.com", "key-L1")
        assert idem["lease_id"] == "L1"
        assert idem["fingerprint"] == "fp1"
        assert idem["kind"] == "idem"

    def test_the_idempotency_record_expires_seven_days_out(self, store):
        before = int(datetime.now(UTC).timestamp())
        _create(store, "L1")
        ttl = int(_raw(store, "idem#alice@example.com#key-L1")["ttl"])
        assert before + 7 * 86400 <= ttl <= before + 7 * 86400 + 5

    def test_reservation_blocks_second_open_lease_atomically(self, store, monkeypatch):
        """Two racing requests for one holder: exactly one transaction commits,
        and the loser leaves NOTHING behind (no lease row, no idem row).

        moto does not isolate concurrent TransactWriteItems (two threads can both
        pass the conditions before either writes, which real DynamoDB never
        allows), so the transaction call itself is serialised with a lock. The
        threads, the barrier and every condition expression are still real.
        """
        store.get_holder("warm@example.com")  # warm the cached resource before the threads start
        real_client = store._client()
        isolation = threading.Lock()

        class IsolatedClient:
            def transact_write_items(self, **kwargs):
                with isolation:
                    return real_client.transact_write_items(**kwargs)

            def __getattr__(self, name):
                return getattr(real_client, name)

        monkeypatch.setattr(store, "_client", lambda: IsolatedClient())
        for round_no in range(5):
            email = f"racer{round_no}@example.com"
            barrier = threading.Barrier(2)
            outcomes: dict[str, str] = {}

            def attempt(lease_id, email=email, barrier=barrier, outcomes=outcomes):
                barrier.wait()
                try:
                    _create(store, lease_id, email=email, key=f"k-{lease_id}")
                    outcomes[lease_id] = "created"
                except store.ReservationTaken:
                    outcomes[lease_id] = "taken"

            threads = [
                threading.Thread(target=attempt, args=(f"R{round_no}A",)),
                threading.Thread(target=attempt, args=(f"R{round_no}B",)),
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

            assert sorted(outcomes.values()) == ["created", "taken"], outcomes
            winner = next(k for k, v in outcomes.items() if v == "created")
            loser = next(k for k, v in outcomes.items() if v == "taken")
            assert store.get_holder(email)["open_lease_id"] == winner
            assert store.get_lease(loser) is None
            assert store.get_idempotency(email, f"k-{loser}") is None

    def test_a_second_open_lease_for_the_same_holder_is_refused(self, store):
        _create(store, "L1", key="k1")

        with pytest.raises(store.ReservationTaken):
            _create(store, "L2", key="k2")

        assert store.get_lease("L2") is None
        assert store.get_idempotency("alice@example.com", "k2") is None
        assert store.get_holder("alice@example.com")["open_lease_id"] == "L1"

    def test_a_reused_idempotency_key_is_refused_and_creates_nothing(self, store):
        _create(store, "L1", email="alice@example.com", key="same")
        store.finish("L1", from_statuses={"requested"}, to_status="failed", end_reason="admin")

        with pytest.raises(store.IdempotencyKeyTaken):
            _create(store, "L2", email="alice@example.com", key="same")

        assert store.get_lease("L2") is None
        assert store.get_holder("alice@example.com").get("open_lease_id") is None
        assert store.get_idempotency("alice@example.com", "same")["lease_id"] == "L1"

    def test_idempotency_key_taken_is_a_reservation_taken(self, store):
        """Callers handle both outcomes with one except clause, then re-read."""
        assert issubclass(store.IdempotencyKeyTaken, store.ReservationTaken)

    def test_a_duplicate_lease_id_is_refused(self, store):
        _create(store, "L1", email="alice@example.com", key="k1")

        with pytest.raises(store.LeaseAlreadyExists):
            _create(store, "L1", email="bob@example.com", key="k2")

        assert store.get_holder("bob@example.com") is None


class TestFinish:
    def test_moves_to_terminal_releases_reservation_and_marks_a_notice_due(self, store):
        _create(store, "L1")

        assert (
            store.finish("L1", from_statuses={"requested", "active"}, to_status="ended", end_reason="expired") is True
        )

        lease = store.get_lease("L1")
        assert lease["status"] == "ended"
        assert lease["end_reason"] == "expired"
        assert lease["pending_notice"] == "1"
        holder = store.get_holder("alice@example.com")
        assert "open_lease_id" not in holder
        assert holder["last_lease_id"] == "L1"

    def test_finish_releases_reservation_only_for_its_own_lease(self, store):
        """A late finish of an OLD lease must never free the reservation the
        holder's NEWER lease now owns."""
        _create(store, "L1", key="k1")
        store.finish("L1", from_statuses={"requested"}, to_status="failed", end_reason="admin")
        _create(store, "L2", key="k2")
        # Replay a stale finish of L1 against a lease already terminal.
        assert store.finish("L1", from_statuses={"requested"}, to_status="failed", end_reason="admin") is False

        assert store.get_holder("alice@example.com")["open_lease_id"] == "L2"

    def test_finish_with_a_passing_lease_condition_still_cannot_free_a_newer_reservation(self, store):
        """The holder condition, alone: L1's lease condition PASSES (it is open and
        in from_statuses) while the reservation already belongs to L2, so only
        `open_lease_id = :lid` stands between this finish and freeing L2's slot.
        The transaction cancels on the holder item and the lease update is retried
        alone."""
        _create(store, "L1", key="k1")
        store.claim("L1", from_statuses={"requested"}, to_status="active", set_fields={})
        store._table().update_item(
            Key={"pk": "holder#alice@example.com"},
            UpdateExpression="SET open_lease_id = :o",
            ExpressionAttributeValues={":o": "L2"},
        )

        assert store.finish("L1", from_statuses={"active"}, to_status="ended", end_reason="expired") is True

        assert store.get_lease("L1")["status"] == "ended"
        assert store.get_holder("alice@example.com")["open_lease_id"] == "L2"

    def test_finish_on_an_ended_lease_returns_false_and_changes_nothing(self, store):
        """A terminal lease is terminal: ended/expired must never become failed/admin,
        and a replayed finish must not re-arm the notice or touch the reservation."""
        _create(store, "L1", key="k1")
        store.finish("L1", from_statuses={"requested"}, to_status="ended", end_reason="expired")
        store.clear_pending_notice_if_all_sent("L1", set())
        _create(store, "L2", key="k2")
        before_lease, before_holder = _raw(store, "lease#L1"), _raw(store, "holder#alice@example.com")

        assert store.finish("L1", from_statuses=store.OPEN_STATUSES, to_status="failed", end_reason="admin") is False

        assert _raw(store, "lease#L1") == before_lease
        assert _raw(store, "holder#alice@example.com") == before_holder

    @pytest.mark.parametrize("terminal", ["ended", "failed"])
    def test_finish_refuses_a_terminal_from_status(self, store, terminal):
        _create(store, "L1")
        with pytest.raises(ValueError):
            store.finish("L1", from_statuses={"active", terminal}, to_status="failed", end_reason="admin")
        assert store.get_lease("L1")["status"] == "requested"

    def test_only_the_holder_condition_failing_still_finishes_the_lease(self, store):
        """The reservation can already be gone or point elsewhere (a repaired
        row); the lease must still end. CancellationReasons tells the two
        conditions apart: index 0 is the lease, index 1 the holder."""
        _create(store, "L1")
        store._table().update_item(
            Key={"pk": "holder#alice@example.com"},
            UpdateExpression="SET open_lease_id = :o",
            ExpressionAttributeValues={":o": "SOMEONE-ELSE"},
        )

        assert store.finish("L1", from_statuses={"requested"}, to_status="ended", end_reason="terminated") is True

        assert store.get_lease("L1")["status"] == "ended"
        assert store.get_holder("alice@example.com")["open_lease_id"] == "SOMEONE-ELSE"

    def test_a_lease_not_in_from_statuses_is_left_alone_and_keeps_its_reservation(self, store):
        _create(store, "L1")

        assert store.finish("L1", from_statuses={"active"}, to_status="ended", end_reason="expired") is False

        assert store.get_lease("L1")["status"] == "requested"
        assert store.get_holder("alice@example.com")["open_lease_id"] == "L1"

    def test_an_unknown_lease_returns_false(self, store):
        assert store.finish("NOPE", from_statuses={"requested"}, to_status="ended", end_reason="admin") is False

    def test_finish_requires_a_terminal_status_and_a_known_reason(self, store):
        _create(store, "L1")
        with pytest.raises(ValueError):
            store.finish("L1", from_statuses={"requested"}, to_status="active", end_reason="admin")
        with pytest.raises(ValueError):
            store.finish("L1", from_statuses={"requested"}, to_status="ended", end_reason="because")


class TestPointAccount:
    def _lease_on(self, store, lease_id, account_id, *, email, status="active"):
        _create(store, lease_id, email=email, account_id=account_id)
        store.claim(lease_id, from_statuses={"requested"}, to_status=status, set_fields={})

    def test_first_pointer_is_created_with_generation_one(self, store):
        self._lease_on(store, "L1", "111", email="a@example.com")

        assert store.point_account("111", "L1", expected_generation=None) is True

        pointer = store.get_account_pointer("111")
        assert pointer["current_lease_id"] == "L1"
        assert pointer["generation"] == 1
        assert pointer["kind"] == "account"

    def test_point_account_idempotent_for_same_lease(self, store):
        self._lease_on(store, "L1", "111", email="a@example.com")
        assert store.point_account("111", "L1", expected_generation=None) is True

        # Already pointing here: True, whatever the caller's expectation, and no bump.
        assert store.point_account("111", "L1", expected_generation=None) is True
        assert store.point_account("111", "L1", expected_generation=99) is True

        assert store.get_account_pointer("111")["generation"] == 1

    def test_point_account_refuses_while_previous_lease_open(self, store):
        self._lease_on(store, "L1", "111", email="a@example.com")
        store.point_account("111", "L1", expected_generation=None)
        self._lease_on(store, "L2", "111", email="b@example.com")

        assert store.point_account("111", "L2", expected_generation=1) is False

        pointer = store.get_account_pointer("111")
        assert pointer["current_lease_id"] == "L1"
        assert pointer["generation"] == 1

    def test_a_terminal_previous_lease_lets_the_pointer_move(self, store):
        self._lease_on(store, "L1", "111", email="a@example.com")
        store.point_account("111", "L1", expected_generation=None)
        store.finish("L1", from_statuses={"active"}, to_status="ended", end_reason="expired")
        self._lease_on(store, "L2", "111", email="b@example.com")

        assert store.point_account("111", "L2", expected_generation=1) is True

        pointer = store.get_account_pointer("111")
        assert pointer["current_lease_id"] == "L2"
        assert pointer["generation"] == 2

    def test_point_account_cas_refuses_when_generation_moved(self, store, monkeypatch):
        """F1: a pointer that moved BETWEEN the read and the write can never be
        overwritten, even when the lease it used to name is terminal.

        The race is made real: point_account's own pre-read is served a STALE
        snapshot (L1 at generation 1) while the table already holds L2 at
        generation 2. The pre-check passes and L1 (ended) satisfies the
        ConditionCheck, so only the transaction's `generation = :expected`
        condition can refuse.
        """
        self._lease_on(store, "L1", "111", email="a@example.com")
        store.point_account("111", "L1", expected_generation=None)
        store.finish("L1", from_statuses={"active"}, to_status="ended", end_reason="expired")
        self._lease_on(store, "L2", "111", email="b@example.com")
        self._lease_on(store, "L3", "111", email="c@example.com")
        assert store.point_account("111", "L2", expected_generation=1) is True
        store.finish("L2", from_statuses={"active"}, to_status="ended", end_reason="expired")
        stale = {"pk": "account#111", "kind": "account", "current_lease_id": "L1", "generation": 1}
        with monkeypatch.context() as stale_read:
            stale_read.setattr(store, "get_account_pointer", lambda account_id, **kwargs: stale)
            assert store.point_account("111", "L3", expected_generation=1) is False

        pointer = store.get_account_pointer("111")
        assert pointer["current_lease_id"] == "L2"
        assert pointer["generation"] == 2

    def test_a_stale_expected_generation_is_refused_before_any_write(self, store):
        self._lease_on(store, "L1", "111", email="a@example.com")
        store.point_account("111", "L1", expected_generation=None)
        store.finish("L1", from_statuses={"active"}, to_status="ended", end_reason="expired")
        self._lease_on(store, "L2", "111", email="b@example.com")
        self._lease_on(store, "L3", "111", email="c@example.com")
        assert store.point_account("111", "L2", expected_generation=1) is True
        store.finish("L2", from_statuses={"active"}, to_status="ended", end_reason="expired")

        assert store.point_account("111", "L3", expected_generation=1) is False

        assert store.get_account_pointer("111")["current_lease_id"] == "L2"

    def test_a_missing_pointer_cannot_be_updated_with_an_expected_generation(self, store):
        self._lease_on(store, "L1", "111", email="a@example.com")
        assert store.point_account("111", "L1", expected_generation=3) is False
        assert store.get_account_pointer("111") is None

    def test_an_existing_pointer_cannot_be_created_again(self, store):
        self._lease_on(store, "L1", "111", email="a@example.com")
        store.point_account("111", "L1", expected_generation=None)
        store.finish("L1", from_statuses={"active"}, to_status="ended", end_reason="expired")
        self._lease_on(store, "L2", "111", email="b@example.com")

        assert store.point_account("111", "L2", expected_generation=None) is False


class TestCurrentLeaseForAccount:
    def test_returns_the_pointed_lease(self, store):
        _create(store, "L1", account_id="111")
        store.point_account("111", "L1", expected_generation=None)

        assert store.current_lease_for_account("111")["lease_id"] == "L1"

    def test_no_pointer_is_none(self, store):
        assert store.current_lease_for_account("111") is None

    def test_a_dangling_pointer_is_none(self, store):
        store._table().put_item(
            Item={"pk": "account#111", "kind": "account", "current_lease_id": "GONE", "generation": 1}
        )

        assert store.current_lease_for_account("111") is None

    def test_current_lease_for_account_ignores_pointer_mismatch(self, store):
        """A pointer that names a lease belonging to a DIFFERENT account is not
        evidence of anything on this one."""
        _create(store, "L1", account_id="222")
        store._table().put_item(
            Item={"pk": "account#111", "kind": "account", "current_lease_id": "L1", "generation": 1}
        )

        assert store.current_lease_for_account("111") is None

    def test_a_lease_with_no_account_id_does_not_match(self, store):
        _create(store, "L1")
        store._table().put_item(
            Item={"pk": "account#111", "kind": "account", "current_lease_id": "L1", "generation": 1}
        )

        assert store.current_lease_for_account("111") is None

    @pytest.mark.parametrize("failing", ["account#111", "lease#L1"])
    def test_current_lease_for_account_raises_on_read_error(self, store, failing):
        """An error is never None: None means "no lease" and would open the gate."""
        _create(store, "L1", account_id="111")
        store.point_account("111", "L1", expected_generation=None)
        table = store._table()
        with patch.object(store, "_table", return_value=_FlakyTable(table, failing)):
            with pytest.raises(ClientError):
                store.current_lease_for_account("111")

    def test_uses_the_resource_it_is_given(self, store):
        import boto3

        _create(store, "L1", account_id="111")
        store.point_account("111", "L1", expected_generation=None)
        resource = boto3.resource("dynamodb", region_name="us-east-1")

        assert store.current_lease_for_account("111", dynamodb_resource=resource)["lease_id"] == "L1"


class _FlakyTable:
    """Delegates to a real table but fails GetItem for one key."""

    def __init__(self, table, failing_pk):
        self._table = table
        self._failing = failing_pk

    def get_item(self, **kwargs):
        if kwargs["Key"]["pk"] == self._failing:
            raise ClientError({"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "x"}}, "GetItem")
        return self._table.get_item(**kwargs)

    def __getattr__(self, name):
        return getattr(self._table, name)


class TestReadsAreConsistent:
    def test_every_point_read_passes_consistent_read(self, store):
        _create(store, "L1", account_id="111")
        store.point_account("111", "L1", expected_generation=None)
        real_table = store._table()
        calls = []

        class Spy:
            def get_item(self, **kwargs):
                calls.append(kwargs)
                return real_table.get_item(**kwargs)

            def __getattr__(self, name):
                return getattr(real_table, name)

        with patch.object(store, "_table", return_value=Spy()):
            store.get_lease("L1")
            store.get_holder("alice@example.com")
            store.get_idempotency("alice@example.com", "key-L1")
            store.get_account_pointer("111")
            store.current_lease_for_account("111")

        assert len(calls) == 6  # current_lease_for_account reads twice
        assert all(call.get("ConsistentRead") is True for call in calls), calls

    def test_gsi_queries_never_pass_consistent_read(self, store):
        real_table = store._table()
        calls = []

        class Spy:
            def query(self, **kwargs):
                calls.append(kwargs)
                return real_table.query(**kwargs)

            def __getattr__(self, name):
                return getattr(real_table, name)

        with patch.object(store, "_table", return_value=Spy()):
            store.leases_by_status("active")
            store.leases_with_pending_notices()
            store.lease_id_for_isb("ISB-1")
            store.list_leases_page()

        assert {call["IndexName"] for call in calls} == {
            "kind-status-index",
            "pending-notice-index",
            "isb-lease-index",
            "kind-created-index",
        }
        assert all("ConsistentRead" not in call for call in calls), calls


class TestBlankKeysFailLoudly:
    """moto (and a miswired caller) returns "no item" for a None key: that
    would read as "no lease" and fail OPEN at the gate."""

    @pytest.mark.parametrize(
        "call",
        [
            lambda s: s.get_lease(""),
            lambda s: s.get_lease(None),
            lambda s: s.current_lease_for_account(""),
            lambda s: s.get_account_pointer(None),
            lambda s: s.get_holder(""),
            lambda s: s.get_idempotency("a@example.com", ""),
            lambda s: s.get_idempotency("", "k"),
            lambda s: s.point_account("", "L1", expected_generation=None),
            lambda s: s.lease_id_for_isb(""),
            lambda s: s.claim("", from_statuses={"requested"}, to_status="active", set_fields={}),
        ],
    )
    def test_blank_ids_raise_value_error(self, store, call):
        with pytest.raises(ValueError):
            call(store)


class TestIdempotency:
    def test_ignores_a_record_whose_ttl_has_passed(self, store):
        """DynamoDB's TTL deletion lags by up to days; the record is dead at its ttl."""
        _create(store, "L1")
        now = datetime.now(UTC).timestamp()

        assert store.get_idempotency("alice@example.com", "key-L1", now=now) is not None
        assert store.get_idempotency("alice@example.com", "key-L1", now=now + 8 * 86400) is None

    def test_a_missing_record_is_none(self, store):
        assert store.get_idempotency("alice@example.com", "nope") is None

    def test_idempotency_record_survives_reservation_release_and_later_leases(self, store):
        """F4: the reservation is released on finish, and the holder can take a
        later lease, but a retry of the FIRST request still finds its record."""
        _create(store, "L1", key="first", fingerprint="fpA")
        store.finish("L1", from_statuses={"requested"}, to_status="failed", end_reason="provisioning_failed")
        _create(store, "L2", key="second", fingerprint="fpB")
        store.finish("L2", from_statuses={"requested"}, to_status="ended", end_reason="expired")
        _create(store, "L3", key="third", fingerprint="fpC")

        first = store.get_idempotency("alice@example.com", "first")
        assert first["lease_id"] == "L1"
        assert first["fingerprint"] == "fpA"
        assert store.get_idempotency("alice@example.com", "second")["lease_id"] == "L2"
        holder = store.get_holder("alice@example.com")
        assert holder["open_lease_id"] == "L3"
        assert holder["idempotency_key"] == "third"


class TestClaimAndSetFields:
    def test_claim_moves_status_and_sets_fields(self, store):
        _create(store, "L1")

        assert store.claim(
            "L1",
            from_statuses={"requested"},
            to_status="provisioning",
            set_fields={"provision_attempt_id": "att-1", "provision_attempted_at": "2026-10-01T00:01:00+00:00"},
        )

        lease = store.get_lease("L1")
        assert lease["status"] == "provisioning"
        assert lease["provision_attempt_id"] == "att-1"

    def test_claim_returns_false_when_the_status_is_wrong(self, store):
        _create(store, "L1")

        assert not store.claim("L1", from_statuses={"active"}, to_status="frozen", set_fields={})
        assert store.get_lease("L1")["status"] == "requested"

    def test_claim_returns_false_for_a_missing_lease_and_creates_nothing(self, store):
        assert not store.claim("NOPE", from_statuses={"requested"}, to_status="active", set_fields={})
        assert store.get_lease("NOPE") is None

    def test_claim_honours_an_extra_condition_with_its_own_values(self, store):
        _create(store, "L1", expires_at="2026-10-02T00:00:00+00:00")

        assert not store.claim(
            "L1",
            from_statuses={"requested"},
            to_status="active",
            set_fields={},
            extra_condition="expires_at > :limit",
            values={":limit": "2026-12-01T00:00:00+00:00"},
        )
        assert store.claim(
            "L1",
            from_statuses={"requested"},
            to_status="active",
            set_fields={},
            extra_condition="expires_at < :limit",
            values={":limit": "2026-12-01T00:00:00+00:00"},
        )

    def test_extra_condition_may_name_reserved_words_through_names(self, store):
        _create(store, "L1")

        assert store.claim(
            "L1",
            from_statuses={"requested"},
            to_status="active",
            set_fields={},
            extra_condition="attribute_not_exists(#e)",
            names={"#e": "extension"},
        )

    @pytest.mark.parametrize("terminal", ["ended", "failed"])
    def test_claim_refuses_to_move_a_lease_into_a_terminal_status(self, store, terminal):
        """Ending a lease is only ever `finish`: a claim into a terminal status
        would strand the holder's reservation and never arm the terminal notice."""
        _create(store, "L3")

        with pytest.raises(ValueError):
            store.claim("L3", from_statuses={"requested"}, to_status=terminal, set_fields={})

        assert store.get_lease("L3")["status"] == "requested"
        assert store.get_holder("alice@example.com")["open_lease_id"] == "L3"

    def test_claim_refuses_to_reopen_a_terminal_lease_while_a_newer_one_holds_the_reservation(self, store):
        _create(store, "L1", key="k1")
        store.finish("L1", from_statuses={"requested"}, to_status="ended", end_reason="expired")
        _create(store, "L2", key="k2")

        with pytest.raises(ValueError):
            store.claim("L1", from_statuses={"ended"}, to_status="active", set_fields={})

        assert store.get_lease("L1")["status"] == "ended"
        assert store.get_holder("alice@example.com")["open_lease_id"] == "L2"
        assert store.leases_by_status("active")[0] == []

    @pytest.mark.parametrize("terminal", ["ended", "failed"])
    def test_claim_refuses_a_terminal_status_among_from_statuses(self, store, terminal):
        _create(store, "L1")
        with pytest.raises(ValueError):
            store.claim("L1", from_statuses={"requested", terminal}, to_status="active", set_fields={})

    def test_claim_either_refuses_or_only_moves_open_to_open_for_every_status_pair(self, store):
        """Property-style, exhaustive over the 7x7 status pairs: a claim never
        leaves, enters or rewrites a terminal status."""
        for from_status in sorted(store.STATUSES):
            for to_status in sorted(store.STATUSES):
                lease_id = f"P-{from_status}-{to_status}"
                store._table().put_item(
                    Item={"pk": f"lease#{lease_id}", "kind": "lease", "lease_id": lease_id, "status": from_status}
                )
                both_open = from_status in store.OPEN_STATUSES and to_status in store.OPEN_STATUSES
                if both_open:
                    assert store.claim(lease_id, from_statuses={from_status}, to_status=to_status, set_fields={})
                    assert store.get_lease(lease_id)["status"] == to_status
                else:
                    with pytest.raises(ValueError):
                        store.claim(lease_id, from_statuses={from_status}, to_status=to_status, set_fields={})
                    assert store.get_lease(lease_id)["status"] == from_status

    def test_claim_cannot_overwrite_identity_fields(self, store):
        _create(store, "L1")
        for forbidden in ("pk", "lease_id", "kind", "status", "holder_email"):
            with pytest.raises(ValueError):
                store.claim("L1", from_statuses={"requested"}, to_status="active", set_fields={forbidden: "x"})

    def test_caller_values_cannot_shadow_the_stores_placeholders(self, store):
        _create(store, "L1")
        with pytest.raises(ValueError):
            store.claim(
                "L1",
                from_statuses={"requested"},
                to_status="active",
                set_fields={},
                values={":_to": "x"},
            )

    def test_set_fields_sets_dotted_paths_and_removes_on_none(self, store):
        _create(store, "L1", jira_ref="KSPM-1", extension={"status": "pending", "attempts": 0})

        assert store.set_fields("L1", {"extension.status": "confirmed", "jira_ref": None, "account_name": "acct"})

        lease = store.get_lease("L1")
        assert lease["extension"] == {"status": "confirmed", "attempts": 0}
        assert "jira_ref" not in lease
        assert lease["account_name"] == "acct"

    def test_set_fields_condition_failure_returns_false(self, store):
        _create(store, "L1")

        assert not store.set_fields(
            "L1", {"account_id": "111"}, condition="attribute_exists(#a)", names={"#a": "account_id"}
        )
        assert "account_id" not in store.get_lease("L1")

    def test_account_id_is_write_once_through_a_condition(self, store):
        """H1: account_id is set on attribute_not_exists(account_id) and never changes."""
        _create(store, "L1")
        guard = {"condition": "attribute_not_exists(account_id)"}

        assert store.set_fields("L1", {"account_id": "111", "isb_lease_id": "ISB-1"}, **guard)
        assert not store.set_fields("L1", {"account_id": "222"}, **guard)

        assert store.get_lease("L1")["account_id"] == "111"

    def test_account_id_cannot_be_overwritten_even_without_a_condition(self, store):
        """H1 enforced in the store, not by caller discipline: a DIFFERENT value is REFUSED (False, nothing of the
        update lands), never silently ignored while the call reports success (RG-7)."""
        _create(store, "L1")
        assert store.set_fields("L1", {"account_id": "111", "account_name": "first"})

        assert store.set_fields("L1", {"account_id": "222", "account_name": "second"}) is False
        assert (
            store.claim("L1", from_statuses={"requested"}, to_status="active", set_fields={"account_id": "333"})
            is False
        )

        lease = store.get_lease("L1")
        assert lease["account_id"] == "111"
        assert lease["account_name"] == "first"
        assert lease["status"] == "requested"

    def test_the_same_account_id_again_is_an_idempotent_no_op(self, store):
        _create(store, "L1")
        assert store.set_fields("L1", {"account_id": "111"})

        assert store.set_fields("L1", {"account_id": "111", "account_name": "again"}) is True
        assert store.claim("L1", from_statuses={"requested"}, to_status="active", set_fields={"account_id": "111"})

        lease = store.get_lease("L1")
        assert (lease["account_id"], lease["account_name"], lease["status"]) == ("111", "again", "active")

    def test_account_id_cannot_be_removed_by_a_none_value(self, store):
        """Final review I-1: None turns into REMOVE for every other field; for a write-once one it is refused."""
        _create(store, "L1")
        assert store.set_fields("L1", {"account_id": "111"})

        with pytest.raises(ValueError, match="account_id"):
            store.set_fields("L1", {"account_id": None})
        with pytest.raises(ValueError, match="account_id"):
            store.claim("L1", from_statuses={"requested"}, to_status="active", set_fields={"account_id": None})

        lease = store.get_lease("L1")
        assert lease["account_id"] == "111"
        assert lease["status"] == "requested"

    def test_holder_email_cannot_be_rewritten(self, store):
        _create(store, "L1")
        with pytest.raises(ValueError):
            store.set_fields("L1", {"holder_email": "mallory@example.com"})
        assert store.get_lease("L1")["holder_email"] == "alice@example.com"

    def test_set_fields_on_a_missing_lease_creates_nothing(self, store):
        assert not store.set_fields("NOPE", {"x": "y"})
        assert store.get_lease("NOPE") is None


class TestMoreImmutableFields:
    """Gap review A m1: ``isb_lease_id`` is write-once beside ``account_id``; ``end_reason`` is the store's own."""

    def test_isb_lease_id_cannot_be_rewritten_or_removed(self, store):
        _create(store, "L1")
        assert store.set_fields("L1", {"isb_lease_id": "ISB-1"})

        assert store.set_fields("L1", {"isb_lease_id": "ISB-2"}) is False
        assert store.set_fields("L1", {"isb_lease_id": "ISB-1"}) is True
        with pytest.raises(ValueError):
            store.set_fields("L1", {"isb_lease_id": None})
        assert store.get_lease("L1")["isb_lease_id"] == "ISB-1"

    def test_end_reason_is_written_only_by_finish(self, store):
        _create(store, "L1")
        with pytest.raises(ValueError):
            store.set_fields("L1", {"end_reason": "admin"})


class TestNotices:
    NOW = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)

    def test_claim_notice_expired_claim_is_reclaimable_sent_is_not(self, store):
        _create(store, "L1")

        assert store.claim_notice("L1", "ready", now=self.NOW) is True
        # A live claim blocks a second claimant.
        assert store.claim_notice("L1", "ready", now=self.NOW + timedelta(minutes=9)) is False
        # An expired claim (older than 10 minutes) is reclaimable, and counts the attempt.
        assert store.claim_notice("L1", "ready", now=self.NOW + timedelta(minutes=11)) is True
        assert store.get_lease("L1")["notices"]["ready"]["attempts"] == 2

        store.mark_notice_sent("L1", "ready")
        # A sent notice is never reclaimed, however old.
        assert store.claim_notice("L1", "ready", now=self.NOW + timedelta(days=3)) is False
        assert store.get_lease("L1")["notices"]["ready"]["state"] == "sent"

    def test_a_claim_records_state_time_and_attempts_and_marks_the_lease_pending(self, store):
        _create(store, "L1")

        store.claim_notice("L1", "spend", now=self.NOW)

        lease = store.get_lease("L1")
        assert lease["notices"]["spend"]["state"] == "claimed"
        assert lease["notices"]["spend"]["claimed_at"] == "2026-10-01T12:00:00.000000+00:00"
        assert lease["notices"]["spend"]["attempts"] == 1
        assert lease["pending_notice"] == "1"

    def test_notices_are_independent_by_name(self, store):
        _create(store, "L1")

        assert store.claim_notice("L1", "ready", now=self.NOW)
        assert store.claim_notice("L1", "ops_frozen", now=self.NOW)

    def test_claim_works_when_the_notices_map_is_missing(self, store):
        """A lease written by another path may lack the map; DynamoDB rejects
        `SET notices.x` on an absent parent."""
        store._table().put_item(
            Item={
                "pk": "lease#L9",
                "kind": "lease",
                "lease_id": "L9",
                "status": "active",
                "created_at": "2026-10-01T00:00:00+00:00",
            }
        )

        assert store.claim_notice("L9", "ready", now=self.NOW) is True

    def test_claim_notice_on_a_missing_lease_creates_nothing(self, store):
        assert store.claim_notice("NOPE", "ready", now=self.NOW) is False
        assert store.get_lease("NOPE") is None

    def test_marking_an_unclaimed_notice_sent_raises(self, store):
        _create(store, "L1")
        with pytest.raises(store.NoticeNotClaimed):
            store.mark_notice_sent("L1", "ready")

    def test_clear_pending_notice_only_when_every_due_notice_is_sent(self, store):
        _create(store, "L1")
        store.claim_notice("L1", "ready", now=self.NOW)
        store.claim_notice("L1", "spend", now=self.NOW)
        store.mark_notice_sent("L1", "ready")

        assert store.clear_pending_notice_if_all_sent("L1", {"ready", "spend"}) is False
        assert store.get_lease("L1")["pending_notice"] == "1"

        store.mark_notice_sent("L1", "spend")

        assert store.clear_pending_notice_if_all_sent("L1", {"ready", "spend"}) is True
        assert "pending_notice" not in store.get_lease("L1")

    def test_a_due_notice_that_was_never_claimed_blocks_the_clear(self, store):
        _create(store, "L1")
        store.claim_notice("L1", "ready", now=self.NOW)
        store.mark_notice_sent("L1", "ready")

        assert store.clear_pending_notice_if_all_sent("L1", {"ready", "ended"}) is False

    def test_an_empty_due_set_clears_unconditionally(self, store):
        _create(store, "L1")
        store.claim_notice("L1", "ready", now=self.NOW)

        assert store.clear_pending_notice_if_all_sent("L1", set()) is True
        assert "pending_notice" not in store.get_lease("L1")

    def test_leases_with_pending_notices_includes_terminal_leases(self, store):
        _create(store, "L1", email="a@example.com")
        _create(store, "L2", email="b@example.com")
        store.finish("L2", from_statuses={"requested"}, to_status="failed", end_reason="pool_empty")

        found, cursor = store.leases_with_pending_notices()

        assert [lease["lease_id"] for lease in found] == ["L2"]
        assert cursor is None


class TestAbandonedNotices:
    NOW = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)

    def test_an_abandoned_notice_is_settled_never_reclaimed_and_stops_pending(self, store):
        _create(store, "L1")
        assert store.claim_notice("L1", "ready", now=self.NOW) is True

        store.mark_notice_abandoned("L1", "ready")

        assert store.get_lease("L1")["notices"]["ready"]["state"] == "abandoned"
        assert store.claim_notice("L1", "ready", now=self.NOW + timedelta(days=3)) is False
        assert store.clear_pending_notice_if_all_sent("L1", {"ready"}) is True
        assert "pending_notice" not in store.get_lease("L1")

    def test_a_notice_that_is_not_claimed_or_already_sent_cannot_be_abandoned(self, store):
        _create(store, "L1")
        with pytest.raises(store.NoticeNotClaimed):
            store.mark_notice_abandoned("L1", "ready")  # never claimed
        store.claim_notice("L1", "ready", now=self.NOW)
        store.mark_notice_sent("L1", "ready")

        with pytest.raises(store.NoticeNotClaimed):
            store.mark_notice_abandoned("L1", "ready")  # a sent notice is never abandoned

        assert store.get_lease("L1")["notices"]["ready"]["state"] == "sent"

    def test_pending_waits_for_a_claimed_notice_beside_an_abandoned_one(self, store):
        _create(store, "L1")
        store.claim_notice("L1", "ready", now=self.NOW)
        store.mark_notice_abandoned("L1", "ready")
        store.claim_notice("L1", "spend", now=self.NOW)

        assert store.clear_pending_notice_if_all_sent("L1", {"ready", "spend"}) is False


class TestIndexReads:
    def test_leases_by_status_locates_only_that_status(self, store):
        _create(store, "L1", email="a@example.com")
        _create(store, "L2", email="b@example.com")
        store.claim("L2", from_statuses={"requested"}, to_status="active", set_fields={})

        found, cursor = store.leases_by_status("active")

        assert [lease["lease_id"] for lease in found] == ["L2"]
        assert cursor is None

    def test_leases_by_status_pages_with_the_native_cursor(self, store):
        for n in range(3):
            _create(store, f"L{n}", email=f"u{n}@example.com")

        seen, cursor = [], None
        while True:
            page, cursor = store.leases_by_status("requested", limit=2, start_key=cursor)
            seen += [lease["lease_id"] for lease in page]
            if cursor is None:
                break

        assert sorted(seen) == ["L0", "L1", "L2"]

    def test_lease_id_for_isb(self, store):
        _create(store, "L1")
        store.set_fields("L1", {"isb_lease_id": "ISB-9"})

        assert store.lease_id_for_isb("ISB-9") == "L1"
        assert store.lease_id_for_isb("ISB-UNKNOWN") is None

    def test_list_leases_page_global_newest_first_across_statuses_and_pages(self, store):
        """F7: one global newest-first order across every status, each lease
        exactly once, however the pages cut it."""
        statuses = ["requested", "active", "ended", "frozen", "failed", "active", "requested"]
        expected = []
        for n, status in enumerate(statuses):
            created = f"2026-10-0{n + 1}T00:00:00+00:00"
            _create(store, f"L{n}", email=f"u{n}@example.com", created_at=created)
            if status != "requested":
                to_status = status
                if status in store.TERMINAL_STATUSES:
                    store.finish(f"L{n}", from_statuses={"requested"}, to_status=to_status, end_reason="admin")
                else:
                    store.claim(f"L{n}", from_statuses={"requested"}, to_status=to_status, set_fields={})
            expected.append(f"L{n}")
        # Non-lease rows share the table and must never appear in the listing.
        store.point_account("111", "L0", expected_generation=None)

        seen, cursor, pages = [], None, 0
        while True:
            page, cursor = store.list_leases_page(limit=3, start_key=cursor)
            pages += 1
            seen += [lease["lease_id"] for lease in page]
            if cursor is None:
                break

        assert seen == list(reversed(expected))
        assert pages >= 3


class TestSource:
    def test_dropped_fields_and_flat_notice_markers_are_absent(self):
        """Rulings 12 and 24: no activation_owner, no flat notice_*_at fields."""
        text = SRC.read_text()
        assert "activation_owner" not in text
        import re

        assert not re.search(r"notice_\w+_at", text)

    def test_the_store_documents_its_use_of_cancellation_reasons(self):
        assert "CancellationReasons" in SRC.read_text()

    def test_no_table_scan(self):
        assert ".scan(" not in SRC.read_text()


def _cancelled(*codes):
    """A real-shaped ``TransactionCanceledException`` with positional reasons."""
    return ClientError(
        {
            "Error": {"Code": "TransactionCanceledException", "Message": "Transaction cancelled"},
            "CancellationReasons": [{"Code": code} for code in codes],
        },
        "TransactWriteItems",
    )


class TestContendedCreate:
    """Real DynamoDB cancels the LOSER of two simultaneous transactions on the
    same items with ``TransactionConflict`` (or a throttle), not
    ``ConditionalCheckFailed``. The moto fixture serialises transactions and can
    never produce that, so the cancellation is injected here."""

    @pytest.fixture
    def contended(self, store, monkeypatch):
        outcome: dict = {}

        class Client:
            def __init__(self, real):
                self._real = real

            def transact_write_items(self, **kwargs):
                raise outcome["error"]

            def __getattr__(self, name):
                return getattr(self._real, name)

        real = store._client()
        monkeypatch.setattr(store, "_client", lambda: Client(real))
        return outcome

    @pytest.mark.parametrize("code", ["TransactionConflict", "ProvisionedThroughputExceeded", "ThrottlingError"])
    def test_a_contended_transaction_is_a_retryable_race_not_a_refusal(self, store, contended, code):
        contended["error"] = _cancelled(code, code, "None")

        with pytest.raises(store.TransactionConflict):
            _create(store, "L1", email="alice@example.com", key="k1")

        assert store.get_lease("L1") is None

    def test_a_transaction_conflict_is_in_the_reservation_family(self, store):
        assert issubclass(store.TransactionConflict, store.ReservationTaken)
        assert not issubclass(store.TransactionConflict, store.IdempotencyKeyTaken)

    def test_a_failed_condition_still_wins_over_a_contended_sibling(self, store, contended):
        """The holder's condition failing is a decided refusal even if another item conflicted."""
        contended["error"] = _cancelled("TransactionConflict", "ConditionalCheckFailed", "None")

        with pytest.raises(store.ReservationTaken) as raised:
            _create(store, "L1", email="alice@example.com", key="k1")

        assert not isinstance(raised.value, store.TransactionConflict)

    def test_an_unrelated_cancellation_is_still_raised_raw(self, store, contended):
        contended["error"] = _cancelled("ValidationError", "None", "None")

        with pytest.raises(ClientError):
            _create(store, "L1", email="alice@example.com", key="k1")

    def test_a_cancellation_without_reasons_is_still_raised_raw(self, store, contended):
        contended["error"] = ClientError(
            {"Error": {"Code": "TransactionCanceledException", "Message": "x"}}, "TransactWriteItems"
        )

        with pytest.raises(ClientError):
            _create(store, "L1", email="alice@example.com", key="k1")


class TestAlertClaims:
    """``claim_alert``: the per-lease, per-kind hourly dedupe for alerts a 15-minute pass would repeat."""

    NOW = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)

    def test_one_alert_per_window_per_kind(self, store):
        _create(store, "L1")

        assert store.claim_alert("L1", "unknown_status", now=self.NOW) is True
        assert store.claim_alert("L1", "unknown_status", now=self.NOW + timedelta(minutes=59)) is False
        assert store.claim_alert("L1", "isb_not_found", now=self.NOW + timedelta(minutes=1)) is True  # other kind
        assert store.claim_alert("L1", "unknown_status", now=self.NOW + timedelta(minutes=61)) is True

    def test_a_missing_lease_never_claims(self, store):
        assert store.claim_alert("NOPE", "unknown_status", now=self.NOW) is False

    def test_a_bad_kind_or_naive_time_is_a_programming_error(self, store):
        _create(store, "L1")
        with pytest.raises(ValueError):
            store.claim_alert("L1", "not an identifier", now=self.NOW)
        with pytest.raises(ValueError):
            store.claim_alert("L1", "unknown_status", now=datetime(2026, 10, 1, 12, 0))

    def test_the_claim_never_touches_the_status_or_the_notices(self, store):
        _create(store, "L1")
        before = store.get_lease("L1")

        store.claim_alert("L1", "unknown_status", now=self.NOW)

        after = store.get_lease("L1")
        assert after["status"] == before["status"] and after["notices"] == before["notices"]


class TestIsbAvailabilityMarker:
    """The revoke side's signal that its ISB client cannot be built (final review I-3): the api Lambda cannot
    build that client itself (the ExternalId is in SSM, readable only by the revoke role), so it reads this."""

    NOW = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)
    WINDOW = timedelta(minutes=30)

    def test_nothing_is_marked_until_a_failure_is_noted(self, store):
        assert store.isb_unavailable_recently(now=self.NOW, window=self.WINDOW) is False

    def test_a_noted_failure_counts_for_the_window_and_then_lapses(self, store):
        store.note_isb_unavailable(now=self.NOW)

        assert store.isb_unavailable_recently(now=self.NOW + timedelta(minutes=29), window=self.WINDOW) is True
        assert store.isb_unavailable_recently(now=self.NOW + timedelta(minutes=31), window=self.WINDOW) is False

    def test_a_fresh_note_extends_it(self, store):
        store.note_isb_unavailable(now=self.NOW)
        store.note_isb_unavailable(now=self.NOW + timedelta(minutes=20))

        assert store.isb_unavailable_recently(now=self.NOW + timedelta(minutes=45), window=self.WINDOW) is True

    def test_the_alert_may_be_sent_once_an_hour_across_every_caller(self, store):
        assert store.note_isb_unavailable(now=self.NOW) is True
        assert store.note_isb_unavailable(now=self.NOW + timedelta(minutes=15)) is False
        assert store.note_isb_unavailable(now=self.NOW + timedelta(minutes=59)) is False
        assert store.note_isb_unavailable(now=self.NOW + timedelta(minutes=61)) is True

    def test_clearing_ends_the_refusal_at_once_but_keeps_the_hourly_alert_claim(self, store):
        """Re-review N-1: a flap (cleared, then failing again) must not alert again inside the hour."""
        store.note_isb_unavailable(now=self.NOW)

        assert store.clear_isb_unavailable() is True

        assert store.isb_unavailable_recently(now=self.NOW, window=self.WINDOW) is False
        assert store.note_isb_unavailable(now=self.NOW + timedelta(minutes=1)) is False
        assert store.isb_unavailable_recently(now=self.NOW + timedelta(minutes=1), window=self.WINDOW) is True
        assert store.note_isb_unavailable(now=self.NOW + timedelta(minutes=61)) is True

    def test_clearing_before_anything_was_noted_is_harmless_and_creates_nothing(self, store):
        assert store.clear_isb_unavailable() is False

        assert store.isb_unavailable_recently(now=self.NOW, window=self.WINDOW) is False
        assert store._table().scan()["Items"] == []

    def test_the_marker_is_no_lease_and_no_index_row(self, store):
        store.note_isb_unavailable(now=self.NOW)

        for status in sorted(store.STATUSES):
            assert store.leases_by_status(status)[0] == []
        assert store.leases_with_pending_notices()[0] == []

    def test_a_naive_time_is_a_programming_error(self, store):
        with pytest.raises(ValueError):
            store.note_isb_unavailable(now=datetime(2026, 10, 1, 12, 0))
