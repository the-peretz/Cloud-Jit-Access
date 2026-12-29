"""Clearing a frozen entitlement: one conditional, audited transaction.

Every refusal below asserts that the freeze (and the baseline) survived, so
a condition that stops working fails a test rather than passing silently.
"""

from datetime import timedelta
from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError
from src.github_jit.entitlement_store import (
    BaselineConflict,
    GrantStillInForce,
    StaleGeneration,
    StaleObservation,
)
from src.github_jit.models import DirectBaseline, ManagedGrant, OperationLifecycleState, ProviderOutcome

from tests.github_jit.test_reconcile import (
    ENTITLEMENT_TABLE,
    KEY,
    NOW,
    _grant_pending_with_lease,
    _land_grant,
    _raw_operation,
    _resolved_operation,
    dynamodb,  # noqa: F401 -- a pytest fixture, used by injection
    entitlements,  # noqa: F401 -- a pytest fixture, used by injection
)


def _baseline(role, observed_at):
    return DirectBaseline(
        state=DirectBaseline.State.ABSENT if role is None else DirectBaseline.State.PRESENT,
        direct_role=role,
        source=DirectBaseline.Source.PERMISSION_SOURCES,
        observed_at=observed_at,
        evidence_ref="evidence://github/permission-sources",
    )


#: When GitHub is read in these tests: after every setup write, before the
#: unfreeze at NOW + 1h.
LATER = NOW + timedelta(minutes=59)


def _seen(role="read", at=LATER):
    return _baseline(role, at)


def _unknown_baseline():
    return DirectBaseline(
        state=DirectBaseline.State.UNKNOWN,
        direct_role=None,
        source=None,
        observed_at=NOW,
        evidence_ref=None,
        reason="x",
    )


def _frozen(entitlements, role="read"):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    stored = _baseline(role, NOW - timedelta(days=1))
    entitlements.save_first_baseline(KEY, stored, now=NOW)
    resolved = _resolved_operation(entitlements)
    operation = entitlements.freeze_entitlement(
        KEY, expected_generation=resolved.generation, now=NOW, reason="pre_write_state_drifted"
    )
    return operation, stored


def _clear(entitlements, operation, stored, observed, **overrides):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    arguments = {
        "operation": operation,
        "stored_baseline": stored,
        "observed_baseline": observed,
        "unfreeze_id": "u1",
        "actor": "arn:test",
        "reason": "ticket 1",
        "now": NOW + timedelta(hours=1),
    }
    return entitlements.unfreeze_entitlement(KEY, **{**arguments, **overrides})


def _row(dynamodb, sk):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    response = dynamodb.get_item(
        TableName=ENTITLEMENT_TABLE, Key={"pk": {"S": f"ENT#{KEY}"}, "sk": {"S": sk}}, ConsistentRead=True
    )
    return response.get("Item", {})


def _assert_still_frozen(entitlements, dynamodb, *, audit_id="u1"):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    assert entitlements.read_operation_for_action(KEY).frozen is True
    assert entitlements.read_baseline_for_action(KEY).direct_role == "read"
    assert _row(dynamodb, f"UNFREEZE#{audit_id}") == {}


def test_the_freeze_reason_and_time_are_readable(entitlements):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    operation, _ = _frozen(entitlements)
    assert operation.frozen_reason == "pre_write_state_drifted"
    assert operation.frozen_at == NOW


def test_unfreeze_with_the_same_role_keeps_the_baseline_row(entitlements, dynamodb):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    operation, stored = _frozen(entitlements, "read")
    before = _row(dynamodb, "BASELINE")
    cleared = _clear(entitlements, operation, stored, _baseline("read", NOW + timedelta(hours=1)))
    assert cleared.frozen is False
    assert cleared.generation == operation.generation
    assert cleared.updated_at == operation.updated_at
    assert _row(dynamodb, "BASELINE") == before
    raw = _raw_operation(dynamodb)
    assert raw["unfrozen_by"] == {"S": "arn:test"}
    assert raw["frozen_reason"] == {"S": "pre_write_state_drifted"}


@pytest.mark.parametrize("live", ["write", None])
def test_unfreeze_with_another_role_replaces_the_baseline_and_audits_both(entitlements, dynamodb, live):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    operation, stored = _frozen(entitlements, "read")
    _clear(entitlements, operation, stored, _baseline(live, NOW + timedelta(hours=1)))
    assert entitlements.read_baseline_for_action(KEY).direct_role == live
    audit = _row(dynamodb, "UNFREEZE#u1")
    assert audit["previous_baseline"]["M"]["baseline_direct_role"] == {"S": "read"}
    observed = {"NULL": True} if live is None else {"S": live}
    assert audit["observed_baseline"]["M"]["baseline_direct_role"] == observed
    assert audit["reason"] == {"S": "ticket 1"}
    assert audit["actor"] == {"S": "arn:test"}
    assert audit["generation"] == {"N": str(operation.generation)}
    assert audit["frozen_reason"] == {"S": "pre_write_state_drifted"}
    assert audit["frozen_at"] == _raw_operation(dynamodb)["frozen_at"]


def test_a_new_grant_is_admitted_after_unfreeze(entitlements):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    operation, stored = _frozen(entitlements)
    _clear(entitlements, operation, stored, _seen())
    begun = entitlements.begin_operation(
        KEY, operation_id="op_grant-2", nonce="grant-2", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    assert begun.created is True


def test_a_revoke_that_started_after_the_read_wins(entitlements, dynamodb):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    operation, stored = _frozen(entitlements)
    entitlements.begin_operation(
        KEY, operation_id="op_r", nonce="r", state=OperationLifecycleState.REVOCATION_PENDING, now=NOW
    )
    with pytest.raises(StaleGeneration):
        _clear(entitlements, operation, stored, _seen("write"))
    _assert_still_frozen(entitlements, dynamodb)


def test_an_operation_that_started_and_finished_after_the_read_wins(entitlements, dynamodb):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    """Terminal state, same freeze: only the generation tells them apart."""
    operation, stored = _frozen(entitlements)
    begun = entitlements.begin_operation(
        KEY, operation_id="op_r", nonce="r", state=OperationLifecycleState.REVOCATION_PENDING, now=NOW
    ).operation
    entitlements.advance_generation(
        KEY,
        operation_id=begun.operation_id,
        expected_generation=begun.generation,
        state=OperationLifecycleState.FAILED,
        outcome=ProviderOutcome.DEFINITE_REJECTION,
        now=NOW,
    )
    with pytest.raises(StaleGeneration):
        _clear(entitlements, operation, stored, _seen("write"))
    _assert_still_frozen(entitlements, dynamodb)


def test_a_second_freeze_after_the_read_is_not_cleared(entitlements, dynamodb):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    operation, stored = _frozen(entitlements)
    entitlements.freeze_entitlement(
        KEY, expected_generation=operation.generation, now=NOW + timedelta(minutes=1), reason="pre_write_state_drifted"
    )
    with pytest.raises(StaleGeneration):
        _clear(entitlements, operation, stored, _seen())
    _assert_still_frozen(entitlements, dynamodb)


@pytest.mark.parametrize(
    "moved",
    [
        pytest.param(_baseline("read", NOW - timedelta(days=9)), id="observed_at"),
        pytest.param(_baseline(None, NOW - timedelta(days=1)), id="state"),
    ],
)
@pytest.mark.parametrize("live", ["write", "same"])
def test_a_baseline_that_moved_after_the_read_is_not_overwritten(entitlements, dynamodb, moved, live):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    """``live="same"`` takes the ConditionCheck branch, ``write`` the Put."""
    operation, _ = _frozen(entitlements)
    observed = _seen(moved.direct_role if live == "same" else "write")
    with pytest.raises(BaselineConflict) as refused:
        _clear(entitlements, operation, moved, observed)
    assert refused.value.stored.direct_role == "read"
    _assert_still_frozen(entitlements, dynamodb)


def test_unfreeze_twice_is_refused(entitlements, dynamodb):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    operation, stored = _frozen(entitlements)
    _clear(entitlements, operation, stored, _seen())
    with pytest.raises(StaleGeneration):
        _clear(entitlements, operation, stored, _seen(), unfreeze_id="u2")
    assert _row(dynamodb, "UNFREEZE#u2") == {}


def test_an_audit_row_is_never_overwritten(entitlements, dynamodb):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    operation, stored = _frozen(entitlements)
    _clear(entitlements, operation, stored, _seen())
    before = _row(dynamodb, "UNFREEZE#u1")
    again = entitlements.freeze_entitlement(
        KEY, expected_generation=operation.generation, now=NOW + timedelta(hours=2), reason="pre_write_state_drifted"
    )
    with pytest.raises(StaleGeneration):
        later = {"now": NOW + timedelta(hours=4), "reason": "ticket 2"}
        _clear(entitlements, again, stored, _seen(at=NOW + timedelta(hours=3)), **later)
    assert _row(dynamodb, "UNFREEZE#u1") == before
    assert entitlements.read_operation_for_action(KEY).frozen is True


def test_an_operation_in_flight_cannot_be_unfrozen(entitlements, dynamodb):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    _, stored = _frozen(entitlements)
    live = entitlements.begin_operation(
        KEY, operation_id="op_r", nonce="r", state=OperationLifecycleState.REVOCATION_PENDING, now=NOW
    ).operation
    with pytest.raises(StaleGeneration):
        _clear(entitlements, live, stored, _seen())
    _assert_still_frozen(entitlements, dynamodb)


@pytest.mark.parametrize("side", ["stored", "observed"])
def test_an_unknown_observation_is_never_stored(entitlements, dynamodb, side):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    operation, stored = _frozen(entitlements)
    pair = {"stored": stored, "observed": _seen(), side: _unknown_baseline()}
    with pytest.raises(ValueError, match="baseline_unresolved"):
        _clear(entitlements, operation, pair["stored"], pair["observed"])
    _assert_still_frozen(entitlements, dynamodb)


def test_a_transaction_conflict_is_not_reported_as_a_refusal(entitlements):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    operation, stored = _frozen(entitlements)
    conflict = ClientError(
        {
            "Error": {"Code": "TransactionCanceledException", "Message": "x"},
            "CancellationReasons": [{"Code": "TransactionConflict"}, {"Code": "None"}, {"Code": "None"}],
        },
        "TransactWriteItems",
    )
    entitlements._client = MagicMock(transact_write_items=MagicMock(side_effect=conflict))
    with pytest.raises(ClientError):
        _clear(entitlements, operation, stored, _seen())


def _live_grant(entitlements, *, expires_at, grant_id="grant-1"):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    """A grant landed through the real path and never revoked."""
    begun = _grant_pending_with_lease(entitlements, lease_expires_at=NOW + timedelta(minutes=5), grant_id=grant_id)
    grant = ManagedGrant(grant_id=grant_id, role="write", granted_at=NOW, expires_at=expires_at, revoked=False)
    _land_grant(entitlements, grant, generation=begun.operation.generation)


def _frozen_beside_a_grant(entitlements, *, expires_at):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    """An overlapping grant drifts: frozen, its operation FAILED, and the
    earlier grant still unrevoked."""
    stored = _baseline("read", NOW - timedelta(days=1))
    entitlements.save_first_baseline(KEY, stored, now=NOW)
    _live_grant(entitlements, expires_at=expires_at)
    resolved = _resolved_operation(entitlements, grant_id="grant-2")
    operation = entitlements.freeze_entitlement(
        KEY, expected_generation=resolved.generation, now=NOW, reason="pre_write_state_drifted"
    )
    return operation, stored


@pytest.mark.parametrize(
    "lifetime",
    [pytest.param(timedelta(hours=8), id="active"), pytest.param(timedelta(minutes=30), id="past_expiry")],
)
def test_a_grant_still_in_force_refuses_the_unfreeze(entitlements, dynamodb, lifetime):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    """The observed role would be the bot's own temporary one."""
    operation, stored = _frozen_beside_a_grant(entitlements, expires_at=NOW + lifetime)
    before = _row(dynamodb, "BASELINE")
    with pytest.raises(GrantStillInForce, match="grant-1"):
        _clear(entitlements, operation, stored, _seen("write"))
    assert _row(dynamodb, "BASELINE") == before
    _assert_still_frozen(entitlements, dynamodb)


def test_unfreeze_works_once_every_grant_is_revoked(entitlements):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    _, stored = _frozen_beside_a_grant(entitlements, expires_at=NOW + timedelta(hours=8))
    begun = entitlements.begin_operation(
        KEY, operation_id="op_r", nonce="r", state=OperationLifecycleState.REVOCATION_PENDING, now=NOW
    ).operation
    revoked = entitlements.revoke_grant(
        KEY, "grant-1", expected_generation=begun.generation, now=NOW, resolve_to=OperationLifecycleState.REVOKED
    )
    cleared = _clear(entitlements, revoked, stored, _seen("write"))
    assert cleared.frozen is False
    assert entitlements.read_baseline_for_action(KEY).direct_role == "write"


@pytest.mark.parametrize(
    "damage",
    [
        pytest.param({"revoked": {"BOOL": True}}, id="missing_fields"),
        pytest.param(
            {
                "revoked": {"S": "false"},
                "grant_id": {"S": "grant-x"},
                "role": {"S": "write"},
                "granted_at": {"S": NOW.isoformat()},
                "expires_at": {"S": NOW.isoformat()},
            },
            id="revoked_not_a_boolean",
        ),
    ],
)
def test_an_unreadable_grant_row_refuses_the_unfreeze(entitlements, dynamodb, damage):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    operation, stored = _frozen(entitlements)
    dynamodb.put_item(TableName=ENTITLEMENT_TABLE, Item={"pk": {"S": f"ENT#{KEY}"}, "sk": {"S": "GRANT#x"}, **damage})
    with pytest.raises(GrantStillInForce):
        _clear(entitlements, operation, stored, _seen("write"))
    _assert_still_frozen(entitlements, dynamodb)


def test_a_grant_that_lands_between_the_grant_read_and_the_write_fails_the_generation(entitlements, dynamodb):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    """Just before the transaction: another operator unfreezes, a grant lands,
    an overlapping one fails and the entitlement freezes again with the same
    ``frozen_at``. State, freeze and baseline then all match what was read, so
    only the generation can refuse.
    """
    operation, stored = _frozen(entitlements)
    real = entitlements._client

    def interleave(**kwargs):
        entitlements._client = real
        _clear(entitlements, operation, stored, _seen(), unfreeze_id="other")
        _live_grant(entitlements, expires_at=NOW + timedelta(hours=8), grant_id="grant-3")
        resolved = _resolved_operation(entitlements, grant_id="grant-2")
        entitlements.freeze_entitlement(
            KEY, expected_generation=resolved.generation, now=NOW, reason="pre_write_state_drifted"
        )
        return real.transact_write_items(**kwargs)

    entitlements._client = MagicMock(transact_write_items=interleave)
    with pytest.raises(StaleGeneration):
        _clear(entitlements, operation, stored, _seen("write"))
    current = entitlements.read_operation_for_action(KEY)
    assert (current.state, current.frozen_at) == (OperationLifecycleState.FAILED, operation.frozen_at)
    assert current.generation > operation.generation
    _assert_still_frozen(entitlements, dynamodb)


def test_a_reading_taken_while_the_grant_was_live_is_refused_after_its_revoke(entitlements, dynamodb):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    """GitHub read, then the grant expires, then the operation is read: every
    other check passes and the temporary ``write`` would become permanent.
    """
    _, stored = _frozen_beside_a_grant(entitlements, expires_at=NOW + timedelta(minutes=30))
    observed = _seen("write", NOW + timedelta(minutes=30))
    revoked_at = NOW + timedelta(minutes=31)
    begun = entitlements.begin_operation(
        KEY, operation_id="op_r", nonce="r", state=OperationLifecycleState.REVOCATION_PENDING, now=revoked_at
    ).operation
    entitlements.revoke_grant(
        KEY, "grant-1", expected_generation=begun.generation, now=revoked_at, resolve_to=OperationLifecycleState.EXPIRED
    )
    operation = entitlements.read_operation_for_action(KEY)
    before = _row(dynamodb, "BASELINE")
    with pytest.raises(StaleObservation):
        _clear(entitlements, operation, stored, observed)
    assert _row(dynamodb, "BASELINE") == before
    _assert_still_frozen(entitlements, dynamodb)


@pytest.mark.parametrize(
    "observed_at",
    [
        pytest.param(NOW - timedelta(seconds=1), id="before_the_last_change"),
        pytest.param(NOW, id="same_instant_as_the_last_change"),
        pytest.param(NOW + timedelta(hours=1, microseconds=1), id="in_the_future"),
    ],
)
def test_an_observation_outside_the_window_is_refused(entitlements, dynamodb, observed_at):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    operation, stored = _frozen(entitlements)
    assert operation.updated_at == NOW
    with pytest.raises(StaleObservation):
        _clear(entitlements, operation, stored, _seen("write", observed_at))
    _assert_still_frozen(entitlements, dynamodb)


def test_an_observation_made_at_now_is_accepted(entitlements):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    operation, stored = _frozen(entitlements)
    assert _clear(entitlements, operation, stored, _seen("write", NOW + timedelta(hours=1))).frozen is False


@pytest.mark.parametrize("blank", [{"actor": " "}, {"reason": ""}])
def test_a_blank_actor_or_reason_is_refused(entitlements, dynamodb, blank):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    operation, stored = _frozen(entitlements)
    with pytest.raises(ValueError, match="actor_and_reason_required"):
        _clear(entitlements, operation, stored, _seen("write"), **blank)
    _assert_still_frozen(entitlements, dynamodb)


def test_a_committed_unfreeze_does_not_depend_on_a_later_read(entitlements):  # noqa: F811 -- pytest fixtures reused from test_reconcile
    operation, stored = _frozen(entitlements)
    read = entitlements.read_operation_for_action
    entitlements.read_operation_for_action = MagicMock(side_effect=RuntimeError("read failed"))
    cleared = _clear(entitlements, operation, stored, _seen("write"))
    assert cleared == read(KEY)
    assert cleared.frozen is False
