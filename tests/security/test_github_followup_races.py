"""F (c): the approval-expiry transaction and the §6.4a approve/deny-vs-
expiry races (plan Task 17; design section 6.4a).

``expire_if_due`` is the F-side half of the same race
``tests/security/test_decision_dispatch.py``'s ``_let_f_win_the_race`` has
been SIMULATING since Task 12 -- this module makes the simulated side real:
one ``TransactWriteItems`` co-committing the cancellation evidence
(``cancellation_payload("approval_expired", ...)``) with
``pending.closed_put(..., condition="expiry")``, contending on the very same
PENDING row an approve/deny decision's own ``dispatch_put_on_approve``/
``closed_put`` co-commit contends on. Whichever transaction commits first
wins; DynamoDB's own conditions -- not a lock this module takes -- decide
which.

``expire_if_due`` reads the row it acts on from the ALREADY-READ
``FollowupState.pending`` (Task 15 CARRY), never a fresh read of its own: a
fresh read here would make the "stale snapshot, real DynamoDB condition"
tests below pass for the wrong reason (a fresh read would just see the
already-approved row and answer ``not_due``, never actually exercising the
transaction's own condition at all).
"""

from __future__ import annotations

import logging
from datetime import timedelta

import pytest
from src.security.evidence import Action
from src.security.github_followup import expire_if_due, read_snapshot, run_followup
from src.security.slack_rendering import DM_TEXT, STATUS_TEXT

from tests.security.test_decision_dispatch import DecisionRefused, _evidence
from tests.security.test_github_followup import INTENT_ID, f  # noqa: F401 -- shared fixture


def _ev(now, **kwargs):
    """PF1: evidence signed just before the click it models."""
    return _evidence(signed_at=now - timedelta(seconds=1), **kwargs)


def _inject_expiry_after_claim(f, monkeypatch):  # noqa: F811 -- `f` is the imported fixture, shadowed per-test by design
    real = f.replay.begin_claim

    def claim_then_expire(key, **kwargs):
        outcome = real(key, **kwargs)
        if key.startswith("DECISION#"):
            assert expire_if_due(read_snapshot(INTENT_ID, f.deps(now=f.deadline)), f.deps(now=f.deadline)) == "expired"
        return outcome

    monkeypatch.setattr(f.replay, "begin_claim", claim_then_expire)


def test_expiry_landing_between_approve_claim_and_commit_wins_and_the_approver_is_released(f, monkeypatch):  # noqa: F811 -- `f` is the imported fixture, shadowed per-test by design
    f.submitted_and_prompted()
    _inject_expiry_after_claim(f, monkeypatch)
    with pytest.raises(DecisionRefused) as refused:
        f.harness.dispatch(_ev(f.deadline - timedelta(seconds=1)), now=f.deadline - timedelta(seconds=1))
    assert refused.value.reason == "approval_expired"
    assert f.authority.read_evidence(INTENT_ID, "decision") is None
    assert f.authority.read_evidence(INTENT_ID, "cancellation")["reason"] == "approval_expired"
    assert f.claim_is_released(f"DECISION#{INTENT_ID}")


def test_approve_first_then_a_stale_expiry_attempt_loses_in_the_transaction(f):  # noqa: F811 -- `f` is the imported fixture, shadowed per-test by design
    """The TRANSACTIONAL loss: F read the row while it was still in approval,
    then the approval committed, then F's expiry transaction ran. Only the
    condition can stop it."""
    f.submitted_and_prompted()
    stale = read_snapshot(INTENT_ID, f.deps(now=f.deadline))
    f.harness.dispatch(_ev(f.deadline - timedelta(seconds=1)), now=f.deadline - timedelta(seconds=1))
    assert expire_if_due(stale, f.deps(now=f.deadline)) == "lost"
    assert f.authority.read_evidence(INTENT_ID, "cancellation") is None
    assert f.authority.read_pending(INTENT_ID)["phase"] == "dispatch"


def test_approve_first_then_a_fresh_expiry_read_is_not_due(f):  # noqa: F811 -- `f` is the imported fixture, shadowed per-test by design
    f.submitted_and_prompted()
    f.harness.dispatch(_ev(f.deadline - timedelta(seconds=1)), now=f.deadline - timedelta(seconds=1))
    assert expire_if_due(read_snapshot(INTENT_ID, f.deps(now=f.deadline)), f.deps(now=f.deadline)) in {
        "lost",
        "not_due",
    }
    assert f.authority.read_evidence(INTENT_ID, "cancellation") is None
    assert f.authority.read_pending(INTENT_ID)["phase"] == "dispatch"


def test_expiry_landing_between_deny_claim_and_commit_wins(f, monkeypatch):  # noqa: F811 -- `f` is the imported fixture, shadowed per-test by design
    f.submitted_and_prompted()
    _inject_expiry_after_claim(f, monkeypatch)
    with pytest.raises(DecisionRefused) as refused:
        f.harness.dispatch(
            _ev(f.deadline + timedelta(seconds=1), action=Action.DENY), now=f.deadline + timedelta(seconds=1)
        )
    assert refused.value.reason == "approval_expired"
    assert f.authority.read_evidence(INTENT_ID, "decision") is None
    assert f.authority.read_evidence(INTENT_ID, "cancellation")["reason"] == "approval_expired"
    assert f.claim_is_released(f"DECISION#{INTENT_ID}")


def test_deny_first_then_expiry_loses(f):  # noqa: F811 -- `f` is the imported fixture, shadowed per-test by design
    f.submitted_and_prompted()
    f.harness.dispatch(
        _ev(f.deadline + timedelta(seconds=1), action=Action.DENY), now=f.deadline + timedelta(seconds=1)
    )
    assert expire_if_due(
        read_snapshot(INTENT_ID, f.deps(now=f.deadline + timedelta(seconds=2))),
        f.deps(now=f.deadline + timedelta(seconds=2)),
    ) in {"lost", "not_due"}
    assert f.authority.read_evidence(INTENT_ID, "cancellation")["reason"] == "denied"


@pytest.mark.parametrize("winner", ["approve", "expiry"])
def test_both_messages_render_the_winners_state(f, monkeypatch, winner):  # noqa: F811 -- `f` is the imported fixture, shadowed per-test by design
    f.submitted_and_prompted()
    if winner == "expiry":
        _inject_expiry_after_claim(f, monkeypatch)
        with pytest.raises(DecisionRefused):
            f.harness.dispatch(_ev(f.deadline - timedelta(seconds=1)), now=f.deadline - timedelta(seconds=1))
    else:
        f.harness.dispatch(_ev(f.deadline - timedelta(seconds=1)), now=f.deadline - timedelta(seconds=1))
    monkeypatch.undo()
    run_followup(INTENT_ID, f.deps(now=f.deadline + timedelta(seconds=5)))
    expected = STATUS_TEXT["expired"] if winner == "expiry" else STATUS_TEXT["approved_dispatching"]
    for ts in (f.confirm_ts, f.approval_ts):
        assert expected in f.last_update_text(ts)


def test_never_a_decision_alongside_an_approval_expired_cancellation(f):  # noqa: F811 -- `f` is the imported fixture, shadowed per-test by design
    """The invariant, over every sequential order above, asserted once more
    on the final state of a run that attempts both."""
    for order in ("approve_first", "expiry_first"):
        f.reset_with_fresh_intent()  # fixture helper: a new intent id, submitted and prompted
        if order == "approve_first":
            f.harness.dispatch(f.ev(f.deadline - timedelta(seconds=1)), now=f.deadline - timedelta(seconds=1))
            expire_if_due(read_snapshot(f.intent_id, f.deps(now=f.deadline)), f.deps(now=f.deadline))
        else:
            expire_if_due(read_snapshot(f.intent_id, f.deps(now=f.deadline)), f.deps(now=f.deadline))
            with pytest.raises(DecisionRefused):
                f.harness.dispatch(f.ev(f.deadline + timedelta(seconds=1)), now=f.deadline + timedelta(seconds=1))
        decision = f.authority.read_evidence(f.intent_id, "decision")
        cancellation = f.authority.read_evidence(f.intent_id, "cancellation")
        expired = cancellation is not None and cancellation["reason"] == "approval_expired"
        assert (decision is not None) != expired, (order, decision, cancellation)


def test_concurrent_approve_and_expiry_commit_exactly_one_best_effort(f):  # noqa: F811 -- `f` is the imported fixture, shadowed per-test by design
    """Best effort (moto's transaction isolation under threads is not a
    DynamoDB guarantee): two threads released by a barrier. The sequential
    tests above are the load-bearing proof."""
    import threading

    f.submitted_and_prompted()
    barrier = threading.Barrier(2)
    errors = []

    def approve():
        barrier.wait()
        try:
            f.harness.dispatch(_ev(f.deadline - timedelta(milliseconds=1)), now=f.deadline - timedelta(milliseconds=1))
        except DecisionRefused as refused:
            errors.append(refused.reason)

    def expire():
        barrier.wait()
        expire_if_due(read_snapshot(INTENT_ID, f.deps(now=f.deadline)), f.deps(now=f.deadline))

    threads = [threading.Thread(target=approve), threading.Thread(target=expire)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    decision = f.authority.read_evidence(INTENT_ID, "decision")
    cancellation = f.authority.read_evidence(INTENT_ID, "cancellation")
    assert (decision is None) != (cancellation is None or cancellation["reason"] != "approval_expired")


# ---------------------------------------------------------------------------
# Beyond the brief: expire_if_due's own unit-level behaviour, isolated from
# the cross-module race harness above (T15 CARRY: reads state.pending, not a
# fresh read; branches on the row itself, never on state.status).
# ---------------------------------------------------------------------------


def test_not_due_before_the_deadline_never_attempts_the_transaction(f, monkeypatch):  # noqa: F811 -- `f` is the imported fixture, shadowed per-test by design
    """A mutant that always attempts the transaction would still return
    ``"lost"`` here (the condition would fail on an untouched row) rather
    than ``"not_due"`` -- so a bare return-value assertion cannot tell the
    two apart. The spy on ``authority_store.transact_write`` is what proves
    this path never even tries."""
    f.submitted_and_prompted()
    state = read_snapshot(INTENT_ID, f.deps(now=f.deadline - timedelta(seconds=1)))

    calls = []
    real_transact_write = f.authority.transact_write
    monkeypatch.setattr(
        f.authority, "transact_write", lambda items: (calls.append(items), real_transact_write(items))[1]
    )

    assert expire_if_due(state, f.deps(now=f.deadline - timedelta(seconds=1))) == "not_due"
    assert not calls


def test_a_dispatch_phase_row_is_not_due_regardless_of_now(f):  # noqa: F811 -- `f` is the imported fixture, shadowed per-test by design
    """Only an ``approval``-phase row is ever a candidate for expiry -- a
    dispatch-phase row (already decided) must never be attempted, however far
    past its (carried-forward, no-longer-binding) approval_deadline ``now``
    is."""
    f.make_approved()
    state = read_snapshot(INTENT_ID, f.deps(now=f.deadline + timedelta(days=1)))
    assert state.pending["phase"] == "dispatch"
    assert expire_if_due(state, f.deps(now=f.deadline + timedelta(days=1))) == "not_due"


def test_a_missing_pending_row_is_not_due():
    """No PENDING row at all (an intent that never reached SUBMIT, or one
    read before ``submitted()``) -- nothing to expire."""
    from src.security.github_followup import FollowupState
    from src.github_jit.decision_status import derive_status, DecisionSnapshot
    from tests.security.test_github_followup import NOW

    snapshot = DecisionSnapshot(submitted=False, decision=None, cancellation=None, operation=None, now=NOW)
    state = FollowupState(
        intent_id="no-pending",
        stored_intent=None,
        decision=None,
        cancellation=None,
        submission=None,
        authorization=None,
        evaluation=None,
        slack_confirmation=None,
        slack_approval=None,
        slack_audit_notice=None,
        pending=None,
        operation=None,
        status=derive_status(snapshot),
        access_ended_at=None,
    )
    assert expire_if_due(state, object()) == "not_due"


def test_a_non_conditional_transact_write_error_propagates(f, monkeypatch):  # noqa: F811 -- `f` is the imported fixture, shadowed per-test by design
    """A throttle, a transport failure -- anything that is NOT a pure
    conditional-check-failed cancellation -- must propagate rather than be
    swallowed as a routine lost race."""
    f.submitted_and_prompted()
    state = read_snapshot(INTENT_ID, f.deps(now=f.deadline))

    from botocore.exceptions import ClientError

    def _raise_throttle(items):
        raise ClientError(
            {"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "x"}}, "TransactWriteItems"
        )

    monkeypatch.setattr(f.authority, "transact_write", _raise_throttle)

    with pytest.raises(ClientError):
        expire_if_due(state, f.deps(now=f.deadline))


def test_a_transaction_conflict_reason_propagates_not_lost(f, monkeypatch):  # noqa: F811 -- `f` is the imported fixture, shadowed per-test by design
    """A genuine concurrent-writer TransactionConflict (not a condition
    DynamoDB evaluated and found false) must not be folded into ``"lost"`` --
    that would tell F its own sweep cleanly lost an adjudicated race when
    DynamoDB never adjudicated anything at all."""
    f.submitted_and_prompted()
    state = read_snapshot(INTENT_ID, f.deps(now=f.deadline))

    from botocore.exceptions import ClientError

    def _raise_conflict(items):
        raise ClientError(
            {
                "Error": {"Code": "TransactionCanceledException", "Message": "x"},
                "CancellationReasons": [{"Code": "None"}, {"Code": "TransactionConflict"}],
            },
            "TransactWriteItems",
        )

    monkeypatch.setattr(f.authority, "transact_write", _raise_conflict)

    with pytest.raises(ClientError):
        expire_if_due(state, f.deps(now=f.deadline))


def test_expiry_lost_logs_the_pinned_token(f, monkeypatch, caplog):  # noqa: F811 -- `f` is the imported fixture, shadowed per-test by design
    f.submitted_and_prompted()
    stale = read_snapshot(INTENT_ID, f.deps(now=f.deadline))
    f.harness.dispatch(_ev(f.deadline - timedelta(seconds=1)), now=f.deadline - timedelta(seconds=1))

    with caplog.at_level(logging.INFO, logger="src.security.github_followup"):
        assert expire_if_due(stale, f.deps(now=f.deadline)) == "lost"

    assert any(f"github_jit.followup.expiry_lost intent_id={INTENT_ID}" in record.message for record in caplog.records)


def test_expiry_records_the_authority_expiry_actor(f):  # noqa: F811 -- `f` is the imported fixture, shadowed per-test by design
    """The brief's actor id, not Task 12's test-only ``authority:sweep``."""
    f.submitted_and_prompted()
    state = read_snapshot(INTENT_ID, f.deps(now=f.deadline))
    assert expire_if_due(state, f.deps(now=f.deadline)) == "expired"
    assert f.authority.read_evidence(INTENT_ID, "cancellation") == {
        "reason": "approval_expired",
        "actor_id": "authority:expiry",
    }


def test_an_unknown_cancellation_reason_refuses_and_writes_nothing(f, monkeypatch):  # noqa: F811 -- `f` is the imported fixture, shadowed per-test by design
    """Task 1 CARRY: pin that expiry routes its payload through
    ``cancellation_payload`` (the ONE builder that checks
    ``CANCELLATION_REASONS``), not a hand-built dict that would silently
    accept a reason the vocabulary was tightened to exclude."""
    from src.github_jit.authority import AuthorityRefused

    f.submitted_and_prompted()
    state = read_snapshot(INTENT_ID, f.deps(now=f.deadline))

    monkeypatch.setattr("src.github_jit.authority.CANCELLATION_REASONS", frozenset())

    with pytest.raises(AuthorityRefused):
        expire_if_due(state, f.deps(now=f.deadline))

    assert f.authority.read_evidence(INTENT_ID, "cancellation") is None
    assert f.authority.read_pending(INTENT_ID)["phase"] == "approval"


def test_run_followup_sends_the_expired_dm_exactly_once_across_two_passes(f):  # noqa: F811 -- `f` is the imported fixture, shadowed per-test by design
    f.submitted_and_prompted()
    run_followup(INTENT_ID, f.deps(now=f.deadline))
    run_followup(INTENT_ID, f.deps(now=f.deadline + timedelta(seconds=1)))

    from tests.security.test_github_followup import REQUESTER

    dms = [
        c[1]["json"]["text"]
        for c in f.slack.calls
        if c[0] == "chat.postMessage" and c[1]["json"].get("channel") == REQUESTER
    ]
    from src.security.slack_rendering import REASON_TEXT

    assert len(dms) == 1
    assert dms[0] == DM_TEXT["expired"].format(reason=REASON_TEXT["approval_expired"])


# ---------------------------------------------------------------------------
# FINAL WAVE GROUP B (Task 17 deferred item): `run_followup` used to call
# `resolve_approval_post` BEFORE `expire_if_due`, so an ALREADY-OVERDUE
# request with no approval prompt posted yet got a fresh buttoned prompt
# posted, then expired in the SAME run -- a live, clickable "Approve"/"Deny"
# message for a request the very same pass just cancelled as
# `approval_expired`. `resolve_approval_post` must refuse to post once the
# row's own `approval_deadline` has passed, whichever order the two steps
# run in.
# ---------------------------------------------------------------------------


def test_an_overdue_unprompted_request_is_expired_not_posted(f):  # noqa: F811 -- `f` is the imported fixture, shadowed per-test by design
    """`f.submitted()` (never `submitted_and_prompted`): no approval prompt
    has ever been posted for this intent. Running F for the first time
    AFTER the 48h deadline has passed must expire the request and must NOT
    post a fresh, clickable approval prompt for a request that is, in the
    very same pass, being cancelled as overdue."""
    f.submitted()
    run_followup(INTENT_ID, f.deps(now=f.deadline + timedelta(seconds=1)))

    assert f.authority.read_evidence(INTENT_ID, "cancellation") == {
        "reason": "approval_expired",
        "actor_id": "authority:expiry",
    }
    assert f.authority.read_evidence(INTENT_ID, "slack_approval") is None
    approval_posts = [
        c
        for c in f.slack.calls
        if c[0] == "chat.postMessage" and c[1]["json"].get("channel") == "C0APPROVALS1" and c[1]["json"].get("metadata")
    ]
    assert not approval_posts, "an overdue, never-prompted request must not get a fresh approval post"


def test_a_concurrent_expiry_that_already_won_still_refuses_a_post_on_this_run(f, monkeypatch):  # noqa: F811 -- `f` is the imported fixture, shadowed per-test by design
    """Covers the `expire_if_due` returning "lost" shape too (I2/b in the
    brief): a concurrent expiry sweep already closed the row between THIS
    run's `read_snapshot` and its own `expire_if_due` attempt. Even though
    THIS run's own transaction lost the race, the PENDING row it read is
    stale -- refusing to post must be keyed off the row's own
    `approval_deadline`, not off which of the two concurrent expiry
    attempts actually committed."""
    f.submitted()
    state = read_snapshot(INTENT_ID, f.deps(now=f.deadline + timedelta(seconds=1)))
    # A concurrent sweep wins the expiry race first, using a FRESH read --
    # exactly like `_inject_expiry_after_claim` elsewhere in this file.
    from src.security.github_followup import expire_if_due

    assert (
        expire_if_due(
            read_snapshot(INTENT_ID, f.deps(now=f.deadline + timedelta(seconds=1))),
            f.deps(now=f.deadline + timedelta(seconds=1)),
        )
        == "expired"
    )

    from src.security.github_followup import resolve_approval_post

    # `state` is now stale (still phase=approval): resolve_approval_post must
    # refuse to post from it rather than trust a phase the row no longer has.
    result = resolve_approval_post(state, f.deps(now=f.deadline + timedelta(seconds=1)))
    assert result != "posted"
    approval_posts = [
        c
        for c in f.slack.calls
        if c[0] == "chat.postMessage" and c[1]["json"].get("channel") == "C0APPROVALS1" and c[1]["json"].get("metadata")
    ]
    assert not approval_posts
