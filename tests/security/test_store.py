"""Replay/claim store extensions (plan Task 6).

Covers the operator-facing and fence-report surface ``EvidenceReplayStore``
grows beyond ``begin_claim``/``complete_claim``:

* ``release_claim`` -- expire the lease early and record why, WITHOUT
  ``DeleteItem`` (Ruling P1: the boundary's IAM on ``CloudAccess-EvidenceReplay``
  is ``GetItem``/``PutItem``/``UpdateItem``/``Query`` only, no delete). A
  released claim must be indistinguishable, to the next ``begin_claim``, from
  an ordinary expired lease -- it is taken over immediately, not blocked.
* ``annotate_claim`` -- record ``attempt_started_at`` before the approval
  post, fenced the same way as everything else so a stale holder cannot
  annotate a claim it no longer owns.
* ``mark_unresolved`` -- the operator escalation path: freeze the lease far
  in the future so no automatic ``begin_claim`` takeover can happen, per
  spec section 4.5 step 5. ``clear_unresolved`` reverses it (Task 25).
* ``read_claim`` -- a plain consistent read for callers (Task 25's operator
  tools) that need to inspect a row without racing its state machine.
* ``ClaimOutcome.previous`` -- what a takeover saw in the prior row.
  ``attempt_started_at`` DELIBERATELY SURVIVES a takeover (Ruling T6-R1) so a
  chain of crashed workers still tells the next one "a post may already have
  happened, search first" instead of losing that fact to the very first
  takeover in the chain; ``released_reason``/``unresolved`` do not survive
  past the takeover that reports them.
* ``CoCommitRejected`` -- distinguishes "my own claim condition failed" from
  "the claim was still mine but a co-committed item's condition failed", per
  spec 6.4a: the loser of an approve-vs-expiry race must learn which one
  happened.
"""

from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws
from src.github_jit.authority_store import AuthorityStore
from src.security.store import (
    ClaimInProgress,
    ClaimLost,
    CoCommitConflict,
    CoCommitRejected,
    DEFAULT_LEASE_SECONDS,
    EvidenceReplayStore,
)

REPLAY_TABLE = "CloudAccess-EvidenceReplay"
AUTHORITY_TABLE = "CloudAccess-GitHubAuthority"
AUDIT_TABLE = "CloudAccess-GitHubAuthorityAudit"

NOW = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)
INTENT_ID = "intent-1"
KEY = f"DECISION#{INTENT_ID}"


@pytest.fixture
def stores():
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=REPLAY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "replay_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "replay_key", "AttributeType": "S"}],
        )
        for name in (AUTHORITY_TABLE, AUDIT_TABLE):
            client.create_table(
                TableName=name,
                BillingMode="PAY_PER_REQUEST",
                KeySchema=[
                    {"AttributeName": "pk", "KeyType": "HASH"},
                    {"AttributeName": "sk", "KeyType": "RANGE"},
                ],
                AttributeDefinitions=[
                    {"AttributeName": "pk", "AttributeType": "S"},
                    {"AttributeName": "sk", "AttributeType": "S"},
                ],
            )
        replay = EvidenceReplayStore(
            table_name=REPLAY_TABLE,
            region_name="us-east-1",
            dynamodb_resource=boto3.resource("dynamodb", region_name="us-east-1"),
            dynamodb_client=client,
        )
        authority = AuthorityStore(
            table_name=AUTHORITY_TABLE,
            audit_table_name=AUDIT_TABLE,
            region_name="us-east-1",
        )
        yield replay, authority, client


def test_a_released_claim_can_be_taken_over_immediately(stores):
    replay, *_ = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)
    assert replay.release_claim(KEY, claimant="a", now=NOW, reason="definite_failure") is True

    outcome = replay.begin_claim(KEY, claimant="b", now=NOW + timedelta(seconds=1))

    assert outcome.replayed is False
    assert outcome.claimant == "b"
    assert outcome.previous["released_reason"] == "definite_failure"


def test_release_by_a_non_owner_is_a_no_op(stores):
    replay, *_ = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)
    assert replay.release_claim(KEY, claimant="intruder", now=NOW, reason="x") is False
    with pytest.raises(ClaimInProgress):
        replay.begin_claim(KEY, claimant="b", now=NOW + timedelta(seconds=1))


def test_release_never_touches_a_completed_claim(stores):
    replay, *_ = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)
    replay.complete_claim(KEY, claimant="a", result={"ok": "yes"}, now=NOW)
    assert replay.release_claim(KEY, claimant="a", now=NOW, reason="x") is False
    assert replay.begin_claim(KEY, claimant="b", now=NOW).replayed is True


def test_release_claim_rejects_a_blank_reason(stores):
    replay, *_ = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)
    with pytest.raises(ValueError):
        replay.release_claim(KEY, claimant="a", now=NOW, reason="")
    with pytest.raises(ValueError):
        replay.release_claim(KEY, claimant="a", now=NOW, reason="   ")


def test_an_unresolved_claim_is_never_taken_over_automatically(stores):
    replay, *_ = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)
    replay.mark_unresolved(KEY, claimant="a", now=NOW)
    with pytest.raises(ClaimInProgress):
        replay.begin_claim(KEY, claimant="b", now=NOW + timedelta(days=30))
    row = replay.read_claim(KEY)
    assert row["unresolved"] is True
    # Not just "held at +30 days": the lease must actually be pushed out by
    # the full ~3650-day window mark_unresolved sets, or a shorter arbitrary
    # push that merely survives a 30-day probe would pass this test for the
    # wrong reason.
    lease_expires_at = datetime.fromisoformat(row["lease_expires_at"])
    assert lease_expires_at >= NOW + timedelta(days=3649)


def test_mark_unresolved_by_a_non_owner_raises_claim_lost(stores):
    replay, *_ = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)
    with pytest.raises(ClaimLost):
        replay.mark_unresolved(KEY, claimant="intruder", now=NOW)
    assert replay.read_claim(KEY).get("unresolved") is not True


def test_clear_unresolved_by_the_owner_reopens_ordinary_circulation(stores):
    replay, *_ = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)
    replay.mark_unresolved(KEY, claimant="a", now=NOW)

    replay.clear_unresolved(KEY, claimant="a", now=NOW)

    row = replay.read_claim(KEY)
    assert "unresolved" not in row
    assert "unresolved_at" not in row
    # An ORDINARY lease, not the far-future one mark_unresolved set -- an
    # ordinary begin_claim can take this row over again once it expires.
    lease_expires_at = datetime.fromisoformat(row["lease_expires_at"])
    assert lease_expires_at < NOW + timedelta(days=1)
    with pytest.raises(ClaimInProgress):
        replay.begin_claim(KEY, claimant="b", now=NOW)
    outcome = replay.begin_claim(KEY, claimant="b", now=NOW + timedelta(seconds=DEFAULT_LEASE_SECONDS + 1))
    assert outcome.replayed is False
    assert outcome.claimant == "b"


def test_clear_unresolved_by_a_non_owner_raises_claim_lost(stores):
    replay, *_ = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)
    replay.mark_unresolved(KEY, claimant="a", now=NOW)
    with pytest.raises(ClaimLost):
        replay.clear_unresolved(KEY, claimant="intruder", now=NOW)
    assert replay.read_claim(KEY)["unresolved"] is True


def test_clear_unresolved_never_touches_a_completed_claim(stores):
    """The ``attribute_exists(unresolved)`` fence, on top of state/claimant,
    means this can never be called on an ordinary completed claim -- it was
    never marked unresolved, so there is nothing to clear."""
    replay, *_ = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)
    replay.complete_claim(KEY, claimant="a", result={"ok": "yes"}, now=NOW)
    with pytest.raises(ClaimLost):
        replay.clear_unresolved(KEY, claimant="a", now=NOW)
    assert replay.read_claim(KEY)["state"] == "complete"


def test_an_annotation_survives_into_the_takeover_outcome(stores):
    replay, *_ = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)
    replay.annotate_claim(KEY, claimant="a", fields={"attempt_started_at": NOW.isoformat()})

    outcome = replay.begin_claim(KEY, claimant="b", now=NOW + timedelta(seconds=121))

    assert outcome.previous["attempt_started_at"] == NOW.isoformat()
    assert "released_reason" not in outcome.previous


def test_annotate_claim_by_a_non_owner_raises_claim_lost(stores):
    replay, *_ = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)
    with pytest.raises(ClaimLost):
        replay.annotate_claim(KEY, claimant="intruder", fields={"attempt_started_at": NOW.isoformat()})


def test_annotate_claim_cannot_smuggle_a_rewrite_of_a_store_owned_attribute(stores):
    """A live claimant must not be able to use the fenced annotation path to
    overwrite ``claimant``/``state``/``lease_expires_at`` themselves -- the
    condition only checks what they currently are, not what a SET is about to
    make them."""
    replay, *_ = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)
    with pytest.raises(ValueError):
        replay.annotate_claim(KEY, claimant="a", fields={"claimant": "b"})
    with pytest.raises(ValueError):
        replay.annotate_claim(KEY, claimant="a", fields={"state": "complete"})


def test_read_claim_on_a_missing_key_returns_none(stores):
    replay, *_ = stores
    assert replay.read_claim("DECISION#does-not-exist") is None


def test_begin_claim_outcome_previous_is_none_for_a_fresh_claim(stores):
    replay, *_ = stores
    outcome = replay.begin_claim(KEY, claimant="a", now=NOW)
    assert outcome.previous is None


def test_attempt_started_at_survives_a_takeover_chain_without_reannotation(stores):
    """Ruling T6-R1. The failure this guards against: A annotates
    ``attempt_started_at`` and posts ambiguously, then crashes. B takes over
    and crashes BEFORE re-annotating. If B's takeover had cleared the
    attribute, C would see ``previous == {}`` and, per PF6's own rule ("no
    attempt_started_at at all means safe to post"), would post a DUPLICATE
    approval message. Keeping the ORIGINAL value alive across every takeover
    in the chain -- until someone explicitly re-annotates a fresh one right
    before actually posting again -- fails towards a redundant search, never
    towards a duplicate post."""
    replay, *_ = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)
    replay.annotate_claim(KEY, claimant="a", fields={"attempt_started_at": NOW.isoformat()})

    # B takes over and does NOT re-annotate (simulating a crash before it
    # could post again).
    replay.begin_claim(KEY, claimant="b", now=NOW + timedelta(seconds=121))

    # C takes over from B's abandoned claim. It must still see A's original
    # attempt_started_at, not an empty previous.
    third = replay.begin_claim(KEY, claimant="c", now=NOW + timedelta(seconds=242))

    assert third.previous["attempt_started_at"] == NOW.isoformat()


def test_released_reason_does_not_leak_past_the_takeover_that_saw_it(stores):
    """``released_reason``/``released_at`` (unlike ``attempt_started_at``) ARE
    removed on takeover -- a SECOND takeover's ``previous`` must not see a
    THIRD-hand-me-down value that no longer describes the row it now holds."""
    replay, *_ = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)
    replay.release_claim(KEY, claimant="a", now=NOW, reason="definite_failure")
    replay.begin_claim(KEY, claimant="b", now=NOW + timedelta(seconds=1))

    third = replay.begin_claim(KEY, claimant="c", now=NOW + timedelta(seconds=1 + DEFAULT_LEASE_SECONDS + 1))

    assert "released_reason" not in third.previous


def test_a_failed_co_commit_is_distinguished_from_a_lost_claim(stores):
    """Spec 6.4a: the loser of an approve-vs-expiry race must learn that the
    PENDING condition failed, not that it lost its own claim."""
    replay, authority, *_ = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)
    authority.save_evidence(INTENT_ID, evidence_id="decision", payload={"x": "1"}, now=NOW)

    with pytest.raises(CoCommitRejected) as rejected:
        replay.complete_claim(
            KEY,
            claimant="a",
            result={"ok": "yes"},
            now=NOW,
            extra_transact_items=[
                authority.evidence_transact_item(INTENT_ID, evidence_id="decision", payload={"x": "2"}, now=NOW)
            ],
        )
    assert rejected.value.failed_indices == (1,)
    assert replay.read_claim(KEY)["state"] == "pending"


def test_co_commit_rejected_is_a_claim_lost_subclass():
    """Existing callers that catch ``ClaimLost`` must still catch this."""
    assert issubclass(CoCommitRejected, ClaimLost)


def test_a_genuinely_lost_claim_is_still_plain_claim_lost(stores):
    replay, *_ = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)
    replay.begin_claim(KEY, claimant="b", now=NOW + timedelta(seconds=121))
    with pytest.raises(ClaimLost) as lost:
        replay.complete_claim(KEY, claimant="a", result={"ok": "yes"}, now=NOW)
    assert not isinstance(lost.value, CoCommitRejected)


# ---------------------------------------------------------------------------
# I2 (review finding): a genuinely CONCURRENT writer cancels with
# "TransactionConflict", not "ConditionalCheckFailed" -- a distinct DynamoDB
# code moto does not itself produce under contention, so it is simulated by
# patching the low-level client to raise exactly the shape AWS documents.
# ---------------------------------------------------------------------------


def _transaction_conflict_error(*, extra_reasons: int = 1):
    from botocore.exceptions import ClientError

    reasons = [{"Code": "None"}] + [{"Code": "TransactionConflict"}] * extra_reasons
    return ClientError(
        {
            "Error": {"Code": "TransactionCanceledException", "Message": "Transaction cancelled"},
            "CancellationReasons": reasons,
        },
        "TransactWriteItems",
    )


def test_a_genuine_transaction_conflict_raises_co_commit_conflict_not_rejected(stores, monkeypatch):
    """I2: DynamoDB refusing to adjudicate two simultaneous writers at all is
    NOT the same thing as a condition it evaluated and found false. Before
    this fix, ``_reraise_unexpected_cancellation`` re-raised the raw
    ``ClientError`` here -- a genuinely concurrent loser got an unhandled
    500 instead of a typed exception ``dispatch_decision`` could map to a
    clean retry."""
    replay, authority, client = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)

    monkeypatch.setattr(
        client, "transact_write_items", lambda **_: (_ for _ in ()).throw(_transaction_conflict_error())
    )

    with pytest.raises(CoCommitConflict) as conflict:
        replay.complete_claim(
            KEY,
            claimant="a",
            result={"ok": "yes"},
            now=NOW,
            extra_transact_items=[
                authority.evidence_transact_item(INTENT_ID, evidence_id="decision", payload={"x": "1"}, now=NOW)
            ],
        )
    assert isinstance(conflict.value, ClaimLost)
    assert not isinstance(conflict.value, CoCommitRejected)

    # The claim itself is untouched -- still PENDING, still worker-1's -- so
    # the ordinary lease/takeover machinery, or an explicit release, can
    # still resolve it.
    row = replay.read_claim(KEY)
    assert row["state"] == "pending"
    assert row["claimant"] == "a"


def _transaction_error(reasons: list):
    from botocore.exceptions import ClientError

    return ClientError(
        {
            "Error": {"Code": "TransactionCanceledException", "Message": "Transaction cancelled"},
            "CancellationReasons": reasons,
        },
        "TransactWriteItems",
    )


def test_index_zero_condition_failure_stays_plain_claim_lost_even_beside_a_conflict(stores, monkeypatch):
    """Review finding 2: a ``TransactionConflict`` ANYWHERE is not sufficient
    -- if index 0 (the claim's OWN condition) also failed, this claimant
    genuinely no longer holds the row (a real takeover happened), and that
    must stay a plain ``ClaimLost``, not ``CoCommitConflict``. Reporting it
    as a conflict would tell a claimant that legitimately lost its claim to
    retry the SAME complete_claim, when the correct instruction is to
    re-``begin_claim`` from scratch.
    """
    replay, authority, client = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)

    monkeypatch.setattr(
        client,
        "transact_write_items",
        lambda **_: (_ for _ in ()).throw(
            _transaction_error([{"Code": "ConditionalCheckFailed"}, {"Code": "None"}, {"Code": "TransactionConflict"}])
        ),
    )

    with pytest.raises(ClaimLost) as lost:
        replay.complete_claim(
            KEY,
            claimant="a",
            result={"ok": "yes"},
            now=NOW,
            extra_transact_items=[
                authority.evidence_transact_item(INTENT_ID, evidence_id="decision", payload={"x": "1"}, now=NOW)
            ],
        )
    assert not isinstance(lost.value, CoCommitConflict)
    assert not isinstance(lost.value, CoCommitRejected)


def test_a_conflict_with_index_zero_intact_is_still_co_commit_conflict(stores, monkeypatch):
    """The other half of the same predicate: ``[None, TransactionConflict]``
    -- index 0 HELD -- is exactly the shape review finding I2 targets."""
    replay, authority, client = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)

    monkeypatch.setattr(
        client,
        "transact_write_items",
        lambda **_: (_ for _ in ()).throw(_transaction_error([{"Code": "None"}, {"Code": "TransactionConflict"}])),
    )

    with pytest.raises(CoCommitConflict):
        replay.complete_claim(
            KEY,
            claimant="a",
            result={"ok": "yes"},
            now=NOW,
            extra_transact_items=[
                authority.evidence_transact_item(INTENT_ID, evidence_id="decision", payload={"x": "1"}, now=NOW)
            ],
        )


def test_two_condition_failures_including_index_zero_is_still_plain_claim_lost(stores, monkeypatch):
    """Defends the reorder: ``[ConditionalCheckFailed, ConditionalCheckFailed]``
    (no conflict at all, index 0 among the failures) must remain a plain
    ``ClaimLost`` exactly as it did before finding 2's fix -- the new index-0
    check is not supposed to change this pre-existing case."""
    replay, authority, client = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)

    monkeypatch.setattr(
        client,
        "transact_write_items",
        lambda **_: (_ for _ in ()).throw(
            _transaction_error([{"Code": "ConditionalCheckFailed"}, {"Code": "ConditionalCheckFailed"}])
        ),
    )

    with pytest.raises(ClaimLost) as lost:
        replay.complete_claim(
            KEY,
            claimant="a",
            result={"ok": "yes"},
            now=NOW,
            extra_transact_items=[
                authority.evidence_transact_item(INTENT_ID, evidence_id="decision", payload={"x": "1"}, now=NOW)
            ],
        )
    assert not isinstance(lost.value, CoCommitRejected)
    assert not isinstance(lost.value, CoCommitConflict)


def test_co_commit_conflict_is_a_claim_lost_subclass():
    """Existing callers that catch ``ClaimLost`` must still catch this, same
    as ``CoCommitRejected``."""
    assert issubclass(CoCommitConflict, ClaimLost)


def test_a_transaction_conflict_at_begin_claim_still_reraises_raw(stores, monkeypatch):
    """The fix is scoped to ``complete_claim`` only (review's I2 call site).
    ``begin_claim``/``_take_over`` keep their EXISTING behaviour of re-raising
    an unclassified cancellation raw via ``_reraise_unexpected_cancellation``
    -- there is no co-commit at those call sites for a conflict to be
    distinguished FROM, and this test pins that the new branch was not
    accidentally added to the shared helper."""
    replay, _, client = stores
    replay.begin_claim(KEY, claimant="a", now=NOW)  # occupies the row so the second call hits the conflict path
    later = NOW + timedelta(seconds=121)

    monkeypatch.setattr(
        client, "transact_write_items", lambda **_: (_ for _ in ()).throw(_transaction_conflict_error())
    )

    with pytest.raises(Exception) as raised:  # noqa: PT011 -- the raw ClientError itself, not a store type
        replay.begin_claim(KEY, claimant="b", now=later)
    from botocore.exceptions import ClientError

    assert isinstance(raised.value, ClientError)
    assert not isinstance(raised.value, ClaimLost)
