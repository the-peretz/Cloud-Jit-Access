"""The decision commit is ONE transaction: complete the claim, record the evidence.

WHY THIS FILE EXISTS (plan Task 8, obligation 4). ``src/security/store.py``'s
module docstring says Task 8 should co-commit ``AuthorityStore.save_evidence``
into the SAME ``TransactItems`` list as the claim, so that "claim the delivery"
and "record the decision" succeed or fail together. It names ``begin_claim`` as
the place to do it. **Co-committing at ``begin_claim`` strands the approval
permanently**, and this file pins the corrected ordering.

THE STRAND, precisely. Suppose ``begin_claim`` + ``save_evidence`` commit
atomically and the worker then dies before completing.

* The row is PENDING, so a retry is not told "already done".
* Its lease expires, so ``_resolve_existing`` routes to ``_take_over``.
* ``_take_over`` carrying ``save_evidence`` fails ``attribute_not_exists(sk)``
  -- the predecessor already wrote that evidence row.
* ``_reraise_unexpected_cancellation`` sees only ``ConditionalCheckFailed``, so
  it does not re-raise, and ``store.py`` raises ``ClaimInProgress("lost the
  race ...")``.
* EVERY recovery attempt hits the same wall. The approval can never complete --
  the exact "denial-of-approval bug wearing replay protection's clothes" that
  ``store.py``'s docstring says the lease exists to prevent.

THE FIX TAKEN: co-commit with ``complete_claim`` instead. ``store.py``'s own
stated concern is "a window in which a delivery is claimed but its decision
unrecorded, and the retry would then be told the work was already done." A
caller is told "already done" only when the row reaches COMPLETE, so binding
the evidence write to COMPLETE closes exactly that window while creating no
strand: every crash point resolves either to ``replayed=True`` (the
transaction committed, evidence exists) or to a lease-expired takeover (it did
not commit, no evidence exists, redo everything). There is no state in which
evidence exists but the claim is incomplete, so ``_take_over`` never meets an
evidence row and needs no digest-compare branch at all.

Every test here drives REAL DynamoDB semantics through moto against real
``EvidenceReplayStore`` and ``AuthorityStore`` objects. A hand-rolled double
would only prove our own condition parser agrees with itself; what is under
test is that *DynamoDB* rejects the second writer and that the two writes
share one atomic fate.
"""

from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws
from src.github_jit.authority_store import AuthorityStore
from src.security.store import ClaimLost, CoCommitRejected, EvidenceReplayStore

REPLAY_TABLE = "CloudAccess-EvidenceReplay"
AUTHORITY_TABLE = "CloudAccess-GitHubAuthority"
AUDIT_TABLE = "CloudAccess-GitHubAuthorityAudit"

NOW = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)
INTENT_ID = "intent-1"
REPLAY_KEY = f"DECISION#{INTENT_ID}"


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


def _evidence_payload() -> dict:
    return {"decision": "approve", "approver_id": "U-APPROVER", "binding_digest": "d" * 64}


def test_completing_a_claim_co_commits_the_evidence_row_atomically(stores):
    """The happy path: one transaction, both rows, exact stored values."""
    replay, authority, _ = stores
    replay.begin_claim(REPLAY_KEY, claimant="worker-1", now=NOW)

    replay.complete_claim(
        REPLAY_KEY,
        claimant="worker-1",
        result={"decision": "approve"},
        now=NOW,
        extra_transact_items=[
            authority.evidence_transact_item(
                INTENT_ID,
                evidence_id="decision",
                payload=_evidence_payload(),
                now=NOW,
            )
        ],
    )

    assert authority.read_evidence(INTENT_ID, "decision") == _evidence_payload()
    replayed = replay.begin_claim(REPLAY_KEY, claimant="worker-2", now=NOW)
    assert replayed.replayed is True
    assert replayed.result == {"decision": "approve"}


def test_a_rejected_evidence_write_rolls_back_the_claim_completion(stores):
    """If the evidence row already exists, the claim must NOT read COMPLETE.

    This is the atomicity claim itself. A non-transactional implementation
    would complete the claim and only then fail on the evidence write, leaving
    a delivery recorded as decided with no evidence behind it.
    """
    replay, authority, _ = stores
    replay.begin_claim(REPLAY_KEY, claimant="worker-1", now=NOW)
    authority.save_evidence(INTENT_ID, evidence_id="decision", payload={"decision": "earlier"}, now=NOW)

    # This is Task 6's CoCommitRejected case, not a plain lost claim: index 0
    # (the claim's own condition) held, only the co-committed evidence write
    # (index 1) failed. A caller must be able to tell the two apart (spec
    # 6.4a) rather than being told it lost a claim it still holds.
    with pytest.raises(CoCommitRejected) as rejected:
        replay.complete_claim(
            REPLAY_KEY,
            claimant="worker-1",
            result={"decision": "approve"},
            now=NOW,
            extra_transact_items=[
                authority.evidence_transact_item(
                    INTENT_ID,
                    evidence_id="decision",
                    payload=_evidence_payload(),
                    now=NOW,
                )
            ],
        )
    assert rejected.value.failed_indices == (1,)

    # The claim row is untouched: still PENDING, still worker-1's, so the
    # normal lease/takeover machinery can still resolve it.
    row = (
        boto3.resource("dynamodb", region_name="us-east-1")
        .Table(REPLAY_TABLE)
        .get_item(Key={"replay_key": REPLAY_KEY}, ConsistentRead=True)["Item"]
    )
    assert row["state"] == "pending"
    assert row["claimant"] == "worker-1"
    # And the pre-existing evidence was NOT overwritten.
    assert authority.read_evidence(INTENT_ID, "decision") == {"decision": "earlier"}


def test_a_crash_before_completion_leaves_no_evidence_and_is_fully_recoverable(stores):
    """The strand case, stated as a test.

    Worker 1 claims and dies before completing. Because evidence is bound to
    COMPLETE and not to BEGIN, there is no evidence row in the way, so the
    takeover both succeeds AND can write its own evidence. Under the rejected
    design (co-commit at ``begin_claim``) the takeover would raise
    ``ClaimInProgress`` forever and the approval would strand.
    """
    replay, authority, _ = stores
    replay.begin_claim(REPLAY_KEY, claimant="worker-1", now=NOW)
    assert authority.read_evidence(INTENT_ID, "decision") is None

    later = NOW + timedelta(seconds=121)
    taken_over = replay.begin_claim(REPLAY_KEY, claimant="worker-2", now=later)
    assert taken_over.replayed is False
    assert taken_over.claimant == "worker-2"

    replay.complete_claim(
        REPLAY_KEY,
        claimant="worker-2",
        result={"decision": "approve"},
        now=later,
        extra_transact_items=[
            authority.evidence_transact_item(
                INTENT_ID,
                evidence_id="decision",
                payload=_evidence_payload(),
                now=later,
            )
        ],
    )
    assert authority.read_evidence(INTENT_ID, "decision") == _evidence_payload()


def test_a_fenced_out_predecessor_cannot_write_its_evidence(stores):
    """The loser of a takeover must not record a decision either.

    The fencing condition lives on the claim row, and the evidence write shares
    its transaction -- so losing the claim discards the evidence too, rather
    than leaving a second worker's decision recorded beside the winner's.
    """
    replay, authority, _ = stores
    replay.begin_claim(REPLAY_KEY, claimant="worker-1", now=NOW)
    later = NOW + timedelta(seconds=121)
    replay.begin_claim(REPLAY_KEY, claimant="worker-2", now=later)

    # Here index 0 (the claim's own condition) is what fails -- worker-1 no
    # longer holds the row at all -- so this must stay a PLAIN ClaimLost, not
    # the finer CoCommitRejected: worker-1 lost its claim, full stop, and
    # retrying begin_claim is the correct next step, not treating its own
    # claim as still live.
    with pytest.raises(ClaimLost) as lost:
        replay.complete_claim(
            REPLAY_KEY,
            claimant="worker-1",
            result={"decision": "deny"},
            now=later,
            extra_transact_items=[
                authority.evidence_transact_item(
                    INTENT_ID,
                    evidence_id="decision",
                    payload={"decision": "deny", "approver_id": "U-LOSER", "binding_digest": "e" * 64},
                    now=later,
                )
            ],
        )
    assert not isinstance(lost.value, CoCommitRejected)

    assert authority.read_evidence(INTENT_ID, "decision") is None


def test_complete_claim_without_extra_items_still_works(stores):
    """The existing single-item contract is unchanged by the new parameter."""
    replay, _, _ = stores
    replay.begin_claim(REPLAY_KEY, claimant="worker-1", now=NOW)
    outcome = replay.complete_claim(REPLAY_KEY, claimant="worker-1", result={"decision": "approve"}, now=NOW)
    assert outcome.replayed is False
    assert outcome.result == {"decision": "approve"}
