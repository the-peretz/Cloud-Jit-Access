"""Protected storage layer for GitHub JIT access (plan Task 4).

These stores ARE the authorization boundary (design section 3: "DynamoDB
GitHub authority and entitlement tables are separate from public-writable
request/projection tables"). Every test here is written against real
DynamoDB semantics through moto, NOT against a hand-rolled fake -- a fake
would only prove that our own condition parser agrees with itself, whereas
the whole point of the conditional-write cases below is that DynamoDB, not
application code, is what rejects the second writer.

Two invariants dominate the file:

1. Conditional writes are the serialization mechanism. Each conditional
   case exercises the FAILURE path (a real ConditionalCheckFailedException /
   TransactionCanceledException), not merely the happy path.
2. DirectBaseline's tri-state must not collapse through storage. A missing
   attribute reading back as None is exactly how UNKNOWN silently becomes
   ABSENT, so the round-trip is tested in all three states plus the
   corrupt-item case.
"""

import dataclasses
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws
from src.github_jit import authority_store as authority_store_module
from src.github_jit.authority_store import (
    AuthorityStore,
    AuthorityStoreError,
    IntentCancelled,
    IntentConflict,
    UnsupportedTargetKind,
)
from src.github_jit.entitlement_store import (
    BaselineConflict,
    CorruptBaselineItem,
    DueKind,
    EntitlementStore,
    GrantConflict,
    InvalidOperationState,
    StaleGeneration,
)
from src.github_jit.models import (
    DirectBaseline,
    GrantIntent,
    ManagedGrant,
    OperationLifecycleState,
    ProviderOutcome,
    VerifiedGitHubIdentity,
)

AUTHORITY_TABLE = "CloudAccess-GitHubAuthority"
ENTITLEMENT_TABLE = "CloudAccess-GitHubEntitlements"
AUDIT_TABLE = "CloudAccess-GitHubAuthorityAudit"

NOW = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)


def _aware(hours: float) -> datetime:
    return NOW + timedelta(hours=hours)


def _ready_expiry(entitlements, key: str, grant: ManagedGrant, *, generation: int = 1, now: datetime = NOW):
    """TASK 16 PRECONDITION, established through the REAL store path.

    ``record_active_grant`` now refuses unless durable expiry delivery is
    proven ready for exactly this grant's deadline (the whole point of Task
    16: if the grant lands and the schedule does not, access never expires).
    Every pre-existing test below that lands a grant therefore reserves
    expiry first -- via ``reserve_expiry`` + ``mark_expiry_delivery_ready``,
    NEVER by writing the attributes directly. Poking the item would be the
    "test injects what production omits" disease and would leave the
    reservation's own conditional logic unexercised.

    Called while the operation is GRANT_PENDING, because ``reserve_expiry``
    ConditionChecks that state -- the same window a real grant worker
    reserves in.

    The schedule ARN here is a plain string: this store's contract is "the
    CALLER verified the schedule", and ``src/github_jit/scheduling.py`` is
    the only production caller. That verification is tested against real
    moto EventBridge Scheduler in tests/github_jit/test_scheduling.py.
    """
    entitlements.reserve_expiry(
        key,
        grant_id=grant.grant_id,
        intent_id="intent-1",
        organization_id="org-1",
        granted_at=grant.granted_at,
        expires_at=grant.expires_at,
        authorization_generation=1,
        expected_generation=generation,
        now=now,
    )
    return entitlements.mark_expiry_delivery_ready(
        key,
        grant_id=grant.grant_id,
        expires_at=grant.expires_at,
        schedule_name=f"github-expiry-intent-1-{grant.grant_id}",
        schedule_arn=(
            f"arn:aws:scheduler:us-east-1:123456789012:schedule/cloud-access-bot/github-expiry-intent-1-{grant.grant_id}"
        ),
        now=now,
    )


def _identity(actor_id: str = "actor-1", github_user_id: str = "gh-1") -> VerifiedGitHubIdentity:
    return VerifiedGitHubIdentity(
        actor_id=actor_id,
        github_user_id=github_user_id,
        github_login="octocat",
        evidence_ref="evidence://slack/123",
    )


def _intent(intent_id: str = "intent-1", role: str = "write", **kwargs) -> GrantIntent:
    identity = kwargs.pop("identity", _identity())
    return GrantIntent(
        intent_id=intent_id,
        identity=identity,
        actor_id=identity.actor_id,
        organization_id="org-1",
        repository_id="repo-1",
        role=role,
        requested_duration_hours=4,
        justification="incident 42",
        requested_at=_aware(-1),
        **kwargs,
    )


def _present(role: str = "read") -> DirectBaseline:
    return DirectBaseline(
        state=DirectBaseline.State.PRESENT,
        direct_role=role,
        source=DirectBaseline.Source.PERMISSION_SOURCES,
        observed_at=_aware(-1),
        evidence_ref="evidence://github/permission-sources",
    )


def _absent() -> DirectBaseline:
    return DirectBaseline(
        state=DirectBaseline.State.ABSENT,
        direct_role=None,
        source=DirectBaseline.Source.PERMISSION_SOURCES,
        observed_at=_aware(-1),
        evidence_ref="evidence://github/permission-sources",
    )


def _unknown(reason: str = "transport_failure") -> DirectBaseline:
    return DirectBaseline(
        state=DirectBaseline.State.UNKNOWN,
        direct_role=None,
        source=None,
        observed_at=_aware(-1),
        evidence_ref=None,
        reason=reason,
    )


@pytest.fixture
def dynamodb():
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=AUTHORITY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
                {"AttributeName": "identity_github_user_id", "AttributeType": "S"},
                {"AttributeName": "requested_at", "AttributeType": "S"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "github-subject-index",
                    "KeySchema": [
                        {"AttributeName": "identity_github_user_id", "KeyType": "HASH"},
                        {"AttributeName": "requested_at", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "KEYS_ONLY"},
                }
            ],
        )
        client.create_table(
            TableName=AUDIT_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
            ],
        )
        client.create_table(
            TableName=ENTITLEMENT_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
                {"AttributeName": "due_shard", "AttributeType": "S"},
                {"AttributeName": "due_at", "AttributeType": "N"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "due-index",
                    "KeySchema": [
                        {"AttributeName": "due_shard", "KeyType": "HASH"},
                        {"AttributeName": "due_at", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "KEYS_ONLY"},
                }
            ],
        )
        yield client


@pytest.fixture
def authority(dynamodb):
    return AuthorityStore(table_name=AUTHORITY_TABLE, audit_table_name=AUDIT_TABLE, region_name="us-east-1")


@pytest.fixture
def entitlements(dynamodb):
    return EntitlementStore(table_name=ENTITLEMENT_TABLE, region_name="us-east-1", due_shard_count=4)


# ---------------------------------------------------------------------------
# Authority store: immutable intents
# ---------------------------------------------------------------------------


def _saved(authority, intent_id: str, user: str, hours: float) -> None:
    identity = _identity(actor_id=f"actor-{user}", github_user_id=user)
    intent = dataclasses.replace(_intent(intent_id, identity=identity), requested_at=_aware(hours))
    authority.save_intent(intent, now=NOW)


def test_query_subject_intent_ids_returns_newest_first(authority):
    _saved(authority, "i-old", "101", -3)
    _saved(authority, "i-new", "101", -1)
    _saved(authority, "i-mid", "101", -2)
    _saved(authority, "i-other", "202", -1)

    rows = authority.query_subject_intent_ids("101", limit=10)

    assert [intent_id for intent_id, _ in rows] == ["i-new", "i-mid", "i-old"]
    assert [requested_at for _, requested_at in rows] == sorted((r for _, r in rows), reverse=True)
    assert authority.query_subject_intent_ids("202", limit=10)[0][0] == "i-other"
    assert len(authority.query_subject_intent_ids("101", limit=2)) == 2


@pytest.mark.parametrize("limit", [0, 51, -1])
def test_query_subject_intent_ids_bounds_limit(authority, limit):
    with pytest.raises(ValueError):
        authority.query_subject_intent_ids("101", limit=limit)


def test_an_intent_round_trips_with_every_field_intact(authority):
    intent = _intent()
    authority.save_intent(intent, now=NOW)

    loaded = authority.read_intent_for_action(intent.intent_id)

    assert loaded.intent == intent
    assert loaded.cancelled_at is None


def test_a_repository_intent_is_stored_without_a_target_kind(authority):
    item = authority._intent_item(_intent(), now=NOW)
    assert set(item) == {
        "pk",
        "sk",
        "intent_id",
        "actor_id",
        "organization_id",
        "repository_id",
        "role",
        "requested_duration_hours",
        "justification",
        "requested_at",
        "entitlement_key",
        "identity_actor_id",
        "identity_github_user_id",
        "identity_github_login",
        "identity_evidence_ref",
        "created_at",
    }


def _update_intent_row(authority, expression: str, values: dict) -> None:
    authority._table.update_item(
        Key={"pk": "INTENT#intent-1", "sk": authority_store_module._INTENT_SK},
        UpdateExpression=expression,
        ExpressionAttributeValues=values,
    )


@pytest.mark.parametrize("kind", ["team", "future", ""])
def test_an_intent_of_another_kind_is_never_read_as_a_repository(authority, kind):
    authority.save_intent(_intent(), now=NOW)
    # Repository fields are left in place on purpose: the kind alone must decide.
    _update_intent_row(authority, "SET target_kind = :kind", {":kind": kind})
    with pytest.raises(UnsupportedTargetKind) as refused:
        authority.read_intent_for_action("intent-1")
    assert refused.value.intent_id == "intent-1"


@pytest.mark.parametrize(("stored", "reported"), [("team", "team"), ("future", "future"), ("", "invalid")])
def test_the_refusal_names_the_kind_it_refused(authority, stored, reported):
    authority.save_intent(_intent(), now=NOW)
    _update_intent_row(authority, "SET target_kind = :kind", {":kind": stored})
    with pytest.raises(UnsupportedTargetKind) as refused:
        authority.read_intent_for_action("intent-1")
    assert refused.value.target_kind == reported
    assert isinstance(refused.value, AuthorityStoreError)


def test_the_kind_is_checked_before_any_repository_field(authority):
    authority.save_intent(_intent(), now=NOW)
    authority._table.update_item(
        Key={"pk": "INTENT#intent-1", "sk": authority_store_module._INTENT_SK},
        UpdateExpression="SET target_kind = :kind REMOVE repository_id, #role",
        ExpressionAttributeNames={"#role": "role"},
        ExpressionAttributeValues={":kind": "team"},
    )
    with pytest.raises(UnsupportedTargetKind):
        authority.read_intent_for_action("intent-1")


def test_an_intent_explicitly_marked_repository_reads_normally(authority):
    authority.save_intent(_intent(), now=NOW)
    _update_intent_row(authority, "SET target_kind = :kind", {":kind": "repository"})
    assert authority.read_intent_for_action("intent-1").intent == _intent()


def test_read_for_action_uses_a_strongly_consistent_read(authority, monkeypatch):
    """Decision 6: GSIs and eventually-consistent reads must never decide
    whether to mutate GitHub. The consistency is encoded in the STORE, not
    left to callers, so it is asserted on the wire call."""
    intent = _intent()
    authority.save_intent(intent, now=NOW)

    seen = {}
    original = authority._table.get_item

    def _spy(**kwargs):
        seen.update(kwargs)
        return original(**kwargs)

    monkeypatch.setattr(authority._table, "get_item", _spy)
    authority.read_intent_for_action(intent.intent_id)

    assert seen["ConsistentRead"] is True


def test_saving_a_second_intent_under_the_same_id_is_refused(authority):
    """Intents are IMMUTABLE (design section 4 step 3: "The GitHub authority
    creates the immutable request snapshot"). A second, DIFFERENT snapshot
    under a live intent id would let an approval bound to one digest be
    redirected at another role."""
    authority.save_intent(_intent(role="read"), now=NOW)

    with pytest.raises(IntentConflict):
        authority.save_intent(_intent(role="admin"), now=NOW)


def test_resaving_the_identical_intent_is_idempotent(authority):
    """A retried delivery of the SAME snapshot must not be an error -- only a
    conflicting one is."""
    intent = _intent()
    authority.save_intent(intent, now=NOW)
    authority.save_intent(intent, now=NOW)

    assert authority.read_intent_for_action(intent.intent_id).intent == intent


def test_cancellation_cannot_be_cleared(authority):
    """Design section 6 lists cancellation state as authority-owned. There is
    no un-cancel API, and re-saving the intent must not resurrect it."""
    intent = _intent()
    authority.save_intent(intent, now=NOW)
    authority.cancel_intent(intent.intent_id, reason="requester withdrew", now=NOW)

    authority.save_intent(intent, now=_aware(1))

    assert authority.read_intent_for_action(intent.intent_id).cancelled_at is not None


def test_a_replayed_cancellation_keeps_the_original_timestamp(authority):
    """`if_not_exists` on cancelled_at: a duplicate cancel delivery must not
    move the recorded cancellation time forward, which would misrepresent
    when authority was withdrawn in the audit record."""
    intent = _intent()
    authority.save_intent(intent, now=NOW)
    authority.cancel_intent(intent.intent_id, reason="first", now=NOW)
    first = authority.read_intent_for_action(intent.intent_id).cancelled_at

    authority.cancel_intent(intent.intent_id, reason="second", now=_aware(3))

    assert authority.read_intent_for_action(intent.intent_id).cancelled_at == first


def test_a_cancelled_intent_cannot_be_claimed_for_execution(authority):
    intent = _intent()
    authority.save_intent(intent, now=NOW)
    authority.cancel_intent(intent.intent_id, reason="requester withdrew", now=NOW)

    with pytest.raises(IntentCancelled):
        authority.claim_intent_for_execution(intent.intent_id, worker_id="worker-1", now=_aware(0.1))


def test_an_uncancelled_intent_can_be_claimed(authority):
    intent = _intent()
    authority.save_intent(intent, now=NOW)

    claim = authority.claim_intent_for_execution(intent.intent_id, worker_id="worker-1", now=NOW)

    assert claim.intent == intent


def test_evidence_is_stored_beside_its_intent_and_never_overwritten(authority):
    intent = _intent()
    authority.save_intent(intent, now=NOW)
    authority.save_evidence(intent.intent_id, evidence_id="approval-1", payload={"decision": "approved"}, now=NOW)

    with pytest.raises(IntentConflict):
        authority.save_evidence(
            intent.intent_id, evidence_id="approval-1", payload={"decision": "denied"}, now=_aware(1)
        )

    assert authority.read_evidence(intent.intent_id, "approval-1")["decision"] == "approved"


def test_audit_events_are_append_only(authority):
    """Design section 3: "Audit storage must prevent public roles from
    rewriting GitHub authority events." The store offers no update/delete,
    and a repeated event id is refused rather than silently overwriting."""
    authority.append_audit_event(intent_id="intent-1", event_id="ev-1", event={"kind": "approved"}, now=NOW)

    with pytest.raises(IntentConflict):
        authority.append_audit_event(intent_id="intent-1", event_id="ev-1", event={"kind": "denied"}, now=NOW)

    assert not hasattr(authority, "delete_audit_event")
    assert not hasattr(authority, "update_audit_event")


# ---------------------------------------------------------------------------
# Entitlement store: baseline tri-state round-trip
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("baseline_factory", [_present, _absent, _unknown], ids=["present", "absent", "unknown"])
def test_the_baseline_tri_state_round_trips(entitlements, baseline_factory):
    baseline = baseline_factory()
    key = "org-1/repo-1/gh-1"
    entitlements.save_first_baseline(key, baseline, now=NOW)

    loaded = entitlements.read_baseline_for_action(key)

    assert loaded.state is baseline.state
    assert loaded.known is baseline.known
    assert loaded.observed_at == baseline.observed_at
    if baseline.known:
        assert loaded.direct_role == baseline.direct_role
        assert loaded.source is baseline.source
        assert loaded.evidence_ref == baseline.evidence_ref
    else:
        with pytest.raises(ValueError, match="baseline_unresolved"):
            _ = loaded.direct_role
        assert loaded.reason == baseline.reason


def test_an_unknown_baseline_never_reads_back_as_absent(entitlements):
    """THE collapse this task must prevent: UNKNOWN persisted and reloaded
    must stay UNKNOWN. If it came back ABSENT, a later expiry would treat a
    user's permanent direct role as bot-created and delete it."""
    key = "org-1/repo-1/gh-1"
    entitlements.save_first_baseline(key, _unknown(), now=NOW)

    loaded = entitlements.read_baseline_for_action(key)

    assert loaded.state is DirectBaseline.State.UNKNOWN
    assert loaded.state is not DirectBaseline.State.ABSENT


def test_a_stored_item_missing_its_state_attribute_is_corrupt_not_absent(entitlements, dynamodb):
    """A missing attribute must FAIL LOUDLY. Reading it as None/ABSENT is
    exactly how the tri-state collapses through DynamoDB, since DynamoDB
    simply omits absent attributes rather than returning a null."""
    key = "org-1/repo-1/gh-1"
    entitlements.save_first_baseline(key, _present("write"), now=NOW)
    dynamodb.update_item(
        TableName=ENTITLEMENT_TABLE,
        Key={"pk": {"S": f"ENT#{key}"}, "sk": {"S": "BASELINE"}},
        UpdateExpression="REMOVE baseline_state",
    )

    with pytest.raises(CorruptBaselineItem):
        entitlements.read_baseline_for_action(key)


def test_reading_a_baseline_that_was_never_saved_returns_none(entitlements):
    """Distinct from a corrupt item: nothing saved is a legitimate state
    (the entitlement has no history), and callers must be able to tell it
    from a stored UNKNOWN."""
    assert entitlements.read_baseline_for_action("org-1/repo-1/never") is None


def test_the_baseline_read_path_is_strongly_consistent(entitlements, monkeypatch):
    key = "org-1/repo-1/gh-1"
    entitlements.save_first_baseline(key, _present("read"), now=NOW)

    seen = {}
    original = entitlements._table.get_item

    def _spy(**kwargs):
        seen.update(kwargs)
        return original(**kwargs)

    monkeypatch.setattr(entitlements._table, "get_item", _spy)
    entitlements.read_baseline_for_action(key)

    assert seen["ConsistentRead"] is True


def test_two_first_grants_cannot_save_different_baselines(entitlements):
    """The brief's headline conditional case. Two concurrent first grants
    each observe the repository and try to save what they saw; the LOSER of
    the conditional write must not overwrite the winner's observation, and
    must be told, because a baseline is what a later expiry restores."""
    key = "org-1/repo-1/gh-1"
    entitlements.save_first_baseline(key, _present("read"), now=NOW)

    with pytest.raises(BaselineConflict) as excinfo:
        entitlements.save_first_baseline(key, _absent(), now=NOW)

    assert entitlements.read_baseline_for_action(key).direct_role == "read"
    assert excinfo.value.stored.state is DirectBaseline.State.PRESENT


def test_a_second_first_grant_saving_the_SAME_baseline_is_idempotent(entitlements):
    """Duplicate SQS delivery of the same grant must not be an error -- only
    a genuinely CONFLICTING observation is."""
    key = "org-1/repo-1/gh-1"
    entitlements.save_first_baseline(key, _present("read"), now=NOW)
    entitlements.save_first_baseline(key, _present("read"), now=_aware(1))

    assert entitlements.read_baseline_for_action(key).direct_role == "read"


def test_an_unknown_baseline_does_not_satisfy_a_later_present_observation(entitlements):
    """UNKNOWN is not a blank slate to be filled in by whoever writes next.
    Resolving it is a deliberate, provenance-carrying operation, so a plain
    first-grant save must still conflict."""
    key = "org-1/repo-1/gh-1"
    entitlements.save_first_baseline(key, _unknown(), now=NOW)

    with pytest.raises(BaselineConflict):
        entitlements.save_first_baseline(key, _present("admin"), now=NOW)


# ---------------------------------------------------------------------------
# Entitlement store: generations, leases, nonces
# ---------------------------------------------------------------------------


def test_generations_advance_monotonically(entitlements):
    key = "org-1/repo-1/gh-1"
    begun = entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    first = begun.operation

    assert begun.created is True, "a fresh entitlement's first operation is CREATED, not observed"
    assert first.generation == 1

    _ready_expiry(
        entitlements,
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        generation=first.generation,
    )
    second = entitlements.record_active_grant(
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        expected_generation=first.generation,
        now=_aware(0.1),
    )

    assert second.generation == 2


def test_a_stale_generation_cannot_write(entitlements):
    """The fencing case: a slow predecessor holding generation N must not be
    able to write once a successor has advanced past it. Its write is
    REJECTED BY DYNAMODB's condition expression, not by a local check."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    _ready_expiry(
        entitlements,
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        generation=1,
    )
    entitlements.record_active_grant(
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        expected_generation=1,
        now=_aware(0.1),
    )

    with pytest.raises(StaleGeneration):
        entitlements.advance_generation(
            key,
            operation_id="op-1",
            expected_generation=1,
            state=OperationLifecycleState.REVOKED,
            outcome=ProviderOutcome.OBSERVED_SUCCESS,
            now=_aware(0.2),
        )

    assert entitlements.read_operation_for_action(key).state is OperationLifecycleState.ACTIVE
    assert entitlements.read_operation_for_action(key).generation == 2


def test_generations_never_go_backwards_even_when_asked(entitlements):
    """A caller passing a LOWER expected generation is a bug or an attack;
    either way the stored generation must be the one that decides."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )

    with pytest.raises(StaleGeneration):
        entitlements.advance_generation(
            key,
            operation_id="op-1",
            expected_generation=0,
            state=OperationLifecycleState.REVOCATION_PENDING,
            outcome=ProviderOutcome.NOT_ATTEMPTED,
            now=_aware(0.1),
        )

    assert entitlements.read_operation_for_action(key).generation == 1


def test_a_nonce_replay_returns_the_same_operation(entitlements):
    """Design section 4 step 3: "Replay is idempotent, not a new grant."
    Redelivery of the same authorization nonce must return the ORIGINAL
    operation rather than starting a second one at generation 1."""
    key = "org-1/repo-1/gh-1"
    first = entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    ).operation
    _ready_expiry(
        entitlements,
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        generation=1,
    )
    entitlements.record_active_grant(
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        expected_generation=1,
        now=_aware(0.1),
    )

    begun = entitlements.begin_operation(
        key, operation_id="op-2", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=_aware(0.2)
    )
    replayed = begun.operation

    assert begun.created is False, "a REPLAYED nonce created nothing -- the caller must observe, not act"
    assert replayed.operation_id == first.operation_id == "op-1"
    assert replayed.generation == 2
    assert replayed.state is OperationLifecycleState.ACTIVE


def test_a_nonce_replay_does_not_reset_the_lifecycle(entitlements):
    """Sharper than the id check: the replay must not roll an ACTIVE
    entitlement back to GRANT_PENDING, which would re-enqueue a grant that
    already happened."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    entitlements.advance_generation(
        key,
        operation_id="op-1",
        expected_generation=1,
        state=OperationLifecycleState.REVOKED,
        outcome=ProviderOutcome.OBSERVED_SUCCESS,
        now=_aware(0.1),
    )

    entitlements.begin_operation(
        key, operation_id="op-9", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=_aware(0.2)
    )

    assert entitlements.read_operation_for_action(key).state is OperationLifecycleState.REVOKED


def test_a_different_nonce_starts_a_new_operation(entitlements):
    """The control for the replay tests: nonce matching must be on the nonce,
    not on 'any second begin_operation returns the first'."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    entitlements.advance_generation(
        key,
        operation_id="op-1",
        expected_generation=1,
        state=OperationLifecycleState.REVOKED,
        outcome=ProviderOutcome.OBSERVED_SUCCESS,
        now=_aware(0.1),
    )

    begun = entitlements.begin_operation(
        key, operation_id="op-2", nonce="nonce-2", state=OperationLifecycleState.GRANT_PENDING, now=_aware(0.2)
    )
    second = begun.operation

    assert begun.created is True, "a DIFFERENT nonce starts a new operation, so this caller created it"
    assert second.operation_id == "op-2"
    assert second.state is OperationLifecycleState.GRANT_PENDING


def test_begin_operation_and_its_nonce_marker_are_written_atomically(entitlements, dynamodb):
    """Written in ONE transaction (brief: "Use transactions for claim +
    active-lease changes"). If the marker could land without the operation,
    a redelivery would find a marker pointing at nothing and refuse to make
    the grant that never happened."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )

    marker = dynamodb.get_item(
        TableName=ENTITLEMENT_TABLE,
        Key={"pk": {"S": f"ENT#{key}"}, "sk": {"S": "NONCE#nonce-1"}},
        ConsistentRead=True,
    )
    operation = dynamodb.get_item(
        TableName=ENTITLEMENT_TABLE,
        Key={"pk": {"S": f"ENT#{key}"}, "sk": {"S": "OPERATION"}},
        ConsistentRead=True,
    )

    assert marker["Item"]["operation_id"]["S"] == "op-1"
    assert operation["Item"]["operation_id"]["S"] == "op-1"


# ---------------------------------------------------------------------------
# Active leases and grants
# ---------------------------------------------------------------------------


def test_an_active_grant_is_recorded_with_its_absolute_expiry(entitlements):
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    grant = ManagedGrant(
        grant_id="grant-1",
        role="admin",
        granted_at=NOW,
        expires_at=_aware(4),
        revoked=False,
    )

    _ready_expiry(entitlements, key, grant, generation=1)
    entitlements.record_active_grant(key, grant, expected_generation=1, now=NOW)

    grants = entitlements.read_active_grants_for_action(key)
    assert [g.grant_id for g in grants] == ["grant-1"]
    assert grants[0].expires_at == _aware(4)
    assert grants[0].role == "admin"


def test_recording_an_active_grant_advances_the_generation(entitlements):
    """A grant landing IS an operation transition; it must fence out a
    concurrent revoke holding the old generation."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    grant = ManagedGrant(grant_id="g1", role="write", granted_at=NOW, expires_at=_aware(4), revoked=False)
    _ready_expiry(entitlements, key, grant, generation=1)
    entitlements.record_active_grant(key, grant, expected_generation=1, now=NOW)

    with pytest.raises(StaleGeneration):
        entitlements.record_active_grant(
            key,
            ManagedGrant(grant_id="g2", role="admin", granted_at=NOW, expires_at=_aware(8), revoked=False),
            expected_generation=1,
            now=NOW,
        )


def test_recording_a_grant_and_its_operation_state_is_one_transaction(entitlements, dynamodb):
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    grant = ManagedGrant(grant_id="g1", role="write", granted_at=NOW, expires_at=_aware(4), revoked=False)
    _ready_expiry(entitlements, key, grant, generation=1)
    entitlements.record_active_grant(key, grant, expected_generation=1, now=NOW)

    operation = entitlements.read_operation_for_action(key)
    assert operation.state is OperationLifecycleState.ACTIVE
    assert operation.generation == 2


def test_an_expiry_never_extends_past_the_originally_anchored_deadline(entitlements):
    """Design section 6: "Queue delays and retries never extend expiry."

    A redelivery carrying a LATER expires_at is now REFUSED rather than
    silently accepted-as-idempotent: the stored deadline is what expiry acts
    on, so a mismatch is a tampered or buggy redelivery, not a duplicate.
    Either way the stored deadline is unchanged."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    grant = ManagedGrant(grant_id="g1", role="write", granted_at=NOW, expires_at=_aware(4), revoked=False)
    _ready_expiry(entitlements, key, grant, generation=1)
    entitlements.record_active_grant(key, grant, expected_generation=1, now=NOW)

    later = ManagedGrant(grant_id="g1", role="write", granted_at=_aware(1), expires_at=_aware(9), revoked=False)
    with pytest.raises(GrantConflict):
        entitlements.record_active_grant(key, later, expected_generation=2, now=_aware(1))

    stored = {g.grant_id: g for g in entitlements.read_active_grants_for_action(key)}
    assert stored["g1"].expires_at == _aware(4)


# ---------------------------------------------------------------------------
# Due-time index: recovery sweeps (Tasks 16/19/20)
# ---------------------------------------------------------------------------


def test_due_rows_are_found_across_every_shard(entitlements):
    """The sweep must cover all shards -- a sweep reading only shard 0 would
    silently never expire three quarters of all grants."""
    for index in range(12):
        key = f"org-1/repo-1/gh-{index}"
        entitlements.begin_operation(
            key,
            operation_id=f"op-{index}",
            nonce=f"n-{index}",
            state=OperationLifecycleState.GRANT_PENDING,
            now=NOW,
        )
        _ready_expiry(
            entitlements,
            key,
            ManagedGrant(grant_id=f"g-{index}", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
            generation=1,
        )
        entitlements.record_active_grant(
            key,
            ManagedGrant(grant_id=f"g-{index}", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
            expected_generation=1,
            now=NOW,
        )

    due = entitlements.find_due(DueKind.EXPIRY, now=_aware(2))

    assert len(due) == 12
    assert len({d.entitlement_key for d in due}) == 12


def test_query_pagination_does_not_omit_overdue_rows(entitlements, monkeypatch):
    """A sweep that stops at the first page silently leaves grants live past
    their deadline. Forcing DynamoDB to page (Limit=1) makes the loop's
    absence a FAILURE, not a coincidence of small test data."""
    keys = [f"org-1/repo-1/gh-{index}" for index in range(6)]
    for index, key in enumerate(keys):
        entitlements.begin_operation(
            key,
            operation_id=f"op-{index}",
            nonce=f"n-{index}",
            state=OperationLifecycleState.GRANT_PENDING,
            now=NOW,
        )
        _ready_expiry(
            entitlements,
            key,
            ManagedGrant(grant_id=f"g-{index}", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
            generation=1,
        )
        entitlements.record_active_grant(
            key,
            ManagedGrant(grant_id=f"g-{index}", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
            expected_generation=1,
            now=NOW,
        )

    original = entitlements._table.query

    def _paged(**kwargs):
        kwargs["Limit"] = 1
        return original(**kwargs)

    monkeypatch.setattr(entitlements._table, "query", _paged)

    due = entitlements.find_due(DueKind.EXPIRY, now=_aware(2))

    assert {d.entitlement_key for d in due} == set(keys)


def test_rows_not_yet_due_are_excluded(entitlements):
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    _ready_expiry(
        entitlements,
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(4), revoked=False),
        generation=1,
    )
    entitlements.record_active_grant(
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(4), revoked=False),
        expected_generation=1,
        now=NOW,
    )

    assert entitlements.find_due(DueKind.EXPIRY, now=_aware(1)) == []
    assert [d.entitlement_key for d in entitlements.find_due(DueKind.EXPIRY, now=_aware(5))] == [key]


def test_a_terminal_row_drops_out_of_the_due_index(entitlements):
    """Sparse-index discipline: the due attributes are REMOVEd, never set to
    an empty string, so a revoked entitlement stops appearing in every
    subsequent sweep instead of being re-alerted forever."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    _ready_expiry(
        entitlements,
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        generation=1,
    )
    entitlements.record_active_grant(
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        expected_generation=1,
        now=NOW,
    )
    assert entitlements.find_due(DueKind.EXPIRY, now=_aware(2))

    # The EXPIRY due-row lives on the GRANT item now, so a terminal
    # operation transition alone cannot (and must not) clear it -- the grant
    # is revoked explicitly, then the operation goes terminal.
    entitlements.advance_generation(
        key,
        operation_id="op-1",
        expected_generation=2,
        state=OperationLifecycleState.REVOCATION_PENDING,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=_aware(1.5),
    )
    entitlements.revoke_grant(key, "g1", expected_generation=3, now=_aware(1.6))
    entitlements.advance_generation(
        key,
        operation_id="op-1",
        expected_generation=4,
        state=OperationLifecycleState.REVOKED,
        outcome=ProviderOutcome.OBSERVED_SUCCESS,
        now=_aware(2),
    )

    assert entitlements.find_due(DueKind.EXPIRY, now=_aware(3)) == []
    assert entitlements.find_due(DueKind.LEASE, now=_aware(3)) == []


def test_the_expiry_and_lease_due_kinds_are_separate_streams(entitlements):
    """One physical GSI, two logical streams (Task 16/19 expiry vs Task 20
    stale-lease recovery). An expiry sweep must not pick up lease rows."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key,
        operation_id="op-1",
        nonce="nonce-1",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW,
        lease_owner="worker-1",
        lease_expires_at=_aware(0.5),
    )

    assert entitlements.find_due(DueKind.EXPIRY, now=_aware(1)) == []
    assert [d.entitlement_key for d in entitlements.find_due(DueKind.LEASE, now=_aware(1))] == [key]


def test_the_due_index_projects_keys_only(entitlements, monkeypatch):
    """Decision 6, enforced structurally: the sweep CANNOT act on index data
    because the index carries none. Anything deciding a GitHub mutation has
    to re-read the item consistently."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    _ready_expiry(
        entitlements,
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        generation=1,
    )
    entitlements.record_active_grant(
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        expected_generation=1,
        now=NOW,
    )

    due = entitlements.find_due(DueKind.EXPIRY, now=_aware(2))

    # The sweep result carries an identity to re-read, never a role or a
    # decision -- if it carried the role, a caller could mutate GitHub from
    # eventually-consistent data.
    assert not hasattr(due[0], "role")
    assert not hasattr(due[0], "state")


def test_the_operation_read_path_is_strongly_consistent(entitlements, monkeypatch):
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )

    seen = {}
    original = entitlements._table.get_item

    def _spy(**kwargs):
        seen.update(kwargs)
        return original(**kwargs)

    monkeypatch.setattr(entitlements._table, "get_item", _spy)
    entitlements.read_operation_for_action(key)

    assert seen["ConsistentRead"] is True


def test_ttl_is_not_the_expiry_engine(entitlements, dynamodb):
    """Decision 5. The stored grant deadline must NOT be written to an
    attribute a DynamoDB TTL is configured on -- DynamoDB deletes TTL rows
    up to 48 hours late and on a best-effort basis, so a TTL-driven expiry
    would leave GitHub access live for days."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    _ready_expiry(
        entitlements,
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        generation=1,
    )
    entitlements.record_active_grant(
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        expected_generation=1,
        now=NOW,
    )

    item = dynamodb.get_item(
        TableName=ENTITLEMENT_TABLE,
        Key={"pk": {"S": f"ENT#{key}"}, "sk": {"S": "OPERATION"}},
        ConsistentRead=True,
    )["Item"]

    assert "ttl" not in item


def test_a_failed_revocation_stays_visible_to_the_expiry_sweep(entitlements):
    """A failed revocation is NOT terminal, and must stay swept.

    ``Operation``'s contract keeps a failed revocation at REVOCATION_PENDING
    with manual_review, never terminal FAILED -- a terminal failure would
    claim resolution while managed access is still live.

    CRUCIALLY this goes through the REALISTIC revoke path: design section 6
    requires the revoke worker to hold a LEASE while its GitHub call may
    still be in flight. An earlier cut of this test released the lease
    first, which is a path section 6 does not sanction, and so it passed
    while the real path silently destroyed the expiry due-row -- the lease
    and expiry streams shared one slot on the operation item.
    """
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    _ready_expiry(
        entitlements,
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        generation=1,
    )
    entitlements.record_active_grant(
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        expected_generation=1,
        now=NOW,
    )

    # The revoke worker TAKES A LEASE -- its GitHub call may be in flight.
    entitlements.advance_generation(
        key,
        operation_id="op-1",
        expected_generation=2,
        state=OperationLifecycleState.REVOCATION_PENDING,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=_aware(1.1),
        lease_owner="worker-1",
        lease_expires_at=_aware(1.2),
    )

    assert [d.entitlement_key for d in entitlements.find_due(DueKind.EXPIRY, now=_aware(2))] == [key], (
        "taking a revoke lease must not destroy the expiry due-row"
    )

    # The revoke was definitively rejected: not terminal, flagged, lease released.
    entitlements.advance_generation(
        key,
        operation_id="op-1",
        expected_generation=3,
        state=OperationLifecycleState.REVOCATION_PENDING,
        outcome=ProviderOutcome.DEFINITE_REJECTION,
        now=_aware(1.3),
        manual_review=True,
    )

    assert [d.entitlement_key for d in entitlements.find_due(DueKind.EXPIRY, now=_aware(9))] == [key], (
        "a failed revocation still has live managed access; it must remain findable by the sweep"
    )


# ---------------------------------------------------------------------------
# ACTIVE is entered ONLY by record_active_grant
# ---------------------------------------------------------------------------


def test_advance_generation_refuses_to_enter_active(entitlements):
    """Now that the EXPIRY due-row lives on the GRANT item, an ACTIVE
    transition that creates no grant creates no due row -- a live
    entitlement invisible to every sweep, i.e. silent permanent access.

    The invariant is ACTIVE <=> at least one grant item is in the index, so
    ACTIVE is reachable through record_active_grant alone. Encoded in the
    store API rather than left to caller discipline, because Tasks 16/19
    would otherwise inherit the hole."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )

    with pytest.raises(InvalidOperationState, match="ACTIVE"):
        entitlements.advance_generation(
            key,
            operation_id="op-1",
            expected_generation=1,
            state=OperationLifecycleState.ACTIVE,
            outcome=ProviderOutcome.OBSERVED_SUCCESS,
            now=NOW,
        )

    assert entitlements.find_due(DueKind.EXPIRY, now=_aware(99)) == []


# ---------------------------------------------------------------------------
# resolution_reason (Task 8, Ruling P2): WHY an operation resolved
# ---------------------------------------------------------------------------


def test_a_row_written_without_resolution_reason_deserialises_as_none(entitlements):
    """Every pre-Task-8 row has no such attribute. ``.get`` with a default,
    never ``item["resolution_reason"]`` -- a KeyError here would make every
    row written before this task unreadable after deploy."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )

    operation = entitlements.advance_generation(
        key,
        operation_id="op-1",
        expected_generation=1,
        state=OperationLifecycleState.REVOKED,
        outcome=ProviderOutcome.OBSERVED_SUCCESS,
        now=_aware(0.1),
    )

    assert operation.resolution_reason is None
    assert entitlements.read_operation_for_action(key).resolution_reason is None


def test_advance_generation_persists_a_resolution_reason_in_the_same_write(entitlements):
    """``resolution_reason`` is written in the SAME ``UpdateItem`` as the
    state transition, not a follow-up write that could land only half."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )

    operation = entitlements.advance_generation(
        key,
        operation_id="op-1",
        expected_generation=1,
        state=OperationLifecycleState.FAILED,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=_aware(0.1),
        resolution_reason="already_sufficient",
    )

    assert operation.resolution_reason == "already_sufficient"
    assert entitlements.read_operation_for_action(key).resolution_reason == "already_sufficient"


def test_a_reconcile_style_advance_with_no_reason_keeps_a_previously_recorded_one(entitlements):
    """The reconcile sweep's later NOT_ATTEMPTED -> FAILED ``UpdateItem`` must
    not ``REMOVE`` the attribute: passing no reason must never blank one that
    is already on the row, or the reason recorded at the original refusal is
    lost by the time an operator or Task 9's classifier reads it."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    entitlements.advance_generation(
        key,
        operation_id="op-1",
        expected_generation=1,
        state=OperationLifecycleState.GRANT_PENDING,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=_aware(0.1),
        resolution_reason="broker_unavailable",
    )

    operation = entitlements.advance_generation(
        key,
        operation_id="op-1",
        expected_generation=2,
        state=OperationLifecycleState.FAILED,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=_aware(0.2),
    )

    assert operation.resolution_reason == "broker_unavailable"
    assert entitlements.read_operation_for_action(key).resolution_reason == "broker_unavailable"


def test_record_refusal_reason_writes_only_when_state_and_fencing_match(entitlements):
    """Conditional: ``operation_id`` and ``generation`` must match, and the
    row must be ``grant_pending`` with outcome ``not_attempted`` -- the shape
    of a post-claim refusal where nothing was resolved. Best effort ON A
    LOSING RACE: a CONDITIONAL failure returns ``False`` rather than raising,
    so a losing race never turns into an exception the worker reports as a
    retryable delivery. (Fix round 1, M3: this is NOT exception-free in
    general -- ``record_refusal_reason`` re-raises any OTHER ``ClientError``,
    e.g. throttling, by the same store convention every other conditional
    write in this module follows; see
    ``test_a_throttled_reason_annotation_does_not_escape_the_refusal`` in
    test_grant.py for the caller-side swallow of that case.)"""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )

    wrote = entitlements.record_refusal_reason(
        key,
        operation_id="op-1",
        expected_generation=1,
        reason="repository_unverifiable",
        now=_aware(0.1),
    )

    assert wrote is True
    operation = entitlements.read_operation_for_action(key)
    assert operation.resolution_reason == "repository_unverifiable"
    # NOT resolved -- still grant_pending, still generation 1: this is a
    # refusal recorded WITHOUT advancing the fencing generation.
    assert operation.state is OperationLifecycleState.GRANT_PENDING
    assert operation.generation == 1


def test_record_refusal_reason_is_a_silent_no_op_on_a_stale_generation(entitlements):
    """A losing writer (stale generation) must not raise -- it returns False
    and leaves the row untouched, exactly as the module docstring promises:
    best effort, never into the worker's verdict."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )

    wrote = entitlements.record_refusal_reason(
        key,
        operation_id="op-1",
        expected_generation=99,
        reason="repository_unverifiable",
        now=_aware(0.1),
    )

    assert wrote is False
    assert entitlements.read_operation_for_action(key).resolution_reason is None


def test_record_refusal_reason_is_a_silent_no_op_once_the_operation_resolved(entitlements):
    """The condition also pins state=grant_pending and outcome=not_attempted:
    once an operation has resolved (e.g. to ACTIVE), a stray post-claim
    refusal write must not stamp a reason onto a settled row."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    _ready_expiry(
        entitlements,
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        generation=1,
    )
    entitlements.record_active_grant(
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        expected_generation=1,
        now=_aware(0.1),
    )

    wrote = entitlements.record_refusal_reason(
        key,
        operation_id="op-1",
        expected_generation=2,
        reason="repository_unverifiable",
        now=_aware(0.2),
    )

    assert wrote is False
    operation = entitlements.read_operation_for_action(key)
    assert operation.resolution_reason is None
    assert operation.state is OperationLifecycleState.ACTIVE


def test_a_new_operation_on_the_same_entitlement_does_not_inherit_the_old_reason(entitlements):
    """The reused-row hazard Ruling P2 exists to prevent, one layer down.

    Op N resolves ``FAILED`` + ``already_sufficient``. Op N+1 begins on the
    SAME entitlement under a NEW nonce (design section 6: the row is reused,
    never re-created) and is still ``grant_pending``/``not_attempted`` --
    the shape ``advance_generation``'s reconcile path would later resolve to
    FAILED with no reason of its own. Without clearing the old reason here,
    that later resolution would read as ``already_sufficient`` for a request
    that was never even attempted -- Task 9 would call it 'no change' for a
    user who was not granted, which is exactly backwards."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    entitlements.advance_generation(
        key,
        operation_id="op-1",
        expected_generation=1,
        state=OperationLifecycleState.FAILED,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=_aware(0.1),
        resolution_reason="already_sufficient",
    )

    entitlements.begin_operation(
        key, operation_id="op-2", nonce="nonce-2", state=OperationLifecycleState.GRANT_PENDING, now=_aware(0.2)
    )

    operation = entitlements.read_operation_for_action(key)
    assert operation.operation_id == "op-2"
    assert operation.resolution_reason is None


# ---------------------------------------------------------------------------
# Overlapping grants -- one due row EACH
# ---------------------------------------------------------------------------


def test_overlapping_grants_each_keep_their_own_due_row(entitlements):
    """Design section 6 computes the managed role as "the maximum of
    verified baseline direct role and unexpired managed grants" and
    recomputes "at each expiry" -- i.e. overlapping grants are expected.

    With one shared due slot the earlier deadline was not merely
    un-minimised, it was GONE: the later grant's write overwrote it and the
    early grant outlived its approval unnoticed. One due row per GRANT item
    makes min-over-unexpired fall out for free."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    _ready_expiry(
        entitlements,
        key,
        ManagedGrant(grant_id="early", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        generation=1,
    )
    entitlements.record_active_grant(
        key,
        ManagedGrant(grant_id="early", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        expected_generation=1,
        now=NOW,
    )
    # A second grant overlaps the first: ACTIVE is not "in flight", so a new
    # operation may start.
    second = entitlements.begin_operation(
        key, operation_id="op-2", nonce="nonce-2", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    ).operation
    _ready_expiry(
        entitlements,
        key,
        ManagedGrant(grant_id="late", role="admin", granted_at=NOW, expires_at=_aware(8), revoked=False),
        generation=second.generation,
    )
    entitlements.record_active_grant(
        key,
        ManagedGrant(grant_id="late", role="admin", granted_at=NOW, expires_at=_aware(8), revoked=False),
        expected_generation=second.generation,
        now=NOW,
    )

    early_due = entitlements.find_due(DueKind.EXPIRY, now=_aware(2))
    assert [(d.entitlement_key, d.grant_id) for d in early_due] == [(key, "early")], (
        "the earlier deadline must still be swept while the later grant is live"
    )

    both = entitlements.find_due(DueKind.EXPIRY, now=_aware(9))
    assert {d.grant_id for d in both} == {"early", "late"}


def test_a_new_nonce_is_still_refused_while_a_grant_is_in_flight(entitlements):
    """The control for the overlap change: narrowing the in-flight check to
    {GRANT_PENDING, REVOCATION_PENDING} must not make it vacuous. A second
    operation while a provider call may be in flight is still refused."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )

    with pytest.raises(StaleGeneration, match="in flight"):
        entitlements.begin_operation(
            key, operation_id="op-2", nonce="nonce-2", state=OperationLifecycleState.GRANT_PENDING, now=NOW
        )


# ---------------------------------------------------------------------------
# record_active_grant fences on STATE, not generation alone
# ---------------------------------------------------------------------------


def test_a_grant_cannot_land_on_an_active_entitlement_without_a_new_operation(entitlements):
    """IMPORTANT 2: fencing on the generation ALONE let a second grant land
    on an ACTIVE entitlement with no begin_operation at all -- which makes
    begin_operation's in-flight strictness decorative. Note this passes the
    CORRECT generation: only a state condition can catch it."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    _ready_expiry(
        entitlements,
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        generation=1,
    )
    entitlements.record_active_grant(
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        expected_generation=1,
        now=NOW,
    )
    operation = entitlements.read_operation_for_action(key)
    assert operation.state is OperationLifecycleState.ACTIVE

    with pytest.raises(InvalidOperationState):
        entitlements.record_active_grant(
            key,
            ManagedGrant(grant_id="g2", role="admin", granted_at=NOW, expires_at=_aware(8), revoked=False),
            expected_generation=operation.generation,
            now=NOW,
        )

    assert {g.grant_id for g in entitlements.read_active_grants_for_action(key)} == {"g1"}


def test_a_tampered_redelivery_is_refused(entitlements):
    """IMPORTANT 1: replay detection keyed on grant-row existence + ACTIVE
    state accepted a redelivery whose ROLE and EXPIRY had been altered,
    returning success while the stored row kept the original values -- the
    caller then believed it had granted admin for 99h. Compare the fields,
    the way save_intent and save_first_baseline already do."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    _ready_expiry(
        entitlements,
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        generation=1,
    )
    entitlements.record_active_grant(
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        expected_generation=1,
        now=NOW,
    )

    with pytest.raises(GrantConflict) as excinfo:
        entitlements.record_active_grant(
            key,
            ManagedGrant(grant_id="g1", role="admin", granted_at=NOW, expires_at=_aware(99), revoked=False),
            expected_generation=1,
            now=NOW,
        )

    assert excinfo.value.stored.role == "read"
    stored = {g.grant_id: g for g in entitlements.read_active_grants_for_action(key)}
    assert stored["g1"].role == "read"
    assert stored["g1"].expires_at == _aware(1)


def test_an_identical_redelivery_is_still_idempotent(entitlements):
    """The control for the tamper check: duplicate SQS delivery of the SAME
    grant must stay idempotent, or every retry becomes an incident."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    grant = ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False)
    _ready_expiry(entitlements, key, grant, generation=1)
    entitlements.record_active_grant(key, grant, expected_generation=1, now=NOW)

    replayed = entitlements.record_active_grant(key, grant, expected_generation=1, now=_aware(0.5))

    assert replayed.state is OperationLifecycleState.ACTIVE
    stored = {g.grant_id: g for g in entitlements.read_active_grants_for_action(key)}
    assert stored["g1"].expires_at == _aware(1)


# ---------------------------------------------------------------------------
# revoke_grant -- the REMOVE path
# ---------------------------------------------------------------------------


def test_revoking_a_grant_drops_it_out_of_the_due_index(entitlements):
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    _ready_expiry(
        entitlements,
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        generation=1,
    )
    entitlements.record_active_grant(
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        expected_generation=1,
        now=NOW,
    )
    entitlements.advance_generation(
        key,
        operation_id="op-1",
        expected_generation=2,
        state=OperationLifecycleState.REVOCATION_PENDING,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=_aware(1.1),
    )

    entitlements.revoke_grant(key, "g1", expected_generation=3, now=_aware(1.2))

    assert entitlements.find_due(DueKind.EXPIRY, now=_aware(9)) == []
    stored = {g.grant_id: g for g in entitlements.read_active_grants_for_action(key)}
    assert stored["g1"].revoked is True


def test_revoking_is_refused_unless_the_operation_is_revocation_pending(entitlements):
    """Consistency with record_active_grant: that lands only from
    GRANT_PENDING, this only from REVOCATION_PENDING. A revoke landing on an
    ACTIVE entitlement means nobody claimed the revocation."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    _ready_expiry(
        entitlements,
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        generation=1,
    )
    entitlements.record_active_grant(
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        expected_generation=1,
        now=NOW,
    )

    with pytest.raises(InvalidOperationState):
        entitlements.revoke_grant(key, "g1", expected_generation=2, now=_aware(1.2))


def test_revoking_the_same_grant_twice_is_idempotent(entitlements):
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    _ready_expiry(
        entitlements,
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        generation=1,
    )
    entitlements.record_active_grant(
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        expected_generation=1,
        now=NOW,
    )
    entitlements.advance_generation(
        key,
        operation_id="op-1",
        expected_generation=2,
        state=OperationLifecycleState.REVOCATION_PENDING,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=_aware(1.1),
    )
    entitlements.revoke_grant(key, "g1", expected_generation=3, now=_aware(1.2))

    entitlements.revoke_grant(key, "g1", expected_generation=4, now=_aware(1.3))

    assert entitlements.find_due(DueKind.EXPIRY, now=_aware(9)) == []


def test_a_terminal_operation_does_not_hide_an_unrevoked_grant(entitlements):
    """Fail-safe direction. advance_generation is a single-item update and
    cannot clear grant rows; rather than pretend otherwise, a terminal
    operation whose grant was never revoked leaves that grant IN the index.
    A REVOKED operation with a live grant is precisely the inconsistency the
    sweep exists to find -- findable beats invisible."""
    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )
    _ready_expiry(
        entitlements,
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        generation=1,
    )
    entitlements.record_active_grant(
        key,
        ManagedGrant(grant_id="g1", role="read", granted_at=NOW, expires_at=_aware(1), revoked=False),
        expected_generation=1,
        now=NOW,
    )
    entitlements.advance_generation(
        key,
        operation_id="op-1",
        expected_generation=2,
        state=OperationLifecycleState.REVOKED,
        outcome=ProviderOutcome.OBSERVED_SUCCESS,
        now=_aware(1.1),
    )

    assert [d.grant_id for d in entitlements.find_due(DueKind.EXPIRY, now=_aware(9))] == ["g1"]


def test_a_transaction_conflict_is_not_reported_as_a_missing_operation(entitlements, monkeypatch):
    """A TransactionCanceledException is not always a condition failure. A
    TransactionConflict (concurrent write to the same item) was landing in
    the nonce-replay branch and surfacing as OperationNotFound, which sends
    an operator hunting for a row that exists."""
    from botocore.exceptions import ClientError

    def _conflict(**kwargs):
        raise ClientError(
            {
                "Error": {"Code": "TransactionCanceledException", "Message": "Transaction cancelled"},
                "CancellationReasons": [{"Code": "TransactionConflict"}, {"Code": "None"}],
            },
            "TransactWriteItems",
        )

    monkeypatch.setattr(entitlements._client, "transact_write_items", _conflict)

    with pytest.raises(ClientError, match="TransactionCanceledException"):
        entitlements.begin_operation(
            "org-1/repo-1/gh-1",
            operation_id="op-1",
            nonce="nonce-1",
            state=OperationLifecycleState.GRANT_PENDING,
            now=NOW,
        )


# ---------------------------------------------------------------------------
# Stuck in-flight detection (store half): the Scan, the predicate, and the
# exception that carries the blocker
# ---------------------------------------------------------------------------


def _stored_operation(**overrides):
    from src.github_jit.entitlement_store import StoredOperation

    fields = {
        "entitlement_key": "org-1/repo-1/gh-1",
        "operation_id": "op_n_1",
        "state": OperationLifecycleState.GRANT_PENDING,
        "outcome": ProviderOutcome.NOT_ATTEMPTED,
        "generation": 7,
        "manual_review": False,
        "lease_owner": None,
        "lease_expires_at": None,
        "updated_at": NOW,
    }
    fields.update(overrides)
    return StoredOperation(**fields)


def test_scan_in_flight_operation_keys_returns_only_in_flight_operation_rows_and_pages(entitlements):
    grant_pending_key = "org-1/repo-1/gh-grant"
    revocation_pending_key = "org-1/repo-1/gh-revoke"
    failed_key = "org-1/repo-1/gh-failed"
    for key, state in (
        (grant_pending_key, OperationLifecycleState.GRANT_PENDING),
        (revocation_pending_key, OperationLifecycleState.REVOCATION_PENDING),
        (failed_key, OperationLifecycleState.GRANT_PENDING),
    ):
        entitlements.begin_operation(
            key,
            operation_id=f"op-{key}",
            nonce=f"n-{key}",
            state=state,
            now=NOW,
        )
    entitlements.advance_generation(
        failed_key,
        operation_id=f"op-{failed_key}",
        expected_generation=1,
        state=OperationLifecycleState.FAILED,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=NOW,
    )
    # Rows that share the table but are NOT in-flight operation rows. A
    # filter missing the ``sk`` or the ``state`` half would return these.
    entitlements.save_first_baseline("org-1/repo-1/gh-baseline-only", _present("read"), now=NOW)
    entitlements._table.put_item(
        Item={
            "pk": "ENT#org-1/repo-1/gh-active",
            "sk": "OPERATION",
            "entitlement_key": "org-1/repo-1/gh-active",
            "state": OperationLifecycleState.ACTIVE.value,
        }
    )
    entitlements._table.put_item(
        Item={
            "pk": f"ENT#{grant_pending_key}",
            "sk": "GRANT#g-1",
            "entitlement_key": grant_pending_key,
            "state": OperationLifecycleState.GRANT_PENDING.value,
        }
    )

    assert sorted(entitlements.scan_in_flight_operation_keys()) == sorted([grant_pending_key, revocation_pending_key])


def test_scan_in_flight_operation_keys_follows_last_evaluated_key_past_an_empty_page(entitlements):
    pages = [
        {"Items": [], "LastEvaluatedKey": {"pk": "x", "sk": "y"}},
        {"Items": [{"entitlement_key": "org-1/repo-1/gh-1"}]},
    ]
    calls = []

    def _fake_scan(**kwargs):
        calls.append(kwargs)
        return pages[len(calls) - 1]

    entitlements._table.scan = _fake_scan

    assert entitlements.scan_in_flight_operation_keys() == ["org-1/repo-1/gh-1"]
    assert len(calls) == 2, "an EMPTY page with a LastEvaluatedKey is normal for a filtered Scan: keep going"
    assert calls[1]["ExclusiveStartKey"] == {"pk": "x", "sk": "y"}


def _scan_pages(entitlements, monkeypatch, pages, clock):
    calls = []

    def _fake_scan(**kwargs):
        calls.append(kwargs)
        clock["now"] += 10.0
        return pages[len(calls) - 1]

    entitlements._table.scan = _fake_scan
    monkeypatch.setattr("src.github_jit.entitlement_store.time.monotonic", lambda: clock["now"])
    return calls


def test_the_in_flight_scan_logs_pages_scanned_and_matched(entitlements, monkeypatch, caplog):
    caplog.set_level("INFO", logger="src.github_jit.entitlement_store")
    pages = [
        {"Items": [{"entitlement_key": "a"}], "ScannedCount": 1000, "LastEvaluatedKey": {"pk": "x", "sk": "y"}},
        {"Items": [], "ScannedCount": 500},
    ]
    _scan_pages(entitlements, monkeypatch, pages, {"now": 100.0})

    assert entitlements.scan_in_flight_operation_keys() == ["a"]

    lines = [r.getMessage() for r in caplog.records if "in_flight_scan" in r.getMessage()]
    assert lines == ["github_jit.reconcile.in_flight_scan pages=2 scanned=1500 matched=1 seconds=20.0"]


def test_a_slow_in_flight_scan_logs_scan_slow(entitlements, monkeypatch, caplog):
    from src.github_jit import entitlement_store

    caplog.set_level("INFO", logger="src.github_jit.entitlement_store")
    assert entitlement_store.IN_FLIGHT_SCAN_SLOW_SECONDS == 60.0
    pages = [{"Items": [], "ScannedCount": 10, "LastEvaluatedKey": {"pk": "x", "sk": "y"}} for _ in range(5)] + [
        {"Items": [], "ScannedCount": 10}
    ]
    _scan_pages(entitlements, monkeypatch, pages, {"now": 0.0})

    entitlements.scan_in_flight_operation_keys()

    slow = [r for r in caplog.records if "in_flight_scan_slow" in r.getMessage()]
    assert len(slow) == 1 and slow[0].levelname == "WARNING"
    assert "pages=6 scanned=60 matched=0 seconds=60.0" in slow[0].getMessage()


def test_a_fast_in_flight_scan_logs_no_slow_warning(entitlements, monkeypatch, caplog):
    caplog.set_level("INFO", logger="src.github_jit.entitlement_store")
    _scan_pages(entitlements, monkeypatch, [{"Items": [], "ScannedCount": 3}], {"now": 0.0})

    entitlements.scan_in_flight_operation_keys()

    assert not any("in_flight_scan_slow" in r.getMessage() for r in caplog.records)


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        pytest.param({"updated_at": NOW - timedelta(minutes=16)}, True, id="leaseless-16min"),
        pytest.param({"updated_at": NOW - timedelta(minutes=15)}, False, id="leaseless-exactly-15min-is-not-stale"),
        pytest.param({"updated_at": NOW - timedelta(minutes=14)}, False, id="leaseless-14min"),
        pytest.param(
            {
                "lease_owner": "w1",
                "lease_expires_at": NOW + timedelta(seconds=30),
                "updated_at": NOW - timedelta(hours=2),
            },
            False,
            id="live-lease-however-old",
        ),
        pytest.param(
            {
                "lease_owner": "w1",
                "lease_expires_at": NOW - timedelta(minutes=20),
                "updated_at": NOW - timedelta(minutes=20),
            },
            True,
            id="dead-lease-20min",
        ),
        pytest.param(
            {"state": OperationLifecycleState.FAILED, "updated_at": NOW - timedelta(days=1)}, False, id="terminal"
        ),
        pytest.param(
            {
                "state": OperationLifecycleState.REVOCATION_PENDING,
                "manual_review": True,
                "updated_at": NOW - timedelta(hours=1),
            },
            True,
            id="manual-review-revocation",
        ),
    ],
)
def test_is_stuck_in_flight(overrides, expected):
    from src.github_jit.entitlement_store import is_stuck_in_flight

    assert is_stuck_in_flight(_stored_operation(**overrides), NOW) is expected


def test_begin_operation_in_flight_raises_operation_in_flight_carrying_current(entitlements):
    from src.github_jit.entitlement_store import OperationInFlight

    key = "org-1/repo-1/gh-1"
    entitlements.begin_operation(
        key, operation_id="op-1", nonce="nonce-1", state=OperationLifecycleState.GRANT_PENDING, now=NOW
    )

    with pytest.raises(OperationInFlight) as excinfo:
        entitlements.begin_operation(
            key, operation_id="op-2", nonce="nonce-2", state=OperationLifecycleState.GRANT_PENDING, now=NOW
        )

    # Existing ``except StaleGeneration`` / ``except EntitlementStoreError`` handlers must keep matching.
    assert isinstance(excinfo.value, StaleGeneration)
    assert excinfo.value.current.operation_id == "op-1"


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        pytest.param({"updated_at": NOW - timedelta(days=4)}, True, id="leaseless-4-days"),
        pytest.param({"updated_at": NOW - timedelta(seconds=61)}, True, id="leaseless-just-over-60s"),
        pytest.param({"updated_at": NOW - timedelta(seconds=60)}, False, id="leaseless-exactly-60s"),
        pytest.param({"updated_at": NOW - timedelta(seconds=30)}, False, id="leaseless-old-version-worker-mid-flight"),
        pytest.param(
            {
                "lease_owner": "w1",
                "lease_expires_at": NOW + timedelta(seconds=5),
                "updated_at": NOW - timedelta(hours=1),
            },
            False,
            id="live-lease",
        ),
        pytest.param(
            {"lease_owner": "w1", "lease_expires_at": NOW - timedelta(minutes=11)}, True, id="lease-expired-11min"
        ),
        pytest.param(
            {"lease_owner": "w1", "lease_expires_at": NOW - timedelta(minutes=10)},
            False,
            id="lease-expired-exactly-10min",
        ),
        pytest.param(
            {"lease_owner": "w1", "lease_expires_at": NOW - timedelta(minutes=2)},
            False,
            id="lease-just-expired-sweep-about-to-reap",
        ),
    ],
)
def test_blocked_by_stale(overrides, expected):
    from src.github_jit.entitlement_store import blocked_by_stale

    assert blocked_by_stale(_stored_operation(**overrides), NOW) is expected
