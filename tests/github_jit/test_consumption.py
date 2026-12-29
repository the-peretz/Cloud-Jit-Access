"""Consuming a signed authorization: the WORKER's half of the last gate.

The worker is a different principal from the authority. It holds
``kms:Verify`` and not ``kms:Sign``, and it may READ the authority table but
never write it. So everything here is: prove the envelope is ours, prove the
world still agrees with it, then consume the nonce ATOMICALLY into an
operation -- and observe rather than duplicate when the same delivery arrives
twice.

WHY THE TESTS BUILD THE ENVELOPE THROUGH ``authorize_execution`` AND NOT BY
HAND. An envelope a test constructs is an envelope production may never
produce. Every case below mints through the real authority path, so the
scenario is reachable from a real approval; the ones that then TAMPER do so
the way an attacker would -- by editing bytes the authority already signed.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws

AUTHORITY_TABLE = "test-consume-authority"
AUDIT_TABLE = "test-consume-audit"
ENTITLEMENT_TABLE = "test-consume-entitlements"

NOW = datetime(2026, 9, 6, 12, 0, tzinfo=UTC)
INTENT_ID = "gh_consume_0001"
ACTOR = "U0REQUESTER"
ORG_ID = "O_kgDOAcmeSec"
REPO_ID = "R_kgDOAbCdEf"
USER_ID = "MDQ6VXNlcjE="
INSTALLATION_ID = "82000002"


class _Harness:
    def __init__(self, kms, key_id):
        from src.github_jit.authority_store import AuthorityStore
        from src.github_jit.entitlement_store import EntitlementStore
        from src.github_jit.signing import GRANT_AUDIENCE, AuthorizationSigner, AuthorizationVerifier

        self.kms = kms
        self.key_id = key_id
        self.store = AuthorityStore(table_name=AUTHORITY_TABLE, audit_table_name=AUDIT_TABLE, region_name="us-east-1")
        self.entitlements = EntitlementStore(table_name=ENTITLEMENT_TABLE, region_name="us-east-1")
        self.signer = AuthorizationSigner(kms_client=kms, key_id=key_id)
        self.verifier = AuthorizationVerifier(kms_client=kms, key_id=key_id, audience=GRANT_AUDIENCE)

    def intent(self):
        from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity

        return GrantIntent(
            intent_id=INTENT_ID,
            identity=VerifiedGitHubIdentity(
                actor_id=ACTOR, github_user_id=USER_ID, github_login="dana", evidence_ref="saml:dana@acme.example"
            ),
            actor_id=ACTOR,
            organization_id=ORG_ID,
            repository_id=REPO_ID,
            role="write",
            requested_duration_hours=4,
            justification="incident 4821",
            requested_at=NOW,
        )

    def approve(self, intent):
        """The intent plus the decision row an approval leaves behind."""
        self.store.save_intent(intent, now=NOW)
        self.store.save_evidence(
            INTENT_ID,
            evidence_id="decision",
            payload={"decision": "approve", "approver_id": "U0APPROVER", "approved_duration_hours": 4},
            now=NOW,
        )

    def issue(self, intent, *, now=NOW, ttl_seconds=120):
        """Mint through the REAL authority path, never by hand."""
        from src.github_jit.authority import authorize_execution
        from src.github_jit.signing import GRANT_ACTION, GRANT_AUDIENCE

        return authorize_execution(
            store=self.store,
            signer=self.signer,
            intent=intent,
            approved_duration_hours=4,
            policy_version="8",
            installation_id=INSTALLATION_ID,
            action=GRANT_ACTION,
            audience=GRANT_AUDIENCE,
            ttl_seconds=ttl_seconds,
            now=now,
        )

    def consume(self, token, *, now=NOW, lease_owner="worker-1", lease_expires_at=None):
        from src.github_jit.authority import consume_authorization

        return consume_authorization(
            token,
            verifier=self.verifier,
            authority_store=self.store,
            entitlement_store=self.entitlements,
            now=now,
            lease_owner=lease_owner,
            lease_expires_at=lease_expires_at if lease_expires_at is not None else now + timedelta(seconds=40),
        )

    def operation_item(self, entitlement_key):
        return (
            boto3.resource("dynamodb", region_name="us-east-1")
            .Table(ENTITLEMENT_TABLE)
            .get_item(Key={"pk": f"ENT#{entitlement_key}", "sk": "OPERATION"}, ConsistentRead=True)["Item"]
        )


@pytest.fixture
def harness():
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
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
        kms = boto3.client("kms", region_name="us-east-1")
        key_id = kms.create_key(KeyUsage="SIGN_VERIFY", KeySpec="RSA_4096")["KeyMetadata"]["KeyId"]
        yield _Harness(kms, key_id)


def _patch_authorization_row(monkeypatch, harness, row):
    """Override ONLY the authorization row; every other evidence read is real.

    A blanket ``read_evidence`` stub would also answer the CANCELLATION and
    DECISION lookups, which run first -- so the test would refuse for the
    wrong reason and prove nothing about supersession. Delegating keeps the
    rest of the path genuine.
    """
    real = type(harness.store).read_evidence

    def patched(self, intent_id, evidence_id):
        if evidence_id == "authorization":
            return row
        return real(self, intent_id, evidence_id)

    monkeypatch.setattr(type(harness.store), "read_evidence", patched)


# ---------------------------------------------------------------------------
# The happy path, so every refusal below is a real difference
# ---------------------------------------------------------------------------


def test_a_current_authorization_is_consumed_into_a_new_operation(harness):
    intent = harness.intent()
    harness.approve(intent)
    issued = harness.issue(intent)

    claim = harness.consume(issued.token)

    assert claim.entitlement_key == intent.entitlement_key()
    assert claim.nonce == issued.nonce
    assert claim.authorization.role == "write"
    assert claim.replayed is False

    operation = harness.entitlements.read_operation_for_action(intent.entitlement_key())
    assert operation is not None
    # The operation id is derived from the nonce, so this asserts the nonce
    # was actually consumed into THIS operation rather than some other one.
    assert operation.operation_id == f"op_{issued.nonce}"


# ---------------------------------------------------------------------------
# The claim takes the worker's lease, so the sweep can see an abandoned claim
# ---------------------------------------------------------------------------


def _assert_leased_and_due(harness, entitlement_key, *, owner, expires_at):
    from src.github_jit.entitlement_store import DueKind

    item = harness.operation_item(entitlement_key)
    assert item["lease_owner"] == owner
    assert item["lease_expires_at"] == expires_at.isoformat()
    assert item["due_kind"] == "lease"
    assert int(item["due_at"]) == int(expires_at.timestamp())
    due = harness.entitlements.find_due(DueKind.LEASE, now=expires_at + timedelta(seconds=1))
    assert [d.entitlement_key for d in due] == [entitlement_key], "the sweep must be able to find the claimed row"


def test_a_first_claim_carries_the_workers_lease_and_a_lease_due_row(harness):
    intent = harness.intent()
    harness.approve(intent)
    issued = harness.issue(intent)
    deadline = NOW + timedelta(seconds=40)

    harness.consume(issued.token, lease_owner="w1", lease_expires_at=deadline)

    _assert_leased_and_due(harness, intent.entitlement_key(), owner="w1", expires_at=deadline)


def test_a_claim_that_reuses_a_resolved_row_carries_the_lease(harness):
    """The prod row went through THIS path (generation 7): ``_start_next_operation``
    explicitly REMOVEs the lease attributes when none is passed."""
    from src.github_jit.models import OperationLifecycleState, ProviderOutcome

    intent = harness.intent()
    harness.approve(intent)
    first = harness.issue(intent)
    claim = harness.consume(first.token)
    harness.entitlements.advance_generation(
        intent.entitlement_key(),
        operation_id=claim.operation_id,
        expected_generation=claim.generation,
        state=OperationLifecycleState.FAILED,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=NOW + timedelta(seconds=5),
    )

    later = NOW + timedelta(seconds=300)
    renewed = harness.issue(intent, now=later)
    deadline = later + timedelta(seconds=40)
    reclaim = harness.consume(renewed.token, now=later, lease_owner="w2", lease_expires_at=deadline)

    assert reclaim.generation == claim.generation + 2, "this must be the reuse path, not a first claim"
    _assert_leased_and_due(harness, intent.entitlement_key(), owner="w2", expires_at=deadline)


def test_consume_authorization_requires_a_lease(harness):
    """No default: a caller that forgets the lease silently reintroduces the
    invisible, entitlement-blocking GRANT_PENDING row."""
    from src.github_jit.authority import consume_authorization

    intent = harness.intent()
    harness.approve(intent)
    issued = harness.issue(intent)

    with pytest.raises(TypeError):
        consume_authorization(
            issued.token,
            verifier=harness.verifier,
            authority_store=harness.store,
            entitlement_store=harness.entitlements,
            now=NOW,
        )
    assert harness.entitlements.read_operation_for_action(intent.entitlement_key()) is None


def test_a_replayed_claim_does_not_overwrite_the_original_lease(harness):
    """A redelivery OBSERVES. A second worker rewriting the lease would extend
    or steal the first worker's liveness window."""
    intent = harness.intent()
    harness.approve(intent)
    issued = harness.issue(intent)
    first_deadline = NOW + timedelta(seconds=40)

    harness.consume(issued.token, lease_owner="w1", lease_expires_at=first_deadline)
    replay = harness.consume(
        issued.token,
        now=NOW + timedelta(seconds=10),
        lease_owner="w2",
        lease_expires_at=NOW + timedelta(seconds=50),
    )

    assert replay.replayed is True
    _assert_leased_and_due(harness, intent.entitlement_key(), owner="w1", expires_at=first_deadline)


# ---------------------------------------------------------------------------
# Repeat delivery OBSERVES; it does not create a second operation
# ---------------------------------------------------------------------------


def test_a_repeat_delivery_of_the_SAME_envelope_observes_the_existing_operation(harness):
    """SQS redelivers. Design section 4 step 3: "Replay is idempotent, not a
    new grant." The second consumption must return the SAME operation, at its
    CURRENT state -- never a second one, and never a state rewind."""
    intent = harness.intent()
    harness.approve(intent)
    issued = harness.issue(intent)

    first = harness.consume(issued.token)
    second = harness.consume(issued.token, now=NOW + timedelta(seconds=30))

    assert second.operation_id == first.operation_id
    assert second.replayed is True, "a redelivery must be reported as an observation, not as a fresh claim"
    assert second.generation == first.generation, "a redelivery must not bump the fencing generation"


def test_a_repeat_delivery_does_not_rewind_an_operation_that_has_moved_on(harness):
    """The sharpest form: the operation is already ACTIVE because the grant
    succeeded, and the redelivery arrives afterwards. Rewinding it to
    GRANT_PENDING would re-enqueue a grant that already happened."""
    from src.github_jit.models import ManagedGrant, OperationLifecycleState

    intent = harness.intent()
    harness.approve(intent)
    issued = harness.issue(intent)
    first = harness.consume(issued.token)

    # ACTIVE is entered ONLY through record_active_grant, which writes the
    # grant row and the transition in one transaction -- going via
    # advance_generation is refused by the store, so this drives the real
    # path the grant worker will drive.
    #
    # TASK 16: and that real path requires durable expiry delivery to be
    # proven ready FIRST. Established here through the real store methods,
    # against the SAME anchored deadline the envelope carries -- reserving
    # against a different one would be refused, which is the point.
    grant_id = f"g_{issued.nonce}"
    harness.entitlements.reserve_expiry(
        intent.entitlement_key(),
        grant_id=grant_id,
        intent_id=intent.intent_id,
        organization_id=intent.organization_id,
        granted_at=NOW,
        expires_at=issued.grant_deadline,
        authorization_generation=first.generation,
        expected_generation=first.generation,
        now=NOW,
    )
    harness.entitlements.mark_expiry_delivery_ready(
        intent.entitlement_key(),
        grant_id=grant_id,
        expires_at=issued.grant_deadline,
        schedule_name=f"github-expiry-{grant_id}",
        schedule_arn=(f"arn:aws:scheduler:us-east-1:123456789012:schedule/cloud-access-bot/github-expiry-{grant_id}"),
        now=NOW,
    )
    harness.entitlements.record_active_grant(
        intent.entitlement_key(),
        ManagedGrant(
            grant_id=grant_id,
            role="write",
            granted_at=NOW,
            expires_at=issued.grant_deadline,
            revoked=False,
        ),
        expected_generation=first.generation,
        now=NOW,
    )

    replay = harness.consume(issued.token, now=NOW + timedelta(seconds=60))

    assert replay.replayed is True
    assert replay.state is OperationLifecycleState.ACTIVE, "a redelivery must observe the CURRENT state, not reset it"


# ---------------------------------------------------------------------------
# Concurrent consumption
# ---------------------------------------------------------------------------


def test_two_workers_racing_the_same_authorization_produce_ONE_operation(harness):
    """Two SEQUENTIAL deliveries. Exactly one claims, the other observes.

    Kept, but note what it does NOT prove: the second call's own read sees the
    first call's committed write, so this passes even if ``replayed`` is
    computed from a before-read that a true race would render useless. The
    test below is the one that closes that.
    """
    intent = harness.intent()
    harness.approve(intent)
    issued = harness.issue(intent)

    first = harness.consume(issued.token)
    second = harness.consume(issued.token)

    assert first.operation_id == second.operation_id
    assert [first.replayed, second.replayed] == [False, True]


def test_a_TRUE_RACE_reports_exactly_one_creator_and_one_observer(harness, monkeypatch):
    """THE RACE THE SEQUENTIAL TEST CANNOT SEE.

    ``replayed`` was derived from a read taken BEFORE ``begin_operation``.
    Two concurrent FIRST deliveries both read ``None``, both call
    ``begin_operation`` -- one creates the row, one gets the existing row
    back -- and BOTH concluded ``replayed=False``. Both would then act, and
    this task's own report tells Task 13 that ``replayed`` "is not advisory".
    Under concurrency it lied.

    The interleaving is forced rather than hoped for: the second consumption
    is driven from INSIDE the first one's ``begin_operation``, at the moment
    both have already taken their before-reads. That is exactly the window a
    real race occupies, and it is unreachable by calling the two in sequence.

    The fix moves the answer to where it is already known --
    ``begin_operation`` either completes its transaction or lands in the
    ConditionalCheckFailed branch -- so ``created`` is a fact the store
    reports rather than a guess the caller reconstructs.
    """
    intent = harness.intent()
    harness.approve(intent)
    issued = harness.issue(intent)

    real_begin = type(harness.entitlements).begin_operation
    outcomes = []
    reentered = False

    def racing_begin(self, entitlement_key, **kwargs):
        nonlocal reentered
        if not reentered:
            reentered = True
            # The SECOND worker runs to completion here -- after the first
            # worker's before-read and before its write. Both therefore
            # observed an empty entitlement.
            outcomes.append(("second", harness.consume(issued.token)))
        return real_begin(self, entitlement_key, **kwargs)

    monkeypatch.setattr(type(harness.entitlements), "begin_operation", racing_begin)
    outcomes.append(("first", harness.consume(issued.token)))

    claims = dict(outcomes)
    assert claims["first"].operation_id == claims["second"].operation_id, "one nonce must yield ONE operation"
    assert sorted([claims["first"].replayed, claims["second"].replayed]) == [False, True], (
        "exactly one racer may believe it created the operation; the other must observe. "
        f"got first={claims['first'].replayed} second={claims['second'].replayed}"
    )


def test_two_DIFFERENT_authorizations_for_one_entitlement_cannot_both_be_in_flight(harness):
    """Design section 6: "Serialize grant and revoke operations per
    entitlement." A renewal minted while the predecessor's GitHub call may
    still be running must not start a second operation."""
    from src.github_jit.entitlement_store import StaleGeneration

    intent = harness.intent()
    harness.approve(intent)
    first = harness.issue(intent)
    harness.consume(first.token)

    renewed = harness.issue(intent, now=NOW + timedelta(seconds=200))

    with pytest.raises(StaleGeneration):
        harness.consume(renewed.token, now=NOW + timedelta(seconds=200))


# ---------------------------------------------------------------------------
# CURRENT state is read AFTER the envelope validates, and it can veto
# ---------------------------------------------------------------------------


def test_a_cancellation_after_signing_stops_a_perfectly_valid_envelope(harness):
    """THE POINT OF READING CURRENT STATE. The signature proves the envelope
    was minted. It cannot prove the intent was not withdrawn thirty seconds
    later -- and a cancelled intent must NEVER yield a usable authorization
    (Task 9's successor fact 3)."""
    from src.github_jit.authority import AuthorityRefused, record_cancellation

    intent = harness.intent()
    harness.approve(intent)
    issued = harness.issue(intent)

    # The envelope itself is still perfectly valid at this instant.
    harness.verifier.verify(issued.token, now=NOW)

    record_cancellation(store=harness.store, intent_id=INTENT_ID, reason="manual_revoke", actor_id=ACTOR, now=NOW)

    with pytest.raises(AuthorityRefused) as raised:
        harness.consume(issued.token)
    assert raised.value.reason == "intent_cancelled"
    assert harness.entitlements.read_operation_for_action(intent.entitlement_key()) is None, (
        "a cancelled intent must not leave an operation behind"
    )


def test_a_SUPERSEDED_authorization_is_refused_even_though_it_verifies(harness):
    """RENEWAL RETIRES ITS PREDECESSOR. The first envelope's signature is
    real and its 120-second window may still be open, but a newer generation
    has been issued -- so obeying the old one would execute an authorization
    the authority has already replaced.

    This is the case a signature check alone cannot catch, and the reason
    ``operation_generation`` is in the envelope at all.
    """
    from src.github_jit.authority import AuthorityRefused

    intent = harness.intent()
    harness.approve(intent)
    first = harness.issue(intent)
    second = harness.issue(intent, now=NOW + timedelta(seconds=10))
    assert second.generation > first.generation

    # The OLD envelope still verifies cryptographically and is unexpired.
    harness.verifier.verify(first.token, now=NOW + timedelta(seconds=20))

    with pytest.raises(AuthorityRefused) as raised:
        harness.consume(first.token, now=NOW + timedelta(seconds=20))
    assert raised.value.reason == "authorization_superseded"

    # The CURRENT one works, so the refusal above is about supersession and
    # not about the pair being broken.
    assert harness.consume(second.token, now=NOW + timedelta(seconds=20)).nonce == second.nonce


def test_an_authorization_whose_DURABLE_DEADLINE_has_passed_is_refused(harness):
    """The envelope's window is short and renewable; the grant deadline is
    not. An envelope renewed past the durable deadline must not execute --
    otherwise renewal WOULD buy extra access, by the back door."""
    from src.github_jit.authority import AuthorityRefused

    intent = harness.intent()
    harness.approve(intent)
    issued = harness.issue(intent)

    # Five hours later: the 4-hour grant deadline anchored at issue has
    # passed. A renewal at this point still carries the ORIGINAL deadline.
    late = NOW + timedelta(hours=5)
    renewed = harness.issue(intent, now=late)

    with pytest.raises(AuthorityRefused) as raised:
        harness.consume(renewed.token, now=late)
    assert raised.value.reason == "grant_deadline_passed"
    assert issued.grant_deadline == renewed.grant_deadline, (
        "the deadline must not have moved -- if it had, this test would prove nothing"
    )


def test_an_envelope_for_an_intent_whose_APPROVAL_vanished_is_refused(harness):
    """Defence in depth against an authority-side bug: an envelope must not
    be usable if the decision row does not say approve."""
    from src.github_jit.authority import AuthorityRefused

    intent = harness.intent()
    harness.store.save_intent(intent, now=NOW)  # NO decision row
    issued = harness.issue(intent)

    with pytest.raises(AuthorityRefused) as raised:
        harness.consume(issued.token)
    assert raised.value.reason == "not_approved"


def test_an_envelope_naming_an_intent_that_does_not_exist_is_refused(harness):
    """A perfectly signed envelope for a request the authority never stored.
    Reachable if an authority row were deleted, and the worker must not
    proceed on the envelope alone."""
    from src.github_jit.authority import AuthorityRefused

    intent = harness.intent()
    harness.approve(intent)
    issued = harness.issue(intent)
    boto3.resource("dynamodb", region_name="us-east-1").Table(AUTHORITY_TABLE).delete_item(
        Key={"pk": f"INTENT#{INTENT_ID}", "sk": "INTENT"}
    )

    with pytest.raises(AuthorityRefused) as raised:
        harness.consume(issued.token)
    assert raised.value.reason == "unknown_intent"


def _count_begin_operation(harness, monkeypatch):
    calls = []
    real = harness.entitlements.begin_operation

    def spy(*args, **kwargs):
        calls.append(args)
        return real(*args, **kwargs)

    monkeypatch.setattr(harness.entitlements, "begin_operation", spy)
    return calls


def test_an_envelope_whose_org_differs_from_the_intent_is_refused(harness, monkeypatch):
    """Cross-tenant: a validly signed envelope naming org B must not be
    consumed against a stored intent in org A."""
    import dataclasses

    from src.github_jit.authority import AuthorityRefused

    intent = harness.intent()
    harness.approve(intent)
    issued = harness.issue(dataclasses.replace(intent, organization_id="100000002"))
    begins = _count_begin_operation(harness, monkeypatch)

    with pytest.raises(AuthorityRefused) as raised:
        harness.consume(issued.token)

    assert raised.value.reason == "authorization_organization_mismatch"
    assert begins == []
    assert harness.entitlements.read_operation_for_action(intent.entitlement_key()) is None


def test_admit_organization_refuses_before_the_claim(harness, monkeypatch):
    from src.github_jit.authority import AuthorityRefused, consume_authorization

    intent = harness.intent()
    harness.approve(intent)
    issued = harness.issue(intent)
    begins = _count_begin_operation(harness, monkeypatch)
    asked = []

    def admit(organization_id):
        asked.append(organization_id)
        return "organization_paused"

    with pytest.raises(AuthorityRefused) as raised:
        consume_authorization(
            issued.token,
            verifier=harness.verifier,
            authority_store=harness.store,
            entitlement_store=harness.entitlements,
            now=NOW,
            lease_owner="worker-1",
            lease_expires_at=NOW + timedelta(seconds=40),
            admit_organization=admit,
        )

    assert raised.value.reason == "organization_paused"
    assert asked == [ORG_ID]
    assert begins == []


def test_admit_organization_returning_none_lets_the_claim_through(harness):
    from src.github_jit.authority import consume_authorization

    intent = harness.intent()
    harness.approve(intent)
    issued = harness.issue(intent)
    claim = consume_authorization(
        issued.token,
        verifier=harness.verifier,
        authority_store=harness.store,
        entitlement_store=harness.entitlements,
        now=NOW,
        lease_owner="worker-1",
        lease_expires_at=NOW + timedelta(seconds=40),
        admit_organization=lambda organization_id: None,
    )
    assert claim.entitlement_key == intent.entitlement_key()


# ---------------------------------------------------------------------------
# The envelope is validated BEFORE any state is read
# ---------------------------------------------------------------------------


def test_an_expired_envelope_is_refused_and_reads_no_state(harness):
    """A dispatch delay past the 120-second window. The worker must refuse
    and go back to the authority for a renewal, not execute late."""
    from src.github_jit.signing import AuthorizationRejected

    intent = harness.intent()
    harness.approve(intent)
    issued = harness.issue(intent)

    with pytest.raises(AuthorizationRejected) as raised:
        harness.consume(issued.token, now=NOW + timedelta(seconds=121))
    assert raised.value.reason == "authorization_expired"
    assert harness.entitlements.read_operation_for_action(intent.entitlement_key()) is None


def test_a_tampered_role_is_refused_before_any_state_is_read(harness):
    """FIELD ALTERATION DRIVEN THROUGH THE CONSUMPTION PATH, not through the
    verifier directly. A worker handed an envelope whose role was raised to
    admin must refuse it at the door -- and must not have created an
    operation, claimed a nonce, or read the authority row on the way.
    """
    from src.github_jit.signing import AuthorizationRejected, canonical_envelope_bytes

    intent = harness.intent()
    harness.approve(intent)
    issued = harness.issue(intent)

    envelope = json.loads(base64.b64decode(issued.token))
    payload = json.loads(base64.b64decode(envelope["payload"]))
    payload["role"] = "admin"
    envelope["payload"] = base64.b64encode(canonical_envelope_bytes(payload)).decode()
    forged = base64.b64encode(json.dumps(envelope).encode()).decode()

    with pytest.raises(AuthorizationRejected) as raised:
        harness.consume(forged)
    assert raised.value.reason == "invalid_signature"
    assert harness.entitlements.read_operation_for_action(intent.entitlement_key()) is None


def test_an_envelope_signed_by_an_attacker_key_is_refused_at_consumption(harness):
    """KEY SUBSTITUTION, driven end to end. An attacker who can create their
    own KMS key still cannot make a worker act: the worker verifies against
    the PINNED key, and only ``github_authority_exec`` may sign with it."""
    from src.github_jit.signing import AuthorizationRejected, AuthorizationSigner, envelope_from_authorization

    intent = harness.intent()
    harness.approve(intent)
    issued = harness.issue(intent)
    genuine = harness.verifier.verify(issued.token, now=NOW)

    attacker_key = harness.kms.create_key(KeyUsage="SIGN_VERIFY", KeySpec="RSA_4096")["KeyMetadata"]["KeyId"]
    attacker = AuthorizationSigner(kms_client=harness.kms, key_id=attacker_key)
    # Same content, an attacker's key, and the role raised.
    forged = attacker.sign(dict(envelope_from_authorization(genuine), role="admin"))

    with pytest.raises(AuthorizationRejected) as raised:
        harness.consume(forged)
    assert raised.value.reason == "invalid_signature"
    assert harness.entitlements.read_operation_for_action(intent.entitlement_key()) is None


def test_the_generation_check_ALONE_refuses_a_superseded_envelope(harness, monkeypatch):
    """SUPERSESSION IS CHECKED TWICE AND EACH CHECK MUST STAND ON ITS OWN.

    ``generation`` and ``nonce`` both move on every renewal, so a test that
    presents a stale envelope passes even if ONE of the two comparisons is
    deleted -- mutation testing found exactly that. Defence in depth is only
    depth if each layer works alone, so this test blinds the nonce comparison
    (by making the stale envelope's nonce match the live row) and proves the
    generation comparison still refuses.
    """
    from src.github_jit.authority import AUTHORIZATION_EVIDENCE_ID, AuthorityRefused

    intent = harness.intent()
    harness.approve(intent)
    first = harness.issue(intent)
    harness.issue(intent, now=NOW + timedelta(seconds=10))

    # Make the LIVE row carry the OLD envelope's nonce, so only the
    # generation still distinguishes them.
    row = dict(harness.store.read_evidence(INTENT_ID, AUTHORIZATION_EVIDENCE_ID))
    row["nonce"] = first.nonce
    _patch_authorization_row(monkeypatch, harness, row)

    with pytest.raises(AuthorityRefused) as raised:
        harness.consume(first.token, now=NOW + timedelta(seconds=20))
    assert raised.value.reason == "authorization_superseded"


def test_the_nonce_check_ALONE_refuses_a_replaced_authorization(harness, monkeypatch):
    """The mirror image: the generations agree and only the nonce differs.

    UNREACHABLE THROUGH TODAY'S PRODUCTION PATHS, AND SAID SO PLAINLY. This
    test INJECTS that state, which is the one thing a reachability review must
    be told rather than left to discover.

    WHY IT IS UNREACHABLE -- AND THE ORIGINAL REASON NO LONGER APPLIES. This
    docstring used to say the generation and the nonce were written by ONE
    ``UpdateItem`` whose ``ALL_NEW`` echoed the caller's own write, and it
    named its own invalidation condition: "an edit moving them into a
    ``transact_write_items`` makes it live". THAT EDIT HAS SINCE HAPPENED --
    issuance became a transaction so it could ConditionCheck the boundary's
    cancellation row -- so that reasoning is retired.

    The conclusion survives by a different route, one step earlier. A racing
    renewal that loses the readback raises ``IntentConflict`` INSIDE
    ``issue_authorization_generation`` and never reaches
    ``record_authorization``. So no live authorization row is ever published
    carrying a nonce that is not its own generation's, and consumption cannot
    encounter a matching generation beside a mismatched nonce.

    The check is therefore still defence in depth in the house's existing
    sense (``reevaluate_before_execution``'s ``min()``: "Unreachable by design
    ... defence-in-depth against a future edit"), but the edit it now guards
    against is a DIFFERENT one: the invariant lives in the store's conflict
    handling, in another module, so a change there could make this reachable
    without touching the consumption path at all. The failure it then prevents
    is two valid envelopes for one operation, and a layer nobody exercises is
    a layer nobody notices breaking.
    """
    from src.github_jit.authority import AUTHORIZATION_EVIDENCE_ID, AuthorityRefused

    intent = harness.intent()
    harness.approve(intent)
    issued = harness.issue(intent)

    row = dict(harness.store.read_evidence(INTENT_ID, AUTHORIZATION_EVIDENCE_ID))
    row["nonce"] = "n_a_concurrent_renewal_won"
    _patch_authorization_row(monkeypatch, harness, row)

    with pytest.raises(AuthorityRefused) as raised:
        harness.consume(issued.token)
    assert raised.value.reason == "authorization_superseded"


def test_an_envelope_for_an_intent_with_NO_authorization_row_is_refused(harness):
    """FAIL FAST, AND WITH THE RIGHT REASON. A defaulted generation of 0 also
    refuses -- as "superseded", which tells an operator a renewal happened
    when in fact nothing was ever issued."""
    from src.github_jit.authority import AUTHORIZATION_EVIDENCE_ID, AuthorityRefused

    intent = harness.intent()
    harness.approve(intent)
    issued = harness.issue(intent)
    boto3.resource("dynamodb", region_name="us-east-1").Table(AUTHORITY_TABLE).delete_item(
        Key={"pk": f"INTENT#{INTENT_ID}", "sk": f"EVIDENCE#{AUTHORIZATION_EVIDENCE_ID}"}
    )

    with pytest.raises(AuthorityRefused) as raised:
        harness.consume(issued.token)
    assert raised.value.reason == "no_authorization_issued"
    assert harness.entitlements.read_operation_for_action(intent.entitlement_key()) is None


def test_an_authorization_row_without_a_deadline_refuses_rather_than_skipping_the_check(harness, monkeypatch):
    """THE DEFAULT THAT WOULD HAVE BEEN A HOLE. ``if deadline and ...`` made
    the check a no-op for a row without one -- so such a row would execute
    with NO durable deadline at all, which is unbounded access."""
    from src.github_jit.authority import AUTHORIZATION_EVIDENCE_ID, AuthorityRefused

    intent = harness.intent()
    harness.approve(intent)
    issued = harness.issue(intent)

    row = {
        key: value
        for key, value in harness.store.read_evidence(INTENT_ID, AUTHORIZATION_EVIDENCE_ID).items()
        if key != "grant_deadline"
    }
    _patch_authorization_row(monkeypatch, harness, row)

    with pytest.raises(AuthorityRefused) as raised:
        harness.consume(issued.token)
    assert raised.value.reason == "no_grant_deadline"
    assert harness.entitlements.read_operation_for_action(intent.entitlement_key()) is None


def test_a_BOUNDARY_CANCELLATION_stops_the_envelope_from_being_MINTED_at_all(harness):
    """THE ASYMMETRY THAT LET A DENIED INTENT MINT A VALID ENVELOPE.

    A real denial goes through the trusted boundary, which Task 8 gave
    ``GetItem`` + ``PutItem`` and nothing else on this table. So it CANNOT set
    ``cancelled_at`` -- an UpdateItem -- and records the cancellation as an
    append-only ``EVIDENCE#cancellation`` row instead
    (``decision_dispatch`` -> ``record_cancellation``). That row is the ONLY
    channel a production denial ever uses.

    ``claim_intent_for_execution`` already ConditionChecks that fixed key.
    ``issue_authorization_generation`` did not -- it conditioned only on
    ``attribute_not_exists(cancelled_at)`` -- so a denied intent still minted
    a validly signed envelope. Consumption refused it, so nothing was ever
    granted; but "a cancellation before issuance never yields an envelope at
    all" was false, and Task 17's cross-table-window reasoning rests on it.

    THIS TEST DRIVES THE PRODUCTION CANCELLATION PATH, not a direct attribute
    write: ``record_cancellation`` is what a denial actually calls, and using
    it is what makes the scenario reachable rather than constructed.
    """
    from src.github_jit.authority import record_cancellation
    from src.github_jit.authority_store import IntentCancelled

    intent = harness.intent()
    harness.approve(intent)

    record_cancellation(store=harness.store, intent_id=INTENT_ID, reason="denied", actor_id=ACTOR, now=NOW)

    # The boundary channel ONLY -- cancelled_at is deliberately still absent,
    # because the boundary has no UpdateItem and could not have set it.
    stored = harness.store.read_intent_for_action(INTENT_ID)
    assert stored.cancelled_at is None, (
        "this test is about the channel a Put-only boundary uses; if cancelled_at were set "
        "the old condition would already have caught it and this would prove nothing"
    )
    assert harness.store.read_evidence(INTENT_ID, "cancellation") is not None

    with pytest.raises(IntentCancelled):
        harness.issue(intent)

    # And NOTHING was minted: no generation taken, no deadline anchored.
    from src.github_jit.authority import AUTHORIZATION_EVIDENCE_ID

    assert harness.store.read_evidence(INTENT_ID, AUTHORIZATION_EVIDENCE_ID) is None
    assert harness.store.read_intent_for_action(INTENT_ID).intent == intent


def test_the_cancelled_at_channel_ALSO_still_stops_minting(harness):
    """The other channel, so the fix cannot regress the one that worked.

    ``cancel_intent`` is the authority's own UpdateItem path. Both channels
    must block minting; checking only one is exactly the defect above.
    """
    from src.github_jit.authority_store import IntentCancelled

    intent = harness.intent()
    harness.approve(intent)
    harness.store.cancel_intent(INTENT_ID, reason="manual_revoke", now=NOW)

    assert harness.store.read_evidence(INTENT_ID, "cancellation") is None, (
        "this test is about the cancelled_at channel; the evidence row must be absent"
    )

    with pytest.raises(IntentCancelled):
        harness.issue(intent)
