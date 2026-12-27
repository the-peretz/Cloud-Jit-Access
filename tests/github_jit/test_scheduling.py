"""Expiry is DURABLE BEFORE any permission is ever granted (plan Task 16).

The single guarantee under test: when this module returns a ready
reservation, "we can always take it back" is already true. If the grant lands
and the schedule does not, access never expires -- so every failure path here
must leave NO GitHub write possible and something for the sweep to find.

WHY REAL MOTO, NOT A DOUBLE. Every store case below runs against real
DynamoDB through ``mock_aws`` with the real two-key table and the real
``due-index`` GSI, and every scheduler case runs against moto's real
EventBridge Scheduler. A hand-rolled double "would only prove our own parser
agrees with itself" (Task 15's phrasing): the whole point of the conditional
writes here is that DYNAMODB refuses the second writer, and the whole point
of the recovery path is that the SCHEDULER raises a real
``ConflictException``. Both were verified empirically against the installed
moto (5.1.21) before these tests were written -- in particular that
``get_schedule`` echoes ``ActionAfterCompletion``, ``FlexibleTimeWindow``,
``State`` and ``Target.Input``, all of which
``scheduler.validate_recovered_schedule`` demands.

NOTHING UNDER TEST IS PATCHED. ``reserve_expiry_delivery`` and the two stores
run real. The only injected failures are at genuine process boundaries: a
botocore client that raises for a specific API call (a network/AWS failure is
not otherwise reachable offline), and the clock, which is a parameter
everywhere in this codebase rather than a patched global.
"""

import json
import re
import uuid
from datetime import UTC, datetime, timedelta

import boto3
import pytest
import botocore.session
from botocore.exceptions import ClientError
from moto import mock_aws
from src.github_jit.authority_store import AuthorityStore
from src.github_jit.entitlement_store import DueKind, EntitlementStore
from src.github_jit.grant import grant_id_for
from src.github_jit.models import (
    DirectBaseline,
    GrantIntent,
    ManagedGrant,
    OperationLifecycleState,
    VerifiedGitHubIdentity,
)
from src.github_jit.scheduling import (
    ExpiryAlreadyDue,
    ExpiryDeliveryNotReady,
    ScheduleMismatch,
    SchedulingError,
    expiry_schedule_name,
    read_reservation_for_action,
    reserve_expiry_delivery,
)

AUTHORITY_TABLE = "CloudAccess-GitHubAuthority"
ENTITLEMENT_TABLE = "CloudAccess-GitHubEntitlements"
SCHEDULE_GROUP = "cloud-access-bot"
REVOKE_QUEUE_ARN = "arn:aws:sqs:us-east-1:123456789012:cloud-access-bot-github-revoke"
SCHEDULER_ROLE_ARN = "arn:aws:iam::123456789012:role/cloud-access-bot-github-expiry-scheduler"

NOW = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)
INTENT_ID = "intent-1"
GRANT_ID = "grant-1"


def _identity() -> VerifiedGitHubIdentity:
    return VerifiedGitHubIdentity(
        actor_id="actor-1",
        github_user_id="gh-1",
        github_login="octocat",
        evidence_ref="evidence://slack/123",
    )


def _intent(duration_hours: int = 4) -> GrantIntent:
    identity = _identity()
    return GrantIntent(
        intent_id=INTENT_ID,
        identity=identity,
        actor_id=identity.actor_id,
        organization_id="org-1",
        repository_id="repo-1",
        role="write",
        requested_duration_hours=duration_hours,
        justification="incident 42",
        requested_at=NOW - timedelta(minutes=5),
    )


@pytest.fixture
def aws():
    """Real moto: the two tables, the due-index GSI, and a schedule group."""
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        for name, gsi in ((AUTHORITY_TABLE, False), (ENTITLEMENT_TABLE, True)):
            kwargs = {
                "TableName": name,
                "KeySchema": [
                    {"AttributeName": "pk", "KeyType": "HASH"},
                    {"AttributeName": "sk", "KeyType": "RANGE"},
                ],
                "AttributeDefinitions": [
                    {"AttributeName": "pk", "AttributeType": "S"},
                    {"AttributeName": "sk", "AttributeType": "S"},
                ],
                "BillingMode": "PAY_PER_REQUEST",
            }
            if gsi:
                kwargs["AttributeDefinitions"] = [
                    *kwargs["AttributeDefinitions"],
                    {"AttributeName": "due_shard", "AttributeType": "S"},
                    {"AttributeName": "due_at", "AttributeType": "N"},
                ]
                kwargs["GlobalSecondaryIndexes"] = [
                    {
                        "IndexName": "due-index",
                        "KeySchema": [
                            {"AttributeName": "due_shard", "KeyType": "HASH"},
                            {"AttributeName": "due_at", "KeyType": "RANGE"},
                        ],
                        "Projection": {"ProjectionType": "KEYS_ONLY"},
                    }
                ]
            client.create_table(**kwargs)
        boto3.client("scheduler", region_name="us-east-1").create_schedule_group(Name=SCHEDULE_GROUP)
        yield client


@pytest.fixture
def authority(aws):
    return AuthorityStore(
        table_name=AUTHORITY_TABLE,
        audit_table_name="CloudAccess-GitHubAuthorityAudit",
        region_name="us-east-1",
    )


@pytest.fixture
def entitlements(aws):
    return EntitlementStore(table_name=ENTITLEMENT_TABLE, region_name="us-east-1")


@pytest.fixture
def scheduler_client(aws):
    return boto3.client("scheduler", region_name="us-east-1")


def _anchor_deadline(authority: AuthorityStore, *, intent: GrantIntent, deadline: datetime) -> None:
    """Put the intent through the REAL authority path that anchors the
    deadline once, rather than injecting an attribute production never
    writes."""
    authority.save_intent(intent, now=NOW)
    authority.issue_authorization_generation(
        intent.intent_id,
        nonce="nonce-1",
        grant_deadline=deadline,
        now=NOW,
    )


def _begin_grant(entitlements: EntitlementStore, entitlement_key: str, *, suffix: str = "1") -> int:
    """A DISTINCT nonce per call. Reusing one would take the replay branch
    and hand back the previous operation -- a fixture quietly not producing
    the scenario its test names."""
    begun = entitlements.begin_operation(
        entitlement_key,
        operation_id=f"op-{suffix}",
        nonce=f"op-nonce-{suffix}",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW,
        lease_owner="worker-1",
        lease_expires_at=NOW + timedelta(seconds=30),
    )
    assert begun.created is True
    return begun.operation.generation


def _reserve(
    authority,
    entitlements,
    scheduler_client,
    *,
    intent: GrantIntent | None = None,
    deadline: datetime | None = None,
    now: datetime = NOW,
    grant_id: str = GRANT_ID,
    generation: int | None = None,
    operation_suffix: str = "1",
    **kwargs,
):
    intent = intent or _intent()
    deadline = deadline or (NOW + timedelta(hours=4))
    if authority.read_intent_for_action(intent.intent_id) is None:
        _anchor_deadline(authority, intent=intent, deadline=deadline)
    if generation is None:
        generation = _begin_grant(entitlements, intent.entitlement_key(), suffix=operation_suffix)
    return reserve_expiry_delivery(
        authority_store=authority,
        entitlement_store=entitlements,
        scheduler_client=scheduler_client,
        intent_id=intent.intent_id,
        entitlement_key=intent.entitlement_key(),
        organization_id=intent.organization_id,
        grant_id=grant_id,
        expected_generation=generation,
        revoke_queue_arn=REVOKE_QUEUE_ARN,
        scheduler_role_arn=SCHEDULER_ROLE_ARN,
        now=now,
        **kwargs,
    )


class _FailingClient:
    """A boto client that behaves normally except for ONE named API call.

    A real AWS/network failure is not otherwise reachable offline, and this
    fake sits at a genuine process boundary -- it is NOT the function under
    test. It delegates every other call to the real moto client, so the
    surrounding steps really happen and the durable state this test inspects
    is really written.
    """

    def __init__(self, real, failing_call: str, code: str = "InternalServerException"):
        self._real = real
        self._failing_call = failing_call
        self._code = code
        self.calls: list[str] = []

    def __getattr__(self, name):
        def call(**kwargs):
            self.calls.append(name)
            if name == self._failing_call:
                raise ClientError({"Error": {"Code": self._code, "Message": "injected"}}, name)
            return getattr(self._real, name)(**kwargs)

        return call


# ---------------------------------------------------------------------------
# The ordering guarantee
# ---------------------------------------------------------------------------


def test_the_reservation_and_its_due_row_are_durable_before_the_schedule_is_created(
    authority, entitlements, scheduler_client, aws
):
    """Durability ORDER, asserted from the real call sequence rather than
    from a comment: DynamoDB has the deadline and the due-index entry before
    the scheduler is ever asked for anything."""
    failing = _FailingClient(scheduler_client, "create_schedule")

    with pytest.raises(SchedulingError):
        _reserve(authority, entitlements, failing)

    # The reservation survived the scheduler failure, with its absolute
    # deadline and its due-index entry -- so the sweep can find it.
    reservation = read_reservation_for_action(entitlements, _intent().entitlement_key(), GRANT_ID)
    assert reservation is not None
    assert reservation.expires_at == NOW + timedelta(hours=4)
    assert reservation.expiry_delivery_ready is False
    due = entitlements.find_due(DueKind.EXPIRY, now=NOW + timedelta(hours=5))
    assert [(item.entitlement_key, item.grant_id) for item in due] == [(_intent().entitlement_key(), GRANT_ID)]


def test_a_ready_reservation_names_the_revoke_queue_at_the_anchored_deadline(authority, entitlements, scheduler_client):
    result = _reserve(authority, entitlements, scheduler_client)

    assert result.expiry_delivery_ready is True
    assert result.expires_at == NOW + timedelta(hours=4)

    stored = scheduler_client.get_schedule(Name=result.schedule_name, GroupName=SCHEDULE_GROUP)
    assert stored["ScheduleExpression"] == "at(2026-09-05T16:00:00)"
    assert stored["Target"]["Arn"] == REVOKE_QUEUE_ARN
    assert stored["Target"]["RoleArn"] == SCHEDULER_ROLE_ARN
    assert stored["FlexibleTimeWindow"] == {"Mode": "OFF"}
    assert stored["ActionAfterCompletion"] == "DELETE"

    reservation = read_reservation_for_action(entitlements, _intent().entitlement_key(), GRANT_ID)
    assert reservation.expiry_delivery_ready is True
    assert reservation.schedule_arn == stored["Arn"]


def test_the_queue_message_names_an_entitlement_and_never_a_role_or_a_user_login(
    authority, entitlements, scheduler_client
):
    """Design section 3: "Delivery includes an ID/generation, not
    caller-supplied mutable permissions." Revoke work must read its role and
    subject from DURABLE STATE, so anything actionable in the payload is a
    way to steer a revocation."""
    import json

    result = _reserve(authority, entitlements, scheduler_client)
    payload = json.loads(
        scheduler_client.get_schedule(Name=result.schedule_name, GroupName=SCHEDULE_GROUP)["Target"]["Input"]
    )

    assert payload["entitlement_key"] == _intent().entitlement_key()
    assert payload["grant_id"] == GRANT_ID
    assert payload["intent_id"] == INTENT_ID
    for forbidden in ("role", "permission", "github_login", "user_email", "duration_hours", "actor_id"):
        assert forbidden not in payload, f"{forbidden} must not travel in the queue message"
    assert "octocat" not in json.dumps(payload)
    assert "write" not in json.dumps(payload)


# ---------------------------------------------------------------------------
# Grant creation REQUIRES the ready state
# ---------------------------------------------------------------------------


def test_a_grant_cannot_land_while_expiry_delivery_is_not_ready(authority, entitlements, scheduler_client):
    """The brief's hard precondition, enforced by DYNAMODB rather than by a
    caller's earlier read -- Task 17 will refuse without it, and this is why
    it cannot be bypassed even by a caller that forgets."""
    failing = _FailingClient(scheduler_client, "create_schedule")
    with pytest.raises(SchedulingError):
        _reserve(authority, entitlements, failing)

    key = _intent().entitlement_key()
    grant = ManagedGrant(
        grant_id=GRANT_ID,
        role="write",
        granted_at=NOW,
        expires_at=NOW + timedelta(hours=4),
        revoked=False,
    )
    with pytest.raises(ExpiryDeliveryNotReady):
        entitlements.record_active_grant(key, grant, expected_generation=1, now=NOW)

    # And the grant row genuinely did not land.
    assert entitlements.read_active_grants_for_action(key) == []
    assert entitlements.read_operation_for_action(key).state is OperationLifecycleState.GRANT_PENDING


def test_a_ready_reservation_lets_the_grant_land_and_hands_the_due_row_over(authority, entitlements, scheduler_client):
    """Exactly ONE expiry row per grant in the index at any instant: the
    reservation's due attributes are removed in the SAME transaction that
    writes the grant row's own."""
    result = _reserve(authority, entitlements, scheduler_client)
    key = _intent().entitlement_key()

    entitlements.record_active_grant(
        key,
        ManagedGrant(
            grant_id=GRANT_ID,
            role="write",
            granted_at=NOW,
            expires_at=result.expires_at,
            revoked=False,
        ),
        expected_generation=1,
        now=NOW,
    )

    due = entitlements.find_due(DueKind.EXPIRY, now=NOW + timedelta(hours=5))
    assert len(due) == 1, f"the due index must hold exactly one expiry row per grant, got {due}"
    assert due[0].grant_id == GRANT_ID
    # And it is the GRANT row that holds it now, not the reservation.
    reservation = read_reservation_for_action(entitlements, key, GRANT_ID)
    assert reservation.due_at is None
    assert entitlements.read_operation_for_action(key).state is OperationLifecycleState.ACTIVE


def test_a_grant_whose_deadline_disagrees_with_the_reservation_is_refused(authority, entitlements, scheduler_client):
    """A grant may only land against the deadline that was actually
    SCHEDULED. Otherwise a caller could reserve four hours, schedule four
    hours, and record ninety-nine -- with the schedule firing harmlessly
    early and the row claiming a deadline nothing enforces."""
    result = _reserve(authority, entitlements, scheduler_client)
    key = _intent().entitlement_key()

    with pytest.raises(ExpiryDeliveryNotReady):
        entitlements.record_active_grant(
            key,
            ManagedGrant(
                grant_id=GRANT_ID,
                role="write",
                granted_at=NOW,
                expires_at=result.expires_at + timedelta(hours=95),
                revoked=False,
            ),
            expected_generation=1,
            now=NOW,
        )
    assert entitlements.read_active_grants_for_action(key) == []


# ---------------------------------------------------------------------------
# Queue delays and retries never extend expiry
# ---------------------------------------------------------------------------


def test_a_delivery_that_sat_in_the_queue_gets_the_ORIGINAL_deadline_not_a_fresh_one(
    authority, entitlements, scheduler_client
):
    """The named disease this test exists for: a worker that computes
    ``now + approved_duration_hours`` gives a message delayed two hours a
    two-hour-longer grant, silently, with every other test still green. The
    deadline comes from the authority's anchored ``grant_deadline``."""
    deadline = NOW + timedelta(hours=4)
    late = NOW + timedelta(hours=2)

    result = _reserve(authority, entitlements, scheduler_client, deadline=deadline, now=late)

    assert result.expires_at == deadline, "a queue delay must not move the deadline"
    stored = scheduler_client.get_schedule(Name=result.schedule_name, GroupName=SCHEDULE_GROUP)
    assert stored["ScheduleExpression"] == "at(2026-09-05T16:00:00)"


def test_an_already_expired_create_is_refused_and_never_clamped_forward(authority, entitlements, scheduler_client):
    """``services/scheduler.create_revocation_schedule`` CLAMPS a past
    deadline forward to ``now + 60s``. For GitHub that clamp is literally "a
    queue delay extended expiry", so this path refuses instead. Nothing is
    scheduled, and nothing may be granted."""
    deadline = NOW + timedelta(hours=1)
    far_too_late = deadline + timedelta(minutes=30)

    with pytest.raises(ExpiryAlreadyDue):
        _reserve(authority, entitlements, scheduler_client, deadline=deadline, now=far_too_late)

    assert scheduler_client.list_schedules(GroupName=SCHEDULE_GROUP)["Schedules"] == []
    key = _intent().entitlement_key()
    reservation = read_reservation_for_action(entitlements, key, GRANT_ID)
    assert reservation is None or reservation.expiry_delivery_ready is False


def test_a_deadline_inside_the_scheduler_minimum_delay_is_refused_rather_than_pushed_out(
    authority, entitlements, scheduler_client
):
    """EventBridge cannot reliably fire a schedule seconds from now, and
    pushing it out is granting extra time. Refuse."""
    deadline = NOW + timedelta(hours=1)
    almost_due = deadline - timedelta(seconds=5)

    with pytest.raises(ExpiryAlreadyDue):
        _reserve(authority, entitlements, scheduler_client, deadline=deadline, now=almost_due)
    assert scheduler_client.list_schedules(GroupName=SCHEDULE_GROUP)["Schedules"] == []


# ---------------------------------------------------------------------------
# Recovery VALIDATES a found schedule; it never adopts one
# ---------------------------------------------------------------------------


def test_a_redelivery_recovers_the_identical_schedule_without_granting_extra_time(
    authority, entitlements, scheduler_client
):
    first = _reserve(authority, entitlements, scheduler_client)
    second = _reserve(authority, entitlements, scheduler_client, generation=1)

    assert second.expires_at == first.expires_at
    assert second.schedule_arn == first.schedule_arn
    assert second.recovered is True
    assert first.recovered is False
    assert len(scheduler_client.list_schedules(GroupName=SCHEDULE_GROUP)["Schedules"]) == 1


def test_a_found_schedule_with_a_LATER_fire_time_is_refused_never_recovered_as_equivalent(
    authority, entitlements, scheduler_client
):
    """The brief's hardest requirement. A pre-existing schedule under this
    grant's deterministic name that fires LATER than the anchored deadline
    would silently extend the grant, and "it already exists" is exactly the
    reasoning that would accept it."""
    result = _reserve(authority, entitlements, scheduler_client)
    stored = scheduler_client.get_schedule(Name=result.schedule_name, GroupName=SCHEDULE_GROUP)
    # THE PAYLOAD IS MOVED WITH THE FIRE TIME, deliberately, exactly as the
    # EARLIER test below does. An earlier draft re-supplied the ORIGINAL
    # payload verbatim, which left the payload's own ``expires_at``
    # disagreeing with its own ``ScheduleExpression`` -- so the shared
    # validator's payload/schedule SELF-CONSISTENCY check refused it on
    # ``Target.Input`` and the later-than-requested refusal this test is
    # NAMED for was never reached. Diagnosed by pinning the message; a
    # mutation deleting the later-than-requested refusal stayed GREEN.
    later = json.loads(stored["Target"]["Input"])
    later["expires_at"] = datetime(2026, 9, 6, 16, 0, tzinfo=UTC).isoformat()
    scheduler_client.update_schedule(
        Name=result.schedule_name,
        GroupName=SCHEDULE_GROUP,
        ScheduleExpression="at(2026-09-06T16:00:00)",
        ScheduleExpressionTimezone="UTC",
        FlexibleTimeWindow={"Mode": "OFF"},
        Target={"Arn": REVOKE_QUEUE_ARN, "RoleArn": SCHEDULER_ROLE_ARN, "Input": json.dumps(later)},
        ActionAfterCompletion="DELETE",
        # ENABLED explicitly: moto's update_schedule DROPS State unless it is
        # passed, and the shared validator checks State -- so without this
        # every tampering test below would go red on State and never exercise
        # the tampering it names. A RED FOR THE WRONG REASON, found by a
        # mutation that stayed green.
        State="ENABLED",
    )

    # The REASON, not merely the type: pinned to the later-than-requested
    # refusal so a rejection on any EARLIER field check reads as the failure
    # it is rather than as success.
    with pytest.raises(ScheduleMismatch, match=r"fire time"):
        _reserve(authority, entitlements, scheduler_client, generation=1)


def test_a_found_schedule_with_an_EARLIER_fire_time_is_also_refused_for_this_path(
    authority, entitlements, scheduler_client
):
    """``validate_recovered_schedule`` deliberately tolerates an EARLIER
    fire time (safe for AWS). This path demands EXACT: the brief says
    "Recovery validates exact org/request/generation/deadline/target", and an
    earlier schedule means the durable row and the schedule disagree about
    when access ends -- which is a state an operator must see, not one to
    accept silently.

    THE PAYLOAD IS MOVED WITH THE FIRE TIME, deliberately. The shared
    validator compares the payload's own ``expires_at`` against the fire time
    it parsed, so leaving the original payload in place would make it refuse
    on ``Target.Input`` and this test would pass WITHOUT ever reaching the
    exactness layer -- which is exactly what happened in the first draft (a
    mutation deleting the layer stayed GREEN, and separately the test was
    passing on a ``State`` mismatch moto introduced). A self-consistent
    earlier schedule is the only shape only this layer can catch.
    """
    result = _reserve(authority, entitlements, scheduler_client)
    stored = scheduler_client.get_schedule(Name=result.schedule_name, GroupName=SCHEDULE_GROUP)
    earlier = json.loads(stored["Target"]["Input"])
    earlier["expires_at"] = datetime(2026, 9, 5, 13, 0, tzinfo=UTC).isoformat()
    scheduler_client.update_schedule(
        Name=result.schedule_name,
        GroupName=SCHEDULE_GROUP,
        ScheduleExpression="at(2026-09-05T13:00:00)",
        ScheduleExpressionTimezone="UTC",
        FlexibleTimeWindow={"Mode": "OFF"},
        Target={"Arn": REVOKE_QUEUE_ARN, "RoleArn": SCHEDULER_ROLE_ARN, "Input": json.dumps(earlier)},
        ActionAfterCompletion="DELETE",
        # ENABLED explicitly: moto's update_schedule DROPS State unless it is
        # passed, and the shared validator checks State -- so without this
        # every tampering test here would go red on State and never exercise
        # the tampering it names. A RED FOR THE WRONG REASON, found by a
        # mutation that stayed green.
        State="ENABLED",
    )

    with pytest.raises(ScheduleMismatch, match=r"fires at") as caught:
        _reserve(authority, entitlements, scheduler_client, generation=1)

    # The REASON, not merely the type: this test's whole value is that it
    # reaches the fire-time layer rather than one of the shared validator's
    # earlier field checks.
    assert "fires at" in str(caught.value), (
        f"refused for the wrong reason -- the exactness layer was not reached: {caught.value}"
    )


def test_a_found_schedule_whose_payload_DISAGREES_WITH_ITS_OWN_SCHEDULE_EXPRESSION_is_refused(
    authority, entitlements, scheduler_client
):
    """The shared validator's payload/schedule SELF-CONSISTENCY guard, which
    nothing else can catch.

    The ``ScheduleExpression`` is left at the ORIGINAL anchored value and only
    the payload's own ``expires_at`` is moved. So the fire time still equals
    the anchored deadline: the later-than-requested refusal passes, and the
    exactness layer in ``scheduling.py`` passes too, because both compare the
    fire time and the fire time is untouched. The ONLY thing wrong with this
    schedule is that the payload the revoke worker would receive names a
    different deadline than the schedule that delivers it -- and only the
    self-consistency conjunct sees that. Delete it and this test raises
    NOTHING at all.
    """
    result = _reserve(authority, entitlements, scheduler_client)
    stored = scheduler_client.get_schedule(Name=result.schedule_name, GroupName=SCHEDULE_GROUP)
    inconsistent = json.loads(stored["Target"]["Input"])
    inconsistent["expires_at"] = datetime(2026, 9, 6, 16, 0, tzinfo=UTC).isoformat()
    scheduler_client.update_schedule(
        Name=result.schedule_name,
        GroupName=SCHEDULE_GROUP,
        ScheduleExpression=stored["ScheduleExpression"],
        ScheduleExpressionTimezone="UTC",
        FlexibleTimeWindow={"Mode": "OFF"},
        Target={"Arn": REVOKE_QUEUE_ARN, "RoleArn": SCHEDULER_ROLE_ARN, "Input": json.dumps(inconsistent)},
        ActionAfterCompletion="DELETE",
        # ENABLED explicitly: moto's update_schedule DROPS State unless it is
        # passed, and the shared validator checks State -- so without this
        # every tampering test here would go red on State and never exercise
        # the tampering it names. A RED FOR THE WRONG REASON, found by a
        # mutation that stayed green.
        State="ENABLED",
    )

    # The REASON, not merely the type: the self-consistency conjunct reports
    # ``Target.Input``, distinct from the later-than-requested refusal's
    # ``fire time`` and from the exactness layer's ``fires at``.
    with pytest.raises(ScheduleMismatch, match=r"Target\.Input"):
        _reserve(authority, entitlements, scheduler_client, generation=1)


def test_a_found_schedule_pointing_at_a_DIFFERENT_target_is_refused(authority, entitlements, scheduler_client):
    result = _reserve(authority, entitlements, scheduler_client)
    stored = scheduler_client.get_schedule(Name=result.schedule_name, GroupName=SCHEDULE_GROUP)
    scheduler_client.update_schedule(
        Name=result.schedule_name,
        GroupName=SCHEDULE_GROUP,
        ScheduleExpression=stored["ScheduleExpression"],
        ScheduleExpressionTimezone="UTC",
        FlexibleTimeWindow={"Mode": "OFF"},
        Target={
            "Arn": "arn:aws:sqs:us-east-1:123456789012:somebody-elses-queue",
            "RoleArn": SCHEDULER_ROLE_ARN,
            "Input": stored["Target"]["Input"],
        },
        ActionAfterCompletion="DELETE",
        # ENABLED explicitly: moto's update_schedule DROPS State unless it is
        # passed, and the shared validator checks State -- so without this
        # every tampering test below would go red on State and never exercise
        # the tampering it names. A RED FOR THE WRONG REASON, found by a
        # mutation that stayed green.
        State="ENABLED",
    )

    with pytest.raises(ScheduleMismatch):
        _reserve(authority, entitlements, scheduler_client, generation=1)


def test_a_found_schedule_whose_payload_names_another_generation_is_refused(authority, entitlements, scheduler_client):
    """ "Recovery validates exact org/request/generation/deadline/target." A
    schedule minted under an EARLIER operation generation must not be
    adopted by a later one: the generation is the fencing token the revoke
    path will act under."""
    import json

    result = _reserve(authority, entitlements, scheduler_client)
    stored = scheduler_client.get_schedule(Name=result.schedule_name, GroupName=SCHEDULE_GROUP)
    tampered = json.loads(stored["Target"]["Input"])
    tampered["authorization_generation"] = 99
    scheduler_client.update_schedule(
        Name=result.schedule_name,
        GroupName=SCHEDULE_GROUP,
        ScheduleExpression=stored["ScheduleExpression"],
        ScheduleExpressionTimezone="UTC",
        FlexibleTimeWindow={"Mode": "OFF"},
        Target={"Arn": REVOKE_QUEUE_ARN, "RoleArn": SCHEDULER_ROLE_ARN, "Input": json.dumps(tampered)},
        ActionAfterCompletion="DELETE",
        # ENABLED explicitly: moto's update_schedule DROPS State unless it is
        # passed, and the shared validator checks State -- so without this
        # every tampering test below would go red on State and never exercise
        # the tampering it names. A RED FOR THE WRONG REASON, found by a
        # mutation that stayed green.
        State="ENABLED",
    )

    with pytest.raises(ScheduleMismatch):
        _reserve(authority, entitlements, scheduler_client, generation=1)


def test_a_found_schedule_naming_another_organization_is_refused(authority, entitlements, scheduler_client):
    import json

    result = _reserve(authority, entitlements, scheduler_client)
    stored = scheduler_client.get_schedule(Name=result.schedule_name, GroupName=SCHEDULE_GROUP)
    tampered = json.loads(stored["Target"]["Input"])
    tampered["organization_id"] = "org-999"
    scheduler_client.update_schedule(
        Name=result.schedule_name,
        GroupName=SCHEDULE_GROUP,
        ScheduleExpression=stored["ScheduleExpression"],
        ScheduleExpressionTimezone="UTC",
        FlexibleTimeWindow={"Mode": "OFF"},
        Target={"Arn": REVOKE_QUEUE_ARN, "RoleArn": SCHEDULER_ROLE_ARN, "Input": json.dumps(tampered)},
        ActionAfterCompletion="DELETE",
        # ENABLED explicitly: moto's update_schedule DROPS State unless it is
        # passed, and the shared validator checks State -- so without this
        # every tampering test below would go red on State and never exercise
        # the tampering it names. A RED FOR THE WRONG REASON, found by a
        # mutation that stayed green.
        State="ENABLED",
    )

    with pytest.raises(ScheduleMismatch):
        _reserve(authority, entitlements, scheduler_client, generation=1)


def test_the_fresh_create_is_VERIFIED_by_reading_it_back_not_assumed(authority, entitlements, scheduler_client):
    """ "Create AND VERIFY". A schedule that might exist is not a schedule
    that does, so the read-back runs on the FRESH path too -- not only on
    the conflict path."""
    failing = _FailingClient(scheduler_client, "get_schedule")

    with pytest.raises(SchedulingError):
        _reserve(authority, entitlements, failing)

    assert "create_schedule" in failing.calls
    assert "get_schedule" in failing.calls
    reservation = read_reservation_for_action(entitlements, _intent().entitlement_key(), GRANT_ID)
    assert reservation.expiry_delivery_ready is False, "an unverified schedule must not mark delivery ready"


# ---------------------------------------------------------------------------
# Partial failure: what is left for the sweep, and no GitHub write
# ---------------------------------------------------------------------------


def test_a_crash_before_the_reservation_leaves_no_expiry_row_and_no_schedule(
    authority, entitlements, scheduler_client, aws
):
    """The earliest failure point. Nothing durable, nothing scheduled -- and
    critically no ready state, so no GitHub write can follow."""
    real_client = boto3.client("dynamodb", region_name="us-east-1")
    failing_dynamo = _FailingClient(real_client, "transact_write_items")
    store = EntitlementStore(
        table_name=ENTITLEMENT_TABLE,
        region_name="us-east-1",
        dynamodb_client=failing_dynamo,
    )
    intent = _intent()
    _anchor_deadline(authority, intent=intent, deadline=NOW + timedelta(hours=4))

    with pytest.raises(ClientError):
        reserve_expiry_delivery(
            authority_store=authority,
            entitlement_store=store,
            scheduler_client=scheduler_client,
            intent_id=INTENT_ID,
            entitlement_key=intent.entitlement_key(),
            organization_id=intent.organization_id,
            grant_id=GRANT_ID,
            expected_generation=1,
            revoke_queue_arn=REVOKE_QUEUE_ARN,
            scheduler_role_arn=SCHEDULER_ROLE_ARN,
            now=NOW,
        )

    assert read_reservation_for_action(entitlements, intent.entitlement_key(), GRANT_ID) is None
    assert scheduler_client.list_schedules(GroupName=SCHEDULE_GROUP)["Schedules"] == []


def test_a_crash_after_the_schedule_but_before_the_ready_flag_is_recoverable_by_replay(
    authority, entitlements, scheduler_client
):
    """The narrowest window, and the one that decides whether the sweep can
    finish the job: the schedule EXISTS but the row does not yet say ready.
    A replay must converge on the same deadline and the same schedule, not
    mint a second one."""
    # THE SEAM MATTERS. mark_expiry_delivery_ready writes through the
    # RESOURCE layer (self._table.update_item), while reserve_expiry uses the
    # injected low-level client. Injecting the failure on the client would be
    # a silent no-op -- the "patch one import path while the code binds
    # another" disease -- and this test would pass having produced nothing.
    # So the failure is injected on the resource's Table, and the low-level
    # client is left REAL so step 1 genuinely persists.
    real_resource = boto3.resource("dynamodb", region_name="us-east-1")

    class _ResourceWithFailingTable:
        def Table(self, name):  # boto3 spells this method with a capital T
            return _FailingClient(real_resource.Table(name), "update_item")

    store = EntitlementStore(
        table_name=ENTITLEMENT_TABLE,
        region_name="us-east-1",
        dynamodb_resource=_ResourceWithFailingTable(),
        dynamodb_client=boto3.client("dynamodb", region_name="us-east-1"),
    )
    intent = _intent()
    _anchor_deadline(authority, intent=intent, deadline=NOW + timedelta(hours=4))
    generation = _begin_grant(entitlements, intent.entitlement_key())

    with pytest.raises(ClientError):
        reserve_expiry_delivery(
            authority_store=authority,
            entitlement_store=store,
            # REAL: the schedule must genuinely be created, because the
            # window under test is "schedule exists, row not yet ready".
            scheduler_client=scheduler_client,
            intent_id=INTENT_ID,
            entitlement_key=intent.entitlement_key(),
            organization_id=intent.organization_id,
            grant_id=GRANT_ID,
            expected_generation=generation,
            revoke_queue_arn=REVOKE_QUEUE_ARN,
            scheduler_role_arn=SCHEDULER_ROLE_ARN,
            now=NOW,
        )

    not_ready = read_reservation_for_action(entitlements, intent.entitlement_key(), GRANT_ID)
    assert not_ready.expiry_delivery_ready is False
    assert len(scheduler_client.list_schedules(GroupName=SCHEDULE_GROUP)["Schedules"]) == 1

    # The replay, on a healthy store, converges rather than duplicating.
    replayed = _reserve(authority, entitlements, scheduler_client, generation=generation)
    assert replayed.expires_at == NOW + timedelta(hours=4)
    assert replayed.expiry_delivery_ready is True
    assert len(scheduler_client.list_schedules(GroupName=SCHEDULE_GROUP)["Schedules"]) == 1


def test_a_redelivery_reauthorized_at_a_higher_generation_still_recovers_its_schedule(
    authority, entitlements, scheduler_client
):
    """THE STRANDING BUG THIS TEST EXISTS FOR. A worker creates the schedule
    (payload naming generation 1) and dies before marking ready. The
    redelivery arrives after the 120s envelope TTL, so the authority mints
    generation 2. If the reservation's ``authorization_generation`` were
    SET rather than anchored, the replay would build a payload saying 2,
    find a schedule saying 1, and raise ScheduleMismatch FOREVER -- the
    operation stranded in GRANT_PENDING, then the DLQ, then a human."""
    intent = _intent()
    _anchor_deadline(authority, intent=intent, deadline=NOW + timedelta(hours=4))
    generation = _begin_grant(entitlements, intent.entitlement_key())

    real_resource = boto3.resource("dynamodb", region_name="us-east-1")

    class _ResourceWithFailingTable:
        def Table(self, name):  # boto3 spells this method with a capital T
            return _FailingClient(real_resource.Table(name), "update_item")

    crashing = EntitlementStore(
        table_name=ENTITLEMENT_TABLE,
        region_name="us-east-1",
        dynamodb_resource=_ResourceWithFailingTable(),
        dynamodb_client=boto3.client("dynamodb", region_name="us-east-1"),
    )
    with pytest.raises(ClientError):
        reserve_expiry_delivery(
            authority_store=authority,
            entitlement_store=crashing,
            scheduler_client=scheduler_client,
            intent_id=INTENT_ID,
            entitlement_key=intent.entitlement_key(),
            organization_id=intent.organization_id,
            grant_id=GRANT_ID,
            expected_generation=generation,
            revoke_queue_arn=REVOKE_QUEUE_ARN,
            scheduler_role_arn=SCHEDULER_ROLE_ARN,
            now=NOW,
        )

    # The envelope TTL lapses and the authority re-authorizes: a NEW
    # authorization generation, the SAME anchored deadline.
    authority.issue_authorization_generation(
        INTENT_ID, nonce="nonce-2", grant_deadline=NOW + timedelta(hours=4), now=NOW + timedelta(minutes=5)
    )
    assert authority.read_intent_for_action(INTENT_ID).authorization_generation == 2

    replayed = _reserve(
        authority, entitlements, scheduler_client, generation=generation, now=NOW + timedelta(minutes=5)
    )

    assert replayed.recovered is True
    assert replayed.expiry_delivery_ready is True
    assert replayed.expires_at == NOW + timedelta(hours=4)
    assert len(scheduler_client.list_schedules(GroupName=SCHEDULE_GROUP)["Schedules"]) == 1


def test_the_sweep_finds_an_unready_reservation_that_is_past_its_deadline(authority, entitlements, scheduler_client):
    """What a partial failure leaves BEHIND is the point: an unready
    reservation still carries its EXPIRY due row, so Task 19's sweep finds
    it and can fail the operation and clean up the schedule."""
    failing = _FailingClient(scheduler_client, "create_schedule")
    with pytest.raises(SchedulingError):
        _reserve(authority, entitlements, failing)

    overdue = entitlements.find_due(DueKind.EXPIRY, now=NOW + timedelta(hours=6))

    assert [(item.entitlement_key, item.grant_id) for item in overdue] == [(_intent().entitlement_key(), GRANT_ID)]
    reservation = read_reservation_for_action(entitlements, _intent().entitlement_key(), GRANT_ID)
    assert reservation.expiry_delivery_ready is False, (
        "the sweep must be able to tell an unfinished reservation from a landed grant"
    )


def test_a_reservation_is_refused_on_a_stale_generation(authority, entitlements, scheduler_client):
    """Fencing, not advisory. A predecessor that comes back to life must not
    reserve expiry under a generation a successor has already passed."""
    intent = _intent()
    _anchor_deadline(authority, intent=intent, deadline=NOW + timedelta(hours=4))
    _begin_grant(entitlements, intent.entitlement_key())

    from src.github_jit.entitlement_store import StaleGeneration

    with pytest.raises(StaleGeneration):
        _reserve(authority, entitlements, scheduler_client, generation=99)
    assert scheduler_client.list_schedules(GroupName=SCHEDULE_GROUP)["Schedules"] == []


def test_a_reservation_is_refused_when_the_authority_anchored_no_deadline(authority, entitlements, scheduler_client):
    """The deadline is read from durable authority state. An intent that was
    never authorized has no anchored deadline, and inventing one here (e.g.
    ``now + requested_duration_hours``) is precisely the extension bug this
    task exists to prevent."""
    intent = _intent()
    authority.save_intent(intent, now=NOW)  # saved, never authorized
    _begin_grant(entitlements, intent.entitlement_key())

    with pytest.raises(SchedulingError):
        reserve_expiry_delivery(
            authority_store=authority,
            entitlement_store=entitlements,
            scheduler_client=scheduler_client,
            intent_id=INTENT_ID,
            entitlement_key=intent.entitlement_key(),
            organization_id=intent.organization_id,
            grant_id=GRANT_ID,
            expected_generation=1,
            revoke_queue_arn=REVOKE_QUEUE_ARN,
            scheduler_role_arn=SCHEDULER_ROLE_ARN,
            now=NOW,
        )
    assert scheduler_client.list_schedules(GroupName=SCHEDULE_GROUP)["Schedules"] == []


def test_a_cancelled_intent_never_reserves_expiry_delivery(authority, entitlements, scheduler_client):
    """A reservation is the last gate before a GitHub write, so it re-reads
    cancellation state rather than trusting the caller's earlier read."""
    intent = _intent()
    _anchor_deadline(authority, intent=intent, deadline=NOW + timedelta(hours=4))
    authority.cancel_intent(INTENT_ID, reason="denied", now=NOW)
    _begin_grant(entitlements, intent.entitlement_key())

    with pytest.raises(SchedulingError):
        _reserve(authority, entitlements, scheduler_client, generation=1)
    assert scheduler_client.list_schedules(GroupName=SCHEDULE_GROUP)["Schedules"] == []


def test_a_cancellation_written_through_the_EVIDENCE_channel_also_refuses(authority, entitlements, scheduler_client):
    """THE CHANNEL A REAL DENIAL ACTUALLY USES. Task 8 gave the trusted
    boundary GetItem+PutItem and nothing else, so a production denial writes
    ``EVIDENCE#cancellation`` and NEVER touches the ``cancelled_at``
    attribute. A gate that checks only the attribute misses every real
    denial -- and the first draft of ``reserve_expiry_delivery`` did exactly
    that, caught by the pre-existing
    test_EVERY_gate_that_refuses_a_cancelled_intent_checks_BOTH_channels."""
    from src.github_jit.authority_store import CANCELLATION_EVIDENCE_SK

    intent = _intent()
    _anchor_deadline(authority, intent=intent, deadline=NOW + timedelta(hours=4))
    authority.save_evidence(
        INTENT_ID,
        evidence_id=CANCELLATION_EVIDENCE_SK,
        payload={"reason": "denied_by_approver"},
        now=NOW,
    )
    _begin_grant(entitlements, intent.entitlement_key())

    # The attribute channel is untouched, exactly as production leaves it.
    assert authority.read_intent_for_action(INTENT_ID).cancelled_at is None

    with pytest.raises(SchedulingError):
        _reserve(authority, entitlements, scheduler_client, generation=1)
    assert scheduler_client.list_schedules(GroupName=SCHEDULE_GROUP)["Schedules"] == []


def test_the_store_anchors_the_deadline_ITSELF_not_only_its_caller(authority, entitlements, scheduler_client):
    """A SECOND LAYER, pinned directly. Every deadline in production flows
    from the authority's own ``if_not_exists`` anchor, so removing
    ``if_not_exists`` from ``reserve_expiry``'s ``expires_at`` would pass
    every other test in this file -- an unpinned defence, which is how the
    "two-layer defence where fixing one made the other vacuous" disease
    starts. Called at the store level on purpose."""
    key = _intent().entitlement_key()
    _begin_grant(entitlements, key)

    first = entitlements.reserve_expiry(
        key,
        grant_id=GRANT_ID,
        intent_id=INTENT_ID,
        organization_id="org-1",
        granted_at=NOW,
        expires_at=NOW + timedelta(hours=4),
        authorization_generation=1,
        expected_generation=1,
        now=NOW,
    )
    second = entitlements.reserve_expiry(
        key,
        grant_id=GRANT_ID,
        intent_id=INTENT_ID,
        organization_id="org-1",
        granted_at=NOW + timedelta(hours=2),
        expires_at=NOW + timedelta(hours=99),
        authorization_generation=7,
        expected_generation=1,
        now=NOW + timedelta(hours=2),
    )

    assert second.expires_at == first.expires_at == NOW + timedelta(hours=4)
    assert second.granted_at == first.granted_at
    # THE SWEEP-FACING HALF OF THE SAME DEADLINE. due_at is derived from the
    # caller's expires_at, so anchoring only the row would let the index
    # drift to +99h while the row still read +4h -- an assertion on
    # expires_at alone would claim the deadline is anchored while the sweep
    # had silently stopped seeing it on time.
    assert second.due_at == first.due_at == NOW + timedelta(hours=4)
    # And the authorization generation is anchored too: a redelivery
    # re-authorized at a higher generation must not make the payload
    # disagree with the schedule that already exists.
    assert second.authorization_generation == 1


def test_a_landed_grants_reservation_cannot_be_re_reserved(authority, entitlements, scheduler_client):
    """One grant, one expiry row in the index -- guaranteed, not merely
    intended. After the handover the reservation's due attributes are gone;
    re-reserving would add them back BESIDE the GRANT# row's, giving one
    grant two rows and two revocations. Only reachable if a caller reuses a
    grant id under a new operation, which Task 17 must not do -- but "must
    not" is not a guarantee and this is."""
    from src.github_jit.entitlement_store import GrantConflict

    key = _intent().entitlement_key()
    result = _reserve(authority, entitlements, scheduler_client)
    entitlements.record_active_grant(
        key,
        ManagedGrant(grant_id=GRANT_ID, role="write", granted_at=NOW, expires_at=result.expires_at, revoked=False),
        expected_generation=1,
        now=NOW,
    )
    # A new operation, and a caller that wrongly reuses the same grant id.
    generation = _begin_grant(entitlements, key, suffix="2")

    with pytest.raises(GrantConflict):
        entitlements.reserve_expiry(
            key,
            grant_id=GRANT_ID,
            intent_id=INTENT_ID,
            organization_id="org-1",
            granted_at=NOW,
            expires_at=NOW + timedelta(hours=8),
            authorization_generation=2,
            expected_generation=generation,
            now=NOW,
        )

    assert len(entitlements.find_due(DueKind.EXPIRY, now=NOW + timedelta(hours=99))) == 1


def test_the_anchored_deadline_survives_a_second_authorization(authority, entitlements, scheduler_client):
    """Belt and braces on the store contract this module depends on: a
    renewed authorization does NOT move the durable deadline, so a
    re-reserved schedule fires at the original time."""
    intent = _intent()
    _anchor_deadline(authority, intent=intent, deadline=NOW + timedelta(hours=4))
    authority.issue_authorization_generation(
        INTENT_ID,
        nonce="nonce-2",
        grant_deadline=NOW + timedelta(hours=99),
        now=NOW + timedelta(hours=1),
    )

    result = _reserve(authority, entitlements, scheduler_client)

    assert result.expires_at == NOW + timedelta(hours=4)


def test_a_second_grant_on_the_same_entitlement_gets_its_own_reservation_and_schedule(
    authority, entitlements, scheduler_client
):
    """Overlapping grants are required by design sections 6 and 8. Two
    grants must not share one reservation row or one schedule name -- either
    would let the second grant's write destroy the first's deadline, which is
    the exact defect Task 4's due-attribute split was a Critical fix for."""
    first = _reserve(authority, entitlements, scheduler_client)
    entitlements.record_active_grant(
        _intent().entitlement_key(),
        ManagedGrant(grant_id=GRANT_ID, role="write", granted_at=NOW, expires_at=first.expires_at, revoked=False),
        expected_generation=1,
        now=NOW,
    )
    second = _reserve(
        authority,
        entitlements,
        scheduler_client,
        grant_id="grant-2",
        operation_suffix="2",
    )

    assert second.schedule_name != first.schedule_name
    assert len(scheduler_client.list_schedules(GroupName=SCHEDULE_GROUP)["Schedules"]) == 2
    assert read_reservation_for_action(entitlements, _intent().entitlement_key(), GRANT_ID).expires_at == (
        first.expires_at
    )


def test_the_reservation_row_is_not_a_managed_grant(authority, entitlements, scheduler_client):
    """A reservation must never read as live access. If it deserialized as a
    ManagedGrant it would inflate ``desired_direct_role`` and the system
    would believe GitHub already holds a role it has not asked for."""
    _reserve(authority, entitlements, scheduler_client)

    assert entitlements.read_active_grants_for_action(_intent().entitlement_key()) == []


def test_no_ttl_attribute_is_ever_written_by_a_reservation(authority, entitlements, scheduler_client, aws):
    """TTL IS RETENTION ONLY, NEVER THE EXPIRY ENGINE. DynamoDB deletes TTL
    rows up to 48 hours late, so a TTL-driven expiry would leave GitHub
    access live for days. Asserted on the real stored item."""
    result = _reserve(authority, entitlements, scheduler_client)
    key = _intent().entitlement_key()
    item = aws.get_item(
        TableName=ENTITLEMENT_TABLE,
        Key={"pk": {"S": f"ENT#{key}"}, "sk": {"S": f"SCHEDULE#{GRANT_ID}"}},
        ConsistentRead=True,
    )["Item"]

    for attribute in item:
        assert "ttl" not in attribute.lower(), f"{attribute} looks like a TTL attribute"
    assert result.expiry_delivery_ready is True


def test_the_baseline_is_untouched_by_a_reservation(authority, entitlements, scheduler_client):
    """Scheduling writes expiry state and nothing else. A reservation that
    could touch the baseline could destroy the permanent role a later expiry
    restores."""
    key = _intent().entitlement_key()
    baseline = DirectBaseline(
        state=DirectBaseline.State.PRESENT,
        direct_role="read",
        source=DirectBaseline.Source.PERMISSION_SOURCES,
        observed_at=NOW - timedelta(minutes=1),
        evidence_ref="evidence://github/permission-sources",
    )
    entitlements.save_first_baseline(key, baseline, now=NOW)

    _reserve(authority, entitlements, scheduler_client)

    stored = entitlements.read_baseline_for_action(key)
    assert stored.state is DirectBaseline.State.PRESENT
    assert stored.direct_role == "read"




def _scheduler_name_constraint() -> tuple[int, int, re.Pattern]:
    member = (
        botocore.session.get_session()
        .get_service_model("scheduler")
        .operation_model("CreateSchedule")
        .input_shape.members["Name"]
    )
    return member.metadata["min"], member.metadata["max"], re.compile(member.metadata["pattern"])


def _assert_valid_scheduler_name(name: str) -> None:
    minimum, maximum, pattern = _scheduler_name_constraint()
    assert minimum <= len(name) <= maximum, f"{name!r} is {len(name)} chars; Scheduler allows {minimum}-{maximum}"
    assert pattern.fullmatch(name), f"{name!r} does not match {pattern.pattern}"


def _production_intent_id() -> str:
    # authority.py mints intent ids as "gh_" + uuid4().hex.
    return "gh_" + uuid.uuid4().hex


def test_the_schedule_name_for_a_production_shaped_intent_id_fits_the_scheduler_constraint():
    intent_id = _production_intent_id()

    name = expiry_schedule_name(grant_id=grant_id_for(intent_id))

    _assert_valid_scheduler_name(name)
    assert name == f"github-expiry-g-{intent_id}"


@pytest.mark.parametrize(
    "grant_id",
    ["g-" + "a" * 63, "g-has space", "g-slash/inside", "g-ünï"],
    ids=["too_long", "space", "slash", "non_ascii"],
)
def test_a_schedule_name_scheduler_would_reject_is_refused_before_any_call(grant_id):
    with pytest.raises(SchedulingError):
        expiry_schedule_name(grant_id=grant_id)


def test_an_unnameable_grant_id_is_refused_without_a_reservation_or_a_scheduler_call(
    authority, entitlements, scheduler_client
):
    """No GitHub write may follow, and no half-made reservation is left for the
    sweep to chase: the name is checked before anything durable happens."""
    calls: list[str] = []

    class _Recorder:
        def __getattr__(self, name):
            def call(**kwargs):
                calls.append(name)
                return getattr(scheduler_client, name)(**kwargs)

            return call

    bad_grant_id = "g-" + "a" * 70
    with pytest.raises(SchedulingError):
        _reserve(authority, entitlements, _Recorder(), grant_id=bad_grant_id)

    assert calls == []
    assert read_reservation_for_action(entitlements, _intent().entitlement_key(), bad_grant_id) is None


def test_a_production_shaped_grant_reaches_create_schedule_with_a_valid_name(authority, entitlements, scheduler_client):
    """End to end through ``reserve_expiry_delivery`` with the real id shape;
    the name actually SENT to the scheduler is checked, because moto would
    accept an over-long one."""
    sent: list[str] = []

    class _Spy:
        def __getattr__(self, name):
            def call(**kwargs):
                if name == "create_schedule":
                    sent.append(kwargs["Name"])
                return getattr(scheduler_client, name)(**kwargs)

            return call

    intent_id = _production_intent_id()
    identity = _identity()
    intent = GrantIntent(
        intent_id=intent_id,
        identity=identity,
        actor_id=identity.actor_id,
        organization_id="org-1",
        repository_id="repo-1",
        role="write",
        requested_duration_hours=4,
        justification="incident 42",
        requested_at=NOW - timedelta(minutes=5),
    )

    result = _reserve(authority, entitlements, _Spy(), intent=intent, grant_id=grant_id_for(intent_id))

    assert result.expiry_delivery_ready is True
    assert len(sent) == 1
    _assert_valid_scheduler_name(sent[0])
    assert result.schedule_name == sent[0]
