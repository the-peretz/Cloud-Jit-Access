"""Durable expiry delivery, created and VERIFIED before any GitHub write
(plan Task 16; design section 6: "Before the first mutation ... anchor
`grant_started_at` and `expires_at` once, and durably create/verify expiry
delivery").

THE ORDERING IS THE WHOLE POINT. If the grant lands and the schedule does
not, the access never expires. So:

  1. persist ONE absolute start/deadline plus its due-index entry
     (``EntitlementStore.reserve_expiry``);
  2. create an EventBridge one-shot to the GitHub REVOKE QUEUE and read it
     back through ``validate_recovered_schedule``;
  3. only then mark expiry delivery ready
     (``EntitlementStore.mark_expiry_delivery_ready``).

``record_active_grant`` REQUIRES that ready state inside its own
transaction, so a partial failure anywhere above leaves a reservation the
recovery sweep can find and makes a GitHub write impossible -- rather than
leaving permanent access behind. A schedule that MIGHT exist is not a
schedule that does, which is why step 2 verifies rather than assuming.

WHY THIS DOES NOT CALL ``services/scheduler.create_revocation_schedule``.
That function CLAMPS a near or past ``execute_at`` FORWARD to
``now + MIN_SCHEDULE_DELAY_SECONDS``. For AWS that is a pragmatic floor; for
GitHub it is literally "a queue delay extended expiry", the exact thing
design section 6 forbids ("Queue delays and retries never extend expiry;
refuse an already-expired create"). Existing AWS expiry schedules are a
regression constraint, so that function is left alone and this module
schedules at the anchored deadline itself, REFUSING when the deadline is
already inside the scheduler's minimum delay.

WHAT IS REUSED, DELIBERATELY UNCHANGED: ``validate_recovered_schedule``
already implements the hard part -- validating a recovered schedule's ARN,
``at(...)`` expression shape, target, role, payload and fire time against
what was REQUESTED, and raising rather than adopting whatever it found. It is
called here with its signature untouched. The GitHub-specific strictness is
layered ON TOP, never by writing a second, weaker validator:

  * the fire time must equal the anchored deadline EXACTLY. The shared
    validator tolerates an EARLIER fire time (safe for AWS, where revoking
    early is harmless); here a disagreement between the durable row and the
    schedule is a state an operator must see.
  * the payload must name the exact organization, intent, grant and
    authorization generation, so a schedule minted under an earlier
    generation is never adopted by a later one.

TTL IS NOT INVOLVED, ANYWHERE. DynamoDB deletes TTL rows on a best-effort
basis up to 48 hours late, so a TTL-driven expiry would leave GitHub access
live for days. Nothing here writes a TTL attribute and no table in this
feature declares one.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import re
from datetime import UTC, datetime, timedelta

from botocore.exceptions import ClientError

from src.github_jit.authority_store import CANCELLATION_EVIDENCE_SK, AuthorityStore
from src.github_jit.entitlement_store import EntitlementStore, ExpiryDeliveryNotReady, StoredReservation
from src.services.scheduler import (
    MIN_SCHEDULE_DELAY_SECONDS,
    schedule_group,
    validate_recovered_schedule,
)

logger = logging.getLogger(__name__)

#: Bumped only alongside a payload change a consumer must notice. The revoke
#: worker reads its role and subject from DURABLE STATE, so this version
#: governs identity fields only.
EXPIRY_PAYLOAD_SCHEMA_VERSION = 1

#: The timestamp form EventBridge Scheduler's ``at()`` expression accepts,
#: and the same one ``validate_recovered_schedule`` parses back.
_TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%S"

#: EventBridge Scheduler's own constraint on ``CreateSchedule.Name`` (botocore
#: scheduler model: min 1, max 64, ``^[0-9a-zA-Z-_.]+$``). Neither botocore nor
#: moto enforces the max, so an over-long name only fails against real AWS.
_SCHEDULE_NAME_MAX_LENGTH = 64
_SCHEDULE_NAME_PATTERN = re.compile(r"[0-9a-zA-Z\-_.]+")


class SchedulingError(Exception):
    """Base for every refusal here. A refusal ALWAYS means no GitHub write
    may follow: expiry delivery is not proven, so the grant's precondition
    cannot be satisfied."""


class ExpiryAlreadyDue(SchedulingError):
    """The anchored deadline has passed, or is nearer than the scheduler can
    reliably fire. Design section 6: "refuse an already-expired create."

    A REFUSAL, never a forward clamp. Pushing the deadline out to make it
    schedulable would grant time nobody approved -- and would do so on
    exactly the deliveries that were already late, i.e. the ones a queue
    backlog produced.
    """


class ScheduleMismatch(SchedulingError):
    """A schedule exists under this grant's deterministic name but does not
    match what was requested.

    NEVER recovered as equivalent. In particular a LATER fire time is
    refused: adopting it would silently extend the grant, and "it already
    exists" is precisely the reasoning that would accept it.
    """


class DeadlineNotAnchored(SchedulingError):
    """The authority anchored no grant deadline for this intent.

    Substituting ``now + requested_duration_hours`` here is the extension bug
    this whole task exists to prevent, so an unauthorized intent is refused
    instead.
    """


class IntentNotAuthorized(SchedulingError):
    """The intent is absent or cancelled. Re-read here rather than trusted
    from the caller's earlier read: a reservation is the last gate before a
    GitHub write, and a cancellation landing after the caller's read must
    still win."""


@dataclasses.dataclass(frozen=True)
class ExpiryDelivery:
    """The proof a grant needs. ``expiry_delivery_ready`` is only ever True
    on an object returned from a completed, VERIFIED reservation."""

    entitlement_key: str
    grant_id: str
    granted_at: datetime
    expires_at: datetime
    schedule_name: str
    schedule_arn: str
    expiry_delivery_ready: bool
    #: True when the schedule already existed and was VALIDATED (not
    #: adopted) rather than created by this call. A redelivery is normal.
    recovered: bool


def expiry_schedule_name(*, grant_id: str) -> str:
    """DETERMINISTIC, so a redelivery finds the schedule it already made
    instead of minting a second one that would fire twice. Keyed on the grant
    id alone: it already embeds the intent id (``g-<intent_id>``), and
    overlapping grants on one entitlement each need their own deadline
    (design sections 6 and 8).

    Repeating the intent id here once made every production name 87 characters
    against Scheduler's limit of 64, refusing every grant. The name is
    therefore validated here, where it is built: a name Scheduler would reject
    raises ``SchedulingError`` (no GitHub write may follow) instead of
    surfacing as an opaque ``ValidationException`` from ``create_schedule``."""
    name = f"github-expiry-{grant_id}"
    if len(name) > _SCHEDULE_NAME_MAX_LENGTH or not _SCHEDULE_NAME_PATTERN.fullmatch(name):
        raise SchedulingError(
            f"expiry schedule name for grant {grant_id!r} is {len(name)} chars or has characters EventBridge "
            f"Scheduler rejects (max {_SCHEDULE_NAME_MAX_LENGTH}, [0-9a-zA-Z-_.]); no GitHub write may follow"
        )
    return name


def read_reservation_for_action(
    entitlement_store: EntitlementStore, entitlement_key: str, grant_id: str
) -> StoredReservation | None:
    """Thin re-export so callers (and Task 19's sweep) read the reservation
    through this module rather than reaching for store internals."""
    return entitlement_store.read_reservation_for_action(entitlement_key, grant_id)


def reserve_expiry_delivery(
    *,
    authority_store: AuthorityStore,
    entitlement_store: EntitlementStore,
    scheduler_client,
    intent_id: str,
    entitlement_key: str,
    organization_id: str,
    grant_id: str,
    expected_generation: int,
    revoke_queue_arn: str,
    scheduler_role_arn: str,
    now: datetime,
) -> ExpiryDelivery:
    """Make expiry durable and verified, in that order, before any grant.

    Returns an :class:`ExpiryDelivery` whose ``expiry_delivery_ready`` is
    True. Every failure raises, and every raise leaves either nothing or a
    reservation row the sweep will find -- never a schedule-less ready state.
    """
    # Before ANY durable write: an unnameable grant must not leave a
    # reservation row for the sweep to chase.
    schedule_name = expiry_schedule_name(grant_id=grant_id)

    stored_intent = authority_store.read_intent_for_action(intent_id)
    if stored_intent is None:
        raise IntentNotAuthorized(f"cannot reserve expiry for unknown intent {intent_id}")
    if stored_intent.cancelled_at is not None:
        raise IntentNotAuthorized(
            f"intent {intent_id} was cancelled at {stored_intent.cancelled_at}: {stored_intent.cancellation_reason}"
        )
    # BOTH CANCELLATION CHANNELS, as issue_authorization_generation and
    # claim_intent_for_execution do. ``cancelled_at`` is the AUTHORITY's own
    # UpdateItem channel; ``EVIDENCE#cancellation`` is the ONLY one the
    # trusted boundary can use (Task 8 gave it GetItem+PutItem and nothing
    # else), so a REAL denial writes the evidence row and never touches the
    # attribute. Checking the attribute alone would miss every production
    # denial and reserve expiry -- and therefore permit a grant -- for an
    # intent that was refused. A pre-existing security pin
    # (test_EVERY_gate_that_refuses_a_cancelled_intent_checks_BOTH_channels)
    # caught exactly that omission in the first draft of this function.
    cancellation = authority_store.read_evidence(intent_id, CANCELLATION_EVIDENCE_SK)
    if cancellation is not None:
        raise IntentNotAuthorized(f"intent {intent_id} was cancelled: {cancellation.get('reason')}")
    if stored_intent.grant_deadline is None:
        raise DeadlineNotAnchored(
            f"intent {intent_id} has no anchored grant deadline; only an authorized intent has an "
            "approved duration to honour, and computing one here would let a queue delay extend expiry"
        )

    # ONE absolute deadline, FLOORED ONCE, here. The floored value is what is
    # persisted, what becomes due_at, and what goes in at(...) -- so the row,
    # the index and the schedule cannot disagree by a sub-second remainder.
    # Flooring (never rounding) is the safe direction: earlier, never later.
    expires_at = stored_intent.grant_deadline.astimezone(UTC).replace(microsecond=0)
    earliest_schedulable = now.astimezone(UTC) + timedelta(seconds=MIN_SCHEDULE_DELAY_SECONDS)
    if expires_at < earliest_schedulable:
        raise ExpiryAlreadyDue(
            f"refusing to create a grant for intent {intent_id}: its anchored deadline "
            f"{expires_at.isoformat()} is already past or within the scheduler's "
            f"{MIN_SCHEDULE_DELAY_SECONDS}s minimum delay at {now.isoformat()}. A delayed delivery is "
            "refused, never given fresh time."
        )

    generation = stored_intent.authorization_generation
    if generation is None:  # pragma: no cover - a deadline implies an authorization
        raise DeadlineNotAnchored(f"intent {intent_id} has a deadline but no authorization generation")

    # STEP 1 -- durable deadline + due-index entry. After this, a crash is
    # recoverable: the sweep finds an unready reservation past its deadline.
    reservation = entitlement_store.reserve_expiry(
        entitlement_key,
        grant_id=grant_id,
        intent_id=intent_id,
        organization_id=organization_id,
        granted_at=now.astimezone(UTC).replace(microsecond=0),
        expires_at=expires_at,
        authorization_generation=generation,
        expected_generation=expected_generation,
        now=now,
    )
    # The ANCHORED values win, not this caller's. A redelivery whose intent
    # was re-authorized, or whose clock differs, must schedule the ORIGINAL
    # deadline -- reserve_expiry uses if_not_exists and hands back what is
    # actually stored.
    expires_at = reservation.expires_at

    # STEP 2 -- create AND VERIFY the one-shot to the revoke queue.
    payload = {
        "schema_version": EXPIRY_PAYLOAD_SCHEMA_VERSION,
        "action": "expire_github_grant",
        # IDENTITY ONLY. Design section 3: "Delivery includes an
        # ID/generation, not caller-supplied mutable permissions." No role,
        # no login, no repository permission travels in the queue message --
        # the revoke worker re-reads all of that from durable state, so a
        # forged or edited message cannot steer WHAT is revoked, only name an
        # entitlement whose real state still governs.
        "organization_id": organization_id,
        "intent_id": intent_id,
        "entitlement_key": entitlement_key,
        "grant_id": grant_id,
        "authorization_generation": reservation.authorization_generation,
        "expires_at": expires_at.isoformat(),
    }
    arn, recovered = _create_and_verify(
        scheduler_client,
        schedule_name=schedule_name,
        expires_at=expires_at,
        revoke_queue_arn=revoke_queue_arn,
        scheduler_role_arn=scheduler_role_arn,
        payload=payload,
    )

    # STEP 3 -- and ONLY now. Conditional on the stored deadline still being
    # the one just scheduled.
    marked = entitlement_store.mark_expiry_delivery_ready(
        entitlement_key,
        grant_id=grant_id,
        expires_at=expires_at,
        schedule_name=schedule_name,
        schedule_arn=arn,
        now=now,
    )
    logger.info(
        "github_jit.scheduling.expiry_delivery_ready entitlement_key=%s grant_id=%s expires_at=%s recovered=%s",
        entitlement_key,
        grant_id,
        expires_at.isoformat(),
        recovered,
    )
    return ExpiryDelivery(
        entitlement_key=entitlement_key,
        grant_id=grant_id,
        granted_at=marked.granted_at,
        expires_at=marked.expires_at,
        schedule_name=schedule_name,
        schedule_arn=arn,
        expiry_delivery_ready=marked.expiry_delivery_ready,
        recovered=recovered,
    )


def _create_and_verify(
    scheduler_client,
    *,
    schedule_name: str,
    expires_at: datetime,
    revoke_queue_arn: str,
    scheduler_role_arn: str,
    payload: dict,
) -> tuple[str, bool]:
    """Create the one-shot, then READ IT BACK and validate it -- on the fresh
    path as well as the conflict path.

    Verifying only the recovered path would mean a fresh create is trusted
    because the API returned 200, which is the "a schedule that might exist"
    failure this task is defined against.
    """
    schedule_expression = f"at({expires_at.strftime(_TIMESTAMP_FORMAT)})"
    create_kwargs = {
        "Name": schedule_name,
        "GroupName": schedule_group(),
        "ScheduleExpression": schedule_expression,
        "ScheduleExpressionTimezone": "UTC",
        "FlexibleTimeWindow": {"Mode": "OFF"},
        "Target": {
            "Arn": revoke_queue_arn,
            "RoleArn": scheduler_role_arn,
            "Input": json.dumps(payload, sort_keys=True),
        },
        "ActionAfterCompletion": "DELETE",
    }

    recovered = False
    try:
        scheduler_client.create_schedule(**create_kwargs)
    except ClientError as error:
        if error.response.get("Error", {}).get("Code") != "ConflictException":
            raise SchedulingError(
                f"could not create expiry schedule {schedule_name}: no GitHub write may follow"
            ) from error
        recovered = True

    try:
        response = scheduler_client.get_schedule(Name=schedule_name, GroupName=schedule_group())
    except ClientError as error:
        raise SchedulingError(
            f"created expiry schedule {schedule_name} but could not read it back to verify it; "
            "a schedule that might exist is not a schedule that does, so expiry delivery stays unready"
        ) from error

    try:
        # THE SHARED VALIDATOR, UNCHANGED. It checks the ARN, the at(...)
        # shape, State/ActionAfterCompletion/FlexibleTimeWindow, the target
        # ARN and role, and the payload -- and it RAISES rather than adopting
        # what it found.
        arn, validated_expires_at = validate_recovered_schedule(
            response,
            revoke_queue_arn,
            scheduler_role_arn,
            payload,
            expires_at,
        )
    except ValueError as error:
        raise ScheduleMismatch(
            f"expiry schedule {schedule_name} does not match the requested configuration ({error}); "
            "it is never recovered as equivalent"
        ) from error

    # THE EXACTNESS LAYER. The shared validator deliberately ACCEPTS an
    # earlier fire time (revoking early is safe for AWS). Here the durable
    # row and the schedule must agree exactly, or an operator has to see it:
    # an earlier schedule means access ends before the row says, and a later
    # one would extend the grant.
    if validated_expires_at != expires_at.isoformat():
        raise ScheduleMismatch(
            f"expiry schedule {schedule_name} fires at {validated_expires_at}, not at the anchored deadline "
            f"{expires_at.isoformat()}; a later schedule would extend the grant and an earlier one means the "
            "durable record and the schedule disagree about when access ends"
        )

    return arn, recovered


#: For the team grant worker, which schedules its own payload under its own name.
create_and_verify_schedule = _create_and_verify

__all__ = [
    "EXPIRY_PAYLOAD_SCHEMA_VERSION",
    "DeadlineNotAnchored",
    "ExpiryAlreadyDue",
    "ExpiryDelivery",
    "ExpiryDeliveryNotReady",
    "IntentNotAuthorized",
    "ScheduleMismatch",
    "SchedulingError",
    "create_and_verify_schedule",
    "expiry_schedule_name",
    "read_reservation_for_action",
    "reserve_expiry_delivery",
]
