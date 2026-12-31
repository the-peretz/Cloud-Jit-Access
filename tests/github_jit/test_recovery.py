"""TASK 20. Independent recovery and operational controls: incident
deduplication across sweeps, and grant-admission backpressure while cleanup
is overdue.

WHAT THIS FILE IS ABOUT, stated once so no test below has to re-argue it:

    The sweep runs every five minutes and RE-DRIVES the same unresolved work
    on every pass -- that repetition IS the convergence guarantee (Task 19),
    and suppressing it would be a regression. But an operator does not need
    the same page every five minutes for a week. Spec section 7 requires both
    halves: "Alert on first failed expiry attempt, every overdue item found by
    a sweep, and any dead-letter message; DEDUPLICATE ONGOING INCIDENTS."

    So DEDUP SUPPRESSES THE NOTIFICATION, NEVER THE CONVERGENCE. Every test
    below that asserts an alert was suppressed also asserts the underlying
    work still happened.

TWO PROPERTIES EVERY DEDUP TEST HERE SEPARATES, because asserting only one is
the vacuity trap this build has paid for repeatedly:

  * that the SECOND alert did not fire, and
  * that the FIRST one DID, with its payload.

    ``assert alerts == []`` proves nothing on its own -- it passes just as
    well against an alert path that is entirely broken.

DEDUP STATE IS DURABLE, NOT IN MEMORY. The tests drive TWO SEPARATE
``reconcile_due_work`` calls against the same table, which is what a schedule
actually does: a five-minute schedule invokes a COLD process, so module or
instance state would suppress nothing in production while passing any test
that reused one object -- vacuity mechanism #1 in its most expensive form.

FIXTURES AND HELPERS ARE REUSED FROM ``test_reconcile.py``, not rebuilt, for
the reason that file gives for reusing ``test_grant.py``'s: a second
definition of "what production state looks like" is free to drift from the
one the other tests pin.
"""

from datetime import timedelta
from unittest import mock

import pytest
from boto3.dynamodb.conditions import Key
from src.github_jit.models import ProviderOutcome
from src.github_jit.reconcile import _incident_key
from src.security.admin_authoring import AdminWriteRefused

from tests.github_jit.test_reconcile import (
    KEY,
    NOW,
    _aware,
    _raw_operation,
    dynamodb,  # noqa: F401 -- a pytest fixture, used by injection
    entitlements,  # noqa: F401 -- a pytest fixture, used by injection
)


class _Recorder:
    """Collects alert payloads, standing in for the notification gateway.

    A list rather than a mock so the assertions read as "these incidents were
    raised", which is the property under test.
    """

    def __init__(self) -> None:
        self.calls: list[dict] = []

    def __call__(self, **fields) -> None:
        self.calls.append(fields)

    @property
    def reasons(self) -> list[str]:
        return [call["reason"] for call in self.calls]


def _overdue_reservation(entitlements, *, grant_id="grant-overdue", now=NOW, key=KEY):  # noqa: F811 -- pytest fixtures reused from test_reconcile, injected by name
    """A reservation whose deadline has PASSED and whose grant never landed.

    Driven through the real ``begin_operation`` + ``reserve_expiry`` pair --
    the same two calls the grant worker makes before it touches GitHub -- so
    the due row, its shard and its generation are the ones production writes.
    This is the lost-one-shot-schedule case of spec section 7.
    """
    from src.github_jit.models import OperationLifecycleState

    begun = entitlements.begin_operation(
        key,
        operation_id=f"op_{grant_id}",
        nonce=grant_id,
        state=OperationLifecycleState.GRANT_PENDING,
        now=now,
    )
    entitlements.reserve_expiry(
        key,
        grant_id=grant_id,
        intent_id="intent-1",
        organization_id="org-1",
        granted_at=_aware(-4),
        expires_at=_aware(-2),
        authorization_generation=1,
        expected_generation=begun.operation.generation,
        now=now,
    )
    return begun


def _sweep(entitlements, alert, *, now=NOW, sqs=None):  # noqa: F811 -- pytest fixtures reused from test_reconcile, injected by name
    """One reconciliation pass through the REAL entry point."""
    from src.github_jit.config import GitHubJitConfig
    from src.github_jit.reconcile import reconcile_due_work

    return reconcile_due_work(
        entitlement_store=entitlements,
        sqs_client=sqs or _NullSqs(),
        revoke_queue_url="https://sqs.us-east-1.amazonaws.com/123456789012/cloud-access-bot-github-revoke",
        config=GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
        sweep_id="sweep-1",
        now=now,
        alert=alert,
    )


class _NullSqs:
    """Accepts hand-offs and records them. The queue itself is not under test
    here -- Task 19 pins the hand-off; this file pins the ALERTING around it."""

    def __init__(self) -> None:
        self.sent: list[dict] = []

    def send_message(self, **kwargs):
        self.sent.append(kwargs)
        return {"MessageId": "m-1"}


# ---------------------------------------------------------------------------
# Incident deduplication across sweeps
# ---------------------------------------------------------------------------


def test_an_ongoing_incident_alerts_once_and_then_stays_quiet(entitlements, dynamodb):  # noqa: F811 -- pytest fixtures reused from test_reconcile, injected by name
    """BOTH DIRECTIONS IN ONE TEST, deliberately.

    A dedup test that only asserted the second pass was silent would pass
    against an alert path that never fired at all. So this asserts the FIRST
    pass raised the incident WITH ITS PAYLOAD, and only then that the second
    pass -- a separate call, reading dedup state back from DynamoDB -- stayed
    quiet about the same incident.
    """
    _overdue_reservation(entitlements)

    first = _Recorder()
    _sweep(entitlements, first)

    # THE FIRST ALERT FIRED, and it named the right incident.
    assert first.reasons == ["overdue_expiry"], first.calls
    assert first.calls[0]["entitlement_key"] == KEY
    assert first.calls[0]["grant_id"] == "grant-overdue"

    second = _Recorder()
    _sweep(entitlements, second, now=NOW + timedelta(minutes=5))

    assert second.calls == [], "an ongoing incident must not re-page every five minutes"


def test_deduplication_does_not_suppress_the_convergence_work_itself(entitlements, dynamodb):  # noqa: F811 -- pytest fixtures reused from test_reconcile, injected by name
    """THE PROPERTY THAT MAKES DEDUP SAFE.

    Task 19's guarantee is that the sweep keeps RE-DRIVING unresolved work
    until it settles. If quietening the notification also quietened the
    re-drive, dedup would have converted a paging problem into a stuck grant.
    So the second pass must still COUNT the overdue item even though it says
    nothing about it.
    """
    _overdue_reservation(entitlements)

    first_result = _sweep(entitlements, _Recorder())
    second_result = _sweep(entitlements, _Recorder(), now=NOW + timedelta(minutes=5))

    assert first_result.errors == 1
    assert second_result.errors == 1, (
        "the sweep stopped observing the overdue item once its alert was deduplicated: "
        "dedup must suppress the NOTIFICATION, never the convergence"
    )


def test_a_different_incident_is_never_suppressed_by_an_open_one(entitlements, dynamodb):  # noqa: F811 -- pytest fixtures reused from test_reconcile, injected by name
    """THE THIRD DIRECTION, without which "dedup works" is unfalsifiable.

    Dedup keyed too broadly -- on the entitlement, or on a global "an incident
    is open" flag -- would silence a genuinely new problem. The key must be
    the INCIDENT itself, so a second overdue grant still pages while the
    first incident is open.

    The second grant is on a DIFFERENT entitlement because operations
    serialize per entitlement: a second ``begin_operation`` against the same
    key is refused as ``StaleGeneration`` long before any of this is reached,
    so a same-key version of this test would pin serialization rather than
    dedup.
    """
    other_key = "org-1/repo-1/gh-2"
    _overdue_reservation(entitlements, grant_id="grant-overdue")

    first = _Recorder()
    _sweep(entitlements, first)
    assert first.reasons == ["overdue_expiry"]

    _overdue_reservation(entitlements, grant_id="grant-second", now=NOW + timedelta(minutes=1), key=other_key)

    later = _Recorder()
    _sweep(entitlements, later, now=NOW + timedelta(minutes=5))

    assert "overdue_expiry" in later.reasons, "a NEW overdue grant was silenced by an unrelated open incident"
    assert [call["grant_id"] for call in later.calls] == ["grant-second"], later.calls


def test_two_incidents_differing_ONLY_in_grant_id_are_separate_incidents(entitlements, dynamodb):  # noqa: F811 -- pytest fixtures reused from test_reconcile, injected by name
    """THE ``grant_id`` CONJUNCT OF THE DEDUP KEY, pinned on its own.

    Written because a mutation that removed ``grant_id`` from the key SURVIVED
    the sibling tests: the "different incident" test above uses a different
    entitlement, so the entitlement component alone was enough to distinguish
    those two. Overlapping grants on ONE entitlement are required by design
    sections 6 and 8, and this is the case where an over-broad key silently
    loses the second one.

    Driven at the dedup primitive rather than through a sweep because two
    simultaneously-overdue grants on one entitlement cannot be produced
    through ``begin_operation`` -- operations serialize per entitlement, so a
    sweep-level version of this test would be pinning serialization instead.
    """
    from src.github_jit.reconcile import _incident_key

    first = _incident_key(KEY, "grant-a", "overdue_expiry")
    second = _incident_key(KEY, "grant-b", "overdue_expiry")

    assert first != second, "two overlapping grants collapsed into one incident: the second would never page"

    assert entitlements.claim_incident_notification(KEY, incident_key=first, reason="overdue_expiry", now=NOW) is True
    assert (
        entitlements.claim_incident_notification(KEY, incident_key=second, reason="overdue_expiry", now=NOW) is True
    ), "a second grant's incident was suppressed by the first grant's"


def test_two_incidents_differing_ONLY_in_reason_are_separate_incidents(entitlements, dynamodb):  # noqa: F811 -- pytest fixtures reused from test_reconcile, injected by name
    """THE ``reason`` CONJUNCT, pinned on its own -- also a survivor.

    An overdue expiry and a failed hand-off on the SAME grant are two
    different operator actions: one says cleanup is late, the other says the
    sweep could not even ask for it. Collapsing them means the second is
    never seen, because the first is already open and stays open.
    """
    from src.github_jit.reconcile import _incident_key

    overdue = _incident_key(KEY, "grant-a", "overdue_expiry")
    hand_off = _incident_key(KEY, "grant-a", "hand_off_failed")

    assert overdue != hand_off

    assert entitlements.claim_incident_notification(KEY, incident_key=overdue, reason="overdue_expiry", now=NOW) is True
    assert (
        entitlements.claim_incident_notification(KEY, incident_key=hand_off, reason="hand_off_failed", now=NOW) is True
    ), "a hand-off failure was silenced by an already-open overdue incident on the same grant"


def test_reopening_the_same_incident_is_refused_by_the_store_not_by_the_caller(entitlements, dynamodb):  # noqa: F811 -- pytest fixtures reused from test_reconcile, injected by name
    """THE PRIMITIVE ITSELF: exactly one caller is ever told it opened an
    incident.

    A conditional write rather than a read-then-write, because two sweeps --
    an overlapping invocation, or a retry -- would both read "no incident" and
    both page. This pins that DynamoDB decides the winner.
    """
    key = _incident_key_for("grant-a")

    assert entitlements.claim_incident_notification(KEY, incident_key=key, reason="overdue_expiry", now=NOW) is True
    assert entitlements.claim_incident_notification(KEY, incident_key=key, reason="overdue_expiry", now=NOW) is False


def _incident_key_for(grant_id: str) -> str:
    from src.github_jit.reconcile import _incident_key

    return _incident_key(KEY, grant_id, "overdue_expiry")


def test_an_incident_write_failure_still_delivers_the_alert(entitlements, dynamodb):  # noqa: F811 -- pytest fixtures reused from test_reconcile, injected by name
    """FAIL OPEN: if dedup state cannot be written, PAGE ANYWAY.

    A duplicate page is an annoyance; a swallowed one is the failure this
    module exists to prevent. The docstring claimed this and nothing tested
    it -- a mutation flipping the fallback to "suppress" survived the rest of
    this file, which is exactly the "comment names a distinction the code
    does not act on" trap in its other direction.

    The store is driven to fail through its real method, not by patching the
    sweep's internals.
    """
    from src.github_jit.entitlement_store import EntitlementStoreError

    class _BrokenIncidents:
        def __init__(self, real):
            self._real = real

        def __getattr__(self, name):
            return getattr(self._real, name)

        def claim_incident_notification(self, *args, **kwargs):
            raise EntitlementStoreError("incident table unavailable")

    _overdue_reservation(entitlements)

    recorder = _Recorder()
    _sweep(_BrokenIncidents(entitlements), recorder)

    assert recorder.reasons == ["overdue_expiry"], (
        "the alert was dropped when its dedup row could not be written: dedup must fail OPEN"
    )


# ---------------------------------------------------------------------------
# Crashed delivery, and incident closure
# ---------------------------------------------------------------------------


def _raw_incident(dynamodb, incident_key: str, key: str = KEY) -> dict:  # noqa: F811
    """THE INCIDENT ITEM AS DYNAMODB HOLDS IT.

    Raw for the reason ``_raw_operation`` is raw: "delivered" is the PRESENCE
    of ``notified_at``, and a deserializing reader that mapped a missing
    attribute to ``None`` would make an undelivered incident indistinguishable
    from a delivered one whose timestamp happened to be null.
    """
    return dynamodb.get_item(
        TableName="CloudAccess-GitHubEntitlements",
        Key={"pk": {"S": f"ENT#{key}"}, "sk": {"S": f"INCIDENT#{incident_key}"}},
        ConsistentRead=True,
    ).get("Item", {})


class _ExplodingAlert:
    """A notification channel that is down -- the case alerting exists for."""

    def __init__(self, fail_times: int) -> None:
        self.remaining = fail_times
        self.delivered: list[dict] = []

    def __call__(self, **fields) -> None:
        if self.remaining > 0:
            self.remaining -= 1
            raise RuntimeError("slack gateway unavailable")
        self.delivered.append(fields)


def test_a_crashed_delivery_is_retried_by_the_next_sweep(entitlements, dynamodb):  # noqa: F811
    """THE LOST-PAGE DEFECT, pinned.

    An earlier cut wrote the incident row and THEN delivered. A delivery that
    raised left the row behind, so every later sweep read "already open" and
    stayed silent: the page was lost forever, and the more serious the outage
    the more likely it was lost, because a Slack outage is exactly when
    alerting is needed.

    Three passes, because two cannot tell "retried" from "never deduplicated":
    pass 1 fails delivery, pass 2 must RE-DELIVER, pass 3 must go quiet again.
    """
    _overdue_reservation(entitlements)
    incident_key = _incident_key_for("grant-overdue")

    exploding = _ExplodingAlert(fail_times=1)
    _sweep(entitlements, exploding)

    assert exploding.delivered == [], "the first delivery was supposed to fail"
    row = _raw_incident(dynamodb, incident_key)
    assert row, "the incident row must survive a failed delivery to record that it happened"
    assert "notified_at" not in row, (
        "a failed delivery was recorded as delivered: the next sweep will stay silent and the page is lost"
    )

    retry = _Recorder()
    _sweep(entitlements, retry, now=NOW + timedelta(minutes=5))
    assert retry.reasons == ["overdue_expiry"], "the crashed delivery was never retried"
    assert "notified_at" in _raw_incident(dynamodb, incident_key)

    quiet = _Recorder()
    _sweep(entitlements, quiet, now=NOW + timedelta(minutes=10))
    assert quiet.calls == [], "the incident re-paged after a successful delivery"


def test_a_closed_incident_pages_again_when_it_recurs(entitlements, dynamodb):  # noqa: F811
    """A RESOLVED INCIDENT MUST NOT SILENCE ITS RECURRENCE.

    Grant ids are intent-derived and reused across retries (Task 19), so the
    same incident key genuinely recurs. If closure deleted nothing and the
    open condition only checked existence, the second occurrence -- a real,
    new operator problem -- would never page.
    """
    incident_key = _incident_key_for("grant-a")

    assert (
        entitlements.claim_incident_notification(KEY, incident_key=incident_key, reason="overdue_expiry", now=NOW)
        is True
    )
    assert (
        entitlements.claim_incident_notification(KEY, incident_key=incident_key, reason="overdue_expiry", now=NOW)
        is False
    )

    entitlements.close_incident(KEY, incident_key=incident_key, now=NOW + timedelta(minutes=5))

    assert (
        entitlements.claim_incident_notification(
            KEY, incident_key=incident_key, reason="overdue_expiry", now=NOW + timedelta(hours=1)
        )
        is True
    ), "a recurrence of a closed incident was silenced by the closed row"


def test_closing_an_incident_that_never_opened_is_not_an_error(entitlements, dynamodb):  # noqa: F811
    """Closure is driven by OBSERVING a resolved state, which the sweep may
    observe more than once and may observe for an entitlement that never
    raised an incident at all."""
    entitlements.close_incident(KEY, incident_key=_incident_key_for("never-seen"), now=NOW)


# ---------------------------------------------------------------------------
# resolve_review against the REAL store: the reactivation guard cannot be
# skipped by the caller.
# ---------------------------------------------------------------------------


def _landed_grant(entitlements, *, role="maintain", grant_id="grant-live", now=NOW):  # noqa: F811
    """A grant that really landed, through the real reserve/ready/record
    sequence -- ``record_active_grant`` refuses unless durable expiry
    delivery is proven for exactly this deadline, so there is no shortcut
    that would still exercise the store's own conditions."""
    from src.github_jit.models import ManagedGrant, OperationLifecycleState

    begun = entitlements.begin_operation(
        KEY,
        operation_id=f"op_{grant_id}",
        nonce=grant_id,
        state=OperationLifecycleState.GRANT_PENDING,
        now=now,
        lease_owner="worker-a",
        lease_expires_at=now + timedelta(minutes=5),
    )
    grant = ManagedGrant(
        grant_id=grant_id,
        role=role,
        granted_at=now - timedelta(hours=4),
        expires_at=now - timedelta(hours=1),
        revoked=False,
    )
    entitlements.reserve_expiry(
        KEY,
        grant_id=grant_id,
        intent_id="intent-1",
        organization_id="org-1",
        granted_at=grant.granted_at,
        expires_at=grant.expires_at,
        authorization_generation=1,
        expected_generation=begun.operation.generation,
        now=now,
    )
    entitlements.mark_expiry_delivery_ready(
        KEY,
        grant_id=grant_id,
        expires_at=grant.expires_at,
        schedule_name=f"github-expiry-intent-1-{grant_id}",
        schedule_arn=(
            f"arn:aws:scheduler:us-east-1:123456789012:schedule/cloud-access-bot/github-expiry-intent-1-{grant_id}"
        ),
        now=now,
    )
    entitlements.record_active_grant(KEY, grant, expected_generation=begun.operation.generation, now=now)
    return grant


def test_resolve_review_derives_outstanding_roles_from_the_STORE_not_the_caller(entitlements, dynamodb):  # noqa: F811
    """THE BYPASS THIS FUNCTION EXISTS TO CLOSE.

    ``resolve_review_request`` is pure and takes ``outstanding_grant_roles``
    as an argument -- which means a caller who passed an empty set would skip
    the reactivation guard entirely. That is fine for a helper and fatal for
    an entry point, so the STORE-BACKED ``resolve_review`` reads the grants
    itself and the request never gets a say.

    Driven through a REAL landed grant rather than an injected row: the
    refusal has to come from what the table actually holds.
    """
    from src.github_jit.audit import ResolveReviewRefused, resolve_review

    grant = _landed_grant(entitlements, role="maintain")

    with pytest.raises(ResolveReviewRefused, match="would_reactivate_expired_grant"):
        resolve_review(
            entitlement_store=entitlements,
            entitlement_key=KEY,
            action="adopt",
            evidence=_present_baseline(grant.role),
            reason="user says this was always theirs",
            expected_generation=1,
            approver="admin@acme.example",
            now=NOW,
        )


def test_a_refused_resolution_writes_NOTHING(entitlements, dynamodb):  # noqa: F811
    """A REFUSAL MUST LEAVE THE TABLE UNTOUCHED.

    Read at the RAW level and compared byte-for-byte: a guard that refused
    only AFTER writing the baseline would still raise, and a test that
    checked only the exception would call that a pass. The grant row is
    checked for the same reason -- nothing here may touch a deadline.
    """
    from src.github_jit.audit import ResolveReviewRefused, resolve_review

    grant = _landed_grant(entitlements, role="maintain")

    before_grant = dynamodb.get_item(
        TableName="CloudAccess-GitHubEntitlements",
        Key={"pk": {"S": f"ENT#{KEY}"}, "sk": {"S": f"GRANT#{grant.grant_id}"}},
        ConsistentRead=True,
    )["Item"]

    with pytest.raises(ResolveReviewRefused):
        resolve_review(
            entitlement_store=entitlements,
            entitlement_key=KEY,
            action="adopt",
            evidence=_present_baseline("admin"),
            reason="escalating",
            expected_generation=1,
            approver="admin@acme.example",
            now=NOW,
        )

    after_grant = dynamodb.get_item(
        TableName="CloudAccess-GitHubEntitlements",
        Key={"pk": {"S": f"ENT#{KEY}"}, "sk": {"S": f"GRANT#{grant.grant_id}"}},
        ConsistentRead=True,
    )["Item"]
    assert after_grant == before_grant, "a refused resolution modified the grant row"

    baseline = dynamodb.get_item(
        TableName="CloudAccess-GitHubEntitlements",
        Key={"pk": {"S": f"ENT#{KEY}"}, "sk": {"S": "BASELINE"}},
        ConsistentRead=True,
    ).get("Item")
    assert baseline is None, "a refused adoption wrote a baseline anyway"


def _present_baseline(role: str):
    from src.github_jit.models import DirectBaseline

    return DirectBaseline(
        state=DirectBaseline.State.PRESENT,
        direct_role=role,
        source=DirectBaseline.Source.ADMIN_IMPORT,
        observed_at=NOW,
        evidence_ref="https://github.com/orgs/org-1/audit-log#1",
    )


# ---------------------------------------------------------------------------
# Grant admission backpressure while cleanup is overdue
# ---------------------------------------------------------------------------


def test_the_sweep_publishes_what_it_found_so_admission_can_read_it(entitlements, dynamodb):  # noqa: F811
    """The sweep is the only component that knows the cleanup backlog, and it
    runs in a different process from the authority. So it PUBLISHES: one
    status row per pass, which admission reads.

    Both fields matter and are asserted together. ``overdue_count`` is the
    backlog; ``last_sweep_at`` is what makes a MISSING sweep detectable --
    without it, a sweep that stopped running looks exactly like a sweep that
    found nothing wrong, which is the more dangerous of the two.
    """
    _overdue_reservation(entitlements)

    _sweep(entitlements, _Recorder())

    status = entitlements.read_cleanup_status()
    assert status is not None, "the sweep published no status: admission has nothing to read"
    assert status.overdue_count == 1
    assert status.last_sweep_at == NOW


def test_a_clean_sweep_publishes_a_zero_backlog(entitlements, dynamodb):  # noqa: F811
    """THE OTHER DIRECTION. A status row that only ever appeared when
    something was wrong would make "no row" ambiguous between "healthy" and
    "never ran" -- the exact confusion ``last_sweep_at`` exists to remove."""
    _sweep(entitlements, _Recorder())

    status = entitlements.read_cleanup_status()
    assert status is not None
    assert status.overdue_count == 0
    assert status.last_sweep_at == NOW


def _overdue_grant(entitlements, repository, *, late_by, held_for_review=False):  # noqa: F811
    """A landed grant whose removal is ``late_by`` past its deadline at ``NOW``."""
    from src.github_jit.models import ManagedGrant, OperationLifecycleState

    key = f"77/{repository}/4242"
    expires_at = NOW - late_by
    granted_at = expires_at - timedelta(hours=8)
    begun = entitlements.begin_operation(
        key,
        operation_id=f"op_{repository}",
        nonce=f"n-{repository}",
        state=OperationLifecycleState.GRANT_PENDING,
        now=granted_at,
    ).operation
    entitlements.reserve_expiry(
        key,
        grant_id=f"g-{repository}",
        intent_id="intent-1",
        organization_id="77",
        granted_at=granted_at,
        expires_at=expires_at,
        authorization_generation=1,
        expected_generation=begun.generation,
        now=granted_at,
    )
    entitlements.mark_expiry_delivery_ready(
        key,
        grant_id=f"g-{repository}",
        expires_at=expires_at,
        schedule_name=f"s-{repository}",
        schedule_arn=f"arn:aws:scheduler:us-east-1:123456789012:schedule/g/s-{repository}",
        now=granted_at,
    )
    grant = ManagedGrant(f"g-{repository}", "write", granted_at, expires_at, False)
    entitlements.record_active_grant(key, grant, expected_generation=begun.generation, now=granted_at)
    if held_for_review:
        removing = entitlements.begin_operation(
            key,
            operation_id=f"op_r{repository}",
            nonce=f"revoke-g-{repository}",
            state=OperationLifecycleState.REVOCATION_PENDING,
            now=expires_at,
        ).operation
        entitlements.advance_generation(
            key,
            operation_id=removing.operation_id,
            expected_generation=removing.generation,
            state=OperationLifecycleState.REVOCATION_PENDING,
            outcome=ProviderOutcome.NOT_ATTEMPTED,
            now=expires_at,
            manual_review=True,
        )
    return key


_LATE = timedelta(minutes=31)


@pytest.mark.parametrize(
    "overdue, stalled",
    [
        pytest.param([_LATE, _LATE, _LATE], 3, id="three-late"),
        pytest.param([_LATE, _LATE], 2, id="two-late"),
        pytest.param([_LATE, _LATE, timedelta(minutes=29)], 2, id="one-not-late-enough"),
    ],
)
def test_admission_stops_only_when_several_removals_are_stalled(entitlements, overdue, stalled):  # noqa: F811
    from src.github_jit.policy import PolicyBlocked
    from src.github_jit.cleanup_gate import assert_cleanup_healthy

    for repository, late_by in enumerate(overdue, start=1):
        _overdue_grant(entitlements, repository, late_by=late_by)

    _sweep(entitlements, _Recorder())

    assert entitlements.read_cleanup_status().stalled_count == stalled
    if stalled < 3:
        assert_cleanup_healthy(entitlements, now=NOW)
        return
    with pytest.raises(PolicyBlocked) as refusal:
        assert_cleanup_healthy(entitlements, now=NOW)
    assert refusal.value.reason == "cleanup_overdue"


_OLD = timedelta(hours=25)


def test_three_removals_failing_at_once_pause_new_grants(entitlements):  # noqa: F811
    from src.github_jit.policy import PolicyBlocked
    from src.github_jit.cleanup_gate import assert_cleanup_healthy

    for repository in (1, 2, 3):
        _overdue_grant(entitlements, repository, late_by=_LATE, held_for_review=True)

    _sweep(entitlements, _Recorder())

    assert entitlements.read_cleanup_status().stalled_count == 3
    with pytest.raises(PolicyBlocked) as refusal:
        assert_cleanup_healthy(entitlements, now=NOW)
    assert refusal.value.reason == "cleanup_overdue"


@pytest.mark.parametrize(
    "late_by, held, stalled",
    [
        pytest.param(_OLD, True, 0, id="old-held"),
        pytest.param(_OLD, False, 3, id="old-not-held"),
        pytest.param(timedelta(hours=23), True, 3, id="held-within-a-day"),
        pytest.param(timedelta(minutes=29), True, 0, id="held-not-late-enough"),
    ],
)
def test_only_old_held_removals_stop_counting(entitlements, late_by, held, stalled):  # noqa: F811
    from src.github_jit.cleanup_gate import assert_cleanup_healthy

    for repository in (1, 2, 3):
        _overdue_grant(entitlements, repository, late_by=late_by, held_for_review=held)

    _sweep(entitlements, _Recorder())

    assert entitlements.read_cleanup_status().stalled_count == stalled
    if stalled < 3:
        assert_cleanup_healthy(entitlements, now=NOW)


@pytest.mark.parametrize("late_by, stalled", [(_LATE, 1), (_OLD, 0)], ids=["recent", "old"])
def test_a_removal_being_retried_counts_only_within_a_day(entitlements, late_by, stalled):  # noqa: F811
    from src.github_jit.models import OperationLifecycleState

    key = _overdue_grant(entitlements, 1, late_by=late_by, held_for_review=True)
    held = entitlements.read_operation_for_action(key)
    entitlements.advance_generation(
        key,
        operation_id=held.operation_id,
        expected_generation=held.generation,
        state=OperationLifecycleState.REVOCATION_PENDING,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=NOW + timedelta(minutes=1),
    )

    _sweep(entitlements, _Recorder())

    assert entitlements.read_cleanup_status().stalled_count == stalled


def test_grants_held_after_an_invitation_do_not_count(entitlements):  # noqa: F811
    from src.github_jit.models import OperationLifecycleState

    for repository in (1, 2, 3):
        key = f"77/{repository}/4242"
        then = NOW - timedelta(hours=2)
        operation = entitlements.begin_operation(
            key,
            operation_id=f"op_{repository}",
            nonce=f"n-{repository}",
            state=OperationLifecycleState.GRANT_PENDING,
            now=then,
        ).operation
        entitlements.advance_generation(
            key,
            operation_id=operation.operation_id,
            expected_generation=operation.generation,
            state=OperationLifecycleState.GRANT_PENDING,
            outcome=ProviderOutcome.UNKNOWN,
            now=then,
            manual_review=True,
        )

    result = _sweep(entitlements, _Recorder())

    assert result.errors == 3
    assert entitlements.read_cleanup_status().stalled_count == 0


def test_refusal_pages_that_cannot_be_delivered_do_not_stop_admission(entitlements):  # noqa: F811
    from src.github_jit.models import OperationLifecycleState

    for repository in (1, 2, 3):
        entitlements.begin_operation(
            f"77/{repository}/4242",
            operation_id=f"op_{repository}",
            nonce=f"n-{repository}",
            state=OperationLifecycleState.GRANT_PENDING,
            now=NOW - timedelta(hours=2),
            lease_owner="worker-a",
            lease_expires_at=NOW - timedelta(hours=1),
        )

    def undeliverable(**_fields):
        raise RuntimeError("down")

    result = _sweep(entitlements, undeliverable)

    assert result.errors == 3
    assert entitlements.read_cleanup_status().stalled_count == 0


def test_a_stalled_entitlement_still_refuses_its_own_grants(entitlements):  # noqa: F811
    from src.github_jit.entitlement_store import ExpiredWorkUndrained
    from src.github_jit.models import OperationLifecycleState
    from src.github_jit.cleanup_gate import assert_cleanup_healthy

    key = _overdue_grant(entitlements, 1, late_by=_LATE)
    _sweep(entitlements, _Recorder())
    assert_cleanup_healthy(entitlements, now=NOW)

    with pytest.raises(ExpiredWorkUndrained):
        entitlements.begin_operation(
            key, operation_id="op_new", nonce="new", state=OperationLifecycleState.GRANT_PENDING, now=NOW
        )


def test_a_status_row_without_a_stalled_count_does_not_stop_admission(entitlements):  # noqa: F811
    from src.github_jit.cleanup_gate import assert_cleanup_healthy

    entitlements._table.put_item(
        Item={"pk": "CLEANUP#status", "sk": "STATUS", "overdue_count": 5, "last_sweep_at": NOW.isoformat()}
    )

    assert entitlements.read_cleanup_status().stalled_count == 0
    assert_cleanup_healthy(entitlements, now=NOW)


def test_admission_is_allowed_when_cleanup_is_healthy(entitlements, dynamodb):  # noqa: F811
    """WITHOUT THIS the test above proves only that admission is broken.

    A gate that refused unconditionally would pass every refusal test in this
    file and block the entire feature in production.
    """
    from src.github_jit.cleanup_gate import assert_cleanup_healthy

    _sweep(entitlements, _Recorder())

    assert_cleanup_healthy(entitlements, now=NOW + timedelta(minutes=1))


def test_admission_is_refused_when_the_sweep_has_STOPPED_RUNNING(entitlements, dynamodb):  # noqa: F811
    """THE MISSED-SCHEDULE CASE, and the subtle half of backpressure.

    A stale status row reports a clean backlog forever. If admission trusted
    ``overdue_count`` alone, a sweep that died would look permanently healthy
    -- and grants would keep being admitted with nothing left to clean them
    up. Design section 7 makes uncertainty deny.

    The threshold is two intervals, so one missed run (a cold start, a
    throttle) does not stop the feature, while a genuinely dead sweep does.
    """
    from src.github_jit.policy import PolicyBlocked
    from src.github_jit.cleanup_gate import assert_cleanup_healthy

    _sweep(entitlements, _Recorder())

    assert_cleanup_healthy(entitlements, now=NOW + timedelta(minutes=9))

    with pytest.raises(PolicyBlocked) as refusal:
        assert_cleanup_healthy(entitlements, now=NOW + timedelta(minutes=11))
    assert refusal.value.reason == "cleanup_status_stale"


def test_admission_is_refused_when_no_sweep_has_EVER_run(entitlements, dynamodb):  # noqa: F811
    """ABSENT IS NOT HEALTHY. A missing status row means nothing is known
    about the cleanup backlog, and design section 7 makes uncertainty deny
    rather than admit."""
    from src.github_jit.policy import PolicyBlocked
    from src.github_jit.cleanup_gate import assert_cleanup_healthy

    with pytest.raises(PolicyBlocked) as refusal:
        assert_cleanup_healthy(entitlements, now=NOW)
    assert refusal.value.reason == "cleanup_status_unknown"


def test_an_enqueued_cleanup_counts_toward_the_backlog(entitlements, dynamodb):  # noqa: F811
    """``enqueued`` IS BACKLOG, and a mutation dropping it from the sum
    survived the tests above -- they all drive ``errors``.

    A re-driven cleanup means an expiry that did NOT happen on its own
    schedule and is being chased. Excluding it would let a system that is
    continuously re-driving cleanups report a clean backlog and keep admitting
    grants, which is precisely the state backpressure exists for.
    """
    from src.github_jit.models import OperationLifecycleState

    grant_id = "grant-stuck"
    begun = entitlements.begin_operation(
        KEY,
        operation_id=f"op_{grant_id}",
        nonce=f"revoke-{grant_id}",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=NOW - timedelta(minutes=1),
    )
    assert begun.created

    result = _sweep(entitlements, _Recorder())
    assert result.enqueued == 1, "the dead-lease revocation was not re-driven"

    status = entitlements.read_cleanup_status()
    assert status.overdue_count >= 1, (
        "a re-driven cleanup did not count toward the backlog: a continuously "
        "re-driving system would report perfect health"
    )


def test_a_live_worker_is_NOT_backlog(entitlements, dynamodb):  # noqa: F811
    """THE OTHER SIDE OF THE SUM, also a survivor.

    ``observed_live`` means a worker is inside its own lease doing its job.
    Counting it as backlog would suspend new grants during every ordinary
    busy period -- a self-inflicted outage, and one that would look like the
    backpressure feature working correctly.
    """
    from src.github_jit.entitlement_store import DueKind
    from src.github_jit.models import OperationLifecycleState

    # THE REACHABLE SHAPE, which Task 19 established and this reuses verbatim:
    # a lease that is DUE and yet still LIVE. ``find_due`` only returns rows
    # whose ``due_at`` has passed, so a plainly-future lease is never even
    # looked at and the observe-only branch is not entered. The due index is
    # keyed on WHOLE SECONDS while the stored deadline is not, so a sub-second
    # deadline is due and live at the same instant.
    live_until = NOW + timedelta(hours=1, microseconds=500_000)
    entitlements.begin_operation(
        KEY,
        operation_id="op_live",
        nonce="grant-live",
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=live_until,
    )

    sweep_at = NOW + timedelta(hours=1)
    assert [d.entitlement_key for d in entitlements.find_due(DueKind.LEASE, now=sweep_at)] == [KEY], (
        "the sweep never sees this row, so it cannot be exercising the observe-only branch"
    )

    result = _sweep(entitlements, _Recorder(), now=sweep_at)
    assert result.observed_live == 1, "the live lease was not observed; this test is not exercising its case"

    status = entitlements.read_cleanup_status()
    assert status.overdue_count == 0, "a healthy in-flight worker was counted as cleanup backlog"


# ---------------------------------------------------------------------------
# The sweep APPLIES what resolve_review recorded
# ---------------------------------------------------------------------------


def test_a_recorded_verification_is_applied_by_the_sweep_and_closes_the_incident(entitlements, dynamodb):  # noqa: F811
    """THE HALF THAT MAKES "RECORDED, NOT APPLIED" HONEST.

    ``resolve_review`` cannot transition an operation -- the authority holds
    no UpdateItem on this table, by a set-equality pin. So a verification is a
    MARKER, and the sweep, which already owns generation fencing and live-lease
    detection, is what applies it.

    "Overdue incidents stay open until verification" is therefore true by
    CONSTRUCTION: the incident is closed by the process that opened it, on
    observing the resolved state -- not by an operator asserting closure.
    """
    from src.github_jit.audit import resolve_review
    from src.github_jit.models import OperationLifecycleState

    grant_id = "grant-stuck"
    begun = entitlements.begin_operation(
        KEY,
        operation_id=f"op_{grant_id}",
        nonce=f"revoke-{grant_id}",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=NOW - timedelta(minutes=1),
    )

    # The incident exists because a real sweep raised it.
    _sweep(entitlements, _Recorder())
    incident_key = _incident_key(KEY, grant_id, "cleanup_redriven")
    assert "closed_at" not in _raw_incident(dynamodb, incident_key)

    resolve_review(
        entitlement_store=entitlements,
        entitlement_key=KEY,
        action="verify",
        evidence=_absent_observation(),
        reason="repository deleted; the managed assignment cannot exist",
        expected_generation=begun.operation.generation,
        approver="admin@acme.example",
        now=NOW + timedelta(minutes=1),
    )

    # STILL OPEN until the sweep observes it -- recording is not resolving.
    assert "closed_at" not in _raw_incident(dynamodb, incident_key), (
        "recording a verification closed the incident directly; it must stay open until verified"
    )

    _sweep(entitlements, _Recorder(), now=NOW + timedelta(minutes=5))

    operation = entitlements.read_operation_for_action(KEY)
    assert operation.state is OperationLifecycleState.REVOKED, (
        f"the verification was not applied; operation is still {operation.state}"
    )
    assert operation.manual_review is False
    assert "closed_at" in _raw_incident(dynamodb, incident_key), (
        "the incident stayed open after its cleanup was verified"
    )


def test_a_verification_will_not_touch_an_operation_a_LIVE_worker_holds(entitlements, dynamodb):  # noqa: F811
    """THE WRITE IS THE HAZARD (Task 18).

    Applying a marker against a live lease would release it and bump the
    generation, which is exactly how a successor comes to execute alongside a
    worker still running. The marker must WAIT -- it is not discarded, so the
    next pass reconsiders it for free.

    Read RAW: a stripped lease and an absent one both deserialize to ``None``,
    the trap that let an earlier "row unchanged" assertion pass against broken
    code.
    """
    from src.github_jit.audit import resolve_review
    from src.github_jit.entitlement_store import DueKind
    from src.github_jit.models import OperationLifecycleState

    grant_id = "grant-live"
    live_until = NOW + timedelta(hours=1, microseconds=500_000)
    begun = entitlements.begin_operation(
        KEY,
        operation_id=f"op_{grant_id}",
        nonce=f"revoke-{grant_id}",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=live_until,
    )

    resolve_review(
        entitlement_store=entitlements,
        entitlement_key=KEY,
        action="verify",
        evidence=_absent_observation(),
        reason="operator believes this is already gone",
        expected_generation=begun.operation.generation,
        approver="admin@acme.example",
        now=NOW,
    )

    # The entitlement appears TWICE in the due stream -- once for its lease,
    # once for the resolution marker, which carries its own due row so a
    # recorded resolution cannot sit unnoticed. Both point at the same
    # partition; the sweep must not process it twice.
    sweep_at = NOW + timedelta(hours=1)
    due_keys = [d.entitlement_key for d in entitlements.find_due(DueKind.LEASE, now=sweep_at)]
    assert set(due_keys) == {KEY}, due_keys

    before = _raw_operation(dynamodb)
    _sweep(entitlements, _Recorder(), now=sweep_at)
    after = _raw_operation(dynamodb)

    assert after == before, "the sweep wrote to an operation whose worker is still alive"
    assert entitlements.read_operation_for_action(KEY).state is OperationLifecycleState.REVOCATION_PENDING


def _absent_observation():
    """A KNOWN ABSENCE -- the evidence a verification rests on: the operator
    looked, and the managed assignment is not there."""
    from src.github_jit.models import DirectBaseline

    return DirectBaseline(
        state=DirectBaseline.State.ABSENT,
        direct_role=None,
        source=DirectBaseline.Source.ADMIN_IMPORT,
        observed_at=NOW,
        evidence_ref="https://github.com/orgs/org-1/audit-log#deleted",
    )


def test_one_entitlement_is_processed_once_even_with_several_due_rows(entitlements, dynamodb):  # noqa: F811
    """AN ENTITLEMENT CAN APPEAR TWICE IN THE DUE STREAM.

    Its operation lease has a due row, and every resolution marker carries its
    own. Each branch of the sweep re-reads the operation and acts on the whole
    partition, so processing the entitlement twice in one pass re-drives the
    same cleanup twice. The second attempt is refused by the generation fence
    rather than duplicated -- but it still burns a revoke-queue message and a
    generation bump, and the queue message is the part that costs.
    """
    from src.github_jit.audit import resolve_review
    from src.github_jit.entitlement_store import DueKind
    from src.github_jit.models import OperationLifecycleState

    grant_id = "grant-dup"
    begun = entitlements.begin_operation(
        KEY,
        operation_id=f"op_{grant_id}",
        nonce=f"revoke-{grant_id}",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=NOW - timedelta(minutes=1),
    )
    resolve_review(
        entitlement_store=entitlements,
        entitlement_key=KEY,
        action="resume",
        evidence=_absent_observation(),
        reason="worker died; try again",
        expected_generation=begun.operation.generation,
        approver="admin@acme.example",
        now=NOW,
    )

    due = entitlements.find_due(DueKind.LEASE, now=NOW + timedelta(minutes=1))
    assert len(due) == 2, f"this test needs the duplicate-due shape it is pinning, got {due}"

    sqs = _NullSqs()
    _sweep(entitlements, _Recorder(), now=NOW + timedelta(minutes=1), sqs=sqs)

    assert len(sqs.sent) == 1, (
        f"the entitlement was re-driven {len(sqs.sent)} times in one pass; one due row per entitlement "
        "must not become one cleanup attempt per due row"
    )


def test_verifying_a_REAL_landed_grant_settles_it_and_stops_paging(entitlements, dynamodb):  # noqa: F811
    """THE SHAPE PRODUCTION ACTUALLY PRODUCES, and the defect it exposed.

    Every other verify test here used a bare ``REVOCATION_PENDING`` operation
    with no ``GRANT#`` row -- a shape the system never creates, because a
    revocation exists precisely BECAUSE a grant landed. That is vacuity
    mechanism #1 (a test that injects what production omits), and it hid a
    real defect: settling only the OPERATION leaves the grant row
    ``revoked=False`` with its EXPIRY due attributes intact, so the very next
    pass finds it overdue, re-enqueues cleanup, and RE-OPENS the incident the
    verification just closed. Forever.

    THE THIRD PASS IS THE ASSERTION. Two passes cannot tell "settled" from
    "settled and immediately re-raised", because the re-raise happens on the
    pass after the one that verified.
    """
    from src.github_jit.audit import resolve_review
    from src.github_jit.entitlement_store import DueKind
    from src.github_jit.models import OperationLifecycleState

    grant = _landed_grant(entitlements, role="maintain", grant_id="grant-real")

    # Move the operation into the cleanup state a real expiry produces.
    operation = entitlements.read_operation_for_action(KEY)
    entitlements.advance_generation(
        KEY,
        operation_id=operation.operation_id,
        expected_generation=operation.generation,
        state=OperationLifecycleState.REVOCATION_PENDING,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=NOW,
    )

    first = _Recorder()
    _sweep(entitlements, first, now=NOW + timedelta(minutes=1))
    assert first.calls, "the overdue grant did not page at all; this test is not exercising its case"

    settled = entitlements.read_operation_for_action(KEY)
    resolve_review(
        entitlement_store=entitlements,
        entitlement_key=KEY,
        action="verify",
        evidence=_absent_observation(),
        reason="operator confirmed the collaborator was removed out of band",
        expected_generation=settled.generation,
        approver="admin@acme.example",
        now=NOW + timedelta(minutes=2),
    )

    _sweep(entitlements, _Recorder(), now=NOW + timedelta(minutes=5))

    # THE GRANT ITSELF must be settled, not just the operation.
    raw_grant = dynamodb.get_item(
        TableName="CloudAccess-GitHubEntitlements",
        Key={"pk": {"S": f"ENT#{KEY}"}, "sk": {"S": f"GRANT#{grant.grant_id}"}},
        ConsistentRead=True,
    )["Item"]
    assert raw_grant.get("revoked", {}).get("BOOL") is True, (
        "the verification settled the operation but left the grant unrevoked"
    )
    assert "due_at" not in raw_grant, (
        "the verified grant is still in the expiry due index and will be re-driven every pass"
    )
    assert entitlements.find_due(DueKind.EXPIRY, now=NOW + timedelta(hours=2)) == []

    # THE THIRD PASS: nothing re-enqueued, and no incident re-opened.
    third_sqs = _NullSqs()
    third = _Recorder()
    _sweep(entitlements, third, now=NOW + timedelta(minutes=10), sqs=third_sqs)

    assert third_sqs.sent == [], "a verified grant was re-driven on the following pass"
    assert third.calls == [], "a verified grant re-paged on the following pass"

    # THE OPERATION MUST GO TERMINAL IN THE SAME TRANSACTION as the grant.
    # Asserted separately because settling the grant alone still stops the
    # re-drive above: a mutation that dropped ``resolve_to`` left the
    # operation stuck in REVOCATION_PENDING forever -- an entitlement that
    # can never take another operation, since begin_operation serializes on
    # exactly that -- and every assertion before this one still passed.
    final = entitlements.read_operation_for_action(KEY)
    assert final.state is OperationLifecycleState.REVOKED, (
        f"the grant settled but the operation is still {final.state}: the entitlement is now stuck"
    )
    assert final.manual_review is False


def test_a_consumed_resolution_is_never_applied_a_second_time(entitlements, dynamodb):  # noqa: F811
    """A MARKER IS RETIRED, NOT DELETED -- so the query must exclude it.

    ``consume_resolution`` REMOVEs the due attributes and stamps
    ``applied_at``; the row itself stays, because it is the record that an
    administrator made this decision and a cleanup pass has no business
    erasing an audit trail.

    But the marker query is over the partition, not the due index. Without a
    filter, any LATER pass on this entitlement re-reads every historical
    marker and applies it again -- and for a consumed ``verify`` that means an
    ``advance_generation`` against a generation that has moved on, i.e. a
    FALSE ``resolution_stale`` page for a resolution that succeeded.
    """
    from src.github_jit.audit import resolve_review
    from src.github_jit.models import OperationLifecycleState

    grant_id = "grant-twice"
    begun = entitlements.begin_operation(
        KEY,
        operation_id=f"op_{grant_id}",
        nonce=f"revoke-{grant_id}",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=NOW - timedelta(minutes=1),
    )
    resolve_review(
        entitlement_store=entitlements,
        entitlement_key=KEY,
        action="resume",
        evidence=_absent_observation(),
        reason="worker died; try again",
        expected_generation=begun.operation.generation,
        approver="admin@acme.example",
        now=NOW,
    )

    _sweep(entitlements, _Recorder(), now=NOW + timedelta(minutes=1))

    markers = entitlements._table.query(
        KeyConditionExpression=Key("pk").eq(f"ENT#{KEY}") & Key("sk").begins_with("RESOLUTION#"),
        ConsistentRead=True,
    )["Items"]
    assert len(markers) == 1
    applied_first = markers[0]["applied_at"]

    # A LATER PASS. The entitlement is still due (the cleanup has not
    # settled), so the marker query runs again over the same partition.
    later = _Recorder()
    _sweep(entitlements, later, now=NOW + timedelta(minutes=6))

    assert "resolution_stale" not in later.reasons, (
        "a consumed resolution was applied a second time and reported itself stale"
    )

    markers_after = entitlements._table.query(
        KeyConditionExpression=Key("pk").eq(f"ENT#{KEY}") & Key("sk").begins_with("RESOLUTION#"),
        ConsistentRead=True,
    )["Items"]
    assert markers_after[0]["applied_at"] == applied_first, (
        "the consumed marker was re-applied: its applied_at was rewritten by a later pass"
    )


def test_a_resolution_is_refused_when_there_is_no_operation_to_resolve(entitlements, dynamodb):  # noqa: F811
    """A MARKER NOTHING CAN CONSUME MUST NOT BE RECORDED.

    The sweep applies markers from ``_reconcile_lease``, which returns early
    when the entitlement has no operation row. A marker recorded against one
    would sit in the due index being re-read on every pass and never applied
    -- invisible, because the per-entitlement dedup hides the repeated read.
    """
    from src.github_jit.audit import ResolveReviewRefused, resolve_review

    with pytest.raises(ResolveReviewRefused, match="no_operation_to_resolve"):
        resolve_review(
            entitlement_store=entitlements,
            entitlement_key=KEY,
            action="verify",
            evidence=_absent_observation(),
            reason="nothing here",
            expected_generation=1,
            approver="admin@acme.example",
            now=NOW,
        )


def test_verifying_a_MANUAL_REVIEW_row_clears_the_flag_in_the_same_write(entitlements, dynamodb):  # noqa: F811
    """THE ROW AN OPERATOR ACTUALLY RESOLVES, and the refusal it would hit.

    ``_flag_for_review`` produces a REVOCATION_PENDING operation with
    ``manual_review=True`` and NO due attributes -- ``advance_generation``
    without a lease REMOVEs them. So the entitlement is invisible to
    ``find_due`` entirely, and the ONLY reason the sweep ever looks at it
    again is that the resolution marker carries its own due row. That is what
    this test proves.

    It also exercises ``Operation.__post_init__``'s refusal: a terminal state
    may never coexist with ``manual_review``, so the flag has to be cleared in
    the SAME write that settles the row, not a follow-up.
    """
    from src.github_jit.audit import resolve_review
    from src.github_jit.entitlement_store import DueKind
    from src.github_jit.models import OperationLifecycleState

    begun = entitlements.begin_operation(
        KEY,
        operation_id="op_review",
        nonce="revoke-grant-review",
        state=OperationLifecycleState.REVOCATION_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=NOW + timedelta(minutes=5),
    )
    flagged = entitlements.advance_generation(
        KEY,
        operation_id=begun.operation.operation_id,
        expected_generation=begun.operation.generation,
        state=OperationLifecycleState.REVOCATION_PENDING,
        outcome=ProviderOutcome.UNKNOWN,
        manual_review=True,
        now=NOW,
    )
    assert flagged.manual_review is True

    # INVISIBLE TO THE SWEEP: no lease, so no due row of its own.
    assert entitlements.find_due(DueKind.LEASE, now=NOW + timedelta(hours=1)) == [], (
        "this row is supposed to be unreachable without a marker; the test is not exercising its case"
    )

    resolve_review(
        entitlement_store=entitlements,
        entitlement_key=KEY,
        action="verify",
        evidence=_absent_observation(),
        reason="operator confirmed the assignment is gone",
        expected_generation=flagged.generation,
        approver="admin@acme.example",
        now=NOW,
    )

    # THE MARKER'S OWN DUE ROW is what brings it back into the sweep.
    assert [d.entitlement_key for d in entitlements.find_due(DueKind.LEASE, now=NOW + timedelta(minutes=1))] == [KEY]

    _sweep(entitlements, _Recorder(), now=NOW + timedelta(minutes=1))

    settled = entitlements.read_operation_for_action(KEY)
    assert settled.state is OperationLifecycleState.REVOKED
    assert settled.manual_review is False, (
        "a terminal row may never stay flagged for review; __post_init__ refuses that shape"
    )


def _landed_grant_alongside(entitlements, *, role, grant_id, now=NOW):  # noqa: F811
    """A SECOND landed grant on an entitlement that already has one.

    Overlapping grants are required by design sections 6 and 8. The operation
    is already resolved by the first ``_landed_grant``, so this reuses that
    settled row's generation rather than beginning a new operation --
    operations serialize per entitlement.
    """
    from src.github_jit.models import ManagedGrant, OperationLifecycleState

    operation = entitlements.read_operation_for_action(KEY)
    begun = entitlements.advance_generation(
        KEY,
        operation_id=operation.operation_id,
        expected_generation=operation.generation,
        state=OperationLifecycleState.GRANT_PENDING,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=now,
    )
    grant = ManagedGrant(
        grant_id=grant_id,
        role=role,
        granted_at=now - timedelta(hours=4),
        expires_at=now - timedelta(hours=1),
        revoked=False,
    )
    entitlements.reserve_expiry(
        KEY,
        grant_id=grant_id,
        intent_id="intent-2",
        organization_id="org-1",
        granted_at=grant.granted_at,
        expires_at=grant.expires_at,
        authorization_generation=1,
        expected_generation=begun.generation,
        now=now,
    )
    entitlements.mark_expiry_delivery_ready(
        KEY,
        grant_id=grant_id,
        expires_at=grant.expires_at,
        schedule_name=f"github-expiry-intent-2-{grant_id}",
        schedule_arn=(
            f"arn:aws:scheduler:us-east-1:123456789012:schedule/cloud-access-bot/github-expiry-intent-2-{grant_id}"
        ),
        now=now,
    )
    entitlements.record_active_grant(KEY, grant, expected_generation=begun.generation, now=now)
    return grant


def test_verify_is_refused_when_its_evidence_CONTRADICTS_the_cleanup(entitlements, dynamodb):  # noqa: F811
    """THE SECOND DOOR. The reactivation guard was pointed at ``adopt`` only.

    A verification certifies "the managed access is gone". Evidence citing the
    role as still PRESENT says the opposite -- and an earlier cut accepted it,
    recording ``REVOKED``/``OBSERVED_SUCCESS`` and dropping the grant out of
    the expiry due index on the strength of evidence that contradicted it.

    THE HARM IS SILENT PERMANENT ACCESS. Nothing re-observes the grant
    afterwards: the sweep holds no broker invoke by design
    (``test_the_sweep_holds_no_broker_invoke``), so once the row leaves the due
    index no path re-detects it. It does not EXTEND an expiry, so the letter of
    "cannot reactivate an expired grant" survives -- the effect is the same
    class, which is why it is refused.

    ITS OWN REASON CODE, deliberately not ``would_reactivate_expired_grant``: a
    verify refusal ("your evidence contradicts what you are certifying") and an
    adopt refusal ("this adoption would launder a grant") are different
    operator situations and must page differently.
    """
    from src.github_jit.audit import ResolveReviewRefused, resolve_review
    from src.github_jit.models import OperationLifecycleState

    grant = _landed_grant(entitlements, role="maintain", grant_id="grant-contradict")
    operation = entitlements.read_operation_for_action(KEY)
    settled = entitlements.advance_generation(
        KEY,
        operation_id=operation.operation_id,
        expected_generation=operation.generation,
        state=OperationLifecycleState.REVOCATION_PENDING,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=NOW,
    )

    with pytest.raises(ResolveReviewRefused, match="evidence_contradicts_cleanup"):
        resolve_review(
            entitlement_store=entitlements,
            entitlement_key=KEY,
            action="verify",
            evidence=_present_baseline(grant.role),
            reason="operator says it is fine",
            expected_generation=settled.generation,
            approver="admin@acme.example",
            now=NOW,
        )

    # NOTHING WAS RECORDED, and nothing was settled.
    raw_grant = dynamodb.get_item(
        TableName="CloudAccess-GitHubEntitlements",
        Key={"pk": {"S": f"ENT#{KEY}"}, "sk": {"S": f"GRANT#{grant.grant_id}"}},
        ConsistentRead=True,
    )["Item"]
    assert raw_grant["revoked"]["BOOL"] is False, "a refused verification settled the grant anyway"
    assert entitlements.read_resolutions(KEY) == [], "a refused verification recorded a marker"


def test_verify_on_an_ABSENT_observation_is_the_legitimate_case(entitlements, dynamodb):  # noqa: F811
    """THE PERMIT DIRECTION, without which the refusal above proves only that
    ``verify`` is broken.

    A verification's natural evidence is a KNOWN ABSENCE: the operator looked
    and the managed assignment is not there. That must keep working -- it is
    the entire purpose of the action.
    """
    from src.github_jit.audit import resolve_review
    from src.github_jit.models import OperationLifecycleState

    _landed_grant(entitlements, role="maintain", grant_id="grant-gone")
    operation = entitlements.read_operation_for_action(KEY)
    settled = entitlements.advance_generation(
        KEY,
        operation_id=operation.operation_id,
        expected_generation=operation.generation,
        state=OperationLifecycleState.REVOCATION_PENDING,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=NOW,
    )

    recorded = resolve_review(
        entitlement_store=entitlements,
        entitlement_key=KEY,
        action="verify",
        evidence=_absent_observation(),
        reason="collaborator list no longer shows the user",
        expected_generation=settled.generation,
        approver="admin@acme.example",
        now=NOW,
    )

    assert recorded.action == "verify"
    assert len(entitlements.read_resolutions(KEY)) == 1


def test_verify_citing_a_role_BELOW_the_outstanding_grant_is_permitted(entitlements, dynamodb):  # noqa: F811
    """THE BOUNDARY. Evidence of a LOWER surviving role does not contradict
    the cleanup: removing a ``maintain`` grant can legitimately leave a
    permanent lower role behind, which is exactly what a baseline restore
    does.

    Refusing this would break the overlapping-baseline case the whole feature
    is built around, so the comparison must be ranked rather than "any PRESENT
    evidence is a contradiction".
    """
    from src.github_jit.audit import resolve_review
    from src.github_jit.models import OperationLifecycleState

    # TWO OVERLAPPING GRANTS, chosen so the test SEPARATES max from min: the
    # cited ``triage`` sits strictly BETWEEN the outstanding ``read`` and
    # ``maintain``. Ranking against the highest permits it (asserted here);
    # ranking against the lowest would refuse it. A single-grant version left
    # a ``max``->``min`` mutation alive, because max == min there.
    _landed_grant(entitlements, role="read", grant_id="grant-low")
    _landed_grant_alongside(entitlements, role="maintain", grant_id="grant-partial")
    operation = entitlements.read_operation_for_action(KEY)
    settled = entitlements.advance_generation(
        KEY,
        operation_id=operation.operation_id,
        expected_generation=operation.generation,
        state=OperationLifecycleState.REVOCATION_PENDING,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=NOW,
    )

    recorded = resolve_review(
        entitlement_store=entitlements,
        entitlement_key=KEY,
        action="verify",
        evidence=_present_baseline("triage"),
        reason="the temporary maintain is gone; their permanent triage remains",
        expected_generation=settled.generation,
        approver="admin@acme.example",
        now=NOW,
    )

    assert recorded.action == "verify"


def test_the_guard_sees_an_IN_FLIGHT_grant_that_has_no_grant_row_yet(entitlements, dynamodb):  # noqa: F811
    """THE WINDOW ``outstanding_grant_roles``'s DOCSTRING CLAIMS TO COVER, and
    which nothing exercised until now.

    ``record_call_in_flight`` writes ``call_role`` IMMEDIATELY BEFORE the
    provider mutation is issued; the ``GRANT#`` row lands only after it
    succeeds. So there is a real, production-reachable window in which the
    role is outstanding on GitHub and invisible to
    ``read_active_grants_for_action``.

    Dropping ``operation.call_role`` from the derivation SURVIVED mutation
    before this test existed -- every other case had a landed grant row to
    fall back on. That is the same shape as Task 19's ``grant.py:580``: prose
    that names a distinction correctly while no test exercises it.

    Both doors are checked here, because both consume the same derivation.
    """
    from src.github_jit.audit import ResolveReviewRefused, resolve_review
    from src.github_jit.models import OperationLifecycleState

    grant_id = "grant-inflight"
    begun = entitlements.begin_operation(
        KEY,
        operation_id=f"op_{grant_id}",
        nonce=grant_id,
        state=OperationLifecycleState.GRANT_PENDING,
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=NOW + timedelta(minutes=5),
    )
    in_flight = entitlements.record_call_in_flight(
        KEY,
        operation_id=begun.operation.operation_id,
        expected_generation=begun.operation.generation,
        grant_id=grant_id,
        role="maintain",
        now=NOW,
        lease_owner="worker-a",
        lease_expires_at=NOW + timedelta(minutes=5),
    )
    assert in_flight.call_role == "maintain"

    # THE PRECONDITION THAT MAKES THIS TEST MEANINGFUL: no grant row exists,
    # so the landed-grant half of the derivation contributes nothing.
    assert entitlements.read_active_grants_for_action(KEY) == [], (
        "a grant row exists, so this test is not exercising the in-flight window"
    )

    from src.github_jit.audit import outstanding_grant_roles

    assert outstanding_grant_roles(entitlements, KEY) == frozenset({"maintain"})

    # DOOR 1: adopting the in-flight role would launder it.
    with pytest.raises(ResolveReviewRefused, match="would_reactivate_expired_grant"):
        resolve_review(
            entitlement_store=entitlements,
            entitlement_key=KEY,
            action="adopt",
            evidence=_present_baseline("maintain"),
            reason="claiming it was always theirs",
            expected_generation=in_flight.generation,
            approver="admin@acme.example",
            now=NOW,
        )

    # DOOR 2: verifying against evidence that the in-flight role is present.
    with pytest.raises(ResolveReviewRefused, match="evidence_contradicts_cleanup"):
        resolve_review(
            entitlement_store=entitlements,
            entitlement_key=KEY,
            action="verify",
            evidence=_present_baseline("maintain"),
            reason="certifying it gone while observing it present",
            expected_generation=in_flight.generation,
            approver="admin@acme.example",
            now=NOW,
        )


def test_two_stale_resolutions_page_separately(entitlements, dynamodb):  # noqa: F811
    """A SECOND REFUSED RESOLUTION IS A SECOND OPERATOR EVENT.

    ``_incident_key`` folds a ``None`` grant id to ``"-"``, so alerting a
    stale resolution with ``grant_id=None`` collapsed every stale resolution
    on one entitlement into a single incident -- and the second was
    deduplicated into an INFO log. Two different administrators' decisions
    being refused is two things an operator must know about.

    Pinned at the key level: the sweep-level shape needs two markers whose
    generations are both stale, which the apply loop retires as it goes.
    """
    from src.github_jit.reconcile import _incident_key

    first = _incident_key(KEY, "resolution-a", "resolution_stale")
    second = _incident_key(KEY, "resolution-b", "resolution_stale")

    assert first != second, "two refused resolutions collapsed into one incident"

    assert entitlements.claim_incident_notification(KEY, incident_key=first, reason="resolution_stale", now=NOW) is True
    assert (
        entitlements.claim_incident_notification(KEY, incident_key=second, reason="resolution_stale", now=NOW) is True
    ), "the second refused resolution was silenced by the first"


def test_the_authority_exposes_resolve_review_and_enforces_its_guards(entitlements, dynamodb):  # noqa: F811
    """THE PRIVILEGED ACTION MUST BE REACHABLE, and reachable in ONE place.

    An earlier cut left ``resolve_review`` with no caller anywhere in
    ``src/``: correct, tested, and unreachable in production. The brief lists
    ``authority.py`` under Modify for this reason -- privileged actions on
    this feature go through the authority so there is exactly one place an
    approver check can be added and audited. An adapter importing the audit
    module directly would be a second door, and the next one would forget.

    The guards must hold THROUGH that entry point, not merely underneath it:
    a wrapper that dropped an argument would pass every test in test_audit.py.
    """
    from src.github_jit.audit import ResolveReviewRefused
    from src.github_jit.authority import resolve_entitlement_review
    from src.github_jit.models import OperationLifecycleState

    grant = _landed_grant(entitlements, role="maintain", grant_id="grant-via-authority")
    operation = entitlements.read_operation_for_action(KEY)
    settled = entitlements.advance_generation(
        KEY,
        operation_id=operation.operation_id,
        expected_generation=operation.generation,
        state=OperationLifecycleState.REVOCATION_PENDING,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=NOW,
    )

    # THE VERIFIED ACTOR is what gets recorded as the approver -- and it is
    # now the authenticated IDENTITY, checked for administrator eligibility
    # by the shared ``require_admin`` guard, not a bare email string the
    # caller chose.
    recorded = resolve_entitlement_review(
        entitlement_store=entitlements,
        entitlement_key=KEY,
        action="verify",
        evidence=_absent_observation(),
        reason="operator confirmed removal",
        expected_generation=settled.generation,
        approver=_admin_identity(),
        now=NOW,
    )
    assert recorded.approver == "admin@acme.example"

    # AND THE GUARDS STILL BITE through this door.
    with pytest.raises(ResolveReviewRefused, match="evidence_contradicts_cleanup"):
        resolve_entitlement_review(
            entitlement_store=entitlements,
            entitlement_key=KEY,
            action="verify",
            evidence=_present_baseline(grant.role),
            reason="certifying gone while observing present",
            expected_generation=settled.generation,
            approver=_admin_identity(),
            now=NOW,
        )


# ---------------------------------------------------------------------------
# THE APPROVER IS NOW AUTHORIZED, NOT MERELY RECORDED.
#
# Task 20 shipped ``resolve_review`` recording ``approver`` without ever
# checking that the approver is an administrator -- the reason given in the
# docstring was that no roster existed. One does now: ``_require_admin`` in
# ``src/security/admin_authoring.py``, the same primitive that guards the
# ruleset PUT. These tests pin the door to THAT primitive rather than to a
# second implementation of "who is an administrator".
#
# THE POSITIVE CONTROL IS FIRST AND IS NOT OPTIONAL: a guard that refused
# every caller would satisfy all four refusal tests below.
# ---------------------------------------------------------------------------


def _admin_identity(**overrides):
    """An authenticated administrator, as the boundary would produce one.

    The REAL ``WebIdentity`` dataclass, never a ``SimpleNamespace``: the guard
    reads its fields with ``getattr`` defaults, so a stand-in would keep
    passing after a field was renamed out from under it.
    """
    from src.security.web_ingress import WebIdentity

    fields = {
        "email": "admin@acme.example",
        "session_id": "sess-admin",
        "client_id": "console",
        "actor_type": "oauth_user",
        "is_admin": True,
        "first_party": True,
        "agent_context": False,
        "scopes": ("approvals:write",),
    }
    fields.update(overrides)
    return WebIdentity(**fields)


def _settled_operation(entitlements):  # noqa: F811
    from src.github_jit.models import OperationLifecycleState

    _landed_grant(entitlements, role="maintain", grant_id="grant-authz")
    operation = entitlements.read_operation_for_action(KEY)
    return entitlements.advance_generation(
        KEY,
        operation_id=operation.operation_id,
        expected_generation=operation.generation,
        state=OperationLifecycleState.REVOCATION_PENDING,
        outcome=ProviderOutcome.NOT_ATTEMPTED,
        now=NOW,
    )


def test_an_authenticated_administrator_may_resolve_a_review(entitlements, dynamodb):  # noqa: F811
    """THE POSITIVE CONTROL. Without it a guard that refused everything --
    including every legitimate administrator -- would pass the four refusal
    tests below and look like a working authorization check.

    It also pins WHICH email is recorded: the one on the AUTHENTICATED
    identity, so the audit row names the session rather than a body claim.
    """
    from src.github_jit.authority import resolve_entitlement_review

    settled = _settled_operation(entitlements)

    recorded = resolve_entitlement_review(
        entitlement_store=entitlements,
        entitlement_key=KEY,
        action="verify",
        evidence=_absent_observation(),
        reason="operator confirmed removal",
        expected_generation=settled.generation,
        approver=_admin_identity(),
        now=NOW,
    )

    assert recorded.approver == "admin@acme.example"


def test_a_non_administrator_may_not_resolve_a_review(entitlements, dynamodb):  # noqa: F811
    """``is_admin=False`` is refused. The plain case, and the one the
    escape hatch was open to for every authenticated console user."""
    from src.github_jit.audit import ResolveReviewRefused
    from src.github_jit.authority import resolve_entitlement_review

    settled = _settled_operation(entitlements)

    with pytest.raises(ResolveReviewRefused, match="approver_unauthorized"):
        resolve_entitlement_review(
            entitlement_store=entitlements,
            entitlement_key=KEY,
            action="verify",
            evidence=_absent_observation(),
            reason="not mine to make",
            expected_generation=settled.generation,
            approver=_admin_identity(is_admin=False),
            now=NOW,
        )


def test_an_agent_session_may_not_resolve_a_review(entitlements, dynamodb):  # noqa: F811
    """AN AGENT MAY NOT MAKE A HUMAN JUDGEMENT. The resolution action exists
    precisely because the automated paths could not settle the entitlement;
    an agent credential resolving it is the automated path asserting the
    answer it failed to determine."""
    from src.github_jit.audit import ResolveReviewRefused
    from src.github_jit.authority import resolve_entitlement_review

    settled = _settled_operation(entitlements)

    with pytest.raises(ResolveReviewRefused, match="approver_unauthorized"):
        resolve_entitlement_review(
            entitlement_store=entitlements,
            entitlement_key=KEY,
            action="verify",
            evidence=_absent_observation(),
            reason="agent asserting a cleanup",
            expected_generation=settled.generation,
            approver=_admin_identity(agent_context=True),
            now=NOW,
        )


def test_a_third_party_credential_may_not_resolve_a_review(entitlements, dynamodb):  # noqa: F811
    """``first_party=False`` IS REFUSED SEPARATELY FROM ``is_admin``, and the
    separation is not redundant: a DCR/MCP oauth client whose token happened
    to carry ``is_admin`` would otherwise reach the escape hatch. That is the
    same widening ``_require_admin`` refuses for ruleset authoring, for the
    same reason -- resolving a review is a larger capability than the scope
    the third-party token was issued for."""
    from src.github_jit.audit import ResolveReviewRefused
    from src.github_jit.authority import resolve_entitlement_review

    settled = _settled_operation(entitlements)

    with pytest.raises(ResolveReviewRefused, match="approver_unauthorized"):
        resolve_entitlement_review(
            entitlement_store=entitlements,
            entitlement_key=KEY,
            action="verify",
            evidence=_absent_observation(),
            reason="third-party client resolving",
            expected_generation=settled.generation,
            approver=_admin_identity(first_party=False, client_id="dcr-client"),
            now=NOW,
        )


def test_an_unauthenticated_caller_may_not_resolve_a_review(entitlements, dynamodb):  # noqa: F811
    """``None`` IS A ROUTING ERROR, not a soft "not an admin": the boundary
    authenticates before dispatching, so a ``None`` arriving here means an
    anonymous caller found a path to the privileged action. It is refused for
    that reason and just as loudly."""
    from src.github_jit.audit import ResolveReviewRefused
    from src.github_jit.authority import resolve_entitlement_review

    settled = _settled_operation(entitlements)

    with pytest.raises(ResolveReviewRefused, match="approver_unauthorized"):
        resolve_entitlement_review(
            entitlement_store=entitlements,
            entitlement_key=KEY,
            action="verify",
            evidence=_absent_observation(),
            reason="anonymous",
            expected_generation=settled.generation,
            approver=None,
            now=NOW,
        )


def test_the_authority_reuses_the_admin_authoring_guard(entitlements, dynamodb):  # noqa: F811
    """ONE IMPLEMENTATION OF "WHO IS AN ADMINISTRATOR", not two.

    This repo has shipped prose that outlived the thing it described seven
    times over. A second roster check here would drift from the ruleset PUT's
    within one change, and the drift would favour the less-guarded copy. The
    test patches the SHARED primitive and asserts the authority door observes
    it -- which is only true if the door actually calls it.

    PATCHED ON ``admin_gate``, WHICH IS WHERE THE GUARD NOW LIVES. It moved out
    of ``admin_authoring`` into a leaf module because importing it from the
    authoring module dragged that module's closure -- ``core.audit``, and
    ``core.oauth_store`` via ``web_ingress`` -- into the GitHub AUTHORITY
    Lambda, which does not set the four table variables that closure reads
    (``test_the_authority_environment_covers_every_variable_its_code_reads``).
    ``admin_authoring`` re-exports the guard, so the property this test asserts
    is unchanged; only the patch target moved. Patching the old name here would
    now intercept NOTHING and the test would pass while proving the opposite of
    its name -- verified by running it against the old target after the move.
    """
    from src.github_jit.audit import ResolveReviewRefused
    from src.github_jit.authority import resolve_entitlement_review

    settled = _settled_operation(entitlements)
    calls = []

    def _sentinel(identity):
        calls.append(identity)
        raise AdminWriteRefused("sentinel refusal")

    with (
        mock.patch("src.security.admin_gate.require_admin", _sentinel),
        pytest.raises(ResolveReviewRefused, match="approver_unauthorized"),
    ):
        resolve_entitlement_review(
            entitlement_store=entitlements,
            entitlement_key=KEY,
            action="verify",
            evidence=_absent_observation(),
            reason="reuse check",
            expected_generation=settled.generation,
            approver=_admin_identity(),
            now=NOW,
        )

    assert len(calls) == 1, "the authority did not call the shared admin guard"
