"""Provisioning and the lease-group stages of ``converge_lease`` (Plan 2 Task 5c; spec R6, F5, G3, H1).

moto (lease table, access requests, accounts), a fake ISB built from Smithy-shaped wire dicts, a fake clock passed
as ``now=``, a recording SQS fake and a fake Slack client. The ISB POST is never repeated: every ambiguous outcome
is resolved by correlation, never by posting again.
"""

from datetime import timedelta
from unittest.mock import MagicMock, patch

import pytest

from src.core import flags
from src.core.errors import InvalidState
from src.core.policies import RuleDecision
from src.core.sandbox import leases, lifecycle, team
from src.services import sandbox_lease_store
from tests.core.sandbox.lease_world import (
    ALICE,
    POOL_ACCOUNT,
    T0,
    TEMPLATE,
    Crash,
    IsbError,
    SideEffects,
    dm_texts,
    holder_dms,
    instrument,
    iso,
    lease,
    lease_world,
    point,
    put_lease,
    queued,
)

LEASE_GROUP = "lease#{}".format

# The production constructor, captured before ``lease_world`` patches ``IsbClient.from_config`` with its fake.
_REAL_FROM_CONFIG = lifecycle.IsbClient.__dict__["from_config"]


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override tests/conftest.py's suite-wide "not a pool account" stub with a no-op."""
    yield


@pytest.fixture
def lw(monkeypatch):
    with lease_world(monkeypatch) as world:
        yield world


@pytest.fixture
def seams(monkeypatch):
    """What ``leases.request_lease`` reads: the flag on, one team, an allow rule."""
    monkeypatch.setenv("FLAG_SANDBOX_LEASES", "true")
    monkeypatch.setattr(flags, "_killed", lambda name: False)
    monkeypatch.setattr(team, "teams_for", lambda email: ["Platform"])
    monkeypatch.setattr(
        leases.policies, "evaluate_request", lambda *a, **k: RuleDecision(action="allow", rule_id="rule-1")
    )
    monkeypatch.setattr(leases, "get_config_value", lambda key, **kw: None)


def _request(world, *, key="k1", email=ALICE):
    """A real accepted request (the lease row, the holder reservation and the idempotency record)."""
    return leases.request_lease(
        holder_email=email,
        source="web",
        justification="load test",
        jira_ref=None,
        team=None,
        idempotency_key=key,
        enqueue=lambda *a, **k: None,
    )["lease_id"]


def _provision(world, lease_id, **kwargs):
    lifecycle.provision(lease_id, client=world.client, isb=world.isb, now=world.clock.now, **kwargs)


def _converge(world, lease_id, group=None, **kwargs):
    lifecycle.converge_lease(
        lease_id,
        group=group or LEASE_GROUP(lease_id),
        client=world.client,
        isb=world.isb,
        now=world.clock.now,
        **kwargs,
    )


def _status(lease_id):
    return lease(lease_id)["status"]


def _reservation(email=ALICE):
    return (sandbox_lease_store.get_holder(email) or {}).get("open_lease_id")


def _tag(lease_id):
    return f"cab-lease:{lease_id}"


# --- provision (R6) ----------------------------------------------------------------------------------------


def test_provision_duplicate_delivery_posts_once(lw):
    put_lease("L1", status="requested")

    _provision(lw, "L1")
    _provision(lw, "L1")  # the same message delivered twice

    assert lw.isb.count("request_lease") == 1
    assert _status("L1") == "provisioning"
    [(_, call)] = [c for c in lw.isb.calls if c[0] == "request_lease"]
    assert call["template_id"] == TEMPLATE
    assert call["correlation"] == "cab-lease:L1"
    assert call["user_email"] == ALICE


def test_provision_stores_the_isb_lease_id_and_records_the_attempt(lw):
    put_lease("L1", status="requested")

    _provision(lw, "L1")

    row = lease("L1")
    assert row["isb_lease_id"] in lw.isb.wire
    assert row["provision_attempt_id"]
    assert row["provision_attempted_at"] == iso(lw.clock.now)
    assert "account_id" not in row  # ISB is still Provisioning: nothing to hand off yet


def test_accepted_post_lost_response_is_linked_by_user_email(lw):
    """The POST landed and its response was lost; ISB keeps IDC's casing of the email, which the bot's casefolded
    copy does not match exactly. The lookup is by casefolded email and correlation, and nothing is POSTed again."""
    put_lease("L1", status="requested")
    lw.isb.store_user_as = "Alice@Example.COM"
    lw.isb.lose_response("request_lease")

    _provision(lw, "L1")
    assert _status("L1") == "provisioning" and "isb_lease_id" not in lease("L1")

    _converge(lw, "L1")

    [isb_lease_id] = list(lw.isb.wire)
    assert lease("L1")["isb_lease_id"] == isb_lease_id
    assert lw.isb.count("request_lease") == 1


def test_crash_before_storing_isb_id_is_linked(lw):
    put_lease("L1", status="requested")
    instrumentation = instrument(lw, SideEffects(crash_at=2))  # effect 1: the claim, 2: the POST, then it died

    with pytest.raises(Crash):
        _provision(lw, "L1")
    instrumentation.stop()
    assert _status("L1") == "provisioning" and "isb_lease_id" not in lease("L1")
    assert lw.isb.count("request_lease") == 1

    _converge(lw, "L1")

    assert lease("L1")["isb_lease_id"] in lw.isb.wire
    assert lw.isb.count("request_lease") == 1


def test_definite_pool_empty_fails_and_releases_reservation(lw, seams):
    lease_id = _request(lw)
    assert _reservation() == lease_id
    lw.isb.fail("request_lease", IsbError("pool_empty", http_status=409))

    _provision(lw, lease_id)

    row = lease(lease_id)
    assert (row["status"], row["end_reason"]) == ("failed", "pool_empty")
    assert _reservation() is None  # the holder may ask again
    assert lw.isb.count("request_lease") == 1
    # the failure notice goes out right after finish, without waiting for a pass
    assert any("couldn't provide a sandbox" in text for text in holder_dms(lw))
    assert [reason for reason, _ in lw.alerts()] == ["sandbox_provisioning_failed"]
    assert [a["details"]["end_reason"] for a in lw.audit_rows("sandbox.lease_failed")] == ["pool_empty"]


def test_a_definite_rejection_fails_as_provisioning_failed(lw, seams):
    lease_id = _request(lw)
    lw.isb.fail("request_lease", IsbError("rejected", http_status=400))

    _provision(lw, lease_id)

    row = lease(lease_id)
    assert (row["status"], row["end_reason"]) == ("failed", "provisioning_failed")
    assert _reservation() is None
    assert [reason for reason, _ in lw.alerts()] == ["sandbox_provisioning_failed"]


@pytest.mark.parametrize("code", ["unavailable", "unknown_status", "not_found"])
def test_ambiguous_provision_never_reposts(lw, seams, code):
    lease_id = _request(lw)
    lw.isb.fail("request_lease", IsbError(code), times=1)

    _provision(lw, lease_id)  # ambiguous: stays provisioning, holds the reservation
    assert _status(lease_id) == "provisioning"
    assert _reservation() == lease_id
    _provision(lw, lease_id)  # a redelivery
    _converge(lw, lease_id)  # a convergence pass
    lw.clock.advance(minutes=45)
    _converge(lw, lease_id)

    assert lw.isb.count("request_lease") == 1
    assert _status(lease_id) == "provisioning"


def test_a_crash_inside_the_post_is_not_a_failure(lw):
    put_lease("L1", status="requested")
    lw.isb.fail("request_lease", RuntimeError("socket reset"))

    with pytest.raises(RuntimeError):  # surfaced to the consumer (alert + ack); never turned into a failed lease
        _provision(lw, "L1")

    assert _status("L1") == "provisioning"
    assert lw.isb.count("request_lease") == 1


def test_provision_with_isb_unavailable_changes_nothing_and_does_not_raise(lw):
    put_lease("L1", status="requested")
    with patch.object(lifecycle.IsbClient, "from_config", side_effect=IsbError("unavailable", "isb config unreadable")):
        lifecycle.provision("L1", client=lw.client, now=lw.clock.now)

    assert _status("L1") == "requested"  # claimed nothing: the next pass re-enqueues it
    assert lw.isb.count("request_lease") == 0


def _unconfigured():
    return patch.object(
        lifecycle.IsbClient, "from_config", side_effect=IsbError("unavailable", "isb external id is not set")
    )


def test_an_unbuildable_isb_client_alerts_once_an_hour_and_marks_the_lane_unavailable(lw):
    """Final review I-3: a flag flipped with the ExternalId still the placeholder left every lease ``requested``
    with only a log line. The alert is hourly and global (one stuck lease or ten), and the marker is what
    ``request_lease`` reads to refuse new requests."""
    put_lease("L1", status="requested")

    with _unconfigured():
        for minutes in (0, 15, 30, 59, 61):
            lifecycle.provision("L1", client=lw.client, now=lw.clock.now + timedelta(minutes=minutes))

    assert [reason for reason, _ in lw.alerts()] == ["sandbox_isb_unconfigured", "sandbox_isb_unconfigured"]
    assert "isb external id is not set" in lw.alerts()[0][1]
    assert _status("L1") == "requested"
    assert sandbox_lease_store.isb_unavailable_recently(now=lw.clock.now, window=timedelta(minutes=30))


@pytest.mark.parametrize(
    "status, account_id, group",
    [("provisioning", None, "lease#L1"), ("active", "999988887777", "account#999988887777")],
)
def test_converge_lease_alerts_for_an_unbuildable_client_in_either_group(lw, status, account_id, group):
    put_lease("L1", status=status, account_id=account_id, isb_lease_id="ISB-1")

    with _unconfigured():
        lifecycle.converge_lease("L1", group=group, client=lw.client, now=lw.clock.now)

    assert [reason for reason, _ in lw.alerts()] == ["sandbox_isb_unconfigured"]


def test_a_client_that_builds_ends_the_marker(lw):
    put_lease("L1", status="requested")
    with _unconfigured():
        lifecycle.provision("L1", client=lw.client, now=lw.clock.now)

    lifecycle.provision("L1", client=lw.client, now=lw.clock.now)  # from_config now returns the fake ISB

    assert _status("L1") == "provisioning"
    assert not sandbox_lease_store.isb_unavailable_recently(now=lw.clock.now, window=timedelta(minutes=30))


def test_a_credential_failure_before_the_post_claims_nothing_and_the_next_pass_posts(lw):
    """Gap review A G-2. ``AssumeRole`` used to run INSIDE the POST, after the claim, with the same
    ``unavailable`` code as "sent, outcome unknown": one STS hiccup left the lease ``provisioning`` with nothing
    sent, and only an operator could release it 30 minutes later. The credentials are now fetched before the claim,
    with their own code (``not_sent``), so the lease stays ``requested`` and the next pass simply posts."""
    put_lease("L1", status="requested")
    lw.isb.fail("ensure_credentials", IsbError("not_sent", "could not assume the ISB role"))

    _provision(lw, "L1")

    assert _status("L1") == "requested"
    row = lease("L1")
    assert "provision_attempt_id" not in row and "provision_attempted_at" not in row  # nothing was claimed
    assert lw.isb.count("request_lease") == 0
    assert lw.alerts() == []  # a blip is not an alert

    _provision(lw, "L1")  # the next pass: the fault is spent

    assert _status("L1") == "provisioning"
    assert lw.isb.count("request_lease") == 1


def test_credentials_are_fetched_before_the_claim_and_the_post(lw):
    put_lease("L1", status="requested")

    _provision(lw, "L1")

    names = [name for name, _ in lw.isb.calls]
    assert names.index("ensure_credentials") < names.index("request_lease")


def test_a_wrong_external_id_through_the_real_from_config_neither_flaps_the_refusal_nor_repeats_the_alert(lw):
    """Re-review N-1. A wrong or placeholder ExternalId is THE expected first-flip failure: ``from_config`` SUCCEEDS
    (every key is present) and only ``AssumeRole`` fails. The marker was cleared as soon as ``from_config``
    returned, so each pass re-set it and re-alerted (one alert per provision, refusal flapping). It is cleared only
    once the credentials are proven, and the alert claim survives a flap. No ``isb`` is injected: the production
    path builds the client through the REAL ``from_config`` over patched config, SSM and STS."""
    from botocore.exceptions import ClientError

    put_lease("L1", status="requested")
    config = {
        "isb_api_url": "https://abc123.execute-api.us-east-1.amazonaws.com/prod",
        "isb_m2m_role_arn": "arn:aws:iam::111122223333:role/isb-m2m",
    }
    sts = MagicMock()
    sts.assume_role.side_effect = ClientError({"Error": {"Code": "AccessDenied", "Message": "x"}}, "AssumeRole")
    with (
        patch.object(lifecycle.IsbClient, "from_config", _REAL_FROM_CONFIG),
        patch("src.services.isb_client.get_config_value", side_effect=lambda key, *a, **k: config[key]),
        patch("src.services.isb_client._get_ssm_secret", return_value="a-wrong-external-id"),
        patch("src.services.isb_client.boto3.client", return_value=sts),
    ):
        for minutes in (31, 46, 61, 76):
            moment = lw.clock.now + timedelta(minutes=minutes)
            lifecycle.provision("L1", client=lw.client, now=moment)
            assert sandbox_lease_store.isb_unavailable_recently(now=moment), f"the refusal flapped at +{minutes} min"
        # A YOUNG lease (inside the 30-minute blip window) does not flag by itself, so only a wrongly early clear
        # can drop the standing marker here.
        put_lease("L2", status="requested", holder="bob@example.com", created_at=iso(moment))
        lifecycle.provision("L2", client=lw.client, now=moment)
        assert sandbox_lease_store.isb_unavailable_recently(now=moment), "a young lease's provision dropped the marker"

    assert sts.assume_role.call_count == 5  # the real client was used every time
    assert [reason for reason, _ in lw.alerts()] == ["sandbox_isb_unconfigured"]  # once inside the hour
    assert _status("L1") == "requested" and lw.isb.count("request_lease") == 0


def test_a_credential_failure_that_outlasts_thirty_minutes_alerts_and_marks_the_lane(lw):
    """A permanently wrong ExternalId would otherwise leave every lease ``requested`` with only a log line: the
    same silent outage as an unbuildable client, so it takes the same route (alert once an hour, refuse new
    requests) once a lease has been waiting 30 minutes."""
    put_lease("L1", status="requested")
    lw.isb.fail("ensure_credentials", IsbError("not_sent", "could not assume the ISB role"), times=10)

    _provision(lw, "L1")
    lw.clock.advance(minutes=29)
    _provision(lw, "L1")
    assert lw.alerts() == []  # still inside the blip window

    lw.clock.advance(minutes=2)
    _provision(lw, "L1")
    lw.clock.advance(minutes=15)
    _provision(lw, "L1")

    assert [reason for reason, _ in lw.alerts()] == ["sandbox_isb_unconfigured"]  # once inside the hour
    assert "not_sent" in lw.alerts()[0][1]
    assert _status("L1") == "requested" and lw.isb.count("request_lease") == 0
    assert sandbox_lease_store.isb_unavailable_recently(now=lw.clock.now, window=timedelta(minutes=30))


def test_provision_without_a_template_id_claims_nothing_and_alerts(lw):
    put_lease("L1", status="requested")
    lw.config.pop("isb_lease_template_id")

    _provision(lw, "L1")

    assert _status("L1") == "requested"
    assert lw.isb.count("request_lease") == 0
    assert [reason for reason, _ in lw.alerts()] == ["sandbox_check_incomplete"]


def test_provision_of_a_missing_lease_does_nothing(lw):
    _provision(lw, "no-such-lease")

    assert lw.isb.count("request_lease") == 0


# --- converge_lease in a lease group (H1) -------------------------------------------------------------------


def test_requested_without_attempt_is_re_enqueued(lw):
    put_lease("L1", status="requested")

    lw.clock.advance(minutes=1, seconds=59)
    _converge(lw, "L1")
    assert queued(lw) == []  # not yet 2 minutes old

    lw.clock.advance(seconds=2)
    _converge(lw, "L1")

    assert queued(lw) == [("sandbox_provision", {"lease_id": "L1"}, "lease#L1")]
    assert lw.isb.calls == []  # a requested lease has nothing in ISB to look for
    assert _status("L1") == "requested"


def test_a_failed_re_enqueue_is_logged_and_left_for_the_next_pass(lw, monkeypatch):
    from src.core.errors import Transient
    from src.core.sandbox import work_hook

    put_lease("L1", status="requested")
    lw.clock.advance(minutes=5)

    def broken(action, payload, *, group):
        raise Transient("sqs down", reason_code="sandbox_work_enqueue_failed")

    monkeypatch.setattr(work_hook, "_enqueuer", broken)
    _converge(lw, "L1")  # must not raise

    assert _status("L1") == "requested"


def test_a_disabled_producer_switch_does_not_stop_the_re_enqueue_from_raising(lw, monkeypatch):
    monkeypatch.delenv("SANDBOX_WORK_QUEUE_ENABLED")  # the live alias can carry false right after the flip
    put_lease("L1", status="requested")
    lw.clock.advance(minutes=5)

    _converge(lw, "L1")  # QueueDisabled is swallowed: the next pass re-derives the work

    assert queued(lw) == []


def test_late_isb_lease_after_30_minutes_is_linked_while_provisioning(lw):
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0))
    lw.clock.advance(minutes=31)
    _converge(lw, "L1")  # ISB holds nothing yet: the outcome is unknown, ops is told once
    assert _status("L1") == "provisioning"
    assert [reason for reason, _ in lw.alerts()] == ["sandbox_lease_orphan"]

    isb_lease_id = lw.isb.add(correlation=_tag("L1"), status="Provisioning")  # the POST landed after all
    lw.clock.advance(minutes=15)
    _converge(lw, "L1")

    assert lease("L1")["isb_lease_id"] == isb_lease_id
    assert _status("L1") == "provisioning"
    assert len(lw.alerts()) == 1


def test_provisioning_over_30_minutes_without_isb_lease_stays_provisioning_and_alerts_once(lw, seams):
    lease_id = _request(lw)
    lw.isb.fail("request_lease", IsbError("unavailable"))  # the POST timed out and ISB never created a lease
    _provision(lw, lease_id)
    lw.clock.advance(minutes=29)
    _converge(lw, lease_id)
    assert lw.alerts() == []  # not 30 minutes yet

    lw.clock.advance(minutes=2)
    _converge(lw, lease_id)
    lw.clock.advance(minutes=15)
    _converge(lw, lease_id)
    lw.clock.advance(minutes=15)
    _converge(lw, lease_id)

    assert _status(lease_id) == "provisioning"  # neither failed nor released
    assert _reservation() == lease_id
    [(reason, detail)] = lw.alerts()  # exactly once
    assert reason == "sandbox_lease_orphan"
    assert "unknown" in detail and lease_id in detail
    assert lw.isb.count("request_lease") == 1


@pytest.mark.parametrize("code", ["unavailable", "rejected"])
def test_a_correlation_listing_that_keeps_failing_still_runs_the_outcome_unknown_clock(lw, code):
    """Gap review A G-1. The listing can fail for ever (a dropped-row page, a pagination cycle, a 403 because the
    M2M role may not list every lease). That used to log a WARNING every pass and nothing else, so an ambiguous
    POST that DID create an ISB lease was billed and adopted by nobody. A failing listing counts toward the same
    30-minute clock as an empty one: ops is told once, and only an operator releases the lease."""
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0))
    lw.isb.fail("find_by_correlation", IsbError(code), times=10)

    lw.clock.advance(minutes=29)
    _converge(lw, "L1")
    assert lw.alerts() == [] and "outcome_unknown_at" not in lease("L1")  # not 30 minutes yet

    lw.clock.advance(minutes=2)
    _converge(lw, "L1")
    lw.clock.advance(minutes=15)
    _converge(lw, "L1")

    [(reason, detail)] = lw.alerts()  # exactly once
    assert reason == "sandbox_lease_orphan"
    assert "unknown" in detail and "L1" in detail
    assert "could not be read" in detail  # it does not claim ISB holds no lease
    assert lease("L1")["outcome_unknown_at"]
    assert _status("L1") == "provisioning"  # neither failed nor released
    assert _reservation() == "L1"


def test_a_failing_get_lease_of_a_linked_lease_does_not_start_the_outcome_clock(lw):
    """The clock is for a lease with no ISB id yet; a linked lease that cannot be read is just retried."""
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0), isb_lease_id="ISB-1")
    lw.isb.fail("get_lease", IsbError("unavailable"), times=5)

    lw.clock.advance(minutes=45)
    _converge(lw, "L1")

    assert lw.alerts() == [] and "outcome_unknown_at" not in lease("L1")


def test_unknown_provisioning_keeps_reservation_and_blocks_new_request(lw, seams):
    lease_id = _request(lw)
    lw.isb.fail("request_lease", IsbError("unavailable"))
    _provision(lw, lease_id)
    lw.clock.advance(minutes=45)
    _converge(lw, lease_id)

    with pytest.raises(InvalidState):
        _request(lw, key="k2")  # still one open lease: the unknown one

    assert _reservation() == lease_id


def test_untagged_lease_for_same_user_is_never_adopted(lw):
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0))
    lw.isb.add(correlation=None, status="Active", account=POOL_ACCOUNT)  # same user, no tag
    lw.isb.add(correlation="cab-lease:someone-else", status="Active", account=POOL_ACCOUNT)
    lw.isb.add(user_email="bob@example.com", correlation=_tag("L1"), status="Active", account=POOL_ACCOUNT)
    lw.clock.advance(minutes=5)

    _converge(lw, "L1")

    row = lease("L1")
    assert "isb_lease_id" not in row and "account_id" not in row
    assert queued(lw) == []


def test_multiple_tagged_leases_adopt_none_and_alert_orphans(lw):
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0))
    first = lw.isb.add(correlation=_tag("L1"), status="Active", account=POOL_ACCOUNT)
    second = lw.isb.add(correlation=_tag("L1"), status="Provisioning")

    _converge(lw, "L1")
    _converge(lw, "L1")

    row = lease("L1")
    assert "isb_lease_id" not in row and "account_id" not in row  # adopt none
    assert sorted(row["orphan_candidates"]) == sorted([first, second])
    assert _status("L1") == "provisioning" and _reservation() == "L1"
    [(reason, detail)] = lw.alerts()  # one alert, naming every candidate
    assert reason == "sandbox_lease_orphan"
    assert first in detail and second in detail
    assert queued(lw) == []  # nothing was handed to an account group


def test_a_single_correlated_lease_is_linked_and_clears_stale_candidates(lw):
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0), orphan_candidates=["a", "b"])
    only = lw.isb.add(correlation=_tag("L1"), status="Provisioning")

    _converge(lw, "L1")

    row = lease("L1")
    assert row["isb_lease_id"] == only
    assert "orphan_candidates" not in row


def test_the_handoff_sets_account_id_last_and_enqueues_on_the_account_group(lw):
    isb_lease_id = lw.isb.add(
        correlation=_tag("L1"), status="Active", account=POOL_ACCOUNT, expires=T0 + timedelta(days=15)
    )
    put_lease("L1", status="provisioning", isb_lease_id=isb_lease_id, provision_attempted_at=iso(T0))

    _converge(lw, "L1")

    row = lease("L1")
    assert row["account_id"] == POOL_ACCOUNT and row["isb_lease_id"] == isb_lease_id
    assert row["status"] == "provisioning"  # the lease group never changes the status of an assigned lease
    assert queued(lw) == [("sandbox_converge_lease", {"lease_id": "L1"}, f"account#{POOL_ACCOUNT}")]
    assert dm_texts(lw) == [] and lw.alerts() == []  # no more writes after the handoff: no notices either
    assert lw.provider.assignments == {} and lw.provider.list_calls == []


def test_the_handoff_happens_for_a_frozen_or_ended_isb_lease_too(lw):
    for lease_id, isb_status in (("L1", "Frozen"), ("L2", "Expired")):
        put_lease(lease_id, status="provisioning", holder=f"{lease_id}@example.com", provision_attempted_at=iso(T0))
        lw.isb.add(
            user_email=f"{lease_id}@example.com", correlation=_tag(lease_id), status=isb_status, account=POOL_ACCOUNT
        )

        _converge(lw, lease_id)

        assert lease(lease_id)["account_id"] == POOL_ACCOUNT
        assert _status(lease_id) == "provisioning"


def test_a_lost_account_handoff_enqueues_nothing(lw):
    isb_lease_id = lw.isb.add(correlation=_tag("L1"), status="Active", account=POOL_ACCOUNT)
    put_lease("L1", status="provisioning", isb_lease_id=isb_lease_id, provision_attempted_at=iso(T0))
    real = sandbox_lease_store.set_fields

    def lose(lease_id, fields, **kwargs):
        if "account_id" in fields:
            return False
        return real(lease_id, fields, **kwargs)

    with patch.object(sandbox_lease_store, "set_fields", lose):
        _converge(lw, "L1")

    assert queued(lw) == []


def test_a_lease_that_ended_before_it_had_an_account_is_finished_in_the_lease_group(lw, seams):
    lease_id = _request(lw)
    _provision(lw, lease_id)
    [isb_lease_id] = list(lw.isb.wire)
    lw.isb.set(isb_lease_id, status="ProvisioningFailed")

    _converge(lw, lease_id)

    row = lease(lease_id)
    assert (row["status"], row["end_reason"]) == ("failed", "provisioning_failed")
    assert _reservation() is None
    assert any("couldn't provide a sandbox" in text for text in holder_dms(lw))


def test_an_unknown_isb_status_in_the_lease_group_is_left_untouched_and_alerted(lw):
    isb_lease_id = lw.isb.add(correlation=_tag("L1"), status="Teleporting", account=POOL_ACCOUNT)
    put_lease("L1", status="provisioning", isb_lease_id=isb_lease_id, provision_attempted_at=iso(T0))

    _converge(lw, "L1")

    assert _status("L1") == "provisioning" and "account_id" not in lease("L1")
    [(reason, detail)] = lw.alerts()
    assert reason == "sandbox_unknown_isb_status"
    assert "Teleporting" in detail and "L1" in detail


def test_isb_unavailable_changes_nothing_in_a_converge_pass(lw):
    isb_lease_id = lw.isb.add(correlation=_tag("L1"), status="Active", account=POOL_ACCOUNT)
    put_lease("L1", status="provisioning", isb_lease_id=isb_lease_id, provision_attempted_at=iso(T0))
    lw.isb.fail("get_lease", IsbError("unavailable"))
    before = lease("L1")

    _converge(lw, "L1")  # must not raise: a redelivery would hold the group for 1800 s

    assert lease("L1") == before and queued(lw) == [] and lw.alerts() == []


def test_isb_not_found_for_a_stored_id_is_alerted_not_guessed(lw):
    put_lease("L1", status="provisioning", isb_lease_id="gone-lease", provision_attempted_at=iso(T0))

    _converge(lw, "L1")

    assert _status("L1") == "provisioning"
    assert [reason for reason, _ in lw.alerts()] == ["sandbox_check_incomplete"]


def test_a_lease_group_message_for_an_assigned_lease_does_nothing(lw):
    isb_lease_id = lw.isb.add(correlation=_tag("L1"), status="Active", account=POOL_ACCOUNT)
    put_lease("L1", status="provisioning", isb_lease_id=isb_lease_id, account_id=POOL_ACCOUNT)

    _converge(lw, "L1", group="lease#L1")  # the consumer forwards these on arrival: never run here

    assert _status("L1") == "provisioning" and lw.isb.calls == [] and queued(lw) == []


def test_an_account_group_message_for_the_wrong_account_does_nothing(lw):
    isb_lease_id = lw.isb.add(correlation=_tag("L1"), status="Active", account=POOL_ACCOUNT)
    put_lease("L1", status="provisioning", isb_lease_id=isb_lease_id, account_id=POOL_ACCOUNT)

    _converge(lw, "L1", group="account#999999999999")

    assert _status("L1") == "provisioning" and lw.isb.calls == []


# --- activation (R2, G2) ---------------------------------------------------------------------------------


ACCOUNT_GROUP = f"account#{POOL_ACCOUNT}"
STRAY = {
    "permission_set_arn": "arn:aws:sso:::permissionSet/ssoins-1/ps-d1ff",
    "principal_type": "USER",
    "principal_id": "leftover-user",
}


def _provisioning_on_account(world, lease_id="L1", *, isb_status="Active", jira_ref=None, **fields):
    isb_lease_id = world.isb.add(
        correlation=_tag(lease_id),
        status=isb_status,
        account=POOL_ACCOUNT,
        expires=T0 + timedelta(days=15),
    )
    put_lease(
        lease_id,
        status="provisioning",
        account_id=POOL_ACCOUNT,
        isb_lease_id=isb_lease_id,
        provision_attempted_at=iso(T0),
        jira_ref=jira_ref,
        **fields,
    )
    return isb_lease_id


def _activate(world, lease_id="L1"):
    return lifecycle.activate(lease_id, client=world.client, isb=world.isb, now=world.clock.now)


def _converge_account_group(world, lease_id="L1"):
    _converge(world, lease_id, group=ACCOUNT_GROUP)


def _roles(world):
    from src.services import dynamo

    return (dynamo.get_account(POOL_ACCOUNT, consistent=True) or {}).get("available_roles")


def test_activation_opens_the_account_only_after_it_was_cleaned_while_closed(lw):
    _provisioning_on_account(lw, jira_ref="RND-1234")
    lw.provider.assignments[POOL_ACCOUNT] = [dict(STRAY)]
    effects = SideEffects()
    instrument(lw, effects)

    assert _activate(lw) == "activated"

    row = lease("L1")
    assert row["status"] == "active"
    assert row["started_at"] == iso(lw.clock.now)
    assert row["expires_at"] == iso(T0 + timedelta(days=15))
    assert "activation_started_at" in row
    assert sandbox_lease_store.get_account_pointer(POOL_ACCOUNT)["current_lease_id"] == "L1"
    assert lw.provider.deleted and lw.provider.deleted[0][3] == "leftover-user"  # the stray went
    assert _roles(lw)  # the open pass applied the pool roles
    claims = [index for index, name in enumerate(effects.log) if name == "store.claim"]
    delete = effects.log.index("provider.delete_account_assignment_raw")
    assert claims[0] < delete < claims[-1]  # activating, then the cleaning, only then active
    assert lw.provider.drain_calls >= 1
    assert [a["details"]["lease_id"] for a in lw.audit_rows("sandbox.lease_activated")] == ["L1"]
    assert sandbox_gate_opens(lw) == "L1"


def sandbox_gate_opens(world):
    from src.core import sandbox_gate

    return sandbox_gate.require_sandbox_access_allowed("aws", POOL_ACCOUNT, now=world.clock.now)


def test_a_clean_activation_audits_exactly_once_and_sets_the_marker(lw):
    _provisioning_on_account(lw)

    _converge_account_group(lw)
    lw.clock.advance(minutes=15)
    _converge_account_group(lw)  # the next pass: nothing is audited or tagged again

    assert len(lw.audit_rows("sandbox.lease_activated")) == 1
    assert lease("L1")["activation_audited_at"]
    assert lw.provider.tags[POOL_ACCOUNT]["sandbox-lease-id"] == "L1"


def test_activation_records_the_account_name_from_the_catalog(lw):
    _provisioning_on_account(lw)

    _activate(lw)

    assert lease("L1")["account_name"] == "Pool-1"


def test_two_activations_only_one_makes_destructive_calls(lw):
    _provisioning_on_account(lw)
    lw.provider.assignments[POOL_ACCOUNT] = [dict(STRAY)]

    assert _activate(lw) == "activated"
    destructive = (len(lw.provider.deleted), len(lw.provider.assigned), len(lw.provider.revokes))
    drained = lw.provider.drain_calls
    stored = lease("L1")

    assert _activate(lw) == "skipped"  # the second delivery finds it active

    assert (len(lw.provider.deleted), len(lw.provider.assigned), len(lw.provider.revokes)) == destructive
    assert lw.provider.drain_calls == drained
    assert lease("L1") == stored
    assert len(lw.audit_rows("sandbox.lease_activated")) == 1


@pytest.mark.parametrize(
    "failure", ["delete_throttled", "delete_still_pending", "drain_never_ends", "drain_unreadable"]
)
def test_pending_or_failed_deletion_never_yields_active(lw, failure):
    _provisioning_on_account(lw)
    if failure.startswith("delete"):
        lw.provider.assignments[POOL_ACCOUNT] = [dict(STRAY)]
    if failure == "delete_throttled":
        lw.provider.delete_fails.add("leftover-user")
    elif failure == "delete_still_pending":
        lw.provider.wait_result = False  # the deletion did not complete inside the wait
    elif failure == "drain_never_ends":
        lw.provider.in_progress = [["del-9"]]
    else:
        lw.provider.in_progress_error = RuntimeError("AccessDenied: sso:ListAccountAssignmentDeletionStatus")

    assert _activate(lw) != "activated"

    row = lease("L1")
    assert row["status"] == "activating"  # claimed, pointed and still closed
    assert "started_at" not in row
    assert not _roles(lw)  # the roles were never opened
    assert sandbox_gate_closed(lw)
    assert lw.audit_rows("sandbox.lease_activated") == []


def sandbox_gate_closed(world) -> bool:
    try:
        sandbox_gate_opens(world)
    except Exception:
        return True
    return False


def test_the_drain_polls_every_five_seconds_for_up_to_a_minute(lw):
    _provisioning_on_account(lw)
    lw.provider.in_progress = [["del-9"]]

    assert _activate(lw) == "draining"

    assert lw.sleeps == [5] * 12
    assert lw.provider.drain_calls == 13


def test_activation_waits_for_in_progress_deletion_on_account_then_retries_next_pass(lw):
    """A deletion that completes beyond 60 s never overlaps activation: the first pass gives up, the next one
    (the deletion done by then) opens the account."""
    _provisioning_on_account(lw)
    lw.provider.in_progress = [["del-9"]]  # still running for the whole minute

    _converge_account_group(lw)
    assert _status("L1") == "activating"
    assert sum(lw.sleeps) == 60
    assert lw.audit_rows("sandbox.lease_activated") == []

    lw.provider.in_progress = [[]]  # it finished after the wait gave up
    lw.clock.advance(minutes=15)
    lw.sleeps.clear()
    _converge_account_group(lw)

    assert _status("L1") == "active"
    assert lw.sleeps == []  # nothing left to wait for
    assert len(lw.audit_rows("sandbox.lease_activated")) == 1


def test_a_deletion_that_finishes_inside_the_wait_lets_activation_through(lw):
    _provisioning_on_account(lw)
    lw.provider.in_progress = [["del-9"], ["del-9"], []]

    assert _activate(lw) == "activated"
    assert lw.sleeps == [5, 5]


def test_activation_with_previous_lease_open_refuses(lw):
    put_lease("L0", status="active", account_id=POOL_ACCOUNT, expires_at=iso(T0 + timedelta(days=2)), reserve=False)
    point(POOL_ACCOUNT, "L0", generation=3)
    _provisioning_on_account(lw)
    lw.provider.assignments[POOL_ACCOUNT] = [dict(STRAY)]

    assert _activate(lw) == "pointer"

    assert sandbox_lease_store.get_account_pointer(POOL_ACCOUNT) == {
        **sandbox_lease_store.get_account_pointer(POOL_ACCOUNT),
        "current_lease_id": "L0",
        "generation": 3,
    }
    assert _status("L1") == "activating" and _status("L0") == "active"
    assert lw.provider.deleted == [] and lw.provider.assigned == [] and lw.provider.drain_calls == 0
    [(reason, detail)] = lw.alerts()
    assert reason == "sandbox_activation_refused" and "L1" in detail


def test_activation_with_an_empty_keep_list_refuses_before_claiming_anything(lw):
    _provisioning_on_account(lw)
    lw.config["sandbox_keep_permission_set_arns"] = []

    assert _activate(lw) == "keep_list"

    assert _status("L1") == "provisioning"
    assert sandbox_lease_store.get_account_pointer(POOL_ACCOUNT) is None
    assert [reason for reason, _ in lw.alerts()] == ["sandbox_activation_refused"]


def test_activation_when_isb_is_not_active_changes_nothing(lw):
    _provisioning_on_account(lw, isb_status="Provisioning")

    assert _activate(lw) == "isb_not_active"

    assert _status("L1") == "provisioning" and lw.alerts() == []


def test_activation_refuses_a_lease_isb_gives_no_expiry(lw):
    isb_lease_id = _provisioning_on_account(lw)
    del lw.isb.wire[isb_lease_id]["expirationDate"]

    assert _activate(lw) == "no_expiry"

    assert _status("L1") == "provisioning"
    assert [reason for reason, _ in lw.alerts()] == ["sandbox_activation_refused"]


def test_replay_of_old_lease_never_touches_next_holders_account(lw):
    """The pointer's generation moved on: L2 owns the account. A replayed activation for L1 must refuse, and a
    late converge of ended L1 must not touch the account either."""
    put_lease(
        "L2", status="active", holder="bob@example.com", account_id=POOL_ACCOUNT, expires_at=iso(T0 + timedelta(days=9))
    )
    point(POOL_ACCOUNT, "L2", generation=4)
    lw.provider.tags[POOL_ACCOUNT] = {"sandbox-holder": "bob@example.com", "sandbox-lease-id": "L2"}
    # Bob's own access: a settled request of L2 owns this assignment, so no pass may remove it.
    lw.row(
        "req-bob",
        status="approved",
        lease_id="L2",
        principal=STRAY["principal_id"],
        permission_id=STRAY["permission_set_arn"],
        email="bob@example.com",
    )
    lw.provider.assignments[POOL_ACCOUNT] = [dict(STRAY)]
    _provisioning_on_account(lw, "L1")  # the old lease, replayed

    assert _activate(lw, "L1") == "pointer"
    _converge_account_group(lw, "L1")

    assert sandbox_lease_store.get_account_pointer(POOL_ACCOUNT)["current_lease_id"] == "L2"
    assert sandbox_lease_store.get_account_pointer(POOL_ACCOUNT)["generation"] == 4
    assert lw.provider.deleted == [] and lw.provider.revokes == [] and lw.provider.assigned == []
    assert lw.provider.pairs(POOL_ACCOUNT) == {("USER", "leftover-user", STRAY["permission_set_arn"])}
    assert lw.provider.tags[POOL_ACCOUNT] == {"sandbox-holder": "bob@example.com", "sandbox-lease-id": "L2"}
    assert _status("L2") == "active" and _status("L1") == "activating"


def test_activation_tags_only_lane_keys_and_never_untags_sandbox_pool(lw):
    _provisioning_on_account(lw, jira_ref="RND-1234")
    lw.provider.tags[POOL_ACCOUNT] = {"sandbox-pool": "true", "sandbox-team": "Old", "sandbox-jira": "RND-1"}

    assert _activate(lw) == "activated"

    assert lw.provider.tags[POOL_ACCOUNT] == {
        "sandbox-pool": "true",  # untouched
        "sandbox-team": "Platform",
        "sandbox-holder": ALICE,
        "sandbox-lease-id": "L1",
        "sandbox-jira": "RND-1234",
    }
    assert lw.provider.untagged == []


def test_activation_without_a_jira_ticket_removes_only_the_jira_tag(lw):
    _provisioning_on_account(lw, jira_ref=None)
    lw.provider.tags[POOL_ACCOUNT] = {"sandbox-pool": "true", "sandbox-jira": "RND-1"}

    assert _activate(lw) == "activated"

    assert lw.provider.untagged == [(POOL_ACCOUNT, ["sandbox-jira"])]
    assert lw.provider.tags[POOL_ACCOUNT] == {
        "sandbox-pool": "true",
        "sandbox-team": "Platform",
        "sandbox-holder": ALICE,
        "sandbox-lease-id": "L1",
    }


def test_a_tagging_failure_never_blocks_activation(lw):
    _provisioning_on_account(lw)

    def refuse(account_id, tags):
        raise RuntimeError("AccessDenied: organizations:TagResource")

    lw.provider.tag_account = refuse

    assert _activate(lw) == "activated"
    assert _status("L1") == "active"


def test_a_provisioning_lease_with_isb_active_activates_in_the_account_group(lw):
    _provisioning_on_account(lw)

    _converge_account_group(lw)

    assert _status("L1") == "active"
    assert any("ready" in text for text in holder_dms(lw))
    assert lw.provider.list_calls  # converged closed, then open
    assert len(lw.audit_rows("sandbox.lease_activated")) == 1


def test_a_successful_activation_does_not_converge_the_account_a_second_time(lw):
    _provisioning_on_account(lw)

    _converge_account_group(lw)

    # activate: one closed pass and one open pass, one listing each; the table's step 11 adds nothing.
    assert len(lw.provider.list_calls) == 2


# --- crash recovery -------------------------------------------------------------------------------------------


def _scenario_activate(world):
    _provisioning_on_account(world)
    world.provider.assignments[POOL_ACCOUNT] = [dict(STRAY)]


def _scenario_end(world):
    isb_lease_id = world.isb.add(
        correlation=_tag("L1"), status="Active", account=POOL_ACCOUNT, expires=T0 + timedelta(days=15)
    )
    put_lease(
        "L1",
        status="active",
        account_id=POOL_ACCOUNT,
        isb_lease_id=isb_lease_id,
        provision_attempted_at=iso(T0),
        started_at=iso(T0),
        expires_at=iso(T0 + timedelta(days=15)),
    )
    point(POOL_ACCOUNT, "L1")
    world.isb.set(isb_lease_id, status="Expired")
    world.row("req-1", status="approved", lease_id="L1")
    world.provider.assignments[POOL_ACCOUNT] = [
        {
            "permission_set_arn": "arn:aws:sso:::permissionSet/ssoins-1/ps-admin",
            "principal_type": "USER",
            "principal_id": "user-principal-1",
        }
    ]


def _scenario_freeze(world):
    _provisioning_on_account(world, isb_status="Frozen")


def _final_activate(world):
    assert _status("L1") == "active"
    # I-1: an activation killed after its claim to active still ends with the audit row, the lane tags and the
    # marker that fences the backfill (at least one audit: delivery is at least once).
    assert len(world.audit_rows("sandbox.lease_activated")) >= 1
    assert world.provider.tags[POOL_ACCOUNT]["sandbox-lease-id"] == "L1"
    assert lease("L1")["activation_audited_at"]
    assert sandbox_lease_store.get_account_pointer(POOL_ACCOUNT)["current_lease_id"] == "L1"
    assert lease("L1")["expires_at"] == iso(T0 + timedelta(days=15))
    assert _roles(world)
    assert [d[3] for d in world.provider.deleted] == ["leftover-user"]
    assert sandbox_gate_opens(world) == "L1"
    assert any("ready" in text for text in holder_dms(world))


def _final_end(world):
    assert (_status("L1"), lease("L1")["end_reason"]) == ("ended", "expired")
    assert world.stored("req-1").status in ("revoked", "expired")
    assert not _roles(world)
    assert any("ended" in text for text in holder_dms(world))
    assert "pending_notice" not in lease("L1")
    assert (sandbox_lease_store.get_holder(ALICE) or {}).get("open_lease_id") is None


def _final_freeze(world):
    assert _status("L1") == "frozen"
    assert sandbox_sweep_pointer(world) == "L1"
    assert not _roles(world)
    assert any("froze" in text for text in holder_dms(world))
    assert [reason for reason, _ in world.alerts()].count("sandbox_lease_frozen") >= 1


def sandbox_sweep_pointer(world):
    return sandbox_lease_store.get_account_pointer(POOL_ACCOUNT)["current_lease_id"]


SCENARIOS = {
    "activate": (_scenario_activate, _final_activate),
    "end": (_scenario_end, _final_end),
    "freeze": (_scenario_freeze, _final_freeze),
}


@pytest.mark.parametrize("crash_at", range(1, 12))
@pytest.mark.parametrize("scenario", sorted(SCENARIOS))
def test_crash_after_each_step_converges(monkeypatch, scenario, crash_at):
    """A process dies right after the Nth side effect (a store write, an ISB or provider mutation, a tag, a Slack
    post). A restarted worker and the next passes converge to the same end state as an uninterrupted run."""
    arrange, check = SCENARIOS[scenario]
    with lease_world(monkeypatch) as world:
        arrange(world)
        effects = SideEffects(crash_at=crash_at)
        instrumentation = instrument(world, effects)
        crashed = False
        try:
            _converge_account_group(world)
        except Crash:
            crashed = True
        instrumentation.stop()
        assert crashed or crash_at > effects.count  # a crash point past the last effect is a normal run

        for _ in range(4):  # the dispatcher's next passes
            world.clock.advance(minutes=15)
            world.provider.in_progress = []
            _converge_account_group(world)

        check(world)


# --- operator resolve (F5) ----------------------------------------------------------------------------------


OPERATOR = "alexm.smith@acme.example"


def _resolve(world, lease_id="L1", **kwargs):
    kwargs.setdefault("operator", OPERATOR)
    lifecycle.operator_resolve(lease_id, client=world.client, isb=world.isb, now=world.clock.now, **kwargs)


def test_operator_resolve_failed_releases_an_unknown_provision(lw, seams):
    lease_id = _request(lw)
    lw.isb.fail("request_lease", IsbError("unavailable"))
    _provision(lw, lease_id)
    lw.clock.advance(minutes=45)
    _converge(lw, lease_id)
    assert _status(lease_id) == "provisioning" and _reservation() == lease_id

    _resolve(lw, lease_id, outcome="failed")

    row = lease(lease_id)
    assert (row["status"], row["end_reason"]) == ("failed", "provisioning_failed")
    assert _reservation() is None  # the holder may ask again
    assert [a["details"]["outcome"] for a in lw.audit_rows("sandbox.lease_operator_resolved")] == ["failed"]
    assert any("couldn't provide a sandbox" in text for text in holder_dms(lw))
    assert "sandbox_provisioning_failed" in [reason for reason, _ in lw.alerts()]


def test_operator_resolve_failed_is_fenced_on_provisioning(lw):
    put_lease("L1", status="active", account_id=POOL_ACCOUNT)

    _resolve(lw, "L1", outcome="failed")

    assert _status("L1") == "active"  # a live lease is never released by a stale operator command
    [row] = lw.audit_rows("sandbox.lease_operator_resolved")
    assert row["details"]["applied"] is False


def test_operator_resolve_adopt_picks_one_of_several_and_converges(lw):
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0))
    first = lw.isb.add(correlation=_tag("L1"), status="Active", account=POOL_ACCOUNT, expires=T0 + timedelta(days=15))
    second = lw.isb.add(correlation=_tag("L1"), status="Provisioning")
    _converge(lw, "L1")
    assert "isb_lease_id" not in lease("L1")  # adopted by nobody
    lw.sqs.sent.clear()

    _resolve(lw, "L1", outcome="adopt", isb_lease_id=first)

    row = lease("L1")
    assert row["isb_lease_id"] == first and row["account_id"] == POOL_ACCOUNT
    assert "orphan_candidates" not in row
    assert queued(lw) == [("sandbox_converge_lease", {"lease_id": "L1"}, f"account#{POOL_ACCOUNT}")]
    assert [a["details"]["isb_lease_id"] for a in lw.audit_rows("sandbox.lease_operator_resolved")] == [first]
    assert second in lw.isb.wire


def test_operator_resolve_adopt_refuses_a_lease_that_does_not_carry_the_tag(lw):
    """F5: a lease without our tag is never adopted, whatever its time or user: not even by an operator's typo."""
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0))
    stranger = lw.isb.add(correlation="cab-lease:another", status="Active", account=POOL_ACCOUNT)
    untagged = lw.isb.add(correlation=None, status="Active", account=POOL_ACCOUNT)
    other_user = lw.isb.add(user_email="bob@example.com", correlation=_tag("L1"), status="Active", account=POOL_ACCOUNT)

    for isb_lease_id in (stranger, untagged, other_user, "no-such-lease"):
        _resolve(lw, "L1", outcome="adopt", isb_lease_id=isb_lease_id)

    assert "isb_lease_id" not in lease("L1") and "account_id" not in lease("L1")
    assert queued(lw) == []
    assert all(row["details"]["applied"] is False for row in lw.audit_rows("sandbox.lease_operator_resolved"))


def test_operator_resolve_adopt_never_overwrites_a_lease_that_is_already_linked(lw):
    mine = lw.isb.add(correlation=_tag("L1"), status="Provisioning")
    other = lw.isb.add(correlation=_tag("L1"), status="Provisioning")
    put_lease("L1", status="provisioning", isb_lease_id=mine, provision_attempted_at=iso(T0))

    _resolve(lw, "L1", outcome="adopt", isb_lease_id=other)

    assert lease("L1")["isb_lease_id"] == mine


def test_operator_resolve_adopt_only_applies_to_a_provisioning_lease(lw):
    put_lease("L1", status="requested")
    isb_lease_id = lw.isb.add(correlation=_tag("L1"), status="Provisioning")

    _resolve(lw, "L1", outcome="adopt", isb_lease_id=isb_lease_id)

    assert "isb_lease_id" not in lease("L1")


def test_operator_resolve_adopt_with_isb_unavailable_changes_nothing(lw):
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0))
    isb_lease_id = lw.isb.add(correlation=_tag("L1"), status="Provisioning")
    lw.isb.fail("get_lease", IsbError("unavailable"))

    _resolve(lw, "L1", outcome="adopt", isb_lease_id=isb_lease_id)

    assert "isb_lease_id" not in lease("L1")


def test_operator_resolve_rejects_an_unknown_outcome_or_a_missing_isb_id(lw):
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0))

    with pytest.raises(ValueError):
        _resolve(lw, "L1", outcome="delete")
    with pytest.raises(ValueError):
        _resolve(lw, "L1", outcome="adopt")


def test_operator_resolve_of_a_missing_lease_does_nothing(lw):
    _resolve(lw, "nope", outcome="failed")

    assert lw.audit_rows("sandbox.lease_operator_resolved") == []


def test_operator_resolve_releases_and_late_tagged_lease_alerts_once(lw, seams):
    lease_id = _request(lw)
    lw.isb.fail("request_lease", IsbError("unavailable"))
    _provision(lw, lease_id)
    lw.clock.advance(minutes=45)
    _converge(lw, lease_id)
    _resolve(lw, lease_id, outcome="failed")
    assert _status(lease_id) == "failed"
    lw._alerts.clear()

    late = lw.isb.add(correlation=_tag(lease_id), status="Provisioning")  # the POST landed after all
    for _ in range(3):
        lw.clock.advance(minutes=15)
        _converge(lw, lease_id)

    orphans = [detail for reason, detail in lw.alerts() if reason == "sandbox_lease_orphan"]
    assert len(orphans) == 1 and late in orphans[0]
    assert lease(lease_id)["orphan_isb_lease_ids"] == [late]
    assert _status(lease_id) == "failed" and "account_id" not in lease(lease_id)  # never adopted, never opened


def test_crash_before_post_stays_provisioning_until_operator_resolves(lw, seams):
    lease_id = _request(lw)
    instrumentation = instrument(lw, SideEffects(crash_at=1))  # the claim took hold, then the process died
    with pytest.raises(Crash):
        _provision(lw, lease_id)
    instrumentation.stop()
    assert lw.isb.count("request_lease") == 0

    for _ in range(4):
        lw.clock.advance(minutes=15)
        _converge(lw, lease_id)
        _provision(lw, lease_id)  # a redelivery: the claim is lost, nothing is posted

    assert lw.isb.count("request_lease") == 0  # never POSTed: ISB's own limit is no help, the bot's claim is
    assert _status(lease_id) == "provisioning" and _reservation() == lease_id
    assert [r for r, _ in lw.alerts()].count("sandbox_lease_orphan") == 1

    _resolve(lw, lease_id, outcome="failed")

    assert _status(lease_id) == "failed" and _reservation() is None


# --- the activation time budget (R5-28) -----------------------------------------------------------------------


def _slow_closed_pass(world, seconds):
    """Make the ENFORCE converge (activate's closed pass) take ``seconds`` of fake monotonic time."""
    from src.core.sandbox import accounts

    real = accounts.converge_account

    def slow(account_id, **kwargs):
        result = real(account_id, **kwargs)
        if kwargs.get("enforce"):
            world.mono[0] += seconds
        return result

    return patch.object(accounts, "converge_account", slow)


def test_a_slow_closed_pass_stops_before_the_open_pass_and_leaves_the_lease_activating(lw):
    _provisioning_on_account(lw)
    lw.provider.in_progress = [["del-9"], []]  # one 5 s drain wait: 150 + 5 > 150

    with _slow_closed_pass(lw, 150):
        assert _activate(lw) == "slow"

    assert _status("L1") == "activating"
    assert not _roles(lw)  # never reached the open pass
    assert lw.provider.list_calls == [POOL_ACCOUNT]  # the closed pass only
    assert lw.audit_rows("sandbox.lease_activated") == []
    assert sandbox_gate_closed(lw)

    lw.provider.in_progress = [[]]  # the next pass is quick
    lw.clock.advance(minutes=15)
    assert _activate(lw) == "activated"


def test_the_budget_is_exceeded_only_beyond_150_seconds(lw):
    _provisioning_on_account(lw)
    lw.provider.in_progress = [["del-9"], []]

    with _slow_closed_pass(lw, 145):  # 145 + one 5 s wait = exactly 150
        assert _activate(lw) == "activated"


@pytest.mark.parametrize("failure", ["not_clean", "draining"])
def test_a_failed_activation_runs_no_second_converge_in_the_same_invocation(lw, failure):
    from src.core.sandbox import accounts

    _provisioning_on_account(lw)
    if failure == "not_clean":
        lw.provider.assignments[POOL_ACCOUNT] = [dict(STRAY)]
        lw.provider.delete_fails.add("leftover-user")
    else:
        lw.provider.in_progress = [["del-9"]]
    calls = []
    real = accounts.converge_account

    def counting(account_id, **kwargs):
        calls.append(kwargs.get("enforce"))
        return real(account_id, **kwargs)

    with patch.object(accounts, "converge_account", counting):
        _converge_account_group(lw)

    assert _status("L1") == "activating"
    assert calls == [True]  # activate's closed pass is this invocation's only convergence


# --- a stuck activation reaches ops after three passes (R5-31, M6) ---------------------------------------------


@pytest.mark.parametrize("cause", ["deletion_never_ends", "drain_unreadable"])
def test_a_stuck_activation_alerts_once_per_lease_after_three_passes(lw, cause):
    _provisioning_on_account(lw)
    if cause == "deletion_never_ends":
        lw.provider.in_progress = [["del-9"]]
    else:
        lw.provider.in_progress_error = RuntimeError("AccessDenied: sso:ListAccountAssignmentDeletionStatus")

    for number in range(1, 6):
        _converge_account_group(lw)
        lw.clock.advance(minutes=15)
        stuck = [d for r, d in lw.alerts() if r == "sandbox_activation_refused"]
        assert len(stuck) == (0 if number < 3 else 1), number

    assert _status("L1") == "activating"
    assert lease("L1")["activation_stuck_passes"] == 5
    assert "L1" in stuck[0] and "stuck" in stuck[0]


def test_a_pass_that_is_not_stuck_on_the_drain_does_not_count(lw):
    _provisioning_on_account(lw)
    lw.provider.assignments[POOL_ACCOUNT] = [dict(STRAY)]
    lw.provider.delete_fails.add("leftover-user")  # not clean: a different failure, alerted by converge_account

    for _ in range(4):
        _converge_account_group(lw)
        lw.clock.advance(minutes=15)

    assert "activation_stuck_passes" not in lease("L1")
    assert [d for r, d in lw.alerts() if r == "sandbox_activation_refused"] == []


def test_a_missing_template_alerts_once_an_hour_however_often_provision_is_re_enqueued(lw):
    put_lease("L1", status="requested")
    lw.config.pop("isb_lease_template_id")

    for _ in range(3):
        _provision(lw, "L1")
        lw.clock.advance(minutes=15)

    assert [reason for reason, _ in lw.alerts()] == ["sandbox_check_incomplete"]


def test_operator_actions_are_audited_with_the_operator_as_actor_not_system(lw):
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0))

    _resolve(lw, "L1", outcome="failed", operator="alex@acme.example")

    [resolved] = lw.audit_rows("sandbox.lease_operator_resolved")
    [failed] = lw.audit_rows("sandbox.lease_failed")
    for row in (resolved, failed):
        assert row["actor"] == "alex@acme.example" and row["actor_type"] == "user"


def test_an_adopt_is_audited_with_the_operator_too(lw):
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0))
    chosen = lw.isb.add(correlation=_tag("L1"), status="Provisioning")

    _resolve(lw, "L1", outcome="adopt", isb_lease_id=chosen, operator="alex@acme.example")

    [resolved] = lw.audit_rows("sandbox.lease_operator_resolved")
    assert resolved["actor"] == "alex@acme.example"


@pytest.mark.parametrize("operator", [None, "", "   ", 7])
def test_an_operator_command_without_an_operator_is_refused(lw, operator):
    put_lease("L1", status="provisioning", provision_attempted_at=iso(T0))

    with pytest.raises(ValueError):
        _resolve(lw, "L1", outcome="failed", operator=operator)

    assert _status("L1") == "provisioning"
