"""Lease notices, F3 (Plan 2 Task 5c): at-least-once, claimed with expiry, holder and ops tracked separately.

moto lease table, a fake Slack client whose lookup resolves the holder to a real id (so a missing DM cannot be
mistaken for a passing "no Slack account" branch), alerts captured below ``notify_operators``.
"""

from contextlib import contextmanager
from datetime import timedelta
from decimal import Decimal
from unittest import mock

import pytest

from src.core.sandbox import notices
from src.services import sandbox_lease_store
from src.services.ops_notify import _deliver_ops as _REAL_DELIVER_OPS  # captured before the world patches it
from tests.core.sandbox.lease_world import (
    ALICE,
    HOLDER_SLACK_ID,
    T0,
    dm_texts,
    holder_dms,
    iso,
    lease,
    lease_world,
    put_lease,
)


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override tests/conftest.py's suite-wide "not a pool account" stub with a no-op."""
    yield


@pytest.fixture
def lw(monkeypatch):
    with lease_world(monkeypatch) as world:
        yield world


def _evaluate(world, lease_id, *, now=None):
    notices.evaluate(lease(lease_id), client=world.client, now=now or world.clock.now)


def _active(lease_id="L1", **fields):
    defaults = {
        "account_id": "111122223333",
        "account_name": "Pool-1",
        "started_at": iso(T0),
        "expires_at": iso(T0 + timedelta(days=15)),
    }
    defaults.update(fields)
    return put_lease(lease_id, status="active", **defaults)


def _epoch(moment):
    return int(moment.timestamp())


def _state(lease_id, name):
    return (lease(lease_id).get("notices") or {}).get(name, {}).get("state")


# --- which notices are due ---------------------------------------------------------------------------------


def test_an_active_lease_sends_the_ready_notice_once_with_a_link_to_my_sandbox(lw):
    _active()

    _evaluate(lw, "L1")
    _evaluate(lw, "L1")

    dms = holder_dms(lw)
    assert len(dms) == 1
    assert "Pool-1" in dms[0]
    assert "https://console.example.com/sandbox" in dms[0]
    assert _state("L1", "ready") == "sent"
    assert "pending_notice" not in lease("L1")


def test_the_dm_goes_to_the_slack_id_resolved_from_the_email_at_send_time(lw):
    _active()

    _evaluate(lw, "L1")

    lw.client.users_lookupByEmail.assert_called_with(email=ALICE)
    assert [channel for channel, _ in dm_texts(lw)] == [HOLDER_SLACK_ID]


def test_no_link_when_console_base_url_is_unset_or_not_https(lw):
    _active("L1")
    _active("L2", holder="bob@example.com")
    lw.config.pop("console_base_url")
    _evaluate(lw, "L1")
    lw.config["console_base_url"] = "http://insecure.example.com"
    _evaluate(lw, "L2")

    first, second = holder_dms(lw)
    assert "/sandbox" not in first and "http" not in first
    assert "/sandbox" not in second and "http" not in second
    assert _state("L1", "ready") == "sent" and _state("L2", "ready") == "sent"


def test_a_holder_with_no_slack_account_is_not_retried_forever(lw):
    """The REAL resolver: Slack answers ``users_not_found`` (terminal), which is delivered-as-nothing, not retried."""

    class SlackNotFound(Exception):
        response = {"ok": False, "error": "users_not_found"}

    _active()
    lw.client.users_lookupByEmail.side_effect = SlackNotFound("users_not_found")

    _evaluate(lw, "L1")

    assert holder_dms(lw) == []
    assert _state("L1", "ready") == "sent"  # nothing deliverable: neither retried nor left pending
    assert "pending_notice" not in lease("L1")


def test_a_slack_lookup_outage_is_retried(lw):
    from src.core.errors import Transient

    _active()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(
            "src.core.sandbox.notices.resolve_slack_user_id",
            lambda email, *, client: (_ for _ in ()).throw(Transient("slack down", reason_code="slack_lookup_failed")),
        )
        _evaluate(lw, "L1")

    assert _state("L1", "ready") == "claimed"
    assert lease("L1")["pending_notice"] == "1"


def test_the_spend_notice_is_due_at_the_threshold_and_not_below_it(lw):
    _active("L1", last_spend_usd=Decimal("199.99"))
    _active("L2", holder="bob@example.com", last_spend_usd=Decimal("200"))

    _evaluate(lw, "L1")
    _evaluate(lw, "L2")

    assert _state("L1", "spend") is None
    assert _state("L2", "spend") == "sent"
    assert any("$200" in text for text in holder_dms(lw))


def test_the_spend_threshold_follows_sandbox_notice_usd(lw):
    lw.config["sandbox_notice_usd"] = 50
    _active(last_spend_usd=Decimal("75"))

    _evaluate(lw, "L1")

    assert _state("L1", "spend") == "sent"
    assert any("$75" in text for text in holder_dms(lw))  # the actual spend, not the threshold it crossed


def test_the_ending_notice_is_due_within_72_hours_and_offers_the_extend_link_only_without_an_extension(lw):
    _active("L1", expires_at=iso(T0 + timedelta(hours=72)))
    _active("L2", holder="bob@example.com", expires_at=iso(T0 + timedelta(hours=72, seconds=1)))
    _active(
        "L3",
        holder="carol@example.com",
        expires_at=iso(T0 + timedelta(hours=10)),
        extension={"key": "k", "status": "confirmed", "target_expires_at": iso(T0), "attempts": 1},
    )

    for lease_id in ("L1", "L2", "L3"):
        _evaluate(lw, lease_id)

    assert _state("L1", f"ending-{_epoch(T0 + timedelta(hours=72))}") == "sent"
    assert _state("L2", f"ending-{_epoch(T0 + timedelta(hours=72, seconds=1))}") is None
    assert _state("L3", f"ending-{_epoch(T0 + timedelta(hours=10))}") == "sent"
    ending = [text for text in holder_dms(lw) if "wiped" in text]
    assert len(ending) == 2
    with_link = [text for text in ending if "Extend" in text]
    assert len(with_link) == 1  # only the lease that has no extension yet


def test_a_failed_extension_sends_the_extend_failed_notice(lw):
    _active(extension={"key": "k", "status": "failed", "target_expires_at": iso(T0), "attempts": 3})

    _evaluate(lw, "L1")

    assert _state("L1", "extend_failed") == "sent"
    assert any("extend" in text.lower() for text in holder_dms(lw))


def test_a_frozen_lease_notifies_the_holder_and_ops_with_account_holder_team_spend_and_end_date(lw):
    put_lease(
        "L1",
        status="frozen",
        account_id="111122223333",
        account_name="Pool-1",
        last_spend_usd=Decimal("401.5"),
        expires_at=iso(T0 + timedelta(days=3)),
    )

    _evaluate(lw, "L1")

    assert _state("L1", "frozen-1") == "sent" and _state("L1", "ops_frozen-1") == "sent"
    assert any("froze" in text.lower() or "frozen" in text.lower() for text in holder_dms(lw))
    [(reason, detail)] = lw.alerts()
    assert reason == "sandbox_lease_frozen"
    for needle in ("111122223333", ALICE, "Platform", "401.5", "2026-10-28"):
        assert needle in detail


def test_an_ended_lease_notifies_the_holder(lw):
    put_lease("L1", status="ended", reserve=False, end_reason="expired", account_id="111122223333")

    _evaluate(lw, "L1")

    assert _state("L1", "ended") == "sent"
    assert any("ended" in text for text in holder_dms(lw))
    assert lw.alerts() == []


def test_a_failed_lease_notifies_the_holder_and_ops_only_for_a_provisioning_failure(lw):
    put_lease("L1", status="failed", reserve=False, end_reason="provisioning_failed")
    put_lease("L2", status="failed", reserve=False, holder="bob@example.com", end_reason="admin")

    _evaluate(lw, "L1")
    _evaluate(lw, "L2")

    assert _state("L1", "failed") == "sent" and _state("L1", "ops_failed") == "sent"
    assert _state("L2", "failed") == "sent" and _state("L2", "ops_failed") is None
    assert [reason for reason, _ in lw.alerts()] == ["sandbox_provisioning_failed"]


def test_definite_pool_empty_sends_failed_notice(lw):
    put_lease("L1", status="failed", reserve=False, end_reason="pool_empty")

    _evaluate(lw, "L1")

    assert any("couldn't provide a sandbox" in text for text in holder_dms(lw))
    [(reason, detail)] = lw.alerts()
    assert reason == "sandbox_provisioning_failed"
    assert "possible orphan ISB lease; check ISB for alice@example.com" in detail


def test_an_ops_orphan_notice_lists_every_candidate_of_a_duplicate_provision(lw):
    put_lease("L1", status="provisioning", orphan_candidates=["isb-a", "isb-b"])

    _evaluate(lw, "L1")
    _evaluate(lw, "L1")

    [(reason, detail)] = lw.alerts()  # once
    assert reason == "sandbox_lease_orphan"
    assert "isb-a" in detail and "isb-b" in detail
    assert holder_dms(lw) == []


def test_an_ops_orphan_notice_for_an_unknown_provisioning_outcome(lw):
    put_lease("L1", status="provisioning", outcome_unknown_at=iso(T0))
    put_lease("L2", status="provisioning", holder="bob@example.com", outcome_unknown_at=iso(T0), isb_lease_id="isb-x")

    _evaluate(lw, "L1")
    _evaluate(lw, "L2")

    [(reason, detail)] = lw.alerts()  # L2 was linked late: nothing is unknown any more
    assert reason == "sandbox_lease_orphan"
    assert "unknown" in detail and "L1" in detail


# --- at-least-once delivery --------------------------------------------------------------------------------


def test_dropped_threshold_event_notice_sent_once_by_convergence(lw):
    """No event ever arrived: the threshold is read from the stored spend, and the notice goes out exactly once."""
    _active(last_spend_usd=Decimal("260"))

    for _ in range(3):
        _evaluate(lw, "L1")

    assert [text for text in holder_dms(lw) if "$260" in text] != []  # the actual spend, not the $200 threshold
    assert len([text for text in holder_dms(lw) if "spent" in text]) == 1


def test_duplicate_events_send_one_notice(lw):
    _active()

    for _ in range(4):  # four triggers for the same lease in a row
        _evaluate(lw, "L1")

    assert len(holder_dms(lw)) == 1


def test_crash_after_terminal_transition_notice_recovered_via_pending_index(lw):
    put_lease("L1", status="provisioning")
    assert sandbox_lease_store.finish(
        "L1", from_statuses={"provisioning"}, to_status="ended", end_reason="expired"
    )  # ... and the process died here: no notice was sent

    pending, _ = sandbox_lease_store.leases_with_pending_notices()
    assert [row["lease_id"] for row in pending] == ["L1"]
    notices.evaluate(pending[0], client=lw.client, now=lw.clock.now)

    assert _state("L1", "ended") == "sent"
    assert len([text for text in holder_dms(lw) if "ended" in text]) == 1
    assert sandbox_lease_store.leases_with_pending_notices()[0] == []


def test_crash_after_claim_notice_is_retried_after_claim_expiry(lw):
    _active()
    assert sandbox_lease_store.claim_notice("L1", "ready", now=lw.clock.now)  # claimed, then the sender died

    _evaluate(lw, "L1")
    assert holder_dms(lw) == []  # the claim is still fresh: someone else may be sending it

    lw.clock.advance(minutes=11)
    _evaluate(lw, "L1")

    assert len(holder_dms(lw)) == 1
    assert _state("L1", "ready") == "sent"
    assert lease("L1")["notices"]["ready"]["attempts"] == 2


def test_holder_and_ops_notice_failures_retry_independently(lw):
    put_lease("L1", status="frozen", account_id="111122223333", last_spend_usd=Decimal("400"))
    real_post = lw.client.chat_postMessage

    def holder_down(**kwargs):
        if kwargs["channel"] == HOLDER_SLACK_ID:
            raise RuntimeError("slack 500")
        return real_post.return_value

    lw.client.chat_postMessage.side_effect = holder_down
    _evaluate(lw, "L1")

    assert _state("L1", "frozen-1") == "claimed"  # the holder DM failed: left claimed
    assert _state("L1", "ops_frozen-1") == "sent"  # the ops alert did not depend on it
    assert lease("L1")["pending_notice"] == "1"
    assert len(lw.alerts()) == 1

    lw.client.chat_postMessage.side_effect = None
    lw.clock.advance(minutes=11)
    _evaluate(lw, "L1")

    assert _state("L1", "frozen-1") == "sent"
    assert len(lw.alerts()) == 1  # ops was not alerted a second time
    assert len(holder_dms(lw)) == 2  # the failed attempt, then the delivered one: never a third
    assert "pending_notice" not in lease("L1")


def test_a_failing_ops_alert_is_retried_without_resending_the_holder_dm(lw):
    put_lease("L1", status="failed", reserve=False, end_reason="pool_empty")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(
            "src.core.sandbox.notices.notify_operators_delivery", lambda client, *, reason, detail=None: (0, 1)
        )
        _evaluate(lw, "L1")

    assert _state("L1", "failed") == "sent"
    assert _state("L1", "ops_failed") == "claimed"

    lw.clock.advance(minutes=11)
    _evaluate(lw, "L1")

    assert _state("L1", "ops_failed") == "sent"
    assert len(holder_dms(lw)) == 1


def test_an_ops_alert_that_raises_is_a_failed_send_not_a_crash(lw):
    put_lease("L1", status="failed", reserve=False, end_reason="pool_empty")
    with pytest.MonkeyPatch.context() as patch:

        def boom(client, *, reason, detail=None):
            raise RuntimeError("slack gone")

        patch.setattr("src.core.sandbox.notices.notify_operators_delivery", boom)
        _evaluate(lw, "L1")  # must not raise

    assert _state("L1", "ops_failed") == "claimed"
    assert _state("L1", "failed") == "sent"


def test_pending_notice_stays_until_every_due_notice_is_sent(lw):
    put_lease("L1", status="failed", reserve=False, end_reason="pool_empty")
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(
            "src.core.sandbox.notices.notify_operators_delivery", lambda client, *, reason, detail=None: (0, 1)
        )
        _evaluate(lw, "L1")
    assert lease("L1")["pending_notice"] == "1"

    lw.clock.advance(minutes=11)
    _evaluate(lw, "L1")

    assert "pending_notice" not in lease("L1")


def test_a_lease_with_nothing_due_clears_a_stale_pending_marker(lw):
    put_lease("L1", status="provisioning", pending_notice="1")

    _evaluate(lw, "L1")

    assert "pending_notice" not in lease("L1")
    assert dm_texts(lw) == []


# --- notice names carry an epoch, so a new state change notifies again (R5-31, M4) ----------------------------


def test_a_second_freeze_notifies_the_holder_and_ops_again(lw):
    put_lease("L1", status="frozen", account_id="111122223333", freeze_count=1, last_spend_usd=Decimal("400"))
    _evaluate(lw, "L1")
    assert len(holder_dms(lw)) == 1 and len(lw.alerts()) == 1

    # unfrozen, then frozen again: the freeze count moved on
    sandbox_lease_store.set_fields("L1", {"freeze_count": 2})
    _evaluate(lw, "L1")

    assert len(holder_dms(lw)) == 2 and len(lw.alerts()) == 2
    assert _state("L1", "frozen-1") == "sent" and _state("L1", "frozen-2") == "sent"
    assert _state("L1", "ops_frozen-2") == "sent"
    _evaluate(lw, "L1")
    assert len(holder_dms(lw)) == 2  # one-shot per name


def test_the_ending_notice_is_re_armed_by_a_confirmed_extension(lw):
    soon = T0 + timedelta(hours=60)
    _active("L1", expires_at=iso(soon))
    _evaluate(lw, "L1")
    assert len([t for t in holder_dms(lw) if "wiped" in t]) == 1

    extended = T0 + timedelta(hours=60 + 24 * 15)
    sandbox_lease_store.set_fields("L1", {"expires_at": iso(extended)})
    _evaluate(lw, "L1")  # the new end is far away: nothing due yet
    assert len([t for t in holder_dms(lw) if "wiped" in t]) == 1

    lw.clock.advance(days=14, hours=12)  # within 72 h of the extended end
    _evaluate(lw, "L1")

    assert len([t for t in holder_dms(lw) if "wiped" in t]) == 2
    assert _state("L1", f"ending-{_epoch(extended)}") == "sent"


def test_a_changed_candidate_set_reaches_ops_even_after_an_unknown_outcome_alert(lw):
    put_lease("L1", status="provisioning", outcome_unknown_at=iso(T0))
    _evaluate(lw, "L1")
    assert len(lw.alerts()) == 1 and "unknown" in lw.alerts()[0][1]

    sandbox_lease_store.set_fields("L1", {"orphan_candidates": ["isb-a", "isb-b"]})
    _evaluate(lw, "L1")

    assert len(lw.alerts()) == 2 and "isb-a" in lw.alerts()[1][1] and "isb-b" in lw.alerts()[1][1]

    sandbox_lease_store.set_fields("L1", {"orphan_candidates": ["isb-a", "isb-b", "isb-c"]})
    _evaluate(lw, "L1")

    assert len(lw.alerts()) == 3 and "isb-c" in lw.alerts()[2][1]
    _evaluate(lw, "L1")
    assert len(lw.alerts()) == 3


def test_an_unusable_holder_email_is_alerted_once_and_the_notice_is_cleared(lw):
    """M5: the resolver raises ValueError for an email it cannot use. That can never succeed on retry."""
    put_lease("L1", status="active", holder="   ", account_id="111122223333", expires_at=iso(T0 + timedelta(days=15)))

    _evaluate(lw, "L1")
    _evaluate(lw, "L1")

    assert holder_dms(lw) == []
    [(reason, detail)] = lw.alerts()  # once
    assert reason == "sandbox_notice_undeliverable" and "L1" in detail
    assert _state("L1", "ready") == "sent"
    assert "pending_notice" not in lease("L1")


# --- a notice that cannot be delivered is bounded, not retried forever (gap review B I-1, RG-1) --------------------


@contextmanager
def _real_ops_delivery(world, *, failing=()):
    """The REAL notifier over a recording Slack client: ``ops_channel`` C-OPS and admins U-BAD and U-OK, where the
    ids in ``failing`` raise on post (an admin who left). Yields what was posted as ``[(channel, text)]``.

    ``mock.patch`` contexts, not ``monkeypatch``: the world's own patch of ``_deliver_ops`` must be restored to the
    world's fake when this exits, not left behind by an undo that runs after the world has stopped."""
    config = {"ops_channel": "C-OPS", "admin_users": ["U-BAD", "U-OK"]}
    posted = []

    def post(*, channel, text):
        if channel in failing:
            raise RuntimeError("slack: channel_not_found")
        posted.append((channel, text))

    world.client.chat_postMessage.side_effect = post
    with (
        mock.patch("src.services.ops_notify.get_config_value", side_effect=lambda key, *a, **k: config[key]),
        mock.patch("src.services.ops_notify._deliver_ops", _REAL_DELIVER_OPS),
    ):
        yield posted


def _texts(posted, channel):
    return [text for destination, text in posted if destination == channel]


def test_a_partial_ops_delivery_is_sent_once_and_alerts_once_not_reposted_every_pass(lw):
    """One admin id can no longer be DMed, so ``notify_operators`` was False on every pass and the notice was
    claimed, re-posted to the channel and the working admin, and re-converged forever (every 15 minutes, for as
    long as the lease stays failed). Partial delivery counts as delivered, with one alert saying so."""
    from src.services import ops_notify

    put_lease("L1", status="failed", reserve=False, end_reason="pool_empty")

    with _real_ops_delivery(lw, failing={"U-BAD"}) as posted:
        for minutes in (0, 15, 30, 45):
            _evaluate(lw, "L1", now=lw.clock.now + timedelta(minutes=minutes))

    assert _state("L1", "ops_failed") == "sent"
    assert _texts(posted, "C-OPS").count(ops_notify.OPERATOR_MESSAGES["sandbox_provisioning_failed"]) == 1
    assert _texts(posted, "C-OPS").count(ops_notify.OPERATOR_MESSAGES["sandbox_notice_undeliverable"]) == 1
    assert "pending_notice" not in lease("L1")


def test_a_notice_nobody_can_receive_is_abandoned_after_six_attempts_with_one_alert(lw, monkeypatch):
    put_lease("L1", status="failed", reserve=False, end_reason="pool_empty")
    calls = []

    def nobody(client, *, reason, detail=None):
        calls.append(reason)
        return 0, 3

    monkeypatch.setattr("src.core.sandbox.notices.notify_operators_delivery", nobody)
    for attempt in range(1, 9):
        _evaluate(lw, "L1", now=lw.clock.now + timedelta(minutes=11 * attempt))

    record = lease("L1")["notices"]["ops_failed"]
    assert record["state"] == "abandoned" and record["attempts"] == 6
    assert calls.count("sandbox_provisioning_failed") == 6  # no seventh try
    assert calls.count("sandbox_notice_undeliverable") == 1
    assert "pending_notice" not in lease("L1")  # a settled terminal lease is no longer re-converged every pass


def test_a_holder_dm_that_never_goes_through_is_abandoned_after_six_attempts(lw):
    put_lease("L1", status="ended", reserve=False, end_reason="expired")
    lw.client.chat_postMessage.side_effect = RuntimeError("slack: account_inactive")

    for attempt in range(1, 9):
        _evaluate(lw, "L1", now=lw.clock.now + timedelta(minutes=11 * attempt))

    assert lease("L1")["notices"]["ended"]["state"] == "abandoned"
    assert lease("L1")["notices"]["ended"]["attempts"] == 6
    assert [reason for reason, _ in lw.alerts()] == ["sandbox_notice_undeliverable"]
    assert "pending_notice" not in lease("L1")
    assert sandbox_lease_store.leases_with_pending_notices()[0] == []


def test_an_abandoned_notice_is_never_claimed_again(lw):
    put_lease("L1", status="ended", reserve=False, end_reason="expired")
    lw.client.chat_postMessage.side_effect = RuntimeError("slack down")
    for attempt in range(1, 7):
        _evaluate(lw, "L1", now=lw.clock.now + timedelta(minutes=11 * attempt))
    attempts_before = len(lw.client.chat_postMessage.call_args_list)

    _evaluate(lw, "L1", now=lw.clock.now + timedelta(days=2))

    assert len(lw.client.chat_postMessage.call_args_list) == attempts_before
