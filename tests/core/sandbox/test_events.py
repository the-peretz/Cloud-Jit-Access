"""ISB event ingestion: events are TRIGGERS ONLY (Plan 2 Task 6; spec R10, R12, G2, H1; rulings 10 and 15).

Records are handed to ``events.handle_event_batch`` exactly as the events queue's event source mapping would,
as EventBridge envelopes in the SQS body. The work queue is the real ``work.enqueue`` over a recording SQS fake
(``lease_world``), so a message that was sent is a message the consumer would receive.
"""

import json
from decimal import Decimal
from unittest.mock import MagicMock, patch

import pytest

from src.core.errors import Transient
from src.core.sandbox import events, lifecycle, work_hook
from src.services import dynamo, sandbox_lease_store
from tests.core.sandbox.lease_world import ALICE, lease, lease_world, put_lease, queued

HUB = "111122223333"
EVENTS_ARN = "arn:aws:sqs:us-east-1:444455556666:cloud-access-bot-sandbox-isb-events"
ISB_LEASE = "ISB-LEASE-1"
POOL = "999988887777"

LEASE_TYPES = (
    "LeaseApproved",
    "LeaseBudgetThresholdAlert",
    "LeaseDurationThresholdAlert",
    "LeaseFreezingThresholdAlert",
    "LeaseBudgetExceeded",
    "LeaseFrozen",
    "LeaseUnfrozen",
    "LeaseExpired",
    "LeaseTerminated",
    "LeaseProvisioningFailed",
)
ACCOUNT_ALERT_TYPES = ("AccountCleanupFailed", "AccountQuarantined", "AccountDriftDetected")
INERT_TYPES = ("AssignmentCreated", "AssignmentRemoved", "AccountCleanupSucceeded")


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    yield


@pytest.fixture
def lw(monkeypatch):
    with lease_world(monkeypatch) as world:
        world.config["isb_hub_account_id"] = HUB
        with patch("src.core.sandbox.events.get_config_value", side_effect=lambda key, *a, **k: world.config.get(key)):
            yield world


def _envelope(detail_type, detail, *, account=HUB, event_id="evt-1"):
    return {
        "version": "0",
        "id": event_id,
        "detail-type": detail_type,
        "source": "isb",
        "account": account,
        "time": "2026-10-25T12:00:00Z",
        "region": "us-east-1",
        "resources": [],
        "detail": detail,
    }


def _record(body, *, message_id="m-1"):
    return {
        "messageId": message_id,
        "eventSourceARN": EVENTS_ARN,
        "body": body if isinstance(body, str) else json.dumps(body),
    }


def _run(world, *records):
    return events.handle_event_batch(list(records), client=world.client)


def _failed(result):
    return [item["itemIdentifier"] for item in result]


def _seed_lease(lease_id="L1", **fields):
    return put_lease(lease_id, status=fields.pop("status", "active"), isb_lease_id=ISB_LEASE, **fields)


# --- the sender ----------------------------------------------------------------------------------------------


def test_an_event_from_a_foreign_account_is_acked_and_does_nothing(lw, caplog):
    _seed_lease()

    with caplog.at_level("WARNING"):
        result = _run(lw, _record(_envelope("LeaseFrozen", {"leaseId": ISB_LEASE}, account="000000000000")))

    assert result == []
    assert queued(lw) == []
    assert lw.alerts() == []
    assert "000000000000" not in caplog.text
    assert "foreign" in caplog.text.lower() or "unexpected" in caplog.text.lower()


def test_the_sender_is_checked_before_the_rest_of_the_envelope(lw):
    """A foreign sender's garbage is acked, not reported: a failure would dead-letter an attacker's junk."""
    result = _run(lw, _record({"account": "000000000000", "detail-type": 7, "detail": "not an object"}))

    assert result == []


def test_an_event_naming_no_account_is_malformed(lw):
    body = _envelope("LeaseFrozen", {"leaseId": ISB_LEASE})
    del body["account"]

    assert _failed(_run(lw, _record(body, message_id="m-9"))) == ["m-9"]


def test_an_unset_hub_account_reports_every_record_as_failed(lw):
    _seed_lease()
    del lw.config["isb_hub_account_id"]

    result = _run(lw, _record(_envelope("LeaseFrozen", {"leaseId": ISB_LEASE})))

    assert _failed(result) == ["m-1"]
    assert queued(lw) == []


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        ["111122223333"],
        {"id": HUB},
        True,
        None,
        "1111",
        "11112222333X",
        1111122223333,
        -111122223333,
        1.5,
        Decimal("111122223333.5"),
    ],
)
def test_an_unusable_hub_account_setting_reports_failure(lw, value):
    _seed_lease()
    lw.config["isb_hub_account_id"] = value

    assert _failed(_run(lw, _record(_envelope("LeaseFrozen", {"leaseId": ISB_LEASE})))) == ["m-1"]
    assert queued(lw) == []


@pytest.mark.parametrize("stored", [HUB, 111122223333, Decimal(HUB), f" {HUB} "])
def test_the_hub_account_survives_the_config_tables_own_round_trip(lw, stored):
    """``get_config_value`` json-decodes any stored string, so a 12-digit id written the normal way comes back an
    INT (and a DynamoDB number is a Decimal). Goes through the REAL reader over a stub table, not a dict."""
    _seed_lease("L1")
    table = MagicMock()
    table.get_item.return_value = {"Item": {"config_key": "isb_hub_account_id", "config_value": stored}}
    resource = MagicMock()
    resource.Table.return_value = table

    with patch(
        "src.core.sandbox.events.get_config_value",
        wraps=lambda key, **kw: dynamo.get_config_value(key, dynamodb_resource=resource),
    ):
        result = _run(lw, _record(_envelope("LeaseFrozen", {"leaseId": ISB_LEASE})))

    assert result == []
    assert len(queued(lw)) == 1


def test_a_leading_zero_hub_account_survives_as_the_raw_string(lw):
    """json.loads('012345678901') raises, so the reader returns the raw string: that case never hits the int path."""
    _seed_lease("L1")
    lw.config["isb_hub_account_id"] = "012345678901"

    assert _run(lw, _record(_envelope("LeaseFrozen", {"leaseId": ISB_LEASE}, account="012345678901"))) == []
    assert len(queued(lw)) == 1


def _through_the_real_config_reader(stored):
    """``events.get_config_value`` wired to the REAL ``dynamo.get_config_value`` over a stub table holding ``stored``."""
    table = MagicMock()
    table.get_item.return_value = {"Item": {"config_key": "isb_hub_account_id", "config_value": stored}}
    resource = MagicMock()
    resource.Table.return_value = table
    return patch(
        "src.core.sandbox.events.get_config_value",
        wraps=lambda key, **kw: dynamo.get_config_value(key, dynamodb_resource=resource),
    )


@pytest.mark.parametrize("stored", ["1111", 1111, Decimal(1111), Decimal("99999999999")])
def test_a_short_numeric_hub_account_is_refused_through_the_real_reader(lw, stored):
    """R6-3 M1. The reader json-decodes the string ``"1111"`` to the int 1111; padding it back to ``000000001111``
    accepted a typo as a real id, after which every genuine event was acked as foreign with only a WARNING. A
    number below 12 digits is refused, loudly: every record fails."""
    _seed_lease("L1")

    with _through_the_real_config_reader(stored):
        result = _run(lw, _record(_envelope("LeaseFrozen", {"leaseId": ISB_LEASE}, account="000000001111")))

    assert _failed(result) == ["m-1"]
    assert queued(lw) == []


def test_a_quoted_twelve_digit_hub_account_with_leading_zeros_is_accepted_through_the_real_reader(lw):
    """``json.loads("000000001111")`` raises, so the reader returns the raw string: it never takes the int path."""
    _seed_lease("L1")

    with _through_the_real_config_reader("000000001111"):
        result = _run(lw, _record(_envelope("LeaseFrozen", {"leaseId": ISB_LEASE}, account="000000001111")))

    assert result == []
    assert len(queued(lw)) == 1


def test_an_unreadable_hub_account_setting_reports_failure(lw):
    with patch("src.core.sandbox.events.get_config_value", side_effect=RuntimeError("table throttled")):
        result = _run(lw, _record(_envelope("LeaseFrozen", {"leaseId": ISB_LEASE})))

    assert _failed(result) == ["m-1"]


def test_the_hub_account_is_read_once_per_batch(lw):
    _seed_lease()
    seen = []

    def lookup(key, *args, **kwargs):
        seen.append(key)
        return lw.config.get(key)

    with patch("src.core.sandbox.events.get_config_value", side_effect=lookup):
        _run(
            lw,
            *[
                _record(_envelope("LeaseFrozen", {"leaseId": ISB_LEASE}, event_id=f"e{i}"), message_id=f"m{i}")
                for i in range(3)
            ],
        )

    assert seen.count("isb_hub_account_id") == 1


# --- malformed bodies ----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        "not json at all",
        "[]",
        '"a string"',
        "null",
        "",
        json.dumps({"account": HUB}),
        json.dumps({"account": HUB, "detail-type": "LeaseFrozen"}),
        json.dumps({"account": HUB, "detail-type": "LeaseFrozen", "detail": "x"}),
        json.dumps({"account": HUB, "detail-type": "LeaseFrozen", "detail": ["x"]}),
        # An inert or unknown type is acked ONLY when it is a well-formed envelope: an unusable detail is poison.
        json.dumps({"account": HUB, "detail-type": "AssignmentCreated", "detail": "x"}),
        json.dumps({"account": HUB, "detail-type": "SomethingIsbAddedLater"}),
        json.dumps({"account": HUB, "detail-type": 7, "detail": {"leaseId": ISB_LEASE}}),
        json.dumps({"account": HUB, "detail": {"leaseId": ISB_LEASE}}),
        json.dumps({"account": 111122223333, "detail-type": "LeaseFrozen", "detail": {"leaseId": ISB_LEASE}}),
    ],
)
def test_a_malformed_body_is_reported_as_failed_so_it_reaches_the_dlq(lw, body):
    _seed_lease()

    assert _failed(_run(lw, _record(body, message_id="m-bad"))) == ["m-bad"]
    assert queued(lw) == []
    assert lw.alerts() == []


def test_a_record_with_no_body_is_reported_as_failed(lw):
    assert _failed(_run(lw, {"messageId": "m-nobody"})) == ["m-nobody"]


@pytest.mark.parametrize("detail", [{}, {"leaseId": ""}, {"leaseId": 7, "userEmail": None}, {"userEmail": "  "}])
def test_a_lease_event_with_no_usable_identifier_is_malformed(lw, detail):
    assert _failed(_run(lw, _record(_envelope("LeaseFrozen", detail)))) == ["m-1"]
    assert queued(lw) == []


# --- lease events: enqueue converge_lease, never run it ------------------------------------------------------


@pytest.mark.parametrize("detail_type", LEASE_TYPES)
def test_every_lease_event_enqueues_converge_lease_on_the_lease_group(lw, detail_type):
    _seed_lease("L1")

    result = _run(lw, _record(_envelope(detail_type, {"leaseId": ISB_LEASE}, event_id=f"evt-{detail_type}")))

    assert result == []
    [(action, payload, group)] = queued(lw)
    assert action == work_hook.CONVERGE_LEASE_ACTION == "sandbox_converge_lease"
    assert payload["lease_id"] == "L1"
    assert group == "lease#L1"


def test_a_lease_that_has_an_account_routes_to_the_account_group(lw):
    """H1: the group comes from group_for_lease of a consistent re-read, not a literal lease# string."""
    _seed_lease("L1", account_id=POOL)

    _run(lw, _record(_envelope("LeaseFrozen", {"leaseId": ISB_LEASE})))

    [(_action, _payload, group)] = queued(lw)
    assert group == f"account#{POOL}"


def test_the_event_is_never_run_inline(lw):
    _seed_lease("L1")

    with patch.object(lifecycle, "converge_lease", side_effect=AssertionError("converge ran inline (G2)")) as inline:
        result = _run(lw, _record(_envelope("LeaseFrozen", {"leaseId": ISB_LEASE})))

    assert result == []
    inline.assert_not_called()
    assert len(queued(lw)) == 1


def test_the_events_own_status_is_ignored_r10(lw):
    """A contradictory status in the event decides nothing: the row is untouched and the payload carries ids only."""
    _seed_lease("L1", status="active")
    before = lease("L1")
    detail = {
        "leaseId": ISB_LEASE,
        "status": "Terminated",
        "leaseStatus": "Expired",
        "awsAccountId": "000000000000",
        "expirationDate": "2001-01-01T00:00:00Z",
        "totalCostAccrued": 99999,
        "userEmail": ALICE,
    }

    _run(lw, _record(_envelope("LeaseExpired", detail, event_id="evt-contradiction")))

    assert lease("L1") == before
    [(action, payload, group)] = queued(lw)
    assert action == work_hook.CONVERGE_LEASE_ACTION  # the event's status cannot pick a different work action
    assert set(payload) == {"lease_id", "event_id"}
    assert payload == {"lease_id": "L1", "event_id": "evt-contradiction"}
    assert group == "lease#L1"
    assert "000000000000" not in json.dumps(queued(lw))
    assert "Terminated" not in json.dumps(queued(lw))


def test_the_event_id_keeps_two_distinct_events_from_collapsing_in_the_dedup_window(lw):
    """SQS FIFO drops a message whose deduplication id repeats inside 5 minutes: a Frozen event two minutes after
    an Approved one must still be delivered. The same event redelivered must collapse."""
    _seed_lease("L1")

    _run(lw, _record(_envelope("LeaseApproved", {"leaseId": ISB_LEASE}, event_id="evt-a"), message_id="a"))
    _run(lw, _record(_envelope("LeaseFrozen", {"leaseId": ISB_LEASE}, event_id="evt-b"), message_id="b"))
    _run(lw, _record(_envelope("LeaseFrozen", {"leaseId": ISB_LEASE}, event_id="evt-b"), message_id="b2"))

    ids = [call["MessageDeduplicationId"] for call in lw.sqs.sent]
    assert len(ids) == 3
    assert ids[0] != ids[1]
    assert ids[1] == ids[2]


def test_an_event_without_an_id_still_enqueues_with_the_lease_id_only(lw):
    _seed_lease("L1")
    body = _envelope("LeaseFrozen", {"leaseId": ISB_LEASE})
    del body["id"]

    assert _run(lw, _record(body)) == []
    [(_action, payload, _group)] = queued(lw)
    assert payload == {"lease_id": "L1"}


def test_a_terminal_lease_is_still_converged(lw):
    """A late LeaseExpired for a lease the bot already ended: converge_lease handles that, the event does not."""
    put_lease("L1", status="ended", isb_lease_id=ISB_LEASE, end_reason="expired", reserve=False)

    assert _run(lw, _record(_envelope("LeaseExpired", {"leaseId": ISB_LEASE}))) == []
    assert len(queued(lw)) == 1


# --- unknown lease: through the holder ------------------------------------------------------------------------


def test_an_unknown_isb_lease_resolves_through_the_holders_open_lease(lw):
    """LeaseApproved can beat the bot's own link of isb_lease_id: the holder's open lease is the trigger target."""
    put_lease("L7", status="provisioning")

    result = _run(lw, _record(_envelope("LeaseApproved", {"leaseId": "ISB-NOT-LINKED-YET", "userEmail": ALICE})))

    assert result == []
    [(action, payload, group)] = queued(lw)
    assert (action, payload["lease_id"], group) == ("sandbox_converge_lease", "L7", "lease#L7")


def test_the_holder_lookup_casefolds_the_email(lw):
    put_lease("L7", status="provisioning")

    _run(lw, _record(_envelope("LeaseApproved", {"userEmail": "  Alice@Example.COM "})))

    [(_action, payload, _group)] = queued(lw)
    assert payload["lease_id"] == "L7"


def test_a_known_lease_wins_over_the_holders_open_lease(lw):
    _seed_lease("L1", status="active")
    put_lease("L2", status="provisioning", holder="bob@example.com")

    _run(lw, _record(_envelope("LeaseFrozen", {"leaseId": ISB_LEASE, "userEmail": "bob@example.com"})))

    [(_action, payload, _group)] = queued(lw)
    assert payload["lease_id"] == "L1"


def test_an_unknown_lease_whose_holder_has_no_open_lease_is_acked_and_logged(lw, caplog):
    with caplog.at_level("INFO"):
        result = _run(lw, _record(_envelope("LeaseApproved", {"leaseId": "ISB-UNKNOWN", "userEmail": ALICE})))

    assert result == []
    assert queued(lw) == []
    assert "no lease" in caplog.text.lower()


def test_an_unknown_lease_with_no_email_is_acked_and_logged(lw):
    assert _run(lw, _record(_envelope("LeaseApproved", {"leaseId": "ISB-UNKNOWN"}))) == []
    assert queued(lw) == []


def test_an_index_hit_whose_lease_row_is_gone_is_acked(lw):
    _seed_lease("L1")
    with patch.object(sandbox_lease_store, "get_lease", return_value=None):
        assert _run(lw, _record(_envelope("LeaseFrozen", {"leaseId": ISB_LEASE}))) == []
    assert queued(lw) == []


# --- account events: alert ops ---------------------------------------------------------------------------------


@pytest.mark.parametrize("detail_type", ACCOUNT_ALERT_TYPES)
def test_an_account_event_alerts_ops_and_enqueues_nothing(lw, detail_type):
    result = _run(lw, _record(_envelope(detail_type, {"accountId": POOL, "reason": "ignored free text"})))

    assert result == []
    assert queued(lw) == []
    [(reason, detail)] = lw.alerts()
    assert reason == "sandbox_account_needs_admin"
    assert POOL in detail and detail_type in detail
    assert "ignored free text" not in detail  # no state beyond the identifiers (R10)


def test_an_account_event_without_an_account_id_still_alerts(lw):
    assert _run(lw, _record(_envelope("AccountQuarantined", {}))) == []

    [(reason, detail)] = lw.alerts()
    assert reason == "sandbox_account_needs_admin"
    assert "AccountQuarantined" in detail
    assert "unknown" in detail.lower()


def test_an_account_id_that_is_not_twelve_digits_is_not_echoed(lw):
    """The id goes into an admin DM: a malformed one is reported as unknown, never pasted."""
    _run(lw, _record(_envelope("AccountDriftDetected", {"accountId": "<!channel> click here"})))

    [(_reason, detail)] = lw.alerts()
    assert "channel" not in detail
    assert "unknown" in detail.lower()


def test_an_account_alert_that_a_destination_could_not_deliver_is_reported_as_failed(lw):
    """R6-1. ``notify_operators`` is False when ANY destination fails (the channel or one admin DM), not only when
    nobody was reached. Redelivery is kept anyway: nothing re-detects an account event, so the DLQ page is its only
    escalation; the cost is a working destination hearing it again until the DLQ."""
    with patch("src.core.sandbox.events.notify_operators", return_value=False):
        result = _run(lw, _record(_envelope("AccountCleanupFailed", {"accountId": POOL}), message_id="m-alert"))

    assert _failed(result) == ["m-alert"]


def test_an_account_alert_that_raises_is_reported_as_failed(lw):
    with patch("src.core.sandbox.events.notify_operators", side_effect=RuntimeError("slack down")):
        result = _run(lw, _record(_envelope("AccountCleanupFailed", {"accountId": POOL}), message_id="m-alert"))

    assert _failed(result) == ["m-alert"]


# --- types that trigger nothing ---------------------------------------------------------------------------------


@pytest.mark.parametrize("detail_type", [*INERT_TYPES, "SomethingIsbAddedLater"])
def test_a_well_formed_event_of_another_type_is_acked_and_does_nothing(lw, detail_type, caplog):
    _seed_lease("L1")

    with caplog.at_level("INFO"):
        result = _run(lw, _record(_envelope(detail_type, {"leaseId": ISB_LEASE, "accountId": POOL})))

    assert result == []
    assert queued(lw) == []
    assert lw.alerts() == []


# --- results: exceptions are failures, success is acked ----------------------------------------------------------


def test_a_disabled_work_queue_reports_the_event_as_failed(monkeypatch):
    """Not acked: the enqueue is the event's only job, and the mapping may not be on before the work queue is."""
    with lease_world(monkeypatch, queue_enabled=False) as world:
        world.config["isb_hub_account_id"] = HUB
        _seed_lease("L1")
        with patch("src.core.sandbox.events.get_config_value", side_effect=lambda key, *a, **k: world.config.get(key)):
            result = _run(world, _record(_envelope("LeaseFrozen", {"leaseId": ISB_LEASE})))

    assert _failed(result) == ["m-1"]


def test_an_sqs_enqueue_failure_is_reported_as_failed(lw):
    _seed_lease("L1")

    def broken(*args, **kwargs):
        raise Transient("sqs down", reason_code="sandbox_work_enqueue_failed")

    with patch.object(lw.sqs, "send_message", side_effect=broken):
        assert _failed(_run(lw, _record(_envelope("LeaseFrozen", {"leaseId": ISB_LEASE})))) == ["m-1"]


def test_an_unexpected_exception_is_reported_as_failed(lw):
    _seed_lease("L1")

    with patch.object(sandbox_lease_store, "lease_id_for_isb", side_effect=RuntimeError("index unreadable")):
        assert _failed(_run(lw, _record(_envelope("LeaseFrozen", {"leaseId": ISB_LEASE})))) == ["m-1"]


def test_no_registered_enqueuer_is_reported_as_failed(lw):
    _seed_lease("L1")
    previous = work_hook.registered()
    work_hook.register(None)
    try:
        assert _failed(_run(lw, _record(_envelope("LeaseFrozen", {"leaseId": ISB_LEASE})))) == ["m-1"]
    finally:
        work_hook.register(*previous)


def test_one_bad_record_does_not_stop_the_rest_of_the_batch(lw):
    _seed_lease("L1")
    good = _envelope("LeaseFrozen", {"leaseId": ISB_LEASE}, event_id="evt-good")

    result = _run(
        lw,
        _record(good, message_id="first"),
        _record("poison", message_id="middle"),
        _record(_envelope("LeaseFrozen", {"leaseId": ISB_LEASE}, event_id="evt-good-2"), message_id="last"),
    )

    assert _failed(result) == ["middle"]
    assert len(queued(lw)) == 2


def test_the_failure_log_names_the_message_and_the_exception_class_but_not_the_body(lw, caplog):
    secret = "tops3cret-body-content"

    with caplog.at_level("ERROR"):
        _run(lw, _record(secret, message_id="m-log"))

    assert "m-log" in caplog.text
    assert secret not in caplog.text


def test_an_empty_batch_has_no_failures(lw):
    assert events.handle_event_batch([], client=lw.client) == []
