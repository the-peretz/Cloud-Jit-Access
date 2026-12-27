"""The revoke Lambda routes the ISB events queue's records to ``events.handle_event_batch`` (Plan 2 Task 6).

Work and events never mix (ruling 10, P11): a record is one queue's only by its ``eventSourceARN``, never by what
its body says. The SQS batch is routed before anything reads ``action`` or ``request_id``.
"""

import json
import logging
from unittest.mock import MagicMock, patch

import pytest

from src import app_revoke
from src.core.sandbox import dispatch
from tests.core.sandbox.lease_world import ARN as WORK_ARN
from tests.core.sandbox.lease_world import lease_world, put_lease, queued

EVENTS_ARN = "arn:aws:sqs:us-east-1:444455556666:cloud-access-bot-sandbox-isb-events"
HUB = "111122223333"


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    yield


@pytest.fixture(autouse=True)
def _arns(monkeypatch):
    monkeypatch.setenv("SANDBOX_WORK_QUEUE_ARN", WORK_ARN)
    monkeypatch.setenv("SANDBOX_EVENTS_QUEUE_ARN", EVENTS_ARN)


def _work(message_id):
    return {
        "messageId": message_id,
        "eventSourceARN": WORK_ARN,
        "body": json.dumps({"action": dispatch.CONVERGE_ACCOUNT_ACTION, "payload": {"account_id": "1"}}),
        "attributes": {"MessageGroupId": "account#1"},
    }


def _event(message_id, *, arn=EVENTS_ARN, body=None):
    envelope = {
        "id": f"evt-{message_id}",
        "detail-type": "LeaseFrozen",
        "account": HUB,
        "detail": {"leaseId": "ISB-LEASE-1"},
    }
    return {"messageId": message_id, "eventSourceARN": arn, "body": json.dumps(body if body is not None else envelope)}


def _invoke(*records):
    return app_revoke.lambda_handler({"Records": list(records)}, None)


def test_event_records_go_to_the_event_handler_and_work_records_to_the_work_handler():
    seen_events, seen_work = [], []
    with (
        patch.object(
            app_revoke.events,
            "handle_event_batch",
            side_effect=lambda recs, *, client: seen_events.append([r["messageId"] for r in recs]) or [],
        ),
        patch.object(
            app_revoke.dispatch, "handle_work_record", side_effect=lambda rec, *, client: seen_work.append(rec)
        ),
        patch.object(app_revoke, "_get_slack_client", return_value=MagicMock()),
    ):
        result = _invoke(_work("w-1"), _event("e-1"), _work("w-2"), _event("e-2"))

    assert seen_events == [["e-1", "e-2"]]  # one batch call, in order
    assert [r["messageId"] for r in seen_work] == ["w-1", "w-2"]
    assert result == {"batchItemFailures": []}


def test_event_failures_are_merged_with_work_failures_as_batch_item_failures():
    from src.core.errors import Transient

    def handle(rec, *, client):
        if rec["messageId"] == "w-bad":
            raise Transient("sqs", reason_code="x")

    with (
        patch.object(app_revoke.events, "handle_event_batch", return_value=[{"itemIdentifier": "e-bad"}]),
        patch.object(app_revoke.dispatch, "handle_work_record", side_effect=handle),
        patch.object(app_revoke, "_get_slack_client", return_value=MagicMock()),
    ):
        result = _invoke(_work("w-ok"), _event("e-bad"), _work("w-bad"))

    assert result == {"batchItemFailures": [{"itemIdentifier": "w-bad"}, {"itemIdentifier": "e-bad"}]}


def test_an_events_record_whose_body_names_a_work_action_never_reaches_the_work_handler():
    """The queue it arrived on decides what it is: a poison body naming ``sandbox_converge_account`` is malformed
    to the event handler, never work."""
    poison = {"action": dispatch.CONVERGE_ACCOUNT_ACTION, "payload": {"account_id": "1"}}
    with (
        patch.object(app_revoke.dispatch, "handle_work_record") as work,
        patch("src.core.sandbox.accounts.converge_account") as converge,
        patch.object(app_revoke, "_get_slack_client", return_value=MagicMock()),
    ):
        result = _invoke(_event("e-poison", body=poison))

    work.assert_not_called()
    converge.assert_not_called()
    assert result == {"batchItemFailures": [{"itemIdentifier": "e-poison"}]}


def test_a_work_record_never_reaches_the_event_handler():
    with (
        patch.object(app_revoke.events, "handle_event_batch") as events,
        patch.object(app_revoke.dispatch, "handle_work_record"),
        patch.object(app_revoke, "_get_slack_client", return_value=MagicMock()),
    ):
        assert _invoke(_work("w-1")) == {"batchItemFailures": []}

    events.assert_not_called()


def test_a_record_from_an_unknown_queue_is_still_a_failure_item(caplog):
    with (
        patch.object(app_revoke.events, "handle_event_batch") as events,
        patch.object(app_revoke.dispatch, "handle_work_record") as work,
        patch.object(app_revoke, "_get_slack_client", return_value=MagicMock()),
        caplog.at_level(logging.ERROR),
    ):
        result = _invoke(_event("stranger", arn="arn:aws:sqs:us-east-1:1:other-queue"))

    events.assert_not_called()
    work.assert_not_called()
    assert result == {"batchItemFailures": [{"itemIdentifier": "stranger"}]}
    assert any("stranger" in message for message in caplog.messages)


def test_with_no_events_arn_configured_no_record_is_taken_for_an_event(monkeypatch):
    """An unset env must not make a record with no ``eventSourceARN`` match it (None == None)."""
    monkeypatch.delenv("SANDBOX_EVENTS_QUEUE_ARN")
    nameless = {"messageId": "nameless", "body": "{}"}
    with (
        patch.object(app_revoke.events, "handle_event_batch") as events,
        patch.object(app_revoke.dispatch, "handle_work_record") as work,
        patch.object(app_revoke, "_get_slack_client", return_value=MagicMock()),
    ):
        result = _invoke(_event("e-1"), nameless)

    events.assert_not_called()
    work.assert_not_called()
    assert result == {"batchItemFailures": [{"itemIdentifier": "e-1"}, {"itemIdentifier": "nameless"}]}


@pytest.mark.parametrize("action", [app_revoke.READINESS_ACTION, dispatch.CONVERGE_ACCOUNT_ACTION])
def test_an_sqs_batch_is_routed_before_the_action_key_is_read(action):
    """R6-3 M6. The invoke event carries an ``action`` that would be taken (the readiness probe) or refused (a work
    action, 400) if ``action`` were read first: the events batch must still reach the event handler, and neither
    legacy branch may run. Swapping the two checks in ``lambda_handler`` fails this."""
    with (
        patch.object(app_revoke.events, "handle_event_batch", return_value=[]) as events,
        patch.object(app_revoke, "readiness") as readiness,
        patch.object(app_revoke, "_get_slack_client", return_value=MagicMock()),
    ):
        result = app_revoke.lambda_handler({"action": action, "Records": [_event("e-1")]}, None)

    assert result == {"batchItemFailures": []}
    events.assert_called_once()
    readiness.assert_not_called()


def test_a_lease_event_through_the_handler_enqueues_converge_lease_end_to_end(monkeypatch):
    with lease_world(monkeypatch) as world:
        world.config["isb_hub_account_id"] = HUB
        put_lease("L1", status="active", isb_lease_id="ISB-LEASE-1")
        with (
            patch("src.core.sandbox.events.get_config_value", side_effect=lambda key, *a, **k: world.config.get(key)),
            patch.object(app_revoke, "_get_slack_client", return_value=world.client),
        ):
            result = _invoke(_event("e-1"))

        assert result == {"batchItemFailures": []}
        [(action, payload, group)] = queued(world)
        assert (action, payload["lease_id"], group) == ("sandbox_converge_lease", "L1", "lease#L1")


def test_a_poison_event_through_the_handler_is_a_failure_item_and_changes_nothing(monkeypatch):
    with lease_world(monkeypatch) as world:
        world.config["isb_hub_account_id"] = HUB
        with (
            patch("src.core.sandbox.events.get_config_value", side_effect=lambda key, *a, **k: world.config.get(key)),
            patch.object(app_revoke, "_get_slack_client", return_value=world.client),
        ):
            result = app_revoke.lambda_handler(
                {"Records": [{"messageId": "junk", "eventSourceARN": EVENTS_ARN, "body": "not json"}]}, None
            )

        assert result == {"batchItemFailures": [{"itemIdentifier": "junk"}]}
        assert queued(world) == []
