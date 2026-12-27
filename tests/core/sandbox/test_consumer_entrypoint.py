"""The revoke Lambda's work-queue consumer (Plan 2 Task 5b; rulings 10, 22, P11).

``lambda_handler`` reads ``Records`` BEFORE anything that reads ``request_id``; a record is ours only by its
``eventSourceARN``; a direct invoke naming a work action is refused; and consumption never looks at the
producer switch.
"""

import json
import logging
from unittest.mock import MagicMock, patch

import pytest

from src import app_revoke
from src.core.errors import Transient
from src.core.sandbox import dispatch, work, work_hook
from tests.core.sandbox.pool_world import PERMISSION_SET, POOL_ACCOUNT, assignment, converge_world

ARN = "arn:aws:sqs:us-east-1:111122223333:cloud-access-bot-sandbox-work.fifo"
OTHER_ARN = "arn:aws:sqs:us-east-1:111122223333:cloud-access-bot-sandbox-events.fifo"


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override tests/conftest.py's suite-wide "not a pool account" stub with a no-op."""
    yield


@pytest.fixture(autouse=True)
def _work_arn(monkeypatch):
    monkeypatch.setenv("SANDBOX_WORK_QUEUE_ARN", ARN)


def _record(message_id, *, arn=ARN, action=dispatch.CONVERGE_ACCOUNT_ACTION, payload=None, group=None):
    return {
        "messageId": message_id,
        "eventSourceARN": arn,
        "body": json.dumps({"action": action, "payload": payload if payload is not None else {"account_id": "1"}}),
        "attributes": {"MessageGroupId": group or "account#1"},
    }


def test_work_records_are_routed_by_event_source_arn():
    handled = []
    with (
        patch.object(app_revoke.dispatch, "handle_work_record", side_effect=lambda rec, *, client: handled.append(rec)),
        patch.object(app_revoke, "_get_slack_client", return_value=MagicMock()),
    ):
        result = app_revoke.lambda_handler(
            {"Records": [_record("ours-1"), _record("theirs", arn=OTHER_ARN), _record("ours-2")]}, None
        )

    assert [rec["messageId"] for rec in handled] == ["ours-1", "ours-2"]
    # Not ours (a body that merely names a work action does not make it ours): a failure item, never dropped.
    assert result == {"batchItemFailures": [{"itemIdentifier": "theirs"}]}


def test_a_record_from_another_source_is_logged_and_does_no_work(caplog):
    with (
        patch.object(app_revoke.dispatch, "handle_work_record") as handle,
        patch.object(app_revoke, "_get_slack_client", return_value=MagicMock()),
        caplog.at_level(logging.ERROR),
    ):
        result = app_revoke.lambda_handler({"Records": [_record("theirs", arn=OTHER_ARN)]}, None)

    handle.assert_not_called()
    assert result == {"batchItemFailures": [{"itemIdentifier": "theirs"}]}
    assert any("theirs" in message for message in caplog.messages)


def test_the_records_branch_runs_before_anything_reads_request_id():
    """A work record carries no ``request_id``/``account_id``: any later read would KeyError."""
    with (
        patch.object(app_revoke.dispatch, "handle_work_record"),
        patch.object(app_revoke, "_get_slack_client", return_value=MagicMock()),
    ):
        assert app_revoke.lambda_handler({"Records": [_record("m-1")]}, None) == {"batchItemFailures": []}


def test_only_a_transient_failure_becomes_a_batch_item_failure():
    def handle(rec, *, client):
        if rec["messageId"] == "retry-me":
            raise Transient("sqs down", reason_code="sandbox_work_enqueue_failed")

    with (
        patch.object(app_revoke.dispatch, "handle_work_record", side_effect=handle),
        patch.object(app_revoke, "_get_slack_client", return_value=MagicMock()),
    ):
        result = app_revoke.lambda_handler({"Records": [_record("a"), _record("retry-me"), _record("b")]}, None)

    assert result == {"batchItemFailures": [{"itemIdentifier": "retry-me"}]}


@pytest.mark.parametrize("action", sorted(dispatch.WORK_ACTIONS))
def test_work_action_from_direct_invoke_is_refused(action, caplog):
    event = {"action": action, "account_id": "1", "lease_id": "L1", "request_id": "r-1"}
    with (
        patch.object(app_revoke.dispatch, "handle_work_record") as handle,
        patch("src.core.sandbox.accounts.converge_account") as converge,
        patch("src.core.sandbox.retire.retire_marked_row") as marked,
        patch("src.core.sandbox.retire.retire_from_payload") as retire,
        patch.object(app_revoke, "get_access_request") as read,
        caplog.at_level(logging.ERROR),
    ):
        result = app_revoke.lambda_handler(event, None)

    assert result["statusCode"] == 400
    for mock in (handle, converge, marked, retire, read):
        mock.assert_not_called()
    assert any(action in message for message in caplog.messages)


def test_the_schedule_action_stays_a_direct_invoke():
    with (
        patch.object(app_revoke, "run_convergence", return_value={"accounts": 0}) as run,
        patch.object(app_revoke, "_get_slack_client", return_value=MagicMock()),
    ):
        result = app_revoke.lambda_handler({"action": "sandbox_idle_check"}, None)

    assert result == {"statusCode": 200, "result": {"accounts": 0}}
    run.assert_called_once()


def test_consumer_processes_and_forwards_while_producer_switch_is_off(monkeypatch):
    """The ``live`` alias can carry ``SANDBOX_WORK_QUEUE_ENABLED=false`` right after the flip apply: a record in
    hand proves the queue is live. Nothing on the consumption path may look at the switch."""
    from src.services import sandbox_lease_store

    with converge_world(monkeypatch, queue_enabled=False) as world:
        monkeypatch.setattr(work, "_sqs", world.sqs)
        world.lease("L1", status="frozen")
        world.provider.assignments[POOL_ACCOUNT] = [assignment("u-9", PERMISSION_SET)]
        world.config["sandbox_keep_permission_set_arns"] = ["arn:aws:sso:::permissionSet/ssoins-1/ps-ad0e1"]
        sandbox_lease_store._table().put_item(
            Item={"pk": "lease#L2", "kind": "lease", "lease_id": "L2", "status": "provisioning", "account_id": "5555"}
        )
        converge = _record(
            "m-1",
            action=dispatch.CONVERGE_ACCOUNT_ACTION,
            payload={"account_id": POOL_ACCOUNT},
            group=f"account#{POOL_ACCOUNT}",
        )
        forward = _record(
            "m-2",
            action=dispatch.CONVERGE_LEASE_ACTION,
            payload={"lease_id": "L2"},
            group="lease#L2",
        )

        def tripwire():
            raise AssertionError("the consumer read the producer switch")

        # The hook holds the ORIGINAL function object, so patching ``work.queue_enabled`` alone would not see a
        # read through ``work_hook.queue_enabled()``: trip both.
        enqueue, _enabled = work_hook.registered()
        work_hook.register(enqueue, tripwire)
        try:
            with (
                patch.object(app_revoke, "_get_slack_client", return_value=world.client),
                patch("src.core.sandbox.work.queue_enabled", side_effect=tripwire),
            ):
                result = app_revoke.lambda_handler({"Records": [converge, forward]}, None)
        finally:
            work_hook.register(enqueue, _enabled)

        assert result == {"batchItemFailures": []}
        assert world.provider.deleted == [(POOL_ACCOUNT, PERMISSION_SET, "USER", "u-9")]
        assert world.sqs.messages() == [(dispatch.CONVERGE_LEASE_ACTION, {"lease_id": "L2"}, "account#5555")]
