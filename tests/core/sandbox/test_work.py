"""The sandbox work queue's routing and enqueue helpers (Plan 2, Task 1b; spec G1/G2/H1).

Real moto SQS FIFO queues are used where the behaviour under test IS SQS's (the 5-minute
deduplication window, one message per dedup id); a recording fake client where only the
request shape matters. `forward_if_assigned` takes the SQS *record* the consumer was
handed, because the group a message arrived on is delivery metadata
(`attributes.MessageGroupId`), not part of the body.
"""

import json
from unittest.mock import MagicMock

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from src.core.errors import CoreError, Transient
from src.core.sandbox import work

QUEUE_NAME = "cloud-access-bot-sandbox-work.fifo"


@pytest.fixture(autouse=True)
def _fresh_client():
    work.reset_sqs_client()
    yield
    work.reset_sqs_client()


@pytest.fixture
def enabled(monkeypatch):
    monkeypatch.setenv("SANDBOX_WORK_QUEUE_URL", "https://sqs.us-east-1.amazonaws.com/111122223333/" + QUEUE_NAME)
    monkeypatch.setenv("SANDBOX_WORK_QUEUE_ENABLED", "true")


@pytest.fixture
def real_queue(monkeypatch):
    with mock_aws():
        client = boto3.client("sqs", region_name="us-east-1")
        url = client.create_queue(
            QueueName=QUEUE_NAME, Attributes={"FifoQueue": "true", "ContentBasedDeduplication": "false"}
        )["QueueUrl"]
        monkeypatch.setenv("SANDBOX_WORK_QUEUE_URL", url)
        monkeypatch.setenv("SANDBOX_WORK_QUEUE_ENABLED", "true")
        yield client, url


def _drain(client, url):
    out = []
    while True:
        response = client.receive_message(
            QueueUrl=url, MaxNumberOfMessages=10, AttributeNames=["All"], VisibilityTimeout=0
        )
        batch = response.get("Messages", [])
        if not batch:
            return out
        for message in batch:
            client.delete_message(QueueUrl=url, ReceiptHandle=message["ReceiptHandle"])
        out += batch


def _record(group, action="converge_lease", payload=None):
    return {
        "messageId": "m-1",
        "body": json.dumps({"action": action, "payload": payload if payload is not None else {"lease_id": "L1"}}),
        "attributes": {"MessageGroupId": group},
    }


# --- group_for_lease -------------------------------------------------------


def test_group_for_lease_is_the_lease_group_until_an_account_is_assigned():
    assert work.group_for_lease({"lease_id": "L1"}) == "lease#L1"
    assert work.group_for_lease({"lease_id": "L1", "account_id": None}) == "lease#L1"
    assert work.group_for_lease({"lease_id": "L1", "account_id": ""}) == "lease#L1"


def test_group_for_lease_is_the_account_group_once_the_lease_has_an_account():
    assert work.group_for_lease({"lease_id": "L1", "account_id": "111122223333"}) == "account#111122223333"


def test_group_for_lease_refuses_a_lease_with_no_identity():
    with pytest.raises(ValueError):
        work.group_for_lease({})


# --- gating ----------------------------------------------------------------


@pytest.mark.parametrize("value", [None, "", "false", "True", "TRUE", "1", "yes", " true"])
def test_enqueue_raises_queue_disabled_unless_the_env_is_exactly_true(monkeypatch, value):
    monkeypatch.setenv("SANDBOX_WORK_QUEUE_URL", "https://example/q.fifo")
    if value is None:
        monkeypatch.delenv("SANDBOX_WORK_QUEUE_ENABLED", raising=False)
    else:
        monkeypatch.setenv("SANDBOX_WORK_QUEUE_ENABLED", value)
    client = MagicMock()

    with pytest.raises(work.QueueDisabled):
        work.enqueue("converge_lease", {"lease_id": "L1"}, group="lease#L1", sqs_client=client)

    client.send_message.assert_not_called()


def test_queue_disabled_is_a_core_error_and_not_transient():
    """A caller catches QueueDisabled to fall back inline; it must never be mistaken for a retryable failure."""
    assert issubclass(work.QueueDisabled, CoreError)
    assert not issubclass(work.QueueDisabled, Transient)


def test_enabled_without_a_queue_url_fails_fast(monkeypatch):
    monkeypatch.setenv("SANDBOX_WORK_QUEUE_ENABLED", "true")
    monkeypatch.delenv("SANDBOX_WORK_QUEUE_URL", raising=False)

    with pytest.raises(RuntimeError, match="SANDBOX_WORK_QUEUE_URL"):
        work.enqueue("converge_lease", {}, group="lease#L1", sqs_client=MagicMock())


# --- enqueue ---------------------------------------------------------------


def test_enqueue_sends_the_body_group_and_dedup_id(enabled):
    client = MagicMock()

    work.enqueue("converge_lease", {"lease_id": "L1", "n": 2}, group="account#1", sqs_client=client, now=1_000_000.0)

    (call,) = client.send_message.call_args_list
    kwargs = call.kwargs
    assert kwargs["QueueUrl"].endswith(QUEUE_NAME)
    assert kwargs["MessageGroupId"] == "account#1"
    assert json.loads(kwargs["MessageBody"]) == {"action": "converge_lease", "payload": {"lease_id": "L1", "n": 2}}
    assert kwargs["MessageDeduplicationId"] == work.dedup_id(
        "account#1", "converge_lease", {"lease_id": "L1", "n": 2}, now=1_000_000.0
    )


def test_dedup_id_is_a_sha256_hex_digest_and_fits_the_sqs_limit():
    value = work.dedup_id("account#1", "a", {"x": 1}, now=0.0)

    assert len(value) == 64
    int(value, 16)


def test_dedup_id_is_stable_within_a_five_minute_bucket_and_changes_across_it():
    start = (1_700_000_100 // 300) * 300
    first = work.dedup_id("account#1", "a", {"x": 1}, now=start)

    assert work.dedup_id("account#1", "a", {"x": 1}, now=start + 299.9) == first
    assert work.dedup_id("account#1", "a", {"x": 1}, now=start + 300) != first


def test_dedup_id_differs_across_group_action_and_payload():
    ids = {
        work.dedup_id("account#1", "a", {"x": 1}, now=0.0),
        work.dedup_id("account#2", "a", {"x": 1}, now=0.0),
        work.dedup_id("account#1", "b", {"x": 1}, now=0.0),
        work.dedup_id("account#1", "a", {"x": 2}, now=0.0),
    }

    assert len(ids) == 4


def test_dedup_id_ignores_payload_key_order():
    one = work.dedup_id("g", "a", {"x": 1, "y": [1, 2]}, now=0.0)
    two = work.dedup_id("g", "a", {"y": [1, 2], "x": 1}, now=0.0)

    assert one == two


def test_dedup_id_parts_cannot_be_shifted_across_the_boundaries():
    """`group + action` plain concatenation would equate these two; the delimiter must not."""
    assert work.dedup_id("ab", "c", {}, now=0.0) != work.dedup_id("a", "bc", {}, now=0.0)


def test_enqueue_deduplicates_a_repeat_within_the_window_on_a_real_fifo_queue(real_queue):
    client, url = real_queue

    work.enqueue("converge_lease", {"lease_id": "L1"}, group="lease#L1", now=1_000_000.0)
    work.enqueue("converge_lease", {"lease_id": "L1"}, group="lease#L1", now=1_000_010.0)
    work.enqueue("converge_lease", {"lease_id": "L2"}, group="lease#L1", now=1_000_010.0)

    messages = _drain(client, url)
    assert sorted(json.loads(m["Body"])["payload"]["lease_id"] for m in messages) == ["L1", "L2"]
    assert {m["Attributes"]["MessageGroupId"] for m in messages} == {"lease#L1"}


@pytest.mark.parametrize(
    "error",
    [
        ClientError({"Error": {"Code": "ServiceUnavailable", "Message": "x"}}, "SendMessage"),
        ClientError({"Error": {"Code": "AccessDenied", "Message": "x"}}, "SendMessage"),
    ],
)
def test_an_sqs_failure_is_a_retryable_transient_with_its_cause(enabled, error):
    client = MagicMock()
    client.send_message.side_effect = error

    with pytest.raises(Transient) as raised:
        work.enqueue("converge_lease", {"lease_id": "L1"}, group="lease#L1", sqs_client=client)

    assert raised.value.reason_code == "sandbox_work_enqueue_failed"
    assert raised.value.__cause__ is error


def test_an_unserialisable_payload_is_a_programming_error_not_a_swallowed_drop(enabled):
    client = MagicMock()

    with pytest.raises(TypeError):
        work.enqueue("converge_lease", {"when": object()}, group="lease#L1", sqs_client=client)

    client.send_message.assert_not_called()


def test_enqueue_refuses_an_empty_action_or_group(enabled):
    client = MagicMock()

    with pytest.raises(ValueError):
        work.enqueue("", {}, group="lease#L1", sqs_client=client)
    with pytest.raises(ValueError):
        work.enqueue("a", {}, group="", sqs_client=client)


def test_the_default_client_is_a_boto3_sqs_client_created_lazily(enabled, monkeypatch):
    made = []

    def fake_client(service, **kwargs):
        made.append(service)
        return MagicMock()

    monkeypatch.setattr(work.boto3, "client", fake_client)

    work.enqueue("a", {}, group="lease#L1")
    work.enqueue("a", {"n": 1}, group="lease#L1")

    assert made == ["sqs"]


# --- forward_if_assigned ---------------------------------------------------


def test_forward_re_enqueues_to_the_account_group_and_returns_true(enabled):
    client = MagicMock()
    lease = {"lease_id": "L1", "account_id": "111122223333"}

    forwarded = work.forward_if_assigned(_record("lease#L1"), lease, sqs_client=client, now=1_000_000.0)

    assert forwarded is True
    (call,) = client.send_message.call_args_list
    assert call.kwargs["MessageGroupId"] == "account#111122223333"
    assert json.loads(call.kwargs["MessageBody"]) == {"action": "converge_lease", "payload": {"lease_id": "L1"}}


def test_forward_leaves_a_lease_that_has_no_account_alone(enabled):
    client = MagicMock()

    forwarded = work.forward_if_assigned(_record("lease#L1"), {"lease_id": "L1"}, sqs_client=client)

    assert forwarded is False
    client.send_message.assert_not_called()


def test_forward_ignores_a_message_that_is_already_in_an_account_group(enabled):
    client = MagicMock()
    lease = {"lease_id": "L1", "account_id": "111122223333"}

    forwarded = work.forward_if_assigned(_record("account#111122223333"), lease, sqs_client=client)

    assert forwarded is False
    client.send_message.assert_not_called()


def test_forward_refuses_a_lease_that_is_not_the_one_the_group_names(enabled):
    """A mismatch means the handler re-read the wrong lease; forwarding would move another lease's work."""
    with pytest.raises(ValueError):
        work.forward_if_assigned(
            _record("lease#L1"), {"lease_id": "L2", "account_id": "111122223333"}, sqs_client=MagicMock()
        )


def test_forward_collapses_a_repeat_inside_one_dedup_window(real_queue):
    client, url = real_queue
    lease = {"lease_id": "L1", "account_id": "111122223333"}

    assert work.forward_if_assigned(_record("lease#L1"), lease, now=1_000_000.0) is True
    assert work.forward_if_assigned(_record("lease#L1"), lease, now=1_000_030.0) is True

    messages = _drain(client, url)
    assert len(messages) == 1
    assert messages[0]["Attributes"]["MessageGroupId"] == "account#111122223333"


def test_forward_propagates_a_queue_failure_so_the_caller_redelivers(enabled):
    client = MagicMock()
    client.send_message.side_effect = ClientError({"Error": {"Code": "Throttling", "Message": "x"}}, "SendMessage")

    with pytest.raises(Transient):
        work.forward_if_assigned(_record("lease#L1"), {"lease_id": "L1", "account_id": "1"}, sqs_client=client)


def test_forward_reads_the_group_from_delivery_metadata_and_not_the_body(enabled):
    client = MagicMock()
    record = _record("account#1")
    body = json.loads(record["body"])
    body["group"] = "lease#L1"  # a body field naming a lease group must be ignored
    record["body"] = json.dumps(body)

    assert work.forward_if_assigned(record, {"lease_id": "L1", "account_id": "1"}, sqs_client=client) is False


# --- forwarding is NOT gated by the producer switch (review I-1) -------------
#
# A record in the consumer's hand proves the event source mapping exists and the queue is live. The revoke
# `live` alias is CodeDeploy-owned, so right after the flip apply (or after a rollback of revoke to a pre-flip
# version) the live consumer can carry SANDBOX_WORK_QUEUE_ENABLED="false". Forwarding must still work there:
# the alternative is the handler running the lease's work inline in the `lease#` group beside `account#`
# work (the two-writer state H1 forbids), or dead-lettering it.


@pytest.mark.parametrize("value", [None, "false", ""])
def test_forward_works_while_the_producer_switch_is_off(monkeypatch, value):
    monkeypatch.setenv("SANDBOX_WORK_QUEUE_URL", "https://example/" + QUEUE_NAME)
    if value is None:
        monkeypatch.delenv("SANDBOX_WORK_QUEUE_ENABLED", raising=False)
    else:
        monkeypatch.setenv("SANDBOX_WORK_QUEUE_ENABLED", value)
    client = MagicMock()

    forwarded = work.forward_if_assigned(
        _record("lease#L1"), {"lease_id": "L1", "account_id": "111122223333"}, sqs_client=client, now=1_000_000.0
    )

    assert forwarded is True
    (call,) = client.send_message.call_args_list
    assert call.kwargs["MessageGroupId"] == "account#111122223333"


def test_forward_still_needs_the_queue_url(monkeypatch):
    monkeypatch.delenv("SANDBOX_WORK_QUEUE_URL", raising=False)
    monkeypatch.setenv("SANDBOX_WORK_QUEUE_ENABLED", "false")

    with pytest.raises(RuntimeError, match="SANDBOX_WORK_QUEUE_URL"):
        work.forward_if_assigned(_record("lease#L1"), {"lease_id": "L1", "account_id": "1"}, sqs_client=MagicMock())


def test_forward_does_not_raise_queue_disabled_but_enqueue_still_does(monkeypatch):
    monkeypatch.setenv("SANDBOX_WORK_QUEUE_URL", "https://example/" + QUEUE_NAME)
    monkeypatch.setenv("SANDBOX_WORK_QUEUE_ENABLED", "false")
    client = MagicMock()

    work.forward_if_assigned(_record("lease#L1"), {"lease_id": "L1", "account_id": "1"}, sqs_client=client)
    with pytest.raises(work.QueueDisabled):
        work.enqueue("converge_lease", {"lease_id": "L1"}, group="account#1", sqs_client=client)

    assert client.send_message.call_count == 1


def test_forward_failure_is_still_a_transient_with_the_switch_off(monkeypatch):
    monkeypatch.setenv("SANDBOX_WORK_QUEUE_URL", "https://example/" + QUEUE_NAME)
    monkeypatch.delenv("SANDBOX_WORK_QUEUE_ENABLED", raising=False)
    client = MagicMock()
    client.send_message.side_effect = ClientError({"Error": {"Code": "Throttling", "Message": "x"}}, "SendMessage")

    with pytest.raises(Transient):
        work.forward_if_assigned(_record("lease#L1"), {"lease_id": "L1", "account_id": "1"}, sqs_client=client)


def test_a_redelivery_after_the_visibility_timeout_forwards_a_second_copy_so_handlers_must_be_idempotent(real_queue):
    """Real redelivery waits the 1800 s visibility timeout, which always crosses a 300 s dedup bucket."""
    client, url = real_queue
    lease = {"lease_id": "L1", "account_id": "111122223333"}

    work.forward_if_assigned(_record("lease#L1"), lease, now=1_000_000.0)
    work.forward_if_assigned(_record("lease#L1"), lease, now=1_000_000.0 + 1800)

    assert len(_drain(client, url)) == 2
