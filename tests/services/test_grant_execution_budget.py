"""The grant-worker invoke bounded by the caller's remaining budget (F5).

The worker's own Lambda ceiling is 30 s, the boundary forwards with a 26 s read
ceiling, and the API caps its budget at 25 s. Without a caller budget the
seam keeps its original 35 s read timeout, which is pinned here so the
fallback cannot drift silently.
"""

import io
import json
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import IncompleteReadError, ReadTimeoutError

from src.security.request_budget import caller_budget
from src.services import grant_execution
from src.services.grant_execution import (
    GrantWorkerBudgetExhausted,
    GrantWorkerOutcomeUncertain,
    GrantWorkerUnavailable,
    grant_read_timeout,
    invoke_grant_worker,
)

FUNCTION = "gw"


class _FakeClock:
    def __init__(self, now=5000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture(autouse=True)
def _clean_state(monkeypatch):
    monkeypatch.setenv(grant_execution.GRANT_WORKER_FUNCTION_NAME_ENV, FUNCTION)
    grant_execution._client_cache.clear()
    yield
    grant_execution._client_cache.clear()


class _Payload:
    """A streaming body. ``chunks`` are returned in order; ``on_read`` runs
    before each read so a test can consume budget mid-stream."""

    def __init__(self, data: bytes, *, on_read=None, error=None):
        self._buffer = io.BytesIO(data)
        self._on_read = on_read
        self._error = error

    def read(self, amount=None):
        if self._on_read is not None:
            self._on_read()
        if self._error is not None:
            raise self._error
        return self._buffer.read(amount) if amount is not None else self._buffer.read()


def _response(payload: bytes, *, on_read=None, error=None):
    return {"StatusCode": 200, "Payload": _Payload(payload, on_read=on_read, error=error)}


def _ok_envelope(result=None):
    return json.dumps({"ok": True, "result": result or {"status": "success"}}).encode("utf-8")


def test_grant_read_timeout_derives_from_the_remaining_budget():
    assert grant_read_timeout(25.0) == pytest.approx(19.75)
    assert grant_read_timeout(8.0) == pytest.approx(2.75)


def test_grant_read_timeout_is_capped_at_the_worker_ceiling():
    assert grant_read_timeout(300.0) == 35.0


@pytest.mark.parametrize("remaining", [5.25, 5.0, 1.0, 0.0, -3.0])
def test_grant_read_timeout_refuses_when_nothing_useful_is_left(remaining):
    with pytest.raises(GrantWorkerBudgetExhausted):
        grant_read_timeout(remaining)


def test_budget_exhaustion_is_still_a_grant_worker_unavailable():
    assert issubclass(GrantWorkerBudgetExhausted, GrantWorkerUnavailable)
    assert issubclass(GrantWorkerOutcomeUncertain, GrantWorkerUnavailable)


def test_a_25_second_budget_builds_bounded_timeouts_and_one_attempt():
    clock = _FakeClock()
    client = MagicMock()
    client.invoke.return_value = _response(_ok_envelope())
    with patch("src.services.grant_execution.boto3.client", return_value=client) as factory:
        with caller_budget(25.0, clock=clock):
            invoke_grant_worker(grant_execution.GRANT_ACTION, "req-1", attempt_id="att-1")

    config = factory.call_args.kwargs["config"]
    assert config.connect_timeout == 1.0
    assert config.read_timeout == pytest.approx(19.7)  # 19.75 quantized down to 0.1 s
    assert config.retries["max_attempts"] == 0
    assert client.invoke.call_count == 1


def test_an_8_second_budget_builds_a_short_read_timeout():
    clock = _FakeClock()
    client = MagicMock()
    client.invoke.return_value = _response(_ok_envelope())
    with patch("src.services.grant_execution.boto3.client", return_value=client) as factory:
        with caller_budget(8.0, clock=clock):
            invoke_grant_worker(grant_execution.GRANT_ACTION, "req-1", attempt_id="att-1")

    assert factory.call_args.kwargs["config"].read_timeout == pytest.approx(2.7)


def test_a_context_below_the_minimum_is_refused_before_any_client_or_send():
    clock = _FakeClock()
    with patch("src.services.grant_execution.boto3.client") as factory:
        with caller_budget(4.0, clock=clock):
            with pytest.raises(GrantWorkerBudgetExhausted):
                invoke_grant_worker(grant_execution.GRANT_ACTION, "req-1", attempt_id="att-1")

    factory.assert_not_called()


def test_time_spent_before_the_invoke_shrinks_what_the_invoke_may_use():
    clock = _FakeClock()
    client = MagicMock()
    client.invoke.return_value = _response(_ok_envelope())
    with patch("src.services.grant_execution.boto3.client", return_value=client):
        with caller_budget(25.0, clock=clock):
            clock.advance(20.5)  # 4.5 s left: below the 5.25 s floor
            with pytest.raises(GrantWorkerBudgetExhausted):
                invoke_grant_worker(grant_execution.GRANT_ACTION, "req-1", attempt_id="att-1")

    client.invoke.assert_not_called()


def test_slow_client_construction_is_refused_before_sending():
    clock = _FakeClock()
    client = MagicMock()

    def slow_factory(*_args, **_kwargs):
        clock.advance(0.5)  # more than the 0.25 s construction allowance
        return client

    with patch("src.services.grant_execution.boto3.client", side_effect=slow_factory):
        with caller_budget(25.0, clock=clock):
            with pytest.raises(GrantWorkerBudgetExhausted):
                invoke_grant_worker(grant_execution.GRANT_ACTION, "req-1", attempt_id="att-1")

    client.invoke.assert_not_called()


def test_a_slow_payload_stream_ends_as_an_uncertain_outcome_and_stops_reading():
    clock = _FakeClock()
    client = MagicMock()
    reads = []

    def consume(_amount=None):
        reads.append(1)
        clock.advance(10.0)

    client.invoke.return_value = _response(_ok_envelope() * 10, on_read=consume)
    with patch("src.services.grant_execution.boto3.client", return_value=client):
        with caller_budget(25.0, clock=clock):
            with pytest.raises(GrantWorkerOutcomeUncertain):
                invoke_grant_worker(grant_execution.GRANT_ACTION, "req-1", attempt_id="att-1")

    assert len(reads) <= 3


def test_a_truncated_payload_stream_is_an_uncertain_outcome():
    client = MagicMock()
    client.invoke.return_value = _response(b"", error=IncompleteReadError(actual_bytes=3, expected_bytes=90))
    with patch("src.services.grant_execution.boto3.client", return_value=client):
        with caller_budget(25.0, clock=_FakeClock()):
            with pytest.raises(GrantWorkerOutcomeUncertain):
                invoke_grant_worker(grant_execution.GRANT_ACTION, "req-1", attempt_id="att-1")


def test_a_response_that_completes_after_the_deadline_is_an_uncertain_outcome():
    clock = _FakeClock()
    client = MagicMock()
    client.invoke.return_value = _response(_ok_envelope(), on_read=lambda *_: clock.advance(30.0))
    with patch("src.services.grant_execution.boto3.client", return_value=client):
        with caller_budget(25.0, clock=clock):
            with pytest.raises(GrantWorkerOutcomeUncertain):
                invoke_grant_worker(grant_execution.GRANT_ACTION, "req-1", attempt_id="att-1")


def test_a_read_timeout_after_sending_is_an_uncertain_outcome_not_a_refusal():
    client = MagicMock()
    client.invoke.side_effect = ReadTimeoutError(endpoint_url="https://lambda")
    with patch("src.services.grant_execution.boto3.client", return_value=client):
        with caller_budget(25.0, clock=_FakeClock()):
            with pytest.raises(GrantWorkerOutcomeUncertain):
                invoke_grant_worker(grant_execution.GRANT_ACTION, "req-1", attempt_id="att-1")


def test_sequential_invokes_share_one_budget_instead_of_each_claiming_a_fresh_one():
    clock = _FakeClock()
    client = MagicMock()
    calls = []

    def invoke(**_kwargs):
        calls.append(_kwargs)
        if len(calls) == 1:
            clock.advance(15.0)  # the first worker call uses 15 s of the 25 s budget
        return _response(_ok_envelope())

    client.invoke.side_effect = invoke
    with patch("src.services.grant_execution.boto3.client", return_value=client) as factory:
        with caller_budget(25.0, clock=clock):
            invoke_grant_worker(grant_execution.GRANT_ACTION, "req-1", attempt_id="att-1")
            invoke_grant_worker(grant_execution.CHECK_ACTION, "req-1", operation_id="op-1")

    first_read = factory.call_args_list[0].kwargs["config"].read_timeout
    second_read = factory.call_args_list[1].kwargs["config"].read_timeout
    assert first_read == pytest.approx(19.7)
    assert second_read == pytest.approx(4.7)  # (25 - 15) - 5.25 = 4.75, quantized down


def test_the_same_attempt_id_and_payload_are_sent_unchanged():
    clock = _FakeClock()
    client = MagicMock()
    client.invoke.return_value = _response(_ok_envelope())
    with patch("src.services.grant_execution.boto3.client", return_value=client):
        with caller_budget(25.0, clock=clock):
            invoke_grant_worker(grant_execution.GRANT_ACTION, "req-1", attempt_id="att-1")

    payload = json.loads(client.invoke.call_args.kwargs["Payload"])
    assert isinstance(payload.pop("deadline_ms"), int)  # additive field
    assert payload == {"action": grant_execution.GRANT_ACTION, "request_id": "req-1", "attempt_id": "att-1"}


def test_bounded_clients_are_cached_per_timeout_bucket():
    clock = _FakeClock()
    client = MagicMock()
    client.invoke.side_effect = lambda **_kwargs: _response(_ok_envelope())
    with patch("src.services.grant_execution.boto3.client", return_value=client) as factory:
        with caller_budget(25.0, clock=clock):
            invoke_grant_worker(grant_execution.GRANT_ACTION, "req-1", attempt_id="a")
            invoke_grant_worker(grant_execution.GRANT_ACTION, "req-2", attempt_id="b")

    assert factory.call_count == 1


def test_without_a_caller_budget_the_original_35_second_read_and_zero_retries_stay():
    client = MagicMock()
    client.invoke.return_value = _response(_ok_envelope())
    with patch("src.services.grant_execution.boto3.client", return_value=client) as factory:
        invoke_grant_worker(grant_execution.GRANT_ACTION, "req-1", attempt_id="a")

    config = factory.call_args.kwargs["config"]
    assert config.read_timeout == 35
    assert config.retries["max_attempts"] == 0


def test_the_revoke_invoke_keeps_its_config_and_timeout_under_a_caller_budget():
    clock = _FakeClock()
    client = MagicMock()
    client.invoke.return_value = _response(json.dumps({"result": {"success": True}}).encode("utf-8"))
    with patch("src.services.grant_execution.boto3.client", return_value=client) as factory:
        with caller_budget(8.0, clock=clock):
            with patch.dict("os.environ", {grant_execution.REVOKE_WORKER_FUNCTION_NAME_ENV: "rv"}):
                grant_execution._invoke_revoke_worker("req-1")

    assert factory.call_args.kwargs["config"] is grant_execution._INVOKE_CONFIG
    assert factory.call_args.kwargs["config"].read_timeout == 35
    assert factory.call_args.kwargs["config"].retries["max_attempts"] == 0
    assert client.invoke.call_args.kwargs["Qualifier"] == grant_execution.REVOKE_INVOKE_QUALIFIER
