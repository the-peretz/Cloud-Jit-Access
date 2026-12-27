"""API-side caller budget and the approve path's recovery after a bounded
worker invoke (F5, brief Steps 2 and 4).

The approve engine is driven through the real grant seam and the real worker
handler; only boto3's lambda client is replaced, so the test exercises the
bounded invoke, the durable pre-grant safety metadata, and the existing
recovery path rather than a monkeypatched seam.
"""

import json
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ReadTimeoutError

from src import app_grant_worker
from src.api import handler as api_handler
from src.security.request_budget import caller_budget, current_budget
from src.services import grant_execution
from src.services.grant_execution import GrantWorkerBudgetExhausted
from tests.core.test_approvals_provider_disabled_e2e import (
    _approve,
    _expect_create,
    _row,
    e2e,  # noqa: F401  (fixture re-export: it lives beside the engine tests)
)

AWS_GOV_ON = pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)

REAL_INVOKE = grant_execution.invoke_grant_worker


class _FakeClock:
    def __init__(self, now=10000.0):
        self.now = now

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class _Context:
    def __init__(self, millis):
        self._millis = millis

    def get_remaining_time_in_millis(self):
        return self._millis


@pytest.mark.parametrize("millis, expected", [(29000, 25.0), (8000, 8.0)])
def test_the_api_entry_installs_the_capped_lambda_budget_for_the_http_path(monkeypatch, millis, expected):
    seen = {}

    def http_handler(event, context):
        seen["remaining"] = current_budget().remaining()
        return {"statusCode": 200}

    monkeypatch.setattr(api_handler, "http_handler", http_handler)
    api_handler.lambda_handler({"requestContext": {}}, _Context(millis))

    assert seen["remaining"] == pytest.approx(expected, abs=0.05)
    assert current_budget() is None


def test_the_api_budget_is_reset_when_the_http_path_raises(monkeypatch):
    def http_handler(event, context):
        raise RuntimeError("adapter failure")

    monkeypatch.setattr(api_handler, "http_handler", http_handler)
    with pytest.raises(RuntimeError):
        api_handler.lambda_handler({"requestContext": {}}, _Context(29000))
    assert current_budget() is None


@AWS_GOV_ON
def test_a_worker_call_that_loses_its_answer_keeps_the_processing_attempt_and_grants_once(e2e, monkeypatch):  # noqa: F811
    _expect_create(e2e["stubber"])
    clock = _FakeClock()
    lambda_client = MagicMock()
    invocations = []

    def invoke(**kwargs):
        invocations.append(kwargs)
        # The real worker runs and creates the assignment; the answer is then
        # lost after the caller's budget has been spent.
        app_grant_worker.lambda_handler(json.loads(kwargs["Payload"]), None)
        clock.advance(30.0)
        raise ReadTimeoutError(endpoint_url="https://lambda")

    lambda_client.invoke.side_effect = invoke
    monkeypatch.setattr(grant_execution, "invoke_grant_worker", REAL_INVOKE)
    with patch("src.services.grant_execution.boto3.client", return_value=lambda_client):
        with caller_budget(25.0, clock=clock):
            _approve(e2e)

    row = _row(e2e)
    assert row.status == "processing"
    assert row.processing_attempt_id
    assert row.scheduler_arn and row.scheduler_name
    assert row.grant_started_at
    assert len(invocations) == 1
    e2e["stubber"].assert_no_pending_responses()
    assert e2e["presenter"].statuses[-1].status == "processing"


@AWS_GOV_ON
def test_a_refused_invoke_sends_nothing_and_leaves_the_durable_state_for_recovery(e2e, monkeypatch):  # noqa: F811
    lambda_client = MagicMock()
    monkeypatch.setattr(grant_execution, "invoke_grant_worker", REAL_INVOKE)
    with patch("src.services.grant_execution.boto3.client", return_value=lambda_client):
        with caller_budget(4.0, clock=_FakeClock()):
            _approve(e2e)

    lambda_client.invoke.assert_not_called()
    row = _row(e2e)
    assert row.status == "processing"
    assert row.scheduler_arn and row.scheduler_name
    assert e2e["presenter"].statuses[-1].status == "processing"
    assert issubclass(GrantWorkerBudgetExhausted, grant_execution.GrantWorkerUnavailable)


def test_the_self_invoked_reconcile_branch_sees_the_capped_caller_budget(monkeypatch):
    import src.api.deps as deps
    import src.services.grant_reconciliation as reconciliation

    seen = {}

    def reconcile(event, client, *, owner_id, presenter_factory):
        seen["remaining"] = current_budget().remaining()
        return {"statusCode": 200}

    class Context(_Context):
        aws_request_id = "req-owner-1"

    monkeypatch.setattr(reconciliation, "handle_grant_reconciliation_event", reconcile)
    monkeypatch.setattr(deps, "get_slack_client", lambda: object())
    api_handler.lambda_handler({"action": "reconcile_grant"}, Context(29000))

    assert seen["remaining"] == pytest.approx(25.0, abs=0.05)
    assert current_budget() is None
