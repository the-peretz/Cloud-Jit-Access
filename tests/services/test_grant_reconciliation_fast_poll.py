"""Bounded in-invocation poll for AWS's first reconciliation check.

AWS IAM Identity Center CreateAccountAssignment is asynchronous:
DescribeAccountAssignmentCreationStatus usually needs 1-2s to flip from
IN_PROGRESS to SUCCEEDED, but generation 0's immediate self-invoke checks
~0.4s after create, so it almost always sees "pending" and falls back to a
60s scheduled retry (4-46s of scheduler jitter on top). This module covers
the bounded poll that lets a fast-but-not-instant AWS confirmation resolve
inline instead of waiting out that 60s+ delay.

Only claimed_generation == 1 (the first, immediate check) may poll -- every
later generation is already spaced out by the 60s schedule and behaves
exactly as before. Only cloud_provider == "aws" may poll -- every other
provider's pending path is untouched. Any exception during a re-check stops
the poll immediately and falls through to the existing pending/requeue path,
never raising.
"""

import contextlib
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.models.request import AccessRequest


def pending_request(cloud_provider="aws", generation=0):
    request = AccessRequest(
        request_id="req-1",
        user_email="user@example.com",
        slack_user_id="U_REQUESTER",
        account_id="100012345678",
        cloud_provider=cloud_provider,
        permission="AdminAccess",
        justification="Need access",
        status="grant_pending",
        created_at="2026-07-13T08:00:00+00:00",
        approver_id="U_ADMIN",
    )
    request.processing_attempt_id = "attempt-1"
    request.provider_operation_id = "task-1"
    request.provider_principal_id = "user-abc"
    request.provider_permission_id = "arn:ps"
    request.grant_started_at = "2026-07-13T08:01:00+00:00"
    request.granted_at = request.grant_started_at
    request.reconciliation_generation = generation
    return request


def event(generation=0):
    return {
        "action": "reconcile_grant",
        "request_id": "req-1",
        "generation": generation,
    }


@pytest.fixture
def stack():
    with contextlib.ExitStack() as s:
        yield s


def _enter_common(stack_, request, provider, *, sleep=None, monotonic_values=None, config=None):
    stack_.enter_context(
        patch(
            "src.services.grant_reconciliation._utc_now",
            return_value=datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc),
        )
    )
    stack_.enter_context(patch("src.services.grant_reconciliation.get_access_request", return_value=request))
    stack_.enter_context(patch("src.services.grant_reconciliation.get_provider", return_value=provider))
    stack_.enter_context(patch("src.services.grant_reconciliation.claim_grant_reconciliation", return_value=True))
    if sleep is not None:
        stack_.enter_context(patch("src.services.grant_reconciliation._sleep", sleep))
    if monotonic_values is not None:
        it = iter(monotonic_values)
        # Repeats the final value forever once exhausted, rather than
        # raising StopIteration -- a test only cares about the values up to
        # the point its assertions are decided, and an extra unconsumed
        # deadline-guard check (e.g. from a fix that adds one more
        # _monotonic() call per loop iteration) must not turn into an
        # unrelated test failure.
        last = {"value": None}

        def _next_monotonic():
            try:
                last["value"] = next(it)
            except StopIteration:
                pass
            return last["value"]

        stack_.enter_context(patch("src.services.grant_reconciliation._monotonic", side_effect=_next_monotonic))
    if config is not None:
        stack_.enter_context(
            patch(
                "src.services.grant_reconciliation.get_config_value",
                side_effect=lambda key: config.get(key),
            )
        )


def test_pending_then_success_within_poll_window_finalizes_inline(stack):
    """AWS confirms on the second in-invocation check -- no 60s schedule."""
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    provider = MagicMock()
    provider.check_role_assignment.side_effect = [
        {"status": "pending", "success": False, "operation_id": "task-1"},
        {"status": "success", "success": True, "operation_id": "task-1"},
    ]
    sleep = MagicMock()
    client = MagicMock()
    _enter_common(stack, request, provider, sleep=sleep, monotonic_values=[0.0, 1.0, 2.0, 3.0])
    stack.enter_context(patch("src.services.grant_reconciliation.transition_grant_pending_request", return_value=True))
    finalize = stack.enter_context(patch("src.core.approvals.finalize_approval"))

    result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-1")

    assert provider.check_role_assignment.call_count == 2
    sleep.assert_called_once()
    finalize.assert_called_once()
    assert result == {"statusCode": 200, "result": "granted"}


def test_pending_for_whole_window_falls_back_to_existing_schedule(stack):
    """The budget runs out before AWS confirms -- behaves exactly like today:
    one enqueue at the existing generation, claim released, 202 pending."""
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "pending",
        "success": False,
        "operation_id": "task-1",
    }
    sleep = MagicMock()
    client = MagicMock()
    # Budget of ~15s: monotonic exceeds the deadline quickly to keep the test
    # itself fast, regardless of the exact interval chosen.
    monotonic_values = [0.0] + [float(n) * 20 for n in range(1, 10)]
    _enter_common(stack, request, provider, sleep=sleep, monotonic_values=monotonic_values)
    enqueue = stack.enter_context(patch("src.services.grant_reconciliation.enqueue_grant_reconciliation"))
    release = stack.enter_context(
        patch("src.services.grant_reconciliation.release_grant_reconciliation_claim", return_value=True)
    )

    result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-1")

    enqueue.assert_called_once_with("req-1", expected_generation=1)
    release.assert_called_once()
    assert result == {"statusCode": 202, "result": "pending"}


def test_status_pending_then_unverified_never_spends_two_full_budgets(stack):
    """The status-check stage and the listing-check stage MUST share one
    deadline. A pending status that only resolves at the very end of the
    budget, followed by a listing check that starts unverified, must NOT get
    a second fresh 15s budget for the listing stage -- that would let one
    invocation spend up to 2x _FAST_POLL_TOTAL_SECONDS, which can exceed both
    the main (30s) and API (29s) Lambda timeouts once real call latency and
    the finalize tail are added on top.

    Uses a real fake clock (each _sleep call and each provider call advances
    it) rather than a canned monotonic() sequence, so this test would have
    caught a per-stage deadline bug that a canned-sequence test cannot: with
    two independent deadlines, this scenario finishes well within a single
    15s budget's worth of real elapsed time, whereas correct sharing must
    still fit inside ~15s total.
    """
    import src.services.grant_reconciliation as gr
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    provider = MagicMock()

    clock = {"t": 0.0}
    call_latency = 0.3  # a provider call itself takes real time too

    def fake_monotonic():
        return clock["t"]

    def fake_sleep(seconds):
        clock["t"] += seconds

    # Status stage: pending on every check until the clock is almost at the
    # single-budget deadline, then success -- exercising the "resolves near
    # the end of the window" edge instead of resolving immediately.
    status_calls = {"n": 0}

    def check_role_assignment(_operation_id):
        clock["t"] += call_latency
        status_calls["n"] += 1
        if clock["t"] >= 14.0:
            return {"status": "success", "success": True, "operation_id": "task-1"}
        return {"status": "pending", "success": False, "operation_id": "task-1"}

    provider.check_role_assignment.side_effect = check_role_assignment

    # Listing stage: never verifies -- if it got its own fresh budget it would
    # poll for another ~15s on top of the status stage's ~15s.
    def verify_role_assignment(**_kwargs):
        clock["t"] += call_latency
        return {"verified": False}

    provider.verify_role_assignment.side_effect = verify_role_assignment

    client = MagicMock()
    config = {"aws_verify_assignments": True, "admin_users": ["U_ADMIN"], "ops_channel": "C_OPS"}
    stack.enter_context(
        patch(
            "src.services.grant_reconciliation._utc_now",
            return_value=datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc),
        )
    )
    stack.enter_context(patch("src.services.grant_reconciliation.get_access_request", return_value=request))
    stack.enter_context(patch("src.services.grant_reconciliation.get_provider", return_value=provider))
    stack.enter_context(patch("src.services.grant_reconciliation.claim_grant_reconciliation", return_value=True))
    stack.enter_context(patch("src.services.grant_reconciliation._sleep", fake_sleep))
    stack.enter_context(patch("src.services.grant_reconciliation._monotonic", fake_monotonic))
    stack.enter_context(
        patch("src.services.grant_reconciliation.get_config_value", side_effect=lambda key: config.get(key))
    )
    enqueue = stack.enter_context(patch("src.services.grant_reconciliation.enqueue_grant_reconciliation"))
    stack.enter_context(
        patch("src.services.grant_reconciliation.release_grant_reconciliation_claim", return_value=True)
    )
    stack.enter_context(patch("src.services.grant_reconciliation.mark_grant_reconciliation_alerted", return_value=True))

    handle_grant_reconciliation_event(event(), client, owner_id="lambda-1")

    # The whole invocation -- both stages combined -- must fit inside one
    # fast-poll budget with only a small allowance for in-flight call latency,
    # never two stacked budgets (which would land near 30s).
    assert clock["t"] <= gr._FAST_POLL_TOTAL_SECONDS + 2.0, (
        f"fast poll spent {clock['t']}s across both stages -- deadline is not shared"
    )
    enqueue.assert_called_once_with("req-1", expected_generation=1)


def test_failure_on_first_check_never_polls(stack):
    """A definitive failure must behave exactly as today -- no sleep, no loop."""
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "failure",
        "success": False,
        "error": "AWS rejected the assignment: bad principal",
    }
    sleep = MagicMock()
    client = MagicMock()
    _enter_common(stack, request, provider, sleep=sleep, monotonic_values=[0.0, 1.0])
    stack.enter_context(patch("src.services.grant_reconciliation.transition_grant_pending_request", return_value=True))
    stack.enter_context(patch("src.services.grant_reconciliation._notify_ops", return_value=True))

    result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-1")

    provider.check_role_assignment.assert_called_once()
    sleep.assert_not_called()
    assert result == {"statusCode": 200, "result": "failed"}


def test_pending_then_failure_mid_poll_takes_failed_branch(stack):
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    provider = MagicMock()
    provider.check_role_assignment.side_effect = [
        {"status": "pending", "success": False, "operation_id": "task-1"},
        {"status": "failure", "success": False, "error": "AWS rejected the assignment: denied"},
    ]
    sleep = MagicMock()
    client = MagicMock()
    _enter_common(stack, request, provider, sleep=sleep, monotonic_values=[0.0, 1.0, 2.0])
    stack.enter_context(patch("src.services.grant_reconciliation.transition_grant_pending_request", return_value=True))
    stack.enter_context(patch("src.services.grant_reconciliation._notify_ops", return_value=True))

    result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-1")

    assert provider.check_role_assignment.call_count == 2
    assert result == {"statusCode": 200, "result": "failed"}


def test_exception_on_recheck_stops_polling_and_falls_back(stack):
    """An ambiguous exception during a re-check must stop the poll immediately
    -- never raise -- and fall through to the ordinary pending/requeue path."""
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    provider = MagicMock()
    provider.check_role_assignment.side_effect = [
        {"status": "pending", "success": False, "operation_id": "task-1"},
        RuntimeError("boom"),
    ]
    sleep = MagicMock()
    client = MagicMock()
    _enter_common(stack, request, provider, sleep=sleep, monotonic_values=[0.0, 1.0, 2.0])
    enqueue = stack.enter_context(patch("src.services.grant_reconciliation.enqueue_grant_reconciliation"))
    stack.enter_context(
        patch("src.services.grant_reconciliation.release_grant_reconciliation_claim", return_value=True)
    )

    result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-1")

    assert provider.check_role_assignment.call_count == 2
    enqueue.assert_called_once_with("req-1", expected_generation=1)
    assert result == {"statusCode": 202, "result": "pending"}


def test_non_aws_provider_never_polls(stack):
    """A non-AWS provider must behave byte-identical to today: no loop, no
    sleep, straight to the existing pending/requeue path on the first check."""
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request(cloud_provider="alicloud")
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "pending",
        "success": False,
        "operation_id": "task-1",
    }
    sleep = MagicMock()
    client = MagicMock()
    _enter_common(stack, request, provider, sleep=sleep, monotonic_values=[0.0])
    enqueue = stack.enter_context(patch("src.services.grant_reconciliation.enqueue_grant_reconciliation"))
    stack.enter_context(
        patch("src.services.grant_reconciliation.release_grant_reconciliation_claim", return_value=True)
    )

    result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-1")

    provider.check_role_assignment.assert_called_once()
    sleep.assert_not_called()
    enqueue.assert_called_once_with("req-1", expected_generation=1)
    assert result == {"statusCode": 202, "result": "pending"}


def test_later_generation_never_polls(stack):
    """Generation >= 2 (expected_generation >= 1) is already spaced out by the
    60s schedule -- it must not also get an in-invocation poll."""
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request(generation=1)
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "pending",
        "success": False,
        "operation_id": "task-1",
    }
    sleep = MagicMock()
    client = MagicMock()
    _enter_common(stack, request, provider, sleep=sleep, monotonic_values=[0.0])
    enqueue = stack.enter_context(patch("src.services.grant_reconciliation.enqueue_grant_reconciliation"))
    stack.enter_context(
        patch("src.services.grant_reconciliation.release_grant_reconciliation_claim", return_value=True)
    )

    result = handle_grant_reconciliation_event(event(generation=1), client, owner_id="lambda-1")

    provider.check_role_assignment.assert_called_once()
    sleep.assert_not_called()
    enqueue.assert_called_once_with("req-1", expected_generation=2)
    assert result == {"statusCode": 202, "result": "pending"}


def test_frozen_monotonic_clock_terminates_via_attempt_cap(stack):
    """A monotonic clock that never advances must not spin forever -- the
    attempt cap, not just the deadline, must bound the loop."""
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "pending",
        "success": False,
        "operation_id": "task-1",
    }
    sleep = MagicMock()
    client = MagicMock()
    stack.enter_context(
        patch(
            "src.services.grant_reconciliation._utc_now",
            return_value=datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc),
        )
    )
    stack.enter_context(patch("src.services.grant_reconciliation.get_access_request", return_value=request))
    stack.enter_context(patch("src.services.grant_reconciliation.get_provider", return_value=provider))
    stack.enter_context(patch("src.services.grant_reconciliation.claim_grant_reconciliation", return_value=True))
    stack.enter_context(patch("src.services.grant_reconciliation._sleep", sleep))
    stack.enter_context(patch("src.services.grant_reconciliation._monotonic", return_value=0.0))
    enqueue = stack.enter_context(patch("src.services.grant_reconciliation.enqueue_grant_reconciliation"))
    stack.enter_context(
        patch("src.services.grant_reconciliation.release_grant_reconciliation_claim", return_value=True)
    )

    result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-1")

    # Must terminate -- the exact call count is an implementation detail of the
    # attempt cap, but it must be finite and small.
    assert provider.check_role_assignment.call_count < 50
    enqueue.assert_called_once_with("req-1", expected_generation=1)
    assert result == {"statusCode": 202, "result": "pending"}


def test_listing_check_false_then_true_confirms_inline(stack):
    """aws_verify_assignments on: SUCCEEDED status followed by a listing
    check that initially says "not listed yet" must also get the bounded
    poll, re-verifying (not re-checking status) until it is listed or the
    budget runs out."""
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "success",
        "success": True,
        "operation_id": "task-1",
    }
    provider.verify_role_assignment.side_effect = [
        {"verified": False},
        {"verified": True},
    ]
    sleep = MagicMock()
    client = MagicMock()
    config = {"aws_verify_assignments": True, "admin_users": ["U_ADMIN"], "ops_channel": "C_OPS"}
    _enter_common(stack, request, provider, sleep=sleep, monotonic_values=[0.0, 1.0, 2.0, 3.0], config=config)
    stack.enter_context(patch("src.services.grant_reconciliation.transition_grant_pending_request", return_value=True))
    finalize = stack.enter_context(patch("src.core.approvals.finalize_approval"))

    result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-1")

    assert provider.check_role_assignment.call_count == 1
    assert provider.verify_role_assignment.call_count == 2
    finalize.assert_called_once()
    assert finalize.call_args.kwargs.get("verified") is True
    assert result == {"statusCode": 200, "result": "granted"}


def test_listing_check_false_then_ambiguous_still_requeues_never_finalizes(stack):
    """False -> None during the poll must NOT be treated as "resolved".

    verify_provider_assignment returns None for ANY ambiguous outcome --
    including a re-check that hit a ThrottlingException, since AWSProvider
    swallows its own exceptions and returns {"verified": None}. At baseline
    (fast poll disabled or ineligible) a False verification ALWAYS requeues;
    a poll iteration that happens to come back None must preserve that exact
    behavior, not silently upgrade into an inline finalize with
    verified=None. This is the bug I1 caught in review: `poll_verification
    is not False` treated None as "finished", ending the loop with
    verification=None, which skipped the `if verification is False:` requeue
    branch entirely and fell through to finalize_approval(verified=None).
    """
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "success",
        "success": True,
        "operation_id": "task-1",
    }
    # False (initial check), then None on every re-check thereafter -- an
    # ambiguous re-check must keep polling (never treated as "resolved"),
    # until the shared deadline runs out and the caller falls back to the
    # ordinary requeue path, exactly like a False that never turns True.
    provider.verify_role_assignment.side_effect = [{"verified": False}] + [{"verified": None}] * 20
    sleep = MagicMock()
    client = MagicMock()
    config = {"aws_verify_assignments": True, "admin_users": ["U_ADMIN"], "ops_channel": "C_OPS"}
    # monotonic() advances by less than a full interval each call so the
    # loop runs a couple of real iterations (exercising the None-keeps-
    # polling behavior) before exceeding the shared deadline -- keeps the
    # test fast without collapsing to zero iterations.
    monotonic_values = [0.0, 1.0, 2.0, 3.0, 20.0, 21.0, 22.0]
    _enter_common(stack, request, provider, sleep=sleep, monotonic_values=monotonic_values, config=config)
    enqueue = stack.enter_context(patch("src.services.grant_reconciliation.enqueue_grant_reconciliation"))
    stack.enter_context(
        patch("src.services.grant_reconciliation.release_grant_reconciliation_claim", return_value=True)
    )
    finalize = stack.enter_context(patch("src.core.approvals.finalize_approval"))

    result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-1")

    # At least one re-check happened (the None did not stop the loop
    # immediately), and it eventually gave up once the deadline passed.
    assert provider.verify_role_assignment.call_count >= 2
    finalize.assert_not_called()
    enqueue.assert_called_once_with("req-1", expected_generation=1)
    assert result == {"statusCode": 202, "result": "pending"}


def test_listing_check_none_proceeds_as_today_without_polling_extra(stack):
    """verify returning None ("could not check") must never trigger the poll
    loop -- None is not actionable and must proceed exactly as today."""
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    request = pending_request()
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "success",
        "success": True,
        "operation_id": "task-1",
    }
    provider.verify_role_assignment.return_value = {"verified": None}
    sleep = MagicMock()
    client = MagicMock()
    config = {"aws_verify_assignments": True, "admin_users": ["U_ADMIN"], "ops_channel": "C_OPS"}
    _enter_common(stack, request, provider, sleep=sleep, monotonic_values=[0.0], config=config)
    stack.enter_context(patch("src.services.grant_reconciliation.transition_grant_pending_request", return_value=True))
    finalize = stack.enter_context(patch("src.core.approvals.finalize_approval"))

    result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-1")

    provider.verify_role_assignment.assert_called_once()
    sleep.assert_not_called()
    finalize.assert_called_once()
    assert result == {"statusCode": 200, "result": "granted"}


def test_fast_poll_with_grant_worker_seam_enabled_polls_through_the_worker(stack, monkeypatch):
    """Prod state: provider.grant_via_worker ON with a worker function name
    configured. execute_check_role_assignment then routes through
    invoke_grant_worker instead of calling provider.check_role_assignment
    directly (src/services/grant_execution.py) -- the fast poll must keep
    working identically through that seam, re-invoking the worker on each
    retry rather than the provider object."""
    from src.core.flags import env_var_name
    from src.services import grant_execution
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    monkeypatch.setenv(env_var_name(grant_execution.GRANT_WORKER_FLAG), "true")
    monkeypatch.setenv(grant_execution.GRANT_WORKER_FUNCTION_NAME_ENV, "cloud-access-bot-grant-worker")

    request = pending_request()
    provider = MagicMock()  # never consulted once the worker seam is on
    sleep = MagicMock()
    client = MagicMock()
    _enter_common(stack, request, provider, sleep=sleep, monotonic_values=[0.0, 1.0, 2.0, 3.0])
    stack.enter_context(patch("src.services.grant_reconciliation.transition_grant_pending_request", return_value=True))
    finalize = stack.enter_context(patch("src.core.approvals.finalize_approval"))
    invoke = stack.enter_context(
        patch(
            "src.services.grant_execution.invoke_grant_worker",
            side_effect=[
                {"status": "pending", "success": False, "operation_id": "task-1"},
                {"status": "success", "success": True, "operation_id": "task-1"},
            ],
        )
    )

    result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-1")

    assert invoke.call_count == 2
    provider.check_role_assignment.assert_not_called()
    sleep.assert_called_once()
    finalize.assert_called_once()
    assert result == {"statusCode": 200, "result": "granted"}


def test_fast_poll_worker_unavailable_mid_poll_stops_and_falls_back(stack, monkeypatch):
    """GrantWorkerUnavailable raised on a re-check (worker crashed, invoke
    failed, malformed envelope -- see grant_execution.invoke_grant_worker)
    must stop the poll immediately without raising, exactly like the
    non-worker ambiguous-exception path, and fall back to the ordinary
    60s-schedule requeue."""
    from src.core.flags import env_var_name
    from src.services import grant_execution
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    monkeypatch.setenv(env_var_name(grant_execution.GRANT_WORKER_FLAG), "true")
    monkeypatch.setenv(grant_execution.GRANT_WORKER_FUNCTION_NAME_ENV, "cloud-access-bot-grant-worker")

    request = pending_request()
    provider = MagicMock()
    sleep = MagicMock()
    client = MagicMock()
    _enter_common(stack, request, provider, sleep=sleep, monotonic_values=[0.0, 1.0, 2.0, 3.0])
    enqueue = stack.enter_context(patch("src.services.grant_reconciliation.enqueue_grant_reconciliation"))
    stack.enter_context(
        patch("src.services.grant_reconciliation.release_grant_reconciliation_claim", return_value=True)
    )
    invoke = stack.enter_context(
        patch(
            "src.services.grant_execution.invoke_grant_worker",
            side_effect=[
                {"status": "pending", "success": False, "operation_id": "task-1"},
                grant_execution.GrantWorkerUnavailable("the grant worker did not return a usable response"),
            ],
        )
    )

    result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-1")

    assert invoke.call_count == 2
    enqueue.assert_called_once_with("req-1", expected_generation=1)
    assert result == {"statusCode": 202, "result": "pending"}
