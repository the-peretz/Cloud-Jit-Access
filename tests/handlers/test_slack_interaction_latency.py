"""First-request latency contract for main's Bolt app.

Provisioned-concurrency init must spend Bolt's one ``auth.test`` through the
gateway, so the first real Slack request served by the warm container does not
pay for it. These drive REAL signed-shape events through ``lambda_handler`` and
the real Bolt middleware chain; only the boundary signature check and the
gateway's network hop are replaced.
"""

import json
import unittest.mock as mock
from urllib.parse import urlencode

import pytest

import src.app as app_module
import src.services.slack_client as slack_client

AUTH_TEST_RESPONSE = {
    "ok": True,
    "url": "https://probe.slack.test/",
    "team": "probe",
    "user": "probe-bot",
    "team_id": "T1",
    "user_id": "UBOT",
    "bot_id": "BBOT",
    "is_enterprise_install": False,
}


class RecordingGateway:
    """Stands in for the boundary Lambda: records every method it is asked for."""

    def __init__(self):
        # (method, args, timeouts of the client that made the call; {} = defaults)
        self.calls = []

    def factory(self, function_name, **timeouts):
        def invoke(method, args):
            self.calls.append((method, dict(args), dict(timeouts)))
            if method == "auth.test":
                return dict(AUTH_TEST_RESPONSE)
            return {"ok": True, "ts": "1.2", "channel": "C1", "view": {"id": "V1"}}

        return invoke

    def methods(self):
        return [method for method, _, _ in self.calls]


@pytest.fixture
def gateway(monkeypatch):
    recorder = RecordingGateway()
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot")
    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-boundary")
    monkeypatch.delenv("AWS_LAMBDA_INITIALIZATION_TYPE", raising=False)
    monkeypatch.setattr(slack_client, "_invoke_via_lambda", recorder.factory)
    monkeypatch.setattr(slack_client, "_gateway_invoke_for_bucket", recorder.factory)
    # The boundary signature is verified by its own tests; here it is the
    # boundary that vouched for the event, so the check is satisfied.
    monkeypatch.setattr(app_module, "_verify_boundary_assertion", mock.Mock(return_value={}))
    monkeypatch.setattr(app_module, "_app", None)
    monkeypatch.setattr(app_module, "_slack_handler", None)
    return recorder


@pytest.fixture
def modal_builder():
    """The modal builders read DynamoDB; the listener path around them is real."""
    view = {"type": "modal", "title": {"type": "plain_text", "text": "Request"}, "blocks": []}
    with (
        mock.patch("src.handlers.commands.build_request_access_modal", return_value=view),
        mock.patch("src.handlers.home.build_request_access_modal", return_value=view),
    ):
        yield


def _provisioned(monkeypatch):
    monkeypatch.setenv("AWS_LAMBDA_INITIALIZATION_TYPE", "provisioned-concurrency")


def _form_event(fields):
    return {
        "requestContext": {"http": {"method": "POST"}},
        "headers": {"content-type": "application/x-www-form-urlencoded"},
        "body": urlencode(fields),
        "isBase64Encoded": False,
    }


def _slash_command_event():
    return _form_event(
        {
            "command": "/cloudaccess",
            "text": "request",
            "trigger_id": "TR1",
            "user_id": "U1",
            "team_id": "T1",
            "channel_id": "C1",
            "api_app_id": "A1",
        }
    )


def _home_action_event():
    payload = {
        "type": "block_actions",
        "user": {"id": "U1"},
        "team": {"id": "T1"},
        "api_app_id": "A1",
        "trigger_id": "TR2",
        "actions": [{"action_id": "home_request_access", "type": "button", "block_id": "b1", "value": "x"}],
    }
    return _form_event({"payload": json.dumps(payload)})


def _dispatch(event):
    return app_module.lambda_handler(event, mock.Mock(aws_request_id="req-1"))


def test_provisioned_init_authorizes_once_and_the_first_two_requests_add_none(gateway, monkeypatch, modal_builder):
    _provisioned(monkeypatch)

    app_module._get_slack_handler()
    assert gateway.methods() == ["auth.test"]

    first = _dispatch(_slash_command_event())
    second = _dispatch(_home_action_event())

    assert first["statusCode"] == 200
    assert second["statusCode"] == 200
    assert "views.open" in gateway.methods(), "the command handler never ran"
    assert gateway.methods().count("auth.test") == 1


def test_keep_warm_after_provisioned_init_adds_no_auth_test(gateway, monkeypatch):
    _provisioned(monkeypatch)
    app_module._get_slack_handler()
    before = gateway.methods().count("auth.test")

    result = _dispatch({"action": "keep_warm"})

    assert result["statusCode"] == 200
    assert gateway.methods().count("auth.test") == before


def test_on_demand_init_defers_auth_test_to_the_first_real_request(gateway, modal_builder):
    """The contrast that makes the primed case meaningful: without provisioned
    init, the first request is the one that pays for authorization."""
    app_module._get_slack_handler()
    assert gateway.methods() == []

    _dispatch(_slash_command_event())

    assert gateway.methods().count("auth.test") == 1


# ---------------------------------------------------------------------------
# Task 3b: one request budget shared by main's synchronous listeners.
# ---------------------------------------------------------------------------

from botocore.exceptions import ClientError, ReadTimeoutError  # noqa: E402

from src.security.deadline import Deadline  # noqa: E402

BUDGET_SECONDS = 2.0
ATTEMPT_SECONDS = 1.5  # ack-path connect 0.5 + read 1.0


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


def _context(clock, budget=BUDGET_SECONDS):
    return {"deadline": Deadline.start(clock=clock, budget_seconds=budget)}


def _throttled():
    return ClientError({"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "slow"}}, "PutItem")


def _deny_body(actor="U_ADMIN"):
    return {
        "user": {"id": actor},
        "trigger_id": "TR1",
        "actions": [{"value": "req-1"}],
        "channel": {"id": "C1"},
        "message": {"ts": "1.2"},
    }


def _details_body(view_id="V1", duration=None):
    values = {
        "account_block": {"account_select": {"selected_option": {"value": "100012345678"}}},
        "permission_block": {"permission_select": {"selected_option": {"value": "AdminPermissions"}}},
        "justification_block": {"justification_input": {"value": "Need access for debugging"}},
    }
    if duration is not None:
        values["duration_block"] = {"duration_select": {"selected_option": {"value": str(duration)}}}
    return {
        "api_app_id": "A123",
        "team": {"id": "T123"},
        "enterprise": None,
        "user": {"id": "U12345"},
        "view": {
            "id": view_id,
            "private_metadata": '{"cloud_provider": "tencent"}',
            "state": {"values": values},
        },
    }


def _select_body(provider="tencent"):
    return {
        "user": {"id": "U12345"},
        "view": {"state": {"values": {"system_block": {"system_select": {"selected_option": {"value": provider}}}}}},
    }


def _presenter_text(presenter_cls):
    notify = presenter_cls.return_value.notify_actor
    notify.assert_called_once()
    return notify.call_args.args[1]


# -- Deny -----------------------------------------------------------------


@pytest.mark.parametrize(
    "failure",
    [ReadTimeoutError(endpoint_url="https://dynamodb.us-east-1.amazonaws.com"), _throttled()],
    ids=["timeout", "client-error"],
)
def test_deny_does_not_authorize_when_the_admin_read_fails(failure):
    from src.handlers.actions import handle_deny_modal_open

    ack, client = mock.MagicMock(), mock.MagicMock()
    with (
        mock.patch("src.handlers.actions.SlackMessagePresenter") as presenter_cls,
        mock.patch("src.core.config.get_config_value", side_effect=failure),
    ):
        handle_deny_modal_open(ack, _deny_body(), client, context=_context(Clock()))

    client.views_open.assert_not_called()
    text = _presenter_text(presenter_cls)
    assert "Not authorized" not in text
    assert "try again" in text.lower()


def test_deny_is_refused_once_the_budget_is_fully_spent():
    from src.handlers.actions import handle_deny_modal_open

    clock = Clock()
    entry = _context(clock)
    clock.advance(BUDGET_SECONDS)  # nothing left: fail closed without a read
    ack, client = mock.MagicMock(), mock.MagicMock()
    with (
        mock.patch("src.handlers.actions.SlackMessagePresenter") as presenter_cls,
        mock.patch("src.core.config.get_config_value", return_value=["U_ADMIN"]) as read,
    ):
        handle_deny_modal_open(ack, _deny_body(), client, context=entry)

    read.assert_not_called()
    client.views_open.assert_not_called()
    assert "try again" in _presenter_text(presenter_cls).lower()


def test_deny_admits_the_required_admin_read_at_six_tenths_of_overhead():
    from src.handlers.actions import handle_deny_modal_open

    clock = Clock()
    entry = _context(clock)
    clock.advance(0.6)  # 1.4 s left: below one bounded attempt, but the required read still runs
    ack, client = mock.MagicMock(), mock.MagicMock()
    with mock.patch("src.core.config.get_config_value", return_value=["U_ADMIN"]) as read:
        handle_deny_modal_open(ack, _deny_body(), client, context=entry)

    read.assert_called_once()
    client.views_open.assert_called_once()


def test_deny_reads_admins_through_the_bounded_resource_and_opens_when_admitted():
    from src.handlers.actions import handle_deny_modal_open

    bounded = object()
    ack, client = mock.MagicMock(), mock.MagicMock()
    with (
        mock.patch("src.handlers.actions.get_interaction_dynamodb", return_value=bounded),
        mock.patch("src.core.config.get_config_value", return_value=["U_ADMIN"]) as read,
    ):
        handle_deny_modal_open(ack, _deny_body(), client, context=_context(Clock()))

    assert read.call_args.kwargs["dynamodb_resource"] is bounded
    assert read.call_args.kwargs["consistent"] is True
    client.views_open.assert_called_once()


def test_deny_admin_status_is_read_live_on_every_request_never_cached():
    from src.handlers.actions import handle_deny_modal_open

    clock = Clock()
    ack, client = mock.MagicMock(), mock.MagicMock()
    with (
        mock.patch("src.handlers.actions.SlackMessagePresenter") as presenter_cls,
        mock.patch("src.core.config.get_config_value", side_effect=[["U_ADMIN"], []]) as read,
    ):
        handle_deny_modal_open(ack, _deny_body(), client, context=_context(clock))
        handle_deny_modal_open(ack, _deny_body(), client, context=_context(clock))

    assert read.call_count == 2
    client.views_open.assert_called_once()
    assert "Not authorized" in presenter_cls.return_value.notify_actor.call_args.args[1]


# -- Details submission ---------------------------------------------------


def test_details_write_failure_answers_a_retryable_error_and_never_a_success_ack():
    from src.handlers.modals import handle_details_submission

    ack = mock.MagicMock()
    persist = mock.MagicMock(side_effect=_throttled())
    with mock.patch("src.handlers.modals.create_or_get_submission_request", persist):
        handle_details_submission(ack, _details_body(), context=_context(Clock()))

    ack.assert_called_once()
    assert ack.call_args.kwargs["response_action"] == "errors"
    assert "try again" in ack.call_args.kwargs["errors"]["account_block"].lower()


def test_details_write_refused_once_the_budget_is_fully_spent_and_not_acked_as_success(caplog):
    from src.handlers.modals import handle_details_submission

    clock = Clock()
    entry = _context(clock)
    clock.advance(BUDGET_SECONDS)
    ack = mock.MagicMock()
    persist = mock.MagicMock()
    with mock.patch("src.handlers.modals.create_or_get_submission_request", persist):
        with caplog.at_level("WARNING"):
            handle_details_submission(ack, _details_body(), context=entry)

    persist.assert_not_called()
    assert ack.call_args.kwargs["response_action"] == "errors"
    refusals = [r for r in caplog.records if "refused by request budget" in r.getMessage()]
    assert len(refusals) == 1
    assert "request_id=" in refusals[0].getMessage()
    assert "Need access for debugging" not in refusals[0].getMessage()


def test_details_write_proceeds_at_six_tenths_of_overhead():
    from src.handlers.modals import handle_details_submission

    clock = Clock()
    entry = _context(clock)
    clock.advance(0.6)
    ack = mock.MagicMock()
    persist = mock.MagicMock(side_effect=lambda request, **_kwargs: (request, True))
    with mock.patch("src.handlers.modals.create_or_get_submission_request", persist):
        handle_details_submission(ack, _details_body(), context=entry)

    persist.assert_called_once()
    ack.assert_called_once_with()


def test_details_write_uses_the_bounded_resource_and_reconciles_only_inside_budget():
    from src.handlers.modals import handle_details_submission

    bounded = object()
    ack = mock.MagicMock()
    persist = mock.MagicMock(side_effect=lambda request, **_kwargs: (request, True))
    with (
        mock.patch("src.handlers.modals.get_interaction_dynamodb", return_value=bounded),
        mock.patch("src.handlers.modals.create_or_get_submission_request", persist),
    ):
        handle_details_submission(ack, _details_body(), context=_context(Clock()))

    assert persist.call_args.kwargs["dynamodb_resource"] is bounded
    assert callable(persist.call_args.kwargs["may_reconcile"])
    ack.assert_called_once_with()


def test_details_over_ask_read_is_not_started_once_the_budget_is_fully_spent():
    from src.handlers.modals import handle_details_submission

    clock = Clock()
    entry = _context(clock)
    clock.advance(BUDGET_SECONDS)
    ack = mock.MagicMock()
    persist = mock.MagicMock()
    with (
        mock.patch("src.handlers.modals.get_account") as get_account,
        mock.patch("src.handlers.modals.create_or_get_submission_request", persist),
    ):
        handle_details_submission(ack, _details_body(duration=4), context=entry)

    get_account.assert_not_called()
    persist.assert_not_called()
    assert ack.call_args.kwargs["response_action"] == "errors"


def test_details_clock_advanced_by_the_over_ask_read_still_gates_the_write():
    from src.handlers.modals import handle_details_submission

    clock = Clock()
    entry = _context(clock)
    ack = mock.MagicMock()
    persist = mock.MagicMock()

    def slow_account(*_args, **_kwargs):
        clock.advance(BUDGET_SECONDS)  # the read spends the whole budget: the write is refused
        return {"account_id": "100012345678"}

    with (
        mock.patch("src.handlers.modals.get_account", side_effect=slow_account),
        mock.patch("src.handlers.modals.validate_role_policy", return_value={"time_limited": True}),
        mock.patch("src.handlers.modals.validate_requested_duration", return_value=4),
        mock.patch("src.handlers.modals.create_or_get_submission_request", persist),
    ):
        handle_details_submission(ack, _details_body(duration=4), context=entry)

    persist.assert_not_called()
    assert ack.call_args.kwargs["response_action"] == "errors"


def test_details_retry_after_a_failed_write_reuses_the_same_submission_identity():
    from src.handlers.modals import handle_details_submission

    ack = mock.MagicMock()
    persist = mock.MagicMock()
    persisted = []

    def create(request, **_kwargs):
        persisted.append(request)
        if len(persisted) == 1:
            raise _throttled()
        return request, True

    persist.side_effect = create
    with mock.patch("src.handlers.modals.create_or_get_submission_request", persist):
        handle_details_submission(ack, _details_body(view_id="V9"), context=_context(Clock()))
        handle_details_submission(ack, _details_body(view_id="V9"), context=_context(Clock()))

    assert len(persisted) == 2
    assert persisted[0].request_id == persisted[1].request_id
    assert persisted[0].submission_identity == persisted[1].submission_identity
    assert ack.call_args_list[0].kwargs["response_action"] == "errors"
    assert ack.call_args_list[1] == mock.call()


# -- System select (Next) ------------------------------------------------


def test_next_starts_no_flag_read_once_the_budget_has_expired():
    from src.handlers.modals import handle_system_select_submission

    clock = Clock()
    entry = _context(clock)
    clock.advance(BUDGET_SECONDS)
    ack, client = mock.MagicMock(), mock.MagicMock()
    with mock.patch("src.handlers.modals.is_enabled") as is_enabled:
        handle_system_select_submission(ack, _select_body(), client, context=entry)

    is_enabled.assert_not_called()
    assert ack.call_args.kwargs["response_action"] == "errors"


def test_next_skips_optional_lookups_when_the_flag_read_consumed_the_budget():
    from src.handlers.modals import handle_system_select_submission

    clock = Clock()
    ack, client = mock.MagicMock(), mock.MagicMock()

    def stale_refresh(_name):
        clock.advance(BUDGET_SECONDS - (ATTEMPT_SECONDS - 0.1))  # 1.4 s left
        return False

    with (
        mock.patch("src.handlers.modals.is_enabled", side_effect=stale_refresh),
        mock.patch("src.handlers.interaction_budget.get_config_value") as read,
    ):
        handle_system_select_submission(ack, _select_body(), client, context=_context(clock))

    client.users_info.assert_not_called()
    read.assert_not_called()
    assert ack.call_args.kwargs["response_action"] == "errors"
    assert "system_block" in ack.call_args.kwargs["errors"]


def test_next_with_the_picker_on_acks_from_its_only_pre_ack_read():
    from src.handlers.modals import handle_system_select_submission

    clock = Clock()
    ack, client = mock.MagicMock(), mock.MagicMock()

    def picker_on(_name):
        clock.advance(BUDGET_SECONDS - 0.1)
        return True

    with mock.patch("src.handlers.modals.is_enabled", side_effect=picker_on):
        handle_system_select_submission(ack, _select_body(), client, context=_context(clock))

    client.users_info.assert_not_called()
    assert ack.call_args.kwargs["response_action"] == "update"


# -- Lazy enqueue retry ---------------------------------------------------


class _ScriptedLambda:
    def __init__(self, outcomes):
        self._outcomes = list(outcomes)
        self.attempts = 0

    def invoke(self, **_kwargs):
        self.attempts += 1
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def _connect_failure():
    from botocore.exceptions import EndpointConnectionError

    return EndpointConnectionError(endpoint_url="https://lambda.us-east-1.amazonaws.com")


def test_enqueue_retry_is_skipped_when_the_budget_cannot_fit_one_more_attempt():
    import src.slack_lazy_runner as runner_module

    clock = Clock()
    deadline = Deadline.start(clock=clock, budget_seconds=BUDGET_SECONDS)
    clock.advance(BUDGET_SECONDS - (ATTEMPT_SECONDS - 0.1))
    client = _ScriptedLambda([_connect_failure(), {"StatusCode": 202}])

    with pytest.raises(type(_connect_failure())):
        runner_module._OneRetryInvoker(client, deadline=deadline).invoke(FunctionName="f", Payload=b"{}")

    assert client.attempts == 1


def test_enqueue_retries_when_the_budget_fits_one_more_attempt():
    import src.slack_lazy_runner as runner_module

    clock = Clock()
    deadline = Deadline.start(clock=clock, budget_seconds=BUDGET_SECONDS)
    client = _ScriptedLambda([_connect_failure(), {"StatusCode": 202}])

    response = runner_module._OneRetryInvoker(client, deadline=deadline).invoke(FunctionName="f", Payload=b"{}")

    assert response == {"StatusCode": 202}
    assert client.attempts == 2


def test_lazy_runner_start_applies_the_request_deadline_to_the_enqueue():
    import logging
    from types import SimpleNamespace

    import src.slack_lazy_runner as runner_module

    clock = Clock()
    deadline = Deadline.start(clock=clock, budget_seconds=BUDGET_SECONDS)
    clock.advance(BUDGET_SECONDS - (ATTEMPT_SECONDS - 0.1))
    client = _ScriptedLambda([_connect_failure(), {"StatusCode": 202}])
    runner = runner_module.PropagatingLambdaLazyListenerRunner(logger=logging.getLogger("test"))
    runner.lambda_client = runner_module._OneRetryInvoker(client)
    request = SimpleNamespace(
        lazy_function_name="handle_x",
        context={
            "deadline": deadline,
            "lambda_request": {"headers": {}, "method": "POST"},
            "aws_lambda_invoked_function_arn": "arn:aws:lambda:us-east-1:1:function:x",
        },
    )

    with pytest.raises(type(_connect_failure())):
        runner.start(lambda **_: None, request)

    assert client.attempts == 1


# -- Anchor: real lambda_handler -> Bolt -> listener ------------------------


def _deny_action_payload():
    return {
        "type": "block_actions",
        "user": {"id": "U_ADMIN"},
        "team": {"id": "T1"},
        "api_app_id": "A1",
        "trigger_id": "TR2",
        "channel": {"id": "C1"},
        "message": {"ts": "1.2"},
        "actions": [{"action_id": "deny_request", "type": "button", "block_id": "b1", "value": "req-1"}],
    }


def test_the_deny_listener_is_refused_when_the_boundary_spent_the_whole_budget(gateway, monkeypatch):
    clock = Clock()
    monkeypatch.setattr(app_module, "_deadline_clock", clock)
    monkeypatch.setattr(
        app_module,
        "_verify_boundary_assertion",
        mock.Mock(side_effect=lambda *_a, **_k: clock.advance(BUDGET_SECONDS)),
    )
    with mock.patch("src.core.config.get_config_value", return_value=["U_ADMIN"]) as read:
        result = _dispatch(_form_event({"payload": json.dumps(_deny_action_payload())}))

    assert result["statusCode"] == 200
    read.assert_not_called()
    assert "views.open" not in gateway.methods()
    assert app_module._request_deadline.get() is None


def test_the_deny_listener_proceeds_at_six_tenths_of_boundary_overhead(gateway, monkeypatch):
    clock = Clock()
    monkeypatch.setattr(app_module, "_deadline_clock", clock)
    monkeypatch.setattr(
        app_module,
        "_verify_boundary_assertion",
        mock.Mock(side_effect=lambda *_a, **_k: clock.advance(0.6)),
    )
    with mock.patch("src.core.config.get_config_value", return_value=["U_ADMIN"]) as read:
        _dispatch(_form_event({"payload": json.dumps(_deny_action_payload())}))

    read.assert_called_once()
    assert "views.open" in gateway.methods()


def test_the_deny_listener_reads_admins_when_the_boundary_left_budget(gateway, monkeypatch):
    clock = Clock()
    monkeypatch.setattr(app_module, "_deadline_clock", clock)
    monkeypatch.setattr(
        app_module,
        "_verify_boundary_assertion",
        mock.Mock(side_effect=lambda *_a, **_k: clock.advance(0.1)),
    )
    payload = {
        "type": "block_actions",
        "user": {"id": "U_ADMIN"},
        "team": {"id": "T1"},
        "api_app_id": "A1",
        "trigger_id": "TR2",
        "channel": {"id": "C1"},
        "message": {"ts": "1.2"},
        "actions": [{"action_id": "deny_request", "type": "button", "block_id": "b1", "value": "req-1"}],
    }
    with mock.patch("src.core.config.get_config_value", return_value=["U_ADMIN"]) as read:
        _dispatch(_form_event({"payload": json.dumps(payload)}))

    read.assert_called_once()
    assert "views.open" in gateway.methods()


def test_only_a_slack_request_gets_a_deadline_and_it_is_cleared_after_return(monkeypatch):
    seen = []

    class Handler:
        def handle(self, event, context):
            seen.append(app_module._request_deadline.get())
            return {"statusCode": 200}

    monkeypatch.setattr(app_module, "_get_slack_handler", lambda: Handler())
    monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
    lazy_only = {"method": "NONE", "headers": {"x-slack-bolt-lazy-only": "1"}, "body": ""}
    slack = {"headers": {}, "body": "", "requestContext": {"http": {"method": "POST"}}}

    app_module.lambda_handler(lazy_only, mock.Mock(aws_request_id="req-lazy"))
    app_module.lambda_handler(slack, mock.Mock(aws_request_id="req-slack"))

    assert seen[0] is None
    assert isinstance(seen[1], Deadline)
    assert app_module._request_deadline.get() is None


def test_the_request_deadline_is_reset_when_the_handler_raises(monkeypatch):
    class Handler:
        def handle(self, event, context):
            assert app_module._request_deadline.get() is not None
            raise RuntimeError("listener crashed")

    monkeypatch.setattr(app_module, "_get_slack_handler", lambda: Handler())
    monkeypatch.delenv("AWS_LAMBDA_FUNCTION_NAME", raising=False)
    slack = {"headers": {}, "body": "", "requestContext": {"http": {"method": "POST"}}}

    with pytest.raises(RuntimeError, match="listener crashed"):
        app_module.lambda_handler(slack, mock.Mock(aws_request_id="req-raise"))

    assert app_module._request_deadline.get() is None


def _advance_during_boundary_check(monkeypatch, clock, seconds):
    monkeypatch.setattr(app_module, "_deadline_clock", clock)
    monkeypatch.setattr(
        app_module,
        "_verify_boundary_assertion",
        mock.Mock(side_effect=lambda *_a, **_k: clock.advance(seconds)),
    )


def _timeouts_of(gateway, method):
    matches = [timeouts for name, _, timeouts in gateway.calls if name == method]
    assert matches, f"{method} was never called through the gateway"
    return matches


def test_a_synchronous_listener_call_with_1_2_s_remaining_is_bounded_to_1_2_s(gateway, monkeypatch, modal_builder):
    _advance_during_boundary_check(monkeypatch, Clock(), BUDGET_SECONDS - 1.2)

    _dispatch(_slash_command_event())

    (bounded,) = _timeouts_of(gateway, "views.open")
    assert bounded == {"connect_timeout": pytest.approx(1.2), "read_timeout": pytest.approx(1.2)}


def test_a_synchronous_listener_call_with_0_1_s_remaining_is_clamped_up_to_half_a_second(
    gateway, monkeypatch, modal_builder
):
    _advance_during_boundary_check(monkeypatch, Clock(), BUDGET_SECONDS - 0.1)

    _dispatch(_slash_command_event())

    (bounded,) = _timeouts_of(gateway, "views.open")
    assert bounded == {"connect_timeout": pytest.approx(0.5), "read_timeout": pytest.approx(0.5)}


def test_each_request_gets_its_own_budget_and_no_shared_client_is_mutated(gateway, monkeypatch, modal_builder):
    _advance_during_boundary_check(monkeypatch, Clock(), BUDGET_SECONDS - 1.2)
    _dispatch(_slash_command_event())
    _advance_during_boundary_check(monkeypatch, Clock(), BUDGET_SECONDS - 0.1)
    _dispatch(_slash_command_event())

    first, second = _timeouts_of(gateway, "views.open")
    assert first["read_timeout"] == pytest.approx(1.2)
    assert second["read_timeout"] == pytest.approx(0.5)


def test_bolts_on_demand_auth_test_keeps_the_default_timeouts_while_listeners_are_bounded(
    gateway, monkeypatch, modal_builder
):
    _advance_during_boundary_check(monkeypatch, Clock(), BUDGET_SECONDS - 1.2)

    _dispatch(_slash_command_event())

    assert _timeouts_of(gateway, "auth.test") == [{}]
    assert _timeouts_of(gateway, "views.open") == [
        {"connect_timeout": pytest.approx(1.2), "read_timeout": pytest.approx(1.2)}
    ]


def test_a_lazy_listener_execution_runs_on_the_default_client(gateway, monkeypatch):
    seen = []

    def handle_deny_submission_lazy(client):
        seen.append(client)

    # Patched before _get_app() so the view registration picks up the stub.
    monkeypatch.setattr(app_module, "handle_deny_submission_lazy", handle_deny_submission_lazy)
    app_module._get_slack_handler()
    body = {
        "type": "view_submission",
        "user": {"id": "U_ADMIN"},
        "team": {"id": "T1"},
        "api_app_id": "A1",
        "view": {
            "id": "V1",
            "type": "modal",
            "callback_id": "deny_reason_modal",
            "private_metadata": "req-1",
            "state": {"values": {}},
        },
    }
    event = _form_event({"payload": json.dumps(body)})
    event["method"] = "NONE"
    event["headers"]["x-slack-bolt-lazy-only"] = "1"
    event["headers"]["x-slack-bolt-lazy-function-name"] = "handle_deny_submission_lazy"

    app_module.lambda_handler(event, mock.Mock(aws_request_id="req-lazy"))

    assert len(seen) == 1, "the lazy listener never ran; the positive control failed"
    assert seen[0] is app_module._get_app().client, "a lazy execution must keep the default gateway client"
    assert gateway.calls, "the lazy execution made no gateway call, so the default check proved nothing"
    assert all(timeouts == {} for _, _, timeouts in gateway.calls)


def test_the_interaction_timeouts_are_clamped_to_the_default_ceilings():
    assert app_module._interaction_timeouts(60.0) == (5.0, 35.0)
    assert app_module._interaction_timeouts(1.2) == (pytest.approx(1.2), pytest.approx(1.2))
    assert app_module._interaction_timeouts(0.0) == (0.5, 0.5)


def test_a_request_that_makes_no_gateway_call_builds_no_bounded_client(monkeypatch):
    monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot")
    monkeypatch.setenv("SLACK_GATEWAY_FUNCTION_NAME", "cloud-access-bot-boundary")
    monkeypatch.delenv("AWS_LAMBDA_INITIALIZATION_TYPE", raising=False)
    monkeypatch.setattr(slack_client, "_invoke_via_lambda", lambda *_a, **_k: lambda method, args: {"ok": True})
    # The command listener acks and makes no Slack call: the request runs the middleware, then nothing.
    monkeypatch.setattr(app_module, "handle_cloudaccess_command", lambda ack, **_k: ack())
    monkeypatch.setattr(app_module, "_app", None)
    monkeypatch.setattr(app_module, "_slack_handler", None)
    builds = []
    monkeypatch.setattr(slack_client, "_build_lambda_client", lambda *a, **k: builds.append(a) or mock.Mock())
    _advance_during_boundary_check(monkeypatch, Clock(), BUDGET_SECONDS - 1.2)
    app_module._get_slack_handler()  # init is not part of the request under test

    result = _dispatch(_slash_command_event())

    assert result["statusCode"] == 200
    assert builds == [], "a request that makes no Slack call must build no boto3 client"
