def test_app_imports_cleanly():
    from src.app import lambda_handler

    assert callable(lambda_handler)


def test_app_import_does_not_initialize_lambda_runtime_objects():
    import os
    import sys
    import unittest.mock as mock
    import src.config as config_module

    config_module.reset_config()

    with mock.patch.dict(os.environ, {}, clear=False):
        os.environ.pop("AWS_LAMBDA_FUNCTION_NAME", None)
        for mod in list(sys.modules.keys()):
            if mod == "src.app":
                del sys.modules[mod]

        import src.app as app_module

    assert app_module._app is None
    assert app_module._slack_handler is None


def test_lambda_runtime_initializes_app_on_import():
    import importlib
    import sys
    import unittest.mock as mock

    for mod in list(sys.modules.keys()):
        if mod == "src.app":
            del sys.modules[mod]

    # Task 6: in the Lambda runtime the app builds the GATEWAY adapter, which
    # needs the boundary function name and no Slack credential at all.
    # SLACK_GATEWAY_FUNCTION_NAME is a hard requirement by design -- see
    # src/services/slack_client.py: falling back to a token when the gateway
    # is unconfigured is precisely the bypass the boundary removes.
    with mock.patch.dict(
        "os.environ",
        {"AWS_LAMBDA_FUNCTION_NAME": "cloud-access-bot", "SLACK_GATEWAY_FUNCTION_NAME": "cloud-access-bot-boundary"},
    ):
        app_module = importlib.import_module("src.app")

    assert app_module._app is not None
    assert app_module._slack_handler is not None


def test_lambda_handler_reuses_initialized_handler():
    import src.app as app_module
    import unittest.mock as mock

    sentinel_result = object()
    handler = mock.Mock()
    handler.handle.return_value = sentinel_result

    with mock.patch.object(app_module, "_slack_handler", handler):
        result = app_module.lambda_handler({"foo": "bar"}, {})

    handler.handle.assert_called_once_with({"foo": "bar"}, {})
    assert result is sentinel_result


def test_real_bolt_lazy_listener_exception_fails_async_lambda_for_aws_redrive():
    import json
    from types import SimpleNamespace
    from urllib.parse import urlencode

    import pytest
    from slack_bolt import App
    from slack_bolt.authorization import AuthorizeResult
    import src.app as app_module
    import unittest.mock as mock

    def explode(body):
        assert body["actions"][0]["action_id"] == "explode"
        raise RuntimeError("sensitive lazy listener details")

    bolt_app = App(
        signing_secret="secret",
        authorize=lambda: AuthorizeResult(
            enterprise_id=None,
            team_id="T12345678",
            bot_user_id="U99999999",
            bot_token="xoxb-test",
        ),
        request_verification_enabled=False,
        process_before_response=True,
    )
    bolt_app.action("explode")(
        ack=lambda ack: ack(),
        lazy=[explode],
    )
    payload = {
        "type": "block_actions",
        "api_app_id": "A12345678",
        "team": {"id": "T12345678"},
        "user": {"id": "U12345678"},
        "channel": {"id": "C12345678"},
        "actions": [{"type": "button", "action_id": "explode"}],
    }
    event = {
        "method": "NONE",
        "requestContext": {"http": {"method": "POST"}},
        "headers": {
            "content-type": "application/x-www-form-urlencoded",
            "x-slack-bolt-lazy-only": "1",
            "x-slack-bolt-lazy-function-name": "explode",
        },
        "body": urlencode({"payload": json.dumps(payload)}),
        "isBase64Encoded": False,
    }
    context = SimpleNamespace(
        function_name="cloud-access",
        invoked_function_arn="arn:aws:lambda:us-east-1:123:function:cloud-access:live",
        aws_request_id="fixture-request",
        log_stream_name="fixture-stream",
    )

    with (
        mock.patch.object(app_module, "_app", bolt_app),
        mock.patch.object(
            app_module,
            "_slack_handler",
            None,
        ),
    ):
        with pytest.raises(RuntimeError, match="lazy listener failed") as raised:
            app_module.lambda_handler(event, context)

    # LambdaLazyListenerRunner.start creates this exact lazy-only InvocationType=Event.
    # Propagating here marks the async invocation failed so AWS retries it; the user
    # never needs to click the Slack action a second time.
    assert "sensitive lazy listener details" not in str(raised.value)


def test_real_bolt_normal_post_still_acks_and_uses_inherited_async_start():
    import json
    from types import SimpleNamespace
    from urllib.parse import urlencode

    from slack_bolt import App
    from slack_bolt.authorization import AuthorizeResult
    import src.app as app_module
    import unittest.mock as mock

    bolt_app = App(
        signing_secret="secret",
        authorize=lambda: AuthorizeResult(
            enterprise_id=None,
            team_id="T12345678",
            bot_user_id="U99999999",
            bot_token="xoxb-test",
        ),
        request_verification_enabled=False,
        process_before_response=True,
    )

    def lazy_work(body):
        raise AssertionError("normal POST must self-invoke instead of running lazy work")

    bolt_app.action("normal")(
        ack=lambda ack: ack(),
        lazy=[lazy_work],
    )
    payload = {
        "type": "block_actions",
        "api_app_id": "A12345678",
        "team": {"id": "T12345678"},
        "user": {"id": "U12345678"},
        "channel": {"id": "C12345678"},
        "actions": [{"type": "button", "action_id": "normal"}],
    }
    event = {
        "requestContext": {"http": {"method": "POST"}},
        "headers": {"content-type": "application/x-www-form-urlencoded"},
        "body": urlencode({"payload": json.dumps(payload)}),
        "isBase64Encoded": False,
    }
    context = SimpleNamespace(
        function_name="cloud-access",
        invoked_function_arn="arn:aws:lambda:us-east-1:123:function:cloud-access:live",
        aws_request_id="fixture-request",
        log_stream_name="fixture-stream",
    )
    lambda_client = mock.Mock()
    lambda_client.invoke.return_value = {"StatusCode": 202}

    with (
        mock.patch.object(app_module, "_app", bolt_app),
        mock.patch.object(
            app_module,
            "_slack_handler",
            None,
        ),
    ):
        handler = app_module._get_slack_handler()
        handler.app.listener_runner.lazy_listener_runner.lambda_client = lambda_client
        response = app_module.lambda_handler(event, context)

    assert response["statusCode"] == 200
    invoke = lambda_client.invoke.call_args.kwargs
    assert invoke["InvocationType"] == "Event"
    async_event = json.loads(invoke["Payload"])
    assert async_event["method"] == "NONE"
    assert async_event["headers"]["x-slack-bolt-lazy-only"] == "1"


def test_lambda_handler_returns_non_lazy_500_without_changing_post_semantics():
    import src.app as app_module
    import unittest.mock as mock

    response = {"statusCode": 500, "body": "normal signed POST failure"}
    handler = mock.Mock()
    handler.handle.return_value = response
    event = {
        "requestContext": {"http": {"method": "POST"}},
        "headers": {},
    }

    with mock.patch.object(app_module, "_slack_handler", handler):
        result = app_module.lambda_handler(event, {})

    assert result is response


def test_lambda_handler_keep_warm_returns_sha_without_slack():
    import src.app as app_module
    import unittest.mock as mock

    handler = mock.Mock()
    with (
        mock.patch.object(app_module, "_slack_handler", handler),
        mock.patch.dict("os.environ", {"GIT_SHA": "abc1234"}),
    ):
        result = app_module.lambda_handler({"action": "keep_warm"}, {})

    # keep-warm must NOT touch the Slack handler and must report the baked-in SHA
    handler.handle.assert_not_called()
    assert result == {"statusCode": 200, "git_sha": "abc1234"}


def test_lambda_handler_routes_internal_reconciliation_before_slack():
    import src.app as app_module
    import unittest.mock as mock

    slack_handler = mock.Mock()
    app = mock.Mock()
    expected = {"statusCode": 200, "result": "granted"}
    reconcile_event = {
        "action": "reconcile_grant",
        "request_id": "req-1",
        "generation": 0,
    }
    context = mock.Mock(aws_request_id="lambda-request-1")
    with (
        mock.patch.object(app_module, "_slack_handler", slack_handler),
        mock.patch.object(app_module, "_get_app", return_value=app),
        mock.patch("src.app.handle_grant_reconciliation_event", return_value=expected, create=True) as reconcile,
    ):
        result = app_module.lambda_handler(reconcile_event, context)

    # presenter_factory is asserted for its BEHAVIOUR in
    # tests/services/test_reconciliation_terminal_render.py::TestAppWiring;
    # here it only has to be present, so this routing test stays about routing.
    reconcile.assert_called_once_with(
        reconcile_event,
        app.client,
        owner_id="lambda-request-1",
        presenter_factory=mock.ANY,
    )
    slack_handler.handle.assert_not_called()
    assert result == expected


def test_lambda_handler_routes_internal_submission_delivery_and_propagates_failure():
    import src.app as app_module
    import unittest.mock as mock
    import pytest

    slack_handler = mock.Mock()
    app = mock.Mock()
    event = {"action": "deliver_submission", "request_id": "submission-1"}
    context = mock.Mock(aws_request_id="lambda-delivery-1")
    failure = RuntimeError("delivery failed")
    with (
        mock.patch.object(app_module, "_slack_handler", slack_handler),
        mock.patch.object(app_module, "_get_app", return_value=app),
        mock.patch(
            "src.app.handle_submission_delivery_event",
            side_effect=failure,
            create=True,
        ) as deliver,
    ):
        with pytest.raises(RuntimeError) as raised:
            app_module.lambda_handler(event, context)

    assert raised.value is failure
    deliver.assert_called_once_with(
        event,
        app.client,
        owner_id="lambda-delivery-1",
    )
    slack_handler.handle.assert_not_called()


def test_lambda_handler_routes_submission_redrive_before_slack():
    import src.app as app_module
    import unittest.mock as mock

    slack_handler = mock.Mock()
    expected = {"statusCode": 200, "result": "redriven", "queued": 2}
    event = {"action": "redrive_submissions"}
    with (
        mock.patch.object(app_module, "_slack_handler", slack_handler),
        mock.patch(
            "src.app.redrive_submission_deliveries",
            return_value=expected,
            create=True,
        ) as redrive,
    ):
        result = app_module.lambda_handler(event, mock.Mock())

    redrive.assert_called_once_with()
    slack_handler.handle.assert_not_called()
    assert result == expected


def test_lambda_handler_routes_grant_redrive_before_slack():
    import src.app as app_module
    import unittest.mock as mock

    expected = {"statusCode": 200, "result": "redriven", "queued": 2}
    with (
        mock.patch(
            "src.app.redrive_grant_reconciliations",
            return_value=expected,
            create=True,
        ) as redrive,
        mock.patch("src.app._get_slack_handler") as slack_handler,
        mock.patch("src.app._get_app") as get_app,
    ):
        result = app_module.lambda_handler({"action": "redrive_grants"}, mock.MagicMock())

    assert result == expected
    redrive.assert_called_once_with(client=get_app.return_value.client)
    slack_handler.assert_not_called()


def test_direct_message_greeting_gateway_timeout_is_logged_by_class_and_not_raised(caplog):
    import logging
    import src.app as app_module
    import unittest.mock as mock
    from botocore.exceptions import ReadTimeoutError

    fake_app = mock.MagicMock()
    captured: dict = {}

    def event_side_effect(event_name):
        if event_name == "message":

            def register(handler):
                captured["message"] = handler
                return handler

            return register
        return mock.Mock()

    fake_app.event.side_effect = event_side_effect
    client = mock.Mock()
    client.chat_postMessage.side_effect = ReadTimeoutError(endpoint_url="https://lambda.test/secret-path")

    with (
        mock.patch.object(app_module, "_app", None),
        mock.patch("src.app.App", return_value=fake_app),
        mock.patch("src.app.get_slack_client", return_value=mock.Mock(token="GATEWAY-MARKER")),
        caplog.at_level(logging.WARNING, logger="src.app"),
    ):
        app_module._get_app()
        captured["message"](event={"channel": "D1", "user": "U1", "text": "hi"}, client=client)

    client.chat_postMessage.assert_called_once()
    assert "DM greeting not posted (exception_class=ReadTimeoutError)" in caplog.text
    assert "secret-path" not in caplog.text


def test_get_app_registers_home_event_and_action():
    import src.app as app_module
    import unittest.mock as mock

    fake_app = mock.MagicMock()
    home_event_registration = mock.Mock()
    home_action_registration = mock.Mock()
    denial_view_registration = mock.Mock()

    def event_side_effect(event_name):
        if event_name == "app_home_opened":
            return home_event_registration
        return mock.Mock()

    def action_side_effect(action_name, **kwargs):
        if action_name == "home_request_access":
            return home_action_registration
        return mock.Mock()

    fake_app.event.side_effect = event_side_effect
    fake_app.action.side_effect = action_side_effect

    def view_side_effect(view_name):
        if view_name == "deny_reason_modal":
            return denial_view_registration
        return mock.Mock()

    fake_app.view.side_effect = view_side_effect

    original_app = app_module._app

    with (
        mock.patch.object(app_module, "_app", None),
        mock.patch("src.app.App", return_value=fake_app),
        mock.patch(
            # Task 6: _get_app no longer reads Slack credentials at all. It
            # obtains the gateway adapter, which holds no token of its own.
            "src.app.get_slack_client",
            return_value=mock.Mock(token="GATEWAY-MARKER"),
        ),
    ):
        app_module._get_app()

    fake_app.event.assert_any_call("app_home_opened")
    fake_app.action.assert_any_call("home_request_access")
    home_event_registration.assert_called_once_with(app_module.handle_app_home_opened)
    home_action_registration.assert_called_once_with(app_module.handle_home_request_access)
    fake_app.view.assert_any_call("deny_reason_modal")
    denial_view_registration.assert_called_once_with(
        ack=app_module.ack_deny_submission,
        lazy=[app_module.handle_deny_submission_lazy],
    )
    assert app_module._app is original_app


def test_get_app_registers_approval_with_immediate_ack_and_lazy_handler():
    import src.app as app_module
    import unittest.mock as mock

    fake_app = mock.MagicMock()
    action_registrations = {}

    def action_side_effect(action_name, **kwargs):
        registration = mock.Mock(name=f"register_{action_name}")
        action_registrations[action_name] = registration
        return registration

    fake_app.action.side_effect = action_side_effect

    with (
        mock.patch.object(app_module, "_app", None),
        mock.patch("src.app.App", return_value=fake_app),
        mock.patch(
            # Task 6: _get_app no longer reads Slack credentials at all. It
            # obtains the gateway adapter, which holds no token of its own.
            "src.app.get_slack_client",
            return_value=mock.Mock(token="GATEWAY-MARKER"),
        ),
    ):
        app_module._get_app()

    fake_app.action.assert_any_call("approve_request")
    action_registrations["approve_request"].assert_called_once_with(
        ack=app_module.ack_approve_request,
        lazy=[app_module.handle_approve_lazy],
    )
    assert app_module.handle_approve not in action_registrations["approve_request"].call_args.args


def test_get_app_registers_details_submission_with_immediate_ack_and_lazy_handler():
    import src.app as app_module
    import unittest.mock as mock

    fake_app = mock.MagicMock()
    view_registrations = {}

    def view_side_effect(view_name, **kwargs):
        registration = mock.Mock(name=f"register_{view_name}")
        view_registrations[view_name] = registration
        return registration

    fake_app.view.side_effect = view_side_effect

    with (
        mock.patch.object(app_module, "_app", None),
        mock.patch("src.app.App", return_value=fake_app),
        mock.patch(
            # Task 6: _get_app no longer reads Slack credentials at all. It
            # obtains the gateway adapter, which holds no token of its own.
            "src.app.get_slack_client",
            return_value=mock.Mock(token="GATEWAY-MARKER"),
        ),
    ):
        app_module._get_app()

    registration = view_registrations["details_submit_modal"]
    assert registration.call_args.kwargs["ack"] is app_module.handle_details_submission
    lazy_handlers = registration.call_args.kwargs["lazy"]
    assert len(lazy_handlers) == 1
    assert lazy_handlers[0].__name__ == "handle_details_submission_lazy"


# ---------------------------------------------------------------------------
# The trusted identity boundary (Task 6; design section 4 point 1)
# ---------------------------------------------------------------------------
#
# The general handlers hold lambda:InvokeFunction on themselves -- Bolt's lazy
# listeners ARE a self-invoke with x-slack-bolt-lazy-only: 1 and method: NONE,
# and Bolt runs no signature check on that path. So a compromised general
# handler can invoke itself with any payload it likes. The boundary's signed
# assertion is what makes that forgery fail: the general role can verify one
# but cannot mint one.


def _forged_lazy_only_event(body: str = "payload=%7B%7D") -> dict:
    """Exactly the shape LambdaLazyListenerRunner.start produces."""
    return {
        "method": "NONE",
        "requestContext": {"http": {"method": "NONE"}},
        "headers": {
            "x-slack-bolt-lazy-only": "1",
            "x-slack-bolt-lazy-function-name": "handle_approve_lazy",
            "content-type": "application/x-www-form-urlencoded",
        },
        "body": body,
        "isBase64Encoded": False,
    }


def test_a_forged_lazy_only_event_without_an_assertion_invokes_no_listener():
    """THE THREAT THIS MILESTONE EXISTS TO CLOSE. Asserted on a SPY, not on
    the absence of a side effect: a handler that silently did nothing would
    make an absence-only assertion pass while the request was fully
    dispatched."""
    import unittest.mock as mock

    import src.app as app_module

    slack_handler = mock.Mock()
    with (
        mock.patch.object(app_module, "_slack_handler", slack_handler),
        mock.patch.object(app_module, "_is_lambda_runtime", return_value=True),
        mock.patch.object(app_module, "_verify_boundary_assertion", side_effect=app_module.BoundaryRejected("missing")),
    ):
        result = app_module.lambda_handler(_forged_lazy_only_event(), mock.Mock())

    slack_handler.handle.assert_not_called()
    assert result["statusCode"] == 401


def test_a_forged_slack_post_without_an_assertion_invokes_no_listener():
    import unittest.mock as mock

    import src.app as app_module

    slack_handler = mock.Mock()
    event = {
        "requestContext": {"http": {"method": "POST"}},
        "headers": {"content-type": "application/x-www-form-urlencoded"},
        "body": "payload=%7B%7D",
        "isBase64Encoded": False,
    }
    with (
        mock.patch.object(app_module, "_slack_handler", slack_handler),
        mock.patch.object(app_module, "_is_lambda_runtime", return_value=True),
        mock.patch.object(app_module, "_verify_boundary_assertion", side_effect=app_module.BoundaryRejected("missing")),
    ):
        result = app_module.lambda_handler(event, mock.Mock())

    slack_handler.handle.assert_not_called()
    assert result["statusCode"] == 401


def test_no_environment_combination_bypasses_both_checks_in_production():
    """The plan: "no environment switch may bypass both checks in
    production". With the raw signing secret present in the environment --
    the state a compromised general handler would engineer -- an unasserted
    request in the Lambda runtime is still refused."""
    import unittest.mock as mock

    import src.app as app_module

    slack_handler = mock.Mock()
    with (
        mock.patch.dict(
            "os.environ",
            {
                "SLACK_SIGNING_SECRET": "leaked-secret",
                "SLACK_BOT_TOKEN": "xoxb-leaked",
                "AWS_LAMBDA_FUNCTION_NAME": "main",
            },
        ),
        mock.patch.object(app_module, "_slack_handler", slack_handler),
        mock.patch.object(app_module, "_verify_boundary_assertion", side_effect=app_module.BoundaryRejected("missing")),
    ):
        result = app_module.lambda_handler(_forged_lazy_only_event(), mock.Mock())

    slack_handler.handle.assert_not_called()
    assert result["statusCode"] == 401


def test_an_asserted_lazy_only_event_is_dispatched_normally():
    """The boundary must not break the lazy path it protects: a genuine lazy
    invocation, carrying the assertion the boundary minted, still runs."""
    import unittest.mock as mock

    import src.app as app_module

    slack_handler = mock.Mock()
    slack_handler.handle.return_value = {"statusCode": 200, "body": ""}
    with (
        mock.patch.object(app_module, "_slack_handler", slack_handler),
        mock.patch.object(app_module, "_is_lambda_runtime", return_value=True),
        mock.patch.object(app_module, "_verify_boundary_assertion", return_value=mock.Mock(actor_id="U1")),
    ):
        result = app_module.lambda_handler(_forged_lazy_only_event(), mock.Mock())

    slack_handler.handle.assert_called_once()
    assert result["statusCode"] == 200


def test_non_slack_scheduler_events_are_still_handled_before_any_assertion_check():
    """src/app.py handles EventBridge keep_warm/reconcile_grant BEFORE the
    Slack handler precisely because they carry no Slack signature -- and so
    no assertion either. Breaking keep_warm breaks deploy verification, which
    reads the image's baked-in GIT_SHA through it."""
    import unittest.mock as mock

    import src.app as app_module

    verify = mock.Mock(side_effect=AssertionError("scheduler events must not be assertion-checked"))
    with (
        mock.patch.object(app_module, "_slack_handler", mock.Mock()),
        mock.patch.object(app_module, "_is_lambda_runtime", return_value=True),
        mock.patch.object(app_module, "_verify_boundary_assertion", verify),
        mock.patch.dict("os.environ", {"GIT_SHA": "deadbee"}),
    ):
        result = app_module.lambda_handler({"action": "keep_warm"}, mock.Mock())

    verify.assert_not_called()
    assert result == {"statusCode": 200, "git_sha": "deadbee"}


def test_bolt_receives_no_signing_secret_and_no_bot_token():
    """Design section 4: "Remove general-handler access to that secret;
    otherwise they can forge evidence." Bolt's own raw-signature check is
    disabled only because the boundary already ran a stronger one -- and the
    secret it would have used is not in this process."""
    import unittest.mock as mock

    import src.app as app_module

    app_module._app = None
    try:
        with mock.patch.object(app_module, "App") as bolt_app:
            app_module._get_app()
    finally:
        app_module._app = None

    kwargs = bolt_app.call_args.kwargs
    assert kwargs["signing_secret"] == ""
    assert kwargs["request_verification_enabled"] is False
    # No real bot token is handed to Bolt: it gets the gateway adapter, whose
    # .token is a non-credential marker string.
    assert "token" not in kwargs or kwargs["token"] is None
    assert kwargs["client"] is not None


def test_the_gateway_adapter_is_installed_before_authorization_middleware():
    """Bolt's _init_context ALWAYS builds a fresh WebClient(token=self._token)
    per request, so passing client= alone is silently bypassed -- handlers get
    a plain client, not the adapter. And SingleTeamAuthorization calls
    context.client.auth_test() before any app middleware runs. before_authorize
    is the only hook that lands the adapter ahead of both."""
    import unittest.mock as mock

    import src.app as app_module

    app_module._app = None
    try:
        with mock.patch.object(app_module, "App") as bolt_app:
            app_module._get_app()
    finally:
        app_module._app = None

    assert bolt_app.call_args.kwargs["before_authorize"] is not None


# ---------------------------------------------------------------------------
# The assertion gate itself, driven END TO END through lambda_handler
# ---------------------------------------------------------------------------
#
# THESE EXIST BECAUSE THE TESTS ABOVE COULD NOT CATCH THE CENTRAL BUG. Every
# one of them patches _verify_boundary_assertion, so the function that
# actually decides whether a forged event is refused had NO coverage at all:
# replacing its `raise BoundaryRejected("assertion_missing")` with
# `return None` -- which dispatches every forged lazy event -- left the whole
# suite green. Sabotage found it. These drive real events through the real
# gate, with only the KMS client faked (by moto).


def _boundary_pair():
    """A real signer/verifier pair over a moto-backed KMS key."""
    import boto3

    from src.security.slack_ingress import AssertionSigner, AssertionVerifier

    kms = boto3.client("kms", region_name="us-east-1")
    key_id = kms.create_key(KeyUsage="SIGN_VERIFY", KeySpec="ECC_NIST_P256")["KeyMetadata"]["KeyId"]
    return (
        AssertionSigner(kms_client=kms, key_id=key_id),
        AssertionVerifier(kms_client=kms, key_id=key_id),
    )


def _signed_slack_event(secret="ingress-secret", body=None):
    """A genuine, Slack-signed API Gateway event."""
    import hashlib
    import hmac as _hmac
    import time as _time
    from urllib.parse import urlencode

    body = body or urlencode({"command": "/cloudaccess", "user_id": "U1", "team_id": "T1"}).encode()
    ts = str(int(_time.time()))
    sig = "v0=" + _hmac.new(secret.encode(), b"v0:" + ts.encode() + b":" + body, hashlib.sha256).hexdigest()
    return {
        "requestContext": {"http": {"method": "POST"}},
        "headers": {"x-slack-signature": sig, "x-slack-request-timestamp": ts},
        "body": body.decode(),
        "isBase64Encoded": False,
    }, body


def test_the_real_gate_refuses_an_event_carrying_no_assertion_header():
    """The exact mutation the patched tests above could not see."""
    import unittest.mock as mock

    from moto import mock_aws

    import src.app as app_module

    event, _ = _signed_slack_event()
    slack_handler = mock.Mock()
    with mock_aws():
        _, verifier = _boundary_pair()
        with (
            mock.patch.object(app_module, "_slack_handler", slack_handler),
            mock.patch.object(app_module, "_is_lambda_runtime", return_value=True),
            mock.patch.object(app_module, "_get_assertion_verifier", return_value=verifier),
        ):
            result = app_module.lambda_handler(event, mock.Mock())

    slack_handler.handle.assert_not_called()
    assert result["statusCode"] == 401


def test_the_real_gate_refuses_a_garbage_assertion_header():
    import unittest.mock as mock

    from moto import mock_aws

    import src.app as app_module

    event, _ = _signed_slack_event()
    event["headers"][app_module.BOUNDARY_ASSERTION_HEADER] = "not-a-real-assertion"
    slack_handler = mock.Mock()
    with mock_aws():
        _, verifier = _boundary_pair()
        with (
            mock.patch.object(app_module, "_slack_handler", slack_handler),
            mock.patch.object(app_module, "_is_lambda_runtime", return_value=True),
            mock.patch.object(app_module, "_get_assertion_verifier", return_value=verifier),
        ):
            result = app_module.lambda_handler(event, mock.Mock())

    slack_handler.handle.assert_not_called()
    assert result["statusCode"] == 401


def test_the_real_gate_admits_an_event_the_boundary_actually_signed():
    """The gate must not be a brick: a genuine boundary-signed request runs."""
    import unittest.mock as mock
    from datetime import datetime, timezone

    from moto import mock_aws

    import src.app as app_module
    from src.security.slack_ingress import assert_slack_request

    event, _ = _signed_slack_event()
    slack_handler = mock.Mock()
    slack_handler.handle.return_value = {"statusCode": 200, "body": ""}
    with mock_aws():
        signer, verifier = _boundary_pair()
        assertion = assert_slack_request(event, signing_secret="ingress-secret", now=datetime.now(timezone.utc))
        event["headers"][app_module.BOUNDARY_ASSERTION_HEADER] = signer.sign(assertion)
        with (
            mock.patch.object(app_module, "_slack_handler", slack_handler),
            mock.patch.object(app_module, "_is_lambda_runtime", return_value=True),
            mock.patch.object(app_module, "_get_assertion_verifier", return_value=verifier),
        ):
            result = app_module.lambda_handler(event, mock.Mock())

    slack_handler.handle.assert_called_once()
    assert result["statusCode"] == 200


def test_the_real_gate_refuses_an_assertion_replayed_onto_a_different_body():
    """A compromised general handler holding a REAL assertion from a real
    request self-invokes with it attached to a body of its own choosing."""
    import unittest.mock as mock
    from datetime import datetime, timezone
    from urllib.parse import urlencode

    from moto import mock_aws

    import src.app as app_module
    from src.security.slack_ingress import assert_slack_request

    event, _ = _signed_slack_event()
    slack_handler = mock.Mock()
    with mock_aws():
        signer, verifier = _boundary_pair()
        assertion = assert_slack_request(event, signing_secret="ingress-secret", now=datetime.now(timezone.utc))
        token = signer.sign(assertion)

        forged = {
            "method": "NONE",
            "headers": {"x-slack-bolt-lazy-only": "1", app_module.BOUNDARY_ASSERTION_HEADER: token},
            "body": urlencode({"command": "/cloudaccess", "user_id": "U_ATTACKER"}).encode().decode(),
            "isBase64Encoded": False,
        }
        with (
            mock.patch.object(app_module, "_slack_handler", slack_handler),
            mock.patch.object(app_module, "_is_lambda_runtime", return_value=True),
            mock.patch.object(app_module, "_get_assertion_verifier", return_value=verifier),
        ):
            result = app_module.lambda_handler(forged, mock.Mock())

    slack_handler.handle.assert_not_called()
    assert result["statusCode"] == 401


def test_the_assertion_header_is_read_case_insensitively():
    """API Gateway payload format v1 preserves the client's header casing, so
    a case-sensitive lookup would refuse every genuine request on that
    format -- and the natural "fix" under deploy pressure is to drop the
    gate."""
    import unittest.mock as mock
    from datetime import datetime, timezone

    from moto import mock_aws

    import src.app as app_module
    from src.security.slack_ingress import assert_slack_request

    event, _ = _signed_slack_event()
    slack_handler = mock.Mock()
    slack_handler.handle.return_value = {"statusCode": 200, "body": ""}
    with mock_aws():
        signer, verifier = _boundary_pair()
        assertion = assert_slack_request(event, signing_secret="ingress-secret", now=datetime.now(timezone.utc))
        event["headers"]["X-Cloud-Access-Slack-Assertion"] = signer.sign(assertion)
        with (
            mock.patch.object(app_module, "_slack_handler", slack_handler),
            mock.patch.object(app_module, "_is_lambda_runtime", return_value=True),
            mock.patch.object(app_module, "_get_assertion_verifier", return_value=verifier),
        ):
            result = app_module.lambda_handler(event, mock.Mock())

    slack_handler.handle.assert_called_once()
    assert result["statusCode"] == 200


def test_a_rejection_logs_the_reason_code_and_not_the_request_body(caplog):
    """Contract pt1: log .reason, never str(exc) and never exc_info -- both
    format __cause__, which on the parse path still carries the raw body."""
    import unittest.mock as mock
    from urllib.parse import urlencode

    from moto import mock_aws

    import src.app as app_module

    canary = "CANARY_JUSTIFICATION_TEXT"
    event, _ = _signed_slack_event(body=urlencode({"command": "/cloudaccess", "text": canary}).encode())
    caplog.set_level("DEBUG")
    with mock_aws():
        _, verifier = _boundary_pair()
        with (
            mock.patch.object(app_module, "_slack_handler", mock.Mock()),
            mock.patch.object(app_module, "_is_lambda_runtime", return_value=True),
            mock.patch.object(app_module, "_get_assertion_verifier", return_value=verifier),
        ):
            app_module.lambda_handler(event, mock.Mock())

    assert "assertion_missing" in caplog.text
    assert canary not in caplog.text


_INIT_PROBE = r"""
import json, logging, os
import boto3
import botocore.client

calls = {"builds": 0, "api": []}
_real_resource, _real_client = boto3.resource, boto3.client


def _counting_resource(*args, **kwargs):
    calls["builds"] += 1
    return _real_resource(*args, **kwargs)


def _counting_client(*args, **kwargs):
    calls["builds"] += 1
    return _real_client(*args, **kwargs)


def _refuse_api_call(self, operation_name, api_params):
    calls["api"].append(operation_name)
    raise RuntimeError("network call during init: " + operation_name)


boto3.resource = _counting_resource
boto3.client = _counting_client
botocore.client.BaseClient._make_api_call = _refuse_api_call

# The gateway hop is the one network call init is allowed to make, and only
# auth.test may be made through it. Stubbed here so the probe still refuses
# every real botocore call.
import src.services.slack_client as slack_client

gateway_calls = []


def _stub_gateway_factory(function_name):
    def invoke(method, args):
        gateway_calls.append([method, dict(args)])
        return {"ok": True, "url": "https://probe.slack.test/", "team": "probe", "user": "probe-bot",
                "team_id": "T1", "user_id": "UBOT", "bot_id": "BBOT"}

    return invoke


slack_client._invoke_via_lambda = _stub_gateway_factory

import src.app as app_module
import src.core.kill_switches as kill_switches
import src.services.dynamo as dynamo

after_init = {
    "builds": calls["builds"],
    "default": dynamo._dynamodb is not None,
    "interaction": dynamo._interaction_dynamodb is not None,
    "kill_switch": kill_switches._dynamodb is not None,
    "lazy_client": app_module._slack_handler.app.listener_runner.lazy_listener_runner.lambda_client is not None,
}
dynamo._get_dynamodb()
dynamo.get_interaction_dynamodb()
kill_switches._get_dynamodb()
app_module._slack_handler.app.listener_runner.lazy_listener_runner.prime()
after_first_use = {"builds": calls["builds"] - after_init["builds"]}
lazy = app_module._slack_handler.app.listener_runner.lazy_listener_runner.lambda_client
print("PROBE_JSON" + json.dumps({
    "after_init": after_init,
    "after_first_use": after_first_use,
    "api_calls": calls["api"],
    "lazy_retries": lazy.meta.config.retries if lazy is not None else None,
    "lazy_read_timeout": lazy.meta.config.read_timeout if lazy is not None else None,
    "gateway_calls": gateway_calls,
}))
"""


def _run_init_probe(init_type: str | None) -> dict:
    import json
    import os
    import subprocess
    import sys
    from pathlib import Path

    env = dict(os.environ)
    env["AWS_LAMBDA_FUNCTION_NAME"] = "cloud-access-bot"
    env["SLACK_GATEWAY_FUNCTION_NAME"] = "cloud-access-bot-boundary"
    env.pop("AWS_LAMBDA_INITIALIZATION_TYPE", None)
    if init_type is not None:
        env["AWS_LAMBDA_INITIALIZATION_TYPE"] = init_type
    repo_root = Path(__file__).resolve().parents[1]
    completed = subprocess.run(
        [sys.executable, "-c", _INIT_PROBE],
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    line = next(line for line in completed.stdout.splitlines() if line.startswith("PROBE_JSON"))
    return json.loads(line[len("PROBE_JSON") :])


def test_provisioned_init_primes_first_use_clients_without_network():
    result = _run_init_probe("provisioned-concurrency")

    assert result["after_init"]["default"] is True
    assert result["after_init"]["interaction"] is True
    assert result["after_init"]["kill_switch"] is True
    assert result["after_init"]["lazy_client"] is True
    assert result["api_calls"] == []
    assert result["after_first_use"] == {"builds": 0}
    assert result["lazy_retries"]["total_max_attempts"] == 1
    assert result["lazy_read_timeout"] == 1.0


def test_provisioned_init_issues_exactly_one_auth_test_through_the_gateway_with_no_token_arg():
    result = _run_init_probe("provisioned-concurrency")

    assert result["gateway_calls"] == [["auth.test", {}]]


def test_on_demand_import_primes_nothing_and_makes_no_calls():
    result = _run_init_probe(None)

    assert result["after_init"]["default"] is False
    assert result["after_init"]["interaction"] is False
    assert result["after_init"]["kill_switch"] is False
    assert result["after_init"]["lazy_client"] is False
    assert result["api_calls"] == []
    assert result["gateway_calls"] == []


def test_enqueue_client_is_built_once_with_the_ack_config_and_keeps_the_payload(monkeypatch):
    import json
    import logging
    from types import SimpleNamespace

    import src.slack_lazy_runner as runner_module

    class FakeLambda:
        def __init__(self):
            self.invocations = []

        def invoke(self, **kwargs):
            self.invocations.append(kwargs)
            return {"StatusCode": 202}

    fake = FakeLambda()
    builds = []

    def build():
        builds.append(1)
        return fake

    monkeypatch.setattr(runner_module, "build_enqueue_client", build)
    arn = "arn:aws:lambda:us-east-1:123456789012:function:cloud-access:live"
    runner = runner_module.PropagatingLambdaLazyListenerRunner(logger=logging.getLogger("test"))

    for _ in range(2):
        event = {"headers": {"x-trace": "1"}, "body": "payload=%7B%7D", "method": "POST"}
        request = SimpleNamespace(
            context={"lambda_request": event, "aws_lambda_invoked_function_arn": arn},
            lazy_function_name="handle_approve_lazy",
        )
        runner.start(lambda **_: None, request)

    assert builds == [1]
    expected = {
        "headers": {
            "x-trace": "1",
            "x-slack-bolt-lazy-only": "1",
            "x-slack-bolt-lazy-function-name": "handle_approve_lazy",
        },
        "body": "payload=%7B%7D",
        "method": "NONE",
    }
    assert fake.invocations == [{"FunctionName": arn, "InvocationType": "Event", "Payload": json.dumps(expected)}] * 2


def test_the_enqueue_client_factory_carries_the_bounded_ack_config():
    from src.security.deadline import ack_client_config
    import src.slack_lazy_runner as runner_module

    config = runner_module.build_enqueue_client().meta.config
    ack = ack_client_config()

    assert (config.connect_timeout, config.read_timeout) == (ack.connect_timeout, ack.read_timeout)
    assert config.retries["total_max_attempts"] == 1


def _throttle_error():
    from botocore.exceptions import ClientError

    return ClientError(
        {"Error": {"Code": "ServiceException", "Message": "x"}, "ResponseMetadata": {"HTTPStatusCode": 500}},
        "Invoke",
    )


def _access_denied_error():
    from botocore.exceptions import ClientError

    return ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "x"}, "ResponseMetadata": {"HTTPStatusCode": 403}},
        "Invoke",
    )


class _ScriptedLambda:
    def __init__(self, outcomes):
        self._outcomes = list(outcomes)
        self.attempts = 0

    def invoke(self, **kwargs):
        self.attempts += 1
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def test_enqueue_retries_once_on_a_retryable_error_then_succeeds():
    import src.slack_lazy_runner as runner_module

    client = _ScriptedLambda([_throttle_error(), {"StatusCode": 202}])
    response = runner_module._OneRetryInvoker(client).invoke(FunctionName="f", InvocationType="Event", Payload=b"{}")

    assert response == {"StatusCode": 202}
    assert client.attempts == 2


def test_enqueue_does_not_retry_a_definite_client_error():
    import pytest as _pytest
    import src.slack_lazy_runner as runner_module

    client = _ScriptedLambda([_access_denied_error(), {"StatusCode": 202}])
    with _pytest.raises(type(_access_denied_error())):
        runner_module._OneRetryInvoker(client).invoke(FunctionName="f", InvocationType="Event", Payload=b"{}")

    assert client.attempts == 1


def test_enqueue_raises_after_exactly_two_attempts_on_a_persistent_retryable_error():
    import pytest as _pytest
    from botocore.exceptions import EndpointConnectionError
    import src.slack_lazy_runner as runner_module

    failure = EndpointConnectionError(endpoint_url="https://lambda.us-east-1.amazonaws.com")
    client = _ScriptedLambda([failure, failure, {"StatusCode": 202}])
    with _pytest.raises(EndpointConnectionError):
        runner_module._OneRetryInvoker(client).invoke(FunctionName="f", InvocationType="Event", Payload=b"{}")

    assert client.attempts == 2


def _account_select_suggestion_event(search):
    import json
    from urllib.parse import urlencode

    payload = {
        "type": "block_suggestion",
        "action_id": "account_select",
        "value": search,
        "user": {"id": "U1"},
        "team": {"id": "T1"},
        "api_app_id": "A1",
        "view": {"private_metadata": json.dumps({"cloud_provider": "tencent"})},
    }
    return {
        "requestContext": {"http": {"method": "POST"}},
        "headers": {"content-type": "application/x-www-form-urlencoded"},
        "body": urlencode({"payload": json.dumps(payload)}),
        "isBase64Encoded": False,
    }


def test_account_suggestion_through_real_app_is_gated_by_the_request_deadline(caplog):
    """The Deadline must reach the account_select options listener.

    Bolt injects ``context`` by parameter NAME. If ``handle_account_options``
    lost its ``context`` parameter (or the listener were registered without
    it), the handler would see no deadline, run unbounded, and this test
    would fail on the query assertion below.
    """
    import logging
    import unittest.mock as mock

    import src.app as app_module

    class _Table:
        calls = []

        def query(self, **kwargs):
            self.calls.append(kwargs)
            return {"Items": []}

    table = _Table()
    resource = mock.Mock()
    resource.Table.return_value = table
    short_budget = 1.0  # below one bounded attempt (1.5 s): the gate must refuse the first query

    from slack_sdk import WebClient

    # Bolt's per-request authorization calls auth.test on the local WebClient
    # (no gateway in tests). Canned here so the request reaches the listener
    # without network; the listener itself never calls Slack.
    from slack_sdk.web import SlackResponse

    canned_data = {"ok": True, "user_id": "UBOT", "bot_id": "BBOT", "team_id": "T1", "url": "https://t.slack.com/"}
    canned_auth = SlackResponse(
        client=None,
        http_verb="POST",
        api_url="https://slack.com/api/auth.test",
        req_args={},
        data=canned_data,
        headers={},
        status_code=200,
    )

    with (
        # The cached app's gateway client resolves the boundary name at call time.
        mock.patch.dict("os.environ", {"SLACK_GATEWAY_FUNCTION_NAME": "cloud-access-bot-boundary"}),
        mock.patch.object(WebClient, "auth_test", return_value=canned_auth),
        mock.patch.object(app_module, "_is_lambda_runtime", return_value=False),
        mock.patch.object(app_module, "_slack_handler", app_module._get_slack_handler()),
        mock.patch.object(app_module, "MAIN_INTERACTION_BUDGET_SECONDS", short_budget),
        mock.patch.object(app_module, "_deadline_clock", return_value=0.0),
        mock.patch("src.services.dynamo.get_interaction_dynamodb", return_value=resource),
        caplog.at_level(logging.WARNING, logger="src.handlers.options"),
    ):
        result = app_module.lambda_handler(_account_select_suggestion_event("prod"), mock.Mock())

    assert result["statusCode"] == 200
    assert table.calls == []
    assert any(
        "picker_budget_exhausted" in record.getMessage() and "pages=0" in record.getMessage()
        for record in caplog.records
    )


def test_main_lambda_handler_installs_the_invocation_remaining_time_as_the_caller_budget(monkeypatch):
    """F5: lazy listeners run synchronously inside this invocation, so the grant
    seam reached from handle_approve_lazy sees Lambda's remaining time."""
    import pytest

    import src.app as app_module
    from src.security.request_budget import current_budget

    seen = {}

    def dispatch(event, context):
        seen["remaining"] = current_budget().remaining()
        return {"statusCode": 200}

    class Context:
        def get_remaining_time_in_millis(self):
            return 9000

    monkeypatch.setattr(app_module, "_dispatch_event", dispatch)
    app_module.lambda_handler({"action": "keep_warm"}, Context())

    assert seen["remaining"] == pytest.approx(9.0, abs=0.05)
    assert current_budget() is None
