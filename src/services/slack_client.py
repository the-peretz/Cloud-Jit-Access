"""Shared Slack WebClient factory.

Originally a module-private helper (``_get_slack_client``) inside
``src.app_revoke``. Promoted here so ``src.services.sync`` (Task 4's daily
Slack-user-cache refresh) and any future caller can obtain a client without
duplicating the SSM token read. ``src.app_revoke`` now delegates to this
module instead of keeping its own copy.

THIS MODULE'S FIRST-PARTY IMPORTS ARE PINNED AT EXACTLY ``{"src.config"}``
(``tests/services/test_slack_client.py``). ``src.github_jit.revoke`` and
``src.github_jit.reconcile`` import ``get_slack_client`` from here
(function-locally) to post operator alerts, and their terraform env pins are
derived by walking this module's FULL first-party import closure -- so any
other import here reaches whatever that import reaches, whether or not
either worker's code path actually uses it. ``approval_message_presenter``
used to live here and its delegate to ``src.handlers.slack_presenter``
pulled that whole module's own (unrelated) import of
``src.handlers.github_jit`` into the closure, which reaches
``src/github_jit/inputs.py`` and its ``POLICY_AUTHORITY_TABLE`` read -- a
2026-09-22 fix-round-1 defect. It now lives in
``src.services.approval_presenter`` instead, with no import of it left here.
"""

import json
import logging
import math
import os
from collections.abc import Callable

import slack_sdk
from slack_sdk.web import SlackResponse

from src.config import _get_ssm_secret

logger = logging.getLogger(__name__)

#: The ``.token`` the gateway adapter carries.
#:
#: Bolt REQUIRES a non-None token to wire its single-workspace authorization
#: path, and its ``_init_context`` builds a fresh ``WebClient(token=...)``
#: per request from it. But this string is not a credential and cannot become
#: one: the adapter overrides ``api_call``, so nothing is ever sent anywhere
#: using it. It deliberately does NOT start with ``xoxb-`` -- that prefix
#: would set ``context.bot_token`` (Bolt classifies tokens by it) and would
#: trip secret scanners on a value that is not a secret.
GATEWAY_MARKER_TOKEN = "gateway-adapter-no-credential"

#: Env var naming the trusted boundary Lambda. Its ABSENCE in the Lambda
#: runtime is a hard failure, not a fallback to a direct token: falling back
#: is exactly how the boundary would get quietly bypassed in production.
GATEWAY_FUNCTION_ENV_VAR = "SLACK_GATEWAY_FUNCTION_NAME"

#: The boundary qualifier every gateway call is invoked through.
#:
#: WITHOUT IT THIS INVOKE HITS $LATEST -- which after any apply is the newest
#: version, never canaried, and NOT the version the `live` alias serves. A
#: rollback moves the alias and leaves this path still calling the bad code,
#: which is the exact hole spec 4.5's "every invoker names an alias" bullet
#: exists to close (ruling P3-R20 closed the same hole on the revoke worker).
#:
#: A MODULE CONSTANT, not appended to the env var's value: the env var stays
#: the BARE function name in terraform (lambda.tf, api_v1.tf), because it is
#: also what the caller identifies the boundary by, and a value carrying a
#: qualifier would have to be un-suffixed by anything that wanted the name
#: alone. Not read from SELF_INVOKE_QUALIFIER either -- that variable is
#: api-only and does not exist on main or revoke, all three of which reach
#: Slack through this one function.
SLACK_GATEWAY_INVOKE_QUALIFIER = "live"

#: The timeouts every gateway invoke carries unless a caller bounds it. Exported so
#: src.app clamps against these values rather than restating them.
DEFAULT_CONNECT_TIMEOUT = 5
DEFAULT_READ_TIMEOUT = 35

#: Bounded invoke closures per (function, connect, read) bucket, one per container.
#: Each closure builds its boto3 client on first use, so a request that never calls
#: Slack builds nothing, and requests in one bucket share one warm connection pool.
_bounded_invokes: dict[tuple[str, float, float], Callable] = {}


class GatewayWebClient(slack_sdk.WebClient):
    """A ``WebClient`` whose every call goes to the trusted gateway.

    WHY SUBCLASS RATHER THAN DUCK-TYPE. Bolt raises ``BoltError`` unless
    ``client`` is a ``WebClient`` instance, and the handlers already rely on
    the real return type (``submission_delivery.py`` and ``modals.py`` both
    branch on ``.data`` being a dict).

    WHY OVERRIDE ``api_call`` AND NOT INDIVIDUAL METHODS. Every generated
    method on ``WebClient`` -- ``chat_postMessage``, ``views_open``,
    ``users_info``, and Bolt's own ``auth_test`` -- funnels through
    ``api_call``. Wrapping the handful of methods in use today would leave
    every other one reaching Slack directly the moment someone called it.
    One seam cannot be forgotten.
    """

    def __init__(self, *, invoke, **kwargs):
        super().__init__(token=GATEWAY_MARKER_TOKEN, **kwargs)
        self._invoke = invoke

    def api_call(
        self, api_method, *, http_verb="POST", files=None, data=None, params=None, json=None, headers=None, auth=None
    ):
        args = {}
        for source in (json, data, params):
            if source:
                args.update({key: value for key, value in source.items() if value is not None})
        if files:
            # No call in this codebase uploads a file, and silently dropping
            # one would corrupt the call rather than fail it.
            raise NotImplementedError("file uploads are not supported through the Slack gateway")
        # Bolt's init-time auth.test passes this adapter's own marker as a
        # token argument. Only the marker is removed: any other token is the
        # caller's choice and crosses the boundary unchanged.
        if args.get("token") == GATEWAY_MARKER_TOKEN:
            del args["token"]

        payload = self._invoke(api_method, args)

        response = SlackResponse(
            client=self,
            http_verb=http_verb,
            api_url=f"https://slack.com/api/{api_method}",
            req_args={"json": args},
            data=payload,
            headers={},
            status_code=200,
        )
        # validate() raises SlackApiError on ok:false, exactly as the real
        # client does -- so a gateway denial lands in the SAME except clauses
        # the handlers already have, rather than sailing past all of them as
        # a novel type or, worse, being mistaken for success.
        return response.validate()


def _build_lambda_client(connect_timeout: float, read_timeout: float):
    import boto3
    from botocore.config import Config

    # BOUNDED, NOT DEFAULT. An unconfigured client inherits botocore's 60s
    # connect/read timeout and up to 5 legacy retries. ``github_reconcile``
    # has a 240s Lambda timeout and sweeps every due item in one pass, and
    # ``_deduplicated`` (src/github_jit/reconcile.py) claims an incident's
    # ``notified_at`` BEFORE calling ``_default_alert`` -- only an exception
    # reaching its ``except Exception`` rolls that claim back via
    # ``_undeliver``. If this call hangs long enough for the Lambda itself to
    # be killed, no exception is ever raised, the claim is never rolled back,
    # and every later sweep logs ``incident_still_open`` forever: the
    # permanent-silence failure the reconcile lane's raise exists to prevent,
    # reached under exactly the condition it was designed for (a Slack/
    # boundary outage). The boundary Lambda itself has a 30s timeout, so
    # ``read_timeout=35`` is deliberately ABOVE it -- any post the boundary
    # can complete still completes; this only bounds the hang. This client is
    # shared with the main Slack handler and the cloud revoke lane, both on
    # 30s Lambdas where a 60s read timeout was never reachable anyway, so the
    # only behaviour change there is dropping legacy retries on Lambda-service
    # throttles.
    #
    # ``total_max_attempts``, NOT ``max_attempts``. botocore's ``max_attempts``
    # counts RETRIES after the initial request, so ``max_attempts=1`` still
    # allows a second attempt -- doubling the worst-case hang this Config
    # exists to bound. ``total_max_attempts=1`` counts the initial request
    # itself, so a value of 1 means no retry at all. Halving the worst-case
    # hang IS the point: retrying here is also the wrong LAYER to retry at --
    # the reconcile lane already retries correctly, one level up, by raising
    # on a failed post so ``_undeliver`` rolls the incident claim back and the
    # next sweep retries it. A call whose entire problem is that it must not
    # hang should not also retry internally.
    return boto3.client(
        "lambda",
        region_name=os.environ.get("AWS_REGION", "us-east-1"),
        config=Config(connect_timeout=connect_timeout, read_timeout=read_timeout, retries={"total_max_attempts": 1}),
    )


def _invoke_with(function_name: str, get_client: Callable):
    """The gateway invoke closure; ``get_client`` supplies the boto3 client per call."""

    def invoke(method, args):
        response = get_client().invoke(
            FunctionName=function_name,
            Qualifier=SLACK_GATEWAY_INVOKE_QUALIFIER,
            InvocationType="RequestResponse",
            Payload=json.dumps({"action": "slack_api", "method": method, "args": args}),
        )
        body = json.loads(response["Payload"].read())
        if not isinstance(body, dict):
            raise TypeError("Slack gateway returned an unreadable response")
        return body

    return invoke


def _invoke_via_lambda(
    function_name: str, *, connect_timeout: float = DEFAULT_CONNECT_TIMEOUT, read_timeout: float = DEFAULT_READ_TIMEOUT
):
    client = _build_lambda_client(connect_timeout, read_timeout)
    return _invoke_with(function_name, lambda: client)


def quantize_timeout_down(seconds: float) -> float:
    """``seconds`` floored to a 0.1 s step, so nearby budgets share one cached client.

    Never above the input (the round guards float noise such as 1.2 * 10 -> 11.99...),
    and never below 0.5 for an input of at least 0.5.
    """
    return math.floor(round(seconds * 10, 9)) / 10


def _gateway_invoke_for_bucket(function_name: str, *, connect_timeout: float, read_timeout: float):
    key = (function_name, connect_timeout, read_timeout)
    invoke = _bounded_invokes.get(key)
    if invoke is None:
        built = []

        def get_client():
            # Built on the first real invoke in this bucket, not when the bucket is created.
            if not built:
                built.append(_build_lambda_client(connect_timeout, read_timeout))
            return built[0]

        invoke = _invoke_with(function_name, get_client)
        _bounded_invokes[key] = invoke
    return invoke


def clear_bounded_gateway_invokes() -> None:
    """Drop every cached bounded invoke. Called by the test reset helper."""
    _bounded_invokes.clear()


def get_bounded_gateway_client(*, connect_timeout: float, read_timeout: float) -> GatewayWebClient:
    """A gateway client for ONE request, its invoke bounded and cached per 0.1 s bucket.

    Lambda-only: it reads the gateway function name exactly as ``get_slack_client``
    does, and fails loudly if it is unset rather than falling back to a token.
    The shared default client is never touched.
    """
    function_name = os.environ[GATEWAY_FUNCTION_ENV_VAR]
    invoke = _gateway_invoke_for_bucket(
        function_name,
        connect_timeout=quantize_timeout_down(connect_timeout),
        read_timeout=quantize_timeout_down(read_timeout),
    )
    return GatewayWebClient(invoke=invoke)


def get_slack_client():
    """The Slack capability general code gets.

    IN LAMBDA this is the gateway adapter, ALWAYS -- even if a bot token
    happens to be present in the environment. Preferring a token when one is
    readable is precisely the bypass this boundary exists to remove, and it
    is the shape a future "quick fix" would take.

    LOCALLY (no Lambda runtime) there is no boundary to call, so a direct
    client is built from the developer's own token.
    """
    if os.environ.get("AWS_LAMBDA_FUNCTION_NAME"):
        # KeyError, not a fallback: an unconfigured gateway must fail loudly
        # at the first Slack call rather than silently reverting to a token.
        function_name = os.environ[GATEWAY_FUNCTION_ENV_VAR]
        return GatewayWebClient(invoke=_invoke_via_lambda(function_name))

    token = _get_ssm_secret("SSM_SLACK_BOT_TOKEN", "SLACK_BOT_TOKEN")
    if not isinstance(token, str) or not token:
        raise RuntimeError("Slack bot token is unavailable")
    return slack_sdk.WebClient(token=token)
