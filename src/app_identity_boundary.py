"""The trusted Slack identity boundary Lambda.

This is the ONLY process in the system that holds the Slack signing secret or
the Slack bot token. Design section 4 point 1 requires exactly that: a
trusted authentication boundary outside the general request handlers, which
"exclusively" holds the signing secret, because a general handler that holds
it can forge the evidence the authority is asked to trust.

IT HAS TWO JOBS.

1. INGRESS. Slack posts here first. This process verifies the signature over
   the original bytes, enforces freshness, mints a KMS-signed assertion bound
   to sha256 of those bytes, and forwards the request VERBATIM -- same event,
   plus one header -- to the general handler. The general handler verifies
   that assertion and refuses anything without one. It can verify
   (``kms:Verify``) but cannot mint (``kms:Sign``), so it cannot forge a
   request to itself, which it would otherwise be able to do: Bolt implements
   lazy listeners as a self-invoke, so the general role necessarily holds
   ``lambda:InvokeFunction`` on itself.

2. EGRESS. Every Slack API call the whole system makes arrives here as an
   invoke and is checked by the gateway before it reaches Slack. That is what
   stops ordinary code editing a protected approval message into a misleading
   one -- a forgery the bot token alone is enough for, and which no signature
   check downstream would ever notice, because none of them cover the
   message text.

WHY THE EVENT IS FORWARDED UNCHANGED. ``SlackRequestHandler`` reads
``requestContext``, ``isBase64Encoded`` and the raw body, and Bolt's lazy
runner re-sends ``context["lambda_request"]`` -- the whole original event --
when it self-invokes. Reshaping the event here would break both, and the
assertion binds the body hash, so a reshaped body would fail its own check.

WARMING. A provisioned-concurrency INIT only runs this module's top level
(~0.4 s); every getter below was written lazy, so a first REQUEST in a
freshly-initialised environment used to pay for whichever of SSM, KMS,
slack_sdk, FastAPI/Mangum or the GitHub stores that request's own code path
touched -- an on-demand cold start's p50 was 4.8 s, and a first SCIM call paid
~6 s (findings.md, 2026-09-23). ``_warm()`` moves every one of those lazy
islands to run at init instead, so a PC environment already holds all of them
before its first request arrives. It runs ONLY when
``AWS_LAMBDA_INITIALIZATION_TYPE`` is ``provisioned-concurrency``
(``_should_warm_at_import``): an ON-DEMAND spillover environment -- one that
answers a request because the PC pool is exhausted -- would otherwise pay for
EVERY island up front instead of only the one its single request actually
needs, which is strictly worse for exactly the case the lazy design was
written for, and stays exactly that lazy after this change. ``_warm()`` RAISES
rather than swallowing a failure: a broken SSM secret or parameter grant must
fail the version's PC allocation, so terraform apply stops the release before
CodeDeploy ever shifts traffic to it, rather than the first user finding out.
The signing secret is still cached exactly as before -- per environment, for
that environment's lifetime -- so warming introduces no new rotation story.
"""

from __future__ import annotations

import functools
import json
import logging
import os
import re
import time
from collections.abc import Callable, Mapping
from contextvars import ContextVar
from datetime import UTC, datetime

from src.core.manifest import EntrypointManifest
from src.core.readiness import READINESS_ACTION, readiness
from src.handlers.boundary_runtime import BoundaryRuntime
from src.handlers.boundary_runtime import register as _register_runtime
from src.security.log_token_guard import install_token_namespace_guard

logging.basicConfig(level=logging.INFO)
# basicConfig alone is a no-op in Lambda: awslambdaric attaches its own root
# handler at WARNING before this module imports. Mirrors src/app.py.
logging.getLogger().setLevel(logging.INFO)
# Anonymous routes served here (/oauth/*, refused /scim, ...) log raw request
# values; neutralise the SCIM alarm-token namespace in any record the dedicated
# emitters did not mark, so request text cannot move a metric filter.
install_token_namespace_guard()

# mangum's INFO access line ("METHOD path status") echoes the request-controlled
# path into the log group the SCIM metric filters read. Nothing consumes it (no
# filter, runbook or query), so it is silenced here: an unauthenticated request
# whose path spells a filter token must not move an alarm metric.
logging.getLogger("mangum.http").setLevel(logging.WARNING)

logger = logging.getLogger(__name__)

BOUNDARY_ASSERTION_HEADER = "x-cloud-access-slack-assertion"

INVOKE_CONNECT_TIMEOUT_SECONDS = 2
SLACK_INVOKE_READ_TIMEOUT_SECONDS = 8
WEB_INVOKE_READ_TIMEOUT_SECONDS = 26
WEB_RESPONSE_SAFETY_MARGIN_SECONDS = 3
WEB_MIN_READ_TIMEOUT_SECONDS = 2

# Monotonic instant at which this invocation must have answered, set by
# lambda_handler for web requests only (None = no Lambda context: tests/local).
_web_deadline: ContextVar[float | None] = ContextVar("boundary_web_deadline", default=None)


def _web_read_timeout(remaining_seconds: float | None) -> float | None:
    """Read timeout for the downstream web invoke, or None if too little time is left to try."""
    if remaining_seconds is None:
        return WEB_INVOKE_READ_TIMEOUT_SECONDS
    read = remaining_seconds - INVOKE_CONNECT_TIMEOUT_SECONDS - WEB_RESPONSE_SAFETY_MARGIN_SECONDS
    if read < WEB_MIN_READ_TIMEOUT_SECONDS:
        return None
    return min(read, WEB_INVOKE_READ_TIMEOUT_SECONDS)


def _web_read_timeout_now() -> float | None:
    deadline = _web_deadline.get()
    return _web_read_timeout(None if deadline is None else deadline - time.monotonic())


def _invoke_config(read_timeout: float):
    """A Lambda client config that will NOT retry.

    botocore's default retry mode is ``legacy``, which DOES retry -- so a
    read timeout on a forwarded approve/deny/revoke re-invokes it, applying
    the mutation twice with no way to tell after the fact.

    On the SLACK side it is worse than a duplicated write: Bolt implements
    lazy listeners as a self-invoke, so a retried ack invoke starts TWO lazy
    runs and approves twice.

    ``mode`` is named explicitly rather than left to the default so a future
    botocore default change cannot silently reintroduce legacy retry.

    The trade-off, taken deliberately: a transient connect failure is now
    surfaced instead of retried. That is acceptable because Slack retries on
    its own and the console can retry a read, whereas a duplicated approval
    cannot be undone.
    """
    from botocore.config import Config

    return Config(
        retries={"max_attempts": 0, "mode": "standard"},
        connect_timeout=INVOKE_CONNECT_TIMEOUT_SECONDS,
        read_timeout=read_timeout,
    )


def _invoke_timeout_errors():
    from botocore.exceptions import ConnectTimeoutError, EndpointConnectionError, ReadTimeoutError

    return (ReadTimeoutError, ConnectTimeoutError, EndpointConnectionError)


_signer = None
_gateway = None
_slack_client = None
_web_signer = None
_oauth_handler = None
_ack_lambda_client = None
_protected_store = None
_ack_verify_gateway = None


def _now():
    """The interaction path's one clock seam (Task 12 CARRY).

    Every call site that would otherwise read ``datetime.now(UTC)`` directly
    -- ``verify_slack_request``, ``dispatch_decision``, ``dispatch_submission``
    -- calls this instead, so a TEST can monkeypatch ONE function to pin every
    one of them to the SAME fixed instant. Production makes no such promise:
    each call is its own ``datetime.now(UTC)``, so two calls in one
    invocation can differ by however long the work between them took. Nothing
    on this path depends on them being identical -- only on each being a
    genuine, monotonically-increasing wall-clock reading.
    """
    return datetime.now(UTC)


def _get_ack_lambda_client():
    """The bounded, no-botocore-retry Lambda client for the ack-path F/A
    invokes (Task 18a; §6.6's ``Config(connect_timeout=0.5, read_timeout=1.0,
    retries={"total_max_attempts": 1})``, cached in ``_warm()``).

    A SEPARATE client from ``_forward``'s: that one is deliberately built
    FRESH every call (see its own docstring) because it fronts a synchronous
    web/Slack forward that can legitimately run many seconds. The ack-path F/A
    invokes are fire-and-forget ``Event`` sends inside the 2.5 s handler
    budget, so a cached, reused client is the right shape here -- the same
    "warm at PC init, lazy on-demand" discipline every other object in this
    module follows.
    """
    global _ack_lambda_client
    if _ack_lambda_client is None:
        import boto3

        from src.security.deadline import ack_client_config

        _ack_lambda_client = boto3.client(
            "lambda", region_name=os.environ.get("AWS_REGION", "us-east-1"), config=ack_client_config()
        )
    return _ack_lambda_client


def _get_ack_verify_gateway() -> "SlackGateway":  # noqa: F821 -- imported lazily below
    """The gateway ``dispatch_decision``/``dispatch_submission`` verify the
    CLICKED coordinate through (Opus review, Task 18b fix round 1).

    Every click on this ack path calls ``gateway.verify_click_coordinate`` --
    a DynamoDB read -- before anything else is authorized. Passing
    ``_get_gateway()`` (the long-lived EGRESS gateway, built over the
    UNBOUNDED, shared ``_get_protected_store()``) there left that read
    outside §6.6's bounded-client contract: every OTHER DynamoDB access on
    this path (the decision stores, ``_ack_gateway``'s own re-render/
    ephemeral) is bounded, but the very first read a click makes was not.

    Built over ``_get_slack_client()`` (the same long-lived ``WebClient``
    ``_get_gateway()`` uses -- this gateway is never used to CALL Slack, only
    to verify a coordinate, so no per-request timeout derivation is needed
    here the way ``_ack_gateway``'s fresh, deadline-scoped client needs) and
    the BOUNDED ``_get_decision_stores(bounded=True)["protected_store"]`` --
    the SAME bounded store ``_ack_gateway`` already uses, so a click's
    coordinate check and its eventual re-render/ephemeral read the identical
    fail-fast store. Cached, built at ``_warm()``.
    """
    global _ack_verify_gateway
    if _ack_verify_gateway is None:
        from src.security.slack_gateway import SlackGateway

        _ack_verify_gateway = SlackGateway(
            slack_client=_get_slack_client(), protected_store=_get_decision_stores(bounded=True)["protected_store"]
        )
    return _ack_verify_gateway


def _get_protected_store():
    """The ``ProtectedMessageStore``, cached per process -- shared by
    ``_get_gateway()`` and ``_ack_gateway()`` (Task 18a), so the ack path's
    own gateway does not pay a fresh ``boto3.resource`` construction inside
    the 2.5 s budget on every call. Built at PC init by ``_warm()`` (via
    ``_get_gateway()``, which already calls this); left lazy on-demand for
    the same spillover-cold-start reason every other object here is.
    """
    global _protected_store
    if _protected_store is None:
        import boto3

        from src.security.protected_messages import ProtectedMessageStore

        _protected_store = ProtectedMessageStore(
            table=boto3.resource("dynamodb", region_name=os.environ.get("AWS_REGION", "us-east-1")).Table(
                os.environ["PROTECTED_MESSAGES_TABLE"]
            )
        )
    return _protected_store


def _ack_gateway(deadline) -> "SlackGateway | None":  # noqa: F821 -- imported lazily below
    """The gateway the ack path re-renders/ephemerals through, over a
    dedicated ``WebClient(timeout=deadline.slack_timeout())`` (§6.6).

    Returns ``None`` when ``deadline.slack_timeout()`` is ``None`` -- the
    caller MUST check that first (this function does not skip the Slack call
    itself; it cannot build a client with no timeout to give it). ONLY the
    ``WebClient`` is built fresh per call: the timeout is a function of the
    CALLER's remaining budget, which is different on every invocation, unlike
    ``_get_gateway()``'s long-lived client used everywhere else in this
    module. The protected store is the BOUNDED one (Task 18b:
    ``_get_decision_stores(bounded=True)["protected_store"]``), never the
    unbounded, shared ``_get_protected_store()`` -- every DynamoDB read THIS
    gateway makes (its re-render ``chat.update``/ephemeral path, and
    ``record_protected`` when F later records a coordinate) must fail fast
    inside the 2.5s handler deadline rather than pay botocore's default retry
    schedule. Cached (built once at ``_warm()``), so a fresh ``boto3.resource``
    construction on every ack-path call is exactly the per-request cost
    ``_warm()`` exists to avoid paying.

    THIS IS NOT THE GATEWAY THE CLICKED COORDINATE IS VERIFIED AGAINST.
    ``dispatch_decision``/``dispatch_submission`` call
    ``verify_click_coordinate`` on a SEPARATE gateway, ``_get_ack_verify_
    gateway()`` (fix round 1) -- built over the same bounded protected store,
    but over ``_get_slack_client()``'s long-lived client rather than a
    deadline-scoped one, since it is never used to call Slack.
    """
    timeout = deadline.slack_timeout()
    if timeout is None:
        return None
    import slack_sdk

    from src.security.slack_gateway import SlackGateway

    client = _observe_token_errors(slack_sdk.WebClient(token=_config()["SLACK_BOT_TOKEN"], timeout=timeout))
    protected_store = _get_decision_stores(bounded=True)["protected_store"]
    return SlackGateway(slack_client=client, protected_store=protected_store)


_EMAIL_LOOKUP_MIN_TIMEOUT_SECONDS = 0.5


def _email_lookup_gateway(deadline) -> "SlackGateway | None":  # noqa: F821 -- imported lazily below
    """The gateway for the web/MCP requester Slack lookup (``users.lookupByEmail``) ONLY.

    Not :func:`_ack_gateway`: that one carries the SDK's default connection-retry handler (one
    re-send after ``0.5 + random()`` s, so a reset can run a 1.5 s call to ~4.5 s) and builds the
    ack-path stores. This client has ``retry_handlers=[]`` and a timeout of
    ``min(SLACK_EMAIL_LOOKUP_TIMEOUT_SECONDS, deadline.remaining())``; the caller's sub-deadline is
    ``min(2.0, remaining - 8.0)``, so the call can never outrun it. ``None`` when under 0.5 s is left.
    The lookup touches no protected-message row, so there is no store.
    """
    from src.security.deadline import SLACK_EMAIL_LOOKUP_TIMEOUT_SECONDS

    timeout = min(SLACK_EMAIL_LOOKUP_TIMEOUT_SECONDS, deadline.remaining())
    if timeout < _EMAIL_LOOKUP_MIN_TIMEOUT_SECONDS:
        return None
    import slack_sdk

    from src.security.slack_gateway import SlackGateway

    client = _observe_token_errors(
        slack_sdk.WebClient(token=_config()["SLACK_BOT_TOKEN"], timeout=timeout, retry_handlers=[])
    )
    return SlackGateway(slack_client=client, protected_store=None)


def _approver_email_resolver(slack_user_id: str, timeout: float) -> str | None:
    """The ``ApproverPolicy(..., approver_email_resolver=...)`` callable
    (self-approval design, R2): resolve one approving clicker's Slack profile
    email, over a FRESH ``WebClient(timeout=timeout)`` built exactly the way
    ``_ack_gateway`` builds its own client (§6.6) -- never
    ``_get_slack_client()`` (no timeout; runs at the SDK's 30s default) and
    never ``src.services.submission_delivery._resolve_requester_email``
    (three attempts, no per-call timeout): either would starve the 0.5s
    budget ``verify_not_requester`` gates this call on.

    Propagates any exception (a timeout, a ``SlackApiError``) unchanged --
    ``verify_not_requester`` is what maps a failure to a fail-closed ``busy``
    refusal; this function does not decide that.

    ``retry_handlers=[]`` (Opus review, I1): ``slack_sdk``'s DEFAULT
    ``WebClient`` carries a ``ConnectionErrorRetryHandler`` that retries once
    on a connection error, after sleeping ``0.5 + random()`` seconds --
    measured at 2.16s against a blackhole endpoint, versus 0.50s with
    retries disabled. This call's own gate
    (``APPROVER_LOOKUP_TIMEOUT_SECONDS + POLICY_FLOOR_SECONDS``) reserves
    only 2.0s of budget, so the SDK's default retry would silently turn a
    single slow/failed connection into a lookup that outruns the budget the
    caller already checked -- risking missing Slack's own 3s ack deadline.
    ``_ack_gateway``'s identical ``WebClient`` construction (a few lines up)
    is NOT changed here: it is out of scope for this fix and is a follow-up.
    """
    import slack_sdk

    from src.security.decision_dispatch import lookup_approver_email

    client = _observe_token_errors(
        slack_sdk.WebClient(token=_config()["SLACK_BOT_TOKEN"], timeout=timeout, retry_handlers=[])
    )
    return lookup_approver_email(client, slack_user_id)


def _config() -> dict:
    from src.config import get_slack_config

    return get_slack_config()


def _within_replay_window(event: dict) -> bool:
    """True if the request carries a signature header and an in-window integer timestamp.

    Gates the secret re-read: a forged request with a stale or missing
    timestamp must not cost an SSM read.
    """
    from src.security.slack_ingress import ASSERTION_TTL_SECONDS

    headers = event.get("headers")
    if not isinstance(headers, Mapping):
        return False
    normalized = {key.lower(): value for key, value in headers.items() if isinstance(key, str)}
    if not normalized.get("x-slack-signature"):
        return False
    try:
        signed_epoch = int(normalized.get("x-slack-request-timestamp"))
    except (TypeError, ValueError):
        return False
    return abs(_now().timestamp() - signed_epoch) <= ASSERTION_TTL_SECONDS


def _assert_slack_request_with_rotation(event: dict):
    """``assert_slack_request``, re-reading the signing secret once after a signature mismatch.

    Slack gives no overlap window when the signing secret is regenerated. The
    request is verified against exactly ONE secret: the cached one, or the one
    just re-read (rate-limited per container by ``refresh_slack_secret``).
    Any failure to refresh leaves the original rejection in force.
    """
    from src.config import refresh_slack_secret
    from src.security.slack_ingress import IngressRejected, assert_slack_request

    secret = _config()["SLACK_SIGNING_SECRET"]
    try:
        return assert_slack_request(event, signing_secret=secret, now=_now())
    except IngressRejected as rejection:
        if rejection.reason != "invalid_signature" or not _within_replay_window(event):
            raise
        try:
            refreshed = refresh_slack_secret("SLACK_SIGNING_SECRET")
            fresh = _config()["SLACK_SIGNING_SECRET"] if refreshed else secret
        except Exception as exc:
            # Fail closed: the original rejection stands.
            logger.warning(
                "credential_refresh source=slack_signing_secret outcome=read_failed exception_class=%s",
                type(exc).__name__,
            )
            raise rejection from None
        if not refreshed:
            raise
        if fresh == secret:
            logger.warning("credential_refresh source=slack_signing_secret outcome=unchanged")
            raise
        logger.warning("credential_refresh source=slack_signing_secret outcome=changed")
        return assert_slack_request(event, signing_secret=fresh, now=_now())


def _github_modal_metadata_key() -> bytes:
    from src.security.modal_metadata import derive_metadata_key

    return derive_metadata_key(_config()["SLACK_SIGNING_SECRET"])


def _get_signer():
    global _signer
    if _signer is None:
        import boto3

        from src.security.slack_ingress import AssertionSigner

        _signer = AssertionSigner(
            kms_client=boto3.client("kms", region_name=os.environ.get("AWS_REGION", "us-east-1")),
            key_id=os.environ["SLACK_ASSERTION_KEY_ID"],
        )
    return _signer


def _get_slack_client():
    """The one real WebClient in the system.

    Built DIRECTLY from the token rather than through
    ``src.services.slack_client.get_slack_client`` -- that factory returns
    the gateway adapter in the Lambda runtime, so using it here would make
    this process call itself forever. The boundary's environment
    deliberately omits SLACK_GATEWAY_FUNCTION_NAME so the mistake fails
    loudly rather than recursing.
    """
    global _slack_client
    if _slack_client is None:
        import slack_sdk

        _slack_client = _observe_token_errors(slack_sdk.WebClient(token=_config()["SLACK_BOT_TOKEN"]))
    return _slack_client


# Slack token-auth errors that a rotated bot token explains. ``not_authed`` (no
# token sent) is a wiring fault, not a rotation, and is deliberately absent.
SLACK_TOKEN_AUTH_ERRORS = frozenset({"invalid_auth", "token_revoked", "account_inactive", "token_expired"})


def _get_gateway():
    global _gateway
    if _gateway is None:
        from src.security.slack_gateway import SlackGateway

        _gateway = SlackGateway(slack_client=_get_slack_client(), protected_store=_get_protected_store())
    return _gateway


def _drop_slack_clients() -> None:
    """Forget every client built on the bot token so the next use rebuilds on the current one.

    The Bolt client and ``post_github_approval`` reach Slack through
    ``_get_gateway()`` on every call, and the ack-path clients are built per
    call from the config cache, so dropping these three is enough for all of them.
    """
    global _slack_client, _gateway, _ack_verify_gateway
    _slack_client = _gateway = _ack_verify_gateway = None


def _on_slack_token_error(failure) -> None:
    """After a token-auth error on any boundary Slack call: one gated re-read of the bot token.

    No retry here; the next call heals. Fail closed: any exception keeps the old token.
    """
    response = getattr(failure, "response", None)
    if (response.get("error") if hasattr(response, "get") else None) not in SLACK_TOKEN_AUTH_ERRORS:
        return
    from src.config import refresh_slack_secret

    old = _config().get("SLACK_BOT_TOKEN")
    try:
        refreshed = refresh_slack_secret("SLACK_BOT_TOKEN")
        fresh = _config().get("SLACK_BOT_TOKEN") if refreshed else old
    except Exception as exc:
        logger.warning(
            "credential_refresh source=slack_bot_token outcome=read_failed exception_class=%s",
            type(exc).__name__,
        )
        return
    if not refreshed:
        return
    if fresh == old:
        logger.warning("credential_refresh source=slack_bot_token outcome=unchanged")
        return
    logger.warning("credential_refresh source=slack_bot_token outcome=changed")
    _drop_slack_clients()


def _observe_token_errors(client):
    """Make ``client`` report a Slack token-auth error to ``_on_slack_token_error`` before re-raising it.

    Done by swapping the instance's class, not by assigning an instance
    attribute: ``SlackGateway`` ``copy.copy``s the client for
    ``post_github_approval`` (retry_handlers=[]), and a copied instance
    attribute would still be bound to the ORIGINAL client and its retries.
    """
    from slack_sdk.errors import SlackApiError

    base = type(client)

    def api_call(self, *args, **kwargs):
        try:
            return base.api_call(self, *args, **kwargs)
        except SlackApiError as failure:
            _on_slack_token_error(failure)
            raise

    client.__class__ = type(base.__name__, (base,), {"api_call": api_call})
    return client


BOT_TOKEN_RECHECK_SECONDS = 300
_bot_token_checked_at: float | None = None


def _recheck_bot_token_if_due() -> None:
    """At most every 300 s per container, compare the cached bot token with SSM.

    Run only from ``handle_slack_api_call``, which is not on the 3 s ack path:
    the bounded read (0.5 s connect, 1.0 s read, one attempt, fails closed) is
    never paid by an ack. Ack-path containers heal through the error trigger.
    """
    global _bot_token_checked_at
    now = time.monotonic()
    if _bot_token_checked_at is None:
        _bot_token_checked_at = now  # cold container: the token was just read
        return
    if now - _bot_token_checked_at < BOT_TOKEN_RECHECK_SECONDS:
        return
    _bot_token_checked_at = now
    from src.config import refresh_slack_secret

    old = _config()["SLACK_BOT_TOKEN"]
    try:
        if refresh_slack_secret("SLACK_BOT_TOKEN") and _config()["SLACK_BOT_TOKEN"] != old:
            logger.warning("credential_refresh source=slack_bot_token outcome=changed")
            _drop_slack_clients()
    except Exception as exc:
        logger.warning(
            "credential_refresh source=slack_bot_token outcome=read_failed exception_class=%s",
            type(exc).__name__,
        )


def _forward(event: dict, assertion_token: str) -> dict:
    """Invoke the general handler with the ORIGINAL event plus the assertion."""
    # A FRESH client every call, deliberately: a cached one can hold a
    # keep-alive connection across a PC freeze/idle gap that the far end has
    # since closed, and a retry-free client (max_attempts: 0) turns that into
    # an unhandled ConnectionClosedError -- a 502 -- instead of our own 504.
    import boto3

    client = boto3.client(
        "lambda",
        region_name=os.environ.get("AWS_REGION", "us-east-1"),
        config=_invoke_config(SLACK_INVOKE_READ_TIMEOUT_SECONDS),
    )
    forwarded = dict(event)
    headers = dict(forwarded.get("headers") or {})
    # Overwrite, never merge: an inbound request may carry a header of this
    # name, and honouring a caller-supplied one would let anyone on the
    # internet choose the actor the general handler believes in.
    for name in [key for key in headers if isinstance(key, str) and key.lower() == BOUNDARY_ASSERTION_HEADER]:
        headers.pop(name)
    headers[BOUNDARY_ASSERTION_HEADER] = assertion_token
    forwarded["headers"] = headers

    try:
        response = client.invoke(
            FunctionName=os.environ["MAIN_LAMBDA_ALIAS_ARN"],
            InvocationType="RequestResponse",
            Payload=json.dumps(forwarded),
        )
    except _invoke_timeout_errors() as error:
        # Caught SPECIFICALLY, never a blind except: a genuine fault in the
        # handler must still surface rather than being flattened into a 504.
        # Exception class only -- the event carries the raw signed body.
        logger.warning("Slack forward timed out (exception_class=%s)", type(error).__name__)
        return {"statusCode": 504, "body": "upstream timeout", "headers": {}}
    return json.loads(response["Payload"].read())


def _get_web_signer():
    """The KMS ``Sign``-capable signer for WEB assertions.

    A SEPARATE key from the Slack boundary's, deliberately. The two assertion
    families have different schemas and different audiences, and sharing one
    key would make the name lie about what it protects -- as well as widening
    the blast radius of a single key compromise across both surfaces.
    """
    global _web_signer
    if _web_signer is None:
        import boto3

        from src.security.web_ingress import WebAssertionSigner

        _web_signer = WebAssertionSigner(
            kms_client=boto3.client("kms", region_name=os.environ.get("AWS_REGION", "us-east-1")),
            key_id=os.environ["WEB_ASSERTION_KEY_ID"],
        )
    return _web_signer


def _get_oauth_handler():
    """The Mangum adapter for the boundary's own OAuth app."""
    global _oauth_handler
    if _oauth_handler is None:
        from mangum import Mangum

        from src.security.oauth_boundary import create_oauth_app

        # lifespan="off": this app has no MCP mount and therefore no lifespan
        # to run, unlike src/api/handler.py's.
        _oauth_handler = Mangum(create_oauth_app(), lifespan="off")
    return _oauth_handler


_scim_handler = None
_scim_adapter_active: ContextVar[bool] = ContextVar("scim_adapter_active", default=False)


def _allow_mangum_log(record: logging.LogRecord) -> bool:
    # Mangum logs raw paths and tracebacks outside the ASGI middleware.
    # Its logger is shared with OAuth, so only suppress this request context.
    return not _scim_adapter_active.get()


def _get_scim_handler():
    """The Mangum adapter for the boundary's own SCIM app (Task 8)."""
    global _scim_handler
    if _scim_handler is None:
        from mangum import Mangum

        from src.security.directory_ingress import create_scim_app

        # lifespan="off" for the same reason the OAuth app uses it: no MCP
        # mount, so there is no lifespan to run.
        adapter = Mangum(create_scim_app(), lifespan="off")
        logging.getLogger("mangum.http").addFilter(_allow_mangum_log)

        def serve(event, context):
            reset = _scim_adapter_active.set(True)
            try:
                return adapter(event, context)
            finally:
                _scim_adapter_active.reset(reset)

        _scim_handler = serve
    return _scim_handler


def _forward_web(event: dict) -> dict:
    """Invoke the general API Lambda with an already-stripped web event.

    The read timeout is set so this process answers with its OWN 504 while
    the gateway is still listening, rather than being killed by Lambda after
    the gateway has already given up and returned a bodyless 502.

    NOTE, and it is pre-existing rather than introduced here: a Lambda
    ``RequestResponse`` invoke is NOT cancelled when the caller stops
    waiting, so a mutation that times out may still complete server-side.
    The same race already existed between the gateway and the API.
    """
    # A FRESH client every call, deliberately: a cached one can hold a
    # keep-alive connection across a PC freeze/idle gap that the far end has
    # since closed, and a retry-free client (max_attempts: 0) turns that into
    # an unhandled ConnectionClosedError -- a 502 -- instead of our own 504.
    # The client is already built per call, so a per-call read_timeout takes
    # effect with no extra caching. The budget is sampled twice: once to skip
    # the boto3 import entirely when there is no time, and again AFTER the
    # client is built, because the first import/client build on a cold
    # instance (model load, credential resolution) can take seconds on paths
    # that built no AWS client earlier. If that shrank the budget the client
    # is rebuilt (~0.04 s) with the smaller timeout.
    read_timeout = _web_read_timeout_now()
    if read_timeout is None:
        logger.warning("web forward skipped: too little Lambda time remaining")
        return _error_response(504, "gateway_timeout", "The request took too long to complete")

    import boto3

    def _build(timeout):
        return boto3.client(
            "lambda",
            region_name=os.environ.get("AWS_REGION", "us-east-1"),
            config=_invoke_config(timeout),
        )

    client = _build(read_timeout)
    after_build = _web_read_timeout_now()
    if after_build is None:
        logger.warning("web forward skipped: client build consumed the remaining Lambda time")
        return _error_response(504, "gateway_timeout", "The request took too long to complete")
    if after_build < read_timeout:
        read_timeout = after_build
        client = _build(read_timeout)
    if read_timeout < WEB_INVOKE_READ_TIMEOUT_SECONDS:
        logger.info("web forward read timeout shortened to %.1fs by remaining Lambda time", read_timeout)
    try:
        response = client.invoke(
            FunctionName=os.environ["API_LAMBDA_ALIAS_ARN"],
            InvocationType="RequestResponse",
            Payload=json.dumps(event),
        )
    except _invoke_timeout_errors() as error:
        logger.warning("web forward timed out (exception_class=%s)", type(error).__name__)
        return _error_response(504, "gateway_timeout", "The request took too long to complete")
    return json.loads(response["Payload"].read())


def is_web_request(event) -> bool:
    """Whether this is an HTTP API (payload format 2.0) web request.

    Dispatched on the EVENT SHAPE, not the path. Slack arrives on the REST
    API, whose payload format 1.0 has ``httpMethod`` at the top level and no
    ``version`` key; the web API is an HTTP API with ``version == "2.0"`` and
    ``requestContext.http``. Routing on the path instead would misfile any
    request whose path this boundary did not anticipate, and a misrouted
    Slack request breaks every Slack flow at once.
    """
    if not isinstance(event, dict):
        return False
    if event.get("version") != "2.0":
        return False
    context = event.get("requestContext")
    return isinstance(context, dict) and isinstance(context.get("http"), dict)


def _error_response(status: int, code: str, message: str) -> dict:
    """The platform's own error envelope, matching src/api/errors.py.

    Emitted HERE rather than downstream because for these cases the general
    API never sees the request at all. The console parses this shape, so it
    is built with error_body rather than re-spelled.
    """
    from src.api.errors import error_body

    return {
        "statusCode": status,
        "headers": {"content-type": "application/json"},
        "body": json.dumps(error_body(code, message, "boundary")),
    }


def _rate_limited_response() -> dict:
    """The throttle decision belongs to whoever authenticated the session,
    and that is now this process."""
    return _error_response(429, "rate_limited", "API rate limit exceeded")


def _refuse_unverified_origin(event: dict) -> dict | None:
    """The 403 for a web request refused by ``src.api.origin_verify``, else None."""
    from src.api import origin_verify

    presented = ""
    headers = event.get("headers") or {}
    if isinstance(headers, dict):
        for key, value in headers.items():
            if isinstance(key, str) and key.casefold() == origin_verify.ORIGIN_VERIFY_HEADER:
                presented = value if isinstance(value, str) else ""
    if origin_verify.origin_allowed(presented, event.get("rawPath") or ""):
        return None
    return {
        "statusCode": 403,
        "headers": {"content-type": "application/json"},
        "body": json.dumps(origin_verify.rejection_body("boundary")),
    }


def handle_web_request(event: dict) -> dict:
    """INGRESS for the web/API surface.

    Three routes, decided by what the caller presented:

    1. ``/oauth/*`` -- served HERE, by this process's own OAuth app. The
       response goes straight back to the browser; no general handler ever
       sees a token response, so there is no relay to compromise.
    2. A HUMAN (``mat_``) credential -- authenticated here, then replaced by
       a signed assertion. The bearer never travels onward.
    3. ``/v1/github/*`` from an AUTHENTICATED CONSOLE HUMAN -- served HERE
       (TASK 23B). Creating a GitHub request writes authority state, which
       design section 3 permits only in this process; and the general API
       refuses ``provider=github`` permanently, so forwarding would produce a
       policy violation where a route was intended. The branch sits BELOW
       authentication, unlike routes 1 and 2, so an anonymous or machine caller
       reaches route 4 instead and never touches a github handler.
    4. Anything else -- a machine credential (``cab_``/``scim_``), or no
       credential at all -- forwarded with cookies and authorizer context
       stripped but otherwise unchanged, so API-key, SCIM, health, docs and
       discovery behave exactly as before.

    THIS IS A CLASSIFIER, NOT A GATE, unlike the Slack ingress -- FOR EVERY
    ROUTE IT FORWARDS. An unauthenticated request is forwarded rather than
    refused: /v1/health, /docs, .well-known discovery and CORS preflights all
    legitimately carry no credential, and the general API's own dependencies
    still raise the 401 for anything that actually requires one.

    ``/v1/github/*`` IS THE ONE EXCEPTION, and it is an exception because it is
    not forwarded (the one exception is the credential-stripped CORS preflight,
    OPTIONS, which goes to the api; the api has no /v1/github/* route, and every
    other method is served here). A route this process SERVES has no downstream to raise the
    401 on its behalf, so it must decide itself -- which makes the github branch
    a gate rather than a classification. The distinction is not a softening of
    the rule above: the rule is about what a forwarded request is entitled to
    assume, and nothing about github is forwarded.
    """
    from src.security import web_ingress, web_request
    from src.security.directory_ingress import is_scim_path
    from src.security.oauth_boundary import is_oauth_path
    from src.security.console_roles import is_console_roles_path
    from src.security.web_github import is_github_web_path

    # The same origin check, mode and secret as the general API, ahead of every
    # route: this process answers several of them itself.
    refused = _refuse_unverified_origin(event)
    if refused is not None:
        return refused

    # One spelling of the path before ANY route matching, and the forwarded event
    # carries it too: a percent-encoded variant must not miss a matcher here and
    # be decoded into a protected route downstream. Not behind a flag.
    try:
        event = web_request.canonicalize_event(event)
    except web_request.AmbiguousPath:
        return _error_response(400, "invalid_path", "The request path is ambiguous")

    path = event.get("rawPath") or (event.get("requestContext", {}).get("http", {}) or {}).get("path", "")
    if is_oauth_path(path):
        return _get_oauth_handler()(event, None)

    # TASK 8: SCIM provisioning, served HERE. The general API no longer mounts
    # these routers and its role can no longer read the SCIM token table, so a
    # forwarded provisioning call would 404 rather than being served
    # unsafely. Path-based, following the precedent is_oauth_path set within
    # this same surface.
    if is_scim_path(path):
        return _get_scim_handler()(event, None)

    authorization = None
    headers = event.get("headers") or {}
    if isinstance(headers, dict):
        for key, value in headers.items():
            if isinstance(key, str) and key.casefold() == "authorization":
                authorization = value
                break

    credential = web_ingress.classify_credential(authorization)
    route = web_ingress.normalize_route(path)
    identity_route = route == "/v1/identity" or route.startswith("/v1/identity/")
    # A CORS preflight carries no credential and the browser needs it answered, so it is
    # forwarded anonymously (credentials stripped, no assertion), as for the GitHub and
    # console-role routes below.
    if identity_route and web_ingress.request_method(event) == "OPTIONS":
        return _forward_web(web_ingress.strip_credentials(event))
    if identity_route and credential != web_ingress.CREDENTIAL_HUMAN:
        return _error_response(403, "not_authorized", "Console administrator required.")

    # TASK 23B: A GITHUB PATH IS SERVED HERE, WHATEVER IT PRESENTED. Only the
    # credential-stripped CORS preflight (OPTIONS) is forwarded to the api, which has
    # no /v1/github/* route; everything else on /v1/github/* is served at the boundary.
    #
    # This check comes BEFORE the machine/anonymous forward below, and that
    # ordering is the property. Without it an anonymous or api-key caller on a
    # /v1/github/* path falls through to _forward_web and arrives at the general
    # API Lambda -- which holds no github grant and carries no GITHUB_* variable
    # by pinned design -- making the general API's own github guard the only
    # thing between an API key and a repository grant. Refusing here means the
    # request never leaves the process that owns the flow.
    #
    # TWO DISTINCT CODES, not one. "You need to sign in" and "this credential
    # is not a person" have different remedies, and a shared code would tell a
    # caller nothing about which rule it hit.
    # A CORS PREFLIGHT IS THE ONE EXCEPTION, as for console roles below: it carries
    # no credential and no data, and the browser refuses the real request when the
    # preflight gets a 401. It is forwarded anonymously (credentials stripped, no
    # assertion minted, so it can never reach a github handler) and the api's CORS
    # handling decides the origin. Only OPTIONS qualifies; every other method
    # still takes the gate below.
    if is_github_web_path(path) and web_ingress.request_method(event) == "OPTIONS":
        return _forward_web(web_ingress.strip_credentials(event))

    if is_github_web_path(path) and credential != web_ingress.CREDENTIAL_HUMAN:
        from src.security.web_github import GITHUB_REQUIRES_HUMAN

        if credential == web_ingress.CREDENTIAL_NONE:
            return _error_response(
                401,
                "unauthorized",
                "GitHub access requires a signed-in session in the web console.",
            )
        return _error_response(
            403,
            GITHUB_REQUIRES_HUMAN,
            "GitHub access can only be requested by a signed-in person through the web console.",
        )

    # CONSOLE ROLES: SERVED HERE, never forwarded, for the same reason the GitHub
    # paths are. Without this a machine or anonymous caller would reach the api,
    # which does not serve the route and answers 404 -- which the console would
    # misread as "feature off".
    #
    # A CORS PREFLIGHT IS THE EXCEPTION: it carries no credential and no data,
    # and the browser refuses the real request if the preflight is not answered.
    # It is forwarded anonymously (credentials stripped, no assertion minted) and
    # the api's CORS handling answers it, as for every other route.
    if is_console_roles_path(path) and web_ingress.request_method(event) == "OPTIONS":
        return _forward_web(web_ingress.strip_credentials(event))

    if is_console_roles_path(path) and credential != web_ingress.CREDENTIAL_HUMAN:
        if credential == web_ingress.CREDENTIAL_NONE:
            return _error_response(401, "unauthorized", "Managing console roles requires a signed-in session.")
        return _error_response(403, "not_authorized", "Only a signed-in administrator can manage console roles.")

    # AN ADMIN API KEY AUTHORING PLATFORM CONFIGURATION, SERVED HERE.
    #
    # THE CAPABILITY THIS RESTORES, and why the previous behaviour was wrong.
    # The slice before this one answered a machine credential on these routes
    # with 409 ``authoring_moved``, which the owner rejected outright. It had
    # applied the GITHUB rule -- verified human self-access only -- to a
    # DIFFERENT permission. Two capabilities were conflated:
    #
    #   * REQUESTING GitHub access: verified human self-access only. That
    #     restriction is UNCHANGED, and the ordering below is what preserves
    #     it: the ``is_github_web_path`` refusal above runs FIRST, so a
    #     ``cab_`` key on a GitHub path is refused 403 before this branch can
    #     see it, whatever scopes it holds.
    #   * ADMINISTERING platform configuration: a capability an admin API key
    #     legitimately holds, and which has nothing to do with who may RECEIVE
    #     GitHub access.
    #
    # WHY IT IS NOT FORWARDED, which is the whole reason the branch exists
    # here rather than in the general API. Authoring writes the PROTECTED
    # policy documents the GitHub authority evaluates, and only this process
    # holds that grant; after stage 2 of the IAM cutover the general API cannot
    # write the public projections either. So the write must happen where the
    # grant is, and that means authenticating the key here.
    #
    # ``cab_`` ONLY, NOT ``scim_``. A SCIM token speaks for an IdP performing
    # directory synchronisation, not for an administrator, and it can hold no
    # scope at all -- it falls through to the forward below, unchanged.
    #
    # AUTHORIZATION IS NOT DONE HERE. This branch AUTHENTICATES and dispatches;
    # ``admin_gate.require_admin`` decides, and refuses any key not holding
    # ``config:write`` with the same ``AdminWriteRefused`` a non-admin human
    # gets -- rendered as 403 by ``handle_admin_authoring_request``. Splitting
    # it that way keeps ONE authorization decision for console and key alike.
    if credential == web_ingress.CREDENTIAL_MACHINE:
        from src.security import api_key_authority
        from src.security.admin_authoring import is_admin_authoring_request

        bearer = web_ingress.bearer_credential(event)
        if web_ingress.is_api_key_credential(bearer):
            key_identity = web_ingress.authenticate_api_key(bearer)
            if key_identity is None:
                return _error_response(401, "unauthorized", "The presented API key could not be authenticated.")
            if not api_key_authority.consume_rate_limit(key_identity.audit_actor):
                return _rate_limited_response()
            if api_key_authority.handles(path):
                return api_key_authority.handle(event, key_identity)
            if is_admin_authoring_request(web_ingress.request_method(event), path):
                return handle_admin_authoring_request(event, key_identity)
            assertion = web_ingress.bind_request(key_identity, event, now=datetime.now(UTC))
            return _forward_web(web_ingress.forward_with_assertion(event, _get_web_signer().sign(assertion)))

    if credential != web_ingress.CREDENTIAL_HUMAN:
        # Machine credential or none: bearer preserved for the general API to
        # authenticate itself, exactly as before this boundary existed.
        return _forward_web(web_ingress.forward_machine_credential(event))

    identity = web_ingress.authenticate_human(web_ingress.bearer_credential(event))
    if isinstance(identity, web_ingress.RateLimited):
        return _rate_limited_response()
    if identity is None:
        if identity_route or is_console_roles_path(path):
            return _error_response(401, "unauthorized", "The presented session could not be authenticated.")
        # Unauthenticatable: no assertion is minted, and the credential is
        # still stripped. The general API sees an anonymous request and its
        # own dependencies produce the usual 401.
        return _forward_web(web_ingress.strip_credentials(event))

    if identity_route:
        from src.security.identity_console import handle

        return handle(event, identity, route)

    # Console roles: add the signed console:<area>:<level> scopes this person's roles grant.
    # Dark behind console.roles, per request, never raises, never touches admins/keys/agents.
    from src.security.console_roles import handle_console_roles_request, with_console_role_scopes

    identity = with_console_role_scopes(identity)
    if is_console_roles_path(path):
        return handle_console_roles_request(event, identity)

    # TASK 23B: GITHUB, served HERE and never forwarded.
    #
    # PLACED AFTER AUTHENTICATION, DELIBERATELY, and that ordering is the
    # security property. is_oauth_path and is_scim_path sit before it because
    # those flows authenticate themselves; a GitHub request must not reach a
    # handler that writes authority state until this process has PROVEN who is
    # asking. So the branch is here, below authenticate_human, where an
    # ``identity`` exists -- an unauthenticated or machine-credentialed caller
    # has already been routed to _forward_web above and never sees it.
    #
    # WHY IT IS NOT FORWARDED. The general API Lambda holds no grant on any
    # github table and carries no GITHUB_* variable
    # (test_the_public_slack_lambda_carries_no_github_variable_at_all pins
    # that), and core.requests refuses provider=github permanently by design.
    # Forwarding would produce a policy violation where a route was intended.
    # This process holds the authority write grant; the request is served here
    # for the same reason the Slack github_jit submission is.
    from src.security import api_key_authority

    if api_key_authority.handles(path):
        return api_key_authority.handle(event, identity)

    if is_github_web_path(path):
        return handle_web_github_request(event, identity)

    # BLOCKER 1 (WRITE SIDE): POLICY AUTHORING, SERVED HERE.
    #
    # Placed with the github branch and BELOW authenticate_human for the same
    # reason: a request that writes authorization state must not reach a
    # handler until this process has PROVEN who is asking. An anonymous caller
    # was routed to _forward_web above and never sees this line.
    #
    # A MACHINE-CREDENTIALED CALLER NO LONGER "NEVER SEES THIS" EITHER -- it
    # reaches handle_admin_authoring_request from the api_key branch ABOVE,
    # having been authenticated by authenticate_api_key rather than
    # authenticate_human. That branch calls the same handler with the same
    # guard, so there is one authorization decision and one served path; what
    # differs is only which factory produced the identity.
    #
    # WHY IT IS NOT FORWARDED. The ordered ruleset is the document the GitHub
    # authority evaluates. Leaving authoring on the general API meant an
    # administrator's edit landed in the PUBLIC table while GitHub went on
    # enforcing the protected copy -- a 200 over a change that never took
    # effect. After the IAM revocation the general API cannot write these
    # tables at all, so forwarding would produce an AccessDenied 500 where a
    # route was intended.
    from src.security.admin_authoring import is_admin_authoring_request

    if is_admin_authoring_request(web_ingress.request_method(event), path):
        return handle_admin_authoring_request(event, identity)

    # GITHUB MCP TOOL CALLS, SERVED HERE by the boundary's own GitHub-only MCP server.
    #
    # Below authentication (an ``identity`` exists) and above the forward, so a person's GitHub
    # ``tools/call`` never reaches the API's stub tools. It is NOT behind the MCP flag: every GitHub
    # tools/call from an authenticated human credential is intercepted and the flag gate runs INSIDE the
    # tool (``github_mcp_requests_disabled``). Every other MCP message, and every API key call (which took
    # the machine branch above), is forwarded exactly as before. The person rule is the tool's.
    from src.security import github_mcp_app

    if github_mcp_app.is_github_tool_call(web_ingress.request_method(event), path, web_ingress.raw_body_bytes(event)):
        return github_mcp_app.serve_github_mcp_call(event, identity, _github_mcp_services())

    assertion = web_ingress.bind_request(identity, event, now=datetime.now(UTC))
    return _forward_web(web_ingress.forward_with_assertion(event, _get_web_signer().sign(assertion)))


def handle_web_github_request(event: dict, identity) -> dict:
    """A console GitHub request, served in the process that may write authority.

    THE PRINCIPAL IS ``identity.email``, FULL STOP. ``identity`` was returned by
    ``web_ingress.authenticate_human``, which validated the presented ``mat_``
    credential against the PROTECTED OAuth token store this process alone can
    read. It is not a claim from the request body, and no field of the body is
    consulted for a principal -- ``parse_submit_body`` does not even parse one.
    This repo has shipped the alice/malice substitution bug before; the defence
    is that there is nothing to substitute, not a comparison that could be
    inverted.

    NOTE WHAT IS *NOT* MINTED HERE. The forwarded-web path signs an assertion
    because the general API needs proof of an identity it did not authenticate.
    This path does not forward, so there is no second process to convince and no
    assertion to mint: the identity object itself is the evidence, in the one
    process that authenticated it. Minting one anyway would be a token whose
    only consumer is its own issuer.

    ``GrantIntent`` binds ``actor_id`` to ``identity.actor_id`` (self-only
    access), so a web requester can only ever ask for their own access -- the
    admin exemption that lets an AWS admin name another requester deliberately
    does not reach this surface, matching ``_require_github_self``.
    """
    from src.security.web_github import (
        ACCESS_ROUTE,
        GITHUB_REQUIRES_HUMAN,
        IDENTITY_ROUTE,
        REPOSITORIES_ROUTE,
        SUBMIT_ROUTE,
        TEAM_CATALOG_ROUTE,
        TEAMS_ROUTE,
        is_console_human,
        team_requests_enabled,
    )
    from src.security.web_ingress import normalize_route, raw_body_bytes, request_method, request_query

    if not is_console_human(identity):
        # THE POSITIVE RULE, enforced at the door that reaches the authority.
        # API keys are refused by the earlier GitHub credential gate.
        # A non-first-party or agent-context oauth_user
        # authenticates successfully and must still be refused: it is an agent
        # runtime, not a person in the console. Refused HERE rather than relied
        # upon downstream, because there is no downstream on this path.
        logger.warning(
            "github_jit.web.refused_principal actor_type=%s first_party=%s agent=%s",
            getattr(identity, "actor_type", None),
            getattr(identity, "first_party", None),
            getattr(identity, "agent_context", None),
        )
        return _error_response(
            403,
            GITHUB_REQUIRES_HUMAN,
            "GitHub access can only be requested by a signed-in person through the web console.",
        )

    route = normalize_route(path_of(event))
    method = request_method(event).upper()

    if route == REPOSITORIES_ROUTE and method == "GET":
        return _web_github_repositories()
    if route == ACCESS_ROUTE and method == "GET":
        return _web_github_access(identity, request_query(event))
    if route == SUBMIT_ROUTE and method == "POST":
        return _web_github_submit(identity, raw_body_bytes(event), event.get("headers") or {})
    if route == SUBMIT_ROUTE and method == "GET":
        return _web_github_my_requests(identity, request_query(event))
    if route == IDENTITY_ROUTE and method == "GET":
        return _web_github_identity(identity)
    # No flag: an administrator writes the team rules before the feature is turned on.
    if route == TEAM_CATALOG_ROUTE and method == "GET":
        return _web_github_team_catalog(identity)
    # With teams off this falls through: the route does not exist.
    if route == TEAMS_ROUTE and method == "GET" and team_requests_enabled():
        return _web_github_teams(identity)

    # An unknown github route answers 404 HERE rather than being forwarded: the
    # general API has no route for it either, and forwarding would spend a
    # Lambda invoke to learn that.
    return _error_response(404, "not_found", "No such GitHub route")


def _dispatch_admin_authoring(event: dict, identity):
    """The WORKFLOW and AUTO_APPROVE authoring routes, or ``None`` for the ruleset.

    BLOCKER 1 (WRITE SIDE), the remaining two surfaces. Each writes the
    PROTECTED document first and the public projection second -- see
    ``security.admin_workflows`` for why that order and what its crash window
    costs. Returning ``None`` leaves the ruleset PUT to the caller, so the
    established path keeps exactly the shape it had.

    THE RESPONSE SHAPES ARE THE CONSOLE'S EXISTING CONTRACT, not new ones:
    ``web/`` is not being changed, so a 201 + WorkflowSummary, a 204 with no
    body, a WorkflowListResponse and an AutoApproveResponse are what the
    console already parses. They are rendered through the ROUTERS' OWN models
    rather than re-spelled here, for the same reason the ruleset response
    reuses ``_read_model``: a second serialisation is a second thing to keep
    in step.
    """
    from src.security.admin_authoring import (
        ADMIN_AUTO_APPROVE_ROUTE,
        ADMIN_WORKFLOW_ORDER_ROUTE,
        ADMIN_WORKFLOWS_ROUTE,
        _workflow_id_from,
    )
    from src.security.admin_workflows import (
        handle_admin_auto_approve_write,
        handle_admin_workflow_create,
        handle_admin_workflow_delete,
        handle_admin_workflow_reorder,
        handle_admin_workflow_replace,
    )
    from src.security.web_ingress import normalize_route, raw_body_bytes, request_method

    method = request_method(event).upper()
    route = normalize_route(path_of(event))

    def _json(status: int, payload) -> dict:
        return {
            "statusCode": status,
            "headers": {"content-type": "application/json"},
            "body": json.dumps(payload, default=str),
        }

    if method == "POST" and route == ADMIN_WORKFLOWS_ROUTE:
        from src.api.routers.workflows import _summary

        record = handle_admin_workflow_create(identity=identity, body=raw_body_bytes(event))
        return _json(201, _summary(record).model_dump())

    if method == "PUT" and route == ADMIN_WORKFLOW_ORDER_ROUTE:
        from src.api.routers.workflows import _summary

        reordered = handle_admin_workflow_reorder(identity=identity, body=raw_body_bytes(event))
        return _json(200, {"items": [_summary(row).model_dump() for row in reordered], "next_token": None})

    workflow_id = _workflow_id_from(route)
    if workflow_id is not None and method == "PUT":
        from src.api.routers.workflows import _summary

        record = handle_admin_workflow_replace(identity=identity, workflow_id=workflow_id, body=raw_body_bytes(event))
        return _json(200, _summary(record).model_dump())

    if workflow_id is not None and method == "DELETE":
        handle_admin_workflow_delete(identity=identity, workflow_id=workflow_id)
        # 204, and deliberately with NO body: the router's contract is an empty
        # response, and a JSON body on a 204 is a spec violation some clients
        # reject outright.
        return {"statusCode": 204, "headers": {}, "body": ""}

    if method == "PUT" and route == ADMIN_AUTO_APPROVE_ROUTE:
        enabled = handle_admin_auto_approve_write(identity=identity, body=raw_body_bytes(event))
        return _json(200, {"auto_approve": enabled})

    return None


def handle_admin_authoring_request(event: dict, identity) -> dict:
    """BLOCKER 1 (WRITE SIDE): an admin policy edit, served where it can be written.

    THE PRINCIPAL IS ``identity``, never the body. ``authenticate_human``
    returned it from the PROTECTED token store this process alone can read, and
    ``handle_admin_ruleset_write`` records ``identity.email`` as the document's
    ``updated_by``. Nothing in the request body names an author, so there is
    nothing to substitute -- the same defence the github submit path uses
    against the alice/malice bug this repo has shipped before.

    THE ERROR MAPPING IS PER-REASON, NOT ONE CATCH-ALL, because the remedies
    differ and the console renders them differently: 403 "you are not an
    administrator", 400 "this document is not persistable", 409 "someone else
    saved first, reload", 503 "the protected baseline is missing -- seed it".
    Flattening these into one code is the shape blocker 1's (a) finding already
    had to correct once.
    """
    from src.security.admin_authoring import (
        AdminWriteConflict,
        AdminWriteRefused,
        BaselineMissing,
        ProjectionFailed,
        handle_admin_ruleset_write,
    )
    from src.security.web_ingress import raw_body_bytes

    try:
        served = _dispatch_admin_authoring(event, identity)
        if served is not None:
            return served
        written = handle_admin_ruleset_write(identity=identity, body=raw_body_bytes(event))
    except AdminWriteRefused as error:
        # ``not_found`` is a real reason here, not a refusal: an admin editing
        # a workflow that no longer exists needs "it is gone", not "you may
        # not". Mapped before the 400/403 split so it cannot be flattened into
        # either.
        if error.code == "not_found":
            return _error_response(404, "not_found", str(error))
        status = 400 if error.code == "invalid_request" else 403
        return _error_response(status, error.code, str(error))
    except AdminWriteConflict as error:
        return _error_response(409, "conflict", str(error))
    except ProjectionFailed:
        # THE PROTECTED WRITE COMMITTED AND THE PUBLIC COPY DID NOT, so this is
        # a 502 naming the projection rather than a generic 500. GitHub now
        # enforces the new policy while AWS/Tencent/Alicloud are one version
        # behind -- a real, VISIBLE inconsistency the operator must be told
        # about by name, because the remedy (re-save, or the seeding tool's
        # --reproject) is specific. An opaque 500 here sends them looking for a
        # database fault.
        logger.error("security.admin_authoring.projection_failed_response")
        return _error_response(
            502,
            "projection_failed",
            "The protected policy was updated but the copy the AWS/Tencent/Alicloud "
            "evaluators read was not; re-save to retry, or run "
            "scripts/seed_protected_policy.py --reproject.",
        )
    except BaselineMissing as error:
        # FAIL-CLOSED AND SAID OUT LOUD. No fallback to the public document:
        # that fallback is exactly what an attacker who deletes the protected
        # row would rely on. The operator needs to know to seed, not to be
        # quietly served the unprotected copy.
        #
        # THE MESSAGE NAMES THE MISSING DOCUMENT rather than always saying
        # "ruleset". This branch now serves five routes, and ``workflows`` is
        # the one an operator is most likely to meet: it moved from optional
        # to required-before-authoring in blocker 1's second slice, so a
        # deployment seeded before that change has every other document and
        # not this one. Telling them the ruleset is missing when it is not
        # sends them to re-seed the wrong thing. ``BaselineMissing``'s own
        # message carries the key (policy_authority.py:299).
        logger.error("security.admin_authoring.baseline_missing detail=%s", error)
        return _error_response(
            503,
            "baseline_missing",
            f"A protected authorization document is missing ({error}); seed it with scripts/seed_protected_policy.py",
        )

    # THE CONSOLE PARSES ``RulesetRead``, NOT THE RAW DOCUMENT. Returning the
    # stored dict would ship a response the console cannot render -- it needs
    # the group display names and the `exists` flags `_read_model` resolves,
    # and it reads `agent_initiated` as a tri-state that only that shaping
    # preserves. Reusing the router's own model rather than re-spelling it is
    # the same choice `_error_response` makes with `error_body`, and this
    # process already runs api routers (SCIM, OAuth), so the import is
    # established rather than new.
    from src.api.routers.rules import _live_group_names, _read_model

    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps(_read_model(written, _live_group_names()).model_dump(), default=str),
    }


def path_of(event: dict) -> str:
    return event.get("rawPath") or (event.get("requestContext", {}).get("http", {}) or {}).get("path", "")


def _web_github_repositories() -> dict:
    """The verified repository catalog, for the console's picker.

    Served from the PUBLISHED SNAPSHOT, which is what lets the console render a
    repository link from a catalog-verified ``owner/name`` rather than
    interpolating a caller-supplied string into a URL.
    """
    from src.handlers import github_jit
    from src.security.web_github import _json_response, repository_payload

    deps = github_jit.web_boundary_deps()
    published = []
    for organization in deps.organizations.organizations:
        is_primary = organization.organization_id == deps.organization_id
        try:
            snapshot = deps.read_catalog(organization_id=organization.organization_id)
        except LookupError as error:
            if not is_primary and github_jit.is_catalog_not_published(error):
                # A second organization that has not been synced yet contributes nothing.
                logger.warning("github_jit.web.catalog_unavailable organization=%s", organization.organization_id)
                continue
            # Unpublished primary, or a published but damaged catalog: never a partial list.
            snapshot = None
        if snapshot is None:
            # A DISTINCT STATE FROM AN EMPTY CATALOG, and read_catalog_snapshot
            # raises rather than returning an empty snapshot for exactly this
            # reason: "no catalog published yet" is a rollout gate and "the catalog
            # is empty" is a legitimate picker state. Collapsing them would have the
            # console say "no repositories" for an un-synced deployment, sending an
            # operator to look for missing repositories rather than a missing sync.
            logger.warning("github_jit.web.catalog_unavailable organization=%s", organization.organization_id)
            return _error_response(
                503,
                "github_catalog_unavailable",
                "The repository catalog has not been published yet. An operator needs to run the sync.",
            )
        published.append((organization, snapshot))

    primary = published[0][1]
    body = {
        "items": [repository_payload(record) for _, snapshot in published for record in snapshot.repositories],
        "generation": primary.generation,
        "organization_id": primary.organization_id,
        # The console decides whether to warn about age; the boundary
        # reports the fact rather than deciding for it.
        "published_at": primary.published_at.isoformat(),
    }
    if len(deps.organizations) > 1:
        body["organizations"] = [
            {
                "organization_id": organization.organization_id,
                "organization_login": organization.login,
                "generation": snapshot.generation,
                "published_at": snapshot.published_at.isoformat(),
            }
            for organization, snapshot in published
        ]
    return _json_response(200, body)


def _web_github_access(identity, query: str) -> dict:
    """This person's current GitHub state on one repository.

    THE ENTITLEMENT KEY IS BUILT FROM THE ASSERTED IDENTITY'S RESOLVED GITHUB
    USER ID, never from a query parameter. So a caller can choose which
    REPOSITORY to ask about and cannot choose WHOSE access to read -- editing a
    parameter to read a colleague's entitlement is not a request this route can
    express.

    The baseline travels with its TRI-STATE INTACT (see
    ``web_github.baseline_payload``): an unresolved baseline is never reported as
    a known absence.
    """
    from src.handlers import github_jit
    from src.security.web_github import _json_response, baseline_payload, parse_access_query

    try:
        wanted = parse_access_query(query)
    except ValueError as error:
        return _error_response(400, "invalid_request", str(error))

    deps = github_jit.web_boundary_deps()
    requested_org = wanted["organization_id"]
    if requested_org and requested_org not in deps.organizations:
        return _error_response(400, "invalid_request", "unknown organization")
    # With several organizations the org is the one whose published catalog holds the
    # repository (ids are globally unique). A client value is honoured only when that
    # catalog confirms it; otherwise it is ignored and the holder (else the primary) wins.
    organization_id = deps.organization_id
    if len(deps.organizations) == 1:
        organization_id = requested_org or organization_id
    elif deps.repository_in_catalog is not None:
        candidates = ([requested_org] if requested_org else []) + list(deps.organizations.ids)
        for candidate in candidates:
            if deps.repository_in_catalog(organization_id=candidate, repository_id=wanted["repository_id"]):
                organization_id = candidate
                break
    try:
        resolved = deps.resolve_identity(
            corporate_identity=identity.email, organization_id=organization_id, surface="web"
        )
    except github_jit.IdentityUnresolved as unresolved:
        logger.warning("github_jit.web.identity_unresolved reason=%s", unresolved.reason)
        return _error_response(
            409,
            "github_identity_unresolved",
            "Your GitHub identity could not be resolved from your corporate account "
            f"({unresolved.reason}). An operator needs to fix the SAML link.",
        )

    entitlement = deps.read_entitlement(
        organization_id=organization_id,
        repository_id=wanted["repository_id"],
        github_user_id=resolved.github_user_id,
    )
    if entitlement is None:
        # NEVER LOOKED AT is not THE SAME AS LOOKED AND FOUND NOTHING -- the
        # entitlement reader returns None only when no baseline row exists at
        # all, meaning this (repo, user) has never been touched by the feature.
        # Reported as its own state so the console does not render a first
        # request as an established absence.
        return _json_response(
            200,
            {
                "repository_id": wanted["repository_id"],
                "organization_id": organization_id,
                "github_login": resolved.github_login,
                "baseline": {"known": False, "direct_role": None, "label": "unknown"},
                "observed": False,
                "grants": [],
                "operation_status": None,
            },
        )

    return _json_response(
        200,
        {
            "repository_id": wanted["repository_id"],
            "organization_id": organization_id,
            "github_login": resolved.github_login,
            "baseline": baseline_payload(entitlement.baseline),
            "observed": True,
            "grants": [
                {"role": getattr(grant, "role", None), "expires_at": getattr(grant, "expires_at", None)}
                for grant in entitlement.grants
            ],
            # The lifecycle state as its PUBLIC word, via the projection's own
            # mapping -- never the raw enum value, which is an authority fact.
            "operation_status": _public_status(entitlement.state),
        },
    )


def _public_status(state) -> str | None:
    """The public word for an authority lifecycle state, or ``None``.

    Delegates to ``projection.project_status``, whose isinstance check REFUSES a
    bare status string: a caller holding a mutable public row's status field
    must not be able to feed it in and receive an authority-shaped answer.
    ``None`` in, ``None`` out -- there is no operation row to describe.
    """
    if state is None:
        return None
    from src.github_jit.projection import project_status

    return project_status(state)


def _web_surface_gate() -> dict | None:
    """The two answers a NEW web route gives while it is dark, or ``None`` when it is live.

    Intake first (an operator pausing intake must read as paused on every surface), then the
    ``github_jit.web_requests`` flag, whose off answer is today's ``github_confirm_in_slack``.
    Checked before any body is parsed or any authority dep is built.
    """
    from src.security.web_github import (
        GITHUB_CONFIRM_IN_SLACK,
        GITHUB_CONFIRM_IN_SLACK_MESSAGE,
        GITHUB_INTAKE_PAUSED,
        accepting_requests,
        web_requests_enabled,
    )

    if not accepting_requests():
        logger.warning("github_jit.web.intake_paused")
        return _error_response(
            503,
            GITHUB_INTAKE_PAUSED,
            "GitHub access requests are paused right now. Existing grants are unaffected "
            "and will still expire and be revoked on schedule.",
        )
    if not web_requests_enabled():
        logger.info("github_jit.web.confirm_in_slack")
        return _error_response(409, GITHUB_CONFIRM_IN_SLACK, GITHUB_CONFIRM_IN_SLACK_MESSAGE)
    return None


def _header_value(headers: dict, name: str) -> str | None:
    wanted = name.lower()
    for key, value in headers.items():
        if isinstance(key, str) and key.lower() == wanted and isinstance(value, str):
            return value
    return None


_GITHUB_BUSY_MESSAGE = "GitHub requests could not be handled right now. Try again."
_SUBMIT_INVALID_MESSAGE = "The request body or Idempotency-Key header is invalid."


def _busy_on_unexpected_failure(route: str):
    """For the NEW GitHub web routes only: an unexpected exception (building deps, the core) answers
    503 ``github_busy`` in the standard envelope and logs the exception CLASS, never a Lambda error."""

    def decorate(function):
        @functools.wraps(function)
        def wrapper(*args, **kwargs):
            try:
                return function(*args, **kwargs)
            except Exception as error:  # noqa: BLE001 -- the envelope, never a Lambda error or exception text
                logger.warning(
                    "github_jit.web.unexpected_failure route=%s exception_class=%s", route, type(error).__name__
                )
                return _error_response(503, "github_busy", _GITHUB_BUSY_MESSAGE)

        return wrapper

    return decorate


@_busy_on_unexpected_failure("submit")
def _web_github_submit(identity, body: bytes, headers: dict | None = None) -> dict:
    """Create a GitHub request for the signed-in person (dark behind ``github_jit.web_requests``).

    The requester is ``identity.email`` from the verified console session and nothing in the body
    names one. With the flag off the route answers exactly as it did before submit-on-create
    (503 intake paused, else 409 ``github_confirm_in_slack``) without parsing the body. With it on,
    the shared email-surface submit core does the work; this route parses the body and the
    ``Idempotency-Key`` header, binds the claim to the actor, passes the body digest (the core
    refuses a reused key with a different body) and maps the outcome code to its HTTP status.
    """
    import hashlib

    from src.security import github_email_submit
    from src.security.deadline import Deadline
    from src.security.web_github import (
        INVALID_REQUEST,
        _json_response,
        parse_idempotency_key,
        parse_submit_body,
        status_for_code,
        web_requests_enabled,
    )

    gated = _web_surface_gate()
    if gated is not None:
        return gated

    try:
        key = parse_idempotency_key(_header_value(headers or {}, "idempotency-key"))
        fields = parse_submit_body(body)
    except ValueError:
        # Fixed text: a parser's (or a deeper helper's) exception text never reaches the body.
        return _error_response(400, INVALID_REQUEST, _SUBMIT_INVALID_MESSAGE)

    from src.handlers import github_jit

    deadline = Deadline.start(budget_seconds=WEB_SUBMIT_BUDGET_SECONDS)
    shown_subject = fields.pop("shown_subject")
    try:
        claim_key = github_email_submit.web_claim_key_for_email(identity.email, key)
    except ValueError:
        logger.warning("github_jit.web.email_unusable")
        refused = github_email_submit.unusable_email_outcome()
        return _error_response(status_for_code(refused.code), refused.code, refused.message)
    request = github_email_submit.EmailSubmitRequest(
        surface="web",
        email=identity.email,
        fields=fields,
        shown_subject=shown_subject,
        claim_key=claim_key,
        body_sha256=hashlib.sha256(body).hexdigest(),
    )
    deps = github_jit.web_boundary_deps(deadline=deadline)
    outcome = github_email_submit.submit_email_request(
        request,
        surface_enabled=web_requests_enabled,
        services=_email_submit_services(deps=deps, deadline=deadline),
    )
    if outcome.code not in (github_email_submit.CREATED, github_email_submit.REPLAYED):
        return _error_response(status_for_code(outcome.code), outcome.code, outcome.message)

    from src.github_jit.team_models import TeamIntent

    intent = outcome.record.intent
    evaluation = outcome.record.evaluation or {}
    approved_hours = evaluation.get("approved_duration_hours")
    if isinstance(intent, TeamIntent):
        target = {
            "target_kind": "team",
            "team_id": intent.team_id,
            "team_name": _team_display_name(intent.team_id, deadline),
            "grant_mode": intent.grant_mode,
        }
        # A replay reads the evaluation back from DynamoDB, where numbers are Decimals.
        if intent.requested_duration_hours is None:
            approved_hours = None
        elif approved_hours is not None:
            approved_hours = int(approved_hours)
    else:
        target = {
            "repository_id": intent.repository_id,
            "repository_name": _repository_name(deps, intent, deadline),
            "role": intent.role,
        }
    return _json_response(
        201 if outcome.code == github_email_submit.CREATED else 200,
        {
            "request_id": outcome.intent_id,
            "status": outcome.status,
            "route": outcome.route,
            "organization_id": intent.organization_id,
            "organization_login": deps.organizations.login_for(intent.organization_id),
            **target,
            "github_login": outcome.github_login,
            "requested_duration_hours": intent.requested_duration_hours,
            "approved_duration_hours": approved_hours,
            "replayed": outcome.code == github_email_submit.REPLAYED,
        },
    )


_LIMIT_MESSAGE = "limit must be a whole number between 1 and 50"


@_busy_on_unexpected_failure("my_requests")
def _web_github_my_requests(identity, query: str) -> dict:
    """The signed-in person's own GitHub requests, newest first (dark behind ``github_jit.web_requests``).

    The subject index finds candidates; each intent is re-read and shown only when its requester
    email is the verified session's. Flag-off answers are the submit route's, before anything is parsed.
    """
    from src.github_jit.org_config import OrganizationConfig
    from src.handlers import github_jit
    from src.security import github_my_requests
    from src.security.deadline import Deadline
    from src.security.web_github import INVALID_REQUEST, _json_response, parse_limit, status_for_code

    gated = _web_surface_gate()
    if gated is not None:
        return gated
    try:
        limit = parse_limit(query)
    except ValueError:
        return _error_response(400, INVALID_REQUEST, _LIMIT_MESSAGE)

    deadline = Deadline.start(budget_seconds=WEB_SUBMIT_BUDGET_SECONDS)
    deps = github_jit.web_boundary_deps(deadline=deadline)
    organizations = deps.organizations
    if not _non_primary_orgs_allowed(deps):
        organizations = OrganizationConfig(tuple(organizations.organizations[:1]))
    authority_store = _get_email_surface_stores()["authority_store"]

    def _resolve_subject(email: str, organization_id: str) -> str:
        try:
            return deps.resolve_identity(
                corporate_identity=email, organization_id=organization_id, surface="web"
            ).github_user_id
        except github_jit.IdentityUnresolved as unresolved:
            # Only a stable machine code crosses; any other exception is a transient fault to the core.
            code = str(unresolved.reason)
            reason = code if re.fullmatch(r"[a-z0-9_]{1,64}", code) else "identity_unavailable"
            raise github_my_requests.IdentityUnresolved(reason) from None

    from src.security.github_followup import read_snapshot

    followup = _followup_deps(email_surface_deps=deps)

    def _read_state(intent_id: str):
        return read_snapshot(intent_id, followup)

    def _repository_name(organization_id: str, repository_id: str) -> str | None:
        record = deps.repository_record(organization_id=organization_id, repository_id=repository_id)
        return getattr(record, "name", None)

    try:
        page = github_my_requests.list_my_requests(
            identity.email,
            limit=limit,
            deadline=deadline,
            organizations=organizations,
            resolve_subject=_resolve_subject,
            query_subject=lambda subject, n: authority_store.query_subject_intent_ids(subject, limit=n),
            read_state=_read_state,
            login_for=deps.organizations.login_for,
            repository_name=_repository_name,
            team_name=getattr(followup, "team_name", None),
        )
    except github_my_requests.IdentityUnresolved as unresolved:
        logger.warning("github_jit.web.identity_unresolved reason=%s", unresolved.reason)
        return _error_response(
            status_for_code("github_identity_unresolved"),
            "github_identity_unresolved",
            "Your GitHub identity could not be resolved from your corporate account "
            f"({unresolved.reason}). An operator needs to fix the SAML link.",
        )
    except github_my_requests.IdentityLookupUnavailable:
        logger.warning("github_jit.web.my_requests_identity_unavailable")
        return _error_response(503, "github_busy", "Your GitHub requests could not be read right now. Try again.")
    except Exception as error:  # noqa: BLE001 -- never a 500 carrying exception text
        logger.warning("github_jit.web.my_requests_failed exception_class=%s", type(error).__name__)
        return _error_response(503, "github_busy", "Your GitHub requests could not be read right now. Try again.")
    return _json_response(
        200,
        {
            "requests": [row.as_dict() for row in page.requests],
            "count": len(page.requests),
            "truncated": page.truncated,
        },
    )


#: The web submit's whole-request budget (spec 6.3); the claim lease outlives it.
WEB_SUBMIT_BUDGET_SECONDS = 12.0


_REPOSITORY_NAME_MIN_REMAINING_SECONDS = 1.0


def _repository_name(deps, intent, deadline) -> str | None:
    """The catalog's ``owner/name`` for the request's repository; ``None`` when it cannot be read.

    The request already exists, so a failed catalog read must not turn a success into an error, and
    with under a second of the budget left the read (up to 3 attempts) is skipped.
    """
    if deadline.remaining() < _REPOSITORY_NAME_MIN_REMAINING_SECONDS:
        logger.info("github_jit.web.repository_name_skipped_budget")
        return None
    try:
        record = deps.repository_record(organization_id=intent.organization_id, repository_id=intent.repository_id)
    except Exception as error:  # noqa: BLE001 -- a display-only read after the commit
        logger.warning("github_jit.web.repository_name_failed exception_class=%s", type(error).__name__)
        return None
    return getattr(record, "name", None)


def _team_display_name(team_id: str, deadline) -> str | None:
    """:func:`_repository_name` for a team, from the published list. A team that is not visible has no name here."""
    from src.github_jit.team_policy import is_visible

    if deadline.remaining() < _REPOSITORY_NAME_MIN_REMAINING_SECONDS:
        logger.info("github_jit.web.team_name_skipped_budget")
        return None
    try:
        team = _read_email_surface_teams().teams.get(int(team_id))
    except Exception as error:  # noqa: BLE001 -- a display-only read after the commit
        logger.warning("github_jit.web.team_name_failed exception_class=%s", type(error).__name__)
        return None
    return team.facts.name if team is not None and is_visible(team.facts) else None


@_busy_on_unexpected_failure("team_catalog")
def _web_github_team_catalog(identity) -> dict:
    """The published teams the organization can see, for whoever may read the access rules.

    A list that is old, or was published while the app could not change memberships, is still
    shown: a rule only names teams, and each request checks the list again.
    """
    from src.github_jit.team_models import TEAM_LIST_UNAVAILABLE
    from src.security.admin_authoring import AdminWriteRefused, require_authoring_permission
    from src.security.github_email_submit import CATALOG_UNAVAILABLE
    from src.security.web_github import _json_response, status_for_code, team_catalog_payload

    try:
        require_authoring_permission(identity, "GET /v1/rules")
    except AdminWriteRefused as refused:
        return _error_response(403, refused.code, str(refused))
    try:
        snapshot = _read_email_surface_teams()
    except Exception as error:  # noqa: BLE001 -- missing, damaged and unreachable all answer the same
        logger.warning("github_jit.web.team_catalog_unavailable exception_class=%s", type(error).__name__)
        return _error_response(status_for_code(CATALOG_UNAVAILABLE), CATALOG_UNAVAILABLE, TEAM_LIST_UNAVAILABLE)
    return _json_response(200, team_catalog_payload(snapshot))


@_busy_on_unexpected_failure("teams")
def _web_github_teams(identity) -> dict:
    """The teams the signed-in person may request, by name (reached only with team requests enabled).

    Only teams an access rule could open. Picker data: the submit checks everything again.
    """
    from src.core.provider_catalog import GITHUB_TEAM_RULE_PROVIDER
    from src.github_jit.policy import TEAM_ROLE, PolicyBlocked, resolve_duration_policy
    from src.github_jit.team_models import TEAM_LIST_UNAVAILABLE
    from src.github_jit.team_policy import TEAM_ORGANIZATION_ID
    from src.handlers import github_jit, github_team
    from src.security.deadline import Deadline
    from src.security.github_email_submit import CATALOG_UNAVAILABLE, ORGANIZATION_PAUSED
    from src.security.web_github import _json_response, status_for_code

    gated = _web_surface_gate()
    if gated is not None:
        return gated
    deps = github_jit.web_boundary_deps(deadline=Deadline.start(budget_seconds=WEB_SUBMIT_BUDGET_SECONDS))
    if TEAM_ORGANIZATION_ID not in deps.organizations:
        return _error_response(404, "not_found", "No such GitHub route")
    if TEAM_ORGANIZATION_ID != deps.organizations.primary.organization_id and not _non_primary_orgs_allowed(deps):
        return _error_response(
            status_for_code(ORGANIZATION_PAUSED),
            ORGANIZATION_PAUSED,
            "Requests for that GitHub organization are paused right now.",
        )

    now = _now()
    config = github_team.jit_config()
    try:
        snapshot = github_team.read_usable_teams(_read_email_surface_teams, now=now)
    except github_team.TeamListUnavailable as unavailable:
        logger.warning("github_jit.web.team_list_unavailable cause=%s", unavailable.cause)
        return _error_response(status_for_code(CATALOG_UNAVAILABLE), CATALOG_UNAVAILABLE, TEAM_LIST_UNAVAILABLE)

    try:
        user_id = deps.resolve_identity(
            corporate_identity=identity.email, organization_id=TEAM_ORGANIZATION_ID, surface="web"
        ).github_user_id
    except github_jit.IdentityUnresolved as unresolved:
        logger.warning("github_jit.web.identity_unresolved reason=%s", unresolved.reason)
        return _error_response(
            status_for_code("github_identity_unresolved"),
            "github_identity_unresolved",
            github_team.identity_message(unresolved.reason),
        )

    email = identity.email.strip()
    # Unreadable rules raise, and the route answers busy rather than listing everything.
    inputs = deps.load_inputs(role=TEAM_ROLE, requester_email=email, provider=GITHUB_TEAM_RULE_PROVIDER)
    held = _held_temporary_ends(user_id)
    teams = []
    for team in github_team.offered_teams(
        snapshot,
        github_user_id=user_id,
        held=held,
        opened=github_team.opened_by_rules(inputs, email=email),
        now=now,
        config=config,
    ):
        team_id = team.facts.team_id
        until = held.get(str(team_id))
        teams.append(
            {
                "team_id": str(team_id),
                "name": team.facts.name,
                "slug": team.facts.slug,
                "temporary_until": None if until is None else until.isoformat(),
            }
        )
    teams.sort(key=lambda entry: (entry["name"].casefold(), entry["team_id"]))
    try:
        policy = resolve_duration_policy(
            role=TEAM_ROLE, catalog_document=inputs.duration_catalog, provider=GITHUB_TEAM_RULE_PROVIDER
        )
        limits = {"maximum_hours": policy.maximum_hours, "default_hours": policy.default_hours}
    except PolicyBlocked as blocked:
        logger.warning("github_jit.web.team_duration_policy_unavailable reason=%s", blocked.reason)
        limits = None
    return _json_response(
        200,
        {
            "organization_id": TEAM_ORGANIZATION_ID,
            "teams": teams,
            "published_at": snapshot.published_at.isoformat(),
            "duration_limits": limits,
        },
    )


def _held_temporary_ends(github_user_id: str) -> dict:
    """``team_id`` to the end of each temporary membership the person holds. A failed lookup is empty, as in
    :func:`_held_team_ids`.
    """
    from src.github_jit.team_policy import TEAM_ORGANIZATION_ID

    try:
        grants = _email_surface_team_store().held_temporary_for_user(github_user_id)
    except Exception as error:  # noqa: BLE001 -- picker data; the submit reads the person's own rows again
        logger.warning("github_jit.web.held_teams_unreadable exception_class=%s", type(error).__name__)
        return {}
    return {grant.team_id: grant.expires_at for grant in grants if grant.organization_id == TEAM_ORGANIZATION_ID}


@_busy_on_unexpected_failure("identity")
def _web_github_identity(identity) -> dict:
    """The GitHub login each organization resolves for the signed-in person.

    While ``github_jit.web_requests`` is off or intake is paused it answers 200
    ``{"web_requests_enabled": false, "organizations": []}`` (never the submit route's 409/503: the
    console reads this on every Requests view, and a 5xx there would page ``api_v1_5xx``), and builds
    no deps. The console then keeps its presentation-only panel. The email is the verified session's. Lists
    the primary organization only unless the multi-org flag allows more; a per-organization failure
    is reported on that organization's entry (a code, never exception text), never as a 500.
    """
    from src.github_jit.team_policy import TEAM_ORGANIZATION_ID
    from src.handlers import github_jit
    from src.security.deadline import Deadline
    from src.security.web_github import _json_response

    from src.security.web_github import team_requests_enabled, web_requests_enabled

    if not web_requests_enabled():
        return _json_response(200, {"web_requests_enabled": False, "organizations": []})

    deps = github_jit.web_boundary_deps(deadline=Deadline.start(budget_seconds=WEB_SUBMIT_BUDGET_SECONDS))
    organizations = list(deps.organizations.organizations)
    if not _non_primary_orgs_allowed(deps):
        organizations = organizations[:1]

    entries = []
    for organization in organizations:
        entry = {
            "organization_id": organization.organization_id,
            "organization_login": organization.login,
            "github_login": None,
            "github_user_id": None,
            "unresolved_reason": None,
        }
        try:
            resolved = deps.resolve_identity(
                corporate_identity=identity.email, organization_id=organization.organization_id, surface="web"
            )
            entry["github_login"] = resolved.github_login
            entry["github_user_id"] = resolved.github_user_id
        except github_jit.IdentityUnresolved as unresolved:
            entry["unresolved_reason"] = unresolved.reason
        except Exception as error:  # noqa: BLE001 -- reported per organization, never a 500
            logger.warning("github_jit.web.identity_failed exception_class=%s", type(error).__name__)
            entry["unresolved_reason"] = "identity_unavailable"
        entries.append(entry)
    body = {"web_requests_enabled": True, "organizations": entries}
    # Absent, never false: with teams off the answer keeps its bytes.
    if team_requests_enabled() and any(
        entry["organization_id"] == TEAM_ORGANIZATION_ID and entry["github_user_id"] for entry in entries
    ):
        body["teams_enabled"] = True
    return _json_response(200, body)


#: The slash command whose ``request`` subcommand opens the provider modal.
CLOUDACCESS_COMMAND = "/cloudaccess"

#: The App Home button that opens the same modal.
HOME_REQUEST_ACTION_ID = "home_request_access"

#: The repository picker's action id. GitHub's alone -- ``handlers.options``
#: gives it a listener separate from ``account_select`` precisely so the
#: accounts picker can never answer for it.
GITHUB_REPOSITORY_ACTION_ID = "repository_select"

#: The provider screen's callback id. SHARED BY EVERY PROVIDER, which is why
#: the predicate that uses it also tests the selected option.
SYSTEM_SELECT_CALLBACK_ID = "system_select_modal"

#: The organization step's screen, block and action ids. Kept here as literals (like the
#: provider screen's) so the classifier never imports the handler module just to route; a
#: test pins them equal to the handler's, which builds the view.
GITHUB_ORG_SELECT_CALLBACK_ID = "github_org_select_modal"
GITHUB_ORG_BLOCK_ID = "github_org_block"
GITHUB_ORG_ACTION_ID = "github_org_select"


#: Stamped on a cross-Lambda views.update that carries no private_metadata of its own.
#: Parses as JSON but has no `mac`, so verify_metadata refuses a submit carrying it
#: ("missing"); it can never be mistaken for a boundary-minted blob.
GENERAL_VIEW_METADATA_MARKER = '{"origin":"general"}'


def _strict_json_object(pairs: list) -> dict:
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(pairs)


def _reject_json_constant(name: str):
    raise ValueError(f"non-finite constant {name}")


def _with_explicit_view_metadata(args: dict) -> dict | None:
    """Return args whose `view` carries a non-empty string private_metadata, or None if
    `view` is not an unambiguous JSON object (the caller fails closed).

    An explicit private_metadata replaces the stored one (Slack docs); this makes a
    relabel of a boundary-issued view destroy its MAC whichever way Slack treats an
    omitted field.

    A string view is parsed ONCE, strictly (no duplicate keys, no NaN/Infinity), and the
    re-serialised parse is what is forwarded, never the caller's text: otherwise a second
    parser at Slack could read a duplicate key differently from this one.
    """
    view = args.get("view")
    was_string = isinstance(view, str)
    if was_string:
        try:
            view = json.loads(view, object_pairs_hook=_strict_json_object, parse_constant=_reject_json_constant)
        except (ValueError, RecursionError):
            return None
    if not isinstance(view, dict):
        return None

    metadata = view.get("private_metadata")
    if isinstance(metadata, str) and metadata.strip():
        return {**args, "view": json.dumps(view)} if was_string else args

    logger.info("github_jit.gateway.views_update_metadata_injected method=views.update")
    stamped = {**view, "private_metadata": GENERAL_VIEW_METADATA_MARKER}
    return {**args, "view": json.dumps(stamped) if was_string else stamped}


def handle_slack_api_call(event: dict) -> dict:
    """EGRESS. One Slack API call from somewhere in the system."""
    method = event.get("method")
    args = event.get("args") or {}
    if not isinstance(method, str) or not isinstance(args, dict):
        return {"ok": False, "error": "gateway_denied:malformed_request"}

    if method == "views.update":
        stamped = _with_explicit_view_metadata(args)
        if stamped is None:
            logger.warning("github_jit.gateway.views_update_malformed_view")
            return {"ok": False, "error": "gateway_denied:malformed_view"}
        args = stamped

    from slack_sdk.errors import SlackApiError

    from src.security.slack_gateway import gateway_response

    _recheck_bot_token_if_due()
    used = _config().get("SLACK_BOT_TOKEN")
    try:
        return gateway_response(_get_gateway(), method, args)
    except SlackApiError as failure:
        response = getattr(failure, "response", None)
        code = response.get("error") if response is not None else None
        # The client already reported the failure (gated re-read, clients dropped
        # when the token changed); retry once only if it did change.
        if code not in SLACK_TOKEN_AUTH_ERRORS or _config().get("SLACK_BOT_TOKEN") == used:
            raise
        return gateway_response(_get_gateway(), method, args)


_MAX_FOLLOWUP_INTENT_ID_LENGTH = 128

#: Task 25's operator actions reuse this cap for `intent_id` -- the SAME
#: shape rule `handle_github_jit_followup` already enforces, not a second,
#: independently-drifting limit.
_MAX_OPERATOR_INTENT_ID_LENGTH = _MAX_FOLLOWUP_INTENT_ID_LENGTH

#: A Slack message ``ts`` is always ``digits.digits`` (seconds, a literal
#: dot, then the six-digit fractional/dedup suffix Slack assigns). The
#: pattern's own ``{1,10}`` quantifiers already bound a MATCHING string to
#: 21 characters, but fix round 1 (I4, minor) adds an explicit length cap
#: BEFORE the regex runs anyway, checked FIRST -- a defence that does not
#: depend on the regex being right, and ``[0-9]`` rather than ``\d`` so a
#: Unicode digit (which ``\d`` matches under Python's default Unicode
#: flag, but which is not a Slack ts) can never slip through.
_MAX_OPERATOR_TS_LENGTH = 32
_TS_PATTERN = re.compile(r"^[0-9]{1,10}\.[0-9]{1,10}$")


def _followup_deps(*, email_surface_deps=None):
    """Everything `run_followup` (and, Task 25, the two operator actions)
    needs, built from the SAME cached objects every other ack-path caller
    uses -- `_get_decision_stores()` (unbounded: these all run outside the
    3s ack budget) and the EGRESS gateway `_get_gateway()`. Extracted from
    `handle_github_jit_followup` (Task 18b) so the three handlers that need
    a `FollowupDeps` cannot drift from one another.

    `_invoke_authority`'s Lambda client IS bounded (final wave, group D,
    Task 26 parked item), despite F itself running outside the ack path's 3s
    budget: it reuses `_get_ack_lambda_client()`, the SAME cached client
    `_invoke_authority_if_budget_allows` (the ack path's own authority
    invoke) uses, built once per process over spec section 6.1's `Boundary
    Lambda client (I4)` config (`connect_timeout=0.5, read_timeout=1.0,
    retries={"total_max_attempts": 1}`, see `ack_client_config()`). A prior
    version of this function built a FRESH, UNBOUNDED default
    `boto3.client("lambda")` PER CALL -- 60s default timeouts and botocore's
    own default retry mode -- while its own docstring (since corrected)
    claimed it reused shared, cached objects. `retries={"total_max_attempts":
    1}` is deliberate, not merely reused for convenience: `invoke_event`
    (below) already performs its OWN single application-level retry, gated
    on the caller's deadline allowing it; a botocore-level retry underneath
    that would double it -- up to 4 attempts for what is meant to be "one
    attempt, one retry".
    """
    from src.handlers import github_jit
    from src.security.deadline import invoke_event
    from src.security.github_followup import FollowupDeps
    from src.services.dynamo import get_config_value

    region = os.environ.get("AWS_REGION", "us-east-1")
    # ``email_surface_deps`` (the web/MCP replay read): the email-surface stores and entitlement
    # reader, so a replay never builds the unbounded, default-retry clients.
    stores = _get_decision_stores() if email_surface_deps is None else _get_email_surface_stores()

    def _read_operation(entitlement_key: str):
        # Reuses github_jit._entitlement_store's own @lru_cache(maxsize=8) --
        # the SAME cached EntitlementStore boundary_deps()/web_boundary_deps()
        # already build for this table/region, rather than a fresh one per
        # follow-up run.
        table = os.environ["GITHUB_ENTITLEMENTS_TABLE"]
        if email_surface_deps is not None:
            store = github_jit._email_surface_entitlement_store(table, region)
        else:
            store = github_jit._entitlement_store(table, region)
        return store.read_operation_for_action(entitlement_key)

    def _invoke_authority(intent_id: str) -> None:
        client = _get_ack_lambda_client()
        sent = invoke_event(
            client,
            function_name=os.environ["GITHUB_AUTHORITY_FUNCTION_NAME"],
            qualifier=None,
            payload={"intent_id": intent_id},
            deadline=None,
        )
        if not sent:
            logger.warning("github_jit.followup.authority_invoke_failed intent_id=%s", intent_id)

    bundle = github_jit.boundary_deps() if email_surface_deps is None else email_surface_deps
    return FollowupDeps(
        **_team_followup_reads(region, email_surface=email_surface_deps is not None),
        authority_store=stores["authority_store"],
        replay_store=stores["replay_store"],
        gateway=_get_gateway(),
        read_operation=_read_operation,
        read_config=get_config_value,
        repository_name=bundle.read_repository_name,
        invoke_authority=_invoke_authority,
        now=_now(),
        organizations=bundle.organizations,
        lookup_gateway=_followup_lookup_gateway,
    )


def _team_followup_reads(region: str, *, email_surface: bool = False) -> dict:
    """The two reads a team follow-up adds. The published list is read at most
    once per returned set, so once per invocation, a failure included.
    ``email_surface`` reads on the web and MCP clients, and gives no name for a
    team that is not visible. Slack messages keep it.
    """
    from src.github_jit.team_policy import is_visible
    from src.handlers import github_jit

    def read_team_grant(entitlement_key: str, grant_id: str):
        build = (
            github_jit._email_surface_team_entitlement_store if email_surface else github_jit._team_entitlement_store
        )
        return build(os.environ["GITHUB_TEAM_ENTITLEMENTS_TABLE"], region).read_grant(entitlement_key, grant_id)

    @functools.cache
    def teams():
        from src.github_jit.team_catalog import read_team_snapshot

        build = github_jit._email_surface_stores if email_surface else github_jit._boundary_stores
        catalog_store = build(
            region,
            os.environ["GITHUB_CATALOG_TABLE"],
            os.environ["GITHUB_AUTHORITY_TABLE"],
            os.environ["GITHUB_AUTHORITY_AUDIT_TABLE"],
            os.environ["EVIDENCE_REPLAY_TABLE"],
        )[0]
        try:
            return read_team_snapshot(catalog_store).teams
        except Exception as error:  # noqa: BLE001 -- the name is for display; the id stands in
            logger.warning("github_jit.followup.team_list_unreadable exception_class=%s", type(error).__name__)
            return {}

    def team_name(team_id: str) -> str | None:
        team = teams().get(int(team_id))
        if team is None or (email_surface and not is_visible(team.facts)):
            return None
        return team.facts.name

    return {"read_team_grant": read_team_grant, "team_name": team_name}


def _followup_lookup_gateway() -> "SlackGateway | None":  # noqa: F821
    """The result-DM requester lookup's own client: :func:`_email_lookup_gateway` over a fresh
    ``SLACK_EMAIL_LOOKUP_TIMEOUT_SECONDS`` budget (no resend, bounded), never the egress client."""
    from src.security.deadline import SLACK_EMAIL_LOOKUP_TIMEOUT_SECONDS, Deadline

    return _email_lookup_gateway(Deadline.start(budget_seconds=SLACK_EMAIL_LOOKUP_TIMEOUT_SECONDS))


def handle_github_jit_followup(event: dict) -> dict:
    """F's entry point (spec §5.4/I8): ``{"action": "github_jit_followup",
    "intent_id": "<id>"}``, always invoked ``Event`` (async) by the boundary
    itself (a self-invoke of ``slack_boundary:live``), by A, by W, and by the
    revoke worker.

    ID-ONLY, DELIBERATELY. Every other fact ``run_followup`` needs -- status,
    decision, cancellation, the correlated entitlement operation -- is
    RE-DERIVED from the authority's own tables, never taken from this
    payload. This handler validates ``intent_id``'s SHAPE only (a non-empty
    string, capped) and otherwise ignores everything else on the event: a
    forged nudge (every principal that can invoke this Lambda already can,
    today) can therefore only re-render the truth, resolve a genuine pending
    post, or send a first notification for a state that actually holds -- it
    can never choose the text, a coordinate or a state. WHO may invoke this
    action is an IAM question (Task 18d/19a), not this function's job.

    A malformed ``intent_id`` returns a bare ``{"statusCode": 400}`` WITHOUT
    calling ``run_followup`` at all -- this is an async ``Event`` invoke, so
    there is no caller reading a body; the 400 exists only so a malformed
    payload is visible in logs/metrics rather than silently accepted.

    ANY EXCEPTION FROM ``run_followup`` ITSELF PROPAGATES (Task 18a CARRY,
    from Task 15's "a DM raising" carry): this is deliberately NOT
    try/except-wrapped. Lambda's own asynchronous-invoke retry
    (``maximum_retry_attempts``, terraform-configured on this function) is
    what re-drives F on a transient failure -- swallowing the exception here
    would silently turn a retryable failure into a permanently stuck intent.
    """
    intent_id = event.get("intent_id")
    if not isinstance(intent_id, str) or not intent_id or len(intent_id) > _MAX_FOLLOWUP_INTENT_ID_LENGTH:
        logger.warning("github_jit.followup.malformed_intent_id")
        return {"statusCode": 400}

    from src.security.github_followup import run_followup

    return run_followup(intent_id, _followup_deps())


def _is_http_shaped(event: dict) -> bool:
    """Task 25 (T25-R1): the two operator actions below are direct-invoke
    ONLY. An ``AWS_PROXY``/Function-URL-shaped event (whichever integration
    built it -- REST payload-format-1.0, HTTP-API-v2, or an un-fronted
    Function URL) carries at least one of these keys, because a proxy
    integration constructs the Lambda event from the raw HTTP request,
    never from caller-controlled content becoming a NEW top-level key.

    THIS GUARD COVERS ONLY THAT SHAPE -- Function URL and ``AWS_PROXY``
    events. IT DOES NOT, AND CANNOT, COVER A NON-PROXY (``type = "AWS"``)
    INTEGRATION WITH A ``request_templates``/VTL MAPPING: such a mapping
    template can render the ENTIRE Lambda event body itself from the
    incoming request, including omitting every one of these five keys
    outright, so no event-shape check running INSIDE this Lambda can ever
    detect that case -- there is nothing here for it to detect. The ONLY
    thing that rules a VTL mapping out is the terraform pin itself
    (``tests/terraform/test_boundary_alias_terraform.py``, module-wide:
    every ``aws_api_gateway_integration``/``aws_apigatewayv2_integration``
    in the ENTIRE configuration is ``AWS_PROXY``, no ``request_templates``
    exists anywhere, and no ``aws_lambda_function_url`` resource exists at
    all). That pin is the primary guarantee; this function is defense in
    depth on top of it, valid ONLY within the shape it can actually see.
    ``keep_warm``/``readiness``/``slack_api``/``github_jit_followup`` are
    NOT changed by this guard (T25-R1) -- their trust model is unchanged,
    for better or worse, by this task.
    """
    return any(key in event for key in ("requestContext", "headers", "httpMethod", "routeKey", "body"))


def _valid_operator_intent_id(intent_id) -> bool:
    return isinstance(intent_id, str) and bool(intent_id) and len(intent_id) <= _MAX_OPERATOR_INTENT_ID_LENGTH


def _valid_operator_ts(ts) -> bool:
    return isinstance(ts, str) and len(ts) <= _MAX_OPERATOR_TS_LENGTH and bool(_TS_PATTERN.fullmatch(ts))


def _describe_operator_value(value) -> tuple[str, "int | str"]:
    """Fix round 1, I3: a malformed ``intent_id``/``ts`` might be
    operator-typo'd secret material (a pasted token, an internal id) --
    the WARNING that reports a malformed operator request must describe
    the shape of what was rejected, never echo the value itself. Returns
    ``(type_name, length_or_"n/a")``, ready to splat into a ``%s %s`` log
    call.
    """
    length = len(value) if isinstance(value, str) else "n/a"
    return type(value).__name__, length


def handle_github_jit_resolve_approval_post(event: dict) -> dict:
    """Task 25, operator action 1 (runbook: ``docs/runbooks/github-jit-
    approval-post.md``): ``{"action": "github_jit_resolve_approval_post",
    "intent_id": "<id>", "ts": "<slack ts>"}``, direct-invoke ONLY.

    Refuses with a bare 400 and NO SIDE EFFECT (no store read, no store
    write, no Slack call) on an HTTP-shaped event, or on a malformed
    ``intent_id``/``ts`` -- the shape check runs FIRST, before either input
    is even looked at, so a caller cannot use a well-formed payload to prove
    anything about the guard's ordering.

    Delegates entirely to ``resolve_unresolved_by_ts`` -- see its docstring
    for the security argument (the SAME matcher the automatic recovery
    search uses; a caller cannot name a coordinate the bot never posted for
    this intent).
    """
    if _is_http_shaped(event):
        logger.warning("github_jit.operator.http_shaped_event_refused action=github_jit_resolve_approval_post")
        return {"statusCode": 400}

    intent_id = event.get("intent_id")
    ts = event.get("ts")
    if not _valid_operator_intent_id(intent_id) or not _valid_operator_ts(ts):
        logger.warning(
            "github_jit.operator.malformed_request action=github_jit_resolve_approval_post "
            "intent_id_type=%s intent_id_len=%s ts_type=%s ts_len=%s",
            *_describe_operator_value(intent_id),
            *_describe_operator_value(ts),
        )
        return {"statusCode": 400}

    logger.warning("github_jit.operator.github_jit_resolve_approval_post")

    from src.security.github_followup import resolve_unresolved_by_ts

    outcome = resolve_unresolved_by_ts(intent_id, ts, _followup_deps())
    return {"statusCode": 200, "outcome": outcome}


def handle_github_jit_authorize_repost(event: dict) -> dict:
    """Task 25, operator action 2: ``{"action": "github_jit_authorize_repost",
    "intent_id": "<id>"}``, direct-invoke ONLY.

    Same shape guard and no-side-effect refusal as ``handle_github_jit_
    resolve_approval_post`` above. Delegates to ``authorize_repost`` -- see
    its docstring for why the worst a forged/mistimed call can do is one
    duplicate prompt, never a forged grant.
    """
    if _is_http_shaped(event):
        logger.warning("github_jit.operator.http_shaped_event_refused action=github_jit_authorize_repost")
        return {"statusCode": 400}

    intent_id = event.get("intent_id")
    if not _valid_operator_intent_id(intent_id):
        logger.warning(
            "github_jit.operator.malformed_request action=github_jit_authorize_repost "
            "intent_id_type=%s intent_id_len=%s",
            *_describe_operator_value(intent_id),
        )
        return {"statusCode": 400}

    logger.warning("github_jit.operator.github_jit_authorize_repost")

    from src.security.github_followup import authorize_repost

    outcome = authorize_repost(intent_id, _followup_deps())
    return {"statusCode": 200, "outcome": outcome}


def handle_slack_request(event: dict, deadline=None) -> dict:
    """INGRESS. One request that claims to be from Slack.

    ``deadline`` defaults to a FRESH ``Deadline.start()`` (i.e. the handler
    budget starts now) so every existing direct caller -- every test that
    calls this function without a deadline, and any future one -- keeps
    working unchanged. ``lambda_handler`` is the only caller that passes one
    anchored to the true request receipt time.
    """
    if deadline is None:
        from src.security.deadline import Deadline

        deadline = Deadline.start()

    from src.security.slack_ingress import IngressRejected

    try:
        assertion = _assert_slack_request_with_rotation(event)
    except IngressRejected as rejection:
        # .reason ONLY -- never str(exc), never exc_info: both format
        # __cause__, which on the parse path still carries the raw body.
        logger.warning("Refused an inbound Slack request: %s", rejection.reason)
        return {"statusCode": 401, "body": "unauthorized", "headers": {}}

    # Slack verifies the URL with a signed JSON request before delivering events.
    # Only answer after signature and timestamp verification over the original bytes.
    from src.security.slack_ingress import raw_body_bytes

    raw = raw_body_bytes(event)
    if raw.startswith(b"{"):
        # assert_slack_request already parsed these bytes as a JSON object.
        document = json.loads(raw.decode("utf-8", errors="replace"))
        if document.get("type") == "url_verification":
            challenge = document.get("challenge")
            if not isinstance(challenge, str) or not challenge:
                return {"statusCode": 400, "body": "invalid challenge", "headers": {}}
            return {
                "statusCode": 200,
                "body": json.dumps({"challenge": challenge}),
                "headers": {"Content-Type": "application/json", "Cache-Control": "no-store"},
            }


    # The team screens, by callback and action id: ahead of the general GitHub
    # submission test below, which would read them as the repository form.
    if (team_answer := _handle_github_team_payload(event, assertion, deadline)) is not None:
        return team_answer

    if assertion.is_github_jit:
        # NOT FORWARDED TO THE GENERAL HANDLER, deliberately. A github_jit_*
        # payload carries a response_url, which rewrites the protected
        # approval message WITHOUT the bot token -- handing it to general
        # Bolt would give ordinary code a token-free edit of a protected
        # message, defeating the gateway's whole purpose.
        #
        # TWO ROUTES, NOT ONE. A SUBMISSION creates the immutable snapshot; a
        # DECISION or a SUBMIT-button click names one that already exists.
        # ``verify_slack_request`` accepts only ``block_actions`` carrying an
        # intent_id and digest, so sending a submission there yields
        # ``malformed_payload`` -- and sending a decision to the creator would
        # let an approve click create a second request. The classifier
        # answers "authority-owned"; the payload type answers "which
        # authority operation".
        if _is_view_submission(event):
            return handle_github_jit_submission(event, assertion, deadline=deadline)
        return handle_github_jit_interaction(event, assertion, deadline=deadline)

    # TASK 28: THE MODAL-OPEN PATH, SERVED HERE BECAUSE ONLY HERE CAN READ THE
    # CATALOG.
    #
    # These two shapes are NOT classified by ``assertion.is_github_jit``, and
    # deliberately not. That flag means "authority-owned payload"; a
    # ``system_select_modal`` submission naming AWS is the SAME payload shape
    # as one naming GitHub, and labelling the shape github would be a claim
    # the very next branch contradicts. The question here is narrower -- "does
    # answering this require the catalog table?" -- so it is asked where the
    # dispatch happens, from the signed bytes, exactly as ``_is_view_
    # submission`` is.
    #
    # ORDER MATTERS: the suggestion test runs before the submission test only
    # because the two shapes are disjoint; neither can match the other.
    if _is_github_repository_suggestion(event):
        return handle_repository_suggestion(event, assertion)
    if _is_github_org_selection(event):
        return handle_org_selection(event, assertion)
    if _is_github_provider_selection(event):
        return handle_provider_selection(event, assertion)
    if _is_request_access_command(event) or _is_home_request_access_click(event):
        return handle_modal_open(event, assertion, deadline=deadline)
    # The event's shape first, so no other Slack event costs a kill-switch read.
    if _is_app_home_opened(event):
        from src.security.web_github import team_requests_enabled

        if team_requests_enabled():
            return handle_app_home(assertion, deadline)

    return _forward(event, _get_signer().sign(assertion))


def _interactive_payload(event: dict) -> dict | None:
    """The interactive payload re-parsed from the SIGNED bytes, or ``None``.

    Shared by the two Task 28 predicates for the same reason
    ``_submission_document`` exists: the bytes the HMAC covered are the only
    version whose contents were proven. Tolerant -- it runs AFTER the
    signature check and only chooses a route, so an unparseable body answers
    ``None`` and is forwarded as an ordinary request rather than refused.
    """
    from urllib.parse import parse_qs

    from src.security.slack_ingress import raw_body_bytes

    try:
        text = raw_body_bytes(event).decode("utf-8", errors="replace")
        payloads = parse_qs(text, keep_blank_values=True).get("payload")
        if not payloads:
            return None
        document = json.loads(payloads[0])
    except (ValueError, KeyError, TypeError, RecursionError):
        return None
    return document if isinstance(document, dict) else None


def _is_github_repository_suggestion(event: dict) -> bool:
    """The repository picker's ``block_suggestion``. INGRESS (D).

    ``action_id`` IS TOP-LEVEL ON THIS SHAPE -- a ``block_suggestion`` carries
    no ``actions`` array at all, which is why ``_describe_payload``'s
    ``actions[0]`` prefix rule cannot see one and why this is a predicate of
    its own rather than a widening of that rule.

    Keyed on the exact ``action_id``. ``repository_select`` is GitHub's alone
    (``handlers.options`` gives it a distinct listener precisely so the
    accounts picker never answers for it), so unlike the shared modal callback
    there is no ambiguity to resolve here -- and ``account_select`` must keep
    forwarding, because the accounts table is the general handler's to read.
    """
    document = _interactive_payload(event)
    if document is None or document.get("type") != "block_suggestion":
        return False
    return document.get("action_id") == GITHUB_REPOSITORY_ACTION_ID


def _is_github_provider_selection(event: dict) -> bool:
    """The provider screen with GitHub SELECTED. INGRESS (C).

    KEYED ON THE SELECTED OPTION, NEVER ON THE CALLBACK ID. Every provider's
    first screen submits ``system_select_modal`` -- only the selected value
    distinguishes them -- so a callback-only rule would divert every AWS,
    Tencent and Alicloud request into a path that cannot serve them. This is
    the same shared-callback trap ``_is_github_submission``'s docstring names
    for the details screen, one screen earlier.

    Normalised through the ONE shared predicate, so ``"GitHub"`` classifies
    here rather than slipping past to a process that cannot read the catalog.
    """
    document = _interactive_payload(event)
    if document is None or document.get("type") != "view_submission":
        return False
    view = document.get("view")
    if not isinstance(view, dict) or view.get("callback_id") != SYSTEM_SELECT_CALLBACK_ID:
        return False
    try:
        selected = view["state"]["values"]["system_block"]["system_select"]["selected_option"]["value"]
    except (KeyError, TypeError):
        return False

    from src.core.github_requests import is_github_provider

    return is_github_provider(selected)


def _is_github_org_selection(event: dict) -> bool:
    """The organization step's submission. INGRESS (C2).

    The org view's ``callback_id`` is GitHub's alone, so unlike the provider screen no
    selected-option test is needed. It carries no ``private_metadata``, which is why
    ``slack_ingress`` does not classify it ``github_jit``: it is answered here, never
    forwarded, because resolving the identity reads the catalog."""
    document = _interactive_payload(event)
    if document is None or document.get("type") != "view_submission":
        return False
    view = document.get("view")
    return isinstance(view, dict) and view.get("callback_id") == GITHUB_ORG_SELECT_CALLBACK_ID


def _captured_ack():
    """A Bolt-shaped ``ack`` that RECORDS instead of replying.

    The handlers these two routes reuse are Bolt listeners: they express their
    answer by calling ``ack(...)``. On the boundary there is no Bolt to
    receive it, so the answer is captured and returned as the HTTP body --
    which is what Bolt itself would have done with it. Reusing the handlers
    rather than reimplementing them is what keeps the picker and the details
    screen from drifting between the two processes.
    """
    captured: dict = {}

    def ack(*args, **kwargs):
        if args and not kwargs:
            captured["body"] = args[0]
        else:
            captured.update(kwargs)

    return ack, captured


def _non_primary_orgs_allowed(deps) -> bool:
    """Whether a NON-primary organization may be served right now: more than one is
    configured AND the multi-org flag is on. Every ``multi_org_picker`` read on the
    Slack surface is here; the handler module never reads the flag. The one-org path
    never reaches the flag."""
    from src.core.flags import is_enabled

    return len(deps.organizations) > 1 and is_enabled("github_jit.multi_org_picker")


def handle_repository_suggestion(event: dict, assertion) -> dict:
    """Answer the repository picker from THIS process's catalog. INGRESS (D).

    Synchronous request/response: a suggestion carries no ``trigger_id`` and
    opens nothing, so there is no three-second modal budget here -- only
    Slack's option-load budget, which the published snapshot is sized for.

    ``boundary_deps()`` rather than ``default_deps()``: the general bundle
    builds its catalog store from a variable this feature keeps off the
    general Lambda, and passing it here would defeat the point of the move.

    THE ORGANIZATION COMES FROM THE FORM'S MAC, verified for the ASSERTION's actor, never
    from the request body. ``body["user"]["id"]`` is rewritten from the assertion (as
    :func:`handle_provider_selection` does) so a MAC minted for another actor fails.
    Whether a non-primary organization may be served is decided HERE (the flag read) and
    handed down; absent, the handler refuses it.
    """
    from src.handlers import github_jit

    document = _interactive_payload(event) or {}
    body = dict(document)
    body["user"] = {**(body.get("user") or {}), "id": assertion.actor_id}
    ack, captured = _captured_ack()
    try:
        deps = github_jit.boundary_deps()
        github_jit.handle_repository_options(ack, body, _deps=deps, allow_non_primary=_non_primary_orgs_allowed(deps))
    except Exception:
        # An EMPTY option list, never a 500. Slack renders a failed
        # options load as a picker that spins forever, so a refusal the
        # requester can see beats one only CloudWatch can.
        logger.exception("github_jit.picker.failed")
        return _options_response([])
    return _options_response(captured.get("options", []))


def _options_response(options) -> dict:
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({"options": options}),
    }


def handle_provider_selection(event: dict, assertion) -> dict:
    """Render the GitHub details screen HERE. INGRESS (C).

    ``_ack_github_details_modal`` resolves the requester's GitHub identity so
    the modal can show it, and that resolution reads the catalog -- which is
    why this screen cannot be served from the general Lambda even though
    every other provider's version of it can.

    THE ACTOR COMES FROM THE ASSERTION. The body's ``user.id`` is rewritten
    from ``assertion.actor_id`` before the handler sees it: the assertion was
    recovered from bytes a valid Slack HMAC covered, and this repo has shipped
    the alice/malice substitution before.
    """
    from src.handlers import github_jit
    from src.handlers.modals import _ack_github_details_modal

    document = _interactive_payload(event) or {}
    body = dict(document)
    body["user"] = {**(body.get("user") or {}), "id": assertion.actor_id}

    ack, captured = _captured_ack()
    try:
        deps = github_jit.boundary_deps()
        if _non_primary_orgs_allowed(deps):
            # Two or more organizations and the flag on: ask which one first.
            ack(response_action="update", view=github_jit.build_org_select_view(deps.organizations))
        elif _team_step_offered(deps):
            _ack_kind_view(ack, body, deps, organization_id=deps.organization_id)
        else:
            _ack_github_details_modal(ack, body, _deps=deps)
    except Exception:
        logger.exception("github_jit.provider_selection.failed")
        return _error_modal_response(
            "GitHub access requests could not be loaded just now. Please try again in a moment."
        )
    if "view" not in captured:
        return _error_modal_response(
            "GitHub access requests could not be loaded just now. Please try again in a moment."
        )
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({"response_action": captured.get("response_action", "update"), "view": captured["view"]}),
    }


def handle_org_selection(event: dict, assertion) -> dict:
    """The organization step's submission: show the details screen for THAT organization.

    The chosen value is read from the signed body and trusted only if it is in the
    configured list AND the flag is on (a view opened before a kill is refused). It is
    then used for exactly two things: which organization's identity snapshot is read, and
    the organization the new form's MAC binds. The actor comes from the assertion.
    """
    from src.handlers import github_jit
    from src.handlers.modals import _ack_github_details_modal

    document = _interactive_payload(event) or {}
    body = dict(document)
    body["user"] = {**(body.get("user") or {}), "id": assertion.actor_id}
    try:
        value = body["view"]["state"]["values"][GITHUB_ORG_BLOCK_ID][GITHUB_ORG_ACTION_ID]["selected_option"]["value"]
    except (KeyError, TypeError):
        logger.warning("github_jit.org_selection.malformed")
        return _modal_refusal(GITHUB_FORM_STALE_MESSAGE)

    ack, captured = _captured_ack()
    try:
        deps = github_jit.boundary_deps()
        if not isinstance(value, str) or value not in deps.organizations:
            logger.warning("github_jit.org_selection.organization_not_configured")
            return _modal_refusal(GITHUB_FORM_STALE_MESSAGE)
        if not _non_primary_orgs_allowed(deps):
            logger.warning("github_jit.org_selection.flag_off")
            return _modal_refusal(GITHUB_ORG_PAUSED_MESSAGE)
        if _team_step_offered(deps, value):
            _ack_kind_view(ack, body, deps, organization_id=value)
        else:
            _ack_github_details_modal(ack, body, _deps=deps, organization_id=value)
    except Exception:
        logger.exception("github_jit.org_selection.failed")
        return _error_modal_response(
            "GitHub access requests could not be loaded just now. Please try again in a moment."
        )
    if "view" not in captured:
        return _error_modal_response(
            "GitHub access requests could not be loaded just now. Please try again in a moment."
        )
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({"response_action": captured.get("response_action", "update"), "view": captured["view"]}),
    }


def _error_modal_response(text: str) -> dict:
    """An UPDATE to a plain modal, not an ephemeral: a ``view_submission``
    response can only update, push or clear the view it came from."""
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps(
            {
                "response_action": "update",
                "view": {
                    "type": "modal",
                    "callback_id": "github_blocked_modal",
                    "title": {"type": "plain_text", "text": "GitHub Access"},
                    "close": {"type": "plain_text", "text": "Close"},
                    "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": text}}],
                },
            }
        ),
    }


_decision_stores = None
#: The bounded (ack_client_config) variant of _decision_stores, keyed apart
#: rather than sharing one cache dict-keyed-by-bounded -- Task 18b: the
#: interaction path (Task 18a) reads THIS one; F's own production wiring
#: (handle_github_jit_followup) reads the unbounded one, because F runs async
#: outside the 3s handler budget and has no reason to pay a one-attempt,
#: short-timeout client.
_bounded_decision_stores = None
#: The ``(resource, client)`` pair behind every bounded store, built once so
#: the replay store, the view-claim store and the submit path's own reads all
#: share one ``ack_client_config()`` connection pool.
_bounded_dynamodb_pair = None


def _bounded_dynamodb():
    """The cached ``(dynamodb resource, dynamodb client)`` built on
    ``ack_client_config()`` (§6.6): a slow DynamoDB call on the ack path fails
    inside the handler deadline instead of riding botocore's retry schedule.
    Reset by :func:`_reset_warm_state`."""
    global _bounded_dynamodb_pair
    if _bounded_dynamodb_pair is None:
        import boto3

        from src.security.deadline import ack_client_config

        region = os.environ.get("AWS_REGION", "us-east-1")
        config = ack_client_config()
        _bounded_dynamodb_pair = (
            boto3.resource("dynamodb", region_name=region, config=config),
            boto3.client("dynamodb", region_name=region, config=config),
        )
    return _bounded_dynamodb_pair


def _form_fields(event: dict) -> dict | None:
    """A SLASH COMMAND's flat form fields, from the SIGNED bytes.

    Separate from ``_interactive_payload`` because the shapes differ: a slash
    command has no ``payload`` envelope at all, so that helper answers
    ``None`` for one. Tolerant for the same reason: it runs after the
    signature check and only chooses a route.
    """
    from urllib.parse import parse_qs

    from src.security.slack_ingress import raw_body_bytes

    try:
        text = raw_body_bytes(event).decode("utf-8", errors="replace")
        fields = parse_qs(text, keep_blank_values=True)
    except (ValueError, KeyError, TypeError):
        return None
    if "payload" in fields:
        return None
    return {key: value[0] for key, value in fields.items() if value}


def _is_request_access_command(event: dict) -> bool:
    """``/cloudaccess``. INGRESS (A).

    THE WHOLE COMMAND MOVES, not just its ``request`` subcommand: the usage
    message belongs with the command that emits it, and a split would leave
    two processes disagreeing about what ``/cloudaccess`` accepts.

    Keyed on the command NAME, so any other slash command -- which the general
    handler owns and which needs nothing this process holds -- keeps
    forwarding.
    """
    fields = _form_fields(event)
    return bool(fields) and fields.get("command") == CLOUDACCESS_COMMAND


def _is_home_request_access_click(event: dict) -> bool:
    """The App Home button. INGRESS (B).

    Keyed on the exact action_id: every other button -- approve, deny,
    re-request, the agent actions -- stays with the general handler, which is
    where their work belongs.
    """
    document = _interactive_payload(event)
    if document is None or document.get("type") != "block_actions":
        return False
    actions = document.get("actions")
    if not isinstance(actions, list) or len(actions) != 1 or not isinstance(actions[0], dict):
        return False
    return actions[0].get("action_id") == HOME_REQUEST_ACTION_ID


def _is_app_home_opened(event: dict) -> bool:
    """An Events API ``app_home_opened`` for the Home tab, from the SIGNED bytes.

    Tolerant like ``_interactive_payload``: it only chooses a route, so a body
    that cannot be parsed answers ``False`` and is forwarded.
    """
    from src.security.slack_ingress import IngressRejected, raw_body_bytes

    try:
        document = json.loads(raw_body_bytes(event).decode("utf-8", errors="replace"))
    except (ValueError, RecursionError, IngressRejected):
        return False
    if not isinstance(document, dict) or document.get("type") != "event_callback":
        return False
    inner = document.get("event")
    return isinstance(inner, dict) and inner.get("type") == "app_home_opened" and inner.get("tab") == "home"


def handle_app_home(assertion, deadline) -> dict:
    """Publish the App Home HERE, while team requests are on.

    The general Slack function renders it otherwise and does not hold the flag.
    Always an empty 200: a failed publish is logged, never surfaced to Slack. The
    client is the deadline-capped one, so a slow Slack is cut off within the time
    Slack allows for an answer. A refused connection is the exception: the SDK
    sends it once more, which can take longer.
    """
    from src.handlers.home import build_home_view

    try:
        gateway = _ack_gateway(deadline) if deadline.slack_timeout() is not None else None
        if gateway is None:
            raise TimeoutError("no time left to publish")
        gateway.call("views.publish", {"user_id": assertion.actor_id, "view": build_home_view(teams=True)})
    except Exception as exc:
        logger.warning("github_jit.app_home.publish_failed exception_class=%s", type(exc).__name__)
    return {"statusCode": 200, "body": "", "headers": {}}


def _bolt_gateway_client():
    """A Bolt-shaped Slack client that calls the gateway IN-PROCESS.

    Not ``_get_slack_client()`` directly: ``views.open`` and
    ``chat.postEphemeral`` both render an interactive surface, and the gateway
    is what refuses an ordinary caller emitting a ``github_jit_*`` action id.
    This process holds the token, so it reaches the gateway by CALL rather
    than by self-invoke -- ``src.services.slack_client``'s factory would hand
    back an adapter pointed at this very function.
    """
    from src.security.slack_gateway import gateway_response
    from src.services.slack_client import GatewayWebClient

    return GatewayWebClient(invoke=lambda method, args: gateway_response(_get_gateway(), method, args))


def handle_modal_open(event: dict, assertion, deadline=None) -> dict:
    """Open the provider modal HERE. INGRESS (A) and (B).

    THIS IS WHAT MAKES ``SUBMIT_SEAM_BOUND`` HONEST. ``build_request_access_
    modal`` calls ``commands._github_enabled()``, whose first conjunct is
    ``GITHUB_CATALOG_TABLE`` -- a variable the general Slack Lambda has never
    held and must never hold. Evaluated here it is satisfiable, so the GitHub
    option can render for the first time.

    THE TRIGGER_ID BUDGET IMPROVES. The open used to cost API GW -> boundary
    -> Lambda invoke -> main -> config reads -> views.open; it now drops the
    invoke hop. The config reads are unchanged and this process holds the
    config-table grant already.

    THE ACTOR COMES FROM THE ASSERTION, as everywhere else on this boundary.

    The general handlers are REUSED rather than reimplemented, so the modal
    the two surfaces show cannot drift from the one the general Lambda would
    have built for every non-GitHub provider.
    """
    from src.handlers.commands import handle_cloudaccess_command
    from src.handlers.home import handle_home_request_access

    client = _bolt_gateway_client()
    ack, _captured = _captured_ack()
    replies: list[str] = []

    def respond(*args, text: str | None = None, **_kwargs):
        # Bolt's ``respond`` accepts a positional string OR text=; the general
        # handlers use the keyword. Captured rather than posted: a slash
        # command's ephemeral is its HTTP response, and posting it to the
        # response_url as well would show the requester the message twice.
        message = text if text is not None else (args[0] if args else "")
        if isinstance(message, str) and message:
            replies.append(message)

    fields = _form_fields(event)
    try:
        # The bounded resource, not the default one: a slow config read must
        # fail inside the deadline, not ride botocore's retry schedule. A
        # FACTORY, not the resource: the placeholder must open before a cold
        # resource build can run (see _budgeted_config_reader).
        def resource_factory():
            return _bounded_dynamodb()[0]

        if fields:
            body = dict(fields)
            body["user_id"] = assertion.actor_id
            handle_cloudaccess_command(ack, body, client, respond, deadline=deadline, resource_factory=resource_factory)
        else:
            document = _interactive_payload(event) or {}
            body = dict(document)
            body["user"] = {**(body.get("user") or {}), "id": assertion.actor_id}
            handle_home_request_access(ack, body, client, deadline=deadline, resource_factory=resource_factory)
    except Exception:
        # A 500 here shows the requester nothing at all; an ephemeral tells
        # them to retry. The exception is logged, not shown.
        logger.exception("github_jit.modal_open.failed")
        return _ephemeral("Couldn't open the access request form just now — please try again.")

    if replies:
        return _ephemeral(replies[0])
    # An empty 200 is the correct answer to a slash command whose work is
    # done: the modal is already on the requester's screen.
    return {"statusCode": 200, "body": "", "headers": {}}


def _policy_stores(authority_store, dynamodb_resource, region) -> dict:
    """The two policy objects both store dicts carry: the approver check and the request re-check."""
    from src.github_jit.authority import GitHubRequestPolicy
    from src.github_jit.catalog import CatalogStore
    from src.github_jit.config import GitHubJitConfig
    from src.github_jit.inputs import load_policy_inputs
    from src.github_jit.team_authority import authorize_team_request
    from src.github_jit.team_catalog import read_team_snapshot
    from src.security.decision_dispatch import ApproverPolicy
    from src.security.policy_authority import PolicyAuthorityStore

    def team_policy(intent):
        def teams():
            catalog = CatalogStore(
                table_name=os.environ["GITHUB_CATALOG_TABLE"],
                region_name=region,
                dynamodb_resource=dynamodb_resource,
            )
            return read_team_snapshot(catalog)

        return authorize_team_request(
            intent,
            store=authority_store,
            load_inputs=load_policy_inputs,
            read_snapshot=teams,
            config=GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
            now=_now(),
        )

    return {
        "policy_authority": ApproverPolicy(
            PolicyAuthorityStore(
                table_name=os.environ["POLICY_AUTHORITY_TABLE"],
                region_name=region,
                dynamodb_resource=dynamodb_resource,
            ),
            approver_email_resolver=_approver_email_resolver,
        ),
        # TASK 9: the REQUEST re-check, distinct from the APPROVER check
        # above. ApproverPolicy answers "may this person decide?";
        # without this one nothing ever asks "is this request still
        # allowed to proceed?", so an administrator could approve a
        # request the ruleset denies and every downstream check would
        # pass. The AWS path performs the same re-check at approval time.
        #
        # ``load_inputs`` rather than a prebuilt bundle: the role is not
        # known until dispatch_decision has read the intent, and the AWS
        # reference row to fetch depends on it.
        "request_policy": GitHubRequestPolicy(
            store=authority_store,
            load_inputs=load_policy_inputs,
            team_policy=team_policy,
        ),
    }


def _get_decision_stores(*, bounded: bool = False):
    """The stores the decision/submission/follow-up paths need, built once
    per process -- ONE cache per ``bounded`` value, not a single dict keyed
    by it, so ``_reset_warm_state``/the ``_IMPORT_PROBE`` lazy-import check
    can each still ask "was the (un)bounded one built" as a plain identity
    question.

    ``bounded=False`` (the default): the original, unbounded clients -- used
    by ``handle_github_jit_followup`` (F runs async, outside the 3s ack
    budget, so it has no reason to pay a one-attempt short-timeout client)
    and by anything else that is not the ack path itself.

    ``bounded=True`` (Task 18b): every DynamoDB client here is built with
    ``ack_client_config()`` (§6.6: ``connect_timeout=0.5, read_timeout=1.0,
    retries={"total_max_attempts": 1}``), and the dict gains a
    ``"protected_store"`` entry -- a ``ProtectedMessageStore`` built over the
    SAME bounded resource, so ``_ack_gateway`` never falls back to the
    unbounded, shared ``_get_protected_store()``. ``_handle_decision``/
    ``_handle_submit`` (Task 18a) and ``_already_decided_text`` use this one:
    every DynamoDB read on the interaction path must fail fast within the
    2.5s handler deadline, never block on botocore's own default retry
    schedule.

    Cached per process; built at PC init by ``_warm()`` (both variants --
    F's async invokes are served by the same PC environments the ack path
    is). Left lazy on on-demand environments so a spillover cold start pays
    only for the path it serves.
    """
    global _decision_stores, _bounded_decision_stores
    cached = _bounded_decision_stores if bounded else _decision_stores
    if cached is not None:
        return cached

    from src.github_jit.authority_store import AuthorityStore
    from src.security.store import EvidenceReplayStore

    region = os.environ.get("AWS_REGION", "us-east-1")

    dynamodb_resource = None
    dynamodb_client = None
    if bounded:
        dynamodb_resource, dynamodb_client = _bounded_dynamodb()

    authority_store = AuthorityStore(
        table_name=os.environ["GITHUB_AUTHORITY_TABLE"],
        audit_table_name=os.environ["GITHUB_AUTHORITY_AUDIT_TABLE"],
        region_name=region,
        dynamodb_resource=dynamodb_resource,
        dynamodb_client=dynamodb_client,
        accept_teams=True,
    )
    stores = {
        "authority_store": authority_store,
        "replay_store": EvidenceReplayStore(
            table_name=os.environ["EVIDENCE_REPLAY_TABLE"],
            region_name=region,
            dynamodb_resource=dynamodb_resource,
            dynamodb_client=dynamodb_client,
        ),
        **_policy_stores(authority_store, dynamodb_resource, region),
    }
    if bounded:
        from src.security.protected_messages import ProtectedMessageStore

        from src.security.view_submission_identity import VIEW_CLAIM_LEASE_SECONDS

        stores["protected_store"] = ProtectedMessageStore(
            table=dynamodb_resource.Table(os.environ["PROTECTED_MESSAGES_TABLE"])
        )
        # A SEPARATE store over the same bounded pair: the replay store keeps
        # its 120 s default lease, the view claim's lease is the 35 s the
        # modal-submit path is allowed to hold one for.
        stores["view_claim_store"] = EvidenceReplayStore(
            table_name=os.environ["EVIDENCE_REPLAY_TABLE"],
            region_name=region,
            dynamodb_resource=dynamodb_resource,
            dynamodb_client=dynamodb_client,
            lease_seconds=VIEW_CLAIM_LEASE_SECONDS,
        )
        _bounded_decision_stores = stores
    else:
        _decision_stores = stores
    return stores


_email_surface_decision_stores = None


def _get_email_surface_stores():
    """:func:`_get_decision_stores`' counterpart for the web and MCP email surfaces.

    The same keys, built on ``email_surface_client_config()`` (3 attempts, 1.0 s
    connect, 2.0 s read) instead of the one-attempt Slack ack clients, because
    these requests have a 12 s budget and a transient DynamoDB fault should be
    retried, not refused. ``authority_store`` and ``replay_store`` are the SAME
    instances ``web_boundary_deps`` builds (one lru-cached builder), so the create
    and the claim share a connection pool. ``view_claim_store`` keeps the 35 s
    ``VIEW_CLAIM_LEASE_SECONDS`` lease, so the 12 s budget always fits inside it;
    the 120 s ``replay_store`` is never used to claim. Cached per process, reset
    by :func:`_reset_warm_state`.
    """
    global _email_surface_decision_stores
    if _email_surface_decision_stores is not None:
        return _email_surface_decision_stores

    from src.handlers import github_jit
    from src.security.protected_messages import ProtectedMessageStore
    from src.security.store import EvidenceReplayStore
    from src.security.view_submission_identity import VIEW_CLAIM_LEASE_SECONDS

    region = os.environ.get("AWS_REGION", "us-east-1")
    resource, client = github_jit._email_surface_dynamodb(region)
    _, authority_store, replay_store = github_jit._email_surface_stores(
        region,
        os.environ["GITHUB_CATALOG_TABLE"],
        os.environ["GITHUB_AUTHORITY_TABLE"],
        os.environ["GITHUB_AUTHORITY_AUDIT_TABLE"],
        os.environ["EVIDENCE_REPLAY_TABLE"],
    )
    _email_surface_decision_stores = {
        "authority_store": authority_store,
        "replay_store": replay_store,
        "view_claim_store": EvidenceReplayStore(
            table_name=os.environ["EVIDENCE_REPLAY_TABLE"],
            region_name=region,
            dynamodb_resource=resource,
            dynamodb_client=client,
            lease_seconds=VIEW_CLAIM_LEASE_SECONDS,
        ),
        "protected_store": ProtectedMessageStore(table=resource.Table(os.environ["PROTECTED_MESSAGES_TABLE"])),
        **_policy_stores(authority_store, resource, region),
    }
    return _email_surface_decision_stores


def _github_mcp_services():
    """The boundary's services for the GitHub MCP tools (ruling A19), every one a lazy callable.

    Nothing is built here: a flag-off or non-person call never builds deps or touches a store, because
    the tool gates run before any of these is invoked.
    """
    from src.handlers import github_jit
    from src.security.github_mcp_app import McpServices
    from src.security.web_github import mcp_requests_enabled, team_requests_enabled

    def submit_services(deadline):
        deps = github_jit.web_boundary_deps(deadline=deadline)
        return _email_submit_services(deps=deps, deadline=deadline)

    return McpServices(
        submit_services=submit_services,
        surface_stores=_get_email_surface_stores,
        mcp_requests_enabled=mcp_requests_enabled,
        team_requests_enabled=team_requests_enabled,
        read_teams=_read_email_surface_teams,
        held_temporary_ends=_held_temporary_ends,
    )


def _email_submit_services(*, deps, deadline):
    """The :class:`EmailSubmitServices` for one web or MCP request, wired to this process's own helpers.

    Nothing here moves Slack-path logic: each field is the existing helper, handed to the core as a
    callable so the core never imports this module.
    """
    from src.security.github_email_submit import EmailSubmitServices, TeamSubmitServices
    from src.security.web_github import accepting_requests, team_requests_enabled

    def _read_snapshot(intent_id: str):
        from src.security.github_followup import read_snapshot

        return read_snapshot(intent_id, _followup_deps(email_surface_deps=deps))

    return EmailSubmitServices(
        deps=deps,
        deadline=deadline,
        now=_now,
        intake_open=accepting_requests,
        non_primary_orgs_allowed=_non_primary_orgs_allowed,
        get_stores=_get_email_surface_stores,
        release_claim=_release_view_claim,
        commit_landed=_commit_landed,
        invoke_followup=_invoke_followup,
        invoke_authority=_invoke_authority_if_budget_allows,
        slack_gateway=_email_lookup_gateway,
        read_snapshot=_read_snapshot,
        teams=TeamSubmitServices(enabled=team_requests_enabled, create=_create_team_from_email),
    )


def _read_email_surface_teams():
    """The published team list, on the web and MCP clients. ``LookupError`` when there is none."""
    from src.handlers import github_jit

    catalog_store = github_jit._email_surface_stores(
        os.environ.get("AWS_REGION", "us-east-1"),
        os.environ["GITHUB_CATALOG_TABLE"],
        os.environ["GITHUB_AUTHORITY_TABLE"],
        os.environ["GITHUB_AUTHORITY_AUDIT_TABLE"],
        os.environ["EVIDENCE_REPLAY_TABLE"],
    )[0]
    return _read_published_teams(catalog_store)


def _email_surface_team_store():
    from src.handlers import github_jit

    return github_jit._email_surface_team_entitlement_store(
        os.environ["GITHUB_TEAM_ENTITLEMENTS_TABLE"], os.environ.get("AWS_REGION", "us-east-1")
    )


def _create_team_from_email(**kwargs):
    """``create_team_from_email_boundary`` on this process's email-surface stores, built on use."""
    from src.handlers import github_team

    stores = _get_email_surface_stores()
    return github_team.create_team_from_email_boundary(
        read_teams=_read_email_surface_teams,
        authority_store=stores["authority_store"],
        team_store=_email_surface_team_store(),
        replay_store=stores["replay_store"],
        **kwargs,
    )


def _ephemeral(text: str) -> dict:
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({"response_type": "ephemeral", "text": text}),
    }


def _bare_ack() -> dict:
    """The Task 18a ack path's ONLY response shape for a github_jit_*
    ``block_actions`` interaction: an empty 200. block_actions bodies render
    NOTHING (unlike ``_ephemeral``'s ``response_type: ephemeral`` shape, which
    only a slash command / message action surface renders) -- Slack simply
    discards this response, and every outcome the clicker is told about
    arrives instead through the gateway's ``chat.postEphemeral`` (a refusal)
    or ``chat.update`` (a commit or replay), both issued from
    ``_ack_gateway``, never from this return value.
    """
    return {"statusCode": 200, "body": "", "headers": {}}


def _ack_ephemeral(evidence, text: str, deadline) -> None:
    """Tell the clicker something through a PROTECTED ``chat.postEphemeral``,
    best-effort against the remaining budget (§6.6). Skipped entirely --
    silently, never raising -- when ``deadline.slack_timeout()`` is ``None``:
    the handler is out of budget and a bare 200 is the only honest answer
    left. Any Slack-side failure (a real API error, a network blip) is
    caught and logged rather than allowed to turn a legitimate refusal into
    an unhandled 500 -- the clicker simply sees no ephemeral that time.

    THE BUDGET CHECK IS HERE, in the caller -- never delegated to
    ``_ack_gateway`` itself, which a test may point at a gateway that is
    ALWAYS available regardless of the deadline (it stands in for what a real
    Slack client would do, not for the budget decision). Skipping the Slack
    call at all when the budget is gone is this function's own contract.
    """
    if deadline.slack_timeout() is None:
        return
    gateway = _ack_gateway(deadline)
    if gateway is None:
        return
    try:
        gateway.call(
            "chat.postEphemeral",
            {"channel": evidence.channel_id, "user": evidence.actor_id, "text": text},
        )
    except Exception as error:  # noqa: BLE001 -- an ack-path best-effort notice, never fatal
        logger.warning("github_jit.ack.ephemeral_failed exception_class=%s", type(error).__name__)


def _modal_refusal(text: str) -> dict:
    """The ONLY valid way to refuse a ``view_submission``.

    ``update`` rather than ``errors``: ``errors`` requires mapping the
    message onto a specific input block's ``block_id``, which fits a
    per-field validation problem, not a general refusal (intake paused,
    identity unresolved, policy blocked, ...) that has no single field to
    blame.

    NO ``submit``: this view is not a form to resubmit, only a dead end with
    a close button.

    NO defensive truncation of ``text``: a ``section`` block's ``text`` is
    capped at 3000 characters, but every caller here passes a short,
    code-authored constant or a code-authored refusal message -- never
    caller-controlled input -- so the bound cannot be hit in practice.
    """
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps(
            {
                "response_action": "update",
                "view": {
                    "type": "modal",
                    "title": {"type": "plain_text", "text": "GitHub Access Request"},
                    "close": {"type": "plain_text", "text": "Close"},
                    "blocks": [
                        {"type": "section", "text": {"type": "mrkdwn", "text": text}},
                    ],
                },
            }
        ),
    }


#: Shown under the repository field when a submission could not be processed
#: in time. The form stays open, so the requester just submits again.
GITHUB_SUBMIT_BUSY_MESSAGE = "Busy, please submit again"

#: The metadata MAC failed: the form was not issued by this boundary, or has aged out.
GITHUB_FORM_STALE_MESSAGE = "This form is out of date or was not issued by Cloud Access. Please open it again."

#: Intake is off, or team requests are.
GITHUB_REQUESTS_PAUSED_MESSAGE = (
    "GitHub access requests are paused right now. Existing grants are unaffected "
    "and will still expire and be revoked on schedule."
)

#: Only the team switch is off: repository requests still work.
GITHUB_TEAM_REQUESTS_PAUSED_MESSAGE = (
    "GitHub team requests are paused right now. Existing memberships are unaffected, "
    "and temporary ones will still end on schedule."
)

#: A non-primary organization while ``github_jit.multi_org_picker`` is off (a form opened
#: before a kill, or a request for a paused organization). Existing grants are untouched.
GITHUB_ORG_PAUSED_MESSAGE = (
    "GitHub access requests for this organization are paused right now. Existing grants are "
    "unaffected and will still expire and be revoked on schedule."
)

#: The submitted repository is not in the organization the form was issued for.
GITHUB_REPOSITORY_NOT_IN_ORG_MESSAGE = (
    "That repository is not in the selected GitHub organization. Please reopen the form and choose again."
)

#: Another invocation of the same form still holds the view claim. Shown as a field error so the form stays open.
GITHUB_SUBMIT_IN_PROGRESS_MESSAGE = "This request is still being processed. Press Submit again in a few seconds."

GITHUB_SUBMIT_FAILED_MESSAGE = "This request could not be completed."

#: The request committed but its status DM did not go out. A refusal-shaped ``update`` view, never an
#: ``errors`` answer and never "try again": a fresh press would be a new view and a second live request.
GITHUB_SUBMITTED_NO_STATUS_MESSAGE = (
    "Your request was submitted. We couldn't send its status message; you will get a DM when it is decided."
)

#: The caller escapes every value: the shown ones are MAC-verified metadata, the bound ones the resolver's.
GITHUB_SUBJECT_MISMATCH_TEMPLATE = (
    "Your GitHub identity changed while this form was open: it showed `{shown_login}` (id `{shown_id}`), "
    "but your corporate account now maps to `{bound_login}` (id `{bound_id}`). Nothing was requested. "
    "Please open the form again and check the identity before submitting."
)

#: ``release_best_effort`` log namespace for every release of a GITHUB_VIEW# claim.
_VIEW_CLAIM_LOG_PREFIX = "github_jit.submission.view"


def _modal_errors(text: str, block_id: str | None = None) -> dict:
    """A ``response_action: errors`` answer, which keeps the form OPEN with
    ``text`` under the repository field, unlike :func:`_modal_refusal`, which
    replaces the view with a dead end. Used where the requester should simply
    retry. ``ERROR_BLOCK_ID`` is the details modal's first input block, so
    Slack has a field to attach the message to; another form passes its own
    ``block_id``."""
    from src.handlers.github_jit import ERROR_BLOCK_ID

    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({"response_action": "errors", "errors": {block_id or ERROR_BLOCK_ID: text}}),
    }


def _is_view_submission(event: dict) -> bool:
    """Whether this payload is a modal submission rather than a button click.

    Re-parsed from the raw bytes rather than carried on the assertion: the
    assertion's fields are the ones the SIGNATURE covers and that downstream
    authorization depends on, and adding a routing hint to it would invite a
    reader to treat a routing label as proven evidence. This is a dispatch
    question, answered where the dispatch happens.

    Tolerant for the same reason ``_describe_payload`` is: it runs after the
    signature check and only chooses a route. An unparseable body answers
    False and takes the decision route, which refuses it explicitly.
    """
    from urllib.parse import parse_qs

    from src.security.slack_ingress import raw_body_bytes

    try:
        text = raw_body_bytes(event).decode("utf-8", errors="replace")
        payloads = parse_qs(text, keep_blank_values=True).get("payload")
        if not payloads:
            return False
        document = json.loads(payloads[0])
    except (ValueError, KeyError, TypeError, RecursionError):
        return False
    return isinstance(document, dict) and document.get("type") == "view_submission"


def _release_view_claim(store, key: str, *, claimant: str, reason: str) -> None:
    """Give the view claim back, best effort, so a resubmit of the same form starts clean."""
    from src.security.dispatch_common import release_best_effort

    release_best_effort(store, key, claimant=claimant, now=_now(), reason=reason, log_prefix=_VIEW_CLAIM_LOG_PREFIX)


def _transport_busy(
    store, key: str, *, claimant: str, stage: str, error: Exception, intent_id: str | None, block_id: str | None = None
) -> dict:
    """Answer BUSY for a botocore or replay-store failure and give the view claim back.

    The cause is logged (class and AWS error code, with the traceback, which
    carries no request data) because every one of these looks identical to the
    requester. A release with a claimant that never held the claim, or no
    longer holds it, is a fenced no-op.
    """
    from src.security.dispatch_common import error_code

    logger.warning(
        "github_jit.submission.transport_failure stage=%s exception_class=%s error_code=%s intent_id=%s",
        stage,
        type(error).__name__,
        error_code(error),
        intent_id,
        exc_info=error,
    )
    _release_view_claim(store, key, claimant=claimant, reason=f"transport_{stage}")
    return _modal_errors(GITHUB_SUBMIT_BUSY_MESSAGE, block_id)


def _commit_landed(store, key: str, *, intent_id: str) -> bool:
    """Whether a commit whose outcome is unknown actually completed THIS intent's claim.

    A consistent read of the view claim: COMPLETE with this intent in its
    result is the commit's own write, so the request is live. Any other state,
    or a read that fails, is "not proven", and the caller answers busy.
    """
    from botocore.exceptions import BotoCoreError, ClientError

    from src.security.dispatch_common import error_code

    try:
        claim = store.read_claim(key)
    except (BotoCoreError, ClientError) as error:
        logger.warning(
            "github_jit.submission.commit_outcome_unreadable exception_class=%s error_code=%s intent_id=%s",
            type(error).__name__,
            error_code(error),
            intent_id,
            exc_info=error,
        )
        return False
    return (
        claim is not None
        and claim.get("state") == "complete"
        and (claim.get("result") or {}).get("intent_id") == intent_id
    )


def _claim_view(view_claim_store, key: str, *, claimant: str, deadline, block_id: str | None = None) -> dict | None:
    """Claim this view. ``None`` when this invocation now holds it, else the answer."""
    from botocore.exceptions import BotoCoreError, ClientError

    from src.security.store import ClaimInProgress, ReplayStoreError

    try:
        claim = view_claim_store.begin_claim(key, claimant=claimant, now=_now())
    except ClaimInProgress:
        # Another invocation of this same form is still running. The form
        # stays open: the next submit replays or meets that invocation's
        # real outcome.
        logger.info("github_jit.submission.view_in_progress")
        return _modal_errors(GITHUB_SUBMIT_IN_PROGRESS_MESSAGE, block_id)
    except (BotoCoreError, ClientError, ReplayStoreError) as error:
        # AFTER ClaimInProgress, which subclasses ReplayStoreError: that claim
        # belongs to someone else and must keep its own answer and never be
        # released. Here the claim Put may or may not have landed; a release
        # by this claimant is a fenced no-op when it did not.
        return _transport_busy(
            view_claim_store,
            key,
            claimant=claimant,
            stage="begin_claim",
            error=error,
            intent_id=None,
            block_id=block_id,
        )
    if claim.replayed:
        replayed_intent_id = (claim.result or {}).get("intent_id")
        if not isinstance(replayed_intent_id, str) or not replayed_intent_id:
            logger.error("github_jit.submission.view_replayed_without_intent")
            return _modal_refusal(GITHUB_SUBMIT_FAILED_MESSAGE)
        logger.info("github_jit.submission.view_replayed intent_id=%s", replayed_intent_id)
        _invoke_followup(replayed_intent_id, deadline)
        return {"statusCode": 200, "body": "", "headers": {}}
    return None


def _report_submit_busy(busy) -> None:
    """Log why a submission was answered "busy", and report a dead Slack token."""
    # The cause is logged, not just the reason: every users.info failure
    # answers busy, so a permanent fault (invalid_auth, missing_scope, a
    # revoked token) would otherwise look like a blip forever. The traceback
    # carries only the Slack error payload, never the token.
    cause = busy.__cause__
    cause_response = getattr(cause, "response", None)
    logger.warning(
        "github_jit.submission.busy reason=%s cause_class=%s slack_error=%s",
        busy.reason,
        type(cause).__name__ if cause is not None else None,
        cause_response.get("error") if hasattr(cause_response, "get") else None,
        exc_info=cause,
    )
    # github_jit builds its own bot-token client (it must not import this module),
    # so a token-auth failure there reaches the boundary only as this cause.
    _on_slack_token_error(cause)


def handle_github_jit_submission(event: dict, assertion, deadline=None) -> dict:
    """The modal submit IS the request: verify, claim, create and commit.

    THIS IS THE DESIGN SECTION 3 BOUNDARY MADE CONCRETE. The general Slack
    Lambda runs as ``lambda_exec``; ``github_jit.tf`` pins the authority
    table's writers to exactly ``{github_authority_exec,
    slack_boundary_authority}``, and this process holds the second. So the
    request row is created here and nowhere else.

    THE ACTOR COMES FROM THE ASSERTION, NEVER FROM THE PAYLOAD BODY.
    ``assertion.actor_id`` was recovered from bytes covered by a valid Slack
    HMAC. The view state is full of fields a hand-crafted submission could
    set, and none of them names who is asking -- this repo has shipped the
    alice/malice substitution bug before, and a modal is exactly where it
    returns.

    ORDER (spec 3.2): intake gate, parse, the boundary-issued metadata MAC
    (pure CPU, so a forged modal writes nothing), the per-view claim, then the
    identity comparison, preflight, create, a consistent read-back of the
    stored decision and evaluation, and ONE transaction that completes the
    claim and records the submission and its PENDING row. Every exit between
    the claim and that transaction releases the claim, so the requester's
    resubmit of the same form is never answered "still in progress" by a
    refusal.

    THE RESPONSE IS AN EMPTY 200 when the receipt DM posted, which closes the
    modal. It does not say access was granted: the request is now live and
    moves through approval or execution on its own. A committed request whose
    receipt did not post answers the "submitted, no status message" update
    view instead, never "try again".

    FAILURE MAPPING (spec 8): a botocore or replay-store error before the
    commit is BUSY with the view claim released, except ``ClaimInProgress``
    (someone else's claim, left alone). An unknown commit outcome re-reads the
    claim: COMPLETE for this intent runs the tail, anything else is BUSY.

    ``deadline`` is the ingress handler deadline; a direct caller that passes
    none gets a fresh one, so this path never builds an unbounded bundle.
    """
    import uuid

    from botocore.exceptions import BotoCoreError, ClientError

    from src.core.errors import CoreError
    from src.github_jit.authority import AuthorityRefused, RequesterIdentityInconsistent
    from src.handlers import github_jit
    from src.security.deadline import CLAIM_FLOOR_SECONDS
    from src.security.modal_metadata import MetadataRejected, verify_metadata
    from src.security.slack_rendering import escape_mrkdwn
    from src.security.store import ReplayStoreError
    from src.security.view_submission_identity import view_claim_key
    from src.security.web_github import accepting_requests

    if deadline is None:
        from src.security.deadline import Deadline

        deadline = Deadline.start()

    # THE INTAKE KILL SWITCH, the SAME predicate the web route uses. Both
    # surfaces or neither: a switch that stopped web intake while Slack kept
    # creating requests would be worse than no switch at all, because an
    # operator would believe intake had stopped.
    #
    # Checked FIRST, before the payload is even parsed, so a paused intake
    # builds no dep, resolves no identity and attempts no authority write.
    #
    # NOT ON handle_github_jit_interaction. Approve and deny must keep working
    # with intake off: a request already in flight when the switch was flipped
    # must still be decidable, and a DENY is itself a cleanup action. Freezing
    # pending requests into something nobody can resolve is the stranding the
    # two-flag design exists to prevent, reached through the wrong door.
    if not accepting_requests():
        logger.warning("github_jit.submission.intake_paused")
        return _modal_refusal(GITHUB_REQUESTS_PAUSED_MESSAGE)

    # The claim key is pure derivation, so it may precede the MAC check and
    # writes nothing.
    try:
        document = _submission_document(event)
        fields = github_jit.parse_submission(document)
        key = view_claim_key(document, actor_id=assertion.actor_id)
    except ValueError:
        logger.warning("Refused a GitHub JIT submission: malformed payload")
        return _modal_refusal("This request could not be read. Please reopen the form and try again.")

    try:
        verified = verify_metadata(
            fields["metadata"],
            key=_github_modal_metadata_key(),
            actor_id=assertion.actor_id,
            view_id=document["view"]["id"],
            now_epoch=int(_now().timestamp()),
        )
    except MetadataRejected as rejected:
        logger.warning("github_jit.submission.metadata_rejected reason=%s", rejected.reason)
        return _modal_refusal(GITHUB_FORM_STALE_MESSAGE)
    if verified.target_kind != "repository":
        logger.warning("github_jit.submission.metadata_for_another_form")
        return _modal_refusal(GITHUB_FORM_STALE_MESSAGE)
    # The organization that goes into the intent is the MAC'd one, not whatever
    # ``parse_submission`` read out of the same blob.
    fields = {**fields, "organization_id": verified.organization_id}

    # Built ONCE, here, so the organization checks read the same configured list
    # ``create_from_boundary`` and the receipt use. Nothing is claimed yet.
    deps = github_jit.boundary_deps(deadline=deadline)
    if verified.organization_id not in deps.organizations:
        logger.warning("github_jit.submission.organization_not_configured")
        return _modal_refusal(GITHUB_FORM_STALE_MESSAGE)
    if verified.organization_id != deps.organizations.primary.organization_id and not _non_primary_orgs_allowed(deps):
        logger.warning("github_jit.submission.non_primary_paused")
        return _modal_refusal(GITHUB_ORG_PAUSED_MESSAGE)

    if not deadline.allows(CLAIM_FLOOR_SECONDS):
        logger.info("github_jit.submission.busy_before_claim")
        return _modal_errors(GITHUB_SUBMIT_BUSY_MESSAGE)

    # ONE fetch: the read-back below must hit the same store objects that
    # ``boundary_deps(deadline=...)`` binds into ``create_request``.
    stores = _get_decision_stores(bounded=True)
    view_claim_store = stores["view_claim_store"]
    authority_store = stores["authority_store"]
    claimant = f"boundary-{uuid.uuid4()}"
    if (answer := _claim_view(view_claim_store, key, claimant=claimant, deadline=deadline)) is not None:
        return answer

    # Create. Narrow on purpose: a refusal arm here must not be able to answer
    # for an exception raised by the read-back or the digest below.
    try:
        record = github_jit.create_from_boundary(
            fields=fields,
            verified_actor_id=assertion.actor_id,
            deps=deps,
            shown_subject=verified.shown_subject,
            now=_now(),
            deadline=deadline,
        )
    except github_jit.SubmitBusy as busy:
        _report_submit_busy(busy)
        _release_view_claim(view_claim_store, key, claimant=claimant, reason=f"busy_{busy.reason}")
        return _modal_errors(GITHUB_SUBMIT_BUSY_MESSAGE)
    except github_jit.IdentityUnresolved as unresolved:
        logger.warning("github_jit.submission.identity_unresolved reason=%s", unresolved.reason)
        _release_view_claim(view_claim_store, key, claimant=claimant, reason="identity_unresolved")
        return _modal_refusal(
            "Your GitHub identity could not be resolved from your corporate account "
            f"({unresolved.reason}). An operator needs to fix the SAML link before you can "
            "request repository access."
        )
    except github_jit.SubjectMismatch as mismatch:
        _release_view_claim(view_claim_store, key, claimant=claimant, reason="subject_mismatch")
        return _modal_refusal(
            GITHUB_SUBJECT_MISMATCH_TEMPLATE.format(
                shown_login=escape_mrkdwn(mismatch.shown_login),
                shown_id=escape_mrkdwn(mismatch.shown_id),
                bound_login=escape_mrkdwn(mismatch.bound_login),
                bound_id=escape_mrkdwn(mismatch.bound_id),
            )
        )
    except RequesterIdentityInconsistent:
        # A CALLER BUG, never the requester's fault and never a genuine
        # offboarding refusal -- see RequesterIdentityInconsistent's own
        # docstring. Logged at ERROR (an operator needs to know the handler
        # computed two different emails for one submission) but WITHOUT the
        # exception's own text or either email: the message is authored
        # here, not read from the exception, so nothing PII-shaped reaches
        # the log line.
        logger.error("github_jit.submission.identity_inconsistent")
        _release_view_claim(view_claim_store, key, claimant=claimant, reason="identity_inconsistent")
        return _modal_refusal(
            "We could not verify your identity for this request. Please try again or contact "
            "an operator if this keeps happening."
        )
    except github_jit.RepositoryNotInOrganization:
        _release_view_claim(view_claim_store, key, claimant=claimant, reason="repository_not_in_organization")
        return _modal_refusal(GITHUB_REPOSITORY_NOT_IN_ORG_MESSAGE)
    except github_jit.PreflightRefused as refused:
        # already_has_access / baseline_unresolved / revocation_pending --
        # three states, three messages, carried through from core rather than
        # flattened here.
        logger.info("github_jit.submission.refused reason=%s", refused.refusal.reason)
        _release_view_claim(view_claim_store, key, claimant=claimant, reason="preflight")
        return _modal_refusal(refused.refusal.message)
    except github_jit.PolicyBlocked as blocked:
        # THE LIVE SLACK SUBMIT ROUTE. slack_ingress classifies a github
        # view_submission as authority-owned, so this is where an ordinary
        # requester's submission actually lands -- and ``requester_inactive``
        # fires on an ordinary event (anyone offboarded who submits or
        # re-requests), not on a misconfiguration. Uncaught it was a traceback
        # and a silent modal; here it is the reason's own text, per reason,
        # for the same argument that gave the refusal a distinct code.
        logger.info("github_jit.submission.policy_blocked reason=%s", blocked.reason)
        _release_view_claim(view_claim_store, key, claimant=claimant, reason="policy_blocked")
        return _modal_refusal(
            github_jit.policy_blocked_message(blocked.reason, maximum_hours=blocked.maximum_hours)
        )
    except (AuthorityRefused, CoreError) as refusal:
        # .message/.args only -- authored in this codebase, never caller text.
        logger.warning("github_jit.submission.authority_refused")
        _release_view_claim(view_claim_store, key, claimant=claimant, reason="authority_refused")
        return _modal_refusal(getattr(refusal, "message", None) or "This request was refused.")
    except (BotoCoreError, ClientError, ReplayStoreError) as error:
        # Includes ClaimLost and CoCommitConflict escaping the automatic
        # approval's own complete_claim. The intent may be an inert orphan.
        return _transport_busy(view_claim_store, key, claimant=claimant, stage="create", error=error, intent_id=None)
    except Exception:
        _release_view_claim(view_claim_store, key, claimant=claimant, reason="unexpected_exception")
        raise

    return _commit_and_answer(
        record,
        authority_store=authority_store,
        view_claim_store=view_claim_store,
        key=key,
        claimant=claimant,
        assertion=assertion,
        verified=verified,
        deps=deps,
        deadline=deadline,
    )


def _commit_and_answer(
    record,
    *,
    authority_store,
    view_claim_store,
    key: str,
    claimant: str,
    assertion,
    verified,
    deps,
    deadline,
    target_kind: str | None = None,
    block_id: str | None = None,
    render_context=None,
) -> dict:
    """What every modal submission does once its request is created, holding the
    view claim: read back, commit, receipt, follow-up, authority.

    ``target_kind`` names the pending row of a request that is not a repository
    one, ``block_id`` the form field a retry message goes on, and
    ``render_context`` builds the receipt's context for that kind.
    """
    from botocore.exceptions import BotoCoreError, ClientError

    from src.github_jit.authority import EVALUATION_EVIDENCE_ID
    from src.security.decision_dispatch import DECISION_EVIDENCE_ID
    from src.security.deadline import CLAIM_FLOOR_SECONDS
    from src.security.evidence import Action, action_binding_digest, intent_digest
    from src.security.store import ReplayStoreError, _isoformat
    from src.security.submission_dispatch import SubmissionRefused, commit_submission, route_from_stored

    try:
        intent_id = record.intent.intent_id
        # The stored rows, not the in-memory record: ``create_request`` returns
        # silently from an automatic approval it did not win, so only a stored
        # decision proves one exists.
        decision = authority_store.read_evidence(intent_id, DECISION_EVIDENCE_ID)
        evaluation = authority_store.read_evidence(intent_id, EVALUATION_EVIDENCE_ID) or {}
    except (BotoCoreError, ClientError, ReplayStoreError) as error:
        return _transport_busy(
            view_claim_store,
            key,
            claimant=claimant,
            stage="read_back",
            error=error,
            intent_id=intent_id,
            block_id=block_id,
        )
    except Exception:
        _release_view_claim(view_claim_store, key, claimant=claimant, reason="unexpected_exception")
        raise

    try:
        route = route_from_stored(intent_id=intent_id, decision=decision, evaluation=evaluation)
        if not deadline.allows(CLAIM_FLOOR_SECONDS):
            logger.info("github_jit.submission.busy_before_commit intent_id=%s", intent_id)
            _release_view_claim(view_claim_store, key, claimant=claimant, reason="busy_before_commit")
            return _modal_errors(GITHUB_SUBMIT_BUSY_MESSAGE, block_id)
        if record.intent.actor_id != assertion.actor_id:
            logger.error("github_jit.submission.actor_mismatch intent_id=%s", intent_id)
            _release_view_claim(view_claim_store, key, claimant=claimant, reason="actor_mismatch")
            return _modal_refusal(GITHUB_SUBMIT_FAILED_MESSAGE)
        # One instant for both ``submitted_at`` and the PENDING row's 48 h deadline.
        commit_now = _now()
        submission_payload = {
            "source": "modal",
            "actor_id": assertion.actor_id,
            "binding_digest": action_binding_digest(
                action=Action.SUBMIT, intent_id=intent_id, intent_digest_value=intent_digest(record.intent)
            ),
            "body_sha256": assertion.body_sha256,
            "route": route,
            "submitted_at": _isoformat(commit_now),
            "view_claim_key": key,
            "shown_subject": {
                "github_user_id": str(verified.shown_subject["github_user_id"]),
                "github_login": str(verified.shown_subject["github_login"]),
            },
            "metadata_issued_at": verified.issued_at,
        }
    except SubmissionRefused as refused:
        # ``route_from_stored`` already logged the ERROR; the intent it names
        # is an inert orphan (no submission, no PENDING).
        _release_view_claim(view_claim_store, key, claimant=claimant, reason=refused.reason)
        return _modal_refusal(GITHUB_SUBMIT_FAILED_MESSAGE)
    except Exception:
        _release_view_claim(view_claim_store, key, claimant=claimant, reason="unexpected_exception")
        raise

    # The claim is completed BY this transaction, together with the submission
    # evidence and the PENDING row. ``commit_submission`` releases the claim
    # itself on the arms where it still holds it.
    try:
        commit_submission(
            authority_store=authority_store,
            replay_store=view_claim_store,
            claim_key=key,
            claimant=claimant,
            intent_id=intent_id,
            route=route,
            submission_payload=submission_payload,
            now=commit_now,
            target_kind=target_kind,
        )
    except SubmissionRefused as refused:
        if refused.outcome_unknown:
            # The transaction may have landed. ``commit_submission`` already
            # released best-effort, which is a no-op on a COMPLETE claim, so
            # the claim row is the evidence either way.
            if not _commit_landed(view_claim_store, key, intent_id=intent_id):
                logger.warning("github_jit.submission.commit_unknown_not_landed intent_id=%s", intent_id)
                return _modal_errors(GITHUB_SUBMIT_BUSY_MESSAGE, block_id)
            logger.warning("github_jit.submission.commit_unknown_landed intent_id=%s", intent_id)
        elif refused.reason == "busy":
            logger.warning("github_jit.submission.commit_busy intent_id=%s", intent_id)
            return _modal_errors(GITHUB_SUBMIT_BUSY_MESSAGE, block_id)
        else:
            logger.error("github_jit.submission.commit_refused intent_id=%s reason=%s", intent_id, refused.reason)
            return _modal_refusal(GITHUB_SUBMIT_FAILED_MESSAGE)
    except (BotoCoreError, ClientError, ReplayStoreError) as error:
        return _transport_busy(
            view_claim_store,
            key,
            claimant=claimant,
            stage="commit",
            error=error,
            intent_id=intent_id,
            block_id=block_id,
        )
    except Exception:
        _release_view_claim(view_claim_store, key, claimant=claimant, reason="commit_unexpected_exception")
        raise

    logger.info("github_jit.submission.committed_on_create route=%s intent_id=%s", route, intent_id)

    # THE TAIL, in the spec 3.2 order: receipt, then F, then A. Nothing below
    # may undo or 500 the request: it is committed and live.
    _post_commit_deadline_hook(deadline)
    receipt = _post_submission_receipt(
        record,
        deps,
        authority_store=authority_store,
        status=_RECEIPT_STATUS[route],
        deadline=deadline,
        render_context=render_context,
    )
    _invoke_followup(intent_id, deadline)
    if route == "execute":
        _invoke_authority_if_budget_allows(intent_id, deadline)
    # After F and A: the rewrite spends Slack budget that A's gate needs.
    if receipt is not None and receipt.outcome == "unrecorded":
        _neutralise_receipt(receipt, intent_id, deadline)
    if receipt is not None and receipt.outcome == "posted":
        return {"statusCode": 200, "body": "", "headers": {}}
    # The request stands. Never "try again": a fresh form is a second request.
    return _modal_refusal(GITHUB_SUBMITTED_NO_STATUS_MESSAGE)


_RECEIPT_STATUS = {"execute": "submitted_auto", "approval": "submitted_approval"}


def _post_submission_receipt(
    record, deps, *, authority_store, status: str, deadline, render_context=None
) -> "ReceiptResult | None":  # noqa: F821 -- the type lives in the handler module, imported lazily
    """Post the buttonless receipt DM and return what it came to. NEVER RAISES.

    ``None`` means it was skipped (no budget, no gateway); ``not_posted`` is
    also returned for a fault outside ``post_receipt``. The caller answers the
    requester from this and neutralises an ``unrecorded`` one after F and A.

    The render context is built BEFORE the post's timeout is fixed, because its
    two bounded reads can spend up to a second and a half each; taking
    ``slack_timeout()`` first would let the post overrun the deadline.
    """
    from src.handlers import github_jit

    intent_id = record.intent.intent_id
    try:
        # Checked before AND after the reads: with no budget left, skip the two bounded reads outright.
        if deadline.slack_timeout() is None:
            logger.info("github_jit.submission.receipt_skipped reason=no_budget intent_id=%s", intent_id)
            return None
        context = github_jit.display_context(record, deps) if render_context is None else render_context()
        if deadline.slack_timeout() is None:
            logger.info("github_jit.submission.receipt_skipped reason=no_budget intent_id=%s", intent_id)
            return None
        gateway = _ack_gateway(deadline)
        if gateway is None:
            logger.info("github_jit.submission.receipt_skipped reason=no_gateway intent_id=%s", intent_id)
            return None
        return github_jit.post_receipt(
            gateway=gateway,
            authority_store=authority_store,
            record=record,
            deps=deps,
            status=status,
            now=_now(),
            context=context,
        )
    except Exception as error:  # noqa: BLE001 -- the request is committed; a receipt fault must never 500 it
        github_jit.log_receipt_failure(intent_id, error)
        return github_jit.ReceiptResult(outcome="not_posted", channel=None, ts=None)


def _neutralise_receipt(result, intent_id: str, deadline) -> None:
    """One best-effort rewrite of a receipt whose coordinate never recorded: no
    click or re-render can find it, so it must not keep claiming a status."""
    try:
        gateway = _ack_gateway(deadline)
        if gateway is None:
            logger.warning("github_jit.submission.receipt_neutralise_skipped intent_id=%s", intent_id)
            return
        gateway.neutralise_receipt(channel=result.channel, ts=result.ts)
    except Exception as error:  # noqa: BLE001 -- best effort; the request stands either way
        logger.warning(
            "github_jit.submission.receipt_neutralise_failed intent_id=%s exception_class=%s",
            intent_id,
            type(error).__name__,
        )


def _submission_document(event: dict) -> dict:
    """The interactive payload, re-parsed from the SIGNED bytes.

    Not from any reshaped copy: the bytes the HMAC covered are the only
    version of this body whose contents were proven, and a re-encode would
    silently change them.
    """
    from urllib.parse import parse_qs

    from src.security.slack_ingress import raw_body_bytes

    text = raw_body_bytes(event).decode("utf-8", errors="replace")
    payloads = parse_qs(text, keep_blank_values=True).get("payload")
    if not payloads:
        raise ValueError("submission carries no payload")
    try:
        document = json.loads(payloads[0])
    except RecursionError as error:
        # Deep nesting is not a ValueError; the caller refuses ValueError cleanly.
        raise ValueError("submission payload is nested too deeply") from error
    if not isinstance(document, dict):
        raise ValueError(  # noqa: TRY004 -- ValueError kept uniform with the parse failure above
            "submission payload is not an object"
        )
    return document


# -- GitHub team requests ----------------------------------------------------

_TEAM_ACTION_IDS = ("github_kind_select", "github_team_select", "team_duration_select")


def _handle_github_team_payload(event: dict, assertion, deadline) -> dict | None:
    """Answer a payload of the team screens, or ``None`` for any other.

    Keyed on the callback and action ids alone, so none of them can reach the
    general Lambda whatever its metadata says.
    """
    document = _interactive_payload(event)
    if document is None:
        return None
    kind = document.get("type")
    if kind == "block_suggestion":
        if document.get("action_id") == "github_team_select":
            return handle_team_suggestion(event, assertion, deadline=deadline)
    elif kind == "block_actions":
        actions = document.get("actions")
        if isinstance(actions, list) and len(actions) == 1 and isinstance(actions[0], dict):
            if actions[0].get("action_id") in _TEAM_ACTION_IDS:
                return _bare_ack()
    elif kind == "view_submission":
        view = document.get("view")
        callback_id = view.get("callback_id") if isinstance(view, dict) else None
        if callback_id == "github_kind_select_modal":
            return handle_github_kind_selection(event, assertion)
        if callback_id == "github_team_details_modal":
            return handle_github_team_submission(event, assertion, deadline=deadline)
    return None


def _team_step_offered(deps, organization_id: str | None = None) -> bool:
    """Whether the requester is asked what they need; ``None`` means the primary
    organization. The flag is read first, so that with it off nothing else is
    looked at."""
    from src.github_jit.team_policy import TEAM_ORGANIZATION_ID
    from src.security.web_github import team_requests_enabled

    return team_requests_enabled() and (organization_id or deps.organization_id) == TEAM_ORGANIZATION_ID


def _team_paused_text() -> str:
    """Why a team screen is refused while team requests are off."""
    from src.security.web_github import accepting_requests

    return GITHUB_TEAM_REQUESTS_PAUSED_MESSAGE if accepting_requests() else GITHUB_REQUESTS_PAUSED_MESSAGE


def _resolve_shown_identity(deps, actor_id: str, organization_id: str):
    """``(resolution, None)``, or ``(None, the text for the requester)``."""
    from src.handlers import github_jit, github_team

    try:
        return deps.resolve_identity(slack_user_id=actor_id, organization_id=organization_id), None
    except github_jit.IdentityUnresolved as unresolved:
        logger.warning("github_jit.modal.identity_unresolved reason=%s", unresolved.reason)
        return None, github_team.identity_message(unresolved.reason)


#: Slack's limit on a view's ``private_metadata``.
_PRIVATE_METADATA_MAX_LENGTH = 3000


def _minted_metadata(
    deps, identity, *, actor_id: str, view_id: str, organization_id: str, picker_email: str | None = None, **kind
) -> str:
    """``picker_email`` is for the team picker alone, so that a search asks Slack
    nothing. It is signed with the form, and no submit reads it.
    """
    subject = {"github_user_id": identity.github_user_id, "github_login": identity.github_login}

    def minted(shown_subject: dict) -> str:
        return json.dumps(
            deps.mint_modal_metadata(
                organization_id=organization_id,
                shown_subject=shown_subject,
                actor_id=actor_id,
                view_id=view_id,
                issued_at=int(deps.now.timestamp()),
                **kind,
            )
        )

    if picker_email:
        # Measured as sent: escaping can make one character twelve.
        carried = minted({**subject, "email": picker_email})
        if len(carried) <= _PRIVATE_METADATA_MAX_LENGTH:
            return carried
        logger.warning("github_jit.team_form.email_not_carried")
    return minted(subject)


def _ack_kind_view(ack, body, deps, *, organization_id: str) -> None:
    from src.handlers import github_team

    actor_id = body["user"]["id"]
    view_id = body["view"]["id"]
    resolution, refusal = _resolve_shown_identity(deps, actor_id, organization_id)
    if refusal is not None:
        ack(response_action="update", view=_message_view(refusal))
        return
    identity = resolution.identity
    metadata = _minted_metadata(deps, identity, actor_id=actor_id, view_id=view_id, organization_id=organization_id)
    ack(response_action="update", view=github_team.build_kind_view(metadata))


def _message_view(text: str) -> dict:
    return json.loads(_modal_refusal(text)["body"])["view"]


def _update_response(view: dict) -> dict:
    return {
        "statusCode": 200,
        "headers": {"content-type": "application/json"},
        "body": json.dumps({"response_action": "update", "view": view}),
    }


def _team_form(document: dict, actor_id: str, deps, *, target_kind: str):
    """``(metadata, None)`` for a team screen's own metadata, or ``(None, the
    refusal text)``.

    Every screen asks this again: the MAC for this actor and view, the kind, the
    one organization that allows teams, and that it may be served now.
    """
    from src.github_jit.team_policy import TEAM_ORGANIZATION_ID
    from src.security.modal_metadata import MetadataRejected, verify_metadata

    try:
        view = document["view"]
        verified = verify_metadata(
            json.loads(view.get("private_metadata", "")),
            key=_github_modal_metadata_key(),
            actor_id=actor_id,
            view_id=view["id"],
            now_epoch=int(_now().timestamp()),
        )
    except MetadataRejected as rejected:
        logger.warning("github_jit.team_form.metadata_rejected reason=%s", rejected.reason)
        return None, GITHUB_FORM_STALE_MESSAGE
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
        logger.warning("github_jit.team_form.metadata_unreadable")
        return None, GITHUB_FORM_STALE_MESSAGE
    organization_id = verified.organization_id
    if (
        verified.target_kind != target_kind
        or organization_id != TEAM_ORGANIZATION_ID
        or organization_id not in deps.organizations
    ):
        logger.warning("github_jit.team_form.metadata_not_for_this_screen")
        return None, GITHUB_FORM_STALE_MESSAGE
    if organization_id != deps.organizations.primary.organization_id and not _non_primary_orgs_allowed(deps):
        logger.warning("github_jit.team_form.non_primary_paused")
        return None, GITHUB_ORG_PAUSED_MESSAGE
    return verified, None


def handle_github_kind_selection(event: dict, assertion) -> dict:
    """ "What do you need?": today's repository form, or the team form."""
    from src.github_jit.team_models import TEAM_LIST_UNAVAILABLE
    from src.handlers import github_jit, github_team
    from src.handlers.modals import _ack_github_details_modal
    from src.security.web_github import team_requests_enabled

    document = _interactive_payload(event) or {}
    body = dict(document)
    body["user"] = {**(body.get("user") or {}), "id": assertion.actor_id}
    try:
        choice = body["view"]["state"]["values"][github_team.KIND_BLOCK_ID][github_team.KIND_ACTION_ID][
            "selected_option"
        ]["value"]
    except (KeyError, TypeError):
        choice = None
    if choice not in (github_team.KIND_REPOSITORY, github_team.KIND_TEAM):
        logger.warning("github_jit.kind_selection.malformed")
        return _modal_refusal(GITHUB_FORM_STALE_MESSAGE)

    try:
        deps = github_jit.boundary_deps()
        verified, refusal = _team_form(body, assertion.actor_id, deps, target_kind="repository")
        if refusal is not None:
            return _modal_refusal(refusal)
        organization_id = verified.organization_id
        if choice == github_team.KIND_REPOSITORY:
            # The team flag says nothing about repositories.
            ack, captured = _captured_ack()
            _ack_github_details_modal(ack, body, _deps=deps, organization_id=organization_id)
            return _update_response(captured["view"])
        if not team_requests_enabled():
            return _modal_refusal(_team_paused_text())
        # Said now, rather than as a team form with an empty picker.
        store = github_jit._bounded_catalog_store(
            os.environ["GITHUB_CATALOG_TABLE"], os.environ.get("AWS_REGION", "us-east-1")
        )
        try:
            github_team.read_usable_teams(lambda: _read_published_teams(store), now=_now())
        except github_team.TeamListUnavailable as unavailable:
            logger.warning("github_jit.kind_selection.team_list_unavailable cause=%s", unavailable.cause)
            return _modal_errors(TEAM_LIST_UNAVAILABLE, github_team.KIND_BLOCK_ID)
        resolution, refusal = _resolve_shown_identity(deps, assertion.actor_id, organization_id)
        if refusal is not None:
            return _modal_refusal(refusal)
        identity = resolution.identity
        metadata = _minted_metadata(
            deps,
            identity,
            actor_id=assertion.actor_id,
            view_id=body["view"]["id"],
            organization_id=organization_id,
            target_kind="team",
            picker_email=resolution.corporate_email,
        )
        return _update_response(
            github_team.build_team_view(identity=identity, private_metadata=metadata, policy=_team_duration_policy())
        )
    except Exception as error:  # noqa: BLE001 -- the class only, never exception text
        logger.error("github_jit.kind_selection.failed exception_class=%s", type(error).__name__)
        return _error_modal_response(
            "GitHub access requests could not be loaded just now. Please try again in a moment."
        )


def _team_duration_policy():
    """The team duration policy the form's choices come from, or ``None`` when it
    cannot be read: the form then offers "Role default" and the submit decides.
    """
    from src.core.provider_catalog import GITHUB_TEAM_RULE_PROVIDER
    from src.github_jit.inputs import read_duration_policy
    from src.github_jit.policy import TEAM_ROLE
    from src.security.policy_authority import PolicyAuthorityStore

    try:
        store = PolicyAuthorityStore(
            table_name=os.environ["POLICY_AUTHORITY_TABLE"], dynamodb_resource=_bounded_dynamodb()[0]
        )
        return read_duration_policy(role=TEAM_ROLE, provider=GITHUB_TEAM_RULE_PROVIDER, store=store)
    except Exception as error:  # noqa: BLE001 -- the class only, never exception text
        logger.warning("github_jit.team_form.duration_policy_unavailable exception_class=%s", type(error).__name__)
        return None


def _team_picker_opened(deps, email, deadline) -> Callable[[str], bool] | None:
    """What the access rules open for the person the form was opened for, or
    ``None`` when that cannot be told in time: the picker then offers nothing,
    never the unfiltered list. ``email`` is the one the signed form carries.
    """
    from src.core.provider_catalog import GITHUB_TEAM_RULE_PROVIDER
    from src.github_jit.policy import TEAM_ROLE
    from src.handlers import github_team
    from src.security.deadline import PICKER_RULES_FLOOR_SECONDS

    if not deadline.allows(PICKER_RULES_FLOOR_SECONDS):
        logger.warning("github_jit.team_picker.out_of_time")
        return None
    try:
        inputs = deps.load_inputs(role=TEAM_ROLE, requester_email=email, provider=GITHUB_TEAM_RULE_PROVIDER)
    except Exception as error:  # noqa: BLE001 -- the class only, never exception text
        logger.warning("github_jit.team_picker.rules_unavailable exception_class=%s", type(error).__name__)
        return None
    return github_team.opened_by_rules(inputs, email=email)


def handle_team_suggestion(event: dict, assertion, deadline=None) -> dict:
    """The team picker, of the teams an access rule could open. PICKER DATA: the
    submit and the broker check again.

    The GitHub user id is the MAC'd shown subject's. Any failure is an empty
    list, never a 500, which Slack shows as a picker that spins forever.
    """
    from src.handlers import github_jit, github_team
    from src.security.deadline import Deadline
    from src.security.web_github import team_requests_enabled

    deadline = deadline or Deadline.start()

    document = _interactive_payload(event) or {}
    try:
        if not team_requests_enabled():
            return _options_response([])
        # The bounded bundle: the rule load must fit Slack's answer time.
        deps = github_jit.boundary_deps(deadline=deadline)
        verified, refusal = _team_form(document, assertion.actor_id, deps, target_kind="team")
        if refusal is not None:
            return _options_response([])
        # Before any read: without it there is nothing to offer.
        email = verified.shown_subject.get("email")
        if not isinstance(email, str) or not email.strip():
            logger.warning("github_jit.team_picker.email_missing")
            return _options_response([])
        store = _team_catalog_store()
        now = _now()
        snapshot = github_team.read_usable_teams(lambda: _read_published_teams(store), now=now)
        github_user_id = str(verified.shown_subject["github_user_id"])
        held = _held_team_ids(github_user_id, verified.organization_id)
        opened = _team_picker_opened(deps, email, deadline)
        if opened is None:
            return _options_response([])
        query = document.get("value")
        return _options_response(
            github_team.team_options(
                snapshot,
                github_user_id=github_user_id,
                held_team_ids=held,
                opened=opened,
                query=query if isinstance(query, str) else "",
                now=now,
                config=github_team.jit_config(),
            )
        )
    except github_team.TeamListUnavailable as unavailable:
        logger.warning("github_jit.team_picker.team_list_unavailable cause=%s", unavailable.cause)
        return _options_response([])
    except Exception as error:  # noqa: BLE001 -- the class only, never exception text
        logger.error("github_jit.team_picker.failed exception_class=%s", type(error).__name__)
        return _options_response([])


def _team_catalog_store():
    """The bounded catalog store: the list is read within Slack's answer time."""
    from src.handlers import github_jit

    return github_jit._bounded_catalog_store(
        os.environ["GITHUB_CATALOG_TABLE"], os.environ.get("AWS_REGION", "us-east-1")
    )


def _held_team_ids(github_user_id: str, organization_id: str) -> set[str]:
    """The teams this person is in through the bot's temporary membership. A
    failed lookup is empty: it must only leave out those teams."""
    from src.handlers import github_jit

    try:
        grants = github_jit._bounded_team_entitlement_store(
            os.environ["GITHUB_TEAM_ENTITLEMENTS_TABLE"], os.environ.get("AWS_REGION", "us-east-1")
        )
        return {
            grant.team_id
            for grant in grants.held_temporary_for_user(github_user_id)
            if grant.organization_id == organization_id
        }
    except Exception as error:  # noqa: BLE001 -- picker data; the submit reads the person's own rows again
        logger.warning("github_jit.team_picker.held_unreadable exception_class=%s", type(error).__name__)
        return set()


def _read_published_teams(catalog_store):
    from src.github_jit.team_catalog import read_team_snapshot

    return read_team_snapshot(catalog_store)


def handle_github_team_submission(event: dict, assertion, deadline=None) -> dict:
    """:func:`handle_github_jit_submission` for the team form, in the same order:
    intake, parse, the metadata MAC, the view claim, create, commit, tail.
    """
    import uuid

    from botocore.exceptions import BotoCoreError, ClientError

    from src.core.errors import CoreError
    from src.github_jit.authority import AuthorityRefused, RequesterIdentityInconsistent
    from src.github_jit.team_authority import TeamRefused
    from src.github_jit.team_models import TEAM_LIST_UNAVAILABLE
    from src.handlers import github_jit, github_team
    from src.security.deadline import CLAIM_FLOOR_SECONDS
    from src.security.slack_rendering import escape_mrkdwn
    from src.security.store import ReplayStoreError
    from src.security.view_submission_identity import view_claim_key
    from src.security.web_github import team_requests_enabled

    if deadline is None:
        from src.security.deadline import Deadline

        deadline = Deadline.start()

    # Covers the intake switch too, and is checked before anything is parsed.
    if not team_requests_enabled():
        logger.warning("github_jit.team_submission.paused")
        return _modal_refusal(_team_paused_text())

    try:
        document = _submission_document(event)
        fields = github_team.parse_team_submission(document)
        key = view_claim_key(document, actor_id=assertion.actor_id)
    except ValueError:
        logger.warning("Refused a GitHub team submission: malformed payload")
        return _modal_refusal("This request could not be read. Please reopen the form and try again.")

    deps = github_jit.boundary_deps(deadline=deadline)
    verified, refusal = _team_form(document, assertion.actor_id, deps, target_kind="team")
    if refusal is not None:
        return _modal_refusal(refusal)

    field = github_team.TEAM_ERROR_BLOCK_ID
    if not deadline.allows(CLAIM_FLOOR_SECONDS):
        logger.info("github_jit.submission.busy_before_claim")
        return _modal_errors(GITHUB_SUBMIT_BUSY_MESSAGE, field)

    stores = _get_decision_stores(bounded=True)
    view_claim_store = stores["view_claim_store"]
    authority_store = stores["authority_store"]
    claimant = f"boundary-{uuid.uuid4()}"
    answer = _claim_view(view_claim_store, key, claimant=claimant, deadline=deadline, block_id=field)
    if answer is not None:
        return answer

    def release(reason: str) -> None:
        _release_view_claim(view_claim_store, key, claimant=claimant, reason=reason)

    region = os.environ.get("AWS_REGION", "us-east-1")
    try:
        now = _now()
        try:
            snapshot = github_team.read_usable_teams(
                lambda: _read_published_teams(
                    github_jit._bounded_catalog_store(os.environ["GITHUB_CATALOG_TABLE"], region)
                ),
                now=now,
            )
        except github_team.TeamListUnavailable as unavailable:
            logger.warning("github_jit.team_submission.team_list_unavailable cause=%s", unavailable.cause)
            release("team_list_unavailable")
            return _modal_errors(TEAM_LIST_UNAVAILABLE, field)
        record = github_team.create_from_team_boundary(
            fields=fields,
            verified_actor_id=assertion.actor_id,
            deps=deps,
            shown_subject=verified.shown_subject,
            snapshot=snapshot,
            authority_store=authority_store,
            team_store=github_jit._bounded_team_entitlement_store(os.environ["GITHUB_TEAM_ENTITLEMENTS_TABLE"], region),
            replay_store=stores["replay_store"],
            now=now,
            deadline=deadline,
        )
    except github_jit.SubmitBusy as busy:
        _report_submit_busy(busy)
        release(f"busy_{busy.reason}")
        return _modal_errors(GITHUB_SUBMIT_BUSY_MESSAGE, field)
    except TeamRefused as refused:
        logger.info("github_jit.team_submission.refused reason=%s", refused.reason)
        release("team_refused")
        text = refused.message
        # An end that has passed means the removal is still running.
        if refused.reason == "temporary_active" and (refused.until is None or refused.until <= _now()):
            text = github_team.STILL_REMOVING_MESSAGE
        return _modal_errors(text, field)
    except github_jit.PolicyBlocked as blocked:
        logger.info("github_jit.submission.policy_blocked reason=%s", blocked.reason)
        release("policy_blocked")
        if blocked.reason == "duration_above_maximum":
            field = github_team.TEAM_DURATION_BLOCK_ID
        return _modal_errors(github_team.policy_message(blocked.reason, maximum_hours=blocked.maximum_hours), field)
    except github_jit.IdentityUnresolved as unresolved:
        logger.warning("github_jit.submission.identity_unresolved reason=%s", unresolved.reason)
        release("identity_unresolved")
        return _modal_refusal(github_team.identity_message(unresolved.reason))
    except github_jit.SubjectMismatch as mismatch:
        release("subject_mismatch")
        return _modal_refusal(
            GITHUB_SUBJECT_MISMATCH_TEMPLATE.format(
                shown_login=escape_mrkdwn(mismatch.shown_login),
                shown_id=escape_mrkdwn(mismatch.shown_id),
                bound_login=escape_mrkdwn(mismatch.bound_login),
                bound_id=escape_mrkdwn(mismatch.bound_id),
            )
        )
    except RequesterIdentityInconsistent:
        logger.error("github_jit.submission.identity_inconsistent")
        release("identity_inconsistent")
        return _modal_refusal(
            "We could not verify your identity for this request. Please try again or contact "
            "an operator if this keeps happening."
        )
    except (AuthorityRefused, CoreError):
        logger.warning("github_jit.submission.authority_refused", exc_info=True)
        release("authority_refused")
        return _modal_refusal(github_team.REFUSED_MESSAGE)
    except (BotoCoreError, ClientError, ReplayStoreError) as error:
        return _transport_busy(
            view_claim_store,
            key,
            claimant=claimant,
            stage="create",
            error=error,
            intent_id=None,
            block_id=field,
        )
    except Exception:
        release("unexpected_exception")
        raise

    return _commit_and_answer(
        record,
        authority_store=authority_store,
        view_claim_store=view_claim_store,
        key=key,
        claimant=claimant,
        assertion=assertion,
        verified=verified,
        deps=deps,
        deadline=deadline,
        target_kind="team",
        block_id=field,
        render_context=lambda: github_team.receipt_context(record, deps, snapshot),
    )


def _post_commit_deadline_hook(deadline) -> None:
    """A module-level NO-OP, called immediately after every commit or replay
    on this path (§6.6). A pure test seam: a test can ``monkeypatch`` this to
    move the clock (e.g. exhaust the budget) BETWEEN the commit and the
    post-commit steps below, without patching the handler itself or reaching
    into ``Deadline``'s frozen internals from production code.
    """


def _minimal_render_context():
    """The smallest ``RenderContext`` the clicked-message re-render needs.

    Deliberately NOT the catalog-backed one F builds (``github_followup.py``'s
    ``_render_context``, which resolves the repository's display name): that
    read is F's job, off this path's budget entirely. ``_bound_section``
    already falls back to "unknown name" when ``repository_name`` is
    ``None``, and the ack-path re-render only ever changes the STATUS line
    above that section, never the bound fields themselves -- so a cheap,
    display-only fallback here costs nothing this budget cares about.
    """
    from src.security.slack_rendering import RenderContext

    return RenderContext(repository_name=None, approved_duration_hours=None)


def _invoke_followup(intent_id: str, deadline) -> None:
    """Step 1 of §6.6's fixed post-commit order: invoke F. MANDATORY --
    always attempted, never gated on the budget, because F is what re-renders
    every coordinate and drives the rest of the pipeline forward; a click
    that skipped it would depend entirely on the reconcile sweep noticing.
    F must tolerate a duplicate delivery (Task 11 CARRY): a retried Event
    invoke, or a genuinely repeated call from a replayed click, is always
    safe to fire again.

    NEVER RAISES. ``os.environ["AWS_LAMBDA_FUNCTION_NAME"]`` and
    ``_get_ack_lambda_client()`` are inside the same guard ``invoke_event``
    itself already is: a missing env var or a client-construction failure
    here must not propagate out and skip step 3 (the re-render) or turn a
    legitimate commit's bare 200 into an unhandled 500. ``invoke_event``'s own
    contract already never raises for a transport failure AFTER the client
    exists; this closes the gap before it does.
    """
    from src.security.deadline import invoke_event

    try:
        client = _get_ack_lambda_client()
        function_name = os.environ["AWS_LAMBDA_FUNCTION_NAME"]
    except Exception as error:  # noqa: BLE001 -- never raise on the ack path
        logger.warning("github_jit.ack.followup_invoke_setup_failed exception_class=%s", type(error).__name__)
        return
    invoke_event(
        client,
        function_name=function_name,
        qualifier="live",
        payload={"action": "github_jit_followup", "intent_id": intent_id},
        deadline=deadline,
    )


def _invoke_authority_if_budget_allows(intent_id: str, deadline) -> None:
    """Step 2 of §6.6's fixed post-commit order: invoke A, iff
    ``deadline.allows(INVOKE_WORST_CASE_SECONDS)`` (ruling P8). Skipped
    SILENTLY when the budget is short -- F re-invokes A anyway (its own
    contract), and the reconcile sweep is the reliable path regardless.

    NEVER RAISES -- see ``_invoke_followup``'s own note: the env read and
    client construction are guarded the same way, so a missing
    ``GITHUB_AUTHORITY_FUNCTION_NAME`` cannot skip step 3 (the re-render)
    that follows this call.
    """
    from src.security.deadline import INVOKE_WORST_CASE_SECONDS, invoke_event

    if not deadline.allows(INVOKE_WORST_CASE_SECONDS):
        logger.info("github_jit.ack.authority_invoke_skipped_budget intent_id=%s", intent_id)
        return
    try:
        client = _get_ack_lambda_client()
        function_name = os.environ["GITHUB_AUTHORITY_FUNCTION_NAME"]
    except Exception as error:  # noqa: BLE001 -- never raise on the ack path
        logger.warning("github_jit.ack.authority_invoke_setup_failed exception_class=%s", type(error).__name__)
        return
    invoke_event(
        client,
        function_name=function_name,
        qualifier=None,
        payload={"intent_id": intent_id},
        deadline=deadline,
    )


def _rerender_clicked_message(
    evidence, deadline, *, status: str, actor_id: str | None, intent, expected_kind: str
) -> None:
    """Step 3 of §6.6's fixed post-commit order: the clicked message,
    re-rendered to ``status`` (a Task 4 ``ACK_TEXT`` key), iff
    ``deadline.slack_timeout()`` is not ``None``. Skipped SILENTLY otherwise
    -- F re-renders every coordinate on its own pass regardless, so a skip
    here only delays what the clicker sees, never loses it.

    ``intent`` is the immutable ``GrantIntent`` the DECISION/SUBMISSION was
    actually bound against -- ``outcome.stored_intent.intent``, passed in by
    the caller rather than re-read here. Re-reading would risk rendering
    against a snapshot a concurrent write changed between the commit and this
    best-effort last step; the outcome's own snapshot is what the commit
    itself decided against.

    ``expected_kind`` MUST match the coordinate the click actually landed on
    -- ``"approval"`` for a decision (Task 8's approve/deny message),
    ``"confirmation"`` for a SUBMIT (the requester's own confirm DM).
    Hardcoding either would make ``render_github_status``'s own coordinate
    check (which reuses ``verify_click_coordinate``'s kind rule) refuse the
    OTHER click's re-render as ``wrong_message_kind`` -- silently, since any
    failure here is caught and logged, never raised.

    Any failure (a real Slack error, a stale coordinate) is caught and
    logged: §6.6 states this explicitly -- a failed re-render must NEVER
    unwind the commit that already happened.

    THE BUDGET CHECK IS HERE, in the caller -- see ``_ack_ephemeral``'s own
    note on why this cannot be ``_ack_gateway``'s job.
    """
    if deadline.slack_timeout() is None:
        return
    gateway = _ack_gateway(deadline)
    if gateway is None:
        return
    try:
        gateway.render_github_status(
            channel=evidence.channel_id,
            ts=evidence.message_ts,
            intent=intent,
            context=_minimal_render_context(),
            status=status,
            reason=None,
            actor_id=actor_id,
            until=None,
            expected_kind=expected_kind,
        )
    except Exception as error:  # noqa: BLE001 -- a re-render failure must never unwind the commit
        logger.warning("github_jit.ack.rerender_failed exception_class=%s", type(error).__name__)


def handle_github_jit_interaction(event: dict, assertion, deadline=None) -> dict:
    """The authority-owned interactions. Task 6 proved these never reach
    general Bolt; Task 8 decides approve/deny; Task 18a wires SUBMIT, the
    fixed handler deadline, bare acks and the §6.6 post-commit order.

    THE BODY IS RE-VERIFIED HERE, deliberately. ``assert_slack_request`` has
    already checked the HMAC, but it returns only actor/action metadata --
    ``verify_slack_request`` is what recovers the full evidence the authority
    needs (intent id, claimed digest, click coordinate), each field from bytes
    the signature covers. Re-running the HMAC over the SAME original bytes is
    cheap and keeps the two paths from disagreeing about what was signed; the
    body is never reshaped between them, because a reshaped body would not
    verify.

    EVERY PATH RETURNS A BARE 200 (spec §3.4/§6.6): ``block_actions`` bodies
    render nothing, so the clicker learns the outcome only through the
    gateway -- a protected ``chat.postEphemeral`` for a refusal, or a
    ``chat.update`` re-render for a commit or a replay. ``deadline`` defaults
    to a fresh ``Deadline.start()`` for any existing direct caller (every
    current test, and ``handle_slack_api_call``-style future ones); only
    ``handle_slack_request`` passes one anchored to the true receipt time.
    """
    if deadline is None:
        from src.security.deadline import Deadline

        deadline = Deadline.start()

    from src.security.evidence import Action, CanonicalizationError, EvidenceRejected, verify_slack_request
    from src.security.slack_ingress import raw_body_bytes

    logger.info(
        "GitHub JIT interaction received actor=%s action_id=%s",
        assertion.actor_id,
        assertion.action_id,
    )

    try:
        evidence = verify_slack_request(
            raw_body_bytes(event),
            event.get("headers") or {},
            signing_secret=_config()["SLACK_SIGNING_SECRET"],
            expected_workspace_id=os.environ["SLACK_WORKSPACE_ID"],
            now=_now(),
        )
    except (EvidenceRejected, CanonicalizationError) as rejected:
        # .reason ONLY. Never str(exc)/exc_info: both format __cause__, which
        # on the parse path still carries the raw signed body by design. A
        # bare EvidenceError is NOT caught here -- it means a programming
        # error and must surface rather than be flattened into a 200. NO
        # EPHEMERAL: there is no trusted coordinate to send one to -- the
        # evidence that would have named channel/actor is exactly what
        # failed to verify.
        logger.warning("Refused a GitHub JIT interaction: %s", rejected.reason)
        return _bare_ack()

    if evidence.action is Action.SUBMIT:
        return _handle_submit(evidence, deadline)
    return _handle_decision(evidence, deadline)


def _handle_decision(evidence, deadline) -> dict:
    from src.security.decision_dispatch import DecisionRefused, dispatch_decision

    # Task 18b: the BOUNDED stores -- every DynamoDB read/claim/transaction on
    # this ack path must fail fast within the 2.5s handler deadline.
    stores = _get_decision_stores(bounded=True)
    try:
        outcome = dispatch_decision(
            evidence,
            authority_store=stores.get("authority_store"),
            replay_store=stores.get("replay_store"),
            gateway=_get_ack_verify_gateway(),
            policy_authority=stores.get("policy_authority"),
            request_policy=stores.get("request_policy"),
            now=_now(),
            deadline=deadline,
        )
    except DecisionRefused as refused:
        # .reason is a stable machine code; .message is authored in this
        # codebase and never interpolates caller content, so it is safe to
        # show. The reason goes to logs, not to the clicker.
        logger.warning("Refused a GitHub JIT decision: %s", refused.reason)
        if refused.reason in ("already_decided", "approval_expired", "intent_cancelled"):
            # A REPLAY-SHAPED REFUSAL, not an ordinary one: some OTHER
            # decision already won (or F's own expiry sweep did, or the
            # intent was independently cancelled with a decision already
            # recorded -- §3.4's "intent_cancelled after a decision" row), and
            # the clicker's own message is now stale. §6.6 step 1 (fire F)
            # still runs so every coordinate is re-rendered to the WINNER's
            # state -- this handler never guesses that state itself.
            _invoke_followup(evidence.intent_id, deadline)
            text = refused.message
            # The extra read is only worth paying for if there is budget left
            # to SEND an ephemeral at all -- _ack_ephemeral would skip the
            # send anyway when slack_timeout() is None, so a read here would
            # be strictly wasted budget on the way to a skipped call.
            if refused.reason in ("already_decided", "intent_cancelled") and deadline.slack_timeout() is not None:
                text = _already_decided_text(evidence.intent_id, fallback=refused.message)
            _ack_ephemeral(evidence, text, deadline)
        else:
            _ack_ephemeral(evidence, refused.message, deadline)
        return _bare_ack()

    _post_commit_deadline_hook(deadline)

    decision = outcome.result.get("decision")
    approver_id = outcome.result.get("approver_id")
    is_approve = decision == "approve"
    # PF10: the key, not a retyped string -- a typo here would KeyError
    # inside render_github_status/format_ack_text (which already guard this),
    # rather than silently mismatch ACK_TEXT. No separate assertion needed.
    ack_status = "approved_by" if is_approve else "denied_by"

    # §6.6 POST-COMMIT ORDER, fixed, applying to BOTH a fresh commit and a
    # replay (Task 14 CARRY: a replayed decision still re-invokes A and fires
    # F -- a duplicate delivery must not silently stop the pipeline that a
    # dropped first response already failed to drive). A DENY never invokes
    # A (spec §3.3: "No authority invoke") -- only an APPROVE (commit or
    # replay) does.
    _invoke_followup(evidence.intent_id, deadline)
    if is_approve:
        _invoke_authority_if_budget_allows(evidence.intent_id, deadline)
    _rerender_clicked_message(
        evidence,
        deadline,
        status=ack_status,
        actor_id=approver_id,
        intent=outcome.stored_intent.intent,
        expected_kind="approval",
    )

    return _bare_ack()


def _already_decided_text(intent_id: str, *, fallback: str) -> str:
    """Spec §3.4's "Already decided: <decision> by <@approver>" -- read from
    the stored ``EVIDENCE#decision`` row, never re-derived from this click's
    own (refused) evidence. Falls back to the generic refusal message if, for
    any reason, no decision row is found (an ``already_decided`` refusal with
    no recorded decision would be a data inconsistency, not something to
    crash the ack path over) OR the read itself fails.

    NEVER RAISES. This is an EXTRA, best-effort read on the refusal path --
    every existing caller already has a perfectly good ``fallback`` message
    to show without it -- so a transport failure, a missing store, or any
    other exception here must fall back to that message rather than turn an
    ordinary refusal's bare 200 into an unhandled 500.
    """
    try:
        stored = _get_decision_stores(bounded=True)["authority_store"].read_evidence(intent_id, "decision")
    except Exception as error:  # noqa: BLE001 -- never raise on the ack path
        logger.warning("github_jit.ack.already_decided_read_failed exception_class=%s", type(error).__name__)
        return fallback
    if not stored:
        return fallback
    approver = stored.get("approver_id")
    decision = stored.get("decision")
    if not approver or not decision:
        return fallback
    return f"Already decided: {decision} by <@{approver}>"


def _handle_submit(evidence, deadline) -> dict:
    from src.security.submission_dispatch import SubmissionRefused, dispatch_submission
    from src.security.web_github import accepting_requests

    # Task 18b: the BOUNDED stores -- see _handle_decision's own note.
    stores = _get_decision_stores(bounded=True)
    try:
        outcome = dispatch_submission(
            evidence,
            authority_store=stores.get("authority_store"),
            replay_store=stores.get("replay_store"),
            gateway=_get_ack_verify_gateway(),
            request_policy=stores.get("request_policy"),
            accepting=accepting_requests,
            now=_now(),
            deadline=deadline,
        )
    except SubmissionRefused as refused:
        logger.warning("Refused a GitHub JIT submission: %s", refused.reason)
        # config_blocked (I1): the ephemeral ONLY. The reliable alert is the
        # metric filter on submission_dispatch.py's own
        # "github_jit.submission.config_blocked" log line (Task 24) -- never
        # gated under the F/A invokes below, which are for a CANCEL/rerender
        # shape, not a "button stays live" one.
        if refused.config_blocked:
            _ack_ephemeral(evidence, refused.message, deadline)
            return _bare_ack()
        if refused.cancelled or refused.rerender:
            # §3.4: a cancel (terminal eligibility, confirmation_expired,
            # routing_tightened) or intent_cancelled's rerender -- every
            # coordinate must be re-rendered to the winner's/closed state, so
            # F is fired even though nothing new committed here.
            _invoke_followup(evidence.intent_id, deadline)
        _ack_ephemeral(evidence, refused.message, deadline)
        return _bare_ack()

    _post_commit_deadline_hook(deadline)

    is_execute = outcome.route == "execute"
    # PF10: the key, not a retyped string -- see _handle_decision's own note.
    ack_status = "submitted_auto" if is_execute else "submitted_approval"

    # §6.6 POST-COMMIT ORDER. Task 14 CARRY: a REPLAYED SubmissionOutcome
    # still re-invokes A and fires F (spec §4.4) -- a duplicate delivery must
    # not silently stop the pipeline a dropped first response already failed
    # to drive forward.
    _invoke_followup(evidence.intent_id, deadline)
    if is_execute:
        _invoke_authority_if_budget_allows(evidence.intent_id, deadline)
    _rerender_clicked_message(
        evidence,
        deadline,
        status=ack_status,
        actor_id=None,
        intent=outcome.stored_intent.intent,
        expected_kind="confirmation",
    )

    return _bare_ack()


MANIFEST = EntrypointManifest(
    required_env=(
        "ACCOUNTS_TABLE",
        "API_KEYS_TABLE",
        "API_LAMBDA_ALIAS_ARN",
        "AUDIT_LOG_TABLE",
        "CONFIG_TABLE",
        "CONSOLE_OIDC_PATH",
        "EVIDENCE_REPLAY_TABLE",
        "GITHUB_AUTHORITY_AUDIT_TABLE",
        "GITHUB_AUTHORITY_FUNCTION_NAME",
        "GITHUB_AUTHORITY_TABLE",
        "GITHUB_CATALOG_TABLE",
        "GITHUB_ENTITLEMENTS_TABLE",
        "GITHUB_ORGANIZATIONS",
        "GITHUB_TEAM_ENTITLEMENTS_TABLE",
        # Plan 4 Task 5 wired src.core.flags._killed into
        # src.core.kill_switches, so every is_enabled call resolves
        # get_table_name("kill_switches") and Scans this table. Live-path here,
        # not merely import-reachable: this entrypoint's closure reaches
        # services/grant_execution.py and/or security/web_github.py, whose
        # worker/intake gates call is_enabled on a request path. A function that
        # cannot read this table is one whose flags cannot be killed. Already
        # set in this function's HCL.
        "KILL_SWITCHES_TABLE",
        "MAIN_LAMBDA_ALIAS_ARN",
        "OAUTH_CLIENTS_TABLE",
        "OAUTH_FLOWS_TABLE",
        "OAUTH_TOKENS_TABLE",
        "POLICY_AUTHORITY_TABLE",
        "PROTECTED_MESSAGES_TABLE",
        "REVOKE_LAMBDA_NAME",
        "ROLE_POLICIES_TABLE",
        "SANDBOX_LEASES_TABLE",
        "SCIM_GROUPS_TABLE",
        "SCIM_TOKENS_TABLE",
        "SCIM_USERS_TABLE",
        "SLACK_ASSERTION_KEY_ID",
        "SLACK_WORKSPACE_ID",
        "SSM_JUMPCLOUD_BROKER_CLIENT_SECRET",
        "SSM_SLACK_BOT_TOKEN",
        "SSM_SLACK_SIGNING_SECRET",
        "TOKEN_FAMILY_TOMBSTONES_TABLE",
        "WEB_ASSERTION_KEY_ID",
        "WORKFLOWS_TABLE",
    ),
    # GITHUB_AUTHORITY_FUNCTION_NAME (Task 18a): genuinely read on the live
    # ack path -- _invoke_authority_if_budget_allows names the authority
    # Lambda to fire-and-forget invoke after an APPROVE (commit or replay) or
    # an execute-route SUBMIT -- and by F's own _invoke_authority follow-up
    # invoke. Task 18d set it on aws_lambda_function.slack_boundary
    # (trusted_authority.tf) and granted the matching lambda:InvokeFunction,
    # so this is no longer in tests/terraform/test_entrypoint_manifests.py's
    # CONSEQUENCE_A_BACKLOG for this entrypoint.
    required_protected_docs=("admin_emails", "admin_users", "auto_approve", "workflows"),
    # security/web_github.py's INTAKE_FLAG gates GitHub JIT request creation,
    # which is this process's job (design section 3) -- core/grants.py is
    # also in this closure but its worker-routing flags gate grant/revoke
    # EXECUTION, which this process never performs.
    flags_read=(
        "github_jit.accept_requests",
        "provider.aws_gov",
        "provider.oci",
        "provider.gcp",
        "provider.azure_primary",
        "provider.azure_dev",
        "provider.azure_research",
        "console.roles",
        "api_keys.revoke_on_offboarding",
        "github_jit.multi_org_picker",
        "github_jit.web_requests",
        "github_jit.mcp_requests",
        "github_jit.team_requests",
    ),
)


def lambda_handler(event, context):
    # RECEIPT, FIRST STATEMENT (§6.6). Every later ack-path decision --
    # whether to claim, whether to invoke the authority, whether to re-render
    # the clicked message -- asks a Deadline built from THIS reading, never a
    # fresh clock read of its own. time.monotonic(), never time.time() or a
    # Slack event's own `ts`: Deadline.start's own docstring explains why
    # mixing clocks would make remaining() meaningless.
    received_at = time.monotonic()

    # Non-Slack invokes first: they carry no Slack signature, exactly as in
    # src/app.py. keep_warm answers WITHOUT touching anything and does NOT
    # warm the lazy islands; a PC environment arrives already warm via
    # _warm() at init instead.
    #
    # WHY MATCHING ON A BARE `action` KEY HERE IS SAFE (T25-R1): this branch
    # runs before any HTTP-shape check (`is_web_request` below) or Slack
    # signature verification (`handle_slack_request`), for EVERY action
    # here, old and new alike. The reason a public HTTP caller cannot forge
    # a top-level `action` is INFRASTRUCTURAL, not a check in this function:
    # EVERY API Gateway integration and Function URL in the WHOLE
    # configuration (not only the two that front this Lambda) is pinned
    # module-wide: `AWS_PROXY` with no `request_templates`/VTL mapping, and
    # no `aws_lambda_function_url` resource exists at all -- so the event
    # any of them constructs comes straight from the raw HTTP request, and
    # a caller's headers/body/query can never become a NEW top-level
    # Lambda-event key. `tests/terraform/test_boundary_alias_terraform.py`'s
    # `test_no_function_url_exists_anywhere_in_the_configuration` and
    # `test_every_api_gateway_integration_in_the_configuration_is_proxy`
    # pin these facts MODULE-WIDE (fix round 1: an earlier version of these
    # tests filtered to resources that named the boundary by substring,
    # which a Function URL/integration reached through a `local` -- or
    # naming the boundary only by its literal function-name string --
    # bypassed entirely); if either ever goes red, this entire dispatch
    # (every action below, not only Task 25's two) stops being safe. The
    # two Task 25 actions ALSO check `_is_http_shaped` as defense in depth
    # (see its docstring for what that guard can and cannot see) --
    # `keep_warm`/`READINESS_ACTION`/`slack_api`/`github_jit_followup` are
    # UNCHANGED by that guard (T25-R1).
    if isinstance(event, dict):
        action = event.get("action")
        if action == "keep_warm":
            return {"statusCode": 200, "git_sha": os.environ.get("GIT_SHA", "unknown")}
        if action == READINESS_ACTION:
            return readiness(MANIFEST)
        if action == "slack_api":
            return handle_slack_api_call(event)
        if action == "github_jit_followup":
            return handle_github_jit_followup(event)
        if action == "github_jit_resolve_approval_post":
            return handle_github_jit_resolve_approval_post(event)
        if action == "github_jit_authorize_repost":
            return handle_github_jit_authorize_repost(event)

    # Web before Slack: dispatched on the EVENT SHAPE (HTTP API payload
    # format 2.0), never on the path, so a Slack REST event can never be
    # misfiled into the web path or the reverse.
    if is_web_request(event):
        getter = getattr(context, "get_remaining_time_in_millis", None)
        token = None
        if callable(getter):
            token = _web_deadline.set(time.monotonic() + getter() / 1000)
        try:
            return handle_web_request(event)
        finally:
            if token is not None:
                _web_deadline.reset(token)

    from src.security.deadline import Deadline

    return handle_slack_request(event, deadline=Deadline.start(received_at))


def _should_warm_at_import(environ: Mapping[str, str] | None = None) -> bool:
    """Only a PROVISIONED-CONCURRENCY init warms; see the module docstring.

    The read is on a local name, so the AST scan cannot match it anyway, and the
    default on ``.get`` makes that doubly safe: the variable is absent outside
    Lambda, and tests/terraform/_env_closure.py counts a no-default read as a
    REQUIRED variable terraform would then have to set.
    """
    environ = os.environ if environ is None else environ
    return environ.get("AWS_LAMBDA_INITIALIZATION_TYPE", "") == "provisioned-concurrency"


def _warm() -> None:
    """Build every per-environment object now. Idempotent, and it RAISES.

    Secrets first: they are the only network call here, so a failure aborts
    before anything else is built. No fallback to the lazy path -- a failed
    PC init fails the version's PC allocation (terraform apply stops the
    release before CodeDeploy), which is where a broken SSM secret or
    parameter grant should be found, not by the first user.
    """
    started = time.monotonic()
    _config()
    _get_signer()
    _get_web_signer()
    _get_gateway()

    # Discarded immediately -- the forwards deliberately build a FRESH client
    # per call (see _forward/_forward_web) rather than reusing one across a
    # PC freeze/idle gap. This one exists only to pay boto3's botocore
    # service-model/endpoint-ruleset load during init, so the first real
    # forward's OWN fresh client is the ~1-10ms case, not the multi-hundred-ms
    # first-load case.
    import boto3

    boto3.client(
        "lambda",
        region_name=os.environ.get("AWS_REGION", "us-east-1"),
        config=_invoke_config(SLACK_INVOKE_READ_TIMEOUT_SECONDS),
    )

    _get_oauth_handler()
    _get_scim_handler()
    _get_decision_stores()
    # Task 18b: ALSO the bounded variant -- the interaction path (Task 18a)
    # reads it on every ack, and _ack_gateway's protected store lives inside
    # it, so a PC init must build both, not only the unbounded one F reads.
    _get_decision_stores(bounded=True)
    _get_ack_lambda_client()
    # Fix round 1: the gateway the clicked coordinate is verified through --
    # a separate object from _ack_gateway (that one is deadline-scoped and
    # built fresh per call), but sharing the same bounded protected store.
    _get_ack_verify_gateway()

    # Imported for their import cost: the routes below import them per
    # request, and the first import would otherwise land on a user.
    import src.api.errors  # noqa: F401
    import src.github_jit.target_kinds  # noqa: F401
    import src.github_jit.team_models  # noqa: F401
    import src.github_jit.team_policy  # noqa: F401
    import src.handlers.commands  # noqa: F401
    import src.handlers.github_team  # noqa: F401
    import src.handlers.home  # noqa: F401
    import src.handlers.modals  # noqa: F401
    import src.security.admin_authoring  # noqa: F401
    import src.security.api_key_authority  # noqa: F401
    import src.security.decision_dispatch  # noqa: F401
    import src.security.evidence  # noqa: F401
    import src.security.submission_dispatch  # noqa: F401
    import src.security.web_github  # noqa: F401
    import src.security.web_ingress  # noqa: F401
    from src.handlers import github_jit

    github_jit.boundary_deps()
    github_jit.web_boundary_deps()
    logger.info("boundary.warm.complete duration_ms=%d", int((time.monotonic() - started) * 1000))


def _clear_email_surface_builders(github_jit) -> None:
    """The lru-cached email-surface builders hold the clients the cache above built."""
    github_jit._email_surface_dynamodb.cache_clear()
    github_jit._email_surface_stores.cache_clear()
    github_jit._email_surface_entitlement_store.cache_clear()
    github_jit._email_surface_team_entitlement_store.cache_clear()


def _reset_warm_state() -> None:
    """Drop every per-environment object. For tests only (tests/conftest.py)."""
    global _signer, _gateway, _slack_client, _web_signer, _oauth_handler, _scim_handler, _decision_stores
    global _ack_lambda_client, _protected_store, _bounded_decision_stores, _ack_verify_gateway
    global _bounded_dynamodb_pair, _bot_token_checked_at, _email_surface_decision_stores
    _bounded_dynamodb_pair = None
    _email_surface_decision_stores = None
    _bot_token_checked_at = None
    # The submit path's lru-cached stores hold the pair dropped above.
    import sys

    github_jit = sys.modules.get("src.handlers.github_jit")
    if github_jit is not None:
        github_jit._bounded_catalog_store.cache_clear()
        github_jit._bounded_entitlement_store.cache_clear()
        github_jit._bounded_team_entitlement_store.cache_clear()
        _clear_email_surface_builders(github_jit)
    _signer = _gateway = _slack_client = _web_signer = _oauth_handler = _scim_handler = _decision_stores = None
    _ack_lambda_client = None
    _protected_store = None
    _bounded_decision_stores = None
    _ack_verify_gateway = None


# handlers/github_jit reaches this process's getters through this hook, never by
# importing this module (cycle 2a). Late-bound lambdas, so a patch on any of
# these module attributes still reaches the GitHub JIT call sites.
_register_runtime(
    BoundaryRuntime(
        slack_client=lambda: _get_slack_client(),
        gateway=lambda: _get_gateway(),
        bounded_dynamodb=lambda: _bounded_dynamodb(),
        decision_stores=lambda *, bounded: _get_decision_stores(bounded=bounded),
        modal_metadata_key=lambda: _github_modal_metadata_key(),
        config=lambda: _config(),
    )
)

if _should_warm_at_import():
    _warm()
