import logging
import os
import time
from contextvars import ContextVar
from datetime import UTC, datetime

from slack_bolt import App
from slack_bolt.adapter.aws_lambda import SlackRequestHandler
from src.core import kill_switches
from src.core.manifest import EntrypointManifest
from src.services import dynamo
from src.core.readiness import READINESS_ACTION, readiness
from src.core.sandbox import work, work_hook
from src.security.deadline import DEADLINE_CONTEXT_KEY, Deadline, deadline_from_context
from src.security.request_budget import caller_budget_from_context
from src.security.slack_ingress import AssertionVerifier, IngressRejected, raw_body_bytes
from src.services.slack_client import (
    DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_READ_TIMEOUT,
    GatewayWebClient,
    get_bounded_gateway_client,
    get_slack_client,
)
from src.slack_lazy_runner import PropagatingLambdaLazyListenerRunner
from src.handlers.agent_confirmation import (
    ack_agent_action,
    handle_agent_admin_action,
    handle_agent_owner_action,
)
from src.handlers.commands import handle_cloudaccess_command
from src.handlers.modals import (
    handle_permission_options,
    ack_account_select,
    handle_account_select_lazy,
    PROVIDER_GROUP_CALLBACK_ID,
    handle_provider_group_submission,
    handle_system_select_submission,
    handle_details_submission,
    handle_details_submission_lazy,
)
from src.handlers.actions import (
    ack_approve_request,
    ack_deny_submission,
    handle_approve,  # noqa: F401  # re-exported: tests assert this name exists on src.app AND is not what gets registered (handle_approve_lazy is)
    handle_approve_lazy,
    handle_deny_modal_open,
    handle_deny_submission_lazy,
)
from src.handlers.home import handle_app_home_opened, handle_home_request_access
from src.handlers.options import handle_account_options, handle_repository_options
from src.handlers.re_request import ack_re_request, handle_re_request_lazy
from src.handlers.slack_presenter import approval_message_presenter
from src.services.grant_reconciliation import (
    handle_grant_reconciliation_event,
    redrive_grant_reconciliations,
)
from src.services.submission_delivery import (
    handle_submission_delivery_event,
    redrive_submission_deliveries,
)

# Mirrors src/api/handler.py and src/app_revoke.py. basicConfig() alone is not
# enough here: it is a no-op whenever root already has a handler, which is
# exactly awslambdaric's bootstrap -- it attaches its own handler (for the
# CloudWatch request-id prefix) before this module ever imports, typically at
# WARNING. Without the explicit setLevel below, every plain `logger.info(...)`
# across this module would still be silently dropped despite this line
# existing. setLevel is idempotent and keeps whatever handler is already
# installed, so it is safe to call unconditionally alongside basicConfig's own
# (harmless) attempt.
logging.basicConfig(level=logging.INFO)
logging.getLogger().setLevel(logging.INFO)

logger = logging.getLogger(__name__)

# core.approvals (the finalize recheck) may not import work.py: its env reads pin which Lambdas enqueue. The
# entrypoints that really enqueue register it for them.
work_hook.register(work.enqueue, work.queue_enabled)


_app = None
_slack_handler = None
_assertion_verifier = None

#: Main's whole-request budget for synchronous Slack listeners (R3): measured
#: from main's own entry, so it overstates what the boundary has left.
MAIN_INTERACTION_BUDGET_SECONDS = 2.0
#: Injection seam for tests; the production clock is monotonic.
_deadline_clock = time.monotonic
#: Carries this request's Deadline from lambda_handler into Bolt. Bolt listeners
#: read it from the per-request context (see _install_request_context), not from here.
_request_deadline: ContextVar[Deadline | None] = ContextVar("request_deadline", default=None)

#: Floor so a nearly spent budget still gives one real attempt rather than a zero timeout.
GATEWAY_TIMEOUT_FLOOR = 0.5

#: Header the trusted boundary attaches to every request it forwards.
BOUNDARY_ASSERTION_HEADER = "x-cloud-access-slack-assertion"


def _interaction_timeouts(remaining: float) -> tuple[float, float]:
    """(connect, read) seconds for one gateway invoke, clamped to [0.5, ceiling]."""

    def clamp(value: float, ceiling: float) -> float:
        return min(max(value, GATEWAY_TIMEOUT_FLOOR), ceiling)

    return (
        clamp(remaining, DEFAULT_CONNECT_TIMEOUT),
        clamp(remaining, DEFAULT_READ_TIMEOUT),
    )


class BoundaryRejected(Exception):
    """This process refused a request the trusted boundary did not vouch for."""


def _is_lambda_runtime() -> bool:
    return bool(os.environ.get("AWS_LAMBDA_FUNCTION_NAME"))


def _get_assertion_verifier() -> AssertionVerifier:
    global _assertion_verifier
    if _assertion_verifier is None:
        import boto3

        _assertion_verifier = AssertionVerifier(
            kms_client=boto3.client("kms", region_name=os.environ.get("AWS_REGION", "us-east-1")),
            key_id=os.environ["SLACK_ASSERTION_KEY_ID"],
        )
    return _assertion_verifier


def _verify_boundary_assertion(event, *, now=None):
    """Refuse anything the trusted boundary did not sign.

    THE THREAT. This process holds ``lambda:InvokeFunction`` on itself and
    cannot be made not to -- Bolt implements lazy listeners AS a self-invoke
    with ``x-slack-bolt-lazy-only: 1`` and ``method: NONE``, and Bolt runs no
    signature check on that path. So a compromised general handler can invoke
    itself with a payload it wrote, naming any actor and any decision, and
    every downstream check that trusts "this arrived through Bolt" is then
    satisfied by a request no human ever made.

    The assertion closes that: it is a KMS ASYMMETRIC signature, so this
    process can VERIFY one (``kms:Verify``) but cannot MINT one
    (``kms:Sign``, which only the boundary role holds). It also binds
    ``sha256`` of the body, so a genuine assertion captured from a genuine
    request cannot be re-attached to a different one.
    """
    headers = event.get("headers") or {}
    token = ""
    if isinstance(headers, dict):
        for name, value in headers.items():
            if isinstance(name, str) and name.lower() == BOUNDARY_ASSERTION_HEADER:
                token = value or ""
                break
    if not token:
        raise BoundaryRejected("assertion_missing")
    try:
        return _get_assertion_verifier().verify(
            token,
            body=raw_body_bytes(event),
            now=now or datetime.now(UTC),
        )
    except IngressRejected as error:
        # .reason ONLY: never str(exc) and never exc_info -- both format
        # __cause__, which on the parse path still carries the raw body.
        raise BoundaryRejected(error.reason) from None


def _get_app() -> App:
    global _app
    if _app is not None:
        return _app

    start = time.perf_counter()
    # NEITHER SLACK CREDENTIAL REACHES THIS PROCESS.
    #
    # signing_secret="" (explicitly, not None): Bolt falls back to
    # os.environ["SLACK_SIGNING_SECRET"] when it is None, which in tests --
    # where conftest sets it -- would silently succeed and hide the change.
    # Bolt's own RequestVerification is disabled because the trusted boundary
    # already ran a STRONGER check over the original bytes. This is not two
    # checks becoming zero: lambda_handler refuses anything the boundary did
    # not sign before Bolt is reached at all.
    #
    # No bot token either -- `client` is the gateway adapter, whose `.token`
    # is a non-credential marker. That marker is mechanically necessary:
    # Bolt's _init_context builds a FRESH WebClient(token=self._token) per
    # request, so passing client= ALONE is silently bypassed and handlers
    # would receive a plain client. before_authorize re-installs the adapter
    # on the context ahead of SingleTeamAuthorization, which itself calls
    # context.client.auth_test().
    gateway_client = get_slack_client()

    def _install_request_context(context, next):
        context["client"] = gateway_client
        # Set only inside lambda_handler's Slack path; lazy-only self-invokes carry none.
        deadline = _request_deadline.get()
        if deadline is not None:
            context[DEADLINE_CONTEXT_KEY] = deadline
        next()

    def _bound_listener_client(context, next):
        # Runs after authorization, so Bolt's own auth.test keeps the default client.
        # Never mutates the shared default client. Local runs have no gateway to bound.
        # Lazy executions carry no deadline because lambda_handler skips the Deadline
        # for lazy-only events (`deadline = None if _is_bolt_lazy_only_event(event)`).
        deadline = deadline_from_context(context)
        if deadline is not None and isinstance(gateway_client, GatewayWebClient):
            connect_timeout, read_timeout = _interaction_timeouts(deadline.remaining())
            context["client"] = get_bounded_gateway_client(
                connect_timeout=connect_timeout,
                read_timeout=read_timeout,
            )
        next()

    # Provisioned init spends Bolt's one auth.test here, through the gateway, so
    # the first served request does not. It is a real call to the boundary: a
    # boundary that cannot answer fails this init rather than being swallowed.
    app = App(
        client=gateway_client,
        signing_secret="",
        token_verification_enabled=_is_provisioned_concurrency_init(),
        request_verification_enabled=False,
        process_before_response=True,
        before_authorize=_install_request_context,
    )
    app.use(_bound_listener_client)
    app.command("/cloudaccess")(handle_cloudaccess_command)
    app.view("system_select_modal")(handle_system_select_submission)
    app.view(PROVIDER_GROUP_CALLBACK_ID)(handle_provider_group_submission)
    app.view("details_submit_modal")(
        ack=handle_details_submission,
        lazy=[handle_details_submission_lazy],
    )
    app.view("deny_reason_modal")(
        ack=ack_deny_submission,
        lazy=[handle_deny_submission_lazy],
    )
    # Slow/durable access decisions use lazy listeners: immediate ack + async work.
    app.action("approve_request")(ack=ack_approve_request, lazy=[handle_approve_lazy])
    app.action("deny_request")(handle_deny_modal_open)
    app.action("home_request_access")(handle_home_request_access)
    app.action("re_request_access")(ack=ack_re_request, lazy=[handle_re_request_lazy])
    app.action("agent_owner_approve")(ack=ack_agent_action, lazy=[handle_agent_owner_action])
    app.action("agent_owner_deny")(ack=ack_agent_action, lazy=[handle_agent_owner_action])
    app.action("agent_admin_approve")(ack=ack_agent_action, lazy=[handle_agent_admin_action])
    app.action("agent_admin_deny")(ack=ack_agent_action, lazy=[handle_agent_admin_action])
    app.options("account_select")(handle_account_options)
    app.options("permission_select")(handle_permission_options)
    app.action("account_select")(ack=ack_account_select, lazy=[handle_account_select_lazy])
    # The GitHub repository picker. A distinct action_id, and therefore a
    # distinct listener -- see handlers.options.handle_repository_options.
    app.options("repository_select")(handle_repository_options)
    app.event("app_home_opened")(handle_app_home_opened)

    @app.event("message")
    def handle_direct_message(event, client):
        # Ignore bot messages and subtypes (e.g. message_changed, message_deleted)
        if event.get("bot_id") or event.get("subtype"):
            return
        # Not re-raised: Bolt would answer 500 and Slack would retry, which can
        # post the greeting twice. The class alone is logged, since the message
        # may carry Slack payload text.
        try:
            client.chat_postMessage(
                channel=event["channel"],
                text=(
                    "Hi! I'm the Cloud Access bot.\n\n"
                    "To request access to a cloud account, use the slash command:\n"
                    "*/cloudaccess request*\n\n"
                    "This will open a form where you can select the system, account, "
                    "role, and duration for your access request."
                ),
                mrkdwn=True,
            )
        except Exception as error:
            logger.warning("DM greeting not posted (exception_class=%s)", type(error).__name__)

    _app = app
    logger.info(
        "Initialized Slack Bolt app in %.3f seconds",
        time.perf_counter() - start,
    )
    return _app


def _get_slack_handler() -> SlackRequestHandler:
    global _slack_handler
    if _slack_handler is None:
        start = time.perf_counter()
        _slack_handler = SlackRequestHandler(app=_get_app())
        _slack_handler.app.listener_runner.lazy_listener_runner = PropagatingLambdaLazyListenerRunner(
            logger=_slack_handler.logger
        )
        logger.info(
            "Initialized Slack request handler in %.3f seconds",
            time.perf_counter() - start,
        )
    return _slack_handler


def _is_provisioned_concurrency_init() -> bool:
    return os.environ.get("AWS_LAMBDA_INITIALIZATION_TYPE", "") == "provisioned-concurrency"


def _prime_first_use_clients() -> None:
    dynamo.prime_dynamodb()
    kill_switches.prime_dynamodb()
    _get_slack_handler().app.listener_runner.lazy_listener_runner.prime()


def _initialize_for_lambda_runtime() -> None:
    if not _is_lambda_runtime():
        return
    _get_slack_handler()
    if _is_provisioned_concurrency_init():
        _prime_first_use_clients()


def _is_bolt_lazy_only_event(event) -> bool:
    if not isinstance(event, dict) or event.get("method") != "NONE":
        return False
    headers = event.get("headers")
    if not isinstance(headers, dict):
        return False
    return any(
        isinstance(name, str) and name.lower() == "x-slack-bolt-lazy-only" and value == "1"
        for name, value in headers.items()
    )


MANIFEST = EntrypointManifest(
    required_env=(
        "ACCESS_REQUESTS_TABLE",
        "ACCOUNTS_TABLE",
        "CONFIG_TABLE",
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
        "REVOKE_LAMBDA_NAME",
        "ROLE_POLICIES_TABLE",
        # Oracle Cloud de-provision markers (services/lane_request_store.py). Set in this function's HCL with a
        # ConditionCheckItem grant (a PutItem grant on revoke). Listed here because the store is reached from the
        # worker, reconciliation and SCIM de-provision paths (Tasks 7 and 10), so the derivation will find it.
        "DEPROVISION_MARKERS_TABLE",
        # Oracle Cloud identity-domain users cache (services/providers/oci_identity.py). The walker does not follow the
        # package import of services.providers, so the read is invisible to the derivation; declared here so readiness
        # checks it.
        "OCI_USERS_TABLE",
        "SANDBOX_LEASES_TABLE",
        "SANDBOX_WORK_QUEUE_ENABLED",
        "SANDBOX_WORK_QUEUE_URL",
        "SCHEDULE_GROUP",
        "SCHEDULER_ROLE_ARN",
        "SCIM_GROUPS_TABLE",
        "SCIM_USERS_TABLE",
        "SLACK_ASSERTION_KEY_ID",
        "SLACK_GATEWAY_FUNCTION_NAME",
        "SLACK_USERS_TABLE",
    ),
    required_protected_docs=(),
    # core/grants.py and security/web_github.py are both in this closure;
    # provider.revoke_via_worker/provider.grant_via_worker route grant/revoke
    # execution (src/services/grant_execution.py).
    # slack.account_scoped_permission_picker gates the request modal's
    # account-scoped permission picker (read at modal open; picker UX only,
    # submit is unchanged).
    # github_jit.accept_requests gates INTAKE only -- main creates no GitHub JIT
    # request (the trusted boundary's job per design section 3), so it is not read here.
    # requests.replace_automated_pending gates the replace-a-pending-mcp/api
    # branch of the duplicate guard in submission_delivery's seam, which this
    # function runs for every Slack submission and every redrive.
    # slack.account_search_projection gates the Slack picker's projection
    # reader. The sync publisher (the writer) runs in revoke, not here.
    flags_read=(
        "provider.grant_via_worker",
        "provider.revoke_via_worker",
        "slack.account_scoped_permission_picker",
        "slack.account_search_projection",
        "provider.aws_gov",
        "provider.oci",
        "provider.gcp",
        "provider.azure_primary",
        "provider.azure_dev",
        "provider.azure_research",
        "requests.replace_automated_pending",
        "requests.refuse_recent_identical_grant",
        "revoke.tencent_absent_codes",
        "revoke.alicloud_exact_absent_codes",
        "revoke.aws_confirm_deletion",
        "grants.keep_schedule_on_decline",
        "grants.create_conflict_retry",
        "grants.refuse_permanent_roles",
    ),
)


def lambda_handler(event, context):
    """Installs the invocation's caller budget (F5), then dispatches.

    Lazy listeners run synchronously inside this invocation (Bolt's
    LazyListenerRunner.run is not a thread pool), so the grant seam reached
    from handle_approve_lazy sees this budget: Lambda's remaining time, not
    the Slack acknowledgement budget. Reset on every exit.
    """
    with caller_budget_from_context(context):
        return _dispatch_event(event, context)


def _dispatch_event(event, context):
    # Non-Slack action events (EventBridge keep-warm ping / deploy SHA check).
    # Handled before the Slack handler since these carry no Slack signature.
    # Keeps the container warm and reports the image's baked-in git SHA so a
    # deploy can verify the live function actually runs the committed code.
    if event.get("action") == "keep_warm":
        return {"statusCode": 200, "git_sha": os.environ.get("GIT_SHA", "unknown")}
    # Design 4.3. Dispatched exactly where keep_warm is, and for the same
    # reason: it carries no Slack signature. CodeDeploy's BeforeAllowTraffic
    # hook invokes this on the new VERSION before any traffic moves.
    if event.get("action") == READINESS_ACTION:
        return readiness(MANIFEST)
    if event.get("action") == "reconcile_grant":
        client = _get_app().client
        return handle_grant_reconciliation_event(
            event,
            client,
            owner_id=context.aws_request_id,
            # The handler layer builds the presenter; the service only calls
            # the factory. src.services must not import src.handlers, so this
            # injection is what lets a headless reconciliation advance the
            # approval message to its terminal rendering.
            presenter_factory=lambda channel_id, message_ts: approval_message_presenter(client, channel_id, message_ts),
        )
    if event.get("action") == "deliver_submission":
        return handle_submission_delivery_event(
            event,
            _get_app().client,
            owner_id=context.aws_request_id,
        )
    if event.get("action") == "redrive_submissions":
        return redrive_submission_deliveries()
    if event.get("action") == "redrive_grants":
        # The client lets adoption of lapsed OCI rows alert; without one it still adopts and skips alerts.
        try:
            client = _get_app().client
        except Exception as error:
            logger.error(
                "Could not build the Slack client for the grant redrive (exception_class=%s)", type(error).__name__
            )
            client = None
        return redrive_grant_reconciliations(client=client)

    # Everything above this line is an EventBridge/scheduler event carrying no
    # Slack signature -- and therefore no boundary assertion either. They are
    # dispatched first, exactly as before. Breaking keep_warm breaks deploy
    # verification, which reads the image's baked-in GIT_SHA through it.
    #
    # Everything below is a Slack request, and none of it runs unless the
    # trusted boundary vouched for it. In local development the boundary does
    # not exist, so the gate is bound to the Lambda runtime -- and to the
    # RUNTIME only, never to whether a secret happens to be present, so no
    # environment combination turns both checks off in production.
    # One budget per Slack request, started before the boundary check so the
    # KMS verify counts against it. Lazy-only self-invokes get none.
    deadline = (
        None
        if _is_bolt_lazy_only_event(event)
        else Deadline.start(clock=_deadline_clock, budget_seconds=MAIN_INTERACTION_BUDGET_SECONDS)
    )
    token = _request_deadline.set(deadline)
    try:
        return _handle_slack_request(event, context)
    finally:
        _request_deadline.reset(token)


def _handle_slack_request(event, context):
    if _is_lambda_runtime():
        try:
            _verify_boundary_assertion(event)
        except BoundaryRejected as rejection:
            logger.warning("Refused a Slack request without a boundary assertion: %s", rejection)
            return {"statusCode": 401, "body": "unauthorized", "headers": {}}

    start = time.perf_counter()
    try:
        response = _get_slack_handler().handle(event, context)
        status_code = response.get("statusCode") if isinstance(response, dict) else None
        if (
            _is_bolt_lazy_only_event(event)
            and isinstance(status_code, int)
            and not isinstance(status_code, bool)
            and status_code >= 500
        ):
            logger.error("Slack Bolt lazy listener returned status %s", status_code)
            raise RuntimeError("Slack Bolt lazy listener failed")
        return response
    finally:
        logger.info(
            "Handled Lambda request in %.3f seconds",
            time.perf_counter() - start,
        )


_initialize_for_lambda_runtime()
