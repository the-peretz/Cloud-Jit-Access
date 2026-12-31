"""Lambda entrypoint. Terraform image_config.command = ["src.api.handler.lambda_handler"],
mirroring src.app_revoke.lambda_handler on the same ECR image."""

import logging
import os

from mangum import Mangum

from src.api.app import app
from src.core.manifest import EntrypointManifest
from src.core.readiness import READINESS_ACTION, readiness
from src.core.sandbox import work, work_hook
from src.security.request_budget import API_CALLER_CAP_SECONDS, caller_budget_from_context
from src.services.dynamo import prime_dynamodb

# Mirrors src/app.py. basicConfig() alone is not enough here: it is a no-op
# whenever root already has a handler, which is exactly awslambdaric's
# bootstrap -- it attaches its own handler (for the CloudWatch request-id
# prefix) before this module ever imports, typically at WARNING. Without the
# explicit setLevel below, every plain `logger.info(...)` across src/api/
# (e.g. scim/auth.py's path-binding rejections, and Task 17's wire logging)
# would still be silently dropped despite this line existing. setLevel is
# idempotent and keeps whatever handler is already installed, so it is safe
# to call unconditionally alongside basicConfig's own (harmless) attempt.
logging.basicConfig(level=logging.INFO)
logging.getLogger().setLevel(logging.INFO)

logger = logging.getLogger(__name__)

# core.grants (the revoke route) and core.approvals (the approve route's recheck) may not import work.py: its
# env reads pin which Lambdas enqueue. The entrypoints that really enqueue register it for them.
work_hook.register(work.enqueue, work.queue_enabled)

# lifespan="on" as of Phase 5 Task 9 (was "off"). REQUIRED by the /mcp mount:
# StreamableHTTPSessionManager's task group is entered by create_app()'s
# lifespan, because Starlette does not run a Mount'ed sub-app's lifespan --
# with lifespan="off" that never runs and every /mcp request fails ("Task
# group is not initialized", or McpAppSlot's explicit RuntimeError).
#
# The previous comment here called FastAPI-lifespan-under-Mangum "a known hang
# source". That was speculative boilerplate, not an incident: it dates from
# this file's first commit (f7a0e68, the same commit that created the app) and
# `git log -S'lifespan="off"'` finds no other change to it, so no hang was ever
# observed in this codebase. The real hang mode it alludes to is a lifespan
# that BLOCKS -- Mangum runs startup to completion inside each invocation
# (mangum/adapter.py:73-82), so a lifespan awaiting something slow or
# unavailable stalls the request. This app's lifespan only constructs an
# MCPServer and enters an anyio task group: pure in-process work, no I/O, no
# network. The "no expensive lifespan work" Global Constraint plus
# tests/api/test_mcp_mount.py::test_lifespan_does_no_expensive_work keep it
# that way.
#
# Note that Mangum enters AND EXITS the lifespan per invocation, so this is
# also why create_app()'s lifespan rebuilds the MCP server on each entry
# rather than reusing one instance -- see src/api/mcp_server.py's module
# docstring, and
# tests/api/test_mcp_mount.py::test_handler_serves_mcp_on_two_consecutive_invocations
# for the two-invocation regression proof.
#
# NOT the exported entrypoint any more -- see lambda_handler below. Kept at
# module scope (rather than built per call) so the adapter, its lifespan
# setting, and the tests that pin them stay exactly as they were.
http_handler = Mangum(app, lifespan="on")


MANIFEST = EntrypointManifest(
    required_env=(
        "ACCESS_REQUESTS_TABLE",
        "ACCOUNTS_TABLE",
        "AGENT_ISSUANCES_TABLE",
        "API_KEYS_TABLE",
        "AUDIT_LOG_TABLE",
        "CONFIG_TABLE",
        "GRANT_TOMBSTONES_TABLE",
        # Plan 4 Task 5 wired src.core.flags._killed into
        # src.core.kill_switches, so every is_enabled call resolves
        # get_table_name("kill_switches") and Scans this table. Live-path here,
        # not merely import-reachable: this entrypoint's closure reaches
        # services/grant_execution.py and/or security/web_github.py, whose
        # worker/intake gates call is_enabled on a request path. A function that
        # cannot read this table is one whose flags cannot be killed. Already
        # set in this function's HCL.
        "KILL_SWITCHES_TABLE",
        # core/account_sync.py's enqueue_account_sync reads it on the POST path;
        # api_v1.tf:210 sets it.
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
        "SCIM_GROUPS_TABLE",
        "SCIM_TOKENS_TABLE",
        "SCIM_USERS_TABLE",
        "SLACK_GATEWAY_FUNCTION_NAME",
        "SLACK_USERS_TABLE",
        "SPA_ORIGIN",
        "TOKEN_FAMILY_TOMBSTONES_TABLE",
        "WEB_ASSERTION_KEY_ID",
        "WORKFLOWS_TABLE",
    ),
    required_protected_docs=(),
    # core/grants.py is in this closure and routes grant/revoke execution
    # exactly as src.app does -- src/api/handler.py's own lambda_handler
    # dispatches reconcile_grant self-invokes alongside HTTP, the same
    # execution path.
    # requests.replace_automated_pending: create_request's pre-write guard and
    # the snapshot seam it reaches (process_submission_request) both read it.
    # sandbox.leases: src.core.sandbox.leases gates NEW lease and extension
    # requests and reports `accepting` on the read view (the routes land in a
    # later task of the same plan; the flag is projected with the reader).
    flags_read=(
        "provider.grant_via_worker",
        "provider.revoke_via_worker",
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
        "sandbox.leases",
    ),
)


def _worker_owner_id(context) -> str:
    """The reconciliation/delivery owner id for this invocation.

    Both workers fence their DynamoDB claims on a per-invocation owner, and
    both reject a blank one (``invalid reconciliation owner``). ``src/app.py``
    passes ``context.aws_request_id`` unconditionally because a real Lambda
    invocation always has a context; this handler is also driven directly by
    tests with ``context=None``, so the attribute is read defensively and a
    missing one is a hard error rather than an ``AttributeError`` deep inside
    the worker.
    """
    owner_id = getattr(context, "aws_request_id", None)
    if not isinstance(owner_id, str) or not owner_id:
        raise RuntimeError("Lambda request id is unavailable for a worker action")
    return owner_id


def lambda_handler(event, context):
    'Entrypoint: installs the caller budget for this invocation, then dispatches.'
    with caller_budget_from_context(context, cap_seconds=API_CALLER_CAP_SECONDS):
        return _dispatch(event, context)


def _dispatch(event, context):
    """Dispatch self-invoked worker actions, then fall back to HTTP.

    THE INCIDENT THIS FIXES (2026-08-13). This module used to export a bare
    ``Mangum(app)``. Mangum only understands HTTP-shaped events, so every
    async self-invoke this very Lambda sends itself died at import of the
    payload with ``RuntimeError: The adapter was unable to infer a handler to
    use for the event``. The web approve path enqueues grant reconciliation
    (``src/core/approvals.py`` lines 725 and 1053, via
    ``services.grant_reconciliation.enqueue_grant_reconciliation``, which
    self-invokes ``AWS_LAMBDA_FUNCTION_NAME``) -- so on the API Lambda the
    reconciliation worker could never run, and an AWS grant left in
    ``grant_pending`` was only ever resolved by the main Lambda's redrive
    sweep. ``src/app.py`` (lines 143-160) has always dispatched these actions
    before handing off to Slack; this is the same dispatch for the same
    payloads.

    Only the two actions this Lambda can actually send itself are handled:
    ``reconcile_grant`` and ``deliver_submission``. The redrive actions
    (``redrive_grants`` / ``redrive_submissions``) and ``keep_warm`` are
    deliberately NOT handled here -- all three EventBridge schedules target
    the MAIN function's ``live`` alias only
    (``infrastructure/terraform/scheduler.tf``), so adding them would be dead
    code claiming a contract nothing exercises. ``keep_warm`` remains
    unhandled for that reason. ``readiness`` (design 4.3) is different:
    CodeDeploy's BeforeAllowTraffic hook invokes it on this function's new
    version on every release, so it is exercised by the deploy path rather
    than by a schedule.

    The worker imports are function-local. The Slack client factory and both
    worker modules pull in ``slack_sdk`` and the cloud provider SDKs
    transitively, and this module is imported by every cold start of the HTTP
    path, which must not pay for them.
    """
    action = event.get("action") if isinstance(event, dict) else None
    if action == READINESS_ACTION:
        return readiness(MANIFEST)
    if action is None:
        return http_handler(event, context)

    # Deferred so the HTTP path never imports the worker/provider/Slack stack.
    from src.api.deps import get_slack_client

    if action == "reconcile_grant":
        from src.services.approval_presenter import approval_message_presenter
        from src.services.grant_reconciliation import handle_grant_reconciliation_event

        client = get_slack_client()
        return handle_grant_reconciliation_event(
            event,
            client,
            owner_id=_worker_owner_id(context),
            presenter_factory=lambda channel_id, message_ts: approval_message_presenter(client, channel_id, message_ts),
        )
    if action == "deliver_submission":
        from src.services.submission_delivery import handle_submission_delivery_event

        return handle_submission_delivery_event(
            event,
            get_slack_client(),
            owner_id=_worker_owner_id(context),
        )

    # An unrecognized action is a bug in an enqueue site, not a transient
    # fault: returning rather than raising keeps Lambda from retrying the
    # async invoke (and re-logging) twice more to no effect. It must NOT fall
    # through to Mangum -- that is exactly the crash this function exists to
    # prevent, and it would misreport a routing bug as an adapter failure.
    logger.error("Unsupported worker action on the API Lambda (action=%r)", action)
    return {"statusCode": 400, "result": "unsupported_action"}


# Construct-only: builds the DynamoDB resources so the first request does not
# pay for them. No network call happens here.
if os.environ.get("AWS_LAMBDA_INITIALIZATION_TYPE", "") == "provisioned-concurrency":
    prime_dynamodb()
