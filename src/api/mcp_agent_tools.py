"""MCP agent tools -- the AI-agent-facing trio (spec v7, 2026-08-26).

Tool docstrings are the agent-facing contract, same as src/api/mcp_tools.py:
they document every parameter and show a concrete example. Identity always
comes from the ContextVar principal, never a tool argument.

**agent_context is a pure RESTRICTOR, never a capability grant.** Every tool
in this module gates on BOTH the normal scope (via ``_require_scope_for_tool``,
imported from mcp_tools.py rather than duplicated) AND ``principal.
agent_context`` (via ``_require_agent_context`` below). A non-agent principal
holding the right scope is refused with the structured error code
``"agent_tools_require_agent_connector"`` -- these tools exist specifically
for an agent OAuth connector, not as a second way for a human/API-key caller
to reach the same request-creation path ``request_access`` already covers.
The scope check runs FIRST (mirrors ``_refuse_agent_context``'s ordering in
mcp_tools.py: a caller lacking the scope gets the specific scope error, not a
generic agent-context refusal it may not even understand).

**Layering.** This module reaches exactly five things outside src/api/:
``src.core.agent_grants`` (create_agent_request, AGENT_CONFIRMATION_TIMEOUT_
MINUTES, timeout_owner_confirmation, is_owner_confirmation_expired),
``src.core.agent_scope_catalog`` (the read-only SCOPES catalog),
``src.core.slack_identity`` (resolve_slack_user_id -- the same email->Slack-ID
seam ``core.requests.create_request`` already uses internally for
``request_access``), ``src.services.agent_confirmation_delivery``
(send_owner_confirmation_dm), and ``src.services.tombstones``
(is_token_family_tombstoned -- see ``get_agent_session_credentials`` below).
Pinned exactly by ``tests/api/test_api_layering.py::test_mcp_agent_tools_
calls_exactly_its_allowed_core_entry_points`` -- ``owner_decision``/
``admin_decision`` (the Slack-click-only transitions) are deliberately
unreachable from here.

**Existing tools are untouched (spec D10).** ``src/api/mcp_tools.py``'s six
tools keep their exact contracts. ``get_request_status`` there gains one new
BEHAVIOR (not a contract change: no new parameter, no new required result
field) -- see that module's own docstring addition for the logical-expiry
read-repair this file's tests also cover.

**Credential vending (Task 18).** ``get_agent_session_credentials`` invokes
the private ``cloud-access-bot-agent-vend`` worker (``src.app_vend``)
synchronously and relays its typed ``error_code`` verbatim, or returns the
minted credential on success. The worker's own guard chain
(``src.core.vending.vend``) is the actual authority on whether a request may
be vended -- this tool adds exactly ONE check the worker cannot perform
itself: a token-FAMILY tombstone lookup keyed on ``principal.session_id``.
The worker has no notion of an OAuth session family (it only ever sees
``request_id``/``caller_email``); only the API layer, which authenticated
this call, knows which family issued the credential the caller is presenting
right now. See ``src.core.vending``'s own module docstring (guard 10) for why
that split is deliberate, not an oversight.
"""

from __future__ import annotations

import json
import logging
import os

import boto3
from botocore.config import Config as BotoConfig
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from typing_extensions import TypedDict as NestableTypedDict

from src.api.deps import get_slack_client

# _require_scope_for_tool is the SAME default-deny gate mcp_tools.py's own
# tools use -- imported, not duplicated, so a future change to its message or
# behavior applies uniformly to every MCP tool in this process.
from src.api.mcp_tools import _require_scope_for_tool
from src.api.principal import ApiPrincipal
from src.core.agent_grants import create_agent_request
from src.core.agent_scope_catalog import CATALOG_PROVIDERS, MAX_SCOPES_PER_REQUEST, SCOPES
from src.core.provider_catalog import get as get_provider
from src.core.provider_registry import enabled_providers
from src.core.audit import emit
from src.core.errors import CoreError
from src.core.slack_identity import resolve_slack_user_id
from src.services.agent_confirmation_delivery import send_owner_confirmation_dm
from src.services.tombstones import is_token_family_tombstoned

logger = logging.getLogger(__name__)

#: Env var naming the private vending worker Lambda -- see agent_vending.tf's
#: aws_lambda_function.agent_vend ("${var.project_name}-agent-vend"). The
#: default matches that literal exactly so a local/test invocation with no
#: env var set still names the real function, mirroring how this codebase's
#: other cross-Lambda invokers (scim_deprovision's REVOKE_LAMBDA_NAME,
#: submission_delivery's AWS_LAMBDA_FUNCTION_NAME) default when unset --
#: except this one has a stable literal default, since (unlike those two)
#: the vending worker's name is fixed by Terraform, not discovered from the
#: calling Lambda's own environment.
AGENT_VEND_FUNCTION_NAME_ENV = "AGENT_VEND_FUNCTION_NAME"
_DEFAULT_AGENT_VEND_FUNCTION_NAME = "cloud-access-bot-agent-vend"

#: Deliberately NO botocore-level retry on the vend worker invoke (review
#: follow-up 2). A synchronous "RequestResponse" lambda.invoke that gets
#: retried by botocore's own machinery (its default is "standard" retry mode,
#: several attempts, on top of Lambda's own client-facing timeouts) can
#: execute src.app_vend.lambda_handler TWICE for what the caller experiences
#: as a single tool call -- each successful run mints a REAL STS credential
#: and writes a REAL ledger row, so a retried invoke does not merely waste
#: work, it can double-mint live credentials for one request. This client is
#: built with retries explicitly disabled (max_attempts=0) so a failed invoke
#: surfaces once, cleanly, as the internal_error path below -- never as a
#: silent second vend. read_timeout=35 is a few seconds past agent_vend's own
#: 30s Lambda timeout ceiling (agent_vending.tf) so a slow-but-legitimate
#: worker response is never cut off client-side before the worker itself
#: would have returned.
_VEND_INVOKE_CONFIG = BotoConfig(read_timeout=35, retries={"max_attempts": 0})

_AGENT_CONTEXT_REQUIRED_MESSAGE = (
    "agent_tools_require_agent_connector: this tool is only available to a "
    "credential issued through an agent OAuth connector."
)


# Providers list_agent_scopes actually has a catalog for -- derived from the
# catalog itself (CATALOG_PROVIDERS) so this can never drift from the real
# set of scope.provider values. Everything else returns an empty list with an
# explanatory note rather than erroring -- an agent probing provider coverage
# should get a clean, actionable answer, not a ToolError.
def supported_agent_scope_providers() -> frozenset[str]:
    return frozenset(entry.id for entry in enabled_providers() if entry.family in CATALOG_PROVIDERS)


#: Teaching text for every error_code get_agent_session_credentials can ever
#: surface -- the 15 VendRefused codes src.core.vending.vend's guard chain
#: (or one of its Tencent/Alicloud dispatch targets,
#: src.services.providers.tencent_agent_vend/alicloud_agent_vend, Tasks
#: 22/23) can raise (see vending.py's module docstring for the exact
#: ordering each one fires in), plus this tool's own three codes:
#: "bad_request"/"internal_error" (src.app_vend's own two non-VendRefused
#: failure branches) and "token_family_tombstoned" (this tool's own
#: pre-invoke guard, below -- the worker has no notion of a token family,
#: so it can never raise this code itself; only this API layer can).
#: Coverage of ALL of these is pinned by test_mcp_agent_tools.py's
#: every-code-has-a-message test -- a code added to vending.py's vocabulary
#: without a matching entry here would otherwise surface to a caller as a
#: bare, unexplained error_code with no guidance.
_REFUSAL_MESSAGES: dict[str, str] = {
    "not_found_or_not_owner": (
        "No such request, or it does not belong to you. Double-check the request_id from request_agent_access."
    ),
    "wrong_grant_kind": (
        "This request_id does not refer to an agent-session grant. Only "
        "requests created through request_agent_access can be vended here."
    ),
    "provider_not_vendable": (
        "Credential vending is not available for this request's cloud "
        "provider. AWS, Tencent, and Alicloud are all supported today; any "
        "other provider is not."
    ),
    "provider_disabled": "This cloud provider is currently unavailable, so no credentials were issued. Try again after it is re-enabled.",
    "partition_mismatch": "This grant's session policy does not match its cloud partition, so no credentials were issued. File a new agent request.",
    "not_vendable_generation": (
        "This request predates credential vending and can never be vended. "
        "File a new request with request_agent_access."
    ),
    "not_approved": (
        "This request has not been approved yet. Poll get_request_status "
        "until its status is 'approved', then try again."
    ),
    "facts_digest_mismatch": (
        "This request's stored facts failed an internal consistency check "
        "and cannot be vended. Contact an administrator."
    ),
    "grant_expired": ("This grant has already expired. File a new request with request_agent_access."),
    "grant_nearly_expired": (
        "Too little time remains on this grant to vend a useful credential. "
        "File a new request with request_agent_access."
    ),
    "tombstoned": (
        "This grant has been revoked and can never be vended again. File a "
        "new request with request_agent_access if access is still needed."
    ),
    "malformed_facts": ("This request's stored facts are malformed and cannot be vended. Contact an administrator."),
    "external_id_unavailable": (
        "Credential vending is temporarily unavailable due to a "
        "configuration issue. Try again shortly, or contact an "
        "administrator if this persists."
    ),
    "policy_missing_or_empty": (
        "This request's compiled session policy is missing or invalid and cannot be vended. Contact an administrator."
    ),
    "packed_policy_too_large": (
        "The requested scopes compile to a session policy too large for AWS "
        "STS to accept. Narrow the scopes on a new request."
    ),
    "sts_failure": (
        "Credential vending failed while contacting AWS STS. Try again "
        "shortly, or contact an administrator if this persists."
    ),
    "provider_sts_failure": (
        "Credential vending failed while contacting the cloud provider's "
        "STS service. Try again shortly, or contact an administrator if "
        "this persists."
    ),
    "bad_request": ("This tool sent a malformed request to the vending worker. Contact an administrator."),
    "internal_error": (
        "Credential vending failed due to an internal error. Try again, or contact an administrator if this persists."
    ),
    "token_family_tombstoned": (
        "Your OAuth session has been revoked and can no longer be used to "
        "vend credentials. Re-authenticate through the agent connector."
    ),
}

_DEFAULT_REFUSAL_MESSAGE = (
    "Credential vending refused this request for an unrecognized reason. Contact an administrator."
)


def _require_agent_context(principal: ApiPrincipal) -> None:
    """Raise ToolError with the structured code iff ``principal`` is not
    agent-marked. Called AFTER the scope check at every call site below."""
    if not principal.agent_context:
        raise ToolError(_AGENT_CONTEXT_REQUIRED_MESSAGE)


def _refusal_result(error_code: str) -> AgentCredentialsResult:
    """Build the structured refusal shape for ``get_agent_session_credentials``:
    every credential field null, ``error_code`` set, ``message`` looked up
    from ``_REFUSAL_MESSAGES`` (never a raw/unrecognized code with no
    guidance -- an unmapped code still gets ``_DEFAULT_REFUSAL_MESSAGE``
    rather than a KeyError or a null message)."""
    return {
        "error_code": error_code,
        "message": _REFUSAL_MESSAGES.get(error_code, _DEFAULT_REFUSAL_MESSAGE),
        "access_key_id": None,
        "secret_access_key": None,
        "session_token": None,
        "expiration": None,
        "env_export": None,
        "region": None,
        "partition": None,
    }


class AgentScopeRow(NestableTypedDict):
    """One row of ``list_agent_scopes``'s ``scopes`` list. Needs
    ``typing_extensions.TypedDict`` because it nests inside
    ``AgentScopesResult`` below -- see mcp_tools.py's module comment on why a
    stdlib TypedDict nested inside another type raises
    ``pydantic.errors.PydanticUserError`` at server-construction time on this
    Python (3.11) with the installed pydantic."""

    scope_id: str
    description: str
    selector: str  # "none" | "optional" | "required"
    destructive: bool
    max_duration_hours: int
    ttl_class: str  # "read" | "write"


class AgentScopesResult(NestableTypedDict):
    scopes: list[AgentScopeRow]
    max_scopes_per_request: int
    #: Always present (never omitted) so structured-content validation never
    #: sees a missing key -- None on the normal, populated-catalog path.
    note: str | None


class AgentRequestResult(NestableTypedDict):
    request_id: str
    status: str
    expires_at: str | None
    deduped: bool
    #: Always present. None on the normal path; "confirmation_dm_failed" when
    #: the owner DM could not be sent (the request itself still succeeded,
    #: but its DM slot is held -- an immediate re-request will be refused;
    #: wait ~15 minutes for the confirmation window to lapse and the slot to
    #: self-heal before retrying).
    note: str | None


class AgentCredentialsResult(NestableTypedDict):
    #: None on success. One of _REFUSAL_MESSAGES' keys on any refusal/failure.
    error_code: str | None
    #: None on success. Teaching text from _REFUSAL_MESSAGES on refusal/failure.
    message: str | None
    #: Every field below is None on any refusal/failure, and populated
    #: together (all-or-nothing) on success -- relayed verbatim from
    #: src.core.vending.vend's return shape (src.app_vend.lambda_handler
    #: passes it straight through unmodified on its own success path).
    access_key_id: str | None
    secret_access_key: str | None
    session_token: str | None
    #: ISO 8601 credential expiration.
    expiration: str | None
    #: The three "export AWS_...=..." lines a caller can paste/source
    #: directly -- the same string vend() itself builds, never reformatted
    #: here.
    env_export: str | None
    region: str | None
    partition: str | None


def _selector_label(scope_id: str) -> str:
    definition = SCOPES[scope_id]
    if definition.selector_kind == "none":
        return "none"
    return "required" if definition.selector_required else "optional"


def _agent_scope_row(scope_id: str) -> AgentScopeRow:
    definition = SCOPES[scope_id]
    return {
        "scope_id": definition.scope_id,
        "description": definition.description,
        "selector": _selector_label(scope_id),
        "destructive": definition.destructive,
        "max_duration_hours": definition.max_duration_hours,
        "ttl_class": definition.ttl_class,
    }


def register_agent_tools(server: MCPServer) -> None:
    """Register the three agent MCP tools on ``server``."""

    @server.tool()
    def list_agent_scopes(provider: str, account: str | None = None) -> AgentScopesResult:
        """Scopes an AI agent may request. ALWAYS pick the narrowest scope(s) that
        cover the task, and narrow further with a resource selector when supported.
        Admin roles are not available to agents -- a human files those themselves.

        Args:
            provider: Cloud platform. "aws", "aws-gov", "tencent", and "alicloud" each have
                a scope catalog today; any other value returns an empty list
                with a note explaining that. Oracle Cloud is not available
                to agents.
                Google Cloud is not available to agents.
                Azure is not available to agents.
            account: Currently unused (reserved for a future per-account
                narrowing of the catalog); every account on a supported
                provider sees that provider's whole catalog.

        Returns:
            A dict with scopes (a list of {scope_id, description, selector,
            destructive, max_duration_hours, ttl_class} for THIS provider only,
            ordered least-privileged first: every read-ttl-class scope before
            every write-ttl-class scope, alphabetically within each), plus
            max_scopes_per_request and note (null unless provider has no
            catalog).

        Example:
            list_agent_scopes(provider="aws")
            -> {"scopes": [{"scope_id": "s3-read", "selector": "optional", ...}],
                "max_scopes_per_request": 5, "note": None}
        """
        principal = _require_scope_for_tool("requests:read", "list_agent_scopes")
        _require_agent_context(principal)

        if provider not in supported_agent_scope_providers():
            return {
                "scopes": [],
                "max_scopes_per_request": MAX_SCOPES_PER_REQUEST,
                "note": f"No agent scope catalog exists for provider {provider!r} yet.",
            }

        # Ordered least-privileged first: every "read" ttl_class scope before
        # every "write" one, alphabetical within each class -- the brief's
        # exact ordering contract, not the catalog's insertion order. Filtered
        # to THIS provider's own scopes -- an aws-only, tencent-only, or
        # alicloud-only caller must never see another provider's scope_ids
        # mixed into the same list (compile_session_policy would refuse a
        # request mixing them anyway; the catalog listing should not invite one).
        ordered_ids = sorted(
            (sid for sid in SCOPES if SCOPES[sid].provider == get_provider(provider).family),
            key=lambda sid: (0 if SCOPES[sid].ttl_class == "read" else 1, sid),
        )
        rows = [_agent_scope_row(scope_id) for scope_id in ordered_ids]
        return {"scopes": rows, "max_scopes_per_request": MAX_SCOPES_PER_REQUEST, "note": None}

    @server.tool()
    def request_agent_access(
        provider: str,
        account: str,
        scopes: list[str],
        reason: str,
        resource_selector: dict | None = None,
        duration_hours: int | None = None,
    ) -> AgentRequestResult:
        """Request temporary cloud access. The OWNING EMPLOYEE gets a Slack DM and
        must click Approve -- tell your user to expect it. reason is shown to them
        verbatim; write one honest sentence about the task.

        Args:
            provider: Cloud platform ("aws", "aws-gov", "tencent", or "alicloud") -- call
                list_agent_scopes first to see that provider's valid scope_ids.
                Oracle Cloud is not available to agents.
                Google Cloud is not available to agents.
                Azure is not available to agents.
            account: The target account's ID (not its display name). For AWS this
                is the 12-digit account number, e.g. "123456789012".
            scopes: One or more scope_ids from list_agent_scopes, e.g.
                ["s3-read"]. Pick the narrowest set that covers the task -- at
                most 5 per request.
            reason: A specific, honest, human-readable sentence describing the
                task. Shown VERBATIM to the owning employee in their
                confirmation DM, so vague text ("access", "testing") makes
                their decision harder, not easier.
            resource_selector: Optional. A dict of {scope_id: [values]}
                narrowing a selector-capable scope to specific resources (e.g.
                S3 bucket/prefix). Omitting a selector for a scope that
                supports one means the grant applies to EVERY resource of
                that kind in the account -- narrower is always better when
                the task allows it.
            duration_hours: Optional. Whole number of hours of access to
                request. Each scope has its own maximum (see
                list_agent_scopes); the tightest cap across your chosen
                scopes wins. Omit to get that maximum.

        Returns:
            A dict with request_id, status ("pending_owner_confirmation" on a
            fresh request, or the reused request's own status on a dedupe
            hit), expires_at, deduped (True iff an existing approved request
            was reused instead of creating a new one), and note (null unless
            the owner's confirmation DM failed to send -- the request still
            exists, but calling this again right away will be refused; wait
            about 15 minutes for the confirmation window to expire before
            retrying, or reach the owner some other way).

        Example:
            request_agent_access(provider="aws", account="123456789012",
                                 scopes=["s3-read"],
                                 reason="Listing objects in the nightly backup bucket to verify job completion")
            -> {"request_id": "agent-abc", "status": "pending_owner_confirmation",
                "expires_at": "2026-08-26T18:00:00+00:00", "deduped": False, "note": None}
        """
        principal = _require_scope_for_tool("requests:create", "request_agent_access")
        _require_agent_context(principal)

        # Resolve the owner's Slack identity BEFORE any durable write --
        # mirrors src.core.slack_identity's own module docstring ("must be
        # called BEFORE any durable write, so an unresolvable requester costs
        # nothing") and request_access's existing behavior, where
        # create_request performs this same resolution internally. An
        # unresolvable owner is a PolicyViolation (terminal, teaching text) or
        # Transient (retryable) -- both CoreError subclasses -- surfaced the
        # same way create_agent_request's own PolicyViolations are below.
        try:
            slack_user_id = resolve_slack_user_id(
                principal.email, client=get_slack_client(), require_profile_address=True
            )
        except CoreError as error:
            raise ToolError(f"Could not resolve the owning employee's Slack account: {error}") from error

        try:
            created = create_agent_request(
                user_email=principal.email,
                slack_user_id=slack_user_id,
                provider=provider,
                account_id=account,
                scopes=scopes,
                reason=reason,
                selectors=resource_selector,
                duration_hours=duration_hours,
            )
        except CoreError as error:
            # A failed mutation still audits the attempt (spec section 7),
            # mirroring mcp_tools.request_access's identical failure-audit
            # clause -- create_agent_request has no failure-path emission of
            # its own (only its success path calls audit.emit), so this tool
            # is responsible for the attempt row, same as write_requests.py's
            # own pattern.
            emit(
                "agent.request.create_failed",
                principal.actor,
                principal.actor_type,
                provider=provider,
                details={
                    "code": error.code,
                    "message": str(error),
                    "account_id": account,
                    "scopes": scopes,
                    "source": "mcp",
                },
            )
            raise ToolError(str(error)) from error
        except Exception as error:
            # create_agent_request can escape with a bare exception from
            # deep inside its own machinery (e.g. a Slack/DynamoDB failure
            # during dedupe scanning) -- same shape as mcp_tools.request_access's
            # identical clause. The caller-facing message stays generic;
            # the raw exception text is not vetted as safe to echo back.
            logger.error(
                "request_agent_access: create_agent_request raised an unexpected %s",
                type(error).__name__,
                exc_info=True,
            )
            emit(
                "agent.request.create_failed",
                principal.actor,
                principal.actor_type,
                provider=provider,
                details={
                    "code": "internal_error",
                    "message": type(error).__name__,
                    "account_id": account,
                    "scopes": scopes,
                    "source": "mcp",
                },
            )
            raise ToolError(
                "Could not create the agent access request due to an internal "
                "error. Try again, or contact an administrator if this persists."
            ) from error

        deduped = created.status == "approved"

        note = None
        if not deduped and created.status == "pending_owner_confirmation":
            try:
                send_owner_confirmation_dm(created)
            except Exception:
                # The request itself already exists and is durable -- a DM
                # failure must not lose it. A re-request right now would NOT
                # help: create_agent_request's single-outstanding-DM-slot cap
                # is already held by THIS request_id, so an immediate retry
                # fails with "owner already has a pending agent confirmation"
                # until either the owner is reached some other way or this
                # confirmation window elapses (AGENT_CONFIRMATION_TIMEOUT_MINUTES,
                # 15 minutes) and agent_grants' stale-slot self-heal releases
                # it -- only THEN does a fresh request_agent_access call
                # succeed. Surface that honestly rather than silently.
                logger.error(
                    "request_agent_access: failed to send the owner confirmation DM (request_id=%s)",
                    created.request_id,
                    exc_info=True,
                )
                note = "confirmation_dm_failed"

        return {
            "request_id": created.request_id,
            "status": created.status,
            "expires_at": created.expires_at,
            "deduped": deduped,
            "note": note,
        }

    @server.tool()
    def get_agent_session_credentials(request_id: str) -> AgentCredentialsResult:
        """Mint real, time-limited cloud credentials for an approved agent
        session request. Poll get_request_status first -- this only succeeds
        once the underlying request's status is "approved".

        Args:
            request_id: The request_id returned by request_agent_access.

        Returns:
            On success: access_key_id, secret_access_key, session_token,
            expiration (ISO 8601), and env_export (three "export AWS_...=..."
            lines you can paste/source directly) -- error_code and message are
            null. On refusal/failure: error_code and a human-readable message
            explaining what to do next -- every credential field is null.

        Example:
            get_agent_session_credentials(request_id="agent-abc")
            -> {"error_code": None, "message": None, "access_key_id": "AKIA...",
                "secret_access_key": "...", "session_token": "...",
                "expiration": "2026-08-26T19:00:00+00:00",
                "env_export": "export AWS_ACCESS_KEY_ID=...\\n..."}
        """
        principal = _require_scope_for_tool("requests:read", "get_agent_session_credentials")
        _require_agent_context(principal)

        # Token-family tombstone check (spec section 3.7 note): the vending
        # worker (src.app_vend / src.core.vending.vend) has no notion of an
        # OAuth session family -- it only ever sees request_id/caller_email,
        # never the credential the caller presented to reach this API in the
        # first place. Only THIS layer, which already authenticated the
        # call, knows principal.session_id. A blank session_id (API keys,
        # SCIM -- see ApiPrincipal's own field docstring) means "not an OAuth
        # session at all", so there is no family to check and this guard is
        # simply skipped, matching every other session_id-gated check in this
        # codebase (e.g. src.api.oauth's own revoke path).
        if principal.session_id and is_token_family_tombstoned(principal.session_id):
            return _refusal_result("token_family_tombstoned")

        # ALWAYS THE ALIAS, never $LATEST. Under the release-engineering
        # design (spec 4.2) terraform publishes a version on every apply, so
        # $LATEST is whatever the last apply produced -- code that no
        # readiness hook gated and no canary shifted onto. The `live` alias is
        # the only qualifier CodeDeploy moves.
        #
        # Appended to the name rather than passed as Qualifier= so the env-var
        # and default paths share one code path and cannot diverge.
        function_name = (os.environ.get(AGENT_VEND_FUNCTION_NAME_ENV) or _DEFAULT_AGENT_VEND_FUNCTION_NAME) + ":live"
        payload = json.dumps({"request_id": request_id, "caller_email": principal.email}).encode("utf-8")
        try:
            response = boto3.client("lambda", config=_VEND_INVOKE_CONFIG).invoke(
                FunctionName=function_name,
                InvocationType="RequestResponse",
                Payload=payload,
            )
        except Exception as error:
            # A raw boto3/network failure invoking the worker itself (not a
            # response FROM the worker) -- never surface str(error), which
            # can carry AWS-composed text. Same posture as every other
            # cross-Lambda invoke failure in this codebase.
            logger.error(
                "get_agent_session_credentials: invoking the vending worker raised an unexpected %s",
                type(error).__name__,
                exc_info=True,
            )
            return _refusal_result("internal_error")

        if response.get("FunctionError"):
            # The worker itself crashed (unhandled exception escaped
            # lambda_handler) rather than returning a typed {"error_code":
            # ...} -- src.app_vend.lambda_handler is written to never do
            # this, but a caller must not trust that unconditionally. NEVER
            # log or parse the payload in this branch: an unhandled-exception
            # payload from awslambdaric carries a raw traceback, which is
            # exactly the "never log the response body" rule below applies
            # to hardest.
            logger.error("get_agent_session_credentials: the vending worker raised FunctionError")
            return _refusal_result("internal_error")

        try:
            body = json.loads(response["Payload"].read())
        except Exception:
            # Deliberately NEVER logs the payload itself (module docstring:
            # "NEVER logs the response body") -- a malformed payload could
            # itself carry a credential fragment from a worker bug.
            logger.error("get_agent_session_credentials: could not parse the vending worker's response")
            return _refusal_result("internal_error")

        if not isinstance(body, dict):
            logger.error("get_agent_session_credentials: the vending worker's response was not an object")
            return _refusal_result("internal_error")

        error_code = body.get("error_code")
        if isinstance(error_code, str) and error_code:
            return _refusal_result(error_code)

        # Success path. Deliberately no logging of `body` anywhere on this
        # branch either -- see the module docstring's "NEVER logs the
        # response body" rule, which covers the success path too (a
        # credential is exactly the kind of thing that must never reach
        # CloudWatch).
        return {
            "error_code": None,
            "message": None,
            "access_key_id": body.get("access_key_id"),
            "secret_access_key": body.get("secret_access_key"),
            "session_token": body.get("session_token"),
            "expiration": body.get("expiration"),
            "env_export": body.get("env_export"),
            "region": body.get("region"),
            "partition": body.get("partition"),
        }
