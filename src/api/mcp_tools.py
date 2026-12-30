"""MCP tools -- thin wrappers over src/core/.

Tool docstrings are the agent-facing contract: they document every parameter and
show a concrete example, because an agent has nothing else to go on.

Identity always comes from the ContextVar principal, never from a tool argument.
"Me"/"my" means the API key's owner_email. A caller-supplied email would be a
privilege-escalation hole, so no tool accepts one.

**Audit note (load-bearing, do not "fix" without reading this first).**
``core.requests.create_request`` -> ``resume_submission`` is the ONLY place
that emits the ``request.created`` audit row, for every source (Slack, api,
web, mcp) -- see ``src/core/requests.py``'s module docstring. This module MUST
NOT emit its own ``request.created`` after a successful ``create_request``
call: doing so would double-audit the same ``request_id`` under two rows,
exactly the phase-4 defect that ``write_requests.py`` (the shipped write API
router) was fixed to avoid. This tool passes ``actor``/``actor_type`` through
to ``create_request`` so core's single emission carries the right identity,
and mirrors ``write_requests.py`` for the ONE audit row this layer IS
responsible for: ``request.create_failed`` when core raises ``CoreError``.
"""

from __future__ import annotations

import hashlib
import logging
from datetime import datetime, timezone
from typing import Optional, TypedDict

# ``typing_extensions.TypedDict``, NOT stdlib ``typing.TypedDict``, is required
# for any TypedDict that nests as a field's type (``list_my_access``'s
# ``grants: list[GrantEntry]`` below). Verified empirically: on this Python
# (3.11) with the installed pydantic, registering a tool whose return
# annotation contains a stdlib TypedDict nested inside another type raises
# ``pydantic.errors.PydanticUserError: Please use typing_extensions.TypedDict
# instead of typing.TypedDict on Python < 3.12`` at server-construction time
# -- i.e. every test in this process would fail at import/registration, not
# at the assertion. Task 10's ``RequestAccessResult`` never hit this because
# it is FLAT (no field is itself a TypedDict), so stdlib ``typing.TypedDict``
# happened to work there. ``GrantEntry`` below uses the typing_extensions
# alias for exactly this reason; ``RequestAccessResult``/other flat results
# keep using the stdlib import already established by Task 10.
from typing_extensions import TypedDict as NestableTypedDict

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from src.api.deps import get_slack_client
from src.api.errors import ApiError
from src.api.principal import ApiPrincipal, get_principal, require_not_agent
from src.core.agent_grants import is_owner_confirmation_expired, timeout_owner_confirmation
from src.core.approvals import DENIAL_REASON_MAX_LENGTH, approve_for_actor, deny_for_actor
from src.core.audit import emit
from src.core.errors import CoreError, NotFound, ProviderDisabled
from src.core import github_mcp_contract as github_contract
from src.core.grants import get_grant, list_active_grants
from src.core.policies import eligible_permissions, load_ruleset_snapshot
from src.services.approval_presenter import stored_copies_presenter
from src.core.requests import create_request
from src.core.provider_registry import UnknownProvider, enabled_providers, get, is_enabled_entry
from src.services.dynamo import get_accounts_by_provider
from src.services.notifications import resolve_account_name
from src.services.revocation import SUPPORTED_CLOUD_PROVIDERS

logger = logging.getLogger(__name__)

# Identical text for "no such request" and "not yours" -- mirrors
# src/api/routers/requests.py's _NOT_FOUND_MESSAGE exactly, and for the same
# reason: a distinguishable response would confirm a request_id exists to a
# caller who does not own it, turning this tool into an id enumeration oracle.
_REQUEST_NOT_FOUND_MESSAGE = "Request not found"

# Hard cap on how many internal pages list_my_access will drain from
# list_active_grants before giving up and returning what it has. See that
# function's own call site below for why draining (not a single page) is
# required, and why an unbounded loop would be its own hazard.
_MAX_GRANT_DRAIN_PAGES = 20

# The idempotency-token time bucket. An HOUR, not a day: the token exists to
# absorb an AGENT's retry of the same call (timeout, transport blip, at-least-
# once redelivery) -- that class of retry resolves within seconds to minutes,
# never hours. A day-wide bucket would (as the review found) let a legitimate,
# unrelated request for the identical account/role/justification -- e.g. a
# recurring "quarterly access review" -- permanently reconcile onto an old,
# now-expired/rejected record instead of ever creating a fresh one, because
# create_or_get_submission_request dedupes on the derived request_id with NO
# regard for the stored record's status and the access_requests table has no
# TTL. An hour bucket keeps the dedupe window scoped to "this one call, maybe
# retried a few times," while a request repeated even an hour apart (let alone
# a quarter) mints a new request_id and a new record.
_IDEMPOTENCY_BUCKET_FORMAT = "%Y-%m-%dT%H"


def _idempotency_bucket() -> str:
    """The current UTC hour, as a fixed-width string. Isolated as its own
    function so tests can patch it instead of depending on wall-clock timing."""
    return datetime.now(timezone.utc).strftime(_IDEMPOTENCY_BUCKET_FORMAT)


class RequestAccessResult(TypedDict):
    """Structured tool output. A bare ``-> dict`` annotation does NOT populate
    ``CallToolResult.structured_content`` on the installed mcp SDK (verified
    empirically -- it stays ``None``); only a typed return (TypedDict/BaseModel)
    does, so every field the caller needs must be declared here."""

    request_id: str
    status: str
    provider: str
    account: str
    role: str
    requester: str


class RequestStatusResult(TypedDict):
    """Structured output for ``get_request_status``. Flat, like
    ``RequestAccessResult`` -- stdlib TypedDict is fine here."""

    request_id: str
    status: str
    provider: str
    account: str
    role: str
    requester: str
    created_at: str
    justification: str
    denial_reason: Optional[str]
    # Both, so a capped requester sees 12 -> 4. A model shown only the
    # granted figure cannot tell the platform shortened the grant and will
    # report the wrong expiry to its user.
    requested_duration_hours: Optional[int]
    approved_duration_hours: Optional[int]


class GrantEntry(NestableTypedDict):
    """One row of ``list_my_access``'s ``grants`` list. Declared with
    ``typing_extensions.TypedDict`` because it is nested inside
    ``ListMyAccessResult`` below -- see the module-level import comment."""

    request_id: str
    provider: str
    account: str
    role: str
    granted_at: Optional[str]
    expires_at: Optional[str]


class ListMyAccessResult(NestableTypedDict):
    """Also needs ``typing_extensions.TypedDict``: a TypedDict with a field
    whose type is ``list[GrantEntry]`` (itself a TypedDict) is "nested" for
    this purpose even though ``ListMyAccessResult`` is the outermost type."""

    grants: list[GrantEntry]
    count: int


class AccountEntry(NestableTypedDict):
    account_id: str
    account_name: str


class ListAccountsResult(NestableTypedDict):
    accounts: list[AccountEntry]
    count: int


class ListRolesResult(TypedDict):
    roles: list[str]
    count: int


class ApproveRequestResult(TypedDict):
    """Structured output for ``approve_request``. Flat, like
    ``RequestAccessResult`` -- stdlib TypedDict is fine here."""

    request_id: str
    status: str
    approver: str


class DenyRequestResult(TypedDict):
    """Structured output for ``deny_request``. Flat -- stdlib TypedDict."""

    request_id: str
    status: str
    approver: str
    reason: str


def _require_scope_for_tool(scope: str, tool_name: str) -> ApiPrincipal:
    """Default-deny gate for tools. Raises ToolError, which the SDK turns into a
    structured tool result with ``isError: true``."""
    principal = get_principal()
    if principal is None:
        raise ToolError(
            f"Not authenticated. The {tool_name} tool requires a valid API key "
            "presented as 'Authorization: Bearer cab_...'."
        )
    if not principal.has_scope(scope):
        raise ToolError(
            f"Permission denied: the {tool_name} tool requires the '{scope}' scope, "
            f"but this API key holds: {sorted(principal.scopes) or 'none'}. "
            "Ask an administrator for a key with that scope."
        )
    return principal


def _refuse_agent_context(principal: ApiPrincipal, tool_name: str) -> None:
    """Raise ``ToolError`` with the structured ``agent_context_forbidden`` code
    iff ``principal`` is agent-marked; a no-op otherwise.

    Thin adapter over ``src.api.principal.require_not_agent``, which raises
    ``ApiError`` (the FastAPI-route error shape): an ``ApiError`` escaping an
    MCP tool would NOT render as a structured ``isError: true`` tool result
    (there is no FastAPI exception-handler machinery here to catch it), so
    this catches it and re-raises as ``ToolError`` -- the same translation
    ``_require_scope_for_tool`` above performs for its own denial. Called
    AFTER the scope check at each call site (see ``approve_request``/
    ``deny_request`` below) so a caller lacking ``approvals:write`` still gets
    the specific scope error first; only a caller that WOULD otherwise pass
    the scope gate is told, specifically, that its agent-context credential is
    the reason it is refused.
    """
    try:
        require_not_agent(principal)
    except ApiError as error:
        raise ToolError(
            f"{error.code}: the {tool_name} tool is not available to an agent-context credential."
        ) from error


def _normalize_email(value: Optional[str]) -> str:
    """Casefolded email for comparison. Mirrors
    src/api/routers/requests.py::_normalize_email exactly -- ``.strip().
    casefold()``, not ``.lower()`` (``core.grants.list_active_grants`` uses
    ``.lower()`` internally for ITS OWN comparison, which is a separate,
    already-shipped choice this tool does not need to match: the ownership
    check below is this module's own gate, done the same way the read API's
    equivalent endpoint does it). A blank value never matches anything."""
    return value.strip().casefold() if isinstance(value, str) else ""


_SELF_DECISION_MESSAGE = "You cannot approve or deny your own request."


def _refuse_self_decision(principal: ApiPrincipal, request_id: str) -> None:
    """Raise ``ToolError`` if this principal is the requester of ``request_id``.

    An approver may not be the requester. The two scopes are separable
    (``requests:create`` vs ``approvals:write``) and no live key holds both
    today -- but a key granted both could file a request and approve it on the
    next call, which would make the MCP manual-approval floor in
    ``services.submission_delivery`` purely decorative. The comparison is
    normalized through ``_normalize_email``: identity, not spelling.

    BOTH sides must be NON-BLANK before the guard bites. ``_normalize_email``
    maps a blank or non-string to ``""``, and ``core.requests.build_provisional``
    hardcodes ``user_email=""`` for EVERY source -- so an unguarded equality
    would make ``"" == ""`` true and refuse every approval of a request whose
    email has not resolved yet: a total outage of the approval path.

    The LOAD fails open too, for the same reason and deliberately: this guard
    exists to stop one specific self-approval, and it is NOT the access
    boundary (the ``approvals:write`` scope check is). A DynamoDB blip, or a
    request_id that does not exist, must not change what the caller sees --
    not-found and wrong-status answers belong to core's approve/deny engine,
    which raises them (and gets them audited) exactly as it does today. So a
    failed load leaves the requester unknown and the guard inert.
    """
    approver = _normalize_email(principal.email)
    if not approver:
        return
    try:
        existing = get_grant(request_id)
    except Exception:
        return
    requester = _normalize_email(getattr(existing, "user_email", None))
    if requester and approver == requester:
        raise ToolError(_SELF_DECISION_MESSAGE)


#: Providers an MCP caller may REQUEST access to. A strict subset of
#: ``SUPPORTED_CLOUD_PROVIDERS``: ``github`` is a real provider but its
#: requests are owned end to end by the GitHub authority (its own immutable
#: snapshot, its own approval binding, its own workers). An MCP
#: ``request_access`` writes a row in the PUBLIC request table that only the
#: AWS/Tencent/Alicloud execution path consumes, so a github row created here
#: would be an orphan at best and, at worst, a request that reached execution
#: without ever passing through the authority.
def mcp_requestable_providers() -> frozenset[str]:
    return frozenset(entry.id for entry in enabled_providers())


def _validated_provider(provider: str) -> str:
    """Validate ``provider`` against the MCP-requestable registry, or raise a
    ``ToolError`` naming the valid set. The requestable set is computed on
    each call, so the feature kill takes effect without reimporting this module.
    It has no stable iteration order, so the message renders it via
    ``sorted(...)`` rather than iterating it directly -- the same reasoning
    ``src/api/routers/accounts.py`` documents for why it keeps its own
    ordered ``SUPPORTED_PROVIDERS`` tuple instead of iterating the frozenset:
    this tool has no such tuple of its own (nothing would keep a third copy
    in sync), so the sort happens at error-message time instead.

    A provider that IS a real provider but is not requestable here gets its
    own message: telling an MCP client that ``github`` is an "unknown
    provider" would be a lie that sends them hunting for a typo."""
    try:
        entry = get(provider)
    except UnknownProvider:
        entry = None
    enabled_requestable = mcp_requestable_providers()
    if entry is not None and entry.flag is not None and provider not in enabled_requestable:
        raise ToolError(str(ProviderDisabled(provider, "request", entry.display_name)))
    if provider in SUPPORTED_CLOUD_PROVIDERS and provider not in enabled_requestable:
        raise ToolError(
            f"Provider '{provider}' cannot be requested through MCP; "
            f"use the {provider} request flow in Slack or the web console."
        )
    if provider not in enabled_requestable:
        raise ToolError(f"Unknown provider '{provider}'; expected one of {', '.join(sorted(enabled_requestable))}.")
    return provider


def _has_usable_role_catalog(account: dict) -> bool:
    """Mirrors src/api/routers/accounts.py::_has_usable_role_catalog: an
    account with no non-empty ``available_roles`` cannot have a request
    submitted against it (src/handlers/options.py's Slack picker applies the
    same gate via ``validate_account_role_catalog``), so it is excluded here
    rather than offered as a dead end to an agent calling request_access
    next."""
    roles = account.get("available_roles")
    return isinstance(roles, list) and len(roles) > 0


def _idempotency_token(
    principal: ApiPrincipal, provider: str, account: str, role: str, justification: str, *, bucket: str = None
) -> str:
    """Derive a token deterministically from the logical request PLUS a coarse
    UTC time bucket, NOT a per-call uuid4 and NOT a bare content hash.

    ``create_request`` -> ``build_idempotency_identity`` hashes this token
    into the actual request_id (``uuid5(NAMESPACE_URL, "cloud-access-mcp-
    request:" + token)``), so it IS the dedupe key, and
    ``create_or_get_submission_request`` reconciles onto ANY existing record
    sharing that request_id regardless of that record's status -- there is no
    time window there and the access_requests table has no TTL. Two failure
    modes follow from getting this wrong:

    * A per-call ``uuid4()`` token differs on every call, defeating dedup
      entirely -- an agent's retry (timeout, transport blip) silently creates
      a second, duplicate request instead of returning the original.
    * A bare content hash of ``(owner_email, provider, account, role,
      justification)`` with NO time component dedupes FOREVER: a legitimate,
      unrelated later request for the identical account/role/justification --
      e.g. a recurring "quarterly access review" -- permanently reconciles
      onto the old record. If that record has since expired or been rejected,
      the tool returns 200 with a stale, terminal-status request_id and
      creates nothing; the caller can never obtain fresh access for that exact
      combination again.

    Folding in ``_idempotency_bucket()`` (the current UTC hour) fixes both:
    within one hour, the token is stable, so an agent's retry of the same call
    still dedupes onto the same record. An hour or more later, the bucket
    differs, so the same account/role/justification mints a genuinely new
    request_id and record. See ``_idempotency_bucket``'s own comment for why an
    hour (not a day) is the chosen width -- it is sized to the retry class this
    exists for, not to how often someone might legitimately re-request the same
    thing.

    ``bucket`` is accepted as an explicit override so tests can pin it (no
    real-time flakiness) instead of depending on wall-clock timing; production
    call sites never pass it.
    """
    resolved_bucket = bucket if bucket is not None else _idempotency_bucket()
    payload = "\x1f".join([principal.email, provider, account, role, justification, resolved_bucket])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _refuse_github_stub(tool_name: str) -> None:
    """The real GitHub tools run in the trusted boundary; the API only lists them.

    A call reaching here is an API key (refused) or an OAuth person whose request the boundary
    failed to intercept (logged; never echoes caller input)."""
    principal = get_principal()
    # Positive rule (as write_requests._require_github_human): only an oauth_user that is not an
    # agent-context token is a person; every other principal, present or future, is refused.
    if principal is not None and principal.actor_type == "oauth_user" and not principal.agent_context:
        logger.error("github_mcp.stub_reached tool=%s", tool_name)
        raise ToolError(github_contract.UNAVAILABLE_MESSAGE)
    raise ToolError(github_contract.requires_person_message(tool_name))


def _register_github_stubs(server: MCPServer) -> None:
    descriptions = github_contract.DESCRIPTIONS

    @server.tool(name=github_contract.LIST_REPOSITORIES, description=descriptions[github_contract.LIST_REPOSITORIES])
    def list_github_repositories(
        organization: Optional[str] = None, query: Optional[str] = None
    ) -> github_contract.ListGitHubRepositoriesResult:
        _refuse_github_stub(github_contract.LIST_REPOSITORIES)

    @server.tool(name=github_contract.REQUEST_ACCESS, description=descriptions[github_contract.REQUEST_ACCESS])
    def request_github_access(
        repository: str, role: str, justification: str, duration_hours: Optional[int] = None
    ) -> github_contract.GitHubRequestResult:
        _refuse_github_stub(github_contract.REQUEST_ACCESS)

    @server.tool(name=github_contract.LIST_MY_REQUESTS, description=descriptions[github_contract.LIST_MY_REQUESTS])
    def list_my_github_requests(limit: Optional[int] = None) -> github_contract.MyGitHubRequestsResult:
        _refuse_github_stub(github_contract.LIST_MY_REQUESTS)

    @server.tool(name=github_contract.GET_REQUEST_STATUS, description=descriptions[github_contract.GET_REQUEST_STATUS])
    def get_github_request_status(request_id: str) -> github_contract.MyGitHubRequestEntry:
        _refuse_github_stub(github_contract.GET_REQUEST_STATUS)

    @server.tool(name=github_contract.LIST_TEAMS, description=descriptions[github_contract.LIST_TEAMS])
    def list_github_teams(query: Optional[str] = None) -> github_contract.ListGitHubTeamsResult:
        _refuse_github_stub(github_contract.LIST_TEAMS)

    @server.tool(
        name=github_contract.REQUEST_TEAM_ACCESS, description=descriptions[github_contract.REQUEST_TEAM_ACCESS]
    )
    def request_github_team_access(
        team: str, justification: str, duration_hours: Optional[int] = None, permanent: Optional[bool] = None
    ) -> github_contract.GitHubTeamRequestResult:
        _refuse_github_stub(github_contract.REQUEST_TEAM_ACCESS)


def register(server: MCPServer) -> None:
    """Register every tool on the server."""

    @server.tool()
    def request_access(
        provider: str, account: str, role: str, justification: str, duration_hours: Optional[int] = None
    ) -> RequestAccessResult:
        """Request temporary cloud access for the owner of the current API key.

        Creates an access request that either auto-approves or waits for a human
        approver, depending on platform configuration. This never grants access
        directly -- always poll get_request_status afterwards.

        Args:
            provider: Cloud platform. One of "aws", "aws-gov", "tencent", "alicloud", "oci", "gcp".
                For Azure, use the tenant’s provider ID "azure-primary", "azure-dev", or "azure-research".
                Call list_accounts to see which providers have accounts.
            account: The target account's ID (not its display name). For AWS this is
                the 12-digit account number, e.g. "123456789012". Get valid values
                from list_accounts.
            role: The role or permission set name to request, e.g. "ReadOnlyAccess".
                Get valid values from list_roles(provider) -- a role that is not
                offered for the account is rejected.
            justification: A specific human-readable business reason. Required and
                must be non-blank; it is shown to the human approver, so
                "investigating alert #4821 in prod" is useful and "access" is not.
            duration_hours: Optional. How many hours of access to request, as a
                whole number. Each role has a maximum (see list_roles); asking
                for more is rejected with an error naming that maximum. Omit to
                get the role's default duration, which is the usual choice.

        Returns:
            A dict with request_id, status ("pending" or "approved"), provider,
            account, role, and requester.

        Example:
            request_access(provider="aws", account="123456789012",
                           role="ReadOnlyAccess",
                           justification="Investigating prod alert #4821")
            -> {"request_id": "req-abc", "status": "pending", ...}
        """
        principal = _require_scope_for_tool("requests:create", "request_access")
        try:
            registered_provider = get(provider)
        except UnknownProvider:
            registered_provider = None
        if registered_provider is not None and not is_enabled_entry(registered_provider):
            error = ProviderDisabled(provider, "request", registered_provider.display_name)
            emit(
                "request.create_failed",
                principal.actor,
                principal.actor_type,
                provider=provider,
                details={
                    "code": error.code,
                    "message": str(error),
                    "account_id": account,
                    "role": role,
                    "source": "mcp",
                },
            )
            raise ToolError(str(error))

        if not justification or not justification.strip():
            raise ToolError(
                "justification is required and must not be blank -- it is shown to "
                "the human approver. Describe the specific reason for the access."
            )

        if duration_hours is not None and (
            isinstance(duration_hours, bool) or not isinstance(duration_hours, int) or duration_hours < 1
        ):
            raise ToolError(
                "duration_hours must be a whole number of hours, at least 1. "
                "Omit it to get the role's default duration."
            )

        idempotency_token = _idempotency_token(principal, provider, account, role, justification.strip())

        try:
            created = create_request(
                requester_email=principal.email,  # the key's owner, never a caller argument
                provider=provider,
                account_id=account,
                role=role,
                justification=justification.strip(),
                source="mcp",
                idempotency_token=idempotency_token,
                client=get_slack_client(),
                actor=principal.actor,
                actor_type=principal.actor_type,
                requested_duration_hours=duration_hours,
            )
        except CoreError as error:
            # A failed mutation still audits the attempt (spec section 7),
            # mirroring src/api/routers/write_requests.py's failure path
            # exactly: emit() takes action/actor/actor_type positionally.
            emit(
                "request.create_failed",
                principal.actor,
                principal.actor_type,
                provider=provider,
                details={
                    "code": error.code,
                    "message": str(error),
                    "account_id": account,
                    "role": role,
                    "source": "mcp",
                },
            )
            raise ToolError(f"Could not create the request: {error}") from error
        except Exception as error:
            # create_request can escape with a bare (non-CoreError) exception
            # from deep inside the delivery machinery -- e.g.
            # submission_delivery.py's `raise RuntimeError("submission outbox
            # is not ready")` when a previously-rejected record is reconciled
            # onto. That is not a CoreError, so it is NOT caught above; without
            # this clause it would propagate past this tool as an unhandled,
            # unaudited 500-equivalent instead of the structured ToolError
            # every other failure path produces. Audited the same way as a
            # CoreError (spec section 7: a failed mutation still audits the
            # attempt), but the message shown to the caller is a fixed,
            # generic string -- unlike a CoreError's ``str(error)``, an
            # arbitrary exception's text is not vetted as caller-safe and must
            # not be echoed back (no stack traces, internal state, or
            # implementation details leaked through a tool result).
            logger.error(
                "request_access: create_request raised an unexpected %s",
                type(error).__name__,
                exc_info=True,
            )
            emit(
                "request.create_failed",
                principal.actor,
                principal.actor_type,
                provider=provider,
                details={
                    "code": "internal_error",
                    "message": type(error).__name__,
                    "account_id": account,
                    "role": role,
                    "source": "mcp",
                },
            )
            raise ToolError(
                "Could not create the request due to an internal error. "
                "Try again, or contact an administrator if this persists."
            ) from error

        # request.created is emitted exactly once, inside
        # core.requests.resume_submission (reached via create_request above) --
        # NOT here. See the module docstring: emitting a second row here would
        # duplicate the audit trail for this request_id under a different
        # actor_type.
        return {
            "request_id": created.request_id,
            "status": created.status,
            "provider": created.cloud_provider,
            "account": created.account_id,
            "role": created.permission,
            "requester": principal.email,
        }

    @server.tool()
    def get_request_status(request_id: str) -> RequestStatusResult:
        """Look up the status of one access request by its request_id.

        Non-admin API keys may only look up a request whose requester is the
        key's own owner_email -- looking up someone else's request_id fails
        with the same error as a nonexistent one, so this tool cannot be used
        to discover which request_ids exist for other people. A key with the
        approvals:write scope (an admin key) may look up any request.

        Args:
            request_id: The request_id returned by request_access, e.g. "req-abc".

        Returns:
            A dict with request_id, status, provider, account, role, requester,
            created_at, justification, denial_reason, requested_duration_hours, and
            approved_duration_hours (both may be null if no duration was
            requested or decided).

        Example:
            get_request_status(request_id="req-abc")
            -> {"request_id": "req-abc", "status": "granted", ...}
        """
        principal = _require_scope_for_tool("requests:read", "get_request_status")

        try:
            request = get_grant(request_id)
        except NotFound:
            # Identical message to the ownership-denied branch below -- see
            # _REQUEST_NOT_FOUND_MESSAGE's own comment: a distinguishable
            # response here would let a caller enumerate which request_ids
            # exist even without being able to read their contents.
            raise ToolError(_REQUEST_NOT_FOUND_MESSAGE)

        if not principal.is_admin:
            # Mirrors src/api/routers/requests.py::get_request's ownership
            # gate exactly: strip().casefold() both sides, deny if EITHER is
            # blank (a principal or record with no usable email is scoped to
            # nothing, never to "everything").
            caller = _normalize_email(principal.email)
            owner = _normalize_email(request.user_email)
            if not caller or not owner or caller != owner:
                raise ToolError(_REQUEST_NOT_FOUND_MESSAGE)

        # Agent-access logical-expiry read-repair (Task 11, spec §3.3):
        # reads enforce logical expiry the same way owner_decision's own
        # click-time check already does. Deliberately placed AFTER the
        # ownership check above, never before -- moving it earlier would let
        # a non-owner trigger a real state transition on someone else's
        # request just by guessing its id, a write oracle stacked on top of
        # the enumeration oracle _REQUEST_NOT_FOUND_MESSAGE exists to close.
        # This does not change get_request_status's CONTRACT (no new
        # parameter, no new required result field) -- only its behavior for
        # a stale agent_session row, per spec D10's framing of what "frozen
        # contract" covers.
        #
        # This repair is a COURTESY on top of an already-successful read: the
        # row was already found and the caller already proved ownership, so a
        # failure in the WRITE half (a DynamoDB ConditionExpression call
        # raising a raw botocore ClientError, a transient AWS blip, etc.) must
        # never fail the read itself or leak unvetted exception text back to
        # the caller -- the same "never let a courtesy write fail the caller,
        # never echo raw exception text" convention mcp_agent_tools.py's
        # DM-send-failure handling already follows. Falls through and answers
        # with the UN-repaired row on a write failure; the row is still
        # accurate as of the read, just not self-healed this time -- a later
        # read/click can still repair it.
        #
        # The try/except therefore guards ONLY timeout_owner_confirmation
        # (the write) -- NOT the re-read that follows a successful write. A
        # re-read that raises NotFound means the row is genuinely gone (a
        # real, truthful outcome, not a transient hiccup); swallowing it
        # inside the same blanket except would silently return the STALE
        # pre-repair object -- e.g. reporting "pending_owner_confirmation"
        # for a row that was JUST transitioned out of that status and then
        # deleted/became unreadable, which is worse than surfacing the
        # standard not-found error honestly. So NotFound from the re-read
        # propagates past this whole block to the existing top-level
        # `except NotFound: raise ToolError(_REQUEST_NOT_FOUND_MESSAGE)`
        # handling (the SAME structured not-found error every other request
        # of this tool already gets), while any OTHER re-read exception still
        # falls back to the pre-repair row (read availability preserved --
        # the repair attempt is not allowed to make an otherwise-successful
        # read less reliable than it was before this feature existed).
        # A row already timed out goes through too: the same call releases a
        # confirmation slot the earlier transition may have left behind.
        if getattr(request, "grant_kind", None) == "agent_session" and (
            request.status == "owner_confirmation_timeout" or is_owner_confirmation_expired(request)
        ):
            repaired = False
            try:
                repaired = timeout_owner_confirmation(request.request_id)
            except Exception:
                logger.warning(
                    "get_request_status: agent logical-expiry read-repair "
                    "write failed (request_id=%s) -- answering with the "
                    "un-repaired row",
                    request_id,
                    exc_info=True,
                )
            if repaired:
                try:
                    request = get_grant(request_id)
                except NotFound:
                    # Genuinely gone -- surface the tool's standard,
                    # non-enumerating not-found error, not a stale row.
                    raise ToolError(_REQUEST_NOT_FOUND_MESSAGE)
                except Exception:
                    logger.warning(
                        "get_request_status: post-repair re-read failed "
                        "(request_id=%s) -- answering with the pre-repair row",
                        request_id,
                        exc_info=True,
                    )

        return {
            "request_id": request.request_id,
            "status": request.status,
            "provider": request.cloud_provider,
            "account": request.account_id,
            "role": request.permission,
            "requester": request.user_email,
            "created_at": request.created_at,
            "justification": request.justification,
            "denial_reason": getattr(request, "denial_reason", None),
            # Both, so a capped requester sees 12 -> 4. A model shown only the
            # granted figure cannot tell the platform shortened the grant and
            # will report the wrong expiry to its user.
            "requested_duration_hours": request.requested_duration_hours,
            "approved_duration_hours": request.approved_duration_hours,
        }

    @server.tool()
    def list_my_access() -> ListMyAccessResult:
        """List the current API key owner's own active (still-live) grants.

        "My" always means the key's owner_email -- there is no argument to
        name a different person, so this tool cannot be used to look up
        someone else's access. Returns the COMPLETE set of active grants for
        that owner, draining every internal page internally; a caller never
        needs to paginate this tool itself.

        Returns:
            A dict with grants (a list of {request_id, provider, account,
            role, granted_at, expires_at}) and count.

        Example:
            list_my_access()
            -> {"grants": [{"request_id": "req-abc", "provider": "aws", ...}],
                "count": 1}
        """
        principal = _require_scope_for_tool("requests:read", "list_my_access")

        # core.grants.list_active_grants treats a FALSY requester_scope as "no
        # filter at all" (`wanted_scope = requester_scope.lower() if
        # requester_scope else None`), which would return EVERY active grant
        # in the table, not this key owner's own. src/api/routers/grants.py
        # guards the identical hazard for the exact same reason (see its own
        # comment on this). A principal that normalizes to nothing must see
        # nothing, not everything -- so this is checked, and answered without
        # ever calling core, before the drain loop below.
        #
        # `requester_scope` (not `requester_filter`): this tool has no
        # concept of an admin-only substring narrowing, only "this key
        # owner's own grants" -- the EXACT-match authorization parameter is
        # the only one that applies here. See the security invariant in
        # core.grants.list_active_grants's docstring.
        scope_email = _normalize_email(principal.email)
        if not scope_email:
            return {"grants": [], "count": 0}

        # list_active_grants returns (grants, cursor) -- a SHORT page is not
        # proof the listing is exhausted, only a None cursor is (see that
        # function's own docstring, and src/api/routers/grants.py, which
        # exposes the same cursor to its OWN caller as next_token rather than
        # draining it). This tool's contract has no pagination parameter, so
        # returning after one page would silently truncate an owner's own
        # grant list -- the exact "empty/short page is not the end" data-loss
        # shape src/api/routers/accounts.py's module docstring already rules
        # against for the picker endpoints. Draining here, bounded by
        # _MAX_GRANT_DRAIN_PAGES so a pathological cursor loop cannot hang a
        # tool call forever.
        all_grants = []
        start_key = None
        for _ in range(_MAX_GRANT_DRAIN_PAGES):
            page, start_key = list_active_grants(requester_scope=scope_email, start_key=start_key)
            all_grants.extend(page)
            if start_key is None:
                break
        else:
            logger.warning(
                "list_my_access: stopped draining list_active_grants after "
                "%d pages for %s -- results may be incomplete",
                _MAX_GRANT_DRAIN_PAGES,
                principal.actor,
            )

        return {
            "grants": [
                {
                    "request_id": grant.request_id,
                    "provider": grant.cloud_provider,
                    "account": grant.account_id,
                    "role": grant.permission,
                    "granted_at": grant.granted_at,
                    "expires_at": grant.expires_at,
                }
                for grant in all_grants
            ],
            "count": len(all_grants),
        }

    @server.tool()
    def list_accounts(provider: str) -> ListAccountsResult:
        """List accounts for a cloud provider, for use as request_access's
        account argument.

        Only accounts with a usable role catalog are listed -- an account
        with no available_roles cannot have a request submitted against it
        (the same gate the Slack account picker and GET /v1/accounts apply),
        so it would be a dead end if offered here.

        Args:
            provider: Cloud platform. One of "aws", "aws-gov", "tencent", "alicloud", "oci", "gcp".
                For Azure, use the tenant’s provider ID "azure-primary", "azure-dev", or "azure-research".

        Returns:
            A dict with accounts (a list of {account_id, account_name}) and count.

        Example:
            list_accounts(provider="aws")
            -> {"accounts": [{"account_id": "123456789012", "account_name": "prod"}],
                "count": 1}
        """
        _require_scope_for_tool("requests:read", "list_accounts")
        validated_provider = _validated_provider(provider)

        items: list[AccountEntry] = []
        for account in get_accounts_by_provider(validated_provider):
            account_id = account.get("account_id")
            if not isinstance(account_id, str) or not account_id:
                logger.warning("list_accounts: skipping account row without an account_id")
                continue
            if not _has_usable_role_catalog(account):
                continue
            items.append(
                {
                    "account_id": account_id,
                    "account_name": resolve_account_name(account, account_id),
                }
            )
        items.sort(key=lambda a: a["account_name"].casefold())

        return {"accounts": items, "count": len(items)}

    @server.tool()
    def list_roles(provider: str) -> ListRolesResult:
        """List the role catalog for a cloud provider, for use as
        request_access's role argument.

        Roles are the de-duplicated union of available_roles[].name across
        that provider's accounts -- the same catalog the Slack role picker
        and GET /v1/roles read, so a role returned here is never one
        request_access would reject as "not offered for this account" purely
        because it does not exist anywhere for the provider (a role can still
        be rejected for a SPECIFIC account that does not offer it).

        A role the caller's group policy would refuse on every account that
        offers it is omitted -- picker filtering only, never the boundary:
        request_access still re-checks eligibility at submit time regardless
        of what this tool returns.

        Args:
            provider: Cloud platform. One of "aws", "aws-gov", "tencent", "alicloud", "oci", "gcp".
                For Azure, use the tenant’s provider ID "azure-primary", "azure-dev", or "azure-research".

        Returns:
            A dict with roles (a sorted list of role names) and count.

        Example:
            list_roles(provider="aws")
            -> {"roles": ["AdministratorAccess", "ReadOnlyAccess"], "count": 2}
        """
        principal = _require_scope_for_tool("requests:read", "list_roles")
        validated_provider = _validated_provider(provider)

        # name -> the account_id "buckets" that offer it, where a bucket is
        # either a real account_id or None (an account with no usable id --
        # see get_accounts_by_provider callers elsewhere in this module for
        # why that shape is real, not hypothetical). Needed (not just the
        # deduped union) because this tool is provider-WIDE with no
        # `account=` param for the caller to narrow with -- unlike
        # GET /v1/roles, which can evaluate the global policy only and leave
        # exact filtering to a caller-supplied account. Here the only reading
        # that cannot show a role the caller could never request on ANY
        # account is per-account: evaluate eligibility against each account
        # that offers the role and union the survivors. Evaluating once with
        # account_id=None (accountless resolution) would miss a role that has
        # no accountless-matching rule but is denied by an account-scoped rule
        # on every account offering it -- the accountless branch only ever
        # sees accounts==["*"] rules, so the account-scoped deny would never
        # be consulted and the role would look un-ruled (and be shown) even
        # though the caller cannot request it anywhere. An id-less account's
        # roles go in the None bucket and are evaluated accountless -- exactly
        # GET /v1/roles' no-`account=` default, so an id-less account never
        # silently drops a role from the catalog.
        names_by_account: dict[str, set[Optional[str]]] = {}
        for account in get_accounts_by_provider(validated_provider):
            account_id = account.get("account_id")
            bucket = account_id if isinstance(account_id, str) and account_id else None
            roles = account.get("available_roles")
            if not isinstance(roles, list):
                continue
            for role in roles:
                if not isinstance(role, dict):
                    continue
                name = role.get("name")
                if isinstance(name, str) and name:
                    names_by_account.setdefault(name, set()).add(bucket)

        # Picker filtering only -- see the module/tool docstrings. This calls
        # the ONE eligibility helper and acts on its output; it never resolves
        # a policy itself. `principal.email` is present by construction for
        # every authenticated caller (an API key's owner_email), but an
        # unresolvable/blank one is handled fail-closed INSIDE
        # eligible_permissions -- it is never special-cased here.
        #
        # Evaluated per-account (or per id-less bucket) and unioned rather
        # than once per role: a role surviving on ANY account/bucket it is
        # offered on is genuinely requestable, so it belongs in this
        # provider-wide catalog (see the comment above names_by_account for
        # why global-only would under-hide). The pending set means a role is
        # dropped from further consideration as soon as one account admits
        # it.
        #
        # This tool is provider-WIDE with no `account=` for the caller to
        # narrow with (unlike the REST sibling), so the loop below runs
        # eligible_permissions once per distinct account/bucket -- up to one
        # per account synced for the provider (292 for aws as of writing).
        # `load_ruleset_snapshot` reads the ordered-ruleset document ONCE up
        # front, and the snapshot also caches the requester's group ids and
        # the live SCIM group set across every account in this loop, so the
        # whole provider-wide catalog costs one document read, one (cached)
        # SCIM-user read, and one (cached) SCIM-groups read -- not one of each
        # per account.
        snapshot = load_ruleset_snapshot()
        pending = dict(names_by_account)
        survivors: set[str] = set()
        for account_id in {aid for aids in names_by_account.values() for aid in aids}:
            if not pending:
                break
            candidates = sorted(name for name, aids in pending.items() if account_id in aids)
            if not candidates:
                continue
            for name in eligible_permissions(
                principal.email, validated_provider, account_id, candidates, snapshot=snapshot
            ):
                survivors.add(name)
                pending.pop(name, None)

        sorted_names = sorted(survivors, key=str.casefold)
        return {"roles": sorted_names, "count": len(sorted_names)}

    @server.tool()
    def approve_request(request_id: str) -> ApproveRequestResult:
        """Approve a pending access request, granting REAL, time-limited
        production cloud access to the requester. This is not a simulation --
        approving immediately provisions live access in the target cloud
        account for the duration configured for that role.

        Do NOT use this tool to self-approve a request without explicit human
        intent behind the call. This tool grants access on behalf of the API
        key's owner as the approver of record; it must only be invoked when a
        human has actually decided to approve the specific request_id given,
        never automatically or speculatively.

        Args:
            request_id: The request_id to approve, e.g. "req-abc". Look it up
                first with get_request_status if you are unsure of its
                current status -- approving a request that is not pending
                fails.

        Returns:
            A dict with request_id, status ("approved"), and approver (the
            key owner's email, recorded as the approver of record).

        Example:
            approve_request(request_id="req-abc")
            -> {"request_id": "req-abc", "status": "approved",
                "approver": "admin@acme.example"}
        """
        principal = _require_scope_for_tool("approvals:write", "approve_request")
        _refuse_agent_context(principal, "approve_request")
        _refuse_self_decision(principal, request_id)

        try:
            # approver_id=principal.email is the STORED/displayed approver of
            # record (see the docstring above and "approver" in the return
            # value) -- unchanged. actor=principal.actor (the key_id) is a
            # SEPARATE identity that overrides only the request.approved /
            # grant.created AUDIT rows core emits, so two keys owned by the
            # same person stay distinguishable there (Task 5).
            client = get_slack_client()
            request = approve_for_actor(
                request_id=request_id,
                approver_id=principal.email,
                client=client,
                source="mcp",
                actor_type=principal.actor_type,
                actor=principal.actor,
                presenter=stored_copies_presenter(client),
            )
        except CoreError as error:
            # approve_for_actor raises but does not audit its own failures --
            # unlike the success path (request.approved, emitted from inside
            # core.approvals' approve()), a failed attempt is audited HERE,
            # mirroring src/api/routers/admin_actions.py's _audit_failure and
            # Task 10's request.create_failed pattern exactly.
            emit(
                "request.approve_failed",
                principal.actor,
                principal.actor_type,
                request_id=request_id,
                details={"code": error.code, "message": str(error), "source": "mcp"},
            )
            raise ToolError(f"Could not approve the request: {error}") from error
        except Exception as error:
            # approve_for_actor's underlying approve() drives real Slack
            # calls and cloud provisioning; a non-CoreError (SlackApiError, a
            # botocore ClientError, or get_slack_client() itself raising) can
            # escape from deep inside that machinery. Same shape as
            # request_access's identical clause: without this, it would
            # propagate as an unhandled, unaudited 500-equivalent instead of
            # the structured ToolError every other failure path produces, and
            # the caller-facing message must stay generic (the raw exception
            # text is not vetted as safe to echo back).
            logger.error(
                "approve_request: approve_for_actor raised an unexpected %s",
                type(error).__name__,
                exc_info=True,
            )
            emit(
                "request.approve_failed",
                principal.actor,
                principal.actor_type,
                request_id=request_id,
                details={
                    "code": "internal_error",
                    "message": type(error).__name__,
                    "source": "mcp",
                },
            )
            raise ToolError(
                "Could not approve the request due to an internal error. "
                "Try again, or contact an administrator if this persists."
            ) from error

        # request.approved is emitted by core (approve() -> its own audit
        # emitter), NOT here -- emitting a second row here would double-audit
        # the same request_id, the same defect the phase-4 fix removed.
        return {
            "request_id": request.request_id,
            "status": request.status,
            "approver": principal.email,
        }

    @server.tool()
    def deny_request(request_id: str, reason: str) -> DenyRequestResult:
        """Deny a pending access request, permanently blocking the real,
        production access that approve_request would otherwise grant. The
        reason is shown to the requester in their notification, so it must be
        specific.

        Do NOT use this tool to deny (or self-approve via approve_request
        instead) a request without explicit human intent behind the call --
        this records the API key's owner as the approver (denier) of record
        for a real decision, not a simulated one, and must only be invoked
        when a human has actually decided to deny the specific request_id
        given.

        Args:
            request_id: The request_id to deny, e.g. "req-abc".
            reason: A specific, human-readable reason for the denial. Required,
                must be non-blank, and at most 2000 characters -- it is shown
                to the requester, so "policy violation: role not approved for
                this account" is useful and "no" is not.

        Returns:
            A dict with request_id, status ("denied"), approver (the key
            owner's email), and reason.

        Example:
            deny_request(request_id="req-abc", reason="role not approved for this account")
            -> {"request_id": "req-abc", "status": "denied",
                "approver": "admin@acme.example",
                "reason": "role not approved for this account"}
        """
        principal = _require_scope_for_tool("approvals:write", "deny_request")
        _refuse_agent_context(principal, "deny_request")
        # Immediately after the scope check, matching approve_request exactly.
        # Both surfaces must answer the same question in the same order: with
        # this below the reason validation, a self-denier with a blank or
        # over-long reason was told about the reason and never learned that it
        # was their OWN request they may not decide.
        _refuse_self_decision(principal, request_id)

        # deny_for_actor's blank/oversize-reason guard lives inside the
        # wrapped deny() engine and raises a bare ValueError there -- NOT a
        # CoreError -- deliberately uncaught by deny_for_actor (see its own
        # docstring: "the caller validates the reason before reaching core").
        # So blank reason is rejected HERE, before core, exactly like
        # request_access validates justification before create_request.
        stripped_reason = reason.strip() if isinstance(reason, str) else ""
        if not stripped_reason:
            raise ToolError(
                "reason is required and must not be blank -- it is shown to "
                "the requester. Describe the specific reason for the denial."
            )
        # Same bound core's deny() engine enforces (DENIAL_REASON_MAX_LENGTH,
        # imported from src.core.approvals exactly like admin_actions.py's
        # DenyBody validator does). deny_for_actor does NOT catch this --
        # deny()'s own guard raises a bare ValueError for an oversize reason,
        # which is deliberately not caught by deny_for_actor (its docstring:
        # "the caller validates the reason before reaching core"). Without
        # this check here, an oversize reason would propagate as an
        # unhandled ValueError instead of a structured ToolError.
        if len(stripped_reason) > DENIAL_REASON_MAX_LENGTH:
            raise ToolError(f"reason must be at most {DENIAL_REASON_MAX_LENGTH} characters.")

        try:
            # Same actor/approver_id split as approve_request above:
            # approver_id stays the owner email (displayed), actor=
            # principal.actor (the key_id) overrides only the request.denied
            # audit row.
            client = get_slack_client()
            request = deny_for_actor(
                request_id=request_id,
                approver_id=principal.email,
                reason=stripped_reason,
                client=client,
                source="mcp",
                actor_type=principal.actor_type,
                actor=principal.actor,
                presenter=stored_copies_presenter(client),
            )
        except CoreError as error:
            emit(
                "request.deny_failed",
                principal.actor,
                principal.actor_type,
                request_id=request_id,
                details={
                    "code": error.code,
                    "message": str(error),
                    "source": "mcp",
                    "reason": stripped_reason,
                },
            )
            raise ToolError(f"Could not deny the request: {error}") from error
        except Exception as error:
            # Same rationale as approve_request's identical clause: deny()
            # drives real Slack notifications, and a non-CoreError can escape
            # from deep inside that machinery. Audited and given a generic
            # caller-facing message the same way.
            logger.error(
                "deny_request: deny_for_actor raised an unexpected %s",
                type(error).__name__,
                exc_info=True,
            )
            emit(
                "request.deny_failed",
                principal.actor,
                principal.actor_type,
                request_id=request_id,
                details={
                    "code": "internal_error",
                    "message": type(error).__name__,
                    "source": "mcp",
                    "reason": stripped_reason,
                },
            )
            raise ToolError(
                "Could not deny the request due to an internal error. "
                "Try again, or contact an administrator if this persists."
            ) from error

        # request.denied is emitted by core (deny() -> its own audit
        # emitter), NOT here -- see approve_request's identical note above.
        return {
            "request_id": request.request_id,
            "status": request.status,
            "approver": principal.email,
            "reason": stripped_reason,
        }

    _register_github_stubs(server)
