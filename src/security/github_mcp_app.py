"""The trusted boundary's own GitHub-only MCP server, and the interception that routes to it.

WHY THE BOUNDARY SERVES THESE SIX TOOLS. A GitHub request writes authority state, which only the
boundary process may do; the API Lambda holds no GitHub grant and keeps only stub tool definitions that
refuse. So ``handle_web_request`` intercepts a ``tools/call`` for one of the six GitHub tool names
from an AUTHENTICATED human credential and passes it to a GitHub-only ``MCPServer`` built from the same
SDK, so the protocol envelope (JSON-RPC ids, ``isError``, ``structuredContent``, protocol-version
handling) is the SDK's, never hand-built.

INTERCEPTION IS NOT BEHIND THE MCP FLAG. Every GitHub ``tools/call`` from a human credential is served
here whatever the flag says; the flag gate runs INSIDE the tool and answers
``github_mcp_requests_disabled``. Were it the other way, a person's call before the flip would fall
through to the API stub, which logs ERROR for a call it should never see.

GATE ORDER INSIDE EVERY TOOL: person rule first (``github_requires_person``), then the flag. A caller
that is not a person learns nothing about the rollout state. The two team tools then check the team flag;
the request tools that only read do not, so stored team rows stay listed.

IMPORT DISCIPLINE (pinned by tests/security/test_github_mcp_interception.py):

* The mcp SDK is imported lazily, inside functions, so a Slack ack never pays for it.
* This module never imports ``src.api.mcp_server``; the shared transport pieces live in
  ``src.core.mcp_transport`` (stdlib only at module level).
* Tool bodies reach the boundary's services through ``CURRENT_MCP_IDENTITY`` and the
  ``TOOL_IMPLEMENTATIONS`` registry, never by importing ``src.app_identity_boundary`` (no cycle).
"""

from __future__ import annotations

import functools
import json
import logging
from collections.abc import Callable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Optional

from src.core import github_mcp_contract as contract
from src.core import mcp_transport

if TYPE_CHECKING:
    from mcp.server.mcpserver import MCPServer

    from src.security.web_ingress import WebIdentity

logger = logging.getLogger(__name__)

#: The largest body the interception will parse. A larger one is forwarded, where the API's own limits
#: and its stub (which refuses an API key and logs an OAuth person) decide.
MAX_PEEK_BYTES = 65_536

#: The authenticated identity of the call being served. Set by ``serve_github_mcp_call`` for the
#: duration of one call; the tool bodies read it and never accept an identity from their arguments.
CURRENT_MCP_IDENTITY: ContextVar[Optional["WebIdentity"]] = ContextVar("current_github_mcp_identity", default=None)


def _teams_off() -> bool:
    return False


def _no_team_list():
    raise LookupError("no team list is wired")


def _nothing_held(_github_user_id: str) -> Mapping[str, Any]:
    return {}


@dataclass(frozen=True)
class McpServices:
    """What the boundary hands the tool bodies (ruling A19), as LAZY callables.

    Nothing is built when the dataclass is: a flag-off or non-person call runs the gates and never
    touches a store, a deps bundle or a Slack gateway. This module never imports
    ``src.app_identity_boundary``; the boundary builds this object and passes it in.
    """

    #: ``(deadline) -> EmailSubmitServices``: the email-surface submit wiring (builds its own deps).
    submit_services: Callable[[Any], Any]
    #: ``() -> dict``: the email-surface stores (``email_surface_client_config()`` clients).
    surface_stores: Callable[[], Mapping[str, Any]]
    #: Whether MCP clients may use the GitHub tools (fresh per call).
    mcp_requests_enabled: Callable[[], bool]
    #: Whether a team request may be offered and created (fresh per call). The three team fields
    #: default to "no teams".
    team_requests_enabled: Callable[[], bool] = _teams_off
    #: ``() -> TeamSnapshot``: the published team list, on the email-surface clients.
    read_teams: Callable[[], Any] = _no_team_list
    #: ``(github_user_id) -> {team_id: end}``: the person's open temporary memberships.
    held_temporary_ends: Callable[[str], Mapping[str, Any]] = _nothing_held


#: The boundary services of the call being served; set and reset beside ``CURRENT_MCP_IDENTITY``.
CURRENT_MCP_SERVICES: ContextVar[Optional[McpServices]] = ContextVar("current_github_mcp_services", default=None)

DISABLED_MESSAGE = "github_mcp_requests_disabled: GitHub access requests over MCP are not enabled."

#: tool name -> ``(identity, services, arguments) -> result``. Filled by the submit/list tool bodies; a gated call
#: for a tool with no entry answers ``github_mcp_unavailable``. Looked up per call so tests can
#: substitute a body.
ToolImplementation = Callable[["WebIdentity", McpServices, Mapping[str, Any]], Mapping[str, Any]]
TOOL_IMPLEMENTATIONS: dict[str, ToolImplementation] = {}


def is_github_tool_call(method: str, path: str, body: bytes) -> bool:
    """Whether this request is a single JSON-RPC ``tools/call`` for one of the six GitHub tools.

    False for anything else, including a batch array, invalid JSON, an oversize body and any other
    method or path: those are forwarded unchanged. The caller must already have authenticated the
    credential; this looks at the shape only.
    """
    # EXACTLY the path the API's /mcp mount answers without a redirect. ``/mcp/`` is forwarded
    # unchanged (the API 307s it, as before), never intercepted.
    if method.upper() != "POST" or path != mcp_transport.MCP_MOUNT_PATH:
        return False
    if not body or len(body) > MAX_PEEK_BYTES:
        return False
    try:
        payload = json.loads(body)
    except (ValueError, RecursionError):  # deep nesting raises RecursionError; the API answers it
        return False
    if not isinstance(payload, dict) or payload.get("method") != "tools/call":
        return False
    params = payload.get("params")
    if not isinstance(params, dict):
        return False
    name = params.get("name")
    return isinstance(name, str) and name in contract.TOOL_NAMES


REQUEST_BUDGET_SECONDS = 12.0
MAX_REPOSITORIES = 200
MAX_TEAMS = 200
MAX_JUSTIFICATION_CHARS = 1000
ALREADY_DECIDED_HINT = "This request was already decided. Change the justification to submit a new request."
NOT_FOUND_MESSAGE = "not_found: Request not found"
#: One text for no match and for more than one, naming no team.
TEAM_NOT_IDENTIFIED_MESSAGE = "That team could not be identified. Use an id or slug from list_github_teams."

#: Statuses where a replayed request is still moving; any other status means it was decided.
#: ``unconfirmed`` is non-terminal (a grant whose outcome is not yet known), so it counts as moving.
_IN_FLIGHT_STATUSES = frozenset({"awaiting_submit", "awaiting_approval", "approved_dispatching", "unconfirmed"})

_BUSY_MESSAGE = "github_busy: GitHub requests could not be handled right now. Try again."
_INVALID_PREFIX = "invalid_request: "


def _fail(code: str, message: str):
    """The only way a body fails: a code-authored message, never exception text."""
    return _tool_error(f"{code}: {message}")


def _invalid(message: str):
    return _tool_error(_INVALID_PREFIX + message)


def _guarded(body: ToolImplementation) -> ToolImplementation:
    """An unexpected exception answers ``github_busy`` and logs its class only (never caller text)."""

    def run(identity, services, arguments):
        from mcp.server.mcpserver.exceptions import ToolError

        try:
            return body(identity, services, arguments)
        except ToolError:
            raise
        except LookupError as error:
            from src.github_jit.catalog import SnapshotNotPublished

            if not isinstance(error, SnapshotNotPublished):
                logger.warning("github_mcp.tool_failed tool_body=%s exception_class=LookupError", body.__name__)
                raise _tool_error(_BUSY_MESSAGE) from None
            logger.warning("github_mcp.catalog_not_published tool_body=%s", body.__name__)
            raise _fail("github_catalog_unavailable", _catalog_message()) from None
        except Exception as error:  # noqa: BLE001 -- the envelope, never exception text
            logger.warning(
                "github_mcp.tool_failed tool_body=%s exception_class=%s", body.__name__, type(error).__name__
            )
            raise _tool_error(_BUSY_MESSAGE) from None

    run.__name__ = body.__name__
    return run


def _new_deadline():
    from src.security.deadline import Deadline

    return Deadline.start(budget_seconds=REQUEST_BUDGET_SECONDS)


def _allowed_organizations(submit, deps) -> tuple:
    organizations = tuple(deps.organizations.organizations)
    return organizations if submit.non_primary_orgs_allowed(deps) else organizations[:1]


def _read_snapshot_or_none(deps, organization, *, primary: bool):
    """One organization's published catalog. An unpublished NON-primary org contributes nothing; any
    other failure to read is ``github_catalog_unavailable``."""
    from src.handlers import github_jit

    try:
        return deps.read_catalog(organization_id=organization.organization_id)
    except LookupError as error:
        if not primary and github_jit.is_catalog_not_published(error):
            logger.warning("github_mcp.catalog_unavailable organization=%s", organization.organization_id)
            return None
        logger.warning("github_mcp.catalog_unavailable organization=%s", organization.organization_id)
        raise _fail("github_catalog_unavailable", _catalog_message()) from None


def _catalog_message() -> str:
    from src.security.github_email_submit import _MESSAGES, CATALOG_UNAVAILABLE

    return _MESSAGES[CATALOG_UNAVAILABLE]


def resolve_repository(ref: str, *, deps: Any, allow_non_primary: bool) -> tuple[str, Any]:
    """``(organization_id, catalog record)`` for a numeric repository id or ``owner/name``.

    Case-insensitive on both parts of ``owner/name``. Looks only in configured organizations, and only
    in the primary one unless ``allow_non_primary``. Raises ``LookupError("github_organization_unknown")``
    for an owner that is not configured, and ``LookupError("github_repository_unavailable")`` for a
    repository that is not in the catalog or is archived or unwritable.
    """
    ref = ref.strip()
    organizations = tuple(deps.organizations.organizations)
    if not allow_non_primary:
        organizations = organizations[:1]

    if ref.isascii() and ref.isdigit():
        for organization in organizations:
            record = deps.repository_record(organization_id=organization.organization_id, repository_id=ref)
            if record is not None:
                return _requestable(organization.organization_id, record)
        raise LookupError("github_repository_unavailable")

    owner, separator, name = ref.partition("/")
    if not separator or not owner or not name or "/" in name:
        raise LookupError("github_repository_unavailable")
    matches = [o for o in organizations if o.login.casefold() == owner.casefold()]
    if not matches:
        raise LookupError("github_organization_unknown")
    organization = matches[0]
    snapshot = _read_snapshot_or_none(deps, organization, primary=organization is deps.organizations.primary)
    wanted = name.casefold()
    for record in snapshot.repositories if snapshot is not None else ():
        if record.name.casefold() == wanted:
            return _requestable(organization.organization_id, record)
    raise LookupError("github_repository_unavailable")


def _requestable(organization_id: str, record: Any) -> tuple[str, Any]:
    if record.archived or not record.writable:
        raise LookupError("github_repository_unavailable")
    return organization_id, record


def _list_repositories(identity, services: McpServices, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
    organization = arguments.get("organization")
    query = arguments.get("query")
    for value in (organization, query):
        if value is not None and not isinstance(value, str):
            raise _invalid("organization and query must be text.")
    submit = services.submit_services(_new_deadline())
    deps = submit.deps
    allowed = _allowed_organizations(submit, deps)
    if organization is not None and organization.strip():
        wanted = organization.strip().casefold()
        selected = tuple(o for o in allowed if wanted in (o.login.casefold(), o.organization_id))
        if not selected:
            from src.security import github_email_submit as email_core

            known = any(wanted in (o.login.casefold(), o.organization_id) for o in deps.organizations.organizations)
            code = email_core.ORGANIZATION_PAUSED if known else email_core.ORGANIZATION_UNKNOWN
            raise _fail(code, email_core._MESSAGES[code])
        allowed = selected
    needle = query.strip().casefold() if isinstance(query, str) else ""

    entries = []
    for position, org in enumerate(allowed):
        snapshot = _read_snapshot_or_none(deps, org, primary=org is deps.organizations.primary)
        if snapshot is None:
            continue
        for record in snapshot.repositories:
            if record.archived or not record.writable or (needle and needle not in record.name.casefold()):
                continue
            entries.append((position, record.name.casefold(), record, org))
    entries.sort(key=lambda item: item[:2])
    shown = entries[:MAX_REPOSITORIES]
    repositories = [
        {"repository_id": record.repository_id, "name": f"{org.login}/{record.name}", "organization": org.login}
        for _, _, record, org in shown
    ]
    return {"repositories": repositories, "count": len(repositories), "truncated": len(entries) > MAX_REPOSITORIES}


def _validated_request(arguments: Mapping[str, Any]) -> dict:
    from src.github_jit.models import ROLE_ORDER

    repository = arguments.get("repository")
    role = arguments.get("role")
    justification = arguments.get("justification")
    duration = arguments.get("duration_hours")
    if not isinstance(repository, str) or not repository.strip():
        raise _invalid("repository is required.")
    parts = repository.strip().split("/")
    if not (len(parts) == 1 and parts[0].isascii() and parts[0].isdigit()) and not (
        len(parts) == 2 and all(part.strip() for part in parts)
    ):
        raise _invalid("repository must be a numeric id or owner/name.")
    if not isinstance(role, str) or role.strip() not in ROLE_ORDER:
        raise _invalid("role must be one of: " + ", ".join(ROLE_ORDER) + ".")
    justification = _validated_justification(justification)
    if duration is not None and (isinstance(duration, bool) or not isinstance(duration, int) or duration < 1):
        raise _invalid("duration_hours must be a whole number of hours, at least 1.")
    return {
        "repository": repository.strip(),
        "role": role.strip(),
        "justification": justification,
        "duration_hours": duration,
    }


def _validated_justification(justification: Any) -> str:
    if not isinstance(justification, str) or not justification.strip():
        raise _invalid("justification is required.")
    if len(justification.strip()) > MAX_JUSTIFICATION_CHARS:
        raise _invalid(f"justification must be at most {MAX_JUSTIFICATION_CHARS} characters.")
    return justification.strip()


def _request_access(identity, services: McpServices, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
    import hashlib
    import json as json_module
    from datetime import UTC

    from src.security import github_email_submit as email_core

    request = _validated_request(arguments)
    deadline = _new_deadline()
    submit = services.submit_services(deadline)
    deps = submit.deps
    try:
        # Resolve across every configured organization; the submit core refuses a non-primary one while
        # the multi-org flag is off (github_organization_paused), so the refusal has one source.
        organization_id, record = resolve_repository(request["repository"], deps=deps, allow_non_primary=True)
    except LookupError as error:
        code = str(error)
        if code not in (email_core.REPOSITORY_UNAVAILABLE, email_core.ORGANIZATION_UNKNOWN):
            raise
        raise _fail(code, email_core._MESSAGES[code]) from None

    fields = {
        "organization_id": organization_id,
        "repository_id": record.repository_id,
        "role": request["role"],
        "justification": request["justification"],
        "requested_duration_hours": request["duration_hours"],
    }
    hour = submit.now().astimezone(UTC).strftime("%Y-%m-%dT%H")
    outcome = email_core.submit_email_request(
        email_core.EmailSubmitRequest(
            surface="mcp",
            email=identity.email,
            fields=fields,
            shown_subject=None,
            claim_key=email_core.mcp_claim_key(
                email=identity.email,
                organization_id=organization_id,
                repository_id=record.repository_id,
                role=request["role"],
                duration_hours=request["duration_hours"],
                justification=request["justification"],
                hour=hour,
            ),
            body_sha256=hashlib.sha256(json_module.dumps(fields, sort_keys=True).encode()).hexdigest(),
        ),
        surface_enabled=services.mcp_requests_enabled,
        services=submit,
    )
    if outcome.code not in (email_core.CREATED, email_core.REPLAYED):
        raise _fail(outcome.code, outcome.message)

    intent = outcome.record.intent
    result: dict[str, Any] = {
        "request_id": outcome.intent_id,
        "status": outcome.status,
        "organization": deps.organizations.login_for(intent.organization_id) or intent.organization_id,
        "repository": f"{deps.organizations.login_for(organization_id) or organization_id}/{record.name}",
        "role": intent.role,
        "github_login": outcome.github_login,
        "requested_duration_hours": intent.requested_duration_hours,
        "replayed": outcome.code == email_core.REPLAYED,
    }
    if result["replayed"] and outcome.status not in _IN_FLIGHT_STATUSES:
        result["hint"] = ALREADY_DECIDED_HINT
    return result


def _usable_teams(services: McpServices, submit):
    """The published team list; a missing, stale or read-only one is ``github_catalog_unavailable``."""
    from src.github_jit.team_models import TEAM_LIST_UNAVAILABLE
    from src.handlers import github_team
    from src.security import github_email_submit as email_core

    try:
        return github_team.read_usable_teams(services.read_teams, now=submit.now())
    except github_team.TeamListUnavailable as unavailable:
        logger.warning("github_mcp.team_list_unavailable cause=%s", unavailable.cause)
        raise _fail(email_core.CATALOG_UNAVAILABLE, TEAM_LIST_UNAVAILABLE) from None


def _list_teams(identity, services: McpServices, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
    """The teams this person may request: only those an access rule could open. Picker data:
    the submit checks everything again.
    """
    from src.core.provider_catalog import GITHUB_TEAM_RULE_PROVIDER
    from src.github_jit.policy import TEAM_ROLE
    from src.github_jit.team_policy import TEAM_ORGANIZATION_ID
    from src.handlers import github_jit, github_team
    from src.security import github_email_submit as email_core

    query = arguments.get("query")
    if query is not None and not isinstance(query, str):
        raise _invalid("query must be text.")
    submit = services.submit_services(_new_deadline())
    deps = submit.deps
    if TEAM_ORGANIZATION_ID not in deps.organizations:
        code = email_core.ORGANIZATION_UNKNOWN
        raise _fail(code, email_core._MESSAGES[code])
    if TEAM_ORGANIZATION_ID != deps.organizations.primary.organization_id and not submit.non_primary_orgs_allowed(deps):
        code = email_core.ORGANIZATION_PAUSED
        raise _fail(code, email_core._MESSAGES[code])
    snapshot = _usable_teams(services, submit)
    try:
        user_id = deps.resolve_identity(
            corporate_identity=identity.email, organization_id=TEAM_ORGANIZATION_ID, surface="mcp"
        ).github_user_id
    except github_jit.IdentityUnresolved as unresolved:
        logger.warning("github_mcp.identity_unresolved reason=%s", unresolved.reason)
        raise _fail(email_core.IDENTITY_UNRESOLVED, github_team.identity_message(unresolved.reason)) from None

    email = identity.email.strip()
    # Unreadable rules raise, and ``_guarded`` answers busy rather than listing everything.
    inputs = deps.load_inputs(role=TEAM_ROLE, requester_email=email, provider=GITHUB_TEAM_RULE_PROVIDER)
    held = services.held_temporary_ends(user_id)
    needle = query.strip().casefold() if query is not None else ""
    now = submit.now()
    config = github_team.jit_config()
    found = []
    opened = github_team.opened_by_rules(inputs, email=email)
    for team in github_team.offered_teams(
        snapshot, github_user_id=user_id, held=held, opened=opened, now=now, config=config
    ):
        if needle in team.facts.name.casefold():
            found.append({"team_id": str(team.facts.team_id), "name": team.facts.name, "slug": team.facts.slug})
    found.sort(key=lambda entry: (entry["name"].casefold(), entry["team_id"]))
    shown = found[:MAX_TEAMS]
    return {"teams": shown, "count": len(shown), "truncated": len(found) > MAX_TEAMS}


def _resolve_team(snapshot, ref: str) -> str:
    """The one visible team whose id, slug or exact name is ``ref``. No match and several are one refusal.

    A team that is not visible to the organization never matches, so it answers like a team that does not exist.
    """
    from src.github_jit.team_policy import is_visible

    matches = [
        team_id
        for team_id, team in snapshot.teams.items()
        if is_visible(team.facts) and ref in (str(team_id), team.facts.slug, team.facts.name)
    ]
    if len(matches) != 1:
        logger.info("github_mcp.team_not_identified matches=%s", len(matches))
        raise _fail("team_unavailable", TEAM_NOT_IDENTIFIED_MESSAGE)
    return str(matches[0])


def _validated_team_request(arguments: Mapping[str, Any]) -> dict:
    from src.security.web_github import TEAM_MAX_DURATION_HOURS

    team = arguments.get("team")
    duration = arguments.get("duration_hours")
    permanent = arguments.get("permanent")
    if not isinstance(team, str) or not team.strip():
        raise _invalid("team is required.")
    justification = _validated_justification(arguments.get("justification"))
    if permanent is not None and not isinstance(permanent, bool):
        raise _invalid("permanent must be true or false.")
    if permanent and duration is not None:
        raise _invalid("Pass duration_hours or permanent, not both.")
    if duration is not None and (type(duration) is not int or not 1 <= duration <= TEAM_MAX_DURATION_HOURS):
        raise _invalid(f"duration_hours must be a whole number from 1 to {TEAM_MAX_DURATION_HOURS}.")
    return {
        "team": team.strip(),
        "justification": justification,
        "duration_hours": duration,
        "permanent": bool(permanent),
    }


def _request_team_access(identity, services: McpServices, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
    import hashlib
    from datetime import UTC

    from src.github_jit.target_kinds import TEAM
    from src.github_jit.team_models import PERMANENT, TEMPORARY
    from src.github_jit.team_policy import TEAM_ORGANIZATION_ID
    from src.security import github_email_submit as email_core

    request = _validated_team_request(arguments)
    submit = services.submit_services(_new_deadline())
    deps = submit.deps
    snapshot = _usable_teams(services, submit)
    team_id = _resolve_team(snapshot, request["team"])

    fields = {
        "target_kind": TEAM,
        "organization_id": TEAM_ORGANIZATION_ID,
        "team_id": team_id,
        "grant_mode": PERMANENT if request["permanent"] else TEMPORARY,
        "justification": request["justification"],
        "requested_duration_hours": request["duration_hours"],
    }
    outcome = email_core.submit_email_request(
        email_core.EmailSubmitRequest(
            surface="mcp",
            email=identity.email,
            fields=fields,
            shown_subject=None,
            claim_key=email_core.mcp_team_claim_key(
                email=identity.email,
                organization_id=TEAM_ORGANIZATION_ID,
                team_id=team_id,
                grant_mode=fields["grant_mode"],
                duration_hours=request["duration_hours"],
                justification=request["justification"],
                hour=submit.now().astimezone(UTC).strftime("%Y-%m-%dT%H"),
            ),
            body_sha256=hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest(),
        ),
        surface_enabled=services.mcp_requests_enabled,
        services=submit,
    )
    if outcome.code not in (email_core.CREATED, email_core.REPLAYED):
        raise _fail(outcome.code, outcome.message)

    intent = outcome.record.intent
    result: dict[str, Any] = {
        "request_id": outcome.intent_id,
        "status": outcome.status,
        "organization": deps.organizations.login_for(intent.organization_id) or intent.organization_id,
        "team": snapshot.teams[int(team_id)].facts.name,
        "team_id": intent.team_id,
        "grant_mode": intent.grant_mode,
        "github_login": outcome.github_login,
        "requested_duration_hours": intent.requested_duration_hours,
        "replayed": outcome.code == email_core.REPLAYED,
    }
    if result["replayed"] and outcome.status not in _IN_FLIGHT_STATUSES:
        result["hint"] = ALREADY_DECIDED_HINT
    return result


def _team_name_reader(services: McpServices) -> Callable[[str], Optional[str]]:
    """Team names for listed entries. The list is read at most once, and not at all without a team row. A team
    that is not visible has no name here.
    """
    from src.github_jit.team_policy import is_visible

    @functools.cache
    def teams():
        try:
            return services.read_teams().teams
        except Exception as error:  # noqa: BLE001 -- the name is for display; the id stands in
            logger.warning("github_mcp.team_names_unreadable exception_class=%s", type(error).__name__)
            return {}

    def team_name(team_id: str) -> Optional[str]:
        team = teams().get(int(team_id))
        return team.facts.name if team is not None and is_visible(team.facts) else None

    return team_name


def _my_request_readers(submit):
    deps = submit.deps

    def repository_name(organization_id: str, repository_id: str):
        record = deps.repository_record(organization_id=organization_id, repository_id=repository_id)
        return getattr(record, "name", None)

    return deps, repository_name


def _list_my_requests(identity, services: McpServices, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
    import re

    from src.github_jit.org_config import OrganizationConfig
    from src.handlers import github_jit
    from src.security import github_my_requests as core

    limit = arguments.get("limit")
    if limit is None:
        limit = core.DEFAULT_LIMIT
    if isinstance(limit, bool) or not isinstance(limit, int) or not core.MIN_LIMIT <= limit <= core.MAX_LIMIT:
        raise _invalid(f"limit must be a whole number between {core.MIN_LIMIT} and {core.MAX_LIMIT}.")

    deadline = _new_deadline()
    submit = services.submit_services(deadline)
    deps, repository_name = _my_request_readers(submit)
    organizations = OrganizationConfig(_allowed_organizations(submit, deps))
    authority_store = services.surface_stores()["authority_store"]

    def resolve_subject(email: str, organization_id: str) -> str:
        try:
            return deps.resolve_identity(
                corporate_identity=email, organization_id=organization_id, surface="mcp"
            ).github_user_id
        except github_jit.IdentityUnresolved as unresolved:
            code = str(unresolved.reason)
            raise core.IdentityUnresolved(
                code if re.fullmatch(r"[a-z0-9_]{1,64}", code) else "identity_unavailable"
            ) from None

    try:
        page = core.list_my_requests(
            identity.email,
            limit=limit,
            deadline=deadline,
            organizations=organizations,
            resolve_subject=resolve_subject,
            query_subject=lambda subject, n: authority_store.query_subject_intent_ids(subject, limit=n),
            read_state=submit.read_snapshot,
            login_for=deps.organizations.login_for,
            repository_name=repository_name,
            team_name=_team_name_reader(services),
        )
    except core.IdentityUnresolved as unresolved:
        from src.security import github_email_submit as email_core

        logger.warning("github_mcp.identity_unresolved reason=%s", unresolved.reason)
        raise _fail(
            email_core.IDENTITY_UNRESOLVED,
            email_core._MESSAGES[email_core.IDENTITY_UNRESOLVED] + f" ({unresolved.reason})",
        ) from None
    rows = [row.as_dict() for row in page.requests]
    return {"requests": rows, "count": len(rows), "truncated": page.truncated}


def _get_request_status(identity, services: McpServices, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
    from src.security import github_my_requests as core

    request_id = arguments.get("request_id")
    if not isinstance(request_id, str) or not request_id.strip():
        raise _invalid("request_id is required.")
    submit = services.submit_services(_new_deadline())
    deps, repository_name = _my_request_readers(submit)
    row = core.get_my_request(
        identity.email,
        request_id.strip(),
        read_state=submit.read_snapshot,
        login_for=deps.organizations.login_for,
        repository_name=repository_name,
        team_name=_team_name_reader(services),
    )
    if row is None:
        # Someone else's request and a missing one answer identically.
        raise _tool_error(NOT_FOUND_MESSAGE)
    return row.as_dict()


def _tool_error(message: str):
    from mcp.server.mcpserver.exceptions import ToolError

    return ToolError(message)


def _run_tool(tool_name: str, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
    """The gates, in order, then the tool's body."""
    from src.security.web_github import is_mcp_person

    identity = CURRENT_MCP_IDENTITY.get()
    services = CURRENT_MCP_SERVICES.get()
    team_tool = tool_name in contract.TEAM_TOOL_NAMES
    if identity is None or services is None or not is_mcp_person(identity):
        raise _tool_error(contract.requires_person_message(tool_name))
    if not services.mcp_requests_enabled():
        raise _tool_error(DISABLED_MESSAGE)
    if team_tool and not services.team_requests_enabled():
        from src.security import github_email_submit as email_core

        raise _fail(email_core.TEAM_DISABLED, email_core._MESSAGES[email_core.TEAM_DISABLED])
    implementation = TOOL_IMPLEMENTATIONS.get(tool_name)
    if implementation is None:
        logger.error("github_mcp.tool_not_implemented tool=%s", tool_name)
        raise _tool_error(contract.UNAVAILABLE_MESSAGE)
    return implementation(identity, services, arguments)


def build_github_mcp_server() -> "MCPServer":
    """The GitHub-only server. Names, descriptions and schemas come from the shared contract, so the API's
    stubs and these tools publish identical ``inputSchema`` and ``outputSchema``. Pure construction."""
    from mcp.server.mcpserver import MCPServer

    server = MCPServer(name=mcp_transport.MCP_SERVER_NAME)
    descriptions = contract.DESCRIPTIONS

    @server.tool(name=contract.LIST_REPOSITORIES, description=descriptions[contract.LIST_REPOSITORIES])
    def list_github_repositories(
        organization: Optional[str] = None, query: Optional[str] = None
    ) -> contract.ListGitHubRepositoriesResult:
        return _run_tool(contract.LIST_REPOSITORIES, {"organization": organization, "query": query})

    @server.tool(name=contract.REQUEST_ACCESS, description=descriptions[contract.REQUEST_ACCESS])
    def request_github_access(
        repository: str, role: str, justification: str, duration_hours: Optional[int] = None
    ) -> contract.GitHubRequestResult:
        return _run_tool(
            contract.REQUEST_ACCESS,
            {
                "repository": repository,
                "role": role,
                "justification": justification,
                "duration_hours": duration_hours,
            },
        )

    @server.tool(name=contract.LIST_MY_REQUESTS, description=descriptions[contract.LIST_MY_REQUESTS])
    def list_my_github_requests(limit: Optional[int] = None) -> contract.MyGitHubRequestsResult:
        return _run_tool(contract.LIST_MY_REQUESTS, {"limit": limit})

    @server.tool(name=contract.GET_REQUEST_STATUS, description=descriptions[contract.GET_REQUEST_STATUS])
    def get_github_request_status(request_id: str) -> contract.MyGitHubRequestEntry:
        return _run_tool(contract.GET_REQUEST_STATUS, {"request_id": request_id})

    @server.tool(name=contract.LIST_TEAMS, description=descriptions[contract.LIST_TEAMS])
    def list_github_teams(query: Optional[str] = None) -> contract.ListGitHubTeamsResult:
        return _run_tool(contract.LIST_TEAMS, {"query": query})

    @server.tool(name=contract.REQUEST_TEAM_ACCESS, description=descriptions[contract.REQUEST_TEAM_ACCESS])
    def request_github_team_access(
        team: str, justification: str, duration_hours: Optional[int] = None, permanent: Optional[bool] = None
    ) -> contract.GitHubTeamRequestResult:
        return _run_tool(
            contract.REQUEST_TEAM_ACCESS,
            {
                "team": team,
                "justification": justification,
                "duration_hours": duration_hours,
                "permanent": permanent,
            },
        )

    mcp_transport.disable_subscriptions_listen(server)
    return server


def serve_github_mcp_call(event: dict, identity: "WebIdentity", services: McpServices) -> dict:
    """Serve one intercepted ``tools/call`` and return the Lambda HTTP response.

    A fresh server and ASGI app per call: ``session_manager.run()`` is single-use. The lifespan is off
    (Mangum), so the app is wrapped in a callable that enters ``run()`` around the request and sets the
    identity ContextVar inside the same task. The event keeps its body; ``authorization`` and cookies are
    stripped first so no replayable credential reaches the SDK or its logs.
    """
    from mangum import Mangum

    from src.security import web_ingress

    server = build_github_mcp_server()
    app = server.streamable_http_app(
        streamable_http_path=mcp_transport.MCP_MOUNT_PATH,
        json_response=True,
        stateless_http=True,
        transport_security=mcp_transport.api_gateway_transport_security(),
    )

    async def serving(scope, receive, send):
        token = CURRENT_MCP_IDENTITY.set(identity)
        services_token = CURRENT_MCP_SERVICES.set(services)
        try:
            async with server.session_manager.run():
                await app(scope, receive, send)
        finally:
            CURRENT_MCP_SERVICES.reset(services_token)
            CURRENT_MCP_IDENTITY.reset(token)

    return Mangum(serving, lifespan="off")(web_ingress.strip_credentials(event), None)


TOOL_IMPLEMENTATIONS.update(
    {
        contract.LIST_REPOSITORIES: _guarded(_list_repositories),
        contract.REQUEST_ACCESS: _guarded(_request_access),
        contract.LIST_MY_REQUESTS: _guarded(_list_my_requests),
        contract.GET_REQUEST_STATUS: _guarded(_get_request_status),
        contract.LIST_TEAMS: _guarded(_list_teams),
        contract.REQUEST_TEAM_ACCESS: _guarded(_request_team_access),
    }
)
