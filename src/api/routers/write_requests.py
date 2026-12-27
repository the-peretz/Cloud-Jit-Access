"""POST /v1/requests -- the write entry point for web, API and MCP principals.

This module is pure translation. It authenticates, authorizes, converts an
Idempotency-Key header into a core idempotency token, calls
``core.requests.create_request`` exactly once, and translates the result or
the raised ``CoreError``. It contains no role validation, no status logic, no
Dynamo access, and no Slack calls of its own -- core owns all of that,
including the approval-channel message and requester DM that fire for
API-created requests via the outbox. A real Slack client is passed through so
that outbox delivery can actually fire.

201-vs-200: ``create_request`` (src/core/requests.py) returns the persisted
``AccessRequest`` either way but surfaces no ``created`` boolean, and reading
Dynamo here to distinguish first-write from replay would itself be business
logic in the API layer (forbidden). So this route always returns 201,
including on an idempotent replay of an identical payload -- returning 201
with the same body twice is correct idempotent behavior, not a lie about
"newly created".
"""

import logging

from fastapi import APIRouter, Depends, Header
from pydantic import BaseModel, field_validator

from src.api.audit_identity import audit_identity
from src.api.auth import Principal, require_principal
from src.api.deps import get_slack_client
from src.api.errors import ApiError
from src.api.principal import require_agent_context_allowed
from src.api.scopes import require_scope
from src.core.audit import emit
from src.core.errors import CoreError, NotAuthorized
from src.core.github_requests import is_github_provider
from src.core.requests import create_request

logger = logging.getLogger(__name__)

router = APIRouter(tags=["requests"])


class CreateRequestBody(BaseModel):
    provider: str
    account_id: str
    role: str
    justification: str
    requester_email: str | None = None
    # Optional and defaulted, because every shipped client omits it. The
    # validator here is SHAPE ONLY -- at least 1 hour. The role-relative
    # ceiling needs the account's catalog, which is a DynamoDB read that must
    # not live in a validation layer (unpatchable per-test, unrelated to input
    # shape); core.requests.create_request checks it and the router maps the
    # resulting PolicyViolation to its existing 4xx handling. Same
    # shape-vs-membership split routers/policies.py already makes for
    # scim_ids.
    duration_hours: int | None = None

    @field_validator("provider", "account_id", "role", "justification")
    @classmethod
    def _non_blank(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("must be a non-empty string")
        return value.strip()

    @field_validator("duration_hours")
    @classmethod
    def _at_least_one_hour(cls, value: int | None) -> int | None:
        if value is not None and value < 1:
            raise ValueError("duration_hours must be at least 1")
        return value


class CreateRequestResponse(BaseModel):
    request_id: str
    status: str
    source: str


def source_for(principal: Principal) -> str:
    """Classify the request's origin by CREDENTIAL, not by protocol.

    Keyed on ``actor_type``/``first_party`` rather than "which endpoint was
    hit": a non-first-party ``oauth_user`` is a DCR-registered MCP/DCR client
    calling this REST route directly, not the console -- in every way that
    matters to the approval ladder it IS an MCP client, so it must inherit
    the MCP manual-approval floor (``source == "mcp"``) exactly as if it had
    come in through the MCP tool surface. Only a first-party (terraform-seeded
    console) OAuth token is "web". An agent-context token is refused before
    this function is ever called (see ``_require_not_agent`` below) so it
    never needs a branch here.

    Since the 2026-08-14 JWT deletion, every authenticated caller reaching
    this route is either ``api_key`` or ``oauth_user`` -- fail-closed (treat
    anything else as "mcp", the manual-approval floor) rather than
    fail-open ("web", auto-approve eligible) for a principal shape this
    function does not recognize.
    """
    if principal.actor_type == "api_key":
        return "api"
    if principal.actor_type == "oauth_user" and principal.first_party:
        return "web"
    return "mcp"


def _require_not_agent(principal: Principal = Depends(require_principal)) -> Principal:
    """Refuse an agent-context token at this write path.

    Agents have their own request-creation path
    (``request_agent_access`` MCP tool -> ``core.requests.create_agent_request``)
    and must never be able to self-complete a grant via POST /v1/requests --
    ``requests:create`` sits in ``OAUTH_BASE_SCOPES``, so the ``require_scope``
    dependency below admits an agent-context token by scope alone and cannot
    be relied on to refuse it. Mirrors the identical
    ``require_agent_context_allowed`` call ``api_keys.py::_require_human_admin``
    and ``scim_admin.py``'s two admin gates already make on this same
    ``Principal`` type.
    """
    require_agent_context_allowed(principal.agent_context)
    return principal


#: The reason code a non-human principal hears. Distinct from
#: ``github_self_only`` on purpose: they are different refusals with
#: different remedies (get a human credential vs. ask for your own access),
#: and one shared code would tell a caller nothing about which rule they hit.
GITHUB_REQUIRES_HUMAN = "github_requires_human"
GITHUB_SELF_ONLY = "github_self_only"


def _require_github_human(principal: Principal, provider: str) -> None:
    """GitHub is HUMAN FIRST-PARTY ONLY. Refuse every other principal type.

    Spec section 1 excludes "agent credentials" and requires a "verified self
    principal"; design section 4 requires the web identity to be established
    by the trusted boundary's own validation of the JumpCloud OIDC flow. An
    api_key has no such identity -- it names a credential, and its
    ``owner_email`` is a registration field, not a verified SSO assertion. A
    non-first-party ``oauth_user`` is a DCR/MCP client (this module's own
    ``source_for`` classifies it as ``mcp`` for exactly that reason), which
    is an agent runtime, not a person sitting in the console.

    So the rule is POSITIVE -- allow only a first-party oauth_user -- rather
    than a denylist of the principal types known today. A denylist admits
    every principal shape added later by default; this admits none.

    Agent-context tokens are additionally refused ahead of this by
    ``_require_not_agent``, which is fine: that guard is not GitHub-specific
    and could be relaxed for some other reason, so this function does not
    depend on it having run.
    """
    if not is_github_provider(provider):
        return
    if principal.actor_type == "oauth_user" and principal.first_party and not principal.agent_context:
        return
    raise ApiError(
        GITHUB_REQUIRES_HUMAN,
        "GitHub access can only be requested by a signed-in person through the web console.",
        403,
    )


def _require_github_self(principal: Principal, provider: str, requested: str | None) -> None:
    """SELF-ONLY, and the ADMIN EXEMPTION DOES NOT APPLY.

    ``_resolve_requester`` below deliberately lets an admin name another
    person as the requester -- a real, shipped AWS behavior. GitHub's spec
    excludes "requesting for another user" outright, so that exemption must
    NOT carry over. The admin is precisely the caller the general rule would
    let through, which is why this guard is written as its own check rather
    than as a parameter to ``_resolve_requester``: a flag threaded into that
    function would be one edit away from being defaulted back on.

    Absent, blank, or the caller's OWN email are all "self" -- matching
    ``_resolve_requester``'s own normalisation (strip + casefold) exactly, so
    a client that helpfully echoes the signed-in user's address is not
    refused for being polite. Comparing with a DIFFERENT normalisation would
    be the worse bug in both directions: stricter here rejects a legitimate
    self-request, looser lets a lookalike through.
    """
    if not is_github_provider(provider):
        return
    if requested is None or not requested.strip():
        return
    if requested.strip().casefold() == principal.email.strip().casefold():
        return
    raise ApiError(
        GITHUB_SELF_ONLY,
        "GitHub access can only be requested for yourself.",
        403,
    )


def _require_idempotency_key(raw: str | None) -> str:
    """Create is idempotent by contract; a missing key is a client bug, not a default.

    Raised as an ``ApiError`` (not a bare ``HTTPException``) so the 400 keeps
    its structured ``{code, message, request_id}`` body -- ``app.py``'s
    Starlette-``HTTPException`` handler only maps status codes present in
    ``HTTP_EXCEPTION_CODES`` (401/403/404/405) and would otherwise collapse
    this into a generic ``http_error``.
    """
    if raw is None or not raw.strip():
        raise ApiError(
            "missing_idempotency_key",
            "Idempotency-Key header is required for request creation",
            400,
        )
    return raw.strip()


def _resolve_requester(principal, requested: str | None) -> str:
    """Absent OR blank both mean "the principal's own email" -- a blank string
    is not a real target and must never reach core: ``resolve_slack_user_id``
    raises a bare ``ValueError`` (not a ``CoreError``) on an empty email,
    which would otherwise escape this router's ``except CoreError`` and
    surface as a bare 500 instead of the intended "absent means self" 201.
    """
    if (
        requested is None
        or not requested.strip()
        or (requested.strip().casefold() == principal.email.strip().casefold())
    ):
        return principal.email
    if not principal.is_admin:
        raise NotAuthorized("only admins may create requests on behalf of another user")
    return requested.strip()


@router.post(
    "/v1/requests",
    response_model=CreateRequestResponse,
    status_code=201,
    summary="Create an access request",
    dependencies=[Depends(require_scope("requests:create"))],
)
def post_request(
    body: CreateRequestBody,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    principal: Principal = Depends(_require_not_agent),
):
    # Idempotency-Key validation happens BEFORE authorization and BEFORE core
    # is ever called: a missing header is a client bug, not something that
    # should cost a durable write attempt or an audit row.
    token = _require_idempotency_key(idempotency_key)
    # THE TWO GITHUB DOORS AT THIS ENTRY POINT, both BEFORE
    # ``_resolve_requester``. Ordering matters: run after it and the admin
    # exemption would already have substituted the target, so the self-only
    # check would compare the substituted value against itself and pass.
    #
    # Human-first, self-second, so a non-human principal hears the reason it
    # can act on rather than being told its (correct) self-target is wrong.
    _require_github_human(principal, body.provider)
    _require_github_self(principal, body.provider, body.requester_email)
    requester_email = _resolve_requester(principal, body.requester_email)
    source = source_for(principal)
    # Audit identity is key_id for an api_key caller, email for a human --
    # NEVER principal.email for a key (that would be the key's owner_email,
    # indistinguishable across two different keys owned by the same person).
    # requester_email above is deliberately untouched: it names who the
    # ACCESS is for, not who performed the API call. actor_type is taken from
    # the SAME pair as audit_actor (not principal.actor_type separately) so
    # the two can never independently drift -- see audit_identity's own
    # docstring for why they are sourced together.
    audit_actor, audit_actor_type = audit_identity(principal)

    try:
        request = create_request(
            requester_email=requester_email,
            provider=body.provider,
            account_id=body.account_id,
            role=body.role,
            justification=body.justification,
            source=source,
            idempotency_token=token,
            client=get_slack_client(),
            actor=audit_actor,
            actor_type=audit_actor_type,
            requested_duration_hours=body.duration_hours,
        )
    except CoreError as exc:
        # Spec section 7: a failed mutation still audits the attempt. emit()
        # never raises, so a broken audit path can never mask the real error
        # below -- the original CoreError always re-raises regardless.
        emit(
            "request.create_failed",
            audit_actor,
            audit_actor_type,
            provider=body.provider,
            details={
                "code": exc.code,
                "message": str(exc),
                "account_id": body.account_id,
                "role": body.role,
                "source": source,
            },
        )
        raise

    # request.created is emitted exactly once, inside
    # core.requests.resume_submission (reached via create_request above) --
    # NOT here. resume_submission is the single emission site for every
    # source (Slack, api, web); emitting a second row here would duplicate
    # the audit trail for API-created requests under a possibly-different
    # actor_type (see the phase-4 duplicate-audit-row defect fix). This
    # route's job is limited to passing the real principal (actor/actor_type
    # above) through to core.
    return CreateRequestResponse(
        request_id=request.request_id,
        status=request.status,
        source=request.source or source,
    )
