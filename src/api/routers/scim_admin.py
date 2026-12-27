"""Admin routes for SCIM bearer tokens, provisioning health, and the group list.

**These are ``/v1`` routes, NOT ``/scim`` routes.** ``src/api/scim/auth.py``'s
``is_scim_path`` matches the ``/scim/`` prefix and the middleware 401s any
non-SCIM credential on such a path -- so a health endpoint at ``/scim/health``
would be unreachable by the very admin it exists for, and would require a
provisioning token to read. Hence ``/v1/scim/health``, inside the ``/v1`` space
where an admin JWT is the credential. ``/v1/scim/groups`` (Task 16b) is here
for exactly the same reason: ``/scim/v2/Groups`` is SCIM-token-only, so the
admin who authors access policies against those groups cannot read it.

**HUMAN-ONLY IS LOAD-BEARING on the two MUTATING token routes.** Since the
2026-08-14 JWT deletion, "human" at the API layer means exactly one thing: a
first-party (console) OAuth admin -- ``actor_type == "user"`` no longer
exists at runtime here (that shape was only ever produced by the deleted
SPA-JWT bridge; a human now authenticates as an ``oauth_user`` token minted
through the terraform-seeded console client, or via the local-dev bypass,
which produces the same ``oauth_user``/``first_party=True`` shape). A key
holding ``approvals:write`` has ``is_admin=True``
(``principal.py::principal_from_key_record``), and ANY ``oauth_user``'s
``is_admin`` is likewise computed independently of this route's own scope
gate, so an admin-ness check alone would let a key, or a DCR/MCP-client OAuth
admin, mint itself a SCIM bearer token -- a credential with full directory
write access over ``/scim/*``, strictly wider than anything either principal
holds directly. ``_require_human_admin`` therefore checks ``actor_type``
FIRST, unconditionally -- as an ALLOWLIST of ``"oauth_user"``, not a denylist
of ``"api_key"``, so a future actor type is denied by default -- and
additionally requires ``first_party`` before ever looking at ``is_admin``. An
MCP-client admin token is still 403 here; only the terraform-seeded console
client's token passes.

These two routes are deliberately NOT added to
``src/api/scopes.py::HUMAN_ONLY_ROUTES``: that frozenset is pinned by a shipped
set-equality assertion naming exactly the two API-key routes
(``test_human_only_routes_are_declared_and_coupled_to_route_scopes``), and
widening it would edit a pre-existing test. The property is enforced here and
pinned by ``tests/api/test_scim_admin_router.py::TestScimTokenRoutesAreHumanOnly``.

**The three READS are narrower still, but NOT human-only.** 2026-08-13
whole-branch review: SCIM/token administration reads are not in the MCP OAuth
spec section 2 grant, so a DCR/MCP-client ``oauth_user`` admin is excluded from
``/v1/scim-tokens``, ``/v1/scim/groups`` and ``/v1/scim/health`` too --
unlike ``GET /v1/policies`` and ``GET /v1/admin/permissions``, which an
approvals-capable oauth admin DOES need and which therefore stay on the
looser ``AdminPrincipal`` gate. 2026-08-14 widens this by exactly one case: a
first-party (console) ``oauth_user`` admin IS admitted, since the console's own
Settings page renders these three reads. And an ``approvals:write`` API key's
existing access to these three reads must be PRESERVED (an ``approvals:write``
key already reaches ``GET /v1/policies``, which returns these same directory
names joined into each policy -- excluding it here would be an inconsistent,
un-requested narrowing). ``_require_admin_read`` below is therefore an
allowlist of ``("api_key", "oauth_user")`` with a first_party check on
the ``oauth_user`` branch -- distinct from, and looser than,
``_require_human_admin``. "user" is absent from this allowlist for the same
reason it is absent from ``_require_human_admin``'s: it no longer exists at
runtime in the API layer since the 2026-08-14 JWT deletion.

**The token plaintext is returned exactly once, by POST, and is never logged or
persisted.** ``src/api/scim/tokens.py`` stores only ``token_id``,
``hashed_secret`` and ``salt``; ``list_scim_tokens`` strips every
secret-derived field before anything leaves the module, and the response model
below is an explicit allowlist rather than a passthrough, so a leaky record
cannot serialize its way out through GET.
"""

from __future__ import annotations

import logging
from typing import Optional

from fastapi import APIRouter, Depends, Request, Response, status
from pydantic import BaseModel

from src.api.auth import Principal, require_principal
from src.security.console_permissions import role_allows
from src.api.errors import ApiError
from src.api.principal import require_agent_context_allowed
from src.api.scim.tokens import (
    create_scim_token,
    list_scim_tokens,
    revoke_scim_token,
)
from src.core.audit import latest_scim_push_at
from src.core.errors import NotAuthorized, NotFound
from src.core.scim_store import list_group_records, list_user_records

logger = logging.getLogger(__name__)
router = APIRouter(tags=["scim-admin"])

#: The path JumpCloud is configured with. Appended to the request's own origin
#: rather than read from an env var, so it can never drift from the URL this
#: app is actually served on. NO TRAILING SLASH -- a documented JumpCloud
#: connector failure mode, and the value an admin copies verbatim.
SCIM_BASE_PATH = "/scim/v2"


class ScimTokenRecord(BaseModel):
    """An explicit allowlist, never a passthrough of the stored row.

    ``last_used`` is absent from every real record -- Task 5 deliberately
    skipped ``touch_last_used`` for SCIM tokens so the provisioning hot path
    pays no write for telemetry -- and ``revoked_at`` only exists after a
    revoke, so both default to ``None`` rather than failing construction.
    """

    token_id: str
    created_at: str
    created_by: str
    revoked: bool = False
    last_used: Optional[str] = None
    revoked_at: Optional[str] = None


class ScimTokenListResponse(BaseModel):
    items: list[ScimTokenRecord]


class ScimTokenCreateResponse(BaseModel):
    token_id: str
    created_at: str
    #: The plaintext credential. Present in THIS response and nowhere else,
    #: ever -- it is not persisted and not logged, and no other route can
    #: return it.
    scim_token: str


class ScimGroupRecord(BaseModel):
    """One live directory group, as the policy-authoring picker needs it.

    An explicit allowlist like ``ScimTokenRecord`` above, not a passthrough:
    a group row also carries ``member_ids`` (every provisioned user's scim_id)
    and whatever else a future IdP push adds, none of which an option list
    needs. ``member_count`` is the useful half of ``member_ids`` and costs
    nothing -- the scan already returned the list.

    ``display_name`` is Optional because a push that set only membership
    leaves it absent. Such a row is real data, not a reason to fail the whole
    response.
    """

    scim_id: str
    display_name: Optional[str] = None
    member_count: int = 0


class ScimGroupListResponse(BaseModel):
    items: list[ScimGroupRecord]
    # Always null, for the same reason as PolicyListResponse's: the directory
    # holds tens of groups and `list_group_records` returns the complete set
    # with no resume cursor to surface. Present so this route speaks the same
    # envelope as every other list route.
    next_token: Optional[str] = None


class ScimHealth(BaseModel):
    user_count: int
    active_user_count: int
    group_count: int
    last_push_at: Optional[str] = None
    scim_base_url: str
    has_active_token: bool


_SCIM_TOKEN_ADMIN_ACTOR_TYPES = ("oauth_user",)


def _require_human_admin(principal: Principal = Depends(require_principal)) -> Principal:
    """Only a first-party (console) OAuth admin may mint or revoke a SCIM
    token -- privilege containment.

    Checked in this order, unconditionally:
    1. ``actor_type`` not in the allowlist -> 403, regardless of scopes.
    2. ``oauth_user`` without ``first_party`` -> 403 (an MCP/DCR client).
    3. not ``is_admin`` -> 403 (a non-admin).

    Spelled as an ALLOWLIST of ``"oauth_user"``, not a denylist of
    ``"api_key"``: an ``oauth_user`` principal's ``is_admin`` is computed live
    from the same admin allowlist a first-party console admin is checked
    against, so a denylist naming only ``"api_key"`` would let ANY OAuth
    admin -- including a DCR/MCP client -- mint itself a SCIM bearer token --
    full directory write access over ``/scim/*`` -- a scope that actor type
    must never hold directly. The ``first_party`` check below is what narrows
    the allowlist to exactly the terraform-seeded console client; an
    MCP-client admin token is still 403 here. See the identical reasoning in
    ``src/api/routers/api_keys.py::_require_human_admin``.

    **Agent-context check (fix round, 2026-08-26 review).** Same rationale as
    ``api_keys.py::_require_human_admin``'s identical addition: an agent OAuth
    client is never first_party, so the check above already 403s a real agent
    token first -- this makes the "an agent token must never mint a SCIM
    bearer credential" guarantee explicit and independently tested rather than
    an accidental consequence of the first_party check.
    """
    _check_credential(principal, allow_api_key=False)
    if not principal.is_admin:
        raise NotAuthorized("Administrator privileges are required")
    return principal


_SCIM_READ_ADMIN_ACTOR_TYPES = ("api_key", "oauth_user")


def _check_credential(principal: Principal, *, allow_api_key: bool) -> None:
    """The credential half of the SCIM admin gates (no admin / role check).

    ``allow_api_key=False`` is the mutation rule (``oauth_user`` + first_party
    only); ``True`` is the read rule (``api_key`` also allowed). Agent-context
    refusal runs last, as before.
    """
    if allow_api_key:
        if principal.actor_type not in _SCIM_READ_ADMIN_ACTOR_TYPES:
            raise ApiError("not_authorized", "This credential type cannot read SCIM administration data", 403)
        if principal.actor_type == "oauth_user" and not principal.first_party:
            raise ApiError("not_authorized", "This credential type cannot read SCIM administration data", 403)
    else:
        if principal.actor_type not in _SCIM_TOKEN_ADMIN_ACTOR_TYPES:
            raise ApiError("not_authorized", "This credential type cannot manage SCIM tokens", 403)
        if not principal.first_party:
            raise ApiError("not_authorized", "This credential type cannot manage SCIM tokens", 403)
    require_agent_context_allowed(principal.agent_context)


def _role_gate(route_key: str, *, allow_api_key: bool):
    """Read gate: today's credential rule, then admin OR the console role."""

    def _dependency(principal: Principal = Depends(require_principal)) -> Principal:
        _check_credential(principal, allow_api_key=allow_api_key)
        if not (principal.is_admin or role_allows(principal, route_key)):
            raise NotAuthorized("Administrator privileges are required")
        return principal

    return _dependency


def _require_admin_read(principal: Principal = Depends(require_principal)) -> Principal:
    """Gate the three SCIM/token administration READS.

    An ``oauth_user`` is admitted ONLY when first-party (2026-08-14 spec section
    4): the console's Settings page renders these three reads, and the console
    is now an OAuth client. An MCP-client admin token is still excluded, exactly
    as the 2026-08-13 whole-branch review decided -- SCIM administration is not
    in the MCP OAuth grant. ``api_key`` stays allowed, unchanged.

    **Agent-context check (fix round, 2026-08-26 review).** Same rationale as
    ``_require_human_admin`` above: a real agent ``oauth_user`` token is
    already excluded by the ``first_party`` check (an agent client is never
    first_party), and an ``api_key`` principal's ``agent_context`` is always
    ``False`` by construction (``principal_from_key_record`` never sets it) --
    so this check is unconditional, not gated on ``actor_type``, and is
    explicit/tested rather than relying on either of those two facts alone.
    """
    _check_credential(principal, allow_api_key=True)
    if not principal.is_admin:
        raise NotAuthorized("Administrator privileges are required")
    return principal


@router.get(
    "/v1/scim-tokens",
    response_model=ScimTokenListResponse,
    summary="List SCIM provisioning tokens",
)
def list_tokens(
    principal: Principal = Depends(_role_gate("GET /v1/scim-tokens", allow_api_key=True)),
) -> ScimTokenListResponse:
    return ScimTokenListResponse(items=[ScimTokenRecord(**record) for record in list_scim_tokens()])


@router.post(
    "/v1/scim-tokens",
    status_code=status.HTTP_201_CREATED,
    response_model=ScimTokenCreateResponse,
    summary="Mint a SCIM provisioning token",
)
def create_token(
    principal: Principal = Depends(_role_gate("POST /v1/scim-tokens", allow_api_key=False)),
) -> ScimTokenCreateResponse:
    # create_scim_token emits scim.token_created itself (src/api/scim/tokens.py),
    # so this route deliberately does NOT emit a second row -- a duplicate audit
    # entry for one action is as wrong as a missing one.
    record, full_token = create_scim_token(principal.email)
    return ScimTokenCreateResponse(
        token_id=record["token_id"],
        created_at=record["created_at"],
        scim_token=full_token,
    )


@router.delete(
    "/v1/scim-tokens/{token_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke a SCIM provisioning token",
)
def revoke_token(
    token_id: str,
    principal: Principal = Depends(_role_gate("DELETE /v1/scim-tokens/{token_id}", allow_api_key=False)),
) -> Response:
    # revoke_scim_token is idempotent and returns False for BOTH "unknown" and
    # "already revoked". Reporting 404 rather than a cheerful 204 keeps an admin
    # from believing they shut down a credential they did not.
    if not revoke_scim_token(token_id, principal.email):
        raise NotFound("SCIM token not found or already revoked")
    return Response(status_code=status.HTTP_204_NO_CONTENT)


_GROUPS_DESCRIPTION = """\
Every SCIM group the identity provider has pushed, as `scim_id` +
`display_name`, for the access-policy authoring picker.

**A policy stores `scim_id`s and displays names** (Global Constraint) — this
route is what makes resolving one to the other possible in the SPA. Without
it the Settings dialog can only offer groups some EXISTING policy already
references, so an admin could never author the FIRST policy for a group.

This is deliberately NOT `/scim/v2/Groups`: that path is inside the SCIM-token
-only space (`is_scim_path`), unreachable with an admin JWT, and returns the
full RFC 7644 resource envelope rather than a picker list. This route is a
`/v1` admin read of the same underlying rows.

Not paginated — `next_token` is always `null`.
"""


@router.get(
    "/v1/scim/groups",
    response_model=ScimGroupListResponse,
    summary="List SCIM groups for policy authoring",
    description=_GROUPS_DESCRIPTION,
)
def list_scim_groups(
    principal: Principal = Depends(_role_gate("GET /v1/scim/groups", allow_api_key=True)),
) -> ScimGroupListResponse:
    items: list[ScimGroupRecord] = []
    for record in list_group_records():
        if not isinstance(record, dict):
            continue
        scim_id = record.get("scim_id")
        # The id is the whole point -- it is what a policy stores. A row
        # without one cannot be a usable option, but it must not take the rest
        # of the directory down with it.
        if not isinstance(scim_id, str) or not scim_id:
            logger.warning("Skipping SCIM group row without a scim_id")
            continue
        display_name = record.get("display_name")
        members = record.get("member_ids")
        items.append(
            ScimGroupRecord(
                scim_id=scim_id,
                display_name=display_name if isinstance(display_name, str) else None,
                member_count=len(members) if isinstance(members, list) else 0,
            )
        )
    # By name, so the picker reads alphabetically. A nameless row sorts LAST
    # rather than first: it is the least useful option, and an empty string
    # would otherwise head the list.
    items.sort(key=lambda g: (g.display_name is None, (g.display_name or "").casefold()))
    return ScimGroupListResponse(items=items, next_token=None)


@router.get(
    "/v1/scim/health",
    response_model=ScimHealth,
    summary="SCIM provisioning health",
)
def scim_health(
    request: Request, principal: Principal = Depends(_role_gate("GET /v1/scim/health", allow_api_key=True))
) -> ScimHealth:
    users = list_user_records()
    groups = list_group_records()
    tokens = list_scim_tokens()
    return ScimHealth(
        user_count=len(users),
        active_user_count=sum(1 for user in users if isinstance(user, dict) and user.get("active") is True),
        group_count=len(groups),
        # From the audit log, never from a per-token field -- see
        # core.audit.latest_scim_push_at for why the hot path stays write-free.
        last_push_at=latest_scim_push_at(),
        scim_base_url=f"{str(request.base_url).rstrip('/')}{SCIM_BASE_PATH}",
        has_active_token=any(isinstance(token, dict) and not token.get("revoked") for token in tokens),
    )
