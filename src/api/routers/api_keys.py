"""Admin API-key management. The plaintext key is returned exactly once, on create.

**HUMAN-ONLY IS LOAD-BEARING.** Since the 2026-08-14 JWT deletion, "human" at
the API layer means exactly one thing: a first-party (console) OAuth admin --
``actor_type == "user"`` no longer exists at runtime here at all (that shape
was only ever produced by the deleted SPA-JWT bridge; a human now
authenticates as an ``oauth_user`` token minted through the terraform-seeded
console client, or via the local-dev bypass, which itself produces the same
``oauth_user``/``first_party=True`` shape -- see ``src/api/auth.py::local_dev_principal``).
All three routes here (list/create/revoke) must reject any OTHER principal
with 403 BEFORE any other authorization consideration -- see
``src/api/scopes.py::HUMAN_ONLY_ROUTES`` and its docstring. A key holding
``approvals:write`` has ``is_admin=True`` (see
``src/api/principal.py::principal_from_key_record``), and a DCR/MCP-client
``oauth_user``'s ``is_admin`` is likewise computed independently of this
route's own scope gate -- either would otherwise sail through the same admin
check a first-party console admin passes, letting an approvals:write-scoped
key mint itself a fresh (possibly wider-scoped) key, or an MCP-client OAuth
admin mint itself a key carrying a scope (``audit:read``) the OAuth spec
never grants directly to that client type. That is a privilege-containment
break, not merely a missing feature, so ``_require_human_admin`` below checks
``actor_type`` FIRST, unconditionally (as an ALLOWLIST of ``"oauth_user"``,
not a denylist of ``"api_key"``, so a future actor type is denied by
default), and additionally requires ``first_party`` before ever looking at
``is_admin``. A DCR-registered MCP client's admin token is still 403 here;
only a token minted through the terraform-seeded console client passes.

``_require_human_admin`` is built directly on ``Depends(require_principal)``
(the same dependency ``CurrentPrincipal``/``AdminPrincipal`` already use, see
``src/api/deps.py``) rather than on ``AdminPrincipal`` itself, so the
actor_type/first_party check is unconditional and never delegated to
``require_admin`` (which alone would accept an ``approvals:write`` key or a
non-first-party OAuth admin exactly as it accepts a first-party console
admin).

POST/DELETE additionally sit under ``require_scope("approvals:write")``
(declared in ``src/api/scopes.py::ROUTE_SCOPES``) purely so the route matches
the shape every other mutating route uses -- it is NOT what stops a key or a
non-first-party OAuth admin, since ``require_scope`` only gates ``actor_type``
in ``_SCOPE_CHECKED_ACTOR_TYPES`` (``"api_key"``/``"oauth_user"``) on scope
membership. ``_require_human_admin`` is what actually stops them here.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response, status
from pydantic import BaseModel, field_validator

from src.api import key_store
from src.api.auth import Principal, require_principal
from src.api.errors import ApiError
from src.api.principal import require_agent_context_allowed
from src.api.scopes import require_scope
from src.core.errors import NotAuthorized, NotFound

router = APIRouter(tags=["api-keys"])


class ApiKeyCreateRequest(BaseModel):
    owner_email: str
    scopes: list[str]

    @field_validator("owner_email")
    @classmethod
    def _looks_like_an_email(cls, value: str) -> str:
        # email_validator (pydantic.EmailStr's backing library) is not a
        # project dependency; key_store.create_api_key already enforces
        # "@" in owner_email server-side, so this is a cheap early check,
        # not the authoritative one.
        candidate = value.strip() if isinstance(value, str) else ""
        if not candidate or "@" not in candidate:
            raise ValueError("owner_email must be an email address")
        return candidate


class ApiKeyRecord(BaseModel):
    key_id: str
    owner_email: str
    scopes: list[str]
    created_at: str
    last_used: str | None = None
    revoked: bool


class ApiKeyListResponse(BaseModel):
    api_keys: list[ApiKeyRecord]


class ApiKeyCreateResponse(BaseModel):
    key_id: str
    owner_email: str
    scopes: list[str]
    created_at: str
    api_key: str  # the plaintext credential -- shown exactly once, never recoverable


_KEY_ADMIN_ACTOR_TYPES = ("oauth_user",)


def _require_human_admin(principal: Principal = Depends(require_principal)) -> Principal:
    """Only a first-party (console) OAuth admin may manage keys.

    Checked in this order, unconditionally:
    1. ``actor_type`` not in the allowlist -> 403, regardless of scopes.
    2. ``oauth_user`` without ``first_party`` -> 403 (an MCP/DCR client).
    3. agent-marked -> the structured ``agent_context_forbidden`` 403 (an
       agent OAuth client -- 2026-08-26 agent-access spec, section 9).
    4. not ``is_admin`` -> 403 (a non-admin).

    Still an ALLOWLIST, and still containment-first. An ``api_key`` principal
    holding ``approvals:write`` has ``is_admin=True`` and must never mint a
    fresh, possibly wider-scoped key -- that is unchanged. The one case this
    admits is a token minted through the terraform-seeded console client, i.e.
    a human sitting in the web console (or the local-dev bypass, which
    produces the identical ``oauth_user``/``first_party=True`` shape). An
    MCP-client admin token -- an agent runtime -- is still 403 here, which is
    the whole containment intent of Phase 3's hardening and is pinned by
    tests/api/oauth/test_first_party_client.py's paired MCP-403 cases.

    **Agent-context check (fix round, 2026-08-26 review).** An agent OAuth
    client is never first_party (``src.api.oauth.store._agent_client_ids``
    statically excludes the terraform-seeded client id, and ``issue_token``
    additionally refuses to set the flag for any client_id the caller resolves
    as first_party), so check 2 above already 403s a real agent token before
    this one runs. Kept anyway, explicit and independently tested, for the
    same reason ``src.api.auth.require_admin`` states for its own identical
    check: credential-minting is exactly the kind of admin power this task's
    spec says an agent token must never reach, and that guarantee should not
    rest solely on an accidental consequence of the first_party check above.
    """
    if principal.actor_type not in _KEY_ADMIN_ACTOR_TYPES:
        raise ApiError("not_authorized", "This credential type cannot manage API keys", 403)
    if not principal.first_party:
        raise ApiError("not_authorized", "This credential type cannot manage API keys", 403)
    require_agent_context_allowed(principal.agent_context)
    if not principal.is_admin:
        raise NotAuthorized("Administrator privileges are required")
    return principal


@router.get(
    "/v1/api-keys",
    response_model=ApiKeyListResponse,
    summary="List API keys",
)
def list_keys(principal: Principal = Depends(_require_human_admin)) -> ApiKeyListResponse:
    return ApiKeyListResponse(api_keys=key_store.list_api_keys())


@router.post(
    "/v1/api-keys",
    status_code=status.HTTP_201_CREATED,
    response_model=ApiKeyCreateResponse,
    summary="Mint a new API key",
    dependencies=[Depends(require_scope("approvals:write"))],
)
def create_key(
    body: ApiKeyCreateRequest,
    principal: Principal = Depends(_require_human_admin),
) -> ApiKeyCreateResponse:
    try:
        record, full_key = key_store.create_api_key(body.owner_email, body.scopes, created_by=principal.email)
    except ValueError as error:
        message = str(error)
        code = "invalid_scope" if "scope" in message else "invalid_request"
        raise ApiError(code, message, 400) from error
    return ApiKeyCreateResponse(
        key_id=record["key_id"],
        owner_email=record["owner_email"],
        scopes=record["scopes"],
        created_at=record["created_at"],
        api_key=full_key,
    )


@router.delete(
    "/v1/api-keys/{key_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Revoke an API key",
    dependencies=[Depends(require_scope("approvals:write"))],
)
def revoke_key(
    key_id: str,
    principal: Principal = Depends(_require_human_admin),
) -> Response:
    if not key_store.revoke_api_key(key_id, revoked_by=principal.email):
        raise NotFound("API key not found or already revoked")
    return Response(status_code=status.HTTP_204_NO_CONTENT)
