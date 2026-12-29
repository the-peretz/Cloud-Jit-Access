"""The authenticated caller, carried in a ContextVar.

Why a ContextVar and not a request object: the MCP tools in ``src/api/mcp_server.py``
are exercised in tests through the SDK's in-memory ``Client``, which has NO HTTP layer
at all. If a tool learned its identity by reading headers, those tests could not set
identity and would be unwritable. Middleware sets this; routes and tools read it.
"""

from __future__ import annotations

from contextvars import ContextVar, Token
from dataclasses import dataclass

from src.api.errors import ApiError
from src.core.errors import NotAuthorized
from src.security.console_permissions import strip_console_scopes

ADMIN_SCOPE = "approvals:write"


@dataclass(frozen=True)
class ApiPrincipal:
    actor: str  # key_id for keys, email for humans -- goes into audit `actor`
    actor_type: str  # "api_key" | "user"
    email: str  # identity for "my" queries; for keys this is owner_email
    scopes: frozenset[str]
    is_admin: bool
    session_id: str = ""  # OAuth session family; "" for keys, humans and SCIM
    first_party: bool = False
    agent_context: bool = False
    #: The OAuth client the token was issued to, copied from the token record.
    #: "" for API keys, humans and SCIM. The trusted boundary classifies by it
    #: (the GitHub MCP people-client allow-list); it confers no privilege here.
    client_id: str = ""

    def has_scope(self, scope: str) -> bool:
        """Admin humans hold every scope; keys hold exactly what was granted."""
        if self.actor_type == "user" and self.is_admin:
            return True
        return scope in self.scopes


current_principal: ContextVar[ApiPrincipal | None] = ContextVar("current_principal", default=None)


def set_principal(principal: ApiPrincipal) -> Token:
    return current_principal.set(principal)


def get_principal() -> ApiPrincipal | None:
    return current_principal.get()


def require_principal() -> ApiPrincipal:
    principal = current_principal.get()
    if principal is None:
        raise NotAuthorized("no authenticated principal")
    return principal


def principal_from_key_record(record: dict) -> ApiPrincipal:
    """Build a principal from a public key record. A key is 'admin' iff it can approve.

    ``first_party`` IS READ FROM THE RECORD AND DEFAULTS TO FALSE.

    An API key is first-party by construction -- ``POST /v1/api-keys`` is
    human-admin-only (``api_keys.py::_require_human_admin``) and there is no
    DCR or self-service path that mints one. ``create_api_key`` therefore
    stamps ``first_party: True`` on every new record, so that the property is
    a fact about the stored row rather than a fact about a comment, and the
    ``config:write`` authoring gate in ``src/security/admin_gate.py`` can check
    it the same way it checks an OAuth token's.

    THE DEFAULT IS FALSE, DELIBERATELY, and it fails CLOSED for the keys minted
    before the flag existed. Defaulting those to True would be a silent
    widening of every historical key. It costs nothing: key scopes are
    immutable (there is no scope-update route -- ``key_store`` offers create,
    revoke and read only), so no pre-existing key can hold ``config:write``
    and none of them can reach the authoring gate at all.
    """
    # console:* only ever arrives via the boundary-signed assertion, never a key row.
    scopes = strip_console_scopes(record.get("scopes") or [])
    return ApiPrincipal(
        actor=record["key_id"],
        actor_type="api_key",
        email=record["owner_email"],
        scopes=scopes,
        is_admin=ADMIN_SCOPE in scopes,
        first_party=bool(record.get("first_party")),
    )


OAUTH_ACTOR_TYPE = "oauth_user"

# Spec section 2: every logged-in human gets these two, always. Admins
# additionally get ADMIN_SCOPE (approvals:write). Nothing else -- audit:read
# in particular stays admin-API-key territory.
OAUTH_BASE_SCOPES = frozenset({"requests:create", "requests:read"})

FIRST_PARTY_ADMIN_SCOPES = frozenset({"audit:read"})


def principal_from_oauth_token_record(record: dict, *, admin_emails) -> ApiPrincipal:
    """Build a principal from a verified OAuth access-token record.

    ``actor`` is the EMAIL, not the token id: an audit row must name the human
    who acted, and a token id names only a credential. (This differs from the
    API-key principal, whose ``actor`` is the key_id -- there the key IS the
    accountable identity, since one key may be shared by a fleet of agents.)

    **Scopes are computed here, per request, and never stored on the token
    row** (spec section 4). That is what makes an ``admin_users`` change take
    effect on the caller's next call rather than their next login.

    ``actor_type`` is ``"oauth_user"``, deliberately NOT ``"user"``:
    ``ApiPrincipal.has_scope`` treats ``actor_type == "user" and is_admin`` as
    holding EVERY scope (the SPA-JWT shortcut, where the route's own
    AdminPrincipal guard is the real authority). An OAuth principal must not
    take that shortcut -- its explicit scope set is the authority,
    which is what keeps ``audit:read`` denied for every admin EXCEPT one holding
    a first-party token (2026-08-14 spec section 4) -- an explicit union in the
    scope computation below, never a blanket bypass.

    **Agent context (2026-08-26 agent-access spec, section 9).** When the
    stored token record carries ``agent_context`` (set once at issuance by
    ``src.api.oauth.store.issue_token`` from the ``AGENT_OAUTH_CLIENT_IDS``
    allowlist, and copied verbatim -- never recomputed -- on refresh), the
    computed ``scopes``/``is_admin`` above are OVERRIDDEN unconditionally: an
    agent principal always gets exactly the two base scopes and
    ``is_admin=False``, even when its email sits on the admin allowlist. This
    is deliberately a hard override applied AFTER the admin computation, not a
    branch woven into it -- an administrator's agent-marked token must never
    inherit admin power by accident of a future edit to the block above.
    """
    email = str(record.get("email") or "").strip()
    normalized = email.casefold()
    allowlist = {entry.strip().casefold() for entry in (admin_emails or []) if isinstance(entry, str) and entry.strip()}
    is_admin = bool(normalized) and normalized in allowlist
    first_party = bool(record.get("first_party"))
    agent_context = bool(record.get("agent_context"))
    scopes = set(OAUTH_BASE_SCOPES)
    if is_admin:
        scopes.add(ADMIN_SCOPE)
        # Union, not replacement, and ADMIN-GATED: a first-party NON-admin gets
        # exactly the base scopes, same as any other logged-in human. First
        # -party trust widens what an administrator may do; it never promotes
        # anyone to administrator.
        if first_party:
            scopes |= FIRST_PARTY_ADMIN_SCOPES
    if agent_context:
        # Unconditional override -- see docstring above. Recomputed from
        # OAUTH_BASE_SCOPES rather than trusting `scopes` to already equal it,
        # so this is correct even if a future change adds a third branch above
        # that widens `scopes` for some other reason.
        scopes = set(OAUTH_BASE_SCOPES)
        is_admin = False
    return ApiPrincipal(
        actor=email,
        actor_type=OAUTH_ACTOR_TYPE,
        email=email,
        scopes=frozenset(scopes),
        is_admin=is_admin,
        session_id=str(record.get("session_id") or ""),
        first_party=first_party,
        agent_context=agent_context,
        client_id=str(record.get("client_id") or ""),
    )


_AGENT_CONTEXT_FORBIDDEN_MESSAGE = "This action is not available to an agent-context credential."


def require_not_agent(principal: ApiPrincipal) -> ApiPrincipal:
    """Raise the structured ``agent_context_forbidden`` 403 iff ``principal``
    is agent-marked; otherwise return it unchanged.

    Shared guard for every admin-shaped surface an agent token must never
    reach: the MCP ``approve_request``/``deny_request`` tools (called AFTER
    the scope check there, so the error is specific rather than a generic
    scope denial -- see src.api.mcp_tools), the SCIM auth dependency, and the
    config/policies/workflows admin routers' shared choke points
    (``src.api.auth.require_admin`` and ``config.py``'s own
    ``_require_admin_actor``, which does not sit under ``require_admin``).

    Raises ``ApiError`` (not ``NotAuthorized``): ``NotAuthorized.code`` is
    class-fixed to ``"not_authorized"`` and cannot carry a distinct code, and
    ``src.api.errors.install_exception_handlers`` renders an ``ApiError``
    straight from its own ``.status``/``.code`` -- exactly the shape this
    guard needs to produce a dedicated, testable code rather than reusing the
    generic 403 an admin-less principal already gets for free.
    """
    require_agent_context_allowed(principal.agent_context)
    return principal


def require_agent_context_allowed(agent_context: bool) -> None:
    """The bare-bool core of :func:`require_not_agent`.

    Exists as its own function because two admin choke points --
    ``src.api.auth.require_admin`` and ``src.api.routers.config``'s own
    ``_require_admin_actor`` -- read this flag off ``src.api.auth.Principal``,
    a SEPARATE dataclass from ``ApiPrincipal`` (see that module's docstring on
    why the two types exist). Both call this directly on
    ``principal.agent_context`` rather than constructing a throwaway
    ``ApiPrincipal`` just to satisfy :func:`require_not_agent`'s signature.
    """
    if agent_context:
        raise ApiError("agent_context_forbidden", _AGENT_CONTEXT_FORBIDDEN_MESSAGE, 403)
