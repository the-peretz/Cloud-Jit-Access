"""Public broker URL and confidential OIDC client configuration.

Set the CloudAccess-Config item ``oidc_broker`` to a map containing client_id,
issuer, jwks_uri, authorization_endpoint and token_endpoint. Optional
email_claim and email_verified_claim select top-level ID token claims.
Store the secret separately using SSM_OIDC_BROKER_CLIENT_SECRET or the
direct OIDC_BROKER_CLIENT_SECRET environment variable for local use.

With no oidc_broker item, existing JumpCloud deployments continue to use
SSM_JUMPCLOUD_BROKER_CLIENT_SECRET or JUMPCLOUD_BROKER_CLIENT_SECRET and
the following CloudAccess-Config settings. Both modes use api_base_url
and a separate confidential app registered for <api-base>/oauth/callback.

    api_base_url                        our public base, e.g.
                                        https://example123.execute-api.us-east-1
                                        .amazonaws.com/Prod
    jumpcloud_broker_client_id          the broker app's client id
    jumpcloud_issuer                    reused from the SPA's config -- same IdP
    jumpcloud_jwks_url                  reused, same key set
    jumpcloud_authorization_endpoint    optional; defaults to issuer + /oauth2/auth
    jumpcloud_token_endpoint            optional; defaults to issuer + /oauth2/token
"""

from __future__ import annotations

import logging
from urllib.parse import urlsplit

from src.api.errors import ApiError
from src.config import _get_ssm_secret
from src.core.safe_url import require_https
from src.services.dynamo import get_config_value

logger = logging.getLogger(__name__)

RESOURCE_METADATA_PATH = "/.well-known/oauth-protected-resource"
AS_METADATA_PATH = "/.well-known/oauth-authorization-server"

# Ory Hydra's conventional paths -- JumpCloud runs Hydra, and the SPA's own
# userinfo default in src/api/auth.py uses the same convention. Overridable
# per-key so a JumpCloud path change is a config edit, not a deploy.
_DEFAULT_AUTHORIZE_SUFFIX = "/oauth2/auth"
_DEFAULT_TOKEN_SUFFIX = "/oauth2/token"

_MISCONFIGURED = "The OAuth broker is not configured"


def _text(key: str) -> str | None:
    value = get_config_value(key)
    return value.strip() if isinstance(value, str) and value.strip() else None


def get_api_base_url() -> str:
    """Our own public base URL, no trailing slash.

    Every URL this module emits is absolute and derived from here rather than
    from the inbound request's Host header: a Host header is attacker
    controlled, and an attacker-chosen ``authorization_endpoint`` in a
    discovery document would redirect a real user's login to a site of their
    choosing.
    """
    base = _text("api_base_url")
    if base is None:
        logger.error("api_base_url is not set in CloudAccess-Config")
        raise ApiError("server_error", _MISCONFIGURED, 500)
    return base.rstrip("/")


def get_api_base_url_or_none() -> str | None:
    """Same, but ``None`` instead of raising. For paths where a missing base
    URL must degrade (the /mcp 401's WWW-Authenticate header) rather than
    turn a correct rejection into a 500."""
    try:
        return get_api_base_url()
    except Exception:
        return None


def _oidc_config(settings: object) -> dict:
    """Validate a complete provider before redirecting or reading a secret."""
    if not isinstance(settings, dict):
        raise ValueError

    def field(name: str, default: str | None = None) -> str:
        value = settings.get(name, default)
        if not isinstance(value, str) or not value.strip():
            raise ValueError
        return value.strip()

    def endpoint(name: str) -> str:
        url = require_https(field(name))
        parsed = urlsplit(url)
        # The authorize route appends its own query string.
        if parsed.username is not None or "#" in url or "\\" in url:
            raise ValueError
        if name in ("issuer", "authorization_endpoint") and "?" in url:
            raise ValueError
        return url

    return {
        "provider": "oidc",
        "client_id": field("client_id"),
        "issuer": endpoint("issuer"),
        "jwks_url": endpoint("jwks_uri"),
        "authorization_endpoint": endpoint("authorization_endpoint"),
        "token_endpoint": endpoint("token_endpoint"),
        "email_claim": field("email_claim", "email"),
        "email_verified_claim": field("email_verified_claim", "email_verified"),
    }


def get_broker_public_config() -> dict:
    """The broker's NON-SECRET settings: everything /oauth/authorize needs.

    The Terraform baseline keeps the secret separate until callback. In console
    mode the boundary reads one encrypted document so settings and credentials
    stay on the same revision. Only non-secret fields leave this helper.
    """
    from src.security.identity_console import active_broker

    try:
        override = active_broker()
    except Exception:
        raise ApiError("server_error", _MISCONFIGURED, 500) from None
    return override or _baseline_public_config()


def _baseline_public_config():
    settings = get_config_value("oidc_broker")
    if settings is not None:
        try:
            return _oidc_config(settings)
        except ValueError:
            logger.error("Invalid oidc_broker configuration")
            raise ApiError("server_error", _MISCONFIGURED, 500) from None

    client_id = _text("jumpcloud_broker_client_id")
    issuer = _text("jumpcloud_issuer")
    jwks_url = _text("jumpcloud_jwks_url")
    if not (client_id and issuer and jwks_url):
        logger.error("JumpCloud broker config incomplete")
        raise ApiError("server_error", _MISCONFIGURED, 500)
    stripped_issuer = issuer.rstrip("/")
    return {
        "issuer": issuer,
        "client_id": client_id,
        "jwks_url": jwks_url,
        "authorization_endpoint": (
            _text("jumpcloud_authorization_endpoint") or stripped_issuer + _DEFAULT_AUTHORIZE_SUFFIX
        ),
        "token_endpoint": (_text("jumpcloud_token_endpoint") or stripped_issuer + _DEFAULT_TOKEN_SUFFIX),
    }


def get_broker_config() -> dict:
    """The public settings PLUS the client secret, for the /oauth/callback
    exchange only. Every field required."""
    from src.security.identity_console import active_broker

    try:
        override = active_broker(secret=True)
        if override:
            return override
        public = _baseline_public_config()
        if public.get("provider") == "oidc":
            client_secret = _get_ssm_secret("SSM_OIDC_BROKER_CLIENT_SECRET", "OIDC_BROKER_CLIENT_SECRET")
        else:
            client_secret = _get_ssm_secret("SSM_JUMPCLOUD_BROKER_CLIENT_SECRET", "JUMPCLOUD_BROKER_CLIENT_SECRET")
    except Exception as error:
        # Exception CLASS only -- an SSM error message can echo a parameter
        # path, and nothing about the secret may reach a log line.
        logger.error(
            "OIDC broker secret unavailable (exception_class=%s)",
            type(error).__name__,
        )
        raise ApiError("server_error", _MISCONFIGURED, 500)
    if not (isinstance(client_secret, str) and client_secret.strip()):
        raise ApiError("server_error", _MISCONFIGURED, 500)

    return {**public, "client_secret": client_secret.strip()}


def protected_resource_metadata() -> dict:
    """RFC 9728: this API is a protected resource; we are also its AS."""
    base = get_api_base_url()
    return {
        # Same expression canonical_resource_uri() returns -- the value we
        # publish here and the value we demand in RFC 8707 `resource`
        # indicators must never drift apart.
        "resource": f"{base}/mcp",
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        "resource_documentation": f"{base}/docs",
    }


def authorization_server_metadata() -> dict:
    """RFC 8414: what this authorization server supports.

    Deliberately narrow. ``code`` only (no implicit, no password), ``S256``
    only (advertising ``plain`` would invite a client to use the method
    /oauth/authorize rejects), ``none`` for token endpoint auth (our clients
    are public and hold no secret), and no introspection endpoint (does not
    exist, spec section 6, YAGNI).

    A revocation endpoint (``/oauth/revoke``, RFC 7009) IS advertised here as
    ``revocation_endpoint`` (RFC 8414), added 2026-08-14 when the SPA
    migration made ``/oauth/revoke`` a first-class part of the surface.
    """
    base = get_api_base_url()
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/oauth/authorize",
        "token_endpoint": f"{base}/oauth/token",
        "registration_endpoint": f"{base}/oauth/register",
        "revocation_endpoint": f"{base}/oauth/revoke",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": ["mcp"],
    }


def canonical_resource_uri() -> str:
    """The canonical MCP resource URI this server issues tokens FOR.

    RFC 8707 resource indicators, required by the MCP authorization spec
    (2025-11-25): a client MUST send ``resource`` on both the authorization
    and token requests, and a server MUST reject a request naming a resource
    it does not serve. This is the anti-token-redirection control -- it stops
    an access token minted for THIS server being obtained under the pretence
    of being for a different one.

    Exactly the value :func:`protected_resource_metadata` publishes as
    ``resource``, derived from the same expression, so the document a client
    discovers and the value we then demand can never disagree.
    """
    return f"{get_api_base_url()}/mcp"


def resource_indicator_is_acceptable(presented) -> bool:
    """True iff ``presented`` may be used as a ``resource`` indicator.

    ABSENT (``None``/empty) is ACCEPTED: the parameter post-dates clients
    already in the field, and the MCP spec's own transition guidance is that
    a server should not break a client that omits it. Present-but-wrong is
    REJECTED -- that is the case the control exists for.

    Comparison is exact-string against :func:`canonical_resource_uri`, with
    one normalization: trailing slashes are stripped from both sides (via
    ``str.rstrip("/")``) before comparing, since RFC 8707 resource indicators
    are compared as URIs and ``.../mcp`` and ``.../mcp/`` denote the same
    resource. Nothing else is normalized -- no case folding, no default-port
    elision -- because every other difference is a different resource.
    """
    if presented is None or presented == "":
        return True
    if not isinstance(presented, str):
        return False
    return presented.rstrip("/") == canonical_resource_uri().rstrip("/")


def resource_metadata_url() -> str | None:
    """The absolute URL of the protected-resource document, or ``None`` when
    the base URL is unconfigured."""
    base = get_api_base_url_or_none()
    return f"{base}{RESOURCE_METADATA_PATH}" if base else None
