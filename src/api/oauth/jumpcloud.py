"""The server-side OIDC legs: code exchange and ID-token verification.

**Key resolution and the algorithm allowlist are REUSED, not reimplemented.**
``src/api/auth.py`` already owns a hardened JWKS path -- TTL cache,
rate-limited forced refresh on a kid miss, an RS256-only allowlist that is what
blocks ``alg=none`` and HS256 algorithm confusion. This module calls
``auth._resolve_signing_key`` and passes ``auth.ALLOWED_ALGORITHMS`` straight
into ``jwt.decode``. A second key-resolution implementation would be a second
thing to get wrong and a second thing to remember to harden.

What is verified differently from ``auth.verify_token``, and why:

* ``aud`` is the BROKER's client id, not the SPA's -- different application.
* ``nonce`` must equal the value bound to this flow row. That is what stops an
  ID token minted for a different login being replayed into this one; the SPA
  path has no equivalent because it never brokers a flow.
* The configured email verification claim must be the boolean True in
  the signed ID token. We never fall back to userinfo.

HTTP goes through ``urllib.request`` rather than httpx: ``requirements.txt``
pins no HTTP client, and ``src/api/auth.py``'s ``fetch_jwks`` /
``fetch_userinfo`` already establish urllib as this codebase's seam. ``post_form``
is kept as a thin named wrapper for the same reason those are -- so tests can
patch the network boundary directly.

Nothing here logs a code, a token, or the client secret.
"""

from __future__ import annotations

import json
import logging
import urllib.parse
import urllib.request

import jwt

from src.api import auth
from src.core.safe_url import InsecureUrlError, https_only_opener, require_https, scheme_and_host

logger = logging.getLogger(__name__)

TOKEN_EXCHANGE_TIMEOUT_SECONDS = 5

# Refuses redirects to a non-https target; the stdlib default would follow them.
_OPENER = https_only_opener()


def post_form(url: str, data: dict, *, headers: dict | None = None) -> dict | None:
    """POST an application/x-www-form-urlencoded body, parse a JSON response.

    Returns ``None`` for a non-200 status. Raises ``InsecureUrlError`` (a
    ``ValueError``) before any network call for a non-https URL or a redirect to
    one, and lets transport errors (``URLError``, timeouts) and a malformed JSON
    body propagate -- ``exchange_code`` is the caller that turns them into
    ``None``. Never logs the body (it carries the authorization code and the
    client secret).
    """
    encoded = urllib.parse.urlencode(data).encode("utf-8")
    request = urllib.request.Request(
        require_https(url),
        data=encoded,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            **(headers or {}),
        },
        method="POST",
    )
    with _OPENER.open(request, timeout=TOKEN_EXCHANGE_TIMEOUT_SECONDS) as response:
        if getattr(response, "status", 200) != 200:
            return None
        return json.loads(response.read().decode("utf-8"))


def exchange_code(code: str, *, broker: dict, redirect_uri: str) -> dict | None:
    """Exchange an OIDC authorization code for its token response.

    Confidential-client exchange: the broker's secret goes in the POST body,
    server to server, and never touches a URL a browser follows. Returns the
    parsed response, or ``None`` on any failure.
    """
    try:
        result = post_form(
            broker["token_endpoint"],
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "client_id": broker["client_id"],
                "client_secret": broker["client_secret"],
            },
        )
    except InsecureUrlError as error:
        # A permanent misconfiguration or a refused downgrade redirect, not a blip: ERROR.
        # ``detail`` is the guard's own message (scheme/host only, and it says
        # "redirect" for a refused redirect); never the query string, code or secret.
        scheme, host = scheme_and_host(broker.get("token_endpoint"))
        logger.error(
            "oidc token endpoint refused (exception_class=%s detail=%s endpoint_scheme=%r endpoint_host=%r)",
            type(error).__name__,
            error,
            scheme,
            host,
        )
        return None
    except Exception as error:
        # Exception CLASS only. An HTTPError's message can echo the request.
        logger.warning("oidc code exchange failed (exception_class=%s)", type(error).__name__)
        return None
    if not isinstance(result, dict):
        logger.warning("oidc code exchange returned no usable body")
        return None
    return result


def verify_id_token(id_token, *, broker: dict, nonce: str) -> str | None:
    """Verify an OIDC ID token and return the verified email, or ``None``.

    Every failure returns ``None`` with a server-side-only reason, exactly like
    ``auth.verify_token``'s single opaque 401: distinguishing "expired" from
    "bad signature" to a caller is an enumeration oracle.
    """
    if not isinstance(id_token, str) or not id_token.strip():
        return None
    token = id_token.strip()

    try:
        key = auth._resolve_signing_key(token, broker["jwks_url"])
    except Exception as error:
        logger.warning(
            "oidc id token key resolution failed (exception_class=%s)",
            type(error).__name__,
        )
        return None

    try:
        claims = jwt.decode(
            token,
            key=key,
            algorithms=auth.ALLOWED_ALGORITHMS,
            audience=broker["client_id"],
            issuer=broker["issuer"],
            leeway=auth.CLOCK_SKEW_LEEWAY_SECONDS,
            options={
                "require": ["exp", "iss", "aud"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_nbf": True,
                "verify_iat": True,
                "verify_aud": True,
                "verify_iss": True,
            },
        )
    except jwt.PyJWTError as error:
        logger.warning("oidc id token rejected (%s)", type(error).__name__)
        return None

    # The nonce binds this token to OUR flow. Compared before the email is
    # read so a replayed token never yields an identity at all.
    # ``not nonce`` rejects outright when there is no expected nonce to bind
    # against (None/empty) -- unreachable today (/oauth/authorize always mints
    # one via secrets.token_urlsafe), but a bare `!=` would fail OPEN in that
    # case (None == None), so this is hardened rather than left load-bearing
    # on a caller always supplying one.
    if not nonce or claims.get("nonce") != nonce:
        logger.warning("oidc id token nonce mismatch")
        return None

    email = claims.get(broker.get("email_claim", "email"))
    if not isinstance(email, str) or not email.strip():
        logger.warning("oidc id token carries no email")
        return None
    # `is True`, not truthy: "true"/1/"yes" are truthy and are NOT a verified
    # email. Absent is treated exactly like false -- fail closed.
    if claims.get(broker.get("email_verified_claim", "email_verified")) is not True:
        logger.warning("oidc id token email is not verified")
        return None
    return email.strip().lower()
