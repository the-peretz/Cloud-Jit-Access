"""The confirmation step for registered (not first-party) OAuth clients.

Anyone can register a client, so before such a sign-in goes to the identity
provider the person sees which application asks and which host receives the
result, and continues with a form POST. Two cookies carry it: one ties the
POST to the page that was served, the other ties /oauth/callback to the
browser that pressed Continue.
"""

from __future__ import annotations

import base64
import hashlib
import html
import unicodedata

from fastapi.responses import HTMLResponse, Response

from src.api.oauth.tokens import FLOW_TTL_SECONDS
from src.api.oauth.validation import LOOPBACK_HOSTS

#: The name shown for a client that did not give a readable one.
DEFAULT_CLIENT_NAME = "MCP client"

_STYLE = (
    "body{font-family:system-ui,sans-serif;margin:3rem auto;max-width:32rem;padding:0 1rem;line-height:1.5}"
    ".value{font-weight:600;overflow-wrap:anywhere;border:1px solid #888;border-radius:4px;padding:.5rem}"
    "button{font:inherit;padding:.5rem 1.25rem;margin-right:.5rem}"
)

# No form-action directive, deliberately. Chrome applies it to every redirect
# that follows the POST too: the identity provider, any provider it federates
# to, our callback and the client's own address. That list is not knowable here,
# and the page runs no script and loads nothing that could add a form.
_STYLE_HASH = base64.b64encode(hashlib.sha256(_STYLE.encode()).digest()).decode()
_CONTENT_SECURITY_POLICY = (
    f"default-src 'none'; style-src 'sha256-{_STYLE_HASH}'; base-uri 'none'; frame-ancestors 'none'"
)

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": _CONTENT_SECURITY_POLICY,
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}

_COOKIE_ATTRIBUTES = {"path": "/", "secure": True, "httponly": True, "samesite": "lax"}


def _cookie_name(kind: str, key: str) -> str:
    # One name per sign-in, so two tabs signing in at once do not overwrite each other.
    return f"__Host-{kind}-{hashlib.sha256(key.encode('utf-8', 'surrogateescape')).hexdigest()[:16]}"


def page_cookie_name(confirmation_id: str) -> str:
    return _cookie_name("confirm", confirmation_id)


def browser_cookie_name(state: str) -> str:
    return _cookie_name("signin", state)


def set_cookie(response: Response, name: str, value: str) -> None:
    response.set_cookie(name, value, max_age=FLOW_TTL_SECONDS, **_COOKIE_ATTRIBUTES)


def clear_cookie(response: Response, name: str) -> None:
    response.delete_cookie(name, **_COOKIE_ATTRIBUTES)


def _printable(text: str) -> str:
    """Drop control and formatting characters, which can reorder or hide text."""
    return "".join(c for c in text if not unicodedata.category(c).startswith("C"))


def _page(title: str, body: str, status: int) -> HTMLResponse:
    return HTMLResponse(
        status_code=status,
        headers=SECURITY_HEADERS,
        content=(
            '<!doctype html><html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            f"<title>{html.escape(title)}</title><style>{_STYLE}</style></head>"
            f"<body><main><h1>{html.escape(title)}</h1>{body}</main></body></html>"
        ),
    )


def message_page(title: str, message: str, status: int) -> HTMLResponse:
    return _page(title, f"<p>{html.escape(message)}</p>", status)


def confirmation_page(*, client_name: str, redirect_host: str, confirmation_id: str) -> HTMLResponse:
    """``redirect_host`` is ``validation.redirect_host``'s host[:port]."""
    hostname = redirect_host.rsplit(":", 1)[0] if not redirect_host.endswith("]") else redirect_host
    local = " (an application on this computer)" if hostname.strip("[]") in LOOPBACK_HOSTS else ""
    body = (
        "<p>An application is asking to use your access. It calls itself:</p>"
        f'<p class="value">{html.escape(_printable(client_name).strip() or DEFAULT_CLIENT_NAME)}</p>'
        f"<p>If you continue, the result of your sign-in is sent to{local}:</p>"
        f'<p class="value">{html.escape(redirect_host)}</p>'
        "<p>The application chose its own name. Continue only if you started this sign-in yourself "
        "and you recognise the address.</p>"
        # Relative, so it posts to this same path on whatever host served the page.
        '<form method="post" action="authorize">'
        f'<input type="hidden" name="request" value="{html.escape(confirmation_id)}">'
        '<button type="submit" name="decision" value="continue">Continue</button>'
        '<button type="submit" name="decision" value="cancel">Cancel</button>'
        "</form>"
    )
    return _page("Confirm sign-in", body, 200)
