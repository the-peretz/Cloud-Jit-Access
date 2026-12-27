"""Scheme guard for outbound ``urllib`` calls.

Deliberately imports nothing first-party: importing it must not widen any
Lambda's import closure (tests/terraform pin the closure's env reads).
"""

import urllib.request
from urllib.parse import urlparse


class InsecureUrlError(ValueError):
    """The URL is not an https URL with a host. A ValueError subclass, so a
    caller's own ``except Exception`` still logs a self-explanatory class."""


def require_https(url: str) -> str:
    """Return ``url`` unchanged if it is https with a host, else raise.

    ``urllib.request.urlopen`` also serves ``file:``, ``ftp:`` and ``http:``;
    every URL we fetch is configuration that must be https. The error names the
    scheme only, never the query string, userinfo or host: those can carry
    codes and secrets.

    Control characters and whitespace anywhere are refused: ``urlparse`` strips
    some of them, so the guard would otherwise validate a different string from
    the one urllib dispatches on.
    """
    if not isinstance(url, str) or not url:
        raise InsecureUrlError("refusing empty or non-string URL")
    if any(ord(char) < 0x20 or ord(char) == 0x7F or char.isspace() for char in url):
        raise InsecureUrlError("refusing URL containing control or whitespace characters")
    parsed = urlparse(url)
    if parsed.scheme.lower() != "https":
        raise InsecureUrlError(f"refusing non-https URL (scheme={parsed.scheme!r})")
    if not parsed.hostname:
        raise InsecureUrlError("refusing URL with no host")
    return url


def scheme_and_host(url: object) -> tuple[str, str]:
    """``(scheme, host)`` of ``url`` for log lines, never raising.

    Anything unparseable (control characters, broken IPv6 brackets, non-str)
    comes back as ``"unparseable"`` so a diagnostic can never turn a refusal
    into a crash. Query, path and userinfo are never returned.
    """
    if not isinstance(url, str):
        return "unparseable", "unparseable"
    try:
        parsed = urlparse(url)
        return parsed.scheme or "none", parsed.hostname or "none"
    except ValueError:
        return "unparseable", "unparseable"


class HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects only when the target is https.

    The stdlib handler also follows https -> http and https -> ftp and forwards
    the Authorization header to the new target. ``newurl`` arrives already
    joined against the request URL, so a relative Location stays https.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            require_https(newurl)
        except InsecureUrlError:
            scheme, host = scheme_and_host(newurl)
            raise InsecureUrlError(f"refusing redirect to non-https target (scheme={scheme!r} host={host!r})") from None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def https_only_opener() -> urllib.request.OpenerDirector:
    """An opener whose redirect handling is :class:`HttpsOnlyRedirectHandler`."""
    return urllib.request.build_opener(HttpsOnlyRedirectHandler)
