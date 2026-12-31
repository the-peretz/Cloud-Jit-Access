"""Redirect-URI rules. This module is the open-redirect guard.

Two separate jobs, deliberately separate functions:

* :func:`is_valid_redirect_uri` decides what may be REGISTERED. https, or a
  loopback http URI per RFC 8252 (native clients cannot use https on
  localhost). Nothing else, ever.
* :func:`redirect_uri_matches` decides whether a redirect_uri presented at
  /oauth/authorize matches one already registered. Exact string equality, with
  exactly one exception (RFC 8252 section 7.3): for a loopback URI the PORT may
  differ, because a native client binds an ephemeral port it could not have
  known at registration time. Every other component -- scheme, host, path,
  query -- must match byte for byte.

The loopback host set is a literal allowlist (``127.0.0.1``, ``localhost``,
``::1``) compared against the parsed HOSTNAME, never a substring test:
``http://127.0.0.1.evil.test/`` contains "127.0.0.1" and resolves to an
attacker's server. ``localhost`` and ``127.0.0.1`` are also NOT treated as
aliases of each other -- a client registers one spelling and must present the
same one, since treating them as interchangeable widens the match for no real
client's benefit.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

MAX_REDIRECT_URIS = 5

#: Compared against the parsed hostname, never as a substring of the URI.
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


#: Host and port only. Userinfo, backslashes, percent escapes and non-ASCII
#: (register the punycode form) can make a browser go somewhere other than the
#: host a person reads.
_PLAIN_AUTHORITY_RE = re.compile(r"[A-Za-z0-9._~\[\]:-]+")


def _split(uri):
    if not isinstance(uri, str) or not uri.strip():
        return None
    try:
        parts = urlsplit(uri.strip())
    except ValueError:
        return None
    if not parts.scheme or not parts.netloc:
        return None
    return parts


def _is_loopback(parts) -> bool:
    hostname = parts.hostname
    return isinstance(hostname, str) and hostname.lower() in LOOPBACK_HOSTS


def redirect_host(uri) -> str | None:
    """The ``host[:port]`` a browser is sent to, or ``None`` if it is not plain."""
    parts = _split(uri)
    if parts is None or not _PLAIN_AUTHORITY_RE.fullmatch(parts.netloc):
        return None
    return parts.netloc.lower()


def is_valid_redirect_uri(uri) -> bool:
    """True iff ``uri`` may be registered as a redirect target."""
    parts = _split(uri)
    if parts is None:
        return False
    # RFC 6749 3.1.2: the redirect endpoint MUST NOT include a fragment. A
    # fragment is also the classic vector for smuggling a second target past a
    # prefix check, so this is rejected outright rather than stripped.
    if parts.fragment:
        return False
    if redirect_host(uri) is None:
        return False
    scheme = parts.scheme.lower()
    if scheme == "https":
        return True
    if scheme == "http" and _is_loopback(parts):
        return True
    return False


def validate_redirect_uris(uris) -> list[str]:
    """Return the list unchanged, or raise ``ValueError``.

    The list is capped so a registration cannot become a storage amplifier,
    and ONE bad entry rejects the whole registration rather than being
    silently dropped -- a client that believes it registered a URI we discarded
    would fail confusingly later, at authorize time.
    """
    if not isinstance(uris, list) or not uris:
        raise ValueError("redirect_uris must be at least one URI (a non-empty list)")
    if len(uris) > MAX_REDIRECT_URIS:
        raise ValueError(f"at most {MAX_REDIRECT_URIS} redirect_uris may be registered")
    for uri in uris:
        if not is_valid_redirect_uri(uri):
            raise ValueError("each redirect_uri must be https, or http on a loopback host")
    return list(uris)


def redirect_uri_matches(registered, presented) -> bool:
    """Exact match, with the RFC 8252 loopback-port exception and nothing else."""
    if not isinstance(registered, str) or not isinstance(presented, str):
        return False
    if not registered or not presented:
        return False
    if registered == presented:
        return True

    registered_parts = _split(registered)
    presented_parts = _split(presented)
    if registered_parts is None or presented_parts is None:
        return False
    if not (_is_loopback(registered_parts) and _is_loopback(presented_parts)):
        return False
    # Loopback: everything except the port must still match exactly, including
    # the hostname SPELLING (127.0.0.1 is not localhost) and the query string.
    return (
        registered_parts.scheme == presented_parts.scheme
        and (registered_parts.hostname or "").lower() == (presented_parts.hostname or "").lower()
        and registered_parts.path == presented_parts.path
        and registered_parts.query == presented_parts.query
        and not registered_parts.fragment
        and not presented_parts.fragment
    )
