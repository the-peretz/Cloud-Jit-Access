"""Shared ``(actor, actor_type)`` resolution for audit rows.

Every write route needs the SAME answer to "who is this audit row about",
and the correct answer is NOT simply "the injected ``Principal``'s email" --
for an ``api_key`` caller, ``Principal`` (the JWT-era shape FastAPI injects
via ``CurrentPrincipal``/``AdminPrincipal``) carries the key's owner_email,
never its ``key_id`` (``Principal`` has no ``key_id`` field at all; see
``src/api/auth.py::_principal_from_api_key_context``, which drops it when
adapting an ``ApiPrincipal`` onto the ``Principal`` shape for router
compatibility). Auditing the owner_email would make two different keys owned
by the same person indistinguishable in the audit trail -- the exact defect
first fixed in ``src/api/routers/config.py`` (Task 8) and extracted here so a
third and fourth copy-paste don't drift from it.

Sourced from the ``ApiPrincipal`` ContextVar (``src/api/principal.py``),
which ``ApiPrincipal.actor`` documents as exactly "key_id for keys, email for
humans" (see its dataclass field comment) -- the correct value for both
caller kinds, with no branching required by callers of this function.

``fallback`` is duck-typed (only ``.email``/``.actor_type`` are read) rather
than type-hinted as ``src.api.auth.Principal``, so this module never has to
import ``src.api.auth`` -- ``auth.py`` is expected to import call sites of
this helper (via the routers), and importing it back here would be a cycle.
"""

from __future__ import annotations

from typing import Protocol

from src.api.principal import get_principal


class _EmailActorTypePrincipal(Protocol):
    email: str
    actor_type: str


def audit_identity(fallback: _EmailActorTypePrincipal) -> tuple[str, str]:
    """``(actor, actor_type)`` for an audit row.

    ``require_scope``/``require_principal`` already read this exact
    ContextVar for their own scope/identity checks, so by the time any route
    handler's body runs it is populated for any real request that reached
    this far. The fallback to ``fallback.email``/``fallback.actor_type``
    below is therefore defensive, not a documented codepath: it exists so a
    future refactor of the middleware wiring degrades to the pre-existing
    (email-based) identity rather than turning an unexpected gap into a 500
    on an otherwise-successful mutation.
    """
    api_principal = get_principal()
    if api_principal is not None:
        return api_principal.actor, api_principal.actor_type
    return fallback.email, fallback.actor_type
