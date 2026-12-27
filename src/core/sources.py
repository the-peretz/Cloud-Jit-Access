"""The submission-source vocabulary shared across the request lifecycle.

``source`` records which surface originated a request or a revocation
(slack/web/api/mcp/scim) for the audit trail. ``src.core.requests`` and
``src.core.grants`` both need the same contract -- an unknown value is
rejected, a missing/``None`` (or blank) value is the legacy-absent case and is
left for the caller to coerce (historically ``source or "slack"``).

``scim`` means an IdP de-provisioning event drove this -- never a human
surface. It is used when ``core.grants.revoke`` is called downstream of a
SCIM deactivation/member-removal, not by any user-facing request path.

This module has no imports of its own so either module can depend on it
without creating a cycle.
"""

SOURCES = frozenset({"slack", "web", "api", "mcp", "scim"})

# Sources that may drive a revocation but can never originate a request. ``sandbox`` is the AWS
# sandbox sweep (src.services.sandbox_sweep) closing grants on a pool account; ``scheduler`` is a scheduled
# expiry whose retry was made durable as a retire marker (src.app_revoke). Deliberately outside SOURCES, so
# core.requests keeps rejecting them.
REVOKE_ONLY_SOURCES = frozenset({"sandbox", "scheduler"})

REPLACEABLE_SOURCES = frozenset({"mcp", "api"})
REPLACING_SOURCES = frozenset({"web", "slack"})


def validate_source(source) -> str:
    """Raise ``ValueError`` for an unknown, non-absent ``source``.

    ``None`` and blank/whitespace-only strings are the legacy-absent case and
    are returned as-is -- callers coerce them (``source or "slack"``) rather
    than have this function do it, so the coercion stays visible at the call
    site instead of being hidden in validation.
    """
    if source is None:
        return source
    if isinstance(source, str) and not source.strip():
        return source
    if not isinstance(source, str) or source not in SOURCES:
        raise ValueError(f"unknown submission source: {source!r}")
    return source
