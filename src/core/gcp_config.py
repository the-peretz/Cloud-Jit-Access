"""Google Cloud role config readers.

Its own module (not ``core.config``) so ``services.revocation``, which the GitHub workers import, does not
pull ``core.config``'s lazy provider-registry import into their closure.
"""

from src.services.dynamo import get_config_value


def gcp_role_config() -> tuple[dict, dict]:
    """``(gcp_role_ids, gcp_role_limits)`` from config, each ``{}`` when absent or not a map.

    Raises on an unreadable config table: the callers clamp durations, and a clamp that silently
    saw no limits would drop every role rather than fail visibly.
    """
    ids = get_config_value("gcp_role_ids")
    limits = get_config_value("gcp_role_limits")
    return (ids if isinstance(ids, dict) else {}), (limits if isinstance(limits, dict) else {})
