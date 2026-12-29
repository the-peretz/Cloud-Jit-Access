"""Read role settings for a single Azure catalog entry."""

from src.core.azure import RULE_TIMED_ROLES
from src.core.duration_bounds import MAX_ACTION_DURATION_HOURS
from src.core.provider_catalog import ProviderEntry, config_key
from src.services.dynamo import get_config_value


def azure_role_config(entry: ProviderEntry, *, role_ids: object = None) -> tuple[dict, dict]:
    """Return empty maps for missing settings and propagate table read errors."""
    # Lane sync has already read the role IDs before dispatching to its catalog applier.
    ids = get_config_value(config_key(entry, "role_ids")) if role_ids is None else role_ids
    limits = get_config_value(config_key(entry, "role_limits"))
    # Account catalogs are shared across requesters. The effective maximum is
    # selected by the matching access rule and rechecked before scheduling.
    limits = dict(limits) if isinstance(limits, dict) else {}
    if limits and isinstance(ids, dict):
        for role in RULE_TIMED_ROLES.intersection(ids):
            limits.setdefault(role, {"max_hours": MAX_ACTION_DURATION_HOURS})
    return (ids if isinstance(ids, dict) else {}), limits
