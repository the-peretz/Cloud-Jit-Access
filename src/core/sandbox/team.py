"""Team resolution for an AWS sandbox lease.

A person's team is their directory's ``Team-*`` SCIM groups (the groups the bot
already stores), display name with the prefix stripped.

Deliberately NOT built on ``policies.user_group_ids``: that helper folds a read
failure into ``None``, so a directory outage would read as "no team" and send
the person to IT instead of telling them to retry. Here a read failure is a
``Transient``, and "no team" only ever means a clean read found none.
"""

import logging

from src.core import scim_store
from src.core.errors import Transient

logger = logging.getLogger(__name__)

TEAM_PREFIX = "Team-"
DIRECTORY_UNAVAILABLE = "directory_unavailable"


def teams_for(email: str) -> list[str]:
    """The ``Team-*`` group names (prefix stripped, sorted) of an active user.

    An unknown, inactive or group-less user has no team (``[]``). Any read
    failure raises ``Transient(reason_code="directory_unavailable")``.
    """
    normalized = email.strip().lower() if isinstance(email, str) else ""
    if not normalized:
        return []
    try:
        user = scim_store.get_user_record_by_email(normalized)
        if not isinstance(user, dict) or user.get("active") is not True:
            return []
        teams: set[str] = set()
        for group_id in user.get("group_ids") or []:
            if not isinstance(group_id, str) or not group_id:
                continue
            group = scim_store.get_group_record(group_id)
            name = group.get("display_name") if isinstance(group, dict) else None
            if isinstance(name, str) and name.startswith(TEAM_PREFIX):
                stripped = name[len(TEAM_PREFIX) :].strip()
                if stripped:
                    teams.add(stripped)
    except Exception as error:  # noqa: BLE001 -- any directory read failure must be retryable, never "no team"
        logger.error("Could not read the directory for team resolution (exception_class=%s)", type(error).__name__)
        raise Transient(
            "The directory is unavailable; try again shortly.", reason_code=DIRECTORY_UNAVAILABLE
        ) from error
    return sorted(teams)
