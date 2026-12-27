"""Actor identity helpers shared across the access-request lifecycle.

``SYSTEM_APPROVER_ID`` lives in ``core.approvals``; this module imports it
from there so callers can keep importing it from either module. It is
intentionally NOT a valid Slack user id so it can never collide with a
real approver.
"""

from src.core import config
from src.core.approvals import SYSTEM_APPROVER_ID


def is_admin(actor: str) -> bool:
    return actor in config.get_admin_user_ids()


def is_system_actor(actor: str) -> bool:
    return actor == SYSTEM_APPROVER_ID
