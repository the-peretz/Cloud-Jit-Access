import logging
from typing import Protocol

logger = logging.getLogger(__name__)


class CloudProvider(Protocol):
    def verify_user(self, email: str) -> bool:
        """Check if user exists in this cloud provider."""
        ...

    def list_accounts(self) -> list:
        """Return all member accounts from this cloud provider's organization."""
        ...

    def list_users(self) -> list:
        """Return all users from this cloud provider's SSO directory as [{"email": ..., "user_id": ...}]."""
        ...

    def assign_role(self, email: str, account_id: str, role_name: str) -> dict:
        """Assign access with an explicit success, pending, or failure status."""
        ...

    def check_role_assignment(self, operation_id: str) -> dict:
        """Check an existing asynchronous assignment without creating a new one."""
        ...

    def revoke_role(self, email: str, account_id: str, role_name: str) -> dict:
        """Revoke access from user on account. Returns {"success": bool, "error": str | None}."""
        ...


def _notify_user_not_found(email: str, cloud: str) -> None:
    """DM the configured admin users when a user is not found in the cache.

    Reads admin Slack user IDs from CloudAccess-Config (admin_users), the same
    list used for approvals. Uses deferred imports (heavy, only needed here).
    """
    try:
        from src.services.dynamo import get_config_value
        from src.services.slack_client import get_slack_client

        admin_user_ids = get_config_value("admin_users") or []
        if not admin_user_ids:
            logger.warning(f"_notify_user_not_found: no admin_users configured; skipping DM for {email} [{cloud}]")
            return
        # Was slack_sdk.WebClient(token=config["SLACK_BOT_TOKEN"]). Task 6
        # removed the bot token from get_config(), and this path now reaches
        # Slack through the trusted gateway like every other caller.
        slack_client = get_slack_client()
        text = (
            f":warning: User `{email}` was not found in the *{cloud}* user cache.\n"
            f"They may need to be added to the SSO directory, or wait for the next daily sync."
        )
        for admin_id in admin_user_ids:
            slack_client.chat_postMessage(channel=admin_id, text=text)
    except Exception as e:
        logger.warning(f"_notify_user_not_found: failed to send Slack DM for {email} [{cloud}]: {e}")
