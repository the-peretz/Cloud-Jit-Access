"""Account-scoped permission candidates for request pickers."""

import logging

from src.core.policies import eligible_permissions
from src.services.dynamo import get_account
from src.services.revocation import validate_account_role_catalog

logger = logging.getLogger(__name__)


def account_role_names(provider: str, account_id: str) -> list[str]:
    """Return picker candidates; check_eligibility at submit remains the boundary."""
    try:
        account = get_account(account_id)
        if account is None:
            logger.warning("Could not read account role catalog for account %s (missing account row)", account_id)
            return []
        roles = validate_account_role_catalog(account, provider)
        return sorted(role["name"] for role in roles)
    except Exception as exc:
        logger.warning(
            "Could not read account role catalog for account %s (%s, code=%s)",
            account_id,
            type(exc).__name__,
            getattr(exc, "code", None),
        )
        return []


def requestable_permissions(email: str, provider: str, account_id: str) -> list[str]:
    """Filter picker candidates; check_eligibility at submit remains the boundary."""
    candidates = account_role_names(provider, account_id)
    if not candidates:
        return []
    return eligible_permissions(email, provider, account_id, candidates)
