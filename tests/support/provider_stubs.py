"""Shared behaviour for stand-in providers that keep one assignment per user, account and permission."""

from unittest.mock import MagicMock

SNAPSHOT = {"provider_principal_id": "principal-1", "provider_permission_id": "permission-1"}


def without_existing_assignment(provider: MagicMock) -> MagicMock:
    """The requester holds nothing yet, and the identifiers the lookup needs resolve."""
    provider.has_direct_assignment.return_value = False
    provider.prepare_role_assignment.return_value = {"success": True, **SNAPSHOT}
    return provider
