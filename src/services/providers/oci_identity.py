"""Local Oracle Cloud identity resolution: reads only the OciUsers cache and CloudAccess-Config.

Never calls Oracle and never invokes the lane. Imported only by ``lane_proxy``.
"""

import logging

from src.config import get_table_name
from src.core.oci import expected_tenancies, users_cache_key
from src.services.dynamo import get_config_value, get_user_id
from src.services.providers.base import _notify_user_not_found

logger = logging.getLogger(__name__)

_CLOUD_LABEL = "Oracle Cloud"


def _failure(error: str) -> dict:
    return {"status": "failure", "success": False, "error": error}


def needs_baseline(request) -> bool:
    """Oracle takes no access-list baseline."""
    return False


def resolve_snapshot(email: str, account_id: str, role_name: str, *, notify: bool = True) -> dict:
    """Alicloud-shaped snapshot: the tenancy's cached domain user id and the role's group id in that tenancy."""
    user_id = get_user_id(get_table_name("oci_users"), users_cache_key(account_id, email))
    if not user_id:
        if notify:
            _notify_user_not_found(email, _CLOUD_LABEL)
        return _failure(f"User {email} not found in Oracle Cloud tenancy {account_id}.")
    group_ids = get_config_value("oci_group_ids") or {}
    group_id = (group_ids.get(role_name) or {}).get(account_id)
    if not group_id:
        return _failure(f"Group id for '{role_name}' in tenancy {account_id} not found in Config table.")
    return {
        "status": "success",
        "success": True,
        "error": None,
        "provider_principal_id": user_id,
        "provider_permission_id": group_id,
    }


def add_payload(
    *, account_id: str, principal_id: str, permission_id: str, request_id: str | None, expires_epoch: int
) -> dict:
    """The lane add body. Oracle's membership is not keyed by request, so ``request_id`` is ignored."""
    return {
        "tenancy": account_id,
        "group_id": permission_id,
        "user_id": principal_id,
        "expires_epoch": expires_epoch,
    }


def remove_payload(*, account_id: str, principal_id: str, permission_id: str, request_id: str | None) -> dict:
    return {"tenancy": account_id, "group_id": permission_id, "user_id": principal_id}


def accounts_payload() -> dict:
    return {"expected_tenancies": list(expected_tenancies(get_config_value("oci_group_ids") or {}))}


def verify_user(email: str) -> bool:
    group_ids = get_config_value("oci_group_ids") or {}
    table = get_table_name("oci_users")
    return any(get_user_id(table, users_cache_key(tenancy, email)) for tenancy in expected_tenancies(group_ids))
