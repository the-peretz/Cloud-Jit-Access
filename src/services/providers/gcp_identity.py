"""Local Google Cloud identity resolution: reads only CloudAccess-Config; there is no users cache.

Never calls Google and never invokes the lane. Imported only by ``lane_proxy``.
"""

from src.core.gcp import LEGACY_BASIC_ROLES, is_elevated, member_for
from src.core.gcp_config import gcp_role_config
from src.services.dynamo import get_config_value

#: The proxy reports the lane's removal outcome (removed or absent, held binding, duplicates) for this lane.
REPORTS_REMOVAL_OUTCOME = True


def _failure(error: str) -> dict:
    return {"status": "failure", "success": False, "error": error}


def resolve_snapshot(email: str, account_id: str, role_name: str, *, notify: bool = True) -> dict:
    """The member is derived from the email and the role id comes from config; ``notify`` has no one to tell."""
    role_id = (get_config_value("gcp_role_ids") or {}).get(role_name)
    if not role_id:
        return _failure(f"Role id for '{role_name}' not found in Config table.")
    if role_id in LEGACY_BASIC_ROLES:
        return _failure(f"Role '{role_name}' maps to a legacy basic role, which cannot be granted.")
    return {
        "status": "success",
        "success": True,
        "error": None,
        "provider_principal_id": member_for(email),
        "provider_permission_id": role_id,
    }


def verify_user(email: str) -> bool:
    """There is no users cache: the lane refuses an unknown member itself."""
    return True


def needs_baseline(request) -> bool:
    """An elevated role takes a before-and-after look at the project's access list. Raises on an unreadable config."""
    _ids, limits = gcp_role_config()
    return is_elevated(request.permission, limits)


def add_payload(
    *, account_id: str, principal_id: str, permission_id: str, request_id: str | None, expires_epoch: int
) -> dict:
    return {
        "project_id": account_id,
        "role": permission_id,
        "member": principal_id,
        "request_id": request_id,
        "expires_epoch": expires_epoch,
    }


def remove_payload(*, account_id: str, principal_id: str, permission_id: str, request_id: str | None) -> dict:
    return {"project_id": account_id, "request_id": request_id}


def accounts_payload() -> dict:
    folders = get_config_value("gcp_excluded_folder_ids")
    # The host folder is always on this list, so an absent key would list every project, host included.
    if not isinstance(folders, list) or not all(isinstance(f, str) and f for f in folders):
        raise ValueError("gcp_excluded_folder_ids must be set to a list of folder id strings")
    return {"excluded_folder_ids": folders}


def members_payload(account_id: str) -> dict:
    return {"project_id": account_id}
