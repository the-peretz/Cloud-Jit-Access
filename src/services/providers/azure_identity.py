"""Provider-bound Azure snapshots and lane payloads. Directory lookup happens in the lane."""

from dataclasses import dataclass

from src.core.azure import role_definition_matches, source_email
from src.core.provider_catalog import get, permission_config_key
from src.services.dynamo import get_config_value

REPORTS_REMOVAL_OUTCOME = False


def _failure(error: str) -> dict:
    return {"status": "failure", "success": False, "error": error}


@dataclass(frozen=True)
class AzureIdentity:
    provider_id: str
    REPORTS_REMOVAL_OUTCOME = REPORTS_REMOVAL_OUTCOME

    def resolve_snapshot(self, email: str, account_id: str, role_name: str, *, notify: bool = True) -> dict:
        principal = source_email(email)
        if principal is None:
            return _failure("Azure access requires an approved email domain.")
        roles = get_config_value(permission_config_key(get(self.provider_id)))
        role_id = roles.get(role_name) if isinstance(roles, dict) else None
        if not role_id:
            return _failure(f"Role id for '{role_name}' not found in Config table.")
        if not role_definition_matches(role_name, role_id):
            return _failure(f"Role '{role_name}' cannot be granted.")
        return {
            "status": "success",
            "success": True,
            "error": None,
            "provider_principal_id": principal,
            "provider_permission_id": role_id,
        }

    def verify_user(self, email: str) -> bool:
        return True

    def needs_baseline(self, request) -> bool:
        return False

    def add_payload(
        self, *, account_id: str, principal_id: str, permission_id: str, request_id: str | None, expires_epoch: int
    ) -> dict:
        payload = self.remove_payload(
            account_id=account_id, principal_id=principal_id, permission_id=permission_id, request_id=request_id
        )
        return {**payload, "expires_epoch": expires_epoch}

    def remove_payload(self, *, account_id: str, principal_id: str, permission_id: str, request_id: str | None) -> dict:
        return {
            "provider_id": self.provider_id,
            "subscription_id": account_id,
            "role_definition_id": permission_id,
            "email": principal_id,
            "request_id": request_id,
        }

    def accounts_payload(self) -> dict:
        return {"provider_id": self.provider_id}

    def assignments_payload(self, subscription_ids: list[str]) -> dict:
        return {"provider_id": self.provider_id, "subscription_ids": subscription_ids}


def for_provider(provider_id: str) -> AzureIdentity:
    if get(provider_id).lane != "azure":
        raise ValueError("Expected an Azure provider")
    return AzureIdentity(provider_id)
