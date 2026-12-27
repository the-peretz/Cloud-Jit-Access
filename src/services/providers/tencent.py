import logging
from tencentcloud.common import credential
from tencentcloud.common.exception.tencent_cloud_sdk_exception import TencentCloudSDKException
from tencentcloud.organization.v20210331 import organization_client, models as org_models
from src.config import get_config, _get_ssm_secret, get_table_name  # noqa: F401  # get_config has no call site in this module but is patched by tests via "src.services.providers.tencent.get_config"
from src.services.dynamo import get_config_value, get_user_id
from src.services.providers.base import _notify_user_not_found
from src.services.providers.errors import ProviderOperationFailed
from src.core.flags import is_enabled

logger = logging.getLogger(__name__)

_ROLE_CATALOG_MAX_PAGES = 50

TENCENT_ABSENT_CODES_FLAG = "revoke.tencent_absent_codes"
# RoleConfigurationAuthorizationNotFound is documented for DeleteRoleAssignment
# (Tencent Go SDK error list; Python SDK errorcodes.py:780). UserNotExist is a
# real SDK code (errorcodes.py:801), but remains unverified for this operation.
# FailedOperation.RoleAssignmentNotExists is mock-only provenance and remains
# handled below for compatibility.
TENCENT_ABSENT_CODES: dict[str, str] = {
    "ResourceNotFound.RoleConfigurationAuthorizationNotFound": "assignment_gone",
    "ResourceNotFound.UserNotExist": "principal_gone",
}

# Module-level cache — preserved across calls within a single Lambda invocation.
# Must NOT be an instance attribute because the factory creates new instances.
_org_client_cache = None


def _reset_org_client():
    global _org_client_cache
    _org_client_cache = None


def _is_definitive_assignment_error(error: TencentCloudSDKException) -> bool:
    code = error.get_code()
    if not isinstance(code, str):
        return False
    return code.lower().startswith(
        (
            "authfailure",
            "unauthorizedoperation",
            "invalidparameter",
            "resourcenotfound",
            "failedoperation.usernotfound",
            "failedoperation.roleconfigurationnotexist",
        )
    )


class TencentProvider:
    """Tencent Cloud Identity Center provider."""

    def _get_credentials(self):
        secret_id = _get_ssm_secret("SSM_TENCENT_SECRET_ID", "TENCENTCLOUD_SECRET_ID")
        secret_key = _get_ssm_secret("SSM_TENCENT_SECRET_KEY", "TENCENTCLOUD_SECRET_KEY")
        return credential.Credential(secret_id, secret_key)

    def _get_zone_id(self) -> str | None:
        zone_id = _get_ssm_secret("SSM_TENCENT_ZONE_ID", "TENCENT_ZONE_ID")
        return zone_id if isinstance(zone_id, str) and zone_id else None

    def _get_org_client(self):
        global _org_client_cache
        if _org_client_cache is None:
            _org_client_cache = organization_client.OrganizationClient(self._get_credentials(), "")
        return _org_client_cache

    def _get_user_id(self, user_email: str) -> str | None:
        """Look up a user's Identity Center UserId from DynamoDB cache."""
        user_id = get_user_id(get_table_name("tencent_users"), user_email)
        if user_id is None:
            _notify_user_not_found(user_email, "Tencent")
        return user_id

    def list_users(self) -> list:
        """Return all Identity Center users as [{"email": ..., "user_id": ...}].

        Paginates using NextToken. Returns [] on SDK exception.
        """
        try:
            zone_id = _get_ssm_secret("SSM_TENCENT_ZONE_ID", "TENCENT_ZONE_ID")
            client = self._get_org_client()
            collected = []
            next_token = None
            while True:
                req = org_models.ListUsersRequest()
                req.ZoneId = zone_id
                req.MaxResults = 100
                if next_token:
                    req.NextToken = next_token
                response = client.ListUsers(req)
                for user in response.Users or []:
                    email = getattr(user, "Email", None) or user.UserName
                    collected.append({"email": email, "user_id": user.UserId})
                next_token = getattr(response, "NextToken", None)
                if not next_token:
                    break
            logger.info(f"TencentProvider.list_users: fetched {len(collected)} users")
            return collected
        except TencentCloudSDKException as e:
            logger.error(f"TencentProvider.list_users failed: {e}")
            return []

    def list_role_catalog(self) -> dict[str, str]:
        """Return the cloud's role configurations as {name: RoleConfigurationId}.

        Paginates using NextToken. Raises ProviderOperationFailed on any error;
        an empty cloud list returns {}.
        """
        try:
            zone_id = self._get_zone_id()
            client = self._get_org_client()
            catalog: dict[str, str] = {}
            next_token = None
            pages = 0
            while True:
                if pages >= _ROLE_CATALOG_MAX_PAGES:
                    raise ProviderOperationFailed("tencent", "list_role_catalog", "PaginationLimit", "pagination_limit")
                req = org_models.ListRoleConfigurationsRequest()
                req.ZoneId = zone_id
                req.MaxResults = 50
                if next_token:
                    req.NextToken = next_token
                response = client.ListRoleConfigurations(req)
                pages += 1
                for config in response.RoleConfigurations or []:
                    catalog[config.RoleConfigurationName] = config.RoleConfigurationId
                next_token = getattr(response, "NextToken", None)
                if not next_token:
                    break
            logger.info(f"TencentProvider.list_role_catalog: fetched {len(catalog)} role configurations")
            return catalog
        except ProviderOperationFailed:
            raise
        except Exception as e:
            logger.error(f"TencentProvider.list_role_catalog failed: {e}")
            error_code = e.code if isinstance(e, TencentCloudSDKException) else None
            raise ProviderOperationFailed("tencent", "list_role_catalog", type(e).__name__, error_code) from e

    def _get_role_config_id(self, role_name: str) -> str | None:
        """Look up RoleConfigurationId for a role name from Config table cache."""
        role_config_ids = get_config_value("role_config_ids") or {}
        return role_config_ids.get(role_name)

    def verify_user(self, email: str) -> bool:
        return self._get_user_id(email) is not None

    def prepare_role_assignment(self, email: str, account_id: str, role_name: str) -> dict:
        user_id = self._get_user_id(email)
        if not user_id:
            return {
                "status": "failure",
                "success": False,
                "error": f"User {email} not found in Tencent Identity Center.",
            }

        role_config_id = self._get_role_config_id(role_name)
        if not role_config_id:
            return {
                "status": "failure",
                "success": False,
                "error": f"RoleConfigurationId for '{role_name}' not found in Config table.",
            }

        return {
            "status": "success",
            "success": True,
            "error": None,
            "provider_principal_id": user_id,
            "provider_permission_id": role_config_id,
        }

    def assign_role(
        self,
        email: str,
        account_id: str,
        role_name: str,
        *,
        provider_principal_id: str | None = None,
        provider_permission_id: str | None = None,
    ) -> dict:
        try:
            if (provider_principal_id is None) != (provider_permission_id is None):
                return {
                    "status": "failure",
                    "success": False,
                    "error": "Provider identity snapshot is incomplete.",
                }
            zone_id = self._get_zone_id()
            if zone_id is None:
                return {
                    "status": "failure",
                    "success": False,
                    "error": "Tencent zone configuration is missing.",
                }
            if provider_principal_id is None:
                prepared = self.prepare_role_assignment(email, account_id, role_name)
                if prepared.get("success") is not True:
                    return prepared
                provider_principal_id = prepared["provider_principal_id"]
                provider_permission_id = prepared["provider_permission_id"]

            client = self._get_org_client()

            # Step 1: Provision user to member account (idempotent)
            try:
                provisioning = org_models.UserSyncProvisioning()
                provisioning.PrincipalId = provider_principal_id
                provisioning.PrincipalType = "User"
                provisioning.TargetUin = int(account_id)
                provisioning.TargetType = "MemberUin"
                provisioning.DuplicationStrategy = "TakeOver"
                provisioning.DeletionStrategy = "Keep"
                req = org_models.CreateUserSyncProvisioningRequest()
                req.ZoneId = zone_id
                req.UserSyncProvisionings = [provisioning]
                client.CreateUserSyncProvisioning(req)
                logger.info("Tencent user provisioning completed")
            except TencentCloudSDKException as e:
                if e.get_code() != "FailedOperation.UserProvisioningAlreadyExists":
                    raise

            # Step 2: Bind specific permission set to user in account
            try:
                assign_req = org_models.CreateRoleAssignmentRequest()
                assign_req.ZoneId = zone_id
                assignment = org_models.RoleAssignmentInfo()
                assignment.PrincipalId = provider_principal_id
                assignment.PrincipalType = "User"
                assignment.TargetUin = int(account_id)
                assignment.TargetType = "MemberUin"
                assignment.RoleConfigurationId = provider_permission_id
                assign_req.RoleAssignmentInfo = [assignment]
                client.CreateRoleAssignment(assign_req)
                logger.info("Tencent role assignment completed")
            except TencentCloudSDKException as e:
                # Both codes mean the user already holds this permission set on the
                # account — treat as an idempotent success rather than a failure.
                if e.get_code() not in (
                    "FailedOperation.RoleAssignmentAlreadyExists",
                    "FailedOperation.RoleConfigurationAuthorizationAlreadyExist",
                ):
                    raise

            return {
                "status": "success",
                "success": True,
                "error": None,
                "provider_principal_id": provider_principal_id,
                "provider_permission_id": provider_permission_id,
            }

        except TencentCloudSDKException as e:
            if _is_definitive_assignment_error(e):
                logger.warning("Tencent assignment was rejected definitively")
                return {
                    "status": "failure",
                    "success": False,
                    "error": "Provider rejected the role assignment.",
                }
            logger.warning(
                "Tencent assignment outcome is ambiguous (exception_class=%s, code=%s)",
                type(e).__name__,
                e.get_code(),
            )
            return {"status": "pending", "success": False, "error": None}
        except Exception as e:
            logger.warning(
                "Tencent assignment preflight failed (exception_class=%s)",
                type(e).__name__,
            )
            return {
                "status": "failure",
                "success": False,
                "error": "Provider configuration failed.",
            }

    def check_role_assignment(self, operation_id: str) -> dict:
        return {
            "status": "pending",
            "success": False,
            "error": None,
            "operation_id": operation_id,
        }

    def revoke_role(
        self,
        email: str,
        account_id: str,
        role_name: str,
        *,
        provider_principal_id: str | None = None,
        provider_permission_id: str | None = None,
    ) -> dict:
        """Remove a specific permission set from a user in a member account."""
        try:
            if (provider_principal_id is None) != (provider_permission_id is None):
                return {"success": False, "error": "Provider identity snapshot is incomplete."}
            zone_id = self._get_zone_id()
            if zone_id is None:
                return {"success": False, "error": "Tencent zone configuration is missing."}
            if provider_principal_id is None:
                prepared = self.prepare_role_assignment(email, account_id, role_name)
                if prepared.get("success") is not True:
                    return {"success": False, "error": prepared.get("error")}
                provider_principal_id = prepared["provider_principal_id"]
                provider_permission_id = prepared["provider_permission_id"]

            client = self._get_org_client()
            try:
                revoke_req = org_models.DeleteRoleAssignmentRequest()
                revoke_req.ZoneId = zone_id
                revoke_req.PrincipalId = provider_principal_id
                revoke_req.PrincipalType = "User"
                revoke_req.TargetUin = int(account_id)
                revoke_req.TargetType = "MemberUin"
                revoke_req.RoleConfigurationId = provider_permission_id
                client.DeleteRoleAssignment(revoke_req)
                logger.info(f"Revoked role {role_name} from {email} in account {account_id}")
            except TencentCloudSDKException as e:
                code = e.get_code()
                if code == "FailedOperation.RoleAssignmentNotExists":
                    pass
                elif is_enabled(TENCENT_ABSENT_CODES_FLAG) and code in TENCENT_ABSENT_CODES:
                    reason = TENCENT_ABSENT_CODES[code]
                    logger.info(
                        "Tencent revoke treated as absent (reason=%s, account_id=%s, error_code=%s)",
                        reason,
                        account_id,
                        code,
                    )
                else:
                    raise

            return {"success": True, "error": None}

        except TencentCloudSDKException as e:
            logger.error(f"Failed to revoke role {role_name} from {email} in account {account_id}: {e}")
            return {"success": False, "error": str(e), "error_code": e.get_code()}
        except Exception as e:
            logger.error(
                "Failed to prepare Tencent revocation for %s in account %s (exception_class=%s)",
                email,
                account_id,
                type(e).__name__,
            )
            return {"success": False, "error": "Provider configuration failed."}

    def list_accounts(self) -> list:
        """Return all member accounts from Tencent Organization.

        Paginates DescribeOrganizationMembers (max Limit=50 per page).
        Returns [] on any SDK exception to allow the sync to skip this provider gracefully.
        """
        try:
            client = self._get_org_client()
            limit = 50
            offset = 0
            collected = []
            while True:
                req = org_models.DescribeOrganizationMembersRequest()
                req.Offset = offset
                req.Limit = limit
                response = client.DescribeOrganizationMembers(req)
                items = response.Items or []
                for item in items:
                    collected.append(
                        {
                            "account_id": str(item.MemberUin),
                            "account_name": item.Name,
                        }
                    )
                if len(collected) >= response.Total:
                    break
                offset += limit
            logger.info(f"TencentProvider.list_accounts: fetched {len(collected)} accounts")
            return collected
        except TencentCloudSDKException as e:
            logger.error(f"TencentProvider.list_accounts failed: {e}")
            return []

    def reset_clients(self):
        _reset_org_client()
