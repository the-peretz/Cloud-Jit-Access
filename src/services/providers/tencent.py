import logging
import time
from typing import Any

from tencentcloud.common import credential
from tencentcloud.common.exception.tencent_cloud_sdk_exception import TencentCloudSDKException
from tencentcloud.organization.v20210331 import organization_client, models as org_models
from src.config import get_config, _get_ssm_secret, get_table_name, invalidate_ssm_secrets  # noqa: F401  # get_config has no call site in this module but is patched by tests via "src.services.providers.tencent.get_config"
from src.services.dynamo import get_config_value, get_user_id
from src.services.providers.base import _notify_user_not_found
from src.services.providers.errors import ProviderOperationFailed
from src.core.flags import is_enabled

logger = logging.getLogger(__name__)

_ROLE_CATALOG_MAX_PAGES = 50
# 200 pages x 50 accounts = 10,000; 200 x 100 users = 20,000 (orgs today: low hundreds).
_LIST_MAX_PAGES = 200

# Assignment changes are asynchronous tasks. The wait is bounded so it fits inside the 29-30 s callers.
POLL_INTERVAL_SECONDS = 2
POLL_TIMEOUT_SECONDS = 12

TENCENT_ABSENT_CODES_FLAG = "revoke.tencent_absent_codes"
# RoleConfigurationAuthorizationNotFound is documented for DeleteRoleAssignment
# (Tencent Go SDK error list; Python SDK errorcodes.py:780). UserNotExist is a
# real SDK code (errorcodes.py:801), but remains unverified for this operation.
# FailedOperation.RoleAssignmentNotExists is mock-only provenance and remains
# handled below for compatibility.
_AUTHORIZATION_NOT_FOUND = "ResourceNotFound.RoleConfigurationAuthorizationNotFound"
TENCENT_ABSENT_CODES: dict[str, str] = {
    _AUTHORIZATION_NOT_FOUND: "assignment_gone",
    "ResourceNotFound.UserNotExist": "principal_gone",
}

# CreateUserSyncProvisioning refused because the CIC user-sync quota is full. Provisionings
# are never deleted (DeletionStrategy="Keep"), so the quota only fills. Step 2 never ran,
# so a refusal here means no access exists.
TENCENT_USER_SYNC_LIMIT_CODES: frozenset[str] = frozenset(
    {"FailedOperation.UserProvisioningOverLimit", "LimitExceeded.CreateUserSyncProvisioningLimitExceeded"}
)

# Module-level cache — preserved across calls within a single Lambda invocation.
# Must NOT be an instance attribute because the factory creates new instances.
_org_client_cache = None
# The (secret_id, secret_key) the cached client was built with, so a rotated pair rebuilds it.
_org_client_pair: tuple[str, str] | None = None

# Exact codes meaning Tencent rejected the credentials before applying anything
# (so one retry cannot double-apply). Deliberately excluded: UnauthorizedOperation
# (CAM denial), SignatureExpire (clock skew), MFAFailure, TokenFailure, InvalidAuthorization.
TENCENT_CREDENTIAL_FAILURE_CODES: frozenset[str] = frozenset(
    {"AuthFailure.SecretIdNotFound", "AuthFailure.SignatureFailure", "AuthFailure.InvalidSecretId"}
)
_CREDENTIAL_GATE_KEY = "tencent"


def _reset_org_client():
    global _org_client_cache, _org_client_pair
    _org_client_cache = None
    _org_client_pair = None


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
        global _org_client_cache, _org_client_pair
        cred = self._get_credentials()
        pair = (cred.secret_id, cred.secret_key)
        if _org_client_cache is None or pair != _org_client_pair:
            _org_client_cache = organization_client.OrganizationClient(cred, "")
            _org_client_pair = pair
        return _org_client_cache

    def _call(self, action: str, request) -> Any:
        """Call an Organization API; on an exact credential-failure code, refresh once and retry once."""
        client = self._get_org_client()
        try:
            return getattr(client, action)(request)
        except TencentCloudSDKException as e:
            if e.get_code() not in TENCENT_CREDENTIAL_FAILURE_CODES:
                raise
            fresh = self._refresh_org_client(client)
            if fresh is None:
                raise
        return getattr(fresh, action)(request)

    def _refresh_org_client(self, stale) -> Any | None:
        """Return a client built from freshly read credentials, or None when no retry is warranted."""
        if self._get_org_client() is not stale:
            return self._get_org_client()
        if not invalidate_ssm_secrets(_CREDENTIAL_GATE_KEY, "SSM_TENCENT_SECRET_ID", "SSM_TENCENT_SECRET_KEY"):
            logger.warning("credential_refresh source=tencent outcome=rate_limited")
            return None
        try:
            fresh = self._get_org_client()
        except Exception as exc:
            logger.warning(
                "credential_refresh source=tencent outcome=read_failed exception_class=%s", type(exc).__name__
            )
            return None
        if fresh is stale:
            logger.warning("credential_refresh source=tencent outcome=unchanged")
            return None
        logger.warning("credential_refresh source=tencent outcome=changed")
        return fresh

    def _get_user_id(self, user_email: str) -> str | None:
        """Look up a user's Identity Center UserId from DynamoDB cache."""
        user_id = get_user_id(get_table_name("tencent_users"), user_email)
        if user_id is None:
            _notify_user_not_found(user_email, "Tencent")
        return user_id

    def list_users(self) -> list:
        """Return all Identity Center users as [{"email": ..., "user_id": ...}].

        Paginates using NextToken. Raises ProviderOperationFailed on any error; never returns a partial list.
        """
        try:
            zone_id = _get_ssm_secret("SSM_TENCENT_ZONE_ID", "TENCENT_ZONE_ID")
            collected = []
            next_token = None
            pages = 0
            while True:
                if pages >= _LIST_MAX_PAGES:
                    raise ProviderOperationFailed("tencent", "list_users", "PaginationLimit", "pagination_limit")
                req = org_models.ListUsersRequest()
                req.ZoneId = zone_id
                req.MaxResults = 100
                if next_token:
                    req.NextToken = next_token
                response = self._call("ListUsers", req)
                pages += 1
                for user in response.Users or []:
                    email = getattr(user, "Email", None) or user.UserName
                    collected.append({"email": email, "user_id": user.UserId})
                next_token = getattr(response, "NextToken", None)
                if not next_token:
                    break
            logger.info(f"TencentProvider.list_users: fetched {len(collected)} users")
            return collected
        except ProviderOperationFailed:
            raise
        except Exception as e:
            logger.error(f"TencentProvider.list_users failed: {e}")
            error_code = e.get_code() if isinstance(e, TencentCloudSDKException) else None
            raise ProviderOperationFailed("tencent", "list_users", type(e).__name__, error_code) from e

    def list_role_catalog(self) -> dict[str, str]:
        """Return the cloud's role configurations as {name: RoleConfigurationId}.

        Paginates using NextToken. Raises ProviderOperationFailed on any error;
        an empty cloud list returns {}.
        """
        try:
            zone_id = self._get_zone_id()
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
                response = self._call("ListRoleConfigurations", req)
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

    def _task_status(self, zone_id: str, task_id: str) -> dict:
        """One GetTaskStatus read. Anything short of a final answer is pending."""
        result = {"status": "pending", "success": False, "error": None, "operation_id": task_id}
        try:
            req = org_models.GetTaskStatusRequest()
            req.ZoneId = zone_id
            req.TaskId = task_id
            status = self._call("GetTaskStatus", req).TaskStatus.Status
        except Exception as error:
            logger.warning("Could not confirm Tencent task (exception_class=%s)", type(error).__name__)
            return result
        if status == "Success":
            result.update(status="success", success=True)
        elif status == "Failed":
            # The provider's FailureReason is not passed on: it can carry identifiers.
            logger.warning("Tencent task failed (task_id=%s)", task_id)
            result.update(status="failure", error="Provider reported that the assignment task failed.")
        return result

    def _poll_task(self, zone_id: str, task_id: str) -> dict:
        deadline = time.monotonic() + POLL_TIMEOUT_SECONDS
        while True:
            time.sleep(POLL_INTERVAL_SECONDS)
            result = self._task_status(zone_id, task_id)
            if result["status"] != "pending" or time.monotonic() + POLL_INTERVAL_SECONDS > deadline:
                return result

    def has_direct_assignment(self, *, account_id: str, principal_id: str, permission_id: str) -> bool:
        """Whether the user already holds the role configuration on the account. Raises when that cannot be read."""
        zone_id = self._get_zone_id()
        if zone_id is None:
            raise ProviderOperationFailed("tencent", "list_role_assignments", "MissingZone", "missing_zone")
        next_token = None
        for _ in range(_LIST_MAX_PAGES):
            req = org_models.ListRoleAssignmentsRequest()
            req.ZoneId = zone_id
            req.MaxResults = 100
            req.PrincipalId = principal_id
            req.PrincipalType = "User"
            req.TargetUin = int(account_id)
            req.TargetType = "MemberUin"
            req.RoleConfigurationId = permission_id
            if next_token:
                req.NextToken = next_token
            response = self._call("ListRoleAssignments", req)
            truncated = response.IsTruncated
            if not isinstance(truncated, bool):
                raise ProviderOperationFailed("tencent", "list_role_assignments", "MalformedResponse", None)
            for item in response.RoleAssignments or []:
                if (
                    item.PrincipalId == principal_id
                    and item.PrincipalType == "User"
                    and str(item.TargetUin) == str(int(account_id))
                    and item.RoleConfigurationId == permission_id
                ):
                    return True
            if not truncated:
                return False
            next_token = response.NextToken
            if not next_token:
                raise ProviderOperationFailed("tencent", "list_role_assignments", "MalformedResponse", None)
        raise ProviderOperationFailed("tencent", "list_role_assignments", "PaginationLimit", "pagination_limit")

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
                self._call("CreateUserSyncProvisioning", req)
                logger.info("Tencent user provisioning completed")
            except TencentCloudSDKException as e:
                code = e.get_code()
                if code in TENCENT_USER_SYNC_LIMIT_CODES:
                    logger.error("%s code=%s account_id=%s", "cloud_access.tencent.user_sync_limit", code, account_id)
                    return {
                        "status": "failure",
                        "success": False,
                        "error": "Provider rejected the role assignment.",
                    }
                if code != "FailedOperation.UserProvisioningAlreadyExists":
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
                response = self._call("CreateRoleAssignment", assign_req)
                logger.info("Submitted Tencent role assignment")
            except TencentCloudSDKException as e:
                # Both codes mean the user already holds this permission set on the
                # account — treat as an idempotent success rather than a failure.
                if e.get_code() not in (
                    "FailedOperation.RoleAssignmentAlreadyExists",
                    "FailedOperation.RoleConfigurationAuthorizationAlreadyExist",
                ):
                    raise
                result = {"status": "success", "success": True, "error": None}
            else:
                tasks = getattr(response, "Tasks", None)
                task_id = getattr(tasks[0], "TaskId", None) if tasks else None
                if not isinstance(task_id, str) or not task_id:
                    logger.warning("Tencent assignment returned no task to confirm")
                    return {"status": "pending", "success": False, "error": None}
                result = self._poll_task(zone_id, task_id)

            result["provider_principal_id"] = provider_principal_id
            result["provider_permission_id"] = provider_permission_id
            return result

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
        """One status read of the task; reconciliation does the waiting."""
        try:
            zone_id = self._get_zone_id()
        except Exception as error:
            logger.warning("Could not initialize Tencent operation check (exception_class=%s)", type(error).__name__)
            zone_id = None
        if zone_id is None:
            return {"status": "pending", "success": False, "error": None, "operation_id": operation_id}
        return self._task_status(zone_id, operation_id)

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

            try:
                revoke_req = org_models.DeleteRoleAssignmentRequest()
                revoke_req.ZoneId = zone_id
                revoke_req.PrincipalId = provider_principal_id
                revoke_req.PrincipalType = "User"
                revoke_req.TargetUin = int(account_id)
                revoke_req.TargetType = "MemberUin"
                revoke_req.RoleConfigurationId = provider_permission_id
                response = self._call("DeleteRoleAssignment", revoke_req)
            except TencentCloudSDKException as e:
                code = e.get_code()
                absent_flag_on = is_enabled(TENCENT_ABSENT_CODES_FLAG)
                if code in TENCENT_ABSENT_CODES:
                    # Observation only: evidence for flipping revoke.tencent_absent_codes.
                    logger.info(
                        "cloud_access.revoke.absent_observed provider=tencent code=%s account_id=%s flag=%s",
                        code,
                        account_id,
                        "on" if absent_flag_on else "off",
                    )
                if code == "FailedOperation.RoleAssignmentNotExists":
                    pass
                elif code == _AUTHORIZATION_NOT_FOUND:
                    # What a repeated delete gets once a slow removal has finished. The code alone does not
                    # show that, so the listing has to: anything but an exact False stays a failure.
                    if not self._assignment_is_absent(account_id, provider_principal_id, provider_permission_id):
                        raise
                elif absent_flag_on and code in TENCENT_ABSENT_CODES:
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

            task_id = getattr(getattr(response, "Task", None), "TaskId", None)
            if not isinstance(task_id, str) or not task_id:
                logger.warning("Tencent removal returned no task to confirm (account_id=%s)", account_id)
                return {
                    "success": False,
                    "error": "Provider revoke was not confirmed.",
                    "error_code": "DeletionStatusUnavailable",
                }
            result = self._poll_task(zone_id, task_id)
            if result["status"] == "success":
                logger.info(f"Revoked role {role_name} from {email} in account {account_id}")
                return {"success": True, "error": None}
            if result["status"] == "failure":
                result["error_code"] = "DeletionFailed"
            else:
                result["error"] = "Provider revoke was not confirmed."
                result["error_code"] = "DeletionPending"
            return result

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

    def _assignment_is_absent(self, account_id: str, principal_id: str, permission_id: str) -> bool:
        try:
            exists = self.has_direct_assignment(
                account_id=account_id, principal_id=principal_id, permission_id=permission_id
            )
        except Exception as error:
            logger.warning(
                "Could not confirm the Tencent removal (account_id=%s, exception_class=%s)",
                account_id,
                type(error).__name__,
            )
            return False
        return exists is False

    def list_accounts(self) -> list:
        """Return all member accounts from Tencent Organization.

        Paginates DescribeOrganizationMembers (max Limit=50 per page).
        Raises ProviderOperationFailed on any error; never returns a partial list.
        """
        try:
            limit = 50
            offset = 0
            collected = []
            pages = 0
            pinned_total = None
            while True:
                if pages >= _LIST_MAX_PAGES:
                    raise ProviderOperationFailed("tencent", "list_accounts", "PaginationLimit", "pagination_limit")
                req = org_models.DescribeOrganizationMembersRequest()
                req.Offset = offset
                req.Limit = limit
                response = self._call("DescribeOrganizationMembers", req)
                pages += 1
                total = response.Total
                if not isinstance(total, int) or isinstance(total, bool):
                    raise ProviderOperationFailed("tencent", "list_accounts", "MalformedResponse", "malformed_response")
                if pinned_total is None:
                    pinned_total = total
                elif total != pinned_total:
                    raise ProviderOperationFailed("tencent", "list_accounts", "ListingChanged", "listing_changed")
                items = response.Items or []
                for item in items:
                    collected.append(
                        {
                            "account_id": str(item.MemberUin),
                            "account_name": item.Name,
                        }
                    )
                if len(collected) > pinned_total:
                    raise ProviderOperationFailed("tencent", "list_accounts", "ListingChanged", "listing_changed")
                if len(collected) == pinned_total:
                    break
                if not items:
                    raise ProviderOperationFailed("tencent", "list_accounts", "ShortPage", "short_page")
                offset += limit
            logger.info(f"TencentProvider.list_accounts: fetched {len(collected)} accounts")
            return collected
        except ProviderOperationFailed:
            raise
        except Exception as e:
            logger.error(f"TencentProvider.list_accounts failed: {e}")
            error_code = e.get_code() if isinstance(e, TencentCloudSDKException) else None
            raise ProviderOperationFailed("tencent", "list_accounts", type(e).__name__, error_code) from e

    def reset_clients(self):
        _reset_org_client()
