import logging
import re
import time
from collections.abc import Callable
from typing import TypeVar
from alibabacloud_cloudsso20210515.client import Client as CloudSSOClient
from alibabacloud_cloudsso20210515 import models as sso_models
from alibabacloud_tea_openapi.models import Config
from alibabacloud_resourcemanager20200331.client import Client as ResourceManagerClient
from alibabacloud_resourcemanager20200331 import models as rm_models
from src.config import _get_ssm_secret, get_table_name, invalidate_ssm_secrets
from src.services.dynamo import get_config_value, get_user_id
from src.services.providers.base import _notify_user_not_found
from src.services.providers.errors import ProviderOperationFailed
from src.core.flags import is_enabled

logger = logging.getLogger(__name__)

# GetResourceDirectory exposes only an email-like name; a fixed label keeps the picker validation happy.
MANAGEMENT_ACCOUNT_NAME = "Resource Directory Management Account"

_ROLE_CATALOG_MAX_PAGES = 50
# 200 pages x 100 accounts = 20,000 (the Resource Directory has tens of accounts today).
_LIST_MAX_PAGES = 200

POLL_INTERVAL_SECONDS = 2
POLL_TIMEOUT_SECONDS = 20

ALICLOUD_EXACT_ABSENT_CODES_FLAG = "revoke.alicloud_exact_absent_codes"
# AccessAssignment is high confidence: Cloud SSO API errorCodes and Alibaba's
# Terraform provider treat this exact code as deleted. User is medium confidence
# and unverified for this call; deletion conflicts while assignments exist. An
# absent resource may also surface asynchronously through _poll_task unchanged.
ALICLOUD_ABSENT_CODES: dict[str, str] = {
    "EntityNotExists.AccessAssignment": "assignment_gone",
    "EntityNotExists.User": "principal_gone",
}

# Exact codes meaning Alicloud rejected the credentials before applying anything
# (so one retry cannot double-apply). Never matched by prefix. Excluded:
# InvalidAccessKeyId.AccessPolicyDenied (network ACL) and InvalidSecurityToken.* (no STS token).
ALICLOUD_CREDENTIAL_FAILURE_CODES: frozenset[str] = frozenset(
    {
        "InvalidAccessKeyId.NotFound",
        "InvalidAccessKeyId.Inactive",  # unverified (2026-12-08)
        "InvalidAccessKeyId",
        "SignatureDoesNotMatch",
        "Forbidden.AccessKeyDisabled",  # unverified (2026-12-08)
    }
)
_CREDENTIAL_GATE_KEY = "alicloud"

T = TypeVar("T")


def _exception_code(error: Exception) -> str:
    value = getattr(error, "code", None)
    if value is None:
        getter = getattr(error, "get_code", None)
        if callable(getter):
            value = getter()
    return value if isinstance(value, str) else ""


def _is_definitive_assignment_error(error: Exception) -> bool:
    code = _exception_code(error).lower()
    return code.startswith(
        (
            "accessdenied",
            "forbidden",
            "unauthorized",
            "invalidparameter",
            "resourcenotfound",
            "entitynotexists",
            "usernotfound",
        )
    )


class AlicloudProvider:
    def _credential_pair(self) -> tuple[str, str]:
        return (
            _get_ssm_secret("SSM_ALICLOUD_ACCESS_KEY_ID", "ALICLOUD_ACCESS_KEY_ID"),
            _get_ssm_secret("SSM_ALICLOUD_ACCESS_KEY_SECRET", "ALICLOUD_ACCESS_KEY_SECRET"),
        )

    def _get_client(self) -> CloudSSOClient:
        access_key_id = _get_ssm_secret("SSM_ALICLOUD_ACCESS_KEY_ID", "ALICLOUD_ACCESS_KEY_ID")
        access_key_secret = _get_ssm_secret("SSM_ALICLOUD_ACCESS_KEY_SECRET", "ALICLOUD_ACCESS_KEY_SECRET")
        config = Config(
            access_key_id=access_key_id,
            access_key_secret=access_key_secret,
            endpoint="cloudsso.cn-shanghai.aliyuncs.com",
        )
        return CloudSSOClient(config)

    def _call(self, client: CloudSSOClient, operation: Callable[[CloudSSOClient], T]) -> tuple[T, CloudSSOClient]:
        """Run ``operation(client)``; on an exact credential-failure code, re-read the key once and retry once.

        Returns the result and the client it succeeded on. Any other error, a gated refresh, or a failed
        re-read re-raises the ORIGINAL exception so the caller's classification is unchanged.
        """
        try:
            return operation(client), client
        except Exception as original:
            if _exception_code(original) not in ALICLOUD_CREDENTIAL_FAILURE_CODES:
                raise
            try:
                stale_pair = self._credential_pair()
            except Exception:
                stale_pair = None
            if not invalidate_ssm_secrets(
                _CREDENTIAL_GATE_KEY, "SSM_ALICLOUD_ACCESS_KEY_ID", "SSM_ALICLOUD_ACCESS_KEY_SECRET"
            ):
                logger.warning("credential_refresh source=alicloud outcome=rate_limited")
                raise
            try:
                fresh = self._get_client()
                fresh_pair = self._credential_pair()
            except Exception as exc:
                logger.warning(
                    "credential_refresh source=alicloud outcome=read_failed exception_class=%s", type(exc).__name__
                )
                raise original from None
            if fresh_pair == stale_pair:
                logger.warning("credential_refresh source=alicloud outcome=unchanged")
                raise original
            logger.warning("credential_refresh source=alicloud outcome=changed")
        return operation(fresh), fresh

    def _get_directory_id(self) -> str:
        return _get_ssm_secret("SSM_ALICLOUD_DIRECTORY_ID", "ALICLOUD_DIRECTORY_ID")

    def _get_access_config_id(self, role_name: str) -> str | None:
        access_config_ids = get_config_value("alicloud_access_config_ids") or {}
        return access_config_ids.get(role_name)

    def _lookup_user_id(self, email: str) -> str | None:
        """Look up a CloudSSO user_id from DynamoDB cache."""
        user_id = get_user_id(get_table_name("alicloud_users"), email)
        if user_id is None:
            _notify_user_not_found(email, "Alicloud")
        return user_id

    def list_users(self) -> list:
        """Return all CloudSSO users as [{"email": ..., "user_id": ...}].

        Paginates using NextToken. Raises ProviderOperationFailed on any error; never returns a partial list.
        """
        try:
            client = self._get_client()
            directory_id = self._get_directory_id()
            next_token = None
            collected = []
            pages = 0
            while True:
                if pages >= _LIST_MAX_PAGES:
                    raise ProviderOperationFailed("alicloud", "list_users", "PaginationLimit", "pagination_limit")
                req = sso_models.ListUsersRequest(directory_id=directory_id, next_token=next_token)
                response = client.list_users(req)
                pages += 1
                for user in response.body.users or []:
                    email = user.email or user.user_name
                    collected.append({"email": email, "user_id": user.user_id})
                truncated = getattr(response.body, "is_truncated", None)
                if truncated is None:
                    raise ProviderOperationFailed("alicloud", "list_users", "MalformedResponse", "malformed_response")
                if not truncated:
                    break
                new_token = response.body.next_token
                if not new_token:
                    raise ProviderOperationFailed("alicloud", "list_users", "MalformedResponse", "malformed_response")
                if new_token == next_token:
                    raise ProviderOperationFailed("alicloud", "list_users", "RepeatedToken", "repeated_token")
                next_token = new_token
            logger.info(f"AlicloudProvider.list_users: fetched {len(collected)} users")
            return collected
        except ProviderOperationFailed:
            raise
        except Exception as e:
            logger.error(f"AlicloudProvider.list_users failed: {e}")
            raise ProviderOperationFailed("alicloud", "list_users", type(e).__name__, _exception_code(e) or None) from e

    def list_role_catalog(self) -> dict[str, str]:
        """Return the cloud's access configurations as {name: access_configuration_id}.

        Paginates using next_token. Raises ProviderOperationFailed on any error;
        an empty cloud list returns {}.
        """
        try:
            client = self._get_client()
            directory_id = self._get_directory_id()
            catalog: dict[str, str] = {}
            next_token = None
            pages = 0
            while True:
                if pages >= _ROLE_CATALOG_MAX_PAGES:
                    raise ProviderOperationFailed(
                        "alicloud", "list_role_catalog", "PaginationLimit", "pagination_limit"
                    )
                req = sso_models.ListAccessConfigurationsRequest(
                    directory_id=directory_id,
                    max_results=100,
                    next_token=next_token,
                )
                body = client.list_access_configurations(req).body
                pages += 1
                for config in body.access_configurations or []:
                    catalog[config.access_configuration_name] = config.access_configuration_id
                if not body.is_truncated or not body.next_token:
                    break
                next_token = body.next_token
            logger.info(f"AlicloudProvider.list_role_catalog: fetched {len(catalog)} role configurations")
            return catalog
        except ProviderOperationFailed:
            raise
        except Exception as e:
            logger.error(f"AlicloudProvider.list_role_catalog failed: {e}")
            raise ProviderOperationFailed(
                "alicloud", "list_role_catalog", type(e).__name__, _exception_code(e) or None
            ) from e

    def _poll_task(self, client: CloudSSOClient, directory_id: str, task_id: str) -> dict:
        elapsed = 0
        while elapsed < POLL_TIMEOUT_SECONDS:
            time.sleep(POLL_INTERVAL_SECONDS)
            elapsed += POLL_INTERVAL_SECONDS
            try:
                req = sso_models.GetTaskStatusRequest(
                    directory_id=directory_id,
                    task_id=task_id,
                )
                resp = client.get_task_status(req)
            except Exception as error:
                logger.warning(
                    "Could not confirm Alicloud task (exception_class=%s)",
                    type(error).__name__,
                )
                return {
                    "status": "pending",
                    "success": False,
                    "error": None,
                    "operation_id": task_id,
                }
            status = resp.body.task_status.status
            if status == "Success":
                return {
                    "status": "success",
                    "success": True,
                    "error": None,
                    "operation_id": task_id,
                }
            elif status == "Failed":
                failure_reason = getattr(resp.body.task_status, "failure_reason", "Unknown")
                return {
                    "status": "failure",
                    "success": False,
                    "error": f"Task failed: {failure_reason}",
                    "operation_id": task_id,
                }
        return {
            "status": "pending",
            "success": False,
            "error": None,
            "operation_id": task_id,
        }

    def check_role_assignment(self, operation_id: str) -> dict:
        if not isinstance(operation_id, str) or not operation_id:
            return {
                "status": "failure",
                "success": False,
                "error": "A valid operation ID is required.",
            }
        try:
            client = self._get_client()
            directory_id = self._get_directory_id()
        except Exception as error:
            logger.warning(
                "Could not initialize Alicloud operation check (exception_class=%s)",
                type(error).__name__,
            )
            return {
                "status": "pending",
                "success": False,
                "error": None,
                "operation_id": operation_id,
            }
        return self._poll_task(client, directory_id, operation_id)

    def has_direct_assignment(self, *, account_id: str, principal_id: str, permission_id: str) -> bool:
        """Whether the user already holds the access configuration on the account. Raises when that cannot be read."""
        client = self._get_client()
        directory_id = self._get_directory_id()
        next_token = None
        for _ in range(_LIST_MAX_PAGES):
            req = sso_models.ListAccessAssignmentsRequest(
                directory_id=directory_id,
                access_configuration_id=permission_id,
                target_id=account_id,
                target_type="RD-Account",
                principal_id=principal_id,
                principal_type="User",
                max_results=20,
                next_token=next_token,
            )
            response, client = self._call(client, lambda c: c.list_access_assignments(req))
            body = response.body
            truncated = body.is_truncated
            if not isinstance(truncated, bool):
                raise ProviderOperationFailed("alicloud", "list_access_assignments", "MalformedResponse", None)
            for item in body.access_assignments or []:
                if (
                    item.principal_id == principal_id
                    and item.principal_type == "User"
                    and str(item.target_id) == str(account_id)
                    and item.access_configuration_id == permission_id
                ):
                    return True
            if not truncated:
                return False
            next_token = body.next_token
            if not next_token:
                raise ProviderOperationFailed("alicloud", "list_access_assignments", "MalformedResponse", None)
        raise ProviderOperationFailed("alicloud", "list_access_assignments", "PaginationLimit", "pagination_limit")

    def verify_user(self, email: str) -> bool:
        return self._lookup_user_id(email) is not None

    def prepare_role_assignment(self, email: str, account_id: str, role_name: str) -> dict:
        user_id = self._lookup_user_id(email)
        if not user_id:
            return {
                "status": "failure",
                "success": False,
                "error": f"User {email} not found in Alicloud CloudSSO.",
            }

        access_config_id = self._get_access_config_id(role_name)
        if not access_config_id:
            return {
                "status": "failure",
                "success": False,
                "error": f"AccessConfigurationId for '{role_name}' not found in Config table.",
            }

        return {
            "status": "success",
            "success": True,
            "error": None,
            "provider_principal_id": user_id,
            "provider_permission_id": access_config_id,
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
            if provider_principal_id is None:
                prepared = self.prepare_role_assignment(email, account_id, role_name)
                if prepared.get("success") is not True:
                    return prepared
                provider_principal_id = prepared["provider_principal_id"]
                provider_permission_id = prepared["provider_permission_id"]

            client = self._get_client()
            directory_id = self._get_directory_id()

            req = sso_models.CreateAccessAssignmentRequest(
                directory_id=directory_id,
                access_configuration_id=provider_permission_id,
                target_id=account_id,
                target_type="RD-Account",
                principal_id=provider_principal_id,
                principal_type="User",
            )
        except Exception as error:
            logger.warning(
                "Alicloud assignment preflight failed (exception_class=%s)",
                type(error).__name__,
            )
            return {"status": "failure", "success": False, "error": "Provider configuration failed."}

        try:
            response, client = self._call(client, lambda c: c.create_access_assignment(req))
            task_id = response.body.task.task_id
            logger.info("Submitted Alicloud access assignment")
        except Exception as error:
            error_msg = str(error)
            if "AccessAssignmentAlreadyExists" in error_msg or "EntityAlreadyExists" in error_msg:
                logger.info("Alicloud access assignment already exists")
                return {
                    "status": "success",
                    "success": True,
                    "error": None,
                    "provider_principal_id": provider_principal_id,
                    "provider_permission_id": provider_permission_id,
                }
            if _is_definitive_assignment_error(error):
                logger.warning("Alicloud access assignment was rejected definitively")
                return {
                    "status": "failure",
                    "success": False,
                    "error": "Provider rejected the access assignment.",
                }
            logger.warning(
                "Alicloud assignment outcome is ambiguous (exception_class=%s)",
                type(error).__name__,
            )
            return {"status": "pending", "success": False, "error": None}

        result = self._poll_task(client, directory_id, task_id)
        result["provider_principal_id"] = provider_principal_id
        result["provider_permission_id"] = provider_permission_id
        if result["success"]:
            logger.info("Alicloud access assignment completed")
        return result

    def revoke_role(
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
                return {"success": False, "error": "Provider identity snapshot is incomplete."}
            if provider_principal_id is None:
                prepared = self.prepare_role_assignment(email, account_id, role_name)
                if prepared.get("success") is not True:
                    return {"success": False, "error": prepared.get("error")}
                provider_principal_id = prepared["provider_principal_id"]
                provider_permission_id = prepared["provider_permission_id"]

            client = self._get_client()
            directory_id = self._get_directory_id()

            req = sso_models.DeleteAccessAssignmentRequest(
                directory_id=directory_id,
                access_configuration_id=provider_permission_id,
                target_id=account_id,
                target_type="RD-Account",
                principal_id=provider_principal_id,
                principal_type="User",
            )
            response, client = self._call(client, lambda c: c.delete_access_assignment(req))
            task_id = response.body.task.task_id
            logger.info(f"DeleteAccessAssignment task {task_id} for {email} on account {account_id}")

            result = self._poll_task(client, directory_id, task_id)
            if result["success"]:
                logger.info(f"Revoked {role_name} from {email} in Alicloud account {account_id}")
            elif result.get("status") == "failure":
                # Observation only: the raw reason may carry identifiers, so log just the code.
                match = re.search(r"EntityNotExists\.[A-Za-z]+", str(result.get("error") or ""))
                logger.info(
                    "cloud_access.revoke.delete_task_failed provider=alicloud reason_code=%s account_id=%s",
                    match.group(0) if match else "other",
                    account_id,
                )
            return result

        except Exception as e:
            error_msg = str(e)
            if is_enabled(ALICLOUD_EXACT_ABSENT_CODES_FLAG):
                code = _exception_code(e)
                if code in ALICLOUD_ABSENT_CODES:
                    logger.info(
                        "cloud_access.revoke.absent_observed provider=alicloud code=%s account_id=%s flag=on",
                        code,
                        account_id,
                    )
                    reason = ALICLOUD_ABSENT_CODES[code]
                    logger.info(
                        "Alicloud revoke treated as absent (reason=%s, account_id=%s, error_code=%s)",
                        reason,
                        account_id,
                        code,
                    )
                    return {"success": True, "error": None}
            elif "EntityNotExists" in error_msg or "AccessAssignmentNotExists" in error_msg:
                logger.info(
                    "cloud_access.revoke.absent_observed provider=alicloud code=%s account_id=%s flag=off",
                    _exception_code(e) or "none",
                    account_id,
                )
                logger.info(f"Access assignment not found for {email} on {account_id} — idempotent success")
                return {"success": True, "error": None}
            logger.error(f"Failed to revoke {role_name} from {email} in Alicloud account {account_id}: {e}")
            return {"success": False, "error": error_msg, "error_code": _exception_code(e) or None}

    def _get_rm_client(self) -> ResourceManagerClient:
        # Config is already imported from alibabacloud_tea_openapi.models at the top of this file
        access_key_id = _get_ssm_secret("SSM_ALICLOUD_ACCESS_KEY_ID", "ALICLOUD_ACCESS_KEY_ID")
        access_key_secret = _get_ssm_secret("SSM_ALICLOUD_ACCESS_KEY_SECRET", "ALICLOUD_ACCESS_KEY_SECRET")
        cfg = Config(
            access_key_id=access_key_id,
            access_key_secret=access_key_secret,
            endpoint="resourcemanager.aliyuncs.com",
        )
        return ResourceManagerClient(cfg)

    def list_accounts(self) -> list:
        """Return all accounts of the Alicloud Resource Directory, management account included.

        ListAccounts returns MEMBER accounts only, so the management account is added from
        GetResourceDirectory (once, de-duplicated by account_id).
        Paginates using PageNumber/PageSize (max 100 per page).
        Raises ProviderOperationFailed on any error, including a failed or empty
        GetResourceDirectory, a changing or short listing, and zero member accounts: a
        partial or members-only list would make sync_accounts delete rows.
        """
        try:
            client = self._get_rm_client()
            page_size = 100
            page_number = 1
            collected = []
            pages = 0
            pinned_total = None
            while True:
                if pages >= _LIST_MAX_PAGES:
                    raise ProviderOperationFailed("alicloud", "list_accounts", "PaginationLimit", "pagination_limit")
                req = rm_models.ListAccountsRequest(
                    page_number=page_number,
                    page_size=page_size,
                )
                response = client.list_accounts(req)
                pages += 1
                accounts = response.body.accounts.account or []
                for acct in accounts:
                    collected.append(
                        {
                            "account_id": acct.account_id,
                            "account_name": acct.display_name,
                        }
                    )
                total_count = response.body.total_count
                if not isinstance(total_count, int) or isinstance(total_count, bool):
                    raise ProviderOperationFailed(
                        "alicloud", "list_accounts", "MalformedResponse", "malformed_response"
                    )
                if pinned_total is None:
                    pinned_total = total_count
                elif total_count != pinned_total:
                    raise ProviderOperationFailed("alicloud", "list_accounts", "ListingChanged", "listing_changed")
                if len(collected) > pinned_total:
                    raise ProviderOperationFailed("alicloud", "list_accounts", "ListingChanged", "listing_changed")
                if len(collected) == pinned_total:
                    break
                if not accounts:
                    raise ProviderOperationFailed("alicloud", "list_accounts", "ShortPage", "short_page")
                page_number += 1
            if not collected:
                raise ProviderOperationFailed("alicloud", "list_accounts", "EmptyMemberList", "empty_member_list")
            rd = client.get_resource_directory().body.resource_directory
            master_id = str(getattr(rd, "master_account_id", None) or "").strip()
            if not master_id:
                raise ProviderOperationFailed(
                    "alicloud", "list_accounts", "MissingManagementAccount", "missing_management_account"
                )
            if all(str(a["account_id"]) != master_id for a in collected):
                collected.append({"account_id": master_id, "account_name": MANAGEMENT_ACCOUNT_NAME})
            logger.info(f"AlicloudProvider.list_accounts: fetched {len(collected)} accounts")
            return collected
        except ProviderOperationFailed:
            raise
        except Exception as e:
            logger.error(f"AlicloudProvider.list_accounts failed: {e}")
            raise ProviderOperationFailed(
                "alicloud", "list_accounts", type(e).__name__, _exception_code(e) or None
            ) from e
