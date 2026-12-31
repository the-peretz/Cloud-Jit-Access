import logging
import re
import time
import weakref
from datetime import datetime, timedelta, timezone

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError

from src.config import _get_ssm_secret, get_table_name
from src.core.flags import is_enabled
from src.services.dynamo import get_config_value, get_user_id
from src.services.providers.base import _notify_user_not_found
from src.core.provider_registry import (
    ProviderEntry,
    config_key,
    direct_env_name,
    ssm_env_name,
    users_table_logical_name,
)
from src.services.providers.errors import ProviderCredentialsMissing, ProviderMisconfigured, ProviderOperationFailed

logger = logging.getLogger(__name__)

_SESSION_REFRESH_MARGIN = timedelta(minutes=5)
_ASSUME_ROLE_SESSION_NAME = "cloud-access-bot"

#: Page budget for verify_role_assignment. Assignments are listed per
#: (account, permission set), so real page counts are tiny; this only bounds a
#: pathological or cycling NextToken so a Lambda cannot spin.
_MAX_ASSIGNMENT_PAGES = 20

_DEFINITIVE_ERROR_CODES = frozenset(
    {
        "AccessDeniedException",
        "ValidationException",
        "ResourceNotFoundException",
        "ServiceQuotaExceededException",
    }
)

AWS_CONFIRM_DELETION_FLAG = "revoke.aws_confirm_deletion"
DELETION_FAILED = "DeletionFailed"
DELETION_PENDING = "DeletionPending"
DELETION_STATUS_UNAVAILABLE = "DeletionStatusUnavailable"
#: Poll budget for revoke_role, applied as both the sleep budget and a monotonic deadline. The console/API revoke
#: runs inside the api Lambda's 29 s, so it has to stay small.
_DELETION_CONFIRM_SECONDS = 12.0
#: Per-call bound for the sso-admin client used by the deletion-status polls and the post-FAILED absence check (never the delete itself, which keeps today's client and retries). The default client waits 60 s to connect and
#: 60 s to read and retries, which would make the poll deadline meaningless: one hung describe would outlast the
#: whole caller. One call is at most 2 + 3 s, with no SDK retry (the revoke retry ladder is the retry).
_CONFIRM_CLIENT_CONFIG = BotoConfig(connect_timeout=2, read_timeout=3, retries={"max_attempts": 0})
_SAFE_ERROR_CODE = re.compile(r"[A-Za-z0-9_.]{1,64}")


def _error_code(error: ClientError) -> str:
    return error.response.get("Error", {}).get("Code", "")


def _raise_operation_failed(provider, operation: str, error: Exception) -> None:
    code = _error_code(error) if isinstance(error, ClientError) else None
    logger.warning(
        "AWS provider operation failed (provider=%s, exception_class=%s, code=%s)",
        provider.entry.id,
        type(error).__name__,
        code,
    )
    raise ProviderOperationFailed(provider.entry.id, operation, type(error).__name__, code) from None


def _map_creation_status(status_payload: dict) -> dict:
    status = status_payload.get("Status")
    request_id = status_payload.get("RequestId")
    if status == "SUCCEEDED":
        return {"status": "success", "success": True, "error": None, "operation_id": request_id}
    if status == "FAILED":
        reason = status_payload.get("FailureReason") or "assignment failed"
        return {"status": "failure", "success": False, "error": f"AWS rejected the assignment: {reason}"}
    return {"status": "pending", "success": False, "error": None, "operation_id": request_id}


_INSTANCES = weakref.WeakSet()


def _reset_clients():
    for instance in _INSTANCES:
        instance.reset_clients()


def _extract_email(user: dict) -> str | None:
    """Primary email first, else first email, else None."""
    emails = user.get("Emails") or []
    for entry in emails:
        if entry.get("Primary") and entry.get("Value"):
            return entry["Value"]
    for entry in emails:
        if entry.get("Value"):
            return entry["Value"]
    return None


class AWSProvider:
    """AWS Organizations + IAM Identity Center provider (cross-account)."""

    def __init__(self, entry: ProviderEntry) -> None:
        self.entry = entry
        self._session_cache = None
        self._client_cache = {}
        _INSTANCES.add(self)

    def _region(self) -> str | None:
        if self.entry.default_region is None:
            return None
        return get_config_value(config_key(self.entry, "region")) or self.entry.default_region

    def _get_assumed_session(self) -> dict:
        now = datetime.now(timezone.utc)
        if self._session_cache and self._session_cache["expiration"] - now > _SESSION_REFRESH_MARGIN:
            return self._session_cache

        role_arn = get_config_value(config_key(self.entry, "org_role_arn"))
        if not isinstance(role_arn, str) or not role_arn:
            if self.entry.credentials == "access_key_assume_role":
                raise ProviderCredentialsMissing(self.entry.id, config_key(self.entry, "org_role_arn"))
            raise RuntimeError(f"{config_key(self.entry, 'org_role_arn')} is not configured in CloudAccess-Config")
        if self.entry.credentials == "access_key_assume_role" and not role_arn.startswith(
            f"arn:{self.entry.partition}:iam::"
        ):
            raise ProviderMisconfigured(self.entry.id, config_key(self.entry, "org_role_arn"))

        try:
            kwargs = {}
            if self.entry.credentials == "access_key_assume_role":

                def read_credential(suffix: str) -> str:
                    what = ssm_env_name(self.entry, suffix)
                    try:
                        return _get_ssm_secret(what, direct_env_name(self.entry, suffix))
                    except KeyError:
                        raise ProviderCredentialsMissing(self.entry.id, what) from None
                    except ClientError as exc:
                        if _error_code(exc) == "ParameterNotFound":
                            raise ProviderCredentialsMissing(self.entry.id, what) from None
                        raise

                access_key = read_credential("ACCESS_KEY_ID")
                secret_key = read_credential("SECRET_ACCESS_KEY")
                kwargs = {
                    "region_name": self._region(),
                    "aws_access_key_id": access_key,
                    "aws_secret_access_key": secret_key,
                }
            elif self._region() is not None:
                kwargs["region_name"] = self._region()
            sts = boto3.client("sts", **kwargs)
            response = sts.assume_role(
                RoleArn=role_arn, RoleSessionName=_ASSUME_ROLE_SESSION_NAME, DurationSeconds=3600
            )
        except ProviderCredentialsMissing:
            raise
        except (ClientError, BotoCoreError) as exc:
            if self.entry.credentials != "access_key_assume_role":
                raise
            code = _error_code(exc) if isinstance(exc, ClientError) else None
            logger.warning(
                "AWS credential step failed (provider=%s, role_arn=%s, region=%s, exception_class=%s, code=%s)",
                self.entry.id,
                role_arn,
                self._region(),
                type(exc).__name__,
                code,
            )
            raise ProviderOperationFailed(self.entry.id, "credentials", type(exc).__name__, code) from None
        credentials = response["Credentials"]
        self._session_cache = {"credentials": credentials, "expiration": credentials["Expiration"]}
        self._client_cache.clear()
        return self._session_cache

    def _get_client(self, service_name: str, config: BotoConfig | None = None):
        credentials = self._get_assumed_session()["credentials"]
        cache_key = service_name if config is None else f"{service_name}:bounded"
        if cache_key not in self._client_cache:
            kwargs = {
                "aws_access_key_id": credentials["AccessKeyId"],
                "aws_secret_access_key": credentials["SecretAccessKey"],
                "aws_session_token": credentials["SessionToken"],
            }
            if self._region() is not None:
                kwargs["region_name"] = self._region()
            if config is not None:
                kwargs["config"] = config
            self._client_cache[cache_key] = boto3.client(service_name, **kwargs)
        return self._client_cache[cache_key]

    def _get_org_client(self):
        return self._get_client("organizations")

    def _get_sso_admin_client(self):
        return self._get_client("sso-admin")

    def _get_confirm_sso_admin_client(self):
        return self._get_client("sso-admin", config=_CONFIRM_CLIENT_CONFIG)

    def _get_identitystore_client(self):
        return self._get_client("identitystore")

    def _get_user_id(self, user_email: str) -> str | None:
        """Look up a user's Identity Store UserId from the DynamoDB cache."""
        # The AWS_USERS_TABLE / AWS_GOV_USERS_TABLE env pin is carried by required_env / the Task 14 contract, not static derivation.
        user_id = get_user_id(get_table_name(users_table_logical_name(self.entry)), user_email)
        if user_id is None:
            _notify_user_not_found(user_email, self.entry.display_name)
        return user_id

    def verify_user(self, email: str) -> bool:
        return self._get_user_id(email) is not None

    def list_accounts(self) -> list:
        """Return all ACTIVE accounts in the AWS Organization, including the
        management account, not just member accounts. [] on error."""
        try:
            client = self._get_org_client()
            collected = []
            kwargs = {"MaxResults": 20}
            while True:
                response = client.list_accounts(**kwargs)
                for account in response.get("Accounts", []):
                    state = account.get("State") or account.get("Status")
                    if state != "ACTIVE":
                        continue
                    collected.append(
                        {
                            "account_id": str(account["Id"]),
                            "account_name": account["Name"],
                        }
                    )
                next_token = response.get("NextToken")
                if not next_token:
                    break
                kwargs["NextToken"] = next_token
            logger.info(f"AWSProvider.list_accounts: fetched {len(collected)} accounts")
            return collected
        except (ClientError, BotoCoreError) as e:
            _raise_operation_failed(self, "list_accounts", e)
        except (ProviderCredentialsMissing, ProviderMisconfigured, ProviderOperationFailed):
            raise
        except Exception as e:
            _raise_operation_failed(self, "list_accounts", e)

    def list_users(self) -> list:
        """Return Identity Store users as [{"email", "user_id"}]. [] on error."""
        try:
            identity_store_id = get_config_value(config_key(self.entry, "identity_store_id"))
            if not isinstance(identity_store_id, str) or not identity_store_id:
                raise ProviderCredentialsMissing(self.entry.id, config_key(self.entry, "identity_store_id"))
            client = self._get_identitystore_client()
            collected = []
            kwargs = {"IdentityStoreId": identity_store_id, "MaxResults": 100}
            while True:
                response = client.list_users(**kwargs)
                for user in response.get("Users", []):
                    email = _extract_email(user)
                    if email:
                        collected.append({"email": email, "user_id": user["UserId"]})
                next_token = response.get("NextToken")
                if not next_token:
                    break
                kwargs["NextToken"] = next_token
            logger.info(f"AWSProvider.list_users: fetched {len(collected)} users")
            return collected
        except (ClientError, BotoCoreError) as e:
            _raise_operation_failed(self, "list_users", e)
        except (ProviderCredentialsMissing, ProviderMisconfigured, ProviderOperationFailed):
            raise
        except Exception as e:
            _raise_operation_failed(self, "list_users", e)

    def list_permission_sets(self) -> dict:
        """Return {name: permissionSetArn} for all Identity Center permission sets. {} on error."""
        try:
            instance_arn = get_config_value(config_key(self.entry, "sso_instance_arn"))
            if not isinstance(instance_arn, str) or not instance_arn:
                raise ProviderCredentialsMissing(self.entry.id, config_key(self.entry, "sso_instance_arn"))
            client = self._get_sso_admin_client()
            arns = []
            kwargs = {"InstanceArn": instance_arn, "MaxResults": 100}
            while True:
                response = client.list_permission_sets(**kwargs)
                arns.extend(response.get("PermissionSets", []))
                next_token = response.get("NextToken")
                if not next_token:
                    break
                kwargs["NextToken"] = next_token
            result = {}
            for arn in arns:
                described = client.describe_permission_set(InstanceArn=instance_arn, PermissionSetArn=arn)[
                    "PermissionSet"
                ]
                result[described["Name"]] = described["PermissionSetArn"]
            logger.info(f"AWSProvider.list_permission_sets: fetched {len(result)} permission sets")
            return result
        except (ClientError, BotoCoreError) as e:
            _raise_operation_failed(self, "list_permission_sets", e)
        except (ProviderCredentialsMissing, ProviderMisconfigured, ProviderOperationFailed):
            raise
        except Exception as e:
            _raise_operation_failed(self, "list_permission_sets", e)

    def list_pool_account_ids(self, root_ou_id: str) -> frozenset[str]:
        """Every account id under ``root_ou_id``, recursively, in any state.

        Raises ProviderOperationFailed on any error: a partial set would let a
        pool account look like an ordinary one, so callers never get one.
        """
        try:
            client = self._get_org_client()
            account_ids: set[str] = set()
            queue = [root_ou_id]
            seen = set()
            while queue:
                parent = queue.pop(0)
                if parent in seen:
                    continue
                seen.add(parent)
                for call, key, target in (
                    (client.list_accounts_for_parent, "Accounts", None),
                    (client.list_children, "Children", queue),
                ):
                    kwargs = {"ParentId": parent}
                    if target is not None:
                        kwargs["ChildType"] = "ORGANIZATIONAL_UNIT"
                    while True:
                        response = call(**kwargs)
                        for item in response.get(key, []):
                            if target is None:
                                account_ids.add(item["Id"])
                            else:
                                target.append(item["Id"])
                        next_token = response.get("NextToken")
                        if not next_token:
                            break
                        kwargs["NextToken"] = next_token
            return frozenset(account_ids)
        except ProviderOperationFailed:
            raise
        except Exception as e:
            _raise_operation_failed(self, "list_pool_account_ids", e)

    def account_has_pool_tag(self, account_id: str) -> bool:
        """True when the account carries a ``sandbox-pool`` tag (any value)."""
        try:
            client = self._get_org_client()
            kwargs = {"ResourceId": str(account_id)}
            while True:
                response = client.list_tags_for_resource(**kwargs)
                if any(tag.get("Key") == "sandbox-pool" for tag in response.get("Tags", [])):
                    return True
                next_token = response.get("NextToken")
                if not next_token:
                    return False
                kwargs["NextToken"] = next_token
        except ProviderOperationFailed:
            raise
        except Exception as e:
            _raise_operation_failed(self, "account_has_pool_tag", e)

    def tag_account(self, account_id: str, tags: dict[str, str]) -> None:
        """Set (or overwrite) tags on an Organizations account. No-op for an empty ``tags``."""
        if not tags:
            return
        try:
            self._get_org_client().tag_resource(
                ResourceId=str(account_id),
                Tags=[{"Key": key, "Value": value} for key, value in sorted(tags.items())],
            )
        except Exception as e:
            _raise_operation_failed(self, "tag_account", e)

    def untag_account(self, account_id: str, keys: list[str]) -> None:
        """Remove tags by key from an Organizations account. No-op for an empty ``keys``."""
        if not keys:
            return
        try:
            self._get_org_client().untag_resource(ResourceId=str(account_id), TagKeys=list(keys))
        except Exception as e:
            _raise_operation_failed(self, "untag_account", e)

    def list_account_assignments_all(self, account_id: str) -> list[dict]:
        """Every assignment on the account across all provisioned permission sets."""
        try:
            instance_arn = self._get_instance_arn()
            if instance_arn is None:
                raise ProviderCredentialsMissing(self.entry.id, config_key(self.entry, "sso_instance_arn"))
            client = self._get_sso_admin_client()
            permission_set_arns: list[str] = []
            kwargs = {"InstanceArn": instance_arn, "AccountId": str(account_id), "MaxResults": 100}
            while True:
                response = client.list_permission_sets_provisioned_to_account(**kwargs)
                permission_set_arns.extend(response.get("PermissionSets", []))
                next_token = response.get("NextToken")
                if not next_token:
                    break
                kwargs["NextToken"] = next_token
            result: list[dict] = []
            for arn in permission_set_arns:
                kwargs = {
                    "InstanceArn": instance_arn,
                    "AccountId": str(account_id),
                    "PermissionSetArn": arn,
                    "MaxResults": 100,
                }
                for _ in range(_MAX_ASSIGNMENT_PAGES):
                    response = client.list_account_assignments(**kwargs)
                    for assignment in response.get("AccountAssignments", []):
                        result.append(
                            {
                                "permission_set_arn": arn,
                                "principal_type": assignment["PrincipalType"],
                                "principal_id": assignment["PrincipalId"],
                            }
                        )
                    next_token = response.get("NextToken")
                    if not next_token:
                        break
                    kwargs["NextToken"] = next_token
                else:
                    raise RuntimeError("assignment pagination budget exhausted")
            return result
        except (ProviderCredentialsMissing, ProviderMisconfigured, ProviderOperationFailed):
            raise
        except Exception as e:
            _raise_operation_failed(self, "list_account_assignments_all", e)

    def in_progress_deletions_for_account(self, account_id: str) -> list[str]:
        """Request ids of Identity Center assignment deletions still ``IN_PROGRESS`` on ``account_id`` (read-only).

        ``ListAccountAssignmentDeletionStatus`` lists the whole instance's in-progress deletions and says nothing
        about their account, so each one is described and kept only when its ``TargetId`` is this account (and it
        is still in progress by then). A request id that no longer exists is not in progress. Any other failure,
        including an exhausted page budget, RAISES: the sandbox activation drain proves the account is quiet or it
        does not open, and a partial answer proves nothing. Needs ``sso:ListAccountAssignmentDeletionStatus`` on
        the org role (a human-applied change, docs/aws-management-account-role.md).
        """
        try:
            instance_arn = self._get_instance_arn()
            if instance_arn is None:
                raise ProviderCredentialsMissing(self.entry.id, config_key(self.entry, "sso_instance_arn"))
            client = self._get_sso_admin_client()
            pending: list[str] = []
            kwargs = {"InstanceArn": instance_arn, "Filter": {"Status": "IN_PROGRESS"}, "MaxResults": 100}
            for _ in range(_MAX_ASSIGNMENT_PAGES):
                response = client.list_account_assignment_deletion_status(**kwargs)
                for item in response.get("AccountAssignmentsDeletionStatus", []):
                    request_id = item.get("RequestId")
                    if not request_id:
                        continue
                    try:
                        described = client.describe_account_assignment_deletion_status(
                            InstanceArn=instance_arn, AccountAssignmentDeletionRequestId=request_id
                        )
                    except ClientError as e:
                        if _error_code(e) == "ResourceNotFoundException":
                            continue
                        raise
                    status = described.get("AccountAssignmentDeletionStatus", {})
                    if status.get("Status") == "IN_PROGRESS" and status.get("TargetId") == str(account_id):
                        pending.append(request_id)
                next_token = response.get("NextToken")
                if not next_token:
                    return pending
                kwargs["NextToken"] = next_token
            raise RuntimeError("deletion status pagination budget exhausted")
        except (ProviderCredentialsMissing, ProviderMisconfigured, ProviderOperationFailed):
            raise
        except Exception as e:
            _raise_operation_failed(self, "in_progress_deletions_for_account", e)

    def delete_account_assignment_raw(
        self, account_id: str, permission_set_arn: str, principal_type: str, principal_id: str
    ) -> dict:
        """Delete one assignment. Does not poll: the next idle run re-checks."""
        try:
            instance_arn = self._get_instance_arn()
            if instance_arn is None:
                return {
                    "success": False,
                    "error": "AWS Identity Center instance configuration is missing.",
                    "request_id": None,
                }
            response = self._get_sso_admin_client().delete_account_assignment(
                InstanceArn=instance_arn,
                TargetId=str(account_id),
                TargetType="AWS_ACCOUNT",
                PermissionSetArn=permission_set_arn,
                PrincipalType=principal_type,
                PrincipalId=principal_id,
            )
            request_id = (response or {}).get("AccountAssignmentDeletionStatus", {}).get("RequestId")
            return {"success": True, "error": None, "request_id": request_id}
        except ClientError as e:
            if _error_code(e) == "ResourceNotFoundException":
                return {"success": True, "error": None, "request_id": None}
            logger.error(
                "AWS raw assignment delete failed (account_id=%s, exception_class=%s, code=%s)",
                account_id,
                type(e).__name__,
                _error_code(e),
            )
            return {"success": False, "error": f"Provider revoke failed: {_error_code(e)}", "request_id": None}
        except Exception as e:
            logger.error(
                "AWS raw assignment delete failed (account_id=%s, exception_class=%s)",
                account_id,
                type(e).__name__,
            )
            return {"success": False, "error": f"Provider revoke failed: {type(e).__name__}", "request_id": None}

    def poll_assignment_deletion(
        self,
        request_id: str,
        *,
        timeout_seconds: float,
        sleep=time.sleep,
        deadline: float | None = None,
        clock=time.monotonic,
        client=None,
    ) -> str:
        """Poll the deletion status every 2 s: "SUCCEEDED", "FAILED", or "IN_PROGRESS" when the budget runs out.

        ``timeout_seconds`` counts only the injected sleeps, and 0 makes exactly one describe call. A caller
        that spends several waits against one time budget (the sandbox convergence pass) also passes
        ``deadline``, a ``clock()`` reading after which this gives up, so call latency cannot stretch the wait
        past it. An unrecognised status is treated as "IN_PROGRESS".
        """
        try:
            instance_arn = self._get_instance_arn()
            if instance_arn is None:
                raise ProviderCredentialsMissing(self.entry.id, config_key(self.entry, "sso_instance_arn"))
            client = client or self._get_sso_admin_client()
            waited = 0.0
            while True:
                response = client.describe_account_assignment_deletion_status(
                    InstanceArn=instance_arn, AccountAssignmentDeletionRequestId=request_id
                )
                status = response.get("AccountAssignmentDeletionStatus", {}).get("Status")
                if status == "SUCCEEDED":
                    return "SUCCEEDED"
                if status == "FAILED":
                    return "FAILED"
                if waited >= timeout_seconds:
                    return "IN_PROGRESS"
                if deadline is not None and clock() >= deadline:
                    return "IN_PROGRESS"
                sleep(2)
                waited += 2
        except (ProviderCredentialsMissing, ProviderMisconfigured, ProviderOperationFailed):
            raise
        except Exception as e:
            _raise_operation_failed(self, "wait_assignment_deletion", e)

    def wait_assignment_deletion(
        self,
        request_id: str,
        *,
        timeout_seconds: float = 60.0,
        sleep=time.sleep,
        deadline: float | None = None,
        clock=time.monotonic,
    ) -> bool:
        """True on SUCCEEDED, False on FAILED or timeout (see ``poll_assignment_deletion``)."""
        return (
            self.poll_assignment_deletion(
                request_id, timeout_seconds=timeout_seconds, sleep=sleep, deadline=deadline, clock=clock
            )
            == "SUCCEEDED"
        )

    def _get_instance_arn(self) -> str | None:
        instance_arn = get_config_value(config_key(self.entry, "sso_instance_arn"))
        if not isinstance(instance_arn, str) or not instance_arn:
            return None
        return instance_arn

    def prepare_role_assignment(self, email: str, account_id: str, role_name: str) -> dict:
        user_id = self._get_user_id(email)
        if not user_id:
            return {
                "status": "failure",
                "success": False,
                "error": f"User {email} not found in {self.entry.display_name} Identity Center.",
            }
        permission_set_ids = get_config_value(config_key(self.entry, "permission_set_ids")) or {}
        permission_set_arn = permission_set_ids.get(role_name)
        if not permission_set_arn:
            return {
                "status": "failure",
                "success": False,
                "error": f"Permission set ARN for '{role_name}' not found in Config table.",
            }
        return {
            "status": "success",
            "success": True,
            "error": None,
            "provider_principal_id": user_id,
            "provider_permission_id": permission_set_arn,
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
            instance_arn = self._get_instance_arn()
            if instance_arn is None:
                return {
                    "status": "failure",
                    "success": False,
                    "error": "AWS Identity Center instance configuration is missing.",
                }
            if provider_principal_id is None:
                prepared = self.prepare_role_assignment(email, account_id, role_name)
                if prepared.get("success") is not True:
                    return prepared
                provider_principal_id = prepared["provider_principal_id"]
                provider_permission_id = prepared["provider_permission_id"]

            client = self._get_sso_admin_client()
            response = client.create_account_assignment(
                InstanceArn=instance_arn,
                TargetId=str(account_id),
                TargetType="AWS_ACCOUNT",
                PermissionSetArn=provider_permission_id,
                PrincipalType="USER",
                PrincipalId=provider_principal_id,
            )
            result = _map_creation_status(response["AccountAssignmentCreationStatus"])
            if result["status"] == "success":
                result["provider_principal_id"] = provider_principal_id
                result["provider_permission_id"] = provider_permission_id
            return result
        except (ProviderCredentialsMissing, ProviderMisconfigured) as e:
            logger.error(
                "provider.credentials_unavailable provider=%s what=%s error_class=%s",
                e.provider,
                e.what,
                type(e).__name__,
            )
            return {"status": "failure", "success": False, "error": "Provider configuration failed."}
        except ProviderOperationFailed as e:
            if e.error_code in _DEFINITIVE_ERROR_CODES:
                return {"status": "failure", "success": False, "error": "Provider rejected the role assignment."}
            return {"status": "pending", "success": False, "error": None}
        except ClientError as e:
            if _error_code(e) in _DEFINITIVE_ERROR_CODES:
                logger.warning("AWS assignment was rejected definitively (code=%s)", _error_code(e))
                return {
                    "status": "failure",
                    "success": False,
                    "error": "Provider rejected the role assignment.",
                }
            if _error_code(e) == "ConflictException":
                # Tagged, not reclassified: see core.approvals._is_create_conflict.
                logger.warning("AWS assignment conflicted with an in-flight operation (code=ConflictException)")
                return {"status": "pending", "success": False, "error": None, "error_code": "ConflictException"}
            logger.warning(
                "AWS assignment outcome is ambiguous (exception_class=%s, code=%s)",
                type(e).__name__,
                _error_code(e),
            )
            return {"status": "pending", "success": False, "error": None}
        except BotoCoreError as e:
            logger.warning(
                "AWS assignment outcome is ambiguous (exception_class=%s)",
                type(e).__name__,
            )
            return {"status": "pending", "success": False, "error": None}
        except Exception as e:
            logger.warning("AWS assignment preflight failed (exception_class=%s)", type(e).__name__)
            return {"status": "failure", "success": False, "error": "Provider configuration failed."}

    def check_role_assignment(self, operation_id: str) -> dict:
        try:
            instance_arn = self._get_instance_arn()
            if instance_arn is None:
                return {"status": "pending", "success": False, "error": None, "operation_id": operation_id}
            client = self._get_sso_admin_client()
            response = client.describe_account_assignment_creation_status(
                InstanceArn=instance_arn,
                AccountAssignmentCreationRequestId=operation_id,
            )
            result = _map_creation_status(response["AccountAssignmentCreationStatus"])
            result.setdefault("operation_id", operation_id)
            return result
        except (ProviderCredentialsMissing, ProviderMisconfigured) as e:
            logger.warning("AWS assignment status check unavailable (exception_class=%s)", type(e).__name__)
            return {"status": "pending", "success": False, "error": None, "operation_id": operation_id}
        except Exception as e:
            logger.warning("AWS assignment status check failed (exception_class=%s)", type(e).__name__)
            return {"status": "pending", "success": False, "error": None, "operation_id": operation_id}

    def verify_role_assignment(
        self,
        *,
        account_id: str,
        provider_principal_id: str | None,
        provider_permission_id: str | None,
        client=None,
    ) -> dict:
        """Independently confirm the assignment is listed on the account.

        ``check_role_assignment`` reads the creation-status API, where
        SUCCEEDED means AWS accepted and recorded the request. This reads the
        assignment list itself, which is the evidence a user would see in the
        access portal.

        Three-valued by design -- ``verified`` is True (found), False (the
        account's assignments for this permission set were fully enumerated
        and the principal was absent), or None (we could not look: missing
        config, missing IAM permission, API error, or unbounded pagination).
        None is NOT a denial and callers must never treat it as one.
        """
        if not provider_principal_id or not provider_permission_id:
            logger.warning("AWSProvider.verify_role_assignment: identity snapshot is incomplete")
            return {"verified": None}
        try:
            instance_arn = self._get_instance_arn()
            if instance_arn is None:
                logger.warning("AWSProvider.verify_role_assignment: SSO instance is not configured")
                return {"verified": None}
            client = client or self._get_sso_admin_client()
            kwargs = {
                "InstanceArn": instance_arn,
                "AccountId": str(account_id),
                "PermissionSetArn": provider_permission_id,
                "MaxResults": 100,
            }
            for _ in range(_MAX_ASSIGNMENT_PAGES):
                response = client.list_account_assignments(**kwargs)
                for assignment in response.get("AccountAssignments", []):
                    if (
                        assignment.get("PrincipalType") == "USER"
                        and assignment.get("PrincipalId") == provider_principal_id
                    ):
                        return {"verified": True}
                next_token = response.get("NextToken")
                if not next_token:
                    return {"verified": False}
                kwargs["NextToken"] = next_token
            # Page budget exhausted: the principal may still be on a later
            # page, so this is "could not look", never "not assigned".
            logger.warning("AWSProvider.verify_role_assignment: pagination budget exhausted")
            return {"verified": None}
        except (ProviderCredentialsMissing, ProviderMisconfigured) as e:
            logger.warning("AWS assignment verification unavailable (exception_class=%s)", type(e).__name__)
            return {"verified": None}
        except Exception as e:
            logger.warning(
                "AWSProvider.verify_role_assignment could not confirm (exception_class=%s)",
                type(e).__name__,
            )
            return {"verified": None}

    def has_direct_assignment(self, *, account_id: str, principal_id: str, permission_id: str) -> bool:
        """Whether the user already holds the permission set on the account. Raises when that cannot be read."""
        verified = self.verify_role_assignment(
            account_id=account_id, provider_principal_id=principal_id, provider_permission_id=permission_id
        )["verified"]
        if verified is None:
            raise ProviderOperationFailed(self.entry.id, "list_account_assignments", "Unverified", None)
        return verified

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
            instance_arn = self._get_instance_arn()
            if instance_arn is None:
                return {"success": False, "error": "AWS Identity Center instance configuration is missing."}
            if provider_principal_id is None:
                prepared = self.prepare_role_assignment(email, account_id, role_name)
                if prepared.get("success") is not True:
                    return {"success": False, "error": prepared.get("error")}
                provider_principal_id = prepared["provider_principal_id"]
                provider_permission_id = prepared["provider_permission_id"]

            client = self._get_sso_admin_client()
            try:
                response = client.delete_account_assignment(
                    InstanceArn=instance_arn,
                    TargetId=str(account_id),
                    TargetType="AWS_ACCOUNT",
                    PermissionSetArn=provider_permission_id,
                    PrincipalType="USER",
                    PrincipalId=provider_principal_id,
                )
                logger.info(f"Revoked role {role_name} from {email} in account {account_id}")
            except ClientError as e:
                if _error_code(e) != "ResourceNotFoundException":
                    raise
                return {"success": True, "error": None}
            if is_enabled(AWS_CONFIRM_DELETION_FLAG):
                return self._confirm_deletion(
                    response,
                    self._get_confirm_sso_admin_client(),
                    account_id=account_id,
                    provider_principal_id=provider_principal_id,
                    provider_permission_id=provider_permission_id,
                )
            return {"success": True, "error": None}
        except ClientError as e:
            logger.error(
                "AWS revoke failed (provider=%s, account_id=%s, exception_class=%s, code=%s)",
                self.entry.id,
                account_id,
                type(e).__name__,
                _error_code(e),
            )
            return {"success": False, "error": "Provider revoke failed.", "error_code": _error_code(e)}
        except Exception as e:
            logger.error(
                "Failed to prepare AWS revocation for %s in account %s (exception_class=%s)",
                email,
                account_id,
                type(e).__name__,
            )
            return {"success": False, "error": "Provider configuration failed."}

    def _confirm_deletion(
        self, response, client, *, account_id: str, provider_principal_id: str, provider_permission_id: str
    ) -> dict:
        """Turn a DeleteAccountAssignment response into success only when AWS confirms the deletion."""
        status_obj = (response or {}).get("AccountAssignmentDeletionStatus")
        status = status_obj.get("Status") if isinstance(status_obj, dict) else None
        request_id = status_obj.get("RequestId") if isinstance(status_obj, dict) else None
        poll_error_code = None
        if status == "SUCCEEDED":
            return {"success": True, "error": None}
        if status != "FAILED":
            if not request_id:
                return self._deletion_unconfirmed(DELETION_STATUS_UNAVAILABLE, account_id, status)
            try:
                status = self.poll_assignment_deletion(
                    request_id,
                    timeout_seconds=_DELETION_CONFIRM_SECONDS,
                    sleep=time.sleep,
                    deadline=time.monotonic() + _DELETION_CONFIRM_SECONDS,
                    clock=time.monotonic,
                    client=client,
                )
            except (ProviderOperationFailed, ProviderCredentialsMissing) as e:
                code = getattr(e, "error_code", None)
                if isinstance(code, str) and _SAFE_ERROR_CODE.fullmatch(code):
                    poll_error_code = code
                return self._deletion_unconfirmed(DELETION_STATUS_UNAVAILABLE, account_id, None, poll_error_code)
            if status == "SUCCEEDED":
                return {"success": True, "error": None}
            if status == "IN_PROGRESS":
                result = self._deletion_unconfirmed(DELETION_PENDING, account_id, status)
                result["operation_id"] = request_id
                return result
        # FAILED, from the response or the poll: AWS says the delete did not happen, but the assignment may
        # already be gone (a concurrent delete), so only a fully enumerated absence turns it into success.
        verified = self.verify_role_assignment(
            account_id=account_id,
            provider_principal_id=provider_principal_id,
            provider_permission_id=provider_permission_id,
            client=client,
        )
        if verified == {"verified": False}:
            logger.info(
                "cloud_access.aws.revoke_deletion_verified_absent provider=%s account_id=%s",
                self.entry.id,
                account_id,
            )
            return {"success": True, "error": None}
        return self._deletion_unconfirmed(DELETION_FAILED, account_id, "FAILED")

    def _deletion_unconfirmed(self, code: str, account_id, status, poll_error_code: str | None = None) -> dict:
        logger.warning(
            "cloud_access.aws.revoke_deletion_unconfirmed provider=%s account_id=%s status=%s error_code=%s",
            self.entry.id,
            account_id,
            status,
            poll_error_code,
        )
        return {"success": False, "error": "Provider revoke was not confirmed.", "error_code": code}

    def reset_clients(self):
        self._session_cache = None
        self._client_cache.clear()
