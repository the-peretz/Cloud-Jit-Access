"""Shared-side proxy for lane-isolated clouds: boto3 Lambda invokes of the lane, nothing else.

Every throttle, timeout, FunctionError, typed refusal or malformed envelope is an unknown outcome: ``pending``
for a grant, ``lane_unavailable`` for a revoke, never success. One synchronous invoke, no retry, no Event invoke.
Never logs identities; only the action, the tenancy and the exception class.
"""

import json
import logging
import os
import time

import boto3
from botocore.config import Config as BotoConfig

from src.core.lane_contract import (
    ACTION_ADD_MEMBER,
    ACTION_HOLD,
    ACTION_LIST_ACCOUNTS,
    ACTION_LIST_MEMBERS,
    ACTION_LIST_USERS,
    ACTION_REMOVE_MEMBER,
    ADD_REFUSALS,
    LANE_PAYLOAD_VERSION,
    cap_for,
    lane_deadline_ms,
)
from src.core.lanes import lane_operation_id
from src.core.oci import expected_tenancies
from src.services.dynamo import get_config_value
from src.services.providers import azure_identity, gcp_identity, oci_identity

logger = logging.getLogger(__name__)

_IDENTITY = {"oci": oci_identity, "gcp": gcp_identity, "azure": azure_identity}
_FUNCTION_ENV = {"oci": "OCI_LANE_FUNCTION_NAME", "gcp": "GCP_LANE_FUNCTION_NAME", "azure": "AZURE_LANE_FUNCTION_NAME"}
_READ_TIMEOUT_MARGIN_SECONDS = 2
_LANE_UNAVAILABLE = "lane_unavailable"
#: A revoke whose row carries no snapshot ids and whose identity cannot be resolved. Distinct from
#: ``lane_unavailable`` so a caller alerts instead of retrying forever.
IDENTITY_UNRESOLVED = "identity_unresolved"


class LaneUnavailable(RuntimeError):
    pass


class LaneProxyProvider:
    def __init__(self, entry):
        self.entry = entry
        identity = _IDENTITY[entry.lane]
        for_provider = getattr(identity, "for_provider", None)
        self._identity = for_provider(entry.id) if for_provider is not None else identity
        self._function_env = _FUNCTION_ENV[entry.lane]

    # approvals._prepare_provider_snapshot reads type(provider).prepare_role_assignment.
    def prepare_role_assignment(self, email: str, account_id: str, role_name: str) -> dict:
        return self._identity.resolve_snapshot(email, account_id, role_name)

    def verify_user(self, email: str) -> bool:
        return self._identity.verify_user(email)

    def needs_baseline(self, request) -> bool:
        hook = getattr(self._identity, "needs_baseline", None)
        return callable(hook) and hook(request) is True

    def _invoke(self, action: str, body: dict, deadline_ms: int | None) -> dict:
        function_name = os.environ.get(self._function_env, "")
        if not function_name:
            raise LaneUnavailable("lane function name not configured")
        payload = {
            **body,
            "v": LANE_PAYLOAD_VERSION,
            "action": action,
            "deadline_ms": lane_deadline_ms(deadline_ms, action, int(time.time() * 1000)),
        }
        config = BotoConfig(
            connect_timeout=1,
            read_timeout=cap_for(action) + _READ_TIMEOUT_MARGIN_SECONDS,
            retries={"max_attempts": 0},
        )
        try:
            response = boto3.client("lambda", config=config).invoke(
                FunctionName=function_name,
                InvocationType="RequestResponse",
                Payload=json.dumps(payload).encode(),
            )
            if response.get("StatusCode") != 200 or response.get("FunctionError"):
                raise LaneUnavailable("lane invoke failed")
            envelope = json.loads(response["Payload"].read())
        except LaneUnavailable:
            raise
        except Exception as exc:  # noqa: BLE001 -- timeouts, throttles and bad bodies are all unknown outcomes
            logger.warning("lane.invoke_failed action=%s exception_class=%s", action, type(exc).__name__)
            raise LaneUnavailable(type(exc).__name__) from None
        if not isinstance(envelope, dict):
            raise LaneUnavailable("malformed envelope")
        if envelope.get("ok") is True and isinstance(envelope.get("result"), dict):
            return envelope["result"]
        if envelope.get("ok") is False:
            code = envelope.get("error_code")
            logger.warning("lane.refused action=%s error_code=%s", action, code if isinstance(code, str) else None)
            raise LaneUnavailable("lane refused")
        raise LaneUnavailable("malformed envelope")

    def _tenancies(self) -> list[str]:
        return list(expected_tenancies(get_config_value("oci_group_ids") or {}))

    def assign_role(
        self,
        email: str,
        account_id: str,
        role_name: str,
        *,
        provider_principal_id: str,
        provider_permission_id: str,
        expires_epoch: int,
        deadline_ms: int | None = None,
        request_id: str | None = None,
        azure_ruleset_version: int | None = None,
    ) -> dict:
        pending = {
            "status": "pending",
            "success": False,
            "error": None,
            "operation_id": lane_operation_id(
                self.entry.id,
                account_id=account_id,
                permission_id=provider_permission_id,
                principal_id=provider_principal_id,
                expires_epoch=expires_epoch,
                request_id=request_id,
            ),
        }
        try:
            body = self._identity.add_payload(
                account_id=account_id,
                principal_id=provider_principal_id,
                permission_id=provider_permission_id,
                request_id=request_id,
                expires_epoch=expires_epoch,
            )
            if azure_ruleset_version is not None and self.entry.lane == "azure":
                body["azure_ruleset_version"] = azure_ruleset_version
            result = self._invoke(ACTION_ADD_MEMBER, body, deadline_ms)
        except LaneUnavailable:
            return pending
        if result.get("added") is not True:
            refused = result.get("refused")
            if result.get("added") is False and isinstance(refused, str) and refused in ADD_REFUSALS:
                # The lane DEFINITELY did not add: a definite failure, not an unknown outcome. Any other code
                # stays pending.
                code = f"lane_{refused}"
                return {"status": "failure", "success": False, "error": code, "error_code": code}
            return pending
        verified = result.get("work_email_verified")
        added = {
            "status": "success",
            "success": True,
            "error": None,
            "work_email_verified": verified if isinstance(verified, bool) else None,
        }
        member = result.get("member")
        if isinstance(member, str) and member:
            added["lane_member"] = member
        return added

    def check_role_assignment(self, operation_id: str) -> dict:
        # Never invokes: OCI's re-ensure is the grant worker's branch, not a status poll.
        return {"status": "pending", "success": False, "error": None}

    def revoke_role(
        self,
        email: str,
        account_id: str,
        role_name: str,
        *,
        provider_principal_id: str | None = None,
        provider_permission_id: str | None = None,
        deadline_ms: int | None = None,
        request_id: str | None = None,
    ) -> dict:
        failed = {"success": False, "error": _LANE_UNAVAILABLE, "error_code": _LANE_UNAVAILABLE}
        if not provider_principal_id or not provider_permission_id:
            try:
                snapshot = self._identity.resolve_snapshot(email, account_id, role_name, notify=False)
            except Exception as exc:  # noqa: BLE001 -- unresolved identity is an unknown outcome
                logger.warning("lane.revoke_resolve_failed exception_class=%s", type(exc).__name__)
                return failed
            if not snapshot.get("success"):
                return {"success": False, "error": IDENTITY_UNRESOLVED, "error_code": IDENTITY_UNRESOLVED}
            provider_principal_id = snapshot["provider_principal_id"]
            provider_permission_id = snapshot["provider_permission_id"]
        try:
            result = self._invoke(
                ACTION_REMOVE_MEMBER,
                self._identity.remove_payload(
                    account_id=account_id,
                    principal_id=provider_principal_id,
                    permission_id=provider_permission_id,
                    request_id=request_id,
                ),
                deadline_ms,
            )
        except LaneUnavailable:
            return failed
        removed = result.get("removed") is True
        if removed or result.get("absent") is True:
            outcome = {"success": True, "error": None}
            if getattr(self._identity, "REPORTS_REMOVAL_OUTCOME", False):
                held = result.get("held")
                duplicates = result.get("duplicates")
                entries = result.get("entries")
                if result.get("entries_truncated") is True:
                    # An oversized reply carries no list: say so, so nothing is compared against an empty one.
                    logger.warning("lane.removal_entries_truncated")
                    entries = None
                outcome.update(
                    lane_outcome="removed" if removed else "absent",
                    lane_held=held if removed and isinstance(held, dict) else None,
                    lane_duplicates=duplicates if isinstance(duplicates, int) else 0,
                    lane_entries=entries if isinstance(entries, list) else None,
                )
            return outcome
        return failed

    def list_accounts(self, deadline_ms: int | None = None) -> list[dict]:
        accounts = self._invoke(ACTION_LIST_ACCOUNTS, self._identity.accounts_payload(), deadline_ms).get("accounts")
        if not isinstance(accounts, list):
            raise LaneUnavailable("malformed result")
        return accounts

    def list_users(self, deadline_ms: int | None = None) -> list[dict]:
        users: list[dict] = []
        for tenancy in self._tenancies():
            page = self._invoke(ACTION_LIST_USERS, {"tenancy": tenancy}, deadline_ms).get("users")
            if not isinstance(page, list):
                raise LaneUnavailable("malformed result")
            users.extend(page)
        return users

    def list_members(self, tenancy: str, group_id: str, *, deadline_ms: int) -> list[str]:
        ids = self._invoke(ACTION_LIST_MEMBERS, {"tenancy": tenancy, "group_id": group_id}, deadline_ms).get("user_ids")
        if not isinstance(ids, list):
            raise LaneUnavailable("malformed result")
        return ids

    def list_entries(self, account_id: str, *, deadline_ms: int) -> list[dict]:
        """The lane's own entries (role, member, title, expression) for one account, read live."""
        entries = self._invoke(ACTION_LIST_MEMBERS, self._identity.members_payload(account_id), deadline_ms).get(
            "entries"
        )
        if not isinstance(entries, list):
            raise LaneUnavailable("malformed result")
        return entries

    def list_assignments(self, subscription_ids: list[str], *, deadline_ms: int) -> list[dict]:
        body = self._identity.assignments_payload(subscription_ids)
        rows = self._invoke(ACTION_LIST_MEMBERS, body, deadline_ms).get("assignments")
        fields = ("subscription_id", "role_definition_id", "user")
        if not isinstance(rows, list) or not all(
            isinstance(row, dict)
            and all(isinstance(row.get(key), str) and row[key] for key in fields)
            and row["subscription_id"] in subscription_ids
            for row in rows
        ):
            raise LaneUnavailable("malformed result")
        return rows

    def hold(self, *, deadline_ms: int) -> bool:
        """One bounded ``hold`` call, as a real add or removal would wait on the lane. False when the lane was
        unavailable, including a throttle (a fourth concurrent hold)."""
        try:
            self._invoke(ACTION_HOLD, {}, deadline_ms)
        except LaneUnavailable:
            return False
        return True
