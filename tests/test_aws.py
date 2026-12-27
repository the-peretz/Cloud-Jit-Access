from datetime import datetime, timedelta, timezone
from unittest.mock import patch, MagicMock

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError, ReadTimeoutError


def _make_provider():
    from src.services.providers import get_provider

    return get_provider("aws")


def _client_error(code):
    return ClientError({"Error": {"Code": code, "Message": code}}, "op")


@pytest.fixture(autouse=True)
def _reset_client_cache():
    from src.services.providers import aws

    aws._reset_clients()
    yield
    aws._reset_clients()


class TestAssumedSession:
    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.boto3")
    def test_assumes_configured_role_and_caches(self, mock_boto3, mock_config):

        mock_config.side_effect = lambda key: {
            "aws_org_role_arn": "arn:aws:iam::111111111111:role/CloudAccessBot-OrgAccess",
        }.get(key)
        sts = MagicMock()
        mock_boto3.client.return_value = sts
        sts.assume_role.return_value = {
            "Credentials": {
                "AccessKeyId": "AKIA",
                "SecretAccessKey": "s",
                "SessionToken": "t",
                "Expiration": datetime.now(timezone.utc) + timedelta(hours=1),
            }
        }
        first = _make_provider()._get_assumed_session()
        second = _make_provider()._get_assumed_session()
        assert first is second
        sts.assume_role.assert_called_once()
        _, kwargs = sts.assume_role.call_args
        assert kwargs["RoleArn"].endswith("CloudAccessBot-OrgAccess")

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.boto3")
    def test_refreshes_expired_session(self, mock_boto3, mock_config):

        mock_config.return_value = "arn:aws:iam::111111111111:role/r"
        sts = MagicMock()
        mock_boto3.client.return_value = sts
        sts.assume_role.return_value = {
            "Credentials": {
                "AccessKeyId": "AKIA",
                "SecretAccessKey": "s",
                "SessionToken": "t",
                "Expiration": datetime.now(timezone.utc) + timedelta(seconds=30),
            }
        }
        _make_provider()._get_assumed_session()
        _make_provider()._get_assumed_session()
        assert sts.assume_role.call_count == 2  # within refresh margin -> re-assume

    @patch("src.services.providers.aws.get_config_value")
    def test_missing_role_arn_raises(self, mock_config):

        mock_config.return_value = None
        with pytest.raises(RuntimeError):
            _make_provider()._get_assumed_session()


class TestVerifyUser:
    @patch("src.services.providers.aws.get_user_id")
    def test_verify_user_found(self, mock_get_user_id):
        mock_get_user_id.return_value = "u-aws-123"
        assert _make_provider().verify_user("user@company.com") is True

    @patch("src.services.providers.aws._notify_user_not_found")
    @patch("src.services.providers.aws.get_user_id")
    def test_verify_user_not_found_notifies(self, mock_get_user_id, mock_notify):
        mock_get_user_id.return_value = None
        assert _make_provider().verify_user("nobody@company.com") is False
        mock_notify.assert_called_once_with("nobody@company.com", "AWS")


class TestClientCacheRefresh:
    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.boto3")
    def test_cached_client_is_rebuilt_after_session_refresh(self, mock_boto3, mock_config):
        """A client cached from a near-expiry session must not be handed back stale.

        _get_client() must always resolve the session first (which re-assumes and
        clears _client_cache when the cached session is inside the refresh margin)
        before consulting the client cache -- otherwise a previously cached client
        built from soon-to-expire credentials would be returned unchanged.
        """

        sts = MagicMock()

        # First assume_role: session already inside the refresh margin.
        near_expiry_creds = {
            "AccessKeyId": "AKIA_OLD",
            "SecretAccessKey": "s_old",
            "SessionToken": "t_old",
            "Expiration": datetime.now(timezone.utc) + timedelta(seconds=30),
        }
        # Second assume_role (triggered by the refresh): fresh, long-lived session.
        fresh_creds = {
            "AccessKeyId": "AKIA_NEW",
            "SecretAccessKey": "s_new",
            "SessionToken": "t_new",
            "Expiration": datetime.now(timezone.utc) + timedelta(hours=1),
        }
        sts.assume_role.side_effect = [
            {"Credentials": near_expiry_creds},
            {"Credentials": fresh_creds},
        ]
        mock_config.return_value = "arn:aws:iam::111111111111:role/r"

        first_client = MagicMock(name="stale_org_client")
        second_client = MagicMock(name="fresh_org_client")
        org_clients = iter([first_client, second_client])

        def _client_factory(service_name, **kwargs):
            if service_name == "sts":
                return sts
            return next(org_clients)

        mock_boto3.client.side_effect = _client_factory

        # Prime the cache: assumes the (already near-expiry) session and builds+caches
        # an "organizations" client from the stale credentials.
        cached = _make_provider()._get_client("organizations")
        assert cached is first_client

        # Next call must detect the cached session is within the refresh margin,
        # re-assume (second assume_role call), clear _client_cache, and rebuild the
        # client from the fresh credentials -- not return the stale cached client.
        rebuilt = _make_provider()._get_client("organizations")

        assert sts.assume_role.call_count == 2
        assert rebuilt is second_client
        assert rebuilt is not cached
        # Guard against a false pass: call-count and identity checks alone would still
        # pass if the rebuilt client had been (incorrectly) constructed from the STALE
        # credentials. Assert the boto3.client() call that produced it actually used the
        # fresh AccessKeyId, not the old one.
        _, rebuilt_kwargs = mock_boto3.client.call_args
        assert rebuilt_kwargs["aws_access_key_id"] == "AKIA_NEW"


class TestClientFactoryServiceNames:
    """Pin the boto3 service name each convenience client factory resolves to."""

    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_org_client_uses_organizations_service(self, mock_get_client):
        _make_provider()._get_org_client()
        mock_get_client.assert_called_once_with("organizations")

    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_sso_admin_client_uses_sso_admin_service(self, mock_get_client):
        _make_provider()._get_sso_admin_client()
        mock_get_client.assert_called_once_with("sso-admin")

    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_identitystore_client_uses_identitystore_service(self, mock_get_client):
        _make_provider()._get_identitystore_client()
        mock_get_client.assert_called_once_with("identitystore")


class TestListAccounts:
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_paginates_and_filters_active(self, mock_get_client):
        org = MagicMock()
        mock_get_client.return_value = org
        org.list_accounts.side_effect = [
            {
                "Accounts": [
                    {"Id": "111111111111", "Name": "prod", "Status": "ACTIVE"},
                    {"Id": "222222222222", "Name": "closed", "Status": "SUSPENDED"},
                ],
                "NextToken": "page2",
            },
            {
                "Accounts": [
                    {"Id": "333333333333", "Name": "dev", "Status": "ACTIVE"},
                ],
            },
        ]
        result = _make_provider().list_accounts()
        assert result == [
            {"account_id": "111111111111", "account_name": "prod"},
            {"account_id": "333333333333", "account_name": "dev"},
        ]

    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_operation_error_raises_typed_failure(self, mock_get_client):
        from src.services.providers.errors import ProviderOperationFailed

        mock_get_client.side_effect = Exception("boom")
        with pytest.raises(ProviderOperationFailed) as exc:
            _make_provider().list_accounts()
        assert exc.value.operation == "list_accounts"

    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_state_only_account_is_included(self, mock_get_client):
        """AWS is retiring the legacy `Status` field (2026-09-09); `State` is its
        replacement. An account with only `State` (no `Status` key at all) must
        still be included."""
        org = MagicMock()
        mock_get_client.return_value = org
        org.list_accounts.side_effect = [
            {
                "Accounts": [
                    {"Id": "444444444444", "Name": "new-style", "State": "ACTIVE"},
                ],
            },
        ]
        result = _make_provider().list_accounts()
        assert result == [
            {"account_id": "444444444444", "account_name": "new-style"},
        ]

    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_state_takes_precedence_over_legacy_status(self, mock_get_client):
        """When both fields are present, `State` wins -- an account suspended per
        `State` must be excluded even if the legacy `Status` still says ACTIVE."""
        org = MagicMock()
        mock_get_client.return_value = org
        org.list_accounts.side_effect = [
            {
                "Accounts": [
                    {
                        "Id": "555555555555",
                        "Name": "suspended",
                        "State": "SUSPENDED",
                        "Status": "ACTIVE",
                    },
                ],
            },
        ]
        result = _make_provider().list_accounts()
        assert result == []


class TestListUsers:
    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_collects_primary_emails(self, mock_get_client, mock_config):
        mock_config.side_effect = lambda key: {
            "aws_identity_store_id": "d-1234567890",
        }.get(key)
        ids = MagicMock()
        mock_get_client.return_value = ids
        ids.list_users.side_effect = [
            {
                "Users": [
                    {"UserId": "u-1", "Emails": [{"Value": "a@acme.example", "Primary": True}]},
                    {"UserId": "u-2", "Emails": []},
                ],
                "NextToken": "n",
            },
            {
                "Users": [
                    {"UserId": "u-3", "Emails": [{"Value": "b@acme.example", "Primary": False}]},
                ],
            },
        ]
        result = _make_provider().list_users()
        assert result == [
            {"email": "a@acme.example", "user_id": "u-1"},
            {"email": "b@acme.example", "user_id": "u-3"},
        ]

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_missing_store_id_raises_credentials_missing(self, mock_get_client, mock_config):
        from src.services.providers.errors import ProviderCredentialsMissing

        mock_config.return_value = None
        with pytest.raises(ProviderCredentialsMissing) as exc:
            _make_provider().list_users()
        assert exc.value.what == "aws_identity_store_id"
        mock_get_client.assert_not_called()

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_returns_empty_when_client_call_raises(self, mock_get_client, mock_config):
        mock_config.side_effect = lambda key: {
            "aws_identity_store_id": "d-1234567890",
        }.get(key)
        ids = MagicMock()
        mock_get_client.return_value = ids
        ids.list_users.side_effect = _client_error("ThrottlingException")
        from src.services.providers.errors import ProviderOperationFailed

        with pytest.raises(ProviderOperationFailed) as exc:
            _make_provider().list_users()
        assert exc.value.error_code == "ThrottlingException"


class TestListPermissionSets:
    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_maps_name_to_arn(self, mock_get_client, mock_config):
        mock_config.side_effect = lambda key: {
            "aws_sso_instance_arn": "arn:aws:sso:::instance/ssoins-1",
        }.get(key)
        sso = MagicMock()
        mock_get_client.return_value = sso
        sso.list_permission_sets.side_effect = [
            {"PermissionSets": ["arn:ps/one"], "NextToken": "n"},
            {"PermissionSets": ["arn:ps/two"]},
        ]
        sso.describe_permission_set.side_effect = [
            {"PermissionSet": {"Name": "AdminPermissions", "PermissionSetArn": "arn:ps/one"}},
            {"PermissionSet": {"Name": "ReadOnly", "PermissionSetArn": "arn:ps/two"}},
        ]
        result = _make_provider().list_permission_sets()
        assert result == {"AdminPermissions": "arn:ps/one", "ReadOnly": "arn:ps/two"}

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_missing_instance_raises_credentials_missing(self, mock_get_client, mock_config):
        from src.services.providers.errors import ProviderCredentialsMissing

        mock_config.return_value = None
        with pytest.raises(ProviderCredentialsMissing) as exc:
            _make_provider().list_permission_sets()
        assert exc.value.what == "aws_sso_instance_arn"
        mock_get_client.assert_not_called()

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_returns_empty_when_client_call_raises(self, mock_get_client, mock_config):
        mock_config.side_effect = lambda key: {
            "aws_sso_instance_arn": "arn:aws:sso:::instance/ssoins-1",
        }.get(key)
        sso = MagicMock()
        mock_get_client.return_value = sso
        sso.list_permission_sets.side_effect = _client_error("ThrottlingException")
        from src.services.providers.errors import ProviderOperationFailed

        with pytest.raises(ProviderOperationFailed) as exc:
            _make_provider().list_permission_sets()
        assert exc.value.error_code == "ThrottlingException"


class TestPrepareRoleAssignment:
    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.get_user_id")
    def test_resolves_user_and_permission_set(self, mock_user, mock_config):
        mock_user.return_value = "u-1"
        mock_config.side_effect = lambda key: {
            "aws_permission_set_ids": {"ReadOnly": "arn:ps/ro"},
        }.get(key)
        result = _make_provider().prepare_role_assignment("a@acme.example", "111111111111", "ReadOnly")
        assert result["success"] is True
        assert result["provider_principal_id"] == "u-1"
        assert result["provider_permission_id"] == "arn:ps/ro"

    @patch("src.services.providers.aws._notify_user_not_found")
    @patch("src.services.providers.aws.get_user_id")
    def test_unknown_user_fails(self, mock_user, mock_notify):
        mock_user.return_value = None
        result = _make_provider().prepare_role_assignment("x@acme.example", "111111111111", "ReadOnly")
        assert result == {
            "status": "failure",
            "success": False,
            "error": "User x@acme.example not found in AWS Identity Center.",
        }

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.get_user_id")
    def test_unknown_permission_set_fails(self, mock_user, mock_config):
        mock_user.return_value = "u-1"
        mock_config.return_value = {}
        result = _make_provider().prepare_role_assignment("a@acme.example", "111111111111", "Nope")
        assert result["success"] is False
        assert "Nope" in result["error"]


class TestAssignRole:
    def _setup(self, mock_get_client, mock_config, status):
        mock_config.side_effect = lambda key: {
            "aws_sso_instance_arn": "arn:aws:sso:::instance/ssoins-1",
            "aws_permission_set_ids": {"ReadOnly": "arn:ps/ro"},
        }.get(key)
        sso = MagicMock()
        mock_get_client.return_value = sso
        sso.create_account_assignment.return_value = {
            "AccountAssignmentCreationStatus": {
                "Status": status,
                "RequestId": "req-123",
                "FailureReason": "denied" if status == "FAILED" else None,
            }
        }
        return sso

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_succeeded_maps_to_success(self, mock_get_client, mock_config):
        sso = self._setup(mock_get_client, mock_config, "SUCCEEDED")
        result = _make_provider().assign_role(
            "a@acme.example",
            "111111111111",
            "ReadOnly",
            provider_principal_id="u-1",
            provider_permission_id="arn:ps/ro",
        )
        assert result["status"] == "success" and result["success"] is True
        _, kwargs = sso.create_account_assignment.call_args
        assert kwargs["TargetId"] == "111111111111"
        assert kwargs["TargetType"] == "AWS_ACCOUNT"
        assert kwargs["PrincipalType"] == "USER"
        assert kwargs["PrincipalId"] == "u-1"
        assert kwargs["PermissionSetArn"] == "arn:ps/ro"

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_in_progress_maps_to_pending_with_operation_id(self, mock_get_client, mock_config):
        self._setup(mock_get_client, mock_config, "IN_PROGRESS")
        result = _make_provider().assign_role(
            "a@acme.example",
            "111111111111",
            "ReadOnly",
            provider_principal_id="u-1",
            provider_permission_id="arn:ps/ro",
        )
        assert result["status"] == "pending"
        assert result["operation_id"] == "req-123"

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_failed_maps_to_failure(self, mock_get_client, mock_config):
        self._setup(mock_get_client, mock_config, "FAILED")
        result = _make_provider().assign_role(
            "a@acme.example",
            "111111111111",
            "ReadOnly",
            provider_principal_id="u-1",
            provider_permission_id="arn:ps/ro",
        )
        assert result["status"] == "failure"
        assert "denied" in result["error"]

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_definitive_client_error_is_failure(self, mock_get_client, mock_config):
        mock_config.side_effect = lambda key: {
            "aws_sso_instance_arn": "arn:aws:sso:::instance/ssoins-1",
        }.get(key)
        sso = MagicMock()
        mock_get_client.return_value = sso
        sso.create_account_assignment.side_effect = _client_error("AccessDeniedException")
        result = _make_provider().assign_role(
            "a@acme.example",
            "111111111111",
            "ReadOnly",
            provider_principal_id="u-1",
            provider_permission_id="arn:ps/ro",
        )
        assert result["status"] == "failure"

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_throttling_is_pending(self, mock_get_client, mock_config):
        mock_config.side_effect = lambda key: {
            "aws_sso_instance_arn": "arn:aws:sso:::instance/ssoins-1",
        }.get(key)
        sso = MagicMock()
        mock_get_client.return_value = sso
        sso.create_account_assignment.side_effect = _client_error("ThrottlingException")
        result = _make_provider().assign_role(
            "a@acme.example",
            "111111111111",
            "ReadOnly",
            provider_principal_id="u-1",
            provider_permission_id="arn:ps/ro",
        )
        assert result["status"] == "pending"

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_transport_error_is_pending(self, mock_get_client, mock_config):
        mock_config.side_effect = lambda key: {
            "aws_sso_instance_arn": "arn:aws:sso:::instance/ssoins-1",
        }.get(key)
        sso = MagicMock()
        mock_get_client.return_value = sso
        sso.create_account_assignment.side_effect = ReadTimeoutError(endpoint_url="https://sso.example.com")
        result = _make_provider().assign_role(
            "a@acme.example",
            "111111111111",
            "ReadOnly",
            provider_principal_id="u-1",
            provider_permission_id="arn:ps/ro",
        )
        assert result["status"] == "pending"

    @pytest.mark.parametrize(("code", "expected"), [("Throttling", "pending"), ("AccessDeniedException", "failure")])
    def test_commercial_sts_errors_keep_base_assign_outcome(self, code, expected):
        from src.services.providers.aws import AWSProvider
        from src.core.provider_registry import get

        failure = _client_error(code)
        provider = AWSProvider(get("aws"))
        with (
            patch(
                "src.services.providers.aws.get_config_value",
                side_effect=lambda key: {
                    "aws_org_role_arn": "arn:aws:iam::1:role/x",
                    "aws_sso_instance_arn": "arn:aws:sso:::instance/ssoins-1",
                }.get(key),
            ),
            patch(
                "src.services.providers.aws.boto3.client",
                side_effect=[MagicMock(assume_role=MagicMock(side_effect=failure))],
            ),
        ):
            result = provider.assign_role("e", "1", "role", provider_principal_id="u", provider_permission_id="p")
        assert result["status"] == expected

    def test_commercial_sts_transport_error_keeps_assign_pending(self):
        from src.services.providers.aws import AWSProvider
        from src.core.provider_registry import get

        provider = AWSProvider(get("aws"))
        with (
            patch(
                "src.services.providers.aws.get_config_value",
                side_effect=lambda key: {
                    "aws_org_role_arn": "arn:aws:iam::1:role/x",
                    "aws_sso_instance_arn": "arn:aws:sso:::instance/ssoins-1",
                }.get(key),
            ),
            patch(
                "src.services.providers.aws.boto3.client",
                side_effect=[
                    MagicMock(
                        assume_role=MagicMock(
                            side_effect=EndpointConnectionError(endpoint_url="https://sts.example.com")
                        )
                    )
                ],
            ),
        ):
            result = provider.assign_role("e", "1", "role", provider_principal_id="u", provider_permission_id="p")
        assert result["status"] == "pending"

    @patch("src.services.providers.aws.get_config_value")
    def test_incomplete_snapshot_fails(self, mock_config):
        result = _make_provider().assign_role(
            "a@acme.example",
            "111111111111",
            "ReadOnly",
            provider_principal_id="u-1",
            provider_permission_id=None,
        )
        assert result["status"] == "failure"


class TestCheckRoleAssignment:
    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_describe_succeeded(self, mock_get_client, mock_config):
        mock_config.side_effect = lambda key: {
            "aws_sso_instance_arn": "arn:aws:sso:::instance/ssoins-1",
        }.get(key)
        sso = MagicMock()
        mock_get_client.return_value = sso
        sso.describe_account_assignment_creation_status.return_value = {
            "AccountAssignmentCreationStatus": {"Status": "SUCCEEDED", "RequestId": "req-123"}
        }
        result = _make_provider().check_role_assignment("req-123")
        assert result["status"] == "success"
        assert result["operation_id"] == "req-123"

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_describe_error_is_pending(self, mock_get_client, mock_config):
        mock_config.side_effect = lambda key: {
            "aws_sso_instance_arn": "arn:aws:sso:::instance/ssoins-1",
        }.get(key)
        sso = MagicMock()
        mock_get_client.return_value = sso
        sso.describe_account_assignment_creation_status.side_effect = _client_error("ThrottlingException")
        result = _make_provider().check_role_assignment("req-123")
        assert result["status"] == "pending"


class TestRevokeRole:
    def test_commercial_sts_client_error_keeps_revoke_error_code(self):
        from src.services.providers.aws import AWSProvider
        from src.core.provider_registry import get

        failure = _client_error("Throttling")
        provider = AWSProvider(get("aws"))
        with (
            patch(
                "src.services.providers.aws.get_config_value",
                side_effect=lambda key: {
                    "aws_org_role_arn": "arn:aws:iam::1:role/x",
                    "aws_sso_instance_arn": "arn:aws:sso:::instance/ssoins-1",
                }.get(key),
            ),
            patch(
                "src.services.providers.aws.boto3.client",
                side_effect=[MagicMock(assume_role=MagicMock(side_effect=failure))],
            ),
        ):
            result = provider.revoke_role("e", "1", "role", provider_principal_id="u", provider_permission_id="p")
        assert result == {"success": False, "error": "Provider revoke failed.", "error_code": "Throttling"}

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_revoke_success(self, mock_get_client, mock_config):
        mock_config.side_effect = lambda key: {
            "aws_sso_instance_arn": "arn:aws:sso:::instance/ssoins-1",
        }.get(key)
        sso = MagicMock()
        mock_get_client.return_value = sso
        sso.delete_account_assignment.return_value = {
            "AccountAssignmentDeletionStatus": {"Status": "IN_PROGRESS", "RequestId": "req-9"}
        }
        result = _make_provider().revoke_role(
            "a@acme.example",
            "111111111111",
            "ReadOnly",
            provider_principal_id="u-1",
            provider_permission_id="arn:ps/ro",
        )
        assert result == {"success": True, "error": None}
        _, kwargs = sso.delete_account_assignment.call_args
        assert kwargs["InstanceArn"] == "arn:aws:sso:::instance/ssoins-1"
        assert kwargs["TargetId"] == "111111111111"
        assert kwargs["TargetType"] == "AWS_ACCOUNT"
        assert kwargs["PrincipalType"] == "USER"
        assert kwargs["PrincipalId"] == "u-1"
        assert kwargs["PermissionSetArn"] == "arn:ps/ro"

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_revoke_missing_assignment_is_success(self, mock_get_client, mock_config):
        mock_config.side_effect = lambda key: {
            "aws_sso_instance_arn": "arn:aws:sso:::instance/ssoins-1",
        }.get(key)
        sso = MagicMock()
        mock_get_client.return_value = sso
        sso.delete_account_assignment.side_effect = _client_error("ResourceNotFoundException")
        result = _make_provider().revoke_role(
            "a@acme.example",
            "111111111111",
            "ReadOnly",
            provider_principal_id="u-1",
            provider_permission_id="arn:ps/ro",
        )
        assert result["success"] is True

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_revoke_other_error_fails(self, mock_get_client, mock_config):
        mock_config.side_effect = lambda key: {
            "aws_sso_instance_arn": "arn:aws:sso:::instance/ssoins-1",
        }.get(key)
        sso = MagicMock()
        mock_get_client.return_value = sso
        sso.delete_account_assignment.side_effect = _client_error("AccessDeniedException")
        result = _make_provider().revoke_role(
            "a@acme.example",
            "111111111111",
            "ReadOnly",
            provider_principal_id="u-1",
            provider_permission_id="arn:ps/ro",
        )
        assert result["success"] is False
        assert result["error"] == "Provider revoke failed."
        assert result["error_code"] == "AccessDeniedException"
