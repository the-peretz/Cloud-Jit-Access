"""Independent verification that an AWS assignment really exists.

``check_role_assignment`` reads the *creation-status* API: SUCCEEDED there
means AWS accepted and recorded the request, not that the assignment is
listed on the account. These tests pin the stronger check.
"""

from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

INSTANCE_ARN = "arn:aws:sso:::instance/ssoins-1"
PERMISSION_SET_ARN = "arn:aws:sso:::permissionSet/ssoins-1/ps-1"
PRINCIPAL_ID = "user-abc"
ACCOUNT_ID = "111111111111"


def _make_provider():
    from src.services.providers import get_provider

    return get_provider("aws")


def _client_error(code):
    return ClientError({"Error": {"Code": code, "Message": code}}, "op")


def _assignment(principal_id=PRINCIPAL_ID, permission_set_arn=PERMISSION_SET_ARN):
    return {
        "AccountId": ACCOUNT_ID,
        "PermissionSetArn": permission_set_arn,
        "PrincipalType": "USER",
        "PrincipalId": principal_id,
    }


@pytest.fixture(autouse=True)
def _reset_client_cache():
    from src.services.providers import aws

    aws._reset_clients()
    yield
    aws._reset_clients()


def _verify(provider):
    return provider.verify_role_assignment(
        account_id=ACCOUNT_ID,
        provider_principal_id=PRINCIPAL_ID,
        provider_permission_id=PERMISSION_SET_ARN,
    )


class TestVerifyRoleAssignment:
    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_listed_assignment_is_verified(self, mock_get_client, mock_config):
        mock_config.side_effect = lambda key: {"aws_sso_instance_arn": INSTANCE_ARN}.get(key)
        sso = MagicMock()
        mock_get_client.return_value = sso
        sso.list_account_assignments.return_value = {"AccountAssignments": [_assignment()]}

        assert _verify(_make_provider())["verified"] is True

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_queries_the_requested_account_and_permission_set(self, mock_get_client, mock_config):
        mock_config.side_effect = lambda key: {"aws_sso_instance_arn": INSTANCE_ARN}.get(key)
        sso = MagicMock()
        mock_get_client.return_value = sso
        sso.list_account_assignments.return_value = {"AccountAssignments": [_assignment()]}

        _verify(_make_provider())

        _, kwargs = sso.list_account_assignments.call_args
        assert kwargs["InstanceArn"] == INSTANCE_ARN
        assert kwargs["AccountId"] == ACCOUNT_ID
        assert kwargs["PermissionSetArn"] == PERMISSION_SET_ARN

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_absent_principal_is_not_verified(self, mock_get_client, mock_config):
        mock_config.side_effect = lambda key: {"aws_sso_instance_arn": INSTANCE_ARN}.get(key)
        sso = MagicMock()
        mock_get_client.return_value = sso
        sso.list_account_assignments.return_value = {"AccountAssignments": [_assignment(principal_id="someone-else")]}

        assert _verify(_make_provider())["verified"] is False

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_empty_account_is_not_verified(self, mock_get_client, mock_config):
        mock_config.side_effect = lambda key: {"aws_sso_instance_arn": INSTANCE_ARN}.get(key)
        sso = MagicMock()
        mock_get_client.return_value = sso
        sso.list_account_assignments.return_value = {"AccountAssignments": []}

        assert _verify(_make_provider())["verified"] is False

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_match_on_a_later_page_is_verified(self, mock_get_client, mock_config):
        mock_config.side_effect = lambda key: {"aws_sso_instance_arn": INSTANCE_ARN}.get(key)
        sso = MagicMock()
        mock_get_client.return_value = sso
        sso.list_account_assignments.side_effect = [
            {"AccountAssignments": [_assignment(principal_id="other")], "NextToken": "t1"},
            {"AccountAssignments": [_assignment()]},
        ]

        assert _verify(_make_provider())["verified"] is True
        assert sso.list_account_assignments.call_count == 2
        _, kwargs = sso.list_account_assignments.call_args
        assert kwargs["NextToken"] == "t1"

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_api_error_is_unknown_not_a_denial(self, mock_get_client, mock_config):
        """An error means we could not look -- never that access is absent."""
        mock_config.side_effect = lambda key: {"aws_sso_instance_arn": INSTANCE_ARN}.get(key)
        sso = MagicMock()
        mock_get_client.return_value = sso
        sso.list_account_assignments.side_effect = _client_error("ThrottlingException")

        assert _verify(_make_provider())["verified"] is None

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_access_denied_is_unknown_not_a_denial(self, mock_get_client, mock_config):
        """Missing sso:ListAccountAssignments must not read as 'no access'."""
        mock_config.side_effect = lambda key: {"aws_sso_instance_arn": INSTANCE_ARN}.get(key)
        sso = MagicMock()
        mock_get_client.return_value = sso
        sso.list_account_assignments.side_effect = _client_error("AccessDeniedException")

        assert _verify(_make_provider())["verified"] is None

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_missing_instance_arn_is_unknown(self, mock_get_client, mock_config):
        mock_config.side_effect = lambda key: {}.get(key)
        mock_get_client.return_value = MagicMock()

        assert _verify(_make_provider())["verified"] is None

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_incomplete_identity_snapshot_is_unknown(self, mock_get_client, mock_config):
        mock_config.side_effect = lambda key: {"aws_sso_instance_arn": INSTANCE_ARN}.get(key)
        sso = MagicMock()
        mock_get_client.return_value = sso

        result = _make_provider().verify_role_assignment(
            account_id=ACCOUNT_ID,
            provider_principal_id=None,
            provider_permission_id=PERMISSION_SET_ARN,
        )

        assert result["verified"] is None
        sso.list_account_assignments.assert_not_called()

    @patch("src.services.providers.aws.get_config_value")
    @patch("src.services.providers.aws.AWSProvider._get_client")
    def test_pagination_is_bounded(self, mock_get_client, mock_config):
        """A cycling NextToken must not loop forever inside a Lambda."""
        mock_config.side_effect = lambda key: {"aws_sso_instance_arn": INSTANCE_ARN}.get(key)
        sso = MagicMock()
        mock_get_client.return_value = sso
        sso.list_account_assignments.return_value = {
            "AccountAssignments": [_assignment(principal_id="other")],
            "NextToken": "always-more",
        }

        assert _verify(_make_provider())["verified"] is None
