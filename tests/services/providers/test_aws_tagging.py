"""AWSProvider.tag_account / untag_account: the Organizations tag calls the sandbox lane needs."""

from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from src.services.providers.errors import ProviderOperationFailed

ACCOUNT = "123456789012"


def _make_provider():
    from src.services.providers import get_provider

    return get_provider("aws")


@pytest.fixture(autouse=True)
def _reset_client_cache():
    from src.services.providers import aws

    aws._reset_clients()
    yield
    aws._reset_clients()


@patch("src.services.providers.aws.AWSProvider._get_client")
def test_tag_account_calls_organizations_tag_resource_with_key_value_pairs(mock_get_client):
    org = MagicMock()
    mock_get_client.return_value = org

    assert _make_provider().tag_account(ACCOUNT, {"team": "Team-Red", "cab-lease": "L-1"}) is None

    mock_get_client.assert_called_once_with("organizations")
    org.tag_resource.assert_called_once_with(
        ResourceId=ACCOUNT,
        Tags=[{"Key": "cab-lease", "Value": "L-1"}, {"Key": "team", "Value": "Team-Red"}],
    )


@patch("src.services.providers.aws.AWSProvider._get_client")
def test_untag_account_calls_organizations_untag_resource_with_the_keys(mock_get_client):
    org = MagicMock()
    mock_get_client.return_value = org

    assert _make_provider().untag_account(ACCOUNT, ["team", "cab-lease"]) is None

    mock_get_client.assert_called_once_with("organizations")
    org.untag_resource.assert_called_once_with(ResourceId=ACCOUNT, TagKeys=["team", "cab-lease"])


@patch("src.services.providers.aws.AWSProvider._get_client")
def test_empty_input_makes_no_api_call(mock_get_client):
    provider = _make_provider()

    provider.tag_account(ACCOUNT, {})
    provider.untag_account(ACCOUNT, [])

    mock_get_client.assert_not_called()


@pytest.mark.parametrize("call", ["tag", "untag"])
@patch("src.services.providers.aws.AWSProvider._get_client")
def test_aws_errors_surface_as_provider_operation_failed_without_aws_text(mock_get_client, call):
    org = MagicMock()
    error = ClientError({"Error": {"Code": "AccessDeniedException", "Message": "secret arn:aws:iam::1:role/x"}}, "op")
    org.tag_resource.side_effect = error
    org.untag_resource.side_effect = error
    mock_get_client.return_value = org
    provider = _make_provider()

    with pytest.raises(ProviderOperationFailed) as err:
        provider.tag_account(ACCOUNT, {"a": "b"}) if call == "tag" else provider.untag_account(ACCOUNT, ["a"])

    assert err.value.operation == f"{call}_account"
    assert err.value.error_code == "AccessDeniedException"
    assert "secret" not in str(err.value)
