from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
import boto3
from botocore.stub import Stubber

from src.core.provider_registry import config_key as provider_config_key, get
from src.services.providers.aws import AWSProvider
from src.services.providers.errors import ProviderCredentialsMissing, ProviderMisconfigured, ProviderOperationFailed


ENTRIES = ["aws", "aws-gov"]


def _client_error(code, message="safe error"):
    return ClientError({"Error": {"Code": code, "Message": message}}, "AWSOperation")


@pytest.mark.parametrize("provider_id", ENTRIES)
def test_revoke_client_error_logs_class_and_code_without_message(provider_id, monkeypatch, caplog):
    provider = AWSProvider(get(provider_id))
    sentinel = "SENTINEL-REVOKE-SECRET"
    client = MagicMock()
    client.delete_account_assignment.side_effect = _client_error("AccessDeniedException", sentinel)
    monkeypatch.setattr(provider, "_get_instance_arn", lambda: "instance-arn")
    monkeypatch.setattr(provider, "_get_sso_admin_client", lambda: client)

    result = provider.revoke_role(
        "person@example.com",
        "123456789012",
        "ReadOnly",
        provider_principal_id="principal-1",
        provider_permission_id="permission-1",
    )

    assert result == {"success": False, "error": "Provider revoke failed.", "error_code": "AccessDeniedException"}
    assert "ClientError" in caplog.text
    assert "AccessDeniedException" in caplog.text
    assert sentinel not in caplog.text


def _gov_credentials_path(monkeypatch, sts_error):
    """Install only SSM and STS seams; provider client construction stays real."""
    monkeypatch.setattr("src.services.providers.aws._get_ssm_secret", lambda *_: "fake")
    monkeypatch.setattr(
        "src.services.providers.aws.get_config_value",
        lambda key: {
            "aws_gov_org_role_arn": "arn:aws-us-gov:iam::111111111111:role/example",
            "aws_gov_sso_instance_arn": "arn:aws-us-gov:sso:::instance/ssoins-123",
            "aws_gov_region": "us-gov-west-1",
            "aws_gov_identity_store_id": "d-123",
        }.get(key),
    )
    sts = MagicMock(assume_role=MagicMock(side_effect=sts_error))
    monkeypatch.setattr(
        "src.services.providers.aws.boto3.client", lambda service, **_: sts if service == "sts" else None
    )
    return sts


@pytest.mark.parametrize("provider_id", ENTRIES)
@pytest.mark.parametrize("method", ["list_accounts", "list_users", "list_permission_sets"])
def test_list_methods_raise_typed_operation_failed(provider_id, method):
    provider = AWSProvider(get(provider_id))
    with (
        patch.object(provider, "_get_org_client", side_effect=_client_error("AccessDeniedException")),
        patch.object(provider, "_get_identitystore_client", side_effect=_client_error("AccessDeniedException")),
        patch.object(provider, "_get_sso_admin_client", side_effect=_client_error("AccessDeniedException")),
        patch("src.services.providers.aws.get_config_value", side_effect=lambda key: "configured"),
        pytest.raises(ProviderOperationFailed) as exc,
    ):
        getattr(provider, method)()
    assert exc.value.error_code == "AccessDeniedException"
    assert exc.value.error_class == "ClientError"
    assert exc.value.__suppress_context__ is True


@pytest.mark.parametrize("provider_id", ENTRIES)
@pytest.mark.parametrize("method", ["list_accounts", "list_users", "list_permission_sets"])
def test_list_methods_propagate_credentials_missing(provider_id, method):
    provider = AWSProvider(get(provider_id))
    missing = ProviderCredentialsMissing(provider_id, "credential")
    with (
        patch.object(provider, "_get_org_client", side_effect=missing),
        patch.object(provider, "_get_identitystore_client", side_effect=missing),
        patch.object(provider, "_get_sso_admin_client", side_effect=missing),
        patch("src.services.providers.aws.get_config_value", return_value="configured"),
        pytest.raises(ProviderCredentialsMissing) as exc,
    ):
        getattr(provider, method)()
    assert exc.value is missing


@pytest.mark.parametrize("method", ["list_accounts", "list_users", "list_permission_sets"])
def test_gov_list_methods_preserve_sts_operation_failure(method, monkeypatch, caplog):
    provider = AWSProvider(get("aws-gov"))
    sts = _gov_credentials_path(monkeypatch, _client_error("Throttling"))
    with pytest.raises(ProviderOperationFailed) as exc:
        getattr(provider, method)()
    assert exc.value.error_code == "Throttling"
    assert exc.value.error_class == "ClientError"
    credential_warnings = [record for record in caplog.records if "AWS credential step failed" in record.message]
    operation_warnings = [record for record in caplog.records if "AWS provider operation failed" in record.message]
    assert len(credential_warnings) == 1
    assert operation_warnings == []
    sts.assume_role.assert_called_once()


@pytest.mark.parametrize("method", ["list_accounts", "list_users", "list_permission_sets"])
def test_gov_list_methods_propagate_wrong_partition_role_unchanged(method, monkeypatch):
    provider = AWSProvider(get("aws-gov"))
    wrong_arn = "arn:aws:iam::111111111111:role/example"
    monkeypatch.setattr(
        "src.services.providers.aws.get_config_value",
        lambda key: wrong_arn if key == "aws_gov_org_role_arn" else "configured",
    )
    with pytest.raises(ProviderMisconfigured) as exc:
        getattr(provider, method)()
    assert exc.value.provider == "aws-gov"
    assert exc.value.what == "aws_gov_org_role_arn"


@pytest.mark.parametrize(
    "hop_error, expected",
    [
        (
            _client_error("AccessDeniedException"),
            {"status": "failure", "success": False, "error": "Provider rejected the role assignment."},
        ),
        (_client_error("Throttling"), {"status": "pending", "success": False, "error": None}),
        (
            EndpointConnectionError(endpoint_url="https://sts.invalid"),
            {"status": "pending", "success": False, "error": None},
        ),
    ],
    ids=["definitive-code", "throttling", "transport-error"],
)
def test_assign_gov_sts_hop_maps_outcome_without_calling_sso(hop_error, expected, monkeypatch):
    provider = AWSProvider(get("aws-gov"))
    sso = boto3.client(
        "sso-admin",
        region_name="us-gov-west-1",
        aws_access_key_id="fake",
        aws_secret_access_key="fake",
        endpoint_url="https://sso-admin.invalid",
    )
    sts = _gov_credentials_path(monkeypatch, hop_error)
    provider._client_cache["sso-admin"] = sso
    with Stubber(sso):
        result = provider.assign_role(
            "person@example.com", "111111111111", "ReadOnly", provider_principal_id="u", provider_permission_id="p"
        )
    assert result == expected
    assert "operation_id" not in result
    sts.assume_role.assert_called_once()


def test_assign_wrong_partition_role_logs_credentials_unavailable(monkeypatch, caplog):
    provider = AWSProvider(get("aws-gov"))
    monkeypatch.setattr(
        "src.services.providers.aws.get_config_value",
        lambda key: "arn:aws:iam::111111111111:role/example" if key == "aws_gov_org_role_arn" else "configured",
    )
    result = provider.assign_role(
        "person@example.com", "111111111111", "ReadOnly", provider_principal_id="u", provider_permission_id="p"
    )
    assert result == {"status": "failure", "success": False, "error": "Provider configuration failed."}
    assert any(
        record.levelname == "ERROR"
        and record.message
        == "provider.credentials_unavailable provider=aws-gov what=aws_gov_org_role_arn error_class=ProviderMisconfigured"
        for record in caplog.records
    )


@pytest.mark.parametrize("provider_id", ENTRIES)
@pytest.mark.parametrize(
    "method,key_suffix", [("list_users", "identity_store_id"), ("list_permission_sets", "sso_instance_arn")]
)
def test_missing_identity_store_id_raises_credentials_missing(provider_id, method, key_suffix):
    provider = AWSProvider(get(provider_id))
    with (
        patch("src.services.providers.aws.get_config_value", return_value=None),
        pytest.raises(ProviderCredentialsMissing) as exc,
    ):
        getattr(provider, method)()
    assert exc.value.what == provider_config_key(provider.entry, key_suffix)


@pytest.mark.parametrize("provider_id", ENTRIES)
def test_genuinely_empty_result_is_empty_list(provider_id):
    provider = AWSProvider(get(provider_id))
    with patch.object(
        provider, "_get_org_client", return_value=MagicMock(list_accounts=MagicMock(return_value={"Accounts": []}))
    ):
        assert provider.list_accounts() == []


def test_assign_with_missing_credentials_is_definitive_failure_without_create(caplog):
    provider = AWSProvider(get("aws-gov"))
    missing = ProviderCredentialsMissing("aws-gov", "SSM_AWS_GOV_ACCESS_KEY_ID")
    with (
        patch.object(provider, "_get_instance_arn", return_value="arn:aws-us-gov:sso:::instance/1"),
        patch.object(provider, "_get_sso_admin_client", side_effect=missing) as get_client,
    ):
        result = provider.assign_role(
            "a@example.com", "1", "ReadOnly", provider_principal_id="u", provider_permission_id="p"
        )
    assert result == {"status": "failure", "success": False, "error": "Provider configuration failed."}
    get_client.assert_called_once_with()
    assert "provider.credentials_unavailable provider=aws-gov what=SSM_AWS_GOV_ACCESS_KEY_ID" in caplog.text


def test_check_with_missing_credentials_is_pending():
    provider = AWSProvider(get("aws-gov"))
    with (
        patch.object(provider, "_get_instance_arn", return_value="instance"),
        patch.object(provider, "_get_sso_admin_client", side_effect=ProviderCredentialsMissing("aws-gov", "key")),
    ):
        assert provider.check_role_assignment("op") == {
            "status": "pending",
            "success": False,
            "error": None,
            "operation_id": "op",
        }


def test_verify_with_missing_credentials_is_none():
    provider = AWSProvider(get("aws-gov"))
    with (
        patch.object(provider, "_get_instance_arn", return_value="instance"),
        patch.object(provider, "_get_sso_admin_client", side_effect=ProviderCredentialsMissing("aws-gov", "key")),
    ):
        assert provider.verify_role_assignment(
            account_id="1", provider_principal_id="u", provider_permission_id="p"
        ) == {"verified": None}


def test_revoke_client_error_is_sanitized(caplog):
    provider = AWSProvider(get("aws-gov"))
    with (
        patch.object(provider, "_get_instance_arn", return_value="instance"),
        patch.object(
            provider,
            "_get_sso_admin_client",
            return_value=MagicMock(
                delete_account_assignment=MagicMock(
                    side_effect=_client_error("ThrottlingException", "SENTINEL-REVOKE-9")
                )
            ),
        ),
    ):
        result = provider.revoke_role(
            "a@example.com", "1", "ReadOnly", provider_principal_id="u", provider_permission_id="p"
        )
    assert result == {"success": False, "error": "Provider revoke failed.", "error_code": "ThrottlingException"}
    assert "SENTINEL-REVOKE-9" not in caplog.text


@pytest.mark.parametrize("provider_id", ENTRIES)
@pytest.mark.parametrize("method", ["list_accounts", "list_users", "list_permission_sets"])
def test_sentinel_never_reaches_logs_from_list_methods(provider_id, method, caplog):
    provider = AWSProvider(get(provider_id))
    with (
        patch.object(
            provider, "_get_org_client", side_effect=_client_error("AccessDeniedException", "SENTINEL-LIST-9")
        ),
        patch.object(
            provider, "_get_identitystore_client", side_effect=_client_error("AccessDeniedException", "SENTINEL-LIST-9")
        ),
        patch.object(
            provider, "_get_sso_admin_client", side_effect=_client_error("AccessDeniedException", "SENTINEL-LIST-9")
        ),
        patch("src.services.providers.aws.get_config_value", return_value="configured"),
        pytest.raises(ProviderOperationFailed),
    ):
        getattr(provider, method)()
    assert "SENTINEL-LIST-9" not in caplog.text
