from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from src.core.provider_registry import get
from src.services.providers.aws import AWSProvider
from src.services.providers.errors import ProviderOperationFailed


def _credentials():
    return {
        "AccessKeyId": "AKIA" + "TESTFAKE0001",
        "SecretAccessKey": "secret-" + "testfake",
        "SessionToken": "session-testfake",
        "Expiration": datetime.now(timezone.utc) + timedelta(hours=1),
    }


def test_commercial_session_calls_are_byte_identical():
    provider = AWSProvider(get("aws"))
    sts = MagicMock()
    sts.assume_role.return_value = {"Credentials": _credentials()}
    with (
        patch("src.services.providers.aws.get_config_value", return_value="arn:aws:iam::123456789012:role/example"),
        patch("src.services.providers.aws.boto3.client", side_effect=[sts, MagicMock()]) as client,
    ):
        provider._get_client("sso-admin")
    assert client.call_args_list[0].args == ("sts",)
    assert client.call_args_list[0].kwargs == {}
    assert client.call_args_list[1].args == ("sso-admin",)
    assert client.call_args_list[1].kwargs == {
        "aws_access_key_id": "AKIA" + "TESTFAKE0001",
        "aws_secret_access_key": "secret-" + "testfake",
        "aws_session_token": "session-testfake",
    }
    sts.assume_role.assert_called_once_with(
        RoleArn="arn:aws:iam::123456789012:role/example",
        RoleSessionName="cloud-access-bot",
        DurationSeconds=3600,
    )


def test_gov_sts_uses_only_the_ssm_key_even_with_ambient_creds(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "ambient-key-sentinel")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "ambient-secret-sentinel")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "ambient-token-sentinel")
    provider = AWSProvider(get("aws-gov"))
    sts = MagicMock()
    sts.assume_role.return_value = {"Credentials": _credentials()}
    with (
        patch(
            "src.services.providers.aws.get_config_value",
            side_effect=lambda key: "arn:aws-us-gov:iam::1:role/x" if key == "aws_gov_org_role_arn" else None,
        ),
        patch(
            "src.services.providers.aws._get_ssm_secret", side_effect=["AKIA" + "GOVTESTFAKE0001", "gov-" + "secret"]
        ),
        patch("src.services.providers.aws.boto3.client", side_effect=[sts, MagicMock()]) as client,
    ):
        provider._get_client("sso-admin")
    assert client.call_args_list[0].args == ("sts",)
    assert client.call_args_list[0].kwargs == {
        "region_name": "us-gov-west-1",
        "aws_access_key_id": "AKIA" + "GOVTESTFAKE0001",
        "aws_secret_access_key": "gov-" + "secret",
    }
    assert all(not any("sentinel" in str(value) for value in call.kwargs.values()) for call in client.call_args_list)
    sts.assume_role.assert_called_once_with(
        RoleArn="arn:aws-us-gov:iam::1:role/x",
        RoleSessionName="cloud-access-bot",
        DurationSeconds=3600,
    )
    assert client.call_args_list[1].kwargs["region_name"] == "us-gov-west-1"


def test_gov_region_config_overrides_default():
    provider = AWSProvider(get("aws-gov"))
    with patch(
        "src.services.providers.aws.get_config_value",
        side_effect=lambda key: "us-gov-east-1" if key == "aws_gov_region" else None,
    ):
        assert provider._region() == "us-gov-east-1"


def test_commercial_never_reads_a_region_key():
    provider = AWSProvider(get("aws"))
    with patch("src.services.providers.aws.get_config_value", return_value=None) as config:
        provider._region()
    config.assert_not_called()


@pytest.mark.parametrize(
    "failure", [KeyError("missing"), ClientError({"Error": {"Code": "ParameterNotFound"}}, "GetParameter")]
)
def test_missing_gov_ssm_parameter_raises_credentials_missing(failure):
    from src.services.providers.errors import ProviderCredentialsMissing

    provider = AWSProvider(get("aws-gov"))
    with (
        patch("src.services.providers.aws.get_config_value", return_value="arn:aws-us-gov:iam::1:role/x"),
        patch("src.services.providers.aws._get_ssm_secret", side_effect=failure),
        patch("src.services.providers.aws.boto3.client") as client,
        pytest.raises(ProviderCredentialsMissing) as exc,
    ):
        provider._get_assumed_session()
    assert exc.value.provider == "aws-gov"
    assert exc.value.what == "SSM_AWS_GOV_ACCESS_KEY_ID"
    client.assert_not_called()


@pytest.mark.parametrize("key_name", ["ACCESS_KEY_ID", "SECRET_ACCESS_KEY"])
@pytest.mark.parametrize(
    "failure", [KeyError("missing"), ClientError({"Error": {"Code": "ParameterNotFound"}}, "GetParameter")]
)
def test_missing_each_gov_credential_names_its_own_parameter(key_name, failure):
    from src.services.providers.errors import ProviderCredentialsMissing

    provider = AWSProvider(get("aws-gov"))
    secret_missing = key_name == "SECRET_ACCESS_KEY"
    values = ["AKIA" + "GOVTESTFAKE0001"] if secret_missing else []
    if secret_missing:
        values.append(failure)
    with (
        patch(
            "src.services.providers.aws.get_config_value",
            side_effect=lambda key: "arn:aws-us-gov:iam::1:role/x" if key == "aws_gov_org_role_arn" else None,
        ),
        patch("src.services.providers.aws._get_ssm_secret", side_effect=values if secret_missing else failure),
        patch("src.services.providers.aws.boto3.client") as client,
        pytest.raises(ProviderCredentialsMissing) as exc,
    ):
        provider._get_assumed_session()
    assert exc.value.what == "SSM_AWS_GOV_" + key_name
    client.assert_not_called()


def test_gov_credentials_request_exact_ssm_and_direct_names(monkeypatch):
    from src.services.providers.errors import ProviderCredentialsMissing

    for name in (
        "SSM_AWS_GOV_ACCESS_KEY_ID",
        "SSM_AWS_GOV_SECRET_ACCESS_KEY",
        "AWS_GOV_ACCESS_KEY_ID",
        "AWS_GOV_SECRET_ACCESS_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SSM_AWS_GOV_ACCESS_KEY_ID", "/path/access")
    monkeypatch.setenv("SSM_AWS_GOV_SECRET_ACCESS_KEY", "/path/secret")
    monkeypatch.setenv("AWS_GOV_ACCESS_KEY_ID", "AKIA" + "GOVTESTFAKE0001")
    monkeypatch.setenv("AWS_GOV_SECRET_ACCESS_KEY", "gov-" + "secret")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "ambient-key")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "ambient-secret")
    provider = AWSProvider(get("aws-gov"))
    sts = MagicMock(assume_role=MagicMock(return_value={"Credentials": _credentials()}))
    ssm = MagicMock(
        get_parameter=MagicMock(
            side_effect=[
                {"Parameter": {"Value": "AKIA" + "GOVTESTFAKE0001"}},
                {"Parameter": {"Value": "gov-" + "secret"}},
            ]
        )
    )

    def client_factory(service, **kwargs):
        return ssm if service == "ssm" else sts if service == "sts" else MagicMock()

    with (
        patch(
            "src.services.providers.aws.get_config_value",
            side_effect=lambda key: "arn:aws-us-gov:iam::1:role/x" if key == "aws_gov_org_role_arn" else None,
        ),
        patch("src.services.providers.aws.boto3.client", side_effect=client_factory),
    ):
        provider._get_assumed_session()
    assert [call.kwargs["Name"] for call in ssm.get_parameter.call_args_list] == ["/path/access", "/path/secret"]

    monkeypatch.delenv("SSM_AWS_GOV_ACCESS_KEY_ID")
    monkeypatch.delenv("SSM_AWS_GOV_SECRET_ACCESS_KEY")
    # Direct environment lookup is tested with the real helper; ambient commercial names alone never satisfy it.
    monkeypatch.setenv("AWS_GOV_ACCESS_KEY_ID", "AKIA" + "GOVTESTFAKE0001")
    monkeypatch.delenv("AWS_GOV_SECRET_ACCESS_KEY")
    from src.config import _get_ssm_secret

    with (
        patch("src.services.providers.aws.get_config_value", return_value="arn:aws-us-gov:iam::1:role/x"),
        patch("src.services.providers.aws._get_ssm_secret", wraps=_get_ssm_secret) as secret_reader,
        patch("src.services.providers.aws.boto3.client") as client,
        pytest.raises(ProviderCredentialsMissing),
    ):
        AWSProvider(get("aws-gov"))._get_assumed_session()
    assert secret_reader.call_args_list == [
        (("SSM_AWS_GOV_ACCESS_KEY_ID", "AWS_GOV_ACCESS_KEY_ID"),),
        (("SSM_AWS_GOV_SECRET_ACCESS_KEY", "AWS_GOV_SECRET_ACCESS_KEY"),),
    ]
    client.assert_not_called()

    monkeypatch.delenv("AWS_GOV_ACCESS_KEY_ID")
    with (
        patch("src.services.providers.aws.get_config_value", return_value="arn:aws-us-gov:iam::1:role/x"),
        patch("src.services.providers.aws.boto3.client") as client,
        pytest.raises(ProviderCredentialsMissing),
    ):
        AWSProvider(get("aws-gov"))._get_assumed_session()
    client.assert_not_called()


def test_missing_gov_role_config_raises_credentials_missing():
    from src.services.providers.errors import ProviderCredentialsMissing

    provider = AWSProvider(get("aws-gov"))
    with (
        patch("src.services.providers.aws.get_config_value", return_value=None),
        pytest.raises(ProviderCredentialsMissing) as exc,
    ):
        provider._get_assumed_session()
    assert exc.value.what == "aws_gov_org_role_arn"


def test_wrong_partition_role_arn_is_misconfigured_before_any_aws_call():
    from src.services.providers.errors import ProviderMisconfigured

    provider = AWSProvider(get("aws-gov"))
    with (
        patch("src.services.providers.aws.get_config_value", return_value="arn:aws:iam::1:role/x"),
        patch("src.services.providers.aws.boto3.client") as client,
        pytest.raises(ProviderMisconfigured),
    ):
        provider._get_assumed_session()
    client.assert_not_called()


def test_commercial_and_gov_sessions_coexist():
    commercial, gov = AWSProvider(get("aws")), AWSProvider(get("aws-gov"))
    gov_credentials = {**_credentials(), "AccessKeyId": "AKIA" + "GOVTEST0001"}
    commercial_credentials = {**_credentials(), "AccessKeyId": "AKIA" + "COMMTEST0001"}
    sts_responses = iter(
        [
            {"Credentials": commercial_credentials},
            {"Credentials": gov_credentials},
            {"Credentials": commercial_credentials},
        ]
    )

    def client_factory(service, **kwargs):
        if service == "sts":
            return MagicMock(assume_role=MagicMock(side_effect=lambda **_: next(sts_responses)))
        return MagicMock()

    with (
        patch(
            "src.services.providers.aws.get_config_value",
            side_effect=lambda key: {
                "aws_org_role_arn": "arn:aws:iam::1:role/x",
                "aws_gov_org_role_arn": "arn:aws-us-gov:iam::1:role/x",
            }.get(key),
        ),
        patch(
            "src.services.providers.aws._get_ssm_secret", side_effect=["AKIA" + "GOVTESTFAKE0001", "gov-" + "secret"]
        ),
        patch("src.services.providers.aws.boto3.client", side_effect=client_factory),
    ):
        commercial_client = commercial._get_client("sso-admin")
        gov_client = gov._get_client("sso-admin")
        gov_session = gov._session_cache
        commercial._session_cache["expiration"] = datetime.now(timezone.utc) - timedelta(seconds=1)
        commercial._get_client("sso-admin")
    assert commercial._session_cache["credentials"]["AccessKeyId"] == "AKIA" + "COMMTEST0001"
    assert gov._session_cache is gov_session
    assert gov._session_cache["credentials"]["AccessKeyId"] == "AKIA" + "GOVTEST0001"
    assert gov._client_cache["sso-admin"] is gov_client
    assert commercial._client_cache["sso-admin"] is not commercial_client
    commercial.reset_clients()
    assert gov._session_cache is gov_session
    assert gov._client_cache["sso-admin"] is gov_client
    assert commercial._session_cache is None


def test_get_provider_memoizes_per_id():
    from src.services.providers import get_provider, reset_provider_instances

    reset_provider_instances()
    assert get_provider("aws") is get_provider("aws")
    assert get_provider("aws") is not get_provider("aws-gov")
    old = get_provider("aws")
    reset_provider_instances()
    assert get_provider("aws") is not old


def test_credential_step_logs_no_key_material(caplog):
    provider = AWSProvider(get("aws-gov"))
    failure = ClientError({"Error": {"Code": "Denied", "Message": "SENTINEL-123"}}, "AssumeRole")
    with (
        patch("src.services.providers.aws.get_config_value", return_value="arn:aws-us-gov:iam::1:role/x"),
        patch(
            "src.services.providers.aws._get_ssm_secret", side_effect=["AKIA" + "GOVTESTFAKE0001", "gov-" + "secret"]
        ),
        patch(
            "src.services.providers.aws.boto3.client",
            side_effect=[MagicMock(assume_role=MagicMock(side_effect=failure))],
        ),
        pytest.raises(ProviderOperationFailed) as exc,
    ):
        provider._get_assumed_session()
    assert (exc.value.provider, exc.value.operation, exc.value.error_class, exc.value.error_code) == (
        "aws-gov",
        "credentials",
        "ClientError",
        "Denied",
    )
    assert exc.value.error_class == "ClientError"
    assert exc.value.__cause__ is None and exc.value.__suppress_context__ is True
    assert "SENTINEL-123" not in str(exc.value)
    assert "SENTINEL-123" not in caplog.text
    assert "GOVTESTFAKE0001" not in caplog.text


def test_gov_user_lookup_uses_gov_table_and_names_govcloud():
    provider = AWSProvider(get("aws-gov"))
    with (
        patch("src.services.providers.aws.get_user_id", return_value=None) as user_id,
        patch("src.services.providers.aws._notify_user_not_found") as notify,
    ):
        assert (
            provider.prepare_role_assignment("e", "1", "role")["error"]
            == "User e not found in AWS GovCloud Identity Center."
        )
    user_id.assert_called_once_with("CloudAccess-AwsGovUsers", "e")
    notify.assert_called_once_with("e", "AWS GovCloud")
    assert AWSProvider(get("aws")).entry.display_name == "AWS"
