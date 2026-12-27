import os
import sys
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
from botocore.stub import Stubber

from src.core.provider_catalog import get

ENTRY = get("aws-gov")
GRANT_NAMES = ("SSM_AWS_GOV_ACCESS_KEY_ID", "SSM_AWS_GOV_SECRET_ACCESS_KEY")
VEND_NAMES = (
    "SSM_AWS_GOV_VEND_ACCESS_KEY_ID",
    "SSM_AWS_GOV_VEND_SECRET_ACCESS_KEY",
    "SSM_AWS_GOV_AGENT_VENDOR_EXTERNAL_ID",
)
CONFIG_ARN = "arn:aws-us-gov:iam::123456789012:role/org"
HUB_ARN = "arn:aws-us-gov:iam::123456789012:role/hub"


@pytest.fixture(autouse=True)
def credentials(monkeypatch):
    for key, val in {
        "SSM_AWS_GOV_ACCESS_KEY_ID": "AKIA" + "GOVTESTFAKE0001",
        "SSM_AWS_GOV_SECRET_ACCESS_KEY": "gov-" + "secret",
        "SSM_AWS_GOV_VEND_ACCESS_KEY_ID": "AKIA" + "GOVTESTFAKE0002",
        "SSM_AWS_GOV_VEND_SECRET_ACCESS_KEY": "gov-" + "vendsecret",
        "SSM_AWS_GOV_AGENT_VENDOR_EXTERNAL_ID": "external-id",
        "AWS_GOV_AGENT_VEND_HUB_ROLE_ARN": HUB_ARN,
        "CONFIG_TABLE": "CloudAccess-Config",
        "AWS_REGION": "us-east-2",
        "AWS_ACCESS_KEY_ID": "AKIA" + "COMMERCIALFAKE001",
        "AWS_SECRET_ACCESS_KEY": "commercial-" + "secret",
        "AWS_DEFAULT_REGION": "us-east-2",
    }.items():
        monkeypatch.setenv(key, val)


def _creds_response():
    return {
        "Credentials": {
            "AccessKeyId": "ASIA" + "PROBEFAKE0001",
            "SecretAccessKey": "assumed-" + "secret",
            "SessionToken": "session-" + "token",
            "Expiration": datetime.now(timezone.utc),
        },
        "AssumedRoleUser": {"AssumedRoleId": "id:session", "Arn": CONFIG_ARN},
    }


def _stubber_harness(
    monkeypatch,
    path,
    *,
    ssm_response=None,
    config_item="present",
    config_value=CONFIG_ARN,
    sts_error=None,
    timeout=None,
):
    """Build real botocore clients and queue only Stubber responses; no network is possible."""
    from botocore.exceptions import EndpointConnectionError, ReadTimeoutError
    from src.services.providers import partition_probe as probe

    build_ssm_client = probe._ssm_client
    build_dynamodb_resource = probe._dynamodb_resource
    build_sts_client = probe._sts_client
    names = GRANT_NAMES if path == "grant" else VEND_NAMES
    expected_ssm = {"Names": [os.environ[name] for name in names], "WithDecryption": True}
    stubs = []
    clients = {}

    def ssm_client():
        client = build_ssm_client()
        stub = Stubber(client)
        if timeout:
            stub.activate()
            error = (
                ReadTimeoutError(endpoint_url="https://ssm.invalid")
                if timeout == "read"
                else EndpointConnectionError(endpoint_url="https://ssm.invalid")
            )
            monkeypatch.setattr(client, "get_parameters", lambda **kwargs: (_ for _ in ()).throw(error))
        else:
            response = ssm_response or {
                "Parameters": [
                    {"Name": os.environ[name], "Type": "SecureString", "Value": "secret-value"} for name in names
                ],
            }
            if "Error" in response:
                stub.add_client_error(
                    "get_parameters", service_error_code=response["Error"], service_message="sentinel-probe-message"
                )
            else:
                stub.add_response("get_parameters", response, expected_ssm)
            stub.activate()
        stubs.append(stub)
        clients["ssm"] = client
        return client

    def dynamodb_resource():
        resource = build_dynamodb_resource()
        client = resource.meta.client
        stub = Stubber(client)
        expected = {"Key": {"config_key": "aws_gov_org_role_arn"}, "TableName": "CloudAccess-Config"}
        if config_item == "blank":
            item = {"Item": {"config_key": {"S": "aws_gov_org_role_arn"}, "config_value": {"S": " "}}}
        elif config_item == "wrong_partition":
            item = {
                "Item": {
                    "config_key": {"S": "aws_gov_org_role_arn"},
                    "config_value": {"S": "arn:aws:iam::123456789012:role/org"},
                }
            }
        elif config_item == "missing":
            item = {}
        else:
            item = {"Item": {"config_key": {"S": "aws_gov_org_role_arn"}, "config_value": {"S": config_value}}}
        stub.add_response("get_item", item, expected)
        stub.activate()
        stubs.append(stub)
        clients["dynamodb"] = client
        return resource

    def sts_client(entry, credentials):
        client = build_sts_client(entry, credentials)
        stub = Stubber(client)
        expected = {
            "RoleArn": CONFIG_ARN if path == "grant" else HUB_ARN,
            "RoleSessionName": "cab-readiness-probe",
            "DurationSeconds": 900,
        }
        if sts_error:
            stub.add_client_error("assume_role", service_error_code=sts_error, service_message="sentinel-probe-message")
        else:
            stub.add_response("assume_role", _creds_response(), expected)
        stub.activate()
        stubs.append(stub)
        clients["sts"] = client
        return client

    monkeypatch.setattr(probe, "_ssm_client", ssm_client)
    monkeypatch.setattr(probe, "_dynamodb_resource", dynamodb_resource)
    monkeypatch.setattr(probe, "_sts_client", sts_client)
    if path == "vend":
        monkeypatch.setenv("AWS_GOV_AGENT_VEND_HUB_ROLE_ARN", " " if config_item == "blank" else HUB_ARN)
    return probe, stubs, clients


@pytest.mark.parametrize("aws_gov_flag_state", ["never_enabled", "killed"], indirect=True)
def test_flag_off_is_not_enabled_with_zero_boto3_calls(monkeypatch, aws_gov_flag_state):
    from src.services.providers.partition_probe import probe_grant_path, probe_vend_path

    boto = MagicMock()
    monkeypatch.setitem(sys.modules, "boto3", boto)
    assert probe_grant_path(ENTRY) == "not_enabled"
    assert probe_vend_path(ENTRY) == "not_enabled"
    boto.client.assert_not_called()
    boto.resource.assert_not_called()


@pytest.mark.parametrize("path", ["grant", "vend"])
@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_stubber_ok_requests_only_path_parameters_and_uses_correct_regions(monkeypatch, path, aws_gov_flag_state):
    probe, stubs, clients = _stubber_harness(monkeypatch, path)
    result = probe.probe_grant_path(ENTRY) if path == "grant" else probe.probe_vend_path(ENTRY)
    assert result == "ok"
    for stub in stubs:
        stub.assert_no_pending_responses()
    assert clients["ssm"].meta.region_name == "us-east-2"
    assert clients["sts"].meta.region_name == ENTRY.default_region
    if path == "grant":
        assert clients["dynamodb"].meta.region_name == "us-east-2"
    else:
        assert "dynamodb" not in clients


@pytest.mark.parametrize(
    ("path", "case", "expected"),
    [
        ("grant", "invalid_parameters", "credentials_missing"),
        ("grant", "missing_item", "credentials_missing"),
        ("grant", "blank_config_arn", "credentials_missing"),
        ("grant", "wrong_partition_config_arn", "credentials_missing"),
        ("vend", "blank_hub_arn", "credentials_missing"),
        ("vend", "wrong_partition_hub_arn", "credentials_missing"),
        ("grant", "AccessDenied", "auth_failed"),
        ("vend", "InvalidClientTokenId", "auth_failed"),
        ("grant", "ReadTimeoutError", "timeout"),
        ("vend", "EndpointConnectionError", "timeout"),
        ("grant", "other", "error"),
    ],
)
@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_real_clients_stubbed_aws_responses_map_to_probe_results(
    monkeypatch, caplog, path, case, expected, aws_gov_flag_state
):
    if case == "invalid_parameters":
        response = {"Parameters": [], "InvalidParameters": [os.environ[GRANT_NAMES[0]]]}
        harness = _stubber_harness(monkeypatch, path, ssm_response=response)
    elif case in ("ReadTimeoutError", "EndpointConnectionError"):
        harness = _stubber_harness(monkeypatch, path, timeout="read" if case == "ReadTimeoutError" else "endpoint")
    elif case == "AccessDenied" or case == "InvalidClientTokenId":
        harness = _stubber_harness(monkeypatch, path, sts_error=case)
    elif case == "other":
        harness = _stubber_harness(monkeypatch, path, sts_error="InternalFailure")
    elif case == "missing_item":
        harness = _stubber_harness(monkeypatch, path, config_item="missing")
    elif case == "blank_config_arn":
        harness = _stubber_harness(monkeypatch, path, config_item="blank")
    elif case == "wrong_partition_config_arn":
        harness = _stubber_harness(monkeypatch, path, config_item="wrong_partition")
    elif case == "blank_hub_arn":
        harness = _stubber_harness(monkeypatch, path, config_item="blank")
    else:
        harness = _stubber_harness(monkeypatch, path, config_item="wrong_partition")
        monkeypatch.setenv("AWS_GOV_AGENT_VEND_HUB_ROLE_ARN", "arn:aws:iam::123456789012:role/hub")
    probe, stubs, clients = harness
    result = probe.probe_grant_path(ENTRY) if path == "grant" else probe.probe_vend_path(ENTRY)
    assert result == expected
    if case in ("wrong_partition_config_arn", "blank_config_arn"):
        assert "sts" not in clients
    if case in ("wrong_partition_hub_arn", "blank_hub_arn"):
        assert "sts" not in clients and "dynamodb" not in clients
    assert "sentinel-probe-message" not in caplog.text


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_other_exception_maps_to_error_and_probe_log_omits_message(monkeypatch, caplog, aws_gov_flag_state):
    from src.services.providers import partition_probe as probe
    from botocore.exceptions import ClientError

    monkeypatch.setattr(
        probe,
        "_ssm_client",
        lambda: (_ for _ in ()).throw(
            ClientError({"Error": {"Code": "InternalFailure", "Message": "sentinel-probe-message"}}, "GetParameters")
        ),
    )
    assert probe.probe_grant_path(ENTRY) == "error"
    assert "sentinel-probe-message" not in caplog.text


def test_probe_clients_use_bounded_config_and_expected_constructor_credentials(monkeypatch):
    from src.services.providers import partition_probe as probe
    import boto3

    # Exercise the production client constructors without making any AWS call.
    real_client, real_resource = boto3.client, boto3.resource
    clients = []
    resources = []
    monkeypatch.setattr(boto3, "client", lambda *args, **kwargs: clients.append((args, kwargs)) or MagicMock())
    monkeypatch.setattr(boto3, "resource", lambda *args, **kwargs: resources.append((args, kwargs)) or MagicMock())
    probe._ssm_client()
    probe._dynamodb_resource()
    probe._sts_client(ENTRY, {"AccessKeyId": "AKIA" + "GOVTESTFAKE0003", "SecretAccessKey": "gov-" + "secret"})
    assert real_client and real_resource
    assert [call[0][0] for call in clients] == ["ssm", "sts"]
    assert [call[0][0] for call in resources] == ["dynamodb"]
    assert clients[0][1]["region_name"] == "us-east-2"
    assert resources[0][1]["region_name"] == "us-east-2"
    assert clients[1][1]["region_name"] == ENTRY.default_region
    assert clients[1][1]["aws_access_key_id"] == "AKIA" + "GOVTESTFAKE0003"
    assert "aws_secret_access_key" in clients[1][1]
    for _, kwargs in clients + resources:
        config = kwargs["config"]
        assert (config.connect_timeout, config.read_timeout, config.retries) == (2, 3, {"total_max_attempts": 1})


def test_grant_and_vend_parameter_name_helpers_are_partition_scoped():
    from src.services.providers.partition_probe import grant_probe_env_names, vend_probe_env_names

    assert grant_probe_env_names(ENTRY) == GRANT_NAMES
    assert vend_probe_env_names(ENTRY) == VEND_NAMES


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_probe_uses_fresh_clients_and_never_provider_or_vend_hub_cache(monkeypatch, aws_gov_flag_state):
    from src.services.providers.aws import AWSProvider

    def forbidden(*args, **kwargs):
        raise AssertionError("cached production AWS credentials were touched")

    monkeypatch.setattr(AWSProvider, "_get_assumed_session", forbidden)
    monkeypatch.setattr(AWSProvider, "_get_client", forbidden)

    class ForbiddenCache:
        def get(self, *args, **kwargs):
            raise AssertionError("vending hub cache was touched")

    monkeypatch.setattr("src.core.vending._HUB_SESSIONS", ForbiddenCache())
    probe, stubs, _ = _stubber_harness(monkeypatch, "grant")
    assert probe.probe_grant_path(ENTRY) == "ok"
    assert all(not stub._queue for stub in stubs)


@pytest.mark.parametrize(
    "module_name,probe_name",
    [
        ("src.app_grant_worker", "grant_path_probes"),
        ("src.app_revoke", "grant_path_probes"),
        ("src.app_vend", "vend_path_probes"),
    ],
)
def test_worker_readiness_exposes_partition_probe(monkeypatch, module_name, probe_name):
    from importlib import import_module
    from src.services.providers import partition_probe as probe

    checks = {"aws_gov_credentials": lambda: "ok"}
    monkeypatch.setattr(probe, probe_name, lambda: checks)
    module = import_module(module_name)
    monkeypatch.setattr(module, "readiness", lambda manifest, **kwargs: kwargs)
    result = module.lambda_handler({"action": "readiness"}, None)
    assert result["informational"] == checks
