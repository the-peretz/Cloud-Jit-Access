"""Partition-specific credential vending tests."""

import json
import logging
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest

from src.core import vending
from src.core.agent_facts import sha256_hex
from src.core.errors import VendRefused
from src.core.vending import requester_ref_for


@pytest.fixture(autouse=True)
def reset_hub_sessions():
    vending._HUB_SESSIONS.clear()
    yield
    vending._HUB_SESSIONS.clear()


def _gov_row():
    policy = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws-us-gov:s3:::bucket/*"}],
        }
    )
    facts = json.dumps(
        {
            "account_id": "123456789012",
            "compiled_session_policy": policy,
            "compiled_session_policy_sha256": sha256_hex(policy),
            "credential_ttl_class": "read",
            "vending_generation": "v1",
        },
        sort_keys=True,
    )
    return MagicMock(
        user_email="Owner@Example.com",
        grant_kind="agent_session",
        cloud_provider="aws-gov",
        vending_generation="v1",
        status="approved",
        sandbox_lease_id=None,
        request_facts_json=facts,
        request_facts_sha256=sha256_hex(facts),
        expires_at=(datetime.now(UTC) + timedelta(hours=2)).isoformat(),
    )


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_gov_vend_chains_through_hub_and_returns_partition(aws_gov_flag_state, monkeypatch):
    monkeypatch.setenv("AWS_GOV_AGENT_VEND_HUB_ROLE_ARN", "arn:aws-us-gov:iam::111122223333:role/cab-agent-vend-hub")
    monkeypatch.setenv("SSM_AWS_GOV_VEND_ACCESS_KEY_ID", "/gov/key")
    monkeypatch.setenv("SSM_AWS_GOV_VEND_SECRET_ACCESS_KEY", "/gov/secret")
    monkeypatch.setenv("SSM_AWS_GOV_AGENT_VENDOR_EXTERNAL_ID", "/gov/external")
    fake_sts = MagicMock()
    fake_sts.assume_role.side_effect = [
        {
            "Credentials": {
                "AccessKeyId": "HUB-AKID",
                "SecretAccessKey": "HUB-SECRET",
                "SessionToken": "HUB-TOKEN",
                "Expiration": datetime.now(UTC) + timedelta(hours=1),
            }
        },
        {
            "Credentials": {
                "AccessKeyId": "AKIA" + "GOVTESTFAKE0001",
                "SecretAccessKey": "gov-" + "secret",
                "SessionToken": "token",
                "Expiration": datetime.now(UTC) + timedelta(hours=1),
            }
        },
    ]
    secret_values = {
        "SSM_AWS_GOV_AGENT_VENDOR_EXTERNAL_ID": "gov-external-id",
        "SSM_AWS_GOV_VEND_ACCESS_KEY_ID": "AKIA" + "VENDTESTFAKE0001",
        "SSM_AWS_GOV_VEND_SECRET_ACCESS_KEY": "gov-" + "vend-secret",
    }
    with (
        patch.object(vending, "_get_ssm_secret", side_effect=lambda param, direct: secret_values[param]),
        patch.object(vending, "boto3") as boto,
        patch.object(vending.dynamo_service, "get_access_request", return_value=_gov_row()),
        patch.object(vending.tombstones_service, "is_grant_tombstoned", return_value=False),
    ):
        boto.client.return_value = fake_sts
        result = vending.vend("agent-1", "owner@example.com")
    assert result["region"] == "us-gov-west-1"
    assert result["partition"] == "aws-us-gov"
    assert result["env_export"].endswith("\nexport AWS_DEFAULT_REGION=us-gov-west-1")
    assert fake_sts.assume_role.call_count == 2
    assert fake_sts.assume_role.call_args_list[0].kwargs == {
        "RoleArn": "arn:aws-us-gov:iam::111122223333:role/cab-agent-vend-hub",
        "RoleSessionName": "cloud-access-bot",
        "DurationSeconds": 3600,
    }
    facts = json.loads(_gov_row().request_facts_json)
    hop2 = fake_sts.assume_role.call_args_list[1].kwargs
    requester_ref = requester_ref_for("owner@example.com")
    assert hop2 == {
        "RoleArn": "arn:aws-us-gov:iam::123456789012:role/cab-agent-vendor",
        "RoleSessionName": "cab-agent-1",
        "Policy": facts["compiled_session_policy"],
        "DurationSeconds": 3600,
        "ExternalId": "gov-external-id",
        "Tags": [
            {"Key": "requester_ref", "Value": requester_ref},
            {"Key": "request_id", "Value": "agent-1"},
            {"Key": "agent", "Value": "true"},
        ],
        "SourceIdentity": requester_ref,
    }
    assert "SourceIdentity" not in fake_sts.assume_role.call_args_list[0].kwargs
    assert boto.client.call_args_list == [
        (
            ("sts",),
            {
                "region_name": "us-gov-west-1",
                "aws_access_key_id": "AKIA" + "VENDTESTFAKE0001",
                "aws_secret_access_key": "gov-vend-secret",
            },
        ),
        (
            ("sts",),
            {
                "region_name": "us-gov-west-1",
                "aws_access_key_id": "HUB-AKID",
                "aws_secret_access_key": "HUB-SECRET",
                "aws_session_token": "HUB-TOKEN",
            },
        ),
    ]


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_gov_hub_cache_is_reused_and_refreshed_inside_margin(aws_gov_flag_state, monkeypatch):
    monkeypatch.setenv("AWS_GOV_AGENT_VEND_HUB_ROLE_ARN", "arn:aws-us-gov:iam::111122223333:role/hub")
    creds = {
        "AccessKeyId": "HUB-AKID",
        "SecretAccessKey": "HUB-SECRET",
        "SessionToken": "HUB-TOKEN",
        "Expiration": datetime.now(UTC) + timedelta(hours=1),
    }
    sts = MagicMock()
    sts.assume_role.return_value = {"Credentials": creds}
    values = {
        "SSM_AWS_GOV_AGENT_VENDOR_EXTERNAL_ID": "external",
        "SSM_AWS_GOV_VEND_ACCESS_KEY_ID": "VEND-AKID",
        "SSM_AWS_GOV_VEND_SECRET_ACCESS_KEY": "VEND-SECRET",
    }
    with (
        patch.object(vending, "_get_ssm_secret", side_effect=lambda name, direct: values[name]),
        patch.object(vending, "boto3") as boto,
        patch.object(vending.dynamo_service, "get_access_request", return_value=_gov_row()),
        patch.object(vending.tombstones_service, "is_grant_tombstoned", return_value=False),
    ):
        boto.client.return_value = sts
        vending.vend("agent-1", "owner@example.com")
        assert sum(call.kwargs["RoleArn"].endswith(":role/hub") for call in sts.assume_role.call_args_list) == 1

        vending.vend("agent-1", "owner@example.com")
        assert sum(call.kwargs["RoleArn"].endswith(":role/hub") for call in sts.assume_role.call_args_list) == 1

        vending._HUB_SESSIONS["aws-gov"] = (creds, datetime.now(UTC) + timedelta(minutes=4))
        vending.vend("agent-1", "owner@example.com")
        assert sum(call.kwargs["RoleArn"].endswith(":role/hub") for call in sts.assume_role.call_args_list) == 2


@pytest.mark.parametrize("aws_gov_flag_state", ["on", "never_enabled"], indirect=True)
def test_caplog_clean_across_gov_success_and_refusals(aws_gov_flag_state, monkeypatch, caplog):
    from botocore.exceptions import ClientError

    caplog.set_level(logging.DEBUG, logger="src.core.vending")
    caplog.clear()
    vend_access = "VEND-AKID-SENTINEL"
    vend_secret = "VEND-SECRET-SENTINEL"
    botocore_message = "BOTOCore-MESSAGE-SENTINEL"
    monkeypatch.setenv("AWS_GOV_AGENT_VEND_HUB_ROLE_ARN", "arn:aws-us-gov:iam::111122223333:role/hub")
    values = {
        "SSM_AWS_GOV_AGENT_VENDOR_EXTERNAL_ID": "EXTERNAL-ID-SENTINEL",
        "SSM_AWS_GOV_VEND_ACCESS_KEY_ID": vend_access,
        "SSM_AWS_GOV_VEND_SECRET_ACCESS_KEY": vend_secret,
    }
    creds = {
        "AccessKeyId": "HUB-AKID",
        "SecretAccessKey": "HUB-SECRET",
        "SessionToken": "HUB-TOKEN",
        "Expiration": datetime.now(UTC) + timedelta(hours=1),
    }
    sts = MagicMock()
    sts.assume_role.return_value = {"Credentials": creds}
    if aws_gov_flag_state == "never_enabled":
        with (
            patch.object(vending.dynamo_service, "get_access_request", return_value=_gov_row()),
            patch.object(vending, "_get_ssm_secret") as read_secret,
        ):
            with pytest.raises(VendRefused) as exc:
                vending.vend("agent-1", "owner@example.com")
        assert exc.value.code == "provider_disabled"
        read_secret.assert_not_called()
    else:
        with (
            patch.object(vending, "_get_ssm_secret", side_effect=lambda name, direct: values[name]),
            patch.object(vending, "boto3") as boto,
            patch.object(vending.dynamo_service, "get_access_request", return_value=_gov_row()),
            patch.object(vending.tombstones_service, "is_grant_tombstoned", return_value=False),
        ):
            boto.client.return_value = sts
            vending.vend("agent-1", "owner@example.com")
        vending._HUB_SESSIONS.clear()

        error_sts = MagicMock()
        botocore_exc = ClientError({"Error": {"Code": "AccessDenied", "Message": botocore_message}}, "AssumeRole")
        error_sts.assume_role.side_effect = botocore_exc
        with (
            patch.object(vending, "_get_ssm_secret", side_effect=lambda name, direct: values[name]),
            patch.object(vending, "boto3") as boto,
            patch.object(vending.dynamo_service, "get_access_request", return_value=_gov_row()),
        ):
            boto.client.return_value = error_sts
            with pytest.raises(VendRefused) as exc:
                vending.vend("agent-1", "owner@example.com")
        assert exc.value.code == "sts_failure"
        vending._HUB_SESSIONS.clear()

        with (
            patch.object(
                vending,
                "_get_ssm_secret",
                side_effect=lambda name, direct: "EXTERNAL-ID-SENTINEL" if "EXTERNAL_ID" in name else None,
            ),
            patch.object(vending.dynamo_service, "get_access_request", return_value=_gov_row()),
        ):
            with pytest.raises(VendRefused) as exc:
                vending.vend("agent-1", "owner@example.com")
        assert exc.value.code == "sts_failure"

        monkeypatch.setenv("AWS_GOV_AGENT_VEND_HUB_ROLE_ARN", "arn:aws:iam::111122223333:role/wrong")
        with (
            patch.object(vending, "_get_ssm_secret", side_effect=lambda name, direct: values[name]),
            patch.object(vending.dynamo_service, "get_access_request", return_value=_gov_row()),
        ):
            with pytest.raises(VendRefused) as exc:
                vending.vend("agent-1", "owner@example.com")
        assert exc.value.code == "sts_failure"

        row = _gov_row()
        facts = json.loads(row.request_facts_json)
        facts["compiled_session_policy"] = json.dumps(
            {
                "Statement": [
                    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:iam::123456789012:role/wrong"}
                ]
            }
        )
        facts["compiled_session_policy_sha256"] = sha256_hex(facts["compiled_session_policy"])
        row.request_facts_json = json.dumps(facts, sort_keys=True)
        row.request_facts_sha256 = sha256_hex(row.request_facts_json)
        monkeypatch.setenv("AWS_GOV_AGENT_VEND_HUB_ROLE_ARN", "arn:aws-us-gov:iam::111122223333:role/hub")
        with (
            patch.object(vending, "_get_ssm_secret", side_effect=lambda name, direct: values[name]),
            patch.object(vending.dynamo_service, "get_access_request", return_value=row),
        ):
            with pytest.raises(VendRefused) as exc:
                vending.vend("agent-1", "owner@example.com")
        assert exc.value.code == "partition_mismatch"

    combined = "\n".join(record.getMessage() + str(record.args) + (record.exc_text or "") for record in caplog.records)
    for sentinel in (vend_access, vend_secret, "EXTERNAL-ID-SENTINEL", botocore_message):
        assert sentinel.lower() not in combined.lower()
    if aws_gov_flag_state == "on":
        assert str(botocore_exc) not in combined
    for record in caplog.records:
        assert "BOTOCore-MESSAGE-SENTINEL" not in str(record.args)
        assert "BOTOCore-MESSAGE-SENTINEL" not in (record.exc_text or "")


@pytest.mark.parametrize("aws_gov_flag_state", ["never_enabled", "killed"], indirect=True)
def test_disabled_gov_provider_is_refused_before_ssm(aws_gov_flag_state):
    bad_later_row = _gov_row()
    bad_later_row.vending_generation = "invalid"
    with (
        patch.object(vending.dynamo_service, "get_access_request", return_value=bad_later_row),
        patch.object(vending, "_get_ssm_secret") as get_secret,
        patch.object(vending, "boto3") as boto,
    ):
        with pytest.raises(VendRefused) as exc:
            vending.vend("agent-1", "owner@example.com")
    assert exc.value.code == "provider_disabled"
    get_secret.assert_not_called()
    boto.client.assert_not_called()


@pytest.mark.parametrize("ttl_class", ["read", "write"])
@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_access_key_partition_ttl_ceiling_for_every_class(ttl_class, aws_gov_flag_state, monkeypatch):
    row = _gov_row()
    facts = json.loads(row.request_facts_json)
    facts["credential_ttl_class"] = ttl_class
    row.request_facts_json = json.dumps(facts, sort_keys=True)
    row.request_facts_sha256 = sha256_hex(row.request_facts_json)
    monkeypatch.setenv("AWS_GOV_AGENT_VEND_HUB_ROLE_ARN", "arn:aws-us-gov:iam::111122223333:role/hub")
    monkeypatch.setenv("SSM_AWS_GOV_VEND_ACCESS_KEY_ID", "/gov/key")
    monkeypatch.setenv("SSM_AWS_GOV_VEND_SECRET_ACCESS_KEY", "/gov/secret")
    monkeypatch.setenv("SSM_AWS_GOV_AGENT_VENDOR_EXTERNAL_ID", "/gov/external")
    creds = {
        "AccessKeyId": "AKIA" + "GOVTESTFAKE0001",
        "SecretAccessKey": "secret",
        "SessionToken": "token",
        "Expiration": datetime.now(UTC) + timedelta(hours=1),
    }
    sts = MagicMock()
    sts.assume_role.return_value = {"Credentials": creds}
    values = {
        "SSM_AWS_GOV_VEND_ACCESS_KEY_ID": "AKIA" + "VENDTESTFAKE0001",
        "SSM_AWS_GOV_VEND_SECRET_ACCESS_KEY": "secret",
        "SSM_AWS_GOV_AGENT_VENDOR_EXTERNAL_ID": "external",
    }
    with (
        patch.object(vending, "_HUB_SESSIONS", {}),
        patch.object(vending, "_get_ssm_secret", side_effect=lambda name, direct: values[name]),
        patch.object(vending, "boto3") as boto,
        patch.object(vending.dynamo_service, "get_access_request", return_value=row),
        patch.object(vending.tombstones_service, "is_grant_tombstoned", return_value=False),
    ):
        boto.client.return_value = sts
        vending.vend("agent-1", "owner@example.com")
    assert sts.assume_role.call_args_list[-1].kwargs["DurationSeconds"] <= 3600


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
@pytest.mark.parametrize(
    ("provider", "resource", "expected"),
    [
        ("aws-gov", "arn:aws:iam::123456789012:role/wrong", "partition_mismatch"),
        ("aws-gov", "arn:aws-us-gov:iam::123456789012:role/right", None),
        ("aws-gov", "*", None),
        ("aws", "arn:aws-us-gov:iam::123456789012:role/wrong", "partition_mismatch"),
    ],
)
def test_partition_mismatch_validates_arn_resources(provider, resource, expected, aws_gov_flag_state, monkeypatch):
    if provider == "aws-gov":
        monkeypatch.setenv("AWS_GOV_AGENT_VEND_HUB_ROLE_ARN", "arn:aws-us-gov:iam::111122223333:role/hub")
        monkeypatch.setenv("SSM_AWS_GOV_VEND_ACCESS_KEY_ID", "/gov/key")
        monkeypatch.setenv("SSM_AWS_GOV_VEND_SECRET_ACCESS_KEY", "/gov/secret")
        monkeypatch.setenv("SSM_AWS_GOV_AGENT_VENDOR_EXTERNAL_ID", "/gov/external")
    row = _gov_row()
    row.cloud_provider = provider
    facts = json.loads(row.request_facts_json)
    policy = json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": resource}]}
    )
    facts["compiled_session_policy"] = policy
    facts["compiled_session_policy_sha256"] = sha256_hex(policy)
    row.request_facts_json = json.dumps(facts, sort_keys=True)
    row.request_facts_sha256 = sha256_hex(row.request_facts_json)
    calls = MagicMock(
        return_value={
            "Credentials": {
                "AccessKeyId": "AKIA" + "GOVTESTFAKE0001",
                "SecretAccessKey": "secret",
                "SessionToken": "token",
                "Expiration": datetime.now(UTC) + timedelta(hours=1),
            }
        }
    )
    with (
        patch.object(vending, "_HUB_SESSIONS", {}),
        patch.object(vending, "_get_ssm_secret", return_value="secret"),
        patch.object(vending, "boto3") as boto,
        patch.object(vending.dynamo_service, "get_access_request", return_value=row),
        patch.object(vending.tombstones_service, "is_grant_tombstoned", return_value=False),
    ):
        boto.client.return_value.assume_role.side_effect = calls
        if expected:
            with pytest.raises(VendRefused) as exc:
                vending.vend("agent-1", "owner@example.com")
            assert exc.value.code == expected
            boto.client.assert_not_called()
        else:
            result = vending.vend("agent-1", "owner@example.com")
            assert result["partition"] == vending.get(provider).partition


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
@pytest.mark.parametrize("hub_arn", ["", "arn:aws:iam::111122223333:role/hub"])
def test_bad_hub_arn_is_sts_failure_without_sts(hub_arn, aws_gov_flag_state, monkeypatch):
    monkeypatch.setenv("AWS_GOV_AGENT_VEND_HUB_ROLE_ARN", hub_arn)
    row = _gov_row()
    with (
        patch.object(vending, "_HUB_SESSIONS", {}),
        patch.object(vending.dynamo_service, "get_access_request", return_value=row),
        patch.object(vending, "boto3") as boto,
        patch.object(vending, "_get_ssm_secret", return_value="credential"),
        patch.object(vending, "_read_external_id", return_value="external"),
        patch.object(vending.tombstones_service, "is_grant_tombstoned", return_value=False),
    ):
        with pytest.raises(VendRefused) as exc:
            vending.vend("agent-1", "owner@example.com")
    assert exc.value.code == "sts_failure"
    boto.client.assert_not_called()


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_gov_vend_external_calls_keep_tombstone_adjacent_to_hop_two(aws_gov_flag_state, monkeypatch):
    monkeypatch.setenv("AWS_GOV_AGENT_VEND_HUB_ROLE_ARN", "arn:aws-us-gov:iam::111122223333:role/hub")
    recorder = []
    names = {
        "SSM_AWS_GOV_AGENT_VENDOR_EXTERNAL_ID": "external",
        "SSM_AWS_GOV_VEND_ACCESS_KEY_ID": "AKIA" + "VENDTESTFAKE0001",
        "SSM_AWS_GOV_VEND_SECRET_ACCESS_KEY": "gov-" + "vend-secret",
    }
    credentials = {
        "AccessKeyId": "AKIA" + "GOVTESTFAKE0001",
        "SecretAccessKey": "gov-" + "session-secret",
        "SessionToken": "session-token",
        "Expiration": datetime.now(UTC) + timedelta(hours=1),
    }
    sts = MagicMock()

    def assume_role(**kwargs):
        recorder.append(("assume_role", kwargs["RoleArn"]))
        return {"Credentials": credentials}

    sts.assume_role.side_effect = assume_role

    def read_secret(param, direct):
        recorder.append(("ssm", param))
        return names[param]

    def check_tombstone(request_id):
        recorder.append(("tombstone", request_id))
        return False

    with (
        patch.object(vending, "_HUB_SESSIONS", {}),
        patch.object(vending, "_get_ssm_secret", side_effect=read_secret),
        patch.object(vending, "boto3") as boto,
        patch.object(vending.dynamo_service, "get_access_request", return_value=_gov_row()),
        patch.object(vending.tombstones_service, "is_grant_tombstoned", side_effect=check_tombstone),
    ):
        boto.client.return_value = sts
        vending.vend("agent-1", "owner@example.com")

    tombstone_index = recorder.index(("tombstone", "agent-1"))
    assert all(
        recorder.index(("ssm", parameter)) < tombstone_index
        for parameter in (
            "SSM_AWS_GOV_VEND_ACCESS_KEY_ID",
            "SSM_AWS_GOV_VEND_SECRET_ACCESS_KEY",
            "SSM_AWS_GOV_AGENT_VENDOR_EXTERNAL_ID",
        )
    )
    assert recorder.index(("assume_role", "arn:aws-us-gov:iam::111122223333:role/hub")) < tombstone_index
    assert recorder[tombstone_index + 1] == (
        "assume_role",
        "arn:aws-us-gov:iam::123456789012:role/cab-agent-vendor",
    )


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_gov_vend_reads_only_vend_credentials_and_external_id(aws_gov_flag_state, monkeypatch):
    monkeypatch.setenv("AWS_GOV_AGENT_VEND_HUB_ROLE_ARN", "arn:aws-us-gov:iam::111122223333:role/hub")
    names = []
    values = {
        "SSM_AWS_GOV_AGENT_VENDOR_EXTERNAL_ID": "external",
        "SSM_AWS_GOV_VEND_ACCESS_KEY_ID": "AKIA" + "VENDTESTFAKE0001",
        "SSM_AWS_GOV_VEND_SECRET_ACCESS_KEY": "gov-" + "vend-secret",
    }
    sts = MagicMock()
    sts.assume_role.return_value = {
        "Credentials": {
            "AccessKeyId": "AKIA" + "GOVTESTFAKE0001",
            "SecretAccessKey": "gov-" + "session-secret",
            "SessionToken": "session-token",
            "Expiration": datetime.now(UTC) + timedelta(hours=1),
        }
    }

    def read_secret(param, direct):
        names.append(param)
        return values[param]

    with (
        patch.object(vending, "_HUB_SESSIONS", {}),
        patch.object(vending, "_get_ssm_secret", side_effect=read_secret),
        patch.object(vending, "boto3") as boto,
        patch.object(vending.dynamo_service, "get_access_request", return_value=_gov_row()),
        patch.object(vending.tombstones_service, "is_grant_tombstoned", return_value=False),
    ):
        boto.client.return_value = sts
        vending.vend("agent-1", "owner@example.com")

    assert names == [
        "SSM_AWS_GOV_AGENT_VENDOR_EXTERNAL_ID",
        "SSM_AWS_GOV_VEND_ACCESS_KEY_ID",
        "SSM_AWS_GOV_VEND_SECRET_ACCESS_KEY",
    ]
    assert "SSM_AWS_GOV_ACCESS_KEY_ID" not in names
    assert "SSM_AWS_GOV_SECRET_ACCESS_KEY" not in names
    assert "AWS_GOV_AGENT_ROLE_ARN" not in names
    assert "arn:aws-us-gov:iam::123456789012:role/cab-agent-vendor" not in names


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_missing_gov_vend_key_maps_to_sts_failure(aws_gov_flag_state, monkeypatch):
    monkeypatch.setenv("AWS_GOV_AGENT_VEND_HUB_ROLE_ARN", "arn:aws-us-gov:iam::111122223333:role/hub")
    boto = MagicMock()

    def missing_key(param, direct):
        if param == "SSM_AWS_GOV_AGENT_VENDOR_EXTERNAL_ID":
            return "external"
        return None

    with (
        patch.object(vending, "_HUB_SESSIONS", {}),
        patch.object(vending, "_get_ssm_secret", side_effect=missing_key),
        patch.object(vending, "boto3", boto),
        patch.object(vending.dynamo_service, "get_access_request", return_value=_gov_row()),
        patch.object(vending.tombstones_service, "is_grant_tombstoned", return_value=False),
    ):
        with pytest.raises(VendRefused) as exc:
            vending.vend("agent-1", "owner@example.com")
    assert exc.value.code == "sts_failure"
    boto.client.assert_not_called()


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_missing_gov_external_id_maps_to_external_id_unavailable(aws_gov_flag_state, monkeypatch):
    monkeypatch.setenv("AWS_GOV_AGENT_VEND_HUB_ROLE_ARN", "arn:aws-us-gov:iam::111122223333:role/hub")
    boto = MagicMock()

    def missing_external_id(param, direct):
        if param == "SSM_AWS_GOV_AGENT_VENDOR_EXTERNAL_ID":
            raise KeyError(param)
        return "credential"

    with (
        patch.object(vending, "_get_ssm_secret", side_effect=missing_external_id),
        patch.object(vending, "boto3", boto),
        patch.object(vending.dynamo_service, "get_access_request", return_value=_gov_row()),
        patch.object(vending.tombstones_service, "is_grant_tombstoned", return_value=False),
    ):
        with pytest.raises(VendRefused) as exc:
            vending.vend("agent-1", "owner@example.com")
    assert exc.value.code == "external_id_unavailable"
    boto.client.assert_not_called()


def test_commercial_aws_read_ttl_remains_at_base_ceiling(monkeypatch):
    row = _gov_row()
    row.cloud_provider = "aws"
    facts = json.loads(row.request_facts_json)
    policy = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::bucket/*"}],
        }
    )
    facts["compiled_session_policy"] = policy
    facts["compiled_session_policy_sha256"] = sha256_hex(policy)
    row.request_facts_json = json.dumps(facts, sort_keys=True)
    row.request_facts_sha256 = sha256_hex(row.request_facts_json)
    calls = MagicMock(
        return_value={
            "Credentials": {
                "AccessKeyId": "AKIA" + "COMMTESTFAKE001",
                "SecretAccessKey": "aws-" + "session-secret",
                "SessionToken": "session-token",
                "Expiration": datetime.now(UTC) + timedelta(hours=1),
            }
        }
    )
    with (
        patch.object(vending, "_read_external_id", return_value="external"),
        patch.object(vending, "boto3") as boto,
        patch.object(vending.dynamo_service, "get_access_request", return_value=row),
        patch.object(vending.tombstones_service, "is_grant_tombstoned", return_value=False),
    ):
        boto.client.return_value.assume_role.side_effect = calls
        vending.vend("agent-1", "owner@example.com")
    assert calls.call_args.kwargs["DurationSeconds"] == 3600
