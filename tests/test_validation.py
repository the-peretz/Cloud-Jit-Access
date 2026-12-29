"""Only synthetic lane calls and stubbed adapters."""

import subprocess
from unittest.mock import Mock

import pytest


@pytest.fixture(autouse=True)
def offline_only(monkeypatch):
    from botocore.httpsession import URLLib3Session
    import socket

    def no_network(*args, **kwargs):
        pytest.fail("unexpected network access")

    monkeypatch.setattr(socket.socket, "connect", no_network)
    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    monkeypatch.setattr(URLLib3Session, "send", no_network)
    monkeypatch.setattr(subprocess, "run", no_network)


@pytest.fixture
def checks():
    from scripts import validation

    return validation


def test_default_drill_offline(checks, monkeypatch, capsys):
    import boto3

    monkeypatch.setattr(boto3, "client", lambda *a, **kw: pytest.fail("network"))
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("worker"))
    assert checks.main([]) == 0
    output = capsys.readouterr().out
    for name in ("oci", "gcp", "azure", "api", "main"):
        assert name in output


def test_failed_lane_invariant_fails_command(checks, monkeypatch):
    from src.services.providers.lane_proxy import LaneProxyProvider

    monkeypatch.setattr(LaneProxyProvider, "hold", lambda *a, **kw: True)
    assert checks.main([]) == 1


@pytest.mark.parametrize(
    "reserved,old,new,expected",
    [(35, 17, 17, True), (50, 24, 24, True), (35, 18, 17, False), (50, 24, 27, False), (5, 0, 1, False)],
)
def test_shift_needs_headroom(checks, reserved, old, new, expected):
    assert checks.fits(reserved, old, new) is expected


@pytest.mark.parametrize(
    "args",
    [
        ["--live", "--confirm"],
        ["--live", "--target", "aws:000000000000"],
        ["--target", "aws:000000000000", "--confirm"],
        ["--live", "--target", "agent:bad", "--confirm"],
        ["--live", "--target", "github:1", "--confirm", "--timeout", "0"],
        ["--live", "--target", "github:1", "--confirm", "--timeout", "121"],
    ],
)
def test_refuse_unsafe_cli(checks, args, monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: pytest.fail("worker"))
    with pytest.raises(SystemExit) as exc:
        checks.main(args)
    assert exc.value.code == 2


def test_matrix_runs_all_silently_and_fails_closed(checks, monkeypatch, capsys):
    worker = Mock(side_effect=[subprocess.TimeoutExpired("x", 3), Mock(returncode=0)])
    monkeypatch.setattr(subprocess, "run", worker)
    assert (
        checks.main(
            ["--live", "--target", "github:123", "--target", "agent:000000000000", "--confirm", "--timeout", "3"]
        )
        == 1
    )
    assert worker.call_count == 2
    for call in worker.call_args_list:
        assert call.kwargs["timeout"] == 3
        assert call.kwargs["stdout"] == call.kwargs["stderr"] == subprocess.DEVNULL
    output = capsys.readouterr().out
    assert "unavailable" in output and "success" in output
    assert "123" not in output and "000000000000" not in output


@pytest.mark.parametrize(
    "name,empty",
    [
        ("oci", "empty"),
        ("gcp", "empty"),
        ("azure-primary", "empty"),
        ("azure-dev", "empty"),
        ("azure-research", "empty"),
        ("alicloud", "inconclusive"),
        ("tencent", "inconclusive"),
    ],
)
def test_cloud_evidence(checks, name, empty, monkeypatch):
    import boto3
    from src.services import providers

    client = Mock()
    client.get_caller_identity.return_value = {"Account": "000000000000"}
    monkeypatch.setattr(boto3, "client", lambda *a, **kw: client)
    provider = Mock(spec=["list_users" if name == "oci" else "list_accounts"])
    monkeypatch.setattr(providers, "get_provider", lambda n: provider)
    read = provider.list_users if name == "oci" else provider.list_accounts
    read.side_effect = [[{"account_id": "fixture", "user_id": "fixture"}], [], RuntimeError("private"), None, [{}]]
    target = name + ":000000000000"
    assert checks.probe(target) == "success"
    assert checks.probe(target) == empty
    assert checks.probe(target) == "failed"
    assert checks.probe(target) == "unavailable"
    assert checks.probe(target) == "failed"
    assert checks.probe(name + ":111111111111") == "failed"
    assert read.call_count == 5


def test_github_only_resolves_org(checks, monkeypatch):
    from scripts import github_jit_probe as github

    monkeypatch.setattr(github, "_get_credential", lambda organization_id: None)
    assert checks.probe("github:1") == "unavailable"
    credential = Mock(return_value="fixture")
    monkeypatch.setattr(github, "_get_credential", credential)
    lookup = Mock(return_value="example")
    monkeypatch.setattr(github, "resolve_organization_login", lookup)
    assert checks.probe("github:1") == "success"
    credential.assert_called_once_with(organization_id="1")
    lookup.assert_called_once_with(token="fixture", organization_id="1")


def test_agent_uses_manifest_without_vending_or_assume_role(checks, monkeypatch):
    import boto3
    from src.core import readiness, kill_switches

    monkeypatch.setattr(kill_switches, "cache_is_loaded", Mock(side_effect=[True, False]))
    from src.app_vend import MANIFEST

    monkeypatch.setenv("JIT_RELEASE_PROJECT", "fixture")
    client = Mock(spec=["get_caller_identity", "get_function_configuration"])
    client.get_caller_identity.return_value = {"Account": "000000000000"}
    client.get_function_configuration.return_value = {
        "Environment": {"Variables": {k: "fixture" for k in MANIFEST.required_env}}
    }
    monkeypatch.setattr(boto3, "client", lambda *a, **kw: client)
    ready = Mock(side_effect=[{"ok": True}, {"ok": False}, {"ok": True}])
    monkeypatch.setattr(readiness, "readiness", ready)
    assert checks.probe("agent:000000000000") == "success"
    ready.assert_called_once_with(MANIFEST)
    assert checks.probe("agent:000000000000") == "failed"
    assert checks.probe("agent:000000000000") == "unavailable"
    client.get_function_configuration.assert_called_with(FunctionName="fixture-agent-vend", Qualifier="live")


@pytest.mark.parametrize("name,region", [("aws", "us-east-1"), ("aws-gov", "us-gov-west-1")])
def test_existing_organization_session_only(checks, name, region, monkeypatch):
    import boto3

    client = Mock(spec=["get_caller_identity", "get_paginator"])
    client.get_caller_identity.return_value = {"Account": "000000000000"}
    factory = Mock(return_value=client)
    monkeypatch.setattr(boto3, "client", factory)
    client.get_paginator.return_value.paginate.side_effect = [
        [{"Accounts": []}, {"Accounts": [{"Id": "fixture", "State": "ACTIVE"}]}],
        [{"Accounts": []}],
        RuntimeError("private"),
    ]
    target = name + ":000000000000"
    assert checks.probe(target) == "success"
    assert checks.probe(target) == "empty"
    assert checks.probe(target) == "failed"
    factory.assert_any_call("organizations", region_name=region)
    client.get_paginator.assert_called_with("list_accounts")


def test_capacity_regression_fails_command(checks, monkeypatch):
    reserved = checks._reserved
    monkeypatch.setattr(checks, "_reserved", lambda file, name: 34 if name == "api" else reserved(file, name))
    assert checks.main([]) == 1


@pytest.mark.parametrize("slot", ["primary", "dev", "research"])
def test_azure_targets(checks, monkeypatch, slot):
    worker = Mock(return_value="success")
    monkeypatch.setattr(checks, "_worker", worker)
    target = f"azure-{slot}:000000000000"
    assert checks.main(["--live", "--confirm", "--target", target]) == 0
    worker.assert_called_once_with(target, 30)
