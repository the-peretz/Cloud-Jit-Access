import subprocess
from unittest.mock import patch

import pytest

from scripts import platform_admin as platform

TARGET = "arn:aws:lambda:us-east-1:000000000000:function:example-revoke"


@pytest.mark.parametrize("operation,target", [("check", "aws:000000000000"), ("sync", TARGET)])
def test_bounded_operation(operation, target, capsys):
    with patch.object(subprocess, "run") as run:
        run.return_value.returncode = 0
        args = [operation, "--target", target] + (["--confirm"] if operation == "sync" else [])
        assert platform.main(args) == 0
        assert run.call_args.kwargs["timeout"] <= 60
        assert run.call_args.kwargs["stderr"] == subprocess.DEVNULL
        run.return_value.returncode = 1
        assert platform.main(args) != 0
        run.side_effect = subprocess.TimeoutExpired(["hidden"], 60)
        assert platform.main(args) != 0
        assert "hidden" not in capsys.readouterr().out


def test_no_implicit_write():
    with patch.object(subprocess, "run") as run:
        for args in [["sync", "--target", TARGET], ["sync", "--confirm", "--target", "wrong"], ["check"]]:
            with pytest.raises(SystemExit):
                platform.main(args)
        run.assert_not_called()


def test_operations_use_provider_and_sync_paths(monkeypatch):
    for key in ["REVOKE_LAMBDA_NAME", "SELF_INVOKE_QUALIFIER", "AWS_REGION", "AWS_DEFAULT_REGION"]:
        monkeypatch.setenv(key, "wrong")
    with patch("boto3.client") as client, patch("src.services.providers.get_provider") as provider:
        client.return_value.get_caller_identity.return_value = {"Account": "000000000000", "Arn": "operator"}
        assert not platform.execute("check", "aws:111111111111")
        provider.assert_not_called()
        provider.return_value.list_accounts.return_value = []
        assert not platform.execute("check", "aws:000000000000")
        provider.return_value.list_accounts.return_value = [{"account_id": "example"}]
        assert platform.execute("check", "aws:000000000000")
        provider.return_value.list_users.return_value = [{}]
        assert platform.execute("check", "oci:000000000000")
        provider.return_value.list_users.assert_called_once()
        with patch("src.core.account_sync.request_account_sync", return_value={"status": "queued"}) as queue:
            assert not platform.execute("sync", TARGET.replace("000000000000", "111111111111"))
            assert platform.execute("sync", TARGET)
            queue.assert_called_once_with(actor="operator", actor_type="system")


@pytest.mark.parametrize("lane", ["primary", "dev", "research"])
def test_azure_check_requires_registered_provider(lane):
    with patch.object(subprocess, "run") as run:
        run.return_value.returncode = 0
        assert platform.main(["check", "--target", f"azure-{lane}:000000000000"]) == 0
        with pytest.raises(SystemExit):
            platform.main(["check", "--target", "azure-other:000000000000"])
        run.assert_called_once()


def test_github_check_selects_organization_credential():
    with (
        patch("scripts.github_jit_probe._get_credential", return_value="token") as credential,
        patch("scripts.github_jit_probe.resolve_organization_login", return_value="example") as resolve,
    ):
        assert platform.execute("check", "github:100002")
        credential.assert_called_once_with(organization_id="100002")
        resolve.assert_called_once_with(token="token", organization_id="100002")
