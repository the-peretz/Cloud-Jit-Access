"""scripts/image_smoke.py -- imports every terraform handler inside the image."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from scripts import image_smoke

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_handlers_come_from_every_image_config_command():
    handlers = image_smoke.handlers_from_terraform(REPO_ROOT / "infrastructure" / "terraform")
    assert len(handlers) == 21
    assert "src.app_identity_boundary.lambda_handler" in handlers
    assert "src.app_github_broker.sync_lambda_handler" in handlers
    assert "src.app_lane_gcp.lambda_handler" in handlers
    assert "src.app_lane_azure.lambda_handler" in handlers
    assert handlers == sorted(set(handlers))


def test_import_reports_a_missing_module_and_a_non_callable(tmp_path, monkeypatch):
    (tmp_path / "smokepkg.py").write_text("x = 1\ndef ok(e, c):\n    return None\n")
    monkeypatch.syspath_prepend(str(tmp_path))
    failures = image_smoke.import_handlers(["smokepkg.ok", "smokepkg.x", "nope_mod.h"])
    assert [h for h, _ in failures] == ["smokepkg.x", "nope_mod.h"]
    assert failures[1][1].startswith("ModuleNotFoundError")


def test_import_cli_refuses_an_empty_handler_list():
    assert image_smoke.main(["import", "--expect-python", "3.12"]) == 1


def test_import_cli_refuses_a_python_mismatch(monkeypatch):
    monkeypatch.setattr(image_smoke.os, "getuid", lambda: 993)
    assert image_smoke.main(["import", "--expect-python", "2.7", "os.getcwd"]) == 1


def test_import_cli_refuses_root(monkeypatch):
    monkeypatch.setattr(image_smoke.os, "getuid", lambda: 0)
    v = f"{sys.version_info[0]}.{sys.version_info[1]}"
    assert image_smoke.main(["import", "--expect-python", v, "os.getcwd"]) == 1


def test_run_uses_the_local_image_without_host_credentials(monkeypatch):
    from unittest.mock import Mock

    run = Mock()
    monkeypatch.setattr(image_smoke.subprocess, "run", run)
    assert image_smoke.main(["run", "lambda:sha-test"]) == 0
    command, = run.call_args.args
    assert command[:2] == ["docker", "run"]
    assert "--network=none" in command and "--pull=never" in command
    assert command[command.index("--user") + 1] == "993:993"
    assert [command[i + 1] for i, flag in enumerate(command) if flag == "-e"] == [
        "AWS_EC2_METADATA_DISABLED=true", "AWS_DEFAULT_REGION=us-east-1",
    ]
    assert not {"--env-file", "--mount", "-v", "--volume"} & set(command)
    assert command[command.index("lambda:sha-test") + 1:] == [
        "-", "import", "--expect-python", "3.15", "--",
        *image_smoke.handlers_from_terraform(REPO_ROOT / "infrastructure" / "terraform"),
    ]
    assert run.call_args.kwargs["input"] == Path(image_smoke.__file__).read_bytes()
    assert run.call_args.kwargs["check"] is True


def test_multiline_literal_commands(tmp_path):
    (tmp_path / "handlers.tf").write_text(
        'command = [\n  "src.first.handler"\n]\ncommand = [ "src.second.handler", ]\n'
    )
    assert image_smoke.handlers_from_terraform(tmp_path) == ["src.first.handler", "src.second.handler"]


@pytest.mark.parametrize("cid", [None, "a" * 12, "b" * 64 + ";exit", "c" * 64])
def test_timeout_removes_only_a_full_container_id(monkeypatch, cid):
    commands = []

    def fake_run(command, **kwargs):
        commands.append(command)
        if command[1] == "run":
            path = Path(command[command.index("--cidfile") + 1])
            assert not path.exists()
            if cid is not None:
                path.write_text(cid + "\n")
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    monkeypatch.setattr(image_smoke.subprocess, "run", fake_run)
    with pytest.raises(subprocess.TimeoutExpired):
        image_smoke.run_image("lambda:sha-test")
    assert commands[1:] == ([["docker", "rm", "--force", cid]] if cid == "c" * 64 else [])
    assert not Path(commands[0][commands[0].index("--cidfile") + 1]).parent.exists()
