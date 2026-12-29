"""scripts/image_smoke.py -- imports every terraform handler inside the image."""

from __future__ import annotations

import sys
from pathlib import Path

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
