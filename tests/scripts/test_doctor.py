import json
import socket
import subprocess
from pathlib import Path

import pytest

from scripts import doctor

EXAMPLE = Path("examples/doctor.json")
SECRET = "do-not-print-PRIVATE"


@pytest.fixture
def config():
    return json.loads(EXAMPLE.read_text())


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    def unexpected(*args, **kwargs):
        pytest.fail("unexpected network or subprocess")

    monkeypatch.setattr(socket, "socket", unexpected)
    monkeypatch.setattr(subprocess, "Popen", unexpected)


def report(config, tmp_path, capsys, code=1):
    path = tmp_path / SECRET
    path.write_text(json.dumps(config))
    assert doctor.main(["--json", "--config", str(path)]) == code
    out, err = capsys.readouterr()
    assert not err and SECRET not in out
    data = json.loads(out)
    assert data["mode"] == "offline"
    return {c["id"]: c for c in data["checks"]}


def test_all_providers_offline(config, tmp_path, capsys):
    checks = report(config, tmp_path, capsys, 0)
    for provider in ("aws", "aws-gov", "tencent", "alicloud", "gcp", "oci", "github", "sandbox"):
        assert checks[provider]["state"] == "pass"
        assert checks[provider + ".live"]["state"] == "skipped"
    assert checks["scim"]["state"] == "skipped"
    assert "scripts.platform_admin check" in checks["github.live"]["action"]


@pytest.mark.parametrize(
    "field, invalid, check",
    [
        ("aws_account_id", 123456789012, "terraform"),
        ("release_commit", SECRET, "runtime"),
        ("identity", {"issuer": SECRET}, "oidc"),
        ("initial_access", [], "slack"),
        ("slack_workspace_id", SECRET, "slack"),
        ("jit_providers", [SECRET, {}], "providers"),
        ("flag_provider_gcp", "false", "providers"),
        ("provider_settings", {SECRET: SECRET}, "settings"),
        ("aws_org_role_arn", SECRET, "aws"),
        ("provider_settings.aws_gov_region", '"us-east-1"', "aws-gov"),
        ("provider_settings.role_config_ids", "{}", "tencent"),
        ("provider_settings.alicloud_access_config_ids", {"ReadOnly": "ac-test"}, "alicloud"),
        ("provision_gcp_lane", False, "gcp"),
        ("provider_settings.gcp_role_limits", '{"Viewer":{"max_hours":false}}', "gcp"),
        ("provider_settings.oci_group_ids", '{"ReadOnly":{"DEFAULT":[]}}', "oci"),
        ("flag_github_jit_workers_enabled", False, "github"),
        ("github_app_private_key_secret_arn", SECRET, "github"),
        ("jit_providers", [], "sandbox"),
        ("provider_settings.isb_api_url", '"http://example.com"', "sandbox"),
    ],
)
def test_invalid_prerequisite(config, tmp_path, capsys, field, invalid, check):
    if check == "github":
        config["flag_github_jit_accept_requests"] = True
    if "." in field:
        name, key = field.split(".")
        config[name][key] = invalid
    else:
        config[field] = invalid
    row = report(config, tmp_path, capsys)[check]
    assert row["state"] == "fail" and row["action"]


@pytest.mark.parametrize("role", ["roles/owner", "roles/editor", "roles/viewer"])
def test_gcp_rejects_legacy_basic_roles(config, tmp_path, capsys, role):
    config["provider_settings"]["gcp_role_ids"] = json.dumps({"Viewer": role})
    assert report(config, tmp_path, capsys)["gcp"]["state"] == "fail"


def test_console_draft_and_sync_ownership(tmp_path, capsys):
    draft = {"jit_providers": ["tencent", "alicloud"], "flag_sync_provider_role_catalogs": True}
    checks = report(draft, tmp_path, capsys)
    assert checks["terraform"]["state"] == "fail"
    assert checks["tencent"]["state"] == checks["alicloud"]["state"] == "pass"
    assert "aws" not in checks
    draft["provider_settings"] = {"role_config_ids": '{"ReadOnly":"rc-example"}'}
    assert report(draft, tmp_path, capsys)["tencent"]["state"] == "fail"


@pytest.mark.parametrize("raw", [None, SECRET, "[]", '{"identity":1,"identity":2}', b"\xff"])
def test_bad_input(raw, tmp_path, capsys):
    path = tmp_path / SECRET
    if raw is not None:
        path.write_bytes(raw if isinstance(raw, bytes) else raw.encode())
    assert doctor.main(["--config", str(path), "--json"]) == 2
    out, err = capsys.readouterr()
    assert SECRET not in out and not err
    assert json.loads(out)["checks"][0]["state"] == "fail"


def test_guided_output_is_redacted_and_ordered(tmp_path, capsys):
    path = tmp_path / SECRET
    path.write_text(json.dumps({"jit_providers": [SECRET], "identity": {"client_id": SECRET}}))
    assert doctor.main(["--config", str(path)]) == 1
    out, err = capsys.readouterr()
    assert SECRET not in out and not err
    assert out.index("terraform") < out.index("oidc") < out.index("slack")
    assert "offline" in out and "skipped" in out


def test_bad_arguments_do_not_print_values(capsys):
    with pytest.raises(SystemExit) as exc:
        doctor.main(["--config", str(EXAMPLE), "--unexpected", SECRET])
    assert exc.value.code == 2
    out, err = capsys.readouterr()
    assert SECRET not in out + err


def test_sync_with_malformed_settings(config, tmp_path, capsys):
    config.update(provider_settings=None, flag_sync_provider_role_catalogs=True)
    assert report(config, tmp_path, capsys)["settings"]["state"] == "fail"
