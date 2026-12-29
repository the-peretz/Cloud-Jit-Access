"""Synthetic offline rehearsal of stable publication authorization."""

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
SHA = "33df85277ca894cdd3f8c76dd85d7fc9e0037f93"
CONTEXT = {
    "GITHUB_EVENT_NAME": "workflow_dispatch",
    "GITHUB_REF": "refs/heads/main",
    "GITHUB_REF_PROTECTED": "true",
    "GITHUB_REPOSITORY": "owner/project",
    "GITHUB_SHA": SHA,
    "REVIEWED_SHA": SHA,
    "VERSION": "v1.2.3",
}
CHECKS = "protected_main passing_checks security_review isolated_install oidc scim slack recovery rollback teardown"
PROVIDERS = "aws aws-gov tencent alicloud gcp oci azure-primary azure-dev azure-research github github-team"


def timestamp(hours=0):
    return (datetime.now(timezone.utc) + timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


@pytest.fixture
def evidence():
    return {
        "repository": "owner/project",
        "commit": SHA,
        "environment": "distribution",
        "version": "v1.2.3",
        "reviewed_at": timestamp(),
        "report_sha256": "4e36178bc04197be26714f368eb50ffe618962d5f5c91721b7725b485ec72112",
        "checks": dict.fromkeys(CHECKS.split(), True),
        "providers": {key: dict(grant=True, expiry=True, revocation=True) for key in PROVIDERS.split()},
    }


def test_gate_precedes_publish():
    workflow = (ROOT / ".github/workflows/distribution.yml").read_text()
    data = yaml.load(workflow, Loader=yaml.BaseLoader)
    assert set(data["on"]["workflow_dispatch"]["inputs"]) == {"version", "reviewed_sha"}
    steps = data["jobs"]["publish"]["steps"]
    gate, publish = steps[-2:]
    assert gate["run"] == "python3 -m scripts.stable_gate"
    assert gate["env"] == {"PRODUCTION_EVIDENCE": "${{ secrets.PRODUCTION_EVIDENCE }}"}
    assert not {"if", "continue-on-error"}.intersection(gate)
    assert "scripts.distribution publish" in publish["run"] and "if" not in publish
    assert workflow.count("secrets.PRODUCTION_EVIDENCE") == 1


def run_gate(raw, **context):
    return subprocess.run(
        [sys.executable, "-m", "scripts.stable_gate"],
        cwd=ROOT,
        env={**CONTEXT, **context, "PRODUCTION_EVIDENCE": raw},
        text=True,
        capture_output=True,
        timeout=10,
    )


def test_dry_run(evidence):
    result = run_gate(json.dumps(evidence))
    assert result.returncode == 0, result.stderr
    assert evidence["report_sha256"] not in result.stdout + result.stderr
    template = (ROOT / "examples/production-evidence.json").read_text()
    assert json.loads(template)["providers"] == {
        provider: dict(grant=False, expiry=False, revocation=False) for provider in PROVIDERS.split()
    }
    assert run_gate(template).returncode == 1
    duplicate = '{"version":"private-value",' + json.dumps(evidence)[1:]
    for raw in ["", "private-value", duplicate, "[]", "null", "[" * 2000]:
        result = run_gate(raw)
        assert result.returncode == 1
        assert "private-value" not in result.stdout + result.stderr
        assert "Traceback" not in result.stderr


def reject(evidence, **context):
    from scripts.stable_gate import validate

    with pytest.raises(ValueError):
        validate({**CONTEXT, **context, "PRODUCTION_EVIDENCE": json.dumps(evidence)})


@pytest.mark.parametrize("key", CHECKS.split())
def test_required_checks(evidence, key):
    for value in [False, "true", 1, None]:
        evidence["checks"][key] = value
        reject(evidence)
    del evidence["checks"][key]
    reject(evidence)


@pytest.mark.parametrize("key", PROVIDERS.split())
def test_required_provider_results(evidence, key):
    results = evidence["providers"][key]
    for action in results:
        for invalid in (False, 1):
            evidence["providers"][key] = {**results, action: invalid}
            reject(evidence)
        evidence["providers"][key] = {k: True for k in results if k != action}
        reject(evidence)
    del evidence["providers"][key]
    reject(evidence)


@pytest.mark.parametrize(
    "change",
    [
        {"repository": "fork/project"},
        {"environment": "preview"},
        {"version": "v1.2.4"},
        {"commit": SHA[::-1]},
        {"report_sha256": "TODO"},
        {"report_sha256": "deadbeef" * 8},
        {"report_sha256": "0" * 64},
        {"reviewed_at": timestamp(-25)},
        {"reviewed_at": timestamp(1)},
        {"reviewed_at": "2026-02-30T00:00:00Z"},
        {"reviewed_at": None},
        {"extra": True},
        {"checks": []},
        {"providers": None},
    ],
)
def test_bad_record(evidence, change):
    reject({**evidence, **change})


@pytest.mark.parametrize(
    "context",
    [
        {"GITHUB_REF": "refs/heads/dev"},
        {"GITHUB_REF_PROTECTED": "false"},
        {"GITHUB_EVENT_NAME": "push"},
        {"GITHUB_SHA": SHA[::-1]},
        {"REVIEWED_SHA": SHA[::-1]},
    ],
)
def test_dispatch_context(evidence, context):
    reject(evidence, **context)


def test_placeholders_and_preview(evidence):
    evidence["commit"] = "a" * 40
    reject(evidence, GITHUB_SHA=evidence["commit"], REVIEWED_SHA=evidence["commit"])
    evidence["commit"] = SHA
    for version in ["v0.0.0", "v1.0.0-rc1", "v01.0.0"]:
        evidence["version"] = version
        reject(evidence, VERSION=version)
