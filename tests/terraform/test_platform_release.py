"""Offline release gates, including the exact CLI that consumes the saved plan."""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
DIGEST = "sha256:" + "a" * 64


def workflow(name):
    return yaml.load((ROOT / f".github/workflows/{name}.yml").read_text(), Loader=yaml.BaseLoader)


@pytest.mark.parametrize("name", ["release", "recovery"])
def test_dispatch_is_protected_and_serialized(name):
    doc = workflow(name)
    assert list(doc["on"]) == ["workflow_dispatch"]
    assert doc["concurrency"] == {"group": "platform-production", "cancel-in-progress": "false"}
    assert doc["permissions"] == {"contents": "read", "id-token": "write"}
    (job,) = doc["jobs"].values()
    assert "github.ref == 'refs/heads/main'" in job["if"]
    assert "github.ref_protected" in job["if"]
    assert "vars.PLATFORM_RELEASE_ENABLED == 'true'" in job["if"]
    assert "production" in job["environment"]
    for step in job["steps"]:
        if "uses" in step:
            assert re.fullmatch(r"[^@]+@[a-f0-9]{40}", step["uses"])
            assert "upload-artifact" not in step["uses"]
        assert "${{" not in step.get("run", "")
    assert "configure-aws-credentials" in str(job)


def test_plan_and_apply_use_same_file():
    job = workflow("release")["jobs"]["release"]
    assert "github-jit" in job["environment"]
    assert "JIT_WORKER_RELEASE_ENABLED" in job["if"]
    commands = "\n".join(step.get("run", "") for step in job["steps"])
    assert commands.index("plan -out=") < commands.index("show -json") < commands.index("scripts/plan_policy.py")
    assert commands.index("scripts/plan_policy.py") < commands.index('apply "$plan"')
    assert '--scope "$SCOPE"' in commands
    assert "sha256:[0-9a-f]{64}" in commands
    assert "deploy --" not in commands


@pytest.mark.parametrize("version", ["0", "01", "$LATEST", "live", "3.0", "1;id", ""])
def test_invalid_rollback_version(version):
    from scripts import release

    with pytest.raises(SystemExit):
        release.build_parser().parse_args(["rollback", "--function", release.MAIN, "--to-version", version])


def worker():
    return {
        "address": "aws_lambda_function.github_sync[0]",
        "type": "aws_lambda_function",
        "change": {
            "actions": ["update"],
            "before": {"image_uri": "repo@sha256:" + "b" * 64},
            "after": {"image_uri": "repo@" + DIGEST},
            "after_unknown": {"last_modified": True},
        },
    }


def policy(*changes):
    plan = {"resource_changes": changes, "variables": {"github_jit_image_digest": {"value": DIGEST}}}
    return subprocess.run(
        [sys.executable, "scripts/plan_policy.py", "--scope", "github-jit"],
        cwd=ROOT,
        input=json.dumps(plan),
        text=True,
        capture_output=True,
        timeout=10,
    ).returncode


def test_only_worker_image_changes_can_ship_independently():
    assert policy(worker()) == 0
    assert policy() == 1
    assert policy(worker(), dict(worker(), address="aws_lambda_function.main")) == 1
    assert policy(dict(worker(), address="aws_lambda_function.github_unknown[0]")) == 1
    for diff in [
        {"actions": ["delete", "create"]},
        {"after": {"image_uri": "repo:latest"}},
        {"after": {"image_uri": "other@" + DIGEST}},
        {"after": {"image_uri": "repo@" + DIGEST, "role": "changed"}},
        {"after_unknown": {"environment": True}},
    ]:
        item = worker()
        item["change"].update(diff)
        assert policy(item) == 1


def test_platform_cannot_repin_an_existing_worker():
    from scripts.plan_policy import release_scope

    assert release_scope({"resource_changes": [worker()]}, "platform")


def test_recovery_bypass_is_separately_gated():
    job = workflow("recovery")["jobs"]["recover"]
    assert "BREAK_GLASS_ENABLED" in job["if"]
    assert "emergency-production" in job["environment"]
    (emergency,) = [step for step in job["steps"] if "--no-hooks" in step.get("run", "")]
    assert emergency["if"] == "inputs.operation == 'break-glass'"
    assert "release_versions" in emergency["run"] and "release_aliases" in emergency["run"]
    assert '--only "$TARGET"' in emergency["run"]
    assert "== env.VERSION" in emergency["run"]
    assert "^[1-9][0-9]*$" in str(job["steps"])


def test_platform_rejects_unresolved_and_mutable_images():
    from scripts.plan_policy import release_scope

    for value in ["repo:latest", None]:
        item = dict(worker(), address="aws_lambda_function.main")
        item["change"]["after"] = {"image_uri": value}
        item["change"]["after_unknown"] = {"image_uri": value is None}
        assert release_scope({"resource_changes": [item]}, "platform")


def test_worker_scope_refuses_unrelated_drift():
    from scripts.plan_policy import release_scope

    plan = {
        "variables": {"github_jit_image_digest": {"value": DIGEST}},
        "resource_changes": [worker()],
        "resource_drift": [dict(worker(), address="aws_lambda_function.main")],
    }
    assert release_scope(plan, "github-jit")


def test_all_and_only_declared_github_workers_can_receive_independent_images():
    from scripts.plan_policy import GITHUB_WORKERS, release_scope

    source = (ROOT / "infrastructure/terraform/github_jit.tf").read_text()
    functions = re.findall(r'^resource "aws_lambda_function" "(\w+)"', source, re.M)
    assert len(functions) == 12
    assert GITHUB_WORKERS == {f"aws_lambda_function.{name}" for name in functions}
    updates = [dict(worker(), address=f"{name}[0]") for name in GITHUB_WORKERS]
    assert policy(*updates) == 0
    for update in updates:
        assert release_scope({"resource_changes": [update]}, "platform")
        update["change"]["after"]["environment"] = {"variables": {"FLAG": "true"}}
        assert policy(update) == 1
