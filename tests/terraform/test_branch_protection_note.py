"""Public repository branch protection prerequisites."""
import json
import os
import subprocess
from pathlib import Path

import yaml


def test_documented_required_job_exists_and_is_read_only():
    root = Path(__file__).resolve().parents[2]
    workflow = yaml.safe_load((root / ".github/workflows/checks.yml").read_text())
    assert workflow["permissions"] == {"contents": "read"}
    assert "verify" in workflow["jobs"]
    assert "require the `verify` check" in (root / "docs/release.md").read_text()


def test_verify_requires_all_shards_and_other_checks_even_after_skips():
    from scripts.ci_shards import SHARDS

    root = Path(__file__).resolve().parents[2]
    jobs = yaml.safe_load((root / ".github/workflows/checks.yml").read_text())["jobs"]
    assert jobs["pytest"]["strategy"] == {"fail-fast": False, "matrix": {"shard": list(range(SHARDS))}}
    assert SHARDS == 4
    shard = jobs["pytest"]["steps"][-1]
    assert shard["env"]["SHARD"] == "${{ matrix.shard }}"
    assert '-p scripts.ci_shards --shard="$SHARD"' in shard["run"]
    assert "terraform -chdir=infrastructure/vendors/azure test" in str(jobs["infrastructure"])
    gate = jobs["verify"]
    assert set(gate["needs"]) == set(jobs) - {"verify"} == {"pytest", "web", "infrastructure", "lambda-python"}
    assert gate["if"] == "always()"
    step, = gate["steps"]
    assert step["env"]["RESULTS"] == "${{ toJSON(needs.*.result) }}"
    for outcome in ("success", "failure", "cancelled", "skipped"):
        result = subprocess.run(
            ["bash", "-e", "-c", step["run"]],
            env={"PATH": os.environ["PATH"], "RESULTS": json.dumps(["success"] * 3 + [outcome])},
            timeout=5,
        )
        assert (result.returncode == 0) == (outcome == "success")


def test_platform_terraform_tests_use_the_built_console_in_the_same_checkout():
    root = Path(__file__).resolve().parents[2]
    jobs = yaml.safe_load((root / ".github/workflows/checks.yml").read_text())["jobs"]
    steps = jobs["web"]["steps"]
    build = next(i for i, step in enumerate(steps) if step.get("run") == "npm run build")
    assert steps[build]["working-directory"] == "web"
    setup = next(i for i, step in enumerate(steps) if step.get("uses", "").startswith("hashicorp/setup-terraform@"))
    platform = next(i for i, step in enumerate(steps) if step.get("working-directory") == "infrastructure/terraform")
    assert build < platform and setup < platform
    assert not any(step.get("uses", "").startswith("actions/checkout@") for step in steps[build:platform])
    assert "terraform init -backend=false -input=false" in steps[platform]["run"]
    assert "terraform test" in steps[platform]["run"].splitlines()
    assert steps[platform]["env"]["AWS_EC2_METADATA_DISABLED"] == "true"
