"""Offline contracts linking the repository controls to their workflows."""
import re
import subprocess
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
GH = ROOT / ".github"
TF = ROOT / "infrastructure/github"


def config(path):
    return yaml.load(path.read_text(), Loader=yaml.BaseLoader)


def test_codeql_reporting_only():
    path = GH / "workflows/codeql.yml"
    workflow = path.read_text()
    assert "pull_request_target" not in workflow
    assert "security-events: write" in workflow
    assert "secrets" not in workflow
    scan = config(path)
    assert set(scan["on"]) == {"push", "pull_request", "schedule"}
    assert scan["on"]["push"]["branches"] == ["main"]
    assert scan["on"]["schedule"][0]["cron"]
    assert scan["permissions"] == {"contents": "read", "security-events": "write"}
    job, = scan["jobs"].values()
    assert "permissions" not in job
    assert set(job["strategy"]["matrix"]["language"]) == {"python", "javascript-typescript"}
    checkout, init, analyze = job["steps"]
    assert checkout["with"]["persist-credentials"] == "false"
    assert init["with"] == {"languages": "${{ matrix.language }}", "build-mode": "none"}
    for step, action in zip(job["steps"], ["actions/checkout", "github/codeql-action/init", "github/codeql-action/analyze"]):
        assert re.fullmatch(action + r"@[0-9a-f]{40}", step["uses"])
    assert init["uses"].split("@")[1] == analyze["uses"].split("@")[1]


def test_weekly_updates_cover_each_root():
    updates = config(GH / "dependabot.yml")["updates"]
    expected = {("github-actions", "/"), ("docker", "/"), ("docker", "/.github/scanner"), ("pip", "/"), ("npm", "/web")}
    expected.update(("terraform", "/" + str(p.parent.relative_to(ROOT)))
                    for p in (ROOT / "infrastructure").rglob("*.tf") if ".terraform" not in p.parts)
    for item in updates:
        group, = item["groups"].values()
        assert group["applies-to"] == "version-updates"
        assert group["patterns"] == ["*"]
        assert set(group["update-types"]) == {"minor", "patch"}
    assert all(item["schedule"]["interval"] == "weekly" for item in updates)
    assert {(item["package-ecosystem"], path) for item in updates
            for path in item.get("directories", [item.get("directory")])} == expected


def test_controls_only_adopt_existing_repository():
    source = "\n".join(p.read_text() for p in TF.glob("*.tf"))
    assert 'data "github_repository"' in source
    assert 'full_name = "${var.owner}/${var.repository}"' in source
    assert "token" not in source
    assert set(re.findall(r'resource "([^"]+)"', source)) == {
        "github_repository_vulnerability_alerts",
        "github_branch_protection", "github_repository_environment",
        "github_repository_environment_deployment_policy", "github_actions_variable",
    }
    assert 'mock_provider "github"' in (TF / "tests/repository.tftest.hcl").read_text()
    assert (TF / ".terraform.lock.hcl").read_text().count("h1:") >= 2
    assert "verify" in config(GH / "workflows/checks.yml")["jobs"]
    publish = config(GH / "workflows/distribution.yml")["jobs"]["publish"]
    assert publish["environment"] == "distribution"
    assert "vars.DISTRIBUTION_ENABLED == 'true'" in publish["if"]


def test_validation_runs_locally_and_in_ci():
    commands = subprocess.check_output(["make", "-n", "check"], cwd=ROOT, text=True, timeout=10)
    workflow = (GH / "workflows/checks.yml").read_text()
    assert "make github-check" in workflow
    for operation in ("fmt -check", "init -backend=false -input=false -lockfile=readonly", "validate", "test"):
        assert f"terraform -chdir=infrastructure/github {operation}" in commands


def test_release_environment_inventory_matches_workflows():
    names = set()
    for path in (GH / "workflows").glob("*.y*ml"):
        workflow = config(path)
        for job in workflow["jobs"].values():
            if "environment" not in job:
                continue
            assert set(workflow["on"]) == {"workflow_dispatch"}
            environment = job["environment"]
            if isinstance(environment, dict):
                environment = environment["name"]
            if environment.startswith("${{"):
                choices = re.fullmatch(r"\$\{\{ .* && '([^']+)' \|\| '([^']+)' \}\}", environment)
                assert choices, path
                names.update(choices.groups())
            else:
                names.add(environment)

    names.remove("distribution")
    assert names == {
        "production", "github-jit-production", "rollback-production",
        "emergency-production", "image-publication",
    }
    source = (TF / "main.tf").read_text()
    inventory = re.search(r"release_environments\s*=\s*toset\(\[([^]]+)\]", source)
    assert inventory and set(re.findall(r'"([^"]+)"', inventory[1])) == names
    image = config(GH / "workflows/image.yml")["jobs"]["publish"]
    assert "vars.IMAGE_PUBLISH_ENABLED == 'true'" in image["if"]
