"""Offline bootstrap contracts, including the Terraform provisioner's actual write."""

import json
import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path
from unittest.mock import Mock

import boto3
import pytest
import yaml
from botocore.exceptions import ClientError

ROOT = Path(__file__).resolve().parents[2]
TF = ROOT / "infrastructure/terraform"


def test_manual_immutable_image_only():
    workflow = (ROOT / ".github/workflows/image.yml").read_text()
    assert "workflow_dispatch" in workflow
    assert "terraform apply" not in workflow
    assert "linux/amd64" in workflow
    data = yaml.load(workflow, Loader=yaml.BaseLoader)
    assert list(data["on"]) == ["workflow_dispatch"]
    assert data["permissions"] == {"contents": "read", "id-token": "write"}
    job = data["jobs"]["publish"]
    assert job["environment"] == "image-publication"
    for guard in ("refs/heads/main", "github.ref_protected", "vars.IMAGE_PUBLISH_ENABLED == 'true'"):
        assert guard in job["if"]
    for step in job["steps"]:
        if "uses" in step:
            assert re.fullmatch(r".+@[0-9a-f]{40}", step["uses"])
    assert '--platform linux/amd64 --provenance=false --build-arg GIT_SHA="$GITHUB_SHA"' in workflow
    assert workflow.index("docker build") < workflow.index("configure-aws-credentials")
    for check in ("get-caller-identity", "us-east-1", "IMMUTABLE", "list-images", "sha-$GITHUB_SHA"):
        assert workflow.index(check) < workflow.index("docker push")
    assert workflow.index("dynamodb put-item") < workflow.index("docker push")
    assert workflow.index("docker push") < workflow.index("describe-images") < workflow.index("GITHUB_STEP_SUMMARY")


def test_safe_make_targets():
    def preview(*targets):
        return subprocess.check_output(["make", "-n", *targets], cwd=ROOT, text=True, timeout=10)

    assert "docker build" not in preview()
    assert "--platform linux/amd64" in preview("build")
    checks = preview("check")
    assert "pytest" in checks and "--maxWorkers=1" in checks and "timeout" in checks
    lint = preview("tf-lint")
    for root in {p.parent for p in (ROOT / "infrastructure").rglob("*.tf") if ".terraform" not in p.parts}:
        assert str(root.relative_to(ROOT)) in lint
    assert "tflint" in lint and "--init" not in lint
    assert 'plugin "terraform"' in (TF / ".tflint.hcl").read_text()


@pytest.mark.parametrize("scenario", ["created", "synced", "collision", "denied", "wrong-account"])
def test_seed_write(monkeypatch, scenario):
    tf = (TF / "seed.tf").read_text()
    assert 'resource "terraform_data"' in tf and "when = destroy" not in tf
    assert "var.aws_profile" in tf and "var.aws_region" in tf and "aws_dynamodb_table.accounts.arn" in tf
    command = textwrap.dedent(tf.split("<<-PYTHON\n")[1].split("\n    PYTHON")[0])
    session = Mock()
    monkeypatch.setattr(boto3, "Session", session)
    client = session.return_value.client.return_value
    account = "123456789012"
    arn = f"arn:aws:dynamodb:us-east-1:{account}:table/CloudAccess-Accounts"
    row = {"account_id": "111111111111", "cloud_provider": "aws", "account_name": "Example"}
    for key, value in dict(
        PROFILE="example", REGION="us-east-1", ACCOUNT=account, TABLE=arn, ROW=json.dumps(row)
    ).items():
        monkeypatch.setenv(key, value)
    client.get_caller_identity.return_value = {"Account": "000000000000" if scenario == "wrong-account" else account}
    if scenario in ("synced", "collision", "denied"):
        code = "AccessDeniedException" if scenario == "denied" else "ConditionalCheckFailedException"
        owner = "tencent" if scenario == "collision" else "aws"
        item = {"cloud_provider": {"S": owner}, "account_name": {"S": "Updated"}}
        client.put_item.side_effect = ClientError({"Error": {"Code": code}, "Item": item}, "PutItem")
    if scenario in ("created", "synced"):
        exec(command, {})
    else:
        with pytest.raises((ClientError, RuntimeError)):
            exec(command, {})
    session.assert_called_once_with(profile_name="example", region_name="us-east-1")
    if scenario == "wrong-account":
        client.put_item.assert_not_called()
    else:
        client.put_item.assert_called_once_with(
            TableName=arn,
            Item={**{k: {"S": v} for k, v in row.items()}, "available_roles": {"L": []}},
            ConditionExpression="attribute_not_exists(account_id)",
            ReturnValuesOnConditionCheckFailure="ALL_OLD",
        )


@pytest.mark.parametrize("mode", ["ok", "account", "region", "mutable", "exists", "expired", "denied", "digest"])
def test_publish_gates(tmp_path, mode):
    """Run the actual Bash gate with synthetic CLI output and no credentials."""
    workflow = yaml.load((ROOT / ".github/workflows/image.yml").read_text(), Loader=yaml.BaseLoader)
    script = workflow["jobs"]["publish"]["steps"][-1]["run"]
    fixture = """
    ACCOUNT=123456789012
    REPOSITORY=example
    REGION=us-east-1
    AWS_REGION=$REGION
    AWS_DEFAULT_REGION=$REGION
    if [[ $MODE == region ]]; then AWS_REGION=us-west-2; fi
    RUNNER_TEMP=$PWD
    GITHUB_STEP_SUMMARY=$PWD/result
    aws() {
      case "$2" in
        get-caller-identity) if [[ $MODE == account ]]; then echo mismatch; else echo "$ACCOUNT"; fi ;;
        describe-repositories)
          policy=IMMUTABLE
          if [[ $MODE == mutable ]]; then policy=MUTABLE; fi
          printf '{"repositories":[{"repositoryUri":"%s","imageTagMutability":"%s"}]}' "$repo" "$policy" ;;
        list-images)
          if [[ $MODE == denied ]]; then return 1; fi
          if [[ $MODE == exists ]]; then printf '{"imageIds":[{"imageTag":"%s"}]}' "$tag"
          else echo '{"imageIds":[]}'; fi ;;
        put-item)
          [[ "$1" == dynamodb && "$3" == --table-name && "$4" == CloudAccess-ImageReservations ]]
          [[ "$5" == --item && "$7" == --condition-expression && "$8" == 'attribute_not_exists(image_tag)' ]]
          jq -e --arg key "$repo:$tag" '.image_tag.S == $key' <<< "$6"
          touch attempted
          if [[ $MODE == expired ]]; then return 1; fi ;;
        get-login-password) echo fixture ;;
        describe-images) if [[ $MODE == digest ]]; then echo mismatch; else echo "$EXPECTED"; fi ;;
        *) exit 1 ;;
      esac
    }
    docker() {
      case "$1" in
        login) cat >/dev/null ;;
        push) touch pushed; echo "$tag: digest: $EXPECTED size: 100" ;;
      esac
    }
    """
    expected = "sha256:" + "a" * 64
    result = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", fixture + script],
        cwd=tmp_path,
        env={"MODE": mode, "EXPECTED": expected, "GITHUB_SHA": "b" * 40, "PATH": os.environ["PATH"]},
        timeout=10,
    )
    assert (result.returncode == 0) == (mode == "ok")
    assert (tmp_path / "attempted").exists() == (mode in ("ok", "expired", "digest"))
    assert (tmp_path / "pushed").exists() == (mode in ("ok", "digest"))
    assert (tmp_path / "result").exists() == (mode == "ok")
    if mode == "ok":
        assert expected in (tmp_path / "result").read_text()


@pytest.mark.parametrize(("mode", "expected"), [("timeout", 124), ("interrupt", 130), ("terminate", 143)])
def test_make_timeout_stops_descendants(tmp_path, mode, expected):
    # The parent exits on TERM. Its child stays alive unless the wrapper escalates.
    child = """
import os, signal, subprocess, sys, time
from pathlib import Path
signal.signal(signal.SIGTERM, lambda *_: Path("terminated").touch())
Path("started").touch()
if sys.argv[1] != "timeout":
    wrapper = int(sys.argv[2])
    leader = os.getppid()
    assert leader == os.getpgid(0) == os.getsid(0)
    owner = subprocess.check_output(["ps", "-p", str(leader), "-o", "ppid="], text=True, timeout=2)
    assert int(owner) == wrapper
    # A narrow CI terminal can truncate the wrapper path before its basename.
    cmd = subprocess.check_output(["ps", "-ww", "-p", str(wrapper), "-o", "command="], text=True, timeout=2)
    assert f" {sys.argv[3]} 1 " in cmd
    os.kill(wrapper, signal.SIGINT if sys.argv[1] == "interrupt" else signal.SIGTERM)
time.sleep(4)
Path("escaped").touch()
"""
    parent = """
import os, subprocess, sys
subprocess.run([sys.executable, "-c", sys.argv[1], sys.argv[2], str(os.getppid()), sys.argv[3]], timeout=6)
"""
    # Capturing stdout keeps communicate() waiting until descendants close the pipe.
    wrapper_path = ROOT / "scripts/timeout.py"
    result = subprocess.run(
        [sys.executable, wrapper_path, "1", sys.executable, "-c", parent, child, mode, wrapper_path],
        env={**os.environ, "COLUMNS": "40"},
        cwd=tmp_path,
        capture_output=True,
        timeout=8,
    )
    assert result.returncode == expected, result.stderr
    assert (tmp_path / "started").exists()
    assert (tmp_path / "terminated").exists()
    assert not (tmp_path / "escaped").exists()


@pytest.mark.parametrize("function", ["azure-lane", "azure-lane/other", "azure-lane;exit 0"])
def test_azure_recovery_target(tmp_path, function):
    recovery = yaml.load((ROOT / ".github/workflows/recovery.yml").read_text(), Loader=yaml.BaseLoader)
    assert "azure-lane" in recovery["on"]["workflow_dispatch"]["inputs"]["function"]["options"]
    steps = recovery["jobs"]["recover"]["steps"]
    script = next(step["run"] for step in steps if step.get("name") == "Validate single recovery target")
    output = tmp_path / "env"
    result = subprocess.run(
        ["bash", "-e", "-c", script],
        env={
            "FUNCTION": function,
            "VERSION": "3",
            "REASON": "incident-1",
            "JIT_RELEASE_PROJECT": "example",
            "GITHUB_ENV": str(output),
        },
        timeout=5,
    )
    if function == "azure-lane":
        assert result.returncode == 0
        assert output.read_text() == "TARGET=example-azure-lane\n"
    else:
        assert result.returncode != 0
        assert not output.exists()
