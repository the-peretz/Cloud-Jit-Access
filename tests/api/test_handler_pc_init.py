import json
import os
import subprocess
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]

_PROBE = r"""
import json
import boto3
import botocore.client

calls = {"builds": 0, "api": []}
_real_resource, _real_client = boto3.resource, boto3.client


def _counting_resource(*args, **kwargs):
    calls["builds"] += 1
    return _real_resource(*args, **kwargs)


def _counting_client(*args, **kwargs):
    calls["builds"] += 1
    return _real_client(*args, **kwargs)


def _refuse_api_call(self, operation_name, api_params):
    calls["api"].append(operation_name)
    raise RuntimeError("network call during init: " + operation_name)


boto3.resource = _counting_resource
boto3.client = _counting_client
botocore.client.BaseClient._make_api_call = _refuse_api_call

import src.api.handler  # noqa: F401
import src.services.dynamo as dynamo

after_init = {"builds": calls["builds"], "default": dynamo._dynamodb is not None, "interaction": dynamo._interaction_dynamodb is not None}
dynamo._get_dynamodb()
dynamo.get_interaction_dynamodb()
print("PROBE_JSON" + json.dumps({
    "after_init": after_init,
    "after_first_use": {"builds": calls["builds"] - after_init["builds"]},
    "api_calls": calls["api"],
}))
"""


def _run(init_type: str | None) -> dict:
    env = dict(os.environ)
    env["AWS_LAMBDA_FUNCTION_NAME"] = "cloud-access-api"
    env.pop("AWS_LAMBDA_INITIALIZATION_TYPE", None)
    if init_type is not None:
        env["AWS_LAMBDA_INITIALIZATION_TYPE"] = init_type
    completed = subprocess.run(
        [sys.executable, "-c", _PROBE],
        cwd=_REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    line = next(line for line in completed.stdout.splitlines() if line.startswith("PROBE_JSON"))
    return json.loads(line[len("PROBE_JSON") :])


def test_provisioned_api_init_builds_dynamo_resources_with_no_network_and_no_first_use_build():
    result = _run("provisioned-concurrency")

    assert result["after_init"]["default"] is True
    assert result["after_init"]["interaction"] is True
    assert result["api_calls"] == []
    assert result["after_first_use"] == {"builds": 0}


def test_on_demand_api_import_primes_no_dynamo_resource_and_makes_no_calls():
    result = _run(None)

    assert result["after_init"]["default"] is False
    assert result["after_init"]["interaction"] is False
    assert result["api_calls"] == []
