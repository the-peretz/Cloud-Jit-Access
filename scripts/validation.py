"""Offline capacity and isolation drills, plus explicit read-only operator checks."""

import argparse
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
TERRAFORM = ROOT / "infrastructure/terraform"
RESULTS = {"success": 0, "empty": 10, "failed": 11, "inconclusive": 12, "unavailable": 13}


def fits(reserved: int, old: int, new: int) -> bool:
    return old > 0 and new > 0 and old + new < reserved


def _block(filename, declaration):
    source = (TERRAFORM / filename).read_text()
    return source.split(declaration + " {", 1)[1].split("\n}", 1)[0]


def _number(body, pattern):
    match = re.search(pattern + r"\s*(\d+)\b", body, re.MULTILINE)
    if not match:
        raise ValueError("missing Terraform capacity")
    return int(match[1])


def _reserved(filename, name):
    body = _block(filename, f'resource "aws_lambda_function" "{name}"')
    return _number(body, r"^\s*reserved_concurrent_executions\s*=")


def _capacity(name, filename):
    reserved = _reserved(filename, name)
    variable = name + "_provisioned_concurrency"
    body = _block("variables.tf", f'variable "{variable}"')
    default = _number(body, r"^\s*default\s*=")
    maximum = _number(body, rf"var\.{variable}\s*<=")
    print(f"{name} reserved={reserved} default={default} peak overlap={maximum * 2}")
    return 0 < default <= maximum and fits(reserved, maximum, maximum)


def _lane_drill(lane, peer):
    """Simulate occupied slots at the SDK boundary without sleeping or spawning threads."""
    from botocore.exceptions import ClientError, ReadTimeoutError
    from src.services.lane_hold_drill import process_lane_hold_drill
    from src.services.providers import lane_proxy

    reserved = _reserved(lane + "_lane.tf", lane + "_lane")
    calls = []
    occupied = reserved
    timed_out = False

    class Transport:
        def invoke(self, *, FunctionName, InvocationType, Payload):
            body = json.loads(Payload)
            calls.append((FunctionName, InvocationType, body["action"], body["deadline_ms"]))
            if FunctionName == lane:
                if occupied >= reserved:
                    raise ClientError({"Error": {"Code": "TooManyRequestsException"}}, "Invoke")
                if timed_out:
                    raise ReadTimeoutError(endpoint_url="offline")
            return {"StatusCode": 200, "Payload": io.BytesIO(b'{"ok":true,"result":{}}')}

    def hold(name, expected):
        calls.clear()
        result = process_lane_hold_drill({"provider": "azure-primary" if name == "azure" else name}, remaining_ms=10000)
        config = client.call_args.kwargs["config"]
        return (
            result["result"]["held"] is expected
            and calls == [(name, "RequestResponse", "hold", 106000)]
            and config.retries["max_attempts"] == 0
            and config.connect_timeout == 1
            and config.read_timeout <= 10
        )

    env = {f"{name.upper()}_LANE_FUNCTION_NAME": name for name in (lane, peer)}
    with (
        patch.dict(os.environ, env),
        patch.object(lane_proxy.boto3, "client", return_value=Transport()) as client,
        patch.object(lane_proxy.time, "time", return_value=100),
    ):
        saturation = hold(lane, False)
        isolated = hold(peer, True)
        occupied -= 1
        timed_out = True
        timeout = hold(lane, False)
        timed_out = False
        recovery = hold(lane, True)
    print(f"{lane} reserved={reserved} throttle={saturation} peer={isolated} timeout={timeout} recovery={recovery}")
    return reserved == {"oci": 3, "gcp": 10, "azure": 5}[lane] and saturation and isolated and timeout and recovery


def offline():
    try:
        checks = [
            _capacity("api", "api_v1.tf"),
            _capacity("main", "lambda.tf"),
            _lane_drill("oci", "gcp"),
            _lane_drill("gcp", "oci"),
            _lane_drill("azure", "gcp"),
        ]
    except Exception:
        print("Offline drill failed. Check lane contracts and Terraform declarations.")
        return 1
    return int(not all(checks))


def _agent(client):
    # The live handler's optional partition probes assume roles. Check the same
    # manifest locally with deployed configuration and the operator's identity.
    from src.app_vend import MANIFEST
    from src.core.readiness import readiness
    from src.core import kill_switches

    from scripts.observe_kill_switch import project_name

    function = f"{project_name()}-agent-vend"
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", function):
        return "failed"
    config = client.get_function_configuration(FunctionName=function, Qualifier="live")
    variables = config.get("Environment", {}).get("Variables")
    if not variables:
        return "unavailable"
    env = {key: variables.get(key, "") for key in MANIFEST.required_env}
    with patch.dict(os.environ, env):
        if readiness(MANIFEST).get("ok") is not True:
            return "failed"
        return "success" if kill_switches.cache_is_loaded() else "unavailable"


def probe(target):
    """Worker only. Return a static evidence category, never records or SDK output."""
    name, identifier = target.split(":")
    try:
        if name == "github":
            from scripts.github_jit_probe import _get_credential, resolve_organization_login

            token = _get_credential(organization_id=identifier)
            if not token:
                return "unavailable"
            return "success" if resolve_organization_login(token=token, organization_id=identifier) else "empty"

        import boto3
        from src.core import provider_catalog
        from src.services.providers import get_provider

        region = "us-gov-west-1" if name == "aws-gov" else "us-east-1"
        if boto3.client("sts", region_name=region).get_caller_identity()["Account"] != identifier:
            return "failed"
        if name in ("aws", "aws-gov"):
            # The sync adapters assume a role. Require an existing Organizations
            # session instead, including a separate session for GovCloud.
            pages = boto3.client("organizations", region_name=region).get_paginator("list_accounts").paginate()
            for page in pages:
                if any(
                    row.get("Id") and (row.get("State") or row.get("Status")) == "ACTIVE" for row in page["Accounts"]
                ):
                    return "success"
            return "empty"
        if name == "agent":
            return _agent(boto3.client("lambda"))
        provider = get_provider(name)
        lane = provider_catalog.get(name).lane
        if lane:
            from scripts.observe_kill_switch import project_name

            function = f"{project_name()}-{lane}-lane"
            if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", function):
                return "failed"
            with patch.dict(os.environ, {f"{lane.upper()}_LANE_FUNCTION_NAME": function + ":live"}):
                rows = provider.list_users() if name == "oci" else provider.list_accounts()
        else:
            rows = provider.list_accounts()
        if not isinstance(rows, list):
            return "unavailable"
        if not rows:
            return "inconclusive" if name in ("alicloud", "tencent") else "empty"
        key = "user_id" if name == "oci" else "account_id"
        return "success" if all(isinstance(row, dict) and row.get(key) for row in rows) else "failed"
    except Exception:
        return "failed"


def _worker(target, timeout):
    try:
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys; from scripts.validation import probe, RESULTS; sys.exit(RESULTS[probe(sys.argv[1])])",
                target,
            ],
            cwd=ROOT,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env={**os.environ, "AWS_REGION": "us-east-1", "AWS_DEFAULT_REGION": "us-east-1"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unavailable"
    return next((name for name, code in RESULTS.items() if result.returncode == code), "failed")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--live", action="store_true", help="Run only the selected reads")
    parser.add_argument(
        "--target",
        action="append",
        help="Repeat PROVIDER:DEPLOYMENT_ACCOUNT, agent:DEPLOYMENT_ACCOUNT or github:ORG_ID",
    )
    parser.add_argument("--timeout", type=int, default=30, help="Seconds per read (1-120, default 30)")
    parser.add_argument("--confirm", action="store_true", help="Confirm live reads")
    args = parser.parse_args(argv)
    if not (args.live or args.confirm or args.target):
        return offline()
    if not (args.live and args.confirm and args.target and 1 <= args.timeout <= 120):
        parser.error("live reads require --live --target --confirm and a timeout of 1-120 seconds")
    for target in args.target:
        if not re.fullmatch(
            r"(aws|aws-gov|alicloud|tencent|oci|gcp|azure-(?:primary|dev|research)|agent):[0-9]{12}|github:[1-9][0-9]*",
            target,
        ):
            parser.error("invalid target")
    failed = False
    for target in args.target:
        evidence = _worker(target, args.timeout)
        print(target.split(":")[0], evidence)
        failed |= evidence != "success"
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
