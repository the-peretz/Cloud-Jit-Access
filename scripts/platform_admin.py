"""Run from the repository root with python -m scripts.platform_admin."""

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path


def execute(operation: str, target: str) -> bool:
    """Worker only. SDK errors and logs stay inside the silenced subprocess."""
    if target.startswith("github:"):
        from scripts.github_jit_probe import _get_credential, resolve_organization_login

        organization_id = target.split(":")[1]
        token = _get_credential(organization_id=organization_id)
        return bool(token and resolve_organization_login(token=token, organization_id=organization_id))

    import boto3

    os.environ.update(AWS_REGION="us-east-1", AWS_DEFAULT_REGION="us-east-1")
    caller = boto3.client("sts").get_caller_identity()
    if operation == "sync":
        if target.split(":")[4] != caller["Account"]:
            return False
        from src.core.account_sync import request_account_sync

        os.environ.update(REVOKE_LAMBDA_NAME=target, SELF_INVOKE_QUALIFIER="live")
        return request_account_sync(actor=caller["Arn"], actor_type="system")["status"] == "queued"

    target, account = target.split(":")
    if caller["Account"] != account:
        return False
    from src.core import provider_catalog
    from src.services.providers import get_provider

    lane = provider_catalog.get(target).lane
    if lane:
        from scripts.observe_kill_switch import project_name

        os.environ[f"{lane.upper()}_LANE_FUNCTION_NAME"] = f"{project_name()}-{lane}-lane:live"
    provider = get_provider(target)
    # OCI account enumeration only reads local tenancy configuration.
    # Some adapters return [] on SDK failure, so empty is inconclusive.
    return bool(provider.list_users() if target == "oci" else provider.list_accounts())


def worker(operation: str, target: str) -> int:
    """Exit status of one operation. Only the class of an error leaves the subprocess, never its message."""
    try:
        return 0 if execute(operation, target) else 1
    except Exception as error:
        print(f"error_class={type(error).__name__}")
        return 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Live provider read or queued sync for ALL enabled providers.", allow_abbrev=False
    )
    parser.add_argument("operation", choices=["check", "sync"])
    parser.add_argument(
        "--target", required=True, help="PROVIDER:DEPLOYMENT_ACCOUNT, github:ORG_ID or unqualified revoke Lambda ARN"
    )
    parser.add_argument("--confirm", action="store_true", help="Queue account, user and configured role catalog writes")
    args = parser.parse_args(argv)
    sync = args.operation == "sync"
    if sync:
        if not args.confirm or not re.fullmatch(r"arn:aws:lambda:us-east-1:\d{12}:function:[\w-]+-revoke", args.target):
            parser.error("sync requires an explicit us-east-1 revoke ARN and --confirm")
    elif not re.fullmatch(
        r"(aws|aws-gov|alicloud|tencent|gcp|oci|azure-(?:primary|dev|research)):[0-9]{12}|github:[1-9][0-9]{0,18}",
        args.target,
    ):
        parser.error("choose PROVIDER:DEPLOYMENT_ACCOUNT or github:ORG_ID")

    try:
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys; from scripts.platform_admin import worker; sys.exit(worker(*sys.argv[1:]))",
                args.operation,
                args.target,
            ],
            cwd=Path(__file__).resolve().parents[1],
            timeout=60,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except (subprocess.TimeoutExpired, OSError):
        print("Outcome unknown. Check sync status before retrying." if sync else "Connection unverified.")
        return 1
    if result.returncode:
        print("Queueing unverified." if sync else "Connection unverified or no records returned.")
        error_class = re.search(r"^error_class=([A-Za-z_]\w{0,80})$", str(result.stdout), re.MULTILINE)
        if error_class:
            print(f"Error class: {error_class[1]}")
        return 1
    print("Sync queued. Check status in the console." if sync else "Live read succeeded.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
