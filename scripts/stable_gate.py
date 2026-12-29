"""Validate the protected distribution environment's private operator attestation."""

import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone

from scripts.version import semver

CHECKS = {
    "protected_main",
    "passing_checks",
    "security_review",
    "isolated_install",
    "oidc",
    "scim",
    "slack",
    "recovery",
    "rollback",
    "teardown",
}
PROVIDERS = {
    "aws",
    "aws-gov",
    "tencent",
    "alicloud",
    "gcp",
    "oci",
    "azure-primary",
    "azure-dev",
    "azure-research",
    "github",
    "github-team",
}
ACTIONS = {"grant", "expiry", "revocation"}


def unique_object(pairs):
    record = dict(pairs)
    if len(record) != len(pairs):
        raise ValueError("Duplicate evidence field")
    return record


def passed(results, required):
    return isinstance(results, dict) and results.keys() == required and all(v is True for v in results.values())


def digest(value, length):
    if not isinstance(value, str) or len(value) != length or not re.fullmatch(r"[a-f0-9]+", value):
        return False
    # Reject obvious repeated placeholder patterns such as deadbeef repeated eight times.
    return value not in (value + value)[1:-1]


def validate(env):
    sha = env.get("REVIEWED_SHA", "")
    version = env.get("VERSION", "")
    repository = env.get("GITHUB_REPOSITORY", "")
    if (
        env.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
        or env.get("GITHUB_REF") != "refs/heads/main"
        or env.get("GITHUB_REF_PROTECTED") != "true"
        or not digest(sha, 40)
        or sha != env.get("GITHUB_SHA")
        or not repository
        or semver(version) == (0, 0, 0)
    ):
        raise ValueError("Invalid stable dispatch")

    evidence = json.loads(env.get("PRODUCTION_EVIDENCE", ""), object_pairs_hook=unique_object)
    expected = {"repository": repository, "commit": sha, "version": version, "environment": "distribution"}
    if (
        not isinstance(evidence, dict)
        or evidence.keys() != expected.keys() | {"reviewed_at", "report_sha256", "checks", "providers"}
        or any(evidence[key] != value for key, value in expected.items())
        or not digest(evidence["report_sha256"], 64)
    ):
        raise ValueError("Invalid evidence or release mismatch")

    stamp = evidence["reviewed_at"]
    if not isinstance(stamp, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", stamp):
        raise ValueError("Invalid review timestamp")
    reviewed = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    if not timedelta() <= datetime.now(timezone.utc) - reviewed <= timedelta(hours=24):
        raise ValueError("Review outside validity window")

    providers = evidence["providers"]
    if (
        not passed(evidence["checks"], CHECKS)
        or not isinstance(providers, dict)
        or providers.keys() != PROVIDERS
        or not all(passed(results, ACTIONS) for results in providers.values())
    ):
        raise ValueError("Incomplete pilot results")


if __name__ == "__main__":
    try:
        validate(os.environ)
    except (ValueError, RecursionError):
        sys.exit("Stable publication blocked. Check dispatch and private production evidence.")
    print("Stable publication attestation accepted.")
