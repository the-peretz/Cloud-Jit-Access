"""Bridge the Terraform apply to the existing guarded CodeDeploy client."""
import json
import os
import re
from pathlib import Path
from tempfile import TemporaryDirectory

import boto3

from scripts import release


def promote():
    if boto3.client("sts").get_caller_identity()["Account"] != os.environ["JIT_RELEASE_ACCOUNT"]:
        raise release.ReleaseError("Release credentials do not match the planned account")
    versions = json.loads(os.environ["JIT_RELEASE_VERSIONS"])
    if not isinstance(versions, dict) or not versions or not set(versions).issubset(release.ALL_FUNCTIONS):
        raise release.ReleaseError("Unexpected function in Terraform promotion")
    if not all(isinstance(v, str) and re.fullmatch(r"[1-9][0-9]*", v) for v in versions.values()):
        raise release.ReleaseError("Expected published Lambda version numbers")
    sha = release.validate_sha(os.environ["JIT_RELEASE_SHA"], source="Terraform")
    client = boto3.client("lambda")
    # Terraform leaves routing under CodeDeploy control. A new alias already
    # serves its first version. Existing aliases still serve the prior release.
    before = {
        name: client.get_alias(FunctionName=name, Name=release.ALIAS)["FunctionVersion"]
        for name in versions
    }
    with TemporaryDirectory() as directory:
        args = ["deploy", "--sha", sha]
        for key, data in (
            ("before", before),
            ("aliases", dict.fromkeys(versions, release.ALIAS)),
            ("versions", versions),
        ):
            path = Path(directory) / key
            path.write_text(json.dumps(data))
            args.extend([f"--{key}-json", str(path)])
        return release.main(args)


if __name__ == "__main__":
    raise SystemExit(promote())
