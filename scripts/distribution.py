"""Public distribution only. Run from the reviewed main checkout in distribution.yml."""

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from scripts.version import semver


def run(*args, stdin=None, binary=False, stream=False):
    result = subprocess.run(args, input=stdin, stdout=None if stream else subprocess.PIPE, check=True, timeout=900)
    if stream:
        return
    return result.stdout if binary else result.stdout.decode().strip()


def check_version(version, tags):
    if semver(version) <= max((semver(t) for t in tags if t.startswith("v")), default=(0, 0, 0)):
        raise ValueError("Version must exceed every stable tag and release")


def api(path):
    endpoint = f"repos/{os.environ['GITHUB_REPOSITORY']}/{path}"
    if path in ("tags", "releases"):
        pages = json.loads(run("gh", "api", "--paginate", "--slurp", endpoint + "?per_page=100"))
        return [entry for page in pages for entry in page]
    return json.loads(run("gh", "api", endpoint))


def gate(version, sha, assets=None):
    semver(version)
    if not re.fullmatch("[0-9a-f]{40}", sha):
        raise ValueError("Provide the full reviewed SHA")
    tags = [t["name"] for t in api("tags")]
    releases = api("releases")
    if assets is not None:
        drafts = [r for r in releases if r["tag_name"] == version]
        if len(drafts) != 1 or not drafts[0]["draft"] or drafts[0]["target_commitish"] != sha:
            raise ValueError("Missing or inconsistent draft")
        expected = {file.name: "sha256:" + hashlib.sha256(file.read_bytes()).hexdigest() for file in assets}
        if {a["name"]: a["digest"] for a in drafts[0]["assets"]} != expected:
            raise ValueError("Draft asset digest mismatch")
        releases.remove(drafts[0])
    check_version(version, tags + [r["tag_name"] for r in releases])
    runs = api(f"actions/workflows/checks.yml/runs?branch=main&event=push&head_sha={sha}&per_page=1")["workflow_runs"]
    if not runs or runs[0]["head_sha"] != sha or runs[0]["conclusion"] != "success":
        raise ValueError("Latest Offline checks push run on this exact main SHA must be green")
    branch = api("branches/main")
    if not branch["protected"] or branch["commit"]["sha"] != sha:
        raise ValueError("Protected main has moved or lost protection")
    return max((tag for tag in tags if tag.startswith("v")), key=semver, default=None)


def archive(path, version, sha):
    prefix = f"project-{version}"
    run("git", "archive", "--format=zip", f"--prefix={prefix}/", "-o", path / f"{prefix}.zip", sha)


def image_config(path, sha):
    """Hash the actual saved config, independently of Docker's local image store."""
    with tarfile.open(path, "r:") as archive:
        (manifest,) = json.load(archive.extractfile("manifest.json"))
        raw = archive.extractfile(manifest["Config"]).read()
    config = json.loads(raw)
    commits = [entry for entry in config["config"]["Env"] if entry.startswith("GIT_SHA=")]
    if config["os"] != "linux" or config["architecture"] != "amd64" or commits != [f"GIT_SHA={sha}"]:
        raise ValueError("Saved image platform or release SHA mismatch")
    return "sha256:" + hashlib.sha256(raw).hexdigest()


def build(path, sha, *, export_only=False):
    tag = f"lambda:sha-{sha}"
    target = ("--output", f"type=docker,dest={path}/image.tar") if export_only else ("-t", tag)
    run(
        "docker",
        "build",
        "--platform",
        "linux/amd64",
        "--provenance=false",
        "--build-arg",
        f"GIT_SHA={sha}",
        *target,
        ".",
    )
    if not export_only:
        run(sys.executable, "-m", "scripts.image_smoke", "run", tag, stream=True)
        run("docker", "save", "-o", path / "image.tar", tag)
    (path / "config").write_text(image_config(path / "image.tar", sha))
    scan = (
        "trivy",
        "image",
        "--input",
        path / "image.tar",
        "--scanners",
        "vuln",
        "--ignorefile",
        "/dev/null",
        "--timeout",
        "12m",
    )
    run(*scan, "--severity", "HIGH,CRITICAL", "--exit-code", "1", stream=True)
    run(*scan, "--format", "spdx-json", "--output", path / "sbom.spdx.json")


def exists(image, version):
    """Require an authenticated registry response. Never treat an auth or transport failure as absence."""
    name = image.removeprefix("ghcr.io/")
    auth = base64.b64encode(f"{os.environ['GITHUB_ACTOR']}:{os.environ['GH_TOKEN']}".encode()).decode()
    request = Request(
        f"https://ghcr.io/token?service=ghcr.io&scope=repository:{name}:pull,push",
        headers={"Authorization": f"Basic {auth}"},
    )
    with urlopen(request, timeout=30) as response:
        token = json.load(response)["token"]
    request = Request(
        f"https://ghcr.io/v2/{name}/manifests/{version}",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": ", ".join(
                [
                    "application/vnd.oci.image.manifest.v1+json",
                    "application/vnd.oci.image.index.v1+json",
                    "application/vnd.docker.distribution.manifest.v2+json",
                    "application/vnd.docker.distribution.manifest.list.v2+json",
                ]
            ),
        },
    )
    try:
        with urlopen(request, timeout=30) as response:
            return True
    except HTTPError as error:
        if error.code == 404 and [e["code"] for e in json.load(error)["errors"]] in (
            ["MANIFEST_UNKNOWN"],
            ["NAME_UNKNOWN"],
        ):
            return False
        raise


def verify_remote(tag, digest, config):
    raw = run("skopeo", "inspect", "--raw", f"docker://{tag}", binary=True)
    if "sha256:" + hashlib.sha256(raw).hexdigest() != digest or json.loads(raw)["config"]["digest"] != config:
        raise ValueError("Registry manifest or scanned image config mismatch")


def publish(path, version, sha):
    repository = os.environ["GITHUB_REPOSITORY"]
    image = f"ghcr.io/{repository.lower()}"
    tag = f"{image}:{version}"
    base = gate(version, sha)
    if base:
        run("git", "merge-base", "--is-ancestor", f"refs/tags/{base}", sha)
        if run("git", "rev-parse", f"refs/tags/{base}^{{commit}}") == sha:
            raise ValueError("No new commits since previous release")
    archive(path, version, sha)
    sbom = path / "sbom.spdx.json"
    if not json.loads(sbom.read_bytes())["spdxVersion"].startswith("SPDX-"):
        raise ValueError("Invalid SPDX document")
    config = (path / "config").read_text()
    if not re.fullmatch("sha256:[0-9a-f]{64}", config):
        raise ValueError("Invalid scanned image config")
    run(
        "docker",
        "login",
        "ghcr.io",
        "-u",
        os.environ["GITHUB_ACTOR"],
        "--password-stdin",
        stdin=os.environ["GH_TOKEN"].encode(),
    )
    if exists(image, version):
        raise ValueError("GHCR version already exists")
    digestfile = path / "digest"
    run("skopeo", "copy", "--digestfile", digestfile, f"docker-archive:{path}/image.tar", f"docker://{tag}")
    digest = digestfile.read_text().strip()
    verify_remote(tag, digest, config)
    ref = f"{image}@{digest}"
    identity = (
        "--certificate-identity",
        f"https://github.com/{repository}/.github/workflows/distribution.yml@refs/heads/main",
        "--certificate-oidc-issuer",
        "https://token.actions.githubusercontent.com",
    )
    run("cosign", "sign", "--yes", ref)
    run("cosign", "verify", *identity, ref)
    notes = path / f"notes-{version}.md"
    history = run("git", "log", "--format=%h %s", f"refs/tags/{base}..{sha}" if base else sha)
    changes = "\n".join("- " + re.sub("[^a-zA-Z0-9 ,+-]", " ", line)[:130] for line in history.splitlines())
    notes.write_text(
        f"## {version}\n\nCommit `{sha}`\n\nImage `{ref}`\n\nSince {base or 'initial import'}\n\n{changes}\n"
    )
    files = [notes, sbom, path / f"project-{version}.zip"]
    sums = path / "SHA256SUMS"
    bundle = path / "SHA256SUMS.sigstore.json"
    sums.write_text("".join(f"{hashlib.sha256(file.read_bytes()).hexdigest()}  {file.name}\n" for file in files))
    run("cosign", "sign-blob", "--yes", "--bundle", bundle, sums)
    run("cosign", "verify-blob", *identity, "--bundle", bundle, sums)
    gate(version, sha)
    run(
        "gh",
        "release",
        "create",
        version,
        "--draft",
        "--target",
        sha,
        "--title",
        version,
        "--notes-file",
        notes,
        *files,
        sums,
        bundle,
    )
    verify_remote(tag, digest, config)
    gate(version, sha, [*files, sums, bundle])
    run("gh", "release", "edit", version, "--draft=false")


def main():
    sha = os.environ["REVIEWED_SHA"]
    version = os.environ["VERSION"]
    if sha != os.environ["GITHUB_SHA"] or sha != run("git", "rev-parse", "HEAD"):
        raise ValueError("Dispatch and checkout must match reviewed SHA")
    path = Path(os.environ["RUNNER_TEMP"]) / "candidate"
    if sys.argv[1] == "build":
        gate(version, sha)
        path.mkdir()
        build(path, sha)
    elif sys.argv[1] == "publish":
        publish(path, version, sha)
    else:
        raise ValueError("Expected build or publish")


if __name__ == "__main__":
    main()
