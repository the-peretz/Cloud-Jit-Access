"""Offline contracts for public distribution."""

import hashlib
import json
import re
import socket
import subprocess
import zipfile
from pathlib import Path
from unittest.mock import Mock

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SHA = "a" * 40
VERSION = "v1.10.0"
IMAGE = "ghcr.io/example/project"
CONFIG = "sha256:" + "b" * 64
MANIFEST = json.dumps({"config": {"digest": CONFIG}}).encode()
DIGEST = "sha256:" + hashlib.sha256(MANIFEST).hexdigest()


def test_manual_only():
    workflow = (ROOT / ".github/workflows/distribution.yml").read_text()
    assert "workflow_dispatch" in workflow
    assert "pull_request" not in workflow
    assert "id-token: write" in workflow
    data = yaml.load(workflow, Loader=yaml.BaseLoader)
    assert list(data["on"]) == ["workflow_dispatch"]
    assert data["concurrency"]["cancel-in-progress"] == "false"
    build, publish = (data["jobs"][key] for key in ("build", "publish"))
    assert publish["environment"] == "distribution" and publish["needs"] == "build"
    assert "write" not in str(build["permissions"])
    assert "trivy" in str(build) and "cosign" in str(publish)
    for job in (build, publish):
        assert all(s in job["if"] for s in ("ref_protected", "refs/heads/main", "DISTRIBUTION_ENABLED"))
        assert int(job["timeout-minutes"]) <= 60
        for step in job["steps"]:
            if "uses" in step:
                assert re.fullmatch(r"actions/[a-z-]+@[0-9a-f]{40}", step["uses"])
            assert "${{" not in step.get("run", "")


@pytest.fixture
def dist(monkeypatch):
    monkeypatch.setattr(socket.socket, "connect", lambda *a: pytest.fail("unexpected network access"))
    from scripts import distribution

    return distribution


@pytest.mark.parametrize(
    "bad", ["v1.2.3-rc", "1.2.3", "v01.2.3", "v1.2.3\n", "v1.2.3;id", "v0.0.0", "v1.9.9", "v1.9.10"]
)
def test_order(dist, bad):
    with pytest.raises(ValueError):
        dist.check_version(bad, ["v1.9.10"])
    dist.check_version(VERSION, ["v1.9.10"])


def test_source(dist, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")

    def git(*args):
        return subprocess.check_output(
            [
                "git",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                *args,
            ],
            text=True,
            timeout=10,
        ).strip()

    git("init", "-q")
    Path("Dockerfile").write_bytes(b"FROM scratch\n")
    git("add", "Dockerfile")
    git("commit", "-qm", "Fixture")
    sha = git("rev-parse", "HEAD")
    Path("Dockerfile").write_bytes(b"uncommitted")
    Path("untracked.txt").write_bytes(b"excluded")
    dist.archive(tmp_path, VERSION, sha)
    prefix = f"project-{VERSION}/"
    with zipfile.ZipFile(tmp_path / f"project-{VERSION}.zip") as archive:
        assert archive.comment.decode() == sha
        assert set(archive.namelist()) == {prefix, prefix + "Dockerfile"}
        assert archive.read(prefix + "Dockerfile") == b"FROM scratch\n"


@pytest.mark.parametrize("signed_version", [VERSION, "v1.9.9"])
def test_runbook_checks_requested_assets(tmp_path, signed_version):
    # Model a valid signature over either the requested manifest or an older one.
    # Both sets are present, so checking only the files listed in the bundle would pass.
    def assets(version):
        return [f"notes-{version}.md", "sbom.spdx.json", f"project-{version}.zip"]

    for version in (VERSION, signed_version):
        for name in assets(version):
            (tmp_path / name).write_text(name)
    (tmp_path / "SHA256SUMS").write_text(
        "".join(
            f"{hashlib.sha256((tmp_path / name).read_bytes()).hexdigest()}  {name}\n" for name in assets(signed_version)
        )
    )
    runbook = (ROOT / "docs/runbooks/distribution.md").read_text()
    checks = runbook.split("cosign verify-blob ", 1)[1].split("\n", 1)[1].split("grep -Fx", 1)[0]
    result = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", f"version={VERSION}\n{checks}"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert (result.returncode == 0) == (signed_version == VERSION), result.stderr


@pytest.mark.parametrize("failure", ["drift", "unprotected", "failed", "wrong_sha", "tag", "release", "none"])
def test_gate(dist, monkeypatch, failure):
    def api(path):
        if path == "branches/main":
            return {"commit": {"sha": "x" if failure == "drift" else SHA}, "protected": failure != "unprotected"}
        if path.startswith("actions/workflows/checks.yml/runs?"):
            assert f"head_sha={SHA}" in path and "event=push" in path
            return {
                "workflow_runs": [
                    {
                        "head_sha": "x" if failure == "wrong_sha" else SHA,
                        "conclusion": "failure" if failure == "failed" else "success",
                    }
                ]
            }
        if path == "tags":
            return [{"name": VERSION if failure == "tag" else "v1.9.9"}]
        assert path == "releases"
        return [{"tag_name": VERSION if failure == "release" else "v1.9.8"}]

    monkeypatch.setattr(dist, "api", api)
    if failure == "none":
        dist.gate(VERSION, SHA)
    else:
        with pytest.raises(ValueError):
            dist.gate(VERSION, SHA)


def test_scan(dist, tmp_path, monkeypatch):
    commands = []

    def run(*args, **kwargs):
        commands.append(" ".join(map(str, args)))
        if "--exit-code" in args:
            raise RuntimeError("blocked")

    monkeypatch.setattr(dist, "run", run)
    monkeypatch.setattr(dist, "image_config", Mock(return_value=CONFIG))
    with pytest.raises(RuntimeError, match="blocked"):
        dist.build(tmp_path, SHA)
    assert f"--platform linux/amd64 --provenance=false --build-arg GIT_SHA={SHA}" in commands[0]
    assert "--severity HIGH,CRITICAL --exit-code 1" in commands[-1]
    assert "--ignore-unfixed" not in commands[-1]


@pytest.mark.parametrize("failure", ["exists", "digest", "signature", "none"])
def test_publish(dist, tmp_path, monkeypatch, failure):
    monkeypatch.setenv("GITHUB_REPOSITORY", "Example/Project")
    monkeypatch.setenv("GH_TOKEN", "fixture")
    monkeypatch.setenv("GITHUB_ACTOR", "test")
    monkeypatch.setattr(dist, "gate", Mock())
    monkeypatch.setattr(dist, "exists", lambda image, tag: failure == "exists")
    (tmp_path / "config").write_text(CONFIG)
    (tmp_path / "sbom.spdx.json").write_text('{"spdxVersion":"SPDX-2.3"}')
    (tmp_path / "image.tar").write_bytes(b"fixture")
    monkeypatch.setattr(dist, "archive", lambda path, v, s: (path / f"project-{v}.zip").write_bytes(b"source"))
    commands = []

    def run(*args, **kwargs):
        commands.append(" ".join(map(str, args)))
        if "--digestfile" in args:
            Path(args[args.index("--digestfile") + 1]).write_text(DIGEST)
        if "--raw" in args:
            return b"{}" if failure == "digest" else MANIFEST
        if args[:2] == ("cosign", "verify") and failure == "signature":
            raise RuntimeError("signature")
        if "--bundle" in args:
            Path(args[args.index("--bundle") + 1]).touch()
        return "release"

    monkeypatch.setattr(dist, "run", run)
    if failure != "none":
        with pytest.raises((ValueError, RuntimeError)):
            dist.publish(tmp_path, VERSION, SHA)
        assert not any("gh release" in c for c in commands)
        if failure == "exists":
            assert not any("skopeo copy" in c for c in commands)
        return
    dist.publish(tmp_path, VERSION, SHA)
    assert "gh release edit" in commands[-1] and "--draft=false" in commands[-1]
    assert any("gh release create" in c and "--draft" in c and SHA in c for c in commands)
    for verb in ("sign", "verify", "sign-blob", "verify-blob"):
        assert any(f"cosign {verb} " in c for c in commands)
    assert any("distribution.yml@refs/heads/main" in c and f"{IMAGE}@{DIGEST}" in c for c in commands)
    checks = (tmp_path / "SHA256SUMS").read_text()
    assert "sbom.spdx.json" in checks and f"project-{VERSION}.zip" in checks
    assert f"{IMAGE}@{DIGEST}" in (tmp_path / f"notes-{VERSION}.md").read_text()
    for line in checks.splitlines():
        digest, name = line.split()
        assert hashlib.sha256((tmp_path / name).read_bytes()).hexdigest() == digest


@pytest.mark.parametrize("status,code", [(404, "MANIFEST_UNKNOWN"), (403, "DENIED"), (404, "DENIED"), (503, "UNKNOWN")])
def test_registry_fails_closed(dist, monkeypatch, status, code):
    import io
    from urllib.error import HTTPError

    monkeypatch.setenv("GITHUB_ACTOR", "test")
    monkeypatch.setenv("GH_TOKEN", "fixture")
    error = HTTPError(
        "https://ghcr.io", status, "registry", {}, io.BytesIO(json.dumps({"errors": [{"code": code}]}).encode())
    )
    monkeypatch.setattr(dist, "urlopen", Mock(side_effect=[io.BytesIO(b'{"token":"fixture"}'), error]))
    if code == "MANIFEST_UNKNOWN":
        assert dist.exists(IMAGE, VERSION) is False
    else:
        with pytest.raises(HTTPError):
            dist.exists(IMAGE, VERSION)


def test_config_must_match(dist, monkeypatch):
    monkeypatch.setattr(dist, "run", Mock(return_value=MANIFEST))
    with pytest.raises(ValueError):
        dist.verify_remote(IMAGE, DIGEST, "sha256:" + "0" * 64)


def test_staged_release_must_match(dist, monkeypatch, tmp_path):
    asset = tmp_path / "source.zip"
    asset.write_bytes(b"fixture")
    metadata = {"name": asset.name, "digest": "sha256:" + hashlib.sha256(asset.read_bytes()).hexdigest()}
    release = {"tag_name": VERSION, "draft": True, "target_commitish": SHA, "assets": [metadata]}
    branch = {"commit": {"sha": SHA}, "protected": True}

    def api(path):
        if path.startswith("actions/"):
            return {"workflow_runs": [{"head_sha": SHA, "conclusion": "success"}]}
        return {"tags": [], "releases": [release], "branches/main": branch}[path]

    monkeypatch.setattr(dist, "api", api)
    dist.gate(VERSION, SHA, [asset])
    branch["commit"]["sha"] = "b" * 40
    with pytest.raises(ValueError, match="Protected main has moved or lost protection"):
        dist.gate(VERSION, SHA, [asset])
    branch["commit"]["sha"] = SHA
    asset.write_bytes(b"changed")
    with pytest.raises(ValueError, match="Draft asset digest mismatch"):
        dist.gate(VERSION, SHA, [asset])


def test_complete_scan_commands(dist, tmp_path, monkeypatch):
    monkeypatch.setattr(dist, "image_config", Mock(return_value=CONFIG))
    runner = Mock(return_value=CONFIG)
    monkeypatch.setattr(dist, "run", runner)
    dist.build(tmp_path, SHA)
    scan, sbom = [call.args for call in runner.call_args_list[-2:]]
    for command in (scan, sbom):
        assert command[:4] == ("trivy", "image", "--input", tmp_path / "image.tar")
    assert sbom[-4:] == ("--format", "spdx-json", "--output", tmp_path / "sbom.spdx.json")


def test_saved_image_identity(dist, tmp_path):
    import io
    import tarfile

    path = tmp_path / "image.tar"
    config = json.dumps({"architecture": "amd64", "os": "linux", "config": {"Env": [f"GIT_SHA={SHA}"]}}).encode()
    with tarfile.open(path, "w") as archive:
        for name, data in (("manifest.json", b'[{"Config":"config.json"}]'), ("config.json", config)):
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    assert dist.image_config(path, SHA) == "sha256:" + hashlib.sha256(config).hexdigest()
    with pytest.raises(ValueError):
        dist.image_config(path, "b" * 40)


def test_failed_image_import_blocks_save_and_scan(dist, tmp_path, monkeypatch):
    runner = Mock(side_effect=[None, subprocess.CalledProcessError(1, "docker")])
    monkeypatch.setattr(dist, "run", runner)
    with pytest.raises(subprocess.CalledProcessError):
        dist.build(tmp_path, SHA)
    build, smoke = runner.call_args_list
    assert build.args[-3:] == ("-t", f"lambda:sha-{SHA}", ".")
    assert smoke.args[1:] == ("-m", "scripts.image_smoke", "run", f"lambda:sha-{SHA}")


def test_local_export_never_loads_or_tags_an_image(dist, tmp_path, monkeypatch):
    runner = Mock()
    monkeypatch.setattr(dist, "run", runner)
    monkeypatch.setattr(dist, "image_config", Mock(return_value=CONFIG))
    dist.build(tmp_path, SHA, export_only=True)
    build, scan, sbom = runner.call_args_list
    assert build.args[-3:] == ("--output", f"type=docker,dest={tmp_path}/image.tar", ".")
    assert "-t" not in build.args
    assert scan.args[0] == sbom.args[0] == "trivy"
