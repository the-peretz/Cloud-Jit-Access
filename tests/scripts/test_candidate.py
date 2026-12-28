"""Exercise real Git exports with offline Docker and Trivy substitutes."""

import hashlib
import io
import json
import subprocess
import tarfile
from pathlib import Path

import pytest

from scripts import distribution

VERSION = "v0.1.0-rc.1"


@pytest.fixture
def checkout(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.chdir(repo)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")
    git = ["git", "-c", "core.hooksPath=/dev/null", "-c", "user.name=Test", "-c", "user.email=test@example.invalid"]
    distribution.run(*git, "init", "-q")
    Path("Dockerfile").write_text("FROM scratch")
    distribution.run(*git, "add", "Dockerfile")
    distribution.run(*git, "commit", "-qm", "fixture")
    sha = distribution.run(*git, "rev-parse", "HEAD")
    Path("Dockerfile").write_text("dirty")
    Path("private").touch()
    return sha, tmp_path / "candidate"


def docker_archive(path, sha, failure):
    config = {
        "os": "linux",
        "architecture": "arm64" if failure == "platform" else "amd64",
        "config": {"Env": ["GIT_SHA=" + ("bad" if failure == "sha" else sha)]},
    }
    with tarfile.open(path, "w") as archive:
        for name, data in (("manifest.json", [{"Config": "config.json"}]), ("config.json", config)):
            raw = json.dumps(data).encode()
            item = tarfile.TarInfo(name)
            item.size = len(raw)
            archive.addfile(item, io.BytesIO(raw))


@pytest.mark.parametrize(
    "failure", ["none", "platform", "sha", "digest", "high", "tool", "missing", "spdx", "null", "name", "SPDXID"]
)
def test_local_only(checkout, monkeypatch, failure):
    from scripts import candidate

    sha, output = checkout
    repo = Path.cwd()
    original = distribution.run
    scans = []

    def run(*args, **kwargs):
        if args[0] == "git":
            assert args[1] in {"rev-parse", "archive"}
            return original(*args, **kwargs)
        if args[:2] == ("docker", "build"):
            assert Path.cwd() != repo and not Path("private").exists()
            assert Path("Dockerfile").read_text() == "FROM scratch"
            assert "-t" not in args and "--tag" not in args and "--push" not in args
            assert f"GIT_SHA={sha}" in args and "linux/amd64" in args
            if failure == "tool":
                raise FileNotFoundError("docker")
            assert args[args.index("--output") + 1] == f"type=docker,dest={output}/image.tar"
            docker_archive(output / "image.tar", sha, failure)
            return
        assert args[:4] == ("trivy", "image", "--input", output / "image.tar")
        if "--severity" in args:
            assert args[-4:] == ("--severity", "HIGH,CRITICAL", "--exit-code", "1")
            if failure == "high":
                raise subprocess.CalledProcessError(1, args)
            scans.append("pass")
        elif failure != "missing":
            if failure == "digest":
                (output / "config").write_text("sha256:" + "0" * 64)
            package = {"name": "pkg", "SPDXID": "SPDXRef-Package-pkg"}
            if failure in ("name", "SPDXID"):
                package[failure] = " "
            packages = [None] if failure == "null" else [package]
            document = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "packages": packages}
            Path(args[-1]).write_text("{}" if failure == "spdx" else json.dumps(document))

    monkeypatch.setattr(distribution, "run", run)
    argv = ["--version", VERSION, "--sha", sha, "--output", str(output)]
    if failure != "none":
        with pytest.raises((ValueError, FileNotFoundError, subprocess.CalledProcessError)):
            candidate.main(argv)
        assert not (output / "SHA256SUMS").exists()
    else:
        candidate.main(argv)
        assert scans == ["pass"]
        names = [f"project-{VERSION}.zip", "config", "image.tar", "sbom.spdx.json", "provenance.json"]
        assert (output / "SHA256SUMS").read_text() == "".join(
            f"{hashlib.sha256((output / name).read_bytes()).hexdigest()}  {name}\n" for name in names
        )
        record = json.loads((output / "provenance.json").read_text())
        assert record["commit"] == sha and record["version"] == VERSION
        assert record["publication"] == "blocked" and record["signed"] is False
    assert Path.cwd() == repo


def test_reject_unsafe_inputs(checkout, monkeypatch):
    from scripts import candidate

    sha, output = checkout
    monkeypatch.setattr(distribution, "archive", lambda *args: pytest.fail("unsafe inputs accepted"))
    for version, revision in [(VERSION, sha[:8]), (VERSION, "0" * 40), ("v1.0.0", sha), ("../x", sha)]:
        with pytest.raises(ValueError):
            candidate.prepare(output, version, revision)
    assert not output.exists()
    with pytest.raises(ValueError):
        candidate.prepare(Path("bundle"), VERSION, sha)
    output.mkdir()
    with pytest.raises(FileExistsError):
        candidate.prepare(output, VERSION, sha)


def test_source_revision_mismatch(checkout, monkeypatch):
    from scripts import candidate

    sha, output = checkout
    archive = distribution.archive

    def wrong_revision(path, version, revision):
        from zipfile import ZipFile

        archive(path, version, revision)
        with ZipFile(path / f"project-{version}.zip", "a") as source:
            source.comment = b"0" * 40

    monkeypatch.setattr(distribution, "archive", wrong_revision)
    monkeypatch.setattr(distribution, "build", lambda *a, **kw: pytest.fail("unreviewed build"))
    with pytest.raises(ValueError, match="source archive"):
        candidate.prepare(output, VERSION, sha)
