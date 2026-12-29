"""Prepare an unsigned local release candidate from the reviewed HEAD."""

import argparse
import hashlib
import json
import re
from contextlib import chdir
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from scripts import distribution
from scripts.version import semver


def checksum(path):
    with path.open("rb") as stream:
        return f"{hashlib.file_digest(stream, 'sha256').hexdigest()}  {path.name}\n"


def prepare(output, version, sha):
    stable, _, number = version.partition("-rc.")
    if not re.fullmatch("[1-9][0-9]*", number) or semver(stable) == (0, 0, 0):
        raise ValueError("Expected vMAJOR.MINOR.PATCH-rc.N")
    if not re.fullmatch("[0-9a-f]{40}", sha) or sha != distribution.run("git", "rev-parse", "HEAD"):
        raise ValueError("Provide the full reviewed HEAD SHA")
    root = Path(distribution.run("git", "rev-parse", "--show-toplevel")).resolve()
    output = output.absolute()
    if Path.cwd() != root or output.resolve().is_relative_to(root):
        raise ValueError("Run from the repository root with a new output directory outside it")
    if any(char in str(output) for char in ',\r\n"'):
        raise ValueError("Unsupported Docker export path")
    output.mkdir(mode=0o700)
    distribution.archive(output, version, sha)
    source = output / f"project-{version}.zip"
    with TemporaryDirectory() as temp, ZipFile(source) as archive:
        if archive.comment != sha.encode() or f"{source.stem}/Dockerfile" not in archive.namelist():
            raise ValueError("Invalid candidate source archive")
        archive.extractall(temp)
        with chdir(Path(temp) / source.stem):
            distribution.build(output, sha, export_only=True)

    config = output / "config"
    image = output / "image.tar"
    sbom = output / "sbom.spdx.json"
    digest = distribution.image_config(image, sha)
    if digest != config.read_text():
        raise ValueError("Saved image config digest mismatch")
    document = json.loads(sbom.read_bytes())
    if (
        not isinstance(document, dict)
        or document.get("spdxVersion") not in ("SPDX-2.2", "SPDX-2.3")
        or document.get("SPDXID") != "SPDXRef-DOCUMENT"
        or not isinstance(document.get("packages"), list)
        or not document["packages"]
        or not all(
            isinstance(package, dict)
            and all(isinstance(package.get(key), str) and package[key].strip() for key in ("name", "SPDXID"))
            for package in document["packages"]
        )
    ):
        raise ValueError("Invalid SPDX inventory")
    provenance = output / "provenance.json"
    record = {
        "version": version,
        "commit": sha,
        "platform": "linux/amd64",
        "image_config": digest,
        "trivy_high_critical": "passed",
        "signed": False,
        "publication": "blocked",
    }
    provenance.write_text(json.dumps(record, indent=2) + "\n")
    sums = "".join(map(checksum, (source, config, image, sbom, provenance)))
    (output / "SHA256SUMS").write_text(sums)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    prepare(args.output, args.version, args.sha)
    print(f"Unsigned local candidate in {args.output}. Stable publication blocked.")


if __name__ == "__main__":
    main()
