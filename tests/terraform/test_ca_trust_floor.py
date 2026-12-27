"""Nothing may let a build trust the compromised `emSign ECC Root CA - G3` again.

GHSA-6q48-6c7w-9gw2: certifi < 2026.10.19 ships that root (2026.10.18 dropped
every emSign root, 2026.10.19 restored the unaffected ones).
GHSA-hq85-5cpj-mr62: uv < 0.13.4 trusts it in its vendored bundle.

Production was clean only because every build happened to resolve a fresh
certifi and download a fresh uv. Neither was pinned, so a stale cache or an
old tag would have shipped the root silently. These tests make the floor
explicit: a floor (not an exact pin) for certifi so the bundle keeps getting
new roots and revocations, and a fixed uv for the Dockerfile and for CI.
"""

import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).parents[2]
REQUIREMENTS = REPO_ROOT / "requirements.txt"
DOCKERFILE = REPO_ROOT / "Dockerfile"
WORKFLOWS = sorted((REPO_ROOT / ".github" / "workflows").glob("*.y*ml"))

CERTIFI_FLOOR = (2026, 10, 19)
UV_FLOOR = (0, 13, 4)


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in text.split("."))


def test_requirements_floor_certifi_above_the_emsign_g3_advisory():
    floors = []
    for line in REQUIREMENTS.read_text().splitlines():
        match = re.match(r"^certifi\s*(>=|==|~=)\s*([0-9][0-9.]*)\s*(?:#.*)?$", line.strip())
        if match:
            floors.append(_version(match.group(2)))

    assert floors, "requirements.txt must name certifi explicitly; it is only a transitive dependency otherwise"
    assert all(floor >= CERTIFI_FLOOR for floor in floors), (
        f"certifi floor {floors} must be >= {CERTIFI_FLOOR} (GHSA-6q48-6c7w-9gw2)"
    )


def test_dockerfile_installs_a_fixed_uv_above_the_emsign_g3_advisory():
    sources = re.findall(r"^COPY\s+--from=(ghcr\.io/astral-sh/uv\S*)\s", DOCKERFILE.read_text(), flags=re.MULTILINE)

    assert len(sources) == 1, f"expected exactly one uv COPY --from in the Dockerfile, found {sources!r}"
    match = re.fullmatch(r"ghcr\.io/astral-sh/uv:(\d+\.\d+\.\d+)(@sha256:[0-9a-f]{64})?", sources[0])
    assert match, f"uv must be a fixed X.Y.Z tag (not `latest` or a floating tag): {sources[0]!r}"
    assert _version(match.group(1)) >= UV_FLOOR, f"uv {match.group(1)} < {UV_FLOOR} (GHSA-hq85-5cpj-mr62)"
    assert match.group(2), f"pin the digest as well as the tag, a tag can be moved: {sources[0]!r}"


def test_every_setup_uv_step_pins_a_uv_above_the_emsign_g3_advisory():
    checked = 0
    for workflow in WORKFLOWS:
        parsed = yaml.safe_load(workflow.read_text())
        for job_name, job in (parsed.get("jobs") or {}).items():
            for step in job.get("steps", []):
                if not str(step.get("uses", "")).startswith("astral-sh/setup-uv@"):
                    continue
                checked += 1
                where = f"{workflow.name}:{job_name}"
                version = str((step.get("with") or {}).get("version", ""))
                assert re.fullmatch(r"\d+\.\d+\.\d+", version), (
                    f"{where}: setup-uv must pin `version` to an exact uv, got {version!r}"
                )
                assert _version(version) >= UV_FLOOR, f"{where}: uv {version} < {UV_FLOOR} (GHSA-hq85-5cpj-mr62)"

    if not checked:
        assert "python -m pip install" in (Path(__file__).resolve().parents[2] / ".github/workflows/checks.yml").read_text()


def test_lambda_image_patches_amazon_linux_and_removes_vendored_build_tools():
    dockerfile = DOCKERFILE.read_text().replace("\\\n", " ")
    assert "FROM public.ecr.aws/lambda/python:3.15\n" in dockerfile
    assert re.search(r"^RUN dnf --releasever=latest upgrade -y\s+&& dnf clean all", dockerfile, re.MULTILINE)
    assert re.search(r"uv pip install [^\n]+&& uv pip uninstall --system setuptools pip", dockerfile)
