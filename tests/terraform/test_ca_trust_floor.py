"""Nothing may let a build trust the compromised `emSign ECC Root CA - G3` again.

GHSA-6q48-6c7w-9gw2: certifi < 2026.10.19 ships that root (2026.10.18 dropped
every emSign root, 2026.10.19 restored the unaffected ones).
GHSA-hq85-5cpj-mr62: uv < 0.13.4 trusts it in its vendored bundle.

The build checks the base image pip trust bundle before resolving wheels.
Keep the certifi floor for application traffic and check any future CI uv setup.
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


def test_dockerfile_checks_the_installer_before_contacting_the_package_index():
    text = DOCKERFILE.read_text()
    assert "astral-sh/uv" not in text
    assert text.index("from pip._vendor import certifi") < text.index("python -m pip install")
    assert "certifi.__version__" in text and " < (2026, 10, 19)" in text
    assert text.index("python -m pip check") < text.index("python -m pip uninstall")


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
    assert re.search(r"python -m pip install [^\n]+&& python -m pip uninstall -y setuptools pip", dockerfile)
