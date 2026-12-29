"""CI must be able to reproduce the local toolchain from the repository alone.

`ruff.toml` lived untracked in one developer's checkout for months while
MEMORY.md recorded that it is STRICTER than the tree -- so "ruff passes
locally" and "ruff passes in CI" were different claims about different
configs. `moto` is imported by 60+ test modules and pinned by nothing.
Both are fixed here and pinned by this module.
"""

from pathlib import Path

REPO_ROOT = Path(__file__).parents[2]
RUFF_TOML = REPO_ROOT / "ruff.toml"
DEV_REQUIREMENTS = REPO_ROOT / "requirements-dev.txt"


def test_ruff_config_is_in_the_repository():
    assert RUFF_TOML.is_file(), "ruff.toml must be committed, not left untracked"


def test_ruff_config_pins_the_interpreter_and_line_length():
    text = RUFF_TOML.read_text()

    assert 'target-version = "py311"' in text
    assert "line-length = 120" in text


def test_ruff_config_excludes_the_worktrees_and_the_web_bundle():
    """A `ruff check .` from the repo root must not descend into a sibling
    agent's worktree: .worktrees/ holds full checkouts of other branches, and
    linting them makes this repo's gate depend on unrelated in-flight work."""
    text = RUFF_TOML.read_text()

    for excluded in ('"web"', '"dist"', '".worktrees"'):
        assert excluded in text, excluded


def test_dev_requirements_pin_every_tool_the_suite_imports():
    """Exact pins, not ranges. A test suite whose behavior depends on which
    moto shipped that morning is a suite that fails for reasons no commit
    explains."""
    text = DEV_REQUIREMENTS.read_text()

    for pin in ("moto==5.2.7", "pytest==9.2.0", "ruff==0.17.8"):
        assert pin in text, pin


def test_dev_requirements_pin_httpx_and_pre_commit():
    """httpx is not reachable from requirements.txt's pinned closure --
    fastapi/starlette only pull it in as an optional extra, and mcp needs
    httpx2, a different package -- yet 39+ test modules build a
    starlette.testclient.TestClient, which imports httpx directly. pre-commit
    runs the org's .pre-commit-config.yaml and must be reproducible too."""
    text = DEV_REQUIREMENTS.read_text()

    for pin in ("httpx==0.29.0", "pre-commit==4.7.0"):
        assert pin in text, pin


def test_cryptography_pin_satisfies_installed_alibaba_sdk():
    from importlib.metadata import requires, version

    from packaging.requirements import Requirement
    from packaging.utils import canonicalize_name

    installed = version("cryptography")
    assert f"cryptography=={installed}" in (REPO_ROOT / "requirements.txt").read_text().splitlines()
    rules = [Requirement(line) for line in requires("alibabacloud-tea-openapi") or ()]
    active = [
        rule
        for rule in rules
        if canonicalize_name(rule.name) == "cryptography" and (rule.marker is None or rule.marker.evaluate())
    ]
    assert active, "Review the cryptography pin if the Alibaba SDK removes its requirement"
    for rule in active:
        assert rule.specifier and installed in rule.specifier, f"cryptography {installed} must satisfy {rule}"


def test_web_build_uses_typescript_7():
    import json

    package = json.loads((REPO_ROOT / "web/package.json").read_text())
    assert package["devDependencies"]["typescript"].startswith("7.")
    assert package["scripts"]["build"].startswith("tsc -b && ")
