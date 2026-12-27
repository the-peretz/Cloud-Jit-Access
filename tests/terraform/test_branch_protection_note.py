"""Public repository branch protection prerequisites."""
from pathlib import Path
import yaml


def test_documented_required_job_exists_and_is_read_only():
    root = Path(__file__).resolve().parents[2]
    workflow = yaml.safe_load((root / ".github/workflows/checks.yml").read_text())
    assert workflow["permissions"] == {"contents": "read"}
    assert "verify" in workflow["jobs"]
    assert "require the `verify` check" in (root / "docs/release.md").read_text()
