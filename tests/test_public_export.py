"""Distribution checks that need no cloud credentials."""
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class PublicExport(unittest.TestCase):
    def test_entrypoints(self):
        for name in (
            "src/app.py", "src/app_github_authority.py", "src/app_lane_gcp.py",
            "src/app_lane_oci.py", "web/src/App.tsx", "infrastructure/terraform/main.tf",
        ):
            path = ROOT / name
            self.assertTrue(path.is_file() and not path.is_symlink(), name)

    def test_no_deployment_data(self):
        paths = subprocess.check_output(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            cwd=ROOT,
        ).decode().split("\0")
        for name in paths:
            base = Path(name).name
            self.assertFalse(
                base.endswith((".plan", ".tfplan", ".tfvars", ".tfvars.json", ".pem", ".key"))
                or ".tfstate" in base or base == "backend.hcl"
                or (base.startswith(".env") and base != ".env.example"), name,
            )
