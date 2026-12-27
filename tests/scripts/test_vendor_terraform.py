import json
from pathlib import Path

import pytest

from scripts.emit_ceiling_actions import derive_ceiling_actions


@pytest.mark.parametrize("provider", ["tencent", "alicloud"])
def test_terraform_ceiling_tracks_the_session_catalog(provider):
    root = Path(__file__).resolve().parents[2] / "infrastructure" / "vendors" / provider
    assert json.loads((root / "actions.json").read_text()) == derive_ceiling_actions(provider)
    code = (root / "main.tf").read_text()
    assert 'jsondecode(file("${path.module}/actions.json"))' in code
    assert "account_id == var.target_account_id" in code
