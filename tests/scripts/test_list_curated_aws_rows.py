"""scripts/list_curated_aws_rows.py -- read-only list of admin-curated aws rows."""

import json
from unittest.mock import patch

from scripts import list_curated_aws_rows as script

READ_ONLY = {"name": "ReadOnlyAccess", "time_limited": True, "duration_hours": 4}
ADMIN = {"name": "DevAdminAccess", "time_limited": True, "duration_hours": 12}


def _rows():
    return [
        {
            "account_id": "222",
            "account_name": "Secret Name",
            "roles_managed_by_sync": False,
            "available_roles": [ADMIN],
        },
        {"account_id": "111", "roles_managed_by_sync": True, "available_roles": [ADMIN]},
        {"account_id": "333", "available_roles": [ADMIN]},
        {
            "account_id": "444",
            "roles_managed_by_sync": False,
            "available_roles": [],
            "available_roles_stash": [READ_ONLY, ADMIN],
            "sandbox_pool": False,
            "pool_checked": False,
        },
    ]


def test_only_rows_with_managed_false_are_curated():
    assert [row["account_id"] for row in script.curated_rows(_rows())] == ["222", "444"]


def test_main_prints_sorted_rows_then_the_count_and_never_the_account_name(capsys):
    with patch.object(script, "scan_provider_rows", return_value=_rows()) as scan:
        assert script.main() == 0
    scan.assert_called_once_with("aws")
    out = capsys.readouterr().out
    assert "Secret Name" not in out
    lines = [json.loads(line) for line in out.splitlines()]
    assert lines[0]["account_id"] == "222"
    assert lines[0]["roles"] == ["DevAdminAccess"]
    assert lines[1] == {
        "account_id": "444",
        "roles": [],
        "stashed_roles": ["DevAdminAccess", "ReadOnlyAccess"],
        "sandbox_pool": False,
        "pool_checked": False,
    }
    assert lines[-1] == {"curated_rows": 2}


def test_main_with_no_curated_rows_reports_zero(capsys):
    with patch.object(script, "scan_provider_rows", return_value=[{"account_id": "1"}]):
        assert script.main() == 0
    assert json.loads(capsys.readouterr().out) == {"curated_rows": 0}
