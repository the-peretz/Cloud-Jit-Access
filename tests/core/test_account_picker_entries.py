import ast
from pathlib import Path
import sys

import pytest

from src.core.account_picker import (
    AccountOptionValidationError,
    build_account_option,
    classify_rows,
)

MODULE_PATH = Path(__file__).resolve().parents[2] / "src" / "core" / "account_picker.py"
ALLOWED_SRC_IMPORTS = {"src.services.revocation", "src.services.notifications"}
FORBIDDEN_ROOTS = {"os", "importlib", "boto3"}
FORBIDDEN_ATTRIBUTES = {"environ", "getenv"}


def _account(account_id="111111111111", name="Prod", provider="aws", roles=None):
    if roles is None:
        roles = [{"name": "ReadAccess", "time_limited": True, "duration_hours": 4}]
    return {
        "cloud_provider": provider,
        "account_id": account_id,
        "account_name": name,
        "available_roles": roles,
    }


def test_build_account_option_rejects_untrimmed_id_and_overlong_label():
    with pytest.raises(AccountOptionValidationError) as untrimmed:
        build_account_option(_account(account_id=" 111 "), "aws")
    assert untrimmed.value.code == "invalid_account_id"

    with pytest.raises(AccountOptionValidationError) as overlong:
        build_account_option(_account(name="x" * 200), "aws")
    assert overlong.value.code == "account_label_too_long"


def test_build_account_option_returns_slack_option_shape():
    option = build_account_option(_account(name="Prod"), "aws")
    assert option == {
        "text": {"type": "plain_text", "text": "Prod (111111111111)"},
        "value": "111111111111",
    }


def test_classify_sorts_by_casefolded_name_then_id():
    rows = [
        _account(account_id="3", name="beta"),
        _account(account_id="2", name="Alpha"),
        _account(account_id="1", name="alpha"),
    ]
    result = classify_rows(rows, "aws")
    assert [(entry.name, entry.account_id) for entry in result.entries] == [
        ("alpha", "1"),
        ("Alpha", "2"),
        ("beta", "3"),
    ]


def test_missing_roles_are_excluded_and_counted():
    rows = [
        _account(account_id="1"),
        _account(account_id="2", roles=[]),
        {**_account(account_id="3"), "available_roles": None},
    ]
    result = classify_rows(rows, "aws")
    assert [entry.account_id for entry in result.entries] == ["1"]
    assert result.excluded == {"missing_roles": 2}


def test_permanent_role_sets_the_marker_and_does_not_exclude():
    roles = [
        {"name": "ReadAccess", "time_limited": True, "duration_hours": 4},
        {"name": "Admin", "time_limited": False},
    ]
    result = classify_rows([_account(account_id="1", roles=roles)], "aws")
    assert len(result.entries) == 1
    # Mixed catalog: the account stays offered (only its permanent role is refused), so no marker.
    assert result.entries[0].permanent is False
    assert result.excluded == {}

    only_permanent = classify_rows([_account(account_id="3", roles=[{"name": "Admin", "time_limited": False}])], "aws")
    assert only_permanent.entries[0].permanent is True

    timed = classify_rows([_account(account_id="2")], "aws")
    assert timed.entries[0].permanent is False


def test_provider_mismatch_row_is_excluded():
    result = classify_rows([_account(provider="alicloud")], "aws")
    assert result.entries == []
    assert result.excluded == {"provider_mismatch": 1}


def test_table_rows_counts_every_input_row():
    rows = [_account(account_id="1"), _account(account_id="2", roles=[]), _account(provider="alicloud")]
    result = classify_rows(iter(rows), "aws")
    assert result.table_rows == 3
    assert len(result.entries) == 1
    assert sum(result.excluded.values()) == 2


def _lean_violations(tree):
    stdlib = set(sys.stdlib_module_names)
    violations = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            modules = [node.module or ""]
        elif isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_ATTRIBUTES:
            violations.append(f".{node.attr}")
            continue
        else:
            continue
        for module in modules:
            root = module.split(".")[0]
            if root in FORBIDDEN_ROOTS or not (module in ALLOWED_SRC_IMPORTS or root in stdlib):
                violations.append(module)
    return violations


def test_module_imports_only_the_allowed_closure():
    tree = ast.parse(MODULE_PATH.read_text(), filename=str(MODULE_PATH))
    assert _lean_violations(tree) == []


@pytest.mark.parametrize(
    "source",
    [
        "import os",
        "import os.path",
        "from os import getenv",
        "from os.path import join",
        "import importlib",
        "from importlib import import_module",
        "import boto3",
        "from boto3.dynamodb import conditions",
        "x = os.getenv('A')",
        "x = os.environ",
    ],
)
def test_lean_check_flags_forbidden_forms(source):
    assert _lean_violations(ast.parse(source)) != []


def test_over_long_name_with_valid_roles_is_excluded_as_label_too_long():
    result = classify_rows([_account(account_id="1", name="x" * 200)], "aws")
    assert result.entries == []
    assert result.excluded == {"account_label_too_long": 1}


def test_classify_ignores_the_permanent_role_flag(monkeypatch):
    monkeypatch.setenv("FLAG_GRANTS_REFUSE_PERMANENT_ROLES", "true")
    roles = [{"name": "Admin", "time_limited": False}]
    result = classify_rows([_account(account_id="1", roles=roles)], "aws")
    assert [(entry.account_id, entry.permanent) for entry in result.entries] == [("1", True)]
    assert result.excluded == {}


def test_sort_uses_casefold_not_lower():
    # lower("Straße") sorts after lower("strasse"); casefold makes both "strasse" and orders by id.
    rows = [_account(account_id="2", name="strasse"), _account(account_id="1", name="Straße")]
    result = classify_rows(rows, "aws")
    assert [(entry.name, entry.account_id) for entry in result.entries] == [
        ("Straße", "1"),
        ("strasse", "2"),
    ]
