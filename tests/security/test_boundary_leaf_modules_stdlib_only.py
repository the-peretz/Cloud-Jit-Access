"""The boundary env pin skips these two leaf modules (tests/terraform/test_trusted_authority.py EXCLUDED).

That exclusion is only sound while they stay stdlib-only and never read configuration: a later
``os.environ[...]`` would not be set on the function by terraform and would fail every web request.
"""

from __future__ import annotations

import ast
import pathlib
import sys

import pytest

from src.security import log_token_guard, web_request

MODULES = [web_request, log_token_guard]
FORBIDDEN_NAMES = {"environ", "getenv", "getenvb"}


def _check_stdlib_only(source: str) -> list[str]:
    """Return the problems found in ``source``: non-stdlib/relative imports and env reads."""
    problems: list[str] = []
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] not in sys.stdlib_module_names:
                    problems.append(f"import {alias.name}")
        elif isinstance(node, ast.ImportFrom):
            if node.level != 0:
                problems.append("relative import")
            elif (node.module or "").split(".")[0] not in sys.stdlib_module_names:
                problems.append(f"from {node.module} import")
            problems.extend(f"imports {a.name}" for a in node.names if a.name in FORBIDDEN_NAMES)
        elif isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_NAMES:
            problems.append(f"attribute {node.attr}")
        elif isinstance(node, ast.Name) and node.id in FORBIDDEN_NAMES:
            problems.append(f"name {node.id}")
    return problems


@pytest.mark.parametrize("module", MODULES, ids=lambda m: m.__name__)
def test_the_module_is_stdlib_only_and_reads_no_environment(module):
    source = pathlib.Path(module.__file__).read_text()
    assert "import" in source
    assert _check_stdlib_only(source) == []


@pytest.mark.parametrize(
    "snippet",
    [
        "import boto3",
        "from src.core import flags",
        "from . import sibling",
        "import os\nos.environ['X']",
        "from os import environ",
        "import os\nos.getenv('X')",
        "def f():\n    import requests",
    ],
)
def test_the_pin_catches_each_violation(snippet):
    assert _check_stdlib_only(snippet) != []
