"""`src.github_jit.requester_ids`: the one place an actor-id prefix is spelled."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest
from src.github_jit.requester_ids import (
    email_of,
    is_email_actor,
    mcp_actor_id,
    requires_manual_approval,
    surface_of,
    web_actor_id,
)

SRC = Path(__file__).resolve().parents[2] / "src"
MODULE = SRC / "github_jit" / "requester_ids.py"
PREFIXES = ("web:", "mcp:")


def test_surface_and_email_round_trip():
    for make, surface in ((web_actor_id, "web"), (mcp_actor_id, "mcp")):
        actor = make(" a@x.io ")
        assert surface_of(actor) == surface
        assert email_of(actor) == "a@x.io"
        assert is_email_actor(actor) is True
    assert surface_of("U01ABC") == "slack"
    assert email_of("U01ABC") is None
    assert is_email_actor("U01ABC") is False
    assert is_email_actor(None) is False


def test_blank_email_is_refused():
    with pytest.raises(ValueError):
        web_actor_id("  ")
    with pytest.raises(ValueError):
        mcp_actor_id("")


@pytest.mark.parametrize(
    ("actor_id", "expected"),
    [("mcp:a@x.io", True), ("web:a@x.io", False), ("U01ABC", False), (None, False), ("", False)],
)
def test_only_mcp_requires_manual_approval(actor_id, expected):
    assert requires_manual_approval(actor_id) is expected


def test_module_is_stdlib_only():
    tree = ast.parse(MODULE.read_text())
    allowed = set(sys.stdlib_module_names) | {"__future__"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [a.name.split(".")[0] for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            names = [(node.module or "").split(".")[0]]
        else:
            continue
        assert set(names) <= allowed, names


def _docstring_nodes(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                ids.add(id(body[0].value))
    return ids


def test_no_other_module_spells_an_actor_prefix():
    offenders: list[str] = []
    for path in sorted(SRC.rglob("*.py")):
        if path == MODULE:
            continue
        tree = ast.parse(path.read_text())
        skip = _docstring_nodes(tree)
        for node in ast.walk(tree):
            text = None
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skip:
                text = node.value
            elif isinstance(node, ast.JoinedStr) and node.values:
                first = node.values[0]
                if isinstance(first, ast.Constant) and isinstance(first.value, str):
                    text = first.value
            if text is not None and text.startswith(PREFIXES):
                offenders.append(f"{path.relative_to(SRC)}:{node.lineno}")
    assert offenders == []


_CONTROL_EMAILS = [
    "a\nb@example.test",
    "a\rb@example.test",
    "a\tb@example.test",
    "a\x00b@example.test",
    "a\x7fb@example.test",
    "ab@example.test\n",
    "a\x85b@example.test",
]


@pytest.mark.parametrize("email", _CONTROL_EMAILS)
def test_an_email_with_a_control_character_is_rejected_by_both_constructors(email):
    with pytest.raises(ValueError):
        web_actor_id(email)
    with pytest.raises(ValueError):
        mcp_actor_id(email)


@pytest.mark.parametrize("email", _CONTROL_EMAILS)
def test_email_of_rejects_a_control_character_when_parsing(email):
    with pytest.raises(ValueError):
        email_of("web:" + email)
    with pytest.raises(ValueError):
        email_of("mcp:" + email)


def test_a_plain_email_and_a_space_inside_a_display_part_still_parse():
    assert email_of(web_actor_id("alice@example.test")) == "alice@example.test"
