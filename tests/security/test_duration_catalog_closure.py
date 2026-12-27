"""The GitHub authority reads durations from the provider catalog and from
NOTHING ELSE. Pinned over the authority Lambda's import closure, so a revert
of the wrong file or a re-introduced AWS-reference read fails here rather than
in production.
"""

from __future__ import annotations

import ast
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
AUTHORITY_HANDLER = "src/app_github_authority.py"
RETIRED_SYMBOLS = (
    "AWS_REFERENCE_PREFIX",
    "GITHUB_ROLE_MAPPING_KEY",
    "DURATION_CATALOG_KEY",
    "github_role_mapping",
    "aws_account#",
)


def _first_party_imports(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("src."):
            found.add("/".join(node.module.split(".")[1:]) + ".py")
            found.add("/".join(node.module.split(".")[1:]) + "/__init__.py")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("src."):
                    found.add("/".join(alias.name.split(".")[1:]) + ".py")
    return found


def _closure(handler: str) -> dict[str, str]:
    """``{relative path: source}`` for every first-party module reachable from ``handler``."""
    frontier, seen = [handler], {}
    while frontier:
        rel = frontier.pop()
        if rel in seen:
            continue
        path = REPO_ROOT / rel if rel.startswith("src/") else REPO_ROOT / "src" / rel
        if not path.is_file():
            continue
        source = path.read_text()
        seen[rel] = source
        for candidate in _first_party_imports(ast.parse(source, filename=str(path))):
            frontier.append(candidate)
    return seen


def test_the_authority_closure_holds_no_retired_duration_symbol():
    closure = _closure(AUTHORITY_HANDLER)
    assert "github_jit/inputs.py" in closure or "src/github_jit/inputs.py" in closure, "walker did not reach the loader"
    offenders = {rel: sym for rel, src in closure.items() for sym in RETIRED_SYMBOLS if sym in src}
    assert not offenders, f"retired duration symbols reachable from the authority: {offenders}"


def test_the_authority_closure_reaches_the_catalog_prefix_and_the_core_resolver():
    closure = _closure(AUTHORITY_HANDLER)
    joined = "\n".join(closure.values())
    assert "DURATION_CATALOG_PREFIX" in joined
    assert any(rel.endswith("core/duration_catalog.py") for rel in closure), "core resolver not in the closure"
