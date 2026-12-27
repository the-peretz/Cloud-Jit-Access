"""Import-closure walker for the lane-isolation tests.

Unlike ``tests.terraform._env_closure.import_closure`` it follows package ``__init__.py`` files (the module's
own and every parent's), ``from pkg import name`` where ``name`` is a submodule, and imports inside functions.
It is lane-specific so ``_env_closure`` stays untouched. Only ``src.*`` imports are followed.
"""

from __future__ import annotations

import ast
from pathlib import Path

SRC_DIR = Path(__file__).parents[2] / "src"


def _resolve(parts: list[str], root: Path) -> list[str]:
    """Rel paths for module ``parts``: the module file or package init, plus each parent package init."""
    found = []
    for i in range(1, len(parts) + 1):
        base = "/".join(parts[:i])
        if i == len(parts) and (root / f"{base}.py").is_file():
            found.append(f"{base}.py")
        elif (root / base / "__init__.py").is_file():
            found.append(f"{base}/__init__.py")
    return found


def _imports(tree: ast.AST, root: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.split(".")[0] == "src":
            parts = node.module.split(".")[1:]
            found.update(_resolve(parts, root))
            for alias in node.names:
                found.update(_resolve([*parts, alias.name], root) if (root / "/".join(parts)).is_dir() else [])
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] == "src":
                    found.update(_resolve(alias.name.split(".")[1:], root))
    return found


def lane_import_closure(entry_rel: str, *, root: Path = SRC_DIR) -> set[str]:
    frontier = [entry_rel]
    closure: set[str] = set()
    while frontier:
        rel = frontier.pop()
        if rel in closure or not (root / rel).is_file():
            continue
        closure.add(rel)
        tree = ast.parse((root / rel).read_text(), filename=rel)
        frontier.extend(c for c in _imports(tree, root) if c not in closure)
    return closure
