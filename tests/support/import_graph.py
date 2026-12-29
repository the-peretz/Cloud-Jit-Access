"""A module-level import graph over a source tree, for cycle detection.

Nodes are dotted modules (``pkg/__init__.py`` is node ``pkg``). Edges come from
``ast.Import``, ``ast.ImportFrom`` and the string forms
``importlib.import_module("x")`` / ``__import__("x")`` anywhere in the tree, so
function-local imports count. There are NO implicit parent-package edges
(importing ``pkg.a`` does not add an edge to ``pkg``). Relative imports are
refused loudly: ``src/`` has none, and a silent skip would hide an edge.

A whole-module import (``import x``, ``from pkg import submodule``) records the
name ``"*module*"``; ``from x import y`` where ``y`` is not a module records
``y`` on the edge to ``x``.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import NamedTuple

MODULE = "*module*"
_STRING_FORM_IMPORTERS = frozenset({"import_module", "__import__"})
_FUNCTION_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)


class Edge(NamedTuple):
    line: int
    lazy: bool
    names: tuple[str, ...]


Graph = dict[str, dict[str, list[Edge]]]


def _module_name(root: Path, path: Path) -> str:
    parts = list(path.relative_to(root).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _is_string_form_importer(func: ast.expr) -> bool:
    if isinstance(func, ast.Attribute):
        return func.attr in _STRING_FORM_IMPORTERS
    return isinstance(func, ast.Name) and func.id in _STRING_FORM_IMPORTERS


def _walk(node: ast.AST, lazy: bool):
    """Yield (node, lazy) for every node; lazy = inside a function body."""
    yield node, lazy
    inner = lazy or isinstance(node, _FUNCTION_NODES)
    for child in ast.iter_child_nodes(node):
        yield from _walk(child, inner)


def build_graph(root: Path, package: str) -> Graph:
    """Map each module under ``root/<package>`` to its imported modules.

    Only targets that are modules of the same tree become edges.
    """
    root = Path(root)
    files = sorted((root / package).rglob("*.py"))
    modules = {_module_name(root, f): f for f in files}
    graph: Graph = {name: {} for name in modules}

    for name, path in modules.items():
        tree = ast.parse(path.read_text(), filename=str(path))

        def add(target: str, line: int, lazy: bool, names: tuple[str, ...]) -> None:
            if target in modules:
                graph[name].setdefault(target, []).append(Edge(line, lazy, names))

        for node, lazy in _walk(tree, False):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    add(alias.name, node.lineno, lazy, (MODULE,))
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    raise ValueError(f"relative import is not supported: {path}:{node.lineno}")
                base = node.module or ""
                plain: list[str] = []
                for alias in node.names:
                    sub = f"{base}.{alias.name}"
                    if alias.name != "*" and sub in modules:
                        add(sub, node.lineno, lazy, (MODULE,))
                    else:
                        plain.append(alias.name)
                if plain:
                    add(base, node.lineno, lazy, tuple(plain))
            elif (
                isinstance(node, ast.Call)
                and _is_string_form_importer(node.func)
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                add(node.args[0].value, node.lineno, lazy, (MODULE,))
    return graph


def cyclic_components(graph: Graph) -> list[frozenset[str]]:
    """Tarjan SCCs of size > 1, or a single node with a self-edge (iterative)."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    result: list[frozenset[str]] = []
    counter = 0

    for start in graph:
        if start in index:
            continue
        work = [(start, iter(graph.get(start, {})))]
        index[start] = low[start] = counter
        counter += 1
        stack.append(start)
        on_stack.add(start)
        while work:
            node, it = work[-1]
            advanced = False
            for succ in it:
                if succ not in index:
                    index[succ] = low[succ] = counter
                    counter += 1
                    stack.append(succ)
                    on_stack.add(succ)
                    work.append((succ, iter(graph.get(succ, {}))))
                    advanced = True
                    break
                if succ in on_stack:
                    low[node] = min(low[node], index[succ])
            if advanced:
                continue
            work.pop()
            if work:
                parent = work[-1][0]
                low[parent] = min(low[parent], low[node])
            if low[node] == index[node]:
                comp = set()
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    comp.add(member)
                    if member == node:
                        break
                if len(comp) > 1 or node in graph.get(node, {}):
                    result.append(frozenset(comp))
    return result
