"""Core never imports the work queue module (ruling R5-1).

``work.py`` reads the queue env and is the producer; entrypoints that are not producers
(slack_boundary, grant_worker, agent_vend) must not reach it. ``leases`` is imported by the api
today and by Task 5a's code later, so an edge from ``leases`` to ``work`` would silently pull
``work.py`` into those closures. The AST walk covers module-level AND function-local imports, in both
``import`` and ``from`` shapes, because the closure pins walk the whole tree too.
"""

import ast
from pathlib import Path

LEASES = Path(__file__).resolve().parents[3] / "src" / "core" / "sandbox" / "leases.py"
WORK = "src.core.sandbox.work"


def _imported_modules(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            found.add(module)
            found |= {f"{module}.{alias.name}" for alias in node.names}
    return found


def test_leases_does_not_import_work_anywhere():
    imported = _imported_modules(ast.parse(LEASES.read_text()))

    assert WORK not in imported
    assert not any(name == WORK or name.startswith(WORK + ".") for name in imported)


def test_the_detector_sees_a_function_local_import_in_both_shapes():
    for source in (
        "def f():\n    from src.core.sandbox import work\n",
        "def f():\n    import src.core.sandbox.work\n",
        "from src.core.sandbox.work import enqueue\n",
    ):
        imported = _imported_modules(ast.parse(source))
        assert any(name == WORK or name.startswith(WORK + ".") for name in imported), source
