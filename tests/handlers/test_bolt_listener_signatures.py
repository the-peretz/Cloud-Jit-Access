"""Every Bolt-registered listener must have a signature Bolt can call.

This asserts the property structurally, over whatever is registered in
src/app.py, so a listener added later cannot reintroduce it.
"""

import ast
import inspect
import pathlib

from slack_bolt.kwargs_injection.args import Args

INJECTABLE = set(inspect.signature(Args.__init__).parameters) - {"self"}
ROOT = pathlib.Path(__file__).resolve().parents[2]


def _registered_listener_names() -> set[str]:
    """Names passed to an ``app.<decorator>(...)(handler)`` call in app.py."""
    tree = ast.parse((ROOT / "src" / "app.py").read_text())
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Call):
            for arg in node.args:
                if isinstance(arg, ast.Name):
                    names.add(arg.id)
    return names


def test_every_registered_listener_has_a_bolt_callable_signature():
    registered = _registered_listener_names()
    assert registered, "found no listeners -- the AST walk broke, not a pass"

    offenders = []
    for path in (ROOT / "src" / "handlers").glob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef) or node.name not in registered:
                continue
            if node.args.kwarg:  # **kwargs absorbs anything Bolt injects
                continue
            bad = [a.arg for a in node.args.args if a.arg not in INJECTABLE]
            if bad:
                offenders.append(f"{path.name}:{node.lineno} {node.name} takes {bad}")

    assert not offenders, (
        "Bolt will refuse to invoke these listeners and the interaction will "
        "silently do nothing:\n  " + "\n  ".join(offenders)
    )
