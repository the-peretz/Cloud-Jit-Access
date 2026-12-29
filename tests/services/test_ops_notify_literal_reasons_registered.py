"""Every ``reason=`` string literal passed to an operator notifier anywhere in src/ is a registered key.

An unregistered reason raises ValueError inside the notifier; callers that swallow it (and write a dedupe mark
first) then go silent forever. This scans all of src/, not one feature.
"""

import ast
from pathlib import Path

from src.services.ops_notify import OPERATOR_MESSAGES

SRC = Path(__file__).parents[2] / "src"
NOTIFIERS = {"notify_operators", "notify_operators_delivery", "notify_reconciliation_operators"}


def _name(call: ast.Call) -> str:
    f = call.func
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""


def _literal_reasons() -> list[tuple[str, str]]:
    found = []
    for path in SRC.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Call) and _name(node) in NOTIFIERS:
                for kw in node.keywords:
                    if kw.arg == "reason" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        found.append((str(path.relative_to(SRC)), kw.value.value))
    return found


def test_the_scan_sees_the_known_call_sites():
    assert ("app_revoke.py", "scheduled_expiry_status_write_failed") in _literal_reasons()


def test_every_literal_reason_is_registered():
    missing = [(p, r) for p, r in _literal_reasons() if r not in OPERATOR_MESSAGES]
    assert not missing, missing
