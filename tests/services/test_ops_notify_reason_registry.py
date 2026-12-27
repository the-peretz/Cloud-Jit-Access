"""Every ops alert reason the sandbox code can send is registered (ruling 15; gap review B m8).

``notify_operators`` raises ``ValueError`` for a reason it has no message for. A notifier that swallows the
exception (notices does) turns an unregistered reason into an alert that is never delivered, and in the notice
case into one that is retried forever. The per-feature tests each hard-code their own tuple of reasons, so
nothing else would notice a new literal that was never registered: this scans the source instead.
"""

import ast
from pathlib import Path

import pytest

from src.services.ops_notify import OPERATOR_MESSAGES

SRC = Path(__file__).parents[2] / "src"

#: Callees that take an alert reason as a positional string argument (the index is only a documentation aid:
#: ANY ``sandbox_*`` string literal passed to one of these counts).
_ALERT_CALLEES = ("alert", "_ops", "notify", "refuse")


def _callee_name(call: ast.Call) -> str:
    function = call.func
    if isinstance(function, ast.Attribute):
        return function.attr
    return function.id if isinstance(function, ast.Name) else ""


def reasons_used(source: str) -> set[str]:
    """The ``sandbox_*`` alert reasons a module passes to a notifier: a ``reason=`` keyword, a string literal
    argument of an alert-shaped callee, or a ``reason`` parameter default."""
    found: set[str] = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call):
            for keyword in node.keywords:
                if keyword.arg == "reason" and isinstance(keyword.value, ast.Constant):
                    found.add(keyword.value.value)
            if any(marker in _callee_name(node) for marker in _ALERT_CALLEES):
                found.update(
                    argument.value
                    for argument in node.args
                    if isinstance(argument, ast.Constant)
                    and isinstance(argument.value, str)
                    and argument.value.startswith("sandbox_")
                )
        elif isinstance(node, ast.FunctionDef):
            positional = node.args.args[len(node.args.args) - len(node.args.defaults) :]
            pairs = [
                *zip(positional, node.args.defaults, strict=True),
                *zip(node.args.kwonlyargs, node.args.kw_defaults, strict=True),
            ]
            for parameter, default in pairs:
                if parameter.arg == "reason" and isinstance(default, ast.Constant):
                    found.add(default.value)
    return {reason for reason in found if isinstance(reason, str) and reason.startswith("sandbox_")}


def test_the_scan_finds_each_way_a_reason_is_passed():
    source = (
        "notify_operators(client, reason='sandbox_a', detail='x')\n"
        "_alert(client, 'sandbox_b', 'x')\n"
        "_alert_once_an_hour(client, lid, 'kind', 'sandbox_c', 'x', now)\n"
        "def _refuse(client, *, reason='sandbox_d'): pass\n"
        "store.claim('sandbox_not_a_reason_it_is_a_call_to_something_else')\n"
    )

    assert reasons_used(source) == {"sandbox_a", "sandbox_b", "sandbox_c", "sandbox_d"}


def test_an_unregistered_reason_would_fail_the_check():
    assert reasons_used("_ops(client, 'sandbox_made_up', 'x')") - set(OPERATOR_MESSAGES) == {"sandbox_made_up"}


def test_every_reason_used_in_the_source_is_registered():
    used: dict[str, set[str]] = {}
    for path in sorted(SRC.rglob("*.py")):
        for reason in reasons_used(path.read_text()):
            used.setdefault(reason, set()).add(str(path.relative_to(SRC)))

    assert len(used) >= 12, f"the scan went blind: only {sorted(used)}"
    unregistered = {reason: sorted(files) for reason, files in used.items() if reason not in OPERATOR_MESSAGES}
    assert not unregistered, f"alert reasons with no OPERATOR_MESSAGES entry: {unregistered}"


@pytest.mark.parametrize("reason", sorted(reason for reason in OPERATOR_MESSAGES if reason.startswith("sandbox_")))
def test_a_sandbox_channel_line_names_no_person(reason):
    assert "@" not in OPERATOR_MESSAGES[reason]
