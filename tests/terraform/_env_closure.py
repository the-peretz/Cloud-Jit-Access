"""AST enumeration of what a Lambda entrypoint's import closure READS.

PROMOTED VERBATIM from tests/terraform/test_github_jit_deploy.py (Task 24 of
the GitHub JIT build), with two hard-coded values turned into parameters.
That module keeps working through this module; nothing about the derivation
changed, only where it lives, because a second copy would drift.

THE CLOSURE AND THE SCAN BOUNDARY ARE DIFFERENT SETS, and conflating them is
the trap this module exists to prevent. The closure reaches src/config.py,
whose _get_ssm_secret performs a no-default os.environ.get on a
parameter-name variable and whose callers pass SSM_SLACK_BOT_TOKEN. Scanning
it whole would demand the Slack signing secret on functions that hold no
Slack credential at all -- telling every future reviewer something false and
inviting a matching IAM grant to "fix" the test. So the caller passes the
prefixes whose environment reads are genuinely that entrypoint's own.
"""

from __future__ import annotations

import ast
from functools import lru_cache
from pathlib import Path

REPO_ROOT = Path(__file__).parents[2]
SRC_DIR = REPO_ROOT / "src"


def first_party_imports(tree: ast.AST) -> set[str]:
    """Every ``src/``-relative module path this tree imports.

    Both ``ImportFrom`` shapes plus ``Import``, and the WHOLE tree rather
    than module level only -- several handlers do almost all of their
    importing inside functions, so a module-level-only walk finds nearly
    nothing.
    """
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("src."):
            parts = node.module.split(".")[1:]
            for alias in node.names:
                found.add("/".join([*parts, alias.name]) + ".py")
            found.add("/".join(parts) + ".py")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("src."):
                    found.add("/".join(alias.name.split(".")[1:]) + ".py")
    return found


@lru_cache(maxsize=512)
def _module_imports(source: str) -> frozenset[str]:
    """Reuse immutable import lists when several handlers share a module."""
    return frozenset(first_party_imports(ast.parse(source)))


def import_closure(handler_rel: str, scan_prefixes: tuple[str, ...]) -> tuple[set[str], set[str]]:
    """``(closure, scanned)`` for one handler.

    ``closure`` is every first-party module reachable from it. ``scanned``
    is the strictly smaller set whose environment reads count as this
    entrypoint's own -- the handler itself plus ``scan_prefixes``.
    """
    frontier = [handler_rel]
    closure: set[str] = set()
    while frontier:
        rel = frontier.pop()
        if rel in closure:
            continue
        path = SRC_DIR / rel
        if not path.is_file():
            continue
        closure.add(rel)
        for candidate in _module_imports(path.read_text()):
            if (SRC_DIR / candidate).is_file() and candidate not in closure:
                frontier.append(candidate)

    scanned = {rel for rel in closure if rel == handler_rel or rel.startswith(scan_prefixes)}
    return closure, scanned


def direct_env_reads(scanned: set[str]) -> set[str]:
    """Environment variables the scan boundary reads with NO default.

    ``os.environ["X"]`` and ``os.environ.get("X")`` without a default raise
    or misbehave identically, so both count. A ``.get()`` WITH a default is
    genuinely optional and is deliberately not required.
    """
    required: set[str] = set()
    for rel in sorted(scanned):
        tree = ast.parse((SRC_DIR / rel).read_text(), filename=rel)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Subscript)
                and isinstance(node.value, ast.Attribute)
                and node.value.attr == "environ"
                and isinstance(node.slice, ast.Constant)
                and isinstance(node.slice.value, str)
            ):
                required.add(node.slice.value)
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "get"
                and isinstance(node.func.value, ast.Attribute)
                and node.func.value.attr == "environ"
                and len(node.args) == 1
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
            ):
                required.add(node.args[0].value)
    return required


#: Every leaf module this helper knows how to follow: a module that calls
#: ``get_table_name(...)`` directly in its own function bodies, reached by
#: OTHER files only through a delegate call (``mod.some_function(...)``) or a
#: name-form import (``from <dotted> import some_function``). Fix round 1
#: added ``src.services.tombstones`` alongside the original
#: ``src.services.dynamo`` -- same shape (a leaf that calls
#: ``get_table_name`` directly), reached the same two ways
#: (``core/vending.py``'s ``tombstones_service.is_grant_tombstoned(...)``,
#: ``api/mcp_agent_tools.py``'s ``from src.services.tombstones import
#: is_token_family_tombstoned``).
DELEGATE_MODULES: tuple[str, ...] = ("src.services.dynamo", "src.services.tombstones")


def delegated_table_env_vars(scanned: set[str], delegate_modules: tuple[str, ...] = (DELEGATE_MODULES[0],)) -> set[str]:
    """Table variables reached through delegate-module calls.

    ``src/core/*_store.py`` and ``src/core/config.py`` are thin layers that
    delegate to a NAMED function in a leaf module (``src/services/dynamo.py``,
    ``src/services/tombstones.py``); the ``get_table_name`` call lives there.
    Scanning that module WHOLE would demand every table it can ever resolve
    on a function that reads a handful -- the over-broad failure the scan
    boundary exists to avoid -- so this follows only the delegates the
    boundary actually calls, and reads the ``get_table_name`` literals inside
    those function bodies.

    ``delegate_modules`` defaults to dynamo-only so
    ``test_github_jit_deploy.py``'s existing wrapper (which calls this with
    no second argument) keeps its exact prior behavior; callers that also
    need the tombstones leaf (or a future one) pass it explicitly.

    ALIAS-AWARE, not hard-coded to the literal name ``dynamo``. Fix round 1:
    several callers (``core/vending.py``, ``core/requests.py``,
    ``core/agent_grants.py``) write ``from src.services import dynamo as
    dynamo_service`` -- a hard-coded ``node.func.value.id == "dynamo"`` check
    silently missed every one of them, undercounting exactly the delegated
    calls this helper exists to follow. Each file's own
    ``import ... as <alias>`` (module form) or
    ``from <dotted> import ... as <alias>`` (name form) is read first, per
    file and per delegate module, so the attribute-call check matches
    whatever alias that file actually chose.

    PROMOTED from ``tests/terraform/test_github_jit_deploy.py``'s
    ``_delegated_table_env_vars``, generalised the same way as the other
    four helpers: the scan boundary is now a parameter instead of the
    authority handler's own closure.
    """
    from src.config import TABLE_MAP

    found: set[str] = set()
    for dotted in delegate_modules:
        module_bare_name = dotted.rsplit(".", 1)[-1]
        module_parent = dotted.rsplit(".", 1)[0]

        called: set[str] = set()
        for rel in sorted(scanned):
            tree = ast.parse((SRC_DIR / rel).read_text(), filename=rel)

            # This file's own alias(es) for the delegate MODULE object --
            # its bare name is just the common case, not a fixed name.
            # ``import <dotted> as X`` and ``from <parent> import <bare> as
            # X`` both bind X to the module.
            module_aliases: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module in (module_parent, dotted):
                    for alias in node.names:
                        if alias.name == module_bare_name or node.module == dotted:
                            module_aliases.add(alias.asname or alias.name)
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name == dotted:
                            module_aliases.add(alias.asname or module_bare_name)
            module_aliases.add(module_bare_name)  # the common, unaliased case always counts

            for node in ast.walk(tree):
                # ``dynamo.get_account(...)`` / ``dynamo_service.get_account(...)``
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id in module_aliases
                ):
                    called.add(node.func.attr)
                # ``from src.services.dynamo import get_account`` (name form,
                # aliased or not -- the LOCAL name is what call sites use).
                elif isinstance(node, ast.ImportFrom) and node.module == dotted:
                    for alias in node.names:
                        called.add(alias.name)

        module_path = Path(*dotted.split("."))
        leaf = ast.parse((REPO_ROOT / module_path.with_suffix(".py")).read_text())
        for node in leaf.body:
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) or node.name not in called:
                continue
            for inner in ast.walk(node):
                if (
                    isinstance(inner, ast.Call)
                    and isinstance(inner.func, ast.Name)
                    and inner.func.id == "get_table_name"
                    and inner.args
                    and isinstance(inner.args[0], ast.Constant)
                    and inner.args[0].value in TABLE_MAP
                ):
                    found.add(TABLE_MAP[inner.args[0].value])
    return found


def table_env_vars(scanned: set[str]) -> set[str]:
    """Table variables named by ``get_table_name("literal")`` inside the
    scan boundary, resolved through the real ``TABLE_MAP``.

    An unset table variable does NOT raise: ``src/config.py``'s
    ``get_table_name`` falls back to ``TABLE_DEFAULTS``, which in a
    non-default deployment addresses a table that is not this system's. So
    these are required even though nothing crashes without them.
    """
    from src.config import TABLE_MAP

    found: set[str] = set()
    for rel in sorted(scanned):
        tree = ast.parse((SRC_DIR / rel).read_text(), filename=rel)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "get_table_name"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
                and node.args[0].value in TABLE_MAP
            ):
                found.add(TABLE_MAP[node.args[0].value])
    return found
