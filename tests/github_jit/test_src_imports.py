"""The deployable's import boundary: nothing under ``src/`` may import
``scripts/``.

**THE OUTAGE THIS FILE COMMEMORATES.** ``src/github_jit/identity.py`` did
``from scripts.github_jit_probe import _SAML_IDENTITIES_QUERY``. ``Dockerfile``
copies only ``src/`` into the image, so ``scripts/`` is absent at runtime and
importing ``src.github_jit.identity`` raised ``ModuleNotFoundError: No module
named 'scripts'`` at Lambda init -- every invocation 500s. Not one test in the
suite could see it, and the reason is the important part: **pytest runs from
the repo root, where ``scripts/`` happens to be importable.** The test
environment supplied a module the deployment environment does not have.

**WHY THIS IS DERIVED AND NOT A LIST.** A hand-maintained list of forbidden
importers only ever catches the import somebody already found. The check below
AST-walks every ``src/**/*.py`` and reports any module that names ``scripts``
in an import, so the NEXT such import fails here instead of at the next
deploy. ``ast.walk`` over the whole tree (not just module-level statements) is
deliberate: function-local imports are how several modules in this repo load
almost everything, and a function-local ``from scripts...`` fails at init just
as reliably the moment that function runs.

**WHAT IT COVERS, PRECISELY.** Three shapes: ``import x``, ``from x import y``,
and the STRING FORMS ``importlib.import_module("x")`` / ``__import__("x")``.
The string forms are covered because they are how the next ``scripts``
dependency actually sneaks back -- the statement form is the one everybody
knows is checked. It does NOT resolve a computed module name
(``import_module(name)``); that hole is real, is documented on
``_imported_roots``, and is pinned by a test so it stays a known property.
This is a check on what each file NAMES, not a transitive import-graph
analysis.

The rule stated positively: **``scripts/`` may depend on ``src/``, never the
reverse.** ``scripts/`` is dev tooling; ``src/`` is what ships.
"""

from __future__ import annotations

import ast
import pathlib

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_SRC = _REPO_ROOT / "src"


#: The string-form imports. These take the module name as a runtime argument,
#: so they are ``ast.Call`` nodes and no amount of walking ``Import`` /
#: ``ImportFrom`` will ever see them -- while failing at runtime in exactly the
#: same way.
_STRING_FORM_IMPORTERS = frozenset({"import_module", "__import__"})


def _imported_roots(tree: ast.AST) -> set[str]:
    """Every top-level package name this tree imports, from anywhere in it.

    THREE shapes, over the whole tree rather than ``tree.body``:

    1. ``import x.y`` (``ast.Import``)
    2. ``from x.y import z`` (``ast.ImportFrom``, absolute only -- a relative
       import cannot reach ``scripts/`` from inside ``src/``)
    3. ``importlib.import_module("x.y")`` and ``__import__("x.y")``
       (``ast.Call``), including the bare-name form after
       ``from importlib import import_module``

    The whole tree, not just module level, because function-local imports are
    how several modules here load almost everything -- and a function-local
    ``from scripts...`` still dies at init the moment that function runs.

    **KNOWN LIMIT, stated rather than implied away.** Shape 3 is recognised
    only when the argument is a STRING LITERAL. ``import_module(name)`` with a
    computed name cannot be resolved statically; it is skipped, not guessed at
    and not crashed on. That hole is real and is pinned by
    ``test_a_non_literal_dynamic_import_is_skipped_rather_than_crashing_the_scan``
    so it stays a known property. Nothing here claims to catch every
    conceivable import.
    """
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                roots.add(alias.name.split(".", 1)[0])
        # `level > 0` is a relative import: it cannot reach `scripts/` from
        # inside `src/`, and `node.module` is None for `from . import x`.
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            roots.add(node.module.split(".", 1)[0])
        elif isinstance(node, ast.Call) and _is_string_form_importer(node.func) and node.args:
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                roots.add(first.value.split(".", 1)[0])
    return roots


def _is_string_form_importer(func: ast.expr) -> bool:
    """``importlib.import_module`` / ``import_module`` / ``__import__``.

    Matched on the attribute or bare name rather than on the full dotted path,
    so aliasing the module (``import importlib as il``) does not evade it.
    """
    if isinstance(func, ast.Attribute):
        return func.attr in _STRING_FORM_IMPORTERS
    return isinstance(func, ast.Name) and func.id in _STRING_FORM_IMPORTERS


def _src_modules() -> list[pathlib.Path]:
    return sorted(_SRC.rglob("*.py"))


def test_no_module_under_src_imports_scripts():
    """The regression test for the init-time blocker.

    Fails naming the offending file(s), because "some module imports scripts"
    is not actionable at 3am.
    """
    offenders: list[str] = []
    scanned = 0
    for path in _src_modules():
        tree = ast.parse(path.read_text(), filename=str(path))
        scanned += 1
        if "scripts" in _imported_roots(tree):
            offenders.append(str(path.relative_to(_REPO_ROOT)))

    # Vacuity guards. A glob that silently matched nothing, or a parse that
    # quietly failed, would make this test pass forever while checking nothing
    # -- which is precisely how the original defect survived.
    assert scanned > 20, f"only scanned {scanned} modules under src/ -- the glob has gone stale"
    assert (_SRC / "github_jit" / "identity.py") in _src_modules(), (
        "identity.py -- the module that carried the original defect -- is not in the scan set"
    )

    assert offenders == [], (
        "these modules under src/ import scripts/, which the Dockerfile does NOT copy into the "
        f"Lambda image -- they will ModuleNotFoundError at init: {offenders}. "
        "Move the shared value into src/ and have scripts/ import it from there."
    )


def test_the_scan_sees_importlib_import_module_with_a_string():
    """``importlib.import_module("scripts...")`` is an import the statement
    walk cannot see, because it is a CALL, not an ``Import`` node.

    This is not hypothetical tidiness: a string-form import is exactly how the
    next ``scripts`` dependency sneaks back in, since the obvious statement
    form is the one everybody knows is checked. It fails at runtime the same
    way -- ``ModuleNotFoundError`` the moment the line runs, in an image that
    has no ``scripts/``.
    """
    tree = ast.parse('import importlib\nm = importlib.import_module("scripts.github_jit_probe")\n')

    assert "scripts" in _imported_roots(tree)


def test_the_scan_sees_a_bare_import_module_call():
    """The same call reached through ``from importlib import import_module``,
    so the name is bare rather than an attribute."""
    tree = ast.parse('from importlib import import_module\nm = import_module("scripts.x")\n')

    assert "scripts" in _imported_roots(tree)


def test_the_scan_sees_the_dunder_import_builtin():
    """``__import__("scripts...")`` -- the other string form, and the one that
    needs no import of its own to reach."""
    tree = ast.parse('m = __import__("scripts.github_jit_probe")\n')

    assert "scripts" in _imported_roots(tree)


def test_the_scan_sees_a_string_form_import_nested_inside_a_function():
    """Both evasions combined: a call form, function-local. The statement walk
    already handled depth; this proves the call inspection does too."""
    tree = ast.parse('def f():\n    import importlib\n    return importlib.import_module("scripts.x")\n')

    assert "scripts" in _imported_roots(tree)


def test_a_string_form_import_of_src_is_not_an_offender():
    """The negative. A check that flagged every ``import_module`` call would
    pass the tests above while being useless -- it has to discriminate on the
    argument."""
    tree = ast.parse('import importlib\nm = importlib.import_module("src.github_jit.saml_query")\n')

    assert "scripts" not in _imported_roots(tree)


def test_an_ordinary_call_whose_argument_merely_starts_with_scripts_is_not_an_import():
    """The call inspection must discriminate on the FUNCTION, not just the
    argument.

    A version that inspected every ``ast.Call`` with a string first argument
    would pass every positive test above while flagging ``logger.info("scripts
    ...")`` or ``open("scripts.txt")`` as an import. False positives on a
    boundary guard are how a guard gets disabled.
    """
    tree = ast.parse('logger.info("scripts are not imported here")\nopen("scripts.txt")\n')

    assert "scripts" not in _imported_roots(tree)


def test_a_non_literal_dynamic_import_is_skipped_rather_than_crashing_the_scan():
    """HONEST LIMIT, pinned rather than papered over.

    ``import_module(name)`` where ``name`` is computed cannot be resolved by
    static analysis. The scan must not crash on it and must not guess. It is
    therefore a real hole in the guard -- documented in ``_imported_roots``
    -- and this test exists so that the hole is a known, tested property
    rather than a surprise.
    """
    tree = ast.parse('import importlib\nname = "scr" + "ipts.x"\nm = importlib.import_module(name)\n')

    assert "scripts" not in _imported_roots(tree)


def test_the_scan_would_actually_see_a_function_local_import():
    """Guard on the guard: proves ``_imported_roots`` inspects the whole tree.

    Without this, narrowing the walk to module-level statements is a one-line
    change that turns the test above green-forever, and the failure mode it
    exists to catch (a function-local ``from scripts...``, which still dies at
    init when the function runs) would sail through.
    """
    module_level = ast.parse("from scripts.github_jit_probe import X")
    function_local = ast.parse("def f():\n    from scripts.github_jit_probe import X\n")
    deep = ast.parse(
        "def f():\n    if True:\n        try:\n            import scripts.x\n        except ImportError:\n            pass\n"
    )

    assert "scripts" in _imported_roots(module_level)
    assert "scripts" in _imported_roots(function_local), "a function-local import is invisible to the scan"
    assert "scripts" in _imported_roots(deep), "a nested import is invisible to the scan"
    assert "scripts" not in _imported_roots(ast.parse("from src.github_jit.saml_query import SAML_IDENTITIES_QUERY"))


def test_the_probe_imports_the_saml_query_rather_than_restating_it():
    """There is exactly ONE copy of Task 1's SAML document, and it lives in
    ``src/``.

    **Why this is a shape check and not a string comparison.** The suite used
    to assert ``SAML_IDENTITIES_QUERY == probe._SAML_IDENTITIES_QUERY``. With
    one definition and both readers importing it, those two names are the SAME
    OBJECT: the assertion is ``x == x`` and cannot fail for any edit to either
    file. Drift being structurally impossible is the goal, but it means the
    string equality proves nothing. So the invariant actually pinned here is
    the structure that makes drift impossible -- the probe BINDS the name by
    importing it from ``src.github_jit``, and holds no copy of the document.
    """
    probe_path = _REPO_ROOT / "scripts" / "github_jit_probe.py"
    tree = ast.parse(probe_path.read_text(), filename=str(probe_path))

    binding_imports = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
        if (alias.asname or alias.name) == "_SAML_IDENTITIES_QUERY"
    ]
    assert len(binding_imports) == 1, (
        f"the probe must bind _SAML_IDENTITIES_QUERY by exactly one import from src/; found {len(binding_imports)}"
    )
    assert binding_imports[0].module is not None
    assert binding_imports[0].module.startswith("src.github_jit"), (
        f"the probe's SAML query must come from src.github_jit, not {binding_imports[0].module!r} -- "
        "src/ owns the document because src/ is what ships"
    )

    # And no second copy hiding in a literal anywhere in the probe.
    literals = [node.value for node in ast.walk(tree) if isinstance(node, ast.Constant) and isinstance(node.value, str)]
    assert literals, "found no string literals in the probe at all -- the scan has gone blind"
    restated = [text for text in literals if "externalIdentities(" in text]
    assert restated == [], (
        "the probe restates the externalIdentities query instead of importing it -- "
        "a second copy is exactly what 'do not invent a second one' forbids"
    )
