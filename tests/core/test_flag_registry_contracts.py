"""Spec 4.5, the registry half: every name passed to is_enabled() in src/ is a
registered flag, and no flag is past its sunset.

AN AST SCAN, NOT A GREP. A grep over `is_enabled("` would match the string
inside a docstring, inside a comment, and inside this very module -- and would
miss the module-constant form the tree actually uses. ast.walk sees calls, and
it sees which argument node the flag name came from.

NOTHING IS SILENTLY SKIPPED. A first argument the scan cannot resolve to a
string -- an attribute access, a call, an f-string, a name bound to something
other than a single constant string, a keyword-only call, a call with no
positional argument, more than one positional argument -- FAILS
`test_no_call_site_is_unresolvable` naming file:line. The alternative (ignore
what we cannot read) would let a future `is_enabled(some.attr)` opt itself out
of the registry check by construction. The same promise is why the callee
match is a per-module SET rather than the string "is_enabled": an aliased
`from src.core.flags import is_enabled as ff` used to slip through producing
neither a name nor an unresolvable site (fix round 1).

THE ONE-DIRECTION RULE. This module asserts that every name PASSED to
is_enabled is registered. It deliberately does NOT assert the reverse (that
every registered flag is read somewhere in Python): github_jit.workers_enabled
is a pure terraform `count` gate with no Python reader at all, and
platform.kill_switch_selftest is read only by the readiness action. Requiring a
Python reader would force fake ones. (github_jit.grant_enabled is both a count
gate and a runtime flag -- the authority and the grant worker read it.)

NOT RESTATED HERE: that every rollout-tier flag has a terraform variable and
every kill-tier flag has none. That contract is already pinned in
tests/terraform/test_flag_contracts.py (TestRolloutFlagVariables:
test_each_has_a_variable / test_no_kill_tier_flag_has_a_terraform_variable) and
tests/core/test_flags_registry_migration.py's
test_the_selftest_flag_has_no_terraform_variable. Duplicating it would give two
places to update and one to forget.
"""

import ast
from datetime import date
from pathlib import Path

import pytest

from src.core.flags import FLAGS

REPO = Path(__file__).parents[2]
SRC = REPO / "src"
SCRIPTS = REPO / "scripts"


def _module_string_constants(tree: ast.Module) -> dict[str, str]:
    """Module-level ``NAME = "literal"`` bindings, the only resolvable form.

    Deliberately narrow, and deliberately over ``tree.body`` rather than
    ``ast.walk``: a name bound inside a function or an ``if`` is not a stable
    module constant, and treating it as one would let the scan report a flag
    name that the branch it lives in may never bind. Both ``ast.Assign`` with a
    single ``Name`` target and ``ast.AnnAssign`` (``FLAG: Final = "x"``) count;
    a tuple target, a non-constant value, or a name assigned twice at module
    level does not -- a doubly-assigned name is dropped so the call site that
    uses it lands in the unresolvable list rather than resolving to whichever
    assignment happened to come first.
    """
    found: dict[str, str] = {}
    rebound: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign):
            if len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name):
                continue
            target, value = node.targets[0].id, node.value
        elif isinstance(node, ast.AnnAssign):
            if not isinstance(node.target, ast.Name) or node.value is None:
                continue
            target, value = node.target.id, node.value
        else:
            continue
        if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
            continue
        if target in found:
            rebound.add(target)
        found[target] = value.value
    for name in rebound:
        del found[name]
    return found


def _callee_names(tree: ast.Module) -> set[str]:
    """Every bare name that refers to src.core.flags.is_enabled in this module.

    ``from src.core.flags import is_enabled as ff`` then ``ff(FLAG)`` was a
    SILENT MISS in the first version of this scan (fix round 1): the call
    matched no spelling, so it produced neither a name nor an unresolvable
    site, which is precisely the hole the module docstring promises does not
    exist. An alias binds a new callee name, so the set of names to match is
    computed per module rather than hard-coded to one string.

    ``ast.walk``, NOT ``tree.body``: every real reader in src/ imports
    is_enabled INSIDE the function (src/core/flags.py's ``_killed`` docstring
    explains the import cycle that forces it), so a module-body-only scan
    would see none of them. The module-alias form
    (``import src.core.flags as fm`` -> ``fm.is_enabled(x)``) needs nothing
    here: the attribute branch below matches on ``.attr`` regardless of what
    the module object is called.
    """
    return {"is_enabled"} | {
        alias.asname
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module and node.module.endswith("flags")
        for alias in node.names
        if alias.name == "is_enabled" and alias.asname
    }


def _scan_module(tree: ast.Module, label: str) -> tuple[list[str], list[str]]:
    """(flag names passed to is_enabled, unresolvable "label:lineno" sites).

    Matches every spelling that can reach the real function: a bare
    ``is_enabled(...)`` from a function-local import, an aliased
    ``ff(...)`` from ``import is_enabled as ff``, and any attribute form
    ``<module>.is_enabled(...)``.
    """
    constants = _module_string_constants(tree)
    callees = _callee_names(tree)
    names: list[str] = []
    unresolvable: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Attribute):
            if func.attr != "is_enabled":
                continue
        elif not (isinstance(func, ast.Name) and func.id in callees):
            continue
        if len(node.args) != 1 or node.keywords:
            # No positional argument, more than one, or a keyword form
            # is_enabled(name=X): unreadable by this scan, so it must fail
            # rather than vanish.
            unresolvable.append(f"{label}:{node.lineno}")
            continue
        first = node.args[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            names.append(first.value)
        elif isinstance(first, ast.Name) and first.id in constants:
            names.append(constants[first.id])
        else:
            unresolvable.append(f"{label}:{node.lineno}")
    return names, unresolvable


def _python_files() -> list[Path]:
    """src/ and scripts/ recursively. tests/ is excluded on purpose: this very
    module writes `is_enabled("a.b")` into ast.parse fixtures below, and a scan
    that read its own fixtures would report names nobody ever calls."""
    return sorted(SRC.rglob("*.py")) + sorted(SCRIPTS.rglob("*.py"))


def _scan_tree() -> tuple[dict[str, list[str]], list[str]]:
    found: dict[str, list[str]] = {}
    unresolvable: list[str] = []
    for path in _python_files():
        names, bad = _scan_module(ast.parse(path.read_text()), str(path.relative_to(REPO)))
        if names:
            found[str(path.relative_to(REPO))] = names
        unresolvable.extend(bad)
    return found, unresolvable


def test_every_name_passed_to_is_enabled_is_registered():
    """An unregistered name raises UnknownFlag at the call site -- at RUNTIME,
    in whatever request first reaches that branch. This turns it into a test
    failure at commit time instead."""
    found, _ = _scan_tree()
    assert found, "the scan found no is_enabled call sites at all -- it is broken"
    unregistered = {path: [n for n in names if n not in FLAGS] for path, names in found.items()}
    unregistered = {path: names for path, names in unregistered.items() if names}
    assert unregistered == {}, f"is_enabled called with unregistered names: {unregistered}"


def test_no_call_site_is_unresolvable():
    """P4-R4: a first argument this scan cannot read to a string is a FAILURE,
    never a skip. Otherwise `is_enabled(config.flag)` would silently exempt
    itself from the registry check above."""
    _, unresolvable = _scan_tree()
    assert unresolvable == [], (
        "is_enabled called with an argument the registry scan cannot resolve. "
        'Pass a module-level NAME = "flag.name" constant or a string literal: ' + ", ".join(unresolvable)
    )


def test_the_scan_actually_finds_the_known_call_sites():
    """A scan that silently finds nothing passes the test above vacuously.
    Pin the three readers Task 11 migrated so a broken scan fails loudly."""
    found, _ = _scan_tree()
    all_names = {name for names in found.values() for name in names}
    assert "provider.revoke_via_worker" in all_names
    assert "provider.grant_via_worker" in all_names
    assert "github_jit.accept_requests" in all_names


def test_a_description_that_claims_no_python_reader_is_true():
    """A flag description that says "no Python reader" tells an operator a
    `make kill` on it changes nothing. `github_jit.grant_enabled` kept saying so
    after PR #30 gave the authority and the grant worker a runtime reader, so a
    rollback reached for the wrong tool. The claim is checkable,
    so check it against the same call-site scan the registry check uses."""
    found, _ = _scan_tree()
    read = {name for names in found.values() for name in names}
    wrong = sorted(
        name
        for name, flag in FLAGS.items()
        if "no python reader" in " ".join(flag.description.lower().split()) and name in read
    )
    assert wrong == [], f"description says no Python reader but is_enabled reads it: {wrong}"


def test_the_grant_flag_is_read_by_the_authority_and_the_grant_worker():
    """The two runtime readers that make `make kill FLAG=github_jit.grant_enabled`
    real: the authority (step 7, before a token is sent) and the grant worker
    (before execute_grant, which also stops a token already queued)."""
    found, _ = _scan_tree()
    readers = {path for path, names in found.items() if "github_jit.grant_enabled" in names}
    assert readers == {
        "src/app_github_authority.py",
        "src/app_github_grant.py",
        "src/app_github_team_grant.py",
    }


def test_the_multi_org_flag_is_read_by_the_boundary_the_authority_and_the_grant_worker():
    """The runtime readers of github_jit.multi_org_picker. The handler module
    src/handlers/github_jit.py is deliberately NOT one: the boundary decides and
    passes the answer down. Revoke, expiry, reconcile and sync never read it
    (tests/terraform/test_multi_org_picker_flag_reach.py pins that)."""
    found, _ = _scan_tree()
    readers = {path for path, names in found.items() if "github_jit.multi_org_picker" in names}
    assert readers == {"src/app_github_authority.py", "src/app_github_grant.py", "src/app_identity_boundary.py"}


def test_the_scan_sees_attribute_calls_too():
    """flags.is_enabled("x") and a bare is_enabled("x") must both be found --
    src/ uses both import styles."""
    names, unresolvable = _scan_module(ast.parse('flags.is_enabled("a.b")\nis_enabled("c.d")\n'), "fixture")
    assert names == ["a.b", "c.d"]
    assert unresolvable == []


def test_the_scan_sees_an_aliased_import():
    """`from src.core.flags import is_enabled as ff` then `ff(FLAG)`. This was
    a SILENT miss -- no name AND no unresolvable site -- before fix round 1."""
    source = 'FLAG = "a.b"\n\n\ndef f():\n    from src.core.flags import is_enabled as ff\n\n    return ff(FLAG) or ff("c.d")\n'
    names, unresolvable = _scan_module(ast.parse(source), "fixture")
    assert names == ["a.b", "c.d"]
    assert unresolvable == []


def test_the_scan_sees_a_module_alias():
    """`import src.core.flags as fm` then `fm.is_enabled(x)` -- matched by the
    attribute branch, which keys on `.attr` and not on the module's name."""
    names, unresolvable = _scan_module(ast.parse('import src.core.flags as fm\n\nfm.is_enabled("a.b")\n'), "fixture")
    assert names == ["a.b"]
    assert unresolvable == []


def test_an_unrelated_function_named_ff_is_not_matched():
    """The alias set is built from the import, so a local `ff` that is not
    bound to is_enabled must not be scanned as one."""
    names, unresolvable = _scan_module(ast.parse('def ff(x):\n    return x\n\n\nff("a.b")\n'), "fixture")
    assert names == []
    assert unresolvable == []


def test_the_scan_resolves_a_module_level_constant():
    """The shape every real call site uses (P4-R4)."""
    source = 'FLAG = "a.b"\nANNOTATED: str = "c.d"\n\ndef f():\n    return is_enabled(FLAG) or is_enabled(ANNOTATED)\n'
    names, unresolvable = _scan_module(ast.parse(source), "fixture")
    assert names == ["a.b", "c.d"]
    assert unresolvable == []


@pytest.mark.parametrize(
    ("source", "why"),
    [
        ("is_enabled(config.FLAG)\n", "attribute access"),
        ("is_enabled(pick())\n", "call"),
        ('is_enabled(f"a.{x}")\n', "f-string"),
        ("is_enabled()\n", "no positional argument"),
        ('is_enabled("a.b", "c.d")\n', "more than one positional argument"),
        ('FLAG = "a.b"\nis_enabled(name=FLAG)\n', "keyword argument"),
        ("FLAG = compute()\nis_enabled(FLAG)\n", "name bound to a non-constant"),
        ('FLAG = "a.b"\nFLAG = "c.d"\nis_enabled(FLAG)\n', "name assigned twice"),
        ('def f():\n    FLAG = "a.b"\n    return is_enabled(FLAG)\n', "function-local name"),
    ],
)
def test_an_unreadable_argument_is_reported_not_skipped(source, why):
    names, unresolvable = _scan_module(ast.parse(source), "fixture")
    assert names == [], why
    assert len(unresolvable) == 1, why
    assert unresolvable[0].startswith("fixture:"), why


def test_the_scan_ignores_a_name_that_is_only_in_a_docstring():
    names, unresolvable = _scan_module(ast.parse('"""mentions is_enabled(\'not.a.call\') in prose."""\n'), "fixture")
    assert names == []
    assert unresolvable == []


def test_no_flag_is_past_its_sunset():
    """Spec 4.4: 'A flag whose remove_by is in the past fails the suite.' No
    grace period -- the brief sets the bar at remove_by >= today.

    THE FAILURE IS THE FEATURE. A flag left in place after its date is a branch
    nobody exercises and a rollback path nobody has tested. The remedy is to
    delete the flag and its dead branch, or -- with a written reason in the
    description -- to move the date. remove_by=None is exempt by Decision 7
    (all six flags are None today, which is why this is one loop test rather
    than a parametrisation that would assert nothing per flag). THE ONLY
    sunset test: fix round 1 deleted the weaker near-duplicate that lived at
    tests/core/test_flags.py::test_no_flag_is_past_its_remove_by_date, so this
    module -- the guard spec 4.5 points at -- owns the rule outright."""
    assert FLAGS, "an empty registry would make this pass vacuously"
    today = date.today()  # noqa: DTZ011 -- compared against Flag.remove_by, a plain date
    overdue = {name: flag.remove_by for name, flag in FLAGS.items() if flag.remove_by and flag.remove_by < today}
    assert overdue == {}, (
        f"these flags are past remove_by: {overdue}. Delete each flag and the branch it guards, "
        "or move the date and say why in its description."
    )


@pytest.mark.parametrize("name", sorted(FLAGS))
def test_the_registry_key_matches_the_flag_name(name):
    """A key/name mismatch would make `make kill FLAG=<key>` write a row that
    is_enabled(<name>) never reads."""
    assert FLAGS[name].name == name


@pytest.mark.parametrize("name", sorted(FLAGS))
def test_every_flag_name_is_dotted_lower_snake(name):
    """env_var_name maps '.' to '_' and upcases. Two flags differing only by
    dot-versus-underscore would collide onto one env var."""
    assert name == name.lower()
    assert "." in name, "a flag name is <area>.<thing>"
    assert " " not in name and "-" not in name


def test_no_two_flags_share_an_env_var():
    from src.core.flags import env_var_name

    assert FLAGS, "an empty registry would make this pass vacuously"
    seen: dict[str, str] = {}
    for name in FLAGS:
        env = env_var_name(name)
        assert env not in seen, f"{name} and {seen[env]} both project to {env}"
        seen[env] = name
