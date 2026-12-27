"""ONE PARSE FOR EVERY FLAG, and the three legacy parses it replaced.

Plan 2 registered each flag with its call site's own reader so that phase
changed no behavior. Plan 4 Task 10 renamed the terraform variables and
projected FLAG_<UPPER_SNAKE> onto every function; Task 11 collapsed the
three readers onto this module's single parse. What that parse is, and what
it deliberately no longer accepts, is pinned below:

  * exact "true" after stripping is on. "1", "yes", "True" and "TRUE" are
    all OFF now -- the revoke seam took the first two and intake casefolded,
    and both spellings are gone with the string variables that produced them.
  * an ABSENT variable falls back to the flag's registered `default`, which
    is False for every rollout flag (fail-closed) and True for the kill tier
    (which has no terraform variable at all and is only ever subtracted).
  * a PRESENT variable that is not "true" is off, never the default -- an
    operator who typed "false" gets off even on a kill-tier flag.

The two-gate call-site readers (revoke needs REVOKE_LAMBDA_NAME too, grant
needs GRANT_WORKER_FUNCTION_NAME too) keep both gates and are pinned in
tests/services/test_grant_execution_flag_migration.py, not here: this module
tests the registry, that one tests the migration.
"""

import ast
import pathlib
import subprocess
import sys

import pytest

from src.core import flags
from src.core.flags import FLAGS, Flag, UnknownFlag, env_var_name, is_enabled, rollout_value


def test_an_unregistered_name_raises_rather_than_defaulting_to_false():
    """The silent-False failure mode: a typo in a flag name would disable a
    lane forever and look exactly like the flag being off on purpose."""
    with pytest.raises(UnknownFlag):
        is_enabled("github_jit.no_such_flag")


def test_every_registered_flag_carries_an_owner_and_a_description():
    for name, flag in FLAGS.items():
        assert name == flag.name
        assert flag.owner, f"{name} has no owner"
        assert flag.description.strip(), f"{name} has no description"


@pytest.mark.parametrize("name", sorted(FLAGS))
def test_every_flag_reads_its_own_flag_env_var_and_nothing_else(monkeypatch, name):
    """ONE NAME PER FLAG, both halves. Setting env_var_name(name) moves exactly
    that flag, and moving it moves NO OTHER flag -- a registry where two names
    collided (or where a reader fell back to a neighbour's variable) would let
    one kill subtract a lane nobody named."""
    for other in FLAGS:
        monkeypatch.delenv(env_var_name(other), raising=False)
    baseline = {other: is_enabled(other) for other in FLAGS if other != name}

    monkeypatch.setenv(env_var_name(name), "true")

    assert is_enabled(name) is True
    assert {other: is_enabled(other) for other in FLAGS if other != name} == baseline, (
        f"setting {env_var_name(name)} moved a flag other than {name}"
    )

    monkeypatch.setenv(env_var_name(name), "false")

    assert is_enabled(name) is False
    assert {other: is_enabled(other) for other in FLAGS if other != name} == baseline, (
        f"clearing {env_var_name(name)} moved a flag other than {name}"
    )


@pytest.mark.parametrize("value", ["1", "yes", "YES", "Yes", "TRUE", "True", "", "0", "no", "on", "enabled"])
def test_no_spelling_but_true_is_accepted(monkeypatch, value):
    """The revoke seam used to take "1"/"true"/"yes" case-insensitively and
    intake used to casefold, so "True" opened it. Both parses are gone: a
    bool variable emits tostring(true) -> "true" and nothing else, and every
    extra accepted spelling is a way for a hand edit to turn a lane on that
    review never saw."""
    monkeypatch.setenv("FLAG_PROVIDER_REVOKE_VIA_WORKER", value)
    monkeypatch.setenv("FLAG_GITHUB_JIT_ACCEPT_REQUESTS", value)

    assert is_enabled("provider.revoke_via_worker") is False
    assert is_enabled("github_jit.accept_requests") is False


@pytest.mark.parametrize("value", ["true", " true", "true ", "  true  "])
def test_surrounding_whitespace_is_stripped(monkeypatch, value):
    """A trailing newline from a console paste must not read as off; the
    spelling itself is still exact."""
    monkeypatch.setenv("FLAG_GITHUB_JIT_ACCEPT_REQUESTS", value)

    assert is_enabled("github_jit.accept_requests") is True


def test_an_unset_rollout_flag_falls_back_to_its_false_default(monkeypatch):
    """FAIL-CLOSED. A function that never got the variable projected is dark,
    not open -- the property the whole intake switch rests on."""
    rollout = [name for name, flag in FLAGS.items() if flag.tier == "rollout"]
    assert rollout, "an empty rollout tier would make this vacuous"
    for name in rollout:
        monkeypatch.delenv(env_var_name(name), raising=False)
        assert FLAGS[name].default is False, name
        assert is_enabled(name) is False, name


def test_an_unset_kill_tier_flag_falls_back_to_its_true_default(monkeypatch):
    """THE KILL TIER HAS NO TERRAFORM VARIABLE, so it is never projected and
    the env var is absent on every function. Falling back to False instead of
    the registered default would make every kill-tier flag permanently off --
    the mechanism dead on arrival."""
    kill = [name for name, flag in FLAGS.items() if flag.tier == "kill"]
    assert kill, "an empty kill tier would make this vacuous"
    for name in kill:
        monkeypatch.delenv(env_var_name(name), raising=False)
        assert FLAGS[name].default is True, name
        assert is_enabled(name) is True, name


def test_a_present_value_beats_the_default_even_for_the_kill_tier(monkeypatch):
    """PRESENT-BUT-NOT-"true" is off, not the default. Otherwise an operator
    who typed "false" on a kill-tier flag would get True back."""
    kill = next(name for name, flag in FLAGS.items() if flag.tier == "kill")
    monkeypatch.setenv(env_var_name(kill), "false")

    assert is_enabled(kill) is False


def test_the_terraform_count_gates_are_readable_and_dark_by_default(monkeypatch):
    """flag_github_jit_workers_enabled and flag_github_jit_grant_enabled decide
    whether a Lambda EXISTS, and Plan 2 made is_enabled RAISE for them. Task 10
    projects them inside their own count blocks, where the value is
    tautologically "true" for the functions that exist, so they are ordinary
    reads now -- and False anywhere they were not projected."""
    for name in ("github_jit.workers_enabled", "github_jit.grant_enabled"):
        monkeypatch.delenv(env_var_name(name), raising=False)
        assert is_enabled(name) is False, name

        monkeypatch.setenv(env_var_name(name), "true")
        assert is_enabled(name) is True, name


def test_a_kill_switch_can_only_subtract(monkeypatch):
    """Spec 4.4: `rollout_value and not killed`. A kill switch must never be
    able to turn a lane ON."""
    monkeypatch.setenv("FLAG_GITHUB_JIT_ACCEPT_REQUESTS", "false")
    monkeypatch.setattr(flags, "_killed", lambda name: False)

    assert is_enabled("github_jit.accept_requests") is False

    monkeypatch.setattr(flags, "_killed", lambda name: True)

    assert is_enabled("github_jit.accept_requests") is False


def test_a_kill_switch_disables_an_enabled_flag(monkeypatch):
    monkeypatch.setenv("FLAG_GITHUB_JIT_ACCEPT_REQUESTS", "true")
    monkeypatch.setattr(flags, "_killed", lambda name: True)

    assert is_enabled("github_jit.accept_requests") is False


def test_the_seam_delegates_to_the_kill_switch_cache():
    """Task 5 replaced the never-killed stub with a real read.

    This pins the DELEGATION, not an answer. Asserting `_killed(...) is False`
    here would now be green for the wrong reason: tests/conftest.py's autouse
    _no_kill_switch_reads patches this very function to False for every test
    that does not opt out, so the old "nothing is killed in this phase"
    assertion could no longer fail whatever _killed did. What the composition
    actually does with a real kill row lives in
    tests/core/test_flags_kill_integration.py, behind moto.

    The seam must also stay a CALL-TIME import: a module-level
    `from src.core import kill_switches` would drag boto3 (and src.config's
    import graph) into every consumer that only wants the registry.
    """
    # Parse the FILE, not the live attribute: tests/conftest.py's autouse
    # _no_kill_switch_reads has replaced flags._killed with a Mock by the time
    # this runs, and inspect.getsource cannot see through that. AST rather than
    # string-splitting so the function's extent is exact -- a split on
    # "\ndef " would silently swallow the next function if _killed ever gained
    # a nested def, and quietly weaken every assertion below it.
    tree = ast.parse(pathlib.Path(flags.__file__).read_text())
    killed = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "_killed")
    body = ast.unparse(killed)
    assert "kill_switches.is_killed(name)" in body, "the seam must delegate to the cache, not answer itself"
    assert "from src.core import kill_switches" in body, "the import must be inside _killed, not at module level"

    # ...and nowhere else: a module-level import would satisfy the line above
    # by accident while still dragging boto3 into every registry consumer.
    module_level = [
        node
        for node in tree.body
        if isinstance(node, (ast.Import, ast.ImportFrom)) and "kill_switches" in ast.unparse(node)
    ]
    assert module_level == [], "kill_switches must not be imported at module level in src/core/flags.py"

    # The call-time import, proven by behavior rather than by reading source:
    # importing the registry alone must not pull boto3 in.
    result = subprocess.run(
        [sys.executable, "-c", "import src.core.flags, sys; print('boto3' in sys.modules)"],
        capture_output=True,
        text=True,
        cwd=pathlib.Path(__file__).resolve().parents[2],
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "False", "importing src.core.flags must not import boto3"


def test_the_registry_is_immutable():
    flag = next(iter(FLAGS.values()))

    with pytest.raises(Exception):  # noqa: B017 -- frozen dataclass raises plain FrozenInstanceError
        flag.default = True  # type: ignore[misc]


def test_flag_is_frozen_dataclass_with_the_spec_fields():
    fields = Flag.__dataclass_fields__

    for expected in ("name", "tier", "default", "owner", "description", "added", "remove_by"):
        assert expected in fields, expected


def test_the_call_sites_never_answer_yes_when_their_flag_is_no(monkeypatch):
    """The registry is the CEILING for every call-site reader. The two seam
    readers add a second gate (a configured function name) so they may answer
    False where the flag is True, but neither may answer True where the flag
    is False -- that would be a lane live outside the one namespace a kill
    switch can subtract from."""
    from src.security.web_github import accepting_requests
    from src.services.grant_execution import grant_worker_enabled, revoke_worker_enabled

    pairs = (
        ("provider.revoke_via_worker", revoke_worker_enabled),
        ("provider.grant_via_worker", grant_worker_enabled),
        ("github_jit.accept_requests", accepting_requests),
    )
    for revoke_flag, revoke_name, grant_flag, grant_name, intake in (
        ("false", "", "false", "", "false"),
        ("true", "cloud-access-bot-revoke", "true", "cloud-access-bot-grant-worker:live", "true"),
        ("false", "cloud-access-bot-revoke", "false", "cloud-access-bot-grant-worker:live", "false"),
        ("true", "", "true", "  ", "true"),
    ):
        monkeypatch.setenv("FLAG_PROVIDER_REVOKE_VIA_WORKER", revoke_flag)
        monkeypatch.setenv("REVOKE_LAMBDA_NAME", revoke_name)
        monkeypatch.setenv("FLAG_PROVIDER_GRANT_VIA_WORKER", grant_flag)
        monkeypatch.setenv("GRANT_WORKER_FUNCTION_NAME", grant_name)
        monkeypatch.setenv("FLAG_GITHUB_JIT_ACCEPT_REQUESTS", intake)

        for name, reader in pairs:
            if not is_enabled(name):
                assert reader() is False, name

        # Intake has no second gate, so for that one reader the relation is
        # EQUALITY, not merely a ceiling -- asserted unconditionally so every
        # row of this table asserts something even when all three flags are on.
        assert accepting_requests() is is_enabled("github_jit.accept_requests")


def test_env_var_name_projects_the_plan_4_naming_scheme():
    """The projection terraform emits and rollout_value reads."""
    assert env_var_name("github_jit.accept_requests") == "FLAG_GITHUB_JIT_ACCEPT_REQUESTS"
    assert env_var_name("provider.revoke_via_worker") == "FLAG_PROVIDER_REVOKE_VIA_WORKER"


def test_rollout_value_raises_for_an_unregistered_name():
    with pytest.raises(UnknownFlag):
        rollout_value("no.such.flag")


def test_rollout_value_returns_the_env_answer_before_any_kill_check(monkeypatch):
    monkeypatch.setenv("FLAG_GITHUB_JIT_ACCEPT_REQUESTS", "true")
    monkeypatch.setattr(flags, "_killed", lambda name: True)

    # rollout_value ignores the kill tier entirely -- that subtraction only
    # happens in is_enabled.
    assert rollout_value("github_jit.accept_requests") is True
    assert is_enabled("github_jit.accept_requests") is False
