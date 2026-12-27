"""The five pre-existing rollout flags plus the kill-tier selftest, as
registry entries (spec 4.4).

This module pins the SHAPE. tests/core/test_flags.py pins that the adapter
agrees with the call sites it wraps, and tests/terraform/test_flag_contracts.py
pins that the HCL agrees with this.

`added` IS NOT REWRITTEN TO THE MIGRATION DATE. The plan asserted a single
literal `date(2026, 9, 10)` for all five on the assumption that this task
CREATED them. It does not -- Plan 2 created them with their real provenance
dates, and flattening those would destroy the only record of when each flag
entered production in service of a test that checks nothing useful. What is
worth pinning is that every date is real and not in the future.
"""

import re
from datetime import date
from pathlib import Path

import pytest

from src.core.flags import FLAGS, env_var_name

MIGRATED = (
    "provider.revoke_via_worker",
    "provider.grant_via_worker",
    "github_jit.workers_enabled",
    "github_jit.accept_requests",
    "github_jit.grant_enabled",
)

SELFTEST = "platform.kill_switch_selftest"

VARIABLES_TF = Path(__file__).parents[2] / "infrastructure" / "terraform" / "variables.tf"


@pytest.mark.parametrize("name", MIGRATED)
def test_the_flag_is_registered(name):
    assert name in FLAGS


@pytest.mark.parametrize("name", MIGRATED)
def test_every_migrated_flag_is_rollout_tier_and_defaults_off(name):
    """Spec 4.4: 'One terraform bool variable per flag, default false.' The
    Python default must match, or a function that somehow ships without the
    env var would silently take a different value than the HCL declares."""
    flag = FLAGS[name]
    assert flag.tier == "rollout"
    assert flag.default is False


@pytest.mark.parametrize("name", MIGRATED)
def test_the_env_var_name_is_the_upper_snake_projection(name):
    expected = "FLAG_" + name.replace(".", "_").upper()
    assert env_var_name(name) == expected


@pytest.mark.parametrize("name", MIGRATED)
def test_every_migrated_flag_has_an_owner_and_a_real_description(name):
    flag = FLAGS[name]
    assert flag.owner == "platform"
    assert len(flag.description) > 80, "a one-liner is not a description"


@pytest.mark.parametrize("name", MIGRATED)
def test_remove_by_is_none(name):
    """DELIBERATE. Spec 4.4's dark-launch rule gives a remove_by to flags
    shipped for a NEW dark launch. These five are pre-existing operational
    controls -- github_jit.workers_enabled and .accept_requests are documented
    as permanent switches, not scaffolding. A date we do not intend to honor
    would turn Task 12's sunset test into a nuisance someone disables."""
    assert FLAGS[name].remove_by is None


@pytest.mark.parametrize("name", MIGRATED)
def test_added_is_a_real_date_not_in_the_future(name):
    """Provenance, not a migration stamp -- see this module's docstring. A
    date in the future would mean somebody typed a placeholder."""
    added = FLAGS[name].added
    assert isinstance(added, date)
    assert added <= date.today()  # noqa: DTZ011 -- comparing against Flag.added, a plain date


def test_the_selftest_flag_is_kill_tier_and_defaults_on():
    """Task 13's live test kills THIS flag against production. It must be
    tier=kill (no terraform variable to flip) and default True, so killing it
    is observable as a change rather than a no-op."""
    flag = FLAGS[SELFTEST]
    assert flag.tier == "kill"
    assert flag.default is True
    assert flag.remove_by is None
    assert flag.owner == "platform"
    assert len(flag.description) > 80


def test_the_selftest_flag_is_on_with_no_env_var_projected(monkeypatch):
    """It is born in Plan 4 with no legacy env var and no terraform variable,
    so nothing ever projects FLAG_PLATFORM_KILL_SWITCH_SELFTEST onto a
    function. rollout_value must therefore fall back to its True default --
    if an absent variable read as False, the kill mechanism this flag exists
    to exercise would be dead everywhere and the Task 13 live test would pass
    vacuously."""
    from src.core.flags import env_var_name, is_enabled

    monkeypatch.delenv(env_var_name(SELFTEST), raising=False)

    assert is_enabled(SELFTEST) is True


def test_the_selftest_flag_has_no_terraform_variable():
    """Decision 1: kill-tier flags are moved by `make kill` alone. A terraform
    variable would give it a second, unreviewed way to change value."""
    assert 'variable "flag_platform_kill_switch_selftest"' not in VARIABLES_TF.read_text()


def test_the_edge_origin_verify_mode_is_not_a_flag():
    """Spec 4.4 names it explicitly as staying a mode variable. It has three
    values (off/log/enforce) and is_enabled returns bool -- folding it in would
    have to collapse two of them. Asserted so a later refactor cannot do it
    quietly, together with the positive half: the variable is still declared."""
    assert FLAGS, "an empty registry would make the absence checks vacuous"
    assert "api_edge_origin_verify_mode" not in FLAGS
    assert "edge.origin_verify_mode" not in FLAGS

    assert re.search(r'variable\s+"api_edge_origin_verify_mode"\s*\{', VARIABLES_TF.read_text()), (
        "it must still exist as a mode variable, not merely be absent from FLAGS"
    )
