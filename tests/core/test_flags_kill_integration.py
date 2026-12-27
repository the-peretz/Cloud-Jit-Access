"""is_enabled with the real kill-switch reader wired in.

tests/core/test_kill_switches.py covers the cache in isolation. This module
covers the ONE composition rule that makes the two tiers safe together:

    effective = rollout_value and not killed

which is subtractive by construction. There is no input to this system that
turns a lane ON without a terraform variable and a reviewed PR.
"""

import boto3
import pytest
from moto import mock_aws

from src.core import flags, kill_switches

TABLE = "CloudAccess-KillSwitches"


@pytest.fixture
def table(monkeypatch):
    monkeypatch.setenv("KILL_SWITCHES_TABLE", TABLE)
    kill_switches.reset_cache()
    with mock_aws():
        resource = boto3.resource("dynamodb", region_name="us-east-1")
        resource.create_table(
            TableName=TABLE,
            KeySchema=[{"AttributeName": "flag_name", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "flag_name", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        yield resource
    kill_switches.reset_cache()


@pytest.fixture(autouse=True)
def _real_kill_switch_seam(table):
    """Undo conftest's blanket stub: this module's whole point is the real seam.
    Depending on ``table`` also guarantees moto is active for every test here,
    and that the module-level cache is reset either side of every test so state
    cannot leak between them (or out into the rest of the suite)."""
    yield


def _kill(table, name: str, killed: bool = True) -> None:
    table.Table(TABLE).put_item(Item={"flag_name": name, "killed": killed, "reason": "t", "by": "t", "at": "t"})


def test_a_kill_subtracts_a_flag_whose_rollout_is_on(table, monkeypatch):
    monkeypatch.setenv(flags.env_var_name("provider.revoke_via_worker"), "true")
    assert flags.is_enabled("provider.revoke_via_worker") is True

    _kill(table, "provider.revoke_via_worker")
    kill_switches.reset_cache()
    assert flags.is_enabled("provider.revoke_via_worker") is False


def test_a_kill_cannot_enable_a_flag_whose_rollout_is_off(table, monkeypatch):
    """THE PROPERTY THE WHOLE TIER RESTS ON. There is no row content -- not
    killed=false, not a missing attribute, nothing -- that turns a lane on."""
    monkeypatch.setenv(flags.env_var_name("provider.revoke_via_worker"), "false")
    for killed in (True, False):
        _kill(table, "provider.revoke_via_worker", killed=killed)
        kill_switches.reset_cache()
        assert flags.is_enabled("provider.revoke_via_worker") is False


def test_a_row_with_no_killed_attribute_does_not_kill(table, monkeypatch):
    """The "not a missing attribute" half of the claim above, which the
    killed=True/False loop cannot reach. A hand-written row (an operator with
    the console open, a half-finished write) is not a kill: the cache requires
    ``killed is True`` exactly, so anything else -- including the attribute
    being absent -- leaves the rollout value standing."""
    monkeypatch.setenv(flags.env_var_name("provider.revoke_via_worker"), "true")
    table.Table(TABLE).put_item(Item={"flag_name": "provider.revoke_via_worker", "reason": "half-written"})
    kill_switches.reset_cache()

    assert flags.is_enabled("provider.revoke_via_worker") is True


def test_unkilling_restores_the_rollout_value(table, monkeypatch):
    monkeypatch.setenv(flags.env_var_name("provider.revoke_via_worker"), "true")
    _kill(table, "provider.revoke_via_worker")
    kill_switches.reset_cache()
    assert flags.is_enabled("provider.revoke_via_worker") is False

    _kill(table, "provider.revoke_via_worker", killed=False)
    kill_switches.reset_cache()
    assert flags.is_enabled("provider.revoke_via_worker") is True


def test_a_kill_tier_flag_is_on_until_it_is_killed(table):
    """A kill-tier flag has no terraform variable and default=True, so
    is_enabled is purely `not killed`."""
    assert flags.is_enabled("platform.kill_switch_selftest") is True

    _kill(table, "platform.kill_switch_selftest")
    kill_switches.reset_cache()
    assert flags.is_enabled("platform.kill_switch_selftest") is False


def test_an_unregistered_name_raises(table):
    """Spec 4.4: 'An unregistered name raises.' A typo in a kill must fail
    loudly at the read site, never resolve to a silent False.

    The cache_is_loaded assertion is the load-bearing half: pytest.raises alone
    passes even if is_enabled scanned the table first and only then raised.
    UnknownFlag must be raised BEFORE any cache call, so a typo costs nothing
    and cannot be masked by a DynamoDB failure on the way."""
    assert kill_switches.cache_is_loaded() is False
    with pytest.raises(KeyError):
        flags.is_enabled("provider.revoke_via_wroker")
    assert kill_switches.cache_is_loaded() is False


def test_the_selftest_flag_is_registered_as_kill_tier_and_defaults_on(table):
    """Task 13's live test kills THIS flag against production. It must be
    tier=kill (no terraform variable to flip) and default True (so killing it
    is observable as a change)."""
    flag = flags.FLAGS["platform.kill_switch_selftest"]
    assert flag.tier == "kill"
    assert flag.default is True
    assert flag.remove_by is None


def test_an_unknown_kill_row_does_not_affect_a_registered_flag(table, monkeypatch):
    """The two namespaces meet only on exact names. A stale row naming a flag
    that no longer exists must not subtract anything, and must not stop the
    scan that carries the rows that do matter."""
    monkeypatch.setenv(flags.env_var_name("provider.revoke_via_worker"), "true")
    _kill(table, "provider.gone_in_a_previous_release")
    kill_switches.reset_cache()
    assert flags.is_enabled("provider.revoke_via_worker") is True
