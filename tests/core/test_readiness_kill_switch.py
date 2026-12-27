"""readiness()'s `kill_switch_selftest` field -- the observable half of spec
8's phase-5 live test.

WHAT THE FIELD MEANS. It is the conjunction of two conditions:

    cache_is_loaded() and not _killed("platform.kill_switch_selftest")

Both halves are required, and the drill is what forces the conjunction.
`cache_is_loaded()` alone never changes when a flag is killed, so
scripts/observe_kill_switch.py --expect false could never observe anything;
`_killed` alone reports "not killed" -- i.e. True -- on a function that has
never managed to Scan the table at all, which is exactly the state in which a
kill provably cannot land. Together: unreachable table -> False, reachable and
un-killed -> True, reachable and killed -> False.

ONE FLAG, DELIBERATELY. platform.kill_switch_selftest gates nothing, so its
effective value is safe to emit; reporting every flag's value here would leak
the live rollout state of every lane to anything that can invoke readiness.

AND NEVER PART OF `ok`. The live test kills this flag against PRODUCTION. If
that made readiness unhealthy, the CodeDeploy BeforeAllowTraffic hook would
fail every deployment for as long as the probe was killed -- turning a
self-test into an outage of the release pipeline. That is the single most
important assertion in this module.
"""

from unittest.mock import patch

import boto3
import pytest
from moto import mock_aws

from src.core import kill_switches, readiness
from src.core.manifest import EntrypointManifest

TABLE = "CloudAccess-KillSwitches"
SELFTEST = "platform.kill_switch_selftest"

#: No env, no protected documents, no flags: everything this module asserts is
#: about the selftest field alone, and a manifest that required anything else
#: would make `ok` depend on the fixture rather than on the field under test.
EMPTY = EntrypointManifest(required_env=(), required_protected_docs=(), flags_read=())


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


@pytest.fixture
def _real_kill_switch_seam(table):
    """Undoes tests/conftest.py's autouse stub of src.core.flags._killed, which
    checks for this fixture BY NAME in request.fixturenames. Declared (not
    autouse) so the tests that want the stubbed seam can still have it."""
    yield


def _kill(table, name: str, killed: bool = True) -> None:
    table.Table(TABLE).put_item(Item={"flag_name": name, "killed": killed, "reason": "t", "by": "t", "at": "t"})


def test_the_field_is_the_name_the_observation_script_polls():
    """scripts/observe_kill_switch.py reads this key by literal. A rename that
    only touched src/ would leave the drill silently never observing."""
    assert "kill_switch_selftest" in readiness.readiness(EMPTY)
    assert readiness.SELFTEST_FLAG == SELFTEST


def test_a_reachable_table_with_no_kill_reports_true(table, _real_kill_switch_seam):
    """The steady state the drill starts and ends in. An EMPTY table, not a
    missing one: `{}` and a never-read cache are distinguishable, and only the
    first is 'reachable'."""
    assert readiness.readiness(EMPTY)["kill_switch_selftest"] is True


def test_a_killed_selftest_flag_is_reported_false(table, _real_kill_switch_seam):
    """The transition scripts/observe_kill_switch.py --expect false measures
    against a 60s pass mark."""
    _kill(table, SELFTEST)
    kill_switches.reset_cache()

    assert readiness.readiness(EMPTY)["kill_switch_selftest"] is False


def test_unkilling_restores_the_field(table, _real_kill_switch_seam):
    """--expect true, step 7. `killed=false` is a row, not a delete, so this
    must not be confused with 'no row'."""
    _kill(table, SELFTEST)
    kill_switches.reset_cache()
    assert readiness.readiness(EMPTY)["kill_switch_selftest"] is False

    _kill(table, SELFTEST, killed=False)
    kill_switches.reset_cache()
    assert readiness.readiness(EMPTY)["kill_switch_selftest"] is True


def test_killing_another_flag_does_not_move_the_selftest_field(table, _real_kill_switch_seam):
    """ONE FLAG, DELIBERATELY: the field reports the selftest probe and nothing
    else, so an incident-time kill of a real lane can never be read off a
    readiness response by anything that can invoke it."""
    _kill(table, "github_jit.accept_requests")
    kill_switches.reset_cache()

    assert readiness.readiness(EMPTY)["kill_switch_selftest"] is True


def test_killing_the_selftest_flag_does_not_make_readiness_unhealthy(table, _real_kill_switch_seam):
    """CRITICAL. The live test kills this flag against PRODUCTION. If that made
    readiness `ok: false`, the CodeDeploy BeforeAllowTraffic hook would fail
    every deployment for as long as the probe was killed -- turning a self-test
    into an outage of the release pipeline."""
    _kill(table, SELFTEST)
    kill_switches.reset_cache()

    result = readiness.readiness(EMPTY)

    assert result["kill_switch_selftest"] is False
    assert result["ok"] is True
    assert result["flags_ok"] is True


def test_a_table_never_read_reports_false():
    """A function that has never managed to Scan the table has un-killable
    flags. The field says so -- but `ok` still does not move: `_flags_ok` owns
    the refuse-traffic decision and its semantics are unchanged here."""
    with patch("src.core.kill_switches.cache_is_loaded", return_value=False):
        result = readiness.readiness(EMPTY)

    assert result["kill_switch_selftest"] is False
    assert result["ok"] is True


def test_a_raising_probe_is_reported_false_not_raised(caplog):
    """Module rule: readiness NEVER raises. A kill-switch table outage that
    made the probe throw must become a field, not a crash that the hook cannot
    tell apart from a Lambda which could not start."""
    with patch("src.core.kill_switches.cache_is_loaded", side_effect=RuntimeError("boom")):
        result = readiness.readiness(EMPTY)

    assert result["kill_switch_selftest"] is False
    assert result["ok"] is True
    assert "readiness.kill_switch_selftest_failed" in caplog.text


def test_the_probe_routes_through_the_seam_the_conftest_guard_patches():
    """Load-bearing. tests/conftest.py stubs ``src.core.flags._killed``; a
    probe calling ``kill_switches.is_killed`` directly would slip past that
    guard and make a real DynamoDB Scan from every readiness test in the
    suite -- the regression readiness.py's _flags_ok docstring records."""
    with (
        patch("src.core.kill_switches.cache_is_loaded", return_value=True),
        patch("src.core.flags._killed", return_value=False) as killed,
    ):
        assert readiness.readiness(EMPTY)["kill_switch_selftest"] is True

    killed.assert_any_call(SELFTEST)
