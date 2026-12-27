"""src.core.kill_switches -- the 30-second process cache over the kill-switch
table.

Every semantic here comes from spec 4.4 and each one is a deliberate choice
about which way to fail:

  * a read failure keeps the LAST CACHED VALUE. A DynamoDB blip must not
    resurrect a lane an operator killed thirty seconds ago.
  * never read yet means NOT KILLED. A blip during a cold start must not take
    the platform down; the rollout defaults already fail closed, so the worst
    a wrong "not killed" can do is leave a lane in the state a reviewed PR
    put it in.
  * an unknown flag name is NOT KILLED. Rows outlive the code that read them.

Fixture shape follows tests/core/test_scim_tokens.py:29-40 -- moto's mock_aws,
a real create_table, and a cache reset around the test. botocore's Stubber
appears in zero test modules in this repo; moto is the convention.
"""

import logging

import boto3
import pytest
from moto import mock_aws

from src.core import kill_switches

TABLE = "CloudAccess-KillSwitches"


class FakeClock:
    """A monotonic clock the test drives. Wall-clock time is the wrong base
    here anyway: a Lambda sandbox is frozen between invocations and its wall
    clock jumps, while monotonic does not run during the freeze."""

    def __init__(self, start: float = 1000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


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


def _kill(table, name: str, killed: bool = True) -> None:
    table.Table(TABLE).put_item(
        Item={
            "flag_name": name,
            "killed": killed,
            "reason": "test",
            "by": "arn:aws:sts::900000001001:assumed-role/test/tester",
            "at": "2026-09-10T12:00:00+00:00",
        }
    )


class TestReadingRows:
    def test_a_killed_row_reads_as_killed(self, table):
        _kill(table, "github_jit.accept_requests")
        assert kill_switches.is_killed("github_jit.accept_requests", dynamodb=table) is True

    def test_a_row_with_killed_false_reads_as_not_killed(self, table):
        """An unkill is a killed=false row, NOT a delete -- the reason/by/at of
        both the kill and the unkill are the only record either happened."""
        _kill(table, "github_jit.accept_requests", killed=False)
        assert kill_switches.is_killed("github_jit.accept_requests", dynamodb=table) is False

    def test_a_flag_with_no_row_is_not_killed(self, table):
        assert kill_switches.is_killed("provider.revoke_via_worker", dynamodb=table) is False

    def test_an_unknown_flag_name_is_not_killed(self, table):
        """Rows outlive the code that read them, and this module does not
        import the registry -- validation of the NAME is the writer's job
        (scripts/kill_switch.py) and is_enabled's."""
        _kill(table, "some.flag.deleted.last.quarter")
        assert kill_switches.is_killed("provider.revoke_via_worker", dynamodb=table) is False

    def test_a_row_whose_killed_attribute_is_missing_is_not_killed(self, table):
        """A hand-written row is not a kill. Only an explicit killed=true is."""
        table.Table(TABLE).put_item(Item={"flag_name": "provider.revoke_via_worker"})
        assert kill_switches.is_killed("provider.revoke_via_worker", dynamodb=table) is False


class TestRefreshTiming:
    def test_the_first_call_reads_the_table(self, table):
        _kill(table, "a.flag")
        clock = FakeClock()
        assert kill_switches.is_killed("a.flag", dynamodb=table, clock=clock) is True

    def test_a_change_within_the_window_is_not_seen(self, table):
        clock = FakeClock()
        assert kill_switches.is_killed("a.flag", dynamodb=table, clock=clock) is False
        _kill(table, "a.flag")
        clock.advance(29.9)
        assert kill_switches.is_killed("a.flag", dynamodb=table, clock=clock) is False

    def test_a_change_is_seen_at_thirty_seconds(self, table):
        clock = FakeClock()
        assert kill_switches.is_killed("a.flag", dynamodb=table, clock=clock) is False
        _kill(table, "a.flag")
        clock.advance(30.0)
        assert kill_switches.is_killed("a.flag", dynamodb=table, clock=clock) is True

    def test_an_unkill_is_seen_at_thirty_seconds(self, table):
        _kill(table, "a.flag")
        clock = FakeClock()
        assert kill_switches.is_killed("a.flag", dynamodb=table, clock=clock) is True
        _kill(table, "a.flag", killed=False)
        clock.advance(30.0)
        assert kill_switches.is_killed("a.flag", dynamodb=table, clock=clock) is False

    def test_the_window_is_measured_from_the_last_successful_read(self, table):
        """Not from the last CALL. Otherwise a function invoked every 25s would
        never refresh."""
        clock = FakeClock()
        kill_switches.is_killed("a.flag", dynamodb=table, clock=clock)
        clock.advance(20.0)
        kill_switches.is_killed("a.flag", dynamodb=table, clock=clock)
        _kill(table, "a.flag")
        clock.advance(11.0)  # 31s since the last read, 11s since the last call
        assert kill_switches.is_killed("a.flag", dynamodb=table, clock=clock) is True


class TestFailureSemantics:
    def test_a_read_failure_keeps_the_last_cached_value(self, table):
        _kill(table, "a.flag")
        clock = FakeClock()
        assert kill_switches.is_killed("a.flag", dynamodb=table, clock=clock) is True

        class Exploding:
            def Table(self, name):
                raise RuntimeError("dynamodb is having a day")

        clock.advance(60.0)
        assert kill_switches.is_killed("a.flag", dynamodb=Exploding(), clock=clock) is True

    def test_never_read_yet_is_not_killed(self):
        """No table, no credentials, nothing -- and the platform stays up. A
        DynamoDB blip during a cold start must not be an outage; rollout
        defaults already fail closed."""
        kill_switches.reset_cache()

        class Exploding:
            def Table(self, name):
                raise RuntimeError("no table here")

        assert kill_switches.is_killed("a.flag", dynamodb=Exploding()) is False
        assert kill_switches.cache_is_loaded() is False

    def test_a_failed_read_does_not_reset_the_refresh_window(self, table):
        """It must RETRY on the next call, not wait another 30s. A failure is
        not a successful read."""
        _kill(table, "a.flag", killed=False)
        clock = FakeClock()
        kill_switches.is_killed("a.flag", dynamodb=table, clock=clock)

        class Exploding:
            def Table(self, name):
                raise RuntimeError("blip")

        clock.advance(31.0)
        kill_switches.is_killed("a.flag", dynamodb=Exploding(), clock=clock)
        _kill(table, "a.flag")
        assert kill_switches.is_killed("a.flag", dynamodb=table, clock=clock) is True

    def test_refresh_reports_whether_the_read_succeeded(self, table):
        assert kill_switches.refresh(dynamodb=table) is True

        class Exploding:
            def Table(self, name):
                raise RuntimeError("blip")

        assert kill_switches.refresh(dynamodb=Exploding()) is False

    def test_a_failed_read_logs_an_error_naming_the_table_and_the_exception(self, table, caplog):
        """Silent degradation is forbidden: a cache that stopped tracking the
        table must be locatable from the logs alone, so the record carries the
        table name and the exception class (never the exception's text, which
        can carry AWS-composed content)."""

        class Exploding:
            def Table(self, name):
                raise RuntimeError("blip")

        with caplog.at_level(logging.ERROR, logger="src.core.kill_switches"):
            assert kill_switches.refresh(dynamodb=Exploding()) is False

        records = [r for r in caplog.records if r.levelno == logging.ERROR]
        assert len(records) == 1
        message = records[0].getMessage()
        assert TABLE in message
        assert "RuntimeError" in message


class TestScanPagination:
    def test_every_page_of_the_scan_is_read(self, table, monkeypatch):
        """A paginated Scan whose second page is dropped would silently lose
        whichever kills sorted late -- the failure mode that looks exactly
        like 'that flag was never killed'."""
        pages = [
            {
                "Items": [{"flag_name": "first", "killed": True}],
                "LastEvaluatedKey": {"flag_name": "first"},
            },
            {"Items": [{"flag_name": "second", "killed": True}]},
        ]

        class Paginating:
            def Table(self, name):
                return self

            def scan(self, **kwargs):
                return pages.pop(0)

        assert kill_switches.is_killed("second", dynamodb=Paginating()) is True


class TestBoundedClientConfig:
    """The default boto3 resource waits 60 s to connect and 60 s to read under
    botocore's legacy retry mode. This Scan is in the CodeDeploy readiness
    hook's path (readiness reports ``cache_is_loaded``), so an unbounded
    client would let a degraded DynamoDB hang the hook past its own timeout
    instead of handing it a clean false."""

    def test_the_resource_is_built_with_the_readiness_bounds(self, monkeypatch):
        """Asserted on the Config OBJECT passed to boto3.resource, matching
        tests/core/test_readiness.py's own reasoning: botocore's client-side
        merge rewrites ``retries`` into an internal representation, and
        pinning that would couple this test to bookkeeping rather than to
        what this module requests.

        total_max_attempts=1 is EXACTLY one attempt. retries={"max_attempts":
        1} is NOT the same thing -- legacy mode reads that as one RETRY, and
        ReadTimeoutError/EndpointConnectionError are both retryable, so the
        wrong spelling doubles the worst case this bound exists to cap."""
        captured = {}
        real_resource = boto3.resource

        def _capture_resource(*args, **kwargs):
            captured["config"] = kwargs.get("config")
            return real_resource(*args, **kwargs)

        monkeypatch.setattr(boto3, "resource", _capture_resource)

        kill_switches.reset_cache()
        try:
            with mock_aws():
                resource = kill_switches._get_dynamodb()
        finally:
            kill_switches.reset_cache()

        config = captured["config"]
        assert config is not None, "no botocore Config was passed to boto3.resource"
        assert config.connect_timeout == 2
        assert config.read_timeout == 3
        assert config.retries == {"total_max_attempts": 1}

        # ...and the bounds actually survive onto the resource's client, which
        # is the object that does the waiting.
        effective = resource.meta.client.meta.config
        assert effective.connect_timeout == 2
        assert effective.read_timeout == 3
        assert effective.retries["total_max_attempts"] == 1

    def test_the_resource_is_cached_and_reset_cache_drops_it(self):
        """The bounded config must not be paid per call, and reset_cache()
        must still drop the resource -- the seam every other test relies on."""
        kill_switches.reset_cache()
        try:
            with mock_aws():
                first = kill_switches._get_dynamodb()
                assert kill_switches._get_dynamodb() is first
                kill_switches.reset_cache()
                assert kill_switches._get_dynamodb() is not first
        finally:
            kill_switches.reset_cache()
