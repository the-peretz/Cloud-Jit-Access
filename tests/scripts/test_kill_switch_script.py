"""scripts/kill_switch.py -- the operator write path.

moto rather than botocore.stub.Stubber: Stubber appears in zero test modules in
this repository and moto's ``mock_aws`` is the convention everywhere
(tests/core/test_scim_tokens.py, tests/core/test_agent_grants.py and seventeen
others). moto also covers STS and SSM, so the whole script -- write, caller
identity, token read -- runs against one fake and makes no real AWS call.

Table names come from ``src.config.get_table_name`` rather than from literals,
so the fixture and the code under test cannot disagree about which table is
being exercised.

Task 6's ``announce`` has no ``dynamodb=`` seam: it reads ops_channel through
the real ``src.services.dynamo.get_config_value``, which owns a module-global
resource. Hence ``reset_dynamodb()`` inside the mock, and hence the NOT
ANNOUNCED assertions read ``capsys``'s stderr rather than caplog -- the script
prints that line instead of logging it precisely so it survives a
Lambda-shaped logging config.
"""

import json
from datetime import datetime, timezone

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

import src.core.kill_switches as kill_switches
import src.services.dynamo as dynamo
from scripts import kill_switch
from src.config import get_table_name

#: A real registry name (global constraints: the tree's flag names).
FLAG = "provider.revoke_via_worker"
#: A second real one, used to prove the refusal lists the registry.
OTHER_FLAG = "github_jit.accept_requests"
UNKNOWN = "not.a.real.flag"

NOW = datetime(2026, 9, 10, 14, 30, 0, tzinfo=timezone.utc)
#: Distinct stamps so a kill, the unkill that follows and a re-kill are each
#: told apart in the one row they share.
LATER = datetime(2026, 9, 10, 15, 30, 0, tzinfo=timezone.utc)
LATEST = datetime(2026, 9, 10, 16, 30, 0, tzinfo=timezone.utc)
OPS_CHANNEL = "C0OPS"


def _create_tables():
    resource = boto3.resource("dynamodb", region_name="us-east-1")
    resource.create_table(
        TableName=get_table_name("kill_switches"),
        KeySchema=[{"AttributeName": "flag_name", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "flag_name", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    resource.create_table(
        TableName=get_table_name("config"),
        KeySchema=[{"AttributeName": "config_key", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "config_key", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    resource.Table(get_table_name("config")).put_item(Item={"config_key": "ops_channel", "config_value": OPS_CHANNEL})
    return resource


@pytest.fixture
def aws():
    """Both tables plus a configured ops channel, under one moto mock.

    ``reset_dynamodb`` and ``reset_cache`` run on entry AND on exit: on entry so
    the module globals bind to the mock, on exit so a moto-bound resource cannot
    leak into the rest of the suite.
    """
    with mock_aws():
        dynamo.reset_dynamodb()
        kill_switches.reset_cache()
        yield _create_tables()
        dynamo.reset_dynamodb()
        kill_switches.reset_cache()


@pytest.fixture
def no_tables():
    """A mock with no tables at all -- the DynamoDB-write-failure case."""
    with mock_aws():
        dynamo.reset_dynamodb()
        kill_switches.reset_cache()
        yield
        dynamo.reset_dynamodb()
        kill_switches.reset_cache()


def _row(resource, name=FLAG):
    return resource.Table(get_table_name("kill_switches")).get_item(Key={"flag_name": name})["Item"]


def _rows(resource):
    return resource.Table(get_table_name("kill_switches")).scan()["Items"]


class RecordingSlack:
    def __init__(self, token=None):
        self.token = token
        self.calls = []

    def chat_postMessage(self, **kwargs):
        self.calls.append(kwargs)
        return {"ok": True, "ts": "1.0"}


class TestRegistryValidation:
    def test_an_unregistered_name_is_refused(self, aws):
        with pytest.raises(SystemExit) as excinfo:
            kill_switch.kill(UNKNOWN, "because", dynamodb=aws)
        assert "is not a registered flag" in str(excinfo.value)

    def test_the_refusal_is_a_non_zero_exit(self, aws):
        """SystemExit with a string payload exits 1; an operator's shell must
        see a failure, not a silent success."""
        with pytest.raises(SystemExit) as excinfo:
            kill_switch.kill(UNKNOWN, "because", dynamodb=aws)
        assert excinfo.value.code != 0

    def test_the_refusal_lists_the_registered_names(self, aws):
        """An operator who mistyped needs the right spelling in front of them,
        not a second round trip to a source file."""
        with pytest.raises(SystemExit) as excinfo:
            kill_switch.kill(UNKNOWN, "typo", dynamodb=aws)
        message = str(excinfo.value)
        assert FLAG in message
        assert OTHER_FLAG in message

    def test_nothing_is_written_when_the_name_is_refused(self, aws):
        with pytest.raises(SystemExit):
            kill_switch.kill(UNKNOWN, "because", dynamodb=aws)
        assert aws.Table(get_table_name("kill_switches")).scan()["Items"] == []

    def test_a_refusal_builds_no_aws_client(self, monkeypatch):
        """Asserted, not inferred: the refusal path runs with boto3 replaced by
        an object that raises if anything asks it for a client or a resource.
        No moto, no fixture -- if validation ever moved below the first client
        construction this test is the one that notices."""

        class ExplodingBoto3:
            def client(self, *args, **kwargs):
                raise AssertionError("an AWS client was built for a refused flag")

            def resource(self, *args, **kwargs):
                raise AssertionError("an AWS resource was built for a refused flag")

        monkeypatch.setattr(kill_switch, "boto3", ExplodingBoto3())
        with pytest.raises(SystemExit):
            kill_switch.kill(UNKNOWN, "because")

    def test_unkill_validates_too(self, aws):
        with pytest.raises(SystemExit) as excinfo:
            kill_switch.unkill(UNKNOWN, dynamodb=aws)
        assert "is not a registered flag" in str(excinfo.value)

    def test_the_cli_refuses_an_unregistered_name(self, aws):
        with pytest.raises(SystemExit) as excinfo:
            kill_switch.main(["kill", "--flag", UNKNOWN, "--reason", "r"])
        assert excinfo.value.code != 0


class TestTheWrittenRow:
    def test_a_kill_writes_every_field(self, aws):
        item = kill_switch.kill(FLAG, "intake storm, INC-412", dynamodb=aws, now=NOW)
        assert item["flag_name"] == FLAG
        assert item["killed"] is True
        assert item["reason"] == "intake storm, INC-412"
        assert item["at"] == "2026-09-10T14:30:00+00:00"
        assert item["by"].startswith("arn:aws:")

    def test_the_row_lands_in_dynamodb(self, aws):
        kill_switch.kill(FLAG, "r", dynamodb=aws, now=NOW)
        row = _row(aws)
        assert row["killed"] is True
        assert row["reason"] == "r"

    def test_killed_is_a_dynamodb_bool_not_a_string(self, aws):
        """The reader tests ``item.get("killed") is True``. A string "true"
        would Scan cleanly and kill nothing, so the wire type is the contract."""
        kill_switch.kill(FLAG, "r", dynamodb=aws, now=NOW)
        raw = boto3.client("dynamodb", region_name="us-east-1").get_item(
            TableName=get_table_name("kill_switches"),
            Key={"flag_name": {"S": FLAG}},
        )["Item"]
        assert raw["killed"] == {"BOOL": True}
        assert raw["flag_name"] == {"S": FLAG}

    def test_at_is_iso_8601_utc(self, aws):
        item = kill_switch.kill(FLAG, "r", dynamodb=aws, now=NOW)
        parsed = datetime.fromisoformat(item["at"])
        assert parsed.tzinfo is not None
        assert parsed.utcoffset().total_seconds() == 0

    def test_by_comes_from_the_caller_identity(self, aws):
        class FakeSts:
            def get_caller_identity(self):
                return {"Arn": "arn:aws:sts::900000001001:assumed-role/Admin/alexm"}

        item = kill_switch.kill(FLAG, "r", dynamodb=aws, sts=FakeSts())
        assert item["by"] == "arn:aws:sts::900000001001:assumed-role/Admin/alexm"
        assert _row(aws)["by"] == "arn:aws:sts::900000001001:assumed-role/Admin/alexm"

    def test_an_empty_reason_is_refused(self, aws):
        """The reason is the only record of why the lane went off."""
        with pytest.raises(SystemExit):
            kill_switch.kill(FLAG, "   ", dynamodb=aws)
        assert aws.Table(get_table_name("kill_switches")).scan()["Items"] == []

    def test_an_unkill_writes_killed_false_and_does_not_delete(self, aws):
        kill_switch.kill(FLAG, "r", dynamodb=aws, now=NOW)
        kill_switch.unkill(FLAG, dynamodb=aws, now=NOW)
        row = _row(aws)
        assert row["killed"] is False
        assert row["unkilled_by"].startswith("arn:aws:")
        assert row["unkilled_at"] == "2026-09-10T14:30:00+00:00"

    def test_an_unkill_preserves_the_kills_reason_by_and_at(self, aws):
        """THE AUDIT TRAIL. An unkill that replaced the row would destroy the
        only record of why the lane went off, at exactly the moment the
        incident is being written up."""
        killed = kill_switch.kill(FLAG, "intake storm, INC-412", dynamodb=aws, now=NOW)
        kill_switch.unkill(FLAG, dynamodb=aws, now=LATER)
        row = _row(aws)
        assert row["reason"] == "intake storm, INC-412"
        assert row["by"] == killed["by"]
        assert row["at"] == "2026-09-10T14:30:00+00:00"
        # ...and the unkill records ITSELF, separately.
        assert row["unkilled_at"] == "2026-09-10T15:30:00+00:00"
        assert row["unkilled_by"].startswith("arn:aws:")

    def test_the_returned_row_is_the_full_stored_row(self, aws):
        kill_switch.kill(FLAG, "first", dynamodb=aws, now=NOW)
        returned = kill_switch.unkill(FLAG, dynamodb=aws, now=LATER)
        assert returned == _row(aws)
        assert returned["reason"] == "first"

    def test_unkilling_a_flag_with_no_row_succeeds(self, aws):
        """Nothing to refuse: the lane is already at its rollout value, and an
        error would send an operator hunting a problem that does not exist."""
        assert _rows(aws) == []
        item = kill_switch.unkill(FLAG, dynamodb=aws, now=NOW)
        assert item["killed"] is False
        assert item["unkilled_at"] == "2026-09-10T14:30:00+00:00"
        assert "reason" not in item
        row = _row(aws)
        assert row["killed"] is False

    def test_a_re_kill_refreshes_reason_by_and_at_and_clears_the_unkill(self, aws):
        kill_switch.kill(FLAG, "first", dynamodb=aws, now=NOW)
        kill_switch.unkill(FLAG, dynamodb=aws, now=LATER)
        kill_switch.kill(FLAG, "second", dynamodb=aws, now=LATEST)
        row = _row(aws)
        assert row["killed"] is True
        assert row["reason"] == "second"
        assert row["at"] == "2026-09-10T16:30:00+00:00"
        # A stale unkilled_* pair would read as though the lane were restored.
        assert "unkilled_by" not in row
        assert "unkilled_at" not in row

    def test_a_second_kill_overwrites_rather_than_erroring(self, aws):
        kill_switch.kill(FLAG, "first", dynamodb=aws, now=NOW)
        kill_switch.kill(FLAG, "second", dynamodb=aws, now=NOW)
        assert _row(aws)["reason"] == "second"

    def test_kill_accepts_and_ignores_an_ssm_client(self, aws):
        """Task 6 keeps the brief's ``ssm=`` kwarg so a caller written against
        the interface block cannot TypeError. It must never be touched: a
        failure to announce cannot be allowed to abort a write."""

        class ExplodingSsm:
            def get_parameter(self, **kwargs):
                raise AssertionError("the write path must not read SSM")

        item = kill_switch.kill(FLAG, "r", dynamodb=aws, ssm=ExplodingSsm(), now=NOW)
        assert item["killed"] is True


class TestReaderRoundTrip:
    """The contract that matters most: the writer and the reader agree."""

    def test_a_kill_is_visible_to_is_killed(self, aws):
        kill_switch.kill(FLAG, "r", dynamodb=aws, now=NOW)
        kill_switches.reset_cache()
        assert kill_switches.is_killed(FLAG, dynamodb=aws) is True

    def test_an_unkill_is_visible_to_is_killed(self, aws):
        kill_switch.kill(FLAG, "r", dynamodb=aws, now=NOW)
        kill_switches.reset_cache()
        assert kill_switches.is_killed(FLAG, dynamodb=aws) is True
        kill_switch.unkill(FLAG, dynamodb=aws, now=NOW)
        kill_switches.reset_cache()
        assert kill_switches.is_killed(FLAG, dynamodb=aws) is False

    def test_an_untouched_flag_is_not_killed(self, aws):
        kill_switch.kill(FLAG, "r", dynamodb=aws, now=NOW)
        kill_switches.reset_cache()
        assert kill_switches.is_killed(OTHER_FLAG, dynamodb=aws) is False


class TestAnnouncement:
    def test_it_posts_to_the_configured_ops_channel(self, aws):
        slack = RecordingSlack()
        item = kill_switch.kill(FLAG, "INC-412", dynamodb=aws, now=NOW)
        assert kill_switch.announce(item, slack_client=slack) is True
        assert slack.calls[0]["channel"] == OPS_CHANNEL

    def test_the_message_names_the_flag_the_reason_and_the_operator(self, aws):
        slack = RecordingSlack()
        item = kill_switch.kill(FLAG, "INC-412", dynamodb=aws, now=NOW)
        kill_switch.announce(item, slack_client=slack)
        text = slack.calls[0]["text"]
        assert FLAG in text
        assert "INC-412" in text
        assert item["by"] in text
        assert "KILLED" in text

    def test_an_unkill_announces_as_unkilled(self, aws):
        slack = RecordingSlack()
        item = kill_switch.unkill(FLAG, dynamodb=aws, now=NOW)
        kill_switch.announce(item, slack_client=slack)
        assert "UNKILLED" in slack.calls[0]["text"]

    def test_an_unkill_announces_its_own_operator_not_the_killers(self, aws):
        """The row now carries BOTH operators. Naming the killer as the person
        who restored the lane would mislead the incident channel."""

        class FakeSts:
            def __init__(self, arn):
                self.arn = arn

            def get_caller_identity(self):
                return {"Arn": self.arn}

        killer = "arn:aws:sts::900000001001:assumed-role/Admin/killer"
        restorer = "arn:aws:sts::900000001001:assumed-role/Admin/restorer"
        kill_switch.kill(FLAG, "INC-412", dynamodb=aws, sts=FakeSts(killer), now=NOW)
        item = kill_switch.unkill(FLAG, dynamodb=aws, sts=FakeSts(restorer), now=LATER)

        slack = RecordingSlack()
        assert kill_switch.announce(item, slack_client=slack) is True
        text = slack.calls[0]["text"]
        by_line = next(line for line in text.splitlines() if line.startswith("> by:"))
        assert restorer in by_line
        assert killer not in by_line
        # The kill it restores is still quoted, attributed to the killer.
        assert killer in text
        assert "INC-412" in text

    def test_an_unkill_with_no_prior_row_still_announces(self, aws):
        """No kill to quote means no `reason`/`by` keys. A KeyError here would
        be swallowed into a spurious NOT ANNOUNCED."""
        slack = RecordingSlack()
        item = kill_switch.unkill(FLAG, dynamodb=aws, now=NOW)
        assert kill_switch.announce(item, slack_client=slack) is True
        assert "UNKILLED" in slack.calls[0]["text"]

    def test_a_slack_failure_returns_false_and_does_not_raise(self, aws, capsys):
        """THE POINT OF THE WHOLE BEST-EFFORT DESIGN. The row is already
        written; an incident-time kill must not be undone by a Slack outage."""

        class Exploding:
            def chat_postMessage(self, **kwargs):
                raise RuntimeError("slack is down")

        item = kill_switch.kill(FLAG, "r", dynamodb=aws, now=NOW)
        assert kill_switch.announce(item, slack_client=Exploding()) is False
        captured = capsys.readouterr()
        assert "NOT ANNOUNCED exception_class=RuntimeError" in captured.err
        assert _row(aws)["killed"] is True

    def test_an_ssm_failure_returns_false_and_names_the_class(self, aws, capsys):
        """The operator whose profile cannot decrypt the SecureString still
        gets the write. ``slack_client`` is left None so the SSM path runs."""

        class ExplodingSsm:
            def get_parameter(self, **kwargs):
                raise RuntimeError("AccessDeniedException")

        item = kill_switch.kill(FLAG, "r", dynamodb=aws, now=NOW)
        assert kill_switch.announce(item, ssm=ExplodingSsm()) is False
        assert "NOT ANNOUNCED exception_class=RuntimeError" in capsys.readouterr().err

    def test_a_missing_ops_channel_returns_false(self, aws, capsys):
        aws.Table(get_table_name("config")).delete_item(Key={"config_key": "ops_channel"})
        slack = RecordingSlack()
        item = kill_switch.kill(FLAG, "r", dynamodb=aws, now=NOW)
        assert kill_switch.announce(item, slack_client=slack) is False
        assert "NOT ANNOUNCED reason=no_ops_channel" in capsys.readouterr().err
        assert slack.calls == []

    def test_a_malformed_item_returns_false_rather_than_raising(self, aws, capsys):
        """announce's documented contract is that it never raises."""
        assert kill_switch.announce({"killed": True}, slack_client=RecordingSlack()) is False
        assert "NOT ANNOUNCED exception_class=KeyError" in capsys.readouterr().err

    def test_the_token_is_read_from_the_named_ssm_parameter(self, aws, monkeypatch):
        """Pins the default parameter name and the WithDecryption read."""
        seen = {}

        class RecordingSsm:
            def get_parameter(self, **kwargs):
                seen.update(kwargs)
                return {"Parameter": {"Value": "xoxb-ops"}}

        slack = RecordingSlack()
        monkeypatch.setattr("slack_sdk.WebClient", lambda token: RecordingSlack(token=token))
        item = kill_switch.kill(FLAG, "r", dynamodb=aws, now=NOW)
        assert kill_switch.announce(item, ssm=RecordingSsm(), slack_client=slack) is True
        # slack_client supplied -> SSM is not consulted at all.
        assert seen == {}
        assert kill_switch.announce(item, ssm=RecordingSsm()) is True
        assert seen == {"Name": kill_switch.OPS_BOT_TOKEN_PARAMETER, "WithDecryption": True}
        assert seen["Name"] == "/cloud-access-bot/ops-bot-token"


class TestCli:
    def test_kill_exits_zero_and_prints_the_row_as_json(self, aws, capsys, monkeypatch):
        monkeypatch.setattr(kill_switch, "announce", lambda item, **kw: True)
        assert kill_switch.main(["kill", "--flag", FLAG, "--reason", "INC-412"]) == 0
        captured = capsys.readouterr()
        printed = json.loads(captured.out)
        assert printed["flag_name"] == FLAG
        assert printed["killed"] is True
        assert printed["reason"] == "INC-412"
        assert _row(aws)["killed"] is True

    def test_a_failed_announcement_still_exits_zero_and_shouts(self, aws, capsys, monkeypatch):
        monkeypatch.setattr(kill_switch, "announce", lambda item, **kw: False)
        assert kill_switch.main(["kill", "--flag", FLAG, "--reason", "r"]) == 0
        captured = capsys.readouterr()
        assert "NOT ANNOUNCED" in captured.err
        assert json.loads(captured.out)["killed"] is True
        assert _row(aws)["killed"] is True

    def test_an_unreadable_token_exits_zero_naming_the_exception(self, aws, capsys):
        """End to end with no monkeypatching of announce: moto has no such SSM
        parameter, so the real announcement path fails the way an operator
        without decrypt permission would see it."""
        assert kill_switch.main(["kill", "--flag", FLAG, "--reason", "r"]) == 0
        captured = capsys.readouterr()
        assert "*** NOT ANNOUNCED ***" in captured.err
        # Literally the class, not just the prefix: moto raises ParameterNotFound
        # for the SecureString this operator profile cannot read.
        assert "NOT ANNOUNCED exception_class=ParameterNotFound" in captured.err
        assert json.loads(captured.out)["killed"] is True
        assert _row(aws)["killed"] is True

    def test_the_cli_announces_on_the_happy_path(self, aws, capsys, monkeypatch):
        recorder = RecordingSlack()
        boto3.client("ssm", region_name="us-east-1").put_parameter(
            Name=kill_switch.OPS_BOT_TOKEN_PARAMETER,
            Value="xoxb-ops",
            Type="SecureString",
        )
        monkeypatch.setattr("slack_sdk.WebClient", lambda token: recorder)
        assert kill_switch.main(["kill", "--flag", FLAG, "--reason", "INC-412"]) == 0
        captured = capsys.readouterr()
        assert "Announced to the ops channel" in captured.err
        assert json.loads(captured.out)["killed"] is True
        assert recorder.calls[0]["channel"] == OPS_CHANNEL

    def test_slack_token_param_is_accepted_after_the_subcommand(self, aws, monkeypatch):
        """Task 6 put --slack-token-param on a shared parent parser so it works
        after the subcommand; the Makefile in Task 8 depends on that."""
        tokens = []
        boto3.client("ssm", region_name="us-east-1").put_parameter(
            Name="/custom/ops-token", Value="xoxb-custom", Type="SecureString"
        )
        monkeypatch.setattr("slack_sdk.WebClient", lambda token: RecordingSlack(token=token))
        parameters = []
        original = kill_switch.announce

        def spy(item, **kwargs):
            parameters.append(kwargs.get("token_parameter"))
            result = original(item, **kwargs)
            tokens.append(result)
            return result

        monkeypatch.setattr(kill_switch, "announce", spy)
        assert (
            kill_switch.main(
                [
                    "kill",
                    "--flag",
                    FLAG,
                    "--reason",
                    "r",
                    "--slack-token-param",
                    "/custom/ops-token",
                ]
            )
            == 0
        )
        # The custom parameter reached announce AND was the one actually read:
        # only /custom/ops-token exists in this mock, so a True result proves it.
        assert parameters == ["/custom/ops-token"]
        assert tokens == [True]

    def test_unkill_from_the_cli(self, aws, monkeypatch):
        monkeypatch.setattr(kill_switch, "announce", lambda item, **kw: True)
        kill_switch.main(["kill", "--flag", FLAG, "--reason", "r"])
        kill_switch.main(["unkill", "--flag", FLAG])
        row = _row(aws)
        assert row["killed"] is False
        # The kill's own record survives the unkill; see TestWrite.
        assert row["reason"] == "r"
        assert row["unkilled_by"].startswith("arn:aws:")

    def test_reason_is_required_by_the_parser_for_a_kill(self, aws):
        with pytest.raises(SystemExit) as excinfo:
            kill_switch.main(["kill", "--flag", FLAG])
        assert excinfo.value.code == 2

    def test_a_flag_is_required(self, aws):
        with pytest.raises(SystemExit) as excinfo:
            kill_switch.main(["unkill"])
        assert excinfo.value.code == 2


class TestDynamoWriteFailure:
    def test_a_write_failure_is_not_swallowed(self, no_tables, capsys):
        """No kill-switches table: the operator must see a hard failure, never
        a printed row for a write that did not happen."""
        with pytest.raises(ClientError):
            kill_switch.main(["kill", "--flag", FLAG, "--reason", "r"])
        assert capsys.readouterr().out == ""
