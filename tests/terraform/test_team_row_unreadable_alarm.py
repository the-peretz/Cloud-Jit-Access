"""A team grant row that offboarding cannot read pages ops.

The store logs one fixed line. The revoke worker and the slack-boundary both
read a person's grants, so one metric filter per log group feeds one alarm.
"""

from __future__ import annotations

import logging
import re

import boto3
from moto import mock_aws

from src.github_jit.team_entitlement_store import TeamEntitlementStore
from tests.terraform._hcl import block, no_comments, tf_text

TOKEN = "github_jit.team_store.row_unreadable grant_id="
STORE_LOGGER = "src.github_jit.team_entitlement_store"
FILTERS = {
    "github_team_row_unreadable_boundary": "slack_boundary",
    "github_team_row_unreadable_revoke": "revoke",
}


def _filter(name: str) -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_log_metric_filter", name))


def _logged_line(caplog) -> str:
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        store = TeamEntitlementStore(table_name="t", dynamodb_client=client)
        store._query = lambda *args, **kwargs: [{"pk": {"S": "k"}, "grant_id": {"S": "g-1"}}]
        store._item = lambda *args: {}
        with caplog.at_level(logging.ERROR, logger=STORE_LOGGER):
            assert store.read_open_temporary("42") == ([], 1)
    [line] = [record.getMessage() for record in caplog.records if record.name == STORE_LOGGER]
    return line


def test_the_line_for_a_damaged_current_row_matches_the_alarm(caplog):
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        store = TeamEntitlementStore(table_name="t", dynamodb_client=client)
        store._query = lambda *args, **kwargs: [{"pk": {"S": "k"}}]
        store._item = lambda *args: {"temporary_grant_id": {"N": "1"}}
        with caplog.at_level(logging.ERROR, logger=STORE_LOGGER):
            assert store.held_temporary_for_user("42") == []
    [line] = [record.getMessage() for record in caplog.records if record.name == STORE_LOGGER]
    assert TOKEN in line


def test_the_unreadable_row_alarm(caplog):
    line = _logged_line(caplog)
    seen = set()
    for name, group in FILTERS.items():
        metric_filter = _filter(name)
        [term] = re.findall(r'pattern\s*=\s*"\\"(.+)\\""', metric_filter)
        assert term == TOKEN and term in line, "a quoted term is a substring match"
        assert re.search(rf"log_group_name\s*=\s*aws_cloudwatch_log_group\.{group}\.name", metric_filter)
        assert re.search(r'value\s*=\s*"1"', metric_filter)
        assert re.search(r"default_value\s*=\s*0\b", metric_filter)
        seen.add(
            (
                re.search(r'\bname\s*=\s*"(GithubTeamRowUnreadable)"', metric_filter).group(1),
                re.search(r'namespace\s*=\s*"(CloudAccessBot/GitHubJit)"', metric_filter).group(1),
            )
        )
    assert len(seen) == 1

    alarm = no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_metric_alarm", "github_team_row_unreadable"))
    reference = "aws_cloudwatch_log_metric_filter.github_team_row_unreadable_boundary.metric_transformation[0]"
    for pattern in (
        rf"metric_name\s*=\s*{re.escape(reference)}\.name",
        rf"namespace\s*=\s*{re.escape(reference)}\.namespace",
        r'comparison_operator\s*=\s*"GreaterThanThreshold"',
        r"evaluation_periods\s*=\s*1\b",
        r"threshold\s*=\s*0\b",
        r"period\s*=\s*300\b",
        r'statistic\s*=\s*"Sum"',
        r'treat_missing_data\s*=\s*"notBreaching"',
        r"alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]",
    ):
        assert re.search(pattern, alarm), pattern
    assert "ok_actions" not in alarm
    assert TOKEN.split()[0] in alarm
    for text in (alarm, *(_filter(name) for name in FILTERS)):
        assert not re.search(r"^\s*(count|for_each)\s*=", text, re.MULTILINE)
