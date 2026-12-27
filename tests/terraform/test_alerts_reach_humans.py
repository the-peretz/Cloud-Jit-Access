"""Every alarm that pages the alerts topic must also reach a human.

aws_sns_topic.alerts' only subscriber was the debug-agent Lambda, which failed
every invocation from 2026-09-28 while 17 alarm events were silently dropped
(it has since been removed; the topic now has no subscriber at all).
The human path is aws_sns_topic.ops_email (Chatbot -> Slack). Chatbot's config
stays pinned to that ONE topic (provider bug #39025, pinned in
test_ops_chatbot.py), so the fix is on the alarm side: each alarm that used
the alerts topic now publishes to both, through local.ops_alarm_actions.
"""

from __future__ import annotations

import re

from tests.terraform._hcl import all_tf_text, block, no_comments

ALERTS = "aws_sns_topic.alerts.arn"
OPS_EMAIL = "aws_sns_topic.ops_email.arn"
LOCAL = "local.ops_alarm_actions"

# 18 terraform blocks = 36 live alarms (for_each expands dynamodb x7,
# release_errors x6, release_duration x3, release_init_failure x6).
EXPECTED_ALARM_BLOCKS = {
    "main_lambda_errors",
    "revoke_lambda_errors",
    "main_lambda_duration",
    "dynamodb_throttles",
    "apigw_5xx",
    "api_lambda_errors",
    "api_v1_5xx",
    "waf_blocked_requests",
    "api_v1_4xx",
    "apigw_rest_4xx",
    "revoke_throttles",
    "api_lambda_throttles",
    "slack_boundary_pc_spillover",
    "release_errors",
    "release_duration",
    "release_init_failure",
    "pc_reconcile_anomalies",
    "deploy_hook_errors",
}


def _alarm_actions_by_alarm() -> dict[str, str]:
    """{resource name: normalised alarm_actions expression}, every metric alarm."""
    found: dict[str, str] = {}
    for text in all_tf_text().values():
        stripped = no_comments(text)
        for name in re.findall(r'resource\s+"aws_cloudwatch_metric_alarm"\s+"([^"]+)"', stripped):
            body = block(stripped, "aws_cloudwatch_metric_alarm", name)
            m = re.search(r"^\s*alarm_actions\s*=\s*(\[[^\]]*\]|[\w.]+)\s*$", body, re.M)
            assert m, f"alarm {name} has no single-line alarm_actions"
            found[name] = re.sub(r"\s+", " ", m.group(1))
    return found


def _local_ops_alarm_actions() -> str:
    for text in all_tf_text().values():
        m = re.search(r"^\s*ops_alarm_actions\s*=\s*(\[[^\]]*\])", no_comments(text), re.M)
        if m:
            return m.group(1)
    raise AssertionError("local.ops_alarm_actions is not defined")


def test_the_shared_local_publishes_to_both_topics():
    local = _local_ops_alarm_actions()

    assert ALERTS in local
    assert OPS_EMAIL in local


def test_every_alarm_that_pages_the_alerts_topic_also_reaches_ops_email():
    resolved = {
        name: (_local_ops_alarm_actions() if actions == LOCAL else actions)
        for name, actions in _alarm_actions_by_alarm().items()
    }

    alerts_alarms = {name for name, actions in resolved.items() if ALERTS in actions}
    assert alerts_alarms, "no alarm references the alerts topic: the scan is vacuous"
    missing = {name for name in alerts_alarms if OPS_EMAIL not in resolved[name]}
    assert not missing, f"alarms that page ONLY a topic no human reads: {sorted(missing)}"


def test_the_eighteen_formerly_alerts_only_blocks_all_use_the_shared_local():
    actions = _alarm_actions_by_alarm()

    not_shared = {name for name in EXPECTED_ALARM_BLOCKS if actions.get(name) != LOCAL}
    assert not not_shared, f"still not on {LOCAL}: {sorted(not_shared)}"
