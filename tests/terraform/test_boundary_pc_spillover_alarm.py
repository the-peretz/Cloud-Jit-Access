"""PR #28 follow-up 3: alarm on the boundary's PC spillover.

Nothing alerted when the trusted Slack boundary's Provisioned Concurrency
pool was exhausted or unhealthy -- PC=5 (trusted_authority.tf,
aws_lambda_provisioned_concurrency_config.slack_boundary_version) is a
starting point observed against 75 spillover invocations/day at PC=2
(2026-09-23), with no signal if it is ever exhausted again. This adds an
``AWS/Lambda`` ``ProvisionedConcurrencySpilloverInvocations`` alarm dimensioned
on the boundary's ``live`` alias, mirroring this file's existing alarms'
conventions (text-scan idiom matching tests/terraform/_hcl.py's own rule:
comments stripped, every assertion bounded to the one resource block).
"""

from __future__ import annotations

from tests.terraform._hcl import block as _block
from tests.terraform._hcl import no_comments as _no_comments
from tests.terraform._hcl import tf_text as _tf


def _alarms_tf() -> str:
    return _tf("alarms.tf")


def _spillover_alarm_block() -> str:
    return _no_comments(_block(_alarms_tf(), "aws_cloudwatch_metric_alarm", "slack_boundary_pc_spillover"))


def test_the_boundary_pc_spillover_alarm_exists_and_is_shaped_correctly():
    block = _spillover_alarm_block()

    assert '"ProvisionedConcurrencySpilloverInvocations"' in block
    assert "metric_name" in block
    assert 'namespace           = "AWS/Lambda"' in block
    assert 'statistic           = "Sum"' in block
    assert "period              = 3600" in block
    assert "evaluation_periods  = 1" in block
    assert 'comparison_operator = "GreaterThanOrEqualToThreshold"' in block
    assert "threshold           = 30" in block
    assert 'treat_missing_data  = "notBreaching"' in block


def test_the_alarm_is_dimensioned_on_the_boundary_function_and_its_live_alias():
    block = _spillover_alarm_block()

    # The resource ATTRIBUTE, not a literal function name -- so a rename of
    # ${var.project_name}-slack-boundary stays correct automatically.
    assert "aws_lambda_function.slack_boundary.function_name" in block
    # Every request reaches the boundary through its `live` alias
    # (api_gateway.tf/api_v1.tf both integrate aws_lambda_alias.slack_boundary_live).
    # The Resource dimension scopes the metric to that alias, which is where
    # the PC-backed version serves traffic -- a bare FunctionName-only
    # dimension set would still aggregate spillover across every
    # version/alias of this function, not just $LATEST, so it would not be
    # narrowed the same way. The alias name is asserted as the resource's own
    # attribute, not the hardcoded literal "live".
    assert "aws_lambda_alias.slack_boundary_live.name" in block
    assert '"live"' not in block, "the alias name must be the resource attribute, not a hardcoded literal"


def test_the_alarm_pages_and_announces_recovery_through_the_shared_local():
    """No new SNS topic. ok_actions was removed in fix round 1 while the topic's
    subscriber was a debug-agent Lambda that investigated recoveries too; that
    Lambda is gone, and Alexm approved adding ok_actions back on 2026-11-26 so a
    self-cleared alarm no longer looks open in the ops channel."""
    block = _spillover_alarm_block()

    assert "alarm_actions       = local.ops_alarm_actions" in block
    assert "ok_actions          = local.ops_alarm_actions" in block


def test_no_other_alarm_in_the_file_was_changed():
    """Scope discipline: this task adds exactly one new alarm. The count of
    pre-existing aws_cloudwatch_metric_alarm resources in alarms.tf must not
    shrink, and every name that existed before must still be present."""
    import re

    known_before = {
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
    }
    all_alarms = set(re.findall(r'resource "aws_cloudwatch_metric_alarm" "(\w+)"', _alarms_tf()))
    assert known_before <= all_alarms
    assert "slack_boundary_pc_spillover" in all_alarms
