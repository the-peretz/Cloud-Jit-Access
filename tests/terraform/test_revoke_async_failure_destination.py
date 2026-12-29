"""Task 8 (GROW-0): the revoke function's async invokes get an on_failure SQS destination and a depth alarm."""

from __future__ import annotations

import re

from tests.terraform._hcl import REPO_ROOT, block, no_comments, policy_statements, tf_text

FILE = "revoke_async_failures.tf"
RUNBOOK = REPO_ROOT / "docs" / "runbooks" / "expiry-backstop.md"


def _b(rtype: str, name: str) -> str:
    return no_comments(block(tf_text(FILE), rtype, name))


def test_queue_is_sse_with_14_day_retention():
    q = _b("aws_sqs_queue", "revoke_async_failures")
    assert re.search(r'name\s*=\s*"\$\{var\.project_name\}-revoke-async-failures"', q)
    assert re.search(r"message_retention_seconds\s*=\s*1209600\b", q)
    assert re.search(r"sqs_managed_sse_enabled\s*=\s*true", q)


def test_event_invoke_config_targets_the_live_alias_with_pinned_defaults():
    c = _b("aws_lambda_function_event_invoke_config", "revoke_live")
    assert re.search(r"function_name\s*=\s*aws_lambda_function\.revoke\.function_name", c)
    assert re.search(r"qualifier\s*=\s*aws_lambda_alias\.revoke_live\.name", c)
    assert re.search(r"maximum_retry_attempts\s*=\s*2\b", c)
    assert re.search(r"maximum_event_age_in_seconds\s*=\s*21600\b", c)
    assert re.search(r"on_failure\s*\{\s*destination\s*=\s*aws_sqs_queue\.revoke_async_failures\.arn\s*\}", c)
    assert re.search(r"depends_on\s*=\s*\[aws_iam_role_policy\.revoke_async_failure_destination\]", c)


def test_policy_grants_only_sendmessage_on_the_queue_and_is_on_revoke_exec():
    p = _b("aws_iam_role_policy", "revoke_async_failure_destination")
    assert re.search(r"role\s*=\s*aws_iam_role\.revoke_exec\.id", p)
    stmts = policy_statements(p)
    assert len(stmts) == 1
    s = stmts[0]
    assert re.search(r'Action\s*=\s*\[?\s*"sqs:SendMessage"\s*\]?', s)
    assert re.search(r"Resource\s*=\s*\[?\s*aws_sqs_queue\.revoke_async_failures\.arn\s*\]?", s)
    assert s.count("sqs:") == 1


def test_alarm_shape():
    a = _b("aws_cloudwatch_metric_alarm", "revoke_async_failures_depth")
    assert re.search(r'namespace\s*=\s*"AWS/SQS"', a)
    assert re.search(r'metric_name\s*=\s*"ApproximateNumberOfMessagesVisible"', a)
    assert re.search(r'statistic\s*=\s*"Maximum"', a)
    assert re.search(r"period\s*=\s*300\b", a)
    assert re.search(r"evaluation_periods\s*=\s*1\b", a)
    assert re.search(r'comparison_operator\s*=\s*"GreaterThanThreshold"', a)
    assert re.search(r"threshold\s*=\s*0\b", a)
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', a)
    assert re.search(r"alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]", a)
    assert "ok_actions" not in a
    assert re.search(r"QueueName\s*=\s*aws_sqs_queue\.revoke_async_failures\.name", a)
    for word in ("EVERY async", "user_email", "aws sqs receive-message", "purge"):
        assert word in block(tf_text(FILE), "aws_cloudwatch_metric_alarm", "revoke_async_failures_depth")


def test_the_file_never_declares_an_alias():
    # Referencing the alias (qualifier = ...name) is fine and changes nothing on it; declaring one is not.
    assert not re.search(r'resource\s+"aws_lambda_alias"', tf_text(FILE))
    assert not re.search(r"aws_lambda_alias\.revoke_live\.(function_version|arn)\b", no_comments(tf_text(FILE)))


def test_runbook_section():
    text = RUNBOOK.read_text()
    assert "Revoke async-failure queue" in text
    assert "revoke-async-failures" in text
    assert "aws sqs receive-message" in text
    assert "aws sqs purge-queue" in text
    assert "make deploy" not in text
    assert "aws sqs delete-message" in text
    assert "caught by the sweep anyway" not in text
    assert "revoke.expiry_sweep_auto_revoke" in text
    # triage (receive then delete-message) precedes any purge; purge is an explicit last resort
    assert (
        text.index("aws sqs receive-message") < text.index("aws sqs delete-message") < text.index("aws sqs purge-queue")
    )
    assert "last resort" in text[text.index("aws sqs delete-message") :].lower()
    assert "caught by the sweep anyway" not in tf_text(FILE)
