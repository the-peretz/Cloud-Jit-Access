"""main-lambda-errors must not page on the deliberate submission-delivery lease retry.

src/services/submission_delivery.py raises SubmissionDeliveryInProgress on purpose
when a second worker loses the delivery lease. That raise is an AWS/Lambda Errors
datapoint, so the alarm subtracts a log-filter count of the runtime's unhandled-
exception line for exactly that class. The filter pattern is start-anchored so
logged input can never be counted as that line. Comments stripped and every
assertion bounded to one resource block (tests/terraform/_hcl.py RULES 1/2).
"""

from __future__ import annotations

import re

from tests.terraform._hcl import block, no_comments, tf_text


def _filter() -> str:
    return no_comments(
        block(tf_text("alarms.tf"), "aws_cloudwatch_log_metric_filter", "main_submission_delivery_lease_retry")
    )


def _alarm() -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_metric_alarm", "main_lambda_errors"))


def _cloudwatch_pattern() -> str:
    """The value CloudWatch receives: the HCL string with its \\\\ escapes undone, minus the % delimiters."""
    hcl = re.search(r'pattern\s*=\s*"((?:[^"\\]|\\.)*)"', _filter()).group(1)
    unescaped = hcl.replace("\\\\", "\\")
    assert unescaped.startswith("%") and unescaped.endswith("%"), unescaped
    return unescaped[1:-1]


def _query_body(query_id: str) -> str:
    """The metric block of one metric_query, found by its id, with comments already stripped."""
    a = _alarm()
    start = re.search(rf'metric_query\s*\{{\s*id\s*=\s*"{query_id}"', a)
    assert start, f"no metric_query with id {query_id}"
    rest = a[start.end() :]
    end = re.search(r"\n  \}", rest)
    return rest[: end.start()] if end else rest


def test_the_pattern_is_the_anchored_class_name_line():
    """A rename of the class fails here instead of silently re-arming the page."""
    from src.services.submission_delivery import SubmissionDeliveryInProgress

    expected = '"%^\\\\[ERROR\\\\] ' + SubmissionDeliveryInProgress.__name__ + ': %"'
    assert f"pattern        = {expected}" in _filter(), _filter()


def test_the_pattern_matches_the_runtime_line_only():
    from src.services.submission_delivery import SubmissionDeliveryInProgress

    name = SubmissionDeliveryInProgress.__name__
    pattern = re.compile(_cloudwatch_pattern())
    runtime_line = f"[ERROR] {name}: submission delivery is already active\rTraceback (most recent call last):"
    handled_bolt_line = (
        "[ERROR]\t2026-10-21T09:26:50.468Z\treq\tFailed to run a middleware "
        "(error: submission delivery is already active)\rTraceback (most recent call last):\r  ...\r"
        f"src.services.submission_delivery.{name}: submission delivery is already active"
    )
    spoofed_logged_input = f"[INFO]\t2026-10-21T09:26:50.468Z\treq\tjustification=[ERROR] {name}: spoof"
    lazy_listener_line = "[ERROR] RuntimeError: Slack Bolt lazy listener failed\rTraceback"

    assert pattern.search(runtime_line)
    assert not pattern.search(handled_bolt_line)
    assert not pattern.search(spoofed_logged_input)
    assert not pattern.search(lazy_listener_line)


def test_the_pattern_is_start_anchored():
    """An anchor regression (dropping the leading ^) must fail here, not only in the behaviour test above."""
    assert _cloudwatch_pattern().startswith("^")


def test_the_filter_reads_the_main_log_group_by_reference_and_counts_one():
    f = _filter()
    assert re.search(r"log_group_name\s*=\s*aws_cloudwatch_log_group\.main\.name", f)
    assert re.search(r'value\s*=\s*"1"', f)
    assert re.search(r"default_value\s*=\s*0\b", f), "without a default the filter's own series has no datapoints"


def test_the_errors_query_still_reads_aws_lambda_errors_for_the_main_function():
    body = _query_body("errors")
    assert re.search(r'metric_name\s*=\s*"Errors"', body)
    assert re.search(r'namespace\s*=\s*"AWS/Lambda"', body)
    assert re.search(r'stat\s*=\s*"Sum"', body)
    assert re.search(r"period\s*=\s*300\b", body)
    assert re.search(r"FunctionName\s*=\s*var\.main_lambda_function_name", body)


def test_the_lease_retry_query_reads_the_filter_metric_with_period_300_and_sum():
    body = _query_body("lease_retries")
    assert "aws_cloudwatch_log_metric_filter.main_submission_delivery_lease_retry.metric_transformation[0].name" in body
    assert (
        "aws_cloudwatch_log_metric_filter.main_submission_delivery_lease_retry.metric_transformation[0].namespace"
        in body
    )
    assert re.search(r"period\s*=\s*300\b", body)
    assert re.search(r'stat\s*=\s*"Sum"', body)


def test_the_raw_metric_queries_do_not_return_data():
    """Only the subtraction returns data; the two inputs are explicitly return_data = false."""
    for query_id in ("errors", "lease_retries"):
        assert re.search(r"return_data\s*=\s*false", _query_body(query_id)), query_id


def test_exactly_one_query_returns_data_and_it_is_the_subtraction():
    a = _alarm()
    assert len(re.findall(r"return_data\s*=\s*true", a)) == 1
    returning = re.search(r"return_data\s*=\s*true", a)
    query = a[: returning.start()].rsplit("metric_query", 1)[1]
    assert re.search(r'expression\s*=\s*"FILL\(errors, 0\) - FILL\(lease_retries, 0\)"', query), query


def test_the_alarm_has_no_top_level_metric_fields_and_keeps_its_thresholds_and_actions():
    a = _alarm()
    stripped = re.sub(r"\n\s*metric_query\s*\{.*?\n  \}", "", a, flags=re.DOTALL)
    for key in ("metric_name", "namespace", "statistic", "dimensions", "period"):
        assert not re.search(rf"^  {key}\s*=", stripped, re.MULTILINE), key
    assert re.search(r'comparison_operator\s*=\s*"GreaterThanThreshold"', a)
    assert re.search(r"threshold\s*=\s*0\b", a)
    assert re.search(r"evaluation_periods\s*=\s*1\b", a)
    assert re.search(r"^  alarm_actions\s*=\s*local\.ops_alarm_actions$", a, re.MULTILINE)
    assert "ok_actions" not in a
