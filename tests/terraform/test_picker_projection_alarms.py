"""F3 PR 1: metric filters and alarms for the account-search projection (spec section 9).

Log tokens are asserted against the real log lines in src/services/picker_projection.py
(publisher), src/handlers/options.py (reader) and src/services/sync.py (hook failure).
A small pure-Python matcher reproduces CloudWatch filter-term semantics (quoted term =
substring, AND; ``?`` term = OR) so the patterns are run against the real lines, including
the negative ones. Comments stripped and every assertion bounded to one resource block
(tests/terraform/_hcl.py RULES 1/2).
"""

from __future__ import annotations

import re

import pytest

from tests.terraform._hcl import REPO_ROOT, block, no_comments, tf_text, variable_block

NAMESPACE = "CloudAccessBot/PickerProjection"
PROVIDERS = {"aws": "aws", "tencent": "tencent", "alicloud": "alicloud", "aws_gov": "aws-gov"}
LANES = {"gcp": "gcp", "oci": "oci"}

# Real lines, copied from the log calls named above (provider and numbers are samples).
PUBLISH = "picker_projection_publish provider={p} outcome={o} rows=3 table_rows=3 bytes=812 excluded=-"
SIZE_HIGH = "picker_projection_size_high provider=aws bytes=250000 limit=245760"
PUBLISH_ERROR = "picker_projection_error provider=aws exception=ClientError"
HOOK_FAILED = "picker_projection hook failed provider=aws exception_class=RuntimeError"
READER_HIT = "picker_projection provider=aws outcome=hit age_s=12 rows=4 duration_ms=2"
READER_FALLBACK_ERROR = "picker_projection provider=aws outcome=fallback_error age_s=12 rows=0 duration_ms=5"
READER_FALLBACK_ABSENT = "picker_projection provider=aws outcome=fallback_absent age_s=0 rows=0 duration_ms=3"
BUDGET_EXHAUSTED = "picker_budget_exhausted provider=aws pages=0 evaluated=0 duration_ms=0"

REFUSED_OUTCOMES = ["refused_shrink", "refused_not_newer", "tombstoned_oversize", "error"]
NOT_REFUSED_OUTCOMES = ["written", "skipped_empty", "skipped_incomplete", "skipped_stage_failed"]

REGISTRY = REPO_ROOT / "src" / "core" / "flags.py"

_TOKEN = re.compile(r'\?"[^"]*"|"[^"]*"')


def cw_matches(pattern: str, line: str) -> bool:
    """CloudWatch filter-term semantics for the forms this file uses.

    Every term is double-quoted (a quoted term is a substring match). Quoted terms with a
    leading ``?`` are OR alternatives. Required terms must all be present; if any OR term
    exists, at least one must be. Unquoted words are rejected, not guessed at.
    """
    stripped = pattern.strip()
    tokens = _TOKEN.findall(stripped)
    assert " ".join(tokens) == stripped, f"unsupported filter syntax: {pattern!r}"
    required = [t[1:-1] for t in tokens if not t.startswith("?")]
    optional = [t[2:-1] for t in tokens if t.startswith("?")]
    # CloudWatch ignores the ? terms when they are mixed with other terms (filter-pattern docs).
    assert not (required and optional), f"mixed required and ? terms: {pattern!r}"
    return all(t in line for t in required) and (not optional or any(t in line for t in optional))


def _unescape(hcl_string: str) -> str:
    return hcl_string.replace('\\"', '"')


def _filter_pattern(name: str) -> str:
    body = no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_log_metric_filter", name))
    m = re.search(r'pattern\s*=\s*"((?:[^"\\]|\\.)*)"', body)
    assert m, f"filter {name} has no pattern"
    return _unescape(m.group(1))


def _filter_body(name: str) -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_log_metric_filter", name))


def _alarm_body(name: str) -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_metric_alarm", name))


def _inner_blocks(body: str, keyword: str) -> list[str]:
    """The bodies of every ``keyword { ... }`` directly or nested in ``body``.

    The alarm bodies here contain no braces inside string literals, so plain depth counting is exact.
    """
    out = []
    for m in re.finditer(rf"\b{keyword}\s*\{{", body):
        depth, i = 1, m.end()
        while depth:
            depth += {"{": 1, "}": -1}.get(body[i], 0)
            i += 1
        out.append(body[m.end() : i - 1])
    return out


def _metric_queries(alarm: str) -> dict[str, dict]:
    queries = {}
    for q in _inner_blocks(alarm, "metric_query"):
        qid = re.search(r'id\s*=\s*"(\w+)"', q).group(1)
        rd = re.search(r"return_data\s*=\s*(true|false)", q)
        entry = {"return_data": rd.group(1) if rd else None}
        exp = re.search(r'expression\s*=\s*"([^"]*)"', q)
        if exp:
            entry["expression"] = exp.group(1)
        metrics = _inner_blocks(q, "metric")
        if metrics:
            entry["metric"] = metrics[0]
        queries[qid] = entry
    return queries


def _attr(text: str, key: str) -> str | None:
    m = re.search(rf"^\s*{key}\s*=\s*(.+)$", text, re.MULTILINE)
    return m.group(1).strip() if m else None


# --- the matcher itself is tested against the real lines first -----------------------------


def test_matcher_treats_quoted_terms_as_and_and_question_terms_as_or():
    assert cw_matches('"a b" "c"', "x a b y c")
    assert not cw_matches('"a b" "c"', "x a b y")
    assert cw_matches('?"one" ?"two"', "has two")
    assert not cw_matches('?"one" ?"two"', "has three")


def test_matcher_rejects_mixed_required_and_question_terms():
    with pytest.raises(AssertionError, match="mixed"):
        cw_matches('"picker_projection provider=" ?"outcome=hit"', "picker_projection provider=aws outcome=hit")


def test_matcher_rejects_unquoted_syntax_instead_of_guessing():
    with pytest.raises(AssertionError):
        cw_matches("picker", "picker")


# --- publish filters -------------------------------------------------------------------------


@pytest.mark.parametrize("key", list(PROVIDERS))
def test_each_publish_filter_matches_its_exact_token(key):
    provider = PROVIDERS[key]
    name = f"picker_projection_written_{key}"
    pattern = _filter_pattern(name)
    expected = f"picker_projection_publish provider={provider} outcome=written"

    assert pattern == f'"{expected}"'
    assert cw_matches(pattern, PUBLISH.format(p=provider, o="written"))
    for other in PROVIDERS.values():
        if other != provider:
            assert not cw_matches(pattern, PUBLISH.format(p=other, o="written")), other
    for outcome in NOT_REFUSED_OUTCOMES[1:] + REFUSED_OUTCOMES:
        assert not cw_matches(pattern, PUBLISH.format(p=provider, o=outcome)), outcome


def test_each_publish_filter_lives_on_the_revoke_log_group_with_its_own_metric_name():
    names = []
    for key in PROVIDERS:
        body = _filter_body(f"picker_projection_written_{key}")
        assert "log_group_name = aws_cloudwatch_log_group.revoke.name" in body
        assert re.search(rf'namespace\s*=\s*"{re.escape(NAMESPACE)}"', body)
        assert re.search(r'value\s*=\s*"1"', body)
        assert re.search(r"default_value\s*=\s*0\b", body), "without a default the heartbeat has no zeros to read"
        names.append(re.search(r'name\s*=\s*"(PickerProjectionWritten\w+)"', body).group(1))
    assert len(set(names)) == len(PROVIDERS)


# --- refusal, size ---------------------------------------------------------------------------


def test_refusal_filter_covers_refused_tombstone_and_error_without_matching_reader_outcomes():
    pattern = _filter_pattern("picker_projection_refused")
    assert pattern == (
        '?"outcome=refused_" ?"outcome=tombstoned_oversize" ?"outcome=error " ?"picker_projection hook failed"'
    )

    for outcome in REFUSED_OUTCOMES:
        assert cw_matches(pattern, PUBLISH.format(p="tencent", o=outcome)), outcome
    for outcome in NOT_REFUSED_OUTCOMES:
        assert not cw_matches(pattern, PUBLISH.format(p="tencent", o=outcome)), outcome
    assert cw_matches(pattern, HOOK_FAILED), "a hook that raises before the publisher logs must page"
    assert not cw_matches(pattern, PUBLISH_ERROR), "the ERROR line has no outcome= token"
    assert not cw_matches(pattern, READER_FALLBACK_ERROR), "reader fallback_error must not page the writer alarm"
    assert not cw_matches(pattern, SIZE_HIGH)
    assert not cw_matches(pattern, READER_HIT)


def test_size_filter_matches_only_the_size_warning():
    pattern = _filter_pattern("picker_projection_size_high")
    assert pattern == '"picker_projection_size_high"'
    assert cw_matches(pattern, SIZE_HIGH)
    assert not cw_matches(pattern, PUBLISH.format(p="aws", o="written"))


def test_reader_filters_count_hits_and_fallbacks_on_the_main_log_group():
    hit = _filter_pattern("picker_projection_hit")
    fallback = _filter_pattern("picker_projection_fallback")
    assert hit == '"picker_projection provider=" "outcome=hit"'
    assert fallback == '"picker_projection provider=" "outcome=fallback_"'
    for name in ("picker_projection_hit", "picker_projection_fallback"):
        assert "log_group_name = aws_cloudwatch_log_group.main.name" in _filter_body(name)

    for line in (READER_FALLBACK_ERROR, READER_FALLBACK_ABSENT):
        assert cw_matches(fallback, line)
        assert not cw_matches(hit, line)
    assert cw_matches(hit, READER_HIT)
    assert not cw_matches(fallback, READER_HIT)
    assert not cw_matches(hit, BUDGET_EXHAUSTED)
    assert not cw_matches(fallback, BUDGET_EXHAUSTED)


# --- alarms ----------------------------------------------------------------------------------


def test_refusal_and_size_alarms_are_unconditional_ops_email_only_and_hourly():
    for name in ("picker_projection_refused", "picker_projection_size_high"):
        body = _alarm_body(name)
        assert not re.search(r"^\s*(count|for_each)\s*=", body, re.MULTILINE), name
        assert re.search(r'comparison_operator\s*=\s*"GreaterThanThreshold"', body)
        assert re.search(r"threshold\s*=\s*0\b", body)
        assert re.search(r"period\s*=\s*3600\b", body)
        assert re.search(r"evaluation_periods\s*=\s*1\b", body)
        assert re.search(r'statistic\s*=\s*"Sum"', body)
        assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', body)
        assert re.search(r"alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]", body)
        assert "aws_sns_topic.alerts" not in body


def test_heartbeat_uses_the_zero_filled_expression_with_13_by_3600():
    for key in PROVIDERS:
        alarm = _alarm_body(f"picker_projection_heartbeat_{key}")
        queries = _metric_queries(alarm)

        assert set(queries) == {"m1", "e1"}, key
        m1 = queries["m1"]
        assert m1["return_data"] == "false"
        assert f"aws_cloudwatch_log_metric_filter.picker_projection_written_{key}." in m1["metric"]
        assert _attr(m1["metric"], "period") == "3600"
        assert _attr(m1["metric"], "stat") == '"Sum"'

        e1 = queries["e1"]
        assert e1["return_data"] == "true"
        assert e1["expression"] == "FILL(m1, 0)"

        assert _attr(alarm, "comparison_operator") == '"LessThanThreshold"'
        assert _attr(alarm, "threshold") == "1"
        assert _attr(alarm, "evaluation_periods") == "13"
        assert _attr(alarm, "datapoints_to_alarm") == "13"
        assert _attr(alarm, "treat_missing_data") == '"breaching"'
        assert _attr(alarm, "alarm_actions") == "[aws_sns_topic.ops_email.arn]"
        assert "ok_actions" not in alarm
        top_level = re.sub(r"metric_query\s*\{.*\}", "", alarm, flags=re.DOTALL)
        assert not re.search(r"^\s*period\s*=", top_level, re.MULTILINE), "period belongs on the metric, not the alarm"


def test_heartbeat_count_requires_flag_and_activation_variable():
    """Exact equality, not substring: `||` in place of `&&` must fail here (the flag flip alone would page)."""
    expected = "var.flag_slack_account_search_projection && var.picker_projection_heartbeat_alarm ? 1 : 0"
    for key in ("aws", "tencent", "alicloud"):
        assert _attr(_alarm_body(f"picker_projection_heartbeat_{key}"), "count") == expected, key


def test_aws_gov_heartbeat_also_requires_the_provider_flag():
    gov = _attr(_alarm_body("picker_projection_heartbeat_aws_gov"), "count")
    assert gov == (
        "var.flag_slack_account_search_projection && var.picker_projection_heartbeat_alarm"
        " && var.flag_provider_aws_gov ? 1 : 0"
    )
    for key in ("aws", "tencent", "alicloud"):
        assert "flag_provider_aws_gov" not in _attr(_alarm_body(f"picker_projection_heartbeat_{key}"), "count")


def test_fallback_share_alarm_is_gated_on_the_flag():
    alarm = _alarm_body("picker_projection_fallback_share")
    assert _attr(alarm, "count") == "var.flag_slack_account_search_projection ? 1 : 0"
    assert _attr(alarm, "comparison_operator") == '"GreaterThanThreshold"'
    assert _attr(alarm, "threshold") == "5"
    assert _attr(alarm, "evaluation_periods") == "1"
    assert _attr(alarm, "treat_missing_data") == '"notBreaching"'
    assert _attr(alarm, "alarm_actions") == "[aws_sns_topic.ops_email.arn]"

    queries = _metric_queries(alarm)
    assert queries["hit"]["return_data"] == "false"
    assert queries["fb"]["return_data"] == "false"
    assert "aws_cloudwatch_log_metric_filter.picker_projection_hit." in queries["hit"]["metric"]
    assert "aws_cloudwatch_log_metric_filter.picker_projection_fallback." in queries["fb"]["metric"]
    share = queries["share"]
    assert share["return_data"] == "true"
    assert share["expression"] == "100 * FILL(fb, 0) / (FILL(hit, 0) + FILL(fb, 0))"


def test_variable_defaults_are_false():
    for name in (
        "picker_projection_heartbeat_alarm",
        "lane_picker_projection_heartbeat_alarm",
        "flag_slack_account_search_projection",
    ):
        body = variable_block(tf_text("variables.tf"), name)
        assert re.search(r"type\s*=\s*bool\b", body), name
        assert re.search(r"default\s*=\s*false\b", body), name

    heartbeat = " ".join(variable_block(tf_text("variables.tf"), "picker_projection_heartbeat_alarm").split())
    assert "NOT a rollout flag" in heartbeat
    assert "STAGED-ACTIVATION SWITCH" in heartbeat
    assert "picker_projection_heartbeat_alarm" not in REGISTRY.read_text(), "not a rollout flag"


LANE_SWITCH = "lane_picker_projection_heartbeat_alarm"


@pytest.mark.parametrize("key", list(LANES))
def test_each_lane_publish_filter_matches_only_its_own_token(key):
    provider = LANES[key]
    pattern = _filter_pattern(f"picker_projection_written_{key}")
    assert pattern == f'"picker_projection_publish provider={provider} outcome=written"'
    assert cw_matches(pattern, PUBLISH.format(p=provider, o="written"))
    for other in [*PROVIDERS.values(), *LANES.values()]:
        if other != provider:
            assert not cw_matches(pattern, PUBLISH.format(p=other, o="written")), other
    for outcome in NOT_REFUSED_OUTCOMES[1:] + REFUSED_OUTCOMES:
        assert not cw_matches(pattern, PUBLISH.format(p=provider, o=outcome)), outcome

    body = _filter_body(f"picker_projection_written_{key}")
    assert "log_group_name = aws_cloudwatch_log_group.revoke.name" in body
    assert re.search(rf'namespace\s*=\s*"{re.escape(NAMESPACE)}"', body)
    assert re.search(r"default_value\s*=\s*0\b", body)


def test_lane_filters_have_distinct_metric_names():
    names = {
        re.search(r'name\s*=\s*"(PickerProjectionWritten\w+)"', _filter_body(f"picker_projection_written_{k}")).group(1)
        for k in [*PROVIDERS, *LANES]
    }
    assert len(names) == len(PROVIDERS) + len(LANES)


def test_lane_heartbeats_use_the_zero_filled_13_by_3600_shape():
    for key in LANES:
        alarm = _alarm_body(f"picker_projection_heartbeat_{key}")
        queries = _metric_queries(alarm)
        assert set(queries) == {"m1", "e1"}, key
        m1 = queries["m1"]
        assert m1["return_data"] == "false"
        assert f"aws_cloudwatch_log_metric_filter.picker_projection_written_{key}." in m1["metric"]
        assert _attr(m1["metric"], "period") == "3600"
        assert _attr(m1["metric"], "stat") == '"Sum"'
        assert queries["e1"]["return_data"] == "true"
        assert queries["e1"]["expression"] == "FILL(m1, 0)"
        assert _attr(alarm, "comparison_operator") == '"LessThanThreshold"'
        assert _attr(alarm, "threshold") == "1"
        assert _attr(alarm, "evaluation_periods") == "13"
        assert _attr(alarm, "datapoints_to_alarm") == "13"
        assert _attr(alarm, "treat_missing_data") == '"breaching"'
        assert _attr(alarm, "alarm_actions") == "[aws_sns_topic.ops_email.arn]"
        assert "ok_actions" not in alarm


@pytest.mark.parametrize("key", list(LANES))
def test_lane_heartbeat_count_requires_projection_flag_lane_switch_and_provider_flag(key):
    assert _attr(_alarm_body(f"picker_projection_heartbeat_{key}"), "count") == (
        f"var.flag_slack_account_search_projection && var.{LANE_SWITCH} && var.flag_provider_{key} ? 1 : 0"
    )


def test_lane_heartbeats_do_not_use_the_shared_activation_switch():
    for key in LANES:
        assert "var.picker_projection_heartbeat_alarm" not in _alarm_body(f"picker_projection_heartbeat_{key}")


def test_lane_switch_is_a_staged_switch_not_a_registry_flag():
    body = " ".join(variable_block(tf_text("variables.tf"), LANE_SWITCH).split())
    assert "STAGED-ACTIVATION SWITCH" in body
    assert "NOT a rollout flag" in body
    assert LANE_SWITCH not in REGISTRY.read_text()


def test_lane_heartbeat_switch_stays_dark_in_the_example():
    tfvars_text = (REPO_ROOT / "infrastructure" / "terraform" / "terraform.tfvars.example").read_text()
    assert not re.search(r"^lane_picker_projection_heartbeat_alarm\s*=\s*true\s*$", tfvars_text, re.M)
