"""The ops-alert delivery tokens are alarmed on every log group whose handler can emit them."""

from __future__ import annotations

import re

import pytest

from src.services.ops_notify import DETAIL_NO_ADMIN, OPS_ALERT_PARTIAL_EVENT, OPS_ALERT_UNDELIVERED_EVENT
from tests.terraform._env_closure import SRC_DIR, import_closure
from tests.terraform._hcl import all_tf_text, block, no_comments

HANDLER_LOG_GROUP = {
    "app.py": "main",
    "api/handler.py": "api",
    "app_revoke.py": "revoke",
    "app_identity_boundary.py": "slack_boundary",
    "app_github_revoke.py": "github_revoke_worker",
    "app_github_reconcile.py": "github_reconcile",
}
HANDLERS = sorted({p.name for p in SRC_DIR.glob("app*.py")} | {"api/handler.py"})
GATED = {"github_revoke_worker", "github_reconcile"}


def _alarms_text() -> str:
    return no_comments(all_tf_text()["alarms.tf"])


def _local_block(name: str) -> str:
    text = _alarms_text()
    m = re.search(rf"^\s*{name}\s*=\s*merge\(", text, re.M)
    assert m, f"local {name} not found"
    depth, i = 0, text.index("(", m.start())
    for j in range(i, len(text)):
        depth += {"(": 1, ")": -1}.get(text[j], 0)
        if depth == 0:
            return text[m.start() : j + 1]
    raise AssertionError("unbalanced merge(")


def test_every_entrypoint_whose_closure_imports_ops_notify_has_a_log_group_key():
    hits = {h for h in HANDLERS if "services/ops_notify.py" in import_closure(h, ())[0]}
    assert hits, "the closure scan went blind"
    assert hits <= set(HANDLER_LOG_GROUP), f"add a log group for {sorted(hits - set(HANDLER_LOG_GROUP))}"
    local = _local_block("ops_alert_log_groups")
    for key in {HANDLER_LOG_GROUP[h] for h in hits}:
        assert re.search(rf"\b{key}\s*=", local), key


def test_no_map_entry_for_a_handler_that_cannot_emit():
    hits = {h for h in HANDLERS if "services/ops_notify.py" in import_closure(h, ())[0]}
    assert set(HANDLER_LOG_GROUP) <= hits


def test_gated_github_log_groups_are_referenced_only_under_their_flag():
    local = _local_block("ops_alert_log_groups")
    assert "var.flag_github_jit_workers_enabled ?" in local
    gate = local.index("var.flag_github_jit_workers_enabled ?")
    for m in re.finditer(r"aws_cloudwatch_log_group\.(\w+)(\[0\])?", local):
        if m.group(1) in GATED:
            assert m.start() > gate, m.group(0)
            assert m.group(2) == "[0]", m.group(0)
        else:
            assert m.start() < gate, m.group(0)
            assert m.group(2) is None, m.group(0)
    referenced = {m.group(1) for m in re.finditer(r"aws_cloudwatch_log_group\.(\w+)", local)}
    assert GATED <= referenced


def _filter(resource: str) -> str:
    return block(_alarms_text(), "aws_cloudwatch_log_metric_filter", resource)


@pytest.mark.parametrize(
    ("resource", "token", "metric"),
    [
        ("ops_alert_undelivered", OPS_ALERT_UNDELIVERED_EVENT, "OpsAlertUndelivered"),
        ("ops_alert_partial", OPS_ALERT_PARTIAL_EVENT, "OpsAlertPartial"),
    ],
)
def test_filter_counts_the_module_token_on_every_group(resource, token, metric):
    body = _filter(resource)
    assert re.search(r"for_each\s*=\s*local\.ops_alert_log_groups\b", body)
    assert f'name           = "${{var.project_name}}-{resource.replace("_", "-")}-${{each.key}}"' in body
    assert re.search(r"log_group_name\s*=\s*each\.value\b", body)
    assert f'pattern        = "\\"{token}\\""' in body
    assert f'name          = "{metric}"' in body
    assert re.search(r'namespace\s*=\s*"CloudAccessBot/Ops"', body)
    assert re.search(r'value\s*=\s*"1"', body)
    assert re.search(r"default_value\s*=\s*0\b", body)


def test_undelivered_filter_matches_a_detail_no_admin_line():
    body = _filter("ops_alert_undelivered")
    term = re.search(r'pattern\s*=\s*"\\"([^"\\]+)\\""', body).group(1)
    line = f"[WARNING]\t2026-12-08T00:00:00Z\tid\t{OPS_ALERT_UNDELIVERED_EVENT} cause={DETAIL_NO_ADMIN} delivered=1 total=1"
    assert term in line
    assert term == OPS_ALERT_UNDELIVERED_EVENT


@pytest.mark.parametrize(("name", "period"), [("ops_alert_undelivered", "300"), ("ops_alert_partial", "3600")])
def test_alarm_shape(name, period):
    body = block(_alarms_text(), "aws_cloudwatch_metric_alarm", name)
    flt = _filter(name)
    assert re.search(r'comparison_operator\s*=\s*"GreaterThanThreshold"', body)
    assert re.search(r"threshold\s*=\s*0\b", body)
    assert re.search(rf"period\s*=\s*{period}\b", body)
    assert re.search(r'statistic\s*=\s*"Sum"', body)
    assert re.search(r"evaluation_periods\s*=\s*1\b", body)
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', body)
    assert re.search(r"^\s*alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]\s*$", body, re.M)
    assert "ok_actions" not in body
    transformation = flt.split("metric_transformation")[1]
    for attr, filter_attr in (("metric_name", "name"), ("namespace", "namespace")):
        literal = re.search(rf'{filter_attr}\s*=\s*"([^"]+)"', transformation).group(1)
        assert re.search(rf'{attr}\s*=\s*"{re.escape(literal)}"', body), attr
    assert "docs/runbooks/alert-delivery.md" in all_tf_text()["alarms.tf"]
