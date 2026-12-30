"""A lost SCIM de-provision step pages ops (boundary and revoke worker).

Both the slack-boundary and the revoke Lambda emit the FIXED token
``cloud_access.scim.deprovision_lost``; one metric filter per log group feeds
one alarm to ops_email. Comments stripped and every assertion bounded to one
resource block (tests/terraform/_hcl.py).
"""

from __future__ import annotations

import re
from pathlib import Path

from tests.terraform._hcl import block, no_comments, tf_text

TOKEN = "cloud_access.scim.deprovision_lost"
FILTERS = {
    "scim_deprovision_lost_boundary": "slack_boundary",
    "scim_deprovision_lost_revoke": "revoke",
}
SRC = Path(__file__).resolve().parents[2] / "src"


def _filter(name: str) -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_log_metric_filter", name))


def _alarm() -> str:
    return no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_metric_alarm", "scim_deprovision_lost"))


def test_the_alarmed_token_is_the_one_the_code_emits():
    from src.services.scim_deprovision import DEPROVISION_LOST_EVENT

    assert DEPROVISION_LOST_EVENT == TOKEN
    for name in FILTERS:
        assert re.search(r'pattern\s*=\s*"\\"' + re.escape(TOKEN) + r' stage=\\""', _filter(name)), _filter(name)


def test_the_filters_read_the_boundary_and_revoke_log_groups_by_reference():
    for name, group in FILTERS.items():
        assert re.search(rf"log_group_name\s*=\s*aws_cloudwatch_log_group\.{group}\.name", _filter(name))


def test_both_filters_publish_the_same_metric_with_default_zero():
    seen = set()
    for name in FILTERS:
        f = _filter(name)
        assert re.search(r"default_value\s*=\s*0\b", f), "without a default the alarm sits in INSUFFICIENT_DATA"
        assert re.search(r'value\s*=\s*"1"', f)
        seen.add(
            (
                re.search(r'\bname\s*=\s*"(ScimDeprovisionLost)"', f).group(1),
                re.search(r'namespace\s*=\s*"(CloudAccessBot/Scim)"', f).group(1),
            )
        )
    assert seen == {("ScimDeprovisionLost", "CloudAccessBot/Scim")}


def test_the_alarm_pages_ops_email_on_the_first_lost_event():
    a = _alarm()
    assert re.search(r"alarm_actions\s*=\s*\[aws_sns_topic\.ops_email\.arn\]", a)
    assert "aws_sns_topic.alerts" not in a
    assert "ok_actions" not in a
    assert re.search(r'comparison_operator\s*=\s*"GreaterThanThreshold"', a)
    assert re.search(r"threshold\s*=\s*0\b", a)
    assert re.search(r"period\s*=\s*300\b", a)
    assert re.search(r"evaluation_periods\s*=\s*1\b", a)
    assert re.search(r'statistic\s*=\s*"Sum"', a)
    assert re.search(r'treat_missing_data\s*=\s*"notBreaching"', a)
    assert "aws_cloudwatch_log_metric_filter.scim_deprovision_lost_boundary.metric_transformation[0].name" in a
    assert "aws_cloudwatch_log_metric_filter.scim_deprovision_lost_boundary.metric_transformation[0].namespace" in a


def test_the_alarm_description_fits_and_names_the_token():
    m = re.search(r'alarm_description\s*=\s*"((?:[^"\\]|\\.)*)"', _alarm())
    assert m and len(m.group(1)) <= 1024
    assert TOKEN in m.group(1)


def test_the_alarm_description_names_the_team_memberships_too():
    assert "temporary GitHub team memberships" in _alarm()


def test_the_liveness_token_does_not_match_the_lost_filter():
    assert TOKEN not in "cloud_access.scim.request_authenticated token_id=x"


def test_neither_resource_is_count_gated():
    for text in (_alarm(), *(_filter(n) for n in FILTERS)):
        assert not re.search(r"^\s*(count|for_each)\s*=", text, re.MULTILINE)


def _emitters() -> dict[str, str]:
    """Source files that emit the token, by literal or by the constant."""
    found = {}
    for path in SRC.rglob("*.py"):
        text = path.read_text()
        if TOKEN in text or "DEPROVISION_LOST_EVENT" in text:
            found[str(path.relative_to(SRC))] = text
    return found


def test_every_emitter_of_the_token_logs_into_a_log_group_a_filter_reads():
    """The token is only alarmed where a filter reads the emitting Lambda's log group.

    Emitters run in the slack-boundary (SCIM routers, API-key offboarding) or the
    revoke worker. A new emitter file must be classified here, which forces a
    decision about which filter covers it.
    """
    boundary = {
        "api/scim/routers/users.py",
        "api/scim/routers/groups.py",
        "security/api_key_authority.py",
    }
    revoke = {"services/scim_deprovision.py", "app_revoke.py"}
    assert set(_emitters()) == boundary | revoke, set(_emitters()) ^ (boundary | revoke)


def test_every_emission_carries_a_stage_and_the_lost_token_in_the_message():
    """Each logger call using the token passes it as the first argument with stage=."""
    for rel, text in _emitters().items():
        for m in re.finditer(r"logger\.(?:error|exception)\(\s*((?:\"[^\"]*\"\s*)+),\s*DEPROVISION_LOST_EVENT", text):
            assert m.group(1).lstrip('"').startswith("%s stage="), (rel, m.group(1))
        if rel == "services/scim_deprovision.py":
            assert len(re.findall(r"DEPROVISION_LOST_EVENT,", text)) >= 3


def test_every_emission_is_marked_so_the_log_guard_passes_it_untouched():
    """src/security/log_token_guard.py rewrites the namespace in every UNMARKED record."""
    import ast

    marked = 0
    for rel, text in _emitters().items():
        for node in ast.walk(ast.parse(text)):
            if not isinstance(node, ast.Call):
                continue
            if not any(isinstance(a, ast.Name) and a.id == "DEPROVISION_LOST_EVENT" for a in node.args):
                continue
            extra = [k for k in node.keywords if k.arg == "extra"]
            assert extra and getattr(extra[0].value, "id", "") == "ALARM_TOKEN_EXTRA", (rel, node.lineno)
            marked += 1
    assert marked == 12


def test_the_alarm_description_names_the_team_revoke_queue():
    """A lost team step is re-driven on the removal queue, not by revoking grants in the console."""
    queue = no_comments(block(tf_text("github_jit.tf"), "aws_sqs_queue", "github_team_revoke"))
    name = re.search(r'^\s*name\s*=\s*"([^"]+)"', queue, re.MULTILINE).group(1)
    # Bounded on the right: the dead-letter queue's name starts the same way.
    assert re.search(re.escape(name) + r"(?![\w-])", _alarm()), name


def test_the_alarm_description_limits_the_team_removal_to_people_who_left():
    """A narrowed user is still an employee: the description must say which ``reason=`` allows a removal."""
    from src.services.scim_deprovision import DEPROVISION_REASONS, OFFBOARDING_REASONS

    text = re.search(r'alarm_description\s*=\s*"((?:[^"\\]|\\.)*)"', _alarm()).group(1)
    assert len(text) <= 1024
    assert "reason=" in text
    for reason in DEPROVISION_REASONS:
        assert re.search(rf"\b{reason}\b", text), reason
    assert OFFBOARDING_REASONS == {"deactivated", "deleted"}
    assert "only when reason= is deactivated or deleted" in text


def test_the_alarm_description_checks_the_reason_before_any_revocation():
    """A group removal sweeps only newly ineligible grants and no API keys, and a key revocation is final."""
    text = re.search(r'alarm_description\s*=\s*"((?:[^"\\]|\\.)*)"', _alarm()).group(1)
    check = text.index("Revoke only when reason= is deactivated or deleted")
    for later in ("keys in Settings", "grants in the console", "cloud-access-bot-github-team-revoke"):
        assert check < text.index(later), later
    assert "Re-drive by revoking" not in text
    narrowed = text[text.index("With group_membership_removed") :]
    assert "no longer eligible for" in narrowed
    assert "no API keys" in narrowed
