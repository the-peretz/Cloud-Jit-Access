"""Error-alarm coverage for the GitHub JIT count-gated Lambdas.

Partial enumeration failures return normally. Test the filter against the
failure tokens that catalog and identity sync emit on this path.

Text-scan idiom, matching this package's own rule (see
``tests/terraform/_hcl.py``'s module docstring): comments stripped before any
source-text assertion, every per-resource search bounded to its own block.
"""

from __future__ import annotations

import re

from tests.terraform._hcl import TERRAFORM_DIR
from tests.terraform._hcl import block as _block
from tests.terraform._hcl import no_comments as _no_comments
from tests.terraform._hcl import tf_text as _tf
from tests.terraform.test_github_jit_deploy import GRANT_FUNCTIONS as _GRANT_FUNCTIONS

SRC_DIR = TERRAFORM_DIR.parents[1] / "src"

#: github_sync is deliberately EXCLUDED from the Errors-alarm functions below:
#: its failure mode is a partial failure that returns normally (see section 3
#: of this file), so it gets a log-metric-filter alarm instead, checked
#: separately.
WORKER_ONLY_ERRORS_FUNCTIONS = (
    "github_broker_revoke",
    "github_broker_sync",
    "github_authority",
    "github_revoke_worker",
    "github_team_broker_revoke",
    "github_team_revoke_worker",
)

#: The functions gated on BOTH the master switch and the grant flag.
GRANT_GATED_FUNCTIONS = (*_GRANT_FUNCTIONS, "github_team_broker_grant", "github_team_grant_worker")

#: Every count-gated GitHub Lambda that gets a NEW Errors alarm in this PR
#: (github_reconcile is excluded: github_reconcile_errors already covered it
#: before this PR; github_sync is excluded: see above).
UNCOVERED_FUNCTIONS = WORKER_ONLY_ERRORS_FUNCTIONS + GRANT_GATED_FUNCTIONS

#: Back-compat alias used by the worker-only-gate test below, which is about
#: gate correctness rather than alarm existence and reads more clearly under
#: its original name.
WORKER_ONLY_FUNCTIONS = WORKER_ONLY_ERRORS_FUNCTIONS

#: Terraform resource name -> the ``${var.project_name}-...`` FunctionName
#: suffix each Lambda is declared with in github_jit.tf. Derived by hand once
#: here (rather than re-deriving per test) because every consumer below needs
#: the same mapping.
FUNCTION_NAME_SUFFIX = {
    "github_broker_revoke": "github-broker-revoke",
    "github_broker_sync": "github-broker-sync",
    "github_sync": "github-sync",
    "github_authority": "github-authority",
    "github_revoke_worker": "github-revoke-worker",
    "github_broker_grant": "github-broker-grant",
    "github_grant_worker": "github-grant-worker",
    "github_team_broker_grant": "github-team-broker-grant",
    "github_team_broker_revoke": "github-team-broker-revoke",
    "github_team_grant_worker": "github-team-grant-worker",
    "github_team_revoke_worker": "github-team-revoke-worker",
}


def _github_jit_tf() -> str:
    return _tf("github_jit.tf")


def _function_block(name: str) -> str:
    return _no_comments(_block(_github_jit_tf(), "aws_lambda_function", name))


def _count_expression(function: str) -> str:
    """The ``count = ...`` line of one Lambda, comment-free.

    Duplicated from test_github_jit_deploy.py's own helper of the same name
    rather than imported: that module binds its helper to
    ``_function_block``, which is file-local, and importing a private
    underscore-prefixed helper across test modules is exactly the kind of
    coupling this package's existing modules avoid (each of
    test_github_jit.py / test_github_jit_deploy.py carries its own copy for
    the same reason -- see the latter's docstring on ``_count_expression``).
    """
    block = _function_block(function)
    lines = [line.strip() for line in block.splitlines() if line.strip().startswith("count")]
    assert len(lines) == 1, f"{function} has {len(lines)} count lines"
    return lines[0]


def _all_metric_alarms(text: str) -> set[str]:
    return set(re.findall(r'resource "aws_cloudwatch_metric_alarm" "(\w+)"', text))


def _errors_alarm_for(function: str) -> str:
    """The ``aws_cloudwatch_metric_alarm`` block whose ``FunctionName``
    dimension names this Lambda, bounded to that one block.

    Fails loudly (not "" / not None) when no such alarm exists, so a missing
    alarm surfaces as a clear assertion message rather than a downstream
    KeyError -- this is deliberately the RED state before the fix is applied.
    """
    text = _github_jit_tf()
    suffix = FUNCTION_NAME_SUFFIX[function]
    target = f'FunctionName = "${{var.project_name}}-{suffix}"'
    for alarm in _all_metric_alarms(text):
        block = _no_comments(_block(text, "aws_cloudwatch_metric_alarm", alarm))
        if 'metric_name = "Errors"' in block and target in block:
            return block
    raise AssertionError(f"no Errors alarm dimensioned on {function} ({target}) exists in github_jit.tf")


# ---------------------------------------------------------------------------
# 1. EVERY COUNT-GATED GITHUB LAMBDA WITHOUT AN ALARM NOW HAS ONE
# ---------------------------------------------------------------------------


def test_every_previously_uncovered_github_lambda_has_an_errors_alarm():
    """The core coverage gap this PR closes. Before the fix, only
    github_reconcile carried a FunctionName-dimensioned Errors alarm; the
    other seven count-gated Lambdas had none. This asserts each of the
    remaining seven now has one, individually, so a partial fix names exactly
    which function is still missing rather than failing as one opaque set
    mismatch.
    """
    for function in UNCOVERED_FUNCTIONS:
        _errors_alarm_for(function)  # raises with the function's name if absent


def test_each_new_alarm_matches_the_reconcile_errors_template():
    """Modelled EXACTLY on github_reconcile_errors: same comparison operator,
    same period/statistic/threshold, same notBreaching treatment, same SNS
    action. A new alarm that invents its own thresholds is off the brief even
    if it technically alarms on Errors.
    """
    reference = _no_comments(_block(_github_jit_tf(), "aws_cloudwatch_metric_alarm", "github_reconcile_errors"))
    assert 'comparison_operator = "GreaterThanThreshold"' in reference
    assert "evaluation_periods  = 1" in reference
    assert "threshold           = 0" in reference
    assert "period              = 300" in reference
    assert 'statistic           = "Sum"' in reference
    assert 'namespace   = "AWS/Lambda"' in reference

    for function in UNCOVERED_FUNCTIONS:
        block = _errors_alarm_for(function)
        assert 'comparison_operator = "GreaterThanThreshold"' in block, function
        assert "evaluation_periods  = 1" in block, function
        assert "threshold           = 0" in block, function
        assert "period              = 300" in block, function
        assert 'statistic           = "Sum"' in block, function
        assert 'namespace   = "AWS/Lambda"' in block, function
        assert 'treat_missing_data = "notBreaching"' in block, function


def test_each_new_alarm_reuses_the_existing_ops_email_sns_topic():
    """No new SNS topic. Every alarm this PR adds must page the same channel
    github_reconcile_errors already pages -- creating a second topic would be
    a silent way to ship an alarm nobody is subscribed to.
    """
    for function in UNCOVERED_FUNCTIONS:
        block = _errors_alarm_for(function)
        assert "aws_sns_topic.ops_email.arn" in block, function
        # And nothing else: no second topic reference anywhere in the alarm.
        assert "aws_sns_topic." in block
        topics = set(re.findall(r"aws_sns_topic\.(\w+)\.arn", block))
        assert topics == {"ops_email"}, f"{function} pages an unexpected topic set: {topics}"


# ---------------------------------------------------------------------------
# 2. EACH NEW ALARM'S COUNT GATE MATCHES ITS FUNCTION'S COUNT GATE EXACTLY
# ---------------------------------------------------------------------------


def test_each_new_alarms_count_gate_matches_its_functions_count_gate():
    """THE REQUIREMENT THAT BREAKS terraform plan IF MISSED. An alarm with a
    laxer gate than its function tries to create an alarm dimensioned on a
    function that does not exist in the inert (all-flags-false) state --
    which does not fail validate, but fails plan/apply. Compared as
    normalised expressions (whitespace-insensitive) rather than raw strings,
    since the alarm's ``count = ...`` line may legitimately be laid out
    differently from the function's.
    """

    def _normalised(expr: str) -> str:
        # Drop the leading "count" / "count " and surrounding whitespace so
        # `count = X ? 1 : 0` and `count               = X ? 1 : 0` compare
        # equal -- only the boolean expression itself must match.
        return re.sub(r"\s+", " ", expr.split("=", maxsplit=1)[1]).strip()

    for function in UNCOVERED_FUNCTIONS:
        function_gate = _normalised(_count_expression(function))
        alarm_gate = _normalised(
            [line.strip() for line in _errors_alarm_for(function).splitlines() if line.strip().startswith("count")][0]
        )
        assert alarm_gate == function_gate, (
            f"{function}'s alarm gate ({alarm_gate!r}) does not match its function's gate "
            f"({function_gate!r}); terraform would try to alarm on a function that does not exist "
            "when the function's flag is false but the alarm's is not"
        )


def test_the_grant_gated_alarms_name_both_flags_the_grant_gated_functions_do():
    """The two grant-lane alarms (github_broker_grant, github_grant_worker)
    must be gated on BOTH flag_github_jit_workers_enabled AND
    flag_github_jit_grant_enabled -- exactly like the functions they watch --
    not just the master switch. A worker-only gate here would create a
    dangling alarm reference the moment workers are on but granting is off.
    """
    for function in GRANT_GATED_FUNCTIONS:
        block = _errors_alarm_for(function)
        count_line = [line.strip() for line in block.splitlines() if line.strip().startswith("count")][0]
        assert "var.flag_github_jit_workers_enabled" in count_line, function
        assert "var.flag_github_jit_grant_enabled" in count_line, function


def test_the_worker_only_alarms_do_not_also_name_the_grant_flag():
    """The inverse of the above: an alarm for a worker-only function (e.g.
    github_sync, github_authority) must not accidentally inherit the grant
    flag, which would make it flicker out of existence independently of the
    function it watches.
    """
    for function in WORKER_ONLY_FUNCTIONS:
        block = _errors_alarm_for(function)
        count_line = [line.strip() for line in block.splitlines() if line.strip().startswith("count")][0]
        assert "var.flag_github_jit_workers_enabled" in count_line, function
        assert "flag_github_jit_grant_enabled" not in count_line, function


# ---------------------------------------------------------------------------
# 3. THE HONEST FINDING: an Errors alarm on github_sync would NOT have
#    caught the 389-failure incident, so a log-metric-filter alarm is added
#    for the *partial failure* mode instead.
# ---------------------------------------------------------------------------


def test_the_sync_handler_never_raises_on_a_partial_enumeration_failure():
    """PROVES THE GAP an Errors alarm cannot close, directly against source.

    app_github_sync.lambda_handler calls sync_catalog and sync_identities,
    both of which catch their own enumeration failures internally and return
    a FAILED_INCOMPLETE outcome rather than raising -- and the handler's own
    completion path returns {"outcome": "completed", ...} regardless of what
    either lane reports. There is no `raise` on this path, so the Lambda
    `Errors` metric (which only counts an escaping exception or a runtime
    fault) never increments for it.
    """
    source = _no_comments((SRC_DIR / "app_github_sync.py").read_text())
    handler = source.split("def lambda_handler(event, context):", maxsplit=1)[1]
    # Bounded to the handler body only (up to the module-private _now()
    # helper that follows it), so a `raise` elsewhere in the module (there is
    # none on this path, but future code might add one) cannot pass this
    # test vacuously for the wrong function.
    handler_body = handler.split("\ndef _now():", maxsplit=1)[0]
    # Comments are stripped, but the handler's own DOCSTRING is not (it is not
    # a `#`/`//` comment) and its first paragraph uses the word "REFUSES" in
    # prose -- not the literal keyword "raise" -- so this is safe as written.
    # Narrowed further to the tail: everything from the sync_catalog call
    # onward is the specific partial-failure path this finding is about. The
    # scope-refusal and broker-invoke paths ABOVE this point legitimately use
    # `raise`-based control flow internally (caught by their own try/except),
    # which is irrelevant to whether THIS path -- catalog/identity enumeration
    # failure -- can ever produce an Errors-metric-visible exception.
    completion_path = handler_body.split("catalog_result = sync_catalog(", maxsplit=1)[1]

    assert "raise" not in completion_path, (
        "app_github_sync.lambda_handler now raises after calling sync_catalog/sync_identities -- if this is "
        "on the partial-failure path, an Errors alarm may now legitimately catch it and this test (and the "
        "alarm-coverage finding in the PR description) needs to be revisited"
    )
    assert '"outcome": "completed"' in completion_path, (
        "the handler must still return a structured completion dict for a partial failure, which is "
        "exactly what makes an Errors alarm blind to it"
    )


def test_the_sync_and_identity_failures_log_a_fixed_once_per_run_token():
    """THE TOKEN THE METRIC FILTER MATCHES, asserted against the Python
    source directly so a future rename of either log line breaks the build
    instead of silently muting the alarm -- the same discipline
    test_the_sweep_alert_metric_filter_matches_the_token_the_code_logs
    applies to github_reconcile.sweep_alert.
    """
    identity_source = (SRC_DIR / "github_jit" / "identity.py").read_text()
    catalog_source = (SRC_DIR / "github_jit" / "catalog.py").read_text()

    assert "github_jit.identity.sync_failed" in identity_source
    assert "github_jit.catalog.sync_failed" in catalog_source

    tf = _github_jit_tf()
    filter_block = _no_comments(_block(tf, "aws_cloudwatch_log_metric_filter", "github_sync_partial_failure"))
    assert "github_jit.identity.sync_failed" in filter_block
    assert "github_jit.catalog.sync_failed" in filter_block


def test_github_sync_has_a_partial_failure_metric_filter_and_alarm():
    """THE REPLACEMENT FOR AN Errors ALARM ON github_sync.

    Because github_sync's failure mode returns normally (previous test), an
    Errors alarm is theatre for this specific incident. This is the
    alternative the task asks for: a log-metric-filter over the function's
    own log group, matching the fixed tokens each lane logs on a partial
    failure, fed into an alarm on the SAME ops_email topic.

    default_value = 0 is required for the same reason
    github_reconcile_sweep_alert's filter carries one: without it, an
    all-success period is INSUFFICIENT_DATA, indistinguishable from healthy
    on a dashboard.
    """
    tf = _github_jit_tf()

    filter_block = _no_comments(_block(tf, "aws_cloudwatch_log_metric_filter", "github_sync_partial_failure"))
    assert "default_value = 0" in filter_block
    # Targets github_sync's OWN log group, not some other function's.
    assert "github-sync" in filter_block or "aws_cloudwatch_log_group.github_sync" in filter_block

    alarm_block = _no_comments(_block(tf, "aws_cloudwatch_metric_alarm", "github_sync_partial_failure"))
    assert "aws_sns_topic.ops_email.arn" in alarm_block
    assert 'treat_missing_data = "notBreaching"' in alarm_block
    assert 'comparison_operator = "GreaterThanThreshold"' in alarm_block
    assert "threshold           = 0" in alarm_block

    # Same count gate as github_sync itself -- the alarm must not outlive or
    # undershoot the function it is watching.
    filter_count = [line.strip() for line in filter_block.splitlines() if line.strip().startswith("count")][0]
    alarm_count = [line.strip() for line in alarm_block.splitlines() if line.strip().startswith("count")][0]
    function_count = _count_expression("github_sync")
    assert "var.flag_github_jit_workers_enabled" in filter_count
    assert "var.flag_github_jit_workers_enabled" in alarm_count
    assert re.sub(r"\s+", "", filter_count) == re.sub(r"\s+", "", function_count)
    assert re.sub(r"\s+", "", alarm_count) == re.sub(r"\s+", "", function_count)


def test_the_sync_partial_failure_alarm_pages_only_on_two_consecutive_runs():
    """The sync runs every 5 minutes (cron */5), one run per 300 s period.

    A single failed run (one GitHub GraphQL error) recovers on the next run
    and is noise; 2-of-2 pages only when the sync stays broken.
    """
    tf = _github_jit_tf()
    alarm_block = _no_comments(_block(tf, "aws_cloudwatch_metric_alarm", "github_sync_partial_failure"))
    assert re.search(r"evaluation_periods\s*=\s*2\b", alarm_block)
    assert re.search(r"datapoints_to_alarm\s*=\s*2\b", alarm_block)
    assert re.search(r"period\s*=\s*300\b", alarm_block)
    # The one-run-per-period premise: the sync schedule is every 5 minutes.
    schedule = _no_comments(_block(tf, "aws_scheduler_schedule", "github_catalog_sync"))
    assert 'schedule_expression          = "cron(*/5 * * * ? *)"' in schedule


# ---------------------------------------------------------------------------
# 4. NOTHING ELSE MOVED: the existing alarms' thresholds are untouched, and
#    no alarm was added for a non-github Lambda.
# ---------------------------------------------------------------------------


def test_the_pre_existing_reconcile_errors_alarm_is_unchanged():
    """This PR is additive. github_reconcile_errors's own threshold, period
    and statistic must be exactly what they were -- a regression here would
    be an unrelated behaviour change riding along with the coverage fix.
    """
    block = _no_comments(_block(_github_jit_tf(), "aws_cloudwatch_metric_alarm", "github_reconcile_errors"))
    assert 'comparison_operator = "GreaterThanThreshold"' in block
    assert "evaluation_periods  = 1" in block
    assert "threshold           = 0" in block
    assert "period              = 300" in block
    assert 'statistic           = "Sum"' in block
    assert 'FunctionName = "${var.project_name}-github-reconcile"' in block


def test_no_new_alarm_was_added_outside_github_jit_tf():
    """Scope discipline: this task closes the github gap only. A new Errors
    alarm for a non-github Lambda, wherever it might be declared, is out of
    scope for this PR.
    """
    known_before = {
        "github_revoke_dlq_depth",
        "github_grant_dlq_depth",
        "github_revoke_queue_age",
        "github_grant_queue_age",
        "github_revoke_cleanup_alert",
        "github_reconcile_errors",
        "github_reconcile_sweep_alert",
    }
    new_alarm_names = {f"{function}_errors" for function in UNCOVERED_FUNCTIONS}
    new_alarm_names |= {"github_sync_partial_failure"}

    for filename in sorted(TERRAFORM_DIR.glob("*.tf")):
        if filename.name == "github_jit.tf":
            continue
        text = filename.read_text()
        for alarm in _all_metric_alarms(text):
            assert alarm not in new_alarm_names, f"{alarm} must live in github_jit.tf, found in {filename.name}"

    all_alarms_in_github_jit = _all_metric_alarms(_github_jit_tf())
    assert known_before <= all_alarms_in_github_jit
    assert new_alarm_names <= all_alarms_in_github_jit, sorted(new_alarm_names - all_alarms_in_github_jit)


# ---------------------------------------------------------------------------
# 5. THE TEAM LIST. The team step of the sync never raises, so only its log
#    lines can say that the list is stale or a blocked team has changed.
# ---------------------------------------------------------------------------


def _attribute(body: str, name: str) -> str:
    return re.search(rf"^\s*{name}\s*=\s*(.+?)\s*$", body, re.M).group(1)


def test_the_team_list_failure_alarm():
    tf = _github_jit_tf()
    found = _no_comments(_block(tf, "aws_cloudwatch_log_metric_filter", "github_sync_teams_failed"))
    alarm = _no_comments(_block(tf, "aws_cloudwatch_metric_alarm", "github_sync_teams_failed"))
    partial_filter = _no_comments(_block(tf, "aws_cloudwatch_log_metric_filter", "github_sync_partial_failure"))
    partial = _no_comments(_block(tf, "aws_cloudwatch_metric_alarm", "github_sync_partial_failure"))

    handler = (SRC_DIR / "app_github_sync.py").read_text()
    catalog = (SRC_DIR / "github_jit" / "team_catalog.py").read_text()
    sources = {
        "github_jit.sync.teams_failed": handler,
        "github_jit.sync.pinned_team_changed": catalog,
        "github_jit.sync.teams_skipped reason=budget": handler,
    }
    terms = re.findall(r'\?\\"([^"\\]+)\\"', _attribute(found, "pattern"))
    assert sorted(terms) == sorted(sources)
    for token, source in sources.items():
        assert token in source, token

    # The prune line is one format string; team_catalog passes the kind.
    assert 'kind="teams"' in catalog
    assert "github_jit.%s.prune_failed " in (SRC_DIR / "github_jit" / "catalog.py").read_text()
    prune = _no_comments(_block(tf, "aws_cloudwatch_log_metric_filter", "github_snapshot_prune_failed"))
    assert '?\\"github_jit.teams.prune_failed\\"' in prune
    prune_alarm = _no_comments(_block(tf, "aws_cloudwatch_metric_alarm", "github_snapshot_prune_failed"))
    assert "team" in _attribute(prune_alarm, "alarm_description")

    for name in ("count", "log_group_name"):
        assert _attribute(found, name) == _attribute(partial_filter, name), name
    for name in (
        "count",
        "comparison_operator",
        "evaluation_periods",
        "datapoints_to_alarm",
        "threshold",
        "period",
        "statistic",
        "alarm_actions",
        "ok_actions",
        "treat_missing_data",
    ):
        assert _attribute(alarm, name) == _attribute(partial, name), name
    assert _attribute(alarm, "evaluation_periods") == _attribute(alarm, "datapoints_to_alarm") == "2"

    metric = re.search(r'metric_transformation \{\s*name\s*=\s*"(\w+)"', found).group(1)
    assert metric not in re.findall(r'"(\w+)"', partial_filter)
    assert "aws_cloudwatch_log_metric_filter.github_sync_teams_failed[0].metric_transformation[0].name" in alarm
    description = _attribute(alarm, "alarm_description")
    for words in ("old team list", "blocked team", "pinned list"):
        assert words in description, words


def test_the_team_overdue_alarm():
    """The sustained-backlog alarm needs 10 of 12 bad passes. A removal retried
    every 5 minutes is due only every other pass, so overdue access needs an
    alarm of its own."""
    tf = _github_jit_tf()
    found = _no_comments(_block(tf, "aws_cloudwatch_log_metric_filter", "github_team_overdue"))
    alarm = _no_comments(_block(tf, "aws_cloudwatch_metric_alarm", "github_team_overdue"))
    degraded = _no_comments(_block(tf, "aws_cloudwatch_log_metric_filter", "github_reconcile_pass_degraded"))

    assert _attribute(found, "pattern") == '"\\"github_jit.reconcile.team_overdue\\""'
    source = (SRC_DIR / "github_jit" / "team_reconcile.py").read_text()
    assert re.search(r'logger\.error\(\s*"github_jit\.reconcile\.team_overdue ', source)
    for name in ("count", "log_group_name", "namespace", "value", "default_value"):
        assert _attribute(found, name) == _attribute(degraded, name), name
    metric = re.search(r'metric_transformation \{\s*name\s*=\s*"(\w+)"', found).group(1)
    assert len(re.findall(rf'"{metric}"', tf)) == 1, "the metric name must be its own"

    expected = {
        "count": _attribute(found, "count"),
        "comparison_operator": '"GreaterThanThreshold"',
        "evaluation_periods": "1",
        "threshold": "0",
        "period": "900",
        "statistic": '"Sum"',
        "alarm_actions": "[aws_sns_topic.ops_email.arn]",
        "treat_missing_data": '"notBreaching"',
    }
    for name, value in expected.items():
        assert _attribute(alarm, name) == value, name
    for name in ("metric_name", "namespace"):
        kind = "name" if name == "metric_name" else "namespace"
        assert _attribute(alarm, name) == (
            f"aws_cloudwatch_log_metric_filter.github_team_overdue[0].metric_transformation[0].{kind}"
        )
    assert "ok_actions" not in alarm
    description = _attribute(alarm, "alarm_description")
    for words in ("temporary team membership", "outlasted its end", "team work is stuck"):
        assert words in description, words
