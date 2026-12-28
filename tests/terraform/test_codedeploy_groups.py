"""Spec 4.2/4.3: one CodeDeploy deployment group per cut-over function, with
auto-rollback on failure and on alarm, and the hook wired to both lifecycle
events.

Task 4 ships this SHAPE with `local.release_functions` EMPTY -- Task 5 adds
the first entry. So the tests here split in two kinds:

  * shape tests on the resource blocks themselves (for_each over the local,
    the deployment config name, hook wiring, alarm shape, rollback
    settings) -- these hold regardless of how many entries the map has, and
    stay true across Tasks 5-10 without editing this file;
  * a test that the map is CURRENTLY empty, plus a parametrised per-entry
    check (over whatever keys exist) so Tasks 5-10 turn the per-entry
    assertions live by adding a map entry, never by editing this test.

The strongest assertion is the LAST one: every function that has a `live`
alias must appear in local.release_functions. A function with an alias and
no deployment group can have its alias moved by nothing but a human, which
is the state this whole design exists to end. It was `xfail(strict=True)`
through Task 9 (PHASE3_ALIASES's six aliases only fully covered local.
release_functions once main's Task 10 entry landed); the marker is removed
here -- Task 10 is the last cutover task and every aliased function now has
an entry.
"""

from __future__ import annotations

import re

import pytest

from tests.terraform._hcl import _interpolation_aware_deltas, all_tf_text, block, no_comments, tf_text

GROUPS = no_comments(tf_text("codedeploy_groups.tf")).replace("${var.project_name}", "cloud-access-bot")

PHASE3_ALIASES = {
    "agent_vend_live": "cloud-access-bot-agent-vend",
    "grant_worker_live": "cloud-access-bot-grant-worker",
    "revoke_live": "cloud-access-bot-revoke",
    "api_live": "cloud-access-bot-api",
    "slack_boundary_live": "cloud-access-bot-slack-boundary",
    "main_live": "(var.main_lambda_function_name)",
}

#: The map's REQUIRED per-entry attributes, all four of the brief's shape.
REQUIRED_ENTRY_KEYS = {"terraform_key", "log_group", "canary", "alarm_duration"}


def _release_functions_map_body() -> str:
    """The `{ ... }` body of `local.release_functions` inside `locals { }`,
    bounded by the shared brace-depth scanner rather than a line-count
    guess, so a reordered/reformatted locals block does not break this.
    """
    m = re.search(r"release_functions\s*=\s*\{", GROUPS)
    assert m, "local.release_functions not declared in codedeploy_groups.tf"

    body_start = m.end()
    deltas = _interpolation_aware_deltas(GROUPS[body_start:])
    depth = 1
    for offset, delta in enumerate(deltas):
        depth += delta
        if depth == 0:
            return GROUPS[body_start : body_start + offset]
    raise AssertionError("unterminated local.release_functions map")


def _top_level_entries(body: str) -> list[tuple[str, str]]:
    """Every top-level `key = { ... }` entry in a map body, as (raw key
    text, entry body) pairs, walked at brace-depth 0 rather than matched by
    a bare-identifier regex.

    THE MAP KEY IS THE AWS FUNCTION NAME (a string literal like
    "cloud-access-bot-agent-vend", or an expression like
    aws_lambda_function.revoke.function_name or
    "${var.main_lambda_function_name}") -- `each.key` feeds `FunctionName`,
    `deployment_group_name`, and the invoke-policy ARN directly, so it
    cannot be a bare terraform_key-style identifier like `agent_vend`. A
    regex anchored on `[A-Za-z_][A-Za-z0-9_]*` would never match a quoted,
    hyphenated string or a dotted/parenthesized expression, and would
    silently keep returning [] forever -- a test that can never fail. This
    walks depth-0 top-level `=` splits instead, which works for either
    shape.
    """
    deltas = _interpolation_aware_deltas(body)
    depth = 0
    entries: list[tuple[str, str]] = []
    key_start = 0
    eq_pos = None
    i = 0
    n = len(body)
    while i < n:
        depth += deltas[i]
        if depth == 0 and eq_pos is None and body[i] == "=" and (i == 0 or body[i - 1] != "!"):
            # Only a depth-0 (not-yet-descended) '=' outside of any nested
            # structure is a new entry's key/value separator.
            eq_pos = i
        if depth == 1 and eq_pos is not None and deltas[i] == 1:
            # First '{' after the '=' opens this entry's value body; walk to
            # its matching close, then this entry is complete.
            value_start = i + 1
            inner_depth = 1
            j = i + 1
            while j < n and inner_depth > 0:
                inner_depth += deltas[j]
                j += 1
            entry_body = body[value_start : j - 1]
            key_text = body[key_start:eq_pos].strip()
            entries.append((key_text, entry_body))
            key_start = j
            eq_pos = None
            i = j
            depth = 0
            continue
        i += 1
    return entries


def _release_function_keys() -> list[str]:
    """Every top-level key currently in local.release_functions (the raw
    key text -- a quoted function-name string or an expression -- not a
    bare terraform_key-style identifier). Empty today; Tasks 5-10 add to
    this list without editing this test file.
    """
    body = _release_functions_map_body()
    return [key for key, _entry_body in _top_level_entries(body)]


def test_release_functions_has_exactly_the_functions_cut_over_so_far():
    """Task 4 shipped the shape empty (a no-op plan). Tasks 5-10 each add one
    entry, in task order (agent-vend, grant-worker, revoke, api,
    slack-boundary, main) -- every entry KEYED BY THE AWS FUNCTION NAME
    (e.g. "cloud-access-bot-agent-vend"), never by a bare terraform_key-style
    label, because `each.key` feeds `FunctionName`, `deployment_group_name`
    and the invoke-policy ARN directly.

    Asserts the exact set expected AFTER Task 10 rather than emptiness --
    this is the test the Task 4 review flagged as needing to change the
    moment the first entry lands, so it is rewritten here rather than
    deleted: each later cutover task extends this set by exactly its own
    function, never edits it away. Task 10 is the LAST cutover task; all six
    phase-3 functions are represented here now.
    """
    assert _release_function_keys() == [
        '"cloud-access-bot-agent-vend"',
        '"cloud-access-bot-grant-worker"',
        '"cloud-access-bot-revoke"',
        '"cloud-access-bot-api"',
        '"cloud-access-bot-slack-boundary"',
        "(var.main_lambda_function_name)",
    ], (
        "local.release_functions must contain exactly the six functions cut "
        "over through Plan 3: cloud-access-bot-agent-vend, "
        "cloud-access-bot-grant-worker, cloud-access-bot-revoke, cloud-access-bot-api, "
        "cloud-access-bot-slack-boundary, and cloud-access-bot-main"
    )


@pytest.mark.parametrize("key", _release_function_keys())
def test_every_release_function_entry_has_the_required_shape(key):
    """Parametrized over whatever keys currently exist -- an empty
    parameter set (true today) means pytest collects and skips this test
    entirely, which is the intended state at Task 4. The moment Task 5+
    adds a key, this test starts actually running for it, with no edit
    here required.

    Looks the entry body up by POSITION (re-deriving `_top_level_entries()`
    and matching on the already-extracted key text) rather than
    re-searching the map body with `key` interpolated into a fresh regex --
    a real key is a quoted, hyphenated string or a dotted expression, both
    of which contain regex metacharacters that `re.escape` would need to
    survive a second, independent parse of the same text to get right.
    """
    body = _release_functions_map_body()
    entries = dict(_top_level_entries(body))
    assert key in entries, f"could not isolate the entry body for key {key!r}"
    entry_body = entries[key]

    present = {name for name in REQUIRED_ENTRY_KEYS if re.search(rf"\b{name}\s*=", entry_body)}
    missing = REQUIRED_ENTRY_KEYS - present
    assert not missing, f"local.release_functions[{key!r}] is missing required attribute(s): {sorted(missing)}"


@pytest.mark.parametrize("key", _release_function_keys())
def test_every_release_function_entrys_log_group_is_terraform_managed(key):
    """Review finding I1 (Task 5 fix round 1). `release_init_failure`'s
    metric filter (`log_group_name = each.value.log_group`) requires the
    named CloudWatch log group to already exist -- `PutMetricFilter` fails
    with `ResourceNotFoundException` on a log group terraform does not
    manage and Lambda has not yet lazily created. Task 5 declared
    `log_group` as a bare string with no `aws_cloudwatch_log_group` resource
    behind it at all, which would only "work" by luck (the function having
    already been invoked at least once in production).

    Asserts every entry's `log_group` value is EITHER a literal string
    matching the `name` of some `aws_cloudwatch_log_group` resource declared
    anywhere in the tree (logs.tf today), OR a direct
    `aws_cloudwatch_log_group.<key>.name` reference to a resource that is
    actually declared -- not just that some log group resource exists
    somewhere, which would pass even if this entry's own group were never
    declared.
    """
    body = _release_functions_map_body()
    entries = dict(_top_level_entries(body))
    entry_body = entries[key]

    all_text = "\n".join(no_comments(text) for text in all_tf_text().values())
    declared_resource_keys = set(re.findall(r'resource\s+"aws_cloudwatch_log_group"\s+"(\w+)"\s*\{', all_text))

    reference_match = re.search(r"log_group\s*=\s*aws_cloudwatch_log_group\.(\w+)\.name", entry_body)
    if reference_match:
        resource_key = reference_match.group(1)
        assert resource_key in declared_resource_keys, (
            f"local.release_functions[{key!r}]'s log_group references "
            f"aws_cloudwatch_log_group.{resource_key}, which is not declared anywhere"
        )
        return

    literal_match = re.search(r'log_group\s*=\s*"([^"]+)"', entry_body)
    assert literal_match, f"local.release_functions[{key!r}] has no log_group value (neither a literal nor a reference)"
    log_group_name = literal_match.group(1)

    declared_names = set()
    for resource_key in declared_resource_keys:
        resource_body = block(all_text, "aws_cloudwatch_log_group", resource_key)
        name_match = re.search(r'name\s*=\s*"([^"]*)"', resource_body)
        if name_match:
            # Resolve the one interpolation form this file actually uses
            # (${var.project_name}-<suffix>) so a literal log_group string
            # can be compared against it; anything else is left unresolved
            # and simply won't match, which is the correct (fail-closed)
            # outcome for a form this test doesn't understand.
            resolved = name_match.group(1).replace("${var.project_name}", "cloud-access-bot")
            declared_names.add(resolved)

    assert log_group_name in declared_names, (
        f"local.release_functions[{key!r}]'s log_group {log_group_name!r} matches no "
        "aws_cloudwatch_log_group resource's name -- PutMetricFilter would fail at apply "
        "time unless the group happens to already exist out of band"
    )


def test_deployment_group_is_blue_green_with_traffic_control():
    block_ = block(GROUPS, "aws_codedeploy_deployment_group", "this")
    assert re.search(r'deployment_type\s*=\s*"BLUE_GREEN"', block_)
    assert "WITH_TRAFFIC_CONTROL" in block_


def test_deployment_group_is_for_each_over_the_release_functions_local():
    block_ = block(GROUPS, "aws_codedeploy_deployment_group", "this")
    assert re.search(r"for_each\s*=\s*local\.release_functions", block_)


def test_deployment_config_name_chooses_canary_or_all_at_once():
    block_ = block(GROUPS, "aws_codedeploy_deployment_group", "this")
    assert "CodeDeployDefault.LambdaCanary10Percent5Minutes" in block_
    assert "CodeDeployDefault.LambdaAllAtOnce" in block_
    assert "each.value.canary" in block_


def test_auto_rollback_covers_failure_and_alarm():
    block_ = block(GROUPS, "aws_codedeploy_deployment_group", "this")
    assert "DEPLOYMENT_FAILURE" in block_
    assert "DEPLOYMENT_STOP_ON_ALARM" in block_
    assert re.search(r"enabled\s*=\s*true", block_)


def test_alarm_configuration_names_this_functions_alarms():
    block_ = block(GROUPS, "aws_codedeploy_deployment_group", "this")
    assert "alarm_configuration" in block_
    assert "aws_cloudwatch_metric_alarm.release_errors" in block_
    assert "aws_cloudwatch_metric_alarm.release_init_failure" in block_
    assert "ignore_poll_alarm_failure" in block_
    assert re.search(r"ignore_poll_alarm_failure\s*=\s*false", block_)


def test_alarms_watch_the_alias_not_latest():
    errors = block(GROUPS, "aws_cloudwatch_metric_alarm", "release_errors")
    assert "Resource" in errors, "an alarm on FunctionName alone also counts hook invokes"
    assert ":live" in errors


def test_duration_alarm_only_covers_slack_path_functions():
    duration = block(GROUPS, "aws_cloudwatch_metric_alarm", "release_duration")
    assert "for_each" in duration
    assert "local.slack_path_functions" in duration or "slack_path_functions" in duration


def test_init_failure_metric_filter_matches_both_strings():
    f = block(GROUPS, "aws_cloudwatch_log_metric_filter", "release_init_failure")
    assert "Runtime.ImportModuleError" in f
    assert "FUNCTION_ERROR_INIT_FAILURE" in f


def test_hook_may_invoke_every_version_of_every_release_function():
    policy = block(GROUPS, "aws_iam_role_policy", "deploy_hook_invoke_release_functions")
    assert "lambda:InvokeFunction" in policy
    assert ":*" in policy, "the hook invokes a specific VERSION, so the grant must cover qualifiers"


def test_hook_invoke_policy_is_count_guarded_on_a_nonempty_map():
    """An IAM policy with an empty Resource list is invalid to AWS, and
    local.release_functions is empty at Task 4 -- the policy must not be
    unconditionally created.
    """
    policy = block(GROUPS, "aws_iam_role_policy", "deploy_hook_invoke_release_functions")
    assert re.search(r"count\s*=", policy), "must be count-guarded so an empty map creates zero policies"


def test_hook_invoke_policy_attaches_to_the_actual_hook_role():
    """The brief this file was written from names the hook's role
    `aws_iam_role.deploy_hook`; deploy_hook.tf actually declares it as
    `aws_iam_role.deploy_hook_exec`. Pinned here so that typo can't come
    back if this file is ever regenerated from the brief text.
    """
    policy = block(GROUPS, "aws_iam_role_policy", "deploy_hook_invoke_release_functions")
    assert "aws_iam_role.deploy_hook_exec.id" in policy
    assert "aws_iam_role.deploy_hook.id" not in policy, "the hook's role is deploy_hook_exec, not deploy_hook"


def test_codedeploy_service_role_exists_with_the_managed_policy():
    role = block(GROUPS, "aws_iam_role", "codedeploy_service")
    assert re.search(r'\bService\s*=\s*"codedeploy\.amazonaws\.com"', role)

    attachment = block(GROUPS, "aws_iam_role_policy_attachment", "codedeploy_service_lambda")
    assert "AWSCodeDeployRoleForLambda" in attachment


def test_codedeploy_service_role_may_invoke_the_deploy_hook():
    """Fix round 1, B1 (blocking). AWSCodeDeployRoleForLambda's own
    lambda:InvokeFunction statement is scoped to `function:CodeDeployHook_*`
    (verified against the managed policy's JSON) -- and this hook is
    deliberately NOT named with that prefix (renaming it would break the
    pc_reconcile EventBridge wiring in deploy_hook.tf). Without an explicit
    grant naming this hook, CodeDeploy -- acting AS the service role -- gets
    AccessDenied invoking it at BeforeAllowTraffic on every single
    deployment, auto-rolls-back forever, and the hook's own logs stay empty
    (it was never invoked), which misdirects diagnosis at the hook itself
    rather than the service role's permissions.

    Scoped tight: exactly the hook's bare ARN and its qualified ARN, nothing
    broader. A "*" Resource would defeat the whole point of a narrow,
    named grant.
    """
    policy = block(GROUPS, "aws_iam_role_policy", "codedeploy_service_invoke_hook")
    assert "aws_iam_role.codedeploy_service.id" in policy, (
        "must attach to the CodeDeploy service role, not the hook's own role"
    )
    assert "lambda:InvokeFunction" in policy
    assert "aws_lambda_function.deploy_hook.arn" in policy
    assert "aws_lambda_function.deploy_hook.arn}:*" in policy, (
        "must cover the qualified invoke (CodeDeploy invokes <hook>:<version>/<alias>), not just the bare function"
    )
    assert '"*"' not in policy, 'Resource must name the hook explicitly, not "*"'


def test_every_aliased_function_has_a_deployment_group():
    """This checks `fn_name in GROUPS` as a plain substring, which matches
    because P3-R14 settled the key form: every `local.release_functions`
    entry is keyed by the LITERAL AWS function-name string (e.g.
    `"cloud-access-bot-agent-vend" = { ... }`), never by an expression or a
    bare terraform_key-style label.
    """
    all_text = "\n".join(no_comments(text) for text in all_tf_text().values())
    declared_aliases = set(re.findall(r'resource\s+"aws_lambda_alias"\s+"(\w+)"', all_text))
    in_scope = declared_aliases & set(PHASE3_ALIASES)
    for alias_key in in_scope:
        fn_name = PHASE3_ALIASES[alias_key]
        assert fn_name in GROUPS, (
            f"{fn_name} has a `live` alias but no entry in local.release_functions; "
            "nothing but a human could move that alias"
        )
