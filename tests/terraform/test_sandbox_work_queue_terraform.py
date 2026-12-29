"""The sandbox work queue, its dark event source mapping and its producer IAM (Plan 2, Task 1b).

Spec G1/G2/H1: every sandbox operation that reads ISB and changes a lease, or that touches
Identity Center access on a pool account, runs only as a message on ONE SQS FIFO queue consumed
by the revoke Lambda's `live` alias with batch_size 1. Nothing runs concurrently within a group
because SQS will not hand out a group's next message while one is in flight, and the in-flight
message becomes visible again only after its visibility timeout, which must be a multiple of the
function's HARD timeout (Lambda kills the invocation at that timeout, so no superseded invocation
can resume). That ratio is pinned below against the REAL revoke timeout read from lambda.tf.

It ships DARK (Plan 1 release lessons): the queue, DLQ, alarm, IAM and env exist at once, but the
queue-to-Lambda mapping is `count`-gated on `var.sandbox_work_queue_enabled` (default false). A
second release flips it; while it is off every producer keeps Plan 1's inline path.

Every IAM grant is its OWN `aws_iam_role_policy` resource. `scripts/plan_policy.py` compares whole
statements, so widening an existing one counts as removing it and blocks any deploy that moves
image_digest (PR #93's failure). The additive proof at the bottom runs the REAL plan policy on a
plan-JSON fixture derived from the real HCL, next to a six-function digest move.
"""

import json
import re
import subprocess
import sys

import pytest

from scripts.plan_policy import evaluate
from src.core.manifest import all_manifests
from tests.terraform._hcl import (
    REPO_ROOT,
    all_tf_text,
    block,
    env_block,
    env_names,
    function_block,
    no_comments,
    policy_statements,
    tf_text,
    variable_block,
)
from tests.terraform.test_sandbox_leases_iam_matrix import FUNCTIONS, _role_of

QUEUE_FILE = "sandbox_work_queue.tf"
QUEUE_REF = "aws_sqs_queue.sandbox_work"
DLQ_REF = "aws_sqs_queue.sandbox_work_dlq"
QUEUE_ARN_REF = f"{QUEUE_REF}.arn"
URL_ENV = "SANDBOX_WORK_QUEUE_URL"
ENABLED_ENV = "SANDBOX_WORK_QUEUE_ENABLED"
VARIABLE = "sandbox_work_queue_enabled"

#: The functions whose code will enqueue sandbox work, by call site: revoke runs the dispatcher, the event
#: consumer and the scheduled/pool-row revokes; main and api run core.approvals.finalize_approval (the
#: post-assign recheck) and core.grants.revoke. NOT slack_boundary: it executes only GitHub JIT in-process and
#: forwards everything else to main/api (its MANIFEST: "core/grants.py ... which this process never performs").
PRODUCERS = ("revoke", "api", "main")
SEND_ACTIONS = {"sqs:SendMessage"}
CONSUME_ACTIONS = {"sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"}


def _queue_tf() -> str:
    return no_comments(tf_text(QUEUE_FILE))


def _attr(body: str, name: str) -> str:
    match = re.search(rf"^\s*{re.escape(name)}\s*=\s*(.+?)\s*$", body, re.MULTILINE)
    assert match, f"{name} not declared"
    return match.group(1)


def _revoke_function() -> str:
    return function_block(tf_text("lambda.tf"), "revoke")


# --- the queue and its dead-letter queue ------------------------------------


def test_the_queue_is_a_fifo_queue_without_content_based_deduplication():
    body = block(_queue_tf(), "aws_sqs_queue", "sandbox_work")

    assert _attr(body, "name") == '"cloud-access-bot-sandbox-work.fifo"'
    assert _attr(body, "fifo_queue") == "true"
    # The producer supplies MessageDeduplicationId (sha256 of group+action+payload+bucket); a body-hash
    # default would silently collapse legitimately identical work.
    assert _attr(body, "content_based_deduplication") == "false"
    assert _attr(body, "sqs_managed_sse_enabled") == "true"


def test_the_dlq_is_a_fifo_queue_with_the_github_dlq_retention():
    body = block(_queue_tf(), "aws_sqs_queue", "sandbox_work_dlq")
    github = block(no_comments(tf_text("github_jit.tf")), "aws_sqs_queue", "github_grant_dlq")

    assert _attr(body, "name") == '"cloud-access-bot-sandbox-work-dlq.fifo"'
    assert _attr(body, "fifo_queue") == "true"
    assert _attr(body, "content_based_deduplication") == "false"
    assert _attr(body, "sqs_managed_sse_enabled") == "true"
    assert _attr(body, "message_retention_seconds") == _attr(github, "message_retention_seconds") == "1209600"


def test_the_queue_keeps_a_message_for_the_sqs_maximum_not_the_four_day_default():
    """Final review m6: a group wedged by a permanently failing message holds the messages behind it for hours
    per receive; at the 4-day default SQS would drop an admin or SCIM revoke without a DLQ entry or a marker."""
    body = block(_queue_tf(), "aws_sqs_queue", "sandbox_work")

    assert _attr(body, "message_retention_seconds") == "1209600"


def test_the_queue_redrives_to_its_dlq_after_five_receives():
    body = block(_queue_tf(), "aws_sqs_queue", "sandbox_work")

    assert re.search(rf"deadLetterTargetArn\s*=\s*{re.escape(DLQ_REF)}\.arn", body)
    assert re.search(r"maxReceiveCount\s*=\s*5\b", body)


def test_the_queue_and_dlq_are_not_count_gated():
    """Only the mapping is dark. Gating the queue would make the flip release also create it."""
    for name in ("sandbox_work", "sandbox_work_dlq"):
        assert not re.search(r"^\s*count\s*=", block(_queue_tf(), "aws_sqs_queue", name), re.MULTILINE)


def _visibility_covers(visibility: int, timeout: int) -> bool:
    return timeout > 0 and visibility >= 6 * timeout


def test_g2_visibility_timeout_is_at_least_six_times_the_revoke_hard_timeout():
    """Raising the revoke timeout without raising the visibility timeout fails CI (spec G2)."""
    timeout = int(_attr(_revoke_function(), "timeout"))
    visibility = int(_attr(block(_queue_tf(), "aws_sqs_queue", "sandbox_work"), "visibility_timeout_seconds"))

    assert _visibility_covers(visibility, timeout), f"visibility {visibility}s < 6 x revoke timeout {timeout}s"
    assert visibility == 1800  # the spec's number; the ratio above is what keeps it honest


def test_the_ratio_rule_bites():
    assert _visibility_covers(1800, 300)
    assert not _visibility_covers(1800, 301)  # someone raised the revoke timeout alone
    assert not _visibility_covers(1799, 300)
    assert not _visibility_covers(1800, 0)


# --- the dark mapping --------------------------------------------------------


def test_the_mapping_is_count_gated_on_the_variable_and_consumes_the_revoke_live_alias():
    body = block(_queue_tf(), "aws_lambda_event_source_mapping", "sandbox_work")

    assert _attr(body, "count") == f"var.{VARIABLE} ? 1 : 0"
    assert _attr(body, "function_name") == "aws_lambda_alias.revoke_live.arn"
    assert _attr(body, "event_source_arn") == QUEUE_ARN_REF
    assert _attr(body, "batch_size") == "1"
    assert re.search(r'function_response_types\s*=\s*\["ReportBatchItemFailures"\]', body)


def test_the_mapping_caps_concurrency_below_the_revoke_reserved_concurrency():
    body = block(_queue_tf(), "aws_lambda_event_source_mapping", "sandbox_work")
    reserved = int(_attr(_revoke_function(), "reserved_concurrent_executions"))
    match = re.search(r"scaling_config\s*\{[^}]*maximum_concurrency\s*=\s*(\d+)", body)

    assert match, "scaling_config.maximum_concurrency is not declared"
    assert 2 <= int(match.group(1)) <= 3
    assert int(match.group(1)) < reserved, "the queue must not be able to consume all of revoke's reserved pool"


def test_the_variable_is_a_bool_defaulting_to_false_and_names_the_second_release_rule():
    body = variable_block(tf_text(QUEUE_FILE), VARIABLE)

    assert re.search(r"type\s*=\s*bool", body)
    assert re.search(r"default\s*=\s*false", body)
    description = re.search(r'description\s*=\s*"(.*?)"\s*\n', body, re.DOTALL).group(1).lower()
    assert "second release" in description
    assert "same apply" in description or "same release" in description


def test_the_variable_is_not_set_true_in_the_committed_tfvars():
    tfvars = no_comments(tf_text("terraform.tfvars.example"))

    assert not re.search(rf"^\s*{VARIABLE}\s*=\s*true", tfvars, re.MULTILINE)


def test_the_new_file_declares_no_lambda_alias_or_function():
    """A plan must never show aws_lambda_alias.*_live changing; nothing here may even declare one."""
    for resource_type in ("aws_lambda_alias", "aws_lambda_function", "aws_lambda_provisioned_concurrency_config"):
        assert not re.search(rf'resource\s+"{resource_type}"', _queue_tf())


# --- the DLQ alarm -----------------------------------------------------------


def test_the_dlq_depth_alarm_pages_the_ops_email_topic_on_a_single_message():
    body = block(_queue_tf(), "aws_cloudwatch_metric_alarm", "sandbox_work_dlq_depth")
    github = block(no_comments(tf_text("github_jit.tf")), "aws_cloudwatch_metric_alarm", "github_grant_dlq_depth")

    for name in (
        "comparison_operator",
        "evaluation_periods",
        "metric_name",
        "namespace",
        "period",
        "statistic",
        "threshold",
        "treat_missing_data",
    ):
        assert _attr(body, name) == _attr(github, name), name
    assert _attr(body, "alarm_actions") == "[aws_sns_topic.ops_email.arn]"
    assert re.search(rf"QueueName\s*=\s*{re.escape(DLQ_REF)}\.name", body)
    assert not re.search(r"^\s*count\s*=", body, re.MULTILINE)


# --- environment and MANIFESTs ----------------------------------------------

_FUNCTION_FILES = {name: spec[0] for name, spec in FUNCTIONS.items()}


@pytest.mark.parametrize("function_name", PRODUCERS)
def test_each_producer_sets_the_queue_url_and_the_enabled_switch(function_name):
    text = tf_text(_FUNCTION_FILES[function_name])
    body = env_block(text, function_name)

    assert re.search(rf"^\s*{URL_ENV}\s*=\s*{re.escape(QUEUE_REF)}\.url\s*$", body, re.MULTILINE)
    assert re.search(rf"^\s*{ENABLED_ENV}\s*=\s*tostring\(var\.{VARIABLE}\)\s*$", body, re.MULTILINE)


@pytest.mark.parametrize("function_name", PRODUCERS)
def test_each_producer_manifest_requires_both_variables(function_name):
    required = all_manifests()[FUNCTIONS[function_name][1]].required_env

    assert URL_ENV in required
    assert ENABLED_ENV in required


def test_no_other_function_carries_either_variable():
    """grant_worker, agent_vend and the slack boundary never enqueue; the GitHub JIT workers must never carry it (cut the edge instead)."""
    for filename, text in all_tf_text().items():
        stripped = no_comments(text)
        for name in re.findall(r'resource\s+"aws_lambda_function"\s+"([\w-]+)"', stripped):
            if name in PRODUCERS or "environment {" not in block(stripped, "aws_lambda_function", name):
                continue
            names = env_names(text, name)
            assert URL_ENV not in names and ENABLED_ENV not in names, f"{filename}:{name}"


def test_the_queue_is_named_only_from_the_expected_files():
    for filename, text in all_tf_text().items():
        stripped = no_comments(text)
        if QUEUE_REF in stripped or "sandbox_work_queue_enabled" in stripped:
            # sandbox_events.tf names the SWITCH only (its mapping count needs both); it never names the queue.
            assert filename in {QUEUE_FILE, "lambda.tf", "api_v1.tf", "sandbox_events.tf"}, filename
            if filename == "sandbox_events.tf":
                assert QUEUE_REF not in stripped


# --- IAM: every grant a new, separate, single-statement policy ---------------


def _policies_naming_the_queue():
    """(file, policy resource name, role, statements) for every inline policy that names the work queue."""
    found = []
    for filename, text in all_tf_text().items():
        stripped = no_comments(text)
        for name in re.findall(r'resource\s+"aws_iam_role_policy"\s+"([\w-]+)"', stripped):
            body = block(stripped, "aws_iam_role_policy", name)
            if QUEUE_REF in body or "sandbox-work" in body:
                role = re.search(r"^\s*role\s*=\s*aws_iam_role\.([\w-]+)\.", body, re.MULTILINE).group(1)
                found.append((filename, name, role, policy_statements(body)))
    return found


def _actions(statement: str) -> set[str]:
    match = re.search(r'Action\s*=\s*(\[.*?\]|"[^"]*")', statement, re.DOTALL)
    assert match, statement
    return set(re.findall(r'"([\w*]+:[\w*]+|\*)"', match.group(1)))


def _resources(statement: str) -> list[str]:
    match = re.search(r"Resource\s*=\s*(\[.*?\]|[^\n]+)", statement, re.DOTALL)
    assert match, statement
    return [r.strip() for r in re.sub(r"[\[\]]", "", match.group(1)).split(",") if r.strip()]


def _statements_for(role: str) -> list[tuple[str, str]]:
    return [
        (name, statement)
        for _file, name, policy_role, statements in _policies_naming_the_queue()
        if policy_role == role
        for statement in statements
    ]


@pytest.mark.parametrize("function_name", PRODUCERS)
def test_each_producer_may_send_to_exactly_the_work_queue_through_its_own_policy(function_name):
    role = _role_of(function_name)
    sends = [(n, s) for n, s in _statements_for(role) if _actions(s) == SEND_ACTIONS]

    assert len(sends) == 1, f"{function_name} ({role}) has {len(sends)} SendMessage statements on the queue"
    name, statement = sends[0]
    assert "sandbox_work" in name and "send" in name
    assert _resources(statement) == [QUEUE_ARN_REF]
    assert re.search(r'Effect\s*=\s*"Allow"', statement)
    assert not re.search(r"\bCondition\s*=", statement)


def test_revoke_may_receive_delete_and_read_attributes_through_its_own_policy():
    role = _role_of("revoke")
    consumes = [(n, s) for n, s in _statements_for(role) if _actions(s) == CONSUME_ACTIONS]

    assert len(consumes) == 1
    name, statement = consumes[0]
    assert "sandbox_work" in name and "consume" in name
    assert _resources(statement) == [QUEUE_ARN_REF]


def test_the_send_and_consume_grants_are_separate_resources_of_one_statement_each():
    for _file, name, _role, statements in _policies_naming_the_queue():
        assert len(statements) == 1, f"policy {name} must hold exactly one statement"


def test_only_the_producers_and_revoke_hold_a_grant_on_the_queue_and_the_dlq_has_none():
    roles = {role for _f, _n, role, _s in _policies_naming_the_queue()}

    assert roles == {_role_of(name) for name in PRODUCERS}
    for _file, _name, _role, statements in _policies_naming_the_queue():
        for statement in statements:
            assert DLQ_REF not in statement
            assert '"*"' not in "".join(_resources(statement))
            assert not any("*" in action for action in _actions(statement))


def test_no_existing_policy_was_edited_to_reach_the_queue():
    """Every policy that names the queue is declared in the new file: nothing was widened in place."""
    for filename, name, _role, _statements in _policies_naming_the_queue():
        assert filename == QUEUE_FILE, f"{filename}:{name} grants the work queue outside {QUEUE_FILE}"


def test_no_wildcard_sqs_grant_anywhere_reaches_the_work_queue():
    """A `Resource = "*"` or a name glob on sqs:* would reach the queue and dodge the scans above."""
    for filename, text in all_tf_text().items():
        stripped = no_comments(text)
        for name in re.findall(r'resource\s+"aws_iam_role_policy"\s+"([\w-]+)"', stripped):
            for statement in policy_statements(block(stripped, "aws_iam_role_policy", name)):
                if not any(a.startswith("sqs:") or a == "*" for a in _actions(statement)):
                    continue
                for resource in _resources(statement):
                    assert "*" not in resource, f"{filename}:{name} grants sqs on {resource}"


# --- the additive proof: the REAL plan policy, next to a digest move ---------

QUEUE_ARN = "arn:aws:sqs:us-east-1:111122223333:cloud-access-bot-sandbox-work.fifo"
OLD_DIGEST = "sha256:" + "1" * 64
NEW_DIGEST = "sha256:" + "2" * 64
IMAGE = "111122223333.dkr.ecr.us-east-1.amazonaws.com/cloud-access-bot@"


def _change(address, type_, actions, before=None, after=None, name=None):
    return {
        "address": address,
        "type": type_,
        "name": name or address.split(".")[-1].split("[")[0],
        "mode": "managed",
        "change": {"actions": actions, "before": before, "after": after},
    }


def _digest_moves():
    return [
        _change(
            f"aws_lambda_function.{name}",
            "aws_lambda_function",
            ["update"],
            before={"image_uri": IMAGE + OLD_DIGEST},
            after={"image_uri": IMAGE + NEW_DIGEST},
        )
        for name in FUNCTIONS
    ]


def _document_for(statement: str) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": sorted(_actions(statement)), "Resource": [QUEUE_ARN]}],
    }


def _policy_creates():
    return [
        _change(
            f"aws_iam_role_policy.{name}",
            "aws_iam_role_policy",
            ["create"],
            after={"policy": json.dumps(_document_for(statements[0])), "role": role},
        )
        for _file, name, role, statements in _policies_naming_the_queue()
    ]


def _dark_release_plan():
    queue_creates = [
        _change(f"aws_sqs_queue.{n}", "aws_sqs_queue", ["create"], after={"fifo_queue": True})
        for n in ("sandbox_work", "sandbox_work_dlq")
    ]
    alarm = _change(
        "aws_cloudwatch_metric_alarm.sandbox_work_dlq_depth", "aws_cloudwatch_metric_alarm", ["create"], after={}
    )
    aliases = [
        _change(f"aws_lambda_alias.{n}_live", "aws_lambda_alias", ["no-op"], before={}, after={})
        for n in ("main", "api", "slack_boundary", "revoke")
    ]
    return {
        "format_version": "1.2",
        "resource_changes": [*queue_creates, alarm, *aliases, *_digest_moves(), *_policy_creates()],
        "configuration": {"root_module": {"resources": []}},
    }


def _mapping(actions, before=None, after=None):
    return _change(
        "aws_lambda_event_source_mapping.sandbox_work[0]", "aws_lambda_event_source_mapping", actions, before, after
    )


def _run_cli(plan, tmp_path):
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan))
    return subprocess.run(
        [sys.executable, "-m", "scripts.plan_policy", "--plan-json", str(path)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def test_the_fixture_derives_one_new_policy_per_grant():
    """Guards the fixture itself: a derivation that read nothing would pass anything."""
    creates = _policy_creates()

    assert len(creates) == 4  # three sends + one consume
    assert len({c["address"] for c in creates}) == 4


def test_the_dark_release_creates_queue_policies_and_alarm_beside_a_digest_move_cleanly():
    assert evaluate(_dark_release_plan()) == []


def test_the_dark_release_is_clean_through_the_cli(tmp_path):
    result = _run_cli(_dark_release_plan(), tmp_path)

    assert result.returncode == 0, result.stdout + result.stderr
    assert "plan policy: clean" in result.stdout


def test_the_flip_release_creating_the_mapping_is_clean_even_beside_a_digest_move():
    plan = _dark_release_plan()
    plan["resource_changes"].append(_mapping(["create"], after={"batch_size": 1}))

    assert evaluate(plan) == []


def test_narrowing_an_existing_statement_back_from_the_queue_is_refused():
    """The negative control: narrowing revoke_exec drops an atom, which is a removal."""
    narrow = {
        "Effect": "Allow",
        "Action": ["sqs:SendMessage"],
        "Resource": ["arn:aws:sqs:::cloud-access-bot-github-revoke"],
    }
    wide = dict(narrow, Resource=[*narrow["Resource"], QUEUE_ARN])
    narrowed = _change(
        "aws_iam_role_policy.revoke_exec",
        "aws_iam_role_policy",
        ["update"],
        before={"policy": json.dumps({"Version": "2012-10-17", "Statement": [wide]})},
        after={"policy": json.dumps({"Version": "2012-10-17", "Statement": [narrow]})},
    )
    plan = _dark_release_plan()
    plan["resource_changes"].append(narrowed)

    assert ("expand_contract", "aws_iam_role_policy.revoke_exec") in {(v.rule, v.address) for v in evaluate(plan)}


def test_removing_the_mapping_beside_a_digest_move_is_refused_so_the_rollback_is_infra_only():
    """Turning the variable back off deletes the mapping: that is a contract change on its own release."""
    plan = _dark_release_plan()
    plan["resource_changes"].append(_mapping(["delete"], before={"batch_size": 1}))

    assert "expand_contract" in {v.rule for v in evaluate(plan)}


def test_a_changing_alias_is_still_refused_by_the_policy():
    plan = _dark_release_plan()
    plan["resource_changes"].append(
        _change("aws_lambda_alias.revoke_live", "aws_lambda_alias", ["delete", "create"], before={}, after={})
    )

    assert "stateful_destroy" in {v.rule for v in evaluate(plan)}


# --- the flag -> queue contract ----------------------------------------------


def _tfvars_bool(text: str, name: str) -> bool:
    match = re.search(rf"^\s*{re.escape(name)}\s*=\s*(true|false)\b", no_comments(text), re.MULTILINE)
    return bool(match) and match.group(1) == "true"


def _lease_flag_without_the_queue(tfvars_text: str) -> bool:
    """True when the sandbox lease lane is ON in tfvars while the work queue's mapping is OFF."""
    return _tfvars_bool(tfvars_text, "flag_sandbox_leases") and not _tfvars_bool(tfvars_text, VARIABLE)


def test_the_lease_flag_may_not_be_on_while_the_work_queue_mapping_is_off():
    """`flag_sandbox_leases` does not exist yet (Plan 2 Task 2+), so this passes vacuously today;
    the synthetic cases below prove the check bites the moment the flag lands in tfvars."""
    assert not _lease_flag_without_the_queue(tf_text("terraform.tfvars.example"))


def test_the_flag_contract_check_is_not_vacuous():
    assert _lease_flag_without_the_queue("flag_sandbox_leases = true\n")
    assert _lease_flag_without_the_queue("flag_sandbox_leases = true\nsandbox_work_queue_enabled = false\n")
    assert not _lease_flag_without_the_queue("flag_sandbox_leases = true\nsandbox_work_queue_enabled = true\n")
    assert not _lease_flag_without_the_queue("flag_sandbox_leases = false\n")
    assert not _lease_flag_without_the_queue("# flag_sandbox_leases = true\n")
