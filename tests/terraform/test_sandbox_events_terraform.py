"""The ISB events queue, its dark mapping and its queue policy (Plan 2, Task 6).

ISB publishes lease and account events on its own bus in the hub account. They reach the bot through ONE
standard SQS queue (events are triggers: ordering and exactly-once do not matter, and a fixed group id would
serialise every event; an EventBridge SQS target could set a group id for a FIFO queue) with a dead-letter queue, consumed by the revoke Lambda's `live` alias. Events are
TRIGGERS ONLY (R10): the consumer enqueues `converge_lease` on the work queue and reads no state from them.

It ships DARK (Plan 1 release lessons, rulings 4 and P12), in two independent switches:

* `var.isb_event_rule_arn` (default empty) gates the queue POLICY. Until the sender-side rule exists and its
  ARN is set, nothing can write to the queue at all.
* `var.sandbox_events_enabled` (default false) gates the event source MAPPING together with
  `var.sandbox_work_queue_enabled`. A second release flips it, never the apply that ships the consumer code.

The consume grant is its OWN `aws_iam_role_policy` resource (`scripts/plan_policy.py` compares whole
statements, so widening one counts as removing it). Nothing here is named like the work queue: Task 1b's
scans match `aws_sqs_queue.sandbox_work` and `sandbox-work` by substring and assert exactly four policies.
"""

import json
import re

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
from tests.terraform.test_sandbox_work_queue_terraform import (
    VARIABLE as WORK_VARIABLE,
)
from tests.terraform.test_sandbox_work_queue_terraform import (
    _actions,
    _attr,
    _change,
    _dark_release_plan,
    _digest_moves,
    _resources,
    _tfvars_bool,
    _visibility_covers,
)

EVENTS_FILE = "sandbox_events.tf"
QUEUE_REF = "aws_sqs_queue.sandbox_events"
DLQ_REF = "aws_sqs_queue.sandbox_events_dlq"
QUEUE_ARN_REF = f"{QUEUE_REF}.arn"
ARN_ENV = "SANDBOX_EVENTS_QUEUE_ARN"
RULE_VARIABLE = "isb_event_rule_arn"
ENABLE_VARIABLE = "sandbox_events_enabled"
CONSUME_ACTIONS = {"sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"}


def _events_tf() -> str:
    return no_comments(tf_text(EVENTS_FILE))


def _revoke_function() -> str:
    return function_block(tf_text("lambda.tf"), "revoke")


# --- the queue and its dead-letter queue ------------------------------------


def test_the_events_queue_is_a_standard_encrypted_queue_not_a_fifo_queue():
    body = block(_events_tf(), "aws_sqs_queue", "sandbox_events")

    assert _attr(body, "name") == '"cloud-access-bot-sandbox-isb-events"'
    assert _attr(body, "sqs_managed_sse_enabled") == "true"
    # Triggers only: ordering and exactly-once do not matter; a DLQ must be the same type as its source queue.
    assert "fifo_queue" not in body
    assert not _attr(body, "name").strip('"').endswith(".fifo")


def test_the_dlq_is_a_standard_encrypted_queue_with_the_github_dlq_retention():
    body = block(_events_tf(), "aws_sqs_queue", "sandbox_events_dlq")
    github = block(no_comments(tf_text("github_jit.tf")), "aws_sqs_queue", "github_grant_dlq")

    assert _attr(body, "name") == '"cloud-access-bot-sandbox-isb-events-dlq"'
    assert _attr(body, "sqs_managed_sse_enabled") == "true"
    assert "fifo_queue" not in body
    assert _attr(body, "message_retention_seconds") == _attr(github, "message_retention_seconds") == "1209600"


def test_the_queue_redrives_to_its_dlq_after_five_receives():
    body = block(_events_tf(), "aws_sqs_queue", "sandbox_events")

    assert re.search(rf"deadLetterTargetArn\s*=\s*{re.escape(DLQ_REF)}\.arn", body)
    assert re.search(r"maxReceiveCount\s*=\s*5\b", body)


def test_the_queue_and_dlq_are_not_count_gated():
    """Only the policy and the mapping are dark. Gating a queue would make the flip release also create it."""
    for name in ("sandbox_events", "sandbox_events_dlq"):
        assert not re.search(r"^\s*count\s*=", block(_events_tf(), "aws_sqs_queue", name), re.MULTILINE)


def test_the_visibility_timeout_is_at_least_six_times_the_revoke_hard_timeout():
    """AWS's guidance for an SQS-triggered Lambda; derived from the real timeout, so raising it alone fails CI."""
    timeout = int(_attr(_revoke_function(), "timeout"))
    visibility = int(_attr(block(_events_tf(), "aws_sqs_queue", "sandbox_events"), "visibility_timeout_seconds"))

    assert _visibility_covers(visibility, timeout), f"visibility {visibility}s < 6 x revoke timeout {timeout}s"


# --- the queue policy: the dark sender gate ----------------------------------


def test_the_queue_policy_is_count_gated_on_the_rule_arn_being_set():
    body = block(_events_tf(), "aws_sqs_queue_policy", "sandbox_events")

    assert _attr(body, "count") == f'var.{RULE_VARIABLE} != "" ? 1 : 0'
    assert re.search(rf"queue_url\s*=\s*{re.escape(QUEUE_REF)}\.id\b", body)


def test_the_queue_policy_lets_only_eventbridge_send_and_only_from_the_named_rule():
    body = block(_events_tf(), "aws_sqs_queue_policy", "sandbox_events")
    statements = policy_statements(body)

    assert len(statements) == 1
    statement = statements[0]
    assert re.search(r'Effect\s*=\s*"Allow"', statement)
    assert re.search(r'Principal\s*=\s*\{\s*Service\s*=\s*"events\.amazonaws\.com"\s*\}', statement)
    assert _actions(statement) == {"sqs:SendMessage"}
    assert _resources(statement) == [QUEUE_ARN_REF]
    # The Condition is what makes the Service principal safe: without it any EventBridge rule in any account
    # that knows the queue ARN could write to it.
    assert re.search(rf'ArnEquals\s*=\s*\{{\s*"aws:SourceArn"\s*=\s*var\.{RULE_VARIABLE}\s*\}}', statement)
    assert '"*"' not in statement.replace('"aws:SourceArn"', "")


def _rule_arn_validation() -> re.Pattern:
    body = variable_block(tf_text(EVENTS_FILE), RULE_VARIABLE)
    match = re.search(r'regex\("(.*?)",\s*var\.' + RULE_VARIABLE + r"\)", body)
    assert match, "the rule arn variable has no regex validation"
    return re.compile(match.group(1))


def test_the_rule_arn_variable_is_a_string_defaulting_to_empty_with_a_validation():
    body = variable_block(tf_text(EVENTS_FILE), RULE_VARIABLE)

    assert re.search(r"type\s*=\s*string", body)
    assert re.search(r'default\s*=\s*""', body)
    assert "validation" in body
    description = re.search(r'description\s*=\s*"(.*?)"\s*\n', body, re.DOTALL).group(1).lower()
    assert "empty" in description and "bot-side" in description, "the description must name the V5 fallback"


@pytest.mark.parametrize(
    "value",
    [
        "",
        "arn:aws:events:us-east-1:111122223333:rule/isb-bus/cab-forward",
        "arn:aws:events:us-east-1:111122223333:rule/cab-forward",
    ],
)
def test_the_rule_arn_validation_accepts_empty_and_an_events_rule_arn(value):
    assert _rule_arn_validation().search(value)


@pytest.mark.parametrize(
    "value",
    [
        "events.amazonaws.com",
        "arn:aws:events:us-east-1:111122223333:event-bus/isb-bus",
        "arn:aws:events:us-east-1:111122223333:rule/*",
        "arn:aws:iam::111122223333:role/x",
        "arn:aws:events:us-east-1:1111:rule/x",
        "arn:aws-us-gov:events:us-gov-west-1:111122223333:rule/x",
        " arn:aws:events:us-east-1:111122223333:rule/x",
    ],
)
def test_the_rule_arn_validation_refuses_anything_else(value):
    assert not _rule_arn_validation().search(value)


# --- the dark mapping --------------------------------------------------------


def test_the_mapping_is_count_gated_on_the_variable_and_consumes_the_revoke_live_alias():
    body = block(_events_tf(), "aws_lambda_event_source_mapping", "sandbox_events")

    assert _mapping_count(body, **{ENABLE_VARIABLE: True, WORK_VARIABLE: True}) == 1
    assert _attr(body, "function_name") == "aws_lambda_alias.revoke_live.arn"
    assert _attr(body, "event_source_arn") == QUEUE_ARN_REF
    assert _attr(body, "batch_size") == "1"
    assert re.search(r'function_response_types\s*=\s*\["ReportBatchItemFailures"\]', body)


def _mapping_count(body: str, **variables: bool) -> int:
    """Evaluate the mapping's `count = <a> && <b> ? 1 : 0` with the given variable values (a TINY evaluator for
    exactly this shape: it raises on anything else, so a rewrite of the expression cannot slip past unread)."""
    expression = _attr(body, "count")
    match = re.fullmatch(r"(var\.\w+(?: && var\.\w+)*) \? 1 : 0", expression)
    assert match, f"unexpected count expression: {expression!r}"
    operands = match.group(1).split(" && ")
    assert all(operand.removeprefix("var.") in variables for operand in operands), expression
    return 1 if all(variables[operand.removeprefix("var.")] for operand in operands) else 0


def test_the_mapping_exists_only_when_both_the_events_and_the_work_queue_switches_are_on():
    """Final review I-2: an operator who turns the work queue off must take the events mapping down with it. A
    tfvars regex cannot see a quoted "true", a -var override or a same-change flip; the count expression can."""
    body = block(_events_tf(), "aws_lambda_event_source_mapping", "sandbox_events")

    counts = {
        (events, work): _mapping_count(body, **{ENABLE_VARIABLE: events, WORK_VARIABLE: work})
        for events in (False, True)
        for work in (False, True)
    }

    assert counts == {(False, False): 0, (False, True): 0, (True, False): 0, (True, True): 1}


def _cap(file_text: str, name: str) -> int:
    body = block(no_comments(file_text), "aws_lambda_event_source_mapping", name)
    match = re.search(r"scaling_config\s*\{[^}]*maximum_concurrency\s*=\s*(\d+)", body)
    assert match, f"{name}: scaling_config.maximum_concurrency is not declared"
    return int(match.group(1))


def test_the_two_mappings_together_cannot_take_the_revoke_reserved_concurrency():
    """revoke_live shares its reserved 10 with scheduled revokes, sync and the readiness hook."""
    reserved = int(_attr(_revoke_function(), "reserved_concurrent_executions"))
    events = _cap(tf_text(EVENTS_FILE), "sandbox_events")
    work = _cap(tf_text("sandbox_work_queue.tf"), "sandbox_work")

    assert events >= 2, "SQS rejects a maximum_concurrency below 2"
    assert events + work < reserved, f"{events} + {work} must leave room in revoke's {reserved}"


def test_the_enable_variable_is_a_bool_defaulting_to_false_and_names_the_second_release_rule():
    body = variable_block(tf_text(EVENTS_FILE), ENABLE_VARIABLE)

    assert re.search(r"type\s*=\s*bool", body)
    assert re.search(r"default\s*=\s*false", body)
    description = re.search(r'description\s*=\s*"(.*?)"\s*\n', body, re.DOTALL).group(1).lower()
    assert "second release" in description
    assert "same apply" in description or "same release" in description


def test_neither_variable_is_set_in_the_committed_tfvars():
    tfvars = no_comments(tf_text("terraform.tfvars.example"))

    assert not re.search(rf"^\s*{ENABLE_VARIABLE}\s*=\s*true", tfvars, re.MULTILINE)
    assert not re.search(rf"^\s*{RULE_VARIABLE}\s*=\s*\"[^\"]", tfvars, re.MULTILINE)


def _events_without_the_work_queue(tfvars_text: str) -> bool:
    """True when the events mapping is ON in tfvars while the work queue's mapping is OFF."""
    return _tfvars_bool(tfvars_text, ENABLE_VARIABLE) and not _tfvars_bool(tfvars_text, WORK_VARIABLE)


def test_the_events_mapping_may_not_be_on_while_the_work_queue_mapping_is_off():
    """An event's only job is to enqueue `converge_lease`; with the work queue off that enqueue raises
    QueueDisabled and the event is reported as a failure, five deliveries, then the DLQ and its alarm."""
    assert not _events_without_the_work_queue(tf_text("terraform.tfvars.example"))


def test_the_contract_check_is_not_vacuous():
    assert _events_without_the_work_queue("sandbox_events_enabled = true\n")
    assert _events_without_the_work_queue("sandbox_events_enabled = true\nsandbox_work_queue_enabled = false\n")
    assert not _events_without_the_work_queue("sandbox_events_enabled = true\nsandbox_work_queue_enabled = true\n")
    assert not _events_without_the_work_queue("sandbox_events_enabled = false\n")
    assert not _events_without_the_work_queue("# sandbox_events_enabled = true\n")


def test_the_new_file_declares_no_lambda_alias_or_function():
    for resource_type in ("aws_lambda_alias", "aws_lambda_function", "aws_lambda_provisioned_concurrency_config"):
        assert not re.search(rf'resource\s+"{resource_type}"', _events_tf())


# --- the DLQ alarm -----------------------------------------------------------


def test_the_dlq_depth_alarm_pages_the_ops_email_topic_on_a_single_message():
    body = block(_events_tf(), "aws_cloudwatch_metric_alarm", "sandbox_events_dlq_depth")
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


# --- environment and MANIFEST ------------------------------------------------


def test_only_revoke_carries_the_events_queue_arn():
    revoke_env = env_block(tf_text("lambda.tf"), "revoke")

    assert re.search(rf"^\s*{ARN_ENV}\s*=\s*{re.escape(QUEUE_ARN_REF)}\s*$", revoke_env, re.MULTILINE)
    for filename, text in all_tf_text().items():
        stripped = no_comments(text)
        for name in re.findall(r'resource\s+"aws_lambda_function"\s+"([\w-]+)"', stripped):
            if name == "revoke" or "environment {" not in block(stripped, "aws_lambda_function", name):
                continue
            assert ARN_ENV not in env_names(text, name), f"{filename}:{name}"


def test_the_revoke_manifest_requires_the_events_queue_arn():
    assert ARN_ENV in all_manifests()[FUNCTIONS["revoke"][1]].required_env
    for module, manifest in all_manifests().items():
        if module != FUNCTIONS["revoke"][1]:
            assert ARN_ENV not in manifest.required_env, module


def test_the_events_queue_is_named_only_from_the_expected_files():
    for filename, text in all_tf_text().items():
        stripped = no_comments(text)
        if QUEUE_REF in stripped or ENABLE_VARIABLE in stripped or RULE_VARIABLE in stripped:
            assert filename in {EVENTS_FILE, "lambda.tf"}, filename


# --- IAM: one new, separate, single-statement policy -------------------------


def _policies_naming_the_events_queue():
    found = []
    for filename, text in all_tf_text().items():
        stripped = no_comments(text)
        for name in re.findall(r'resource\s+"aws_iam_role_policy"\s+"([\w-]+)"', stripped):
            body = block(stripped, "aws_iam_role_policy", name)
            if QUEUE_REF in body or "sandbox-isb-events" in body:
                role = re.search(r"^\s*role\s*=\s*aws_iam_role\.([\w-]+)\.", body, re.MULTILINE).group(1)
                found.append((filename, name, role, policy_statements(body)))
    return found


def test_revoke_may_receive_delete_and_read_attributes_through_its_own_policy_and_nobody_else_may_touch_it():
    found = _policies_naming_the_events_queue()

    assert len(found) == 1, [name for _f, name, _r, _s in found]
    filename, name, role, statements = found[0]
    assert filename == EVENTS_FILE
    assert "sandbox_events" in name and "consume" in name
    assert role == _role_of("revoke")
    assert len(statements) == 1
    assert _actions(statements[0]) == CONSUME_ACTIONS
    assert _resources(statements[0]) == [QUEUE_ARN_REF]
    assert re.search(r'Effect\s*=\s*"Allow"', statements[0])
    assert not re.search(r"\bCondition\s*=", statements[0])


def test_the_consume_grant_is_not_count_gated():
    """AWS checks the function role's receive permission when the mapping is created: the grant must already
    exist when the flip release lands."""
    name = _policies_naming_the_events_queue()[0][1]

    assert not re.search(r"^\s*count\s*=", block(_events_tf(), "aws_iam_role_policy", name), re.MULTILINE)


def test_no_grant_reaches_the_events_dlq_and_no_existing_policy_names_the_events_queue():
    for filename, _name, _role, statements in _policies_naming_the_events_queue():
        assert filename == EVENTS_FILE
        assert DLQ_REF not in "".join(statements)


def test_the_work_queue_scans_still_see_exactly_their_four_policies():
    """Guards the naming trap: a policy that names `sandbox-work` or aws_sqs_queue.sandbox_work is theirs."""
    for _file, name, _role, statements in _policies_naming_the_events_queue():
        for statement in statements:
            assert "aws_sqs_queue.sandbox_work" not in statement and "sandbox-work" not in statement, name


# --- the additive proof: the REAL plan policy, next to a digest move ---------

EVENTS_ARN = "arn:aws:sqs:us-east-1:111122223333:cloud-access-bot-sandbox-isb-events"


def _events_creates():
    _file, name, role, statements = _policies_naming_the_events_queue()[0]
    document = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": sorted(_actions(statements[0])), "Resource": [EVENTS_ARN]}],
    }
    return [
        _change(
            f"aws_iam_role_policy.{name}",
            "aws_iam_role_policy",
            ["create"],
            after={"policy": json.dumps(document), "role": role},
        ),
        *[
            _change(f"aws_sqs_queue.{n}", "aws_sqs_queue", ["create"], after={"fifo_queue": False})
            for n in ("sandbox_events", "sandbox_events_dlq")
        ],
        _change(
            "aws_cloudwatch_metric_alarm.sandbox_events_dlq_depth",
            "aws_cloudwatch_metric_alarm",
            ["create"],
            after={},
        ),
    ]


def _dark_events_release():
    plan = _dark_release_plan()
    plan["resource_changes"].extend(_events_creates())
    return plan


def test_the_dark_release_creates_the_queues_the_consume_policy_and_the_alarm_beside_a_digest_move_cleanly():
    assert len(_digest_moves()) > 0
    assert evaluate(_dark_events_release()) == []


def test_the_policy_release_creating_the_queue_policy_is_clean():
    plan = _dark_events_release()
    plan["resource_changes"].append(
        _change(
            "aws_sqs_queue_policy.sandbox_events[0]",
            "aws_sqs_queue_policy",
            ["create"],
            after={"policy": "{}"},
        )
    )

    assert evaluate(plan) == []


def test_the_flip_release_creating_the_mapping_is_clean_even_beside_a_digest_move():
    plan = _dark_events_release()
    plan["resource_changes"].append(
        _change(
            "aws_lambda_event_source_mapping.sandbox_events[0]",
            "aws_lambda_event_source_mapping",
            ["create"],
            after={"batch_size": 1},
        )
    )

    assert evaluate(plan) == []


def test_removing_the_events_mapping_beside_a_digest_move_is_refused_so_the_rollback_is_infra_only():
    plan = _dark_events_release()
    plan["resource_changes"].append(
        _change(
            "aws_lambda_event_source_mapping.sandbox_events[0]",
            "aws_lambda_event_source_mapping",
            ["delete"],
            before={"batch_size": 1},
        )
    )

    assert "expand_contract" in {v.rule for v in evaluate(plan)}


# --- the runbook documents both ends of the transport (spec R12) ---------------------------------------------

RUNBOOK = REPO_ROOT / "docs" / "runbooks" / "aws-sandbox-isb.md"


def _transport_section() -> str:
    text = RUNBOOK.read_text()
    start = text.index("### The ISB event transport")
    return text[start : text.index("\n## ", start)]


def test_the_runbook_names_the_owner_of_the_sender_side_resources():
    section = _transport_section()

    assert "owned by whoever deploys ISB" in section
    assert "sender account" in section


def test_the_runbook_documents_the_direct_target_and_the_v5_bus_to_bus_fallback():
    section = _transport_section()

    assert "option A" in section and "option B" in section
    assert "ISBEventBus" in section
    assert "default event bus" in section and "events:PutEvents" in section
    assert "execution role" in section.lower()
    assert "Do not add an input transformer" in section
    assert "isb_event_rule_arn" in section and "isb_hub_account_id" in section


def test_the_runbook_names_the_real_resources_the_terraform_creates():
    section = _transport_section()
    alarm = _attr(block(_events_tf(), "aws_cloudwatch_metric_alarm", "sandbox_events_dlq_depth"), "alarm_name")

    assert "cloud-access-bot-sandbox-isb-events" in section and "cloud-access-bot-sandbox-isb-events-dlq" in section
    assert alarm == '"${var.project_name}-sandbox-events-dlq-depth"'
    assert "cloud-access-bot-sandbox-events-dlq-depth" in section


def test_the_runbook_verifies_with_a_real_event_a_foreign_event_and_a_malformed_poison_event():
    section = _transport_section()

    assert "Real event reaches the queue" in section and "Real event consumed" in section
    assert "Foreign sender is ignored" in section
    assert "Poison event reaches the dead-letter queue and fires the alarm" in section
    # An unknown well-formed type is ACKED, so it can never be the poison event the DLQ check needs.
    assert "'not json'" in section
    assert "is **not** a poison event" in section


def test_the_runbook_orders_the_flip_after_the_work_queue_and_rolls_back_the_mapping_first():
    section = _transport_section()

    assert section.index("**Order.**") < section.index("**Verification (V5).**") < section.index("**Rollback.**")
    assert "only after the work queue's mapping is on" in section
    assert "Turn the events mapping off first" in section
