"""Ops alarms -> Slack via AWS Chatbot (ops_chatbot.tf).

aws_sns_topic.ops_email (alarms.tf) was email-only, and AWS drops an SNS
subscription that never has its confirmation link clicked -- exactly what
happened, so alarms that page this topic paged nobody. This adds a Slack
delivery path via AWS Chatbot alongside (not instead of) the existing email
subscription.

Every pin here follows tests/terraform/_hcl.py's two rules: comments
stripped first, every assertion bounded to one resource block (RULE 1/2 in
that module's docstring).
"""

from __future__ import annotations

import re

from tests.terraform._hcl import block, no_comments, tf_text, variable_block


def _ops_chatbot_tf() -> str:
    return tf_text("ops_chatbot.tf")


def _stripped() -> str:
    return no_comments(_ops_chatbot_tf())


def _role_block() -> str:
    return no_comments(block(_ops_chatbot_tf(), "aws_iam_role", "ops_chatbot"))


def _role_policy_block() -> str:
    return no_comments(block(_ops_chatbot_tf(), "aws_iam_role_policy", "ops_chatbot_notifications"))


def _channel_config_block() -> str:
    return no_comments(block(_ops_chatbot_tf(), "aws_chatbot_slack_channel_configuration", "ops"))


def _guardrail_policy_block() -> str:
    return no_comments(block(_ops_chatbot_tf(), "aws_iam_policy", "ops_chatbot_guardrail"))


def _alarms_tf_stripped() -> str:
    return no_comments(tf_text("alarms.tf"))


# --- pin 1: guardrail_policy_arns is an EXACT match, not a deny-list --------
#
# A deny-list ("assert AdministratorAccess not in cfg") passes on ANY other
# wide policy (AmazonEC2FullAccess, a var reference, a second ARN alongside
# the real one) that happens not to be one of the two named strings. The
# only pin that cannot be satisfied by something unintended is an EXACT
# match: the list must contain precisely one element, and that element must
# be the reference to our own dedicated guardrail policy's ARN.


def test_guardrail_policy_arns_is_exactly_one_reference_to_our_guardrail_policy():
    cfg = _channel_config_block()

    # NOT a naive `\[(.*?)\]` non-greedy match: the one true element itself
    # contains a bracketed index (`...ops_chatbot_guardrail[0].arn`), so a
    # non-greedy match stops at that INNER `]` and returns a truncated,
    # syntactically-broken fragment. Matched to the end of the LINE instead,
    # which is safe here because guardrail_policy_arns is a single-line
    # assignment in this file (checked directly, not assumed).
    line_match = re.search(r"guardrail_policy_arns\s*=\s*(\[.*\])\s*$", cfg, re.MULTILINE)
    assert line_match, "guardrail_policy_arns not found (or is not a single-line assignment)"
    list_literal = line_match.group(1)
    assert list_literal.count("[") == 2 and list_literal.count("]") == 2, (
        f"expected exactly one bracketed index inside the list literal, got {list_literal!r}"
    )
    inner = list_literal[1:-1]  # strip the outer [ ]
    guardrails = [g.strip() for g in inner.split(",") if g.strip()]

    assert guardrails == ["aws_iam_policy.ops_chatbot_guardrail[0].arn"], (
        f"guardrail_policy_arns must be exactly [aws_iam_policy.ops_chatbot_guardrail[0].arn], got {guardrails}"
    )


# --- pin 1b: the guardrail policy's actions are EXACTLY the three cloudwatch
# read patterns -- no other action, and no "*" anywhere -----------------------


def test_the_guardrail_policy_grants_exactly_the_three_cloudwatch_read_actions():
    policy = _guardrail_policy_block()

    # Scoped to the Action = [ ... ] LIST itself, not the whole resource
    # block: the block's own `description` string legitimately contains the
    # prose "excludes logs:*" to explain what this guardrail deliberately
    # leaves out, and a whole-block substring check for "logs:" would flag
    # that correct, explanatory sentence as if it were a granted action.
    action_list_match = re.search(r"Action\s*=\s*\[(.*?)\]", policy, re.DOTALL)
    assert action_list_match, "no Action = [ ... ] list found in the guardrail policy"
    action_list = action_list_match.group(1)
    actions = re.findall(r'"([^"]+)"', action_list)

    assert set(actions) == {"cloudwatch:Describe*", "cloudwatch:Get*", "cloudwatch:List*"}, (
        f"guardrail policy actions must be exactly the three cloudwatch read patterns, got {actions}"
    )
    assert "logs:" not in action_list, (
        "the guardrail must not reach into CloudWatch Logs (Insights query output would land in the shared channel)"
    )
    assert '"*"' not in action_list, "no bare wildcard action -- only the three scoped cloudwatch:X* patterns"


# --- pin 2: exactly one SNS topic, and it is ops_email ----------------------


def test_sns_topic_arns_has_exactly_one_topic_and_it_is_ops_email():
    cfg = _channel_config_block()

    m = re.search(r"sns_topic_arns\s*=\s*\[(.*?)\]", cfg, re.DOTALL)
    assert m, "sns_topic_arns not found"
    topics = [t.strip() for t in m.group(1).split(",") if t.strip()]

    # Provider bug #39025: more than one SNS topic in this list gives
    # "inconsistent result after apply" on every subsequent plan.
    assert len(topics) == 1, f"expected exactly one SNS topic, found {topics}"
    assert topics[0] == "aws_sns_topic.ops_email.arn"


# --- pin 3: the aliased provider's region is not us-east-1 ------------------


def test_chatbot_provider_alias_region_is_not_us_east_1():
    stripped = _stripped()

    m = re.search(r'provider\s+"aws"\s*\{(.*?)\n\}', stripped, re.DOTALL)
    assert m, "no aliased aws provider block found in ops_chatbot.tf"
    provider_block = m.group(1)

    assert 'alias   = "chatbot"' in provider_block or re.search(r'alias\s*=\s*"chatbot"', provider_block)
    region_match = re.search(r'region\s*=\s*"([^"]+)"', provider_block)
    assert region_match, "aliased provider declares no literal region"
    assert region_match.group(1) != "us-east-1"

    # Chatbot has no us-east-1 endpoint at all -- this is not merely "not the
    # default", it must be a region where the control plane actually exists.
    assert region_match.group(1) in {"us-west-2", "us-east-2"}


def test_the_chatbot_channel_configuration_uses_the_aliased_provider():
    cfg = _channel_config_block()
    assert "provider = aws.chatbot" in cfg or re.search(r"provider\s*=\s*aws\.chatbot", cfg)


# --- pin 4: every new resource is count-gated on the team-id var ------------


def test_every_new_resource_is_count_gated_on_the_slack_team_id_variable():
    for block_text in (_role_block(), _role_policy_block(), _guardrail_policy_block(), _channel_config_block()):
        assert re.search(r"count\s*=\s*var\.ops_chatbot_slack_team_id\s*!=\s*\"\"\s*\?\s*1\s*:\s*0", block_text), (
            'resource is not count-gated on var.ops_chatbot_slack_team_id != "" ? 1 : 0'
        )


def test_the_team_id_variable_defaults_empty_so_the_gate_is_off_by_default():
    # Declared in variables.tf (house convention: every variable lives
    # there), not in ops_chatbot.tf itself.
    var_block = variable_block(tf_text("variables.tf"), "ops_chatbot_slack_team_id")
    assert 'default     = ""' in var_block or re.search(r'default\s*=\s*""', var_block)


# --- pin 5: the role trust is chatbot.amazonaws.com only --------------------


def test_the_role_trust_policy_is_chatbot_service_only():
    role = _role_block()

    assert '"chatbot.amazonaws.com"' in role
    assert '"sts:AssumeRole"' in role
    # No other AWS service principal is trusted by this role.
    services = re.findall(r'Service\s*=\s*"([^"]+)"', role)
    assert services == ["chatbot.amazonaws.com"], f"unexpected trusted services: {services}"


# --- pin 6: no raw message delivery anywhere in this file -------------------


def test_no_raw_message_delivery_anywhere_in_this_file():
    assert "raw_message_delivery" not in _stripped()


# --- pin 7: the email subscription in alarms.tf still exists ----------------


def test_the_ops_email_subscription_still_exists_and_is_unchanged():
    alarms = _alarms_tf_stripped()

    assert 'resource "aws_sns_topic_subscription" "ops_email"' in alarms
    sub = no_comments(block(tf_text("alarms.tf"), "aws_sns_topic_subscription", "ops_email"))
    assert 'protocol  = "email"' in sub
    assert "var.ops_email" in sub
    assert "topic_arn = aws_sns_topic.ops_email.arn" in sub


# --- supporting pins: the channel role's own permissions are read-only -----


def test_the_channel_role_policy_grants_only_cloudwatch_read_actions():
    policy = _role_policy_block()

    actions = re.findall(r'"([a-z0-9]+:[A-Za-z*]+)"', policy)
    assert actions, "no actions found in the role policy"
    for action in actions:
        service, verb = action.split(":", 1)
        assert service == "cloudwatch", f"unexpected service in channel role policy: {action}"
        assert verb[0].isupper() and verb.endswith("*"), f"not a read-only wildcard verb: {action}"
    # No mutating action verbs anywhere in the statement.
    for verb in ("Put", "Delete", "Update", "Create", "Set", "Disable", "Enable"):
        assert f"cloudwatch:{verb}" not in policy


def test_the_channel_configuration_declares_the_expected_fixed_fields():
    cfg = _channel_config_block()

    assert 'configuration_name = "${var.project_name}-ops"' in cfg
    assert "iam_role_arn       = aws_iam_role.ops_chatbot[0].arn" in cfg or "aws_iam_role.ops_chatbot[0].arn" in cfg
    assert "slack_team_id      = var.ops_chatbot_slack_team_id" in cfg or "var.ops_chatbot_slack_team_id" in cfg
    assert "var.ops_chatbot_slack_channel_id" in cfg
    assert 'logging_level               = "ERROR"' in cfg or 'logging_level = "ERROR"' in cfg
    assert "user_authorization_required = true" in cfg or "user_authorization_required=true" in cfg
