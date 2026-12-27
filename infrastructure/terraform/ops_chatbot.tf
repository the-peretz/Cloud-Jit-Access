
# The two ops_chatbot_slack_* variables this file gates on are declared in
# variables.tf (house convention -- every variable in this configuration
# lives there), not here.

# us-west-2 rather than us-east-1: AWS Chatbot's control plane does not run
# in us-east-1 (chatbot.us-east-1.amazonaws.com does not resolve; us-west-2
# and us-east-2 both do). Mirrors main.tf's default provider's region/profile
# fields only -- main.tf sets no other provider-level arguments to carry
# over.
provider "aws" {
  alias               = "chatbot"
  region              = "us-west-2"
  profile             = var.aws_profile
  allowed_account_ids = [var.aws_account_id]
}

# The role Chatbot assumes to read CloudWatch state when rendering an alarm
# notification in Slack -- NOT the mechanism by which Chatbot subscribes to
# the SNS topic (that is AWS's own AWSServiceRoleForAWSChatbot
# service-linked role, created automatically). Read-only by design: this
# channel exists to notify, not to administer.
resource "aws_iam_role" "ops_chatbot" {
  count = var.ops_chatbot_slack_team_id != "" ? 1 : 0

  name = "${var.project_name}-ops-chatbot"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "chatbot.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# The "Notification Permissions" policy from the Chatbot admin guide
# (docs.aws.amazon.com/chatbot/latest/adminguide/chatbot-iam-policies.html):
# the minimum Chatbot needs to forward CloudWatch alarms and render chart
# data in a chat message. Read-only (Describe*/Get*/List* only) -- no write
# action appears in AWS's own template for this policy.
resource "aws_iam_role_policy" "ops_chatbot_notifications" {
  count = var.ops_chatbot_slack_team_id != "" ? 1 : 0

  name = "${var.project_name}-ops-chatbot-notifications"
  role = aws_iam_role.ops_chatbot[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "cloudwatch:Describe*",
        "cloudwatch:Get*",
        "cloudwatch:List*",
      ]
      Resource = "*"
    }]
  })
}

# The channel guardrail, as a customer-managed policy rather than an AWS
# managed one. Deliberately IDENTICAL in its actions to
# aws_iam_role_policy.ops_chatbot_notifications above (same three
# cloudwatch:Describe*/Get*/List* actions, same Resource "*") -- a guardrail
# narrower than the role's own permissions would be a no-op (the role
# itself is already the tighter bound), and a guardrail wider than the
# role's own permissions would be pointless generosity for a channel that
# only ever needs to render alarm state. Kept as its own resource rather
# than reusing the role policy's ARN because a role policy
# (aws_iam_role_policy) has no ARN of its own to hand to
# guardrail_policy_arns -- that argument requires a POLICY ARN
# (customer-managed or AWS-managed), not an inline role policy.
resource "aws_iam_policy" "ops_chatbot_guardrail" {
  count = var.ops_chatbot_slack_team_id != "" ? 1 : 0

  name        = "${var.project_name}-ops-chatbot-guardrail"
  description = "AWS Chatbot guardrail for the ops channel -- CloudWatch read-only, deliberately narrower than CloudWatchReadOnlyAccess (excludes logs:* so channel users cannot run Logs Insights queries whose output would land in the shared channel)."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "cloudwatch:Describe*",
        "cloudwatch:Get*",
        "cloudwatch:List*",
      ]
      Resource = "*"
    }]
  })
}

# Exactly ONE topic in sns_topic_arns: provider bug #39025 (more than one SNS
# topic in this list gives "inconsistent result after apply" on every
# subsequent plan). ops_email only -- this is the human-facing topic
# (alarms.tf's own comment on aws_sns_topic.ops_email), which is the one this
# change is fixing delivery for. aws_sns_topic.alerts is deliberately not
# added here: it has no subscriber (the debug-agent that used to subscribe was
# removed), and mixing it in would multiply this same silent-delivery-gap risk
# onto the alerts topic's paging path. Instead the alarms that publish to the
# alerts topic also publish to ops_email (local.ops_alarm_actions,
# alarms.tf), so Chatbot still sees every one of them through its single topic.
resource "aws_chatbot_slack_channel_configuration" "ops" {
  count    = var.ops_chatbot_slack_team_id != "" ? 1 : 0
  provider = aws.chatbot

  configuration_name = "${var.project_name}-ops"
  iam_role_arn       = aws_iam_role.ops_chatbot[0].arn
  slack_team_id      = var.ops_chatbot_slack_team_id
  slack_channel_id   = var.ops_chatbot_slack_channel_id
  sns_topic_arns     = [aws_sns_topic.ops_email.arn]

  # Never AdministratorAccess (AWS's own default when this is unset), any
  # PowerUser-class policy, or an AWS managed policy such as
  # CloudWatchReadOnlyAccess that reaches beyond cloudwatch:* into logs:* --
  # see the header comment for why. Exactly one ARN: the dedicated
  # customer-managed policy above.
  guardrail_policy_arns = [aws_iam_policy.ops_chatbot_guardrail[0].arn]

  logging_level               = "ERROR"
  user_authorization_required = true
}
