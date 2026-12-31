resource "aws_wafv2_web_acl" "slack_ingress" {
  name  = "${var.project_name}-slack-ingress"
  scope = "REGIONAL"

  default_action {
    allow {}
  }

  # 1. Per-IP flood guard, BLOCK from day one. Generous on purpose: all
  # legitimate traffic funnels through a small set of Slack egress IPs.
  rule {
    name     = "per-ip-rate-limit"
    priority = 1

    action {
      block {}
    }

    statement {
      rate_based_statement {
        limit              = 2000 # requests per 5 minutes per IP
        aggregate_key_type = "IP"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.project_name}-per-ip-rate-limit"
      sampled_requests_enabled   = true
    }
  }

  # 2. Known-bad IPs, BLOCK -- near-zero false-positive risk.
  rule {
    name     = "aws-ip-reputation"
    priority = 2

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesAmazonIpReputationList"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.project_name}-ip-reputation"
      sampled_requests_enabled   = true
    }
  }

  # Inspect Slack interaction payloads for false positives during a pilot.
  # If Slack deliveries ever start failing at the edge, this is the first
  # thing to put back into `count {}` -- a blocked interactive payload
  # presents as a modal that never opens or a button click that does nothing,
  # with NO application log line, because the request never reaches Lambda.
  #
  # The group's BODY rules only count. Slack sends the whole form back on each
  # interaction, so a normal request passes 8 KB, and a written reason may name
  # an address or a path. Every request is authenticated by its Slack signature.
  # The other rules of the group still block.
  rule {
    name     = "aws-common-rules"
    priority = 3

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"

        # bodies over 8 KB: a form with many roles or a long reason
        rule_action_override {
          name = "SizeRestrictions_BODY"
          action_to_use {
            count {}
          }
        }

        # a reason that quotes a URL with an IP address
        rule_action_override {
          name = "GenericRFI_BODY"
          action_to_use {
            count {}
          }
        }

        # a reason that names the instance metadata address
        rule_action_override {
          name = "EC2MetaDataSSRF_BODY"
          action_to_use {
            count {}
          }
        }

        # a reason that quotes a relative path such as ../
        rule_action_override {
          name = "GenericLFI_BODY"
          action_to_use {
            count {}
          }
        }

        # a reason that quotes HTML or script
        rule_action_override {
          name = "CrossSiteScripting_BODY"
          action_to_use {
            count {}
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.project_name}-common-rules"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${var.project_name}-slack-ingress"
    sampled_requests_enabled   = true
  }
}

resource "aws_wafv2_web_acl_association" "slack_prod" {
  resource_arn = aws_api_gateway_stage.prod.arn
  web_acl_arn  = aws_wafv2_web_acl.slack_ingress.arn
}

# WAF logging REQUIRES the log group name to start with "aws-waf-logs-" --
# AWS rejects the logging configuration with a WAFInvalidParameterException
# if it doesn't.
resource "aws_cloudwatch_log_group" "waf_slack" {
  name              = "aws-waf-logs-${var.project_name}"
  retention_in_days = 30
}

resource "aws_wafv2_web_acl_logging_configuration" "slack" {
  resource_arn            = aws_wafv2_web_acl.slack_ingress.arn
  log_destination_configs = [aws_cloudwatch_log_group.waf_slack.arn]
}
