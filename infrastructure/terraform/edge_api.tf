
# --- Origin-verify shared secret ---------------------------------------
#
# Terraform generates the edge header value and records it in state.
# Restrict state access. CloudFront and the API must use identical values.

resource "random_password" "origin_verify" {
  length  = 48
  special = false
}

# Operator reference copy only -- for runbook curl tests exercising
# ORIGIN_VERIFY_MODE=enforce by hand (Task 9 runbook). The running api
# Lambda does NOT read this parameter: src/api/origin_verify.py resolves the
# secret from the ORIGIN_VERIFY_SECRET env var (wired in api_v1.tf directly
# from random_password.origin_verify.result below), never from SSM. So
# api_policy's IAM allowlist (iam.tf, Task 6's explicit SSM allowlist)
# deliberately does NOT grant ssm:GetParameter on this parameter's ARN --
# that grant would be dead permission the running code never exercises,
# which is exactly the kind of unused grant Task 6's allowlist model exists
# to keep out.
resource "aws_ssm_parameter" "origin_verify_secret" {
  name        = "/cloud-access-bot/origin-verify-secret"
  type        = "SecureString"
  value       = random_password.origin_verify.result
  description = "Operator reference copy of the CloudFront origin-verify secret (runbook curl tests only -- the api Lambda reads this value from ORIGIN_VERIFY_SECRET, not SSM)"
}

# --- CLOUDFRONT-scope WAF ------------------------------------------------
#
# Rules mirror waf.tf's slack_ingress ACL structure and priorities exactly;
# see that file's comments for the per-rule rationale. The one behavioral
# difference: aws-common-rules starts in COUNT here (waf.tf's has already
# completed its soak and moved to `none {}`/BLOCK) -- this ACL is brand new
# and needs its own clean-soak evidence before the same flip (spec §4 step 7).
#
# CLOUDFRONT-scope web ACLs must be created in us-east-1 (this file's header
# comment above cites the same AWS requirement for the ACM cert); this works
# unaliased only because var.aws_region's default IS us-east-1 -- a region
# override for this stack would need an explicit us-east-1-aliased provider
# for this resource, not a bare `scope = "CLOUDFRONT"` in whatever region.
resource "aws_wafv2_web_acl" "api_edge" {
  name  = "${var.project_name}-api-edge"
  scope = "CLOUDFRONT"

  default_action {
    allow {}
  }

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
      metric_name                = "${var.project_name}-api-edge-rate-limit"
      sampled_requests_enabled   = true
    }
  }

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
      metric_name                = "${var.project_name}-api-edge-ip-reputation"
      sampled_requests_enabled   = true
    }
  }

  # COUNT initially (spec §4 step 7): this ACL has no soak evidence yet.
  # Flip to `none {}` only after a clean observation period, the same
  # evidence-gated process waf.tf's slack_ingress ACL already went through
  # (see that file's aws-common-rules comment for what "clean" looked like
  # there).
  rule {
    name     = "aws-common-rules"
    priority = 3

    override_action {
      count {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.project_name}-api-edge-common-rules"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${var.project_name}-api-edge"
    sampled_requests_enabled   = true
  }
}

# WAF logging REQUIRES the log group name to start with "aws-waf-logs-" --
# mirrors waf.tf's identical requirement/comment exactly.
resource "aws_cloudwatch_log_group" "waf_api_edge" {
  name              = "aws-waf-logs-${var.project_name}-api-edge"
  retention_in_days = 30
}

resource "aws_wafv2_web_acl_logging_configuration" "api_edge" {
  resource_arn            = aws_wafv2_web_acl.api_edge.arn
  log_destination_configs = [aws_cloudwatch_log_group.waf_api_edge.arn]
}

data "aws_cloudfront_origin_request_policy" "all_viewer" {
  name = "Managed-AllViewer"
}

# --- CloudFront distribution ---------------------------------------------

resource "aws_cloudfront_distribution" "api_edge" {
  enabled      = true
  comment      = "${var.project_name} API edge (CloudFront + CLOUDFRONT-scope WAF)"
  http_version = "http2and3"

  origin {
    # THE REGIONAL TARGET, not the default execute-api endpoint -- see this
    # file's header comment for the full research trail on why this
    # resolves API Gateway's custom-domain mapping correctly without any
    # Host-rewrite mechanism, and why it is what lets
    # disable_execute_api_endpoint be turned on later without breaking this
    # origin.
    domain_name = aws_apigatewayv2_domain_name.api.domain_name_configuration[0].target_domain_name
    origin_id   = "api-gateway"

    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
      origin_ssl_protocols   = ["TLSv1.2"]
    }

    # Defense-in-depth marker (see src/api/origin_verify.py and the secret
    # resource above): this is a shared HEADER, not a credential -- CloudFront's
    # own distribution config already holds this same value inherently (any
    # principal who can read this distribution's config via
    # cloudfront:GetDistributionConfig sees it just as plainly as
    # lambda:GetFunctionConfiguration would on the Lambda side, per the env-var
    # wiring comment in api_v1.tf) -- the load-bearing control is
    # disable_execute_api_endpoint, not secrecy of this header value.
    custom_header {
      name  = "X-Origin-Verify"
      value = random_password.origin_verify.result
    }
  }

  # Cache disabled -- this is an API, nothing behind it is cacheable, and a
  # stale cached response for e.g. GET /v1/requests/{id} would show a
  # completed request as still pending. Same data source spa.tf already
  # uses for the SPA's own non-cacheable entry points.
  default_cache_behavior {
    target_origin_id       = "api-gateway"
    viewer_protocol_policy = "https-only"
    # Full method set: SCIM PATCH and OAuth POST both traverse this, plus
    # the write endpoints' PUT/DELETE (Settings policy editor) -- mirrors
    # api_v1.tf's own cors_configuration.allow_methods superset reasoning.
    allowed_methods = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
    cached_methods  = ["GET", "HEAD"]
    compress        = true
    cache_policy_id = data.aws_cloudfront_cache_policy.disabled.id

    # REQUIRED alongside cache_policy_id above: what CloudFront forwards to
    # a custom origin is the UNION of the cache policy and the origin
    # request policy, and Managed-CachingDisabled forwards nothing on its
    # own. Without this, the origin loses Authorization, Content-Type,
    # Origin, and every query string -- see this file's header comment for
    # the full failure enumeration.
    origin_request_policy_id = data.aws_cloudfront_origin_request_policy.all_viewer.id
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  aliases = [var.api_domain]

  # aws_acm_certificate.platform's subject_alternative_names already
  # includes var.api_domain (domains.tf:15-19) -- the same certificate the
  # SPA distribution uses, verified there for site_domain.
  viewer_certificate {
    acm_certificate_arn      = aws_acm_certificate_validation.platform.certificate_arn
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2021"
  }

  web_acl_id = aws_wafv2_web_acl.api_edge.arn
}
