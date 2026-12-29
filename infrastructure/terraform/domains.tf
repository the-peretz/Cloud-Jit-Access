resource "aws_acm_certificate" "platform" {
  domain_name               = var.site_domain
  subject_alternative_names = [var.api_domain]
  validation_method         = "DNS"

  # A certificate cannot be edited in place; replacing it while the CloudFront
  # distribution and the API domain still reference the old one would break
  # both mid-apply.
  lifecycle {
    create_before_destroy = true
  }

  tags = {
    Name = "${var.project_name}-platform"
  }
}

# ACM publishes DaysToExpiry twice a day and stops at expiry, so missing data
# means "expired, or the certificate is gone": breaching, the inverse of this
# repo's usual notBreaching. 30 days is 15 days after ACM starts renewing (45
# days before expiry), so a renewal that is still failing pages with a month
# left. Managed renewal keeps the ARN, so the dimension does not drift.
resource "aws_cloudwatch_metric_alarm" "acm_platform_days_to_expiry" {
  alarm_name          = "${var.project_name}-acm-platform-days-to-expiry"
  alarm_description   = "The console/API certificate (aws_acm_certificate.platform) has under 30 days left; ACM renews 45 days before expiry, so renewal is failing. Check the DNS validation CNAMEs for ${var.api_domain} and ${var.site_domain} with the DNS zone owner. Runbook: docs/runbooks/alert-delivery.md section 5."
  namespace           = "AWS/CertificateManager"
  metric_name         = "DaysToExpiry"
  dimensions          = { CertificateArn = aws_acm_certificate.platform.arn }
  statistic           = "Minimum"
  period              = 86400
  evaluation_periods  = 1
  comparison_operator = "LessThanThreshold"
  threshold           = 30
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.ops_email.arn]
}

# The API's custom domain. REQUIRES an ISSUED certificate -- created in apply
# #2, after the human has added the validation CNAMEs.
resource "aws_apigatewayv2_domain_name" "api" {
  domain_name = var.api_domain

  domain_name_configuration {
    certificate_arn = aws_acm_certificate_validation.platform.certificate_arn
    endpoint_type   = "REGIONAL"
    security_policy = "TLS_1_2"
  }
}

# EMPTY mapping path, on the $default stage. This is load-bearing: with no
# `api_mapping_key`, https://<api_domain>/v1/me maps to the stage root and
# every shipped URL keeps working unchanged. A non-empty key would prefix every
# path and silently break the no-stage-prefix property Phase 1 established --
# which is why Stage 2's gate is a live curl against a root-relative path.
resource "aws_apigatewayv2_api_mapping" "api" {
  api_id      = aws_apigatewayv2_api.api_v1.id
  domain_name = aws_apigatewayv2_domain_name.api.id
  stage       = aws_apigatewayv2_stage.api_v1_default.id
}
