# The hosted zone must already be delegated. Both public names use ACM in us-east-1.
variable "route53_zone_id" {
  type        = string
  description = "Public zone for both domains. Omit for external DNS."
  default     = null
  validation {
    condition     = var.route53_zone_id == null || can(regex("^Z[A-Z0-9]+$", var.route53_zone_id))
    error_message = "Use the Route 53 hosted zone ID without the path prefix."
  }
}

resource "aws_route53_record" "validation" {
  for_each = var.route53_zone_id == null ? toset([]) : toset([var.site_domain, var.api_domain])
  zone_id  = var.route53_zone_id
  name     = local.validation_records[each.key].resource_record_name
  type     = local.validation_records[each.key].resource_record_type
  records  = [local.validation_records[each.key].resource_record_value]
  ttl      = 60
}

locals {
  validation_records = { for option in aws_acm_certificate.platform.domain_validation_options : option.domain_name => option }
  endpoints = {
    console = { domain = var.site_domain, target = aws_cloudfront_distribution.spa }
    api     = { domain = var.api_domain, target = aws_cloudfront_distribution.api_edge }
  }
}

resource "aws_acm_certificate_validation" "platform" {
  certificate_arn         = aws_acm_certificate.platform.arn
  validation_record_fqdns = var.route53_zone_id == null ? null : [for record in aws_route53_record.validation : record.fqdn]
}

resource "aws_route53_record" "platform" {
  for_each = var.route53_zone_id == null ? {} : local.endpoints
  zone_id  = var.route53_zone_id
  name     = each.value.domain
  type     = "A"
  alias {
    name                   = each.value.target.domain_name
    zone_id                = each.value.target.hosted_zone_id
    evaluate_target_health = false
  }
  depends_on = [aws_s3_object.console_index]
}

variable "console_dist" {
  type        = string
  description = "Path to the compiled Vite bundle, relative to the Terraform root"
  default     = "../../web/dist"
}

locals {
  # Never upload arbitrary files, development configuration or source maps.
  asset_types = { js = "text/javascript", css = "text/css", svg = "image/svg+xml", woff2 = "font/woff2" }
  assets = {
    for file in fileset(var.console_dist, "assets/**") : file => lookup(local.asset_types, reverse(split(".", file))[0], "")
    if can(regex("^assets/[a-zA-Z0-9_.-]+[.](js|css|svg|woff2)$", file))
  }
}

resource "aws_s3_object" "console_asset" {
  for_each      = local.assets
  bucket        = aws_s3_bucket.spa.id
  key           = each.key
  source        = "${var.console_dist}/${each.key}"
  source_hash   = filesha256("${var.console_dist}/${each.key}")
  content_type  = each.value
  cache_control = "public,max-age=31536000,immutable"
}

resource "aws_s3_object" "runtime" {
  bucket        = aws_s3_bucket.spa.id
  key           = "config.json"
  content_type  = "application/json"
  cache_control = "no-store"
  content = jsonencode({
    environment             = "production"
    apiBaseUrl              = "https://${var.api_domain}"
    oauth                   = { clientId = "spa-console" }
    allowTestTokenInjection = false
  })
}

resource "aws_s3_object" "console_index" {
  bucket        = aws_s3_bucket.spa.id
  key           = "index.html"
  content_type  = "text/html; charset=utf-8"
  cache_control = "no-store"
  source        = "${var.console_dist}/index.html"
  source_hash   = try(filesha256("${var.console_dist}/index.html"), null)
  depends_on    = [aws_s3_object.console_asset, aws_s3_object.runtime]
  lifecycle {
    precondition {
      condition     = fileexists("${var.console_dist}/index.html") && length(local.assets) > 0
      error_message = "Build the web console before planning the platform."
    }
  }
}

locals {
  slack_events_url = "https://${aws_api_gateway_rest_api.main.id}.execute-api.${var.aws_region}.amazonaws.com/${aws_api_gateway_stage.prod.stage_name}/slack/events"
}

output "slack_app_manifest" {
  description = "Update the existing bootstrap Slack app after configuring its secrets."
  value       = replace(file("${path.module}/../../slack-app-manifest.json"), "https://slack.example.invalid/Prod/slack/events", local.slack_events_url)
}
