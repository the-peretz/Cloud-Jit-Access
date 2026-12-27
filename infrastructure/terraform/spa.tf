# Read-only access-tracking SPA: private S3 origin fronted by CloudFront with
# Origin Access Control. The bucket is never public; only the distribution can
# read it.

resource "aws_s3_bucket" "spa" {
  bucket = var.spa_bucket_name
}

resource "aws_s3_bucket_public_access_block" "spa" {
  bucket                  = aws_s3_bucket.spa.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "spa" {
  bucket = aws_s3_bucket.spa.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_versioning" "spa" {
  bucket = aws_s3_bucket.spa.id
  versioning_configuration {
    status = "Enabled"
  }
}

# Versioning is on so a bad deploy can be rolled back, but every `make
# web-deploy` overwrites the same key set (index.html, config.json, and a fresh
# set of hashed assets). Without this rule noncurrent versions accumulate for
# the life of the bucket and are never billed down.
resource "aws_s3_bucket_lifecycle_configuration" "spa" {
  bucket = aws_s3_bucket.spa.id

  rule {
    id     = "expire-noncurrent-spa-builds"
    status = "Enabled"

    filter {}

    noncurrent_version_expiration {
      noncurrent_days = 30
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.spa]
}

resource "aws_cloudfront_origin_access_control" "spa" {
  name                              = "${var.project_name}-spa-oac"
  description                       = "OAC for the cloud-access SPA bucket"
  origin_access_control_origin_type = "s3"
  signing_behavior                  = "always"
  signing_protocol                  = "sigv4"
}

resource "aws_cloudfront_response_headers_policy" "spa" {
  name = "${var.project_name}-spa-security-headers"

  security_headers_config {
    content_type_options { override = true }
    frame_options {
      frame_option = "SAMEORIGIN"
      override     = true
    }
    referrer_policy {
      referrer_policy = "strict-origin-when-cross-origin"
      override        = true
    }
    strict_transport_security {
      access_control_max_age_sec = 31536000
      include_subdomains         = true
      preload                    = false
      override                   = true
    }
    content_security_policy {
      override = true
      content_security_policy = join("; ", [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self' 'unsafe-inline'",
        "img-src 'self' data:",
        "font-src 'self'",
        "connect-src 'self' https:",
        "frame-src 'self'",
        "frame-ancestors 'self'",
        "form-action 'self' https:",
        "base-uri 'self'",
        "object-src 'none'"
      ])
    }
  }
}

resource "aws_cloudfront_distribution" "spa" {
  enabled             = true
  comment             = "${var.project_name} access-tracking SPA"
  default_root_object = "index.html"
  price_class         = var.spa_price_class
  http_version        = "http2and3"

  origin {
    # REST endpoint, NOT the website endpoint: OAC only works against the
    # regional REST endpoint of a private bucket.
    domain_name              = aws_s3_bucket.spa.bucket_regional_domain_name
    origin_id                = "spa-s3"
    origin_access_control_id = aws_cloudfront_origin_access_control.spa.id
  }

  # DEFAULT = no caching. Everything that is not a hashed asset is an entry
  # point that must never be served stale: bare "/", /index.html, /config.json,
  # and every client-side deep link served through the custom_error_response
  # fallback below. A stale config.json pins the app to the wrong environment;
  # a stale index.html serves new hashed assets behind an old entry point.
  #
  # Defaulting to "disabled" (rather than carving out /config.json and
  # /index.html as exceptions) is deliberate. Behavior selection matches the
  # INCOMING request URI, and the default_root_object rewrite happens
  # afterwards — so a request for bare "/" would NOT match a "/index.html"
  # pattern, and neither would a deep link like /requests/r-1002 that the 403
  # fallback resolves to index.html. Carving out exceptions would therefore
  # miss the two most common ways the entry point is actually requested.
  # Fail-safe: anything new added to the bucket is uncached until it is
  # explicitly declared immutable below.
  #
  # This is the "no-cache header on the object (see spa.tf)" that
  # web/src/config/runtime.ts refers to. Managed-CachingDisabled has
  # MinTTL/DefaultTTL/MaxTTL all 0, so the object is revalidated every time and
  # the deploy-time Cache-Control header is authoritative rather than merely
  # advisory. `cache: "no-store"` on the browser fetch governs only the browser
  # cache and cannot prevent CloudFront from serving an edge-cached copy.
  default_cache_behavior {
    target_origin_id           = "spa-s3"
    viewer_protocol_policy     = "redirect-to-https"
    allowed_methods            = ["GET", "HEAD", "OPTIONS"]
    cached_methods             = ["GET", "HEAD"]
    compress                   = true
    cache_policy_id            = data.aws_cloudfront_cache_policy.disabled.id
    response_headers_policy_id = aws_cloudfront_response_headers_policy.spa.id
  }

  # Hashed, immutable build output. Vite emits entry/chunk/asset files as
  # `assets/[name]-[hash][extname]` (see web/vite.config.ts), so the filename
  # changes whenever the content does and these are safe to cache hard.
  #
  # This behavior needs its OWN response_headers_policy_id: response-headers
  # policies are per-behavior, not per-distribution.
  ordered_cache_behavior {
    path_pattern               = "/assets/*"
    target_origin_id           = "spa-s3"
    viewer_protocol_policy     = "redirect-to-https"
    allowed_methods            = ["GET", "HEAD", "OPTIONS"]
    cached_methods             = ["GET", "HEAD"]
    compress                   = true
    cache_policy_id            = data.aws_cloudfront_cache_policy.optimized.id
    response_headers_policy_id = aws_cloudfront_response_headers_policy.spa.id
  }

  # SPA deep-link fallback. BOTH codes are required: a private OAC bucket
  # returns 403 (not 404) for a key that does not exist, so handling only 404
  # would leave every client-side route broken on hard refresh.
  custom_error_response {
    error_code            = 403
    response_code         = 200
    response_page_path    = "/index.html"
    error_caching_min_ttl = 0
  }

  custom_error_response {
    error_code            = 404
    response_code         = 200
    response_page_path    = "/index.html"
    error_caching_min_ttl = 0
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  aliases = [var.site_domain]

  viewer_certificate {
    acm_certificate_arn      = aws_acm_certificate_validation.platform.certificate_arn
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2021"
  }
}

data "aws_cloudfront_cache_policy" "optimized" {
  name = "Managed-CachingOptimized"
}

data "aws_cloudfront_cache_policy" "disabled" {
  name = "Managed-CachingDisabled"
}

data "aws_iam_policy_document" "spa_bucket" {
  statement {
    sid       = "AllowCloudFrontServicePrincipalReadOnly"
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.spa.arn}/*"]

    principals {
      type        = "Service"
      identifiers = ["cloudfront.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "AWS:SourceArn"
      values   = [aws_cloudfront_distribution.spa.arn]
    }
  }
}

resource "aws_s3_bucket_policy" "spa" {
  bucket = aws_s3_bucket.spa.id
  policy = data.aws_iam_policy_document.spa_bucket.json

  depends_on = [aws_s3_bucket_public_access_block.spa]
}
