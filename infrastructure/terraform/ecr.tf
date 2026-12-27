resource "aws_ecr_repository" "app" {
  name = var.project_name
  # IMMUTABLE (design 4.2). A mutable tag resolves to whatever manifest the
  # registry last cached, so ":latest" is not a fact about any commit --
  # and every rollback path here assumes an image is content-addressed.
  # The publication ledger below also protects tags after image expiry.
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }
}

resource "aws_ecr_lifecycle_policy" "app" {
  repository = aws_ecr_repository.app.name

  policy = jsonencode({
    rules = [
      {
        rulePriority = 1
        description  = "Keep the newest 20 sha-tagged release images"
        selection = {
          tagStatus     = "tagged"
          tagPrefixList = ["sha-"]
          countType     = "imageCountMoreThan"
          countNumber   = 20
        }
        action = { type = "expire" }
      },
      {
        # The pre-2026-09 images, including :latest. Untagged layers and
        # the old mutable tags age out; nothing writes them any more.
        rulePriority = 2
        description  = "Expire everything else beyond the newest 10"
        selection = {
          tagStatus   = "any"
          countType   = "imageCountMoreThan"
          countNumber = 10
        }
        action = { type = "expire" }
      },
    ]
  })
}

output "ecr_repository_url" {
  value = aws_ecr_repository.app.repository_url
}

# Permanent reservations outlive ECR lifecycle expiry. Keys include the full
# registry and repository URL so a publisher can be confined to one namespace.
resource "aws_dynamodb_table" "image_reservations" {
  name                        = "CloudAccess-ImageReservations"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "image_tag"
  deletion_protection_enabled = true

  attribute {
    name = "image_tag"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  lifecycle {
    prevent_destroy = true
  }
}

output "image_reservation_policy" {
  description = "Additional IAM policy for the external image publisher, scoped to this repository."
  value = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "dynamodb:PutItem"
      Resource = aws_dynamodb_table.image_reservations.arn
      Condition = {
        "ForAllValues:StringLike" = {
          "dynamodb:LeadingKeys" = ["${aws_ecr_repository.app.repository_url}:sha-*"]
        }
      }
    }]
  })
}
