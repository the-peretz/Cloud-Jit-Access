# A fresh trust root: never import public config:write/first_party claims.
resource "aws_dynamodb_table" "boundary_api_keys" {
  name                        = "${var.project_name}-boundary-api-keys"
  billing_mode                = "PAY_PER_REQUEST"
  hash_key                    = "key_id"
  deletion_protection_enabled = true

  attribute {
    name = "key_id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }
}

resource "aws_iam_role_policy" "boundary_api_key_authority" {
  name = "boundary-api-key-authority"
  role = aws_iam_role.slack_boundary_exec.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:Scan"]
      Resource = [aws_dynamodb_table.boundary_api_keys.arn]
      }, {
      # Legacy key reads, revocation and rate buckets; never new issuance.
      Effect   = "Allow"
      Action   = ["dynamodb:GetItem", "dynamodb:UpdateItem", "dynamodb:Scan"]
      Resource = [aws_dynamodb_table.api_keys.arn]
    }]
  })
}

# Preserve existing issuance until the boundary image/routing is verified.
# This grants nothing on protected keys, at either stage.
resource "aws_iam_role_policy" "legacy_api_key_writes" {
  count = var.api_key_authority_cutover_stage == 0 ? 1 : 0
  name  = "legacy-api-key-writes"
  role  = aws_iam_role.api_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["dynamodb:PutItem", "dynamodb:UpdateItem"]
      Resource = aws_dynamodb_table.api_keys.arn
    }]
  })
}
