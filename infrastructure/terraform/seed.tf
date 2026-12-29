variable "initial_accounts" {
  description = "First-install inventory only. Sync owns all subsequent changes."
  type        = list(map(string))
  default     = []
  nullable    = false

  validation {
    condition = alltrue([for row in var.initial_accounts : try(
      length(row) == 3 && row.account_id != "00000000-0000-0000-0000-000000000000" &&
      trimspace(row.account_name) == row.account_name &&
      can(regex("^[^[:cntrl:]]{1,128}$", row.account_name)) &&
      can(regex({
        aws            = "^[0-9]{12}$"
        aws-gov        = "^[0-9]{12}$"
        tencent        = "^[0-9]{6,20}$"
        alicloud       = "^[0-9]{6,20}$"
        gcp            = "^[a-z][a-z0-9-]{4,28}[a-z0-9]$"
        oci            = "^(DEFAULT|TEST)$"
        azure-primary  = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
        azure-dev      = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
        azure-research = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
        github         = "^[1-9][0-9]{0,19}$"
      }[row.cloud_provider], row.account_id)), false
    )])
    error_message = "Supply only cloud_provider, its valid account_id and a nonempty account_name (max 128 characters)."
  }

  validation {
    condition     = length(distinct([for row in var.initial_accounts : try(row.account_id, null)])) == length(var.initial_accounts)
    error_message = "Account IDs must be unique across all providers."
  }
}

# Track a one-time operation. Removing the marker must never delete a live row.
resource "terraform_data" "seed_account" {
  for_each = merge({}, [for row in var.initial_accounts : try({ (row.account_id) = row }, {})]...)

  triggers_replace = [aws_dynamodb_table.accounts.arn, each.value]
  provisioner "local-exec" {
    working_dir = "${path.module}/../.."
    interpreter = [".venv/bin/python", "-c"]
    environment = {
      PROFILE = var.aws_profile == null ? "" : var.aws_profile
      REGION  = var.aws_region
      ACCOUNT = var.aws_account_id
      TABLE   = aws_dynamodb_table.accounts.arn
      ROW     = jsonencode(each.value)
    }
    command = <<-PYTHON
      import json, os
      import boto3
      from botocore.exceptions import ClientError

      env = os.environ
      session = boto3.Session(profile_name=env["PROFILE"] or None, region_name=env["REGION"])
      if session.client("sts").get_caller_identity()["Account"] != env["ACCOUNT"]:
          raise RuntimeError("Seed credentials do not match the Terraform account")
      row = json.loads(env["ROW"])
      item = {key: {"S": value} for key, value in row.items()}
      item["available_roles"] = {"L": []}
      try:
          session.client("dynamodb").put_item(
              TableName=env["TABLE"], Item=item,
              ConditionExpression="attribute_not_exists(account_id)",
              ReturnValuesOnConditionCheckFailure="ALL_OLD",
          )
      except ClientError as error:
          owner = error.response.get("Item", {}).get("cloud_provider")
          if (error.response["Error"]["Code"] != "ConditionalCheckFailedException"
                  or owner != item["cloud_provider"]):
              raise
    PYTHON
  }
}
