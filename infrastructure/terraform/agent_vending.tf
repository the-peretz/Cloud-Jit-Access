
locals {
  aws_partition_vend_ssm_parameter_arns = [
    "arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:parameter/cloud-access-bot/aws-gov/vend-access-key-id",
    "arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:parameter/cloud-access-bot/aws-gov/vend-secret-access-key",
    "arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:parameter/cloud-access-bot/aws-gov/agent-vendor-external-id",
  ]
  # Plan 3 Task 0 (release-engineering cutover): the FOUR SSM parameter
  # names src/app_vend.py's MANIFEST actually requires --
  # SSM_TENCENT_SECRET_ID/SSM_TENCENT_SECRET_KEY/
  # SSM_ALICLOUD_ACCESS_KEY_ID/SSM_ALICLOUD_ACCESS_KEY_SECRET, read by
  # core/vending.py's vend_tencent/vend_alicloud dispatch targets.
  # Deliberately its OWN two-name-family list, NOT grant_worker.tf's
  # local.provider_ssm_parameter_arns (six names, which also includes
  # tencent-zone-id and alicloud-directory-id) -- app_vend's manifest does
  # not require those two, and this worker's own STS AssumeRole call never
  # reads a zone/directory id (that is provider-role-assignment machinery
  # the grant/revoke workers use, not the vending path). Granting the wider
  # six here would be an unused-permission widening this task's brief does
  # not call for.
  agent_vend_ssm_parameter_arns = [
    for name in [
      "tencent-secret-id",
      "tencent-secret-key",
      "alicloud-access-key-id",
      "alicloud-access-key-secret",
    ] : "arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:parameter/cloud-access-bot/${name}"
  ]
}

resource "aws_iam_role_policy" "agent_vend_aws_partitions" {
  name = "${var.project_name}-agent-vend-aws-partitions-policy"
  role = aws_iam_role.agent_vend_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["ssm:GetParameter"]
        Resource = local.aws_partition_vend_ssm_parameter_arns
      },
      {
        Effect   = "Allow"
        Action   = ["ssm:GetParameters"]
        Resource = local.aws_partition_vend_ssm_parameter_arns
      },
    ]
  })
}

# AWS sandbox lease table (Plan 2). Read-only: the sandbox gate does consistent GetItem reads of the
# account pointer and the lease it names. A STANDALONE policy resource, never a widened statement
# (scripts/plan_policy.py counts widening as removal). Nothing here may write the table.
resource "aws_iam_role_policy" "agent_vend_sandbox_leases" {
  name = "${var.project_name}-agent-vend-sandbox-leases-policy"
  role = aws_iam_role.agent_vend_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = ["dynamodb:GetItem"]
        Resource = [
          aws_dynamodb_table.sandbox_leases.arn,
          "${aws_dynamodb_table.sandbox_leases.arn}/index/*",
        ]
      },
    ]
  })
}

# --- Tombstone tables (D9) --------------------------------------------------
#
# "Any row at the key = denied, irreversibly, regardless of the row's
# attributes" (spec 3.9). Hash-key-only, exactly like CloudAccess-ApiKeys /
# CloudAccess-ScimTokens: existence is a single keyed GetItem for the vending
# worker's pre-AssumeRole check, and a PutItem (never Update/Delete) is the
# only way anything -- public or private -- can affect a row. Deliberately no
# GSI: nothing queries these tables by anything other than the key that names
# the grant/family being revoked.
#
# NO ttl BLOCK ON EITHER TABLE, DELIBERATELY. A TTL attribute would let
# DynamoDB's background expiry delete a tombstone row -- indistinguishable
# from "never revoked" to the vending worker's existence check -- and silently
# RESURRECT access to a grant or token family that was deliberately revoked.
# This is the single load-bearing invariant in this file; do not add one.
#
# PITR + SSE, matching the newer access-control-state tables (api_keys,
# scim_users/groups, oauth_*) rather than the older bare tables: both rows in
# these two tables are themselves authorization-relevant state (their mere
# existence changes an AssumeRole decision), so the same "a lost row silently
# reopens access" reasoning that justified PITR+SSE on the SCIM tables applies
# here too.
resource "aws_dynamodb_table" "grant_tombstones" {
  name         = "CloudAccess-GrantTombstones"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "request_id"

  attribute {
    name = "request_id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}

resource "aws_dynamodb_table" "token_family_tombstones" {
  name         = "CloudAccess-TokenFamilyTombstones"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "family_id"

  attribute {
    name = "family_id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}

# --- Issuance ledger (referenced by 3.7's "append-only, own keyspace, never
# credentials") -----------------------------------------------------------
#
# Created here rather than in Task 18 because agent_vend_exec's PutItem grant
# needs a concrete table ARN to reference, and this file is the natural owner
# of every resource the vending worker touches. Composite key so one request
# can be re-vended (renewal = call again, per 3.7) with each issuance getting
# its own ledger row rather than overwriting the last one.
#
# No TTL: unlike the tombstones, there is no resurrection risk here -- this
# table only ever grows, and it is explicitly an audit trail ("append-only ...
# never credentials"), the same reasoning CloudAccess-AuditLog uses for
# omitting TTL in dynamodb.tf.
resource "aws_dynamodb_table" "agent_issuances" {
  name         = "CloudAccess-AgentIssuances"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "request_id"
  range_key    = "issued_at"

  attribute {
    name = "request_id"
    type = "S"
  }

  attribute {
    name = "issued_at"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}

# Only the runtime role reads this externally provisioned SecureString.
locals {
  agent_vendor_external_id_path = "/cloud-access-bot/agent-vendor-external-id"
  agent_vendor_external_id_arn  = "arn:aws:ssm:${var.aws_region}:${var.aws_account_id}:parameter${local.agent_vendor_external_id_path}"
}

# --- Vending worker Lambda + its own execution role -------------------------
#
# Deliberately its OWN role (agent_vend_exec), not lambda_exec and not
# api_role: this is the "private vending worker (sole assume-role holder)"
# the spec's threat model (3.8, D5) depends on being a distinct principal from
# both the public Slack bot/revoke role and the public api_role -- see the
# grant-scoping comments below and in iam.tf for what each is denied.
#
# src/app_vend.py DOES NOT EXIST YET (Task 18 ships it). That is fine for
# terraform authoring per this task's brief -- the image_config command below
# names a handler module path Lambda will fail to import until Task 18 lands,
# exactly like referencing a not-yet-built binary. The function is created
# here so its ARN exists for the IAM grants below (both directions: api_role
# invoking it, and its own role reading/writing the tables it needs), and
# because `image_uri` deliberately points at the SAME ECR repo/tag every other
# Lambda in this stack uses (mirrors app_revoke's function block in
# lambda.tf) -- there is no dedicated "vend" image or ECR repo.
resource "aws_iam_role" "agent_vend_exec" {
  name = "${var.project_name}-agent-vend-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "agent_vend_exec" {
  name = "${var.project_name}-agent-vend-policy"
  role = aws_iam_role.agent_vend_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:Scan", "dynamodb:DescribeTable"]
        Resource = [aws_dynamodb_table.kill_switches.arn]
      },
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "arn:aws:logs:${var.aws_region}:${var.aws_account_id}:*"
      },
      {
        # The worker's pre-AssumeRole existence checks (spec 3.9: "performs
        # strongly consistent existence checks immediately before
        # AssumeRole"). GetItem only, on both tombstone tables -- this role
        # must never be able to WRITE a tombstone (that authority belongs to
        # the private approval service per 3.9's "public-tier roles:
        # PutItem only", and the vending worker is a consumer/reader of
        # revocation state, not an author of it).
        #
        # access_requests: GetItem to read the frozen request facts/grant
        # record the signed_grant references.
        Effect = "Allow"
        Action = ["dynamodb:GetItem"]
        Resource = [
          aws_dynamodb_table.access_requests.arn,
          aws_dynamodb_table.grant_tombstones.arn,
          aws_dynamodb_table.token_family_tombstones.arn,
        ]
      },
      {
        # The sandbox gate (src/core/sandbox_gate.py, via core/vending._vend_aws)
        # reads the account row, consistently, to refuse an AWS sandbox pool
        # account before minting. GetItem only, never a write. A SEPARATE
        # statement on purpose: the release plan policy (scripts/plan_policy.py)
        # compares whole statements, so widening the statement above would
        # count as removing it and refuse the deploy.
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem"]
        Resource = [aws_dynamodb_table.accounts.arn]
      },
      {
        # Issuance ledger: PutItem only, append-only per its own comment
        # above. No GetItem/Query/Scan here -- nothing in the vend path reads
        # this table back; it exists purely as an audit trail.
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem"]
        Resource = aws_dynamodb_table.agent_issuances.arn
      },
      {
        # The STS ExternalId the worker passes on AssumeRole (spec 3.7).
        Effect   = "Allow"
        Action   = ["ssm:GetParameter"]
        Resource = local.agent_vendor_external_id_arn
      },
      {
        # Plan 3 Task 0: the Tencent/Alicloud agent-vend credential params
        # (see local.agent_vend_ssm_parameter_arns's own comment for exactly
        # which four and why not six). Mirrors grant_worker_exec's identical
        # ssm:GetParameter shape (grant_worker.tf) -- no kms:Decrypt: these
        # parameters use the default aws/ssm key, same as every other
        # provider-secret SSM parameter in this stack, and neither
        # grant_worker_exec nor revoke_exec (which read the same four,
        # plus two more, via local.provider_ssm_parameter_arns) holds a
        # kms:Decrypt statement for them either. Before this grant, a
        # Tencent/Alicloud agent vend raised KeyError inside
        # src/config.py's _get_ssm_secret (the SSM_* env var was unset, and
        # so was its direct fallback); adding the env vars alone would only
        # have turned that KeyError into an AccessDenied, so this grant and
        # the four env vars on the function below must land together.
        Effect   = "Allow"
        Action   = ["ssm:GetParameter"]
        Resource = local.agent_vend_ssm_parameter_arns
      },
      {
        # "Private vending worker assumes per-account cab-agent-vendor" (D5).
        # Wildcarded on ACCOUNT only, never on role name -- every account this
        # bot manages provisions the SAME role name, so a single statement
        # covers all of them without enumerating account IDs here. Nothing
        # else in this file or in api_role/lambda_exec grants sts:AssumeRole
        # on this role name: agent_vend_exec is deliberately the ONLY
        # principal that can assume it, which is what makes it "the sole
        # assume-role holder" the spec's threat model depends on.
        #
        # sts:TagSession and sts:SetSourceIdentity ride alongside AssumeRole
        # on the SAME resource (review follow-up 1): spec 3.7's AssumeRole
        # call sets session tags (requester_ref, request_id, agent) and
        # SourceIdentity (the SCIM-subject hash) -- both are separate IAM
        # actions from AssumeRole itself, and STS AccessDenies the whole call
        # if either is attempted without its matching grant. There is no
        # narrower resource to scope them to; they apply to the same
        # assumed-role ARN as the AssumeRole action above.
        Effect   = "Allow"
        Action   = ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"]
        Resource = "arn:aws:iam::*:role/cab-agent-vendor"
      },
      {
        Effect   = "Allow"
        Action   = ["ecr:GetDownloadUrlForLayer", "ecr:BatchGetImage"]
        Resource = aws_ecr_repository.app.arn
      },
      {
        Effect   = "Allow"
        Action   = ["ecr:GetAuthorizationToken"]
        Resource = "*"
      }
    ]
  })
}

resource "aws_lambda_function" "agent_vend" {
  function_name = "${var.project_name}-agent-vend"
  role          = aws_iam_role.agent_vend_exec.arn
  package_type  = "Image"
  # TERRAFORM OWNS THE IMAGE (release-engineering spec 4.2), first cutover
  # (Plan 3 Task 5). var.image_digest defaults to null (variables.tf) only
  # so the tree stays valid while later functions are still on `:latest` --
  # once ANY release_functions entry exists (this one), an apply without
  # `-var image_digest=...` must fail loudly rather than publish a version
  # with a broken image, hence the precondition below.
  image_uri                      = "${aws_ecr_repository.app.repository_url}@${var.image_digest}"
  timeout                        = 30
  memory_size                    = 256
  reserved_concurrent_executions = 10

  image_config {
    # src/app_vend.py does not exist yet -- ships in Task 18. Terraform can
    # reference a handler module path that doesn't resolve yet; the function
    # will fail at invoke time (not at apply time) until that lands.
    command = ["src.app_vend.lambda_handler"]
  }

  environment {
    variables = {
      # AWS sandbox lease table (src/services/sandbox_lease_store.py). Declared here
      # and in this entrypoint's MANIFEST; its IAM is a standalone policy resource
      # (see the sandbox_leases policy for this role), never a widened statement.
      SANDBOX_LEASES_TABLE = aws_dynamodb_table.sandbox_leases.name

      JIT_PROVIDERS                        = join(",", sort(tolist(var.jit_providers)))
      FLAG_PROVIDER_AWS_GOV                = tostring(var.flag_provider_aws_gov)
      FLAG_PROVIDER_OCI                    = tostring(var.flag_provider_oci)
      FLAG_PROVIDER_GCP                    = tostring(var.flag_provider_gcp)
      AZURE_TENANT_IDS                     = local.azure_tenant_ids
      AZURE_SOURCE_DOMAINS                 = join(",", sort(tolist(var.azure_source_domains)))
      FLAG_PROVIDER_AZURE_PRIMARY          = tostring(var.flag_provider_azure_primary)
      FLAG_PROVIDER_AZURE_DEV              = tostring(var.flag_provider_azure_dev)
      FLAG_PROVIDER_AZURE_RESEARCH         = tostring(var.flag_provider_azure_research)
      SSM_AWS_GOV_VEND_ACCESS_KEY_ID       = "/cloud-access-bot/aws-gov/vend-access-key-id"
      SSM_AWS_GOV_VEND_SECRET_ACCESS_KEY   = "/cloud-access-bot/aws-gov/vend-secret-access-key"
      SSM_AWS_GOV_AGENT_VENDOR_EXTERNAL_ID = "/cloud-access-bot/aws-gov/agent-vendor-external-id"
      AWS_GOV_AGENT_VEND_HUB_ROLE_ARN      = var.aws_gov_agent_vend_hub_role_arn
      ACCOUNTS_TABLE                       = aws_dynamodb_table.accounts.name
      ACCESS_REQUESTS_TABLE                = aws_dynamodb_table.access_requests.name
      GRANT_TOMBSTONES_TABLE               = aws_dynamodb_table.grant_tombstones.name
      TOKEN_FAMILY_TOMBSTONES_TABLE        = aws_dynamodb_table.token_family_tombstones.name
      AGENT_ISSUANCES_TABLE                = aws_dynamodb_table.agent_issuances.name
      KILL_SWITCHES_TABLE                  = aws_dynamodb_table.kill_switches.name
      SSM_AGENT_VENDOR_EXTERNAL_ID         = local.agent_vendor_external_id_path
      # Plan 3 Task 0: src/app_vend.py's MANIFEST has always required these
      # four -- core/vending.py's vend()/_DISPATCH routes to vend_tencent/
      # vend_alicloud (services/providers/tencent_agent_vend.py,
      # alicloud_agent_vend.py), each of which calls _get_ssm_secret for its
      # own two credential names. Formerly recorded in
      # tests/terraform/test_entrypoint_manifests.py's CONSEQUENCE_A_BACKLOG
      # as owing TWO changes (this env addition AND the matching IAM
      # widening above) -- both land together in this same apply; adding
      # only one would have converted a KeyError into an AccessDenied
      # instead of closing the gap.
      SSM_TENCENT_SECRET_ID          = "/cloud-access-bot/tencent-secret-id"
      SSM_TENCENT_SECRET_KEY         = "/cloud-access-bot/tencent-secret-key"
      SSM_ALICLOUD_ACCESS_KEY_ID     = "/cloud-access-bot/alicloud-access-key-id"
      SSM_ALICLOUD_ACCESS_KEY_SECRET = "/cloud-access-bot/alicloud-access-key-secret"
    }
  }

  publish = true

  lifecycle {
    precondition {
      # var.image_digest is null ONLY as a bridge while other shared-image
      # functions still deploy out of band (variables.tf's own docstring:
      # "Null is permitted for that reason and only that reason"). This
      # function has no out-of-band path left, so a null here means the
      # operator ran `terraform apply` without `-var image_digest=...` --
      # fail the plan/apply loudly rather than publish a version whose
      # image_uri is "<repo>@" (an invalid URI AWS would reject anyway, but
      # only after other resources in this apply had already changed).
      condition     = var.image_digest != null
      error_message = "var.image_digest must be set (-var image_digest=sha256:...) once any release_functions entry exists; agent-vend has no out-of-band image path left."
    }
  }
}

# CodeDeploy shifts traffic on an alias, so every released function has one --
# including the private workers, which previously had none (spec 4.2).
#
# ignore_changes on BOTH attributes. function_version because CodeDeploy moves
# it; routing_config because CodeDeploy writes weights into it during a canary
# and a concurrent apply would clear them mid-shift. (agent-vend itself is
# LambdaAllAtOnce -- no canary window -- but the alias resource is shared HCL
# shape across every cut-over function, so both are ignored uniformly here
# too, matching codedeploy_groups.tf's own comment on the same tradeoff.)
resource "aws_lambda_alias" "agent_vend_live" {
  name             = "live"
  description      = "Traffic alias; version owned by CodeDeploy"
  function_name    = aws_lambda_function.agent_vend.function_name
  function_version = aws_lambda_function.agent_vend.version

  lifecycle {
    ignore_changes = [function_version, routing_config]
  }
}

# NOTHING PUBLIC MAY INVOKE agent_vend EXCEPT api_role. No
# aws_lambda_permission resource-based policy exists for it (unlike
# aws_lambda_permission.apigw / allow_scheduler in lambda.tf) -- api_role
# reaches it purely via its own IAM identity-based policy grant below
# (iam.tf), the same authorization model EventBridge Scheduler already uses
# for invoking main's :live alias (see the comment on scheduler_policy in
# iam.tf: "EventBridge Scheduler authorizes purely via the target's assumed
# IAM role, so no additional aws_lambda_permission resource-based policy is
# needed"). lambda_exec (the Slack bot + revoke role) is never granted
# lambda:InvokeFunction on this function's ARN anywhere in this repo.

resource "aws_cloudformation_stack_set" "cab_agent_vendor" {
  count            = var.agent_vendor_external_id != "" ? 1 : 0
  name             = "${var.project_name}-cab-agent-vendor"
  description      = "Per-account cab-agent-vendor role + cab-agent-ceiling-v1 managed policy (agent-access spec 3.7)"
  permission_model = "SERVICE_MANAGED"
  # Set the caller mode according to the account running Terraform.
  call_as = var.agent_stackset_call_as

  auto_deployment {
    enabled                          = true
    retain_stacks_on_account_removal = false
  }

  # CAPABILITY_NAMED_IAM: the template creates an AWS::IAM::Role and an
  # AWS::IAM::ManagedPolicy with explicit RoleName/ManagedPolicyName values
  # (cab-agent-vendor / cab-agent-ceiling-v1) rather than letting
  # CloudFormation generate names -- fixed names are load-bearing here
  # (agent_vend_exec's sts:AssumeRole grant above is wildcarded on this exact
  # role name across every account), which is exactly the case
  # CAPABILITY_NAMED_IAM exists to acknowledge.
  capabilities = ["CAPABILITY_NAMED_IAM"]

  template_body = file("${path.module}/templates/cab-agent-vendor.yaml")

  parameters = {
    AgentVendExecRoleArn = aws_iam_role.agent_vend_exec.arn
    ExternalId           = var.agent_vendor_external_id
  }

  # ExternalId is NoEcho in the CFN template (never echoed back by
  # CloudFormation describe-stacks) and this Terraform variable is itself
  # marked sensitive -- ignore_changes here additionally protects against
  # this specific parameter ever being treated as a diff source by a refresh
  # that can't see the NoEcho value it would be diffing against anyway (the
  # provider's own docs require this for every NoEcho template parameter).
  lifecycle {
    ignore_changes = [parameters["ExternalId"]]
  }
}

resource "aws_cloudformation_stack_set_instance" "cab_agent_vendor_canary" {
  count          = var.agent_canary_ou_id != "" && var.agent_vendor_external_id != "" ? 1 : 0
  stack_set_name = aws_cloudformation_stack_set.cab_agent_vendor[0].name
  region         = var.aws_region
  # Must match the stack_set resource's own call_as -- both calls (create
  # the StackSet, create the instance) run against the same account/caller
  # constraint. See variables.tf's agent_stackset_call_as description.
  call_as = var.agent_stackset_call_as

  deployment_targets {
    organizational_unit_ids = [var.agent_canary_ou_id]
  }
}
