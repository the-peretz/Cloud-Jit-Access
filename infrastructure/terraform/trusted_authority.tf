
# ---------------------------------------------------------------------------
# Evidence replay protection
# ---------------------------------------------------------------------------

# Backs src/security/store.py's EvidenceReplayStore. Task 5 built the store
# and deliberately wrote no Terraform, leaving the table to this task.
#
# Hash key only, no range key: the store addresses one delivery by its
# replay_key (a domain-prefixed SHA-256 of Slack's trigger_id, taken from
# inside the signed body). A range key would make two rows possible for one
# delivery, which is precisely what the conditional Put exists to prevent.
resource "aws_dynamodb_table" "evidence_replay" {
  name         = "CloudAccess-EvidenceReplay"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "replay_key"

  attribute {
    name = "replay_key"
    type = "S"
  }

  # RETENTION ONLY -- never the replay defence itself. DynamoDB deletes TTL
  # rows on a best-effort basis up to 48 hours late, so a replay window that
  # depended on TTL would be unbounded. What actually stops a replay is
  # verified evidence expiring against its own short freshness window long
  # before this ever fires; this only stops the table growing forever.
  #
  # The attribute name must match what EvidenceReplayStore actually writes:
  # a TTL block naming an attribute the code never sets expires nothing, and
  # github_jit.tf records exactly that bug being found and removed.
  ttl {
    attribute_name = "retention_expires_at"
    enabled        = true
  }

  server_side_encryption {
    enabled = true
  }

  # These rows are what stops one captured approval click being replayed into
  # a second grant.
  point_in_time_recovery {
    enabled = true
  }

  deletion_protection_enabled = true
}

# ---------------------------------------------------------------------------
# Protected authorization inputs (Task 8)
# ---------------------------------------------------------------------------

# The inputs that DECIDE authorization: the ordered ruleset, the admin lists,
# the duration catalog, and the SCIM token digests. Design section 4 point 4:
# "Policy/group/admin mutations affecting GitHub must pass the trusted
# administrator boundary; a read-only authority consuming public-writable
# policy would still be bypassable."
#
# THE HOLE THIS CLOSES WAS LIVE. web_ingress.authenticate_human runs inside
# the boundary but read admin_emails from the PUBLIC config table below, which
# the general API can write. A compromised API wrote its own address there and
# the boundary itself minted is_admin=true. Nothing was forged; the authority
# was told the wrong thing by a writable table.
#
# ROLLOUT ORDER MATTERS, and getting it wrong is a user-visible outage. The
# boundary FAILS CLOSED when a baseline is missing -- deliberately, because a
# fallback to the public table would hand the whole bypass back. So this table
# existing is not sufficient: it must be SEEDED before the boundary image that
# reads it is deployed, or every console login 401s. See the Task 8 report's
# rollout section.
resource "aws_dynamodb_table" "policy_authority" {
  name         = "CloudAccess-PolicyAuthority"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "authority_key"

  attribute {
    name = "authority_key"
    type = "S"
  }

  # NO ttl block, deliberately. Every row here is an authorization input with
  # no expiry: a ruleset or admin list that silently vanished would fail the
  # boundary closed and lock every administrator out. The same reasoning
  # github_jit.tf gives for the authority tables.

  server_side_encryption {
    enabled = true
  }

  # These rows decide who may do what. Losing them is an outage; losing them
  # silently is worse.
  point_in_time_recovery {
    enabled = true
  }

  deletion_protection_enabled = true
}

# ---------------------------------------------------------------------------
# Protected approval messages
# ---------------------------------------------------------------------------

# The (channel, ts) coordinates the gateway itself created for a GitHub
# approval. Only the boundary writes here, and only the gateway's own
# rendering path may re-render one of these messages.
#
# Its own table rather than rows in the authority table: the authority's
# writer set is asserted by EQUALITY in tests/terraform/test_github_jit.py,
# precisely so a second writer cannot be added unnoticed.
resource "aws_dynamodb_table" "protected_messages" {
  name         = "CloudAccess-ProtectedMessages"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "message_key"

  attribute {
    name = "message_key"
    type = "S"
  }

  # Retention only. A record matters while its message is still clickable;
  # this stops the table growing forever, and expiring one late is harmless
  # while expiring one early is not (DynamoDB never deletes early).
  ttl {
    attribute_name = "retention_expires_at"
    enabled        = true
  }

  server_side_encryption {
    enabled = true
  }

  point_in_time_recovery {
    enabled = true
  }

  deletion_protection_enabled = true
}

# ---------------------------------------------------------------------------
# The assertion signing key
# ---------------------------------------------------------------------------

# ASYMMETRIC, and that is the entire point. The general handlers must be able
# to VERIFY that a request really came through this boundary, but must not be
# able to MINT such a proof -- otherwise a compromised general handler forges
# one and self-invokes, which it can always do because Bolt implements lazy
# listeners as a self-invoke.
#
# A symmetric key (or an HMAC secret) cannot express that: verifying and
# signing are the same capability. With ECC_NIST_P256 SIGN_VERIFY the split
# is an IAM one -- kms:Sign to the boundary role only, kms:Verify to the
# general roles -- and it is enforced by AWS rather than by application code.
resource "aws_kms_key" "slack_assertion" {
  description              = "Signs the trusted Slack boundary's request assertions"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_P256"
  enable_key_rotation      = false # KMS does not rotate asymmetric keys
  deletion_window_in_days  = 30

  # Retained versions sign with the key id in their own environment and verifiers use a single key id, so a replace
  # splits signer and verifier for every retained version. Replacing it is a planned expand/contract change (add the
  # new key, move the code, let old versions age out, then remove this guard and delete the old key), never one edit.
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_kms_alias" "slack_assertion" {
  name          = "alias/${var.project_name}-slack-assertion"
  target_key_id = aws_kms_key.slack_assertion.key_id
}

# GITHUB JIT TASK 7. A SEPARATE key for the web boundary's assertions.
#
# Sharing the Slack key would work -- the schemas differ, so a Slack
# assertion could not be replayed as a web one -- but the resource name would
# then lie about what it protects, and a single key compromise would span
# both surfaces at once. Two keys keep the blast radius and the name honest.
#
# Asymmetric for the same reason the Slack key is: a key that VERIFIES an
# HMAC also SIGNS one, so handing the general API verification would hand it
# forgery. With SIGN_VERIFY the split is an IAM fact -- the boundary gets
# kms:Sign, the general role gets kms:Verify and nothing more.
resource "aws_kms_key" "web_assertion" {
  description              = "Signs the trusted web boundary's request assertions"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_P256"
  enable_key_rotation      = false # KMS does not rotate asymmetric keys
  deletion_window_in_days  = 30

  # Retained versions sign with the key id in their own environment and verifiers use a single key id, so a replace
  # splits signer and verifier for every retained version. Replacing it is a planned expand/contract change (add the
  # new key, move the code, let old versions age out, then remove this guard and delete the old key), never one edit.
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_kms_alias" "web_assertion" {
  name          = "alias/${var.project_name}-web-assertion"
  target_key_id = aws_kms_key.web_assertion.key_id
}

# ---------------------------------------------------------------------------
# The boundary Lambda
# ---------------------------------------------------------------------------

resource "aws_iam_role" "slack_boundary_exec" {
  name = "${var.project_name}-slack-boundary"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "slack_boundary_logs" {
  role       = aws_iam_role.slack_boundary_exec.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# THE ONLY ROLE that may read the Slack credentials or sign an assertion.
resource "aws_iam_role_policy" "slack_boundary_exec" {
  name = "slack-boundary"
  role = aws_iam_role.slack_boundary_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:Scan", "dynamodb:DescribeTable"]
        Resource = [aws_dynamodb_table.kill_switches.arn]
      },
      {
        # Both Slack credentials, held here and nowhere else.
        Effect = "Allow"
        Action = ["ssm:GetParameter"]
        Resource = concat(
          local.slack_ssm_parameter_arns,
          # TASK 7: the JumpCloud broker client secret. Held HERE and nowhere
          # else -- a process that can complete a login can be anyone.
          [local.broker_secret_arn],
        )
      },
      {
        # Sign, NOT verify-and-sign on a shared key: see the key's comment.
        Effect = "Allow"
        Action = ["kms:Sign", "kms:GetPublicKey"]
        Resource = [
          aws_kms_key.slack_assertion.arn,
          aws_kms_key.web_assertion.arn,
        ]
      },
      {
        # Sole writer of the protected-message set.
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem"]
        Resource = [aws_dynamodb_table.protected_messages.arn]
      },
      {
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:PutItem",
          "dynamodb:UpdateItem",
          "dynamodb:Query",
        ]
        Resource = [aws_dynamodb_table.evidence_replay.arn]
      },
      {
        # GITHUB JIT TASK 9: THE POLICY INPUTS THE AUTHORITY EVALUATES.
        #
        # The boundary now runs the GitHub request authority in-process
        # (src/github_jit/authority.py, reached from decision_dispatch), and
        # that evaluation reads the ordered ruleset, the workflow rows and the
        # AWS accounts row whose catalog entry supplies each GitHub role's
        # duration ceiling. Without these grants every GitHub evaluation is
        # AccessDenied at its first GetItem.
        #
        # NO MOTO TEST CAN SEE THIS MISSING -- moto authorizes everything --
        # which is why tests/terraform pins it instead.
        #
        # The config table is already granted above (admin_emails et al) and
        # carries the auto_approve toggle this path also reads.
        Effect = "Allow"
        Action = ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan"]
        Resource = [
          aws_dynamodb_table.role_policies.arn,
          aws_dynamodb_table.workflows.arn,
          aws_dynamodb_table.accounts.arn,
          "${aws_dynamodb_table.accounts.arn}/index/*",
        ]
      },
      {
        # BLOCKER 1 (WRITE SIDE): THE PUBLIC PROJECTION, WRITTEN BY THE
        # BOUNDARY BECAUSE NOTHING ELSE MAY.
        #
        # THIS STATEMENT REPLACES A "READ-ONLY IS LOAD-BEARING" RATIONALE THAT
        # HAD ALREADY BEEN RETIRED, and saying so explicitly matters more than
        # deleting it quietly. That comment argued the boundary "EVALUATES
        # policy, it does not author it -- an authority that could rewrite the
        # rules it evaluates would not be constrained by them", and left
        # authoring with the admin endpoints. Task 8 abandoned that premise
        # deliberately: the boundary already holds PutItem/DeleteItem on
        # policy_authority (below), the table the GitHub authority evaluates
        # FROM. The reason is that the alternative is worse -- a protected
        # document a PUBLIC handler can write is not protected at all, and
        # leaving authoring on the general API meant an admin's edit landed in
        # the public table while GitHub went on enforcing the protected copy: a
        # 200 over a change that never took effect.
        #
        # So authoring is here, and this grant is the second half of it. The
        # boundary writes the PROTECTED ruleset document (policy_authority) and
        # then the DERIVED public row that the AWS/Tencent/Alicloud evaluators
        # still read -- src/security/admin_authoring.py, which is registered in
        # the boundary env-var pin for exactly this reason. Without this grant
        # the protected write commits, the projection gets AccessDenied, and
        # the two copies strand at different versions: GitHub current, the
        # other three providers permanently stale.
        #
        # NARROW ON PURPOSE. PutItem, on role_policies ALONE:
        #
        #   * NO DeleteItem. The projection only ever overwrites one fixed row
        #     (policy_id = "ruleset"); nothing in this path deletes a policy,
        #     and a delete grant would let a boundary bug remove the document
        #     the AWS path fail-closes on.
        #   * NOT workflows, NOT config, NOT accounts -- IN THIS STATEMENT.
        #     workflows and config have since migrated too
        #     (src/security/admin_workflows.py), but their grants deliberately
        #     do NOT live here: they are in
        #     aws_iam_role_policy.boundary_admin_projection
        #     (admin_write_cutover.tf), gated on
        #     var.admin_write_cutover_stage >= 1, so that granting the
        #     boundary is a separate apply from revoking the general API.
        #     Adding them to THIS ungated statement would hand the boundary
        #     those writes at stage 0 and make the staging a fiction --
        #     test_the_UNSTAGED_boundary_policy_carries_no_migrating_table
        #     _write pins that it does not happen. accounts keeps the original
        #     meaning: no authoring for it has moved at all.
        #
        # NO MOTO TEST CAN SEE THIS MISSING -- moto authorizes everything -- so
        # it is pinned from this .tf source, comments stripped, by
        # test_the_boundary_may_write_the_public_ruleset_projection.
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem"]
        Resource = [aws_dynamodb_table.role_policies.arn]
      },
      {
        # TASK 7: the OAuth flow and token tables. Same actions the general
        # API role used to hold, moved wholesale -- writing this table means
        # writing a session row naming anyone and then authenticating
        # against it, which no in-process check can prevent.
        Effect = "Allow"
        Action = ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:UpdateItem", "dynamodb:Scan"]
        Resource = [
          aws_dynamodb_table.oauth_clients.arn,
          aws_dynamodb_table.oauth_flows.arn,
          aws_dynamodb_table.oauth_tokens.arn,
        ]
      },
      {
        # Legacy keys retain ordinary API scopes; config:write is accepted
        # only from the separate boundary-owned credential store. Additional
        # management/rate-accounting grants live in boundary_api_keys.tf.
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem"]
        Resource = [aws_dynamodb_table.api_keys.arn]
      },
      {
        # The admin allowlist and other configuration the principal factory
        # reads while resolving an identity. Read-only.
        #
        # TASK 8 NOTE: admin status no longer comes from here -- it comes from
        # the policy_authority table below. This grant remains because other
        # configuration the identity path reads still lives in this table; the
        # authorization-deciding keys moved.
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [aws_dynamodb_table.config.arn]
      },
      {
        # TASK 8: the SCIM DIRECTORY, read half. The boundary now serves
        # /scim/* itself (src/security/directory_ingress.py), so it needs the
        # same access the general API had for those routes -- without this the
        # routers are mounted here and AccessDenied at the first GetItem, and
        # every JumpCloud call including PATCH active=false fails 500.
        #
        # Reads and writes are split for the reason iam.tf gives on the same
        # grant: the email-index ARN must be named for Query to work, but
        # DynamoDB never authorizes a WRITE against an index, so folding them
        # together would list Put/Update/DeleteItem over a GSI -- inert, and
        # reading as an unearned grant.
        Effect = "Allow"
        Action = ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan"]
        Resource = [
          aws_dynamodb_table.scim_users.arn,
          "${aws_dynamodb_table.scim_users.arn}/index/*",
          aws_dynamodb_table.scim_groups.arn,
        ]
      },
      {
        # The write half: table ARNs only. DeleteItem is required because a
        # SCIM DELETE is a real row deletion, not the UpdateItem REMOVE that
        # request revocation uses.
        Effect = "Allow"
        Action = ["dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem"]
        Resource = [
          aws_dynamodb_table.scim_users.arn,
          aws_dynamodb_table.scim_groups.arn,
        ]
      },
      {
        # TASK 8: the audit log. The SCIM routers call core.audit.emit on every
        # provisioning mutation, and emit NEVER RAISES -- so without this the
        # failure is not an outage but something quieter and worse: the
        # provisioning audit trail silently stops recording who changed the
        # directory, at exactly the moment the directory became an
        # authorization input worth auditing.
        #
        # PutItem only. Audit rows are append-only; nothing here rewrites one.
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem"]
        Resource = [aws_dynamodb_table.audit_log.arn]
      },
      {
        # SCIM bearer tokens: a keyed GetItem (authenticate_scim_token parses
        # the credential, then GetItems the one row by token_id). The boundary
        # never mints or revokes a token -- that is scim_admin.router, still on
        # the general API until the admin delegation lands (task-8-report
        # section 10) -- and writes only last_used (next statement).
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem"]
        Resource = [aws_dynamodb_table.scim_tokens.arn]
      },
      {
        # last_used only: the boundary records when a SCIM token was last used and can rewrite nothing else on the row.
        Effect   = "Allow"
        Action   = ["dynamodb:UpdateItem"]
        Resource = [aws_dynamodb_table.scim_tokens.arn]
        Condition = {
          "ForAllValues:StringEquals" = { "dynamodb:Attributes" = ["token_id", "last_used"] }
          StringEquals                = { "dynamodb:ReturnValues" = "NONE" }
        }
      },
      {
        # TASK 8: the protected authorization inputs. The boundary is their
        # ONLY writer -- that is the whole point of moving them here, and the
        # general API is granted nothing on this table anywhere in the tree
        # (asserted in tests/terraform/test_trusted_authority_terraform.py).
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:Query",
          "dynamodb:PutItem",
          "dynamodb:DeleteItem",
        ]
        Resource = [aws_dynamodb_table.policy_authority.arn]
      },
      {
        # Forwarding a verified request to the general handler. The alias, so
        # it always resolves to whatever the last deploy repointed live to.
        Effect = "Allow"
        Action = ["lambda:InvokeFunction"]
        Resource = [
          "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.main_lambda_function_name}:live",
          # TASK 7: the general API alias, for forwarding an authenticated web
          # request once its bearer has been stripped and replaced. Constructed
          # rather than referenced, to avoid the shared-image dependency cycle
          # documented on API_LAMBDA_ALIAS_ARN below.
          "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.project_name}-api:live",
          # TASK 8: the revoke worker, for the SCIM de-provision sweep the
          # routers moved here now enqueue. Without this the invoke is
          # AccessDenied and, because the routers swallow enqueue failures by
          # design, offboarding fails completely silently. The alias, matching
          # the Qualifier="live" the enqueue sends. Constructed, not
          # referenced -- same shared-image dependency cycle as above.
          "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.project_name}-revoke:live",
        ]
      },
      # DELIBERATELY NOT GRANTED HERE: any access to the GitHub authority
      # table. Rendering an approval reads the stored snapshot, so this role
      # will need it -- but that grant belongs with TASK 8, which owns
      # reading the intent consistently and binding a decision to it. Adding
      # it now would put an authority-table reference in this file while
      # nothing here reads one, and tests/terraform/test_github_jit.py
      # asserts (correctly) that the authority tables are referenced from
      # github_jit.tf alone, so the boundary's grant belongs in that file
      # beside the other authority-table policies when Task 8 adds it.
    ]
  })
}

# The SCIM group routes read the named members by key (dynamo.batch_get_scim_user_items). A STANDALONE policy with
# one statement, never a widened one (scripts/plan_policy.py counts widening as removal).
resource "aws_iam_role_policy" "slack_boundary_scim_users_batch_get" {
  name = "${var.project_name}-slack-boundary-scim-users-batch-get-policy"
  role = aws_iam_role.slack_boundary_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:BatchGetItem"]
        Resource = aws_dynamodb_table.scim_users.arn
      },
    ]
  })
}

# AWS sandbox lease table (Plan 2). Read-only: the sandbox gate does consistent GetItem reads of the
# account pointer and the lease it names. A STANDALONE policy resource, never a widened statement
# (scripts/plan_policy.py counts widening as removal). Nothing here may write the table.
resource "aws_iam_role_policy" "slack_boundary_sandbox_leases" {
  name = "${var.project_name}-slack-boundary-sandbox-leases-policy"
  role = aws_iam_role.slack_boundary_exec.id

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

# The refresh and authorization-code grants refuse what offboarding has closed
# (src/core/oauth_store.py sign_in_closed). GetItem ONLY, in its own policy
# resource: the boundary never writes or removes a closure.
resource "aws_iam_role_policy" "slack_boundary_sign_in_closures" {
  name = "${var.project_name}-slack-boundary-sign-in-closures-policy"
  role = aws_iam_role.slack_boundary_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem"]
        Resource = aws_dynamodb_table.token_family_tombstones.arn
      },
    ]
  })
}

resource "aws_lambda_function" "slack_boundary" {
  function_name = "${var.project_name}-slack-boundary"
  role          = aws_iam_role.slack_boundary_exec.arn
  package_type  = "Image"
  # PLAN 3 TASK 9: the terraform-owned digest, not `:latest`. Same shape as
  # agent_vend/grant_worker/revoke/api -- see the null-digest precondition
  # below.
  image_uri = "${aws_ecr_repository.app.repository_url}@${var.image_digest}"
  # GITHUB JIT TASK 7 RAISED THIS FROM 10. This function now SYNCHRONOUSLY
  # WRAPS the API Lambda (timeout 29, behind a gateway whose integration
  # timeout is 29000ms), so a 10s ceiling would kill any web request taking
  # longer than 10s -- a regression on deploy, not a theory.
  #
  # A LAMBDA TIMEOUT IS A CEILING, NOT A LATENCY. Raising it cannot slow a
  # Slack ack by a millisecond: the main handler answers when it answers, and
  # a ceiling never makes anything faster or slower. The previous comment
  # here ("must leave the main handler room to answer") was mistaken on that
  # point.
  #
  # What 10 actually bought was that a HUNG request released its concurrency
  # slot after 10 seconds. That property is PRESERVED, but moved to where it
  # belongs: the per-surface invoke budget in src/app_identity_boundary.py
  # (connect 2 + read 8 for Slack -- the same <=10s envelope; connect 2 +
  # read 26 for web). One ceiling cannot suit two surfaces whose deadlines
  # differ by 3x; two budgets can.
  #
  # 30 is the envelope, not a target: it is the HTTP API's own integration
  # maximum, and both gateways give up at or before 29s, so nothing should
  # ever reach it. It exists so the boundary is never killed mid-response
  # while a gateway is still listening.
  #
  # THE REAL COST, stated plainly: a hung request now holds a concurrency
  # slot for up to 30s instead of 10, and Slack and web share one pool. See
  # the Task 21 handoff in the task-7 report -- isolating the two surfaces
  # needs a SECOND function, not reserved concurrency on this one.
  timeout     = 30
  memory_size = 512

  image_config {
    command = ["src.app_identity_boundary.lambda_handler"]
  }

  environment {
    variables = merge({
      GITHUB_TEAM_ORGANIZATION_ID    = var.github_team_organization_id
      GITHUB_BLOCKED_TEAM_IDS        = join(",", sort(tolist(var.github_blocked_team_ids)))
      GITHUB_BLOCKED_TEAM_NAME_RULES = local.github_blocked_team_name_rules
      # AWS sandbox lease table (src/services/sandbox_lease_store.py). Declared here
      # and in this entrypoint's MANIFEST; its IAM is a standalone policy resource
      # (see the sandbox_leases policy for this role), never a widened statement.
      SANDBOX_LEASES_TABLE = aws_dynamodb_table.sandbox_leases.name

      JIT_PROVIDERS                       = join(",", sort(tolist(var.jit_providers)))
      FLAG_PROVIDER_AWS_GOV               = tostring(var.flag_provider_aws_gov)
      FLAG_PROVIDER_OCI                   = tostring(var.flag_provider_oci)
      FLAG_PROVIDER_GCP                   = tostring(var.flag_provider_gcp)
      AZURE_TENANT_IDS                    = local.azure_tenant_ids
      AZURE_SOURCE_DOMAINS                = join(",", sort(tolist(var.azure_source_domains)))
      FLAG_PROVIDER_AZURE_PRIMARY         = tostring(var.flag_provider_azure_primary)
      FLAG_PROVIDER_AZURE_DEV             = tostring(var.flag_provider_azure_dev)
      FLAG_PROVIDER_AZURE_RESEARCH        = tostring(var.flag_provider_azure_research)
      FLAG_CONSOLE_ROLES                  = tostring(var.flag_console_roles)
      FLAG_GITHUB_JIT_MULTI_ORG_PICKER    = tostring(var.flag_github_jit_multi_org_picker)
      FLAG_GITHUB_JIT_WEB_REQUESTS        = tostring(var.flag_github_jit_web_requests)
      FLAG_GITHUB_JIT_MCP_REQUESTS        = tostring(var.flag_github_jit_mcp_requests)
      FLAG_API_KEYS_REVOKE_ON_OFFBOARDING = tostring(var.flag_api_keys_revoke_on_offboarding)

      # OAuth issuance is served by this function, so the agent allow-list must
      # be set here (api_v1.tf keeps its own line). The GitHub MCP tools read it
      # too: a client listed here is never a person for GitHub access.
      AGENT_OAUTH_CLIENT_IDS = var.agent_oauth_client_ids
      # The credentials, here and in no other function's environment.
      SSM_SLACK_BOT_TOKEN      = "/cloud-access-bot/slack-bot-token"
      SSM_SLACK_SIGNING_SECRET = "/cloud-access-bot/slack-signing-secret"

      SLACK_ASSERTION_KEY_ID   = aws_kms_key.slack_assertion.key_id
      PROTECTED_MESSAGES_TABLE = aws_dynamodb_table.protected_messages.name
      EVIDENCE_REPLAY_TABLE    = aws_dynamodb_table.evidence_replay.name

      # GITHUB JIT TASK 8. The protected authorization inputs, and the
      # authority tables the decision path reads and commits to. The table
      # NAMES come from locals in github_jit.tf rather than direct resource
      # references, so the grants stay in the one file whose set-equality
      # test can see them -- see the comment on those locals.
      # TASK 8: THE CREDENTIAL SWEEP. api_v1.tf's comment on this same
      # variable called it "the single most failure-prone variable in this
      # phase, because nothing anywhere reports it missing" -- and moving the
      # SCIM routers here without it proved the point exactly.
      #
      # Seven call sites in src/api/scim/routers/{users,groups}.py now run in
      # THIS process. enqueue_scim_deprovision reads this name with a bare
      # os.environ.get and raises RuntimeError when unset; every router wraps
      # the enqueue in try/except BY DESIGN, so the IdP still gets its 200 and
      # OFFBOARDING SILENTLY NEVER RUNS. Eligibility still flips -- but the
      # sweep that tears down ALREADY-ISSUED cloud grants, OAuth tokens, token
      # families and agent sessions never fires, so a departing employee keeps
      # the access they already hold.
      #
      # The NAME, not the ARN: it is passed as boto3's FunctionName alongside a
      # separate Qualifier=, and a qualified ARN plus a Qualifier is rejected.
      #
      # CONSTRUCTED from variables rather than referenced as
      # aws_lambda_function.revoke.function_name, for the same reason
      # API_LAMBDA_ALIAS_ARN below is: the revoke function and this one share
      # ONE image, so a resource reference closes a dependency cycle
      # (slack_boundary -> revoke -> ecr image <- slack_boundary) that
      # terraform validate rejects outright. The function name is exactly
      # "${var.project_name}-revoke" (lambda.tf), so the string is exact, not
      # a guess -- and tests/terraform pins that it stays exact.
      REVOKE_LAMBDA_NAME = "${var.project_name}-revoke"

      # GITHUB JIT TASK 18. The boundary imports src/services/scim_deprovision
      # for enqueue_scim_deprovision only -- the departure sweep itself runs on
      # the revoke Lambda. But the env pin derives its requirement from the
      # MODULE, not from which functions this process happens to call, and
      # that is the correct conservatism: it is exactly how a variable goes
      # missing the day someone calls one more function from here.
      #
      # Setting them is also cheap and strictly safer than not: this role
      # holds no SendMessage on the revoke queue and no read on either table,
      # so a name here confers nothing on its own.
      GITHUB_REVOKE_QUEUE_URL   = local.github_revoke_queue_url
      GITHUB_ENTITLEMENTS_TABLE = local.github_entitlements_table_nm
      GITHUB_CATALOG_TABLE      = local.github_catalog_table_nm
      # Team requests: the follow-up reads a team grant, the form a person's
      # open ones. Read-only (slack_boundary_authority).
      GITHUB_TEAM_ENTITLEMENTS_TABLE = local.github_team_entitlements_table_nm
      # Read by the same imported sweep. This role cannot send to the queue.
      GITHUB_TEAM_REVOKE_QUEUE_URL = local.github_team_revoke_queue_url

      # Written by core.audit.emit on every SCIM provisioning mutation.
      AUDIT_LOG_TABLE = aws_dynamodb_table.audit_log.name

      # The SCIM tables this process now serves. src/services/dynamo.py's
      # get_table_name reads these names from the environment.
      SCIM_USERS_TABLE  = aws_dynamodb_table.scim_users.name
      SCIM_GROUPS_TABLE = aws_dynamodb_table.scim_groups.name
      SCIM_TOKENS_TABLE = aws_dynamodb_table.scim_tokens.name

      # The authority reads protected credentials first. Legacy records
      # cannot confer config:write or first-party identity.
      API_KEYS_TABLE          = aws_dynamodb_table.api_keys.name
      BOUNDARY_API_KEYS_TABLE = aws_dynamodb_table.boundary_api_keys.name

      POLICY_AUTHORITY_TABLE = aws_dynamodb_table.policy_authority.name
      KILL_SWITCHES_TABLE    = aws_dynamodb_table.kill_switches.name
      # Via the locals, not the resources: test_github_jit.py asserts that no
      # file outside github_jit.tf references aws_dynamodb_table.github_*, so
      # that a grant can never be added where the set-equality writer check
      # cannot see it. github_jit.tf publishes these locals for exactly this.
      GITHUB_AUTHORITY_TABLE       = local.github_authority_table_name
      GITHUB_AUTHORITY_AUDIT_TABLE = local.github_authority_audit_table_name

      # TASK 18d. THE EXECUTION-HALF AUTHORITY FUNCTION, invoked `Event` after
      # an approve (or an execute-route SUBMIT) so the signed authorization is
      # minted asynchronously off the ack path (`_invoke_authority_if_budget_allows`,
      # Task 18a) and again by F's own follow-up pass (`_invoke_authority`,
      # `handle_github_jit_followup`) when a dispatch-phase row is still due.
      #
      # CONSTRUCTED, not referenced as `aws_lambda_function.github_authority[0]
      # .function_name`: that function is gated on `var.flag_github_jit_workers_enabled`
      # and the reference is invalid the moment the gate is off (an index into an
      # empty list), the same reason REVOKE_LAMBDA_NAME and the two alias ARNs
      # above are constructed rather than referenced. The name is exactly
      # "${var.project_name}-github-authority" (github_jit.tf's
      # aws_lambda_function.github_authority), so the string is exact, not a
      # guess -- tests/terraform pins it.
      #
      # UNQUALIFIED: the authority holds no alias (design section 8 -- it is
      # reached by a synchronous... here, asynchronous Event invoke from an
      # identity-based grant only, never through an alias), so the invoke
      # names the bare function, matching the IAM grant below.
      GITHUB_AUTHORITY_FUNCTION_NAME = "${var.project_name}-github-authority"

      # TASK 22. The configured organizations -- the one input the requester
      # does not control. This process creates the GitHub request snapshot
      # (design section 3 forbids the general Slack Lambda from writing
      # authorization state), so it scopes every intent it builds, to one
      # organization from this list (the org picker and the per-org checks sit
      # behind github_jit.multi_org_picker). Read strictly by
      # github_jit.boundary_deps: an empty list is not a degraded mode, it is
      # a request scoped to nothing. The single-organization
      # GITHUB_ORGANIZATION_ID line is gone; this function is behind an alias,
      # so code and environment ship together.
      GITHUB_ORGANIZATIONS = local.github_organizations_env

      # TASK 24: THE INTAKE KILL SWITCH. Whether a new GitHub request may be
      # created at all.
      #
      # AN ENVIRONMENT VARIABLE, NOT A `count`, and the reason is structural:
      # intake is a decision made PER REQUEST against authenticated evidence,
      # and this function serves every other Slack and web flow in the
      # platform -- a `count` would delete the whole trusted boundary to pause
      # GitHub requests.
      #
      # IT GATES INTAKE AND NOTHING ELSE. The revoke worker, the revoke
      # broker, the reconciliation sweep, the revoke queues, the expiry
      # schedules and every alarm read neither this flag nor
      # flag_github_jit_grant_enabled, so pausing intake during an incident cannot
      # end cleanup for the grants already outstanding. That separation is the
      # single most important functional property of the rollout controls, and
      # tests/terraform/test_github_jit_deploy.py varies each flag
      # independently to pin it (moving two flags together would pin neither).
      #
      # tostring(), because a Lambda environment value must be a string and a
      # bool here fails the apply with a type error rather than a useful one.
      #
      # PLAN 4 TASK 10/11: the FLAG_* name (spec 4.4). Read only through
      # src.core.flags.is_enabled (src/security/web_github.py's INTAKE_FLAG);
      # Task 11 deleted the pre-rename legacy key GITHUB_JIT_ACCEPT_REQUESTS
      # once that reader moved onto this name.
      FLAG_GITHUB_JIT_ACCEPT_REQUESTS = tostring(var.flag_github_jit_accept_requests)
      FLAG_GITHUB_JIT_TEAM_REQUESTS   = tostring(var.flag_github_jit_team_requests)

      # The workspace a github_jit decision must have been signed by. The
      # signing secret is per-APP, so a second workspace with the app
      # installed produces genuinely valid signatures: the signature alone
      # does not establish tenancy. No default -- an unset value must fail
      # the apply, not silently accept another workspace's clicks.
      SLACK_WORKSPACE_ID = var.slack_workspace_id

      # GITHUB JIT TASK 7: the WEB half. This process is now the only one
      # holding the JumpCloud client secret (which completes a login for any
      # human) or write access to the OAuth token table (which mints a
      # session for any human). Both moved off the general API role.
      # Web requests reach this function first, so it checks the CloudFront
      # origin header itself. Same secret and mode as the api function.
      ORIGIN_VERIFY_SECRET = random_password.origin_verify.result
      ORIGIN_VERIFY_MODE   = var.api_edge_origin_verify_mode

      WEB_ASSERTION_KEY_ID               = aws_kms_key.web_assertion.key_id
      SPA_ORIGIN                         = "https://${var.site_domain}"
      CONSOLE_OIDC_ISSUERS               = jsonencode(var.console_oidc_issuers)
      CONSOLE_OIDC_PATH                  = local.console_identity_path
      SSM_OIDC_BROKER_CLIENT_SECRET      = var.broker_secret_path
      SSM_JUMPCLOUD_BROKER_CLIENT_SECRET = var.broker_secret_path
      OAUTH_CLIENTS_TABLE                = aws_dynamodb_table.oauth_clients.name
      OAUTH_FLOWS_TABLE                  = aws_dynamodb_table.oauth_flows.name
      OAUTH_TOKENS_TABLE                 = aws_dynamodb_table.oauth_tokens.name
      TOKEN_FAMILY_TOMBSTONES_TABLE      = aws_dynamodb_table.token_family_tombstones.name
      ADMIN_EMAILS_TABLE                 = aws_dynamodb_table.config.name
      CONFIG_TABLE                       = aws_dynamodb_table.config.name

      # GITHUB JIT TASK 9: the tables the in-process GitHub authority reads
      # while evaluating a request. src/config.py::get_table_name resolves
      # each of these names, and a missing one silently falls back to a
      # DEFAULT table name -- which in a non-default deployment is a table
      # that does not exist, so the failure surfaces as a mysterious empty
      # ruleset rather than a KeyError. The terraform pin derives the required
      # set from source; see tests/terraform.
      ROLE_POLICIES_TABLE   = aws_dynamodb_table.role_policies.name
      WORKFLOWS_TABLE       = aws_dynamodb_table.workflows.name
      ACCOUNTS_TABLE        = aws_dynamodb_table.accounts.name
      MAIN_LAMBDA_ALIAS_ARN = "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.main_lambda_function_name}:live"
      # Built from variables rather than referenced as aws_lambda_alias.api_live.arn:
      # the API function and this one share ONE image, so a resource reference
      # here closes a dependency cycle
      # (slack_boundary -> api_live -> api -> ecr image <- slack_boundary),
      # which terraform validate rejects outright. MAIN_LAMBDA_ALIAS_ARN above
      # is constructed the same way, for the same reason. The alias name is
      # fixed ("live") and the function name is ${var.project_name}-api, so
      # the string is exact, not a guess.
      API_LAMBDA_ALIAS_ARN = "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.project_name}-api:live"

      # DELIBERATELY ABSENT: SLACK_GATEWAY_FUNCTION_NAME. In the Lambda
      # runtime src/services/slack_client.py returns the gateway adapter, so
      # if this process ever reached that factory it would call itself
      # forever. Its absence makes that mistake a loud KeyError instead.
      }, var.risk_approvals == null ? {} : {
      RISK_APPROVALS = jsonencode(var.risk_approvals)
    })
  }

  publish = true

  lifecycle {
    precondition {
      # Same guard as agent_vend's/grant_worker's/revoke's/api's: once ANY
      # release_functions entry exists, a null var.image_digest means the
      # operator ran `terraform apply` without `-var image_digest=...` --
      # fail loudly rather than publish a version whose image_uri is
      # "<repo>@" (an invalid URI).
      condition     = var.image_digest != null
      error_message = "var.image_digest must be set (-var image_digest=sha256:...) once any release_functions entry exists; slack_boundary has no out-of-band image path left."
    }
    ignore_changes = [tags, tags_all]
  }
}

# API Gateway must be permitted to invoke the boundary -- the route in
# api_gateway.tf now targets this function rather than the main alias.
# TASK 7: the HTTP API (api_v1) must also be permitted to invoke the
# boundary. The permission below it is REST-only -- a REST execution ARN does
# not authorise an HTTP API principal, so without this every web request
# would fail with a 500 at the integration.
resource "aws_lambda_permission" "web_boundary_http_api" {
  statement_id  = "AllowHttpApiInvokeBoundary"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.slack_boundary.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.api_v1.execution_arn}/*/*"
}

resource "aws_lambda_permission" "slack_boundary_api_gateway" {
  statement_id  = "AllowAPIGatewayInvokeBoundary"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.slack_boundary.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_api_gateway_rest_api.main.execution_arn}/*/*"
}


resource "aws_lambda_alias" "slack_boundary_live" {
  name             = "live"
  function_name    = aws_lambda_function.slack_boundary.function_name
  function_version = aws_lambda_function.slack_boundary.version

  lifecycle {
    ignore_changes = [function_version, routing_config]
  }
}

resource "aws_lambda_provisioned_concurrency_config" "slack_boundary_version" {
  function_name                     = aws_lambda_function.slack_boundary.function_name
  qualifier                         = aws_lambda_function.slack_boundary.version
  provisioned_concurrent_executions = 5
  skip_destroy                      = true
}

resource "aws_lambda_permission" "slack_boundary_live_rest" {
  statement_id  = "AllowSlackRestInvokeAlias"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.slack_boundary.function_name
  qualifier     = aws_lambda_alias.slack_boundary_live.name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_api_gateway_rest_api.main.execution_arn}/*/*"
}

resource "aws_lambda_permission" "slack_boundary_live_http" {
  statement_id  = "AllowHttpApiInvokeAlias"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.slack_boundary.function_name
  qualifier     = aws_lambda_alias.slack_boundary_live.name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.api_v1.execution_arn}/*/*"
}
