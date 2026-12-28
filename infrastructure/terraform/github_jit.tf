variable "github_jit_image_digest" {
  description = "Optional immutable worker image in the app repository. Defaults to the platform digest."
  type        = string
  default     = null

  validation {
    condition     = var.github_jit_image_digest == null || can(regex("^sha256:[0-9a-f]{64}$", var.github_jit_image_digest))
    error_message = "Supply a lowercase sha256 digest or omit the worker override."
  }
}


# ---------------------------------------------------------------------------
# Table names, for environment variables in other files
# ---------------------------------------------------------------------------

# TASK 8. The trusted boundary must be TOLD which tables to read, which means
# naming them in trusted_authority.tf's environment block -- but
# tests/terraform/test_github_jit.py asserts that no file outside this one
# references `aws_dynamodb_table.github_*`, and that assertion is worth
# keeping: it is what stops a grant being added in a neighbouring file where
# the set-equality writer check would not see it.
#
# These locals resolve the tension without widening that allowlist. The
# GRANTS stay here, where set-equality sees them; only the NAMES travel, and
# the tables are still declared and referenced in exactly one file.
locals {
  github_authority_table_name       = aws_dynamodb_table.github_authority.name
  github_authority_audit_table_name = aws_dynamodb_table.github_authority_audit.name

  # TASK 18. The SCIM departure sweep runs on the revoke Lambda
  # (grant_worker.tf) and must READ these two to enumerate a departing
  # employee's leases -- there is no user->entitlement index, so the keys are
  # derived from the published snapshots. Same reasoning as the names above:
  # the GRANT is written here, where the set-equality writer test sees it, and
  # only the ARN travels. These are READ grants; nothing they enable can
  # grant, extend or uncancel access.
  github_entitlements_table_arn = aws_dynamodb_table.github_entitlements.arn
  github_catalog_table_arn      = aws_dynamodb_table.github_catalog.arn
  github_entitlements_table_nm  = aws_dynamodb_table.github_entitlements.name
  github_catalog_table_nm       = aws_dynamodb_table.github_catalog.name
  # TASK 22. The Slack picker needs the authority tables by NAME to read a
  # prior intent for re-request and to create one. Exported as locals, like
  # the two above, because test_no_file_outside_github_jit_tf_references_a_
  # github_table forbids a direct aws_dynamodb_table reference outside this
  # file -- the boundary is that the GRANT is written here, where the
  # set-equality writer tests see it, and only the name travels.
  github_revoke_queue_url = "https://sqs.${var.aws_region}.amazonaws.com/${var.aws_account_id}/cloud-access-bot-github-revoke"

  # TASK 20. CONSTRUCTED, matching github_revoke_queue_url's own precedent
  # immediately above: the grant queue is count-gated on
  # var.flag_github_jit_workers_enabled ONLY, and the authority function
  # this local feeds is gated the SAME way, so
  # aws_sqs_queue.github_grant[0].url is never an invalid reference at the
  # point this local is evaluated -- but building it the same way as the
  # revoke queue keeps both queue URLs' derivation identical rather than one
  # constructed and one referenced for no principled reason. A direct
  # reference would work here; test_the_authority_sends_to_the_real_grant_
  # queue (tests/terraform/test_github_jit.py) is the companion pin that
  # ties this string to the real resource either way.
  github_grant_queue_url = "https://sqs.${var.aws_region}.amazonaws.com/${var.aws_account_id}/cloud-access-bot-github-grant"

}

# ---------------------------------------------------------------------------
# Authority tables
# ---------------------------------------------------------------------------

# Immutable request intents plus their approval/authentication evidence
# (src/github_jit/authority_store.py). Design section 4 step 3: "The GitHub
# authority creates the immutable request snapshot from authenticated
# submission evidence. Human approval is bound to that snapshot's digest,
# request ID, and decision." Single-table: pk = INTENT#<intent_id>, sk =
# INTENT | EVIDENCE#<evidence_id>, so an intent and every piece of evidence
# bound to it share a partition and can be read together.
resource "aws_dynamodb_table" "github_authority" {
  name         = "CloudAccess-GitHubAuthority"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"
  range_key    = "sk"

  attribute {
    name = "pk"
    type = "S"
  }

  attribute {
    name = "sk"
    type = "S"
  }

  # TASK 23. `src/github_jit/pending.py`'s sparse due-work index: sparse by
  # construction (a `closed` Put omits both `pending_shard`/`pending_due_at`,
  # which is what takes a row out of the index -- there is no separate
  # delete step). One constant shard because the due set is tiny (tens of
  # rows at a time) and a single partition keeps the reconciliation sweep's
  # `find-due` a single Query. KEYS_ONLY because the sweep re-reads each row
  # CONSISTENTLY afterwards (a GSI itself cannot be read with
  # ConsistentRead=True), so there is nothing to project.
  attribute {
    name = "pending_shard"
    type = "S"
  }

  attribute {
    name = "pending_due_at"
    type = "S"
  }

  global_secondary_index {
    name            = "pending-index"
    hash_key        = "pending_shard"
    range_key       = "pending_due_at"
    projection_type = "KEYS_ONLY"
  }

  # These rows are the ONLY record of what access was authorized and by whom.
  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }

  # An accidental `terraform destroy` here would destroy the ability to prove
  # -- or safely unwind -- every grant the system ever made.
  deletion_protection_enabled = true
}

# Append-only authority audit events. Design section 3: "Audit storage must
# prevent public roles from rewriting GitHub authority events." Separate from
# the shared CloudAccess-AuditLog table in dynamodb.tf, which the public roles
# write; no role defined below holds UpdateItem or DeleteItem on this table,
# so append-only is an IAM property, not a convention the application follows.
resource "aws_dynamodb_table" "github_authority_audit" {
  name         = "CloudAccess-GitHubAuthorityAudit"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"
  range_key    = "sk"

  attribute {
    name = "pk"
    type = "S"
  }

  attribute {
    name = "sk"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }

  # NO ttl block. An earlier cut enabled TTL on a `retention_expires_at`
  # attribute that append_audit_event never writes, so it expired nothing --
  # a decorative retention claim, and a terraform test that asserted the
  # attribute name was checking a no-op.
  #
  # Design section 7 says to "use existing retention policies", and the
  # existing compliance-audit table (dynamodb.tf's audit_log) has PITR and no
  # TTL at all. This matches it rather than inventing a retention period no
  # spec states. TTL is retention only and NEVER the expiry engine, so its
  # absence here costs the lifecycle nothing.
  deletion_protection_enabled = true
}

# ---------------------------------------------------------------------------
# Entitlement table
# ---------------------------------------------------------------------------

# Baselines, active managed grants, operation generations and worker leases
# (src/github_jit/entitlement_store.py). pk = ENT#<org/repo/user>, sk =
# BASELINE | OPERATION | GRANT#<id> | SCHEDULE#<id> | NONCE#<nonce>: everything
# entitlement shares a partition, which is what lets a grant row and its
# operation transition land in a single TransactWriteItems.
resource "aws_dynamodb_table" "github_entitlements" {
  name         = "CloudAccess-GitHubEntitlements"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"
  range_key    = "sk"

  attribute {
    name = "pk"
    type = "S"
  }

  attribute {
    name = "sk"
    type = "S"
  }

  attribute {
    name = "due_shard"
    type = "S"
  }

  # Epoch SECONDS, not an ISO string: the sweep's range condition is
  # `due_at <= now`, and lexicographic comparison over ISO strings only
  # behaves if every value has an identical fixed-width offset.
  attribute {
    name = "due_at"
    type = "N"
  }

  # THE ONE due-time index, shared by every future consumer. AWS allows only
  # a single GSI creation per apply, so later tasks MUST reuse this rather
  # than each adding their own -- three separate indexes would need three
  # sequential applies to roll out.
  #
  #   Task 16 (scheduling)     -- verifies durable expiry delivery exists for
  #                               every ACTIVE entitlement, via due_kind=expiry.
  #   Task 19 (expiry sweep)   -- the five-minute reconciliation pass that
  #                               finds overdue grants whose one-shot
  #                               EventBridge schedule was lost; same
  #                               due_kind=expiry rows.
  #   Task 20 (recovery)       -- finds operations whose worker died mid-call
  #                               and ambiguous writes still inside their
  #                               quarantine window, via due_kind=lease.
  #
  # due_shard is "<kind>#<nnn>", so the two logical streams are separated by
  # the hash key while sharing one physical index; sharding stops every
  # expiry in the system hot-spotting a single partition.
  #
  # KEYS_ONLY is deliberate and load-bearing, not a cost saving: a GSI is
  # EVENTUALLY CONSISTENT, so nothing read from it may decide a GitHub
  # mutation. With no projected attributes there is nothing on the index to
  # act on -- a sweep necessarily re-reads the item with ConsistentRead=true
  # (the store's read_*_for_action methods) before doing anything.
  #
  # The store writes due_shard/due_at only while a row is genuinely pending
  # and REMOVEs them on a terminal transition, keeping the index sparse.
  # They are removed, never blanked: DynamoDB rejects an empty string on an
  # index key attribute (see dynamodb.tf's by_requester comment for the same
  # trap), and a sparse index is what stops a finished entitlement being
  # re-alerted by every subsequent sweep forever.
  global_secondary_index {
    name            = "due-index"
    hash_key        = "due_shard"
    range_key       = "due_at"
    projection_type = "KEYS_ONLY"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }

  # Losing this table means losing every saved baseline -- i.e. losing the
  # ability to restore the permanent roles the bot temporarily replaced.
  deletion_protection_enabled = true
}

# ---------------------------------------------------------------------------
# Catalog / identity table
# ---------------------------------------------------------------------------

# Repository catalog, organization membership and verified SAML external
# identity mappings, refreshed by the read-only sync Lambda (design section
# 5). Only the sync role writes here. Design section 7: "an unavailable
# catalog does not become an empty successful sync" -- snapshots carry
# freshness metadata and are published whole, which is application behavior
# (Task 12) built on this table.
resource "aws_dynamodb_table" "github_catalog" {
  name         = "CloudAccess-GitHubCatalog"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"
  range_key    = "sk"

  attribute {
    name = "pk"
    type = "S"
  }

  attribute {
    name = "sk"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }

  deletion_protection_enabled = true
}

# ---------------------------------------------------------------------------
# TASK 10: the execution-authorization signing key
# ---------------------------------------------------------------------------

# THE LAST GATE BEFORE GITHUB IS TOUCHED, in IAM form.
#
# The authority process decides; a DIFFERENT Lambda, with a different role,
# calls GitHub. The KMS-signed envelope (src/github_jit/signing.py) is how the
# decision crosses that gap without the worker having to be trusted to have
# made it.
#
# ASYMMETRIC, AND THAT IS THE WHOLE DESIGN. A symmetric key or an HMAC would
# make minting and checking ONE capability, so every worker able to VALIDATE
# an authorization could also FORGE one -- and a forged envelope names its own
# repository, user and role, which makes every check upstream of it advisory.
# iam.tf:211 already records that argument for the Slack boundary key; this is
# the same argument for the same reason, and api_v1.tf:113 and iam.tf:798
# record the Verify-without-Sign half of it for the general roles.
#
# NO enable_key_rotation: AWS does not support automatic rotation for
# asymmetric keys, and declaring it fails the apply. Rotation here is a
# deliberate operational action (new key, dual-verify window, retire the old),
# not a checkbox -- and it is Task 24's runbook, not this task's.
#
# The algorithm is PINNED in Python (signing.SIGNING_ALGORITHM) and must match
# this key spec. Nothing in AWS connects the two, so
# tests/terraform/test_github_jit.py asserts the pairing directly; a mismatch
# would otherwise surface only as a ValidationException at the first real
# signature, in production, because moto never sees this key.
resource "aws_kms_key" "github_authorization" {
  description              = "Signs GitHub JIT short-lived execution authorizations"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "RSA_4096"
  deletion_window_in_days  = 30
}

resource "aws_kms_alias" "github_authorization" {
  name          = "alias/cloud-access-bot-github-authorization"
  target_key_id = aws_kms_key.github_authorization.key_id
}

# ---------------------------------------------------------------------------
# Execution roles -- one per Lambda (design section 3)
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "github_jit_lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "github_authority_exec" {
  name               = "cloud-access-bot-github-authority"
  assume_role_policy = data.aws_iam_policy_document.github_jit_lambda_assume.json
}

resource "aws_iam_role" "github_grant_worker_exec" {
  name               = "cloud-access-bot-github-grant-worker"
  assume_role_policy = data.aws_iam_policy_document.github_jit_lambda_assume.json
}

resource "aws_iam_role" "github_revoke_worker_exec" {
  name               = "cloud-access-bot-github-revoke-worker"
  assume_role_policy = data.aws_iam_policy_document.github_jit_lambda_assume.json
}

resource "aws_iam_role" "github_sync_exec" {
  name               = "cloud-access-bot-github-sync"
  assume_role_policy = data.aws_iam_policy_document.github_jit_lambda_assume.json
}

resource "aws_iam_role" "github_reconciliation_exec" {
  name               = "cloud-access-bot-github-reconciliation"
  assume_role_policy = data.aws_iam_policy_document.github_jit_lambda_assume.json
}

resource "aws_iam_role_policy_attachment" "github_authority_logs" {
  role       = aws_iam_role.github_authority_exec.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy_attachment" "github_grant_worker_logs" {
  role       = aws_iam_role.github_grant_worker_exec.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy_attachment" "github_revoke_worker_logs" {
  role       = aws_iam_role.github_revoke_worker_exec.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy_attachment" "github_sync_logs" {
  role       = aws_iam_role.github_sync_exec.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy_attachment" "github_reconciliation_logs" {
  role       = aws_iam_role.github_reconciliation_exec.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# ---------------------------------------------------------------------------
# Data-plane policies -- the authorization boundary in IAM form
# ---------------------------------------------------------------------------

# THE AUTHORITY is the SOLE writer of the authority table. Everything else in
# the system reads it. tests/terraform/test_github_jit.py asserts that by set
# equality over every writer of that table in this file, so a second writer
# added later fails the build rather than quietly widening the boundary.
#
# On the audit table it holds PutItem and nothing else: append-only.
resource "aws_iam_role_policy" "github_authority_exec" {
  name = "github-authority-data"
  role = aws_iam_role.github_authority_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:Scan", "dynamodb:DescribeTable"]
        Resource = [aws_dynamodb_table.kill_switches.arn]
      },
      {
        # TASK 24: ``dynamodb:ConditionCheckItem`` JOINS THIS LIST, and its
        # absence was a real defect that no Python test could see.
        #
        # ``claim_intent_for_execution`` and ``issue_authorization_generation`` are
        # each ONE ``transact_write_items`` whose second component is a
        # ``ConditionCheck`` on the ``EVIDENCE#cancellation`` row -- the atomic
        # half of "a cancellation landing between a caller's read and its
        # claim must lose". DynamoDB authorizes a transaction PER COMPONENT
        # ACTION, and a ConditionCheck component requires this action.
        #
        # Without it AWS refuses the WHOLE transaction, so no intent could ever
        # be claimed and no signed authorization could ever be minted: EVERY
        # GitHub grant would fail at the last gate, in production, with the
        # entire Python suite green. moto authorizes it regardless, which is
        # exactly why this is pinned against the IAM policy text in
        # tests/terraform/test_github_jit_deploy.py rather than exercised.
        #
        # READ-CLASS, so granting it does not widen the writer set the
        # set-equality pin defends: a ConditionCheck can only REFUSE a
        # transaction, never write anything.
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:Query",
          "dynamodb:PutItem",
          "dynamodb:UpdateItem",
          "dynamodb:ConditionCheckItem",
        ]
        Resource = [aws_dynamodb_table.github_authority.arn]
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem"]
        Resource = [aws_dynamodb_table.github_authority_audit.arn]
      },
      {
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:Query",
        ]
        Resource = [
          aws_dynamodb_table.github_entitlements.arn,
          "${aws_dynamodb_table.github_entitlements.arn}/index/due-index",
          aws_dynamodb_table.github_catalog.arn,
        ]
      },
      {
        # TASK 15: THE ADMINISTRATOR BASELINE IMPORT, and nothing else.
        #
        # EntitlementStore.import_baseline is the ONLY documented fallback
        # when the live baseline read cannot resolve, and it writes both the
        # baseline row and its own audit row to the ENTITLEMENTS table in one
        # transaction. Without PutItem here that fallback is denied at IAM,
        # so the one privileged recovery path from an unresolved baseline
        # does not exist.
        #
        # WHY THIS ROLE RATHER THAN RELOCATING THE IMPORT. The only roles
        # already holding writes on this table are the grant and revoke
        # workers -- untrusted execution surfaces the design treats as
        # compromisable. Moving an ADMINISTRATOR fallback onto the least
        # privileged role is strictly worse. And relocation could not
        # preserve an authority-side audit trail, because the import's audit
        # row is written to THIS table, not to github_authority_audit.
        #
        # PutItem ONLY, and on the table ARN ALONE -- a SEPARATE statement so
        # it cannot reach the catalog or the due-index that the read
        # statement above also covers. No UpdateItem: the import writes items
        # whole. No DeleteItem: a stored baseline is never removed, and the
        # "never overwrite a PROVEN baseline" rule is a DynamoDB condition
        # expression, which withholding Delete keeps un-bypassable.
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem"]
        Resource = [aws_dynamodb_table.github_entitlements.arn]
      },
      {
        # TASK 10. THE ONLY kms:Sign GRANT ON THIS KEY, ANYWHERE.
        #
        # Sign, not a wildcard and not Sign-and-Verify-on-a-shared-key: the
        # authority never verifies its own envelopes, and an unused capability
        # is a standing one. GetPublicKey is included so an operator can
        # export the public half for offline audit of a signature without
        # needing any Sign-class permission.
        #
        # tests/terraform/test_github_jit.py asserts by SET EQUALITY across
        # every .tf file that this role is the only holder. The older pin in
        # test_trusted_authority_terraform.py is a hand-list of two policies
        # and is structurally blind to a grant added here.
        Effect   = "Allow"
        Action   = ["kms:Sign", "kms:GetPublicKey"]
        Resource = [aws_kms_key.github_authorization.arn]
      },
      {
        # The protected policy documents this role reads on every
        # authorization: the GitHub role mapping and, as of Task 10, the
        # github_installation document. Read-only -- a process that could
        # WRITE the installation document could redirect every future grant
        # at an installation it controls.
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [aws_dynamodb_table.policy_authority.arn]
      },
      {
        # TASK 24: THE POLICY INPUTS ``load_policy_inputs`` READS, attached
        # now because this task is the one that gives the role a function to
        # run on. Until now these grants would have been standing capabilities
        # on a role nothing could assume.
        #
        # READ-ONLY, and that is the load-bearing half. The authority
        # EVALUATES against the ordered ruleset, the workflow rows, the
        # auto_approve toggle, the AWS reference account and the requester's
        # SCIM user/groups. An authority that could WRITE any of them could
        # rewrite the policy it is about to evaluate itself against -- which
        # would make the independent-authorization boundary decorative, since
        # what it protects is the decision, not the storage.
        #
        # Every mutation of these tables passes the trusted ADMINISTRATOR
        # boundary instead (design section 4 step 4: "Policy/group/admin
        # mutations affecting GitHub must pass the trusted administrator
        # boundary; a read-only authority consuming public-writable policy
        # would still be bypassable").
        Effect = "Allow"
        Action = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [
          aws_dynamodb_table.role_policies.arn,
          aws_dynamodb_table.workflows.arn,
          aws_dynamodb_table.accounts.arn,
          aws_dynamodb_table.config.arn,
          aws_dynamodb_table.scim_users.arn,
          # THE GSI IS A SEPARATE IAM RESOURCE from its base table.
          # ``get_scim_user_by_email`` is a Query on the ``email-index`` GSI,
          # and a grant naming only the table ARN refuses it at runtime. moto
          # ignores the distinction entirely, so nothing but this line
          # prevents it. iam.tf's SCIM grant carries the same ARN for the same
          # reason.
          "${aws_dynamodb_table.scim_users.arn}/index/*",
          aws_dynamodb_table.scim_groups.arn,
        ]
      },
      {
        # THE TWO SCANS, isolated in their own statement so the resources they
        # apply to are unmistakable -- and deliberately NOT folded into the
        # read statement above, because that would extend Scan to
        # ``scim_users`` where a single call would enumerate the whole
        # corporate directory. Nothing here needs that.
        #
        # ``get_scim_group_ids`` -> ``dynamo.scan_scim_group_items`` resolves
        # the live group set a group-scoped rule intersects against; passing
        # an empty set would make every group-scoped rule inert (fail-closed,
        # but the live ruleset is overwhelmingly group-scoped, so it would
        # present as "my rule does nothing" rather than as an error).
        # ``list_workflows`` -> ``dynamo.scan_workflow_items`` reads the whole
        # ordered set, over which there is no index.
        Effect = "Allow"
        Action = ["dynamodb:Scan"]
        Resource = [
          aws_dynamodb_table.scim_groups.arn,
          aws_dynamodb_table.workflows.arn,
        ]
      },
      {
        # TASK 19a: `followup_nudge.nudge` fires F via an async `Event`
        # invoke, `Qualifier="live"` -- exactly the qualifier
        # src/services/slack_client.py hard-codes and exactly the ARN shape
        # Task 18d granted the boundary for its OWN self-invoke
        # (`${aws_lambda_function.slack_boundary.arn}:live`). Narrower than a
        # bare ARN or a `:$LATEST` qualifier on purpose: this role may only
        # ever reach the PUBLISHED, CodeDeploy-shifted version of the
        # boundary, never an unreviewed draft.
        Sid      = "FollowupNudgeViaBoundaryLiveAlias"
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = ["${aws_lambda_function.slack_boundary.arn}:live"]
      },
      {
        # TASK 20: THE ONLY sqs:SendMessage GRANT ON THE GRANT QUEUE,
        # ANYWHERE (spec 6.1/6.2's invoker/sender-set pin). The authority
        # signs an execution envelope and MUST be the one that hands it to
        # the grant worker -- a worker that could enqueue its own work could
        # also re-queue a stale or forged envelope without ever going back
        # through re-evaluation and the claim transaction, which is exactly
        # the authorization boundary this whole feature exists to hold. No
        # other role in this file (or any other .tf file) holds this action
        # on this resource; tests/terraform/test_github_jit.py asserts that
        # by set equality.
        #
        # CONSTRUCTED, not referenced, following this role's own kms:Sign
        # and lambda:InvokeFunction statements' pattern above and the grant
        # worker's OWN consume-side statement's precedent (this file, Task
        # 17): this role policy is not count-gated, and
        # aws_sqs_queue.github_grant[0].arn is an invalid reference when the
        # gate flag is false. test_the_authority_sends_to_the_real_grant_
        # queue is the companion pin that ties this string to the real
        # queue.
        Sid      = "SendSignedAuthorizationToGrantQueue"
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = ["arn:aws:sqs:${var.aws_region}:${var.aws_account_id}:cloud-access-bot-github-grant"]
      },
      {
        # TASK 24: THE ASYNC-INVOKE FAILURE DESTINATION IS WRITTEN WITH THE
        # FUNCTION'S OWN ROLE -- AWS's asynchronous-invocation machinery
        # delivers to `destination_config.on_failure` by ASSUMING the
        # invoked function's execution role, not the caller's, so
        # github_authority_exec (not the boundary's or the reconciliation
        # sweep's role) is the one that needs this grant.
        #
        # CONSTRUCTED, not referenced, for the same reason as
        # SendSignedAuthorizationToGrantQueue immediately above: this role
        # policy is not count-gated, and aws_sqs_queue.github_authorize_dlq[0]
        # .arn is an invalid reference when the gate flag is false.
        #
        # NO WILDCARD, and a SEPARATE statement from the grant-queue send
        # above so a reviewer auditing "who may send to the grant queue"
        # does not also have to reason about this unrelated destination.
        Sid      = "AsyncInvokeFailureToAuthorizeDlq"
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = ["arn:aws:sqs:${var.aws_region}:${var.aws_account_id}:cloud-access-bot-github-authorize-dlq"]
      },
    ]
  })
}

# TASK 8: THE TRUSTED BOUNDARY commits decisions.
#
# WHY A SECOND WRITER OF THE AUTHORITY TABLE, when this file's own test used
# to assert set-equality on exactly one. Tasks 6-8 consolidated the authority
# INTO the boundary process: src/app_identity_boundary.py verifies the click,
# binds it to the stored snapshot, checks the approver against protected
# policy, and commits the decision. The commit is ONE DynamoDB transaction
# spanning the replay-claim table in trusted_authority.tf and this one
# (EvidenceReplayStore.complete_claim + AuthorityStore.evidence_transact_item),
# so "claim the delivery" and "record the decision" cannot come apart. A
# transaction cannot span two principals: the process that completes the
# claim must be able to write both tables, or the co-commit is impossible.
#
# The role github_authority_exec above has no Lambda attached to it today, so
# the boundary is in fact the only LIVE writer; the older role remains for
# the worker-side functions Tasks 13-20 add.
#
# PUT AND GET ONLY -- deliberately no UpdateItem and no DeleteItem. An intent
# is immutable and evidence is never rewritten; both are enforced in-process
# by attribute_not_exists conditions, and withholding the actions here means
# a future edit that dropped a condition still could not rewrite a stored
# decision. There is no dynamodb:TransactWriteItems action to grant: AWS
# authorizes a transactional write by the underlying PutItem/UpdateItem on
# each table (see the DynamoDB developer guide's transaction-apis-iam page),
# which is also why the replay-claim grant in trusted_authority.tf works.
#
# NOT GRANTED: anything on the audit table. dispatch_decision does not append
# an audit event, and an unused grant is a standing capability. If a decision
# later needs one it belongs INSIDE the same transaction, and the grant
# should be added with it.
resource "aws_iam_role_policy" "slack_boundary_authority" {
  name = "slack-boundary-authority"
  role = aws_iam_role.slack_boundary_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:PutItem",
        ]
        Resource = [aws_dynamodb_table.github_authority.arn]
      },
      {
        # TASK 23B: THE READS THE SUBMISSION PATH HAS ALWAYS NEEDED, AND NEVER HELD.
        #
        # THIS IS THE ELEVENTH OCCURRENCE of the moto-authorizes-everything
        # class in this feature, and it predates Task 23b -- the SLACK
        # submission path needs exactly these reads too. ``boundary_deps()``
        # (Task 22) builds a ``CatalogStore`` for its identity resolver and an
        # ``EntitlementStore`` for its preflight, and this role held a grant on
        # NEITHER table. Every mocked test passed because moto authorizes
        # everything; in production the first Slack GitHub submission would
        # have failed AccessDenied inside ``read_identity_snapshot``, and the
        # requester would have been told their identity could not be resolved
        # -- a message pointing an operator at the SAML link rather than at a
        # missing IAM grant.
        #
        # Task 23b's web routes reach the same two stores through
        # ``web_boundary_deps()``, so the gap would have been inherited rather
        # than introduced. It is fixed here.
        #
        # READ-ONLY, AND THE INDEX ARNs ARE ABSENT DELIBERATELY. GetItem for the
        # pointer rows and the baseline/operation rows; Query for a snapshot
        # generation (``query_generation``) and for the grant rows
        # (``read_active_grants_for_action``). Both queries run on the tables'
        # OWN keys -- the maximum-role computation must be strongly consistent
        # and a GSI cannot be -- so no ``/index/*`` is needed and granting one
        # would be an unearned capability.
        #
        # NO WRITE OF ANY KIND on either table. The boundary creates the
        # authority INTENT (above) and nothing else: baselines, grants,
        # generations and leases are the grant worker's to write, and a
        # boundary that could write them could author the state its own intent
        # is later checked against. The writer set-equality tests in this file
        # see this policy because it lives in this file; that is why the grant
        # is added here rather than in trusted_authority.tf.
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:Query",
        ]
        Resource = [
          aws_dynamodb_table.github_catalog.arn,
          aws_dynamodb_table.github_entitlements.arn,
        ]
      },
      {
        # TASK 18d. THE ASYNC HAND-OFF TO THE EXECUTION-HALF AUTHORITY, AND
        # THE F SELF-INVOKE -- exactly the two `Event` invokes
        # `app_identity_boundary.py` fires from this role: the ack-path
        # `_invoke_authority_if_budget_allows` / F's own `_invoke_authority`
        # (the first Resource entry, unqualified -- the authority holds no
        # alias), and F's own `_invoke_followup` self-invoke (the second,
        # qualified `:live` -- the SAME qualifier `_invoke_followup` passes as
        # `Qualifier="live"`, matching the alias every OTHER forwarding grant
        # on this role targets in trusted_authority.tf).
        #
        # SET EQUALITY IN TESTS, DELIBERATELY, over BOTH resource shapes:
        # a role that could invoke the authority through some OTHER function's
        # alias, or invoke itself unqualified (`:$LATEST`, which bypasses
        # CodeDeploy's readiness gate entirely), would defeat the
        # one-principal-per-mint invariant this policy exists for.
        #
        # CONSTRUCTED, not referenced, for the authority ARN: the same
        # count-gate reason `GITHUB_AUTHORITY_FUNCTION_NAME` above is
        # constructed rather than referenced as `aws_lambda_function
        # .github_authority[0].arn`. The self ARN IS referenced
        # (`aws_lambda_function.slack_boundary.arn`) -- no dependency cycle
        # there, this policy already attaches to that function's own role.
        Effect = "Allow"
        Action = ["lambda:InvokeFunction"]
        Resource = [
          "arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.project_name}-github-authority",
          "${aws_lambda_function.slack_boundary.arn}:live",
        ]
      },
    ]
  })
}

# THE GRANT WORKER owns entitlement state -- baselines, grants, generations,
# leases -- and READS the authority table to verify the signed authorization
# it was handed. Design section 3: "Workers read signed authority state, not
# UI projection state." It cannot write that table: a worker that could would
# be able to author its own authorization.
resource "aws_iam_role_policy" "github_grant_worker_exec" {
  name = "github-grant-worker-data"
  role = aws_iam_role.github_grant_worker_exec.id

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
        Action   = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [aws_dynamodb_table.github_authority.arn]
      },
      {
        # FIX ROUND 1: ``dynamodb:ConditionCheckItem``, for ``reserve_expiry``.
        #
        # ``scheduling.reserve_expiry_delivery`` -> ``EntitlementStore.reserve_expiry``
        # (entitlement_store.py:1623) is ONE ``transact_write_items`` whose
        # second component is a ``ConditionCheck`` on THIS table: it pins the
        # operation's generation and GRANT_PENDING state, so arming an expiry
        # cannot consume a generation the grant itself owns.
        #
        # DynamoDB authorizes a transaction PER COMPONENT ACTION, and a
        # ConditionCheck component needs this action specifically -- no
        # combination of Put/Update/Get implies it. Without it AWS refuses the
        # ENTIRE transaction, so every grant would fail while arming its own
        # expiry: access granted with no deadline attached to it.
        #
        # THE TENTH OCCURRENCE of the moto-authorizes-everything class in this
        # feature. Pinned by
        # test_every_role_running_a_condition_check_holds_the_action_for_it,
        # which DERIVES the requirement from the AST rather than listing these
        # three roles -- a list would stay green when a later task adds a
        # ConditionCheck somewhere new, which is how the first two shipped.
        #
        # READ-CLASS: a ConditionCheck can only REFUSE a transaction, never
        # write, so this does not widen the writer set-equality pins.
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:Query",
          "dynamodb:PutItem",
          "dynamodb:UpdateItem",
          "dynamodb:ConditionCheckItem",
        ]
        Resource = [
          aws_dynamodb_table.github_entitlements.arn,
          "${aws_dynamodb_table.github_entitlements.arn}/index/due-index",
        ]
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem"]
        Resource = [aws_dynamodb_table.github_authority_audit.arn]
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [aws_dynamodb_table.github_catalog.arn]
      },
      {
        # TASK 10. VERIFY, AND DELIBERATELY NOT SIGN. This is what makes an
        # execution authorization worth anything: a compromised worker can
        # check an envelope the authority minted, and cannot mint one -- a
        # forgery needs a permission AWS refuses this role.
        Effect   = "Allow"
        Action   = ["kms:Verify"]
        Resource = [aws_kms_key.github_authorization.arn]
      },
      {
        # TASK 17. CONSUMING THE GRANT QUEUE. The event source mapping polls
        # with THIS role's permissions, so without these three actions the
        # mapping silently never delivers anything -- no error, no invocation,
        # an empty CloudWatch chart. Moto authorizes everything, so no mocked
        # test can see this missing; only a terraform-derived pin can.
        #
        # DeleteMessage is what makes a processed delivery stay processed;
        # GetQueueAttributes is required by the poller itself. Scoped to the
        # grant queue alone -- the revoke queue is another worker's.
        Effect = "Allow"
        Action = [
          "sqs:ReceiveMessage",
          "sqs:DeleteMessage",
          "sqs:GetQueueAttributes",
        ]
        #
        # CONSTRUCTED, not referenced, following
        # github_expiry_scheduler_send's precedent: this role policy is not
        # count-gated, and aws_sqs_queue.github_grant[0].arn is an invalid
        # reference when the gate flag is false. Because nothing in Terraform
        # then connects this string to the real queue,
        # test_the_grant_worker_consumes_the_real_grant_queue is the companion
        # pin that closes the gap.
        Resource = ["arn:aws:sqs:${var.aws_region}:${var.aws_account_id}:cloud-access-bot-github-grant"]
      },
      {
        # TASK 16. THE GRANT WORKER CREATES AND VERIFIES ITS OWN EXPIRY
        # SCHEDULE, before it touches GitHub. Exactly the two API calls
        # src/github_jit/scheduling.py makes -- CreateSchedule and
        # GetSchedule -- and NO DeleteSchedule/UpdateSchedule: a grant
        # worker that could delete a schedule could grant access that never
        # expires, which is the one thing this task exists to prevent.
        # (Deleting a superseded schedule is Task 18/19 work, on their own
        # roles.) The pin derives these actions from the boto calls in
        # scheduling.py rather than from a hand list.
        #
        # Scoped to the schedule GROUP, never scheduler:* on "*": the group
        # name comes from src/services/scheduler.py's SCHEDULE_GROUP.
        Effect = "Allow"
        Action = [
          "scheduler:CreateSchedule",
          "scheduler:GetSchedule",
        ]
        Resource = ["arn:aws:scheduler:${var.aws_region}:${var.aws_account_id}:schedule/${var.project_name}/*"]
      },
      {
        # PassRole, WITH the service condition. Without
        # iam:PassedToService this grant would let a compromised worker hand
        # the expiry scheduler role to anything that accepts a role -- the
        # role holds sqs:SendMessage on the revoke queue, so that is a way
        # to forge revocation deliveries. The condition is what makes the
        # grant narrow enough to be worth having.
        Effect   = "Allow"
        Action   = ["iam:PassRole"]
        Resource = [aws_iam_role.github_expiry_scheduler.arn]
        Condition = {
          StringEquals = { "iam:PassedToService" = "scheduler.amazonaws.com" }
        }
      },
      {
        # TASK 21: THE FOLLOW-UP NUDGE, on the `live` alias ONLY -- the
        # qualifier src/github_jit/followup_nudge.py hard-codes. Exactly the
        # same shape as the revoke worker's OpsSlackViaBoundaryGateway grant
        # below: the worker fires an async re-drive of F after execute_grant
        # returns, and holds no broader invoke on the boundary than that one
        # alias.
        Sid      = "FollowupNudgeViaBoundaryGateway"
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = ["${aws_lambda_function.slack_boundary.arn}:live"]
      },
    ]
  })
}

# THE REVOKE WORKER has the same entitlement-table shape as the grant worker
# and is a SEPARATE role on purpose (design section 3: "Each Lambda has a
# separate IAM role"; "Reconciliation and credential issuance must remain
# available during grant overload"). Note the honest limit recorded in
# section 5: GitHub has no delete-only collaborator permission, so separating
# these roles is operational separation -- it does not make a stolen revoke
# credential incapable of granting access.
resource "aws_iam_role_policy" "github_revoke_worker_exec" {
  name = "github-revoke-worker-data"
  role = aws_iam_role.github_revoke_worker_exec.id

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
        Action   = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [aws_dynamodb_table.github_authority.arn]
      },
      {
        # FIX ROUND 1: ``dynamodb:ConditionCheckItem``, for ``revoke_grant``.
        #
        # ``revoke._settle`` -> ``EntitlementStore.revoke_grant``
        # (entitlement_store.py:2167) is ONE ``transact_write_items`` carrying a
        # ``ConditionCheck`` on THIS table. DynamoDB authorizes per component
        # action, so without this AWS refuses the ENTIRE transaction and EVERY
        # REVOCATION FAILS -- access outliving its expiry while the lane reports
        # a clean pass, which is the precise failure this feature exists to
        # prevent.
        #
        # Invisible to every test we have: moto authorizes the action whether or
        # not IAM grants it. Read-class, so no writer pin widens.
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:Query",
          "dynamodb:PutItem",
          "dynamodb:UpdateItem",
          "dynamodb:ConditionCheckItem",
        ]
        Resource = [
          aws_dynamodb_table.github_entitlements.arn,
          "${aws_dynamodb_table.github_entitlements.arn}/index/due-index",
        ]
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem"]
        Resource = [aws_dynamodb_table.github_authority_audit.arn]
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [aws_dynamodb_table.github_catalog.arn]
      },
      {
        # TASK 10. VERIFY, AND DELIBERATELY NOT SIGN. This is what makes an
        # execution authorization worth anything: a compromised worker can
        # check an envelope the authority minted, and cannot mint one -- a
        # forgery needs a permission AWS refuses this role.
        #
        # TASK 18 NOTE: the revoke WORKER itself redeems no envelope -- the
        # revoke lane's authority is the durable REVOCATION_PENDING row, not a
        # signature (Task 13), so src/app_github_revoke.py builds no verifier.
        # The grant is left in place rather than removed: this role predates
        # this task, narrowing it is not this task's change, and kms:Verify
        # cannot mint anything. Task 24 may drop it.
        Effect   = "Allow"
        Action   = ["kms:Verify"]
        Resource = [aws_kms_key.github_authorization.arn]
      },
      {
        # TASK 18. CONSUMING THE REVOKE QUEUE -- THE GAP TASK 17 FOUND ON THE
        # GRANT SIDE, PRESENT HERE TOO UNTIL NOW. The event source mapping
        # polls with THIS role's permissions, so without these three actions
        # it silently never delivers: no error, no invocation, an empty
        # CloudWatch chart, and EVERY EXPIRY UNDELIVERED. Moto authorizes
        # everything, so no mocked test can see this; only the
        # terraform-derived pin can.
        #
        # Scoped to the revoke queue alone -- the grant queue is another
        # worker's.
        Effect = "Allow"
        Action = [
          "sqs:ReceiveMessage",
          "sqs:DeleteMessage",
          "sqs:GetQueueAttributes",
        ]
        #
        # CONSTRUCTED, not referenced, following the grant worker's precedent:
        # this role policy is not count-gated, and
        # aws_sqs_queue.github_revoke[0].arn is an invalid reference when the
        # gate flag is false. test_the_revoke_worker_consumes_the_real_revoke_queue
        # is the companion pin that connects this string to the real queue.
        Resource = ["arn:aws:sqs:${var.aws_region}:${var.aws_account_id}:cloud-access-bot-github-revoke"]
      },
      {
        # OPERATOR ALERTS: invoke the Slack gateway on the `live` alias ONLY --
        # the qualifier src/services/slack_client.py hard-codes. Narrower than
        # lambda_exec/revoke_exec's bare+wildcard grant on purpose.
        Sid      = "OpsSlackViaBoundaryGateway"
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = ["${aws_lambda_function.slack_boundary.arn}:live"]
      },
      {
        Sid      = "OpsDestinationsFromConfig"
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem"]
        Resource = [aws_dynamodb_table.config.arn]
      },
    ]
  })
}

# THE SYNC LAMBDA is read-only against every GitHub authority/entitlement
# table and writes the catalog table, plus (Task 4a) the accounts table --
# the public request-UI projection, not GitHub or authority state. It has no
# entitlement or authority write of any kind: identity mapping feeds
# authorization decisions, so a compromised sync that could write entitlement
# state could redirect a grant at a different user.
resource "aws_iam_role_policy" "github_sync_exec" {
  name = "github-sync-data"
  role = aws_iam_role.github_sync_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:Scan", "dynamodb:DescribeTable"]
        Resource = [aws_dynamodb_table.kill_switches.arn]
      },
      {
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:Query",
          "dynamodb:PutItem",
          "dynamodb:UpdateItem",
          "dynamodb:BatchWriteItem",
        ]
        Resource = [aws_dynamodb_table.github_catalog.arn]
      },
      {
        # TASK 4a. Exactly what replace_provider_accounts (src/services/dynamo.py)
        # does and no more: Query the current generation off the
        # cloud_provider-index GSI (a distinct IAM resource from the table
        # itself), PutItem each published row, DeleteItem each row no longer
        # present. No Scan, no BatchWriteItem, no UpdateItem -- this is the
        # public request-UI projection table, not GitHub authority state.
        Sid    = "SyncAccountsProjection"
        Effect = "Allow"
        Action = [
          "dynamodb:Query",
          "dynamodb:PutItem",
          "dynamodb:DeleteItem",
        ]
        Resource = [
          aws_dynamodb_table.accounts.arn,
          "${aws_dynamodb_table.accounts.arn}/index/cloud_provider-index",
        ]
      },
    ]
  })
}

# THE RECONCILIATION SWEEP reads the due-time index and re-reads items
# consistently, then updates entitlement state to record what it found. It
# writes audit events but never the authority table.
resource "aws_iam_role_policy" "github_reconciliation_exec" {
  name = "github-reconciliation-data"
  role = aws_iam_role.github_reconciliation_exec.id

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
        Action   = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [aws_dynamodb_table.github_authority.arn]
      },
      {
        # TASK 19. ``PutItem`` JOINS THE READ/UPDATE PAIR, and it is not a
        # widening for its own sake: the sweep's hand-off
        # (``hand_off_to_revocation``) is ONE TransactWriteItems carrying the
        # fenced Update that moves the operation to REVOCATION_PENDING and the
        # Put of the ``NONCE#`` marker ``execute_revoke``'s resume path looks
        # for. DynamoDB authorizes a transaction PER COMPONENT ACTION, so
        # UpdateItem alone fails the whole transaction at runtime -- and moto
        # authorizes both regardless, which is why the pin reads THIS FILE.
        #
        # FIX ROUND 1 ADDS ``dynamodb:ConditionCheckItem`` FOR THE SAME REASON,
        # one rung further along. Beyond the hand-off, the sweep also calls
        # ``EntitlementStore.revoke_grant`` (entitlement_store.py:2167) via
        # ``_apply_one_resolution`` -- the same ConditionCheck-bearing
        # transaction the revoke worker runs. Task 19's comment above had the
        # rule exactly right and this statement still did not satisfy it for
        # that component: PutItem/UpdateItem do not imply ConditionCheckItem.
        #
        # The sweep is the LAST line of defence for an operation the revoke
        # lane could not settle, so a refusal here means an overdue grant that
        # nothing can ever converge. Read-class -- a ConditionCheck can only
        # refuse a transaction, never write.
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:Query",
          "dynamodb:PutItem",
          "dynamodb:UpdateItem",
          "dynamodb:ConditionCheckItem",
        ]
        Resource = [
          aws_dynamodb_table.github_entitlements.arn,
          "${aws_dynamodb_table.github_entitlements.arn}/index/due-index",
        ]
      },
      {
        # THE STUCK-OPERATION DETECTOR. The due index only reaches a row that
        # carries due attributes, and an in-flight operation can exist without
        # any (a claim made before the claim took a lease, an invitation held
        # for manual review), so the sweep Scans the BASE table for in-flight
        # OPERATION rows and re-reads each consistently. Its own statement, and
        # the BASE TABLE ONLY: the due-index stays Query-only, and the
        # kill-switch statement above keeps its single Scan grant. Additive:
        # removing it later is an expand/contract change, because every retained
        # version that scans would fail the pass's detector until it aged out.
        Sid      = "StuckOperationDetectorScan"
        Effect   = "Allow"
        Action   = ["dynamodb:Scan"]
        Resource = [aws_dynamodb_table.github_entitlements.arn]
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem"]
        Resource = [aws_dynamodb_table.github_authority_audit.arn]
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [aws_dynamodb_table.github_catalog.arn]
      },
      {
        # TASK 19. THE HAND-OFF ITSELF -- THE THIRD OCCURRENCE OF THIS DEFECT
        # CLASS IN THIS FEATURE, and the reason this statement exists at all.
        # The grant worker (Task 17) and the revoke worker (Task 18) each
        # shipped without the SQS actions their event source mapping needed;
        # both were invisible to every mocked test, because moto authorizes
        # everything. This role held ZERO sqs actions until now, so every
        # hand-off it made would have been refused by AWS at runtime while the
        # sweep logged success.
        #
        # SEND ONLY, and the asymmetry is the design: the sweep DECIDES from
        # durable state and ASKS the revoke lane to converge. Consuming its own
        # hand-off would make it a second revoke worker running outside that
        # lane's reserved concurrency and outside its broker's scoped token --
        # so the consumer triple (ReceiveMessage/DeleteMessage/
        # GetQueueAttributes) is deliberately absent and pinned absent.
        #
        # CONSTRUCTED, not referenced, following the precedent of every other
        # queue grant in this file: the queue is count-gated, so
        # aws_sqs_queue.github_revoke[0].arn is an invalid reference when the
        # gate flag is false. The companion pin connects this string to the
        # real queue.
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = ["arn:aws:sqs:${var.aws_region}:${var.aws_account_id}:cloud-access-bot-github-revoke"]
      },
      {
        # OPERATOR ALERTS: invoke the Slack gateway on the `live` alias ONLY --
        # the qualifier src/services/slack_client.py hard-codes. Narrower than
        # lambda_exec/revoke_exec's bare+wildcard grant on purpose.
        Sid      = "OpsSlackViaBoundaryGateway"
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = ["${aws_lambda_function.slack_boundary.arn}:live"]
      },
      {
        Sid      = "OpsDestinationsFromConfig"
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem"]
        Resource = [aws_dynamodb_table.config.arn]
      },
      {
        # TASK 22b. THE `PENDING`-ROW SWEEP'S OWN INDEX READ
        # (`reconcile_pending_work`'s `pending_query`, `app_github_reconcile
        # ._pending_query`). This role already held `dynamodb:GetItem`/`Query`
        # on the BARE authority table above (covers `read_pending`/
        # `read_evidence`/`read_intent_for_action`), but never a Query on
        # this GSI -- a plain table-level Query grant does not extend to a
        # named index, so `_pending_query`'s `IndexName=pending-index` call
        # would be refused by AWS (never by moto) without this.
        #
        # REFERENCED BY ITS CONSTANT NAME, not `aws_dynamodb_table.github_authority
        # .global_secondary_index[...]`: the GSI is declared on this same
        # table above (this file, ~line 134, Task 23), but Terraform has no
        # attribute-reference syntax onto a `global_secondary_index` block's
        # own name, so there is nothing to reference structurally either way.
        # `src/github_jit/pending.py`'s `PENDING_INDEX_NAME = "pending-index"`
        # is the single source of truth for the literal string; this Resource
        # ARN must keep matching it.
        Sid      = "PendingIndexRead"
        Effect   = "Allow"
        Action   = ["dynamodb:Query"]
        Resource = ["${aws_dynamodb_table.github_authority.arn}/index/pending-index"]
      },
      {
        # TASK 22b. THE PENDING PASS'S OWN RE-INVOKE of a due `dispatch`-phase
        # row (Task 22a CARRY: re-invoking a not-yet-expired sent envelope is
        # always safe -- the authority's own gate order refuses and re-pushes).
        # A SEPARATE STATEMENT from `OpsSlackViaBoundaryGateway` above
        # (deliberately, the brief): the two invoke DIFFERENT functions for
        # DIFFERENT reasons, and a reviewer reading one statement should not
        # have to also reason about the boundary gateway grant to understand
        # this one.
        #
        # CONSTRUCTED, not referenced, for the SAME reason
        # `GITHUB_AUTHORITY_FUNCTION_NAME` above is constructed rather than
        # `aws_lambda_function.github_authority[0].arn`: the authority
        # function is count-gated on `var.flag_github_jit_workers_enabled`, so a
        # direct reference is invalid whenever that gate is off.
        #
        # UNQUALIFIED, matching how this pass actually invokes it
        # (`InvocationType="Event"`, no `Qualifier` -- `reconcile.py`'s
        # `_reconcile_pending_row`, the SAME shape the boundary's own
        # `_invoke_authority_if_budget_allows` uses): the authority holds no
        # alias.
        #
        # THIS WIDENS `test_the_boundary_may_invoke_the_authority_and_nothing
        # _else_does` (tests/terraform/test_github_jit.py) from
        # `{slack_boundary_exec}` to `{slack_boundary_exec,
        # github_reconciliation_exec}` -- Task 22b is the one place that pin's
        # own comment names as the expected widening.
        Sid      = "PendingPassAuthorityInvoke"
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = ["arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.project_name}-github-authority"]
      },
    ]
  })
}

# ---------------------------------------------------------------------------
# Gated execution plumbing -- queues only, until Tasks 13-20 add handlers
# ---------------------------------------------------------------------------
#
# Created only when var.flag_github_jit_workers_enabled is true. The Lambda
# functions themselves are NOT declared here: they need container images that
# do not exist yet, and declaring them now would either fail the apply or
# create functions pointing at an image with no handler. The queues are
# declared (behind the same flag) because Tasks 13-20 need somewhere to
# attach event source mappings, and because their DLQ topology is part of
# this task's boundary design.

# Separate grant and revoke queues with separate dead-letter queues (design
# section 3). Separate rather than shared so a flood of grants cannot starve
# revocation: "Reserve a revocation budget in shared GitHub API/token
# issuance capacity."
resource "aws_sqs_queue" "github_grant_dlq" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  name                      = "cloud-access-bot-github-grant-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

// TASK 16. VISIBILITY TIMEOUT IS ABOVE THE CONFIGURED PROCESSING/RETRY
// BOUNDS, not a round number. src/github_jit/config.py fixes
// worker_timeout_seconds = 30 and github_http_timeout_seconds = 5, and AWS's
// own guidance for an SQS-triggered Lambda is a visibility timeout of at
// least SIX TIMES the function timeout (so a batch that is retried inside
// the function does not become visible to a second consumer mid-flight).
// 6 x 30 = 180 is the FLOOR, not a safe value: it is not strictly greater
// than the bound. 240 clears it with margin and still leaves the message
// redeliverable well inside its 14-day retention.
//
// A message becoming visible while its worker still runs is not a
// theoretical problem here: two consumers of the same grant delivery is
// exactly the double-grant the operation lease and nonce exist to survive,
// and surviving it is more expensive than avoiding it.
//
// The pin (tests/terraform/test_github_jit.py) DERIVES this bound from the
// real GitHubJitConfig object rather than restating 240, so raising the
// worker timeout without raising the queue fails the test.
resource "aws_sqs_queue" "github_grant" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  name                       = "cloud-access-bot-github-grant"
  visibility_timeout_seconds = 240
  sqs_managed_sse_enabled    = true

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.github_grant_dlq[0].arn
    maxReceiveCount     = 5
  })
}

resource "aws_sqs_queue" "github_revoke_dlq" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  name                      = "cloud-access-bot-github-revoke-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

// TASK 16. THE EXPIRY DELIVERY TARGET. EventBridge one-shots created by
// src/github_jit/scheduling.py send here, and a queue policy below is what
// lets them (the scheduler role holds sqs:SendMessage; the queue does not
// need to grant it separately for a same-account role, so no queue policy
// is declared -- one more resource whose absence is deliberate).
//
// Same derived visibility bound as the grant queue, and the same bounded
// redrive. maxReceiveCount = 5 rather than unlimited: an expiry that cannot
// be delivered must reach the DLQ where the alarm below pages a human,
// because a message retrying forever is indistinguishable from cleanup
// working -- the exact failure design section 7 requires alerting on
// ("Alert on ... any dead-letter message").
resource "aws_sqs_queue" "github_revoke" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  name                       = "cloud-access-bot-github-revoke"
  visibility_timeout_seconds = 240
  sqs_managed_sse_enabled    = true

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.github_revoke_dlq[0].arn
    maxReceiveCount     = 5
  })
}

# ---------------------------------------------------------------------------
# TASK 16: DLQ alarms, and the expiry scheduler's identity
# ---------------------------------------------------------------------------
#
# A DEAD-LETTERED REVOKE IS ACCESS THAT DID NOT EXPIRE. Design section 7:
# "Alert on first failed expiry attempt, every overdue item found by a sweep,
# and any dead-letter message." Threshold 0 with GreaterThanThreshold, so
# ONE message pages -- not a depth trend. Both alarms publish to the
# ops_email topic (alarms.tf), which is the human-facing channel; the alerts
# topic has no human subscriber, and an unexpired GitHub grant must reach one.
#
# treat_missing_data = "notBreaching": an empty DLQ emits no datapoints at
# all, and the default ("missing") would leave both alarms permanently in
# INSUFFICIENT_DATA -- which looks identical to healthy on a dashboard and
# never fires.

resource "aws_cloudwatch_metric_alarm" "github_revoke_dlq_depth" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  alarm_name          = "${var.project_name}-github-revoke-dlq-depth"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "ApproximateNumberOfMessagesVisible"
  namespace           = "AWS/SQS"
  period              = 60
  statistic           = "Maximum"
  threshold           = 0
  treat_missing_data  = "notBreaching"
  alarm_description   = "A GitHub revocation was dead-lettered: managed repository access may not have expired"
  alarm_actions       = [aws_sns_topic.ops_email.arn]

  dimensions = {
    QueueName = aws_sqs_queue.github_revoke_dlq[0].name
  }
}

resource "aws_cloudwatch_metric_alarm" "github_grant_dlq_depth" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  alarm_name          = "${var.project_name}-github-grant-dlq-depth"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "ApproximateNumberOfMessagesVisible"
  namespace           = "AWS/SQS"
  period              = 60
  statistic           = "Maximum"
  threshold           = 0
  treat_missing_data  = "notBreaching"
  alarm_description   = "A GitHub grant was dead-lettered: a requested grant may be stuck mid-lifecycle"
  alarm_actions       = [aws_sns_topic.ops_email.arn]

  dimensions = {
    QueueName = aws_sqs_queue.github_grant_dlq[0].name
  }
}

# ---------------------------------------------------------------------------
# TASK 24: THE AUTHORITY'S OWN ASYNC-INVOKE FAILURE DESTINATION.
# ---------------------------------------------------------------------------
#
# THE AUTHORITY IS INVOKED ASYNCHRONOUSLY (Event, never RequestResponse) by
# the boundary's post-commit invoke and by the reconciliation sweep's pending
# pass (both `_invoke_authority_if_budget_allows` and
# `_reconcile_pending_row` use InvocationType="Event"). An async invoke that
# exhausts Lambda's own retries (throttling, an unhandled exception, a
# function stuck in a failed update state) is otherwise SILENT: nothing
# reads its return value, and nothing pages an operator -- an approved
# intent would simply never dispatch, with every Python test green. This is
# the failure destination that makes that failure visible (spec 6.1).
#
# ONE DLQ, GATED LIKE THE FUNCTION ITSELF -- not the grant/revoke DLQs (those
# catch a REDRIVEN SQS delivery; this catches an async LAMBDA INVOKE that
# never even reached a queue at all).
resource "aws_sqs_queue" "github_authorize_dlq" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  name                      = "cloud-access-bot-github-authorize-dlq"
  message_retention_seconds = 1209600
  sqs_managed_sse_enabled   = true
}

# BOUNDED RETRY (2) AND A BOUNDED EVENT AGE (900s = 15 minutes).
#
# TASK 24 FIX ROUND 1 (OPUS REVIEW, M-5): the ORIGINAL comment here reasoned
# from a "stale authorization" concern that does not apply -- the authority
# MINTS A FRESH ENVELOPE on every invocation (it re-evaluates policy, claims
# the intent, and signs anew each time `lambda_handler` runs; see
# app_github_authority.py's gate order), so a retried async invoke is
# retrying the WHOLE re-evaluation, not replaying a signed envelope that
# could go stale. The real bound is the 24h DISPATCH WINDOW (spec 6.3 gate
# 6, `pending_mod.DISPATCH_WINDOW`): an intent past that window is cancelled
# `dispatch_expired` by the function's own gate order regardless of how the
# invoke arrived, so 900s (15 minutes) just needs to fail to the DLQ with
# margin to spare well inside that 24h window rather than let a failing
# invoke retry silently for hours with nothing paging an operator.
resource "aws_lambda_function_event_invoke_config" "github_authority" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  function_name = aws_lambda_function.github_authority[0].function_name

  maximum_retry_attempts       = 2
  maximum_event_age_in_seconds = 900

  destination_config {
    on_failure {
      destination = aws_sqs_queue.github_authorize_dlq[0].arn
    }
  }

  # TASK 24 FIX ROUND 1 (OPUS REVIEW, M-2): explicit dependency on the IAM
  # policy that grants github_authority_exec sqs:SendMessage on the
  # authorize DLQ (AsyncInvokeFailureToAuthorizeDlq, above). Per the review:
  # Lambda's async-invoke machinery may validate the destination's
  # permissions before the first delivery attempt rather than purely at
  # delivery time, so without this dependency Terraform's own resource
  # graph gives no guarantee the IAM grant lands before this config does --
  # ordering it explicitly removes that race instead of relying on
  # coincidental apply order.
  depends_on = [aws_iam_role_policy.github_authority_exec]
}

# SAME SHAPE AS github_grant_dlq_depth/github_revoke_dlq_depth ABOVE:
# threshold 0 with GreaterThanThreshold (one message pages, not a depth
# trend), notBreaching so an empty DLQ never parks this in
# INSUFFICIENT_DATA, and ops_email as the human-facing topic.
resource "aws_cloudwatch_metric_alarm" "github_authorize_dlq_depth" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  alarm_name          = "${var.project_name}-github-authorize-dlq-depth"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  metric_name         = "ApproximateNumberOfMessagesVisible"
  namespace           = "AWS/SQS"
  period              = 60
  statistic           = "Maximum"
  threshold           = 0
  treat_missing_data  = "notBreaching"
  alarm_description   = "A GitHub authorization invoke was dead-lettered: an approved intent may never dispatch"
  alarm_actions       = [aws_sns_topic.ops_email.arn]

  dimensions = {
    QueueName = aws_sqs_queue.github_authorize_dlq[0].name
  }
}

# ---------------------------------------------------------------------------
# FIX ROUND 1: QUEUE-AGE ALARMS ON THE TWO MAIN QUEUES
# ---------------------------------------------------------------------------
#
# THE GAP THESE CLOSE. Until now the only alarms on this lane's queues were
# DLQ DEPTH -- which fires when redrive has already given up. Nothing watched
# the MAIN queues, so a message that was never consumed at all paged nobody:
#
#   * a deleted or disabled event source mapping,
#   * a worker throttled out of the account's concurrency pool,
#   * a function stuck in a failed update state,
#   * an image whose handler cannot import.
#
# In each case messages ARRIVE and are never received. Depth alone is a poor
# signal (a healthy burst is deep for a moment); AGE is the right one, because
# the age of the oldest message only grows when nothing is draining.
#
# FOR THE REVOKE QUEUE THIS IS THE IMPORTANT ONE. An unconsumed revocation is
# access outliving its expiry with no signal anywhere -- the precise failure
# design section 7 calls the worst outcome, and the one the whole feature
# exists to prevent. The reconciliation sweep is the backstop, but the sweep
# hands off THROUGH THIS QUEUE, so a queue nothing drains defeats the backstop
# too. That is why this alarm is not redundant with the sweep alarm.
#
# THE THRESHOLD IS DERIVED, NOT CHOSEN. Each queue's visibility timeout is 240
# and its maxReceiveCount is 5, so a message being actively retried reaches the
# DLQ after at most 5 x 240 = 1200 seconds. A message still on the MAIN queue
# older than that was therefore never being retried -- it was never received.
# The test derives the same product from the queue declarations rather than
# restating 1200, so raising either the visibility timeout or the receive count
# without revisiting this fails the pin.
#
# evaluation_periods = 2 at a 300-second period, unlike the DLQ alarms' single
# period: age is a continuous gauge rather than a discrete event, and one
# elevated datapoint during a deploy (when a mapping is briefly re-created) is
# not an incident. Two consecutive breaches over ten minutes is.
#
# treat_missing_data = "notBreaching", for the reason the DLQ alarms give: an
# empty queue emits no datapoints, and the default would leave both alarms
# permanently in INSUFFICIENT_DATA -- which looks identical to healthy on a
# dashboard and never fires.

resource "aws_cloudwatch_metric_alarm" "github_revoke_queue_age" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  alarm_name          = "${var.project_name}-github-revoke-queue-age"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "ApproximateAgeOfOldestMessage"
  namespace           = "AWS/SQS"
  period              = 300
  statistic           = "Maximum"
  threshold           = 1200
  treat_missing_data  = "notBreaching"
  alarm_description   = "GitHub revocations are not being consumed: managed repository access may outlive its expiry"
  alarm_actions       = [aws_sns_topic.ops_email.arn]

  dimensions = {
    QueueName = aws_sqs_queue.github_revoke[0].name
  }
}

resource "aws_cloudwatch_metric_alarm" "github_grant_queue_age" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  alarm_name          = "${var.project_name}-github-grant-queue-age"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "ApproximateAgeOfOldestMessage"
  namespace           = "AWS/SQS"
  period              = 300
  statistic           = "Maximum"
  threshold           = 1200
  treat_missing_data  = "notBreaching"
  alarm_description   = "GitHub grants are not being consumed: approved requests are stuck before execution"
  alarm_actions       = [aws_sns_topic.ops_email.arn]

  dimensions = {
    QueueName = aws_sqs_queue.github_grant[0].name
  }
}

resource "aws_iam_role" "github_expiry_scheduler" {
  name = "${var.project_name}-github-expiry-scheduler"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "scheduler.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "github_expiry_scheduler_send" {
  name = "github-expiry-scheduler-send"
  role = aws_iam_role.github_expiry_scheduler.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["sqs:SendMessage"]
      # CONSTRUCTED, not referenced, for the same reason Task 14's sync
      # scheduler invoke is: aws_sqs_queue.github_revoke[0].arn is an
      # invalid reference when the gate flag is false, and count-gating a
      # role policy would be off-pattern. Because nothing in Terraform then
      # connects this string to the real queue,
      # test_the_expiry_scheduler_target_matches_the_real_revoke_queue is
      # the companion pin that closes the gap.
      Resource = ["arn:aws:sqs:${var.aws_region}:${var.aws_account_id}:cloud-access-bot-github-revoke"]
    }]
  })
}

# ---------------------------------------------------------------------------
# TASK 13: THE PRIVATE CREDENTIAL BROKER
# ---------------------------------------------------------------------------
#
# Spec section 5: "The App key can mint tokens across the installation: the
# broker is consequently highly trusted." Everything below narrows what a
# single mint can be used for, and puts the narrowing somewhere a caller
# cannot reach.
#
# THE LANE IS FIXED BY ENDPOINT CONFIGURATION. This is the requirement the
# whole section exists to satisfy, and it is HCL, not application logic:
# Lambda does not supply a trustworthy caller IAM identity inside an ordinary
# event, so a `lane` or `caller_role` field in a payload is forgeable by
# anything that can invoke the function. Instead there are THREE functions,
# and each one's `image_config.command` names a DIFFERENT handler in
# src/app_github_broker.py, each of which binds its lane at definition time:
#
#   ...-github-broker-grant   -> src.app_github_broker.grant_lambda_handler
#   ...-github-broker-revoke  -> src.app_github_broker.revoke_lambda_handler
#   ...-github-broker-sync    -> src.app_github_broker.sync_lambda_handler
#
# Each has its own execution role, and exactly ONE worker role holds
# lambda:InvokeFunction on it. The grant worker cannot invoke the revoke
# broker -- not because the revoke broker would refuse it, but because AWS
# refuses the Invoke call. tests/terraform/test_github_jit.py pins each of
# those grants by SET EQUALITY across every .tf file.
#
# NO KEY MATERIAL HERE, AND NONE ANYWHERE IN TERRAFORM. Spec section 5: "Do
# not store keys or tokens in Terraform variables/state, logs, queue bodies,
# UI, or request records." What this file holds is an ARN -- a pointer to a
# secret created and populated OUT OF BAND -- and one GetSecretValue grant on
# it. There is deliberately NO Secrets Manager secret resource and no secret
# VERSION resource anywhere in this configuration: an inline secret value in
# HCL is a secret in state, in every plan output, and in every operator's
# terminal scrollback.
#
# Those resource type names, and the argument that would carry the value, are
# described in prose rather than spelled out for the same reason this file's
# header avoids naming the alias and provisioned-concurrency types:
# tests/terraform/test_github_jit.py asserts those literal strings appear in
# NO .tf file, and a comment naming them would fail an absence check whose
# only remedy is deleting the explanation.

# --- The three broker execution roles --------------------------------------

resource "aws_iam_role" "github_broker_grant_exec" {
  name               = "cloud-access-bot-github-broker-grant"
  assume_role_policy = data.aws_iam_policy_document.github_jit_lambda_assume.json
}

resource "aws_iam_role" "github_broker_revoke_exec" {
  name               = "cloud-access-bot-github-broker-revoke"
  assume_role_policy = data.aws_iam_policy_document.github_jit_lambda_assume.json
}

resource "aws_iam_role" "github_broker_sync_exec" {
  name               = "cloud-access-bot-github-broker-sync"
  assume_role_policy = data.aws_iam_policy_document.github_jit_lambda_assume.json
}

resource "aws_iam_role_policy_attachment" "github_broker_grant_logs" {
  role       = aws_iam_role.github_broker_grant_exec.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy_attachment" "github_broker_revoke_logs" {
  role       = aws_iam_role.github_broker_revoke_exec.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy_attachment" "github_broker_sync_logs" {
  role       = aws_iam_role.github_broker_sync_exec.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# --- Data-plane policies: each lane reads exactly what it validates --------

# THE GRANT LANE reads the most, because it validates the most: the intent
# snapshot, both cancellation channels, the live authorization row (generation
# and durable grant_deadline), and the operation row's state. Read-only on
# every one of them -- a broker that could WRITE the authority table could
# author the authorization it then honours.
resource "aws_iam_role_policy" "github_broker_grant_exec" {
  name = "github-broker-grant-data"
  role = aws_iam_role.github_broker_grant_exec.id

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
        Action   = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [aws_dynamodb_table.github_authority.arn]
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [aws_dynamodb_table.github_entitlements.arn]
      },
      {
        # The protected installation document (authority.resolve_installation).
        # READ-ONLY: a process that could WRITE it could redirect every future
        # token at an installation it controls.
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [aws_dynamodb_table.policy_authority.arn]
      },
      {
        # THE APP SIGNING KEY. GetSecretValue on ONE secret ARN, and no
        # secretsmanager:* anywhere. No Put/Update/Delete: the broker reads
        # the key, it never rotates it -- rotation is an operator action
        # against the secret directly, which is why the rotation window lives
        # in the secret's own payload rather than in any AWS-side schedule
        # this role could touch.
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = [var.github_app_private_key_secret_arn]
      },
    ]
  })
}

# THE REVOKE LANE IS GRANTED NOTHING ON THE AUTHORITY TABLE, and that is a
# deliberate tightening rather than an oversight.
#
# Its entire authority is the DURABLE OPERATION ROW being REVOCATION_PENDING
# (the brief: "the revoke lane derives cleanup authority from durable pending
# cleanup, not from an expired grant-create envelope"), and its token scope
# comes from that row's own entitlement_key -- which the authority lifecycle
# wrote from immutable IDs. So it reads the entitlement table and the
# installation document, and nothing else. It deliberately does NOT check
# cancellation or grant_deadline: a revocation happens BECAUSE a grant is
# over, so the deadline is past by definition and the intent is very often
# cancelled. Applying the grant lane's checks would make cleanup impossible
# exactly when it is due.
#
# Withholding the authority-table grant means a compromised revoke broker
# cannot even READ what was authorized for whom -- one less thing a stolen
# credential discloses.
resource "aws_iam_role_policy" "github_broker_revoke_exec" {
  name = "github-broker-revoke-data"
  role = aws_iam_role.github_broker_revoke_exec.id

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
        Action   = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [aws_dynamodb_table.github_entitlements.arn]
      },
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [aws_dynamodb_table.policy_authority.arn]
      },
      {
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = [var.github_app_private_key_secret_arn]
      },
    ]
  })
}

# THE SYNC LANE reads the LEAST: no entitlement, no authority, no operation.
# It refreshes the catalog rather than acting on one entitlement, so there is
# no per-operation state to bind it to -- its narrowing is its PERMISSIONS,
# which are read-only (spec section 5: "Sync receives read-only tokens"), and
# that is enforced in src/github_jit/broker.py's LANE_PERMISSIONS and
# asserted by tests/github_jit/test_broker.py.
resource "aws_iam_role_policy" "github_broker_sync_exec" {
  name = "github-broker-sync-data"
  role = aws_iam_role.github_broker_sync_exec.id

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
        Action   = ["dynamodb:GetItem", "dynamodb:Query"]
        Resource = [aws_dynamodb_table.policy_authority.arn]
      },
      {
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = [var.github_app_private_key_secret_arn]
      },
    ]
  })
}

# --- ONE worker may invoke ONE broker: the lane boundary in IAM ------------
#
# THE ARNs ARE CONSTRUCTED, NOT REFERENCED, and it is not laziness: the
# broker functions are count-gated on var.flag_github_jit_workers_enabled, so
# aws_lambda_function.github_broker_grant[0].arn is an invalid reference when
# the flag is false -- and these grants must exist either way, so that
# flipping the flag does not also have to widen IAM in the same apply. This is
# the pattern trusted_authority.tf already uses for the revoke function's
# alias ARN, for the same reason.
#
# No Qualifier is used, so no alias is created or referenced anywhere here --
# the main function's pinned `live` alias is untouched (see this file's
# header).

resource "aws_iam_role_policy" "github_grant_worker_broker_invoke" {
  name = "github-grant-worker-broker-invoke"
  role = aws_iam_role.github_grant_worker_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["lambda:InvokeFunction"]
      # THE GRANT BROKER ONLY. Not a prefix, not a wildcard: a
      # `...-github-broker-*` Resource would hand the grant worker the revoke
      # and sync lanes too, which is precisely the lane separation this task
      # exists to build.
      Resource = ["arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.project_name}-github-broker-grant"]
    }]
  })
}

resource "aws_iam_role_policy" "github_revoke_worker_broker_invoke" {
  name = "github-revoke-worker-broker-invoke"
  role = aws_iam_role.github_revoke_worker_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["lambda:InvokeFunction"]
      Resource = ["arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.project_name}-github-broker-revoke"]
    }]
  })
}

resource "aws_iam_role_policy" "github_sync_broker_invoke" {
  name = "github-sync-broker-invoke"
  role = aws_iam_role.github_sync_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["lambda:InvokeFunction"]
      Resource = ["arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.project_name}-github-broker-sync"]
    }]
  })
}

# --- The three functions ---------------------------------------------------
#
# RESERVED CONCURRENCY IS PER FUNCTION, WHICH IS THE POINT. Spec section 3:
# "Reconciliation and credential issuance must remain available during grant
# overload; reserve a revocation budget in shared GitHub API/token issuance
# capacity." A single broker function with 15 slots would let a grant flood
# consume all of them and starve cleanup. Three functions means the revoke
# lane's slots are ITS OWN and cannot be taken -- AWS reserves them for that
# function specifically.
#
# The revoke reservation is deliberately >= the grant one: cleanup is the
# work that must never queue behind new access.
#
# NO resource-based invoke policy and NO function URL for any of them
# (design section 8 requires proving "no public worker endpoint"), so the
# ONLY way to invoke a broker is an identity-based grant above, each naming
# exactly one function.
#
# The two resource TYPE names are deliberately described in prose rather than
# spelled out, exactly as this file's header does for the alias and
# provisioned-concurrency types: tests/terraform/test_github_jit.py and
# tests/terraform/test_grant_worker_terraform.py assert those literal strings
# appear NOWHERE in this file, and a comment naming them would be a mention
# that fails an absence check whose only remedy is deleting the explanation.
# (That is the same trap test_no_github_table_configures_a_ttl_at_all names.)

resource "aws_lambda_function" "github_broker_grant" {
  # TASK 24. TWO CONDITIONS, AND THE SECOND IS THE GRANT KILL SWITCH.
  # var.flag_github_jit_grant_enabled gates the GRANT lane alone: the revoke
  # worker, the revoke broker, the reconciliation sweep, both revoke queues,
  # the expiry and reconciliation schedules, and every alarm watching one of
  # THOSE resources, read NEITHER intake flag. (An alarm watching a
  # GRANT-gated function is a different matter: it must read this flag too,
  # exactly like the function it watches -- see github_broker_grant_errors
  # and github_grant_worker_errors below.) Turning granting off stops NEW
  # access and leaves every outstanding lease on its way out -- design section 8's rollback, which
  # "disables new GitHub requests/grants while keeping credentials, queues,
  # schedules, authority records, and revocation workers operational until all
  # managed access is verified cleaned up".
  count = var.flag_github_jit_workers_enabled && var.flag_github_jit_grant_enabled ? 1 : 0

  function_name = "${var.project_name}-github-broker-grant"
  role          = aws_iam_role.github_broker_grant_exec.arn
  package_type  = "Image"
  image_uri     = "${aws_ecr_repository.app.repository_url}@${coalesce(var.github_jit_image_digest, var.image_digest)}"
  timeout       = 30
  memory_size   = 256

  reserved_concurrent_executions = 10

  image_config {
    # THIS LINE IS THE LANE. Changing it would change what this function is,
    # and tests/terraform/test_github_jit.py pins each function's command to
    # the matching handler name derived from src/app_github_broker.py.
    command = ["src.app_github_broker.grant_lambda_handler"]
  }

  environment {
    variables = {
      # THE ARN ONLY. The key itself is never here, never in a variable's
      # default, and never in state.
      GITHUB_APP_PRIVATE_KEY_SECRET_ARN = var.github_app_private_key_secret_arn
      # Not a secret: an App id is public metadata on the App's page.
      GITHUB_APP_ID          = var.github_app_id
      POLICY_AUTHORITY_TABLE = aws_dynamodb_table.policy_authority.name
      KILL_SWITCHES_TABLE    = aws_dynamodb_table.kill_switches.name
    }
  }

  lifecycle {
    # TASK 24: count = 0 today (the grant flag is off), so this is harmless
    # now and correct at creation -- CreatedAt/CreatedBy are applied
    # out-of-band and are not managed here, same reasoning as
    # github_grant_worker above. NOT extended to image_uri (digest-pinned).
    ignore_changes = [tags, tags_all]
  }
}

resource "aws_lambda_function" "github_broker_revoke" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  function_name = "${var.project_name}-github-broker-revoke"
  role          = aws_iam_role.github_broker_revoke_exec.arn
  package_type  = "Image"
  image_uri     = "${aws_ecr_repository.app.repository_url}@${coalesce(var.github_jit_image_digest, var.image_digest)}"
  timeout       = 30
  memory_size   = 256

  # >= the grant lane's, and reserved INDEPENDENTLY of it. Cleanup must never
  # queue behind new access -- spec section 3.
  reserved_concurrent_executions = 10

  image_config {
    command = ["src.app_github_broker.revoke_lambda_handler"]
  }

  environment {
    variables = {
      GITHUB_APP_PRIVATE_KEY_SECRET_ARN = var.github_app_private_key_secret_arn
      GITHUB_APP_ID                     = var.github_app_id
      POLICY_AUTHORITY_TABLE            = aws_dynamodb_table.policy_authority.name
      KILL_SWITCHES_TABLE               = aws_dynamodb_table.kill_switches.name
    }
  }

}

resource "aws_lambda_function" "github_broker_sync" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  function_name = "${var.project_name}-github-broker-sync"
  role          = aws_iam_role.github_broker_sync_exec.arn
  package_type  = "Image"
  image_uri     = "${aws_ecr_repository.app.repository_url}@${coalesce(var.github_jit_image_digest, var.image_digest)}"
  timeout       = 30
  memory_size   = 256

  # The smallest reservation: sync runs on a five-minute schedule, so it needs
  # one slot at a time, and giving it more would take account concurrency from
  # the two lanes that serve user-facing and cleanup work.
  reserved_concurrent_executions = 2

  image_config {
    command = ["src.app_github_broker.sync_lambda_handler"]
  }

  environment {
    variables = {
      GITHUB_APP_PRIVATE_KEY_SECRET_ARN = var.github_app_private_key_secret_arn
      GITHUB_APP_ID                     = var.github_app_id
      POLICY_AUTHORITY_TABLE            = aws_dynamodb_table.policy_authority.name
      KILL_SWITCHES_TABLE               = aws_dynamodb_table.kill_switches.name
    }
  }

}

# --- THE SCHEDULED SYNC (Task 14) ------------------------------------------
#
# Refreshes the two snapshots the picker reads -- the repository catalog and
# the verified SAML identity set -- every five minutes. Read-only against
# GitHub, and it never sees the App private key: it asks the sync broker for a
# read-only installation token, which is the entire reason the broker exists.
#
# The invoke grant it needs ALREADY EXISTS above as
# aws_iam_role_policy.github_sync_broker_invoke, and is pinned by set equality
# in test_exactly_one_worker_role_may_invoke_each_broker_lane. Nothing is added
# here for it.

resource "aws_lambda_function" "github_sync" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  function_name = "${var.project_name}-github-sync"
  role          = aws_iam_role.github_sync_exec.arn
  package_type  = "Image"
  image_uri     = "${aws_ecr_repository.app.repository_url}@${coalesce(var.github_jit_image_digest, var.image_digest)}"

  # BOUNDED ON BOTH SIDES, and the bounds are asserted from Python rather than
  # chosen here. Lower: GitHubApiClient anchors monotonic() +
  # worker_timeout_seconds at construction, so a Lambda timeout below that
  # would kill the function mid-enumeration while the client still believed it
  # had budget. Upper: with reserved_concurrent_executions = 1, a run that
  # outlived the 5-minute interval would have its next scheduled trigger
  # throttled away silently, so the timeout must stay strictly under it.
  timeout     = 240
  memory_size = 512

  # ONE scheduled run at a time. Overlapping syncs would race on the pointer
  # -- which the conditional flip would reject rather than corrupt, but the
  # losing run's staged generation is wasted work either way.
  reserved_concurrent_executions = 1

  image_config {
    command = ["src.app_github_sync.lambda_handler"]
  }

  environment {
    variables = {
      # The catalog table this function publishes both snapshots into. Unset,
      # get_table_name silently falls back to src/config.py's TABLE_DEFAULTS
      # rather than raising -- which in a non-default deployment addresses a
      # table that does not exist and surfaces as an empty picker, so the env
      # pin derives this from the get_table_name call, not just os.environ.
      GITHUB_CATALOG_TABLE = aws_dynamodb_table.github_catalog.name
      # The protected installation document, for the organization cross-check.
      POLICY_AUTHORITY_TABLE = aws_dynamodb_table.policy_authority.name
      # THE CONFIGURED SCOPE -- the one input the caller does not control.
      GITHUB_ORGANIZATION_ID           = var.github_organization_id
      GITHUB_ORGANIZATION_LOGIN        = var.github_organization_login
      GITHUB_SYNC_BROKER_FUNCTION_NAME = "${var.project_name}-github-broker-sync"
      # DELIBERATELY ABSENT: GITHUB_APP_ID and
      # GITHUB_APP_PRIVATE_KEY_SECRET_ARN. This function receives a token from
      # the broker and must never hold the App credential itself.
      KILL_SWITCHES_TABLE = aws_dynamodb_table.kill_switches.name
      # TASK 4a. The public request-UI projection table: Task 3's
      # _project_github_accounts (src/app_github_sync.py) republishes
      # writable repositories into it via replace_provider_accounts. Unset,
      # get_table_name("accounts") falls back to TABLE_DEFAULTS the same way
      # GITHUB_CATALOG_TABLE's comment above describes -- silently addressing
      # the wrong table rather than raising.
      ACCOUNTS_TABLE = aws_dynamodb_table.accounts.name
    }
  }

}

# The organization cross-check needs the installation document to check
# against. READ-ONLY, mirroring github_broker_sync_exec: a sync process that
# could WRITE github_installation could redirect every future grant at an
# installation it controls.
#
# A SEPARATE resource rather than a second statement on github_sync_exec, so
# the catalog grant and the authority-table read stay independently readable
# and independently revocable. The cost is that _policy_block("github_sync_exec")
# no longer observes everything this role holds on DynamoDB -- so the write-set
# pin does NOT use it: test_the_sync_role_writes_ONLY_the_catalog_table collects
# across EVERY policy attached to the role, in every file, via _roles_holding.
# That cross-policy form is what makes splitting the grants safe.
resource "aws_iam_role_policy" "github_sync_installation_read" {
  name = "github-sync-installation-read"
  role = aws_iam_role.github_sync_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem"]
        Resource = [aws_dynamodb_table.policy_authority.arn]
      },
    ]
  })
}

# A DEDICATED invocation role, not iam.tf's scheduler_role. Reusing that one
# would mean adding the sync function's ARN to a statement in a neighbouring
# file -- putting a github_jit grant outside github_jit.tf, which is the thing
# this file's header and test_no_file_outside_github_jit_tf_references_a_github_table
# exist to prevent.
#
# This role appears in test_each_github_lambda_has_its_own_execution_role's set
# with an explicit note: it is an EventBridge INVOCATION role, not a Lambda
# EXECUTION role, and that test asserts the distinction rather than trusting
# the comment.
resource "aws_iam_role" "github_sync_scheduler" {
  name = "${var.project_name}-github-sync-scheduler"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "scheduler.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "github_sync_scheduler_invoke" {
  name = "github-sync-scheduler-invoke"
  role = aws_iam_role.github_sync_scheduler.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["lambda:InvokeFunction"]
      # CONSTRUCTED, not referenced, for the same reason the broker invokes
      # above are: aws_lambda_function.github_sync[0].arn is an invalid
      # reference when the gate flag is false, and count-gating a role policy
      # would be off-pattern. Because nothing in Terraform then connects this
      # string to the real function, test_the_scheduler_invoke_target_matches_
      # the_real_sync_function is the companion pin that closes the gap.
      Resource = ["arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.project_name}-github-sync"]
    }]
  })
}

# Five minutes, matching scheduler.tf's cron form. The interval is not a free
# choice: src/github_jit/config.py's catalog_sync_interval_seconds (300) is
# validated against picker_cache_max_age_seconds (600), so the picker's
# staleness bound is two sync cycles. The pin derives the expression from that
# field rather than hardcoding 5.
#
# flexible_time_window OFF: a flexible window would let a five-minute sync
# drift, and bounded freshness is the entire purpose of CatalogSnapshot.is_stale.
resource "aws_scheduler_schedule" "github_catalog_sync" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  name       = "${var.project_name}-github-catalog-sync"
  group_name = aws_scheduler_schedule_group.main.name

  schedule_expression          = "cron(*/5 * * * ? *)"
  schedule_expression_timezone = "UTC"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_function.github_sync[0].arn
    role_arn = aws_iam_role.github_sync_scheduler.arn
    # EMPTY. Every scope value is read from configuration and durable state;
    # an input carrying an organization would be exactly the caller-supplied
    # scope the design refuses.
    input = jsonencode({})
  }
}

# ---------------------------------------------------------------------------
# TASK 24. THE AUTHORITY LAMBDA -- attached at last.
# ---------------------------------------------------------------------------
#
# ``github_authority_exec`` has been an IAM role with NO FUNCTION ATTACHED
# since Task 9. Tasks 9, 10, 17 and 20 each recorded that as this task's job,
# and ``src/app_github_authority.py``'s own docstring says so in its first
# paragraph. Until now the execution half of the authority -- the only code
# that may claim an intent and mint a signed authorization -- had nowhere to
# run.
#
# WHY THE AUTHORITY IS SPLIT ACROSS TWO PROCESSES, restated here because it is
# the non-obvious part and the reason this function is small:
#
#   * The APPROVAL half runs on the trusted boundary (trusted_authority.tf).
#     It has to: the decision commit is ONE DynamoDB transaction spanning the
#     replay-claim table and the authority table, and a transaction cannot
#     span two principals. Task 8 granted the boundary Get+Put here for
#     exactly that.
#   * The EXECUTION half runs HERE, because claiming an intent needs
#     ``UpdateItem`` on the authority table -- an action the boundary
#     deliberately does not hold.
#
# Do not "tidy" that into one process without re-deriving both constraints.
#
# GATED BY THE MASTER SWITCH ONLY, and NOT by var.flag_github_jit_accept_requests.
# This function authorizes work that was ALREADY accepted and approved.
# Stopping it with an intake kill switch would leave approved intents that can
# neither execute nor expire -- which is the stranding the three-flag
# separation exists to prevent. Pinned by
# tests/terraform/test_github_jit_deploy.py.
#
# NO resource-based policy and NO function URL: design section 8 requires
# proving there is no public worker endpoint, and this is the function that
# signs. It is reached by an ASYNC invoke from the boundary (F,
# app_identity_boundary.py's handle_github_jit_followup) and from the
# reconciliation sweep only -- never a synchronous one, and by nothing else.
resource "aws_lambda_function" "github_authority" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  function_name = "${var.project_name}-github-authority"
  role          = aws_iam_role.github_authority_exec.arn
  package_type  = "Image"
  image_uri     = "${aws_ecr_repository.app.repository_url}@${coalesce(var.github_jit_image_digest, var.image_digest)}"

  # SHORT ON PURPOSE. This function performs no GitHub call: it reads
  # protected state, re-evaluates policy, claims the intent in one
  # transaction, signs, and (Task 20) SENDS the envelope to the grant queue
  # -- ONE outbound SQS call, never a round-trip; it does not wait for the
  # worker. Its own execution TTL for the envelope it mints is 120 seconds
  # (GitHubJitConfig), so a function that ran materially longer than that
  # would be minting authorizations already close to expiry by the time a
  # worker received them.
  timeout     = 30
  memory_size = 512

  # ONE AUTHORIZATION AT A TIME IS NOT REQUIRED -- unlike the sync and
  # reconciliation functions, concurrent authorizations of DIFFERENT intents
  # are independent, and two authorizations of the SAME intent are fenced by
  # the claim transaction's condition rather than by serialisation.
  #
  # The reservation exists for the other reason: this lane's capacity must be
  # ITS OWN. An authorization that cannot run is a request that appears
  # approved and never executes, so a flood of grants must not be able to
  # consume the account concurrency this function needs.
  reserved_concurrent_executions = 5

  image_config {
    command = ["src.app_github_authority.lambda_handler"]
  }

  environment {
    variables = merge({
      # PLAN 4 TASK 10 / TASK 19a: the rollout flags this function's own
      # `count` gates, projected as FLAG_* (spec 4.4).
      #
      # FLAG_GITHUB_JIT_WORKERS_ENABLED is TAUTOLOGICALLY "true" here -- the
      # function only exists when its own gate is on.
      #
      # FLAG_GITHUB_JIT_GRANT_ENABLED is NOT tautological (spec 6.3 I5): the
      # authority keeps signing with granting off (turning granting off
      # stops NEW access without stopping the authorization that already-
      # approved intents need to execute -- see the count-gate comment
      # above), and this function's OWN HANDLER reads the value at runtime
      # to decide whether to mint new authorizations (Task 19b), rather than
      # merely projecting it for the readiness action's uniformity. (This
      # module also gives the handler its `followup_nudge` import, which is
      # a SEPARATE reason it needs SLACK_GATEWAY_FUNCTION_NAME below -- the
      # nudge module itself never reads a flag.)
      #
      # Both projected anyway so the readiness action and
      # tests/terraform/test_flag_contracts.py see every rollout flag
      # uniformly, with no terraform-only exemption attribute to keep in
      # sync (Decision 3).
      FLAG_GITHUB_JIT_WORKERS_ENABLED = tostring(var.flag_github_jit_workers_enabled)
      FLAG_GITHUB_JIT_GRANT_ENABLED   = tostring(var.flag_github_jit_grant_enabled)

      # THE PROTECTED TABLES. Every one of these is resolved through
      # src/config.py's get_table_name, which FALLS BACK to TABLE_DEFAULTS
      # rather than raising when unset -- so in a non-default deployment a
      # missing variable addresses a table that does not exist and the
      # authority refuses every request with "unknown intent". An
      # authorization outage that reads as a data problem. The env pin derives
      # this set from the handler's import closure for exactly that reason.
      GITHUB_AUTHORITY_TABLE       = aws_dynamodb_table.github_authority.name
      GITHUB_AUTHORITY_AUDIT_TABLE = aws_dynamodb_table.github_authority_audit.name
      POLICY_AUTHORITY_TABLE       = aws_dynamodb_table.policy_authority.name
      # TASK 19a/19b: gate 2's read, which the authority's own handler makes
      # (Task 19b) through `get_table_name("github_entitlements")`. Added
      # now so 19b's import does not regress this environment contract; the
      # role already holds GetItem/Query here (Task 15's baseline-import
      # statement, above).
      GITHUB_ENTITLEMENTS_TABLE = aws_dynamodb_table.github_entitlements.name

      # TASK 20: THE GRANT QUEUE. `lambda_handler` reads this with a
      # subscript, not `.get()`: a missing URL must fail the send loudly
      # (and, via `_dispatch`'s exception wrapper, push the row out and
      # re-raise) rather than resolve to None and surface as a confusing
      # botocore validation error three frames away. CONSTRUCTED, following
      # `github_revoke_queue_url`'s own precedent -- see that local's
      # comment above.
      GITHUB_GRANT_QUEUE_URL = local.github_grant_queue_url

      # THE SIGNING KEY. `_signer()` reads this with a subscript, not
      # `.get()`: a missing key id must fail at the first authorization rather
      # than resolve to None and surface as a KMS error three frames away.
      # This role holds the only kms:Sign grant on this key anywhere.
      GITHUB_AUTHORIZATION_KEY_ID = aws_kms_key.github_authorization.key_id

      # THE POLICY INPUTS. load_policy_inputs reads the ordered ruleset, the
      # workflow rows, the auto_approve toggle, the AWS reference account and
      # the requester's SCIM user/groups -- through src/core/*_store.py, which
      # delegate to named functions in src/services/dynamo.py. The read
      # grants for all of them are on this role's policy above, read-only.
      ROLE_POLICIES_TABLE = aws_dynamodb_table.role_policies.name
      WORKFLOWS_TABLE     = aws_dynamodb_table.workflows.name
      ACCOUNTS_TABLE      = aws_dynamodb_table.accounts.name
      CONFIG_TABLE        = aws_dynamodb_table.config.name
      SCIM_USERS_TABLE    = aws_dynamodb_table.scim_users.name
      SCIM_GROUPS_TABLE   = aws_dynamodb_table.scim_groups.name

      # TASK 19a: `src/github_jit/followup_nudge.py` is a lean, shared
      # module inside this handler's own import closure -- it fires an
      # async re-drive of F (the boundary's `handle_github_jit_followup`)
      # on the boundary's `live` alias, the SAME qualifier
      # src/services/slack_client.py hard-codes for operator alerts and the
      # same one Task 18d granted the boundary for its own self-invoke. The
      # NAME of the gateway is not a credential -- the boundary holds the
      # bot token, not this function.
      SLACK_GATEWAY_FUNCTION_NAME = aws_lambda_function.slack_boundary.function_name

      # DELIBERATELY ABSENT, and pinned absent: the App id, the App private
      # key secret ARN and every broker function name. This function SIGNS an
      # authorization; it never reaches GitHub and never mints a token. It
      # holds no grant on the App secret and no invoke grant on any broker,
      # and adding a variable here would be the first step toward changing
      # that.
      KILL_SWITCHES_TABLE = aws_dynamodb_table.kill_switches.name
      }, var.risk_approvals == null ? {} : {
      RISK_APPROVALS = jsonencode(var.risk_approvals)
    })
  }
}

# ---------------------------------------------------------------------------
# TASK 17. THE GRANT WORKER -- the only function in this feature that causes a
# GitHub write.
# ---------------------------------------------------------------------------
#
# Gated behind var.flag_github_jit_workers_enabled like every other execution
# resource here. Its role, its broker-invoke grant and its scheduler/PassRole
# permissions already existed (Tasks 13 and 16); this block is what finally
# mounts the code on them.
#
# NO resource-based policy and NO function URL: the queue is the only way in,
# and the event source mapping below is what reaches it.
resource "aws_lambda_function" "github_grant_worker" {
  # TASK 24. TWO CONDITIONS, AND THE SECOND IS THE GRANT KILL SWITCH.
  # var.flag_github_jit_grant_enabled gates the GRANT lane alone: the revoke
  # worker, the revoke broker, the reconciliation sweep, both revoke queues,
  # the expiry and reconciliation schedules, and every alarm watching one of
  # THOSE resources, read NEITHER intake flag. (An alarm watching a
  # GRANT-gated function is a different matter: it must read this flag too,
  # exactly like the function it watches -- see github_broker_grant_errors
  # and github_grant_worker_errors below.) Turning granting off stops NEW
  # access and leaves every outstanding lease on its way out -- design section 8's rollback, which
  # "disables new GitHub requests/grants while keeping credentials, queues,
  # schedules, authority records, and revocation workers operational until all
  # managed access is verified cleaned up".
  count = var.flag_github_jit_workers_enabled && var.flag_github_jit_grant_enabled ? 1 : 0

  function_name = "${var.project_name}-github-grant-worker"
  role          = aws_iam_role.github_grant_worker_exec.arn
  package_type  = "Image"
  image_uri     = "${aws_ecr_repository.app.repository_url}@${coalesce(var.github_jit_image_digest, var.image_digest)}"

  # BOUNDED BY THE QUEUE, NOT CHOSEN. GitHubApiClient anchors
  # monotonic() + worker_timeout_seconds (30) at construction, so a Lambda
  # timeout below that would kill the function while the client still believed
  # it had budget -- and an invocation killed mid-PUT is precisely the
  # unknown-mutation case Task 19 has to quarantine. The upper bound is the
  # grant queue's visibility timeout (240): AWS's guidance for an SQS-triggered
  # Lambda is a visibility timeout of at least six times the function timeout,
  # and 6 x 40 = 240 meets it exactly. Raising this REQUIRES raising the
  # queue's visibility timeout with it -- the pin in
  # tests/terraform/test_github_jit.py derives that relationship from this
  # declared value rather than restating either number.
  timeout     = 40
  memory_size = 512

  # Reserved INDEPENDENTLY of the revoke worker's, so a flood of grants can
  # never starve cleanup (spec section 3).
  reserved_concurrent_executions = 10

  image_config {
    command = ["src.app_github_grant.lambda_handler"]
  }

  environment {
    variables = {
      # PLAN 4 TASK 10: the rollout flags this function's own `count` gates,
      # projected as FLAG_* (spec 4.4). TAUTOLOGICALLY "true" here -- the
      # function only exists when its gate is on. FLAG_GITHUB_JIT_GRANT_ENABLED
      # is ALSO read at runtime: the handler calls
      # is_enabled("github_jit.grant_enabled") before execute_grant, so a
      # `make kill` stops a token already queued. Both are projected so the
      # readiness action and tests/terraform/test_flag_contracts.py see every
      # rollout flag uniformly, with no terraform-only exemption attribute to
      # keep in sync (Decision 3).
      FLAG_GITHUB_JIT_WORKERS_ENABLED = tostring(var.flag_github_jit_workers_enabled)
      FLAG_GITHUB_JIT_GRANT_ENABLED   = tostring(var.flag_github_jit_grant_enabled)

      # The four protected tables this worker reads and writes. Unset,
      # get_table_name silently falls back to src/config.py's TABLE_DEFAULTS
      # rather than raising, which in a non-default deployment addresses a
      # table that does not exist -- so the env pin derives these from the
      # get_table_name calls, not just from os.environ reads.
      GITHUB_AUTHORITY_TABLE       = aws_dynamodb_table.github_authority.name
      GITHUB_AUTHORITY_AUDIT_TABLE = aws_dynamodb_table.github_authority_audit.name
      GITHUB_ENTITLEMENTS_TABLE    = aws_dynamodb_table.github_entitlements.name
      # Read for the repository-name and corporate-identity LOOKUP KEYS only.
      # The create-time evidence is the live provider call, and the fresh
      # answer is bound back to the intent's immutable ids -- so a stale row
      # cannot authorize anything.
      GITHUB_CATALOG_TABLE = aws_dynamodb_table.github_catalog.name
      # THE PINNED VERIFY KEY. This worker holds kms:Verify and never
      # kms:Sign, so it can check an envelope the authority minted and cannot
      # mint one.
      GITHUB_AUTHORIZATION_KEY_ID = aws_kms_key.github_authorization.key_id
      # THE CONFIGURED SCOPE -- the one input no caller controls.
      GITHUB_ORGANIZATION_LOGIN         = var.github_organization_login
      GITHUB_GRANT_BROKER_FUNCTION_NAME = "${var.project_name}-github-broker-grant"
      # The expiry one-shot's target and the role it is passed with. Task 16
      # requires both to come from the environment rather than being derived
      # in code, and the PassRole grant carries an iam:PassedToService
      # condition naming the scheduler.
      GITHUB_REVOKE_QUEUE_ARN          = aws_sqs_queue.github_revoke[0].arn
      SCHEDULE_GROUP                   = var.project_name
      GITHUB_EXPIRY_SCHEDULER_ROLE_ARN = aws_iam_role.github_expiry_scheduler.arn
      # DELIBERATELY ABSENT: GITHUB_APP_ID and
      # GITHUB_APP_PRIVATE_KEY_SECRET_ARN. This worker receives a scoped token
      # from the broker over a synchronous invoke and can never mint one
      # itself -- it holds no grant on the App secret, and adding either
      # variable here would be the first step toward changing that.
      KILL_SWITCHES_TABLE = aws_dynamodb_table.kill_switches.name
      # TASK 21: THE FOLLOW-UP NUDGE (src/github_jit/followup_nudge.py). This
      # worker imports the module (PF13 call style), which pulls the
      # boundary's function-name variable into its transitive env-var
      # closure -- genuinely read, not a widened pin: after execute_grant
      # returns, the worker fires an async re-drive of F on the boundary's
      # `live` alias so a Slack/gateway re-render follows the grant without
      # the requester waiting on the reconciliation sweep. The NAME is not a
      # credential -- the boundary Lambda holds the bot token, never this
      # worker.
      SLACK_GATEWAY_FUNCTION_NAME = aws_lambda_function.slack_boundary.function_name
    }
  }

  lifecycle {
    # TASK 24: count = 0 today (the grant flag is off), so this is harmless
    # now and correct at creation -- CreatedAt/CreatedBy are applied
    # out-of-band and are not managed here (the same reasoning every other
    # NEW Lambda in this configuration carries, e.g. deploy_hook.tf). NOT
    # extended to image_uri: this function is digest-pinned, and ignoring
    # that attribute would be decorative (see
    # test_the_github_functions_ignore_image_changes_no_more).
    ignore_changes = [tags, tags_all]
  }
}

# THE ONLY WAY IN. ReportBatchItemFailures is the response contract the handler
# implements: a delivery whose GitHub outcome is UNKNOWN is NOT reported as a
# failure, because redriving it would re-attempt a mutation that may already
# have applied.
#
# batch_size 1: one delivery per invocation, so a single slow or ambiguous
# grant cannot consume the visibility window of nine others batched beside it.
resource "aws_lambda_event_source_mapping" "github_grant_worker" {
  # TASK 24. TWO CONDITIONS, AND THE SECOND IS THE GRANT KILL SWITCH.
  # var.flag_github_jit_grant_enabled gates the GRANT lane alone: the revoke
  # worker, the revoke broker, the reconciliation sweep, both revoke queues,
  # the expiry and reconciliation schedules, and every alarm watching one of
  # THOSE resources, read NEITHER intake flag. (An alarm watching a
  # GRANT-gated function is a different matter: it must read this flag too,
  # exactly like the function it watches -- see github_broker_grant_errors
  # and github_grant_worker_errors below.) Turning granting off stops NEW
  # access and leaves every outstanding lease on its way out -- design section 8's rollback, which
  # "disables new GitHub requests/grants while keeping credentials, queues,
  # schedules, authority records, and revocation workers operational until all
  # managed access is verified cleaned up".
  count = var.flag_github_jit_workers_enabled && var.flag_github_jit_grant_enabled ? 1 : 0

  event_source_arn = aws_sqs_queue.github_grant[0].arn
  function_name    = aws_lambda_function.github_grant_worker[0].arn
  batch_size       = 1

  function_response_types = ["ReportBatchItemFailures"]
}

# ---------------------------------------------------------------------------
# TASK 18. THE REVOKE WORKER -- the function that takes access away.
# ---------------------------------------------------------------------------
#
# Its role, its broker-invoke grant and (as of this task) its SQS consume
# grant already exist above; this block mounts the code on them.
#
# NO resource-based policy and NO function URL: the queue is the only way in.
#
# WHAT IT DELIBERATELY DOES NOT HOLD:
#   * the App id or private key -- it receives a brokered token;
#   * scheduler:DeleteSchedule -- the expiry one-shot self-cleans when it
#     fires (ActionAfterCompletion = DELETE), and a redundant fire for an
#     already-revoked grant is observed as a replay rather than deleted;
#   * any authority-table WRITE -- cleanup authority is the durable
#     REVOCATION_PENDING row, never a signed envelope.
resource "aws_lambda_function" "github_revoke_worker" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  function_name = "${var.project_name}-github-revoke-worker"
  role          = aws_iam_role.github_revoke_worker_exec.arn
  package_type  = "Image"
  image_uri     = "${aws_ecr_repository.app.repository_url}@${coalesce(var.github_jit_image_digest, var.image_digest)}"

  # BOUNDED BY THE QUEUE, NOT CHOSEN -- the same relationship the grant worker
  # carries, and pinned by a test that reads BOTH numbers from source.
  # GitHubApiClient anchors monotonic() + worker_timeout_seconds (30) at
  # construction, so a Lambda timeout below that would kill the function while
  # the client still believed it had budget -- and an invocation killed
  # mid-DELETE is precisely the unknown-mutation case Task 19 quarantines. The
  # upper bound is the revoke queue's visibility timeout (240): 6 x 40 = 240
  # meets AWS's guidance exactly. Raising this REQUIRES raising the queue's
  # visibility timeout with it.
  timeout     = 40
  memory_size = 512

  # RESERVED INDEPENDENTLY of the grant worker's, and deliberately >= it:
  # cleanup is the thing that must never be starved (spec section 3, "reserve
  # a revocation budget"). A flood of grants cannot consume this pool.
  reserved_concurrent_executions = 10

  image_config {
    command = ["src.app_github_revoke.lambda_handler"]
  }

  environment {
    variables = {
      # The one protected table this worker reads and writes. Unset,
      # get_table_name silently falls back to src/config.py's TABLE_DEFAULTS
      # rather than raising, which in a non-default deployment addresses a
      # table that does not exist -- so the env pin derives this from the
      # get_table_name call, not just from os.environ reads.
      GITHUB_ENTITLEMENTS_TABLE = aws_dynamodb_table.github_entitlements.name
      # THE CONFIGURED SCOPE -- the one input no caller controls.
      GITHUB_ORGANIZATION_LOGIN          = var.github_organization_login
      GITHUB_REVOKE_BROKER_FUNCTION_NAME = "${var.project_name}-github-broker-revoke"
      # DELIBERATELY ABSENT: GITHUB_APP_ID, GITHUB_APP_PRIVATE_KEY_SECRET_ARN
      # and GITHUB_AUTHORIZATION_KEY_ID. This worker receives a scoped token
      # from the broker and verifies no envelope -- its authority is the
      # durable operation row.
      KILL_SWITCHES_TABLE         = aws_dynamodb_table.kill_switches.name
      SLACK_GATEWAY_FUNCTION_NAME = aws_lambda_function.slack_boundary.function_name
      CONFIG_TABLE                = aws_dynamodb_table.config.name
    }
  }

}

# THE ONLY WAY IN. ReportBatchItemFailures is the response contract the
# handler implements: a delivery whose GitHub outcome is UNKNOWN is NOT
# reported as a failure, because redriving it would re-attempt a mutation that
# may already have applied -- and because the operation is already durable as
# REVOCATION_PENDING with its due-index entry, which the sweep owns.
#
# batch_size 1: one delivery per invocation, so a single slow or ambiguous
# revocation cannot consume the visibility window of nine others beside it.
resource "aws_lambda_event_source_mapping" "github_revoke_worker" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  event_source_arn = aws_sqs_queue.github_revoke[0].arn
  function_name    = aws_lambda_function.github_revoke_worker[0].arn
  batch_size       = 1

  function_response_types = ["ReportBatchItemFailures"]
}

# ---------------------------------------------------------------------------
# TASK 24: THE RELIABLE PATH FOR github_config_blocked (spec 8.1).
# ---------------------------------------------------------------------------
#
# src/security/submission_dispatch.py logs the FIXED token
# "github_jit.submission.config_blocked" (with a varying `reason=...`) on
# every CONFIGURATION refusal (spec 3.4 I1) -- the button stays up, the
# requester sees no terminal failure, and Slack's own ephemeral message is
# only a FAST PATH: a crash between logging and posting would otherwise
# leave the condition invisible until an operator went looking. This metric
# filter + alarm is the reliable path the ops-notify docstring for
# github_config_blocked (src/services/ops_notify.py) points at.
#
# ON THE BOUNDARY'S OWN DECLARED LOG GROUP (logs.tf:67,
# aws_cloudwatch_log_group.slack_boundary) -- submission_dispatch runs
# INSIDE the boundary's lambda_handler, not in a separate function, so its
# log lines land in the boundary's group. Referenced directly (no `[0]`)
# and NOT count-gated: the boundary is not gated behind
# flag_github_jit_workers_enabled at all.
#
# THE PATTERN IS THE SUBSTRING "github_jit.submission.config_blocked", not
# one specific `reason=...` value -- CloudWatch Logs' filter-pattern
# substring match makes this cover every reason the module ever logs under
# that prefix (request_policy_unavailable today; duration_catalog_unconfigured,
# duration_catalog_invalid, BaselineMissing and any future I1 refusal
# tomorrow) without a filter update each time a new reason is added.
#
# QUOTED (TASK 24 FIX ROUND 1, OPUS REVIEW I-2): a CloudWatch Logs
# filter-pattern term containing non-alphanumeric characters (the dots
# here) must be double-quoted, or CloudWatch parses it token-by-token on
# word boundaries rather than as one literal substring -- the same
# precedent github_sync_partial_failure's pattern already follows below.
resource "aws_cloudwatch_log_metric_filter" "github_config_blocked" {
  name           = "${var.project_name}-github-config-blocked"
  log_group_name = aws_cloudwatch_log_group.slack_boundary.name
  pattern        = "\"github_jit.submission.config_blocked\""

  metric_transformation {
    name      = "GitHubConfigBlocked"
    namespace = "CloudAccessBot/GitHubJit"
    value     = "1"
    # A 0 on non-matching events keeps the alarm out of INSUFFICIENT_DATA,
    # which on a dashboard is indistinguishable from healthy -- the same
    # reasoning as every other log-metric filter in this file.
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "github_config_blocked" {
  alarm_name          = "${var.project_name}-github-config-blocked"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 300
  statistic           = "Sum"

  metric_name = aws_cloudwatch_log_metric_filter.github_config_blocked.metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.github_config_blocked.metric_transformation[0].namespace

  alarm_description  = "A GitHub JIT request was refused for a CONFIGURATION reason; the button stays up and no requester sees a terminal failure"
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

resource "aws_cloudwatch_log_metric_filter" "github_decision_request_policy_error" {
  name           = "${var.project_name}-github-decision-request-policy-error"
  log_group_name = aws_cloudwatch_log_group.slack_boundary.name
  pattern        = "\"security.decision.request_policy_error\""

  metric_transformation {
    name          = "GitHubDecisionRequestPolicyError"
    namespace     = "CloudAccessBot/GitHubJit"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "github_decision_request_policy_error" {
  alarm_name          = "${var.project_name}-github-decision-request-policy-error"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 300
  statistic           = "Sum"

  metric_name = aws_cloudwatch_log_metric_filter.github_decision_request_policy_error.metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.github_decision_request_policy_error.metric_transformation[0].namespace

  alarm_description  = "A GitHub JIT approve/deny could not be re-checked against policy; the decision is refused but the underlying configuration problem needs an operator"
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

resource "aws_cloudwatch_log_group" "github_authority" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  name              = "/aws/lambda/${var.project_name}-github-authority"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.logs.arn
}

# THE RELIABLE PATH FOR THE CLOSED-ROW DISPATCH CONDITIONS (ruling P5).
#
# src/app_github_authority.py's `_log_dispatch_failed` logs the ONE FIXED
# token "github_jit.authority.dispatch_failed" (with a varying `reason=...`)
# at every site that closes a dispatch attempt without success:
# dispatch_expired, dispatch_exhausted, and the ALERTED grant_refused
# resolutions (baseline_unresolved, entitlement_frozen). Because the fixed
# prefix is the same regardless of `reason`, ONE CloudWatch substring filter
# already covers all three conditions -- no second filter, and no source
# change, is needed (confirmed against the function's own body with `ast` in
# tests/terraform/test_github_jit.py).
resource "aws_cloudwatch_log_metric_filter" "github_dispatch_failed" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  name           = "${var.project_name}-github-dispatch-failed"
  log_group_name = aws_cloudwatch_log_group.github_authority[0].name
  pattern        = "\"github_jit.authority.dispatch_failed\""

  metric_transformation {
    name          = "GitHubDispatchFailed"
    namespace     = "CloudAccessBot/GitHubJit"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "github_dispatch_failed" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  alarm_name          = "${var.project_name}-github-dispatch-failed"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 300
  statistic           = "Sum"

  metric_name = aws_cloudwatch_log_metric_filter.github_dispatch_failed[0].metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.github_dispatch_failed[0].metric_transformation[0].namespace

  alarm_description  = "A GitHub JIT authorization could not be dispatched (expired, exhausted its attempts, or was refused by the entitlement store); the intent is closed and access will not be granted"
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

# THE OPERATOR ALERT FOR A STUCK REVOCATION.
#
# The brief requires a cleanup error to stay revocation-pending WITH AN
# OPERATOR ALERT. A log line nobody watches is not an alert, so the FIXED
# event name src/github_jit/revoke.py emits on every pending path is turned
# into a metric here and alarmed. The event token is asserted against the
# module's own source by test_a_stuck_revocation_raises_an_operator_alarm, so
# renaming it in code fails the suite rather than silently muting this.
#
# This is deliberately NOT the DLQ alarm: a stuck revocation is not a
# dead-lettered message. The delivery is ACKED (redriving would re-attempt a
# mutation that may already have applied), so the DLQ never sees it -- without
# this filter the failure would be invisible until a sweep found it.
# DECLARED, not left to Lambda's auto-creation, for two reasons. The metric
# filter below attaches to it, and a filter on a group that does not exist
# yet fails the APPLY -- the function has never run, so nothing has created
# one. Declaring it also pins a retention period rather than "never expire",
# matching every other group in logs.tf.
#
# NOT imported: this function does not exist live yet, so terraform creates
# both it and this group (the same note logs.tf makes about the api groups).
resource "aws_cloudwatch_log_group" "github_revoke_worker" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  name              = "/aws/lambda/${var.project_name}-github-revoke-worker"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.logs.arn
}

resource "aws_cloudwatch_log_metric_filter" "github_revoke_cleanup_alert" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  name           = "${var.project_name}-github-revoke-cleanup-alert"
  log_group_name = aws_cloudwatch_log_group.github_revoke_worker[0].name
  pattern        = "github_jit.revoke.cleanup_alert"

  metric_transformation {
    name      = "GitHubRevokeCleanupAlert"
    namespace = "CloudAccessBot/GitHubJit"
    value     = "1"
    # Emitting a 0 on non-matching log events is what keeps the alarm out of
    # INSUFFICIENT_DATA, which on a dashboard looks identical to healthy.
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "github_revoke_cleanup_alert" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  alarm_name          = "${var.project_name}-github-revoke-cleanup-alert"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 300
  statistic           = "Sum"

  metric_name = aws_cloudwatch_log_metric_filter.github_revoke_cleanup_alert[0].metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.github_revoke_cleanup_alert[0].metric_transformation[0].namespace

  alarm_description = "A GitHub JIT revocation did not complete; managed access may still be live."
  # ops_email, the human-facing channel -- an unexpired GitHub grant is not a
  # debugging exercise. Same reasoning as the DLQ alarms above.
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  ok_actions         = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

# ---------------------------------------------------------------------------
# TASK 20. THE RECONCILIATION SWEEP -- the independent recovery path.
# ---------------------------------------------------------------------------
#
# Task 19 built the sweep and its IAM and left the MOUNTING to this task (see
# src/app_github_reconcile.py's module docstring, which enumerates exactly the
# environment variables wired below and no others).
#
# WHAT THIS FUNCTION IS FOR: one-shot schedule loss, dead-letter delivery,
# expired operation leases and pending writes are covered by independent
# sweeps (design section 7). Everything it acts on comes from the due-time
# index and configuration -- never from the event payload -- so a caller who
# could reach it still cannot aim it.
#
# IT HOLDS NO BROKER INVOKE, NO INSTALLATION TOKEN AND NO SIGNING KEY. It
# decides from durable state and hands convergence to the revoke lane. Its
# role (github_reconciliation_exec) already carries exactly what it needs, and
# the pins in tests/terraform/test_github_jit.py assert that set is not
# widened by this mounting: the incident/outbox writes this task adds are
# UpdateItem and PutItem on the entitlements table, both already granted.
resource "aws_lambda_function" "github_reconcile" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  function_name = "${var.project_name}-github-reconcile"
  role          = aws_iam_role.github_reconciliation_exec.arn
  package_type  = "Image"
  image_uri     = "${aws_ecr_repository.app.repository_url}@${coalesce(var.github_jit_image_digest, var.image_digest)}"

  # Bounded above by the schedule interval for the same reason the sync
  # function is: with reserved_concurrent_executions = 1, a pass that outlived
  # its interval would have the next trigger throttled away SILENTLY, and a
  # sweep that stops running is invisible precisely when it matters.
  timeout     = 240
  memory_size = 512

  # ONE SWEEP AT A TIME, and this is a correctness bound rather than a cost
  # one. Two concurrent passes both read the same due rows; the hand-off is
  # fenced on the operation generation so the loser is refused rather than
  # duplicated, but the losing pass still burns a revoke-queue message and a
  # generation bump per row. Serialising here is cheaper than reasoning about
  # it, and it matches the sync function's reservation for the same reason.
  #
  # IT IS ALSO THE CLEANUP LANE'S RESERVED CAPACITY. Design section 7 requires
  # a reserved budget for expiry ("suspend new writes when overdue revocations
  # or rate exhaustion threaten cleanup"): this reservation and the revoke
  # worker's are separate from the grant worker's, so a flood of grants cannot
  # starve either of them out of the account's concurrency pool.
  reserved_concurrent_executions = 1

  image_config {
    command = ["src.app_github_reconcile.lambda_handler"]
  }

  environment {
    variables = {
      # EXACTLY THE TWO the handler reads, enumerated in its docstring.
      # GITHUB_ENTITLEMENTS_TABLE is read through get_table_name, which falls
      # back to src/config.py's defaults rather than raising when unset -- so
      # an unset value addresses a table that does not exist and the sweep
      # reports a clean empty pass. GITHUB_REVOKE_QUEUE_URL is REQUIRED and
      # the handler raises without it: an unset queue URL means every hand-off
      # silently vanishes while the counters claim the backlog was handled.
      GITHUB_ENTITLEMENTS_TABLE = aws_dynamodb_table.github_entitlements.name
      # THE LOCAL, not a fourth restatement of this URL. It was declared in
      # this file's locals block and had no consumer until now; the role's
      # SendMessage resource is constructed from the same account/region parts.
      GITHUB_REVOKE_QUEUE_URL     = local.github_revoke_queue_url
      KILL_SWITCHES_TABLE         = aws_dynamodb_table.kill_switches.name
      SLACK_GATEWAY_FUNCTION_NAME = aws_lambda_function.slack_boundary.function_name
      CONFIG_TABLE                = aws_dynamodb_table.config.name
      # TASK 22a. The AUTHORITY table's own PENDING-row sweep
      # (reconcile_pending_work), a second and independent due-time stream
      # from the entitlement-table one above -- read via os.environ directly
      # (a subscript, not get_table_name), because this is not one of
      # src/config.py's defaulted table names and a silent fallback would
      # have this pass read (and act on) nothing.
      GITHUB_AUTHORITY_TABLE = aws_dynamodb_table.github_authority.name
      # THE CONSTRUCTED NAME, matching GITHUB_AUTHORITY_FUNCTION_NAME's other
      # reader (trusted_authority.tf:651) -- the authority Lambda is
      # count-gated (var.flag_github_jit_workers_enabled; the grant flag gates
      # only the grant lane), so
      # `aws_lambda_function.github_authority[0].function_name` would be an
      # invalid reference whenever that gate is off.
      GITHUB_AUTHORITY_FUNCTION_NAME = "${var.project_name}-github-authority"
    }
  }
}

resource "aws_iam_role" "github_reconcile_scheduler" {
  name = "${var.project_name}-github-reconcile-scheduler"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "scheduler.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "github_reconcile_scheduler_invoke" {
  name = "github-reconcile-scheduler-invoke"
  role = aws_iam_role.github_reconcile_scheduler.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["lambda:InvokeFunction"]
      # CONSTRUCTED, not referenced, following every other invoke grant in this
      # file: the function is count-gated, so a direct reference is invalid
      # when the gate flag is false. The companion pin
      # test_the_reconcile_scheduler_invoke_target_matches_the_real_function
      # is what connects this string to the real function.
      Resource = ["arn:aws:lambda:${var.aws_region}:${var.aws_account_id}:function:${var.project_name}-github-reconcile"]
    }]
  })
}

# FIVE MINUTES, the interval design section 7 names as the operational target
# ("verified expiry within five minutes under normal GitHub availability").
#
# flexible_time_window OFF: a flexible window would let the sweep drift, and
# the whole point of the interval is a bounded time-to-detection for a grant
# whose one-shot expiry schedule was lost.
resource "aws_scheduler_schedule" "github_reconcile" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  name       = "${var.project_name}-github-reconcile"
  group_name = aws_scheduler_schedule_group.main.name

  schedule_expression          = "cron(*/5 * * * ? *)"
  schedule_expression_timezone = "UTC"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_function.github_reconcile[0].arn
    role_arn = aws_iam_role.github_reconcile_scheduler.arn
    # EMPTY, and asserted empty. The handler reads nothing from the event; an
    # input carrying an entitlement key or a grant id would be exactly the
    # caller-supplied scope this function is designed to refuse.
    input = jsonencode({})
  }
}

resource "aws_cloudwatch_log_group" "github_reconcile" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  name              = "/aws/lambda/${var.project_name}-github-reconcile"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.logs.arn
}

# THE SWEEP STOPPING IS ITSELF AN INCIDENT, and it is the one failure the
# sweep cannot report on its own behalf. The handler RAISES on infrastructure
# failure rather than swallowing it (a schedule has no redelivery and no DLQ,
# so a silent failure just means recovery quietly stopped working) -- this
# alarm is what that raise is for.
resource "aws_cloudwatch_metric_alarm" "github_reconcile_errors" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  alarm_name          = "${var.project_name}-github-reconcile-errors"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 300
  statistic           = "Sum"

  metric_name = "Errors"
  namespace   = "AWS/Lambda"
  dimensions = {
    FunctionName = "${var.project_name}-github-reconcile"
  }

  alarm_description  = "The GitHub JIT reconciliation sweep is failing; lost expiries and stuck cleanups will not be recovered."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

# THE OPERATOR-FACING ALERT the sweep raises for each incident it opens.
# Keyed on the FIRST delivery only: an ongoing incident is deduplicated, so
# this metric counts NEW incidents rather than the standing backlog. That is
# deliberate -- an alarm that re-fired every five minutes for the same
# unresolved grant is one an operator learns to silence.
resource "aws_cloudwatch_log_metric_filter" "github_reconcile_sweep_alert" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  name           = "${var.project_name}-github-reconcile-sweep-alert"
  log_group_name = aws_cloudwatch_log_group.github_reconcile[0].name
  pattern        = "github_jit.reconcile.sweep_alert"

  metric_transformation {
    name      = "GitHubReconcileSweepAlert"
    namespace = "CloudAccessBot/GitHubJit"
    value     = "1"
    # A 0 on non-matching events keeps the alarm out of INSUFFICIENT_DATA,
    # which on a dashboard is indistinguishable from healthy.
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "github_reconcile_sweep_alert" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  alarm_name          = "${var.project_name}-github-reconcile-sweep-alert"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 300
  statistic           = "Sum"

  metric_name = aws_cloudwatch_log_metric_filter.github_reconcile_sweep_alert[0].metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.github_reconcile_sweep_alert[0].metric_transformation[0].namespace

  alarm_description  = "The GitHub JIT sweep found overdue or unresolvable cleanup; managed access may still be live."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  ok_actions         = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}


resource "aws_cloudwatch_log_metric_filter" "github_grant_blocked_by_stale_operation" {
  count = var.flag_github_jit_workers_enabled && var.flag_github_jit_grant_enabled ? 1 : 0

  name           = "${var.project_name}-github-grant-blocked-by-stale-operation"
  log_group_name = "/aws/lambda/${var.project_name}-github-grant-worker"
  pattern        = "\"github_jit.grant.blocked_by_stale_operation\""

  metric_transformation {
    name          = "GitHubBlockedByStaleOperation"
    namespace     = "CloudAccessBot/GitHubJit"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_log_metric_filter" "github_revoke_blocked_by_stale_operation" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  name           = "${var.project_name}-github-revoke-blocked-by-stale-operation"
  log_group_name = aws_cloudwatch_log_group.github_revoke_worker[0].name
  pattern        = "\"github_jit.revoke.blocked_by_stale_operation\""

  metric_transformation {
    name          = "GitHubBlockedByStaleOperation"
    namespace     = "CloudAccessBot/GitHubJit"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "github_blocked_by_stale_operation" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  alarm_name          = "${var.project_name}-github-blocked-by-stale-operation"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 300
  statistic           = "Sum"

  # The revoke filter exists whenever this alarm does (same gate); the grant
  # filter shares its metric name and namespace.
  metric_name = aws_cloudwatch_log_metric_filter.github_revoke_blocked_by_stale_operation[0].metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.github_revoke_blocked_by_stale_operation[0].metric_transformation[0].namespace

  alarm_description  = "A GitHub JIT grant or revoke was refused because a stale in-flight operation (no live lease) holds the entitlement; access may be blocked or left live past expiry."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

resource "aws_cloudwatch_log_metric_filter" "github_reconcile_pass_degraded" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  name           = "${var.project_name}-github-reconcile-pass-degraded"
  log_group_name = aws_cloudwatch_log_group.github_reconcile[0].name
  pattern        = "\"github_jit.reconcile.pass_degraded\""

  metric_transformation {
    name          = "GitHubReconcilePassDegraded"
    namespace     = "CloudAccessBot/GitHubJit"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "github_reconcile_backlog_sustained" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  alarm_name          = "${var.project_name}-github-reconcile-backlog-sustained"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 12
  datapoints_to_alarm = 10
  threshold           = 0
  period              = 300
  statistic           = "Sum"

  metric_name = aws_cloudwatch_log_metric_filter.github_reconcile_pass_degraded[0].metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.github_reconcile_pass_degraded[0].metric_transformation[0].namespace

  alarm_description  = "The GitHub JIT reconciliation sweep has left errors or unsettled cleanup on at least 10 of the last 12 passes (one hour); convergence has stopped and managed access may be stuck or live past expiry. The sweep not running at all is github-reconcile-errors."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}


resource "aws_cloudwatch_metric_alarm" "github_broker_grant_errors" {
  # TWO CONDITIONS, MATCHING aws_lambda_function.github_broker_grant EXACTLY:
  # the master switch AND the grant kill switch. Gating this on the master
  # switch alone would alarm on a FunctionName that does not exist the moment
  # granting is off but workers are on.
  count = var.flag_github_jit_workers_enabled && var.flag_github_jit_grant_enabled ? 1 : 0

  alarm_name          = "${var.project_name}-github-broker-grant-errors"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 300
  statistic           = "Sum"

  metric_name = "Errors"
  namespace   = "AWS/Lambda"
  dimensions = {
    FunctionName = "${var.project_name}-github-broker-grant"
  }

  alarm_description  = "The GitHub grant credential broker is failing; new GitHub access requests cannot be minted a scoped token."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

resource "aws_cloudwatch_metric_alarm" "github_broker_revoke_errors" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  alarm_name          = "${var.project_name}-github-broker-revoke-errors"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 300
  statistic           = "Sum"

  metric_name = "Errors"
  namespace   = "AWS/Lambda"
  dimensions = {
    FunctionName = "${var.project_name}-github-broker-revoke"
  }

  alarm_description  = "The GitHub revoke credential broker is failing; cleanup cannot be minted a scoped token."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

resource "aws_cloudwatch_metric_alarm" "github_broker_sync_errors" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  alarm_name          = "${var.project_name}-github-broker-sync-errors"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 300
  statistic           = "Sum"

  metric_name = "Errors"
  namespace   = "AWS/Lambda"
  dimensions = {
    FunctionName = "${var.project_name}-github-broker-sync"
  }

  alarm_description  = "The GitHub sync credential broker is failing; the scheduled catalog and identity sync cannot be minted a read-only token."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

resource "aws_cloudwatch_metric_alarm" "github_authority_errors" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  alarm_name          = "${var.project_name}-github-authority-errors"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 300
  statistic           = "Sum"

  metric_name = "Errors"
  namespace   = "AWS/Lambda"
  dimensions = {
    FunctionName = "${var.project_name}-github-authority"
  }

  alarm_description  = "The GitHub JIT authority is failing; approved intents cannot be claimed or signed for execution."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

resource "aws_cloudwatch_metric_alarm" "github_grant_worker_errors" {
  # TWO CONDITIONS, MATCHING aws_lambda_function.github_grant_worker EXACTLY.
  # See github_broker_grant_errors above for why the grant flag is required
  # here and not on the cleanup-side alarms.
  count = var.flag_github_jit_workers_enabled && var.flag_github_jit_grant_enabled ? 1 : 0

  alarm_name          = "${var.project_name}-github-grant-worker-errors"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 300
  statistic           = "Sum"

  metric_name = "Errors"
  namespace   = "AWS/Lambda"
  dimensions = {
    FunctionName = "${var.project_name}-github-grant-worker"
  }

  alarm_description  = "The GitHub grant worker is failing; queued grant deliveries are not being applied on GitHub."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}

resource "aws_cloudwatch_metric_alarm" "github_revoke_worker_errors" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  alarm_name          = "${var.project_name}-github-revoke-worker-errors"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 0
  period              = 300
  statistic           = "Sum"

  metric_name = "Errors"
  namespace   = "AWS/Lambda"
  dimensions = {
    FunctionName = "${var.project_name}-github-revoke-worker"
  }

  alarm_description  = "The GitHub revoke worker is failing; queued revocation deliveries are not being applied on GitHub."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}


resource "aws_cloudwatch_log_metric_filter" "github_sync_partial_failure" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  name = "${var.project_name}-github-sync-partial-failure"
  # THE FUNCTION'S OWN (pre-existing, undeclared) log group -- constructed
  # rather than referenced; see the block comment above.
  log_group_name = "/aws/lambda/${var.project_name}-github-sync"
  # Either lane's fixed failure token. CloudWatch Logs filter-pattern OR
  # syntax: matches a line containing EITHER quoted term. Deliberately the
  # ONCE-PER-RUN summary tokens (`*.sync_failed`), not a per-page enumeration
  # error, so this counts failed RUNS rather than over-counting failed pages
  # within one run.
  pattern = "?\"github_jit.catalog.sync_failed\" ?\"github_jit.identity.sync_failed\""

  metric_transformation {
    name      = "GitHubSyncPartialFailure"
    namespace = "CloudAccessBot/GitHubJit"
    value     = "1"
    # A 0 on non-matching events keeps the alarm out of INSUFFICIENT_DATA,
    # which on a dashboard is indistinguishable from healthy -- the same
    # reasoning as github_reconcile_sweep_alert's filter.
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "github_sync_partial_failure" {
  count = var.flag_github_jit_workers_enabled ? 1 : 0

  alarm_name          = "${var.project_name}-github-sync-partial-failure"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  datapoints_to_alarm = 2
  threshold           = 0
  period              = 300
  statistic           = "Sum"

  metric_name = aws_cloudwatch_log_metric_filter.github_sync_partial_failure[0].metric_transformation[0].name
  namespace   = aws_cloudwatch_log_metric_filter.github_sync_partial_failure[0].metric_transformation[0].namespace

  alarm_description  = "The GitHub catalog or identity sync is failing without raising; the picker is serving a stale snapshot and grants may be blocked by a stale identity set."
  alarm_actions      = [aws_sns_topic.ops_email.arn]
  ok_actions         = [aws_sns_topic.ops_email.arn]
  treat_missing_data = "notBreaching"
}
