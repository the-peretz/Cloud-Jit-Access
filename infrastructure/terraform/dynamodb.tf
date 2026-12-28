resource "aws_dynamodb_table" "accounts" {
  name         = "CloudAccess-Accounts"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "account_id"

  attribute {
    name = "account_id"
    type = "S"
  }

  attribute {
    name = "cloud_provider"
    type = "S"
  }

  global_secondary_index {
    name            = "cloud_provider-index"
    hash_key        = "cloud_provider"
    projection_type = "ALL"
  }

  point_in_time_recovery {
    enabled = true
  }
}

resource "aws_dynamodb_table" "access_requests" {
  name         = "CloudAccess-AccessRequests"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "request_id"

  attribute {
    name = "request_id"
    type = "S"
  }

  attribute {
    name = "status"
    type = "S"
  }

  attribute {
    name = "submission_delivery_status"
    type = "S"
  }

  attribute {
    name = "created_at"
    type = "S"
  }

  global_secondary_index {
    name            = "status-index"
    hash_key        = "status"
    projection_type = "ALL"
  }

  global_secondary_index {
    name            = "submission-delivery-status-index"
    hash_key        = "submission_delivery_status"
    projection_type = "ALL"
  }

  # Backs GET /v1/requests (src/api/routers/requests.py). created_at as the
  # range key is what makes the listing newest-first without a scan.
  #
  # There is deliberately NO by_requester index here. The design spec asks for
  # one keyed on the requester, but the stored attribute is `user_email` and
  # provisional rows are written with `user_email = ""`
  # (src/core/requests.py:120; `to_item()` filters only None). DynamoDB skips
  # indexing an ABSENT attribute but REJECTS any PutItem whose item sets a GSI
  # key attribute to an empty string -- so adding that index would fail every
  # access-request submission in production. Requester scoping is a post-filter
  # over this index instead. Making it viable would require omitting the
  # attribute in `AccessRequest.to_item()` plus a backfill: a write-path change,
  # out of scope for the read API.
  global_secondary_index {
    name            = "by_status"
    hash_key        = "status"
    range_key       = "created_at"
    projection_type = "ALL"
  }

  point_in_time_recovery {
    enabled = true
  }
}

resource "aws_dynamodb_table" "config" {
  name         = "CloudAccess-Config"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "config_key"

  attribute {
    name = "config_key"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }
}

resource "aws_dynamodb_table" "tencent_users" {
  name         = "CloudAccess-TencentUsers"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "email"

  attribute {
    name = "email"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }
}

resource "aws_dynamodb_table" "alicloud_users" {
  name         = "CloudAccess-AlicloudUsers"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "email"

  attribute {
    name = "email"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }
}

# Oracle Cloud identity-domain users cache (src/services/oci_identity.py), keyed "<tenancy>#<email>". Same shape as
# alicloud_users.
resource "aws_dynamodb_table" "oci_users" {
  name         = "CloudAccess-OciUsers"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "email"

  attribute {
    name = "email"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }
}

# Oracle Cloud de-provision markers (src/services/lane_request_store.py). One row per offboarded user, key =
# casefolded email, attribute deprovisioned_at. Read as a ConditionCheck inside the OCI stamp and `-> granted`
# transactions; written by the SCIM de-provision path in the revoke function only.
resource "aws_dynamodb_table" "deprovision_markers" {
  name         = "CloudAccess-DeprovisionMarkers"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "email"

  attribute {
    name = "email"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }
}

# Google Cloud access-list baselines for elevated grants (src/services/lane_baseline.py). One row per request, key =
# request_id; `entries` is zlib-compressed JSON, written once by the grant worker before the first add and read and
# deleted by the revoke function when the grant ends. A separate table, not columns on the request row: the row's
# indexes project every attribute and the list holds other people's addresses. Rows age out (request expiry + 7 days).
resource "aws_dynamodb_table" "lane_baselines" {
  name         = "CloudAccess-LaneBaselines"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "request_id"

  attribute {
    name = "request_id"
    type = "S"
  }

  ttl {
    attribute_name = "expires_at_epoch"
    enabled        = true
  }

  point_in_time_recovery {
    enabled = true
  }
}

resource "aws_dynamodb_table" "aws_users" {
  name         = "CloudAccess-AwsUsers"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "email"

  attribute {
    name = "email"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }
}

resource "aws_dynamodb_table" "aws_gov_users" {
  name         = "CloudAccess-AwsGovUsers"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "email"

  attribute {
    name = "email"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }
}

# Email -> Slack user ID cache (src/core/slack_identity.py). Requests that do
# not originate in Slack identify their requester by email, but AccessRequest
# requires a slack_user_id; this table is that seam's cache.
#
# Same shape as the provider user tables above (hash key "email",
# PAY_PER_REQUEST, no GSI, no TTL) deliberately: refresh_slack_user_cache
# repopulates it through the very same dynamo.sync_users() helper, which
# assumes the "email" key and a "user_id" attribute with no translation.
# No TTL: a stale row is corrected by the daily sync or overwritten by the
# next live lookup, and an expiring row would only add cache misses.
resource "aws_dynamodb_table" "slack_users" {
  name         = "CloudAccess-SlackUsers"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "email"

  attribute {
    name = "email"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }
}

# Append-only audit log (src/core/audit.py -> src/services/dynamo.put_audit_event).
#
# Partitioned by UTC date so a day's events are one Query and no endpoint ever
# needs a Scan. The range key is the COMPOSITE "<iso8601>#<event_id>", not a bare
# timestamp: one approve() call emits request.approved and grant.created in the
# same millisecond, and a bare timestamp SK would silently overwrite one with the
# other. No TTL — audit rows are compliance evidence and must not expire.
resource "aws_dynamodb_table" "audit_log" {
  stream_enabled   = length(var.siem_destinations) > 0
  stream_view_type = length(var.siem_destinations) > 0 ? "NEW_IMAGE" : null
  name             = "CloudAccess-AuditLog"
  billing_mode     = "PAY_PER_REQUEST"
  hash_key         = "date"
  range_key        = "timestamp"

  attribute {
    name = "date"
    type = "S"
  }

  attribute {
    name = "timestamp"
    type = "S"
  }

  # Append-only compliance data: PITR is the cheap insurance against an
  # accidental table-level mistake.
  point_in_time_recovery {
    enabled = true
  }
}

# Scoped API keys for the v1 API / MCP server (src/api/key_store.py). Only
# key_id, hashed_secret, and salt live here -- never the plaintext secret.
# Hash key alone: authenticate() is a single GetItem by the key_id embedded in
# the presented key, never a Scan; list_api_keys() scans this table because it
# is expected to stay small (tens of rows), not because Scan is this table's
# normal access pattern.
resource "aws_dynamodb_table" "api_keys" {
  name         = "CloudAccess-ApiKeys"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "key_id"

  attribute {
    name = "key_id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}

# --- Phase 6: SCIM directory + role policies ------------------------------
#
# All four mirror the api_keys block above (PAY_PER_REQUEST, PITR, SSE) rather
# than the older tables, because all four hold access-control state: a lost
# policy row silently REOPENS a policied role (no policy == open is the
# platform default), and a lost SCIM user row denies everyone. PITR is the
# cheap insurance against a table-level mistake in exactly the data whose
# absence changes an authorization answer.

# Long-lived bearer tokens the IdP presents on /scim/* (src/core/scim_tokens.py).
# Only token_id, hashed_secret and salt live here -- never the plaintext, which
# is returned exactly once at mint time. Same shape and same reasoning as
# api_keys: authenticate() is a single GetItem by the token_id embedded in the
# presented token, and list_scim_token_records() scans because the table holds
# at most a handful of rows, not because Scan is its normal access pattern.
resource "aws_dynamodb_table" "scim_tokens" {
  name         = "CloudAccess-ScimTokens"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "token_id"

  attribute {
    name = "token_id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}

# The IdP-provisioned user directory (src/core/scim_store.py, src/api/scim/).
#
# email-index is NOT optional. Eligibility resolves the requester by EMAIL on
# every policied request (core.policies._user_group_ids ->
# dynamo.query_scim_user_item_by_email), and the SCIM spec's
# `filter=userName eq "..."` lookup does the same. Without the index that read
# is a full-table Scan on the request hot path, and it grows with the
# directory. The index name is matched literally by
# query_scim_user_item_by_email(IndexName="email-index"), so it is contract,
# not cosmetics. Projection ALL because the caller needs the whole row --
# active, group_ids and all -- and a KEYS_ONLY projection would turn every
# eligibility check into an index Query plus a table GetItem.
#
# The hash key stays scim_id: that is the id the IdP owns, the id
# `allowed_groups` never contains, and the id the de-provision worker carries
# in its event payload.
resource "aws_dynamodb_table" "scim_users" {
  name         = "CloudAccess-ScimUsers"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "scim_id"

  attribute {
    name = "scim_id"
    type = "S"
  }

  attribute {
    name = "email"
    type = "S"
  }

  global_secondary_index {
    name            = "email-index"
    hash_key        = "email"
    projection_type = "ALL"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}

# The IdP-provisioned group directory. member_ids on the group row is
# AUTHORITATIVE; group_ids on the user row is the derived index that
# eligibility reads.
#
# Deliberately NO GSI. The only non-keyed read is
# core.policy_store.get_scim_group_ids, which scans to intersect a policy's
# allowed_groups against groups that still exist -- one row per IdP group, so
# tens of rows. An index here would be dead config nothing queries.
resource "aws_dynamodb_table" "scim_groups" {
  name         = "CloudAccess-ScimGroups"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "scim_id"

  attribute {
    name = "scim_id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}

# Which IdP groups may request which (provider, permission[, account]).
#
# The hash key is the DETERMINISTIC composite built by
# core.policies.policy_id_for: "<provider>#<permission>#<account_id or
# __global__>". That is what makes resolution at most two GetItems --
# per-account first, then global -- with no secondary index to keep consistent
# and no scan. "Per-account beats global" is then just the order of the two
# reads rather than a query the database has to be taught.
#
# No GSI, and a test pins its absence: adding one would mean resolve_policy had
# stopped being two point reads.
resource "aws_dynamodb_table" "role_policies" {
  name         = "CloudAccess-RolePolicies"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "policy_id"

  attribute {
    name = "policy_id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}

# Ordered rules that decide what happens to an ALREADY-ELIGIBLE request.
#
# The boundary against RolePolicies is deliberate and load-bearing: that table
# decides WHO MAY REQUEST (eligibility), this one decides WHAT HAPPENS to a
# valid request (auto-approve, and for how long). A workflow is evaluated
# strictly AFTER core.policies.check_eligibility and can never approve
# something policy forbids.
#
# The hash key is a SERVER-GENERATED opaque id ("wf_<hex>"), unlike
# role_policies' deterministic composite: a workflow has no natural key --
# two rules may target the same provider and permission with different
# conditions and different priorities, which is the whole point of an ordered
# list.
#
# No GSI: ordering is by the `priority` attribute in memory after a full scan,
# because this table is tens of rows. A priority-keyed index would additionally
# require every reorder to be a consistent multi-row rewrite, which PUT
# /v1/workflows/order is not.
#
# No TTL: a workflow is authored and deleted by an admin, never expired. A TTL
# here would silently delete access rules.
resource "aws_dynamodb_table" "workflows" {
  name         = "CloudAccess-Workflows"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "workflow_id"

  attribute {
    name = "workflow_id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}



resource "aws_dynamodb_table" "oauth_clients" {
  name         = "CloudAccess-OauthClients"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "client_id"

  attribute {
    name = "client_id"
    type = "S"
  }

  ttl {
    attribute_name = "ttl"
    enabled        = true
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}

# In-flight authorization flows. Holds the client leg (client_id,
# redirect_uri, code_challenge, the client's own `state`), the JumpCloud leg
# (our `state`, our `nonce`), the resolved email after callback, and the
# SHA-256 digest of our single-use authorization code. Never the code itself.
resource "aws_dynamodb_table" "oauth_flows" {
  name         = "CloudAccess-OauthFlows"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "flow_id"

  attribute {
    name = "flow_id"
    type = "S"
  }

  ttl {
    attribute_name = "ttl"
    enabled        = true
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}

# Issued access (mat_) and refresh (mrt_) tokens. Same hashing discipline as
# CloudAccess-ApiKeys: only token_hash + salt are stored. Scopes are NOT
# stored -- they are computed live per request from get_admin_emails(), so an
# admin-list change takes effect on the next call rather than the next login.
resource "aws_dynamodb_table" "oauth_tokens" {
  name         = "CloudAccess-OauthTokens"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "token_id"

  attribute {
    name = "token_id"
    type = "S"
  }

  ttl {
    attribute_name = "ttl"
    enabled        = true
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}

resource "aws_dynamodb_table_item" "spa_console_client" {
  table_name = aws_dynamodb_table.oauth_clients.name
  hash_key   = aws_dynamodb_table.oauth_clients.hash_key

  item = jsonencode({
    client_id   = { S = "spa-console" }
    client_name = { S = "Cloud Access Console" }
    first_party = { BOOL = true }
    redirect_uris = {
      L = [
        { S = "https://${var.site_domain}/auth/callback" },
      ]
    }
    created_at = { S = "2026-08-14T00:00:00+00:00" }
  })

  # DELIBERATELY NO `lifecycle { ignore_changes = [item] }`. It would look like
  # drift protection and would instead make this row permanently unmanageable:
  # changing var.site_domain would leave redirect_uris pointing at the OLD
  # callback URL, /oauth/authorize would reject the console's redirect with
  # "redirect_uri does not match a registered value", and nobody could sign in
  # -- with a clean `terraform plan`. The drift this row could otherwise suffer
  # has exactly one source, the TTL stamp on login, and that is fixed at the
  # source: /oauth/authorize skips touch_client for a first-party client
  # (Task 2 Step 5).
}

# AWS sandbox lease lane (Plan 2): one single-table design. Item kinds (attribute
# `kind`): lease#<id>, the account pointer account#<id>, the holder reservation
# holder#<email> and idem#<holder>#<key> (7-day idempotency records, expired by
# the TTL on `ttl`). The four GSIs only LOCATE leases: every decision re-reads the
# item consistently (src/services/sandbox_lease_store.py). All of them are
# declared at creation because AWS allows one GSI creation per apply.
resource "aws_dynamodb_table" "sandbox_leases" {
  name         = "CloudAccess-SandboxLeases"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"

  attribute {
    name = "pk"
    type = "S"
  }

  attribute {
    name = "kind"
    type = "S"
  }

  attribute {
    name = "status"
    type = "S"
  }

  attribute {
    name = "created_at"
    type = "S"
  }

  attribute {
    name = "isb_lease_id"
    type = "S"
  }

  attribute {
    name = "pending_notice"
    type = "S"
  }

  # The convergence sweep locates leases by status.
  global_secondary_index {
    name            = "kind-status-index"
    hash_key        = "kind"
    range_key       = "status"
    projection_type = "ALL"
  }

  # The admin list: newest first across every status (ScanIndexForward=false)
  # with DynamoDB's own LastEvaluatedKey as the cursor.
  global_secondary_index {
    name            = "kind-created-index"
    hash_key        = "kind"
    range_key       = "created_at"
    projection_type = "ALL"
  }

  # Event lookup: ISB lease id -> lease.
  global_secondary_index {
    name            = "isb-lease-index"
    hash_key        = "isb_lease_id"
    projection_type = "ALL"
  }

  # Sparse: present only while a lease (terminal ones included) has an
  # undelivered notice.
  global_secondary_index {
    name            = "pending-notice-index"
    hash_key        = "pending_notice"
    projection_type = "ALL"
  }

  ttl {
    attribute_name = "ttl"
    enabled        = true
  }

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }
}
