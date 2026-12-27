# ---------------------------------------------------------------------------
# Kill switches (release-engineering spec 4.4, phase 5)
# ---------------------------------------------------------------------------
#
# THE SECOND TIER OF THE FLAG MODEL. Rollout flags are terraform-owned and
# flip through a reviewed PR plus a CodeDeploy canary -- minutes, and a
# reviewer. A kill switch is a row in this table that every function reads
# within 30 seconds, so an operator can subtract a lane during an incident
# without a deploy at all.
#
# SUBTRACTIVE ONLY, and that is structural: src/core/flags.py computes
# `rollout_value(name) and not _killed(name)`, so a row here can only ever
# move a true to a false. It cannot enable a lane whose rollout flag is off.
# That asymmetry is what makes an unauthenticated-ish operational write safe
# to hold outside the PR process.
#
# WHY EVERY FUNCTION SCANS THE WHOLE TABLE rather than getting one item: the
# reader does not know which flags it will be asked about before it is asked,
# a Scan of a table with single-digit rows is one RCU, and a per-flag GetItem
# on a cold cache would be N round trips in the request path.
#
# THE ROW SHAPE, written by scripts/kill_switch.py:
#   flag_name   (S, partition key)  a key of src.core.flags.FLAGS
#   killed      (BOOL)              true subtracts the flag; false is an unkill
#   reason      (S)                 why, free text, required on a kill
#   by          (S)                 sts:GetCallerIdentity Arn of the killer
#   at          (S)                 ISO 8601 UTC of the last KILL
#   unkilled_by (S)                 Arn of the operator who restored the lane
#   unkilled_at (S)                 ISO 8601 UTC of that unkill
#
# `killed = false` is deliberately NOT a delete, and the unkill is an
# update_item SET rather than a put_item: the reason/by/at of the kill and the
# unkilled_by/unkilled_at of the unkill that followed are the only record that
# either happened, so an unkill must add its two fields WITHOUT removing the
# kill's three. The last two are absent on a row that has only ever been
# killed; all but flag_name/killed are absent on a row created by unkilling a
# flag that had none. A kill is a put_item, and that replace is what clears a
# stale unkilled_by/unkilled_at when a lane goes off a second time.

resource "aws_dynamodb_table" "kill_switches" {
  name         = "CloudAccess-KillSwitches"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "flag_name"

  attribute {
    name = "flag_name"
    type = "S"
  }

  # The three-block convention github_jit.tf's four protected tables use, not
  # the older dynamodb.tf tables which carry none of them. This table decides
  # whether a lane is live: an accidental delete would drop every outstanding
  # kill at once, and the cache would read that as "nothing is killed".
  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled = true
  }

  deletion_protection_enabled = true

  # FIRST TAGGED TABLE IN THIS REPOSITORY. No convention exists to follow --
  # no aws_dynamodb_table anywhere in this directory sets `tags` today. These
  # are this table's; a later repo-wide convention may replace them.
  tags = {
    Name      = "CloudAccess-KillSwitches"
    Component = "release-engineering"
    ManagedBy = "terraform"
  }
}
