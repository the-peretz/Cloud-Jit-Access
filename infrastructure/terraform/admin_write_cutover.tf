
# STAGE >= 1: the boundary may write the PUBLIC projections it now maintains.
#
# Attached to the SAME role as slack_boundary_exec, as a second inline policy.
# IAM unions a role's inline policies, so this adds capability without
# rewriting the shipped one -- which keeps the existing statements, and the
# pins that parse them, untouched.
resource "aws_iam_role_policy" "boundary_admin_projection" {
  count = var.admin_write_cutover_stage >= 1 ? 1 : 0

  name = "slack-boundary-admin-projection"
  role = aws_iam_role.slack_boundary_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # THE WORKFLOWS PROJECTION. PutItem AND DeleteItem, and the delete half
        # is load-bearing rather than defensive: the protected document is ONE
        # list while the public table is one row per workflow, so removing a
        # rule means deleting its public row. Without DeleteItem the projection
        # writes the surviving rows and leaves the deleted one behind -- where
        # it STILL auto-approves on the AWS/Tencent/Alicloud path. That is the
        # delete divergence pointed at the other three providers, and no moto
        # test can see it because moto authorizes everything.
        #
        # This is the one place the workflows projection differs from the
        # ruleset's, which is PutItem-only: the ruleset projection overwrites a
        # single fixed row and never deletes.
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem", "dynamodb:DeleteItem"]
        Resource = [aws_dynamodb_table.workflows.arn]
      },
      {
        # THE auto_approve PROJECTION, SCOPED TO THAT ONE KEY.
        #
        # The config table also holds ops_channel, approval_channel and the
        # rest of the operational configuration. The boundary's authoring path
        # writes exactly one item in it, so the grant says exactly that: a
        # LeadingKeys condition on the partition key confines this PutItem to
        # config_key = "auto_approve" and nothing else. An unconditioned grant
        # here would hand the boundary the whole configuration table to satisfy
        # a one-key writer.
        #
        # ForAllValues:StringEquals is the correct operator for
        # dynamodb:LeadingKeys, which is a multi-valued condition key: it
        # requires EVERY key the request touches to be in the allowed set.
        # StringEquals alone would be satisfied by a request touching one
        # allowed key among others.
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem"]
        Resource = [aws_dynamodb_table.config.arn]
        Condition = {
          "ForAllValues:StringEquals" = {
            "dynamodb:LeadingKeys" = ["auto_approve"]
          }
        }
      },
    ]
  })
}

# STAGE < 2: the general API KEEPS its public write grants on the two tables
# whose authoring is moving.
#
# THE SENSE OF THIS GATE IS INVERTED FROM THE ONE ABOVE, deliberately. The
# grants live in a resource that DISAPPEARS at stage 2 rather than being
# removed from api_policy by an edit, so the revocation is a resource
# destruction an operator can see in the plan as a discrete line -- not a
# diff buried inside a large jsonencode.
#
# api_policy itself is narrowed in the same commit: its workflows statement
# drops to read-only and its config statement drops PutItem, so at stage 2
# nothing re-grants them. At stages 0 and 1 this resource restores exactly what
# api_policy used to hold, which is why stage 0 is a true no-op against the
# deployment running today.
resource "aws_iam_role_policy" "api_legacy_admin_writes" {
  count = var.admin_write_cutover_stage < 2 ? 1 : 0

  name = "${var.project_name}-api-legacy-admin-writes"
  role = aws_iam_role.api_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # src/api/routers/workflows.py's write half, exactly as api_policy
        # carried it before this cutover: PutItem for POST/PUT and each row of
        # PUT /order, DeleteItem for DELETE /v1/workflows/{workflow_id}.
        #
        # NO UpdateItem, for the reason api_policy's own comment gives and
        # which is sharper here than for the ruleset: put_workflow rewrites a
        # whole VALIDATED row, and that is what keeps the ">=1 condition" guard
        # unbypassable. A partial UpdateItem could REMOVE the last condition
        # from a targeted rule, turning it into one that auto-approves every
        # request in the organization, with no validation running.
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem", "dynamodb:DeleteItem"]
        Resource = [aws_dynamodb_table.workflows.arn]
      },
      {
        # src/api/routers/config.py's admin toggles. Unscoped, matching what
        # api_policy held: this role legitimately writes other configuration
        # keys, so narrowing it to auto_approve here would break them.
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem"]
        Resource = [aws_dynamodb_table.config.arn]
      },
    ]
  })
}
