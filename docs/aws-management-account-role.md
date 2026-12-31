# AWS management account role

[Installation guide](setup.md) · [Providers](wiki/Providers.md)

The platform manages AWS access through one IAM role that you create in the AWS Organizations management account, in the account that owns the Identity Center instance. Set its ARN in the `aws_org_role_arn` variable. This repository does not create the role.

Replace every value in capitals below: `PLATFORM_ACCOUNT` (the hosting account), `PROJECT` (`project_name`, default `cloud-access-bot`), `MANAGEMENT_ACCOUNT`, `ORG_ID`, `INSTANCE_ID` (the part after `instance/` in `aws_sso_instance_arn`).

## Trust policy

The grant and revoke functions assume the role. Trusting the hosting account with a condition on the caller lets you create the role before the first apply.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::PLATFORM_ACCOUNT:root" },
      "Action": "sts:AssumeRole",
      "Condition": {
        "ArnEquals": {
          "aws:PrincipalArn": [
            "arn:aws:iam::PLATFORM_ACCOUNT:role/PROJECT-grant-worker-role",
            "arn:aws:iam::PLATFORM_ACCOUNT:role/PROJECT-revoke-role"
          ]
        }
      }
    }
  ]
}
```

The [live read](setup.md#verify-the-pilot) `python -m scripts.platform_admin check` assumes the role from your own shell. To use it, add the operator's role ARN to the list for the pilot and remove it afterwards.

## Permission policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadOrganizationAndDirectory",
      "Effect": "Allow",
      "Action": [
        "organizations:ListAccounts",
        "identitystore:ListUsers",
        "sso:ListPermissionSets",
        "sso:DescribePermissionSet",
        "sso:ListAccountAssignments",
        "sso:DescribeAccountAssignmentCreationStatus",
        "sso:DescribeAccountAssignmentDeletionStatus"
      ],
      "Resource": "*"
    },
    {
      "Sid": "AssignAndRemove",
      "Effect": "Allow",
      "Action": ["sso:CreateAccountAssignment", "sso:DeleteAccountAssignment"],
      "Resource": [
        "arn:aws:sso:::instance/INSTANCE_ID",
        "arn:aws:sso:::permissionSet/INSTANCE_ID/*",
        "arn:aws:sso:::account/*"
      ]
    }
  ]
}
```

To limit which access the platform can give, replace the two wildcards in `AssignAndRemove` with the permission set and account ARNs you allow. Removal needs the same resources as assignment.

Identity Center needs further IAM permissions to assign access to the management account itself. They are not included here. Follow the AWS documentation and review them separately if you intend to grant access to that account.

### AWS sandbox

Add this statement only when `flag_sandbox_leases` is on or a sandbox pool is configured. The sandbox lists the pool, marks accounts with tags, waits for removals to finish and finds access that no lease owns. It also uses the assignment actions above.

```json
{
  "Sid": "SandboxPool",
  "Effect": "Allow",
  "Action": [
    "organizations:ListAccountsForParent",
    "organizations:ListChildren",
    "organizations:ListTagsForResource",
    "organizations:TagResource",
    "organizations:UntagResource",
    "sso:ListPermissionSetsProvisionedToAccount",
    "sso:ListAccountAssignmentDeletionStatus"
  ],
  "Resource": "*"
}
```

To narrow tagging, move `organizations:TagResource` and `organizations:UntagResource` to their own statement for `arn:aws:organizations::MANAGEMENT_ACCOUNT:account/ORG_ID/*`.

## AWS GovCloud

Create a role with the same actions in the GovCloud management account, using `arn:aws-us-gov` in every ARN, and set it in `aws_gov_org_role_arn` in `provider_settings`. The functions assume it with the access key stored in SSM (`/cloud-access-bot/aws-gov/access-key-id` and `secret-access-key`), so trust that IAM user and give it `sts:AssumeRole` on the role. The sandbox statement does not apply.

## Verify

Run the live read for `aws`, then in a pilot grant and revoke one short assignment and confirm both in Identity Center. A missing permission shows up only when the feature that needs it runs.
