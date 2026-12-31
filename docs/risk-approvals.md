# Require manual approval for sensitive requests

Set `risk_approvals` in the Terraform deployment inputs. Omit it or use
`null` to keep existing routing. The following example requires human
review for any matching permission, either target, or a request over four
hours, even when a workflow matches and global automatic approval is on.

```hcl
risk_approvals = {
  permissions = ["*Admin*", "maintain", "write"]
  accounts    = ["123456789012", "123456789"]
  max_hours   = 4
}
```

- `permissions` matches the whole permission or GitHub role without regard
  to case. Use `*` for any number of characters or `?` for one character.
- `accounts` matches exact, case-sensitive account or repository IDs across
  providers. Quote IDs and preserve leading zeroes. For a GitHub repository
  use its numeric ID, shown as `id` on the Repository line of the approval
  message. GitHub's node IDs (`R_...` or the older `MDEwOlJlcG9zaXRvcnk...` form) never match and are refused.
- `max_hours` is a positive whole number. Four hours passes this example's
  duration check. Five requires review even if a workflow would reduce the
  grant to one hour. An unspecified cloud duration requires review when
  this check is enabled. GitHub resolves its protected role default first.

Supply at least one field. Omit unused fields. Lists must be nonempty and
contain only strings made of ASCII letters, digits or `._:/@+=,-`, plus
the two wildcards for permissions. Terraform limits the compact JSON to
384 bytes to conserve Lambda environment space. Check the total environment
size for custom deployments. Invalid runtime JSON, unknown or duplicate keys
and invalid values force manual review and log a configuration error.

Terraform supplies `RISK_APPROVALS` to the main Slack handler, API, Slack
identity boundary and GitHub authority. Deploy these together. The guard
only removes automatic approval. Eligibility, mandatory manual sources,
provider limits and denial rules still apply. Cloud automatic approval
checks again before invoking the grant engine, including on legacy records.
GitHub checks again before issuing an execution authorization. If a newly
sensitive intent was automatically approved, GitHub cancels it and the user
must submit a new request. Existing grants and already issued authorizations
are outside this routing control.
