# Close a GitHub grant whose access is already gone

An expired or cancelled repository grant is closed only when GitHub proves the
access is gone. Cleanup closes it itself when it restores the role, finds the
role already restored, or finds that the person's GitHub account was deleted.
Otherwise the grant stays "being removed", every sweep retries it, and new
grants for that person and repository are refused until it is closed.

Use this command when:

- an administrator removed the person's direct access by hand and the person
  had a standing role before the grant (`pre_write_state_drifted`), or
- the repository was deleted or left the organization
  (`repository_unresolvable`, or `broker_...` reasons for that repository).

The operations channel is told once for each grant and reason. The
`github_jit.revoke.cleanup_alert` log line is written on every attempt and
carries the entitlement key.

## Run it

Use your own AWS credentials, with access to the entitlement table and
permission to invoke the sync broker. Set `AWS_REGION` and
`GITHUB_ENTITLEMENTS_TABLE` as for the deployment.

    python -m scripts.github_jit_resolve --key <org id>/<repository id>/<user id> --reason "<why>"

This is a dry run. It prints the grants that would be closed, the live direct
role and a fingerprint. Apply it with:

    python -m scripts.github_jit_resolve --key ... --reason "..." --confirm <fingerprint>

The command records the decision with your ARN and reason. The next reconcile
sweep closes the grants. It writes nothing to GitHub. If the sweep reports
`resolution_stale`, a removal attempt ran in between: run the command again.

A drift freeze stays in place after the grants close. Clear it with
[repository unfreeze](github-jit-unfreeze.md) before the person can be granted
access to the repository again.

It refuses while the live direct role is above the saved one. Remove that
access in GitHub first.

## A repository that is gone

GitHub gives the same answer for a deleted repository and for one the App can
no longer see, and people added to a transferred repository can keep their
access. So the command cannot prove this case. Check in GitHub that the
repository was deleted, or that the person no longer has access to it where it
is now. If the App was only removed from the repository, add it back instead:
cleanup then finishes on its own.

Then add `--repository-gone` to both runs. It is refused while the repository is
still visible in the organization.

## Team grants

Cleanup itself closes a temporary team membership of a deleted account when
the team still shows other members. This command does not apply to teams.

## Refusals

| Reason | Meaning |
| --- | --- |
| `reason_required` | `--reason` is empty. |
| `invalid_entitlement_key` | The key is not three numeric ids. |
| `entitlement_not_found` | Nothing is stored for the key. |
| `no_pending_removal` | No removal is waiting on this entitlement. |
| `operation_active` | A removal attempt is running. Retry in a few minutes. |
| `resolution_pending` | A decision is already waiting for the sweep. |
| `grant_active` | Another grant on the entitlement has not expired. |
| `token_unavailable` | The sync broker issued no token. |
| `token_not_read_only` | The token was not read-only. |
| `repository_unresolved` | The repository could not be read. |
| `repository_still_present` | `--repository-gone` was given, but it is still there. |
| `user_unresolved` | The GitHub account could not be read. |
| `live_role_unresolved` | The live direct role could not be established. |
| `access_still_present` | The live role is above the saved role. |
| `plan_changed` | What was read differs from the dry run. |
| `actor_and_reason_required` | Your AWS identity could not be read. |
| `resolution_refused` | The stored state does not allow the decision. |
