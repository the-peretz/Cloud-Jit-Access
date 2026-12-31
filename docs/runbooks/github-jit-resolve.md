# Close a GitHub grant whose access is already gone

An expired or cancelled repository grant is closed only when GitHub proves the
access is gone. Cleanup closes it itself when it restores the role or finds the
role already restored. Otherwise the grant stays "being removed", every sweep retries it, and new
grants for that person and repository are refused until it is closed. Three or
more removals that are each between 30 minutes and 24 hours late
[pause every new grant](../wiki/Operations.md#github-repository-grants-paused-for-cleanup).

Use this command when:

- an administrator removed the person's direct access by hand and the person
  had a standing role before the grant (`pre_write_state_drifted`), or
- the repository was deleted or left the organization
  (`repository_unresolvable`, or `broker_...` reasons for that repository), or
- the person's GitHub account was deleted (`identity_unresolvable`), or
- GitHub answered a grant with an invitation (`invitation_created` or
  `invitation_unaddressable`).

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

## A grant that became an invitation

The invitation is cancelled when the grant runs, but the grant stays pending for
review because the cancellation does not prove that no access exists. Until it is
closed, new requests for that person and repository are refused.

Run the command as above. It reads the repository's invitations and the live
direct role, and refuses while an invitation for the person is listed or their
role is above the saved one. Delete the invitation or remove the access in GitHub
first.

## A repository that is gone

GitHub gives the same answer for a deleted repository and for one the App can
no longer see, and people added to a transferred repository can keep their
access. So the command cannot prove this case. Check in GitHub that the
repository was deleted, or that the person no longer has access to it where it
is now. If the App was only removed from the repository, add it back instead:
cleanup then finishes on its own.

Then add `--repository-gone` to both runs. It is refused while the repository is
still visible in the organization.

## An account that is gone

Cleanup never closes a grant because GitHub does not show the account. A hidden
or suspended account answers the same way as a deleted one, disappears from
lists, and can return with its access. Confirm that the account is deleted for
good, for example in the organization audit log. If it may only be suspended or
hidden, leave the grant open: cleanup removes the access once the account is
visible again.

Then add `--account-gone` to both runs. It is refused while GitHub still shows
the account.

## Team grants

A temporary team membership of such an account stays in removal, and
`github_jit.team_revoke.cleanup_alert` is logged. Close it with the same two
runs, the key `team/<org id>/<team id>/<user id>` and `--account-gone`. Also set
`GITHUB_TEAM_ENTITLEMENTS_TABLE`. The command ends the grant at once and stores
your ARN and reason on it. No other team case is handled here.

## Refusals

| Reason | Meaning |
| --- | --- |
| `reason_required` | `--reason` is empty. |
| `invalid_entitlement_key` | The key is not three numeric ids. |
| `entitlement_not_found` | Nothing is stored for the key. |
| `no_pending_removal` | No removal or invitation is waiting on this entitlement. |
| `operation_active` | A removal attempt is running. Retry in a few minutes. |
| `resolution_pending` | A decision is already waiting for the sweep. |
| `grant_active` | Another grant on the entitlement has not expired. |
| `token_unavailable` | The sync broker issued no token. |
| `token_not_read_only` | The token was not read-only. |
| `repository_unresolved` | The repository could not be read. |
| `repository_still_present` | `--repository-gone` was given, but it is still there. |
| `account_still_present` | `--account-gone` was given, but GitHub still shows the account. |
| `account_gone_required` | A team key was given without `--account-gone`. |
| `invitation_pending` | An invitation for the person is still listed. |
| `invitations_unresolved` | The invitations could not all be read. |
| `user_unresolved` | The GitHub account could not be read. |
| `live_role_unresolved` | The live direct role could not be established. |
| `access_still_present` | The live role is above the saved role. |
| `plan_changed` | What was read differs from the dry run. |
| `actor_and_reason_required` | Your AWS identity could not be read. |
| `resolution_refused` | The stored state does not allow the decision. |
