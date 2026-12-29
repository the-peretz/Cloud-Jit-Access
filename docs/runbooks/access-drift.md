# Access drift

## 1. Tencent user-sync quota

A single `cloud_access.tencent.user_sync_limit` event in five minutes triggers `tencent-user-sync-limit`. A grant hit the CIC quota. Find the request in the grant worker, main or API logs and compare the user and assignment with CIC. Pause new affected requests. Ask the directory owner to restore capacity or retire verified unused mappings. Reconcile any partial assignment before requesting again. Confirm sync and a scoped grant succeed.

## 2. Role catalogs

Enable `flag_grants_refuse_permanent_roles` after inventorying each catalog. Check that permanent roles are refused individually and eligible timed roles remain visible. Review newly discovered roles against access rules before widening eligibility. Investigate incomplete pages using [provider sync](provider-sync.md).

## 3. Google bindings

Compare assignment conditions and expiry with the request. At the binding limit, `flag_lanes_gcp_prune_expired_bindings` permits a single retry after pruning bot-owned bindings expired for over 24 hours. Inspect manually managed bindings separately.

## 4. Sessions

With `flag_agent_sessions_close_expired`, check closed records against actual credential expiry. Escalate any surviving access to the provider owner. Never publish credential values.

## 5. Truncated coverage

One `grant_coverage.walk_truncated` event within an hour triggers `coverage-walk-truncated`. The page cap prevented proof that an assignment is safe to remove. Review `flag_revoke_coverage_truncation_holds`. Compare every overlapping grant for the same identity, account and permission against effective provider access. Preserve shared and preexisting access until the owner resolves coverage. Reconcile overdue records through [expiry recovery](expiry-backstop.md) and confirm subsequent walks finish.
