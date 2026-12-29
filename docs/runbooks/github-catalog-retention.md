# GitHub catalog retention

A single `github-snapshot-prune-failed` event within an hour warrants investigation. Publication can succeed while cleanup fails. Check sync logs for the affected organization and snapshot type, then verify freshness and retained generations for `CURRENT` pointers `CATALOG#<id>`, `IDENTITY#<id>` and where configured `TEAMS#<id>`. Inspect throttling, write permissions and remaining execution time. Verify subsequent publications and pruning separately.

The [orphan cleanup](../../scripts/github_catalog_prune_orphans.py) covers only old legacy repository and identity rows below the frozen retention floor. It skips per-organization and team snapshots. For accumulated rows outside that scope, escalate for a separately reviewed repair. Preserve current, previous, staging and unknown generations.

Confirm account, region, table and backup first. Use a read-only role with GetItem and Scan to inspect counts.

```sh
python -m scripts.github_catalog_prune_orphans --min-age-hours 24
```

Review counts and capacity with the owner. Only after explicit authorization grant narrowly scoped BatchWriteItem and repeat with `--apply`. Start with one process. For segmented scans each `--segment` must be unique from zero through `--total-segments` minus one. Divide the delete budget across processes with `--max-deletes-per-second`. Stop on missing or regressed pointers (exit 2 or 3). Check throttling on incomplete processing (exit 1). Repeat the dry run after cleanup and preserve audit counts.
