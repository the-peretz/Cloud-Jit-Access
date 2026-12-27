"""Read-only list of aws account rows an admin curated (`roles_managed_by_sync` is False).

Usage:
    AWS_PROFILE=jit-operator AWS_DEFAULT_REGION=us-east-1 \\
        .venv/bin/python scripts/list_curated_aws_rows.py

Run it before deploying the sandbox safety layer and confirm the count. The first syncs close
rows (empty catalog) until each is tag-checked; a curated row's roles are stashed in
`available_roles_stash` and restored when the row opens, so every row listed here should come
back with its exact roles once no aws row lacks `pool_checked`.

One JSON line per row (account id, role names, stash role names, pool state), then a final
`{"curated_rows": N}` line. Never prints account names. Exit 0 always: it only reports.
"""

import json
import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from scripts._picker_projection_common import scan_provider_rows  # noqa: E402  # after the sys.path bootstrap

PROVIDER = "aws"


def _role_names(roles) -> list[str]:
    return sorted(role.get("name", "") for role in roles or [] if isinstance(role, dict))


def curated_rows(rows: list[dict]) -> list[dict]:
    return [row for row in rows if row.get("roles_managed_by_sync") is False]


def describe(row: dict) -> dict:
    return {
        "account_id": row["account_id"],
        "roles": _role_names(row.get("available_roles")),
        "stashed_roles": _role_names(row.get("available_roles_stash")),
        "sandbox_pool": row.get("sandbox_pool"),
        "pool_checked": row.get("pool_checked"),
    }


def main() -> int:
    rows = curated_rows(scan_provider_rows(PROVIDER))
    for row in sorted(rows, key=lambda r: r["account_id"]):
        print(json.dumps(describe(row)))
    print(json.dumps({"curated_rows": len(rows)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
