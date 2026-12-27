"""Rebuild the account-picker projection for one or more providers, by hand.

Usage:
    AWS_PROFILE=jit-operator AWS_DEFAULT_REGION=us-east-1 \\
        .venv/bin/python scripts/rebuild_picker_projection.py <provider> [<provider> ...] [--force]

Takes the ids from a consistent, provider-filtered Scan of the Accounts base table,
then runs the same publish function the sync uses, so every guard applies. Prints
one JSON line per provider on stdout and exits 1 unless every outcome is "written".

--force writes unconditionally, skipping the generation fence and the shrink
guard. The oversize rule still applies. Use it only after a human has checked
why the fence refused, since refused_not_newer usually means clock skew between
this machine and the sync Lambda.

Fail-fast: if a provider's scan raises, the run stops there and the remaining providers
are not attempted.
"""

import argparse
import json
import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from scripts._picker_projection_common import scan_provider_rows  # noqa: E402  # after the sys.path bootstrap
from src.services.picker_projection import publish_picker_projection  # noqa: E402


def rebuild_provider(provider: str, *, force: bool) -> tuple[dict, str]:
    ids = [row["account_id"] for row in scan_provider_rows(provider)]
    outcome = publish_picker_projection(provider, ids, force=force)
    return {"provider": provider, "ids": len(ids), "outcome": outcome}, outcome


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Rebuild the account-picker projection from the Accounts base table.",
        epilog="Requires AWS_PROFILE=jit-operator and AWS_DEFAULT_REGION=us-east-1. "
        "Fail-fast: if one provider's scan raises, the remaining providers are not attempted.",
    )
    parser.add_argument("providers", nargs="+", help="provider names, for example aws tencent alicloud")
    parser.add_argument("--force", action="store_true", help="write unconditionally (skips the fence and shrink guard)")
    args = parser.parse_args(argv)

    exit_code = 0
    for provider in args.providers:
        line, outcome = rebuild_provider(provider, force=args.force)
        print(json.dumps(line))
        if outcome == "refused_not_newer":
            print(
                f"refused_not_newer provider={provider}: the stored projection is at least as new as this build. "
                "Possible clock skew between this machine and the sync Lambda. "
                "Re-run with --force only after checking why, because it overwrites the stored row.",
                file=sys.stderr,
            )
        if outcome != "written":
            exit_code = 1
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
