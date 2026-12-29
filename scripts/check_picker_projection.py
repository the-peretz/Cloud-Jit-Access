"""Read-only shadow check of the account-picker projection against the Accounts base table.

Usage:
    AWS_PROFILE=jit-operator AWS_DEFAULT_REGION=us-east-1 \\
        .venv/bin/python scripts/check_picker_projection.py --provider P [--provider P ...] [--expected-ids-file F]

--provider is REQUIRED and repeatable: name every provider you intend to enable. aws-gov
only while its flag is on. A provider you do not list is NOT checked, and the exit code
says nothing about it.

Two checks per provider, both read-only:

STORED: the projection's entries and their p markers (set only when EVERY role is permanent; a
mixed account carries no marker) must equal what the validator says
about the live rows with permanent-role refusal disabled. Every structurally valid row
is expected, so a valid row the projection lacks fails, and so does a projection entry
with no valid row. With no independent id list a stale extra row cannot be told from an
omitted account, so both fail: that is deliberate.

EFFECTIVE: under both states of grants.refuse_permanent_roles, the uncapped match sets
from the projection reader and from the validator over the live rows must be identical
for every account id, every single character in [a-z0-9_-], and the 20 most frequent
name tokens of three or more characters.

--expected-ids-file is a JSON object mapping provider to a list of account ids that were
verified independently (for example from the provider's own account list). It adds an
informational extra_in_table list, and does not change the verdict.

Output is one JSON line per provider, with ids and counts only and never account names.
Exit 1 unless every provider is ok.
"""

import argparse
import json
import os
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass, field

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from scripts._picker_projection_common import scan_provider_rows  # noqa: E402  # after the sys.path bootstrap
from src.core.account_picker import (  # noqa: E402
    AccountOptionValidationError,
    ProjectionInvalid,
    build_account_option,
    catalog_marker,
    match_entries,
    parse_projection,
    projection_key,
)
from src.services.dynamo import _account_row_matches, get_config_value  # noqa: E402
from src.services.revocation import RoleCatalogValidationError, validate_account_role_catalog  # noqa: E402

SINGLE_CHARACTERS = "abcdefghijklmnopqrstuvwxyz0123456789_-"
TOKEN_TOP_N = 20
TOKEN_MIN_LENGTH = 3
FLAG_STATES = (("refuse_off", False), ("refuse_on", True))


@dataclass
class CheckReport:
    missing_from_projection: list[str] = field(default_factory=list)
    phantom_in_projection: list[str] = field(default_factory=list)
    marker_mismatches: list[str] = field(default_factory=list)
    name_mismatches: list[str] = field(default_factory=list)
    effective_diffs: dict[str, list[str]] = field(default_factory=lambda: {"refuse_off": [], "refuse_on": []})
    extra_in_table: list[str] | None = None
    reason: str | None = None
    ok: bool = False


@dataclass(frozen=True)
class _Expected:
    name: str
    permanent: bool


def _validated_roles(row: dict, provider: str, refuse_permanent_roles: bool) -> list[dict] | None:
    try:
        roles = validate_account_role_catalog(row, provider, refuse_permanent_roles=refuse_permanent_roles)
        build_account_option(row, provider)
    except (RoleCatalogValidationError, AccountOptionValidationError):
        return None
    return roles


def _name_tokens(rows: list[dict]) -> list[str]:
    # One count per row, so a token repeated inside a single name does not outrank a spread one.
    counts: Counter[str] = Counter()
    for row in rows:
        name = row.get("account_name")
        if isinstance(name, str):
            counts.update(
                {token for token in re.findall(r"[^\W_]+", name.casefold()) if len(token) >= TOKEN_MIN_LENGTH}
            )
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return [token for token, _ in ranked[:TOKEN_TOP_N]]


def _effective_diffs(rows, entries, provider, ids, tokens) -> dict[str, list[str]]:
    # Token terms are labelled by rank, not by text, so a diff line never carries name text.
    labelled = [(term, term) for term in ids + list(SINGLE_CHARACTERS)]
    labelled += [(term, f"name_token[{rank}]") for rank, term in enumerate(tokens)]
    diffs: dict[str, list[str]] = {}
    for state_label, refuse in FLAG_STATES:
        reference_rows = {}
        for row in rows:
            if _validated_roles(row, provider, refuse) is not None:
                reference_rows[row["account_id"]] = row
        state_diffs = []
        for term, label in labelled:
            needle = term.casefold()
            reference = {account_id for account_id, row in reference_rows.items() if _account_row_matches(row, needle)}
            projection = {entry.account_id for entry in match_entries(entries, term, refuse_permanent=refuse).entries}
            if reference != projection:
                only_projection = ",".join(sorted(projection - reference))
                only_reference = ",".join(sorted(reference - projection))
                state_diffs.append(
                    f"{label}: only_in_projection=[{only_projection}] only_in_reference=[{only_reference}]"
                )
        diffs[state_label] = state_diffs
    return diffs


def check_provider(
    rows: list[dict],
    projection_value: dict | None,
    provider: str,
    *,
    expected_ids: set[str] | None = None,
) -> CheckReport:
    extra = None
    if expected_ids is not None:
        extra = sorted({row["account_id"] for row in rows if isinstance(row.get("account_id"), str)} - expected_ids)

    if projection_value is None:
        return CheckReport(extra_in_table=extra, reason="projection_absent")
    try:
        parsed = parse_projection(projection_value, provider)
    except ProjectionInvalid as error:
        return CheckReport(extra_in_table=extra, reason=f"projection_invalid:{error.reason}")
    if parsed.state == "unavailable":
        return CheckReport(extra_in_table=extra, reason="projection_tombstone")

    expected: dict[str, _Expected] = {}
    for row in rows:
        roles = _validated_roles(row, provider, refuse_permanent_roles=False)
        if roles is None:
            continue
        permanent = catalog_marker(roles)
        expected[row["account_id"]] = _Expected(name=row["account_name"], permanent=permanent)

    entries = {entry.account_id: entry for entry in parsed.entries}
    shared = set(expected) & set(entries)
    report = CheckReport(
        missing_from_projection=sorted(set(expected) - set(entries)),
        phantom_in_projection=sorted(set(entries) - set(expected)),
        marker_mismatches=sorted(i for i in shared if expected[i].permanent != entries[i].permanent),
        name_mismatches=sorted(i for i in shared if expected[i].name != entries[i].name),
        extra_in_table=extra,
    )

    ids = sorted({row["account_id"] for row in rows if isinstance(row.get("account_id"), str)} | set(entries))
    tokens = _name_tokens(rows)
    report.effective_diffs = _effective_diffs(rows, parsed.entries, provider, ids, tokens)

    report.ok = not (
        report.missing_from_projection
        or report.phantom_in_projection
        or report.marker_mismatches
        or report.name_mismatches
        or any(report.effective_diffs.values())
    )
    return report


def load_expected_ids(path: str) -> dict[str, set[str]]:
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict) or not all(
        isinstance(values, list) and all(isinstance(value, str) for value in values) for values in data.values()
    ):
        raise ValueError("expected a JSON object mapping provider to a list of account id strings")
    return {provider: set(values) for provider, values in data.items()}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only shadow check of the account-picker projection against the Accounts base table.",
        epilog="Requires AWS_PROFILE=jit-operator and AWS_DEFAULT_REGION=us-east-1.",
    )
    parser.add_argument(
        "--provider",
        action="append",
        dest="providers",
        required=True,
        help="provider to check, repeatable and required. Name every provider you intend to enable; "
        "aws-gov only while its flag is on. A provider you do not list is NOT checked.",
    )
    parser.add_argument(
        "--expected-ids-file",
        help='JSON object {"<provider>": ["<account id>", ...]} of independently verified ids (adds extra_in_table)',
    )
    args = parser.parse_args(argv)

    expected_by_provider: dict[str, set[str]] = {}
    if args.expected_ids_file:
        try:
            expected_by_provider = load_expected_ids(args.expected_ids_file)
        except (OSError, ValueError) as error:
            parser.error(f"--expected-ids-file: {error}")
        unlisted = [provider for provider in args.providers if provider not in expected_by_provider]
        if unlisted:
            # Fail fast: a provider with no independent ids cannot be checked for extras, so reject the file.
            parser.error(f"--expected-ids-file has no key for checked provider(s): {', '.join(unlisted)}")

    exit_code = 0
    for provider in args.providers:
        rows = scan_provider_rows(provider)
        projection_value = get_config_value(projection_key(provider), consistent=True)
        report = check_provider(
            rows,
            projection_value,
            provider,
            expected_ids=expected_by_provider.get(provider),
        )
        line = {"provider": provider, "table_rows": len(rows), **asdict(report)}
        if line["extra_in_table"] is None:
            # Without --expected-ids-file the extras are not computed, so the key is omitted rather than null.
            del line["extra_in_table"]
        print(json.dumps(line))
        if not report.ok:
            exit_code = 1
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
