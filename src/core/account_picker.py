"""Account picker option building and row classification.

Lean by contract: stdlib plus the two service modules below, no ``os.environ``
and no ``boto3``. Later picker modules import this one, so anything heavier
belongs in the caller, not here.
"""

import json
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Iterable, Sequence

from src.services.notifications import format_account_label
from src.services.revocation import RoleCatalogValidationError, validate_account_role_catalog

PROJECTION_VERSION = 1
KEY_PREFIX = "picker_projection#"
PROJECTION_FLAG = "slack.account_search_projection"

OVERSIZE_BYTES = 300 * 1024
RECOVERY_BYTES = 270 * 1024
SIZE_WARN_BYTES = 240 * 1024
SHRINK_RATIO = 0.5
SHRINK_MIN_PREVIOUS = 20
SUGGESTION_OPTION_CAP = 100
SLACK_OPTION_FIELD_MAX_LENGTH = 75


def projection_key(provider: str) -> str:
    return f"{KEY_PREFIX}{provider}"


class AccountOptionValidationError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def build_account_option(account: dict, cloud_provider: str) -> dict:
    account_id = account.get("account_id")
    if not isinstance(account_id, str) or not account_id.strip() or account_id != account_id.strip():
        raise AccountOptionValidationError("invalid_account_id")
    if len(account_id) > SLACK_OPTION_FIELD_MAX_LENGTH:
        raise AccountOptionValidationError("account_id_too_long")

    account_name = account.get("account_name")
    if not isinstance(account_name, str) or not account_name.strip() or account_name != account_name.strip():
        raise AccountOptionValidationError("invalid_account_name")

    label = format_account_label(account_name, account_id, cloud_provider)
    if len(label) > SLACK_OPTION_FIELD_MAX_LENGTH:
        raise AccountOptionValidationError("account_label_too_long")

    return {
        "text": {"type": "plain_text", "text": label},
        "value": account_id,
    }


@dataclass(frozen=True)
class Entry:
    account_id: str
    name: str
    permanent: bool


@dataclass
class ClassifiedRows:
    entries: list[Entry] = field(default_factory=list)
    excluded: dict[str, int] = field(default_factory=dict)
    table_rows: int = 0


def catalog_marker(roles: Sequence[dict]) -> bool:
    """The projection's ``p`` marker: every role is permanent, so the account has nothing refusable-free to offer."""
    return bool(roles) and all(role.get("time_limited") is False for role in roles)


def classify_rows(rows: Iterable[dict], provider: str) -> ClassifiedRows:
    entries = []
    excluded = Counter()
    table_rows = 0
    for row in rows:
        table_rows += 1
        try:
            # The permanent-role flag is deliberately not read here: classification reports
            # permanent roles as a marker instead of excluding them. The marker means every role is
            # permanent: the validator drops a permanent role and keeps the account, so only an
            # account left with no role is hidden.
            roles = validate_account_role_catalog(row, provider, refuse_permanent_roles=False)
            build_account_option(row, provider)
        except (RoleCatalogValidationError, AccountOptionValidationError) as error:
            excluded[error.code] += 1
            continue
        entries.append(
            Entry(
                account_id=row["account_id"],
                name=row["account_name"],
                permanent=catalog_marker(roles),
            )
        )
    entries.sort(key=lambda entry: (entry.name.casefold(), entry.account_id))
    return ClassifiedRows(entries=entries, excluded=dict(excluded), table_rows=table_rows)


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MAX_INT = 2**63


def _generated_at(generation: int) -> str:
    return (_EPOCH + timedelta(microseconds=generation)).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_projection_item(provider: str, classified: ClassifiedRows, *, generation: int) -> dict:
    entries = []
    for entry in classified.entries:
        item = {"i": entry.account_id, "n": entry.name}
        if entry.permanent:
            item["p"] = 1
        entries.append(item)
    return {
        "version": PROJECTION_VERSION,
        "state": "ok",
        "provider": provider,
        "generation": generation,
        "generated_at": _generated_at(generation),
        "table_rows": classified.table_rows,
        "valid_rows": len(classified.entries),
        "excluded": dict(classified.excluded),
        "entries": entries,
    }


def build_tombstone_item(provider: str, *, generation: int, table_rows: int, size_bytes: int) -> dict:
    return {
        "version": PROJECTION_VERSION,
        "state": "unavailable",
        "reason": "oversize",
        "provider": provider,
        "generation": generation,
        "generated_at": _generated_at(generation),
        "table_rows": table_rows,
        "bytes": size_bytes,
    }


def item_size_bytes(value: dict) -> int:
    return len(json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


class ProjectionInvalid(ValueError):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class ParsedProjection:
    state: str
    generation: int
    valid_rows: int
    entries: tuple[Entry, ...]


def _integer(value: object, field_name: str) -> int:
    # DynamoDB returns every number as Decimal. Non-finite and huge values are refused before any int()
    # conversion, because int() of a Decimal with a large exponent allocates that many digits.
    if isinstance(value, bool):
        raise ProjectionInvalid(f"{field_name}_not_integer")
    if isinstance(value, int):
        number = value
    elif isinstance(value, Decimal):
        if not value.is_finite():
            raise ProjectionInvalid(f"{field_name}_not_integer")
        # adjusted() is the magnitude's exponent and is safe for any finite Decimal; arithmetic on
        # 1E+999999999 raises decimal.Overflow, so the range is decided before any comparison.
        if value.adjusted() >= len(str(_MAX_INT)):
            raise ProjectionInvalid(f"{field_name}_out_of_range")
        if value != value.to_integral_value():
            raise ProjectionInvalid(f"{field_name}_not_integer")
        number = int(value)
    else:
        raise ProjectionInvalid(f"{field_name}_not_integer")
    if not 0 <= number < _MAX_INT:
        raise ProjectionInvalid(f"{field_name}_out_of_range")
    return number


def _field(item: dict, name: str) -> object:
    if name not in item:
        raise ProjectionInvalid(f"missing_{name}")
    return item[name]


def _parse_entry(raw: object, provider: str) -> Entry:
    if not isinstance(raw, dict):
        raise ProjectionInvalid("entry_not_mapping")
    unknown = set(raw) - {"i", "n", "p"}
    if unknown:
        raise ProjectionInvalid("entry_unknown_key")
    account_id = raw.get("i")
    name = raw.get("n")
    if not isinstance(account_id, str) or not isinstance(name, str):
        raise ProjectionInvalid("entry_field_not_string")
    try:
        build_account_option({"account_id": account_id, "account_name": name}, provider)
    except AccountOptionValidationError as error:
        raise ProjectionInvalid(f"entry_{error.code}") from error
    permanent = False
    if "p" in raw:
        marker = raw["p"]
        if isinstance(marker, bool) or _integer(marker, "p") != 1:
            raise ProjectionInvalid("entry_p_not_one")
        permanent = True
    return Entry(account_id=account_id, name=name, permanent=permanent)


def parse_projection(value: object, provider: str) -> ParsedProjection:
    if not isinstance(value, dict):
        raise ProjectionInvalid("not_a_mapping")
    if _integer(_field(value, "version"), "version") != PROJECTION_VERSION:
        raise ProjectionInvalid("wrong_version")
    if _field(value, "provider") != provider:
        raise ProjectionInvalid("wrong_provider")
    generation = _integer(_field(value, "generation"), "generation")
    state = _field(value, "state")
    if state == "unavailable":
        return ParsedProjection(state="unavailable", generation=generation, valid_rows=0, entries=())
    if state != "ok":
        raise ProjectionInvalid("unknown_state")

    _integer(_field(value, "table_rows"), "table_rows")
    valid_rows = _integer(_field(value, "valid_rows"), "valid_rows")
    raw_entries = _field(value, "entries")
    if not isinstance(raw_entries, list):
        raise ProjectionInvalid("entries_not_list")
    if valid_rows != len(raw_entries):
        raise ProjectionInvalid("valid_rows_mismatch")

    entries = []
    seen_ids = set()
    for raw in raw_entries:
        entry = _parse_entry(raw, provider)
        if entry.account_id in seen_ids:
            raise ProjectionInvalid("duplicate_account_id")
        seen_ids.add(entry.account_id)
        entries.append(entry)
    return ParsedProjection(state="ok", generation=generation, valid_rows=valid_rows, entries=tuple(entries))


@dataclass
class MatchResult:
    entries: list[Entry]
    permanent_excluded: int


def match_entries(entries: Sequence[Entry], search: str | None, *, refuse_permanent: bool) -> MatchResult:
    # casefold, not lower: the grant path matches with casefold, so the projection must agree with it.
    term = search.casefold() if isinstance(search, str) and search else None
    matched = []
    permanent_excluded = 0
    for entry in entries:
        if term is not None and term not in entry.name.casefold() and term not in entry.account_id.casefold():
            continue
        if refuse_permanent and entry.permanent:
            permanent_excluded += 1
            continue
        matched.append(entry)
    return MatchResult(entries=matched, permanent_excluded=permanent_excluded)


def options_from_entries(entries: Sequence[Entry], provider: str, cap: int = SUGGESTION_OPTION_CAP) -> list[dict]:
    return [
        build_account_option({"account_id": entry.account_id, "account_name": entry.name}, provider)
        for entry in entries[:cap]
    ]
