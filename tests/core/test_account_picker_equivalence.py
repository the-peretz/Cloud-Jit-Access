"""Projection reader equals the live path on complete, uncapped match sets (spec §10). Pure Python, no AWS."""

import random
from decimal import Decimal

import pytest

from src.core.account_picker import (
    SUGGESTION_OPTION_CAP,
    build_account_option,
    build_projection_item,
    classify_rows,
    match_entries,
    options_from_entries,
    parse_projection,
)
from src.services import dynamo
from src.services.revocation import RoleCatalogValidationError, validate_account_role_catalog

PROVIDER = "aws"
FLAG_ENV = "FLAG_GRANTS_REFUSE_PERMANENT_ROLES"
NAME_POOL = [
    "acme-prod",
    "Straße Prod",
    "İstanbul",
    "Zürich-Ops",
    "日本 billing",
    "ÉCOLE-dev",
    "Ωmega",
    "legacy",
    "ADMIN-root",
    "x" * 60,
]
GENERATION = 1760169612345678
ROLE_SHAPES = ("timed", "timed", "timed", "permanent", "all_permanent", "missing", "over_long_label")


def _catalogue(count, seed):
    rng = random.Random(seed)
    rows = []
    for index in range(count):
        account_id = f"{rng.randrange(10**11, 10**12)}"
        name = f"{rng.choice(NAME_POOL)}-{index}"
        shape = rng.choice(ROLE_SHAPES)
        row = {"cloud_provider": PROVIDER, "account_id": account_id, "account_name": name}
        if shape == "missing":
            row["available_roles"] = [] if index % 2 else None
        else:
            roles = [{"name": "ReadAccess", "time_limited": True, "duration_hours": 4}]
            if shape == "permanent":
                roles.append({"name": "Admin", "time_limited": False})
            if shape == "all_permanent":
                roles = [{"name": "Admin", "time_limited": False}]
            row["available_roles"] = roles
            if shape == "over_long_label":
                row["account_name"] = name + "-" + "y" * 80
        rows.append(row)
    return rows


def _unique_ids(rows):
    seen = set()
    unique = []
    for row in rows:
        if row["account_id"] not in seen:
            seen.add(row["account_id"])
            unique.append(row)
    return unique


def _reference(rows, term):
    """The live path: dynamo's matcher, the real validator (reads the flag from env) and the option builder."""
    normalized = term.casefold() if term else None
    matched = set()
    for row in rows:
        if normalized is not None and not dynamo._account_row_matches(row, normalized):
            continue
        try:
            validate_account_role_catalog(row, PROVIDER)
            build_account_option(row, PROVIDER)
        except (RoleCatalogValidationError, ValueError):
            continue
        matched.add(row["account_id"])
    return matched


def _as_dynamo(value):
    """Mimic DynamoDB: every number comes back as Decimal."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return Decimal(value)
    if isinstance(value, dict):
        return {key: _as_dynamo(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_as_dynamo(item) for item in value]
    return value


def _reader_entries(rows):
    """What the reader sees: the writer's item, stored and read back, then parsed."""
    classified = classify_rows(rows, PROVIDER)
    parsed = parse_projection(_as_dynamo(build_projection_item(PROVIDER, classified, generation=GENERATION)), PROVIDER)
    assert parsed.state == "ok"
    assert len(parsed.entries) == len(classified.entries)
    return parsed.entries


def _projection(entries, term, flag_on):
    result = match_entries(entries, term, refuse_permanent=flag_on)
    options = options_from_entries(result.entries, PROVIDER, cap=len(entries) + 1)
    return {option["value"] for option in options}


def _terms(rows):
    rng = random.Random(7)
    terms = set()
    for row in rows:
        terms.add(row["account_id"])
    characters = set()
    for row in rows:
        characters.update(row["account_name"])
        characters.update(row["account_id"])
    terms.update(characters)
    terms.update("abcdefghijklmnopqrstuvwxyz0123456789")
    terms.update(["ß", "İ", "ss", "STR", "strasse", "ı"])
    for row in rng.sample(rows, min(20, len(rows))):
        name = row["account_name"].casefold()
        terms.add(name[:3])
        terms.add(name[1:4])
        terms.add(name[-2:])
        terms.add(row["account_id"][2:7])
    return sorted(term for term in terms if term)


@pytest.mark.parametrize("count", [1, 100, 294, 301, 1000])
@pytest.mark.parametrize("flag_value", ["true", "false"])
def test_complete_match_sets_equal_the_live_path(monkeypatch, count, flag_value):
    monkeypatch.setenv(FLAG_ENV, flag_value)
    flag_on = flag_value == "true"
    rows = _unique_ids(_catalogue(count, seed=count))
    entries = _reader_entries(rows)

    for term in _terms(rows) + [""]:
        expected = _reference(rows, term)
        actual = _projection(entries, term, flag_on)
        assert actual == expected, f"term={term!r} count={count} flag={flag_value}"


@pytest.mark.parametrize("count", [100, 294, 301, 1000])
@pytest.mark.parametrize("flag_value", ["true", "false"])
def test_capped_list_is_the_first_hundred_of_the_sorted_complete_match_set(monkeypatch, count, flag_value):
    monkeypatch.setenv(FLAG_ENV, flag_value)
    flag_on = flag_value == "true"
    rows = _unique_ids(_catalogue(count, seed=count + 1))
    entries = _reader_entries(rows)

    for term in ["", "a", "o", "-1", "-2"]:
        matched = match_entries(entries, term, refuse_permanent=flag_on).entries
        complete = options_from_entries(matched, PROVIDER, cap=len(matched) + 1)
        capped = options_from_entries(matched, PROVIDER)
        assert capped == complete[:SUGGESTION_OPTION_CAP]

        expected_order = sorted(
            (row for row in rows if row["account_id"] in _reference(rows, term)),
            key=lambda row: (row["account_name"].casefold(), row["account_id"]),
        )
        assert [option["value"] for option in capped] == [row["account_id"] for row in expected_order][
            :SUGGESTION_OPTION_CAP
        ]


def test_the_flag_actually_changes_the_reference_set(monkeypatch):
    # Guards against a vacuous equivalence: the permanent-role branch must be exercised.
    rows = _unique_ids(_catalogue(1000, seed=1000))
    monkeypatch.setenv(FLAG_ENV, "false")
    shown = _reference(rows, "")
    monkeypatch.setenv(FLAG_ENV, "true")
    refused = _reference(rows, "")
    assert refused < shown
