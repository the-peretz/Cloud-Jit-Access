from decimal import Decimal

import pytest

from src.core.account_picker import (
    SUGGESTION_OPTION_CAP,
    ClassifiedRows,
    Entry,
    ProjectionInvalid,
    build_projection_item,
    build_tombstone_item,
    item_size_bytes,
    match_entries,
    options_from_entries,
    parse_projection,
)

GENERATION = 1760169612345678  # 2025-10-11T08:00:12.345678Z


def _classified(*entries, excluded=None, table_rows=None):
    return ClassifiedRows(
        entries=list(entries),
        excluded=excluded or {},
        table_rows=table_rows if table_rows is not None else len(entries),
    )


def _ok_item(entries=None, **overrides):
    if entries is None:
        entries = [{"i": "111111111111", "n": "Prod"}]
    item = {
        "version": 1,
        "state": "ok",
        "provider": "aws",
        "generation": GENERATION,
        "generated_at": "2025-10-11T08:00:12Z",
        "table_rows": len(entries),
        "valid_rows": len(entries),
        "excluded": {},
        "entries": entries,
    }
    item.update(overrides)
    return item


def test_item_shape_and_p_only_when_permanent():
    classified = _classified(
        Entry(account_id="111111111111", name="Prod", permanent=False),
        Entry(account_id="210987654321", name="legacy", permanent=True),
        excluded={"missing_roles": 2},
        table_rows=5,
    )
    item = build_projection_item("aws", classified, generation=GENERATION)
    assert item == {
        "version": 1,
        "state": "ok",
        "provider": "aws",
        "generation": GENERATION,
        "generated_at": "2025-10-11T08:00:12Z",
        "table_rows": 5,
        "valid_rows": 2,
        "excluded": {"missing_roles": 2},
        "entries": [
            {"i": "111111111111", "n": "Prod"},
            {"i": "210987654321", "n": "legacy", "p": 1},
        ],
    }


def test_generated_at_is_the_iso_of_generation():
    item = build_projection_item("aws", _classified(), generation=GENERATION)
    assert item["generated_at"] == "2025-10-11T08:00:12Z"
    assert item["valid_rows"] == 0
    assert item["entries"] == []


def test_tombstone_item_shape():
    item = build_tombstone_item("aws", generation=GENERATION, table_rows=294, size_bytes=310_000)
    assert item == {
        "version": 1,
        "state": "unavailable",
        "reason": "oversize",
        "provider": "aws",
        "generation": GENERATION,
        "generated_at": "2025-10-11T08:00:12Z",
        "table_rows": 294,
        "bytes": 310_000,
    }


def test_item_size_is_compact_utf8_json():
    value = {"a": "é"}
    assert item_size_bytes(value) == len('{"a":"é"}'.encode("utf-8"))


def test_parse_roundtrips_decimals_from_dynamodb():
    stored = {
        "version": Decimal("1"),
        "state": "ok",
        "provider": "aws",
        "generation": Decimal(str(GENERATION)),
        "generated_at": "2025-10-11T08:00:12Z",
        "table_rows": Decimal("2"),
        "valid_rows": Decimal("2"),
        "excluded": {},
        "entries": [
            {"i": "111111111111", "n": "Prod"},
            {"i": "210987654321", "n": "legacy", "p": Decimal("1")},
        ],
    }
    parsed = parse_projection(stored, "aws")
    assert parsed.state == "ok"
    assert parsed.generation == GENERATION
    assert parsed.valid_rows == 2
    assert parsed.entries == (
        Entry(account_id="111111111111", name="Prod", permanent=False),
        Entry(account_id="210987654321", name="legacy", permanent=True),
    )


REJECT_CASES = [
    pytest.param(lambda item: item.update(version=2), "wrong_version", id="wrong_version"),
    pytest.param(lambda item: item.update(version=True), "version_not_integer", id="bool_version"),
    pytest.param(lambda item: item.update(provider="alicloud"), "wrong_provider", id="wrong_provider"),
    pytest.param(lambda item: item.update(state="bogus"), "unknown_state", id="unknown_state"),
    pytest.param(lambda item: item.update(entries="not-a-list"), "entries_not_list", id="entries_not_list"),
    pytest.param(
        lambda item: item.update(entries=[{"i": "111111111111"}]), "entry_field_not_string", id="entry_missing_n"
    ),
    pytest.param(lambda item: item.update(entries=[{"n": "Prod"}]), "entry_field_not_string", id="entry_missing_i"),
    pytest.param(
        lambda item: item.update(entries=[{"i": " 111 ", "n": "Prod"}]), "entry_invalid_account_id", id="untrimmed_id"
    ),
    pytest.param(
        lambda item: item.update(entries=[{"i": "111111111111", "n": " Prod"}]),
        "entry_invalid_account_name",
        id="untrimmed_name",
    ),
    pytest.param(
        lambda item: item.update(
            entries=[{"i": "111111111111", "n": "a"}, {"i": "111111111111", "n": "b"}], valid_rows=2
        ),
        "duplicate_account_id",
        id="duplicate_id",
    ),
    pytest.param(lambda item: item.update(valid_rows=3), "valid_rows_mismatch", id="valid_rows_mismatch"),
    pytest.param(lambda item: item.update(valid_rows=1.0), "valid_rows_not_integer", id="valid_rows_float"),
    pytest.param(
        lambda item: item.update(valid_rows=Decimal("1.5")), "valid_rows_not_integer", id="valid_rows_non_integral"
    ),
    pytest.param(
        lambda item: item.update(entries=[{"i": "1" * 76, "n": "x"}], valid_rows=1),
        "entry_account_id_too_long",
        id="id_over_75",
    ),
    pytest.param(
        lambda item: item.update(entries=[{"i": "111111111111", "n": "x" * 80}]),
        "entry_account_label_too_long",
        id="label_over_75",
    ),
    pytest.param(
        lambda item: item.update(generation=float(GENERATION)), "generation_not_integer", id="generation_float"
    ),
    pytest.param(lambda item: item.update(generation=True), "generation_not_integer", id="generation_bool"),
    pytest.param(
        lambda item: item.update(generation="1760169612345678"), "generation_not_integer", id="generation_str"
    ),
    pytest.param(lambda item: item.update(generation=Decimal("NaN")), "generation_not_integer", id="generation_nan"),
    pytest.param(lambda item: item.update(generation=Decimal("sNaN")), "generation_not_integer", id="generation_snan"),
    pytest.param(
        lambda item: item.update(generation=Decimal("1E+999999999")), "generation_out_of_range", id="generation_huge"
    ),
    pytest.param(lambda item: item.update(table_rows=None), "table_rows_not_integer", id="table_rows_none"),
    pytest.param(lambda item: item.pop("valid_rows"), "missing_valid_rows", id="valid_rows_missing"),
    pytest.param(
        lambda item: item.update(entries=[{"i": "111111111111", "n": "Prod", "p": True}], valid_rows=1),
        "entry_p_not_one",
        id="p_true",
    ),
    pytest.param(
        lambda item: item.update(entries=[{"i": "111111111111", "n": "Prod", "p": "1"}], valid_rows=1),
        "p_not_integer",
        id="p_str",
    ),
    pytest.param(
        lambda item: item.update(entries=[{"i": "111111111111", "n": "Prod", "p": 2}], valid_rows=1),
        "entry_p_not_one",
        id="p_two",
    ),
    pytest.param(
        lambda item: item.update(entries=[{"i": "111111111111", "n": "Prod", "p": 1.0}], valid_rows=1),
        "p_not_integer",
        id="p_float",
    ),
    pytest.param(lambda item: item.update(entries=[None], valid_rows=1), "entry_not_mapping", id="entry_not_dict"),
    pytest.param(
        lambda item: item.update(entries=["111111111111"], valid_rows=1), "entry_not_mapping", id="entry_is_string"
    ),
    pytest.param(
        lambda item: item.update(entries=[{"i": ["x"], "n": "Prod"}], valid_rows=1),
        "entry_field_not_string",
        id="id_not_str",
    ),
    pytest.param(
        lambda item: item.update(entries=[{"i": "111111111111", "n": "Prod", "zz": 1}], valid_rows=1),
        "entry_unknown_key",
        id="unknown_entry_key",
    ),
]


@pytest.mark.parametrize("mutate, reason", REJECT_CASES)
def test_parse_rejects(mutate, reason):
    item = _ok_item()
    mutate(item)
    with pytest.raises(ProjectionInvalid) as error:
        parse_projection(item, "aws")
    assert error.value.reason == reason


@pytest.mark.parametrize(
    "value, reason",
    [
        pytest.param(None, "not_a_mapping", id="none"),
        pytest.param("row", "not_a_mapping", id="string"),
        pytest.param(7, "not_a_mapping", id="int"),
        pytest.param(["x"], "not_a_mapping", id="list"),
        pytest.param({"version": 1}, "missing_provider", id="missing_provider"),
    ],
)
def test_parse_rejects_non_mapping_and_incomplete_rows_with_projection_invalid(value, reason):
    with pytest.raises(ProjectionInvalid) as error:
        parse_projection(value, "aws")
    assert error.value.reason == reason


def test_tombstone_parses_as_unavailable():
    tombstone = build_tombstone_item("aws", generation=GENERATION, table_rows=294, size_bytes=310_000)
    parsed = parse_projection(tombstone, "aws")
    assert parsed.state == "unavailable"
    assert parsed.generation == GENERATION
    assert parsed.entries == ()


def test_tombstone_still_validates_version_provider_and_generation():
    tombstone = build_tombstone_item("aws", generation=GENERATION, table_rows=294, size_bytes=310_000)
    with pytest.raises(ProjectionInvalid):
        parse_projection({**tombstone, "provider": "alicloud"}, "aws")
    with pytest.raises(ProjectionInvalid):
        parse_projection({**tombstone, "version": 2}, "aws")
    with pytest.raises(ProjectionInvalid):
        parse_projection({k: v for k, v in tombstone.items() if k != "generation"}, "aws")


def _entries(*pairs):
    return [Entry(account_id=account_id, name=name, permanent=False) for account_id, name in pairs]


def test_match_uses_casefold_not_lower():
    entries = _entries(("111111111111", "Straße Prod"))
    assert [e.account_id for e in match_entries(entries, "strasse", refuse_permanent=False).entries] == ["111111111111"]


def test_match_turkish_dotted_capital_i():
    # casefold("İ") keeps a combining dot, so "istanbul" does not match "İstanbul". That is the grant
    # path's behaviour too (_account_row_matches casefolds the same way), so the projection must agree.
    entries = _entries(("111111111111", "İstanbul"))
    assert [e.account_id for e in match_entries(entries, "İSTANBUL", refuse_permanent=False).entries] == [
        "111111111111"
    ]
    assert match_entries(entries, "istanbul", refuse_permanent=False).entries == []


def test_match_by_account_id_substring():
    entries = _entries(("123456789012", "acme-prod"), ("210987654321", "legacy"))
    result = match_entries(entries, "456789", refuse_permanent=False)
    assert [e.account_id for e in result.entries] == ["123456789012"]


def test_empty_term_returns_everything():
    entries = _entries(("1", "a"), ("2", "b"))
    assert match_entries(entries, "", refuse_permanent=False).entries == entries
    assert match_entries(entries, None, refuse_permanent=False).entries == entries


def test_refuse_permanent_drops_marked_entries_and_counts_them():
    entries = [
        Entry(account_id="1", name="admin-a", permanent=True),
        Entry(account_id="2", name="admin-b", permanent=True),
        Entry(account_id="3", name="read", permanent=False),
    ]
    kept = match_entries(entries, "", refuse_permanent=True)
    assert [e.account_id for e in kept.entries] == ["3"]
    assert kept.permanent_excluded == 2

    shown = match_entries(entries, "", refuse_permanent=False)
    assert [e.account_id for e in shown.entries] == ["1", "2", "3"]
    assert shown.permanent_excluded == 0


def test_permanent_excluded_counts_only_matches_of_the_term():
    entries = [
        Entry(account_id="1", name="admin-a", permanent=True),
        Entry(account_id="2", name="billing", permanent=True),
    ]
    result = match_entries(entries, "admin", refuse_permanent=True)
    assert result.entries == []
    assert result.permanent_excluded == 1


def test_match_is_uncapped_and_keeps_stored_order():
    entries = [Entry(account_id=str(n).zfill(12), name="same", permanent=False) for n in range(150)]
    result = match_entries(entries, "same", refuse_permanent=False)
    assert [e.account_id for e in result.entries] == [e.account_id for e in entries]


def test_options_cap_is_100_and_takes_the_first_sorted():
    assert SUGGESTION_OPTION_CAP == 100
    entries = [Entry(account_id=str(n).zfill(12), name=f"acct-{n:03d}", permanent=False) for n in range(150)]
    options = options_from_entries(entries, "aws")
    assert len(options) == 100
    assert options[0] == {"text": {"type": "plain_text", "text": "acct-000 (000000000000)"}, "value": "000000000000"}
    assert options[-1]["value"] == "000000000099"


def test_100_and_101_matches():
    hundred = [Entry(account_id=str(n).zfill(12), name="x", permanent=False) for n in range(100)]
    assert len(options_from_entries(hundred, "aws")) == 100
    assert len(options_from_entries(hundred + [Entry("999999999999", "x", False)], "aws")) == 100
    assert len(options_from_entries(hundred[:99], "aws")) == 99


def test_projection_is_far_smaller_than_the_rows():
    entries = [Entry(account_id=f"{n:012d}", name=f"acme-account-{n:03d}", permanent=False) for n in range(294)]
    item = build_projection_item("aws", _classified(*entries), generation=GENERATION)
    size = item_size_bytes(item)
    assert size < 25 * 1024
    assert size > 10 * 1024
