"""scripts/check_picker_projection.py -- the read-only shadow check, pure core.

Every test builds its projection either with the publisher's own item builder or
by editing that item, so a failing gate is always a real difference from the
live rows and never a fixture artefact.
"""

import copy

import pytest

from scripts.check_picker_projection import check_provider
from src.core.account_picker import build_projection_item, build_tombstone_item, classify_rows, projection_key

PROVIDER = "aws"
READ_ONLY = {"name": "ReadAccess", "time_limited": True, "duration_hours": 4}
PERMANENT = {"name": "Billing", "time_limited": False}


def _row(account_id, name, roles, provider=PROVIDER):
    return {
        "account_id": account_id,
        "account_name": name,
        "cloud_provider": provider,
        "available_roles": roles,
    }


@pytest.fixture
def rows():
    return [
        _row("111111111111", "Alpha Prod", [READ_ONLY]),
        _row("222222222222", "Beta Team", [PERMANENT]),
        _row("333333333333", "Gamma Missing Roles", []),
        _row("444444444444", "Delta Elsewhere", [READ_ONLY], provider="tencent"),
    ]


@pytest.fixture
def valid_rows(rows):
    return [rows[0], rows[1]]


def _projection(rows, provider=PROVIDER, generation=1000):
    return build_projection_item(provider, classify_rows(rows, provider), generation=generation)


def test_identical_projection_passes(rows):
    report = check_provider(rows, _projection(rows), PROVIDER)

    assert report.ok is True
    assert report.reason is None
    assert report.missing_from_projection == []
    assert report.phantom_in_projection == []
    assert report.marker_mismatches == []
    assert report.effective_diffs == {"refuse_off": [], "refuse_on": []}


def test_an_omitted_valid_account_fails(rows):
    projection = _projection(rows)
    projection["entries"] = [entry for entry in projection["entries"] if entry["i"] != "222222222222"]
    projection["valid_rows"] = len(projection["entries"])

    report = check_provider(rows, projection, PROVIDER)

    assert report.ok is False
    assert report.missing_from_projection == ["222222222222"]


def test_a_stale_extra_row_also_fails_the_bootstrap_gate(rows, valid_rows):
    # The table holds Beta (222), but the projection was built before Beta existed. Beta is
    # a valid row the projection lacks: that is indistinguishable from an omitted account, so it
    # fails with no independent id list, and still fails when the operator says Beta is real.
    projection = _projection([valid_rows[0]])

    report = check_provider(rows, projection, PROVIDER)
    with_ids = check_provider(rows, projection, PROVIDER, expected_ids={"111111111111", "222222222222"})

    assert report.ok is False
    assert report.missing_from_projection == ["222222222222"]
    assert with_ids.ok is False
    assert with_ids.missing_from_projection == ["222222222222"]


def test_a_phantom_entry_fails(rows):
    projection = _projection(rows)
    projection["entries"].append({"i": "999999999999", "n": "Ghost Account"})
    projection["valid_rows"] = len(projection["entries"])

    report = check_provider(rows, projection, PROVIDER)

    assert report.ok is False
    assert report.phantom_in_projection == ["999999999999"]


def test_a_permanent_marker_missing_from_the_projection_is_a_mismatch(rows):
    projection = _projection(rows)
    for entry in projection["entries"]:
        entry.pop("p", None)

    report = check_provider(rows, projection, PROVIDER)

    assert report.ok is False
    assert report.marker_mismatches == ["222222222222"]


def test_a_mixed_account_carries_no_marker_and_one_is_a_mismatch(rows):
    # Marker = every role permanent: one permanent + one time-limited role stays unmarked.
    mixed = _row("555555555555", "Epsilon Mixed", [PERMANENT, READ_ONLY])
    rows = rows + [mixed]
    projection = _projection(rows)
    assert not [e for e in projection["entries"] if e["i"] == "555555555555"][0].get("p")
    assert check_provider(rows, projection, PROVIDER).ok is True

    for entry in projection["entries"]:
        if entry["i"] == "555555555555":
            entry["p"] = 1
    assert check_provider(rows, projection, PROVIDER).marker_mismatches == ["555555555555"]


def test_a_permanent_marker_is_checked_against_the_refusal_disabled_validator(rows):
    # The row is permanent, so the stored entry must carry p; an entry carrying p on a
    # read-only account is also a mismatch.
    projection = _projection(rows)
    for entry in projection["entries"]:
        if entry["i"] == "111111111111":
            entry["p"] = 1

    report = check_provider(rows, projection, PROVIDER)

    assert report.ok is False
    assert report.marker_mismatches == ["111111111111"]


def test_p_markers_beyond_the_live_set_under_refusal_are_not_diffs(rows):
    # Under refusal the permanent account is excluded by match_entries exactly as the
    # validator excludes it, so its p marker is expected and is not an effective diff.
    projection = _projection(rows)

    report = check_provider(rows, projection, PROVIDER)

    assert [entry["i"] for entry in projection["entries"] if entry.get("p")] == ["222222222222"]
    assert report.effective_diffs["refuse_on"] == []
    assert report.ok is True


def test_a_marker_dropped_from_a_permanent_account_shows_under_refusal(rows):
    # Without p the projection reader would keep this account under refusal while the
    # validator excludes it, so the effective comparison must catch it.
    projection = _projection(rows)
    for entry in projection["entries"]:
        entry.pop("p", None)

    report = check_provider(rows, projection, PROVIDER)

    assert report.effective_diffs["refuse_on"], "dropping p must change the refuse_on match sets"
    assert any("only_in_projection" in line for line in report.effective_diffs["refuse_on"])
    assert report.ok is False


def test_name_mismatch_on_a_stored_entry_fails(rows):
    projection = _projection(rows)
    projection["entries"][0]["n"] = "Renamed Account"

    report = check_provider(rows, projection, PROVIDER)

    assert report.ok is False
    assert report.name_mismatches == ["111111111111"]


def test_effective_sets_match_under_both_flag_states(rows):
    report = check_provider(rows, _projection(rows), PROVIDER)

    assert set(report.effective_diffs) == {"refuse_off", "refuse_on"}
    assert all(diffs == [] for diffs in report.effective_diffs.values())


def test_effective_diff_lines_name_ids_not_name_text(rows):
    projection = _projection(rows)
    projection["entries"] = [entry for entry in projection["entries"] if entry["i"] != "111111111111"]
    projection["valid_rows"] = len(projection["entries"])

    report = check_provider(rows, projection, PROVIDER)
    lines = report.effective_diffs["refuse_off"]

    assert "111111111111: only_in_projection=[] only_in_reference=[111111111111]" in lines
    assert not any("Alpha" in line or "alpha" in line for line in lines)


def test_extra_in_table_appears_only_with_expected_ids(rows):
    projection = _projection(rows)

    without = check_provider(rows, projection, PROVIDER)
    with_ids = check_provider(rows, projection, PROVIDER, expected_ids={"111111111111", "222222222222"})

    assert without.extra_in_table is None
    # Invalid rows the operator did not expect are extras too; the cross-provider row is one.
    assert with_ids.extra_in_table == ["333333333333", "444444444444"]
    assert with_ids.ok is True


def test_absent_or_tombstone_projection_fails(rows):
    absent = check_provider(rows, None, PROVIDER)
    tombstone = check_provider(
        rows,
        build_tombstone_item(PROVIDER, generation=1000, table_rows=4, size_bytes=400_000),
        PROVIDER,
    )
    wrong_version = copy.deepcopy(_projection(rows))
    wrong_version["version"] = 99
    invalid = check_provider(rows, wrong_version, PROVIDER)

    assert absent.ok is False
    assert absent.reason == "projection_absent"
    assert tombstone.ok is False
    assert tombstone.reason == "projection_tombstone"
    assert invalid.ok is False
    assert invalid.reason.startswith("projection_invalid")


def test_projection_key_is_the_one_the_publisher_writes():
    assert projection_key(PROVIDER) == "picker_projection#aws"


@pytest.fixture
def moto_tables():
    import boto3
    from moto import mock_aws

    from src.config import get_table_name
    from src.services.dynamo import reset_dynamodb

    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=get_table_name("accounts"),
            KeySchema=[{"AttributeName": "account_id", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": "account_id", "AttributeType": "S"},
                {"AttributeName": "cloud_provider", "AttributeType": "S"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "cloud_provider-index",
                    "KeySchema": [{"AttributeName": "cloud_provider", "KeyType": "HASH"}],
                    "Projection": {"ProjectionType": "ALL"},
                }
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        client.create_table(
            TableName=get_table_name("config"),
            KeySchema=[{"AttributeName": "config_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "config_key", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        reset_dynamodb()
        yield boto3.resource("dynamodb", region_name="us-east-1")
        reset_dynamodb()


def test_cli_passes_after_a_rebuild_and_fails_without_one(moto_tables, capsys):
    import json

    from scripts.check_picker_projection import main as check_main
    from scripts.rebuild_picker_projection import main as rebuild_main
    from src.config import get_table_name

    accounts = moto_tables.Table(get_table_name("accounts"))
    accounts.put_item(Item=_row("111111111111", "Alpha Prod", [READ_ONLY]))
    accounts.put_item(Item=_row("222222222222", "Beta Team", [PERMANENT, READ_ONLY]))

    assert check_main(["--provider", "aws"]) == 1
    absent = json.loads(capsys.readouterr().out.strip())
    assert absent["reason"] == "projection_absent"
    assert absent["ok"] is False

    assert rebuild_main(["aws"]) == 0
    capsys.readouterr()

    assert check_main(["--provider", "aws"]) == 0
    passed = json.loads(capsys.readouterr().out.strip())
    assert passed["ok"] is True
    assert passed["table_rows"] == 2
    assert "Alpha" not in json.dumps(passed)


def test_an_over_long_label_is_excluded_from_the_expected_set(rows):
    # Valid roles, but the label exceeds Slack's 75-character limit, so the option cannot be built
    # and the row is not expected. Removing the option build from the validity check fails this.
    too_long = _row("555555555555", "L" * 80, [READ_ONLY])

    report = check_provider(rows + [too_long], _projection(rows), PROVIDER)

    assert report.missing_from_projection == []
    assert report.ok is True


def test_running_without_a_provider_is_a_usage_error_and_checks_nothing(monkeypatch):
    import scripts.check_picker_projection as check

    def scanned(provider):
        raise AssertionError("no provider was named, so nothing may be scanned")

    monkeypatch.setattr(check, "scan_provider_rows", scanned)

    with pytest.raises(SystemExit) as excinfo:
        check.main([])

    assert excinfo.value.code == 2


def test_expected_ids_file_without_a_checked_provider_is_rejected(monkeypatch, tmp_path, capsys):
    import json

    import scripts.check_picker_projection as check

    ids_file = tmp_path / "ids.json"
    ids_file.write_text(json.dumps({"tencent": ["111111111111"]}))

    def scanned(provider):
        raise AssertionError("a rejected ids file must stop the run before any scan")

    monkeypatch.setattr(check, "scan_provider_rows", scanned)

    with pytest.raises(SystemExit) as excinfo:
        check.main(["--provider", "aws", "--expected-ids-file", str(ids_file)])

    assert excinfo.value.code == 2
    assert "aws" in capsys.readouterr().err


def test_extra_in_table_is_omitted_from_json_without_an_ids_file(moto_tables, tmp_path, capsys):
    import json

    from scripts.check_picker_projection import main as check_main
    from src.config import get_table_name

    accounts = moto_tables.Table(get_table_name("accounts"))
    accounts.put_item(Item=_row("111111111111", "Alpha Prod", [READ_ONLY]))

    check_main(["--provider", "aws"])
    without = json.loads(capsys.readouterr().out.strip())

    ids_file = tmp_path / "ids.json"
    ids_file.write_text(json.dumps({"aws": ["111111111111"]}))
    check_main(["--provider", "aws", "--expected-ids-file", str(ids_file)])
    with_file = json.loads(capsys.readouterr().out.strip())

    assert "extra_in_table" not in without
    assert with_file["extra_in_table"] == []
