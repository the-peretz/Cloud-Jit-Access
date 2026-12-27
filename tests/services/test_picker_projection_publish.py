import logging
import re
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

REPO_ROOT = Path(__file__).resolve().parents[2]
LOGGER_NAME = "src.services.picker_projection"
ROLES = [{"name": "ReadAccess", "time_limited": True, "duration_hours": 4}]


@pytest.fixture
def tables():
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
        resource = boto3.resource("dynamodb", region_name="us-east-1")
        yield resource
        reset_dynamodb()


def _account(account_id, provider="aws", name=None, roles=None):
    return {
        "account_id": account_id,
        "account_name": name if name is not None else f"name-{account_id}",
        "cloud_provider": provider,
        "available_roles": ROLES if roles is None else roles,
    }


def _put_accounts(tables, rows):
    from src.config import get_table_name

    accounts = tables.Table(get_table_name("accounts"))
    for row in rows:
        accounts.put_item(Item=row)


def _ids(count, prefix="1"):
    return [f"{prefix}{n:011d}" for n in range(count)]


def _seed_accounts(tables, count, provider="aws"):
    ids = _ids(count)
    _put_accounts(tables, [_account(account_id, provider) for account_id in ids])
    return ids


def _stored(tables, key="picker_projection#aws"):
    from src.config import get_table_name

    item = tables.Table(get_table_name("config")).get_item(Key={"config_key": key}).get("Item")
    return None if item is None else item["config_value"]


def _candidate_bytes(rows, provider="aws", generation=1000):
    from src.core.account_picker import build_projection_item, classify_rows, item_size_bytes

    return item_size_bytes(build_projection_item(provider, classify_rows(rows, provider), generation=generation))


def _patch_dynamo(monkeypatch, resource):
    import src.services.dynamo as dynamo

    monkeypatch.setattr(dynamo, "_get_dynamodb", lambda: resource)


class _NoQueryTable:
    def __init__(self, table):
        self._table = table

    def __getattr__(self, name):
        if name == "query":
            raise AssertionError("the publisher must never query an index")
        return getattr(self._table, name)


class _HoldingResource:
    """Real resource whose batch reads report the held ids as UnprocessedKeys on every attempt."""

    def __init__(self, real, hold):
        self._real = real
        self._hold = set(hold)

    def Table(self, name):
        return _NoQueryTable(self._real.Table(name))

    def batch_get_item(self, **kwargs):
        response = self._real.batch_get_item(**kwargs)
        ((table_name, request),) = kwargs["RequestItems"].items()
        held = [key for key in request["Keys"] if key["account_id"] in self._hold]
        response["Responses"] = {
            table_name: [
                row for row in response["Responses"].get(table_name, []) if row["account_id"] not in self._hold
            ]
        }
        response["UnprocessedKeys"] = {table_name: {"Keys": held}} if held else {}
        return response


def _publish(provider, ids, **kwargs):
    from src.services.picker_projection import publish_picker_projection

    return publish_picker_projection(provider, ids, **kwargs)


def _info_lines(caplog):
    return [r.getMessage() for r in caplog.records if r.name == LOGGER_NAME and r.levelno == logging.INFO]


def test_verified_build_is_written(tables):
    from src.core.account_picker import projection_key

    ids = _seed_accounts(tables, 3)

    assert _publish("aws", ids, build_started_us=1000) == "written"

    stored = _stored(tables, projection_key("aws"))
    assert stored["state"] == "ok"
    assert stored["generation"] == 1000
    assert stored["valid_rows"] == 3
    assert [entry["i"] for entry in stored["entries"]] == ids


def test_unchanged_content_is_still_written_with_a_newer_generation(tables):
    ids = _seed_accounts(tables, 3)
    assert _publish("aws", ids, build_started_us=1000) == "written"
    before = _stored(tables)

    assert _publish("aws", ids, build_started_us=2000) == "written"

    after = _stored(tables)
    assert after["generation"] == 2000
    assert after["entries"] == before["entries"]


def test_missing_id_aborts_and_leaves_the_previous_row_untouched(tables):
    ids = _seed_accounts(tables, 3)
    assert _publish("aws", ids, build_started_us=1000) == "written"
    before = _stored(tables)

    assert _publish("aws", ids + ["999999999999"], build_started_us=2000) == "skipped_incomplete"

    assert _stored(tables) == before


def test_unprocessed_keys_abort(tables, monkeypatch):
    ids = _seed_accounts(tables, 3)
    _patch_dynamo(monkeypatch, _HoldingResource(tables, hold={ids[1]}))

    assert _publish("aws", ids, build_started_us=1000) == "skipped_incomplete"

    assert _stored(tables) is None


def test_a_foreign_provider_row_aborts(tables):
    # Review Focus 5: a Tencent-style 10-digit id that the github provider owns.
    _put_accounts(tables, [_account("1234567890", provider="github")])

    assert _publish("tencent", ["1234567890"], build_started_us=1000) == "skipped_incomplete"

    assert _stored(tables, "picker_projection#tencent") is None


def test_a_non_string_id_aborts_before_any_aws_call(tables, monkeypatch):
    import src.services.dynamo as dynamo

    def _no_aws():
        raise AssertionError("no AWS call may happen for a non-string id")

    monkeypatch.setattr(dynamo, "_get_dynamodb", _no_aws)

    assert _publish("aws", ["111111111111", 222222222222], build_started_us=1000) == "skipped_incomplete"


def test_oversize_replaces_the_row_with_a_tombstone(tables, monkeypatch):
    import src.services.picker_projection as picker_projection

    ids = _seed_accounts(tables, 5)
    assert _publish("aws", ids, build_started_us=1000) == "written"
    monkeypatch.setattr(picker_projection, "OVERSIZE_BYTES", 300)

    assert _publish("aws", ids, build_started_us=2000) == "tombstoned_oversize"

    stored = _stored(tables)
    assert stored["state"] == "unavailable"
    assert stored["reason"] == "oversize"
    assert stored["generation"] == 2000
    assert stored["table_rows"] == 5
    assert stored["bytes"] > 300
    assert "entries" not in stored


def test_oversize_and_shrink_together_gives_a_tombstone(tables, monkeypatch):
    import src.services.picker_projection as picker_projection

    ids = _seed_accounts(tables, 30)
    assert _publish("aws", ids, build_started_us=1000) == "written"
    small = ids[:5]
    monkeypatch.setattr(picker_projection, "OVERSIZE_BYTES", _candidate_bytes(_rows_for(tables, small)) - 1)

    assert _publish("aws", small, build_started_us=2000) == "tombstoned_oversize"

    assert _stored(tables)["state"] == "unavailable"


def _rows_for(tables, ids):
    from src.config import get_table_name

    accounts = tables.Table(get_table_name("accounts"))
    return [accounts.get_item(Key={"account_id": account_id})["Item"] for account_id in ids]


def test_recovery_from_a_tombstone_below_270kb_is_not_refused_as_a_shrink(tables, monkeypatch):
    import src.services.picker_projection as picker_projection

    ids = _seed_accounts(tables, 30)
    monkeypatch.setattr(picker_projection, "OVERSIZE_BYTES", 300)
    assert _publish("aws", ids, build_started_us=1000) == "tombstoned_oversize"
    monkeypatch.setattr(picker_projection, "OVERSIZE_BYTES", 300 * 1024)

    assert _publish("aws", ids[:5], build_started_us=2000) == "written"

    assert _stored(tables)["state"] == "ok"


def test_between_270_and_300kb_after_a_tombstone_stays_a_tombstone(tables, monkeypatch):
    import src.services.picker_projection as picker_projection

    ids = _seed_accounts(tables, 5)
    monkeypatch.setattr(picker_projection, "OVERSIZE_BYTES", 300)
    assert _publish("aws", ids, build_started_us=1000) == "tombstoned_oversize"
    size = _candidate_bytes(_rows_for(tables, ids), generation=2000)
    monkeypatch.setattr(picker_projection, "OVERSIZE_BYTES", size + 1)
    monkeypatch.setattr(picker_projection, "RECOVERY_BYTES", size - 1)

    assert _publish("aws", ids, build_started_us=2000) == "tombstoned_oversize"

    stored = _stored(tables)
    assert stored["state"] == "unavailable"
    assert stored["generation"] == 2000


def test_shrink_below_half_is_refused_and_the_row_keeps_its_timestamps(tables):
    ids = _seed_accounts(tables, 30)
    assert _publish("aws", ids, build_started_us=1000) == "written"
    before = _stored(tables)

    assert _publish("aws", ids[:14], build_started_us=2000) == "refused_shrink"

    assert _stored(tables) == before


def test_shrink_at_exactly_half_is_not_refused(tables):
    ids = _seed_accounts(tables, 30)
    assert _publish("aws", ids, build_started_us=1000) == "written"

    assert _publish("aws", ids[:15], build_started_us=2000) == "written"


def test_shrink_guard_needs_a_previous_of_at_least_20(tables):
    ids = _seed_accounts(tables, 19)
    assert _publish("aws", ids, build_started_us=1000) == "written"

    assert _publish("aws", ids[:2], build_started_us=2000) == "written"


def test_an_older_build_finishing_last_is_refused(tables):
    ids = _seed_accounts(tables, 3)
    assert _publish("aws", ids, build_started_us=2000) == "written"

    assert _publish("aws", ids, build_started_us=1000) == "refused_not_newer"

    assert _stored(tables)["generation"] == 2000


def test_equal_generation_is_refused(tables):
    ids = _seed_accounts(tables, 3)
    assert _publish("aws", ids, build_started_us=1000) == "written"

    assert _publish("aws", ids, build_started_us=1000) == "refused_not_newer"


def test_an_older_oversize_build_does_not_displace_a_newer_valid_row(tables, monkeypatch):
    import src.services.picker_projection as picker_projection

    ids = _seed_accounts(tables, 3)
    assert _publish("aws", ids, build_started_us=2000) == "written"
    monkeypatch.setattr(picker_projection, "OVERSIZE_BYTES", 300)
    before = _stored(tables)

    assert _publish("aws", ids, build_started_us=1000) == "refused_not_newer"

    assert _stored(tables) == before


def test_force_skips_shrink_and_hysteresis_but_not_oversize(tables, monkeypatch):
    import src.services.picker_projection as picker_projection

    ids = _seed_accounts(tables, 30)
    assert _publish("aws", ids, build_started_us=1000) == "written"
    assert _publish("aws", ids[:5], build_started_us=2000, force=True) == "written"
    assert _stored(tables)["valid_rows"] == 5

    monkeypatch.setattr(picker_projection, "OVERSIZE_BYTES", 300)
    monkeypatch.setattr(picker_projection, "RECOVERY_BYTES", 1)
    assert _publish("aws", ids[:5], build_started_us=3000, force=True) == "tombstoned_oversize"
    assert _stored(tables)["state"] == "unavailable"

    monkeypatch.setattr(picker_projection, "OVERSIZE_BYTES", 300 * 1024)
    monkeypatch.setattr(picker_projection, "RECOVERY_BYTES", 1)
    assert _publish("aws", ids[:5], build_started_us=4000, force=True) == "written"
    assert _stored(tables)["state"] == "ok"


def test_exceptions_return_error_and_never_raise(tables, monkeypatch, caplog):
    import src.services.picker_projection as picker_projection

    def _boom(*args, **kwargs):
        raise RuntimeError("boom account-secret-999")

    monkeypatch.setattr(picker_projection, "batch_get_accounts_consistent", _boom)
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)

    assert _publish("aws", ["111111111111"], build_started_us=1000) == "error"

    assert _info_lines(caplog) == [
        "picker_projection_publish provider=aws outcome=error rows=0 table_rows=0 bytes=0 excluded=-"
    ]
    messages = [r.getMessage() for r in caplog.records if r.name == LOGGER_NAME]
    assert any("RuntimeError" in message for message in messages)
    assert not any("boom" in message or "account-secret" in message for message in messages)


def test_one_log_line_per_call_with_the_exact_fields_and_no_names_or_ids(tables, caplog):
    good = _seed_accounts(tables, 2)
    _put_accounts(tables, [_account("333333333333", name="Secret Team Name", roles=[])])
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)

    assert _publish("aws", good + ["333333333333"], build_started_us=1000) == "written"

    lines = _info_lines(caplog)
    assert len(lines) == 1
    assert re.fullmatch(
        r"picker_projection_publish provider=aws outcome=written rows=2 table_rows=3 bytes=\d+ excluded=missing_roles=1",
        lines[0],
    )
    combined = "\n".join(r.getMessage() for r in caplog.records)
    assert "Secret Team Name" not in combined
    assert "333333333333" not in combined
    assert good[0] not in combined


def test_size_warning_is_emitted_above_the_warn_threshold(tables, monkeypatch, caplog):
    import src.services.picker_projection as picker_projection

    ids = _seed_accounts(tables, 3)
    monkeypatch.setattr(picker_projection, "SIZE_WARN_BYTES", 10)
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)

    assert _publish("aws", ids, build_started_us=1000) == "written"

    warnings = [r.getMessage() for r in caplog.records if r.name == LOGGER_NAME and r.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert re.fullmatch(r"picker_projection_size_high provider=aws bytes=\d+ limit=10", warnings[0])


def test_no_size_warning_below_the_threshold(tables, caplog):
    ids = _seed_accounts(tables, 3)
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)

    assert _publish("aws", ids, build_started_us=1000) == "written"

    assert not [r for r in caplog.records if r.name == LOGGER_NAME and r.levelno == logging.WARNING]


def test_the_gsi_walk_is_never_used(tables, monkeypatch):
    import src.services.dynamo as dynamo

    def _gsi_walk(*args, **kwargs):
        raise AssertionError("the publisher must not walk the GSI")

    monkeypatch.setattr(dynamo, "get_accounts_by_provider", _gsi_walk)
    ids = _seed_accounts(tables, 3)
    _patch_dynamo(monkeypatch, _NoQueryResource(tables))

    assert _publish("aws", ids, build_started_us=1000) == "written"


class _NoQueryResource:
    def __init__(self, real):
        self._real = real

    def Table(self, name):
        return _NoQueryTable(self._real.Table(name))

    def batch_get_item(self, **kwargs):
        return self._real.batch_get_item(**kwargs)


def test_empty_list_returns_skipped_empty_and_writes_nothing(tables, caplog):
    caplog.set_level(logging.INFO, logger=LOGGER_NAME)

    assert _publish("aws", [], build_started_us=1000) == "skipped_empty"

    assert _stored(tables) is None
    assert _info_lines(caplog) == [
        "picker_projection_publish provider=aws outcome=skipped_empty rows=0 table_rows=0 bytes=0 excluded=-"
    ]


def test_note_publication_skipped_logs_and_writes_nothing(tables, caplog):
    from src.services.picker_projection import note_publication_skipped

    caplog.set_level(logging.INFO, logger=LOGGER_NAME)

    assert note_publication_skipped("aws", "empty") == "skipped_empty"
    assert note_publication_skipped("aws", "stage_failed") == "skipped_stage_failed"

    assert _stored(tables) is None
    assert _info_lines(caplog) == [
        "picker_projection_publish provider=aws outcome=skipped_empty rows=0 table_rows=0 bytes=0 excluded=-",
        "picker_projection_publish provider=aws outcome=skipped_stage_failed rows=0 table_rows=0 bytes=0 excluded=-",
    ]


def test_a_raw_string_at_the_projection_key_is_refused_unless_forced(tables):
    from src.config import get_table_name
    from src.core.account_picker import projection_key

    key = projection_key("aws")
    tables.Table(get_table_name("config")).put_item(Item={"config_key": key, "config_value": "not a projection"})
    ids = _seed_accounts(tables, 3)

    assert _publish("aws", ids, build_started_us=1000) == "refused_not_newer"
    assert _stored(tables, key) == "not a projection"

    assert _publish("aws", ids, build_started_us=1000, force=True) == "written"
    assert _stored(tables, key)["state"] == "ok"


def test_default_generation_is_the_build_start_time(tables):
    from src.services.picker_projection import now_generation_us

    ids = _seed_accounts(tables, 2)
    before = now_generation_us()

    assert _publish("aws", ids) == "written"

    stored_generation = _stored(tables)["generation"]
    assert before <= stored_generation <= now_generation_us()
