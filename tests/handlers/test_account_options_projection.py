"""Account-suggestion search answered from the projection row behind the F3 flag.

Reuses the fake table and clock from the budget tests. The DB boundary is
``src.handlers.options.get_config_value``; flags are set through the env vars
the registry reads, never by patching ``is_enabled``. The remaining §10 reader
matrix rows (wrong version or provider, duplicate ``i``, ``valid_rows`` mismatch)
are covered by tests/core/test_account_picker_row.py.
"""

import logging
import re
from decimal import Decimal
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError, ReadTimeoutError

from src.config import get_table_name
from src.handlers.options import handle_account_options
from src.security.deadline import DEADLINE_CONTEXT_KEY, Deadline
from tests.handlers.test_account_options_budget import FakeClock, FakeResource, FakeTable, _id, _valid, _values

PROJECTION_ENV = "FLAG_SLACK_ACCOUNT_SEARCH_PROJECTION"
REFUSE_ENV = "FLAG_GRANTS_REFUSE_PERMANENT_ROLES"
NOW_US = 1_800_000_000_000_000
LOG_LINE = re.compile(
    r"^picker_projection provider=tencent outcome=(?P<outcome>\w+) age_s=(?P<age>\d+) rows=(?P<rows>\d+) "
    r"duration_ms=(?P<duration>\d+)$"
)


def _entry(index, name, *, permanent=False, account_id=None):
    item = {"i": account_id or _id(index), "n": name}
    if permanent:
        item["p"] = Decimal(1)
    return item


def _row(entries, *, generation=NOW_US - 60_000_000, state="ok", provider="tencent"):
    if state == "unavailable":
        return {
            "version": Decimal(1),
            "state": "unavailable",
            "reason": "oversize",
            "provider": provider,
            "generation": Decimal(generation),
            "generated_at": "2026-10-11T00:00:00Z",
            "table_rows": Decimal(len(entries)),
            "bytes": Decimal(400_000),
        }
    return {
        "version": Decimal(1),
        "state": "ok",
        "provider": provider,
        "generation": Decimal(generation),
        "generated_at": "2026-10-11T00:00:00Z",
        "table_rows": Decimal(len(entries)),
        "valid_rows": Decimal(len(entries)),
        "excluded": {},
        "entries": entries,
    }


def _run(
    monkeypatch,
    *,
    search="prod",
    config=None,
    read_error=None,
    read_cost=0.0,
    pages=(),
    budget=2.0,
    cost=0.01,
    projection=True,
    refuse=False,
    raise_on_page=None,
    clock=None,
):
    monkeypatch.setenv(PROJECTION_ENV, "true" if projection else "false")
    monkeypatch.setenv(REFUSE_ENV, "true" if refuse else "false")
    clock = clock or FakeClock()
    table = FakeTable(list(pages), clock, cost, raise_on_page=raise_on_page)

    def read(*args, **kwargs):
        clock.now += read_cost
        if read_error is not None:
            raise read_error
        return config

    context = None
    if budget is not None:
        context = {DEADLINE_CONTEXT_KEY: Deadline.start(clock=clock, budget_seconds=budget)}
    get_config = MagicMock(side_effect=read)
    interaction = FakeResource(table)
    # Exposed so tests can assert the read got this exact (bounded) resource, not the default one.
    get_config.interaction_resource = interaction
    ack = MagicMock()
    body = {"value": search, "view": {"private_metadata": '{"cloud_provider": "tencent"}'}}
    with (
        patch("src.handlers.options.get_config_value", get_config),
        patch("src.handlers.options.get_interaction_dynamodb", return_value=interaction),
        patch("src.services.dynamo.get_interaction_dynamodb", return_value=interaction),
        patch(
            "src.services.dynamo._get_dynamodb",
            side_effect=AssertionError("suggestion path must use the bounded interaction resource"),
        ),
    ):
        handle_account_options(ack, body, context=context)
    return ack.call_args.kwargs["options"], table, get_config


class ConfigTable:
    """Serves GetItem for the Config table from a dict keyed by config_key."""

    def __init__(self, items):
        self.items = items
        self.calls = []

    def get_item(self, **kwargs):
        self.calls.append(kwargs)
        item = self.items.get(kwargs["Key"]["config_key"])
        return {"Item": item} if item is not None else {}


class ConfigAwareResource:
    """Routes the Config table to ``config`` and every other table name to ``accounts``."""

    def __init__(self, config, accounts):
        self._config = config
        self._accounts = accounts

    def Table(self, name):
        return self._config if name == get_table_name("config") else self._accounts


def _run_real_read(monkeypatch, *, config_items, pages=()):
    """Leaves get_config_value REAL: only the DynamoDB resources are fakes.

    The default-resource guard in ``src.services.dynamo._get_dynamodb`` fails the
    test if the projection read ever goes through the default resource.
    """
    monkeypatch.setenv(PROJECTION_ENV, "true")
    monkeypatch.setenv(REFUSE_ENV, "false")
    clock = FakeClock()
    accounts = FakeTable(list(pages), clock, 0.01)
    config = ConfigTable(config_items)
    resource = ConfigAwareResource(config, accounts)
    context = {DEADLINE_CONTEXT_KEY: Deadline.start(clock=clock, budget_seconds=2.0)}
    ack = MagicMock()
    body = {"value": "prod", "view": {"private_metadata": '{"cloud_provider": "tencent"}'}}
    with (
        patch("src.handlers.options.get_interaction_dynamodb", return_value=resource),
        patch("src.services.dynamo.get_interaction_dynamodb", return_value=resource),
        patch(
            "src.services.dynamo._get_dynamodb",
            side_effect=AssertionError("suggestion path must use the bounded interaction resource"),
        ),
    ):
        handle_account_options(ack, body, context=context)
    return ack.call_args.kwargs["options"], accounts, config


def _projection_lines(caplog):
    return [record.getMessage() for record in caplog.records if record.getMessage().startswith("picker_projection ")]


def _parsed(caplog):
    lines = _projection_lines(caplog)
    assert len(lines) == 1, lines
    match = LOG_LINE.match(lines[0])
    assert match, lines[0]
    return match.groupdict()


@pytest.fixture
def pinned_now(monkeypatch):
    # age_s is computed from the wall clock; pin it so the log assertions are exact.
    with patch("src.handlers.options._now_us", return_value=NOW_US):
        yield


def test_flag_off_is_unchanged_and_reads_no_projection(monkeypatch, caplog):
    pages = [[_valid(1, "prod-1")], [_valid(2, "prod-2")]]

    with caplog.at_level(logging.INFO, logger="src.handlers.options"):
        options, table, get_config = _run(
            monkeypatch,
            config=_row([_entry(9, "prod-projected")]),
            pages=pages,
            projection=False,
        )

    get_config.assert_not_called()
    assert _values(options) == [_id(1), _id(2)]
    assert _projection_lines(caplog) == []


def test_hit_uses_one_get_and_never_iterates(monkeypatch, pinned_now, caplog):
    config = _row([_entry(1, "Prod-A"), _entry(2, "dev-b"), _entry(3, "prod-c")])

    with (
        caplog.at_level(logging.INFO, logger="src.handlers.options"),
        patch("src.handlers.options.iter_provider_account_matches", side_effect=AssertionError("iterated")),
    ):
        options, table, get_config = _run(monkeypatch, config=config, pages=[[_valid(9, "prod-9")]])

    assert get_config.call_count == 1
    args, kwargs = get_config.call_args
    assert args == ("picker_projection#tencent",), "must read the requested provider's key"
    assert kwargs == {"dynamodb_resource": get_config.interaction_resource}
    assert table.calls == []
    assert _values(options) == [_id(1), _id(3)]
    line = _parsed(caplog)
    assert line["outcome"] == "hit"
    assert line["rows"] == "3"
    assert line["age"] == "60"


def test_real_read_goes_through_the_bounded_resource_and_the_tencent_key(monkeypatch, pinned_now):
    config = _row([_entry(1, "Prod-A"), _entry(2, "dev-b")])

    options, accounts, config_table = _run_real_read(
        monkeypatch,
        config_items={"picker_projection#tencent": {"config_key": "picker_projection#tencent", "config_value": config}},
        pages=[[_valid(9, "prod-9")]],
    )

    assert config_table.calls == [{"Key": {"config_key": "picker_projection#tencent"}}]
    assert accounts.calls == []
    assert _values(options) == [_id(1)]


def test_real_read_of_an_item_without_config_value_falls_back(monkeypatch, pinned_now, caplog):
    pages = [[_valid(1, "prod-1")]]

    with caplog.at_level(logging.INFO, logger="src.handlers.options"):
        options, accounts, _ = _run_real_read(
            monkeypatch,
            config_items={"picker_projection#tencent": {"config_key": "picker_projection#tencent"}},
            pages=pages,
        )

    assert _values(options) == [_id(1)]
    assert len(accounts.calls) == 1
    assert _parsed(caplog)["outcome"] == "fallback_invalid"


def test_hit_without_a_request_deadline_still_reads_the_projection(monkeypatch, pinned_now, caplog):
    config = _row([_entry(1, "prod-1")])

    with caplog.at_level(logging.INFO, logger="src.handlers.options"):
        options, table, get_config = _run(
            monkeypatch,
            config=config,
            budget=None,
            pages=[[_valid(9, "prod-9")]],
        )

    get_config.assert_called_once()
    assert table.calls == []
    assert _values(options) == [_id(1)]
    assert _parsed(caplog)["outcome"] == "hit"


def test_absent_row_falls_back(monkeypatch, pinned_now, caplog):
    pages = [[_valid(1, "prod-1")]]

    with caplog.at_level(logging.INFO, logger="src.handlers.options"):
        options, table, get_config = _run(monkeypatch, config=None, pages=pages)

    assert get_config.call_count == 1
    assert _values(options) == [_id(1)]
    assert len(table.calls) == 1
    line = _parsed(caplog)
    assert (line["outcome"], line["age"], line["rows"]) == ("fallback_absent", "0", "0")


def test_tombstone_falls_back(monkeypatch, pinned_now, caplog):
    pages = [[_valid(1, "prod-1")]]

    with caplog.at_level(logging.INFO, logger="src.handlers.options"):
        options, table, _ = _run(monkeypatch, config=_row([], state="unavailable"), pages=pages)

    assert _values(options) == [_id(1)]
    assert len(table.calls) == 1
    assert _parsed(caplog)["outcome"] == "fallback_tombstone"


def test_one_bad_entry_rejects_the_whole_row(monkeypatch, pinned_now, caplog):
    good = [_entry(i, f"prod-{i}") for i in range(5)]
    bad = _entry(50, "")  # empty name fails the account-option rules
    pages = [[_valid(1, "prod-1")]]

    with caplog.at_level(logging.INFO, logger="src.handlers.options"):
        options, table, _ = _run(monkeypatch, config=_row(good + [bad]), pages=pages)

    assert _values(options) == [_id(1)], "a partly trusted projection must not be served"
    assert _parsed(caplog)["outcome"] == "fallback_invalid"


def _throttled():
    # ThrottlingException is in src/security/deadline.py's retryable set. ProvisionedThroughputExceededException
    # is not, so is_retryable propagates it; this test covers only the retryable codes.
    return ClientError(
        {"Error": {"Code": "ThrottlingException", "Message": "slow down"}, "ResponseMetadata": {"HTTPStatusCode": 400}},
        "GetItem",
    )


@pytest.mark.parametrize(
    "make_error",
    [
        pytest.param(
            lambda: ReadTimeoutError(endpoint_url="https://dynamodb.us-east-1.amazonaws.com/x"),
            id="read-timeout",
        ),
        pytest.param(_throttled, id="throttling"),
    ],
)
def test_get_item_timeout_falls_back_with_the_remaining_budget(make_error, monkeypatch, pinned_now, caplog):
    pages = [[_valid(1, "prod-1")]]

    with caplog.at_level(logging.INFO, logger="src.handlers.options"):
        options, table, _ = _run(
            monkeypatch,
            read_error=make_error(),
            read_cost=0.2,
            pages=pages,
            budget=2.0,
        )

    assert _values(options) == [_id(1)]
    assert len(table.calls) == 1, "1.8 s remain after the read, so the fallback attempt must run"
    assert _parsed(caplog)["outcome"] == "fallback_error"


def test_get_item_timeout_that_spends_the_budget_skips_the_fallback(monkeypatch, pinned_now, caplog):
    pages = [[_valid(1, "prod-1")]]

    with caplog.at_level(logging.INFO, logger="src.handlers.options"):
        options, table, _ = _run(
            monkeypatch,
            read_error=ReadTimeoutError(endpoint_url="https://dynamodb.us-east-1.amazonaws.com/x"),
            read_cost=0.6,
            pages=pages,
            budget=2.0,
        )

    assert options == []
    assert table.calls == [], "1.4 s remain, under one attempt's worst case, so no page may start"
    assert _parsed(caplog)["outcome"] == "fallback_error"
    assert any(
        "picker_budget_exhausted" in record.getMessage() and "pages=0" in record.getMessage()
        for record in caplog.records
    )


def test_non_retryable_read_error_propagates(monkeypatch):
    access_denied = ClientError(
        {
            "Error": {"Code": "AccessDeniedException", "Message": "not allowed"},
            "ResponseMetadata": {"HTTPStatusCode": 400},
        },
        "GetItem",
    )

    with pytest.raises(ClientError):
        _run(monkeypatch, read_error=access_denied, pages=[[_valid(1, "prod-1")]])


def test_no_budget_acks_empty_and_reads_nothing(monkeypatch, caplog):
    with caplog.at_level(logging.WARNING, logger="src.handlers.options"):
        options, table, get_config = _run(
            monkeypatch,
            config=_row([_entry(1, "prod-1")]),
            pages=[[_valid(2, "prod-2")]],
            budget=1.0,
        )

    assert options == []
    get_config.assert_not_called()
    assert table.calls == []
    assert any(
        "picker_budget_exhausted provider=tencent pages=0 evaluated=0 duration_ms=0" in record.getMessage()
        for record in caplog.records
    )


def test_stale_row_is_served(monkeypatch, pinned_now, caplog):
    stale = NOW_US - 6 * 3600 * 1_000_000
    config = _row([_entry(1, "prod-1")], generation=stale)

    with caplog.at_level(logging.INFO, logger="src.handlers.options"):
        options, table, _ = _run(monkeypatch, config=config, pages=[[_valid(2, "prod-2")]])

    assert _values(options) == [_id(1)]
    assert table.calls == []
    line = _parsed(caplog)
    assert line["outcome"] == "hit"
    assert line["age"] == str(6 * 3600)


def test_refuse_flag_on_drops_permanent_marked_entries(monkeypatch, pinned_now):
    config = _row([_entry(1, "prod-open"), _entry(2, "prod-admin", permanent=True), _entry(3, "prod-read")])

    options, _, _ = _run(monkeypatch, config=config, refuse=True)
    assert _values(options) == [_id(1), _id(3)]

    options, _, _ = _run(monkeypatch, config=config, refuse=False)
    assert _values(options) == [_id(1), _id(2), _id(3)]


def test_cap_is_100_after_matching_and_sorted(monkeypatch, pinned_now):
    # Stored order is the writer's (casefold(name), id) order. Ids run opposite to it, so a reader
    # that re-sorted by id would return different accounts than the stored first 100.
    entries = [_entry(0, f"acct-{j:05d}", account_id=_id(999 - j)) for j in range(1000)]
    options, _, _ = _run(monkeypatch, search="", config=_row(entries))
    assert len(options) == 100
    assert _values(options) == [_id(999 - j) for j in range(100)]


def test_cap_applies_only_after_matching(monkeypatch, pinned_now):
    # 101 matches interleaved with 50 non-matches: the cap must cut the match set, not the scan.
    entries = []
    for i in range(151):
        name = "prod-match" if i % 3 != 2 else "dev-skip"
        entries.append(_entry(i, f"{name}-{i:04d}"))
    matches = [entry for entry in entries if "prod" in entry["n"]]
    assert len(matches) == 101

    options, _, _ = _run(monkeypatch, search="prod", config=_row(entries))
    assert len(options) == 100
    assert _values(options) == [entry["i"] for entry in matches[:100]]


def test_hostile_search_terms_are_literal_and_never_logged(monkeypatch, pinned_now, caplog):
    literal = "x.*y"
    config = _row([_entry(1, literal), _entry(2, "prod-plain"), _entry(3, "%s-named")])
    hostile = ["%s", "{0}", ".*", "a" * 4096]

    with caplog.at_level(logging.DEBUG):
        for term in hostile:
            options, _, _ = _run(monkeypatch, search=term, config=config)
            assert all(term.casefold() in option["text"]["text"].casefold() for option in options)

        options, _, _ = _run(monkeypatch, search=".*", config=config)
        assert _values(options) == [_id(1)]

    for record in caplog.records:
        message = record.getMessage()
        for term in hostile:
            assert term not in message


def test_a_decimal_generation_row_does_not_crash(monkeypatch, pinned_now, caplog):
    config = _row([_entry(1, "prod-1")], generation=NOW_US - 120_000_000)
    assert isinstance(config["generation"], Decimal)

    with caplog.at_level(logging.INFO, logger="src.handlers.options"):
        options, table, _ = _run(monkeypatch, config=config)

    assert _values(options) == [_id(1)]
    assert _parsed(caplog)["age"] == "120"


def test_hit_log_line_format_and_rows(monkeypatch, pinned_now, caplog):
    config = _row([_entry(1, "prod-1"), _entry(2, "prod-2")], generation=NOW_US - 5_500_000)

    with caplog.at_level(logging.INFO, logger="src.handlers.options"):
        _run(monkeypatch, config=config)

    line = _parsed(caplog)
    assert line["outcome"] == "hit"
    assert line["age"] == "5"
    assert line["rows"] == "2"


def test_future_generation_clamps_age_to_zero(monkeypatch, pinned_now, caplog):
    config = _row([_entry(1, "prod-1")], generation=NOW_US + 90_000_000)

    with caplog.at_level(logging.INFO, logger="src.handlers.options"):
        _run(monkeypatch, config=config)

    assert _parsed(caplog)["age"] == "0"
