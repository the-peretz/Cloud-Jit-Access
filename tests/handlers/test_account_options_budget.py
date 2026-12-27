"""Account-suggestion search under the interaction Deadline (F3).

The fake table yields pre-built pages keyed by an ``ExclusiveStartKey`` page
index and advances an injected clock by a fixed cost per query, so the budget
gate is exercised without sleeps.
"""

import logging
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError, ReadTimeoutError

from src.handlers.options import handle_account_options
from src.security.deadline import DEADLINE_CONTEXT_KEY, Deadline


class FakeClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


class FakeTable:
    def __init__(self, pages, clock, cost, *, suggestion_limit=True, raise_on_page=None):
        self.pages = pages
        self.clock = clock
        self.cost = cost
        self.suggestion_limit = suggestion_limit
        self.raise_on_page = raise_on_page or {}
        self.calls = []

    def query(self, **kwargs):
        self.calls.append(dict(kwargs))
        self.clock.now += self.cost
        if self.suggestion_limit:
            assert kwargs["Limit"] == 100, "every suggestion page must be requested with Limit=100"
        start = kwargs.get("ExclusiveStartKey", {"page": 0})["page"]
        if start in self.raise_on_page:
            raise self.raise_on_page[start]
        page = self.pages[start]
        assert len(page) <= kwargs.get("Limit", len(page))
        response = {"Items": list(page)}
        if start + 1 < len(self.pages):
            response["LastEvaluatedKey"] = {"page": start + 1}
        return response


class FakeResource:
    def __init__(self, table):
        self._table = table

    def Table(self, name):
        return self._table


def _id(index):
    return f"1000{index:08d}"


def _valid(index, name, account_id=None):
    return {
        "account_id": account_id or _id(index),
        "account_name": name,
        "cloud_provider": "tencent",
        "available_roles": [{"name": "AdminPermissions", "time_limited": False}],
    }


def _invalid(index, name):
    # No available_roles: fails validate_account_role_catalog before the cap.
    return {"account_id": f"bad-{index}", "account_name": name, "cloud_provider": "tencent"}


def _run(pages, *, search="prod", cost=0.01, budget=2.0, raise_on_page=None):
    clock = FakeClock()
    table = FakeTable(pages, clock, cost, raise_on_page=raise_on_page)
    context = None
    if budget is not None:
        context = {DEADLINE_CONTEXT_KEY: Deadline.start(clock=clock, budget_seconds=budget)}
    ack = MagicMock()
    body = {"value": search, "view": {"private_metadata": '{"cloud_provider": "tencent"}'}}
    with (
        patch("src.services.dynamo.get_interaction_dynamodb", return_value=FakeResource(table)),
        patch(
            "src.services.dynamo._get_dynamodb",
            side_effect=AssertionError("suggestion path must use the bounded interaction resource"),
        ),
    ):
        handle_account_options(ack, body, context=context)
    return ack.call_args.kwargs["options"], table


def _values(options):
    return [option["value"] for option in options]


def test_stops_at_one_hundred_valid_matches_without_reading_further_pages():
    pages = [
        [_valid(i, f"prod-a-{i}") for i in range(60)] + [_valid(60 + i, f"other-{i}") for i in range(40)],
        [_valid(100 + i, f"prod-b-{i}") for i in range(100)],
        [_valid(200 + i, f"prod-c-{i}") for i in range(100)],
    ]

    options, table = _run(pages)

    assert len(options) == 100
    assert _values(options)[:60] == [_id(i) for i in range(60)]
    assert len(table.calls) == 2


def test_later_page_match_is_found_across_invalid_first_page_and_mixed_case_id():
    pages = [
        [_invalid(i, f"PROD-broken-{i}") for i in range(100)],
        [_valid(100 + i, f"unrelated-{i}") for i in range(100)],
        [],
        [
            _valid(300, "Finance-Team"),
            _valid(301, "Analytics", account_id="ABC-PROD-77"),
        ],
    ]

    options, table = _run(pages, search="prod")

    assert _values(options) == ["ABC-PROD-77"]
    assert len(table.calls) == 4


def test_empty_page_with_cursor_does_not_stop_the_search():
    pages = [
        [],
        [_valid(1, "Prod-Late")],
    ]

    options, table = _run(pages)

    assert _values(options) == [_id(1)]
    assert len(table.calls) == 2


def test_budget_exhaustion_returns_partial_list_and_logs_event_without_search_term(caplog):
    term = "zq-needle"
    pages = [
        [_valid(i, f"{term}-a-{i}") for i in range(30)] + [_valid(40 + i, f"plain-{i}") for i in range(70)],
        [_valid(100 + i, f"{term}-b-{i}") for i in range(20)] + [_valid(130 + i, f"plain-{i}") for i in range(80)],
        [_valid(200 + i, f"{term}-c-{i}") for i in range(100)],
    ]

    with caplog.at_level(logging.WARNING, logger="src.handlers.options"):
        options, table = _run(pages, search=term, cost=0.5, budget=2.0)

    assert len(table.calls) == 2
    assert len(options) == 50
    assert all(option["value"].startswith("1000") for option in options)
    assert not any("error" in option["text"]["text"].lower() for option in options)

    events = [record.getMessage() for record in caplog.records if "picker_budget_exhausted" in record.getMessage()]
    assert len(events) == 1
    assert "provider=tencent" in events[0]
    assert "pages=2" in events[0]
    assert "evaluated=200" in events[0]
    assert "duration_ms=1000" in events[0]
    assert term not in caplog.text


def test_each_query_is_gated_so_no_page_starts_without_a_full_attempt_budget(caplog):
    pages = [[_valid(1, "prod-first")], [_valid(2, "prod-second")]]

    with caplog.at_level(logging.WARNING, logger="src.handlers.options"):
        options, table = _run(pages, cost=0.0, budget=1.0)

    assert options == []
    assert table.calls == []
    assert any(
        "picker_budget_exhausted" in record.getMessage() and "pages=0" in record.getMessage()
        for record in caplog.records
    )


def test_validation_runs_before_the_cap_so_invalid_matches_do_not_consume_it():
    pages = [
        [_invalid(i, f"prod-broken-{i}") for i in range(100)],
        [_valid(100 + i, f"prod-good-{i}") for i in range(100)],
        [_valid(300 + i, f"prod-more-{i}") for i in range(50)],
    ]

    options, table = _run(pages)

    assert len(options) == 100
    assert _values(options) == [_id(100 + i) for i in range(100)]
    assert len(table.calls) == 2


def test_oversized_slack_fields_are_rejected_before_counting_toward_the_cap():
    too_long_id = "9" * 76
    too_long_label_name = "prod-" + "x" * 80
    pages = [
        [_valid(i, f"prod-id-{i}", account_id=too_long_id + str(i)) for i in range(50)]
        + [_valid(60 + i, too_long_label_name) for i in range(50)],
        [_valid(500, "prod-ok")],
    ]

    options, table = _run(pages)

    assert _values(options) == [_id(500)]
    assert len(table.calls) == 2


def test_without_a_request_deadline_the_search_is_unbounded_in_time_but_stops_at_the_cap():
    pages = [[_valid(i, f"prod-{i}") for i in range(100)] for _ in range(5)]

    options, table = _run(pages, budget=None)

    assert len(options) == 100
    assert len(table.calls) == 1


def test_full_helper_still_walks_every_page_without_a_limit():
    from src.services.dynamo import get_accounts_by_provider

    pages = [
        [_valid(1, "prod-1"), _valid(2, "dev-2")],
        [],
        [_valid(3, "PROD-3")],
    ]
    clock = FakeClock()
    table = FakeTable(pages, clock, 0.0, suggestion_limit=False)

    with patch("src.services.dynamo._get_dynamodb", return_value=FakeResource(table)):
        rows = get_accounts_by_provider("tencent", search="prod")

    assert [row["account_name"] for row in rows] == ["prod-1", "PROD-3"]
    assert len(table.calls) == 3
    assert all("Limit" not in call for call in table.calls)


def test_retryable_transport_failure_mid_search_acks_partial_list_and_logs_sanitized_event(caplog):
    term = "zq-needle"
    pages = [
        [_valid(i, f"{term}-{i}") for i in range(3)] + [_invalid(50 + i, f"{term}-x-{i}") for i in range(97)],
        [_valid(100 + i, f"{term}-late-{i}") for i in range(100)],
    ]
    timeout = ReadTimeoutError(endpoint_url="https://dynamodb.us-east-1.amazonaws.com/secret-path")

    with caplog.at_level(logging.WARNING, logger="src.handlers.options"):
        options, table = _run(pages, search=term, raise_on_page={1: timeout})

    assert _values(options) == [_id(0), _id(1), _id(2)]
    assert len(table.calls) == 2
    events = [record.getMessage() for record in caplog.records if "picker_query_failed" in record.getMessage()]
    assert len(events) == 1
    assert "provider=tencent" in events[0]
    assert "pages=1" in events[0]
    assert "evaluated=100" in events[0]
    assert "exception_class=ReadTimeoutError" in events[0]
    assert term not in caplog.text
    assert "secret-path" not in caplog.text


def test_non_retryable_client_error_still_propagates():
    pages = [[_valid(1, "prod-1")], [_valid(2, "prod-2")]]
    access_denied = ClientError(
        {
            "Error": {"Code": "AccessDeniedException", "Message": "not allowed"},
            "ResponseMetadata": {"HTTPStatusCode": 400},
        },
        "Query",
    )

    with pytest.raises(ClientError):
        _run(pages, raise_on_page={1: access_denied})
