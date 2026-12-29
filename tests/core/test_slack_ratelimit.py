"""The users.list walk waits out a Slack 429 within a budget; no ack path may import the helper."""

from __future__ import annotations

import ast
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from slack_sdk.errors import SlackApiError
from slack_sdk.web import SlackResponse

ROOT = Path(__file__).parents[2]


def _ratelimited(*, data_retry_after=None, header=None, error="ratelimited", status=429):
    data = {"ok": False, "error": error}
    if data_retry_after is not None:
        data["retry_after"] = data_retry_after
    headers = {"Retry-After": header} if header is not None else {}
    response = SlackResponse(
        client=None, http_verb="POST", api_url="u", req_args={}, data=data, headers=headers, status_code=status
    )
    return SlackApiError("ratelimited", response)


def _flaky(failures, then="ok"):
    outcomes = list(failures) + [then]

    def call():
        outcome = outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    return call


def test_retry_sleeps_retry_after_then_succeeds():
    from src.core.slack_ratelimit import RateLimitBudget, call_with_ratelimit_retry

    sleeps = []
    result = call_with_ratelimit_retry(
        _flaky([_ratelimited(data_retry_after=7)]), budget=RateLimitBudget(30.0), sleep=sleeps.append
    )

    assert result == "ok"
    assert sleeps == [7]


def test_retry_reads_the_header_when_the_body_has_no_retry_after():
    from src.core.slack_ratelimit import RateLimitBudget, call_with_ratelimit_retry

    sleeps = []
    call_with_ratelimit_retry(_flaky([_ratelimited(header="4")]), budget=RateLimitBudget(30.0), sleep=sleeps.append)

    assert sleeps == [4]


def test_retry_defaults_to_one_second():
    from src.core.slack_ratelimit import RateLimitBudget, call_with_ratelimit_retry

    sleeps = []
    call_with_ratelimit_retry(_flaky([_ratelimited()]), budget=RateLimitBudget(30.0), sleep=sleeps.append)

    assert sleeps == [1]


def test_retry_gives_up_after_three_attempts():
    from src.core.slack_ratelimit import RateLimitBudget, call_with_ratelimit_retry

    sleeps = []
    failures = [_ratelimited(data_retry_after=1) for _ in range(3)]
    with pytest.raises(SlackApiError):
        call_with_ratelimit_retry(_flaky(failures), budget=RateLimitBudget(30.0), sleep=sleeps.append)

    assert sleeps == [1, 1]


def test_retry_never_sleeps_past_the_budget():
    from src.core.slack_ratelimit import RateLimitBudget, call_with_ratelimit_retry

    sleeps = []
    with pytest.raises(SlackApiError):
        call_with_ratelimit_retry(
            _flaky([_ratelimited(data_retry_after=7)]), budget=RateLimitBudget(5.0), sleep=sleeps.append
        )

    assert sleeps == []


def test_each_sleep_spends_the_shared_budget():
    from src.core.slack_ratelimit import RateLimitBudget, call_with_ratelimit_retry

    budget = RateLimitBudget(10.0)
    sleeps = []
    call_with_ratelimit_retry(_flaky([_ratelimited(data_retry_after=6)]), budget=budget, sleep=sleeps.append)
    assert budget.remaining_seconds == 4.0
    with pytest.raises(SlackApiError):
        call_with_ratelimit_retry(_flaky([_ratelimited(data_retry_after=6)]), budget=budget, sleep=sleeps.append)

    assert sleeps == [6]


def test_non_ratelimit_errors_are_not_retried():
    from src.core.slack_ratelimit import RateLimitBudget, call_with_ratelimit_retry

    sleeps = []
    with pytest.raises(SlackApiError):
        call_with_ratelimit_retry(
            _flaky([_ratelimited(error="invalid_auth", status=200)]), budget=RateLimitBudget(30.0), sleep=sleeps.append
        )
    with pytest.raises(KeyError):
        call_with_ratelimit_retry(_flaky([KeyError("x")]), budget=RateLimitBudget(30.0), sleep=sleeps.append)

    assert sleeps == []


def test_a_walk_that_stays_ratelimited_raises_and_writes_nothing():
    from src.core import slack_identity

    client = MagicMock()
    client.users_list.side_effect = _ratelimited(data_retry_after=1)
    with (
        patch("src.core.slack_ratelimit.time.sleep"),
        patch.object(slack_identity, "sync_users") as sync_users,
        pytest.raises(SlackApiError),
    ):
        slack_identity.refresh_slack_user_cache(client)

    sync_users.assert_not_called()
    assert client.users_list.call_count == 3


def test_the_walk_waits_once_and_continues():
    from src.core import slack_identity

    client = MagicMock()
    client.users_list.side_effect = [_ratelimited(data_retry_after=2), {"members": [{"id": "U1"}]}]
    with patch("src.core.slack_ratelimit.time.sleep") as sleep:
        members = slack_identity.walk_slack_members(client)

    assert [m["id"] for m in members] == ["U1"]
    sleep.assert_called_once_with(2)


def test_the_walk_budget_is_thirty_seconds():
    from src.core import slack_identity

    assert slack_identity.SLACK_WALK_RATELIMIT_BUDGET_SECONDS == 30.0


def _imports(path: Path) -> set[str]:
    found = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            found.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            found.add(base)
            found.update(f"{base}.{a.name}" for a in node.names)
    return found


def test_no_ack_path_module_imports_the_retry_helper():
    target = "src.core.slack_ratelimit"
    importers = {
        str(p.relative_to(ROOT))
        for p in (ROOT / "src").rglob("*.py")
        if p.name != "slack_ratelimit.py" and target in _imports(p)
    }

    assert importers == {"src/core/slack_identity.py"}


def test_the_helper_has_no_first_party_imports():
    first_party = [i for i in _imports(ROOT / "src" / "core" / "slack_ratelimit.py") if i.split(".")[0] == "src"]

    assert first_party == []


def test_the_boundary_client_has_no_ratelimit_retry_handler(monkeypatch):
    from slack_sdk.http_retry.builtin_handlers import RateLimitErrorRetryHandler
    from src import app_identity_boundary as boundary

    monkeypatch.setattr(boundary, "_slack_client", None)
    monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_BOT_TOKEN": "xoxb-test"})
    client = boundary._get_slack_client()

    assert not any(isinstance(h, RateLimitErrorRetryHandler) for h in client.retry_handlers)
