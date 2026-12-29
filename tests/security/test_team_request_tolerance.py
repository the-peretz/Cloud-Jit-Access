"""Approvals meeting a stored request of another kind.

Nothing writes such a request yet; a rolled-back release may leave one behind.
"""

from __future__ import annotations

import types
from datetime import UTC, datetime
from unittest.mock import MagicMock, call

import pytest

from src.github_jit.authority_store import UnsupportedTargetKind
from src.security.decision_dispatch import DecisionRefused, dispatch_decision
from src.security.evidence import Action

INTENT = "gh_team"
NOW = datetime(2026, 12, 22, 12, 0, tzinfo=UTC)
MESSAGE = "This request can't be decided right now. Nothing was recorded. Please try again later."


def _team_store() -> MagicMock:
    store = MagicMock()
    store.read_intent_for_action.side_effect = UnsupportedTargetKind(INTENT, "team")
    return store


def _click(action: Action) -> types.SimpleNamespace:
    return types.SimpleNamespace(intent_id=INTENT, action=action, channel_id="C1", message_ts="1.2")


@pytest.mark.parametrize("action", [Action.APPROVE, Action.DENY])
def test_a_decision_on_another_kind_is_refused_and_records_nothing(action):
    authority_store, replay_store, gateway, policy = _team_store(), MagicMock(), MagicMock(), MagicMock()

    with pytest.raises(DecisionRefused) as raised:
        dispatch_decision(
            _click(action),
            authority_store=authority_store,
            replay_store=replay_store,
            gateway=gateway,
            policy_authority=policy,
            now=NOW,
        )

    assert raised.value.reason == "unsupported_request_kind"
    assert raised.value.message == MESSAGE
    # The one read is the only thing that touched any store, gateway or policy.
    assert authority_store.method_calls == [call.read_intent_for_action(INTENT)]
    assert replay_store.method_calls == []
    assert gateway.method_calls == []
    assert policy.method_calls == []
