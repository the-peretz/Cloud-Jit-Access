from unittest.mock import Mock, patch

import pytest

from src.core.provider_gate import OP_AGENT_APPROVE, require_provider_enabled
from src.handlers import agent_confirmation


@pytest.mark.parametrize("aws_gov_flag_state", ["on", "never_enabled", "killed"], indirect=True)
@pytest.mark.parametrize(
    ("handler", "decision", "action"),
    [
        (agent_confirmation.handle_agent_owner_action, "owner_decision", "agent_owner_approve"),
        (agent_confirmation.handle_agent_admin_action, "admin_decision", "agent_admin_approve"),
    ],
)
def test_disabled_provider_notifies_actor_and_preserves_pending_request(aws_gov_flag_state, handler, decision, action):
    body = {
        "actions": [{"value": "request-1", "action_id": action}],
        "user": {"id": "U1"},
        "channel": {"id": "C1"},
        "message": {"ts": "123.456"},
    }
    client = Mock()
    responses = []

    def decision_with_real_gate(*args, **kwargs):
        require_provider_enabled("aws-gov", OP_AGENT_APPROVE)
        return result

    result = Mock(status="pending_admin_approval")
    with (
        patch.object(agent_confirmation.agent_grants, decision, side_effect=decision_with_real_gate),
        patch.object(agent_confirmation, "send_agent_admin_message", return_value=True) as send_admin,
        patch.object(agent_confirmation, "_rerender_terminal") as rerender,
        patch("src.core.config.get_approval_channel", return_value="approvals-channel"),
    ):
        handler(body, client, respond=lambda **kwargs: responses.append(kwargs))

    if aws_gov_flag_state == "on":
        assert responses == []
        rerender.assert_called_once()
        assert rerender.call_args.args[2] == result.status
        assert send_admin.called is (decision == "owner_decision")
    else:
        rerender.assert_not_called()
        assert responses == [
            {
                "text": "AWS GovCloud is currently unavailable",
                "response_type": "ephemeral",
                "replace_original": False,
            }
        ]
    client.chat_update.assert_not_called()
