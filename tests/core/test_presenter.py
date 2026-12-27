"""Presenter seam tests.

The Slack-facing presenter is a pure relocation of the three helper bodies that
used to live in ``src/handlers/actions.py`` (``_notify_actor``,
``_replace_source_message`` and the block selection of ``_render_request_state``).
These tests pin the exact call shapes and precedence chains so the relocation
cannot silently change what Slack receives.
"""

from unittest.mock import MagicMock

import pytest

from src.models.request import AccessRequest


def _make_request(status="pending", approver_id=None):
    request = AccessRequest(
        request_id="req-1",
        user_email="user@example.com",
        slack_user_id="U_REQUESTER",
        account_id="100012345678",
        cloud_provider="tencent",
        permission="AdminPermissions",
        justification="testing",
        status=status,
        created_at="2026-08-08T00:00:00+00:00",
    )
    request.approver_id = approver_id
    return request


class TestNullPresenter:
    def test_all_methods_noop(self):
        from src.core.presenter import NULL_PRESENTER

        assert NULL_PRESENTER.notify_actor("U1", "hi") is None
        assert NULL_PRESENTER.replace_source("t", []) is None
        assert NULL_PRESENTER.render_status(object()) is None

    def test_null_presenter_satisfies_protocol(self):
        from src.core.presenter import NULL_PRESENTER, NullPresenter, Presenter

        assert isinstance(NULL_PRESENTER, NullPresenter)
        assert isinstance(NULL_PRESENTER, Presenter)

    def test_core_presenter_does_not_import_handlers(self):
        """The seam must be structural: core defines it, handlers implement it."""
        import re

        import src.core.presenter as presenter_module

        source = open(presenter_module.__file__).read()
        assert not re.search(r"^\s*(from|import)\s+src\.handlers", source, re.MULTILINE)


class TestSlackMessagePresenterReplaceSource:
    def test_replace_source_prefers_respond(self):
        from src.handlers.slack_presenter import SlackMessagePresenter

        client, respond = MagicMock(), MagicMock()
        body = {"channel": {"id": "C1"}, "message": {"ts": "1.2"}}
        SlackMessagePresenter(client, body, respond).replace_source("txt", [{"b": 1}])
        respond.assert_called_once_with(text="txt", blocks=[{"b": 1}], replace_original=True)
        client.chat_update.assert_not_called()

    def test_replace_source_falls_back_to_chat_update(self):
        from src.handlers.slack_presenter import SlackMessagePresenter

        client = MagicMock()
        body = {"channel": {"id": "C1"}, "message": {"ts": "1.2"}}
        SlackMessagePresenter(client, body, None).replace_source("txt", [{"b": 1}])
        client.chat_update.assert_called_once_with(channel="C1", ts="1.2", text="txt", blocks=[{"b": 1}])

    def test_replace_source_falls_through_when_respond_raises(self):
        from src.handlers.slack_presenter import SlackMessagePresenter

        client = MagicMock()
        respond = MagicMock(side_effect=RuntimeError("boom"))
        body = {"channel": {"id": "C1"}, "message": {"ts": "1.2"}}
        SlackMessagePresenter(client, body, respond).replace_source("txt", [{"b": 1}])
        respond.assert_called_once()
        client.chat_update.assert_called_once_with(channel="C1", ts="1.2", text="txt", blocks=[{"b": 1}])

    def test_replace_source_without_metadata_is_noop(self):
        """Pins today's grant_reconciliation body={} behavior (warn + return)."""
        from src.handlers.slack_presenter import SlackMessagePresenter

        client = MagicMock()
        SlackMessagePresenter(client, {}, None).replace_source("txt", [])
        client.chat_update.assert_not_called()

    @pytest.mark.parametrize(
        "body",
        [
            {"message": {"ts": "1.2"}},
            {"channel": {"id": "C1"}},
            {"channel": {}, "message": {}},
        ],
    )
    def test_replace_source_requires_both_channel_and_ts(self, body):
        from src.handlers.slack_presenter import SlackMessagePresenter

        client = MagicMock()
        SlackMessagePresenter(client, body, None).replace_source("txt", [])
        client.chat_update.assert_not_called()

    def test_replace_source_swallows_chat_update_failure(self):
        from src.handlers.slack_presenter import SlackMessagePresenter

        client = MagicMock()
        client.chat_update.side_effect = RuntimeError("boom")
        body = {"channel": {"id": "C1"}, "message": {"ts": "1.2"}}
        SlackMessagePresenter(client, body, None).replace_source("txt", [])
        client.chat_update.assert_called_once()


class TestSlackMessagePresenterNotifyActor:
    def test_notify_actor_prefers_respond(self):
        from src.handlers.slack_presenter import SlackMessagePresenter

        client, respond = MagicMock(), MagicMock()
        body = {"channel": {"id": "C1"}}
        SlackMessagePresenter(client, body, respond).notify_actor("U1", "hi")
        respond.assert_called_once_with(text="hi", response_type="ephemeral", replace_original=False)
        client.chat_postEphemeral.assert_not_called()
        client.chat_postMessage.assert_not_called()

    def test_notify_actor_falls_back_to_channel_ephemeral(self):
        from src.handlers.slack_presenter import SlackMessagePresenter

        client = MagicMock()
        body = {"channel": {"id": "C1"}}
        SlackMessagePresenter(client, body, None).notify_actor("U1", "hi")
        client.chat_postEphemeral.assert_called_once_with(channel="C1", user="U1", text="hi")
        client.chat_postMessage.assert_not_called()

    def test_notify_actor_falls_through_when_respond_raises(self):
        from src.handlers.slack_presenter import SlackMessagePresenter

        client = MagicMock()
        respond = MagicMock(side_effect=RuntimeError("boom"))
        body = {"channel": {"id": "C1"}}
        SlackMessagePresenter(client, body, respond).notify_actor("U1", "hi")
        client.chat_postEphemeral.assert_called_once_with(channel="C1", user="U1", text="hi")
        client.chat_postMessage.assert_not_called()

    def test_notify_actor_falls_back_to_dm_without_channel(self):
        from src.handlers.slack_presenter import SlackMessagePresenter

        client = MagicMock()
        SlackMessagePresenter(client, {}, None).notify_actor("U1", "hi")
        client.chat_postEphemeral.assert_not_called()
        client.chat_postMessage.assert_called_once_with(channel="U1", text="hi")

    def test_notify_actor_falls_through_to_dm_when_ephemeral_raises(self):
        from src.handlers.slack_presenter import SlackMessagePresenter

        client = MagicMock()
        client.chat_postEphemeral.side_effect = RuntimeError("boom")
        body = {"channel": {"id": "C1"}}
        SlackMessagePresenter(client, body, None).notify_actor("U1", "hi")
        client.chat_postEphemeral.assert_called_once()
        client.chat_postMessage.assert_called_once_with(channel="U1", text="hi")

    def test_notify_actor_falls_all_the_way_through_from_respond(self):
        from src.handlers.slack_presenter import SlackMessagePresenter

        client = MagicMock()
        client.chat_postEphemeral.side_effect = RuntimeError("boom")
        respond = MagicMock(side_effect=RuntimeError("boom"))
        body = {"channel": {"id": "C1"}}
        SlackMessagePresenter(client, body, respond).notify_actor("U1", "hi")
        respond.assert_called_once()
        client.chat_postEphemeral.assert_called_once()
        client.chat_postMessage.assert_called_once_with(channel="U1", text="hi")

    def test_notify_actor_swallows_dm_failure(self):
        from src.handlers.slack_presenter import SlackMessagePresenter

        client = MagicMock()
        client.chat_postMessage.side_effect = RuntimeError("boom")
        SlackMessagePresenter(client, {}, None).notify_actor("U1", "hi")
        client.chat_postMessage.assert_called_once()

    @pytest.mark.parametrize("body", [None, "not-a-dict", {"channel": "not-a-dict"}])
    def test_notify_actor_tolerates_non_dict_body_shapes(self, body):
        """Pins today's isinstance guards in _notify_actor."""
        from src.handlers.slack_presenter import SlackMessagePresenter

        client = MagicMock()
        SlackMessagePresenter(client, body, None).notify_actor("U1", "hi")
        client.chat_postEphemeral.assert_not_called()
        client.chat_postMessage.assert_called_once_with(channel="U1", text="hi")


class TestSlackMessagePresenterRenderStatus:
    @pytest.mark.parametrize(
        "status,expected_text",
        [
            ("failed", "Access grant failed"),
            ("granted", "Access granted; finalization pending"),
            ("finalizing", "Finalizing approved access"),
            ("processing", "Approval in progress"),
            ("grant_pending", "Cloud grant pending"),
            ("denied", "Request status: denied"),
        ],
    )
    def test_render_status_text_selection(self, status, expected_text):
        from src.handlers.slack_presenter import SlackMessagePresenter

        client = MagicMock()
        body = {"channel": {"id": "C1"}, "message": {"ts": "1.2"}}
        SlackMessagePresenter(client, body, None).render_status(_make_request(status))
        assert client.chat_update.call_args.kwargs["text"] == expected_text

    def test_render_status_processing_offers_retry_button(self):
        from src.handlers.slack_presenter import SlackMessagePresenter

        client = MagicMock()
        body = {"channel": {"id": "C1"}, "message": {"ts": "1.2"}}
        request = _make_request("processing", approver_id="U_ADMIN")
        SlackMessagePresenter(client, body, None).render_status(request)
        blocks = client.chat_update.call_args.kwargs["blocks"]
        action_ids = {
            element["action_id"]
            for block in blocks
            if block.get("type") == "actions"
            for element in block.get("elements", [])
        }
        assert action_ids == {"approve_request"}

    def test_render_status_failed_offers_retry_and_deny(self):
        from src.handlers.slack_presenter import SlackMessagePresenter

        client = MagicMock()
        body = {"channel": {"id": "C1"}, "message": {"ts": "1.2"}}
        SlackMessagePresenter(client, body, None).render_status(_make_request("failed"))
        blocks = client.chat_update.call_args.kwargs["blocks"]
        action_ids = {
            element["action_id"]
            for block in blocks
            if block.get("type") == "actions"
            for element in block.get("elements", [])
        }
        assert action_ids == {"approve_request", "deny_request"}

    def test_render_status_routes_through_respond_when_present(self):
        from src.handlers.slack_presenter import SlackMessagePresenter

        client, respond = MagicMock(), MagicMock()
        body = {"channel": {"id": "C1"}, "message": {"ts": "1.2"}}
        SlackMessagePresenter(client, body, respond).render_status(_make_request("processing"))
        respond.assert_called_once()
        assert respond.call_args.kwargs["replace_original"] is True
        client.chat_update.assert_not_called()
