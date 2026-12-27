"""Click-time backfill of the approval message's Slack coordinates.

Requests created before coordinates were persisted -- and any message Slack
relocated -- get their (channel, ts) recorded the first time an admin presses
Approve / Check grant status. Persistence is best-effort: it must never stand
between the click and the approve engine.
"""

from unittest.mock import MagicMock, patch

import pytest


def _body(channel_id="C_APPROVALS", message_ts="1723456789.000100"):
    body = {
        "user": {"id": "U_ADMIN"},
        "actions": [{"value": "req-1"}],
    }
    if channel_id is not None:
        body["channel"] = {"id": channel_id}
    if message_ts is not None:
        body["message"] = {"ts": message_ts}
    return body


@pytest.fixture
def approve_engine():
    with (
        patch("src.handlers.actions.is_admin", return_value=True),
        patch("src.handlers.actions._process_approve") as process,
    ):
        yield process


class TestClickBackfill:
    def test_body_coordinates_are_persisted(self, approve_engine):
        from src.handlers import actions

        with patch.object(actions, "record_approval_message_coordinates") as record:
            actions._dispatch_approve(_body(), MagicMock())

        record.assert_called_once_with(
            "req-1",
            channel_id="C_APPROVALS",
            message_ts="1723456789.000100",
        )
        approve_engine.assert_called_once()

    @pytest.mark.parametrize(
        "channel_id,message_ts",
        [(None, "1723456789.000100"), ("C_APPROVALS", None), (None, None)],
    )
    def test_a_body_without_coordinates_records_nothing(self, approve_engine, channel_id, message_ts):
        """A view_submission-shaped body carries no channel/message."""
        from src.handlers import actions

        with patch.object(actions, "record_approval_message_coordinates") as record:
            actions._dispatch_approve(_body(channel_id, message_ts), MagicMock())

        record.assert_not_called()
        approve_engine.assert_called_once()

    def test_persistence_failure_never_blocks_the_approve_flow(self, approve_engine):
        from src.handlers import actions

        with patch.object(
            actions,
            "record_approval_message_coordinates",
            side_effect=RuntimeError("dynamo is unavailable"),
        ):
            actions._dispatch_approve(_body(), MagicMock())

        approve_engine.assert_called_once()

    def test_an_unauthorized_actor_never_writes_coordinates(self):
        """Authorization precedes every side effect, persistence included."""
        from src.handlers import actions

        with (
            patch("src.handlers.actions.is_admin", return_value=False),
            patch("src.handlers.actions.is_system_actor", return_value=False),
            patch("src.handlers.actions._process_approve") as process,
            patch.object(actions, "record_approval_message_coordinates") as record,
        ):
            actions._dispatch_approve(_body(), MagicMock())

        record.assert_not_called()
        process.assert_not_called()


class TestRecordApprovalMessageCoordinates:
    def test_always_writes_the_coordinates(self):
        """Write-only by design: no read-back compare.

        A compare-first read would add a strongly-consistent round-trip to
        every approve click to save an idempotent two-field SET, and would sit
        inside the engine's read sequence, which other tests legitimately pin.
        """
        from src.core.approvals import record_approval_message_coordinates

        with patch("src.core.approvals.update_approval_message_coordinates") as update:
            record_approval_message_coordinates(
                "req-1",
                channel_id="C_APPROVALS",
                message_ts="1723456789.000100",
            )

        update.assert_called_once_with(
            "req-1",
            channel_id="C_APPROVALS",
            message_ts="1723456789.000100",
        )

    def test_it_never_reads_the_request_back(self):
        from src.core.approvals import record_approval_message_coordinates

        with (
            patch("src.core.approvals.get_access_request") as get_request,
            patch("src.core.approvals.update_approval_message_coordinates"),
        ):
            record_approval_message_coordinates(
                "req-1",
                channel_id="C_APPROVALS",
                message_ts="1723456789.000100",
            )

        get_request.assert_not_called()

    def test_a_write_failure_is_swallowed(self):
        from src.core.approvals import record_approval_message_coordinates

        with patch(
            "src.core.approvals.update_approval_message_coordinates",
            side_effect=RuntimeError("dynamo is unavailable"),
        ):
            record_approval_message_coordinates(
                "req-1",
                channel_id="C_APPROVALS",
                message_ts="1723456789.000100",
            )
