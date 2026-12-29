"""sync_slack_users hands the walked members to the admin check and never lets that check change its result."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from src.services.sync import sync_slack_users

MEMBERS = [{"id": "U1", "deleted": False}]


@patch("src.services.sync.check_admin_destinations")
@patch("src.services.sync.refresh_slack_user_cache", return_value={"upserted": 1, "deleted": 0})
@patch("src.services.sync.walk_slack_members", return_value=MEMBERS)
@patch("src.services.sync.get_slack_client")
def test_sync_slack_users_checks_admins_with_the_walked_members(mock_client, mock_walk, mock_refresh, mock_check):
    assert sync_slack_users() == {"upserted": 1, "deleted": 0}
    client = mock_client.return_value
    mock_walk.assert_called_once_with(client)
    mock_refresh.assert_called_once_with(client, members=MEMBERS)
    assert mock_check.call_args.args == (MEMBERS,)
    assert mock_check.call_args.kwargs["client"] is client
    assert mock_check.call_args.kwargs["now"].tzinfo is not None


@patch("src.services.sync.check_admin_destinations", side_effect=RuntimeError("boom"))
@patch("src.services.sync.refresh_slack_user_cache", return_value={"upserted": 2, "deleted": 1})
@patch("src.services.sync.walk_slack_members", return_value=MEMBERS)
@patch("src.services.sync.get_slack_client", return_value=MagicMock())
def test_admin_check_failure_does_not_change_the_user_sync_result(_client, _walk, _refresh, _check):
    assert sync_slack_users() == {"upserted": 2, "deleted": 1}
