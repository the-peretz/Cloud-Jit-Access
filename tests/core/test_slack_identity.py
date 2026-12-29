from unittest.mock import MagicMock, patch

import pytest


def _ok(user_id="U123", *, deleted=False, is_bot=False, email="alice@example.test"):
    return {
        "ok": True,
        "user": {
            "id": user_id,
            "deleted": deleted,
            "is_bot": is_bot,
            "profile": {"email": email},
        },
    }


class _FakeSlackResponse:
    """Non-dict, .data-bearing — the shape slack_sdk actually returns.

    ``isinstance(this, dict)`` is False, but ``.get()``/``[...]`` duck-type
    like a dict and the real payload lives at ``.data``. Any test that only
    feeds plain dict literals would not catch a stray ``isinstance(x, dict)``
    guard placed ahead of the ``.data`` normalization.
    """

    def __init__(self, data):
        self.data = data

    def get(self, key, default=None):
        return self.data.get(key, default)

    def __getitem__(self, key):
        return self.data[key]


class _SlackError(Exception):
    """Stands in for slack_sdk.errors.SlackApiError."""

    def __init__(self, code):
        super().__init__(code)
        self.response = {"error": code}


class _SlackErrorWithResponseDouble(Exception):
    """Same as _SlackError, but .response is a non-dict SlackResponse double.

    The real slack_sdk.errors.SlackApiError.response is a SlackResponse, not
    a dict literal. The terminal-vs-transient split is this module's whole
    point, so it must be proven against the real error-response shape too,
    not only a dict literal.
    """

    def __init__(self, code):
        super().__init__(code)
        self.response = _FakeSlackResponse({"ok": False, "error": code})


class TestResolveSlackUserId:
    @patch("src.core.slack_identity.get_cached_slack_user_id")
    def test_cache_hit_skips_slack_entirely(self, mock_get):
        from src.core.slack_identity import resolve_slack_user_id

        mock_get.return_value = "UCACHED"
        client = MagicMock()
        assert resolve_slack_user_id("alice@example.test", client=client) == "UCACHED"
        client.users_lookupByEmail.assert_not_called()

    @patch("src.core.slack_identity.put_cached_slack_user_id")
    @patch("src.core.slack_identity.get_cached_slack_user_id")
    def test_miss_looks_up_and_caches(self, mock_get, mock_put):
        from src.core.slack_identity import resolve_slack_user_id

        mock_get.return_value = None
        client = MagicMock()
        client.users_lookupByEmail.return_value = _ok("U123")
        assert resolve_slack_user_id("alice@example.test", client=client) == "U123"
        client.users_lookupByEmail.assert_called_once_with(email="alice@example.test")
        mock_put.assert_called_once_with("alice@example.test", "U123")

    @patch("src.core.slack_identity.put_cached_slack_user_id")
    @patch("src.core.slack_identity.get_cached_slack_user_id")
    def test_miss_looks_up_and_caches_with_slack_response_double(self, mock_get, mock_put):
        """Same as above but with a non-dict SlackResponse-shaped double.

        This is the production shape: slack_sdk.WebClient methods never
        return plain dicts. A resolver that checks isinstance(x, dict)
        before normalizing to .data would incorrectly treat this as
        unusable and raise PolicyViolation here.
        """
        from src.core.slack_identity import resolve_slack_user_id

        mock_get.return_value = None
        client = MagicMock()
        client.users_lookupByEmail.return_value = _FakeSlackResponse(_ok("U123"))
        assert resolve_slack_user_id("alice@example.test", client=client) == "U123"
        client.users_lookupByEmail.assert_called_once_with(email="alice@example.test")
        mock_put.assert_called_once_with("alice@example.test", "U123")

    @patch("src.core.slack_identity.put_cached_slack_user_id")
    @patch("src.core.slack_identity.get_cached_slack_user_id")
    def test_users_not_found_is_terminal_policy_violation(self, mock_get, mock_put):
        from src.core.errors import PolicyViolation
        from src.core.slack_identity import resolve_slack_user_id

        mock_get.return_value = None
        client = MagicMock()
        client.users_lookupByEmail.side_effect = _SlackError("users_not_found")
        with pytest.raises(PolicyViolation) as exc:
            resolve_slack_user_id("ghost@acme.example", client=client)
        assert "requester has no Slack account" in str(exc.value)
        # Terminal: no retry, nothing cached.
        assert client.users_lookupByEmail.call_count == 1
        mock_put.assert_not_called()

    @patch("src.core.slack_identity.put_cached_slack_user_id")
    @patch("src.core.slack_identity.get_cached_slack_user_id")
    def test_users_not_found_is_terminal_with_slack_response_error_double(self, mock_get, mock_put):
        """Same terminal check, but exc.response is SlackResponse-shaped.

        The real slack_sdk.errors.SlackApiError.response is a SlackResponse,
        not a dict — this is the error-branch equivalent of the success-path
        SlackResponse tests above, proving the 422-vs-503 split holds against
        the shape production actually raises.
        """
        from src.core.errors import PolicyViolation
        from src.core.slack_identity import resolve_slack_user_id

        mock_get.return_value = None
        client = MagicMock()
        client.users_lookupByEmail.side_effect = _SlackErrorWithResponseDouble("users_not_found")
        with pytest.raises(PolicyViolation):
            resolve_slack_user_id("ghost@acme.example", client=client)
        assert client.users_lookupByEmail.call_count == 1
        mock_put.assert_not_called()

    @patch("src.core.slack_identity.put_cached_slack_user_id")
    @patch("src.core.slack_identity.get_cached_slack_user_id")
    def test_deleted_user_is_terminal(self, mock_get, mock_put):
        from src.core.errors import PolicyViolation
        from src.core.slack_identity import resolve_slack_user_id

        mock_get.return_value = None
        client = MagicMock()
        client.users_lookupByEmail.return_value = _ok("U123", deleted=True)
        with pytest.raises(PolicyViolation):
            resolve_slack_user_id("gone@acme.example", client=client)
        mock_put.assert_not_called()

    @patch("src.core.slack_identity.put_cached_slack_user_id")
    @patch("src.core.slack_identity.get_cached_slack_user_id")
    def test_deleted_user_is_terminal_with_slack_response_double(self, mock_get, mock_put):
        from src.core.errors import PolicyViolation
        from src.core.slack_identity import resolve_slack_user_id

        mock_get.return_value = None
        client = MagicMock()
        client.users_lookupByEmail.return_value = _FakeSlackResponse(_ok("U123", deleted=True))
        with pytest.raises(PolicyViolation):
            resolve_slack_user_id("gone@acme.example", client=client)
        mock_put.assert_not_called()
        assert client.users_lookupByEmail.call_count == 1

    @patch("src.core.slack_identity.put_cached_slack_user_id")
    @patch("src.core.slack_identity.get_cached_slack_user_id")
    def test_bot_user_is_terminal(self, mock_get, mock_put):
        from src.core.errors import PolicyViolation
        from src.core.slack_identity import resolve_slack_user_id

        mock_get.return_value = None
        client = MagicMock()
        client.users_lookupByEmail.return_value = _ok("UBOT", is_bot=True)
        with pytest.raises(PolicyViolation):
            resolve_slack_user_id("bot@acme.example", client=client)
        mock_put.assert_not_called()

    @patch("src.core.slack_identity.put_cached_slack_user_id")
    @patch("src.core.slack_identity.get_cached_slack_user_id")
    def test_transient_failure_retries_then_raises_transient(self, mock_get, mock_put):
        from src.core.errors import Transient
        from src.core.slack_identity import (
            SLACK_LOOKUP_ATTEMPTS,
            resolve_slack_user_id,
        )

        mock_get.return_value = None
        client = MagicMock()
        client.users_lookupByEmail.side_effect = _SlackError("ratelimited")
        with pytest.raises(Transient) as exc:
            resolve_slack_user_id("alice@example.test", client=client)
        assert exc.value.reason_code == "slack_lookup_failed"
        assert client.users_lookupByEmail.call_count == SLACK_LOOKUP_ATTEMPTS
        mock_put.assert_not_called()

    @patch("src.core.slack_identity.put_cached_slack_user_id")
    @patch("src.core.slack_identity.get_cached_slack_user_id")
    def test_transient_then_success_succeeds(self, mock_get, mock_put):
        from src.core.slack_identity import resolve_slack_user_id

        mock_get.return_value = None
        client = MagicMock()
        client.users_lookupByEmail.side_effect = [_SlackError("ratelimited"), _ok("U9")]
        assert resolve_slack_user_id("alice@example.test", client=client) == "U9"
        mock_put.assert_called_once_with("alice@example.test", "U9")

    @patch("src.core.slack_identity.put_cached_slack_user_id")
    @patch("src.core.slack_identity.get_cached_slack_user_id")
    def test_transient_then_success_with_slack_response_double(self, mock_get, mock_put):
        from src.core.slack_identity import resolve_slack_user_id

        mock_get.return_value = None
        client = MagicMock()
        client.users_lookupByEmail.side_effect = [
            _SlackError("ratelimited"),
            _FakeSlackResponse(_ok("U9")),
        ]
        assert resolve_slack_user_id("alice@example.test", client=client) == "U9"
        mock_put.assert_called_once_with("alice@example.test", "U9")

    @patch("src.core.slack_identity.get_cached_slack_user_id")
    def test_cache_read_failure_does_not_block_lookup(self, mock_get):
        """A broken cache degrades to a live lookup, it does not fail the request."""
        from src.core.slack_identity import resolve_slack_user_id

        mock_get.side_effect = RuntimeError("dynamo down")
        client = MagicMock()
        client.users_lookupByEmail.return_value = _ok("U123")
        with patch("src.core.slack_identity.put_cached_slack_user_id"):
            assert resolve_slack_user_id("alice@example.test", client=client) == "U123"

    @patch("src.core.slack_identity.put_cached_slack_user_id")
    @patch("src.core.slack_identity.get_cached_slack_user_id")
    def test_cache_write_failure_still_returns_id(self, mock_get, mock_put):
        from src.core.slack_identity import resolve_slack_user_id

        mock_get.return_value = None
        mock_put.side_effect = RuntimeError("dynamo down")
        client = MagicMock()
        client.users_lookupByEmail.return_value = _ok("U123")
        assert resolve_slack_user_id("alice@example.test", client=client) == "U123"

    @pytest.mark.parametrize("bad", ["", "   ", None, 5])
    def test_rejects_unusable_email(self, bad):
        from src.core.slack_identity import resolve_slack_user_id

        with pytest.raises(ValueError):
            resolve_slack_user_id(bad, client=MagicMock())


class TestRefreshSlackUserCache:
    @patch("src.core.slack_identity.sync_users")
    def test_walks_pages_and_filters_bots_deleted_and_emailless(self, mock_sync):
        from src.core.slack_identity import refresh_slack_user_cache

        client = MagicMock()
        client.users_list.side_effect = [
            {
                "members": [
                    {"id": "U1", "deleted": False, "is_bot": False, "profile": {"email": "a@acme.example"}},
                    {"id": "UBOT", "deleted": False, "is_bot": True, "profile": {"email": "bot@acme.example"}},
                ],
                "response_metadata": {"next_cursor": "c1"},
            },
            {
                "members": [
                    {"id": "UDEL", "deleted": True, "is_bot": False, "profile": {"email": "d@acme.example"}},
                    {"id": "UNOEMAIL", "deleted": False, "is_bot": False, "profile": {}},
                    {"id": "U2", "deleted": False, "is_bot": False, "profile": {"email": "B@Acme.Example"}},
                ],
                "response_metadata": {"next_cursor": ""},
            },
        ]
        mock_sync.return_value = {"upserted": 2, "deleted": 0}
        result = refresh_slack_user_cache(client)
        assert result == {"upserted": 2, "deleted": 0}
        # A wrong table here means sync_users' delete-absent semantics nuke
        # unrelated rows — assert it, not just the payload.
        assert mock_sync.call_args.args[0] == "CloudAccess-SlackUsers"
        synced = mock_sync.call_args.args[1]
        assert sorted(synced, key=lambda u: u["email"]) == [
            {"email": "a@acme.example", "user_id": "U1"},
            {"email": "b@acme.example", "user_id": "U2"},
        ]

    @patch("src.core.slack_identity.sync_users")
    def test_walks_pages_with_slack_response_double(self, mock_sync):
        """Same pagination walk, but each page is a non-dict SlackResponse.

        users.list in production returns SlackResponse objects, not dicts.
        The pagination walk reads response.get("members") and
        response.get("response_metadata") — this must work against the real
        shape, not just plain dict literals.
        """
        from src.core.slack_identity import refresh_slack_user_cache

        client = MagicMock()
        client.users_list.side_effect = [
            _FakeSlackResponse(
                {
                    "members": [
                        {"id": "U1", "deleted": False, "is_bot": False, "profile": {"email": "a@acme.example"}},
                    ],
                    "response_metadata": {"next_cursor": "c1"},
                }
            ),
            _FakeSlackResponse(
                {
                    "members": [
                        {"id": "U2", "deleted": False, "is_bot": False, "profile": {"email": "b@acme.example"}},
                    ],
                    "response_metadata": {"next_cursor": ""},
                }
            ),
        ]
        mock_sync.return_value = {"upserted": 2, "deleted": 0}
        result = refresh_slack_user_cache(client)
        assert result == {"upserted": 2, "deleted": 0}
        assert mock_sync.call_args.args[0] == "CloudAccess-SlackUsers"
        synced = mock_sync.call_args.args[1]
        assert sorted(synced, key=lambda u: u["email"]) == [
            {"email": "a@acme.example", "user_id": "U1"},
            {"email": "b@acme.example", "user_id": "U2"},
        ]
        assert client.users_list.call_args_list[1].kwargs.get("cursor") == "c1"


class TestWalkSlackMembers:
    def test_walk_returns_every_member_including_deleted_and_bots(self):
        from src.core.slack_identity import walk_slack_members

        client = MagicMock()
        client.users_list.side_effect = [
            {"members": [{"id": "U1"}, {"id": "UBOT", "is_bot": True}], "response_metadata": {"next_cursor": "c1"}},
            {"members": [{"id": "UDEL", "deleted": True}, "junk"], "response_metadata": {"next_cursor": ""}},
        ]
        assert [m["id"] for m in walk_slack_members(client)] == ["U1", "UBOT", "UDEL"]
        assert client.users_list.call_args_list[1].kwargs["cursor"] == "c1"

    @patch("src.core.slack_identity.sync_users")
    def test_refresh_with_members_does_not_call_users_list(self, mock_sync):
        from src.core.slack_identity import refresh_slack_user_cache

        mock_sync.return_value = {"upserted": 1, "deleted": 0}
        client = MagicMock()
        members = [
            {"id": "U1", "profile": {"email": "A@x"}},
            {"id": "UDEL", "deleted": True, "profile": {"email": "d@x"}},
        ]
        assert refresh_slack_user_cache(client, members=members) == {"upserted": 1, "deleted": 0}
        client.users_list.assert_not_called()
        assert mock_sync.call_args.args[1] == [{"email": "a@x", "user_id": "U1"}]
