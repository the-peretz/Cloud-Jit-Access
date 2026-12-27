from unittest.mock import patch

import pytest


class TestAutoApproveEnabled:
    @pytest.mark.parametrize(
        "value,expected",
        [
            (True, True),
            (False, False),
            ("true", True),
            ("TRUE", True),
            ("True", True),
            ("  true  ", True),
            ("false", False),
            ("yes", False),
            (None, False),
            (1, False),
            ([], False),
            (["true"], False),
        ],
    )
    @patch("src.core.config.get_config_value")
    def test_truthiness_table(self, mock_get, value, expected):
        from src.core.config import auto_approve_enabled

        mock_get.return_value = value
        assert auto_approve_enabled() is expected
        mock_get.assert_called_once_with("auto_approve", consistent=True)

    @patch("src.core.config.get_config_value")
    def test_fails_closed_on_exception(self, mock_get):
        from src.core.config import auto_approve_enabled

        mock_get.side_effect = RuntimeError("dynamo down")
        assert auto_approve_enabled() is False


class TestGetAdminUserIds:
    @pytest.mark.parametrize(
        "value,expected",
        [
            (["U1", "U2"], ["U1", "U2"]),
            ([], []),
            (None, []),
            ("U1", []),
            ([1, 2], []),
            (["U1", ""], []),
            (["U1", "  "], []),
            (["U1", 123], []),
        ],
    )
    @patch("src.core.config.get_config_value")
    def test_shapes(self, mock_get, value, expected):
        from src.core.config import get_admin_user_ids

        mock_get.return_value = value
        assert get_admin_user_ids() == expected

    @patch("src.core.config.get_config_value")
    def test_fails_closed(self, mock_get):
        from src.core.config import get_admin_user_ids

        mock_get.side_effect = RuntimeError("boom")
        assert get_admin_user_ids() == []


class TestGetApprovalChannel:
    @patch("src.core.config.get_config_value")
    def test_returns_configured_value(self, mock_get):
        from src.core.config import get_approval_channel

        mock_get.return_value = "C12345678"
        assert get_approval_channel() == "C12345678"
        mock_get.assert_called_once_with("approval_channel", consistent=True)

    @patch("src.core.config.get_config_value")
    def test_returns_none_when_unset(self, mock_get):
        from src.core.config import get_approval_channel

        mock_get.return_value = None
        assert get_approval_channel() is None

    @patch("src.core.config.get_config_value")
    def test_fails_closed_on_exception(self, mock_get):
        from src.core.config import get_approval_channel

        mock_get.side_effect = RuntimeError("boom")
        assert get_approval_channel() is None


class TestDelegation:
    @patch("src.core.config.get_config_value")
    def test_both_legacy_call_sites_delegate(self, mock_get):
        """One patch of core.config observes both legacy readers."""
        mock_get.return_value = True
        from src.handlers.actions import _auto_approve_enabled
        from src.services.submission_delivery import _auto_approve_toggle_enabled

        assert _auto_approve_enabled() is True
        assert _auto_approve_toggle_enabled() is True
        assert mock_get.call_count == 2


class TestConfiguredPermissionNames:
    """Task 16b: the config-declared permission vocabulary, per provider.

    THIS IS WHAT MAKES ``alicloud`` NON-EMPTY in the admin authoring catalog.
    Alicloud accounts carry no ``available_roles`` at all, so its permission
    names exist ONLY under ``alicloud_access_config_ids``. The Slack permission
    dropdown has always read this vocabulary
    (``src/handlers/modals.py::_get_configured_permissions``); this is the
    ``src/core/`` reader that lets ``src/api/`` read it too, since
    ``tests/core/test_layering.py`` forbids core importing handlers and
    ``tests/api/test_api_layering.py`` forbids api importing either handlers or
    dynamo directly.

    A DUPLICATE of the modals logic rather than a refactor of it, deliberately:
    relocating that private helper would move the patch seam out from under
    ``tests/test_modals.py``'s existing tests. Agreement between the two is
    pinned as a TEST concern below -- the same ruling
    ``src/api/routers/accounts.py::SUPPORTED_PROVIDERS`` already documents for
    its own duplicated provider tuple.
    """

    @patch("src.core.config.get_config_value")
    def test_reads_the_provider_specific_config_key(self, mock_get):
        from src.core.config import configured_permission_names

        mock_get.return_value = {"AliyunOSSFullAccess": "ac-1", "AliyunRAMReadOnly": "ac-2"}
        assert configured_permission_names("alicloud") == {
            "AliyunOSSFullAccess",
            "AliyunRAMReadOnly",
        }
        mock_get.assert_called_once_with("alicloud_access_config_ids")

    @pytest.mark.parametrize(
        "provider,key",
        [
            ("tencent", "role_config_ids"),
            ("alicloud", "alicloud_access_config_ids"),
            ("aws", "aws_permission_set_ids"),
        ],
    )
    @patch("src.core.config.get_config_value")
    def test_each_provider_reads_its_own_key(self, mock_get, provider, key):
        from src.core.config import configured_permission_names

        mock_get.return_value = {"Perm": "id-1"}
        assert configured_permission_names(provider) == {"Perm"}
        assert mock_get.call_args_list[0].args[0] == key

    @patch("src.core.config.get_config_value")
    def test_falls_back_to_available_permissions_when_the_provider_key_is_empty(self, mock_get):
        """Same fallback ``modals._get_configured_permissions`` applies, so the
        two vocabularies cannot disagree for a deployment that only ever
        populated the generic key."""
        from src.core.config import configured_permission_names

        mock_get.side_effect = lambda key, **kw: [{"name": "Generic"}] if key == "available_permissions" else {}
        assert configured_permission_names("tencent") == {"Generic"}

    @pytest.mark.parametrize("value", [None, {}, [], "AdminPermissions", 7, {"": "id"}, [{"name": ""}], [{}]])
    @patch("src.core.config.get_config_value")
    def test_unusable_config_yields_an_empty_set_never_a_crash(self, mock_get, value):
        from src.core.config import configured_permission_names

        mock_get.return_value = value
        assert configured_permission_names("tencent") == set()

    def test_an_unknown_provider_is_empty_not_an_error(self):
        from src.core.config import configured_permission_names

        with patch("src.core.config.get_config_value", return_value=None):
            assert configured_permission_names("azure") == set()

    @patch("src.core.config.get_config_value")
    def test_unknown_provider_falls_back_to_available_permissions(self, mock_get):
        from src.core.config import configured_permission_names

        mock_get.return_value = [{"name": "Generic"}]
        assert configured_permission_names("azure") == {"Generic"}
        mock_get.assert_called_once_with("available_permissions")

    @patch("src.handlers.modals.get_config_value")
    def test_modal_unknown_provider_falls_back_to_available_permissions(self, mock_get):
        from src.handlers.modals import _get_configured_permissions

        mock_get.return_value = [{"name": "Generic"}]
        assert _get_configured_permissions("azure") == {"Generic"}
        mock_get.assert_called_once_with("available_permissions")

    @patch("src.core.config.get_config_value")
    def test_fails_soft_on_exception(self, mock_get):
        """A config read that raises must not 500 the authoring catalog: the
        route degrades to the ``available_roles`` vocabulary alone, exactly as
        it behaved before this reader existed."""
        from src.core.config import configured_permission_names

        mock_get.side_effect = RuntimeError("dynamo down")
        assert configured_permission_names("tencent") == set()

    @patch("src.core.config.get_config_value")
    def test_fail_soft_false_reraises_instead_of_returning_empty(self, mock_get):
        """``fail_soft=False`` is the opt-out for a caller that must
        distinguish a genuinely empty vocabulary (``set()``) from an
        unreadable config table -- collapsing both into ``set()`` would make
        a transient DynamoDB failure indistinguishable from "nothing is
        configured for this provider" to that caller.
        """
        from src.core.config import configured_permission_names

        mock_get.side_effect = RuntimeError("dynamo down")
        with pytest.raises(RuntimeError, match="dynamo down"):
            configured_permission_names("tencent", fail_soft=False)

    @patch("src.core.config.get_config_value")
    def test_fail_soft_false_still_returns_normally_when_the_read_succeeds(self, mock_get):
        """The opt-out only changes what happens on an exception -- a
        successful read (including a genuinely empty one) behaves exactly
        like the default."""
        from src.core.config import configured_permission_names

        mock_get.return_value = {}
        assert configured_permission_names("tencent", fail_soft=False) == set()

    @pytest.mark.parametrize("provider", ["tencent", "alicloud", "aws", "aws-gov"])
    def test_agrees_with_the_slack_dropdown_vocabulary(self, provider):
        """The duplication guard. ``modals._get_configured_permissions`` is the
        vocabulary the Slack dropdown offers; a drift between the two would let
        an admin author a policy for a permission Slack never offers (or the
        reverse), and the mismatch would be silent at every layer.
        """
        from src.core.config import configured_permission_names
        from src.handlers.modals import _get_configured_permissions

        config = {
            "role_config_ids": {"AdminPermissions": "rc-1", "Billing": "rc-2"},
            "alicloud_access_config_ids": {"AliyunOSSFullAccess": "ac-1"},
            "aws_permission_set_ids": {"AdministratorAccess": "ps-1"},
            "available_permissions": [{"name": "Generic"}],
        }
        reader = lambda key, **kw: config.get(key)  # noqa: E731

        with patch("src.core.config.get_config_value", side_effect=reader):
            core_names = configured_permission_names(provider)
        with patch("src.handlers.modals.get_config_value", side_effect=reader):
            slack_names = _get_configured_permissions(provider)
        assert core_names == slack_names
