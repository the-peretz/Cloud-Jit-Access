from unittest.mock import patch


class TestIdentity:
    @patch("src.core.config.get_admin_user_ids")
    def test_is_admin(self, mock_ids):
        from src.core.identity import is_admin

        mock_ids.return_value = ["U1"]
        assert is_admin("U1") is True
        assert is_admin("U2") is False

    def test_is_system_actor(self):
        from src.core.identity import is_system_actor

        assert is_system_actor("auto-approve") is True
        assert is_system_actor("U1") is False
