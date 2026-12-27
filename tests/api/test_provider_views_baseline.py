from unittest.mock import patch

from src.api.mcp_tools import _validated_provider
from src.core.agent_scope_catalog import CATALOG_PROVIDERS


def test_mcp_unknown_provider_message_is_base():
    try:
        _validated_provider("nope")
    except Exception as exc:
        assert str(exc) == "Unknown provider 'nope'; expected one of alicloud, aws, tencent."
    else:
        raise AssertionError("unknown provider was accepted")


def test_accounts_fanout_order_is_base(make_client):
    with patch("src.api.routers.accounts.get_accounts_by_provider", return_value=[]) as get_accounts:
        make_client(email="alice@acme.example").get("/v1/accounts")
    assert [call.args[0] for call in get_accounts.call_args_list] == ["tencent", "alicloud", "aws"]


def test_agent_scope_families_are_the_three():
    assert CATALOG_PROVIDERS == {"aws", "tencent", "alicloud"}
