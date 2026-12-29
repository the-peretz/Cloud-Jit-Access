from unittest.mock import Mock

import pytest

from src.core.provider_catalog import get
from src.services.providers.lane_proxy import LaneProxyProvider, LaneUnavailable


def test_list_assignments_binds_provider_and_deadline():
    proxy = LaneProxyProvider(get("azure-dev"))
    rows = [{"subscription_id": "sub", "role_definition_id": "role", "user": "name"}]
    proxy._invoke = Mock(return_value={"assignments": rows})
    assert proxy.list_assignments(["sub"], deadline_ms=123) == rows
    proxy._invoke.assert_called_once_with(
        "list_members", {"provider_id": "azure-dev", "subscription_ids": ["sub"]}, 123
    )


@pytest.mark.parametrize("reply", [{}, {"assignments": {}}, {"assignments": [None]}, {"assignments": [{}]}])
def test_bad_assignments_raise(reply):
    proxy = LaneProxyProvider(get("azure-dev"))
    proxy._invoke = Mock(return_value=reply)
    with pytest.raises(LaneUnavailable):
        proxy.list_assignments(["sub"], deadline_ms=123)
