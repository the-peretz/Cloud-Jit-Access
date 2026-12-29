from unittest.mock import patch

import pytest

from src.services.notifications import build_request_result_blocks
from src.services.revocation import RoleCatalogValidationError, validate_account_role_catalog
from tests.support.azure_roles import ROLES


@pytest.fixture(autouse=True)
def azure_config():
    config = {
        "azure_dev_role_ids": {"Reader": ROLES["Reader"]},
        "azure_dev_role_limits": {"Reader": {"max_hours": 12}},
    }
    with patch("src.core.azure_config.get_config_value", side_effect=config.get):
        yield


def _account(time_limited=True):
    return {
        "cloud_provider": "azure-dev",
        "available_roles": [{"name": "Reader", "duration_hours": 99, "time_limited": time_limited}],
    }


def test_a_hand_edited_row_cannot_exceed_max_hours():
    assert validate_account_role_catalog(_account(), "azure-dev")[0]["duration_hours"] == 12


@pytest.mark.parametrize("refuse", [True, False])
def test_a_permanent_azure_role_is_refused(refuse):
    with pytest.raises(RoleCatalogValidationError):
        validate_account_role_catalog(_account(False), "azure-dev", refuse_permanent_roles=refuse)


def test_grant_message_has_the_azure_propagation_line():
    blocks = build_request_result_blocks(
        status="approved", account_name="Test", permission="Reader", cloud_provider="azure-dev", account_id="sub-a"
    )
    assert "Azure access can take a few minutes to start working." in blocks[1]["text"]["text"]
