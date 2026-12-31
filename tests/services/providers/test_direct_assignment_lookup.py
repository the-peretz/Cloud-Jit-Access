"""Each single-assignment adapter reads whether the user already holds the role, and raises when it cannot."""

from unittest.mock import MagicMock, patch

import pytest
from alibabacloud_cloudsso20210515 import models as sso_models
from tencentcloud.organization.v20210331 import models as org_models

from src.services.providers import get_provider
from src.services.providers.alicloud import AlicloudProvider
from src.services.providers.errors import ProviderOperationFailed
from src.services.providers.tencent import TencentProvider

ACCOUNT = "100000000001"
ARGS = {"account_id": ACCOUNT, "principal_id": "u-1", "permission_id": "rc-1"}


def _tencent_page(entries, truncated=False, token=None):
    response = org_models.ListRoleAssignmentsResponse()
    response._deserialize({"RoleAssignments": entries, "IsTruncated": truncated, "NextToken": token})
    return response


def _tencent_entry(principal="u-1"):
    return {"PrincipalId": principal, "PrincipalType": "User", "TargetUin": int(ACCOUNT), "RoleConfigurationId": "rc-1"}


@pytest.mark.parametrize("entries, expected", [([], False), ([_tencent_entry("u-2")], False), ([_tencent_entry()], True)])
def test_tencent_lookup(entries, expected):
    provider = TencentProvider()
    client = MagicMock()
    client.ListRoleAssignments.side_effect = [_tencent_page([], True, "next"), _tencent_page(entries)]
    with (
        patch.object(provider, "_get_zone_id", return_value="z-1"),
        patch.object(provider, "_get_org_client", return_value=client),
    ):
        assert provider.has_direct_assignment(**ARGS) is expected


@pytest.mark.parametrize("entry, expected", [(None, False), ("u-1", True)])
def test_alicloud_lookup(entry, expected):
    provider = AlicloudProvider()
    items = []
    if entry:
        items.append(
            sso_models.ListAccessAssignmentsResponseBodyAccessAssignments(
                principal_id=entry, principal_type="User", target_id=ACCOUNT, access_configuration_id="rc-1"
            )
        )
    client = MagicMock()
    client.list_access_assignments.return_value.body = sso_models.ListAccessAssignmentsResponseBody(
        access_assignments=items, is_truncated=False
    )
    with (
        patch.object(provider, "_get_client", return_value=client),
        patch.object(provider, "_get_directory_id", return_value="d-1"),
    ):
        assert provider.has_direct_assignment(**ARGS) is expected


@pytest.mark.parametrize("cloud", ["aws", "aws-gov"])
@pytest.mark.parametrize("verified", [True, False, None])
def test_aws_lookup(cloud, verified):
    provider = get_provider(cloud)
    with patch.object(provider, "verify_role_assignment", return_value={"verified": verified}):
        if verified is None:
            with pytest.raises(ProviderOperationFailed):
                provider.has_direct_assignment(**ARGS)
        else:
            assert provider.has_direct_assignment(**ARGS) is verified
