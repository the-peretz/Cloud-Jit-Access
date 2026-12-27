import pytest
from unittest.mock import patch


def test_get_provider_tencent():
    from src.services.providers import get_provider
    from src.services.providers.tencent import TencentProvider

    provider = get_provider("tencent")
    assert isinstance(provider, TencentProvider)


def test_get_provider_alicloud():
    from src.services.providers import get_provider
    from src.services.providers.alicloud import AlicloudProvider

    provider = get_provider("alicloud")
    assert isinstance(provider, AlicloudProvider)


def test_get_provider_unknown_raises():
    from src.services.providers import get_provider

    with pytest.raises(ValueError, match="Unknown cloud provider"):
        get_provider("azure")


def test_get_provider_aws():
    from src.services.providers import get_provider
    from src.services.providers.aws import AWSProvider

    from src.core.provider_registry import get

    assert isinstance(get_provider("aws"), AWSProvider)
    assert get_provider("aws").entry == get("aws")


def test_aws_compatibility_client_helper_uses_commercial_provider():
    from src.services.providers.aws import AWSProvider, _get_client
    from src.services.providers import get_provider

    commercial = get_provider("aws")
    with patch.object(
        AWSProvider, "_get_client", autospec=True, side_effect=lambda provider, service: provider.entry.id
    ) as get_client:
        assert _get_client("organizations") == "aws"
    get_client.assert_called_once_with(commercial, "organizations")
    assert commercial.entry.id == "aws"
