from src.services.providers.base import CloudProvider
from src.core.provider_registry import get as get_entry

_INSTANCES = {}


def get_provider(cloud_provider: str) -> CloudProvider:
    if cloud_provider in _INSTANCES:
        return _INSTANCES[cloud_provider]
    entry = get_entry(cloud_provider)
    if entry.lane:
        from src.services.providers.lane_proxy import LaneProxyProvider

        instance = LaneProxyProvider(entry)
    elif entry.family == "aws":
        from src.services.providers.aws import AWSProvider

        instance = AWSProvider(entry)
    elif cloud_provider == "tencent":
        from src.services.providers.tencent import TencentProvider

        instance = TencentProvider()
    elif cloud_provider == "alicloud":
        from src.services.providers.alicloud import AlicloudProvider

        instance = AlicloudProvider()
    else:
        raise ValueError(f"Unknown cloud provider: {cloud_provider}")
    _INSTANCES[cloud_provider] = instance
    return instance


def reset_provider_instances() -> None:
    _INSTANCES.clear()
    try:
        from src.services.providers.aws import _reset_clients

        _reset_clients()
    except ImportError:
        pass
