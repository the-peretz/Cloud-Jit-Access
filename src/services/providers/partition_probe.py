"""Bounded, informational probes for access-key provider paths."""

from __future__ import annotations

import logging
import os
from collections.abc import Callable

from src.core.provider_catalog import (
    ProviderEntry,
    access_key_entries,
    agent_vend_hub_role_env_name,
    config_key,
    ssm_env_name,
)
from src.core.provider_registry import is_enabled_entry

logger = logging.getLogger(__name__)

_AUTH_CODES = {
    "InvalidClientTokenId",
    "SignatureDoesNotMatch",
    "AccessDenied",
    "AccessDeniedException",
    "ExpiredToken",
    "UnrecognizedClientException",
}
_SESSION_NAME = "cab-readiness-probe"


def grant_probe_env_names(entry: ProviderEntry) -> tuple[str, ...]:
    return (ssm_env_name(entry, "ACCESS_KEY_ID"), ssm_env_name(entry, "SECRET_ACCESS_KEY"))


def vend_probe_env_names(entry: ProviderEntry) -> tuple[str, ...]:
    return (
        ssm_env_name(entry, "VEND_ACCESS_KEY_ID"),
        ssm_env_name(entry, "VEND_SECRET_ACCESS_KEY"),
        ssm_env_name(entry, "AGENT_VENDOR_EXTERNAL_ID"),
    )


def _config():
    from botocore.config import Config

    return Config(connect_timeout=2, read_timeout=3, retries={"total_max_attempts": 1})


def _ssm_client():
    import boto3

    return boto3.client("ssm", region_name=os.environ.get("AWS_REGION", "us-east-1"), config=_config())


def _dynamodb_resource():
    import boto3

    return boto3.resource("dynamodb", region_name=os.environ.get("AWS_REGION", "us-east-1"), config=_config())


def _sts_client(entry: ProviderEntry, credentials: dict[str, str]):
    import boto3

    return boto3.client(
        "sts",
        region_name=entry.default_region,
        config=_config(),
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
    )


def _map_error(error: Exception) -> str:
    from botocore.exceptions import ClientError, ConnectTimeoutError, EndpointConnectionError, ReadTimeoutError

    code = error.response.get("Error", {}).get("Code", "") if isinstance(error, ClientError) else ""
    logger.error("partition_probe.failed exception_class=%s error_code=%s", type(error).__name__, code)
    if isinstance(error, ClientError):
        if code == "InvalidParameters":
            return "credentials_missing"
        if code in _AUTH_CODES:
            return "auth_failed"
    if isinstance(error, (ConnectTimeoutError, ReadTimeoutError, EndpointConnectionError)):
        return "timeout"
    return "error"


def _read_parameters(names: tuple[str, ...], ssm) -> dict[str, str]:
    response = ssm.get_parameters(Names=[os.environ[name] for name in names], WithDecryption=True)
    if response.get("InvalidParameters"):
        raise _CredentialsMissing()
    return {item["Name"]: item["Value"] for item in response.get("Parameters", [])}


class _CredentialsMissing(Exception):
    pass


def _config_role_arn(entry: ProviderEntry, resource) -> str:
    from src.config import get_table_name

    result = resource.Table(get_table_name("config")).get_item(Key={"config_key": config_key(entry, "org_role_arn")})
    arn = (result.get("Item") or {}).get("config_value", "")
    if not isinstance(arn, str) or not arn.strip() or not arn.startswith(f"arn:{entry.partition}:iam::"):
        raise _CredentialsMissing()
    return arn


def _assume(sts, role_arn: str) -> None:
    sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION_NAME, DurationSeconds=900)


def _probe(entry: ProviderEntry, path: str) -> str:
    if not is_enabled_entry(entry):
        return "not_enabled"
    try:
        names = grant_probe_env_names(entry) if path == "grant" else vend_probe_env_names(entry)
        keys = _read_parameters(names, _ssm_client())
        if path == "grant":
            arn = _config_role_arn(entry, _dynamodb_resource())
        else:
            arn = os.environ.get(agent_vend_hub_role_env_name(entry), "")
            if not arn.startswith(f"arn:{entry.partition}:iam::"):
                raise _CredentialsMissing()
        credentials = {
            "AccessKeyId": keys[os.environ[names[0]]],
            "SecretAccessKey": keys[os.environ[names[1]]],
        }
        _assume(_sts_client(entry, credentials), arn)
        return "ok"
    except _CredentialsMissing:
        return "credentials_missing"
    except KeyError:
        return "credentials_missing"
    except Exception as error:  # noqa: BLE001 -- probes are informational and never raise.
        return _map_error(error)


def probe_grant_path(entry: ProviderEntry) -> str:
    return _probe(entry, "grant")


def probe_vend_path(entry: ProviderEntry) -> str:
    return _probe(entry, "vend")


def grant_path_probes() -> dict[str, Callable[[], str]]:
    return {f"{entry.key}_credentials": (lambda entry=entry: probe_grant_path(entry)) for entry in access_key_entries()}


def vend_path_probes() -> dict[str, Callable[[], str]]:
    return {f"{entry.key}_credentials": (lambda entry=entry: probe_vend_path(entry)) for entry in access_key_entries()}
