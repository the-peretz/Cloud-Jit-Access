"""SCIM diagnostics accept only static operation and resource labels."""
import logging

logger = logging.getLogger(__name__)


def log_scim_operation(method: str, resource: str) -> None:
    if method in ("POST", "PUT", "PATCH") and resource in ("Users", "Groups"):
        logger.info("scim %s %s", method, resource)
