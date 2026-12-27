"""SCIM diagnostics accept only static operation and resource labels."""

import logging

logger = logging.getLogger(__name__)


def log_scim_operation(method: str, resource: str) -> None:
    if method in ("POST", "PUT", "PATCH") and resource in ("Users", "Groups"):
        logger.info("scim %s %s", method, resource)


_outcomes = logger.getChild("outcome")
_ROUTES = {
    "/scim/v2/Users": "Users",
    "/scim/v2/Users/{scim_id}": "Users",
    "/scim/v2/Groups": "Groups",
    "/scim/v2/Groups/{scim_id}": "Groups",
    "/scim/v2/ServiceProviderConfig": "Discovery",
    "/scim/v2/ResourceTypes": "Discovery",
    "/scim/v2/Schemas": "Discovery",
}
_METHODS = {name: name for name in ("GET", "POST", "PUT", "PATCH", "DELETE")}
_CLASSES = {2: "2xx", 3: "3xx", 4: "4xx", 5: "5xx"}


def log_scim_outcome(method: str, route_template: str, status: int) -> None:
    """Only static values from the maps can reach the logger."""
    _outcomes.info(
        "scim %s %s %s",
        _METHODS.get(method, "Other"),
        _ROUTES.get(route_template, "Other"),
        _CLASSES.get(status // 100, "Other"),
    )
