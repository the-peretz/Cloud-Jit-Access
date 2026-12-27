"""No directory data or request paths may enter SCIM diagnostics."""
import logging

import pytest

from src.api.scim.wirelog import log_scim_operation


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH"])
@pytest.mark.parametrize("resource", ["Users", "Groups"])
def test_only_fixed_labels_are_logged(method, resource, caplog):
    with caplog.at_level(logging.INFO):
        log_scim_operation(method, resource)
    assert caplog.messages == [f"scim {method} {resource}"]


@pytest.mark.parametrize("value", [
    "Users/identifier", "Groups/private", "private@example.com", "PATCH\nprivate",
    "/scim/v2/Users", {"Operations": []}, ["member"], None, "x" * 8192, "GET",
])
def test_request_data_is_never_formatted(value, caplog):
    with caplog.at_level(logging.INFO):
        log_scim_operation(value, "Users")
        log_scim_operation("PUT", value)
    assert not caplog.records
