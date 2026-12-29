"""The pure request readers live in a leaf module and are re-exported unchanged."""

import pytest

from src.api import api_key_requests
from src.api.routers import api_keys
from src.security import web_ingress, web_request

_NAMES = (
    "IngressError",
    "IngressRejected",
    "raw_body_bytes",
    "request_method",
    "normalize_route",
    "request_route",
    "request_query",
)


@pytest.mark.parametrize("name", _NAMES)
def test_ingress_names_are_reexported_identically(name):
    assert getattr(web_ingress, name) is getattr(web_request, name)


def test_ingress_rejected_raised_in_web_request_is_caught_as_web_ingress_type():
    with pytest.raises(web_ingress.IngressRejected):
        web_request.raw_body_bytes({"body": "!!not-base64!!", "isBase64Encoded": True})


def test_api_key_create_request_reexported():
    assert api_keys.ApiKeyCreateRequest is api_key_requests.ApiKeyCreateRequest
