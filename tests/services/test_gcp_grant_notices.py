"""The granted message names Google's propagation delay and links the project's console."""

import pytest

from src.services import notifications
from src.services.notifications import build_request_result_blocks

LINE = "Google Cloud access can take a few minutes to start working."
LINK = "https://console.cloud.google.com/home/dashboard?project=proj-a"

pytestmark = [
    pytest.mark.parametrize("gcp_flag_state", ["on"], indirect=True),
    pytest.mark.usefixtures("gcp_flag_state"),
]


def _text(**kwargs) -> str:
    base = dict(status="approved", account_name="proj", permission="Writer", cloud_provider="gcp", account_id="proj-a")
    base.update(kwargs)
    return build_request_result_blocks(**base)[1]["text"]["text"]


def test_grant_message_has_the_propagation_line_and_console_link():
    text = _text()
    assert LINE in text
    assert LINK in text


def test_no_console_link_or_line_when_denied():
    text = _text(status="denied")
    assert LINE not in text and "console.cloud.google.com" not in text


def test_other_providers_get_neither():
    for provider in ("aws", "oci", "tencent"):
        text = _text(cloud_provider=provider)
        assert LINE not in text and "console.cloud.google.com" not in text


def test_project_id_is_url_quoted_in_the_link():
    assert "project=a%26b" in _text(account_id="a&b")


def test_console_links_are_gcp_only():
    assert set(notifications._LANE_CONSOLE_LINKS) == {"gcp"}
