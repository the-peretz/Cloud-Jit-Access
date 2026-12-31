"""The request source shown on the approval message and the auto-approved notice.

Display only: these tests pin what an approver READS, never what decides.
"""

from __future__ import annotations

from unittest.mock import Mock

import pytest

from src.models.request import AccessRequest
from src.services.notifications import (
    build_approval_blocks,
    build_auto_approved_blocks,
    format_request_source,
    send_approval_request_to_channel,
    send_auto_approved_notice,
)


def _request(source="slack", origin_source=None) -> AccessRequest:
    return AccessRequest.create(
        user_email="dana@acme.example",
        slack_user_id="U01ABCDEFGH",
        account_id="123456789012",
        cloud_provider="aws",
        permission="ReadOnly",
        justification="investigating alert 4821",
        source=source,
        origin_source=origin_source,
    )


def _fields(blocks) -> list[str]:
    section = next(block for block in blocks if block["type"] == "section" and "fields" in block)
    return [field["text"] for field in section["fields"]]


def _builders():
    return [
        pytest.param(build_approval_blocks, id="approval"),
        pytest.param(build_auto_approved_blocks, id="auto-approved"),
    ]


class TestFormatRequestSource:
    @pytest.mark.parametrize(
        ("source", "label"),
        [("mcp", "MCP"), ("web", "UI"), ("slack", "Slack"), ("api", "API"), ("scim", "SCIM")],
    )
    def test_each_known_source_has_a_label(self, source, label):
        assert format_request_source(_request(source=source)) == label

    @pytest.mark.parametrize("source", [None, "", "   "])
    def test_an_absent_source_reads_as_slack(self, source):
        assert format_request_source(_request(source=source)) == "Slack"

    def test_a_re_request_names_the_surface_it_descends_from(self):
        request = _request(source="slack", origin_source="mcp")

        assert format_request_source(request) == "Slack (re-request of MCP)"

    def test_a_re_request_from_the_same_surface_is_a_single_label(self):
        assert format_request_source(_request(source="web", origin_source="web")) == "UI"

    @pytest.mark.parametrize("origin", [None, "", "  "])
    def test_an_absent_origin_adds_nothing(self, origin):
        assert format_request_source(_request(source="api", origin_source=origin)) == "API"

    def test_an_absent_source_with_an_origin_compares_as_slack(self):
        assert format_request_source(_request(source=None, origin_source="slack")) == "Slack"

    def test_an_unknown_value_is_rendered_as_is_not_raised(self):
        assert format_request_source(_request(source="carrier-pigeon")) == "carrier-pigeon"

    def test_an_unknown_origin_is_rendered_as_is_not_raised(self):
        request = _request(source="slack", origin_source="carrier-pigeon")

        assert format_request_source(request) == "Slack (re-request of carrier-pigeon)"


class TestSourceField:
    @pytest.mark.parametrize("build", _builders())
    def test_the_field_is_present(self, build):
        fields = _fields(build(_request(source="mcp"), "prod", "123456789012"))

        assert "*Source:*\nMCP" in fields

    @pytest.mark.parametrize("build", _builders())
    def test_source_is_the_fifth_field_after_permission(self, build):
        fields = _fields(build(_request(source="web"), "prod", "123456789012"))

        assert len(fields) == 6
        assert fields[3].startswith("*Permission:*")
        assert fields[4] == "*Source:*\nUI"

    @pytest.mark.parametrize("build", _builders())
    def test_the_field_is_verbatim(self, build):
        blocks = build(_request(), "prod", "123456789012")
        section = next(block for block in blocks if block["type"] == "section" and "fields" in block)

        assert section["fields"][4]["verbatim"] is True

    @pytest.mark.parametrize("build", _builders())
    def test_a_re_request_shows_its_origin(self, build):
        fields = _fields(build(_request(source="slack", origin_source="mcp"), "prod", "123456789012"))

        assert fields[4] == "*Source:*\nSlack (re-request of MCP)"

    @pytest.mark.parametrize("build", _builders())
    def test_an_unknown_value_is_escaped_and_bounded(self, build):
        hostile = "<!channel>" + "x" * 5000
        fields = _fields(build(_request(source=hostile), "prod", "123456789012"))

        assert "<!channel>" not in fields[4]
        assert "&lt;!channel&gt;" in fields[4]
        assert len(fields[4]) <= 2000


class TestPlainTextFallback:
    def test_the_approval_fallback_names_the_source(self):
        client = Mock()

        send_approval_request_to_channel(
            client,
            _request(source="mcp"),
            "prod",
            "C123",
            client_msg_id="m1",
            account_id="123456789012",
        )

        assert client.chat_postMessage.call_args.kwargs["text"].endswith(" | Source: MCP")

    def test_the_auto_approved_fallback_names_the_source(self):
        client = Mock()

        send_auto_approved_notice(
            client,
            _request(source="web"),
            "prod",
            "C123",
            client_msg_id="m1",
            account_id="123456789012",
        )

        assert client.chat_postMessage.call_args.kwargs["text"].endswith(" | Source: UI")

    def test_the_fallback_carries_the_re_request_origin(self):
        client = Mock()

        send_approval_request_to_channel(
            client,
            _request(source="slack", origin_source="api"),
            "prod",
            "C123",
            client_msg_id="m1",
        )

        assert client.chat_postMessage.call_args.kwargs["text"].endswith(" | Source: Slack (re-request of API)")

    def test_an_unknown_value_does_not_raise_in_either_send_path(self):
        client = Mock()
        request = _request(source="carrier-pigeon")

        send_approval_request_to_channel(client, request, "prod", "C123", client_msg_id="m1")
        send_auto_approved_notice(client, request, "prod", "C123", client_msg_id="m2")

        for call in client.chat_postMessage.call_args_list:
            assert "Source: carrier-pigeon" in call.kwargs["text"]
