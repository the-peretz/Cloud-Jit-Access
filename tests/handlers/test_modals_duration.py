"""The Slack duration picker and its in-modal error.

The over-ask error must be an in-MODAL field error, not a DM and not a silent
truncation: the modal is still open and the requester can fix the number
without re-opening it, and a silent truncation would tell them they got 12
hours when they got 8.
"""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

from src.handlers import modals


def _view_body(duration_value: str | None = None) -> dict:
    values = {
        "account_block": {"account_select": {"selected_option": {"value": "123456789012"}}},
        "permission_block": {"permission_select": {"selected_option": {"value": "ReadOnly"}}},
        "justification_block": {"justification_input": {"value": "investigating alert 4821"}},
    }
    if duration_value is not None:
        values["duration_block"] = {"duration_select": {"selected_option": {"value": duration_value}}}
    return {
        "team": {"id": "T01ABCDEFGH"},
        "api_app_id": "A01ABCDEFGH",
        "user": {"id": "U01ABCDEFGH"},
        "view": {
            "id": "V01ABCDEFGH",
            "private_metadata": json.dumps({"cloud_provider": "aws"}),
            "state": {"values": values},
        },
    }


class TestTheModalOffersDurations:
    def test_the_details_modal_has_a_duration_block(self):
        ack = MagicMock()
        body = {
            "view": {"state": {"values": {"system_block": {"system_select": {"selected_option": {"value": "aws"}}}}}},
            "user": {"id": "U01ABCDEFGH"},
        }

        with (
            patch("src.handlers.modals._resolve_modal_requester_email", return_value="dana@acme.example"),
            patch(
                "src.handlers.modals._get_provider_permissions",
                return_value=[{"text": {"type": "plain_text", "text": "ReadOnly"}, "value": "ReadOnly"}],
            ),
        ):
            modals.handle_system_select_submission(ack, body, client=MagicMock())

        blocks = ack.call_args.kwargs["view"]["blocks"]
        duration = next(block for block in blocks if block.get("block_id") == "duration_block")

        assert duration["element"]["type"] == "static_select"
        assert duration["element"]["action_id"] == "duration_select"

    def test_the_block_is_optional(self):
        """A requester who ignores the picker must be able to submit. Slack
        rejects a submission with an unfilled REQUIRED input before our code
        ever runs, which would make the duration mandatory for everyone."""
        ack = MagicMock()
        body = {
            "view": {"state": {"values": {"system_block": {"system_select": {"selected_option": {"value": "aws"}}}}}},
            "user": {"id": "U01ABCDEFGH"},
        }

        with (
            patch("src.handlers.modals._resolve_modal_requester_email", return_value="dana@acme.example"),
            patch("src.handlers.modals._get_provider_permissions", return_value=[]),
        ):
            modals.handle_system_select_submission(ack, body, client=MagicMock())

        blocks = ack.call_args.kwargs["view"]["blocks"]
        duration = next(block for block in blocks if block.get("block_id") == "duration_block")

        assert duration["optional"] is True

    def test_role_default_is_the_initial_option(self):
        """Defaulting to "Role default" is what makes this change invisible to
        every requester who does not care -- the legacy behavior stays one
        click away from nothing."""
        ack = MagicMock()
        body = {
            "view": {"state": {"values": {"system_block": {"system_select": {"selected_option": {"value": "aws"}}}}}},
            "user": {"id": "U01ABCDEFGH"},
        }

        with (
            patch("src.handlers.modals._resolve_modal_requester_email", return_value="dana@acme.example"),
            patch("src.handlers.modals._get_provider_permissions", return_value=[]),
        ):
            modals.handle_system_select_submission(ack, body, client=MagicMock())

        blocks = ack.call_args.kwargs["view"]["blocks"]
        duration = next(block for block in blocks if block.get("block_id") == "duration_block")

        assert duration["element"]["initial_option"]["value"] == "default"

    def test_the_offered_hours_are_the_fixed_set(self):
        ack = MagicMock()
        body = {
            "view": {"state": {"values": {"system_block": {"system_select": {"selected_option": {"value": "aws"}}}}}},
            "user": {"id": "U01ABCDEFGH"},
        }

        with (
            patch("src.handlers.modals._resolve_modal_requester_email", return_value="dana@acme.example"),
            patch("src.handlers.modals._get_provider_permissions", return_value=[]),
        ):
            modals.handle_system_select_submission(ack, body, client=MagicMock())

        blocks = ack.call_args.kwargs["view"]["blocks"]
        duration = next(block for block in blocks if block.get("block_id") == "duration_block")
        values = [option["value"] for option in duration["element"]["options"]]

        assert values == ["default", "1", "2", "4", "8", "12", "24"]


class TestParsing:
    def test_a_chosen_duration_is_parsed_as_an_int(self):
        fields = modals._parse_details_submission(_view_body("12"))

        assert fields["requested_duration_hours"] == 12

    def test_role_default_parses_as_none(self):
        fields = modals._parse_details_submission(_view_body("default"))

        assert fields["requested_duration_hours"] is None

    def test_an_absent_duration_block_parses_as_none(self):
        """An optional block the requester never touched may be missing from
        state.values entirely. That is the ordinary case for anyone using a
        client that renders the modal before this deploy."""
        fields = modals._parse_details_submission(_view_body(None))

        assert fields["requested_duration_hours"] is None

    def test_a_non_numeric_value_parses_as_none_rather_than_raising(self):
        """The values are ours, so this is unreachable through the real UI --
        but a parse error here would reject the whole submission over a field
        the requester may not have touched, which is worse than ignoring it.
        The server-side validator is the real boundary."""
        fields = modals._parse_details_submission(_view_body("soon"))

        assert fields["requested_duration_hours"] is None

    def test_the_other_fields_are_unchanged(self):
        fields = modals._parse_details_submission(_view_body("4"))

        assert fields["account_id"] == "123456789012"
        assert fields["permission"] == "ReadOnly"
        assert fields["justification"] == "investigating alert 4821"


class TestTheInModalOverAskError:
    def test_asking_above_the_role_maximum_returns_a_field_error(self):
        """Slack's response_action="errors" renders the message under the
        offending input with the modal still open, so the requester can fix
        the number in place."""
        ack = MagicMock()
        account = {
            "account_id": "123456789012",
            "cloud_provider": "aws",
            "available_roles": [{"name": "ReadOnly", "time_limited": True, "duration_hours": 8}],
        }

        with (
            patch("src.handlers.modals.get_account", return_value=account),
            patch("src.handlers.modals.core_requests.begin_submission") as begin,
        ):
            modals.handle_details_submission(ack, _view_body("24"))

        assert begin.call_count == 0, "no durable write for a rejected submission"
        assert ack.call_args.kwargs["response_action"] == "errors"
        assert "duration_block" in ack.call_args.kwargs["errors"]

    def test_the_error_message_names_the_role_maximum(self):
        ack = MagicMock()
        account = {
            "account_id": "123456789012",
            "cloud_provider": "aws",
            "available_roles": [{"name": "ReadOnly", "time_limited": True, "duration_hours": 8}],
        }

        with (
            patch("src.handlers.modals.get_account", return_value=account),
            patch("src.handlers.modals.core_requests.begin_submission"),
        ):
            modals.handle_details_submission(ack, _view_body("24"))

        assert "8" in ack.call_args.kwargs["errors"]["duration_block"]

    def test_a_valid_duration_submits_normally(self):
        ack = MagicMock()
        account = {
            "account_id": "123456789012",
            "cloud_provider": "aws",
            "available_roles": [{"name": "ReadOnly", "time_limited": True, "duration_hours": 8}],
        }

        with (
            patch("src.handlers.modals.get_account", return_value=account),
            patch("src.handlers.modals.core_requests.begin_submission") as begin,
        ):
            modals.handle_details_submission(ack, _view_body("4"))

        assert begin.call_args.kwargs["requested_duration_hours"] == 4
        assert ack.call_args.kwargs == {} or "response_action" not in ack.call_args.kwargs

    def test_role_default_submits_with_no_duration(self):
        ack = MagicMock()
        account = {
            "account_id": "123456789012",
            "cloud_provider": "aws",
            "available_roles": [{"name": "ReadOnly", "time_limited": True, "duration_hours": 8}],
        }

        with (
            patch("src.handlers.modals.get_account", return_value=account),
            patch("src.handlers.modals.core_requests.begin_submission") as begin,
        ):
            modals.handle_details_submission(ack, _view_body("default"))

        assert begin.call_args.kwargs["requested_duration_hours"] is None

    def test_an_account_read_failure_does_not_block_the_submission(self):
        """The ack budget is three seconds and this validation is a
        convenience: the SERVER-side check at
        _resolve_submission_snapshot -> validate_role_policy is the real
        boundary and runs regardless. A DynamoDB blip must not reject a
        submission that would otherwise be valid."""
        ack = MagicMock()

        with (
            patch("src.handlers.modals.get_account", side_effect=RuntimeError("dynamo unavailable")),
            patch("src.handlers.modals.core_requests.begin_submission") as begin,
        ):
            modals.handle_details_submission(ack, _view_body("4"))

        assert begin.call_count == 1


class TestTheLazyListenerAgreesWithTheOverAskRejection:
    """Bolt dispatches the lazy listener independently of what the pre-ack
    handler returned. When the pre-ack handler rejects an over-ask it writes
    NO durable row, so the lazy listener must independently recognize that
    same rejection and return quietly -- otherwise it finds nothing to
    resume, raises, and Lambda retries forever against a row that will never
    exist."""

    def test_an_over_asked_submission_s_lazy_listener_returns_without_raising(self):
        account = {
            "account_id": "123456789012",
            "cloud_provider": "aws",
            "available_roles": [{"name": "ReadOnly", "time_limited": True, "duration_hours": 8}],
        }
        client = MagicMock()

        with (
            patch("src.handlers.modals.get_account", return_value=account),
            patch("src.handlers.modals.core_requests.resume_submission") as resume,
        ):
            modals.handle_details_submission_lazy(_view_body("24"), client)

        resume.assert_not_called()

    def test_a_valid_duration_s_lazy_listener_still_resumes_normally(self):
        account = {
            "account_id": "123456789012",
            "cloud_provider": "aws",
            "available_roles": [{"name": "ReadOnly", "time_limited": True, "duration_hours": 8}],
        }
        client = MagicMock()
        processed = MagicMock()
        processed.submission_message_kind = "manual"

        with (
            patch("src.handlers.modals.get_account", return_value=account),
            patch("src.handlers.modals.core_requests.resume_submission", return_value=processed) as resume,
            patch("src.handlers.modals.core_requests.route_approval") as route,
        ):
            modals.handle_details_submission_lazy(_view_body("4"), client)

        resume.assert_called_once()
        route.assert_called_once()
