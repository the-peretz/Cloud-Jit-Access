"""The largest request form stays within what the path to the handler accepts.

Slack returns the whole view, every listed role included, in the submit body.
The Slack web ACL only counts body size, so the tightest limit on the path is
Lambda's 256 KB asynchronous payload (the lazy listener's self-invoke).
"""

import json
from urllib.parse import urlencode

from src.handlers.modals import SLACK_SELECT_MAX_OPTIONS, _permission_input, build_details_modal

#: Slack's caps: 75 characters of option text, 3,000 in a plain text input.
OPTION_TEXT_MAX = 75
REASON_MAX = 3000
ASYNC_PAYLOAD_LIMIT = 256 * 1024


def test_largest_details_submission_fits_the_remaining_limit():
    names = [f"{index:03d}".ljust(OPTION_TEXT_MAX, "r") for index in range(SLACK_SELECT_MAX_OPTIONS)]
    options = [{"text": {"type": "plain_text", "text": name}, "value": name} for name in names]
    view = build_details_modal("aws", [_permission_input(options)], account_dispatch=True)
    # A character outside the basic plane is the largest once escaped and form-encoded.
    reason = "\U0001f600" * REASON_MAX
    view["state"] = {
        "values": {
            "permission_block": {"permission_select": {"selected_option": options[-1]}},
            "justification_block": {"justification_input": {"value": reason}},
        }
    }
    body = urlencode({"payload": json.dumps({"type": "view_submission", "view": view})})
    # The event carries the body as a string inside a JSON envelope with headers; leave room for both.
    assert len(json.dumps({"body": body}).encode()) < ASYNC_PAYLOAD_LIMIT - 16 * 1024
