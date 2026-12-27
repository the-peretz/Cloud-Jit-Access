"""Slack channel-id validation, copied rather than imported (cut the edge).

``src.services.submission_delivery`` already owns
``SLACK_APPROVAL_CHANNEL_ID_PATTERN``, but that module reaches deep into the
general submission-delivery machinery. Importing it from here would drag that
whole closure onto every module that needs a channel id validated -- including
the trusted boundary, which must not import ``submission_delivery`` at all
(see the boundary's own import-closure pins). So the pattern is copied by
value, not by reference.

``tests/security/test_slack_channels.py`` (added Task 4 fix round 1) tests
THIS module's own behavior only. The pin that keeps the two copies equal by
value -- so they cannot drift apart silently -- is Task 18d's, not this
file's; see that task's own test for it.
"""

from __future__ import annotations

import re

#: Copied from ``src/services/submission_delivery.py:46``.
SLACK_APPROVAL_CHANNEL_ID_PATTERN = re.compile(r"[CG][A-Z0-9]{8,31}")


def valid_approval_channel(value: object) -> str | None:
    """Return the stripped channel id if it matches the shape, else ``None``.

    A non-string or a value that doesn't fullmatch is treated the same as
    "not configured" -- callers get a clean absence rather than a malformed
    id leaking into a rendered ``<#...>`` mention.
    """
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if not SLACK_APPROVAL_CHANNEL_ID_PATTERN.fullmatch(candidate):
        return None
    return candidate
