"""The set of Slack messages only the authority may rewrite.

A protected coordinate is a ``(channel, ts)`` the gateway itself created for
a GitHub confirmation or approval. Ordinary code cannot edit or delete one, so
it cannot change what a requester or approver reads after the fact.

WHY THIS IS A TABLE AND NOT A CONVENTION. The rule has to hold across
processes and across cold starts -- the message is posted by one invocation
and an attacker's edit arrives in another. An in-memory set would forget
every protected message the moment the container recycled, which is a
security control that quietly stops existing.

WHY IT IS ITS OWN TABLE. Only the boundary writes here. Putting these rows in
the authority table would add a second writer to it, and
``tests/terraform/test_github_jit.py`` asserts the authority's writer set by
equality precisely so that cannot happen unnoticed.

COORDINATE KIND. A row also records WHICH KIND of protected message it is --
``"confirmation"`` (a requester-facing DM) or ``"approval"`` (an approver-
facing decision prompt). Both kinds sit in the same table and a genuinely
posted confirmation and a genuinely posted approval are each, individually, a
row this store recorded -- so a click naming the wrong kind against a real
coordinate for the SAME intent would otherwise verify. ``verify_click_coordinate``
therefore checks the kind, not only the coordinate-to-intent pairing. A row
recorded before this field existed carries no kind at all: ``lookup`` reports
that as ``None``, which matches no expected kind and so authorizes nothing --
fail closed -- while ``is_protected`` stays kind-agnostic, so the row is still
refused for editing regardless.
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

#: Retention for a protected-message record. Well past any approval's
#: lifetime; the record is only interesting while the message is clickable.
DEFAULT_RETENTION_SECONDS = 30 * 24 * 3600

#: The only kinds a coordinate may be recorded under. Keyword-only and
#: default-less on ``record`` so no caller can forget which kind it is
#: posting -- an omitted kind is exactly the kindless-row hazard this
#: module's docstring describes.
COORDINATE_KINDS = frozenset({"confirmation", "approval"})


def normalise_ts(value: Any) -> str:
    """One canonical spelling for a Slack message timestamp.

    Slack ts values are STRINGS with exactly six decimal places
    ("1725600000.000100"). Nothing stops a caller passing a float, and
    ``str(1725600000.000100)`` is ``"1725600000.0001"`` -- Python drops the
    trailing zeros, so a key built from it misses the recorded row and the
    edit is forwarded. That is the display-forgery bypass, reachable with one
    ordinary argument type.

    ``str()`` alone does NOT fix it: it is only correct for the floats whose
    repr happens to match, which is what made an earlier test of this pass
    while the normalisation was deleted. ``%.6f`` reproduces Slack's own
    six-decimal form.
    """
    if isinstance(value, float):
        return f"{value:.6f}"
    return str(value)


def _key(channel: Any, ts: Any) -> str:
    return f"{channel!s}#{normalise_ts(ts)}"


class ProtectedMessageStore:
    def __init__(self, *, table: Any, retention_seconds: int = DEFAULT_RETENTION_SECONDS) -> None:
        self._table = table
        self._retention_seconds = retention_seconds

    def is_protected(self, channel: str, ts: str) -> bool:
        """FAIL CLOSED. A read failure means "unknown", and treating unknown
        as "not protected" would turn a transient DynamoDB error into an open
        window for exactly the edit this store exists to refuse."""
        if not channel or not ts:
            return False
        # ConsistentRead: the message may have been posted milliseconds ago by
        # another invocation, and an eventually-consistent read that missed it
        # would leave a genuine approval briefly unprotected.
        # str() on both: a caller may pass a float ts, and an unnormalised
        # key would then miss and silently permit the edit.
        response = self._table.get_item(Key={"message_key": _key(channel, ts)}, ConsistentRead=True)
        return "Item" in response

    def lookup(self, channel: str, ts: str) -> tuple[str, str | None] | None:
        """The ``(intent_id, kind)`` this coordinate was recorded FOR, or None.

        WHY THIS EXISTS SEPARATELY FROM ``is_protected``. ``is_protected``
        answers "may this message be edited"; this answers "is the message
        that was clicked the one the gateway actually posted for this
        intent, and of the kind the caller expects". The gateway can only
        refuse calls that go through it, and three paths post into an
        approval channel without it -- a ``response_url`` (no token at all),
        a separate ops-bot-token client, and any future direct
        client. A lookalike from any of those can carry a REAL intent_id and
        digest, so the click verifies perfectly while the human read
        attacker-authored text. It sits at a coordinate this store never
        recorded, which is what this read makes checkable.

        ``kind`` is ``None`` for a legacy row recorded before this field
        existed -- FAIL CLOSED, never a guess. It matches no expected kind,
        so such a row is refused for every ``expected_kind`` even though
        ``is_protected`` still refuses to let it be edited.

        ``record`` already stores ``intent_id``, so this is access to
        existing data, not new data.
        """
        if not channel or not ts:
            return None
        response = self._table.get_item(Key={"message_key": _key(channel, ts)}, ConsistentRead=True)
        item = response.get("Item")
        if not item:
            return None
        recorded = item.get("intent_id")
        if not isinstance(recorded, str):
            return None
        kind = item.get("kind")
        return recorded, kind if isinstance(kind, str) else None

    def record(self, channel: str, ts: str, intent_id: str, *, kind: str) -> None:
        """Protect a coordinate for ``intent_id``, tagged with its ``kind``.

        ``kind`` is keyword-only and has NO default: every caller must say
        which kind of message it is recording, because a coordinate recorded
        without one can never authorize any click (see ``lookup``).
        """
        import time

        if kind not in COORDINATE_KINDS:
            raise ValueError(f"unknown protected-message kind: {kind!r}")
        self._table.put_item(
            Item={
                "message_key": _key(channel, ts),
                "channel": channel,
                "ts": ts,
                "intent_id": intent_id,
                "kind": kind,
                "retention_expires_at": int(time.time()) + self._retention_seconds,
            }
        )
