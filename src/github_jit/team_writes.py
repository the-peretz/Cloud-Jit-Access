"""What the two team workers share: reading a broker's answer, and making a
write that must not be lost.

Each worker passes its own ``logger`` and ``event`` prefix, so that a line
names the worker that logged it.
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from src.github_jit.team_entitlement_store import TeamStateConflict

_REASON = re.compile(r"[a-z0-9_]{1,64}")
_RETRY_DELAYS = (0.25, 0.5, 1.0)


def read_answer(response: Any, outcomes: frozenset[str]) -> tuple[str, str | None] | None:
    """``(outcome, reason)`` from a Lambda invoke response, or ``None`` for
    anything but the exact shape. A reason that is not a code is replaced, so it
    can be stored and logged. An unreadable payload raises."""
    if response.get("StatusCode") != 200 or "FunctionError" in response:
        return None
    answer = json.loads(response["Payload"].read())
    if not isinstance(answer, dict) or set(answer) != {"outcome", "reason"}:
        return None
    outcome, reason = answer["outcome"], answer["reason"]
    if not isinstance(outcome, str) or outcome not in outcomes:
        return None
    if reason is not None:
        if not isinstance(reason, str):
            return None
        if not _REASON.fullmatch(reason):
            reason = "unrecognised_reason"
    return outcome, reason


def written(
    write: Callable[[], Any],
    *,
    what: str,
    read: Callable[[], Any],
    grant_id: str,
    sleep: Callable[[float], None],
    logger: logging.Logger,
    event: str,
    raise_last: bool = False,
) -> bool:
    """Make one write, trying again on an AWS error, a timeout or a dropped
    connection. ``False`` means it was never answered. ``what`` is the state the
    write stores: a refusal after an unanswered attempt counts as written if the
    row is in that state."""
    unanswered = False
    for delay in (*_RETRY_DELAYS, None):
        try:
            write()
            return True
        except TeamStateConflict:
            # An attempt that got no answer may have landed. Another delivery may
            # have made the same change instead; telling the requester is then
            # harmless.
            if unanswered and is_in_state(read, what, grant_id, logger=logger, event=event):
                return True
            raise
        except (BotoCoreError, ClientError) as error:
            unanswered = True
            logger.warning(
                "%s.write_failed write=%s grant_id=%s exception_class=%s",
                event,
                what,
                grant_id,
                type(error).__name__,
            )
            if delay is not None:
                sleep(delay)
            elif raise_last:
                raise
    return False


def is_in_state(read: Callable[[], Any], state: str, grant_id: str, *, logger: logging.Logger, event: str) -> bool:
    try:
        return read().state == state
    except Exception as error:  # noqa: BLE001 -- unread is not proven
        logger.warning("%s.write_unread grant_id=%s exception_class=%s", event, grant_id, type(error).__name__)
        return False
