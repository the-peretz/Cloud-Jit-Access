"""Shared post-claim failure handling for ``decision_dispatch.py`` and
``submission_dispatch.py``.

Both dispatchers take a claim, then co-commit evidence and a PENDING-row
write in the SAME transaction as ``complete_claim``. Both therefore need the
same two things once that commit can fail after the claim was already taken:
a botocore error code worth logging alongside the exception class (a class
alone does not distinguish a throttle from a validation error from a genuine
transaction conflict), and a best-effort release that must not let a SECOND
transport failure escape an already-failing path (M3). Extracted here rather
than duplicated so the two call sites cannot drift in behaviour while still
logging under each caller's own token prefix.
"""

from __future__ import annotations

import logging
from datetime import datetime

logger = logging.getLogger(__name__)


def error_code(error) -> str | None:
    """The botocore error code (e.g. ``"TransactionCanceledException"``) for
    a ``ClientError``, or ``None`` for anything else (a ``BotoCoreError`` has
    no such code)."""
    from botocore.exceptions import ClientError

    if isinstance(error, ClientError):
        return error.response.get("Error", {}).get("Code")
    return None


def release_best_effort(
    replay_store, replay_key: str, *, claimant: str, now: datetime, reason: str, log_prefix: str
) -> None:
    """Release a claim without letting a SECOND transport failure escape.

    M3: ``release_claim`` is itself a DynamoDB call and can itself fail
    transiently. If it does, the claim is left for its ordinary lease to
    expire -- recoverable, just slower -- rather than turning "the clicker
    should retry" into an unhandled exception on the way out of an
    already-failing path. ``log_prefix`` (e.g. ``"security.decision"`` or
    ``"github_jit.submission"``) keeps each caller's own log-token namespace.
    """
    from botocore.exceptions import BotoCoreError, ClientError

    try:
        replay_store.release_claim(replay_key, claimant=claimant, now=now, reason=reason)
    except (ClientError, BotoCoreError) as error:
        logger.warning(
            "%s.release_claim_failed exception_class=%s error_code=%s replay_key=%s reason=%s",
            log_prefix,
            type(error).__name__,
            error_code(error),
            replay_key,
            reason,
        )
