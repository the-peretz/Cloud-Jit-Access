"""The handler-wide deadline and bounded ack-path clients.


`lambda_handler` takes a single `Deadline` at entry (`t_receipt + 2.5 s`) and
threads it through every ack-path decision: whether to claim, whether to
invoke the authority Lambda, whether to retry an Event invoke, whether to
call Slack at all and with what timeout. Every floor below is a "does the
worst case still fit" check, never a raw time comparison, so a slow step
degrades to skipping optional work instead of blowing the handler budget.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from typing import Callable

from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

logger = logging.getLogger(__name__)

# The whole handler must return within this many seconds of receipt (§6.6).
HANDLER_BUDGET_SECONDS = 2.5

# Ack-path DynamoDB/Lambda clients: bounded connect/read, no botocore-level
# retry (the app layer decides retries against the remaining budget instead).
ACK_CONNECT_TIMEOUT = 0.5
ACK_READ_TIMEOUT = 1.0

# Email-surface (web console / MCP) DynamoDB clients. These paths run on a 12 s
# budget, not the 2.5 s Slack ack, so they get their own config: botocore
# retries are allowed (3 attempts, standard mode) and never share the ack-path
# clients' one-attempt, sub-second limits.
EMAIL_SURFACE_CONNECT_TIMEOUT = 1.0
EMAIL_SURFACE_READ_TIMEOUT = 2.0
EMAIL_SURFACE_MAX_ATTEMPTS = 3

# The Slack users.lookupByEmail timeout on the email surfaces: far under the
# boundary's 30 s ceiling so a slow Slack cannot eat the 12 s submit budget.
SLACK_EMAIL_LOOKUP_TIMEOUT_SECONDS = 3.0

# An app-level retry of an ack-path call is only attempted if its own worst
# case (connect + read) plus a margin still fits in what's left.
RETRY_FLOOR_SECONDS = 1.5 + 0.2

# The minimum remaining() budget before the claim step may proceed at all.
CLAIM_FLOOR_SECONDS = 1.0

# Slack client timeout derivation (ack-path acknowledgement call only).
SLACK_MAX_TIMEOUT = 1.5
SLACK_MARGIN = 0.3
SLACK_MIN_TIMEOUT = 0.5

# One ack Lambda invoke attempt's worst case: connect + read (Task 18a's
# A-invoke gate, ruling P8).
INVOKE_WORST_CASE_SECONDS = 0.5 + 1.0

# One bounded DynamoDB/Lambda attempt on the ack path: the same connect + read
# worst case as ack_client_config(). A step is admitted only when this fits.
ACK_ATTEMPT_WORST_CASE_SECONDS = ACK_CONNECT_TIMEOUT + ACK_READ_TIMEOUT

# Key under which main's Bolt entrypoint stores the request's Deadline in the
# per-request context, so synchronous listeners share one budget.
DEADLINE_CONTEXT_KEY = "deadline"

# The minimum remaining() before authorize_request may start (ruling P3 /
# PF8): its ~0.3 s estimate, plus the 1.0 s claim floor, plus margin.
POLICY_FLOOR_SECONDS = 1.5

# The team picker's rule load alone (~0.3 s, plus margin). It makes no claim, so
# no claim floor is added as in POLICY_FLOOR_SECONDS.
PICKER_RULES_FLOOR_SECONDS = 0.5

# The self-approval guard's approver-email lookup (R2): one attempt, gated on
# `deadline.allows(APPROVER_LOOKUP_TIMEOUT_SECONDS + POLICY_FLOOR_SECONDS)` --
# a worst-case 0.5s lookup still leaves POLICY_FLOOR_SECONDS for what follows,
# so it can never starve 4b or the claim. See the self-approval design's
# "ack budget arithmetic" section.
APPROVER_LOOKUP_TIMEOUT_SECONDS = 0.5

# ClientError codes that mean "will never succeed on retry" even though
# they're a throttle-shaped HTTP status on some services -- named here so a
# genuine 5xx or a recognised throttle code isn't accidentally excluded by a
# blanket "only retry 5xx" rule.
_THROTTLE_ERROR_CODES = frozenset({"TooManyRequestsException", "ThrottlingException", "Throttling"})


@dataclass(frozen=True)
class Deadline:
    """A monotonic-clock deadline anchored at handler receipt.

    Constructed once via `Deadline.start` at `lambda_handler` entry; every
    later step asks `remaining()` / `allows()` instead of reading the clock
    itself, so the whole request shares one notion of "how much time is
    left". The clock is injectable so tests never sleep.
    """

    _deadline_at: float
    _clock: Callable[[], float]

    @classmethod
    def start(
        cls,
        received_at: float | None = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        budget_seconds: float = HANDLER_BUDGET_SECONDS,
    ) -> "Deadline":
        """Start the deadline at `received_at`, or at `clock()` if omitted.

        `received_at` MUST be a reading from the same clock passed as
        `clock` (monotonic by default) -- never `time.time()`, a Slack
        event's `ts`, or any other wall-clock/external timestamp. Mixing
        clocks silently produces a meaningless `remaining()`: e.g. seeding
        `received_at` from `time.time()` while `clock` stays
        `time.monotonic` compares two unrelated epochs, and a Slack `ts` is
        both wall-clock and attacker/network-influenced. Call
        `clock()` yourself at handler entry and pass that value (or omit
        `received_at` entirely and let this method call `clock()` for you).
        """
        now = clock() if received_at is None else received_at
        return cls(_deadline_at=now + budget_seconds, _clock=clock)

    def remaining(self) -> float:
        left = self._deadline_at - self._clock()
        return left if left > 0.0 else 0.0

    def allows(self, seconds: float) -> bool:
        return self.remaining() >= seconds

    def has_time_left(self) -> bool:
        """Whether any budget remains. For REQUIRED operations, which the bounded
        client caps at its own worst case; optional work uses attempt_fits."""
        return self.remaining() > 0.0

    def slack_timeout(self) -> float | None:
        timeout = min(SLACK_MAX_TIMEOUT, self.remaining() - SLACK_MARGIN)
        if timeout < SLACK_MIN_TIMEOUT:
            return None
        return timeout


def attempt_fits(deadline: Deadline) -> bool:
    """Whether one bounded ack-path attempt still fits in what is left."""
    return deadline.allows(ACK_ATTEMPT_WORST_CASE_SECONDS)


def deadline_from_context(context) -> Deadline | None:
    """The Deadline main's entrypoint stored on a Bolt context, or None."""
    if context is None:
        return None
    deadline = context.get(DEADLINE_CONTEXT_KEY)
    return deadline if isinstance(deadline, Deadline) else None


def ack_client_config() -> Config:
    """The bounded botocore Config shared by ack-path DynamoDB/Lambda clients."""
    return Config(
        connect_timeout=ACK_CONNECT_TIMEOUT,
        read_timeout=ACK_READ_TIMEOUT,
        retries={"total_max_attempts": 1},
    )


def email_surface_client_config() -> Config:
    """The botocore Config for the web/MCP email-surface DynamoDB clients."""
    return Config(
        connect_timeout=EMAIL_SURFACE_CONNECT_TIMEOUT,
        read_timeout=EMAIL_SURFACE_READ_TIMEOUT,
        retries={"total_max_attempts": EMAIL_SURFACE_MAX_ATTEMPTS, "mode": "standard"},
    )


def is_retryable(exc: BaseException) -> bool:
    """Whether a second attempt could plausibly succeed.

    `BotoCoreError` (connect/read timeouts, `EndpointConnectionError`, and
    other transport-level failures) is always retryable. A `ClientError` is
    retryable only if AWS itself signals a transient condition: a 5xx
    (server-side fault) or a recognised throttle code -- never a definite
    4xx like `AccessDeniedException`, `ResourceNotFoundException`,
    `InvalidParameterValueException`, `RequestTooLargeException`, or
    `KMSAccessDeniedException`, none of which will succeed on retry.
    """
    if isinstance(exc, BotoCoreError):
        return True
    if not isinstance(exc, ClientError):
        return False
    error = exc.response.get("Error", {})
    if error.get("Code") in _THROTTLE_ERROR_CODES:
        return True
    status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
    return isinstance(status, int) and status >= 500


def invoke_event(
    client,
    *,
    function_name: str,
    payload: dict,
    qualifier: str | None,
    deadline: Deadline | None,
) -> bool:
    """Fire an async (`Event`) Lambda invoke, never raising.

    One attempt; on a retryable failure (see `is_retryable`: a botocore
    transport error, a 5xx, or a recognised throttle code -- never a
    definite `ClientError` like AccessDenied), retries exactly once, but
    only if -- checked AFTER the failure, against the budget as it stands at
    that moment -- the retry's own worst case still fits
    (`deadline is None or deadline.allows(RETRY_FLOOR_SECONDS)`). Checking
    before the first attempt would let the first attempt itself burn the
    budget the retry was approved against. Returns whether an invoke call
    returned without raising -- callers that care about the response body
    read it themselves; this only reports whether the fire-and-forget send
    happened. Never raises: any exception (including a payload that fails to
    JSON-encode) is caught, logged by class only, and reported as failure.
    """
    try:
        kwargs = {
            "FunctionName": function_name,
            "InvocationType": "Event",
            "Payload": _encode_payload(payload),
        }
    except Exception as exc:  # noqa: BLE001 -- never raise on the ack path
        logger.warning("invoke_event payload encoding failed exception_class=%s", type(exc).__name__)
        return False
    if qualifier is not None:
        kwargs["Qualifier"] = qualifier

    for attempt in (1, 2):
        try:
            client.invoke(**kwargs)
            return True
        except Exception as exc:  # noqa: BLE001 -- never raise on the ack path
            logger.warning("invoke_event failed exception_class=%s attempt=%d", type(exc).__name__, attempt)
            if attempt == 1 and is_retryable(exc) and (deadline is None or deadline.allows(RETRY_FLOOR_SECONDS)):
                continue
            return False
    return False


def _encode_payload(payload: dict) -> bytes:
    return json.dumps(payload).encode("utf-8")
