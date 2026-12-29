"""The trusted Slack gateway: the only holder of the bot token.

WHY THE BOT TOKEN MOVES BEHIND THE BOUNDARY TOO, and not only the signing
secret. The two credentials enable two different forgeries:

* The SIGNING SECRET forges the EVIDENCE of an approval -- a request that
  claims a human clicked approve when none did. Task 6's ingress closes that.
* The BOT TOKEN forges the DISPLAY of one. ``chat.update`` on a posted
  approval message rewrites what the approver reads -- "grant Read on repo-a"
  becomes "grant Admin on repo-b" -- while the button's bound intent digest
  is untouched. Every cryptographic check downstream then passes, because
  none of them ever covered the message text. The approver approves exactly
  what the digest says, having read something else.

So ordinary code no longer holds the token. It holds an adapter
(``src.services.slack_client.GatewayWebClient``) whose every call arrives
here, and this module decides what is permitted.

THE RULES, and why each exists:

1. A protected coordinate -- a ``(channel, ts)`` this gateway itself created
   for an approval -- cannot be edited or deleted by ordinary code. Only the
   gateway's own rendering path may re-render it, from authority data.
2. No ordinary call may emit a ``github_jit_*`` ``action_id`` anywhere in its
   blocks or view. Otherwise a handler could post a lookalike approval prompt
   for an intent the authority never created, and a human would click it.
3. No ordinary call may claim authority provenance through message metadata.

The scans are RECURSIVE. A shallow check over the top level of ``blocks`` is
evaded by nesting the button one element deeper, which is not a hypothetical
-- Slack's own accessory/overflow/option structures nest by design.
"""

from __future__ import annotations

import copy
import json
import logging
import re
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime, timedelta
from typing import Any, Literal

from botocore.exceptions import BotoCoreError, ClientError
from slack_sdk.errors import SlackApiError, SlackRequestError

from src.core.slack_lookup_errors import TERMINAL_LOOKUP_ERRORS
from src.security.protected_messages import COORDINATE_KINDS, normalise_ts
from src.security.slack_rendering import (
    ACTION_ID_PREFIX,
    GITHUB_RECEIPT_NEUTRALISED_TEXT,
    render_github_approval,
    render_github_audit_notice,
    render_github_confirmation,
    render_github_receipt,
    render_github_status,
)

logger = logging.getLogger(__name__)

#: The ``metadata.event_type`` an approval post carries, so a search can find
#: it and so ``_is_our_approval`` has one literal to check against. Q6's
#: audit notice is deliberately buttonless AND carries no metadata at all --
#: nothing else in this system posts under this event type.
APPROVAL_POST_EVENT_TYPE = "github_jit_approval"

#: M3 (final wave, group B; spec 4.5): ``chat.postMessage`` error codes
#: Slack documents as possibly firing after the request was partially or
#: fully applied server-side -- a 5xx-shaped failure on Slack's own side
#: that still comes back wrapped in an ordinary ``ok: false`` body, rather
#: than a definite, pre-processing refusal like ``channel_not_found`` or
#: ``ratelimited``. Treating any of these as ``definite=True`` would release
#: the claim (spec 4.5's post-failure recovery) and let the very next nudge
#: post a second prompt beside one that may have actually landed -- exactly
#: the hazard ``ApprovalPostFailed.definite`` exists to distinguish. Kept as
#: its own named set (not folded into the exact-string check below) so a
#: reader sees at a glance which codes this module considers server-side/
#: ambiguous rather than client-side/definite.
_AMBIGUOUS_SLACK_ERROR_CODES = frozenset({"internal_error", "fatal_error", "request_timeout", "service_unavailable"})

#: The only shape a Slack Web API method name may take: dotted identifiers, the
#: first segment lowercase (``views.update``, ``oauth.v2.access``,
#: ``files.getUploadURLExternal``). ``slack_sdk`` builds the URL with
#: ``urljoin(base_url, method.lstrip("/"))``, so a method such as
#: ``https://evil.example/x`` redirects the bearer-token request to another host,
#: and ``./chat.update`` / ``chat.update?x=1`` reach Slack as ``chat.update``
#: while missing every rule below that matches the exact string. ``fullmatch``,
#: never ``match``: ``$`` would admit a trailing newline.
SLACK_METHOD_PATTERN = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][A-Za-z0-9_]*)+", re.ASCII)

_MAX_METHOD_LENGTH = 128

#: Methods that mutate or remove an already-posted message.
_MESSAGE_MUTATIONS = frozenset({"chat.update", "chat.delete"})

#: Methods that render an interactive surface a human can click.
_INTERACTIVE_SURFACES = frozenset(
    {
        "chat.postMessage",
        "chat.update",
        "chat.postEphemeral",
        "chat.scheduleMessage",
        "views.open",
        "views.publish",
        "views.push",
        "views.update",
    }
)


class GatewayError(Exception):
    """A programmer or configuration fault. Carries no ``.reason``."""


class GatewayDenied(GatewayError):
    """The gateway refused a call. ``reason`` is a stable machine code."""

    def __init__(self, reason: str, message: str = "") -> None:
        super().__init__(message or reason)
        self.reason = reason
        self.message = message or reason


class ApprovalPostFailed(Exception):
    """``post_github_approval`` could not confirm its one automatic attempt.

    ``definite`` distinguishes two outcomes a caller MUST NOT conflate (spec
    4.5): a definite Slack refusal (``ok: false`` -- e.g. ``channel_not_found``,
    ``ratelimited``) means the message never posted, so the caller's claim
    may be released immediately. Everything else -- a timeout, a network
    failure, OR an ``ok: false`` response whose ``error`` is one of
    ``_AMBIGUOUS_SLACK_ERROR_CODES`` (M3, final wave group B: Slack's own
    documented codes for a request that may have been partially or fully
    applied server-side despite the error response) -- is AMBIGUOUS: the
    request may have reached Slack and posted even though the response never
    confirmed it, so the claim must never be released and the post must
    never be retried; only the paginated ``find_approval_post`` recovery may
    resolve it.

    FIX ROUND 1 CORRECTION (I1). The transport is NOT a bare pass-through
    that raises on first failure: ``slack_sdk.WebClient``'s DEFAULT
    ``retry_handlers`` include ``ConnectionErrorRetryHandler(max_retry_count=1)``,
    which SILENTLY RE-SENDS the same POST (every Slack call, GET verbs
    included, actually goes out as an HTTP POST -- ``base_client.py`` builds
    one ``Request`` object and reuses it across attempts) on ``URLError``,
    ``ConnectionResetError``, or ``http.client.RemoteDisconnected``, before
    ever raising. A duplicate silent resend of THIS call is exactly the
    "at most one automatic attempt" invariant's failure mode -- a reset while
    reading the first attempt's response could produce a second posted
    message, or the resend's own outcome could be misclassified as the first
    attempt's. So ``post_github_approval`` is issued through a DEDICATED
    client with ``retry_handlers=[]`` (``self._approval_slack``, built in
    ``__init__``): with retries disabled, at most one HTTP request ever
    leaves this method, and only THEN does an exception propagate up to be
    classified here.

    Once retries are disabled, the exception classes this method can still
    see on a read failure are, from ``slack_sdk/web/base_client.py`` (whose
    own HTTP transport catches nothing special except ``HTTPError``; every
    other exception from ``urlopen`` propagates via a bare
    ``raise last_error``): ``TimeoutError`` (``socket.timeout`` is an alias
    of it since Python 3.10; raised by ``urlopen(..., timeout=...)`` on a
    read timeout), ``urllib.error.URLError`` (DNS failure, connection
    refused -- its ``.reason`` may itself be a ``TimeoutError``),
    ``ConnectionResetError``, ``http.client.RemoteDisconnected``,
    ``http.client.IncompleteRead``, ``ssl.SSLError``, and -- per fix round 1
    M3 -- ANY other transport-shaped failure this method cannot enumerate in
    advance (a Slack outage can surface in forms this list does not name).
    All of these are ``definite=False``. The one exception this method
    refuses to swallow is ``slack_sdk.errors.SlackRequestError`` (a
    malformed proxy/URL): that is a caller/configuration bug, not a
    transport failure, and must crash loudly rather than be reported as an
    ambiguous Slack outage.
    """

    def __init__(self, *, definite: bool, error: str) -> None:
        super().__init__(f"approval post failed (definite={definite}): {error}")
        self.definite = definite
        self.error = error


class _Unparseable:
    """Marker for a payload that claimed to be JSON and was not.

    Distinct from "absent": absence is ordinary, an unparseable payload is
    not, and the two must lead to different answers -- see
    ``_claims_authority_action``'s fail-closed branch.
    """


#: The argument names that can carry renderable, clickable content. All four
#: are scanned. ``attachments`` was MISSING from the first cut and is the
#: widest of them: attachments carry fully interactive blocks, so a lookalike
#: approval prompt could be posted through one with the scan never running.
_RENDERABLE_ARGS = ("blocks", "view", "attachments", "metadata")


def _coerce(value: Any) -> Any:
    """Resolve a renderable argument to something ``_walk`` can traverse.

    WHY A STRING NEEDS HANDLING AT ALL. slack_sdk's own signature is
    ``Optional[Union[str, Sequence[Union[Dict, Block]]]]`` -- a JSON string is
    a documented, supported argument form, not an abuse. And the
    adapter-to-boundary wire is ``json.dumps``
    (``slack_client._invoke_via_lambda``), so a string arrives here still a
    string. ``_walk`` yields nothing for a ``str``, so before this every
    string-shaped payload skipped the scan entirely.
    """
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except ValueError:
        return _Unparseable


def _contains_authority_action(value: Any) -> bool:
    for node in _walk(value):
        action_id = node.get("action_id")
        if isinstance(action_id, str) and action_id.startswith(ACTION_ID_PREFIX):
            return True
        event_type = node.get("event_type")
        if isinstance(event_type, str) and event_type.startswith("github_jit"):
            return True
    return False


def _walk(value: Any) -> Iterable[Mapping[str, Any]]:
    """Every mapping anywhere inside a nested renderable structure.

    Recursive by necessity: a shallow scan is evaded by nesting one element
    deeper, and Slack's accessory/overflow/option structures nest by design.
    Nested strings are decoded too, so a JSON-string payload buried inside a
    dict is not a hiding place either.
    """
    if isinstance(value, Mapping):
        yield value
        for item in value.values():
            yield from _walk(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk(item)
    elif isinstance(value, str):
        decoded = _coerce(value)
        if decoded is not _Unparseable and not isinstance(decoded, str):
            yield from _walk(decoded)


def _claims_authority_action(args: Mapping[str, Any]) -> bool:
    for name in _RENDERABLE_ARGS:
        if name not in args:
            continue
        value = _coerce(args[name])
        # FAIL CLOSED. An authority payload is never malformed, so an
        # unparseable one is either a bug or an attempt to smuggle content
        # past a scanner that gives up on a parse failure. Treating it as
        # "nothing found" is exactly the shape that turns a scanner into a
        # formality.
        if value is _Unparseable:
            return True
        if _contains_authority_action(value):
            return True
    return False


class SlackGateway:
    """Wraps the one real Slack client in the system.

    ``slack_client`` is a genuine ``slack_sdk.WebClient`` holding the real bot
    token, constructed only inside the boundary Lambda.
    """

    def __init__(self, *, slack_client: Any, protected_store: Any) -> None:
        self._slack = slack_client
        self._protected = protected_store
        # A DEDICATED NO-RETRY CLIENT for the approval post only (fix round
        # 1, I1). ``slack_sdk.WebClient``'s DEFAULT ``retry_handlers`` (what
        # every construction site in this codebase gets, including the
        # boundary's ``_get_slack_client``) include
        # ``ConnectionErrorRetryHandler(max_retry_count=1)``, which on
        # ``URLError``/``ConnectionResetError``/``RemoteDisconnected``
        # RE-SENDS THE SAME REQUEST -- and every Slack Web API call, GET
        # verbs included, goes out as a real HTTP POST
        # (``base_client.py``'s ``_perform_urllib_http_request`` builds one
        # ``Request(method="POST", ...)`` and REUSES it across attempts). For
        # an ordinary call a silent resend is a harmless retry; for the
        # approval post it is the exact hazard the "at most ONE automatic
        # attempt" invariant (spec 4.5) exists to prevent -- a reset on
        # reading the FIRST attempt's response can silently produce a SECOND
        # posted message, or the resend's own failure can be misclassified
        # as the first attempt's outcome. So this one call is issued through
        # a client with retry_handlers explicitly EMPTY: a shallow copy
        # shares the real token/timeout/ssl and (for the test doubles used
        # throughout this suite) shares ``.calls``, so every other assertion
        # in this module keeps working -- only ``.retry_handlers`` differs.
        # Every OTHER gateway call keeps the caller's default retry
        # behaviour unchanged, per fix round 1's explicit preference.
        #
        # ``slack_client`` can legitimately be ``None`` -- several existing
        # harnesses (e.g. test_decision_dispatch.py) construct a gateway that
        # never calls ``post_github_approval`` and pass ``None`` rather than
        # a fake, since nothing in their paths reaches ``self._slack`` at
        # all. ``copy.copy(None)`` returns ``None``, and setting an attribute
        # on it raises -- so this guards for that shape rather than forcing
        # every existing construction site to pass a real double.
        if slack_client is None:
            self._approval_slack = None
        else:
            approval_client = copy.copy(slack_client)
            approval_client.retry_handlers = []
            self._approval_slack = approval_client
        self._own_identity_cache: tuple[str, str | None] | None = None

    # -- the constrained path ordinary code reaches ------------------------

    def call(self, method: str, args: Mapping[str, Any]) -> dict:
        """Forward one Slack API call, or refuse it.

        Refusals raise BEFORE the call reaches Slack -- a denial that still
        performed the write would be a log line, not a control.
        """
        # BEFORE every lookup and rule, which all match the method by exact
        # string and so are only sound over a canonical name.
        _require_wellformed_method(method)
        self._enforce(method, args)
        return self._invoke(method, args)

    def _enforce(self, method: str, args: Mapping[str, Any]) -> None:
        if method in _MESSAGE_MUTATIONS:
            # NORMALISED TO str BEFORE THE LOOKUP. Slack timestamps are
            # strings, but nothing stops a caller passing the float 111.222 --
            # and the store then builds the key "C1#111.222" from a float
            # whose repr may differ, so the lookup misses and the edit is
            # forwarded. That is the display-forgery mutation this whole
            # control exists to refuse, reachable with one ordinary argument
            # type.
            channel = args.get("channel")
            ts = args.get("ts")
            channel = str(channel) if channel is not None else None
            ts = normalise_ts(ts) if ts is not None else None
            if channel and ts and self._protected.is_protected(channel, ts):
                raise GatewayDenied(
                    "protected_message_edit",
                    "this message is a protected GitHub approval and only the authority may re-render it",
                )
        if method in _INTERACTIVE_SURFACES and _claims_authority_action(args):
            raise GatewayDenied(
                "protected_action_impersonation",
                "only the authority may emit GitHub JIT approval actions",
            )

    #: Methods whose payload must go as a JSON BODY rather than query params.
    #: The SDK's own wrappers make this split: ``chat_postMessage`` calls
    #: ``api_call(..., json=kwargs)`` with the note "intentionally using json
    #: over params for the API methods using blocks/attachments", while
    #: ``users_info`` calls ``api_call(..., http_verb="GET", params=kwargs)``.
    #: A nested ``blocks`` list cannot survive form encoding, so sending these
    #: as params would corrupt every rendered message.
    _JSON_BODY_METHODS = frozenset(
        {
            "chat.postMessage",
            "chat.postEphemeral",
            "chat.update",
            "chat.scheduleMessage",
            "views.open",
            "views.publish",
            "views.push",
            "views.update",
        }
    )

    def _invoke(self, method: str, args: Mapping[str, Any], *, client: Any = None) -> dict:
        # NOT ``api_call(method, **args)``. ``BaseClient.api_call`` is
        # KEYWORD-ONLY over a fixed set (http_verb, files, data, params, json,
        # headers, auth), so splatting a Slack argument like ``user=`` raises
        # TypeError: unexpected keyword argument. That broke EVERY gateway
        # call in production -- users.info first, because the request path
        # resolves the requester's email before anything else.
        #
        # ``client`` defaults to ``self._slack``; ``post_github_approval``
        # passes ``self._approval_slack`` (the dedicated no-retry client)
        # instead -- see ``__init__``.
        transport = client if client is not None else self._slack
        payload = dict(args)
        if method in self._JSON_BODY_METHODS:
            response = transport.api_call(method, json=payload)
        else:
            response = transport.api_call(method, http_verb="GET", params=payload)
        # A real SlackResponse is Mapping-like; normalise to a plain dict so
        # the wire format between boundary and handlers stays JSON.
        return dict(response.data) if hasattr(response, "data") else dict(response)

    def verify_click_coordinate(self, *, channel: Any, message_ts: Any, intent_id: str, expected_kind: str) -> None:
        """Refuse a click that did not come from OUR message of the right kind.

        Task 8 MUST call this before binding a decision. It closes three
        paths the gateway cannot otherwise see, because they never call it:
        a ``response_url`` (which needs no token), a separate
        ops-bot-token client, and any future direct client. Each can post a
        lookalike carrying a REAL intent_id and digest, so every
        cryptographic check downstream passes while the human read
        attacker-authored text.

        The pairing is what is checked, not either half: a genuine approval
        message for intent A clicked with a payload naming intent B has two
        individually valid halves and one invalid relationship.

        ``expected_kind`` closes a further gap: a genuine CONFIRMATION
        coordinate for this same intent is a real row this store recorded,
        so without a kind check it would satisfy an APPROVAL click too. A
        kindless (pre-2026-09-24) row matches no ``expected_kind`` at all.

        ``expected_kind`` ITSELF is validated first. Without this, an
        unset/mistyped ``expected_kind=None`` would fail OPEN against a
        kindless row: ``recorded_kind`` is ``None`` for that row, and
        ``None != None`` is ``False``, so the click would verify. That is a
        CALLER bug (only ``decision_dispatch.py`` calls this), not a
        malicious click, so it raises ``GatewayError`` -- not
        ``GatewayDenied``, which ``decision_dispatch.py`` catches and turns
        into an ordinary user-facing refusal. A caller bug must crash loudly,
        not be silently reported to a human as "this decision was refused".
        """
        if expected_kind not in COORDINATE_KINDS:
            raise GatewayError(f"verify_click_coordinate called with an invalid expected_kind: {expected_kind!r}")
        channel = str(channel) if channel is not None else ""
        # Normalised for the same reason the edit rule is: an unnormalised
        # float would miss the lookup and turn a refusal into an acceptance.
        message_ts = normalise_ts(message_ts) if message_ts is not None else ""
        recorded = self._protected.lookup(channel, message_ts) if channel and message_ts else None
        if recorded is None:
            raise GatewayDenied(
                "unrecognised_approval_message",
                "this decision did not come from an approval message the authority posted",
            )
        recorded_intent, recorded_kind = recorded
        if recorded_intent != intent_id:
            raise GatewayDenied(
                "intent_coordinate_mismatch",
                "this approval message was posted for a different request",
            )
        if recorded_kind != expected_kind:
            raise GatewayDenied("wrong_message_kind", "this button does not belong to this kind of message")

    # -- the privileged path only this module may use ----------------------
    #
    # These bypass _enforce deliberately: they ARE the authority's own
    # rendering, built from the stored snapshot rather than from caller text.

    def post_github_approval(self, *, channel: str, intent: Any, context: Any, attempt_started_at: str) -> dict:
        """Post the approval prompt, tagged with metadata naming the intent
        and attempt so a later ``find_approval_post`` can recover it.

        Does NOT record the coordinate -- that is F's job, inside the claim
        protocol (spec 4.5): recording is how F distinguishes "posted and
        claimed" from "posted but the claim was never recorded", and a
        gateway that recorded on its own would make that distinction
        unobservable. Callers use ``record_protected`` for that step.

        Raises ``ApprovalPostFailed`` rather than letting the underlying
        exception escape, so every caller is forced to read ``.definite``
        before deciding whether the claim may be released.

        Issued through ``self._approval_slack`` (retry_handlers=[]), NOT
        ``self._slack`` -- see ``ApprovalPostFailed``'s docstring and
        ``__init__``: with the SDK's default retry handler in place, a
        ``ConnectionResetError`` while reading this call's response would be
        SILENTLY RESENT as a second identical POST before either outcome
        ever reached this method, defeating "at most one automatic attempt"
        without this method ever seeing it happen.
        """
        text, blocks = render_github_approval(intent, context)
        metadata = {
            "event_type": APPROVAL_POST_EVENT_TYPE,
            "event_payload": {"intent_id": intent.intent_id, "attempt_started_at": attempt_started_at},
        }
        try:
            return self._invoke(
                "chat.postMessage",
                {"channel": channel, "text": text, "blocks": blocks, "metadata": metadata},
                client=self._approval_slack,
            )
        except SlackApiError as error:
            response = error.response or {}
            # EXACT ``is False``, not ``not response.get("ok")``: a response
            # that never set ``ok`` at all (e.g. an unparsed 5xx body) is NOT
            # a confirmed non-post, and treating it as one would release a
            # claim for a message that may have actually posted.
            #
            # M3 (final wave, group B): an ``ok: false`` response is ALSO not
            # automatically definite -- ``_AMBIGUOUS_SLACK_ERROR_CODES`` names
            # the specific error codes Slack documents as possibly firing
            # after the request was itself partially or fully applied. Only
            # an ``ok: false`` response whose ``error`` is OUTSIDE that set
            # (e.g. ``channel_not_found``, ``ratelimited``) is a confirmed
            # non-post.
            error_code = response.get("error")
            definite = response.get("ok") is False and error_code not in _AMBIGUOUS_SLACK_ERROR_CODES
            raise ApprovalPostFailed(definite=definite, error=str(error_code or error)) from error
        except SlackRequestError:
            # A caller/configuration bug (malformed proxy/URL), never a
            # transport outcome -- must crash loudly, not be reported as an
            # ambiguous Slack failure a caller would silently swallow.
            raise
        except Exception as error:
            # FIX ROUND 1, M3. Not narrowed to OSError: a real Slack outage
            # can surface as a transport failure this method did not name in
            # advance -- e.g. http.client.IncompleteRead, or a non-JSON 200
            # body that base_client's own JSON decode raises on -- and every
            # one of those is exactly as ambiguous ("the request may have
            # reached Slack and posted") as the ones this method DOES name.
            # SlackRequestError is excluded above precisely so this broad
            # catch cannot also swallow a genuine programmer/config error.
            raise ApprovalPostFailed(definite=False, error=str(error)) from error

    def post_github_confirmation(self, *, channel: str, intent: Any, context: Any) -> dict:
        text, blocks = render_github_confirmation(intent, context)
        response = self._invoke("chat.postMessage", {"channel": channel, "text": text, "blocks": blocks})
        ts = response.get("ts")
        if ts:
            self._protected.record(response.get("channel", channel), ts, intent.intent_id, kind="confirmation")
        return response

    def post_github_receipt(self, *, channel: str, intent: Any, context: Any, status: str) -> dict:
        """Post the buttonless receipt for a COMMITTED submission.

        Issued through ``self._approval_slack`` (retry_handlers=[]): a silent
        resend after a connection reset would post a second receipt. Post
        errors propagate unchanged; the caller owns "committed but no
        receipt". The coordinate is recorded as ``confirmation`` so the
        follow-up re-render can find the message, but a failed record AFTER a
        successful post is reported (``recorded: False``), not raised: raising
        would tell the caller the receipt was not posted when it was.
        """
        text, blocks = render_github_receipt(intent, context, status=status)
        response = self._invoke(
            "chat.postMessage",
            {"channel": channel, "text": text, "blocks": blocks},
            client=self._approval_slack,
        )
        ts = response.get("ts")
        if not ts:
            raise GatewayError("receipt_not_posted")
        recorded_channel = response.get("channel", channel)
        try:
            self._protected.record(recorded_channel, ts, intent.intent_id, kind="confirmation")
        except (ClientError, BotoCoreError):
            logger.error(
                "github_jit.submission.receipt_record_failed intent_id=%s channel=%s ts=%s",
                intent.intent_id,
                recorded_channel,
                ts,
                exc_info=True,
            )
            return {**response, "recorded": False}
        return {**response, "recorded": True}

    def neutralise_receipt(self, *, channel: str, ts: str) -> dict:
        """Rewrite an orphaned receipt to the fixed text.

        Deliberately no ``_enforce``: this is the gateway's own privileged
        write, not the constrained path general code reaches, and the text is
        a constant, so nothing caller-supplied reaches the message.
        """
        return self._invoke(
            "chat.update",
            {
                "channel": channel,
                "ts": ts,
                "text": GITHUB_RECEIPT_NEUTRALISED_TEXT,
                "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": GITHUB_RECEIPT_NEUTRALISED_TEXT}}],
            },
            client=self._approval_slack,
        )

    def record_protected(self, channel: str, ts: str, intent_id: str, *, kind: str) -> None:
        """Thin pass-through to the store, so F never touches it directly.

        No re-implementation of the store's own validation: ``kind`` is
        forwarded as-is, and ``ProtectedMessageStore.record`` is what raises
        on an unknown one.
        """
        self._protected.record(channel, ts, intent_id, kind=kind)

    def render_github_status(
        self,
        *,
        channel: str,
        ts: str,
        intent: Any,
        context: Any,
        status: str,
        reason: str | None,
        actor_id: str | None,
        until: Any,
        expected_kind: str,
    ) -> dict:
        """Re-render a protected message to its current status. ``chat.update``
        fires ONLY on a coordinate ``lookup`` confirms is recorded for THIS
        intent with THIS ``expected_kind`` -- otherwise ``GatewayDenied``
        without ever calling Slack, exactly like ``verify_click_coordinate``,
        whose rule this reuses rather than re-implementing: a lookup miss, an
        intent mismatch, and a kind mismatch are all still failures here, and
        a caller bug in ``expected_kind`` is still a loud ``GatewayError``.
        """
        self.verify_click_coordinate(
            channel=channel, message_ts=ts, intent_id=intent.intent_id, expected_kind=expected_kind
        )
        # Normalised to the same spelling verify_click_coordinate looked up
        # under: a caller-supplied float ts would otherwise verify correctly
        # but ship to chat.update in a different form than what was checked.
        ts = normalise_ts(ts)
        text, blocks = render_github_status(
            intent, context, status=status, reason=reason, actor_id=actor_id, until=until
        )
        return self._invoke("chat.update", {"channel": channel, "ts": ts, "text": text, "blocks": blocks})

    def post_github_audit_notice(self, *, channel: str, intent: Any, context: Any) -> dict:
        """Q6: the buttonless audit notice posted when a request auto-approves.

        NOT protected: it carries no ``github_jit_*`` action_id (nothing can
        ever be clicked from it) and no approval metadata (it must never be
        mistaken for the approval post ``find_approval_post`` searches for).
        """
        text, blocks = render_github_audit_notice(intent, context)
        return self._invoke("chat.postMessage", {"channel": channel, "text": text, "blocks": blocks})

    def post_github_thread_reply(self, *, channel: str, thread_ts: str, text: str) -> dict:
        """An ordinary post, not an edit (spec 3.2 step 3) -- the outcome is
        appended under the audit notice rather than rewriting it."""
        return self._invoke("chat.postMessage", {"channel": channel, "thread_ts": thread_ts, "text": text})

    def post_requester_dm(self, *, user_id: str, text: str) -> dict:
        """Code-authored text only -- no intent, no caller-supplied text, so
        nothing here needs quarantining the way rendered messages do."""
        return self._invoke("chat.postMessage", {"channel": user_id, "text": text})

    def lookup_user_by_email(self, *, email: str) -> str | None:
        """The DM-able Slack user id for ``email``, else ``None``.

        ``None`` only for the definite "no such usable user" answers:
        ``users_not_found`` / ``user_not_found``, a deactivated user or a bot. Every other Slack or
        transport error (rate limit, 5xx) raises, so a transient failure is
        never read as "this person has no Slack account". The usability check
        is a local copy of ``slack_identity._usable_user_id``: importing that
        module would drag the ``slack_users`` table into the boundary.
        """
        try:
            response = self._invoke("users.lookupByEmail", {"email": email})
        except SlackApiError as error:
            data = getattr(error, "response", None)
            code = data.get("error") if hasattr(data, "get") else None
            if code in TERMINAL_LOOKUP_ERRORS:
                return None
            raise
        user = response.get("user")
        if not isinstance(user, dict) or user.get("deleted") or user.get("is_bot"):
            return None
        user_id = user.get("id")
        return user_id.strip() if isinstance(user_id, str) and user_id.strip() else None

    # -- history recovery ---------------------------------------------------

    def _own_identity(self) -> tuple[str, str | None]:
        """The gateway's own ``(bot_id, app_id)`` from a cached ``auth.test``,
        falling back to ``bots.info`` for ``app_id`` when ``auth.test``
        lacks it. Cached per instance (initialised in ``__init__``): every
        caller in one invocation asks the same question, and ``auth.test``
        never changes mid-Lambda-life.

        FIX ROUND 1, M1. ``auth.test`` returning no ``bot_id`` at all is not
        a normal "identity unknown, fail closed on matching" case -- it is a
        broken bot token or a wrong credential entirely, which no message
        will ever match anyway. Silently caching ``(None, None)`` and
        returning it would make every future call in this Lambda's lifetime
        report "not found" for a search that in fact could never have run,
        which looks identical to "we searched and there is truly nothing
        here". That must be a loud, immediate ``GatewayError`` instead.
        """
        cached = self._own_identity_cache
        if cached is not None:
            return cached
        response = self._invoke("auth.test", {})
        bot_id = response.get("bot_id")
        if not isinstance(bot_id, str) or not bot_id:
            raise GatewayError("auth.test returned no bot_id -- cannot determine the gateway's own identity")
        app_id = response.get("app_id")
        if not app_id:
            # BEST EFFORT ONLY. bot_id alone is already sufficient for
            # _is_our_approval's match; a scope/network failure fetching the
            # secondary app_id must not escape as a raw exception out of a
            # history search that otherwise maps such failures to
            # "missing_scope".
            try:
                info = self._invoke("bots.info", {"bot": bot_id})
            except SlackApiError:
                info = {}
            app_id = (info.get("bot") or {}).get("app_id")
        identity = (bot_id, app_id if isinstance(app_id, str) else None)
        self._own_identity_cache = identity
        return identity

    def _is_our_approval(self, message: Mapping[str, Any], intent_id: str) -> bool:
        """PF12: the ONE matcher. ``find_approval_post`` and
        ``fetch_approval_post_by_ts`` both delegate here so there is exactly
        one place that decides "is this message our approval post".

        FAILS CLOSED when the message's own ``app_id`` is absent: it must
        never match this gateway's absent ``own_app_id`` -- ``None == None``
        is never read as "same bot". ``own_bot_id`` itself can no longer be
        unresolved (fix round 1, M1: ``_own_identity`` raises rather than
        returning one), so the only remaining "unknown" side is the
        MESSAGE's.
        """
        metadata = message.get("metadata")
        if not isinstance(metadata, Mapping):
            return False
        if metadata.get("event_type") != APPROVAL_POST_EVENT_TYPE:
            return False
        payload = metadata.get("event_payload")
        if not isinstance(payload, Mapping) or payload.get("intent_id") != intent_id:
            return False
        own_bot_id, own_app_id = self._own_identity()
        message_bot_id = message.get("bot_id")
        message_app_id = message.get("app_id")
        if message_bot_id == own_bot_id:
            return True
        if own_app_id is not None and message_app_id == own_app_id:
            return True
        return False

    #: Fix round 1, M4. Slack's own pagination is supposed to terminate
    #: (empty ``next_cursor``), but nothing in this method can verify that
    #: promise against a misbehaving or compromised API response -- and a
    #: cursor Slack repeats, or a page count this high, means something is
    #: wrong with the read, not that the window is unusually large. 50 pages
    #: at ``limit=200`` is 10,000 messages, already far past anything the
    #: 125-second recovery window (spec 4.5) could ever legitimately contain.
    _MAX_HISTORY_PAGES = 50

    def find_approval_post(
        self, *, channel: str, intent_id: str, attempt_started_at: datetime
    ) -> str | Literal["missing_scope"] | None:
        """Paginated recovery search over the attempt's time window (spec
        4.5). Follows ``next_cursor`` across the WHOLE window before giving
        up -- not finding a match on an earlier page never proves the post
        is not on a later one.

        Returns the normalised ``ts`` of the match, ``None`` if the whole
        window was searched and nothing matched, or the literal string
        ``"missing_scope"`` if Slack refused the read itself (ruling P7):
        that is a DISTINCT outcome from "searched and found nothing", and a
        caller must be able to send it to an operator rather than concluding
        the post never happened.

        Fix round 1, M4: raises ``GatewayError`` -- never silently returns
        ``None`` -- if Slack repeats a cursor already seen, or if the page
        count exceeds ``_MAX_HISTORY_PAGES``. Either is a malfunctioning (or
        malicious) paginator, not "the post genuinely is not in this
        window", and returning ``None`` for it would tell a caller "searched,
        not found" about a search that never actually completed -- exactly
        the kind of false negative this recovery path exists to prevent.
        """
        cursor = None
        seen_cursors: set[str] = set()
        pages = 0
        while True:
            pages += 1
            if pages > self._MAX_HISTORY_PAGES:
                raise GatewayError(
                    f"find_approval_post exceeded {self._MAX_HISTORY_PAGES} pages without exhausting next_cursor"
                )
            params = {
                "channel": channel,
                "oldest": f"{(attempt_started_at - timedelta(seconds=5)).timestamp():.6f}",
                "latest": f"{(attempt_started_at + timedelta(seconds=120 + 5)).timestamp():.6f}",
                "include_all_metadata": "true",
                "limit": 200,
            }
            if cursor:
                params["cursor"] = cursor
            try:
                page = self._invoke("conversations.history", params)
            except SlackApiError as error:
                if (error.response or {}).get("error") in {"missing_scope", "not_in_channel"}:
                    return "missing_scope"
                raise
            for message in page.get("messages") or []:
                if self._is_our_approval(message, intent_id):
                    return normalise_ts(message.get("ts"))
            cursor = ((page.get("response_metadata") or {}).get("next_cursor")) or None
            if not cursor:
                return None
            if cursor in seen_cursors:
                raise GatewayError(f"find_approval_post saw a repeated conversations.history cursor: {cursor!r}")
            seen_cursors.add(cursor)

    def fetch_approval_post_by_ts(
        self, *, channel: str, ts: str, intent_id: str
    ) -> str | Literal["missing_scope"] | None:
        """PF12: fetch and verify ONE known coordinate (Task 25's operator
        "record"/"authorize repost" action), rather than searching a window.

        Asks Slack for exactly that message (``oldest == latest == ts``,
        ``inclusive="true"``, ``limit=1``) and returns its normalised ``ts``
        ONLY if that exact message passes ``_is_our_approval`` -- a
        different message at a neighbouring timestamp inside the same
        second is not a match even if Slack's window returns it.
        """
        params = {
            "channel": channel,
            "oldest": ts,
            "latest": ts,
            "inclusive": "true",
            "include_all_metadata": "true",
            "limit": 1,
        }
        try:
            page = self._invoke("conversations.history", params)
        except SlackApiError as error:
            if (error.response or {}).get("error") in {"missing_scope", "not_in_channel"}:
                return "missing_scope"
            raise
        for message in page.get("messages") or []:
            if normalise_ts(message.get("ts")) != normalise_ts(ts):
                continue
            if self._is_our_approval(message, intent_id):
                return normalise_ts(message.get("ts"))
        return None


def _describe_method(method: object) -> str:
    """A bounded, escaped description of a hostile method for the log: type,
    length and a short prefix with non-printables escaped -- never the whole
    value, which may be long or carry control sequences."""
    if not isinstance(method, str):
        return f"type={type(method).__name__}"
    head = "".join(
        ch if ch.isascii() and ch.isprintable() else ch.encode("unicode_escape").decode() for ch in method[:40]
    )
    return f"len={len(method)} head={head!r}"


def _require_wellformed_method(method: object) -> None:
    if (
        isinstance(method, str)
        and len(method) <= _MAX_METHOD_LENGTH
        and SLACK_METHOD_PATTERN.fullmatch(method) is not None
    ):
        return
    logger.warning("github_jit.gateway.malformed_method %s", _describe_method(method))
    raise GatewayDenied("malformed_method", "the Slack method name is not a plain dotted identifier")


def _is_ratelimited(error: SlackApiError) -> bool:
    response = error.response
    try:
        if getattr(response, "status_code", None) == 429:
            return True
        return response.get("error") == "ratelimited"
    except Exception:
        return False


def _retry_after_seconds(error: SlackApiError) -> int:
    """Retry-After header (case-insensitive) as whole seconds clamped to [1, 60]; 1 if absent or unparseable."""
    headers = getattr(error.response, "headers", None) or {}
    for key, value in headers.items():
        if str(key).lower() == "retry-after":
            try:
                return max(1, min(60, int(value)))
            except (TypeError, ValueError):
                break
    return 1


def gateway_response(gateway: SlackGateway, method: str, args: Mapping[str, Any]) -> dict:
    """Adapter-facing entry point: a denial or a Slack 429 becomes an ``ok: false`` body.

    A 429 (or ``ratelimited`` code) is returned as ``{"ok": False, "error":
    "ratelimited", "retry_after": n}`` (n clamped to 1..60) and logged as
    ``slack_gateway.ratelimited``. It never sleeps: the caller may be on the
    3 s ack budget. Any other ``SlackApiError`` propagates.

    The denial is reported through Slack's OWN error shape so the adapter can
    raise ``SlackApiError``, which every existing handler already handles --
    rather than a novel exception type that would sail past all of them. The
    reason travels in the error string so an operator can attribute it.
    """
    try:
        return gateway.call(method, args)
    except GatewayDenied as denial:
        # .reason only -- never the args, which carry message text. A malformed
        # method was already logged, escaped and bounded, by the validator.
        if denial.reason != "malformed_method":
            logger.warning("Gateway denied %s: %s", method, denial.reason)
        return {"ok": False, "error": f"gateway_denied:{denial.reason}"}
    except SlackApiError as error:
        if not _is_ratelimited(error):
            raise
        # Report Slack's own code and never sleep: the caller may be on a 3 s ack
        # budget. Not a token error, so it is deliberately not an auth failure.
        retry_after = _retry_after_seconds(error)
        logger.warning("slack_gateway.ratelimited method=%s retry_after=%s", method, retry_after)
        return {"ok": False, "error": "ratelimited", "retry_after": retry_after}


def build_invoker(gateway: SlackGateway) -> Callable[[str, Mapping[str, Any]], dict]:
    def invoke(method: str, args: Mapping[str, Any]) -> dict:
        return gateway_response(gateway, method, args)

    return invoke
