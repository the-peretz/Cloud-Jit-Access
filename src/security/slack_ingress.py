"""The trusted Slack identity boundary: the ONLY holder of the signing secret.

Design section 4 point 1 requires that "Slack verification must receive the
original signed body and timestamp, enforce freshness/replay protection, and
exclusively hold the Slack signing secret. Remove general-handler access to
that secret; otherwise they can forge evidence. Forward verified immutable
actor/action/body assertions to downstream processing."

WHAT THIS MODULE IS DEFENDING AGAINST, precisely. The general Slack handlers
already hold ``lambda:InvokeFunction`` on themselves, and cannot be made not
to: Bolt implements lazy listeners AS a self-invoke, with
``x-slack-bolt-lazy-only: 1`` and ``method: NONE``. Bolt runs no signature
check on that path -- it cannot, because the event is not from Slack. So a
compromised general handler can invoke itself with a payload it wrote,
naming any actor and any decision, and every downstream check that trusts
"this came through Bolt" is satisfied.

The fix is an assertion the general handlers can VERIFY but cannot MINT.
That rules out an HMAC: a key that verifies an HMAC also signs one, so
handing the general role verification hands it forgery. This module uses KMS
asymmetric signing instead -- the boundary holds ``kms:Sign``, the general
role holds ``kms:Verify`` and nothing more. Forging an assertion then
requires a permission the general role does not have, which is a property
IAM enforces rather than one the application promises.

WHY THE ASSERTION BINDS THE BODY HASH. Without it, a real assertion captured
from a real request could be re-attached to a different body -- the attacker
keeps a genuine "U_APPROVER approved something" statement and swaps in what
was approved. ``body_sha256`` makes the assertion travel with exactly one
request and no other.

TWO VERIFICATION PATHS, deliberately. ``verify_slack_request`` (Task 5) is
strict: it accepts only ``github_jit_*`` block_actions carrying an intent id
and digest, and rejects everything else as ``malformed_payload``. Every
pre-existing Slack flow -- ``/cloudaccess``, the approval buttons, the
modals, ``app_home_opened`` -- is "everything else". Design section 4 also
requires "Preserve other Slack flows through this adapter change", so this
module authenticates them with signature and freshness alone. The strict
verifier is NOT loosened to accommodate them; that boundary is the point of
the milestone.

This module never logs the signing secret, the signature, or the body.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import json
import logging
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

logger = logging.getLogger(__name__)

#: How long a minted assertion stays acceptable.
#:
#: This is NOT a free choice. ``src/slack_lazy_runner.py`` deliberately lets a
#: lazy listener's exception propagate so the invocation fails and AWS retries
#: it with backoff -- at roughly one and two minutes. An assertion that
#: expired sooner would turn every genuine retry into an authentication
#: failure, i.e. it would silently disable the retry path the runner exists
#: to preserve. Five minutes matches Slack's own signature freshness window,
#: so it adds no exposure beyond what the original request already had.
ASSERTION_TTL_SECONDS = 300

#: Prefix identifying the interactive actions the GitHub JIT authority owns.
GITHUB_JIT_ACTION_PREFIX = "github_jit_"

_ASSERTION_SCHEMA_VERSION = "slack-boundary-assertion-v1"
_SIGNING_ALGORITHM = "ECDSA_SHA_256"


class IngressError(Exception):
    """A programmer or configuration fault. Carries no ``.reason``; must
    propagate rather than be folded into a rejection."""


class IngressRejected(IngressError):
    """A request or assertion this boundary refuses.

    ``reason`` is a STABLE MACHINE CODE, safe for logs, metrics and alerts.
    ``message`` is for an interactive debugger and is never guaranteed free of
    request-derived detail -- log ``.reason``, never ``str(exc)`` and never
    ``exc_info``/``logger.exception``, both of which format ``__cause__``.
    """

    def __init__(self, reason: str, message: str = "") -> None:
        super().__init__(message or reason)
        self.reason = reason
        self.message = message or reason


@dataclasses.dataclass(frozen=True)
class SlackAssertion:
    """What the boundary PROVED about one inbound Slack request.

    Every field was recovered from bytes covered by a valid Slack HMAC, or
    computed from them. Nothing here came from a caller's claim, and there is
    deliberately no actor parameter anywhere in this module's public surface.
    """

    #: The acting Slack user, read from the signed body only.
    actor_id: str
    #: From the signed envelope. The signing secret is per-APP, not per
    #: workspace, so a second workspace with the app installed produces
    #: genuinely valid signatures; tenancy needs its own check downstream.
    workspace_id: str
    #: SHA-256 of the exact verified bytes. This is what stops an assertion
    #: being re-attached to a different body.
    body_sha256: str
    #: Slack's own signed timestamp, epoch seconds. Assertion lifetime is
    #: anchored here rather than to verification time, so an assertion minted
    #: at the edge of the freshness window does not live a full TTL longer.
    signed_at: int
    #: True when this is one of the authority-owned github_jit_* interactions.
    #: Those must NEVER be dispatched to general Bolt: the payload carries a
    #: response_url, which rewrites the protected approval message without
    #: needing the bot token at all.
    is_github_jit: bool
    #: The interaction's action_id when there is exactly one; else None.
    action_id: str | None = None


def _require(condition: bool, reason: str, message: str) -> None:
    if not condition:
        raise IngressRejected(reason, message)


def raw_body_bytes(event: Mapping[str, Any]) -> bytes:
    """The exact bytes Slack signed.

    Base64-decoded when the gateway encoded it, and NOTHING else. A JSON
    round-trip or a re-encode of the form fields changes the bytes the HMAC
    covers, so verification would fail for authentic requests and the natural
    "fix" is to stop verifying.
    """
    body = event.get("body")
    if body is None:
        raise IngressRejected("malformed_body", "event carries no body")
    if event.get("isBase64Encoded"):
        if not isinstance(body, str):
            raise IngressRejected("malformed_body", "base64 body must be a string")
        try:
            return base64.b64decode(body, validate=True)
        except Exception as error:
            raise IngressRejected("malformed_body", "body is not valid base64") from error
    if isinstance(body, bytes):
        return body
    if isinstance(body, str):
        return body.encode()
    raise IngressRejected("malformed_body", f"unsupported body type {type(body).__name__}")


def _verify_signature_and_freshness(
    raw_body: bytes,
    headers: Mapping[str, str],
    *,
    signing_secret: str,
    now: datetime,
    max_age_seconds: int,
) -> int:
    """Signature then freshness, in that order, returning the signed epoch.

    Mirrors ``evidence.verify_slack_request``'s crypto exactly -- including
    the reasons behind each decision, which are load-bearing:

    * ``generate_signature`` rather than ``is_valid``: is_valid folds its own
      hardcoded freshness window into the boolean, so a stale-but-authentic
      request becomes indistinguishable from a forged one. Reporting a
      forgery as staleness would hide a signing-secret compromise behind a
      benign-looking clock complaint.
    * Signature is checked BEFORE freshness so an attacker cannot probe
      timestamp handling with unsigned bodies.
    * Compared as BYTES: ``hmac.compare_digest`` raises TypeError on two
      ``str`` operands when either holds a non-ASCII character, and the
      signature header is fully attacker-controlled -- comparing strs makes
      an uncaught 500 available on demand at the trust boundary.
    """
    from slack_sdk.signature import SignatureVerifier

    if not isinstance(raw_body, bytes):
        raise IngressRejected("malformed_body", f"raw_body must be bytes, got {type(raw_body).__name__}")
    if not signing_secret:
        raise IngressError("signing_secret must be non-empty")
    if now.tzinfo is None:
        raise IngressError("now must be timezone-aware")

    normalized = {key.lower(): value for key, value in headers.items() if isinstance(key, str)}
    signature = normalized.get("x-slack-signature")
    timestamp = normalized.get("x-slack-request-timestamp")
    # Every other header is out of scope; nothing below reads them again.
    _require(bool(signature and timestamp), "invalid_signature", "signature or timestamp header missing")

    try:
        signed_epoch = int(timestamp)
    except ValueError as error:
        raise IngressRejected("malformed_timestamp", "timestamp header is not an integer") from error

    try:
        expected = SignatureVerifier(signing_secret=signing_secret).generate_signature(
            timestamp=timestamp, body=raw_body
        )
    except UnicodeDecodeError as error:
        raise IngressRejected("malformed_body", "body is not valid UTF-8") from error

    valid = expected is not None and hmac.compare_digest(expected.encode(), signature.encode())
    _require(valid, "invalid_signature", "signature does not match the raw body")

    age = abs(now.timestamp() - signed_epoch)
    if age > max_age_seconds:
        raise IngressRejected("stale_timestamp", f"request is {int(age)}s old, limit is {max_age_seconds}s")
    return signed_epoch


def _describe_payload(raw_body: bytes) -> tuple[str, str, bool, str | None]:
    """``(actor_id, workspace_id, is_github_jit, action_id)`` from signed bytes.

    Tolerant by design, and only because it runs AFTER the signature check:
    every shape here is one Slack genuinely sends (slash command, interactive
    payload, Events API envelope), and refusing an authentic request because
    this boundary did not recognise its shape would break a working flow. It
    never decides authorization -- it only labels what was already proven
    authentic. Nothing interpolates payload content into a message.
    """
    from urllib.parse import parse_qs

    text = raw_body.decode("utf-8", errors="replace")
    document: Any = None
    if text.startswith("{"):
        try:
            document = json.loads(text)
        except (ValueError, RecursionError):
            # RecursionError: deeply nested JSON is not a ValueError.
            document = None
    else:
        try:
            fields = parse_qs(text, keep_blank_values=True)
        except ValueError as error:
            raise IngressRejected("malformed_body", "body is not valid form data") from error
        payloads = fields.get("payload")
        if payloads:
            try:
                document = json.loads(payloads[0])
            except (ValueError, RecursionError) as error:
                raise IngressRejected("malformed_payload", "payload field is not valid JSON") from error
        else:
            # A slash command: flat form fields, no payload envelope.
            document = {key: value[0] for key, value in fields.items() if value}

    if not isinstance(document, dict):
        raise IngressRejected("malformed_payload", "request body is not a JSON object")

    user = document.get("user")
    actor_id = user.get("id") if isinstance(user, dict) else None
    actor_id = actor_id or document.get("user_id")
    team = document.get("team")
    workspace_id = team.get("id") if isinstance(team, dict) else None
    workspace_id = workspace_id or document.get("team_id")
    # The Events API nests the acting user one level down.
    event = document.get("event")
    if isinstance(event, dict):
        actor_id = actor_id or event.get("user")

    action_id = None
    actions = document.get("actions")
    if isinstance(actions, list) and len(actions) == 1 and isinstance(actions[0], dict):
        candidate = actions[0].get("action_id")
        if isinstance(candidate, str):
            action_id = candidate

    is_github_jit = bool(action_id and action_id.startswith(GITHUB_JIT_ACTION_PREFIX)) or _is_github_submission(
        document
    )
    return (
        actor_id if isinstance(actor_id, str) else "",
        workspace_id if isinstance(workspace_id, str) else "",
        is_github_jit,
        action_id,
    )


def _is_github_submission(document: dict) -> bool:
    """True for the GitHub details modal's ``view_submission``.

    WHY THIS IS A SECOND TEST AND NOT A WIDER ``action_id`` RULE. A
    ``view_submission`` carries no ``actions`` array at all, so the
    ``github_jit_*`` prefix check above cannot see it -- and without this the
    payload falls through to ``_forward`` and reaches the general Slack
    Lambda. That Lambda runs as ``lambda_exec``, which design section 3
    forbids from writing authorization state and which
    ``github_jit.tf``'s writer set-equality test excludes from the authority
    table. Creating the immutable snapshot therefore has to happen in THIS
    process, which already holds that grant.

    KEYED ON THE PROVIDER, NOT ON THE CALLBACK. ``details_submit_modal`` is
    the SAME callback_id every cloud provider's submission uses -- only
    ``private_metadata.cloud_provider`` distinguishes them -- so a rule
    matching the callback alone would divert every AWS, Tencent and Alicloud
    request into the authority path, which cannot execute them. The
    ``tests/security/test_slack_boundary.py`` companion pins that direction
    with the same force as this one.

    NORMALISED THROUGH THE ONE SHARED PREDICATE. ``is_github_provider``
    casefolds and strips, so ``"GitHub"`` classifies here rather than
    slipping past to a path that normalises later.

    TOLERANT, deliberately, and only because this runs AFTER the signature
    check: this function LABELS an already-authentic request, it never
    authorizes one. A body whose metadata will not parse is reported as NOT
    github and forwarded as an ordinary submission -- refusing an authentic
    request because this labeller did not recognise its shape would break a
    working flow, exactly as ``_describe_payload``'s own docstring says.
    """
    if document.get("type") != "view_submission":
        return False
    view = document.get("view")
    if not isinstance(view, dict):
        return False
    raw_metadata = view.get("private_metadata")
    if not isinstance(raw_metadata, str) or not raw_metadata:
        return False
    try:
        metadata = json.loads(raw_metadata)
    except (ValueError, RecursionError):
        return False
    if not isinstance(metadata, dict):
        return False

    from src.core.github_requests import is_github_provider

    return is_github_provider(metadata.get("cloud_provider"))


def assert_slack_request(
    event: Mapping[str, Any],
    *,
    signing_secret: str,
    now: datetime,
    max_age_seconds: int = ASSERTION_TTL_SECONDS,
) -> SlackAssertion:
    """Authenticate one raw API Gateway event and return what it PROVES.

    THERE IS NO ACTOR PARAMETER, here or anywhere in this module. Identity is
    recovered from the signed body; a caller cannot offer one.
    """
    raw_body = raw_body_bytes(event)
    headers = event.get("headers") or {}
    if not isinstance(headers, Mapping):
        raise IngressRejected("malformed_body", "event headers are not a mapping")

    signed_epoch = _verify_signature_and_freshness(
        raw_body,
        headers,
        signing_secret=signing_secret,
        now=now,
        max_age_seconds=max_age_seconds,
    )
    actor_id, workspace_id, is_github_jit, action_id = _describe_payload(raw_body)
    return SlackAssertion(
        actor_id=actor_id,
        workspace_id=workspace_id,
        body_sha256=hashlib.sha256(raw_body).hexdigest(),
        signed_at=signed_epoch,
        is_github_jit=is_github_jit,
        action_id=action_id,
    )


def _canonical(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


class AssertionSigner:
    """Mints assertions. Lives ONLY in the boundary Lambda.

    Its role holds ``kms:Sign`` on the boundary key. No general handler role
    does, which is the whole reason an assertion is worth anything.
    """

    def __init__(self, *, kms_client: Any, key_id: str) -> None:
        self.kms_client = kms_client
        self.key_id = key_id

    def sign(self, assertion: SlackAssertion) -> str:
        payload = {
            "schema": _ASSERTION_SCHEMA_VERSION,
            "actor_id": assertion.actor_id,
            "workspace_id": assertion.workspace_id,
            "body_sha256": assertion.body_sha256,
            "signed_at": assertion.signed_at,
            "expires_at": assertion.signed_at + ASSERTION_TTL_SECONDS,
            "is_github_jit": assertion.is_github_jit,
            "action_id": assertion.action_id,
        }
        payload_bytes = _canonical(payload)
        signature = self.kms_client.sign(
            KeyId=self.key_id,
            Message=payload_bytes,
            MessageType="RAW",
            SigningAlgorithm=_SIGNING_ALGORITHM,
        )["Signature"]
        envelope = {
            "payload": base64.b64encode(payload_bytes).decode(),
            "signature": base64.b64encode(signature).decode(),
        }
        return base64.b64encode(_canonical(envelope)).decode()


class AssertionVerifier:
    """Verifies assertions. Lives in the GENERAL handlers.

    Verification goes through the KMS API rather than any locally held key
    material: ``kms:Verify`` is separable from ``kms:Sign``, whereas anything
    the process could verify with offline it could also forge with.
    """

    def __init__(self, *, kms_client: Any, key_id: str) -> None:
        self.kms_client = kms_client
        self.key_id = key_id

    def verify(self, token: str, *, body: bytes, now: datetime) -> SlackAssertion:
        if not token:
            raise IngressRejected("assertion_missing", "no assertion presented")
        try:
            envelope = json.loads(base64.b64decode(token))
            payload_bytes = base64.b64decode(envelope["payload"])
            signature = base64.b64decode(envelope["signature"])
        except Exception as error:
            raise IngressRejected("assertion_malformed", "assertion envelope is unreadable") from error

        # SIGNATURE BEFORE CONTENT: nothing inside the payload may influence
        # anything until the payload is known to be ours.
        try:
            valid = self.kms_client.verify(
                KeyId=self.key_id,
                Message=payload_bytes,
                MessageType="RAW",
                Signature=signature,
                SigningAlgorithm=_SIGNING_ALGORITHM,
            )["SignatureValid"]
        except Exception as error:
            raise IngressRejected("assertion_invalid_signature", "assertion signature was refused") from error
        _require(bool(valid), "assertion_invalid_signature", "assertion signature does not verify")

        payload = json.loads(payload_bytes)
        _require(
            payload.get("schema") == _ASSERTION_SCHEMA_VERSION,
            "assertion_schema_mismatch",
            "assertion schema is not recognised",
        )

        # THE BINDING. A genuine assertion captured from a genuine request is
        # worthless against any other body.
        actual = hashlib.sha256(body).hexdigest()
        _require(
            hmac.compare_digest(str(payload.get("body_sha256")), actual),
            "assertion_body_mismatch",
            "assertion does not cover this request body",
        )

        expires_at = payload.get("expires_at")
        _require(isinstance(expires_at, int), "assertion_malformed", "assertion carries no integer expiry")
        _require(
            now <= datetime.fromtimestamp(expires_at, tz=UTC),
            "assertion_expired",
            "assertion is past its expiry",
        )

        return SlackAssertion(
            actor_id=payload["actor_id"],
            workspace_id=payload["workspace_id"],
            body_sha256=payload["body_sha256"],
            signed_at=payload["signed_at"],
            is_github_jit=bool(payload.get("is_github_jit")),
            action_id=payload.get("action_id"),
        )


def assertion_lifetime() -> timedelta:
    return timedelta(seconds=ASSERTION_TTL_SECONDS)
