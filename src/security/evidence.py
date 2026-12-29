"""Typed, replay-protected, cryptographically bound evidence that an actor
performed a specific action against a specific immutable intent (plan Task 5;
design section 4, points 1 and 3).

THE PROPERTY THIS MODULE EXISTS FOR. Design section 4 opens with "Signing an
existing request row or accepting ``approved=true`` is insufficient", and
section 3 records that public-tier writable rows are not an authorization
boundary. So nothing here trusts a caller's claim about WHO acted, WHAT they
decided, or WHICH request they decided it about. Each of those three is
recovered from cryptographically authenticated material:

* WHO -- ``actor_id`` comes only from the Slack-signed body. There is no
  parameter, header read, or fallback by which a caller can supply it; see
  ``verify_slack_request``'s signature, which deliberately names no actor.
* WHAT -- the action is parsed from the signed body and re-expressed as a
  closed ``Action`` enum, then folded into ``BoundAction.binding_digest``,
  so an approval's binding can never equal a denial's.
* WHICH -- the caller's ``intent_digest`` is a CLAIM. ``bind_action``
  recomputes the digest from the authority's OWN stored snapshot and
  compares in constant time. A caller-computed digest is never evidence.

Forgery is therefore structural, not checked: to move any of the three, an
attacker must produce a valid HMAC over the altered bytes, which requires the
signing secret. Task 6 relocates that secret out of the general handlers; this
module is what makes relocating it meaningful.

WHAT IS NOT STORED OR LOGGED. No raw body, no signature, no signing secret,
and no request content (justification text and the like) reaches a dataclass
field, a log line, or a stored item. ``VerifiedSlackAction`` carries a
``body_sha256`` audit reference instead of the body -- see the tests named
``..._never_carries_the_body_...`` and ``..._holds_no_raw_body_...``.

CANONICALIZATION. ``canonical_bytes`` rejects unknown fields, missing fields,
booleans in integer slots, floats where an int is declared, NaN/Infinity, and
(via ``loads_strict_json``) duplicate JSON keys -- the plan's envelope rules,
applied to everything this module digests. Each rejection exists because the
alternative lets two readers of the same document disagree about what it says.

SLACK SDK IMPORT. ``slack_sdk`` is imported lazily inside
``verify_slack_request`` rather than at module scope, so ``src/api`` code can
import the rest of this module without dragging in slack_sdk and tripping
``tests/api/test_api_layering.py::test_api_never_imports_slack_sdk_or_bolt``.
"""

from __future__ import annotations

import dataclasses
import enum
import hashlib
import hmac
import json
import logging
import math
import urllib.parse
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    # Import-time cost zero and no runtime dependency, so this cannot affect
    # the layering rule that keeps slack_sdk out of src/api's import graph.
    # Real types here are what makes a later field rename in GrantIntent or
    # StoredIntent a type error rather than a silent fail-open read.
    from src.github_jit.authority_store import StoredIntent
    from src.github_jit.models import GrantIntent
    from src.github_jit.team_models import TeamIntent

logger = logging.getLogger(__name__)

#: Slack's own tolerance for signed-request age (docs: "Verifying requests
#: from Slack"). Also the ceiling on how long verified evidence stays usable
#: -- see ``VerifiedSlackAction.expires_at``, which is anchored to the SIGNED
#: timestamp, not to verification time.
DEFAULT_MAX_AGE_SECONDS = 300

#: Domain separation tags. Every digest this module produces is prefixed with
#: one, so a digest computed for an intent can never be mistaken for -- or
#: substituted into -- a digest computed for an action binding, even if the
#: underlying bytes happened to coincide.
_INTENT_DOMAIN = "github-jit-intent-v1"
_BINDING_DOMAIN = "github-jit-action-binding-v1"
_REPLAY_DOMAIN = "slack-interaction-v1"
_TEAM_INTENT_DOMAIN = "github-jit-team-intent-v1"


class EvidenceError(Exception):
    """Base for this module, so callers can catch the boundary as a whole."""


class EvidenceRejected(EvidenceError):
    """Authentication or binding refused.

    ``reason`` is a stable machine code (never interpolated user content) so
    ingress can map it to a response and an alert without parsing prose.

    NEITHER ``reason`` NOR ``message`` EVER CARRIES REQUEST CONTENT. That is a
    contract, not an accident: the underlying parsers embed the offending raw
    chunk in their own error text (``parse_qs`` raises "bad query field:
    '<raw bytes>'"), so no such text is interpolated here. Spec section 7
    forbids logging raw authentication assertions, and an ingress logging
    ``str(exc)`` by reflex would otherwise write request bodies to CloudWatch.

    CALLERS (Tasks 6-8) MUST LOG ``.reason``, NEVER ``str(exc)`` and never the
    exception object. The chained ``__cause__`` still carries full detail for
    an interactive debugger; it must not be formatted into logs.
    """

    def __init__(self, reason: str, message: str = "") -> None:
        super().__init__(message or reason)
        self.reason = reason


class CanonicalizationError(EvidenceError):
    """A value could not be canonicalized under its declared schema.

    Carries a structured ``reason`` for the same purpose ``EvidenceRejected``
    does, and for a sharper reason: ``loads_strict_json`` and
    ``canonical_bytes`` are PUBLIC helpers that Task 7 reuses for OIDC claims,
    where a caller has nothing but ``str(exc)`` to log. Echoing a
    caller-controlled key name there would leak claim content into logs one
    layer outside ``EvidenceRejected``, which is where the "log ``.reason``,
    never ``str(exc)``" contract would otherwise quietly stop applying.

    So field and key NAMES are never interpolated. The count and the position
    are safe and are kept, because they are what makes a rejection
    diagnosable without disclosing content.

    Reasons: ``duplicate_json_key``, ``malformed_json``, ``json_constant``,
    ``unknown_field``, ``missing_field``, ``invalid_type``, ``non_finite``,
    ``empty_domain``.
    """

    def __init__(self, reason: str, message: str = "") -> None:
        super().__init__(message or reason)
        self.reason = reason


class Action(str, enum.Enum):
    """The closed set of decisions that may be bound to an intent. A string
    from the wire is re-expressed as one of these or rejected; an open string
    would let an unrecognised action flow into a binding digest."""

    SUBMIT = "submit"
    APPROVE = "approve"
    DENY = "deny"
    REVOKE = "revoke"


#: Slack ``action_id`` values map onto ``Action`` explicitly. A prefix-strip
#: convention would silently accept ``github_jit_approve_all`` as APPROVE.
_ACTION_IDS: dict[str, Action] = {
    "github_jit_submit": Action.SUBMIT,
    "github_jit_approve": Action.APPROVE,
    "github_jit_deny": Action.DENY,
    "github_jit_revoke": Action.REVOKE,
}


@dataclasses.dataclass(frozen=True)
class VerifiedSlackAction:
    """What was PROVEN about one Slack interaction. Every field here was
    recovered from bytes covered by a valid HMAC.

    Field rationale:

    * ``actor_id`` -- the acting Slack user, from the signed body only.
    * ``workspace_id`` -- checked against the expected workspace. The signing
      secret is per-APP: a second workspace with the app installed produces
      genuinely valid signatures, so the signature alone does not establish
      tenancy.
    * ``action`` -- the closed-enum decision.
    * ``intent_id`` -- which authority-owned snapshot this names.
    * ``claimed_intent_digest`` -- the caller's CLAIM about that snapshot's
      contents. Named "claimed" because it is not evidence until
      ``bind_action`` recomputes it from stored state.
    * ``replay_key`` -- a domain-separated hash of workspace + Slack's
      ``trigger_id``, which is unique per interaction and sits inside the
      signed body. Deriving it from signed material is what stops a caller
      choosing its own dedupe key; hashing it keeps one source's key space
      from colliding with another's.
    * ``signed_at`` / ``expires_at`` -- the evidence lifetime, anchored to
      the SIGNED timestamp. Anchoring to verification time would let evidence
      captured at the edge of the freshness window live a full TTL longer.
    * ``body_sha256`` -- an audit reference to the exact verified bytes,
      standing in for the body, which is never retained.
    * ``channel_id`` / ``message_ts`` -- WHERE the click came from, so
      ``SlackGateway.verify_click_coordinate`` can check it against the
      protected-message store before anything is bound. Recovered from the
      signed body like every other field here, which is the point: a
      coordinate the caller could choose would let an attacker name a genuine
      approval message and defeat the check. ``None`` when the payload carries
      no container -- absent rather than ``""``, so an unrecognised coordinate
      fails closed instead of risking a match against a malformed row.
    """

    actor_id: str
    workspace_id: str
    action: Action
    intent_id: str
    claimed_intent_digest: str
    replay_key: str
    signed_at: datetime
    expires_at: datetime
    body_sha256: str
    channel_id: str | None = None
    message_ts: str | None = None


@dataclasses.dataclass(frozen=True)
class BoundAction:
    """Verified evidence that has been matched against the authority's own
    stored snapshot. ``binding_digest`` folds in the action, so an approval's
    binding can never be redeemed as a denial's, and ``intent_digest`` is the
    AUTHORITY-recomputed value, never the caller's claim."""

    actor_id: str
    workspace_id: str
    action: Action
    intent_id: str
    intent_digest: str
    binding_digest: str
    replay_key: str
    body_sha256: str
    bound_at: datetime


# -- canonicalization -------------------------------------------------------


def loads_strict_json(text: str) -> Any:
    """``json.loads`` with every ambiguity the plan names turned into an
    error: duplicate keys, NaN, Infinity, -Infinity.

    Duplicate keys matter because the JSON specification does not say which
    wins. Python's default keeps the LAST; other parsers keep the first. A
    signed document that means ``role: read`` to the verifier and
    ``role: admin`` to the executor is exactly the bug this forbids.
    """

    def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict:
        seen: set[str] = set()
        for key, _ in pairs:
            if key in seen:
                # The key NAME is caller-controlled content -- never echoed.
                raise CanonicalizationError("duplicate_json_key", "document contains a duplicate JSON key")
            seen.add(key)
        return dict(pairs)

    def _no_constants(name: str) -> Any:
        # The constant name is drawn from a closed set (NaN/Infinity/
        # -Infinity), so naming it discloses nothing caller-controlled.
        raise CanonicalizationError("json_constant", f"JSON constant {name} is not permitted")

    try:
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)
    except json.JSONDecodeError as error:
        # POSITION only, never the surrounding document text.
        raise CanonicalizationError("malformed_json", f"malformed JSON at position {error.pos}") from error


def _check_value(key: str, value: Any, declared: type) -> None:
    if declared is int:
        # bool is an int subclass: a plain isinstance() accepts True here,
        # and True would then canonicalize identically to 1.
        if isinstance(value, bool) or not isinstance(value, int):
            raise CanonicalizationError("invalid_type", f"a field declared int received {type(value).__name__}")
        return
    if declared is float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise CanonicalizationError("invalid_type", f"a field declared float received {type(value).__name__}")
        if math.isnan(value) or math.isinf(value):
            raise CanonicalizationError("non_finite", "a field declared float received a non-finite value")
        return
    if not isinstance(value, declared):
        raise CanonicalizationError(
            "invalid_type", f"a field declared {declared.__name__} received {type(value).__name__}"
        )


def canonical_bytes(payload: Mapping[str, Any], schema: Mapping[str, type]) -> bytes:
    """Deterministic UTF-8 bytes for ``payload`` under ``schema``.

    Rejects, per the plan's envelope rules: unknown fields (a signer could
    otherwise attach meaning the verifier ignores), missing fields (an absent
    field is not a defaulted one), booleans in int slots, non-finite floats,
    and floats where an int is declared. Key order is normalised, so two
    callers that agree on content agree on bytes.
    """
    unknown = set(payload) - set(schema)
    if unknown:
        # COUNT, not names: a payload's own key names are caller-controlled.
        raise CanonicalizationError("unknown_field", f"payload carries {len(unknown)} field(s) not in the schema")
    missing = set(schema) - set(payload)
    if missing:
        # Schema key names are OURS, not the caller's, so naming them is safe
        # and is what makes a missing-field rejection actionable.
        raise CanonicalizationError("missing_field", f"payload is missing field(s): {sorted(missing)}")
    for key, declared in schema.items():
        _check_value(key, payload[key], declared)
    return json.dumps(
        dict(payload),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode()


def canonical_digest(domain: str, payload: Mapping[str, Any], schema: Mapping[str, type]) -> str:
    """SHA-256 over ``domain`` + NUL + canonical bytes. The NUL separator
    makes the domain unambiguously delimited, so no domain string can be a
    prefix of another plus payload bytes."""
    if not domain:
        raise CanonicalizationError("empty_domain", "domain separation tag must be non-empty")
    return hashlib.sha256(domain.encode() + b"\x00" + canonical_bytes(payload, schema)).hexdigest()


#: Every field of a ``GrantIntent`` that a human approves. The subject is
#: bound by its IMMUTABLE GitHub user id, never by the display login, which
#: a rename would change without changing what was approved.
_INTENT_SCHEMA: dict[str, type] = {
    "intent_id": str,
    "actor_id": str,
    "github_user_id": str,
    "organization_id": str,
    "repository_id": str,
    "role": str,
    "requested_duration_hours": int,
    "justification": str,
    "requested_at": str,
}


#: The team counterparts of ``_INTENT_SCHEMA``. A permanent request has no
#: duration field at all.
_PERMANENT_TEAM_INTENT_SCHEMA: dict[str, type] = {
    "intent_id": str,
    "actor_id": str,
    "github_user_id": str,
    "organization_id": str,
    "team_id": str,
    "grant_mode": str,
    "justification": str,
    "requested_at": str,
}
_TEMPORARY_TEAM_INTENT_SCHEMA: dict[str, type] = {**_PERMANENT_TEAM_INTENT_SCHEMA, "requested_duration_hours": int}


def _team_intent_digest(intent: TeamIntent) -> str:
    payload = {
        "intent_id": intent.intent_id,
        "actor_id": intent.actor_id,
        "github_user_id": intent.identity.github_user_id,
        "organization_id": intent.organization_id,
        "team_id": intent.team_id,
        "grant_mode": intent.grant_mode,
        "justification": intent.justification,
        "requested_at": intent.requested_at.astimezone(UTC).isoformat(),
    }
    schema = _PERMANENT_TEAM_INTENT_SCHEMA
    if intent.requested_duration_hours is not None:
        payload["requested_duration_hours"] = intent.requested_duration_hours
        schema = _TEMPORARY_TEAM_INTENT_SCHEMA
    return canonical_digest(_TEAM_INTENT_DOMAIN, payload, schema)


def intent_digest(intent: GrantIntent | TeamIntent) -> str:
    """Digest the immutable request snapshot.

    This is the value human approval is bound to (design section 4 point 3):
    it "cannot be reused for a modified role, subject, repository, or
    duration", which holds only because each of those is an input here.
    ``requested_at`` is normalised to UTC ISO-8601 so two equal instants in
    different offsets digest identically. A team request digests under its own
    domain and schemas.
    """
    from src.github_jit.target_kinds import TEAM
    from src.github_jit.team_models import kind_of_intent

    if kind_of_intent(intent) == TEAM:
        return _team_intent_digest(intent)
    return canonical_digest(
        _INTENT_DOMAIN,
        {
            "intent_id": intent.intent_id,
            "actor_id": intent.actor_id,
            "github_user_id": intent.identity.github_user_id,
            "organization_id": intent.organization_id,
            "repository_id": intent.repository_id,
            "role": intent.role,
            "requested_duration_hours": intent.requested_duration_hours,
            "justification": intent.justification,
            "requested_at": intent.requested_at.astimezone(UTC).isoformat(),
        },
        _INTENT_SCHEMA,
    )


_BINDING_SCHEMA: dict[str, type] = {"action": str, "intent_id": str, "intent_digest": str}


def action_binding_digest(*, action: Action, intent_id: str, intent_digest_value: str) -> str:
    """Bind one decision to one snapshot. The action is an input, so an
    approval's binding is a different value from a denial's over the same
    intent -- an approval captured for one action is not redeemable for
    another."""
    if not isinstance(action, Action):
        raise CanonicalizationError("invalid_type", f"action must be an Action, got {type(action).__name__}")
    return canonical_digest(
        _BINDING_DOMAIN,
        {"action": action.value, "intent_id": intent_id, "intent_digest": intent_digest_value},
        _BINDING_SCHEMA,
    )


# -- Slack verification -----------------------------------------------------


def _require(condition: bool, reason: str, message: str) -> None:
    if not condition:
        raise EvidenceRejected(reason, message)


def _parse_signed_payload(raw_body: bytes) -> dict:
    """Decode the form-encoded ``payload=`` document.

    Runs only AFTER the signature has been verified: parsing untrusted bytes
    before authenticating them widens the attack surface for no benefit.
    """
    try:
        fields = urllib.parse.parse_qs(raw_body.decode("utf-8"), strict_parsing=True)
    except (UnicodeDecodeError, ValueError) as error:
        # The parser's own message embeds the offending RAW CHUNK
        # ("bad query field: '<bytes>'"), so it must never reach the
        # exception text -- see EvidenceRejected's docstring. ``from error``
        # keeps the detail on the traceback for a debugger without putting it
        # in a string that Task 6 might log.
        raise EvidenceRejected("malformed_payload", "body is not valid form-encoded UTF-8") from error
    values = fields.get("payload")
    _require(bool(values), "malformed_payload", "body has no payload field")
    _require(len(values) == 1, "malformed_payload", "body has multiple payload fields")
    try:
        document = loads_strict_json(values[0])
    except CanonicalizationError as error:
        # No {error}: a JSONDecodeError quotes the surrounding document text.
        raise EvidenceRejected("malformed_payload", "payload is not canonical JSON") from error
    _require(isinstance(document, dict), "malformed_payload", "payload is not a JSON object")
    return document


def _extract_action(document: dict) -> tuple[Action, str, str]:
    actions = document.get("actions")
    _require(
        isinstance(actions, list) and len(actions) == 1, "malformed_payload", "payload must carry exactly one action"
    )
    entry = actions[0]
    _require(isinstance(entry, dict), "malformed_payload", "action entry is not an object")

    action = _ACTION_IDS.get(entry.get("action_id"))
    _require(action is not None, "unknown_action", "action_id is not a recognised GitHub JIT action")

    raw_value = entry.get("value")
    _require(isinstance(raw_value, str) and raw_value != "", "malformed_payload", "action carries no value")
    try:
        value = loads_strict_json(raw_value)
    except CanonicalizationError as error:
        raise EvidenceRejected("malformed_payload", "action value is not canonical JSON") from error
    _require(isinstance(value, dict), "malformed_payload", "action value is not an object")

    # The action named INSIDE the signed value must agree with the button's
    # action_id. Two signed statements of the same fact that disagree means
    # one of them is being used to mislead a reader of the other.
    inner = value.get("action")
    _require(inner == action.value, "malformed_payload", "action value disagrees with action_id")

    intent_id = value.get("intent_id")
    _require(isinstance(intent_id, str) and intent_id != "", "malformed_payload", "action value carries no intent_id")
    claimed_digest = value.get("intent_digest")
    _require(
        isinstance(claimed_digest, str) and claimed_digest != "",
        "malformed_payload",
        "action value carries no intent_digest",
    )
    return action, intent_id, claimed_digest


def verify_slack_request(
    raw_body: bytes,
    headers: Mapping[str, str],
    *,
    signing_secret: str,
    expected_workspace_id: str,
    now: datetime,
    max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS,
    evidence_ttl_seconds: int = DEFAULT_MAX_AGE_SECONDS,
) -> VerifiedSlackAction:
    """Authenticate one Slack interactive request and return what it PROVES.

    THERE IS DELIBERATELY NO ACTOR PARAMETER. Identity is recovered from the
    signed body; a caller cannot offer one, and only two headers are read
    (signature and timestamp) -- everything else in ``headers`` is discarded
    before parsing begins.

    Verification runs over ``raw_body`` EXACTLY as received. Slack's HMAC
    covers those bytes, so any reserialization -- a JSON round-trip, a
    re-encode of the form fields -- changes them and silently breaks the
    contract. ``raw_body`` must be ``bytes``; accepting ``str`` would invite a
    lossy decode upstream.
    """
    from slack_sdk.signature import SignatureVerifier

    if not isinstance(raw_body, bytes):
        raise EvidenceRejected("malformed_body", f"raw_body must be bytes, got {type(raw_body).__name__}")
    if not signing_secret:
        raise EvidenceError("signing_secret must be non-empty")
    if now.tzinfo is None:
        raise EvidenceError("now must be timezone-aware")

    normalized = {key.lower(): value for key, value in headers.items()}
    signature = normalized.get("x-slack-signature")
    timestamp = normalized.get("x-slack-request-timestamp")
    # Every other header is now out of scope -- nothing below reads
    # ``headers`` or ``normalized`` again.
    _require(bool(signature and timestamp), "invalid_signature", "signature or timestamp header missing")

    try:
        signed_epoch = int(timestamp)
    except ValueError as error:
        raise EvidenceRejected("malformed_timestamp", "timestamp header is not an integer") from error

    # No clock is injected: only ``generate_signature`` is used below, and it
    # never consults one. Freshness is this module's own check, against the
    # caller-supplied ``now``.
    verifier = SignatureVerifier(signing_secret=signing_secret)
    try:
        # ``generate_signature`` (the SDK's own base-string construction and
        # HMAC) rather than ``is_valid``: is_valid FOLDS its own hardcoded
        # 5-minute freshness window into the boolean, so a stale but
        # perfectly-signed request comes back indistinguishable from a forged
        # one. Reporting a forgery as staleness -- or staleness as a forgery
        # -- misdirects the operator investigating it, and it would hide a
        # signing-secret compromise behind a benign-looking clock complaint.
        # Signing stays entirely inside the SDK; only the verdict is split.
        expected = verifier.generate_signature(timestamp=timestamp, body=raw_body)
    except UnicodeDecodeError as error:
        # The SDK decodes the body as UTF-8 to build the base string; a
        # non-UTF-8 body must be a typed rejection, not a 500.
        raise EvidenceRejected("malformed_body", "body is not valid UTF-8") from error
    # Constant-time comparison, as the SDK itself does -- a byte-by-byte
    # early return would leak the expected signature to a patient attacker.
    #
    # ENCODED TO BYTES FIRST: hmac.compare_digest refuses two ``str`` operands
    # when either holds a non-ASCII character, raising TypeError. The
    # signature header is fully attacker-controlled, so comparing strs makes
    # an uncaught 500 available on demand at the trust boundary. Comparing
    # bytes is total over every input and keeps the constant-time property.
    valid = expected is not None and hmac.compare_digest(expected.encode(), signature.encode())

    # SIGNATURE FIRST, always: freshness is only meaningful for a request
    # that is authentic in the first place, and an attacker must not be able
    # to probe timestamp handling with unsigned bodies.
    _require(valid, "invalid_signature", "signature does not match the raw body")
    age = abs(now.timestamp() - signed_epoch)
    if age > max_age_seconds:
        raise EvidenceRejected("stale_timestamp", f"request is {int(age)}s old, limit is {max_age_seconds}s")

    document = _parse_signed_payload(raw_body)

    team = document.get("team")
    _require(isinstance(team, dict), "malformed_payload", "payload carries no team object")
    workspace_id = team.get("id")
    _require(isinstance(workspace_id, str) and workspace_id != "", "malformed_payload", "payload carries no team id")

    user = document.get("user")
    _require(isinstance(user, dict), "malformed_payload", "payload carries no user object")
    actor_id = user.get("id")
    _require(isinstance(actor_id, str) and actor_id != "", "malformed_payload", "payload carries no user id")

    trigger_id = document.get("trigger_id")
    _require(
        isinstance(trigger_id, str) and trigger_id != "",
        "malformed_payload",
        "payload carries no trigger_id, so no replay key can be derived from signed material",
    )

    _require(
        workspace_id == expected_workspace_id,
        "workspace_mismatch",
        "request originates from a different Slack workspace",
    )
    # The acting user's own workspace, checked separately: in a Slack Connect
    # shape the envelope team can match while the actor belongs elsewhere.
    user_team = user.get("team_id")
    _require(
        user_team is None or user_team == expected_workspace_id,
        "workspace_mismatch",
        "acting user belongs to a different Slack workspace",
    )

    action, intent_id, claimed_digest = _extract_action(document)
    channel_id, message_ts = _extract_click_coordinate(document)

    signed_at = datetime.fromtimestamp(signed_epoch, tz=UTC)
    logger.info("security.evidence.slack_verified")
    return VerifiedSlackAction(
        actor_id=actor_id,
        workspace_id=workspace_id,
        action=action,
        intent_id=intent_id,
        claimed_intent_digest=claimed_digest,
        replay_key=hashlib.sha256(
            _REPLAY_DOMAIN.encode() + b"\x00" + workspace_id.encode() + b"\x00" + trigger_id.encode()
        ).hexdigest(),
        signed_at=signed_at,
        # Anchored to the SIGNED instant, never to ``now``.
        expires_at=signed_at + timedelta(seconds=evidence_ttl_seconds),
        body_sha256=hashlib.sha256(raw_body).hexdigest(),
        channel_id=channel_id,
        message_ts=message_ts,
    )


def _extract_click_coordinate(document: dict) -> tuple[str | None, str | None]:
    """Where the click came from, out of the SIGNED payload.

    Slack puts the originating message in ``container`` and the conversation
    in ``channel``; ``container.channel_id`` is preferred because it is the
    one that describes the clicked message itself, with the top-level
    ``channel`` as the fallback older payload shapes use.

    Anything not a non-empty string becomes ``None``. Returning ``""`` would
    be worse than useless: ``verify_click_coordinate`` skips its lookup on a
    falsy coordinate and would then have to decide what an empty one means,
    whereas ``None`` reaches the same refusal by the same path as a missing
    row.
    """

    def _clean(value: Any) -> str | None:
        return value if isinstance(value, str) and value else None

    container = document.get("container")
    container = container if isinstance(container, dict) else {}
    channel = document.get("channel")
    channel = channel if isinstance(channel, dict) else {}

    channel_id = _clean(container.get("channel_id")) or _clean(channel.get("id"))
    message_ts = _clean(container.get("message_ts")) or _clean(container.get("thread_ts"))
    return channel_id, message_ts


# -- binding ----------------------------------------------------------------


def bind_action(
    evidence: VerifiedSlackAction,
    stored_intent: StoredIntent,
    *,
    now: datetime,
    cancelled: bool,
) -> BoundAction:
    """Match verified evidence against the authority's OWN stored snapshot.

    ``stored_intent`` is an ``AuthorityStore.StoredIntent`` -- read
    consistently by the authority from its protected table, not supplied by
    the requester. The digest comparison is between a value the caller
    claimed and a value THIS process recomputed from that snapshot, which is
    what makes "cannot be reused for a modified role, subject, repository, or
    duration" (design section 4 point 3) structural: altering any of those
    changes the recomputed digest, and the attacker cannot make the stored
    snapshot agree without write access to the authority table.
    """
    if now.tzinfo is None:
        raise EvidenceError("now must be timezone-aware")

    intent = stored_intent.intent
    _require(
        evidence.intent_id == intent.intent_id,
        "intent_id_mismatch",
        "evidence names a different intent than the snapshot supplied",
    )
    _require(now < evidence.expires_at, "evidence_expired", "verified evidence is past its lifetime")
    # BOTH CANCELLATION CHANNELS, and the second one is the one that matters.
    #
    # ``cancelled_at`` is set by ``AuthorityStore.cancel_intent``, an
    # UPDATEITEM. Task 8 gave the trusted boundary GetItem+PutItem only, so a
    # real denial or revocation CANNOT set it -- it writes the append-only
    # ``EVIDENCE#cancellation`` row instead, the only channel a Put-only
    # principal has. Checking ``cancelled_at`` alone therefore misses every
    # cancellation this system actually records.
    #
    # That was LIVE: a revoke-then-approve click returned 200 with
    # ``decision: approve`` against a withdrawn intent. Task 10 fixed the same
    # asymmetry in ``authority_store``'s two ConditionChecks; this is the
    # THIRD gate, in a third file, and only the execution gates contained it
    # -- no grant was issued, but a false "approved" audit row was, carrying a
    # real approver's name.
    #
    # ``cancelled`` is passed IN rather than read here on purpose: this
    # function is pure over its arguments (design section 4 point 3 -- a
    # binding that read storage could not be replayed deterministically), so
    # the caller performs the read and this states the rule.
    #
    # REQUIRED, with no default. A default of False would let a future caller
    # omit it and silently reintroduce the single-channel gate this replaces,
    # while every existing test stayed green -- which is how the original
    # survived three tasks.
    _require(
        stored_intent.cancelled_at is None and not cancelled,
        "intent_cancelled",
        "the intent was cancelled; a cancelled snapshot is not actionable",
    )

    authoritative = intent_digest(intent)
    # Constant-time: the comparison is over attacker-influenced input, and a
    # timing oracle here would leak the digest byte by byte.
    _require(
        hmac.compare_digest(authoritative, evidence.claimed_intent_digest),
        "intent_digest_mismatch",
        "evidence is bound to a different snapshot of this intent",
    )

    return BoundAction(
        actor_id=evidence.actor_id,
        workspace_id=evidence.workspace_id,
        action=evidence.action,
        intent_id=evidence.intent_id,
        intent_digest=authoritative,
        binding_digest=action_binding_digest(
            action=evidence.action,
            intent_id=evidence.intent_id,
            intent_digest_value=authoritative,
        ),
        replay_key=evidence.replay_key,
        body_sha256=evidence.body_sha256,
        bound_at=now,
    )
