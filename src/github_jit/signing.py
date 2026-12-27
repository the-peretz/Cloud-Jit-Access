"""The KMS-signed execution authorization -- the LAST GATE before GitHub is
touched (design section 4 point 5; the plan's envelope-field list).

WHAT THIS ENVELOPE IS FOR. Everything upstream of it -- the immutable intent,
the bound approval, the execution-time re-evaluation -- happens in the
authority process. The worker that actually calls GitHub is a DIFFERENT
principal in a different Lambda, and design section 3 requires that "workers
read signed authority state, not UI projection state". The envelope is how a
decision crosses that gap without the worker having to be trusted to have
made it: a worker holding a valid envelope has proof the authority authorized
exactly THIS operation, and a worker holding anything else has nothing.

WHY ASYMMETRIC, AND WHY THE KEY AND ALGORITHM ARE PINNED
--------------------------------------------------------
``kms:Sign`` is separable from ``kms:Verify``. A symmetric key or an HMAC
would make minting and checking ONE capability, so every worker able to
validate an authorization could also forge one -- the same argument
``iam.tf:211`` already records for the Slack boundary key. Only
``github_authority_exec`` holds ``kms:Sign`` on this key; the grant and revoke
workers hold ``kms:Verify`` and nothing more, asserted by set-equality across
every ``.tf`` file in ``tests/terraform/test_github_jit.py``.

The key id and the algorithm are CONSTRUCTOR state and a module constant
respectively, and appear NOWHERE in the envelope schema. This is deliberate
and it is the JWT ``alg``-confusion defence the spec names: an envelope field
naming its own algorithm is a field the attacker fills in.

The defence closes at BOTH ends, and the two ends refuse differently:

* On the SIGN path the schema has no such field, so the AUTHORITY cannot mint
  an envelope carrying one -- ``canonical_bytes`` raises ``unknown_field``.
* On the VERIFY path the signature is checked FIRST, against the pinned key
  and algorithm, BEFORE the payload is parsed. So a hostile envelope naming
  its own key never reaches the canonicalizer at all: it dies as
  ``invalid_signature``, because nobody but the authority can hold a valid
  signature over off-schema bytes. This is stronger than refusing the field
  later would be, and it is why the order in ``verify`` is not negotiable.

WHY VERIFICATION RE-CANONICALIZES AND DEMANDS BYTE EQUALITY
------------------------------------------------------------
A signature proves some bytes came from the key. It does not prove those
bytes were the ONLY encoding of their meaning. ``{"a":1,"b":2}`` and
``{"b": 2, "a": 1}`` mean the same thing and are two different signed
documents; a duplicate ``role`` key means ``read`` to a first-wins parser and
``admin`` to a last-wins one. So verification parses with Task 5's
``loads_strict_json`` (duplicate keys, NaN and Infinity are errors),
re-encodes with ``canonical_bytes`` under this module's schema, and requires
the result to equal the signed bytes exactly. Anything else is
``not_canonical``.

Task 5's helpers are REUSED, never reimplemented. A second canonicalizer is
two canonicalizers that will eventually disagree, and the disagreement would
be a signature that validates against one and not the other.

VALIDATE THE ENVELOPE, THEN READ THE WORLD. Nothing in this module reads
storage. A signature proves the envelope was minted; it does not prove the
intent has not since been cancelled, the policy has not changed, or the
authorization has not been superseded. Those are CURRENT-STATE checks and
they live in ``authority.consume_authorization``, which runs them after this
module has returned a structurally valid, unexpired, correctly signed
envelope -- in that order, because reading state for an envelope that is not
even ours is work an attacker can make us do for free.
"""

from __future__ import annotations

import base64
import dataclasses
import json
import logging
from datetime import UTC, datetime
from typing import Any

from src.github_jit.models import ExecutionAuthorization
from src.security.evidence import CanonicalizationError, canonical_bytes, loads_strict_json

logger = logging.getLogger(__name__)

#: THE PINNED SIGNING ALGORITHM. A module constant, never a parameter and
#: never an envelope field -- see the module docstring. RSASSA_PSS_SHA_256
#: matches the RSA_4096 key spec declared in github_jit.tf; changing one
#: without the other makes ``kms.sign`` raise a ValidationException at the
#: first call rather than degrading silently.
SIGNING_ALGORITHM = "RSASSA_PSS_SHA_256"

#: The envelope schema version this module mints and accepts. A future
#: version needs an explicit decision about whether old envelopes stay
#: valid, so an unrecognised one is refused rather than tolerated.
SCHEMA_VERSION = 1

#: Who the envelope is FOR. An authorization minted for the grant worker must
#: not be redeemable by the revoke worker: they are different operations on
#: different queues, and a revoke worker holding a grant authorization could
#: replay it as its own. Verified against the verifier's configured audience.
GRANT_AUDIENCE = "github-grant-worker"
REVOKE_AUDIENCE = "github-revoke-worker"

#: The actions an envelope may authorize, closed. An open string would let an
#: unrecognised action reach a worker's dispatch table.
GRANT_ACTION = "grant"
REVOKE_ACTION = "revoke"
_ACTIONS = frozenset({GRANT_ACTION, REVOKE_ACTION})
_AUDIENCES = frozenset({GRANT_AUDIENCE, REVOKE_AUDIENCE})

#: How ``ExecutionAuthorization``'s Python types map onto the wire.
#: ``datetime`` becomes an integer epoch second, not an ISO string: two ISO
#: encodings of the same instant ("+00:00" and "Z") are different bytes, and
#: a signed document must have exactly one encoding of each value.
_WIRE_TYPES: dict[Any, type] = {int: int, str: str, datetime: int}


def _build_schema() -> dict[str, type]:
    """DERIVED from the model, never hand-listed.

    A field added to ``ExecutionAuthorization`` without a wire type raises
    here at import time. Hand-listing would let a new field be signed by the
    model and silently absent from the bytes -- an unsigned field on a signed
    document, which is the whole class of bug this envelope exists to
    prevent.
    """
    schema: dict[str, type] = {}
    for field in dataclasses.fields(ExecutionAuthorization):
        try:
            schema[field.name] = _WIRE_TYPES[field.type if not isinstance(field.type, str) else _resolve(field.type)]
        except KeyError:  # pragma: no cover - guarded by test_signing's schema test
            raise TypeError(f"ExecutionAuthorization.{field.name} has no declared wire type") from None
    return schema


def _resolve(annotation: str) -> Any:
    """``from __future__ import annotations`` makes field types strings."""
    return {"int": int, "str": str, "datetime": datetime}[annotation]


#: Every field of the envelope, with its wire type. The plan's list verbatim:
#: schema version, audience, action, authority request ID, organization /
#: installation / repository / user IDs, built-in role, approved duration,
#: policy version, operation generation, nonce, issued-at and expires-at.
ENVELOPE_SCHEMA: dict[str, type] = _build_schema()


class AuthorizationRejected(Exception):
    """An envelope was refused, with a stable machine reason.

    Carries ``reason`` for the same purpose ``EvidenceRejected`` does, and
    under the same logging contract: callers log ``.reason``, never
    ``str(exc)`` and never the exception object. An envelope's contents are
    attacker-controlled, and echoing them into logs is how a rejection
    becomes a disclosure.

    Reasons: ``malformed_token``, ``invalid_signature``, ``not_canonical``,
    ``authorization_expired``, ``authorization_not_yet_valid``,
    ``schema_mismatch``, ``unknown_audience``, ``unknown_action``,
    ``audience_mismatch`` -- plus every ``CanonicalizationError.reason``,
    re-raised unchanged.
    """

    def __init__(self, reason: str, message: str = "") -> None:
        super().__init__(message or reason)
        self.reason = reason


def canonical_envelope_bytes(payload: dict) -> bytes:
    """The exact bytes that are signed, for a payload dict.

    Public because the verifier, the signer and the adversarial tests must
    all agree on them; a test that built its own encoding would be testing a
    different document from the one production signs.
    """
    return canonical_bytes(payload, ENVELOPE_SCHEMA)


def envelope_from_authorization(authorization: ExecutionAuthorization) -> dict:
    """The wire payload for a model instance. Datetimes become epoch ints."""
    payload: dict[str, Any] = {}
    for field in dataclasses.fields(ExecutionAuthorization):
        value = getattr(authorization, field.name)
        payload[field.name] = int(value.timestamp()) if isinstance(value, datetime) else value
    return payload


def _authorization_from_envelope(payload: dict) -> ExecutionAuthorization:
    """Construct the frozen model, which VALIDATES on construction.

    The house style (``models.py``) is that a model cannot exist in an
    invalid state, so the role allow-list, the positive duration, the
    non-empty ids and ``expires_at > issued_at`` are all enforced here rather
    than being re-checked by every caller.
    """
    kwargs = dict(payload)
    kwargs["issued_at"] = datetime.fromtimestamp(payload["issued_at"], tz=UTC)
    kwargs["expires_at"] = datetime.fromtimestamp(payload["expires_at"], tz=UTC)
    return ExecutionAuthorization(**kwargs)


def _encode_token(payload_bytes: bytes, signature: bytes) -> str:
    envelope = {
        "payload": base64.b64encode(payload_bytes).decode(),
        "signature": base64.b64encode(signature).decode(),
    }
    return base64.b64encode(json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()).decode()


class AuthorizationSigner:
    """Mints execution authorizations. Runs ONLY in the authority Lambda.

    Its role (``github_authority_exec``) is the only one holding ``kms:Sign``
    on this key. That is what makes an envelope evidence rather than a
    claim -- forging one needs a permission AWS refuses every other role.
    """

    def __init__(self, *, kms_client: Any, key_id: str) -> None:
        if not key_id:
            raise ValueError("AuthorizationSigner needs a key_id")
        self.kms_client = kms_client
        self.key_id = key_id

    def sign_bytes(self, payload_bytes: bytes) -> bytes:
        """Sign arbitrary bytes under the PINNED key and algorithm.

        Exposed so the adversarial tests can present deliberately malformed
        payloads that are nonetheless genuinely signed -- without it, a
        "non-canonical payload is refused" test could only present an invalid
        signature, and would prove the wrong thing.
        """
        return self.kms_client.sign(
            KeyId=self.key_id,
            Message=payload_bytes,
            MessageType="RAW",
            SigningAlgorithm=SIGNING_ALGORITHM,
        )["Signature"]

    def sign(self, payload: dict) -> str:
        'Canonicalize, validate, and sign one envelope.'
        payload_bytes = canonical_envelope_bytes(payload)
        # Constructing the model validates the CONTENTS (role allow-list,
        # positive duration, ordered timestamps); canonical_bytes validated
        # only the shape and types.
        _authorization_from_authorized_payload(payload)
        return _encode_token(payload_bytes, self.sign_bytes(payload_bytes))


def _authorization_from_authorized_payload(payload: dict) -> ExecutionAuthorization:
    try:
        return _authorization_from_envelope(payload)
    except (ValueError, TypeError, KeyError, OverflowError, OSError) as error:
        raise AuthorizationRejected("malformed_envelope", "envelope contents are not a valid authorization") from error


class AuthorizationVerifier:
    """Verifies execution authorizations. Runs in the WORKERS.

    Verification goes through the KMS API rather than any locally held public
    key: ``kms:Verify`` is separable from ``kms:Sign``, and a process that
    could verify offline against material it holds is one refactor away from
    holding something it can sign with.

    ``audience`` is REQUIRED, not optional. A verifier that accepted any
    audience would let the revoke worker redeem a grant authorization; making
    it a constructor argument means each worker states which envelopes are
    addressed to it, and cannot forget to.
    """

    def __init__(self, *, kms_client: Any, key_id: str, audience: str = GRANT_AUDIENCE) -> None:
        if not key_id:
            raise ValueError("AuthorizationVerifier needs a key_id")
        if audience not in _AUDIENCES:
            raise ValueError(f"unknown verifier audience {audience!r}")
        self.kms_client = kms_client
        self.key_id = key_id
        self.audience = audience

    def verify(self, token: str, *, now: datetime) -> ExecutionAuthorization:
        """Return the authorization this token PROVES, or refuse.

        Order matters and is defended in the module docstring: decode, verify
        the signature against the pinned key and algorithm, re-canonicalize
        and require byte equality, construct the model, then check schema,
        audience, action and lifetime. Nothing inside the payload influences
        anything before the signature has been checked.
        """
        payload_bytes, signature = _decode_token(token)

        # SIGNATURE BEFORE CONTENT. The key and algorithm are OURS: nothing
        # read out of the payload can select either, which is the whole
        # alg-confusion defence.
        try:
            valid = self.kms_client.verify(
                KeyId=self.key_id,
                Message=payload_bytes,
                MessageType="RAW",
                Signature=signature,
                SigningAlgorithm=SIGNING_ALGORITHM,
            )["SignatureValid"]
        except Exception as error:
            # A REAL KMS raises KMSInvalidSignatureException for a bad
            # signature; moto RETURNS SignatureValid=False. Both shapes must
            # land on the same refusal, so the raise is caught here and the
            # falsy return is handled below -- neither may fall through as a
            # success.
            raise AuthorizationRejected("invalid_signature", "authorization signature was refused") from error
        if not valid:  # pragma: no cover - the moto-returns-False shape; real KMS raises and is caught above
            raise AuthorizationRejected("invalid_signature", "authorization signature does not verify")

        payload = _parse_canonical(payload_bytes)
        authorization = _authorization_from_authorized_payload(payload)

        if authorization.schema_version != SCHEMA_VERSION:
            raise AuthorizationRejected("schema_mismatch", "authorization schema version is not recognised")
        if authorization.action not in _ACTIONS:
            raise AuthorizationRejected("unknown_action", "authorization names an unrecognised action")
        if authorization.audience != self.audience:
            # NOT "unknown_audience": the envelope is well-formed and may be
            # perfectly valid for a different worker. Distinguishing the two
            # is what lets an operator tell a misrouted message from an
            # attack.
            raise AuthorizationRejected("audience_mismatch", "authorization is addressed to a different worker")

        # THE SHORT EXECUTION LIFETIME, which is NOT the grant's duration.
        # approved_duration_hours says how long the resulting GitHub access
        # lasts; issued_at/expires_at bound how long this envelope may be
        # redeemed. A dispatch delay must consume the second without touching
        # the first.
        if now >= authorization.expires_at:
            raise AuthorizationRejected("authorization_expired", "authorization execution window has closed")
        if now < authorization.issued_at:
            raise AuthorizationRejected("authorization_not_yet_valid", "authorization is not yet valid")

        return authorization


def _decode_token(token: str) -> tuple[bytes, bytes]:
    if not token:
        raise AuthorizationRejected("malformed_token", "no authorization presented")
    try:
        envelope = json.loads(base64.b64decode(token, validate=True))
        payload_bytes = base64.b64decode(envelope["payload"], validate=True)
        signature = base64.b64decode(envelope["signature"], validate=True)
    except Exception as error:
        raise AuthorizationRejected("malformed_token", "authorization envelope is unreadable") from error
    if not payload_bytes or not signature:
        raise AuthorizationRejected("malformed_token", "authorization envelope is empty")
    return payload_bytes, signature


def _parse_canonical(payload_bytes: bytes) -> dict:
    """Parse strictly, then require the bytes to BE the canonical encoding.

    ``loads_strict_json`` rejects duplicate keys and JSON's non-finite
    constants; re-encoding and comparing rejects everything else that means
    the same thing in different bytes. Both are needed: the first catches
    ambiguity a re-encode would silently resolve, the second catches
    equivalence a parser is happy with.
    """
    try:
        payload = loads_strict_json(payload_bytes.decode())
    except CanonicalizationError as error:
        raise AuthorizationRejected(error.reason, "authorization payload is not strict JSON") from error
    except UnicodeDecodeError as error:
        raise AuthorizationRejected("malformed_token", "authorization payload is not UTF-8") from error
    if not isinstance(payload, dict):
        raise AuthorizationRejected("malformed_token", "authorization payload is not a JSON object")
    try:
        recanonicalized = canonical_envelope_bytes(payload)
    except CanonicalizationError as error:
        raise AuthorizationRejected(error.reason, "authorization payload does not match the envelope schema") from error
    if recanonicalized != payload_bytes:
        raise AuthorizationRejected("not_canonical", "authorization payload is not canonically encoded")
    return payload
