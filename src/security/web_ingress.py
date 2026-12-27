"""The trusted WEB identity boundary: the only reader of a human bearer.

Design section 4 point 2 requires that "Web identity must be established by
independently validating the existing JumpCloud OIDC flow in this boundary,
including issuer, audience, signature, nonce/state and session binding as
applicable. A session/token minted by a compromised general API cannot alone
be accepted. Keep identity/session signing authority outside that API."

WHAT THIS DEFENDS AGAINST, precisely. Before this change the general API
Lambda held everything needed to *be* any human: the OAuth token table (so it
could write a session row naming anyone and then authenticate against it),
the JumpCloud client secret (so it could complete a login for anyone), and
the human bearer on every request (so it could replay a real user's
credential against any other route). Each of those alone is a full identity
forgery. "Sign the request row" does not help when the process signing it is
the process that wrote it.

The split this module implements:

* Ingress ALONE reads the ``Authorization`` header of a human request. It
  authenticates the ``mat_`` credential against the token store, then STRIPS
  the credential from everything it forwards -- header, cookies, query and
  gateway authorizer context.
* In its place it forwards a short-lived KMS-ASYMMETRICALLY-signed assertion.
  The boundary holds ``kms:Sign``; the general role holds ``kms:Verify`` and
  nothing else, so the general API can check an assertion but can never mint
  one. That is an IAM fact, not an application promise -- the same reasoning
  Task 6 applies to Slack, for the same reason.
* The general API's ``mat_`` authentication branch is DELETED, not guarded.
  There is no fallback that accepts a human bearer, so a captured bearer is
  inert against the general API even if the header somehow survives.

WHAT THE ASSERTION BINDS, and why each field is load-bearing:

``email``/``session_id``/``scopes``/``is_admin``/``first_party``/
``agent_context``
    The immutable actor identity, recovered from the authenticated token
    record. The general API takes its principal from HERE and from nowhere
    else, so it cannot promote itself.
``method`` + ``route``
    Without these, a captured ``GET /v1/grants`` assertion authorizes
    ``DELETE /v1/admin/policies``. The action is part of the identity claim.
``body_sha256``
    Without it, a genuine "alice asked for something" assertion is re-attached
    to a body asking for AdministratorAccess.
``query_sha256``
    Separate from the route on purpose. Route alone leaves ``GET /v1/grants``
    and ``GET /v1/grants?scope=all`` indistinguishable, and this API drives
    filtering and pagination entirely through the query string -- so binding
    the path but not the query would leave the actual request parameters
    unauthenticated.
``audience``
    An assertion minted for this API must not be replayable at any other
    verifier that trusts the same KMS key.
``expires_at``
    A lifetime measured in seconds. THIS, and this alone, bounds the window
    in which a captured assertion means anything.
``nonce``
    A fresh value per request, carried and signed but **NOT YET CONSUMED**.
    Nothing checks replay state, so within the TTL a captured assertion can
    be replayed for the byte-identical request. Under this task's threat
    model that gains nothing -- the only party positioned to replay it is the
    compromised general handler, replaying to itself a request it could
    already make. It is minted now so the field exists, is signed, and is
    unique when it becomes load-bearing.

    IT BECOMES LOAD-BEARING IN TASK 8, which dispatches from ingress directly
    to an authority: an approve/deny replayed there is a second decision, not
    a repeated read. Task 8 must consume it through the Task 5 evidence store
    (``ClaimStore.begin_claim`` on the action-agnostic key
    ``DECISION#<intent_id>`` before any authorization side effect, and
    ``complete_claim`` after it). It is deliberately
    NOT consumed in ``WebAssertionVerifier``: that runs inside the general
    API, which is precisely the process that must not be trusted to write
    evidence rows.

Nothing in this module logs a credential, a body, or an assertion payload.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import json
import logging
import secrets
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

logger = logging.getLogger(__name__)

#: Header carrying the minted assertion to the general handlers.
WEB_ASSERTION_HEADER = "x-cloud-access-web-assertion"

#: Who the assertion is FOR. A verifier that accepts a foreign audience lets
#: an assertion minted for one service authorize an action at another.
ASSERTION_AUDIENCE = "cloud-access-general-api"

#: Assertion lifetime. Deliberately short: unlike the Slack boundary there is
#: no retry path to keep alive here -- API Gateway's own integration timeout
#: is 29s, so a request that has not reached the handler within this window
#: has already failed at the gateway.
ASSERTION_TTL_SECONDS = 60

_ASSERTION_SCHEMA_VERSION = "web-boundary-assertion-v1"
_SIGNING_ALGORITHM = "ECDSA_SHA_256"

#: Credential families, classified at ingress and routed differently.
#:
#: API keys authenticate here as API-key identities. Configuration writes
#: stay here; ordinary requests receive a signed assertion with no bearer.
#: SCIM retains its separate provisioning authentication path.
CREDENTIAL_HUMAN = "human"
CREDENTIAL_MACHINE = "machine"
CREDENTIAL_NONE = "none"

#: Only mat_ credentials can yield a human identity. API-key assertions
#: always retain actor_type=api_key, even when config:write is present.
_HUMAN_PREFIX = "mat_"
_MACHINE_PREFIXES = ("cab_", "scim_")


class IngressError(Exception):
    """A programmer or configuration fault. Carries no ``.reason``, and must
    propagate rather than be folded into a rejection."""


class IngressRejected(IngressError):
    """A request or assertion this boundary refuses.

    ``reason`` is a STABLE MACHINE CODE, safe for logs and metrics.
    ``message`` may carry request-derived detail, so callers log ``.reason``
    and never ``str(exc)``, ``logger.exception`` or ``exc_info`` -- all three
    format ``__cause__``, which can still hold raw request material.
    """

    def __init__(self, reason: str, message: str = "") -> None:
        super().__init__(message or reason)
        self.reason = reason
        self.message = message or reason


@dataclasses.dataclass(frozen=True)
class WebIdentity:
    """An identity ingress AUTHENTICATED. Never a caller's claim."""

    email: str
    session_id: str
    client_id: str
    actor_type: str
    is_admin: bool
    first_party: bool
    agent_context: bool
    scopes: tuple[str, ...]
    #: WHICH CREDENTIAL ACTED, for the audit row's actor slot -- the key_id for
    #: an api_key, the email for a human. ``email`` answers a DIFFERENT
    #: question ("who is accountable") and stays the document's ``updated_by``;
    #: a key id is not a person. Two keys owned by one person are
    #: indistinguishable if the trail records only the owner, which is the
    #: defect ``src/api/audit_identity.py`` was extracted to fix on the general
    #: API and which the boundary must not reintroduce now that a key can
    #: author here.
    #:
    #: DEFAULTED, so every existing construction site (and every test fixture
    #: building a console identity by hand) keeps working; the fallback below
    #: resolves it to the email, which is the correct value for a human anyway.
    audit_actor: str = ""

    @classmethod
    def from_principal(cls, principal: Any) -> WebIdentity:
        """Adapt the principal the EXISTING factory already computed.

        Adapts EITHER principal factory -- ``principal_from_oauth_token_record``
        for a human session, ``principal_from_key_record`` for an
        authenticated API key. Both own the scope/admin rules for their own
        credential kind, and this is a conversion, never a second computation.

        ``principal_from_oauth_token_record`` owns the scope/admin/agent rules
        -- including the unconditional demotion of an agent-marked token to
        the base scopes with ``is_admin=False``. Recomputing any of that here
        would be a second policy to keep in step with the first, which is how
        these drift apart. The boundary calls the real factory and converts.
        """
        return cls(
            email=principal.email,
            session_id=principal.session_id,
            client_id=getattr(principal, "client_id", "") or "",
            actor_type=principal.actor_type,
            is_admin=principal.is_admin,
            first_party=principal.first_party,
            agent_context=principal.agent_context,
            scopes=tuple(sorted(principal.scopes)),
            # ``ApiPrincipal.actor`` is documented as "key_id for keys, email
            # for humans" -- the right answer for an audit row's actor slot
            # WITHOUT the caller branching. Carried across so the boundary's
            # authoring path records the same identity the general API's
            # ``audit_identity`` helper resolves, rather than a second answer.
            audit_actor=getattr(principal, "actor", "") or principal.email,
        )


@dataclasses.dataclass(frozen=True)
class WebAssertion:
    """One authenticated identity bound to exactly one request."""

    email: str
    session_id: str
    client_id: str
    actor_type: str
    is_admin: bool
    first_party: bool
    agent_context: bool
    scopes: tuple[str, ...]
    method: str
    route: str
    body_sha256: str
    query_sha256: str
    audience: str
    nonce: str
    issued_at: int
    audit_actor: str = ""


def _require(condition: bool, reason: str, message: str) -> None:
    if not condition:
        raise IngressRejected(reason, message)


def _equal(claimed: Any, actual: str) -> bool:
    """Constant-time equality over UTF-8 BYTES, never two ``str``.

    ``hmac.compare_digest`` raises TypeError on two ``str`` operands when
    either holds a non-ASCII character. The route is percent-DECODED before
    comparison, so a genuine request to a path carrying a non-ASCII parameter
    would raise rather than verify -- caught upstream and reported as a 401,
    which is fail-closed but is still a real user getting a spurious refusal.
    ``src/security/slack_ingress.py`` compares as bytes for exactly this
    reason; this mirrors it.
    """
    return hmac.compare_digest(str(claimed).encode("utf-8"), actual.encode("utf-8"))


def classify_credential(authorization: Any) -> str:
    """Which credential family this ``Authorization`` header belongs to.

    Only mat_ reaches human authentication. API keys use a separate factory
    and retain their API-key actor type in signed assertions. SCIM is not
    converted into a web assertion.
    """
    if not isinstance(authorization, str):
        return CREDENTIAL_NONE
    value = authorization.strip()
    if not value.casefold().startswith("bearer "):
        return CREDENTIAL_NONE
    credential = value.split(" ", 1)[1].strip()
    if credential.startswith(_HUMAN_PREFIX):
        return CREDENTIAL_HUMAN
    if any(credential.startswith(prefix) for prefix in _MACHINE_PREFIXES):
        return CREDENTIAL_MACHINE
    return CREDENTIAL_NONE


def bearer_credential(event: Mapping[str, Any]) -> str:
    """The raw bearer, read ONLY here and never forwarded."""
    headers = event.get("headers") or {}
    if not isinstance(headers, Mapping):
        return ""
    for key, value in headers.items():
        if isinstance(key, str) and key.casefold() == "authorization" and isinstance(value, str):
            stripped = value.strip()
            if stripped.casefold().startswith("bearer "):
                return stripped.split(" ", 1)[1].strip()
    return ""


def raw_body_bytes(event: Mapping[str, Any]) -> bytes:
    """The exact request bytes, base64-decoded when the gateway encoded them.

    No JSON round-trip and no re-encode: the digest must cover the bytes the
    handler will actually parse, and any normalisation here would make a
    genuine request fail its own binding.
    """
    body = event.get("body")
    if body is None:
        return b""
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


def request_method(event: Mapping[str, Any]) -> str:
    context = event.get("requestContext") or {}
    http = context.get("http") if isinstance(context, Mapping) else None
    if isinstance(http, Mapping) and isinstance(http.get("method"), str):
        return http["method"].upper()
    method = event.get("httpMethod")
    return method.upper() if isinstance(method, str) else ""


def normalize_route(path: str) -> str:
    """The one spelling of a path that both sides of the boundary agree on.

    PERCENT-DECODED, because Mangum decodes it. Mangum builds the ASGI
    ``scope["path"]`` by unquoting the event's ``rawPath`` (verified
    empirically: ``/v1/it%40em`` arrives as ``/v1/it@em``), so the general
    API, which sees only the ASGI scope, can never reproduce the raw
    spelling. Binding the raw form here would make every percent-encoded
    path fail its own binding -- and the natural "fix" for that is to stop
    checking the route, which is exactly the replay this field prevents.
    Deciding it in ONE function is what keeps the two sides from drifting.

    Trailing slashes are collapsed for the same reason: ``/v1/grants`` and
    ``/v1/grants/`` reach one router entry, so they must produce one binding.
    """
    from urllib.parse import unquote

    decoded = unquote(path)
    if len(decoded) > 1 and decoded.endswith("/"):
        decoded = decoded.rstrip("/") or "/"
    return decoded


def request_route(event: Mapping[str, Any]) -> str:
    path = event.get("rawPath")
    if not isinstance(path, str) or not path:
        context = event.get("requestContext") or {}
        http = context.get("http") if isinstance(context, Mapping) else None
        path = http.get("path") if isinstance(http, Mapping) else None
    if not isinstance(path, str) or not path:
        path = event.get("path") if isinstance(event.get("path"), str) else ""
    return normalize_route(path)


def request_query(event: Mapping[str, Any]) -> str:
    raw = event.get("rawQueryString")
    return raw if isinstance(raw, str) else ""


def bind_request(identity: WebIdentity, event: Mapping[str, Any], *, now: datetime) -> WebAssertion:
    """Bind an AUTHENTICATED identity to exactly one request.

    There is no actor parameter reachable from a caller's input: ``identity``
    comes from the token store, and every other field is computed from the
    request bytes.
    """
    if now.tzinfo is None:
        raise IngressError("now must be timezone-aware")
    return WebAssertion(
        email=identity.email,
        audit_actor=identity.audit_actor,
        session_id=identity.session_id,
        client_id=identity.client_id,
        actor_type=identity.actor_type,
        is_admin=identity.is_admin,
        first_party=identity.first_party,
        agent_context=identity.agent_context,
        scopes=tuple(identity.scopes),
        method=request_method(event),
        route=request_route(event),
        body_sha256=hashlib.sha256(raw_body_bytes(event)).hexdigest(),
        query_sha256=hashlib.sha256(request_query(event).encode()).hexdigest(),
        audience=ASSERTION_AUDIENCE,
        nonce=secrets.token_urlsafe(16),
        issued_at=int(now.timestamp()),
    )


def strip_credentials(event: Mapping[str, Any], *, keep_authorization: bool = False) -> dict:
    """A copy of ``event`` with every credential-bearing field removed.

    ``keep_authorization`` is for the MACHINE path only, where the general API
    still authenticates the bearer itself (see ``forward_machine_credential``).
    It defaults to False so the human path -- the one that must never leak a
    replayable credential -- gets the safe behaviour without asking.

    Returns a COPY: mutating the caller's event would make the boundary's own
    later reads depend on whether stripping had run yet.

    Cookies are DELETED rather than emptied -- an empty list still invites a
    downstream merge, and a session cookie is a usable credential.
    ``requestContext.authorizer`` goes too: it is an identity claim the
    general API must take from the assertion alone.
    """
    forwarded = dict(event)

    removed = {"cookie", "proxy-authorization", WEB_ASSERTION_HEADER}
    if not keep_authorization:
        removed.add("authorization")

    headers = event.get("headers") or {}
    if isinstance(headers, Mapping):
        forwarded["headers"] = {
            key: value for key, value in headers.items() if not (isinstance(key, str) and key.casefold() in removed)
        }
    else:
        forwarded["headers"] = {}

    forwarded.pop("cookies", None)

    context = event.get("requestContext")
    if isinstance(context, Mapping):
        forwarded["requestContext"] = {key: value for key, value in context.items() if key != "authorizer"}

    return forwarded


def forward_with_assertion(event: Mapping[str, Any], assertion_token: str) -> dict:
    """An authenticated human or API-key request: bearer stripped, assertion attached.

    Overwrite, never merge -- an inbound request may carry a header of this
    name, and honouring a caller-supplied one would let anyone on the
    internet choose the identity the general API believes in.
    """
    forwarded = strip_credentials(event)
    forwarded["headers"][WEB_ASSERTION_HEADER] = assertion_token
    return forwarded


def forward_machine_credential(event: Mapping[str, Any]) -> dict:
    """Forward the remaining provisioning/anonymous path without an assertion.

    The dispatcher authenticates API keys before this path. SCIM keeps its
    bearer for provisioning authentication. Untrusted cookies, authorizer
    context and inbound assertion headers are stripped.
    """
    return strip_credentials(event, keep_authorization=True)


def _canonical(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


class WebAssertionSigner:
    """Mints web assertions. Lives ONLY in the boundary Lambda.

    Its role holds ``kms:Sign`` on the boundary key; no general handler role
    does. That asymmetry is the entire reason an assertion is worth anything.
    """

    def __init__(self, *, kms_client: Any, key_id: str) -> None:
        self.kms_client = kms_client
        self.key_id = key_id

    def sign(self, assertion: WebAssertion, *, audience: str | None = None) -> str:
        payload = {
            "schema": _ASSERTION_SCHEMA_VERSION,
            "email": assertion.email,
            "audit_actor": assertion.audit_actor,
            "session_id": assertion.session_id,
            "client_id": assertion.client_id,
            "actor_type": assertion.actor_type,
            "is_admin": assertion.is_admin,
            "first_party": assertion.first_party,
            "agent_context": assertion.agent_context,
            "scopes": list(assertion.scopes),
            "method": assertion.method,
            "route": assertion.route,
            "body_sha256": assertion.body_sha256,
            "query_sha256": assertion.query_sha256,
            "audience": audience or assertion.audience,
            "nonce": assertion.nonce,
            "issued_at": assertion.issued_at,
            "expires_at": assertion.issued_at + ASSERTION_TTL_SECONDS,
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


class WebAssertionVerifier:
    """Verifies web assertions. Lives in the GENERAL API.

    Verification goes through the KMS API rather than any locally held key
    material: ``kms:Verify`` is separable from ``kms:Sign``, whereas anything
    this process could verify offline it could also forge.
    """

    def __init__(self, *, kms_client: Any, key_id: str) -> None:
        self.kms_client = kms_client
        self.key_id = key_id

    def verify(self, token: str, *, event: Mapping[str, Any], now: datetime) -> WebAssertion:
        if not token:
            raise IngressRejected("assertion_missing", "no assertion presented")
        try:
            envelope = json.loads(base64.b64decode(token))
            payload_bytes = base64.b64decode(envelope["payload"])
            signature = base64.b64decode(envelope["signature"])
        except Exception as error:
            raise IngressRejected("assertion_malformed", "assertion envelope is unreadable") from error

        # SIGNATURE BEFORE CONTENT. Nothing inside the payload may influence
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
        _require(
            _equal(payload.get("audience"), ASSERTION_AUDIENCE),
            "assertion_audience_mismatch",
            "assertion was not minted for this API",
        )

        # THE BINDINGS. Each one alone leaves a distinct replay open, so each
        # is checked and each has its own reason code.
        _require(
            _equal(payload.get("method"), request_method(event)),
            "assertion_method_mismatch",
            "assertion does not cover this HTTP method",
        )
        _require(
            _equal(payload.get("route"), request_route(event)),
            "assertion_route_mismatch",
            "assertion does not cover this route",
        )
        _require(
            _equal(payload.get("body_sha256"), hashlib.sha256(raw_body_bytes(event)).hexdigest()),
            "assertion_body_mismatch",
            "assertion does not cover this request body",
        )
        _require(
            _equal(payload.get("query_sha256"), hashlib.sha256(request_query(event).encode()).hexdigest()),
            "assertion_query_mismatch",
            "assertion does not cover this query string",
        )

        expires_at = payload.get("expires_at")
        _require(isinstance(expires_at, int), "assertion_malformed", "assertion carries no integer expiry")
        _require(
            now <= datetime.fromtimestamp(expires_at, tz=UTC),
            "assertion_expired",
            "assertion is past its expiry",
        )

        return WebAssertion(
            email=payload["email"],
            audit_actor=payload.get("audit_actor", payload["email"]),
            session_id=payload["session_id"],
            client_id=payload.get("client_id", ""),
            actor_type=payload["actor_type"],
            is_admin=bool(payload.get("is_admin")),
            first_party=bool(payload.get("first_party")),
            agent_context=bool(payload.get("agent_context")),
            scopes=tuple(payload.get("scopes") or ()),
            method=payload["method"],
            route=payload["route"],
            body_sha256=payload["body_sha256"],
            query_sha256=payload["query_sha256"],
            audience=payload["audience"],
            nonce=payload.get("nonce", ""),
            issued_at=int(payload.get("issued_at") or 0),
        )


#: Outcome of ``authenticate_human`` when the caller's session bucket is empty.
class RateLimited:
    """The session bucket is exhausted. Distinct from ``None`` (no identity)
    because the two produce different HTTP answers: 429 versus no principal."""

    __slots__ = ("session_id",)

    def __init__(self, session_id: str) -> None:
        self.session_id = session_id


_policy_authority_store = None


def _policy_authority():
    """The protected policy store, built once per process.

    A module-level function rather than an inline construction so tests can
    substitute a moto-backed real store at ONE seam, and so the table name is
    read from the environment in exactly one place. Cached because the
    boundary sits in the 3-second Slack ack path and rebuilding a boto3
    resource per request is measurable there.
    """
    global _policy_authority_store
    if _policy_authority_store is None:
        import os

        from src.security.policy_authority import PolicyAuthorityStore

        _policy_authority_store = PolicyAuthorityStore(
            table_name=os.environ["POLICY_AUTHORITY_TABLE"],
            region_name=os.environ.get("AWS_REGION", "us-east-1"),
        )
    return _policy_authority_store


def authenticate_human(credential: str) -> WebIdentity | RateLimited | None:
    """Authenticate a ``mat_`` access token and return the identity it names.

    THIS IS THE RELOCATED BRANCH. It used to live in ``src/api/auth.py``,
    inside the general API, which is precisely the process that must not hold
    it: a component that can read the token table can write a session row
    naming anyone and then authenticate against it. Same logic, same store,
    same rate-limit bucket -- moved into the only process trusted with them.

    Fails CLOSED on a store fault: a storage error during token lookup is an
    authentication failure, not a licence to skip it.

    Fails OPEN on a rate-limiter fault, deliberately and unlike the store: a
    real credential has already been verified at that point, so a DynamoDB
    blip must not 429 every request. The limiter's own default-deny already
    fails closed for the cases that matter (unknown key, corrupt bucket row).

    Never logs the credential -- only the exception class, or nothing.
    """
    from src.api.oauth.rate_limit import (
        SESSION_CAPACITY,
        SESSION_REFILL_PER_SECOND,
        consume_oauth_token,
        session_bucket_key,
    )
    from src.api.oauth.store import authenticate_access_token
    from src.api.principal import principal_from_oauth_token_record

    try:
        record = authenticate_access_token(credential)
    except Exception as error:
        logger.warning("oauth token authentication error (exception_class=%s)", type(error).__name__)
        return None
    if record is None:
        logger.warning("oauth token authentication failed")  # no credential material
        return None

    # PROTECTED storage, never src.core.config.get_admin_emails (Task 8).
    #
    # This function runs INSIDE the trusted boundary, so whatever it consults
    # to decide administrator status IS an authorization input. The core
    # reader takes ``admin_emails`` from the public CloudAccess-Config table,
    # which the general API can write -- so a compromised API wrote its own
    # address there and the boundary itself minted ``is_admin=True``. Nothing
    # was forged; the authority was simply told the wrong thing by a writable
    # table. That is exactly the bypass design section 4 point 4 names.
    #
    # Fails CLOSED, unlike the core reader's ``[]`` default. Returning an
    # empty list here would silently demote every real administrator on a
    # storage blip, and the caller could not tell that from "nobody is an
    # admin". A boundary that cannot tell must refuse.
    try:
        admin_emails = _policy_authority().admin_emails()
    except Exception as error:  # noqa: BLE001 -- fail closed on ANY fault; see below
        logger.warning(
            "protected admin list unavailable; refusing to authenticate (exception_class=%s)",
            type(error).__name__,
        )
        return None

    # The REAL factory, not a reimplementation: it owns the scope/admin rules
    # and the unconditional demotion of an agent-marked token. Only the SOURCE
    # of the allowlist changed, so those rules cannot drift from this move.
    principal = principal_from_oauth_token_record(record, admin_emails=admin_emails)

    # Keyed by SESSION, not token id: rotating a refresh token issues a new
    # token id every 12h, so a token-keyed bucket would reset on every
    # rotation and limit nothing.
    try:
        allowed = consume_oauth_token(
            session_bucket_key(principal.session_id),
            capacity=SESSION_CAPACITY,
            refill_per_second=SESSION_REFILL_PER_SECOND,
        )
    except Exception:
        logger.warning("oauth rate limit check failed")
        allowed = True
    if not allowed:
        return RateLimited(principal.session_id)

    return WebIdentity.from_principal(principal)


def is_api_key_credential(credential: str) -> bool:
    """Whether this bearer is an API key (``cab_``) as opposed to a SCIM token.

    ``classify_credential`` collapses both machine families into
    ``CREDENTIAL_MACHINE`` because they are forwarded identically. The
    authoring branch needs to tell them apart: an API key can be authorized to
    author platform configuration (on ``config:write``), a SCIM directory token
    never can -- it speaks for an IdP, not for an administrator.
    """
    return isinstance(credential, str) and credential.startswith("cab_")


def authenticate_api_key(credential: str) -> WebIdentity | None:
    """Authenticate against protected issuance; legacy keys cannot author policy.

    Every API-key request passes here before any general handler receives it.
    The reusable bearer is replaced by a request-bound, key-typed assertion.
    """
    from src.security.api_key_authority import authenticate as authenticate_key
    from src.api.principal import principal_from_key_record

    try:
        record = authenticate_key(credential)
    except Exception as error:  # noqa: BLE001 -- fail closed on ANY fault
        logger.warning("api key authentication error (exception_class=%s)", type(error).__name__)
        return None
    if record is None:
        logger.warning("api key authentication failed")  # no credential material
        return None

    # The REAL factory, so the scope and admin rules cannot drift from the
    # general API's own reading of the same record.
    return WebIdentity.from_principal(principal_from_key_record(record))
