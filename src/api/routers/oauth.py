"""The OAuth 2.1 authorization-server endpoints, served by this API Lambda.

All four routes here are UNAUTHENTICATED in the API-key/JWT sense -- they are
how a caller obtains a credential in the first place. Each carries its own
protection instead: a rate limit on /oauth/register and /oauth/token, a
registered-client + exact-redirect + PKCE check on /oauth/authorize, and
state/nonce binding plus full ID-token verification on /oauth/callback.

**Error shape.** These routes answer with the OAUTH error envelope
(``{"error": ..., "error_description": ...}``, RFC 6749 section 5.2), NOT the
platform's ``{code, message, request_id}``. That is a deliberate divergence:
an OAuth client parses ``error`` and branches on it, and an MCP client that
cannot parse our rejection cannot recover from it. The /v1 envelope stays
exactly as it is everywhere else.

**Nothing here logs a secret.** Not the client's PKCE verifier, not our
authorization code, not the JumpCloud client secret, not an issued token.
flow_id / client_id / token_id / domain events only.
"""

from __future__ import annotations

import logging
import secrets
from datetime import datetime
from urllib.parse import urlencode, urlsplit

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, RedirectResponse

from src.api.oauth.config import (
    canonical_resource_uri,
    get_api_base_url,
    get_broker_config,
    get_broker_public_config,
    resource_indicator_is_acceptable,
)
from src.api.oauth.jumpcloud import exchange_code, verify_id_token
from src.api.oauth.rate_limit import (
    AUTHORIZE_CAPACITY,
    AUTHORIZE_REFILL_PER_SECOND,
    REGISTER_CAPACITY,
    REGISTER_REFILL_PER_SECOND,
    TOKEN_CAPACITY,
    TOKEN_REFILL_PER_SECOND,
    authorize_bucket_key,
    client_bucket_key,
    consume_oauth_token,
    ip_bucket_key,
)
from src.api.oauth.store import (
    attach_identity_to_flow,
    authenticate_access_token,
    authenticate_refresh_token,
    consume_flow_code,
    create_flow,
    family_ceiling,
    find_revoked_refresh_record,
    find_revoked_refresh_session,
    get_client,
    get_flow,
    issue_token_pair,
    new_session_id,
    revoke_session,
    revoke_token,
    save_client,
    touch_client,
)
from src.api.oauth.tokens import S256_CHALLENGE_RE, verify_pkce_s256
from src.api.oauth.validation import redirect_uri_matches, validate_redirect_uris

logger = logging.getLogger(__name__)

router = APIRouter(tags=["oauth"])

DEFAULT_CLIENT_NAME = "MCP client"


def _oauth_error(error: str, description: str, status: int) -> JSONResponse:
    """RFC 6749 section 5.2 error envelope."""
    return JSONResponse(status_code=status, content={"error": error, "error_description": description})


def _source_ip(request: Request) -> str:
    """The caller's address, preferring API Gateway's own view of it.

    ``request.client.host`` behind API Gateway + Mangum is the gateway, not the
    caller, so X-Forwarded-For is used when present. API Gateway APPENDS the
    true peer as the LAST hop of that header -- every earlier hop is supplied
    by the client itself and can be forged to whatever a caller likes. Taking
    the last hop is therefore the one this deployment can trust; a caller can
    still prepend arbitrary junk before it, which changes nothing but their
    own rate-limit bucket key. That is why this value is used ONLY as a rate
    limit key and never for anything access-relevant: the worst a spoofer
    achieves is spreading their own registration attempts across buckets,
    which is bounded by the same table TTL and buys no access to anything.
    """
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        last = forwarded.split(",")[-1].strip()
        if last:
            return last
    client = request.client
    return client.host if client is not None else "unknown"


@router.post("/oauth/register", status_code=201, include_in_schema=False)
async def register_client(request: Request):
    """RFC 7591 Dynamic Client Registration. Unauthenticated by spec.

    A registered client holds NO privilege: it cannot read anything, and a
    token still requires a real JumpCloud login by a real human (spec section
    6). The row is rate-limited by source IP, capped in redirect-URI count, and
    TTLs out after 90 days.
    """
    bucket = ip_bucket_key(_source_ip(request))
    try:
        allowed = consume_oauth_token(
            bucket,
            capacity=REGISTER_CAPACITY,
            refill_per_second=REGISTER_REFILL_PER_SECOND,
        )
    except Exception as error:
        # FAIL CLOSED here, unlike the authenticated /v1 path (see
        # src/api/auth.py::authenticate_request, which fails OPEN on a limiter
        # fault because the caller had already presented a real credential).
        # This endpoint is anonymous and WRITES a row -- an unlimited anonymous
        # writer is exactly what the limiter exists to prevent, so a broken
        # limiter means no registrations, not unlimited ones.
        logger.warning(
            "oauth register rate limit failed (exception_class=%s)",
            type(error).__name__,
        )
        allowed = False
    if not allowed:
        return _oauth_error("temporarily_unavailable", "Too many registration attempts", 429)

    try:
        payload = await request.json()
    except Exception:
        return _oauth_error("invalid_client_metadata", "Body must be JSON", 400)
    if not isinstance(payload, dict):
        return _oauth_error("invalid_client_metadata", "Body must be a JSON object", 400)

    # We issue no client secrets at all. A client that asks for a
    # secret-bearing auth method is told so plainly rather than silently given
    # a public registration it would then fail to use.
    auth_method = payload.get("token_endpoint_auth_method")
    if auth_method is not None and auth_method != "none":
        return _oauth_error(
            "invalid_client_metadata",
            "Only public clients are supported (token_endpoint_auth_method=none)",
            400,
        )

    try:
        redirect_uris = validate_redirect_uris(payload.get("redirect_uris"))
    except ValueError as error:
        return _oauth_error("invalid_redirect_uri", str(error), 400)

    client_name = payload.get("client_name")
    if not isinstance(client_name, str) or not client_name.strip():
        # RFC 7591 makes client_name OPTIONAL. Rejecting its absence would lock
        # out a spec-compliant client for no security benefit.
        client_name = DEFAULT_CLIENT_NAME

    record = save_client(redirect_uris=redirect_uris, client_name=client_name.strip()[:128])
    return JSONResponse(
        status_code=201,
        content={
            "client_id": record["client_id"],
            "client_name": record["client_name"],
            "redirect_uris": record["redirect_uris"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            # RFC 7591: 0 means the id does not expire on its own. Our row does
            # TTL after 90 days of disuse, but each authorize refreshes it, so
            # an actively used client never expires -- advertising a hard expiry
            # would make clients re-register needlessly.
            "client_id_issued_at": int(datetime.fromisoformat(record["created_at"]).timestamp()),
            "client_secret_expires_at": 0,
        },
    )


JUMPCLOUD_SCOPE = "openid email profile"

#: Bytes of entropy behind our JumpCloud-leg `state` and `nonce`. Both are
#: server-generated and bound to the flow row; the client never influences
#: either. 32 bytes is the same budget every other secret on this platform uses.
_STATE_BYTES = 32


@router.get("/oauth/authorize", include_in_schema=False)
async def authorize(request: Request):
    """Begin a login. Validates the client leg, opens a flow, and 302s the
    browser to JumpCloud.

    **Every rejection below answers our own error document rather than
    redirecting.** RFC 6749 4.1.2.1 permits redirecting an error to the client
    ONLY once the client id and redirect_uri have been verified -- and by
    construction every failure here is a failure to verify exactly those, so
    redirecting would mean sending a browser to an unvalidated URL. That is the
    open-redirect bug this endpoint exists to prevent (spec section 6).

    The PKCE pair validated here is ours-with-the-MCP-client. The JumpCloud leg
    is a separate exchange with its own confidential-client secret, sent
    server-side from /oauth/callback and never on a URL a browser follows.
    """
    bucket = authorize_bucket_key(_source_ip(request))
    try:
        allowed = consume_oauth_token(
            bucket,
            capacity=AUTHORIZE_CAPACITY,
            refill_per_second=AUTHORIZE_REFILL_PER_SECOND,
        )
    except Exception as error:
        # FAIL CLOSED, mirroring /oauth/register: both endpoints are anonymous
        # and authorize writes a row per request.
        logger.warning(
            "oauth authorize/callback rate limit failed (exception_class=%s)",
            type(error).__name__,
        )
        allowed = False
    if not allowed:
        return _oauth_error("temporarily_unavailable", "Too many attempts", 429)

    params = request.query_params

    if params.get("response_type") != "code":
        return _oauth_error("unsupported_response_type", "Only response_type=code is supported", 400)

    client_id = params.get("client_id")
    if not client_id:
        return _oauth_error("invalid_client", "client_id is required", 400)
    client = get_client(client_id)
    if client is None:
        logger.warning("oauth authorize for unknown client_id=%s", client_id)
        return _oauth_error("invalid_client", "Unknown client_id", 400)

    redirect_uri = params.get("redirect_uri")
    if not redirect_uri or not any(
        redirect_uri_matches(registered, redirect_uri) for registered in client.get("redirect_uris") or []
    ):
        logger.warning("oauth authorize redirect_uri mismatch client_id=%s", client_id)
        return _oauth_error("invalid_request", "redirect_uri does not match a registered value", 400)

    # PKCE S256, mandatory (spec section 6). `plain` and absent are both
    # rejected, and the method must be stated explicitly -- defaulting a
    # missing method to S256 would silently accept a client that sent a plain
    # challenge and leave it failing at /oauth/token for no visible reason.
    if params.get("code_challenge_method") != "S256":
        return _oauth_error("invalid_request", "code_challenge_method must be S256", 400)
    code_challenge = params.get("code_challenge") or ""
    if not S256_CHALLENGE_RE.match(code_challenge):
        return _oauth_error("invalid_request", "code_challenge must be a base64url S256 digest", 400)

    # RFC 8707 resource indicator, required by the MCP authorization spec
    # (2025-11-25). OPTIONAL on the wire here: clients predating the parameter
    # must keep working, so absent passes and is recorded as the canonical URI
    # rather than as "any resource". Present-but-foreign is the case this
    # exists to stop -- a token minted for THIS server being obtained under
    # the pretence of being for another one -- and RFC 8707 section 2 names
    # `invalid_target` as its error. Checked BEFORE the flow row is written so
    # a rejected request leaves no state behind.
    presented_resource = params.get("resource")
    if not resource_indicator_is_acceptable(presented_resource):
        logger.warning("oauth authorize with a foreign resource indicator client_id=%s", client_id)
        return _oauth_error("invalid_target", "resource is not a resource served by this server", 400)
    accepted_resource = presented_resource or canonical_resource_uri()

    # PUBLIC config only -- authorize never needs the client secret, and
    # get_broker_config() would pay an uncached SSM get_parameter per login.
    broker = get_broker_public_config()
    jumpcloud_state = secrets.token_urlsafe(_STATE_BYTES)
    if broker.get("console_revision"):
        jumpcloud_state += "." + broker["console_revision"]
    jumpcloud_nonce = secrets.token_urlsafe(_STATE_BYTES)

    flow = create_flow(
        # The flow id IS the JumpCloud-leg state, so /oauth/callback -- which
        # receives only `state` -- resolves the flow with one keyed GetItem.
        flow_id=jumpcloud_state,
        client_id=client_id,
        redirect_uri=redirect_uri,
        code_challenge=code_challenge,
        # The CLIENT's state is stored and echoed back verbatim at the end of
        # the flow. It is never forwarded to JumpCloud: our JumpCloud-leg state
        # is what we later trust to identify the flow, so a client must not be
        # able to choose it.
        client_state=params.get("state"),
        jumpcloud_state=jumpcloud_state,
        jumpcloud_nonce=jumpcloud_nonce,
        # Task 7 re-checks the TOKEN request's `resource` against this, so the
        # two legs of one flow cannot name different resources.
        resource=accepted_resource,
    )
    # An actively used DCR client never expires under its owner (spec section
    # 4). A FIRST-PARTY client is skipped: its row is terraform-managed
    # (`aws_dynamodb_table_item.spa_console_client`) and carries no TTL by
    # design, so stamping one on at every console login would both put that
    # resource into perpetual drift and set an expiry on the one client row
    # that must never expire.
    if not client.get("first_party"):
        touch_client(client_id)

    # flow_id IS the JumpCloud-leg `state` (see create_flow above) -- logging it
    # in full while the flow is still live and unconsumed would hand a reader
    # of this log line exactly the anti-CSRF value an attacker needs to pair
    # with their own JumpCloud `code` at /oauth/callback. Truncated to 8 chars,
    # which is enough to correlate this line with the row in DynamoDB but not
    # enough to reconstruct the other 32+ bytes of entropy.
    logger.info("oauth authorize -> jumpcloud flow_id_prefix=%s client_id=%s", flow["flow_id"][:8], client_id)
    query = urlencode(
        {
            "response_type": "code",
            "client_id": broker["client_id"],
            "redirect_uri": f"{get_api_base_url()}/oauth/callback",
            "scope": JUMPCLOUD_SCOPE,
            "state": jumpcloud_state,
            "nonce": jumpcloud_nonce,
        }
    )
    return RedirectResponse(f"{broker['authorization_endpoint']}?{query}", status_code=302)


@router.get("/oauth/callback", include_in_schema=False)
async def callback(request: Request):
    """JumpCloud redirects the browser here after the user authenticates.

    **Nothing here redirects until the flow row is found.** The flow row is the
    only trustworthy source of a redirect_uri -- it holds the value we already
    validated at /oauth/authorize against the client's registration. A forged
    or unknown ``state`` therefore ends in our own error page, never in a
    redirect to anywhere.
    """
    bucket = authorize_bucket_key(_source_ip(request))
    try:
        allowed = consume_oauth_token(
            bucket,
            capacity=AUTHORIZE_CAPACITY,
            refill_per_second=AUTHORIZE_REFILL_PER_SECOND,
        )
    except Exception as error:
        # FAIL CLOSED, mirroring /oauth/register: both endpoints are anonymous
        # and authorize writes a row per request.
        logger.warning(
            "oauth authorize/callback rate limit failed (exception_class=%s)",
            type(error).__name__,
        )
        allowed = False
    if not allowed:
        return _oauth_error("temporarily_unavailable", "Too many attempts", 429)

    params = request.query_params

    # JumpCloud reports a cancelled or refused login this way. It is not ours
    # to forward onward: at this point we may not even have a validated flow.
    error = params.get("error")
    if error:
        logger.info("jumpcloud returned an error on callback (error=%s)", error)
        return _oauth_error(error[:64], params.get("error_description", "Login failed")[:256], 400)

    state = params.get("state")
    code = params.get("code")
    if not state or not code:
        return _oauth_error("invalid_request", "state and code are required", 400)

    # The flow_id IS the JumpCloud-leg state (see /oauth/authorize) -- 32 bytes
    # of secrets entropy, so this lookup is both the state check and a single
    # keyed GetItem with no index.
    from src.security.identity_console import TEST_PREFIX, finish_test

    if state.startswith(TEST_PREFIX):
        from fastapi.responses import PlainTextResponse

        try:
            verified = finish_test(state, code)
        except Exception:
            verified = False
        return PlainTextResponse(
            "Sign-in verified. Return to Identity and refresh to review activation." if verified else
            "Verification failed. Return to Identity and test again with the same administrator account.",
            status_code=200 if verified else 400, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
        )

    flow = get_flow(state)
    if flow is None:
        logger.warning("oauth callback with an unrecognized state")
        return _oauth_error("invalid_request", "Unrecognized or expired login", 400)

    # A flow that already carries a code has already completed. Re-running the
    # callback would mint a SECOND authorization code for one login.
    if flow.get("code_hash"):
        logger.warning("oauth callback replay flow_id=%s", flow["flow_id"])
        return _oauth_error("invalid_request", "This login has already completed", 400)

    broker = get_broker_config()
    # Never send an in-flight authorization code to a replacement provider.
    if state.partition(".")[2] != broker.get("console_revision", ""):
        return _oauth_error("invalid_request", "Sign-in settings changed. Please restart login.", 400)
    exchanged = exchange_code(code, broker=broker, redirect_uri=f"{get_api_base_url()}/oauth/callback")
    if not exchanged:
        return _oauth_error("invalid_request", "Login could not be completed", 400)

    id_token = exchanged.get("id_token")
    if not id_token:
        logger.warning("jumpcloud token response carried no id_token")
        return _oauth_error("invalid_request", "Login could not be completed", 400)

    email = verify_id_token(id_token, broker=broker, nonce=flow.get("jumpcloud_nonce"))
    if not email:
        return _oauth_error("access_denied", "Login could not be verified", 400)

    our_code = attach_identity_to_flow(flow["flow_id"], email=email)
    if not our_code:
        logger.warning("oauth flow vanished before code issue flow_id=%s", flow["flow_id"])
        return _oauth_error("invalid_request", "Login expired, please retry", 400)

    logger.info("oauth login verified flow_id=%s", flow["flow_id"])
    query = {"code": our_code}
    # RFC 6749: echo the client's state only if it sent one.
    if flow.get("client_state"):
        query["state"] = flow["client_state"]
    separator = "&" if urlsplit(flow["redirect_uri"]).query else "?"
    return RedirectResponse(f"{flow['redirect_uri']}{separator}{urlencode(query)}", status_code=302)


#: RFC 6749 5.1: a token response MUST NOT be cached anywhere.
_NO_STORE_HEADERS = {"Cache-Control": "no-store", "Pragma": "no-cache"}


def _token_response(pair: dict) -> JSONResponse:
    return JSONResponse(
        status_code=200,
        headers=_NO_STORE_HEADERS,
        content={
            "access_token": pair["access_token"],
            "refresh_token": pair["refresh_token"],
            "token_type": "Bearer",
            "expires_in": pair["expires_in"],
        },
    )


@router.post("/oauth/token", include_in_schema=False)
async def token(request: Request):
    """Exchange an authorization code, or rotate a refresh token.

    Both grants are rate limited per ``client_id`` and both answer the RFC 6749
    error envelope. Every rejection is the SAME ``invalid_grant`` regardless of
    which check failed -- distinguishing "wrong PKCE verifier" from "expired
    code" to a caller is an enumeration oracle, exactly as
    ``src/api/auth.py``'s single opaque 401 already reasons.
    """
    form = await request.form()
    grant_type = form.get("grant_type")
    client_id = form.get("client_id")

    if not client_id:
        return _oauth_error("invalid_client", "client_id is required", 400)

    # Client existence is validated BEFORE the rate bucket is consumed. The
    # bucket key is namespaced (client_bucket_key) so it can never collide
    # with a real client row's key, but it still upserts into the SAME
    # DynamoDB table that stores real registered clients (see rate_limit.py's
    # module docstring) -- an unauthenticated caller must not be able to write
    # arbitrary bucket rows there merely by naming an unknown client_id. Only
    # a client we actually issued gets a bucket touched at all.
    client = get_client(client_id)
    if client is None:
        logger.warning("oauth token for unknown client_id=%s", client_id)
        return _oauth_error("invalid_client", "Unknown client_id", 400)

    try:
        allowed = consume_oauth_token(
            client_bucket_key(client_id),
            capacity=TOKEN_CAPACITY,
            refill_per_second=TOKEN_REFILL_PER_SECOND,
        )
    except Exception as error:
        # FAIL CLOSED, same reasoning as /oauth/register: this endpoint mints
        # credentials for an unauthenticated caller, so a broken limiter means
        # no tokens, never unlimited ones.
        logger.warning("oauth token rate limit failed (exception_class=%s)", type(error).__name__)
        allowed = False
    if not allowed:
        return _oauth_error("temporarily_unavailable", "Too many token requests", 429)

    # RFC 8707 resource indicator (MCP authorization spec 2025-11-25). Checked
    # once here, for BOTH grants, and BEFORE either grant handler runs -- so a
    # wrong-target request never burns the caller's single-use authorization
    # code or rotates away their live refresh token. OPTIONAL on the wire:
    # absent passes, for clients predating the parameter.
    if not resource_indicator_is_acceptable(form.get("resource")):
        logger.warning("oauth token with a foreign resource indicator client_id=%s", client_id)
        return _oauth_error("invalid_target", "resource is not a resource served by this server", 400)

    if grant_type == "authorization_code":
        return _authorization_code_grant(form, client_id, client)
    if grant_type == "refresh_token":
        return _refresh_token_grant(form, client_id)
    return _oauth_error(
        "unsupported_grant_type",
        "Only authorization_code and refresh_token are supported",
        400,
    )


def _split_code(wire) -> tuple[str, str] | None:
    """``<flow_id>.<code>`` -> ``(flow_id, code)``, or ``None``.

    RFC 6749's token request carries only ``code``, and no real client would
    send a non-standard ``flow_id`` field -- so the flow id rides inside the
    code itself. That is what keeps redemption a single keyed GetItem against a
    table with no index. It leaks nothing: a flow id is a correlation id, and
    the secret half is still 256 bits of entropy verified against a stored
    digest.

    ``rpartition`` splits on the LAST dot. Both halves come from
    ``secrets.token_urlsafe``, whose alphabet contains no '.', so exactly one
    dot exists today -- rpartition is used anyway so a future format change
    cannot silently truncate the secret half.
    """
    if not isinstance(wire, str) or "." not in wire:
        return None
    flow_id, _, code = wire.rpartition(".")
    return (flow_id, code) if flow_id and code else None


def _authorization_code_grant(form, client_id: str, client: dict | None):
    """Redeem our single-use authorization code for a token pair.

    ``client`` is the row ``token()`` already fetched (and validated
    non-``None``) before dispatching here -- passed through rather than
    re-fetched with a second ``get_client`` call for a value already in hand.
    """
    verifier = form.get("code_verifier")
    redirect_uri = form.get("redirect_uri")
    split = _split_code(form.get("code"))
    if split is None or not verifier or not redirect_uri:
        return _oauth_error("invalid_grant", "Invalid or expired authorization code", 400)
    flow_id, code = split

    # Single-use claim happens INSIDE consume_flow_code (a conditional update).
    # A second redemption of the same code returns None here.
    flow = consume_flow_code(flow_id, code)
    if flow is None:
        logger.warning("oauth token: code redemption failed flow_id=%s", flow_id)
        return _oauth_error("invalid_grant", "Invalid or expired authorization code", 400)

    # The flow's state is spent from here on, so the full flow_id -- a
    # correlation id, not a secret -- is safe to log without truncation
    # (unlike the pre-consumption logging in create_flow/attach_identity_to_flow).
    logger.info("oauth code redeemed flow_id=%s", flow_id)

    # Binding checks. The code was issued FOR this client, FOR this redirect_uri
    # -- a code stolen from one client must not be redeemable by another.
    if flow.get("client_id") != client_id:
        logger.warning("oauth token: client mismatch flow_id=%s", flow_id)
        return _oauth_error("invalid_grant", "Invalid or expired authorization code", 400)
    if flow.get("redirect_uri") != redirect_uri:
        logger.warning("oauth token: redirect_uri mismatch flow_id=%s", flow_id)
        return _oauth_error("invalid_grant", "Invalid or expired authorization code", 400)
    if not verify_pkce_s256(verifier, flow.get("code_challenge")):
        logger.warning("oauth token: pkce verification failed flow_id=%s", flow_id)
        return _oauth_error("invalid_grant", "Invalid or expired authorization code", 400)

    # The two legs of one flow must name the SAME resource. The blanket check
    # in token() above already proved this request's `resource` is one we
    # serve; this proves it is the one THIS flow was authorized for, which is
    # a different question -- and the only reason the value is on the row.
    presented_resource = form.get("resource")
    if presented_resource and presented_resource.rstrip("/") != (flow.get("resource") or "").rstrip("/"):
        logger.warning("oauth token: resource disagrees with the flow flow_id=%s", flow_id)
        return _oauth_error("invalid_target", "resource does not match the authorization request", 400)

    email = flow.get("email")
    if not email:
        # A code redeemed before /oauth/callback verified anyone. Should be
        # unreachable (the code only exists after verification), but a token
        # with no identity behind it is the one outcome that must never happen.
        logger.error("oauth token: flow has no verified email flow_id=%s", flow_id)
        return _oauth_error("invalid_grant", "Invalid or expired authorization code", 400)

    session_id = new_session_id()
    # The flag comes from the CLIENT ROW, never from the request: a client is
    # first-party because terraform seeded it as one, and /oauth/register
    # cannot write the field at all (store.save_client has no such key).
    #
    # agent_context is left as issue_token_pair's default (None): this is an
    # INITIAL issuance (not a rotation), so it derives from
    # client_id in _agent_client_ids() at THIS moment -- the same "no field a
    # DCR registration can set" property first_party already has, but sourced
    # from an env allowlist rather than a terraform-seeded client row (see
    # store._agent_client_ids's docstring).
    pair = issue_token_pair(
        email=email,
        client_id=client_id,
        session_id=session_id,
        family_expires_at=family_ceiling(),
        first_party=bool((client or {}).get("first_party")),
    )
    logger.info("oauth tokens issued session_id=%s client_id=%s", session_id, client_id)
    return _token_response(pair)


def _refresh_token_grant(form, client_id: str):
    """Rotate a refresh token: new pair out, old refresh token revoked."""
    presented = form.get("refresh_token")
    if not presented:
        return _oauth_error("invalid_request", "refresh_token is required", 400)

    record = authenticate_refresh_token(presented)
    if record is None:
        # THEFT RESPONSE (OAuth 2.1). If the presented value is a token we
        # genuinely issued and have since revoked, it is being replayed --
        # either by the legitimate client racing itself or by a thief, and we
        # cannot tell which. Both lose the family; the human logs in again.
        # find_revoked_refresh_session verifies the SECRET before returning a
        # session, so a guessed id cannot be used to kill someone's session.
        stolen_session = find_revoked_refresh_session(presented)
        if stolen_session:
            revoked = revoke_session(stolen_session)
            logger.warning(
                "oauth refresh token reuse -- session family revoked session_id=%s count=%d",
                stolen_session,
                revoked,
            )
        return _oauth_error("invalid_grant", "Invalid or expired refresh token", 400)

    if record.get("client_id") != client_id:
        logger.warning("oauth refresh: client mismatch token_id=%s", record["token_id"])
        return _oauth_error("invalid_grant", "Invalid or expired refresh token", 400)

    # Rotation: revoke BEFORE issuing, so a crash between the two leaves the
    # client with no usable refresh token (it re-logs in) rather than two live
    # ones (which would make the reuse detector fire on a legitimate client).
    # revoke_token is a CONDITIONAL update and returns False for the loser of
    # two interleaved refreshes of the same token -- gate on it. Without this,
    # the loser would still mint a second live token pair from a token it did
    # NOT successfully revoke (two live pairs from one refresh token), and the
    # loser's still-held token would trigger spurious family revocation on its
    # next use.
    if not revoke_token(record["token_id"]):
        return _oauth_error("invalid_grant", "Invalid or expired refresh token", 400)

    pair = issue_token_pair(
        email=record["email"],
        client_id=client_id,
        session_id=record["session_id"],
        # The family ceiling is INHERITED, never recomputed: the old refresh
        # token's own expiry IS the ceiling, so rotating cannot extend the
        # 30-day re-login deadline into a sliding window (spec section 2).
        family_expires_at=int(record["expires_at"]),
        # Carried forward from the rotating token's own row rather than re-read
        # from the client: the row is the record of what this session was
        # granted, and a client row edited mid-session must not silently
        # upgrade or downgrade a live session's powers.
        first_party=bool(record.get("first_party")),
        agent_context=bool(record.get("agent_context")),
    )
    logger.info("oauth tokens rotated session_id=%s", record["session_id"])
    return _token_response(pair)


def _resolve_revocable(presented: str) -> dict | None:
    """The live token record behind a presented value, either kind, or None.

    Accepts EITHER kind. An access token is accepted because a second browser
    tab may have rotated the refresh token away between this tab's last
    refresh and the user clicking "sign out" -- refusing the access token
    would leave that user unable to end their own session.
    """
    return authenticate_refresh_token(presented) or authenticate_access_token(presented)


@router.post("/oauth/revoke", include_in_schema=False)
async def revoke(request: Request):
    """RFC 7009 token revocation. The SPA's logout.

    **Answers 200 for an unknown, malformed or already-revoked token** (RFC
    7009 section 2.2). Distinguishing those outcomes to an unauthenticated
    caller is a token oracle -- exactly the reasoning behind /oauth/token's
    single opaque ``invalid_grant``. Only a structurally invalid REQUEST (no
    token field, unknown client_id) and a rate-limit rejection get a non-200.

    **Family semantics, deliberately wider than RFC 7009's minimum.** The RFC
    says revoking a refresh token SHOULD revoke derived access tokens; this
    revokes the entire ``session_id`` family. The only caller is the console's
    sign-out button, where "log me out" must not mean "your access token keeps
    working for another twelve hours". The JumpCloud SSO session is NOT ended
    -- that is upstream and not ours to close; the next sign-in is a fast
    passwordless bounce, which is normal SSO behavior.

    **Client binding applies to BOTH branches below**, the live-token branch
    and the replayed-(already-revoked)-token branch: a token, live or
    replayed, may only end the session of the client it was issued to. Without
    that check on the replay branch, a holder of one client's rotated-away
    refresh token could kill that client's still-live session merely by
    presenting it under a different registered ``client_id`` -- turning a
    token that is no longer even valid into a session-kill primitive against a
    session it was never issued for.
    """
    form = await request.form()
    presented = form.get("token")
    client_id = form.get("client_id")

    if not client_id:
        return _oauth_error("invalid_client", "client_id is required", 400)

    # Client existence FIRST, before the bucket is consumed -- identical
    # reasoning to /oauth/token: the bucket key is namespaced but still
    # upserts into the SAME table that holds real registered clients, so only
    # a client we actually issued gets a bucket touched.
    if get_client(client_id) is None:
        logger.warning("oauth revoke for unknown client_id=%s", client_id)
        return _oauth_error("invalid_client", "Unknown client_id", 400)

    try:
        allowed = consume_oauth_token(
            client_bucket_key(client_id),
            capacity=TOKEN_CAPACITY,
            refill_per_second=TOKEN_REFILL_PER_SECOND,
        )
    except Exception as error:
        # FAIL CLOSED, same as /oauth/token and /oauth/register: this endpoint
        # is unauthenticated and MUTATES state, so a broken limiter means no
        # revocations, never unlimited ones. A user who cannot log out at this
        # instant still has a 12h access token ceiling and a working retry.
        logger.warning("oauth revoke rate limit failed (exception_class=%s)", type(error).__name__)
        allowed = False
    if not allowed:
        return _oauth_error("temporarily_unavailable", "Too many revocation requests", 429)

    if not presented or not isinstance(presented, str):
        return _oauth_error("invalid_request", "token is required", 400)

    # Resolved ONCE and reused for both the binding check and the revocation --
    # re-resolving inside a helper would cost a second keyed GetItem per
    # sign-out for a value already in hand.
    record = _resolve_revocable(presented)
    ok = JSONResponse(status_code=200, headers=_NO_STORE_HEADERS, content={})

    if record is not None:
        # The token must belong to the client presenting it. Without this, any
        # party who registers a client via DCR could end an arbitrary logged-in
        # user's session given only their token -- and a leaked token is
        # exactly the situation where we must not ALSO hand the holder a
        # session-kill primitive against a different client's session.
        if record.get("client_id") != client_id:
            logger.warning("oauth revoke: client mismatch token_id=%s", record["token_id"])
            return ok
        revoked = revoke_session(record.get("session_id"))
        logger.info("oauth revoke client_id=%s revoked=%d", client_id, revoked)
        return ok

    # Not a live token. It may still be a REVOKED refresh token being replayed
    # -- the theft detector's narrowness is what makes reaching it from an
    # unauthenticated endpoint safe: it verifies the SECRET before returning a
    # record, so a guessed token_id can never kill someone else's session.
    # Client binding is the OTHER half of that safety: without it, a holder of
    # a rotated-away refresh token could present it under any OTHER registered
    # client_id and kill that token's owning client's still-live family, even
    # though the token itself is worthless (already revoked) for actually
    # authenticating anything. Same reasoning, same shape, as the live-token
    # branch's binding check above -- just applied to the replay case too.
    stolen = find_revoked_refresh_record(presented)
    if stolen is not None and stolen.get("client_id") == client_id:
        revoked = revoke_session(stolen.get("session_id"))
        logger.info("oauth revoke (replayed) client_id=%s revoked=%d", client_id, revoked)
    return ok
