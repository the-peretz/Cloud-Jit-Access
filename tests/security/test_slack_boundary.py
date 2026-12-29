"""The trusted Slack identity boundary (Task 6; design section 4 point 1).

WHAT THESE TESTS ARE ABOUT. Design section 4 point 1 requires a boundary that
"exclusively holds the Slack signing secret" and forwards "verified immutable
actor/action/body assertions to downstream processing", because a general
handler holding that secret can forge the evidence the authority is asked to
trust.

The threat these tests name, and which the whole milestone exists to close:
the general handlers already hold ``lambda:InvokeFunction`` on themselves --
Bolt's lazy listeners are implemented as a self-invoke with
``x-slack-bolt-lazy-only: 1`` and ``method: NONE``. So a compromised general
handler can invoke itself with a payload of its choosing. If that forged
event is accepted, the attacker has manufactured an approval that no human
ever clicked, and no signature check ever ran on it, because Bolt does not
verify signatures on the lazy-only path.

The defence is an assertion the general handlers can VERIFY but cannot MINT:
a KMS asymmetric signature. The boundary holds ``kms:Sign``; the general
handlers hold ``kms:Verify`` only.
"""

from __future__ import annotations

import base64
import dataclasses
import functools
import hashlib
import hmac
import io
import json
import time
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws

from src.core.flags import env_var_name
from src.security import slack_ingress

SIGNING_SECRET = "boundary-only-signing-secret"
WORKSPACE = "T_WORKSPACE"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _sign(body: bytes, timestamp: str, secret: str = SIGNING_SECRET) -> str:
    base = b"v0:" + timestamp.encode() + b":" + body
    return "v0=" + hmac.new(secret.encode(), base, hashlib.sha256).hexdigest()


class _ViewsOpenClient:
    """Captures views_open()/views_update(); no network. Hoisted to module
    scope (was three byte-identical inline classes in
    TestTheModalOpensFromTheBoundary / TestTheProviderScreenRoutesGithubToTheBoundary)
    so tests/support/test_fake_signatures.py can import and pair it against
    slack_sdk.web.client.WebClient.views_open / .views_update.

    ``views_open`` returns a real ``view.id`` (``V_FAKE``) because
    ``handle_home_request_access``/``handle_cloudaccess_command`` now open a
    placeholder first and read ``resp["view"]["id"]`` off the return value
    before swapping in the real view via ``views_update`` -- the trigger_id
    race fix (see src/handlers/home.py, src/handlers/commands.py). ``opened``
    keeps tracking the LATEST view (placeholder, then real/error view on
    update), which is what every existing assertion on ``client.opened``
    already wants: the real, final view content.
    """

    def __init__(self):
        self.opened: dict = {}
        self.updated: dict = {}

    def views_open(self, *, view, **kwargs):
        call = {"view": view, **kwargs}
        self.opened.update(call)
        return {"ok": True, "view": {"id": "V_FAKE"}}

    def views_update(self, *, view, **kwargs):
        call = {"view": view, **kwargs}
        self.updated.update(call)
        self.opened.update(call)
        return {"ok": True, "view": {"id": kwargs.get("view_id", "V_FAKE")}}


def _slack_event(body: bytes, *, timestamp: str | None = None, secret: str = SIGNING_SECRET, base64_encoded=False):
    timestamp = timestamp or str(int(time.time()))
    payload = base64.b64encode(body).decode() if base64_encoded else body.decode()
    return {
        "requestContext": {"http": {"method": "POST"}},
        "headers": {
            "x-slack-signature": _sign(body, timestamp, secret),
            "x-slack-request-timestamp": timestamp,
            "content-type": "application/x-www-form-urlencoded",
        },
        "body": payload,
        "isBase64Encoded": base64_encoded,
    }


def _interaction_body(action_id="github_jit_approve", intent_id="INT-1", digest="d" * 64) -> bytes:
    payload = {
        "type": "block_actions",
        "team": {"id": WORKSPACE},
        "user": {"id": "U_APPROVER", "team_id": WORKSPACE},
        "trigger_id": "TRIGGER-1",
        "channel": {"id": "C1"},
        "message": {"ts": "111.222"},
        "actions": [
            {
                "action_id": action_id,
                "value": json.dumps(
                    {"action": action_id.removeprefix("github_jit_"), "intent_id": intent_id, "intent_digest": digest},
                    sort_keys=True,
                    separators=(",", ":"),
                ),
            }
        ],
    }
    from urllib.parse import urlencode

    return urlencode({"payload": json.dumps(payload)}).encode()


def _legacy_body(command="/somecommand") -> bytes:
    """A realistic slash-command body for a FORWARDED command.

    ``/somecommand`` (a synthetic name), not ``/cloudaccess``: TASK 28 moved
    ``/cloudaccess`` to this boundary, so it no longer reaches ``_forward``
    and cannot stand in for a forwarded request. The general handler owns NO
    slash command of its own any more (``/debugagent`` was the last), so the
    fixture names any command that is not one of this boundary's. What these
    tests are about is byte-exact FORWARDING, and the command name is
    incidental to every one of them.

    ``text`` carries SPACES on purpose, so the encoded body contains ``+``
    characters. A body without them survives most re-encodings byte for byte,
    which would make every "forwarded verbatim" assertion below pass against
    an implementation that quietly re-encoded the request -- the same
    vacuous-fixture trap that made the first byte-exactness tests unable to
    fail.
    """
    from urllib.parse import urlencode

    body = urlencode(
        {
            "command": command,
            "user_id": "U_USER",
            "team_id": WORKSPACE,
            "trigger_id": "TG",
            "text": "request admin access please",
        }
    ).encode()
    assert b"+" in body, "fixture must not be re-encoding-invariant"
    return body


@pytest.fixture
def signer():
    with mock_aws():
        kms = boto3.client("kms", region_name="us-east-1")
        key_id = kms.create_key(KeyUsage="SIGN_VERIFY", KeySpec="ECC_NIST_P256")["KeyMetadata"]["KeyId"]
        yield slack_ingress.AssertionSigner(kms_client=kms, key_id=key_id)


@pytest.fixture
def verifier(signer):
    return slack_ingress.AssertionVerifier(kms_client=signer.kms_client, key_id=signer.key_id)


# ---------------------------------------------------------------------------
# 1. Signed ingress assertions
# ---------------------------------------------------------------------------


def test_a_validly_signed_slack_request_produces_an_assertion_naming_the_signed_actor():
    body = _interaction_body()
    event = _slack_event(body)

    assertion = slack_ingress.assert_slack_request(event, signing_secret=SIGNING_SECRET, now=datetime.now(UTC))

    assert assertion.actor_id == "U_APPROVER"
    assert assertion.workspace_id == WORKSPACE
    assert assertion.body_sha256 == hashlib.sha256(body).hexdigest()


def test_the_assertion_binds_the_exact_body_bytes_that_were_verified():
    """The assertion is only worth anything if it names WHICH body was signed.
    An assertion that travels with a different body is a forgery vehicle."""
    body = _interaction_body()
    event = _slack_event(body)

    assertion = slack_ingress.assert_slack_request(event, signing_secret=SIGNING_SECRET, now=datetime.now(UTC))

    assert assertion.body_sha256 == hashlib.sha256(body).hexdigest()
    assert assertion.body_sha256 != hashlib.sha256(_interaction_body(intent_id="INT-OTHER")).hexdigest()


def test_a_base64_encoded_body_is_decoded_as_base64_only_and_still_verifies():
    """Contract pt3: base64-decode only -- never a JSON round-trip, never a
    re-encode of the form fields. Either would change the bytes the HMAC
    covers and silently break verification."""
    body = _interaction_body()
    event = _slack_event(body, base64_encoded=True)

    assertion = slack_ingress.assert_slack_request(event, signing_secret=SIGNING_SECRET, now=datetime.now(UTC))

    assert assertion.body_sha256 == hashlib.sha256(body).hexdigest()


def test_a_body_signed_with_a_different_secret_is_rejected_as_invalid_signature():
    event = _slack_event(_interaction_body(), secret="attacker-secret")

    with pytest.raises(slack_ingress.IngressRejected) as excinfo:
        slack_ingress.assert_slack_request(event, signing_secret=SIGNING_SECRET, now=datetime.now(UTC))

    assert excinfo.value.reason == "invalid_signature"


def test_a_tampered_body_is_rejected_even_though_its_signature_header_is_well_formed():
    """The signature is over the ORIGINAL bytes. Swapping the body after
    signing is the substitution attack the boundary exists to catch."""
    timestamp = str(int(time.time()))
    event = _slack_event(_interaction_body(intent_id="INT-1"), timestamp=timestamp)
    event["body"] = _interaction_body(intent_id="INT-ESCALATED").decode()

    with pytest.raises(slack_ingress.IngressRejected) as excinfo:
        slack_ingress.assert_slack_request(event, signing_secret=SIGNING_SECRET, now=datetime.now(UTC))

    assert excinfo.value.reason == "invalid_signature"


def test_a_stale_request_is_rejected_as_stale_and_not_as_a_forgery():
    """Reporting staleness as a forgery (or the reverse) misdirects the
    operator investigating it and would hide a signing-secret compromise
    behind a benign-looking clock complaint."""
    timestamp = str(int(time.time()))
    event = _slack_event(_interaction_body(), timestamp=timestamp)
    later = datetime.now(UTC) + timedelta(hours=1)

    with pytest.raises(slack_ingress.IngressRejected) as excinfo:
        slack_ingress.assert_slack_request(event, signing_secret=SIGNING_SECRET, now=later)

    assert excinfo.value.reason == "stale_timestamp"


def test_a_legacy_slash_command_is_asserted_without_requiring_github_jit_fields():
    """Design section 4: "Preserve other Slack flows through this adapter
    change." The Task 5 verifier accepts ONLY github_jit_* block_actions;
    legacy flows need signature and freshness, and nothing more."""
    body = _legacy_body()
    event = _slack_event(body)

    assertion = slack_ingress.assert_slack_request(event, signing_secret=SIGNING_SECRET, now=datetime.now(UTC))

    assert assertion.body_sha256 == hashlib.sha256(body).hexdigest()
    assert assertion.is_github_jit is False


def test_a_github_jit_interaction_is_flagged_so_it_is_never_dispatched_to_general_bolt():
    """A github_jit_* block_action carries a response_url, which rewrites the
    protected approval message WITHOUT the bot token. Letting one reach
    general Bolt would hand the general handlers a token-free edit of a
    protected message."""
    event = _slack_event(_interaction_body())

    assertion = slack_ingress.assert_slack_request(event, signing_secret=SIGNING_SECRET, now=datetime.now(UTC))

    assert assertion.is_github_jit is True


def test_an_unsigned_request_never_reaches_the_body_parser():
    """Signature first, always: an attacker must not be able to probe payload
    handling with unsigned bodies."""
    event = _slack_event(b"not-even-valid-form-data", secret="wrong")

    with pytest.raises(slack_ingress.IngressRejected) as excinfo:
        slack_ingress.assert_slack_request(event, signing_secret=SIGNING_SECRET, now=datetime.now(UTC))

    assert excinfo.value.reason == "invalid_signature"


# ---------------------------------------------------------------------------
# 2. The assertion is unforgeable by the general role
# ---------------------------------------------------------------------------


def test_a_signed_assertion_round_trips_through_verification(signer, verifier):
    body = _interaction_body()
    event = _slack_event(body)
    assertion = slack_ingress.assert_slack_request(event, signing_secret=SIGNING_SECRET, now=datetime.now(UTC))

    token = signer.sign(assertion)
    verified = verifier.verify(token, body=body, now=datetime.now(UTC))

    assert verified.actor_id == "U_APPROVER"
    assert verified.workspace_id == WORKSPACE


def test_an_assertion_replayed_against_a_different_body_is_refused(signer, verifier):
    """THE CORE FORGERY. A compromised general handler holds a real assertion
    from a real request. It self-invokes with that assertion attached to a
    DIFFERENT body -- one that approves something else. The assertion binds
    sha256 of the body, so it does not travel."""
    body = _interaction_body(intent_id="INT-1")
    assertion = slack_ingress.assert_slack_request(
        _slack_event(body), signing_secret=SIGNING_SECRET, now=datetime.now(UTC)
    )
    token = signer.sign(assertion)

    with pytest.raises(slack_ingress.IngressRejected) as excinfo:
        verifier.verify(token, body=_interaction_body(intent_id="INT-ESCALATED"), now=datetime.now(UTC))

    assert excinfo.value.reason == "assertion_body_mismatch"


def test_an_assertion_whose_payload_was_edited_fails_signature_verification(signer, verifier):
    """Editing the actor inside the assertion must not survive: the KMS
    signature covers the payload, and the general role cannot re-sign."""
    body = _interaction_body()
    assertion = slack_ingress.assert_slack_request(
        _slack_event(body), signing_secret=SIGNING_SECRET, now=datetime.now(UTC)
    )
    token = signer.sign(assertion)

    envelope = json.loads(base64.b64decode(token))
    payload = json.loads(base64.b64decode(envelope["payload"]))
    payload["actor_id"] = "U_ATTACKER"
    envelope["payload"] = base64.b64encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).decode()
    forged = base64.b64encode(json.dumps(envelope).encode()).decode()

    with pytest.raises(slack_ingress.IngressRejected) as excinfo:
        verifier.verify(forged, body=body, now=datetime.now(UTC))

    assert excinfo.value.reason == "assertion_invalid_signature"


def test_an_assertion_minted_by_a_different_kms_key_is_refused(signer):
    """A second key the attacker controls must not be accepted. The verifier
    names the ONE key whose signatures it honours."""
    body = _interaction_body()
    assertion = slack_ingress.assert_slack_request(
        _slack_event(body), signing_secret=SIGNING_SECRET, now=datetime.now(UTC)
    )
    other_key = signer.kms_client.create_key(KeyUsage="SIGN_VERIFY", KeySpec="ECC_NIST_P256")["KeyMetadata"]["KeyId"]
    rogue = slack_ingress.AssertionSigner(kms_client=signer.kms_client, key_id=other_key)
    verifier = slack_ingress.AssertionVerifier(kms_client=signer.kms_client, key_id=signer.key_id)

    with pytest.raises(slack_ingress.IngressRejected) as excinfo:
        verifier.verify(rogue.sign(assertion), body=body, now=datetime.now(UTC))

    assert excinfo.value.reason == "assertion_invalid_signature"


def test_an_expired_assertion_is_refused(signer, verifier):
    """Bounds the window in which a captured assertion is worth stealing."""
    body = _interaction_body()
    assertion = slack_ingress.assert_slack_request(
        _slack_event(body), signing_secret=SIGNING_SECRET, now=datetime.now(UTC)
    )
    token = signer.sign(assertion)

    with pytest.raises(slack_ingress.IngressRejected) as excinfo:
        verifier.verify(token, body=body, now=datetime.now(UTC) + timedelta(hours=1))

    assert excinfo.value.reason == "assertion_expired"


def test_an_assertion_survives_the_whole_lazy_retry_schedule_and_then_expires(signer, verifier):
    """ASSERTS BEHAVIOUR, NOT A CONSTANT. The first cut of this test read
    ``ASSERTION_TTL_SECONDS >= 300`` -- which stayed green when sign() was
    mutated to stamp ``signed_at + 1``, because the constant was still 300
    and the round-trip test verified within the same second. Sabotage caught
    it. Driving explicit clocks through verify() pins the lifetime the minted
    assertion ACTUALLY has.

    Why these clocks: src/slack_lazy_runner.py deliberately lets a lazy
    listener's exception propagate so the invocation fails and AWS retries it
    with backoff, landing at roughly +60s and +180s. An assertion that
    expired sooner would turn every genuine retry into an authentication
    failure -- silently disabling the retry path the runner exists to
    preserve."""
    body = _interaction_body()
    minted_at = datetime.now(UTC)
    assertion = slack_ingress.assert_slack_request(_slack_event(body), signing_secret=SIGNING_SECRET, now=minted_at)
    token = signer.sign(assertion)
    anchor = datetime.fromtimestamp(assertion.signed_at, tz=UTC)

    # Both AWS async retry attempts still authenticate.
    for delay in (60, 180, 185):
        verifier.verify(token, body=body, now=anchor + timedelta(seconds=delay))

    # And it does eventually expire -- the lifetime is bounded, not infinite.
    with pytest.raises(slack_ingress.IngressRejected) as excinfo:
        verifier.verify(token, body=body, now=anchor + timedelta(seconds=slack_ingress.ASSERTION_TTL_SECONDS + 1))

    assert excinfo.value.reason == "assertion_expired"


def test_the_assertion_expiry_is_anchored_to_slacks_signed_timestamp(signer, verifier):
    """Anchoring to VERIFICATION time instead would let an assertion minted
    at the edge of Slack's freshness window live a full TTL longer than the
    request it vouches for."""
    body = _interaction_body()
    old_timestamp = str(int(time.time()) - 200)
    event = _slack_event(body, timestamp=old_timestamp)
    assertion = slack_ingress.assert_slack_request(event, signing_secret=SIGNING_SECRET, now=datetime.now(UTC))

    assert assertion.signed_at == int(old_timestamp)

    token = signer.sign(assertion)
    anchor = datetime.fromtimestamp(assertion.signed_at, tz=UTC)
    # Already 200s into its life, so it has 100s left -- not a fresh 300.
    verifier.verify(token, body=body, now=anchor + timedelta(seconds=299))
    with pytest.raises(slack_ingress.IngressRejected) as excinfo:
        verifier.verify(token, body=body, now=anchor + timedelta(seconds=301))

    assert excinfo.value.reason == "assertion_expired"


def test_verification_uses_kms_and_never_a_locally_held_key(signer, verifier):
    """The general role must not be able to verify offline with material it
    holds -- material that verifies an HMAC also signs one. Verification goes
    through the KMS API, whose Verify permission is separable from Sign."""
    calls = []
    original = verifier.kms_client.verify

    def spy(**kwargs):
        calls.append(kwargs)
        return original(**kwargs)

    verifier.kms_client.verify = spy
    body = _interaction_body()
    assertion = slack_ingress.assert_slack_request(
        _slack_event(body), signing_secret=SIGNING_SECRET, now=datetime.now(UTC)
    )

    verifier.verify(signer.sign(assertion), body=body, now=datetime.now(UTC))

    assert calls, "verification must call kms:Verify"
    assert calls[0]["KeyId"] == verifier.key_id


# ---------------------------------------------------------------------------
# 3. The signing secret is unreachable from the general handlers
# ---------------------------------------------------------------------------


def test_the_ingress_module_never_logs_the_signing_secret(caplog):
    caplog.set_level("DEBUG")
    event = _slack_event(_interaction_body(), secret="attacker-secret")

    with pytest.raises(slack_ingress.IngressRejected):
        slack_ingress.assert_slack_request(event, signing_secret=SIGNING_SECRET, now=datetime.now(UTC))

    assert SIGNING_SECRET not in caplog.text


def test_a_rejection_never_echoes_the_request_body(caplog):
    """Contract pt1: never log str(exc) or use exc_info -- those format
    __cause__, which on the parse_qs path still carries the raw body."""
    caplog.set_level("DEBUG")
    canary = "CANARY_JUSTIFICATION_TEXT"
    from urllib.parse import urlencode

    body = urlencode({"payload": json.dumps({"type": "block_actions", "text": canary})}).encode()

    with pytest.raises(slack_ingress.IngressRejected):
        slack_ingress.assert_slack_request(
            _slack_event(body, secret="wrong"), signing_secret=SIGNING_SECRET, now=datetime.now(UTC)
        )

    assert canary not in caplog.text


def test_the_general_config_no_longer_carries_slack_credentials():
    """config.get_config() is called by every provider path. While it eagerly
    read the Slack secrets, denying the general role that SSM read would 500
    the whole function at init -- and leaving the read in place means the
    general handlers still hold the secret."""
    import src.config

    src.config.reset_config()
    try:
        config = src.config.get_config()
    finally:
        src.config.reset_config()

    assert "SLACK_SIGNING_SECRET" not in config
    assert "SLACK_BOT_TOKEN" not in config


# ---------------------------------------------------------------------------
# 4. Byte-exactness of the verified body (contract pt3)
# ---------------------------------------------------------------------------
#
# THESE TESTS EXIST BECAUSE THE OBVIOUS ONES COULD NOT FAIL. An earlier cut
# asserted byte-exactness using bodies built with json.dumps(sort_keys=True,
# separators=(",",":")) -- which are ALREADY canonical, so a re-encode
# produced identical bytes and the assertion passed with the bug fully
# restored. Sabotage caught it: parse_qs+urlencode and a JSON round-trip both
# left the suite green.
#
# Slack's real payloads are not canonical: they carry spaces after separators
# and their keys are in no particular order. So the body below is
# DELIBERATELY non-canonical, and the test asserts the exact bytes rather
# than merely that verification succeeded.

_NON_CANONICAL_PAYLOAD = '{"type": "block_actions", "zebra": "z", "alpha": "a", "user": {"id": "U_APPROVER"}}'


def _non_canonical_body() -> bytes:
    from urllib.parse import urlencode

    return urlencode({"payload": _NON_CANONICAL_PAYLOAD}).encode()


def test_raw_body_bytes_returns_a_non_canonical_body_byte_for_byte():
    body = _non_canonical_body()
    event = _slack_event(body)

    assert slack_ingress.raw_body_bytes(event) == body


def test_raw_body_bytes_returns_a_base64_non_canonical_body_byte_for_byte():
    """Base64-decode ONLY. Any re-serialization on this path changes the bytes
    the HMAC covers, so authentic requests would start failing and the
    tempting "fix" is to stop verifying."""
    body = _non_canonical_body()
    event = _slack_event(body, base64_encoded=True)

    assert slack_ingress.raw_body_bytes(event) == body


def test_a_non_canonical_body_still_verifies_and_hashes_to_its_original_bytes():
    """The end-to-end version: if anything re-encoded the body, the signature
    over the ORIGINAL bytes would no longer match and this would raise."""
    body = _non_canonical_body()
    event = _slack_event(body)

    assertion = slack_ingress.assert_slack_request(event, signing_secret=SIGNING_SECRET, now=datetime.now(UTC))

    assert assertion.body_sha256 == hashlib.sha256(body).hexdigest()


def test_the_non_canonical_body_genuinely_does_not_survive_re_serialization():
    """Guards the guard. If this body ever became canonical, the three tests
    above would silently stop discriminating -- which is exactly the failure
    that made the first cut of them vacuous. Asserting the property directly
    means a future edit to the fixture fails HERE, loudly, instead of quietly
    hollowing out the byte-exactness coverage."""
    from urllib.parse import parse_qs, urlencode

    body = _non_canonical_body()
    decoded_payload = parse_qs(body.decode())["payload"][0]

    # A canonicalizing re-encode -- the exact bug shape contract pt3 forbids.
    canonical = urlencode(
        {"payload": json.dumps(json.loads(decoded_payload), sort_keys=True, separators=(",", ":"))}
    ).encode()

    assert canonical != body, "fixture is canonical; the byte-exactness tests above cannot fail"


# ---------------------------------------------------------------------------
# 5. The boundary Lambda itself
# ---------------------------------------------------------------------------


def test_a_github_jit_interaction_is_never_forwarded_to_the_general_handler(monkeypatch):
    """A github_jit_* payload carries a response_url, which rewrites the
    protected approval message WITHOUT the bot token. Forwarding one to
    general Bolt would hand ordinary code a token-free edit of a protected
    message, defeating the gateway entirely.

    Asserted on a SPY over the forwarding call, not on the absence of a side
    effect: a handler that quietly did nothing would satisfy an absence-only
    assertion while the payload was fully dispatched."""
    from unittest import mock

    import src.app_identity_boundary as boundary

    event = _slack_event(_interaction_body(action_id="github_jit_approve"))
    # Task 8 DECIDES these interactions rather than refusing them, so the
    # handler now reaches real stores. They are stubbed to raise the ordinary
    # refusal: what this test pins is that the payload never reaches general
    # Bolt, which is true of every outcome the decision path can produce.
    monkeypatch.setenv("SLACK_WORKSPACE_ID", WORKSPACE)

    def _refuse(*args, **kwargs):
        from src.security.decision_dispatch import DecisionRefused

        raise DecisionRefused("unknown_intent", "this request is no longer available")

    monkeypatch.setattr("src.security.decision_dispatch.dispatch_decision", _refuse)
    monkeypatch.setattr(boundary, "_get_gateway", lambda: None)
    monkeypatch.setattr(boundary, "_get_decision_stores", lambda *, bounded=False: {})
    # Task 18a: a refusal now tries to notify the clicker through
    # _ack_gateway, which builds a real SlackGateway needing SLACK_BOT_TOKEN
    # -- irrelevant to what THIS test isolates (that the payload never
    # forwards to general Bolt), so it is stubbed away like every other
    # collaborator here.
    monkeypatch.setattr(boundary, "_ack_gateway", lambda deadline: None)
    # Fix round 1: _handle_decision also builds _get_ack_verify_gateway() (the
    # coordinate-check gateway) BEFORE calling dispatch_decision -- stubbed
    # away for the same reason _ack_gateway is.
    monkeypatch.setattr(boundary, "_get_ack_verify_gateway", lambda: None)

    with (
        mock.patch.object(boundary, "_config", return_value={"SLACK_SIGNING_SECRET": SIGNING_SECRET}),
        mock.patch.object(boundary, "_forward") as forward,
    ):
        result = boundary.handle_slack_request(event)

    forward.assert_not_called()
    assert result == {"statusCode": 200, "body": "", "headers": {}}


def test_a_legacy_slack_request_is_forwarded_with_the_original_event_intact():
    """SlackRequestHandler reads requestContext/isBase64Encoded/the raw body,
    and Bolt's lazy runner re-sends the WHOLE original event when it
    self-invokes. Reshaping it here would break both -- and the assertion
    binds the body hash, so a reshaped body would fail its own check."""
    from unittest import mock

    import src.app_identity_boundary as boundary

    body = _legacy_body()
    event = _slack_event(body)

    # Patched at the BOTO3 SEAM, not at _forward: an earlier cut stubbed
    # _forward itself, so reshaping the event INSIDE _forward -- the exact
    # bug this test names -- was invisible to it and sabotage passed. The
    # real _forward now runs.
    captured = {}

    def fake_invoke(FunctionName, InvocationType, Payload):
        captured["payload"] = json.loads(Payload)
        return {"Payload": io.BytesIO(b'{"statusCode": 200}')}

    with (
        mock.patch.object(boundary, "_config", return_value={"SLACK_SIGNING_SECRET": SIGNING_SECRET}),
        mock.patch.object(boundary, "_get_signer", return_value=mock.Mock(sign=lambda a: "ASSERTION")),
        mock.patch.dict("os.environ", {"MAIN_LAMBDA_ALIAS_ARN": "arn:aws:lambda:us-east-1:1:function:main:live"}),
        mock.patch("boto3.client", return_value=mock.Mock(invoke=fake_invoke)),
    ):
        boundary.handle_slack_request(event)

    forwarded_event = captured["payload"]
    assert forwarded_event["body"] == event["body"]
    assert forwarded_event["isBase64Encoded"] == event["isBase64Encoded"]
    assert forwarded_event["requestContext"] == event["requestContext"]
    # Every original key survives -- the lazy runner re-sends the WHOLE event.
    assert set(event) <= set(forwarded_event)
    assert forwarded_event["headers"][boundary.BOUNDARY_ASSERTION_HEADER] == "ASSERTION"


def test_an_inbound_assertion_header_is_overwritten_never_honoured():
    """Otherwise anyone on the internet could choose the actor the general
    handler believes in, simply by setting the header themselves."""
    from unittest import mock

    import src.app_identity_boundary as boundary

    event = _slack_event(_legacy_body())
    event["headers"][boundary.BOUNDARY_ASSERTION_HEADER] = "ATTACKER-SUPPLIED"
    event["headers"]["X-Cloud-Access-Slack-Assertion"] = "ATTACKER-SUPPLIED-TOO"

    captured = {}

    def fake_invoke(FunctionName, InvocationType, Payload):
        captured["payload"] = json.loads(Payload)
        return {"Payload": __import__("io").BytesIO(b'{"statusCode": 200}')}

    with (
        mock.patch.object(boundary, "_config", return_value={"SLACK_SIGNING_SECRET": SIGNING_SECRET}),
        mock.patch.object(boundary, "_get_signer", return_value=mock.Mock(sign=lambda a: "REAL-ASSERTION")),
        mock.patch.dict("os.environ", {"MAIN_LAMBDA_ALIAS_ARN": "arn:aws:lambda:us-east-1:1:function:main:live"}),
        mock.patch("boto3.client", return_value=mock.Mock(invoke=fake_invoke)),
    ):
        boundary.handle_slack_request(event)

    headers = captured["payload"]["headers"]
    assertion_values = [v for k, v in headers.items() if k.lower() == boundary.BOUNDARY_ASSERTION_HEADER]
    assert assertion_values == ["REAL-ASSERTION"]
    assert "ATTACKER-SUPPLIED" not in json.dumps(headers)


def test_an_unsigned_request_is_refused_by_the_boundary_without_forwarding():
    from unittest import mock

    import src.app_identity_boundary as boundary

    event = _slack_event(_legacy_body(), secret="attacker-secret")
    with (
        mock.patch.object(boundary, "_config", return_value={"SLACK_SIGNING_SECRET": SIGNING_SECRET}),
        mock.patch.object(boundary, "_forward") as forward,
    ):
        result = boundary.handle_slack_request(event)

    forward.assert_not_called()
    assert result["statusCode"] == 401


def test_the_boundary_still_answers_keep_warm_without_touching_slack():
    """Breaking keep_warm breaks deploy verification, which reads the image's
    baked-in GIT_SHA through it -- and this function sits in the 3-second ack
    path, so it needs to stay warm."""
    from unittest import mock

    import src.app_identity_boundary as boundary

    with mock.patch.dict("os.environ", {"GIT_SHA": "cafe123"}), mock.patch.object(boundary, "_config") as config:
        result = boundary.lambda_handler({"action": "keep_warm"}, mock.Mock())

    config.assert_not_called()
    assert result == {"statusCode": 200, "git_sha": "cafe123"}


def test_the_boundary_routes_a_slack_api_invoke_to_the_gateway():
    from unittest import mock

    import src.app_identity_boundary as boundary

    gateway = mock.Mock()
    gateway.call.return_value = {"ok": True, "ts": "1.2"}
    with mock.patch.object(boundary, "_get_gateway", return_value=gateway):
        result = boundary.lambda_handler(
            {"action": "slack_api", "method": "chat.postMessage", "args": {"channel": "C1"}}, mock.Mock()
        )

    gateway.call.assert_called_once_with("chat.postMessage", {"channel": "C1"})
    assert result["ok"] is True


# ---------------------------------------------------------------------------
# 6. TASK 9: the request re-check is REACHED IN PRODUCTION
# ---------------------------------------------------------------------------


def test_approving_an_ineligible_request_is_refused_through_the_real_handler(monkeypatch):
    """THE REACHABILITY TEST, and the reason it exists rather than a unit test.

    ``tests/security/test_decision_dispatch.py`` proves ``dispatch_decision``
    refuses an ineligible request when a ``request_policy`` is supplied. That
    proves nothing about production unless production SUPPLIES one -- and for
    the first version of this change it did not, which is precisely the
    "test injects what production omits" defect this feature's review standard
    names as the sharpest of the seven.

    So this drives ``handle_github_jit_interaction`` with a real HMAC over a
    real payload, against real moto-backed stores, and injects NOTHING into
    the decision path. The only way it can pass is if
    ``_get_decision_stores`` really wires a request policy.
    """
    import boto3
    import src.app_identity_boundary as boundary
    from moto import mock_aws
    from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity
    from src.security.deadline import Deadline

    intent_id = "INT-ineligible"
    repo_id = "R_kgDOAbCdEf"
    approver = "U_APPROVER"

    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        for name in ("gh-authority", "gh-authority-audit"):
            client.create_table(
                TableName=name,
                BillingMode="PAY_PER_REQUEST",
                KeySchema=[
                    {"AttributeName": "pk", "KeyType": "HASH"},
                    {"AttributeName": "sk", "KeyType": "RANGE"},
                ],
                AttributeDefinitions=[
                    {"AttributeName": "pk", "AttributeType": "S"},
                    {"AttributeName": "sk", "AttributeType": "S"},
                ],
            )
        client.create_table(
            TableName="gh-replay",
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "replay_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "replay_key", "AttributeType": "S"}],
        )
        client.create_table(
            TableName="gh-policy",
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "authority_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "authority_key", "AttributeType": "S"}],
        )
        client.create_table(
            TableName="gh-protected-messages",
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "message_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "message_key", "AttributeType": "S"}],
        )

        for name, value in (
            ("GITHUB_AUTHORITY_TABLE", "gh-authority"),
            ("GITHUB_AUTHORITY_AUDIT_TABLE", "gh-authority-audit"),
            ("EVIDENCE_REPLAY_TABLE", "gh-replay"),
            ("POLICY_AUTHORITY_TABLE", "gh-policy"),
            ("SLACK_WORKSPACE_ID", WORKSPACE),
            ("AWS_REGION", "us-east-1"),
        ):
            monkeypatch.setenv(name, value)
        # The store bundle is cached across tests in this process.
        monkeypatch.setattr(boundary, "_decision_stores", None)

        from datetime import UTC, datetime

        from src.github_jit.authority_store import AuthorityStore
        from src.security.evidence import intent_digest
        from src.security.policy_authority import PolicyAuthorityStore
        from src.security.protected_messages import ProtectedMessageStore

        now = datetime.now(UTC)
        store = AuthorityStore(
            table_name="gh-authority", audit_table_name="gh-authority-audit", region_name="us-east-1"
        )
        from src.security.policy_authority import DURATION_CATALOG_PREFIX

        policy_store = PolicyAuthorityStore(table_name="gh-policy", region_name="us-east-1")
        policy_store.put("admin_users", [approver], expected_version=None, updated_by="seed", now=now)
        catalog = {
            "read": {"maximum_hours": 12, "default_hours": 8},
            "triage": {"maximum_hours": 12, "default_hours": 8},
            "write": {"maximum_hours": 12, "default_hours": 4},
            "maintain": {"maximum_hours": 8, "default_hours": 2},
            "admin": {"maximum_hours": 4, "default_hours": 1},
        }
        policy_store.put(f"{DURATION_CATALOG_PREFIX}github", catalog, expected_version=None, updated_by="seed", now=now)

        # A ruleset that DENIES: default deny with no github rule, which is
        # exactly the live v8 posture.
        deny_ruleset = {"policy_id": "ruleset", "version": 8, "default_action": "deny", "rules": []}

        class _Inputs:
            def __init__(self):
                self.ruleset = deny_ruleset
                self.workflows = []
                self.auto_approve_enabled = False
                self.group_ids = set()
                self.live_group_ids = set()
                self.duration_catalog = policy_store.read_optional(f"{DURATION_CATALOG_PREFIX}github")

        identity = VerifiedGitHubIdentity(
            actor_id="U_REQUESTER",
            github_user_id="MDQ6VXNlcjE=",
            github_login="dana",
            evidence_ref="saml:dana@acme.example",
        )
        # create_request now refuses a deny before any write, so this fixture
        # models an intent that BECAME ineligible after creation (the ruleset
        # tightened between submission and the approve click) -- seed it
        # directly rather than through create_request.
        intent = GrantIntent(
            intent_id=intent_id,
            identity=identity,
            actor_id="U_REQUESTER",
            organization_id="O_kgDOAcmeSec",
            repository_id=repo_id,
            role="write",
            requested_duration_hours=4,
            justification="investigating incident 4821",
            requested_at=now,
        )
        store.save_intent(intent, now=now)
        store.save_evidence(
            intent_id,
            evidence_id="evaluation",
            payload={"requester_email": "dana@acme.example", "rule_action": "allow", "requires_human": True},
            now=now,
        )
        # The §6.4a PENDING approval row production writes at SUBMIT (Task
        # 12) -- without it every approve fails its own condition before the
        # request-policy re-check this test is isolating ever runs.
        from src.github_jit import pending as pending_mod

        client.transact_write_items(
            TransactItems=[pending_mod.approval_put("gh-authority", intent_id, submitted_at=now - timedelta(hours=1))]
        )

        ProtectedMessageStore(
            table=boto3.resource("dynamodb", region_name="us-east-1").Table("gh-protected-messages")
        ).record("C1", "111.222", intent_id, kind="approval")
        monkeypatch.setenv("PROTECTED_MESSAGES_TABLE", "gh-protected-messages")

        # The REAL policy inputs loader is what production calls. It reads the
        # ruleset/workflows/accounts from the public tables, which do not
        # exist in this fixture -- so it is pointed at the deny-ruleset bundle
        # the approval-time re-check reads (the intent was seeded directly,
        # above, as one that BECAME ineligible after creation). Nothing about
        # the DECISION path is stubbed.
        monkeypatch.setattr("src.github_jit.inputs.load_policy_inputs", lambda **kwargs: _Inputs())

        body = _interaction_body(
            action_id="github_jit_approve",
            intent_id=intent_id,
            digest=intent_digest(intent),
        )
        event = _slack_event(body)

        from unittest import mock

        # Task 18a: the response is a bare 200 -- the refusal reaches the
        # clicker through _ack_ephemeral's chat.postEphemeral instead of the
        # response body. Capture it via a stubbed _ack_gateway.
        ephemerals = []

        class _EphemeralOnlyGateway:
            def call(self, method, args):
                if method == "chat.postEphemeral":
                    ephemerals.append(args["text"])
                return {"ok": True}

        with (
            mock.patch.object(boundary, "_config", return_value={"SLACK_SIGNING_SECRET": SIGNING_SECRET}),
            # Fix round 1: _handle_decision's own coordinate check now goes
            # through _get_ack_verify_gateway(), not _get_gateway() -- the
            # gateway this test stubs to accept the click's coordinate.
            mock.patch.object(boundary, "_get_ack_verify_gateway", return_value=_AcceptingGateway()),
            mock.patch.object(boundary, "_ack_gateway", return_value=_EphemeralOnlyGateway()),
        ):
            # A FROZEN clock: on the real one a stalled runner spends the 2.5 s handler budget on moto and the
            # floors refuse "Busy, please click again." before the re-check this test isolates ever runs.
            result = boundary.handle_github_jit_interaction(
                event, _Assertion(approver), deadline=Deadline.start(0.0, clock=lambda: 0.0)
            )

        assert result == {"statusCode": 200, "body": "", "headers": {}}
        assert ephemerals and "no longer authorized" in ephemerals[0]

        # AND NOTHING WAS COMMITTED. The absence is the security claim: an
        # ineligible approval must leave no decision evidence behind.
        assert store.read_evidence(intent_id, "decision") is None


class _AcceptingGateway:
    """A gateway whose coordinate check passes -- the click really did come
    from the authority's own approval message. Stubbed because the coordinate
    check is Task 6's concern and has its own tests; what this test isolates
    is the REQUEST re-check downstream of it."""

    def verify_click_coordinate(self, **kwargs):
        return None


class _Assertion:
    def __init__(self, actor_id):
        self.actor_id = actor_id
        self.action_id = "github_jit_approve"


# ---------------------------------------------------------------------------
# TASK 22 (fix round 2): GitHub SUBMISSION is created by THIS boundary.
# ---------------------------------------------------------------------------
#
# RULING: design section 3 forbids a public handler writing authorization
# state, and github_jit.tf pins the authority table's writers to two private
# roles -- `lambda_exec` (the general Slack Lambda) is not one of them. So the
# GitHub details modal's view_submission must be created HERE, by the role
# that already holds the grant (aws_iam_role_policy.slack_boundary_authority),
# and never forwarded to general Bolt.
#
# WHY THIS NEEDED A NEW ROUTE RATHER THAN REUSING THE DECISION ONE.
# `_describe_payload` classified `is_github_jit` from a single
# `actions[0].action_id`, which only a `block_actions` payload carries. A
# `view_submission` has no `actions` at all, so it fell through to `_forward`
# and reached `main` -- the exact boundary crossing the ruling forbids.


GITHUB_SUBMIT_CALLBACK = "details_submit_modal"


def _minted_metadata(*, actor: str, view_id: str = "V1", provider: str = "github") -> dict:
    """The details modal's metadata as the boundary mints it at render. The MAC does
    not cover ``cloud_provider``, so a non-github provider is set after minting."""
    from src.security.modal_metadata import derive_metadata_key, mint_metadata

    blob = mint_metadata(
        key=derive_metadata_key(SIGNING_SECRET),
        organization_id="O_kgDOAcmeSec",
        shown_subject={"github_user_id": "MDQ6VXNlcjE=", "github_login": "dana"},
        actor_id=actor,
        view_id=view_id,
        issued_at=int(time.time()),
    )
    return {**blob, "cloud_provider": provider}


def _view_submission_body(
    *,
    callback_id: str = GITHUB_SUBMIT_CALLBACK,
    provider: str = "github",
    repository_id: str = "512400001",
    role: str = "write",
    user_id: str = "U_REQUESTER",
    metadata: dict | None = None,
) -> bytes:
    if metadata is None:
        metadata = _minted_metadata(actor=user_id, provider=provider)
    payload = {
        "type": "view_submission",
        "team": {"id": WORKSPACE},
        "api_app_id": "A_CLOUDACCESS",
        "user": {"id": user_id, "team_id": WORKSPACE},
        "trigger_id": "TRIGGER-SUBMIT",
        "view": {
            "id": "V1",
            "callback_id": callback_id,
            "private_metadata": json.dumps(metadata),
            "state": {
                "values": {
                    "repository_block": {"repository_select": {"selected_option": {"value": repository_id}}},
                    "role_block": {"role_select": {"selected_option": {"value": role}}},
                    "duration_block": {"duration_select": {"selected_option": {"value": "4"}}},
                    "justification_block": {"justification_input": {"value": "incident 4821"}},
                }
            },
        },
    }
    from urllib.parse import urlencode

    return urlencode({"payload": json.dumps(payload)}).encode()


class TestAGitHubSubmissionNeverReachesTheGeneralHandler:
    """The ruling, pinned at the ingress classifier.

    Both directions, because a classifier that answered True for everything
    would satisfy the first assertion alone and break every other Slack flow.
    """

    def test_a_github_view_submission_is_classified_as_authority_owned(self):
        assertion = slack_ingress.assert_slack_request(
            _slack_event(_view_submission_body()),
            signing_secret=SIGNING_SECRET,
            now=datetime.now(UTC),
        )

        assert assertion.is_github_jit is True, (
            "a github view_submission must be recognised here; otherwise it forwards to `main`, "
            "whose role may not write the authority table (design section 3)"
        )

    def test_a_non_github_view_submission_still_forwards_to_the_general_handler(self):
        """Property (b). The AWS/tencent/alicloud submit path is the SAME
        callback_id -- only ``private_metadata.cloud_provider`` differs -- so a
        classifier keying on the callback alone would divert every cloud
        request into the authority."""
        assertion = slack_ingress.assert_slack_request(
            _slack_event(_view_submission_body(provider="aws")),
            signing_secret=SIGNING_SECRET,
            now=datetime.now(UTC),
        )

        assert assertion.is_github_jit is False

    def test_a_mixed_case_github_provider_is_still_recognised(self):
        """``core.github_requests`` normalises with ``.strip().casefold()``, and
        this classifier must use that predicate rather than an exact compare."""
        assertion = slack_ingress.assert_slack_request(
            _slack_event(_view_submission_body(provider=" GitHub ")),
            signing_secret=SIGNING_SECRET,
            now=datetime.now(UTC),
        )

        assert assertion.is_github_jit is True

    def test_the_decision_block_actions_classification_is_unchanged(self):
        """The shipped behaviour this change must not disturb."""
        approve = slack_ingress.assert_slack_request(
            _slack_event(_interaction_body(action_id="github_jit_approve")),
            signing_secret=SIGNING_SECRET,
            now=datetime.now(UTC),
        )
        assert approve.is_github_jit is True

        other = slack_ingress.assert_slack_request(
            _slack_event(_interaction_body(action_id="approve_request")),
            signing_secret=SIGNING_SECRET,
            now=datetime.now(UTC),
        )
        assert other.is_github_jit is False

    def test_a_malformed_private_metadata_does_not_divert_or_raise(self):
        """Tolerant, like everything else in ``_describe_payload``: it runs
        AFTER the signature check and only LABELS an already-authentic request.
        A body it cannot parse is forwarded as an ordinary submission rather
        than refused -- refusing an authentic request because this labeller did
        not understand it would break a working flow."""
        from urllib.parse import urlencode

        payload = {
            "type": "view_submission",
            "team": {"id": WORKSPACE},
            "user": {"id": "U_REQUESTER"},
            "view": {"callback_id": GITHUB_SUBMIT_CALLBACK, "private_metadata": "not json"},
        }
        body = urlencode({"payload": json.dumps(payload)}).encode()

        assertion = slack_ingress.assert_slack_request(
            _slack_event(body), signing_secret=SIGNING_SECRET, now=datetime.now(UTC)
        )

        assert assertion.is_github_jit is False


class TestTheBoundaryRoutesSubmissionToItsOwnCreator:
    """A ``view_submission`` must NOT go to the decision dispatcher.

    ``verify_slack_request`` accepts only ``block_actions`` with exactly one
    action carrying an ``intent_id`` and ``intent_digest`` -- by design, since
    a decision names an authority-owned snapshot that already exists. A
    SUBMISSION creates that snapshot and names none, so routing it there
    yields ``malformed_payload`` and the requester is told their request could
    not be verified. The two are different operations and take different
    routes out of the same classifier.
    """

    def test_a_submission_is_dispatched_to_creation_not_to_the_decision_path(self, monkeypatch):
        import src.app_identity_boundary as boundary

        calls = {}
        monkeypatch.setattr(
            boundary,
            "handle_github_jit_submission",
            lambda event, assertion, **_: calls.setdefault("submission", True) or {"statusCode": 200, "body": "ok"},
            raising=False,
        )
        monkeypatch.setattr(
            boundary,
            "handle_github_jit_interaction",
            lambda event, assertion: calls.setdefault("decision", True) or {"statusCode": 200, "body": "no"},
        )
        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})

        boundary.handle_slack_request(_slack_event(_view_submission_body()))

        assert calls.get("submission") is True
        assert "decision" not in calls, (
            "a submission carries no intent_id/intent_digest, so the decision verifier would "
            "reject it as malformed_payload"
        )

    def test_a_decision_click_still_goes_to_the_decision_path(self, monkeypatch):
        """The mirror. Routing every github payload to creation would let a
        click on an approve button create a SECOND request."""
        import src.app_identity_boundary as boundary

        calls = {}
        monkeypatch.setattr(
            boundary,
            "handle_github_jit_submission",
            lambda event, assertion, **_: calls.setdefault("submission", True) or {"statusCode": 200, "body": "no"},
            raising=False,
        )
        monkeypatch.setattr(
            boundary,
            "handle_github_jit_interaction",
            lambda event, assertion, **kwargs: calls.setdefault("decision", True) or {"statusCode": 200, "body": "ok"},
        )
        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})

        boundary.handle_slack_request(_slack_event(_interaction_body(action_id="github_jit_approve")))

        assert calls.get("decision") is True
        assert "submission" not in calls

    @pytest.mark.parametrize("provider", ["aws", "tencent", "alicloud"])
    def test_a_non_github_request_still_forwards_to_the_general_handler(self, monkeypatch, provider):
        """Property (b) at the dispatch level, not just the classifier.

        THE SUBMIT LEG of the three-provider proof, and parametrized over all
        three rather than aws alone: this is the screen where a request is
        actually SUBMITTED, so a regression here stops a provider working
        even if it still appears in the picker and still reaches its details
        screen. The forwarded body is asserted byte-for-byte -- the assertion
        binds the body hash, so a reshaped body would fail its own check
        downstream rather than here.
        """
        import src.app_identity_boundary as boundary

        calls = {}
        monkeypatch.setattr(boundary, "_forward", lambda event, token: calls.setdefault("event", event) or {})
        monkeypatch.setattr(boundary, "_get_signer", lambda: type("S", (), {"sign": staticmethod(lambda a: "t")})())
        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})

        event = _slack_event(_view_submission_body(provider=provider))
        boundary.handle_slack_request(event)

        assert calls.get("event") is not None, (
            f"a {provider} details submission must still reach the general handler -- it is "
            "the only process that can execute one"
        )
        assert calls["event"]["body"] == event["body"], "the general handler must receive the ORIGINAL signed body"


@pytest.fixture
def submit_backend(monkeypatch):
    """The shared submit backend (moto stores, the REAL authority, a wired boundary)."""
    from tests.security.test_github_submit_on_create import open_backend

    with open_backend(monkeypatch) as backend:
        yield backend


class TestTheSubmissionReachesTheAuthorityThroughTheBoundary:
    """END TO END: a signed Slack submission -> authority.create_request, in
    the boundary process, with the general handler never involved.

    The pieces are each pinned above; this asserts they are actually CONNECTED.
    Every prior test could pass with the chain broken in the middle -- the
    classifier returning True, the router dispatching, and nothing creating.

    Runs on the shared backend (``tests/security/test_github_submit_on_create.py``):
    past the view claim the handler needs real stores. The actor-substitution
    test lives there too.
    """

    def test_a_signed_submission_creates_an_authority_intent(self, submit_backend):
        from tests.security.test_github_submit_on_create import (
            GH_ID,
            REPO_ID,
            REQUESTER,
            only_intent,
            signed_submit,
        )

        response = signed_submit()

        assert response["statusCode"] == 200
        stored = submit_backend.authority.read_intent_for_action(only_intent(submit_backend))
        assert stored is not None, "the submission must reach authority.create_request"
        intent = stored.intent
        assert intent.repository_id == REPO_ID
        assert intent.role == "write"
        # THE ACTOR IS THE SIGNED ONE. Not a field from the view state.
        assert intent.actor_id == REQUESTER
        assert intent.identity.github_user_id == GH_ID
        assert submit_backend.authority.read_evidence(intent.intent_id, "submission")["source"] == "modal"

    def _submit_with(self, backend, monkeypatch, *, create_request):
        """One signed submission through the REAL boundary, with only the
        authority call swapped. Everything else -- signature verification,
        the intake gate, classification, routing, parse, the MAC, the claim --
        is production code, so a refusal rendered here was rendered by the
        real path."""
        from tests.security.test_github_submit_on_create import install_deps, signed_submit

        install_deps(backend, monkeypatch, requires_human=False, create_request=create_request)
        return signed_submit()

    def test_an_offboarded_requester_is_told_their_directory_account_is_inactive(self, submit_backend, monkeypatch):
        """BLOCKER 3, THE PRESENTATION HALF.

        ``authority._evaluate`` raises ``PolicyBlocked("requester_inactive")``
        for anyone with no active SCIM row -- and unlike the mapping errors
        that share the exception, that fires on an ORDINARY event: every
        offboarded person who submits, or clicks re-request on a message that
        outlived their employment. Uncaught it was a traceback and a silent
        modal, which also discarded the whole point of giving the refusal its
        own reason code.

        The assertion is on the USER-VISIBLE TEXT naming the cause, not on a
        status code: a 200 carrying "something went wrong" would pass a
        status-only check while telling the requester nothing.
        """
        from src.github_jit.policy import PolicyBlocked

        def _blocked(**kwargs):
            raise PolicyBlocked("requester_inactive", "the requester has no active directory identity")

        response = self._submit_with(submit_backend, monkeypatch, create_request=_blocked)

        assert response["statusCode"] == 200
        document = json.loads(response["body"])
        text = document["view"]["blocks"][0]["text"]["text"]
        assert "directory account is no longer active" in text, f"the refusal must name the cause; got {text!r}"

    def test_a_different_policy_reason_gets_its_own_message(self, submit_backend, monkeypatch):
        """NOT ONE CATCH-ALL STRING. ``unknown_role`` and
        ``requester_inactive`` are different operator situations, and
        flattening them here would repeat at the presentation layer exactly
        the mistake the distinct reason codes exist to avoid."""
        from src.github_jit.policy import PolicyBlocked

        def _blocked(**kwargs):
            raise PolicyBlocked("duration_catalog_unconfigured", "unseeded")

        document = json.loads(self._submit_with(submit_backend, monkeypatch, create_request=_blocked)["body"])
        text = document["view"]["blocks"][0]["text"]["text"]
        assert "directory account" not in text
        assert "duration catalog" in text

    def test_an_invalid_duration_catalog_gets_its_own_message_not_the_fallback(self, submit_backend, monkeypatch):
        """``duration_catalog_invalid`` (a seeded catalog that fails shape
        validation) is a DIFFERENT operator situation from
        ``duration_catalog_unconfigured`` (nothing seeded yet) and must not
        collapse into the generic ``({reason})`` fallback string, which names
        the code but gives the requester no actionable text."""
        from src.github_jit.policy import PolicyBlocked

        def _blocked(**kwargs):
            raise PolicyBlocked("duration_catalog_invalid", "bad shape")

        document = json.loads(self._submit_with(submit_backend, monkeypatch, create_request=_blocked)["body"])
        text = document["view"]["blocks"][0]["text"]["text"]
        assert "misconfigured" in text
        assert "(duration_catalog_invalid)" not in text

    def test_an_active_requester_still_submits(self, submit_backend):
        """THE POSITIVE CONTROL. A handler that refused EVERYTHING would pass
        both tests above."""
        from tests.security.test_github_submit_on_create import created_intent_ids, signed_submit

        response = signed_submit()

        assert response["statusCode"] == 200
        assert len(created_intent_ids(submit_backend)) == 1, (
            "an active requester's submission must still reach the authority"
        )
        # An empty 200 closes the modal; a refusal carries `response_action`,
        # never `response_type` (a view_submission may only be answered with
        # an empty body or one carrying `response_action`).
        assert "response_type" not in (response.get("body") or "")

    def test_an_unsigned_submission_creates_nothing(self, monkeypatch):
        """The control. Without it every assertion above is satisfied by a
        boundary that creates an intent for anything it receives."""
        import src.app_identity_boundary as boundary

        from src.handlers import github_jit

        created = []
        monkeypatch.setattr(
            github_jit,
            "boundary_deps",
            lambda **_: (_ for _ in ()).throw(AssertionError("must not be reached")),
        )
        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})

        event = _slack_event(_view_submission_body(), secret="the-wrong-secret")
        response = boundary.handle_slack_request(event)

        assert response["statusCode"] == 401
        assert not created


# ---------------------------------------------------------------------------
# TASK 28: the modal-open path moves to the boundary
# ---------------------------------------------------------------------------


class TestEverySubmissionRefusalIsAValidModalResponse:
    """Each parametrized case drives the REAL boundary (signature verification,
    the intake gate, classification, routing, parse) with only the point that
    raises the refusal swapped out, so a passing test proves the real path.
    """

    def _submit_with(
        self, backend, monkeypatch, *, create_request=None, resolve_identity=None, intake_open=True, **signed
    ):
        from tests.security.test_github_submit_on_create import install_deps, signed_submit

        overrides = {}
        if create_request is not None:
            overrides["create_request"] = create_request
        if resolve_identity is not None:
            overrides["resolve_identity"] = resolve_identity
        install_deps(backend, monkeypatch, requires_human=False, **overrides)
        if not intake_open:
            monkeypatch.delenv(env_var_name("github_jit.accept_requests"), raising=False)
        return signed_submit(**signed)

    def _submit_malformed(self, monkeypatch):
        import src.app_identity_boundary as boundary

        monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")
        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})

        payload = {
            "type": "view_submission",
            "team": {"id": WORKSPACE},
            "api_app_id": "A_CLOUDACCESS",
            "user": {"id": "U_REQUESTER", "team_id": WORKSPACE},
            "trigger_id": "TRIGGER-SUBMIT",
            "view": {
                "id": "V1",
                "callback_id": GITHUB_SUBMIT_CALLBACK,
                "private_metadata": json.dumps({"cloud_provider": "github", "organization_id": "O"}),
                # NO "state" key at all -- this is what `parse_submission` rejects.
            },
        }
        from urllib.parse import urlencode

        body = urlencode({"payload": json.dumps(payload)}).encode()
        return boundary.handle_slack_request(_slack_event(body))

    @staticmethod
    def _assert_valid_modal_refusal(response: dict, *, expected_text: str) -> None:
        assert response["statusCode"] == 200
        document = json.loads(response["body"])

        assert "response_type" not in document, "a view_submission refusal must never carry response_type"
        assert document.get("response_action") == "update", "a view_submission refusal must carry response_action"

        view = document["view"]
        assert view["type"] == "modal"
        assert "submit" not in view, "a refusal modal must not offer a submit button (it is not a form)"
        assert len(view["title"]["text"]) <= 24, "Slack modal titles are capped at 24 characters"
        assert len(view["close"]["text"]) <= 24, "Slack modal close-button text is capped at 24 characters"

        section_text = view["blocks"][0]["text"]["text"]
        assert section_text, "a refusal modal's section text must not be empty"
        assert len(section_text) <= 3000, "Slack section block text is capped at 3000 characters"

        rendered = json.dumps(view)
        assert expected_text in rendered, f"the refusal message must appear in the modal; got {rendered!r}"

    @pytest.mark.parametrize(
        "case",
        [
            "intake_paused",
            "malformed_payload",
            "identity_unresolved",
            "identity_inconsistent",
            "preflight_refused",
            "policy_blocked",
            "authority_refused",
            "core_error",
            "metadata_rejected",
            "subject_mismatch",
            "route_inconsistent",
            "actor_mismatch",
            "commit_inconsistent",
        ],
    )
    def test_every_refusal_branch_is_a_valid_modal(self, submit_backend, monkeypatch, case):
        """ONE parametrized test covering every refusal branch named in the
        brief, rather than a family of near-identical methods."""
        import src.app_identity_boundary as boundary

        if case == "intake_paused":
            response = self._submit_with(submit_backend, monkeypatch, intake_open=False)
            expected_text = "paused right now"

        elif case == "malformed_payload":
            response = self._submit_malformed(monkeypatch)
            expected_text = "could not be read"

        elif case == "identity_unresolved":
            from src.handlers.github_jit import IdentityUnresolved

            def _unresolved(*, slack_user_id, organization_id):
                raise IdentityUnresolved("corporate_identity_unavailable")

            response = self._submit_with(submit_backend, monkeypatch, resolve_identity=_unresolved)
            expected_text = "corporate_identity_unavailable"

        elif case == "identity_inconsistent":
            from src.github_jit.authority import RequesterIdentityInconsistent

            def _inconsistent(**kwargs):
                raise RequesterIdentityInconsistent("evidence_ref does not match requester_email")

            response = self._submit_with(submit_backend, monkeypatch, create_request=_inconsistent)
            expected_text = "could not verify your identity"

        elif case == "preflight_refused":
            from src.handlers.github_jit import PreflightRefused, PreflightRefusal

            def _refused(**kwargs):
                raise PreflightRefused(PreflightRefusal("already_has_access", "You already have this access."))

            response = self._submit_with(submit_backend, monkeypatch, create_request=_refused)
            expected_text = "You already have this access."

        elif case == "policy_blocked":
            from src.github_jit.policy import PolicyBlocked

            def _blocked(**kwargs):
                raise PolicyBlocked("requester_inactive", "the requester has no active directory identity")

            response = self._submit_with(submit_backend, monkeypatch, create_request=_blocked)
            expected_text = "directory account is no longer active"

        elif case == "authority_refused":
            from src.github_jit.authority import AuthorityRefused

            def _refused(**kwargs):
                raise AuthorityRefused("some_reason", "This request was refused by the authority.")

            response = self._submit_with(submit_backend, monkeypatch, create_request=_refused)
            expected_text = "This request was refused by the authority."

        elif case == "core_error":
            from src.core.errors import CoreError

            def _refused(**kwargs):
                raise CoreError("boom")

            response = self._submit_with(submit_backend, monkeypatch, create_request=_refused)
            expected_text = "This request was refused."

        elif case == "metadata_rejected":
            # Spec §8 row 3.
            response = self._submit_with(
                submit_backend, monkeypatch, metadata={"cloud_provider": "github", "organization_id": "O"}
            )
            expected_text = boundary.GITHUB_FORM_STALE_MESSAGE

        elif case == "subject_mismatch":
            # Spec §8 row 7, the new §6.3 text.
            response = self._submit_with(submit_backend, monkeypatch, shown=("1", "shown-login"))
            expected_text = "Your GitHub identity changed while this form was open"

        elif case == "route_inconsistent":
            # Spec §8 row 10: the stored decision is gone, so the route cannot be derived.
            from tests.security.test_github_submit_on_create import AUTHORITY_TABLE, install_deps, submit_deps

            real = submit_deps(submit_backend, requires_human=False).create_request

            def _drop_decision(**kwargs):
                record = real(**kwargs)
                boto3.resource("dynamodb", region_name="us-east-1").Table(AUTHORITY_TABLE).delete_item(
                    Key={"pk": f"INTENT#{record.intent.intent_id}", "sk": "EVIDENCE#decision"}
                )
                return record

            install_deps(submit_backend, monkeypatch, requires_human=False, create_request=_drop_decision)
            from tests.security.test_github_submit_on_create import signed_submit

            response = signed_submit()
            expected_text = boundary.GITHUB_SUBMIT_FAILED_MESSAGE

        elif case == "actor_mismatch":
            # Spec §8 row 12 (the actor guard).
            import types

            from tests.security.test_github_submit_on_create import install_deps, signed_submit, submit_deps

            real = submit_deps(submit_backend, requires_human=False).create_request

            def _other_actor(**kwargs):
                record = real(**kwargs)
                return types.SimpleNamespace(
                    intent=types.SimpleNamespace(intent_id=record.intent.intent_id, actor_id="U_OTHER"),
                    evaluation=record.evaluation,
                )

            install_deps(submit_backend, monkeypatch, requires_human=False, create_request=_other_actor)
            response = signed_submit()
            expected_text = boundary.GITHUB_SUBMIT_FAILED_MESSAGE

        else:
            # Spec §8 row 12 (the commit's own inconsistent_state).
            assert case == "commit_inconsistent"
            from src.security import submission_dispatch
            from tests.security.test_github_submit_on_create import signed_submit

            def _refuse(**kwargs):
                raise submission_dispatch.SubmissionRefused("inconsistent_state", "x")

            monkeypatch.setattr(submission_dispatch, "commit_submission", _refuse)
            response = signed_submit()
            expected_text = boundary.GITHUB_SUBMIT_FAILED_MESSAGE

        self._assert_valid_modal_refusal(response, expected_text=expected_text)

    @pytest.mark.parametrize("case", ["no_budget_before_claim", "claim_in_progress", "policy_floor", "commit_busy"])
    def test_every_form_stays_open_branch_is_a_valid_errors_response(self, submit_backend, monkeypatch, case):
        """Spec §8 rows 4, 6, 8 and 11: a retryable condition keeps the form OPEN
        with a field error, never a dead-end update."""
        import src.app_identity_boundary as boundary

        from src.security import submission_dispatch
        from src.security.deadline import Deadline
        from src.security.store import EvidenceReplayStore
        from tests.security.test_github_submit_on_create import (
            REPLAY_TABLE,
            claim_key_for,
            install_deps,
            signed_submit,
            submit_deps,
        )

        clock = {"now": 0.0}
        deadline = Deadline.start(0.0, clock=lambda: clock["now"])
        if case == "no_budget_before_claim":
            clock["now"] = 1.8
            expected = boundary.GITHUB_SUBMIT_BUSY_MESSAGE
        elif case == "claim_in_progress":
            EvidenceReplayStore(table_name=REPLAY_TABLE, region_name="us-east-1").begin_claim(
                claim_key_for(), claimant="the-other-invocation", now=boundary._now()
            )
            expected = boundary.GITHUB_SUBMIT_IN_PROGRESS_MESSAGE
        elif case == "policy_floor":
            real = submit_deps(submit_backend, requires_human=False).resolve_identity

            def _slow(*, slack_user_id, organization_id):
                clock["now"] += 1.2
                return real(slack_user_id=slack_user_id, organization_id=organization_id)

            install_deps(submit_backend, monkeypatch, requires_human=False, resolve_identity=_slow)
            expected = boundary.GITHUB_SUBMIT_BUSY_MESSAGE
        else:

            def _busy(**kwargs):
                raise submission_dispatch.SubmissionRefused("busy", "x")

            monkeypatch.setattr(submission_dispatch, "commit_submission", _busy)
            expected = boundary.GITHUB_SUBMIT_BUSY_MESSAGE

        response = signed_submit(deadline=deadline)

        assert response["statusCode"] == 200
        document = json.loads(response["body"])
        assert document["response_action"] == "errors"
        assert "response_type" not in document
        assert document["errors"] == {"repository_block": expected}

    def test_the_identity_inconsistent_refusal_never_logs_the_email(self, submit_backend, monkeypatch, caplog):
        """Round 2 (Opus review), item 3's logging requirement: ERROR-level,
        named ``github_jit.submission.identity_inconsistent``, and NEVER the
        requester's email -- even though the raised exception's own message
        happens to carry one. The boundary must author its OWN log text
        rather than interpolate ``str(exception)``, because the exception
        message is not a value this code controls once ``create_request``
        starts embedding a caller's data in it.
        """
        import logging

        from src.github_jit.authority import RequesterIdentityInconsistent

        email_that_must_never_appear = "dana@acme.example"

        def _inconsistent(**kwargs):
            raise RequesterIdentityInconsistent(
                f"evidence_ref does not match requester_email={email_that_must_never_appear}"
            )

        with caplog.at_level(logging.ERROR):
            response = self._submit_with(submit_backend, monkeypatch, create_request=_inconsistent)

        self._assert_valid_modal_refusal(response, expected_text="could not verify your identity")

        error_records = [record for record in caplog.records if record.levelno >= logging.ERROR]
        assert any(record.message == "github_jit.submission.identity_inconsistent" for record in error_records), (
            f"expected the named ERROR log line; got {[r.message for r in error_records]}"
        )
        for record in caplog.records:
            assert email_that_must_never_appear not in record.getMessage(), (
                "the requester's email must never reach a log line, even via the exception's own message"
            )

    def test_a_bare_value_error_from_create_request_is_not_reported_as_identity_inconsistent(
        self, submit_backend, monkeypatch
    ):
        """THE CONTROL for the narrow catch. ``create_request`` (and the
        ``GrantIntent``/``VerifiedGitHubIdentity`` models it builds) can raise
        a PLAIN ``ValueError`` for reasons that have nothing to do with
        identity -- a bad duration, an empty organization id. Catching a bare
        ``ValueError`` in the boundary would misreport every one of those as
        "could not verify your identity", hiding the real defect behind a
        misleading message. ``RequesterIdentityInconsistent`` is a
        ``ValueError`` SUBCLASS specifically so this distinction is
        catchable; this test proves the boundary actually draws it, not just
        that the subclass exists.
        """

        def _plain_value_error(**kwargs):
            raise ValueError("requested_duration_hours must be an int")

        # A plain ValueError is NOT caught anywhere in
        # handle_github_jit_submission's except chain, so it propagates as an
        # uncaught exception -- Lambda's own 500, not this handler's modal
        # refusal. THAT is the observable difference a broadened
        # `except ValueError` would erase: it would instead be caught here
        # and misreported as "could not verify your identity", hiding a real
        # defect (a bad duration) behind an identity-shaped message.
        with pytest.raises(ValueError, match="requested_duration_hours"):
            self._submit_with(submit_backend, monkeypatch, create_request=_plain_value_error)

    def test_every_non_empty_submission_response_carries_response_action(self, submit_backend, monkeypatch):
        """BEHAVIORAL SPOT-CHECK across exactly two live branches
        (intake-paused, authority-refused) -- NOT the general guard against a
        future untested branch; see ``test_every_return_is_a_modal_refusal_or_the_empty_200``
        below for that. Every non-empty response observed from these two real
        runs of the boundary must carry ``response_action``, never
        ``response_type``."""
        from src.github_jit.authority import AuthorityRefused

        def _refused(**kwargs):
            raise AuthorityRefused("some_reason", "refused")

        cases = [
            self._submit_with(submit_backend, monkeypatch, intake_open=False),
            self._submit_with(submit_backend, monkeypatch, create_request=_refused),
        ]

        for response in cases:
            body = response.get("body") or ""
            if not body:
                continue  # An empty 200 (success) is the other valid answer.
            document = json.loads(body)
            assert "response_action" in document, (
                f"a non-empty submission response must carry response_action: {document!r}"
            )
            assert "response_type" not in document

    def test_every_return_is_a_modal_refusal_or_the_empty_200(self):
        """THE STRUCTURAL GUARD for every future refusal branch, not just the
        ones enumerated in ``test_every_refusal_branch_is_a_valid_modal``
        above (a two-branch spot-check is all
        ``test_every_non_empty_submission_response_carries_response_action``
        drives; mutation proved it passes a reverted branch it never
        exercises -- see Troubleshooting.md).

        Parses the source of both submit handlers and of the claim and commit
        steps they share, and inspects EVERY ``return`` statement: each one must
        either call ``_modal_refusal(...)`` or be the exact empty-200
        success literal ``{"statusCode": 200, "body": "", "headers": {}}``.
        Anything else fails -- a bare ``_ephemeral(...)`` call, an aliased
        ``boundary._ephemeral(...)`` (an ``ast.Attribute``, not just
        ``ast.Name``), or a brand new helper that hand-builds a
        ``response_type`` body inline -- because this walks the RETURNED
        VALUE'S shape, not a call to one banned name.
        """
        import ast
        import inspect

        import src.app_identity_boundary as boundary

        functions = []
        for function in (
            boundary.handle_github_jit_submission,
            boundary.handle_github_team_submission,
            boundary._claim_view,
            boundary._commit_and_answer,
        ):
            (function_def,) = ast.parse(inspect.getsource(function)).body
            functions.append(function_def)

        def _is_modal_refusal_call(node: ast.AST) -> bool:
            if not isinstance(node, ast.Call):
                return False
            func = node.func
            # Bare `_modal_refusal(...)`/`_modal_errors(...)` or an aliased
            # `boundary._modal_refusal(...)`: both build a valid response_action body.
            # ``_transport_busy`` is pinned below to return ``_modal_errors(...)`` itself.
            allowed = {"_modal_refusal", "_modal_errors", "_transport_busy"}
            if isinstance(func, ast.Name):
                return func.id in allowed
            if isinstance(func, ast.Attribute):
                return func.attr in allowed
            return False

        def _is_empty_200_literal(node: ast.AST) -> bool:
            if not isinstance(node, ast.Dict):
                return False
            pairs = {}
            for key, value in zip(node.keys, node.values, strict=True):
                if not isinstance(key, ast.Constant):
                    return False
                pairs[key.value] = value
            if set(pairs) != {"statusCode", "body", "headers"}:
                return False
            status = pairs["statusCode"]
            body = pairs["body"]
            headers = pairs["headers"]
            return (
                isinstance(status, ast.Constant)
                and status.value == 200
                and isinstance(body, ast.Constant)
                and body.value == ""
                and isinstance(headers, ast.Dict)
                and not headers.keys
            )

        def _calls(node: ast.AST, name: str) -> bool:
            return isinstance(node, ast.Call) and getattr(node.func, "id", None) == name

        def _claim_answers(function_def) -> set:
            """Names that only ever hold what ``_claim_view(...)`` returned."""
            values: dict[str, list] = {}
            for node in ast.walk(function_def):
                if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    for target in targets:
                        for name in ast.walk(target):
                            if isinstance(name, ast.Name):
                                values.setdefault(name.id, []).append(node.value)
            return {name for name, held in values.items() if all(_calls(value, "_claim_view") for value in held)}

        def _is_shared_step(node: ast.AST, answers: set) -> bool:
            """The answer of a step walked here too."""
            if isinstance(node, ast.Name):
                return node.id in answers
            return _calls(node, "_commit_and_answer")

        bad_returns = []
        for function_def in functions:
            answers = _claim_answers(function_def)
            for node in ast.walk(function_def):
                if not isinstance(node, ast.Return) or node.value is None:
                    continue
                # "No answer yet, go on": only the claim step may say that.
                if function_def.name == "_claim_view":
                    if isinstance(node.value, ast.Constant) and node.value.value is None:
                        continue
                if _is_modal_refusal_call(node.value) or _is_empty_200_literal(node.value):
                    continue
                if _is_shared_step(node.value, answers):
                    continue
                bad_returns.append((function_def.name, node.lineno))

        assert not bad_returns, (
            "every return of a submit path must be a _modal_refusal(...) or "
            f"_modal_errors(...) call or the exact empty-200 literal (found {len(bad_returns)} return(s) that are "
            "neither -- Slack rejects a response_type body for a view_submission and shows a "
            "generic connection error)"
        )

    def test_the_transport_busy_helper_returns_a_modal_errors_answer(self):
        import ast
        import inspect

        import src.app_identity_boundary as boundary

        (function_def,) = ast.parse(inspect.getsource(boundary._transport_busy)).body
        returns = [node.value for node in ast.walk(function_def) if isinstance(node, ast.Return)]
        assert len(returns) == 1
        assert isinstance(returns[0], ast.Call) and returns[0].func.id == "_modal_errors"

    @pytest.mark.parametrize("failure", ["slack_api_error", "record_fails"])
    def test_a_receipt_failure_answers_with_a_valid_modal_update(self, submit_backend, monkeypatch, failure):
        """Rows 13 and 14: a committed request whose status DM failed still answers a valid view response."""
        document = json.loads(
            TestAFailedReceiptKeepsTheRequestAndNeverSaysTryAgain()._submit_with(
                submit_backend, monkeypatch, failure=failure
            )["body"]
        )

        assert document["response_action"] == "update"
        assert "response_type" not in document


def test_a_failed_receipt_post_leaves_a_live_request_with_no_coordinate_and_no_confirmation_evidence(
    submit_backend, monkeypatch
):
    """The receipt moved after the commit, so a Slack failure no longer refuses the modal:
    a REAL authority write lands, the submission and PENDING row commit, and the failed
    post leaves no ``slack_confirmation`` evidence and no protected coordinate. ``attempted``
    makes the post's failure part of the premise; without it the absence assertions would
    hold trivially for a flow that never posted at all.
    """
    from slack_sdk.errors import SlackApiError

    from tests.security.test_github_submit_on_create import install_deps, only_intent, signed_submit

    attempted = []
    real_api_call = submit_backend.slack.api_call

    def _failing_post(api_method, **kwargs):
        if api_method == "chat.postMessage":
            attempted.append(kwargs["json"]["channel"])
            raise SlackApiError("boom", {"ok": False, "error": "internal_error"})
        return real_api_call(api_method, **kwargs)

    monkeypatch.setattr(submit_backend.slack, "api_call", _failing_post)
    install_deps(submit_backend, monkeypatch, requires_human=False)

    response = signed_submit()

    assert response["statusCode"] == 200
    intent_id = only_intent(submit_backend)
    assert attempted == ["U_REQUESTER"], "the receipt post must have been attempted"
    assert submit_backend.authority.read_evidence(intent_id, "submission") is not None
    assert submit_backend.authority.read_pending(intent_id) is not None
    assert submit_backend.authority.read_evidence(intent_id, "slack_confirmation") is None, (
        "a post that raised must leave no confirmation evidence behind"
    )
    assert submit_backend.protected.lookup("C1", "111.222") is None, (
        "and no protected coordinate either -- F has nothing to re-render"
    )


class TestAFailedReceiptKeepsTheRequestAndNeverSaysTryAgain:
    """Spec §7.3, rows 13 and 14: the request STANDS when the receipt fails, so the modal
    answer is a refusal-shaped status message that must never invite a resubmit."""

    def _submit_with(self, backend, monkeypatch, *, failure, requires_human=False):
        from tests.security.test_github_submit_on_create import install_deps, signed_submit

        if failure == "slack_api_error":
            backend.slack.raise_on("chat.postMessage")
        elif failure == "ok_without_ts":
            monkeypatch.setattr(backend.slack, "_response", {"ok": True, "channel": "C1"})
        else:
            assert failure == "record_fails"

            def _no_record(*args, **kwargs):
                from botocore.exceptions import ClientError

                raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, "PutItem")

            monkeypatch.setattr(backend.protected, "record", _no_record)
        install_deps(backend, monkeypatch, requires_human=requires_human)
        return signed_submit()

    @pytest.mark.parametrize("route", ["execute", "approval"])
    @pytest.mark.parametrize("failure", ["slack_api_error", "ok_without_ts", "record_fails"])
    def test_the_request_stands_and_the_modal_answer_never_says_try_again(
        self, submit_backend, monkeypatch, failure, route
    ):
        from src.app_identity_boundary import GITHUB_SUBMITTED_NO_STATUS_MESSAGE
        from tests.security.test_github_submit_on_create import (
            authority_invokes,
            followups,
            only_intent,
            refusal_text,
        )

        response = self._submit_with(submit_backend, monkeypatch, failure=failure, requires_human=route == "approval")

        document = json.loads(response["body"])
        assert document.get("response_action") == "update"
        assert "response_type" not in document
        assert refusal_text(response) == GITHUB_SUBMITTED_NO_STATUS_MESSAGE
        assert "try again" not in json.dumps(document).lower()
        intent_id = only_intent(submit_backend)
        assert submit_backend.authority.read_pending(intent_id) is not None
        assert followups(submit_backend) == [intent_id]
        assert authority_invokes(submit_backend) == ([intent_id] if route == "execute" else [])


def _block_suggestion_body(*, action_id: str = "repository_select", value: str = "acme") -> bytes:
    """A ``block_suggestion``. NOTE THE SHAPE: ``action_id`` is TOP-LEVEL.

    There is no ``actions`` array, which is precisely why
    ``_describe_payload``'s existing ``actions[0].action_id`` prefix check
    cannot see one -- and why this needed a predicate of its own rather than a
    wider version of the ``github_jit_*`` rule.
    """
    from urllib.parse import urlencode

    payload = {
        "type": "block_suggestion",
        "team": {"id": WORKSPACE},
        "user": {"id": "U_REQUESTER", "team_id": WORKSPACE},
        "action_id": action_id,
        "block_id": "repository_block",
        "value": value,
        "view": {"id": "V1", "callback_id": "details_submit_modal"},
    }
    return urlencode({"payload": json.dumps(payload)}).encode()


def _system_select_body(*, provider: str = "github", user_id: str = "U_REQUESTER") -> bytes:
    """The FIRST modal's submission -- 'which cloud provider'.

    Its ``private_metadata`` names NO provider (the provider is what this
    screen is selecting), which is why ``_is_github_submission`` cannot
    classify it and why it needs a predicate keyed on the SELECTED OPTION.
    """
    from urllib.parse import urlencode

    payload = {
        "type": "view_submission",
        "team": {"id": WORKSPACE},
        "user": {"id": user_id, "team_id": WORKSPACE},
        "trigger_id": "TRIGGER-SYSTEM",
        "view": {
            "id": "V0",
            "callback_id": "system_select_modal",
            "private_metadata": "",
            "state": {"values": {"system_block": {"system_select": {"selected_option": {"value": provider}}}}},
        },
    }
    return urlencode({"payload": json.dumps(payload)}).encode()


def _stub_boundary_deps(monkeypatch):
    """The Task 28 routing tests are about WHICH PROCESS answers, not about
    the bundle -- ``boundary_deps`` has its own tests, and building it here
    would only assert that six env vars are set."""
    import types

    from src.github_jit.org_config import GitHubOrganization, OrganizationConfig

    sentinel = types.SimpleNamespace(
        organizations=OrganizationConfig((GitHubOrganization("10000001", "acmesecurity"),))
    )
    monkeypatch.setattr("src.handlers.github_jit.boundary_deps", lambda: sentinel)
    return sentinel


class TestTheRepositoryPickerIsServedByTheBoundary:
    """INGRESS (D). The ONLY ingress that genuinely needs the catalog table.

    ``handle_repository_options`` reads the published catalog snapshot. The
    general Slack Lambda holds no grant on that table and no
    ``GITHUB_CATALOG_TABLE`` -- design section 3, pinned in
    ``tests/terraform`` -- so served from ``main`` this is AccessDenied, and
    the requester sees a picker that spins forever.

    Synchronous request/response: no ``trigger_id``, no lazy listener, no
    3-second modal budget. Slack wants ``{"options": [...]}`` as the HTTP
    body.
    """

    def test_a_repository_suggestion_is_answered_here_and_never_forwarded(self, monkeypatch):
        import src.app_identity_boundary as boundary

        forwarded = {}
        monkeypatch.setattr(boundary, "_forward", lambda event, token: forwarded.setdefault("hit", True) or {})
        monkeypatch.setattr(boundary, "_get_signer", lambda: type("S", (), {"sign": staticmethod(lambda a: "t")})())
        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})
        deps_sentinel = _stub_boundary_deps(monkeypatch)

        # A catalog only the BOUNDARY could read: this repository name exists
        # nowhere else in the test, so seeing it in the response proves the
        # options came from this process's catalog rather than from anything
        # the general handler could have produced.
        used = {}

        def _fake_options(ack, body, _deps=None, **_):
            used["deps"] = _deps
            ack(
                options=[
                    {
                        "text": {"type": "plain_text", "text": "boundary-served-repo"},
                        "value": "512400777",
                    }
                ]
            )

        monkeypatch.setattr("src.handlers.github_jit.handle_repository_options", _fake_options)

        response = boundary.handle_slack_request(_slack_event(_block_suggestion_body()))

        assert "hit" not in forwarded, (
            "a repository suggestion must NOT reach the general Slack Lambda: it holds no "
            "grant on the catalog table and would answer AccessDenied"
        )
        assert response["statusCode"] == 200
        options = json.loads(response["body"])["options"]
        assert [option["value"] for option in options] == ["512400777"]
        assert options[0]["text"]["text"] == "boundary-served-repo"
        # THE BOUNDARY bundle, not the general one: default_deps builds its
        # catalog store from a variable this feature keeps off the general
        # Lambda, so passing it here would reintroduce the dead end.
        assert used["deps"] is deps_sentinel, (
            "the picker must read through boundary_deps() -- default_deps() is the general "
            "Lambda's bundle and cannot reach the catalog table"
        )

    def test_the_query_the_requester_typed_reaches_the_picker(self, monkeypatch):
        """The picker filters on ``body["value"]``. A boundary that dropped it
        would return the whole catalog and look like it worked."""
        import src.app_identity_boundary as boundary

        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})
        _stub_boundary_deps(monkeypatch)
        seen = {}

        def _fake_options(ack, body, _deps=None, **_):
            seen["value"] = body.get("value")
            ack(options=[])

        monkeypatch.setattr("src.handlers.github_jit.handle_repository_options", _fake_options)

        boundary.handle_slack_request(_slack_event(_block_suggestion_body(value="terraform")))

        assert seen["value"] == "terraform"

    def test_a_non_github_suggestion_still_forwards_to_the_general_handler(self, monkeypatch):
        """THE CONTROL. ``account_select`` reads the ACCOUNTS table, which is
        the general handler's to read -- diverting it here would take a
        working AWS/Tencent/Alicloud picker off the process that serves it."""
        import src.app_identity_boundary as boundary

        forwarded = {}
        monkeypatch.setattr(
            boundary,
            "_forward",
            lambda event, token: forwarded.setdefault("hit", True) or {"statusCode": 200, "body": "{}"},
        )
        monkeypatch.setattr(boundary, "_get_signer", lambda: type("S", (), {"sign": staticmethod(lambda a: "t")})())
        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})
        _stub_boundary_deps(monkeypatch)

        called = {}
        monkeypatch.setattr(
            "src.handlers.github_jit.handle_repository_options",
            lambda ack, body, _deps=None, **_: called.setdefault("hit", True),
        )

        boundary.handle_slack_request(_slack_event(_block_suggestion_body(action_id="account_select")))

        assert forwarded.get("hit") is True
        assert "hit" not in called, "the GitHub picker must not answer an accounts suggestion"

    def test_a_permission_suggestion_forwards_to_the_general_handler(self, monkeypatch):
        """The type-ahead permission picker reads the accounts table, so like ``account_select`` it is main's."""
        import src.app_identity_boundary as boundary

        forwarded = {}
        monkeypatch.setattr(
            boundary,
            "_forward",
            lambda event, token: forwarded.setdefault("hit", True) or {"statusCode": 200, "body": "{}"},
        )
        monkeypatch.setattr(boundary, "_get_signer", lambda: type("S", (), {"sign": staticmethod(lambda a: "t")})())
        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})
        _stub_boundary_deps(monkeypatch)

        called = {}
        monkeypatch.setattr(
            "src.handlers.github_jit.handle_repository_options",
            lambda ack, body, _deps=None, **_: called.setdefault("hit", True),
        )

        boundary.handle_slack_request(_slack_event(_block_suggestion_body(action_id="permission_select")))

        assert forwarded.get("hit") is True
        assert "hit" not in called


class TestTheProviderScreenRoutesGithubToTheBoundary:
    """INGRESS (C). THE ONE THE TASK MAP MISSED, and without it (A), (B) and
    (D) still dead-end.

    Selecting "GitHub" on the first modal submits ``system_select_modal``,
    whose handler calls ``_ack_github_details_modal`` ->
    ``deps.resolve_identity`` -> a CATALOG read. On the general Lambda that is
    AccessDenied.

    KEYED ON THE SELECTED OPTION, NEVER ON THE CALLBACK. Every provider's
    first screen is ``system_select_modal``; a callback-only rule would divert
    AWS, Tencent and Alicloud into a path that cannot serve them. This is the
    same shared-callback trap ``_is_github_submission``'s docstring names.
    """

    def test_selecting_github_is_answered_by_the_boundary(self, monkeypatch):
        import src.app_identity_boundary as boundary

        forwarded = {}
        monkeypatch.setattr(boundary, "_forward", lambda event, token: forwarded.setdefault("hit", True) or {})
        monkeypatch.setattr(boundary, "_get_signer", lambda: type("S", (), {"sign": staticmethod(lambda a: "t")})())
        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})
        deps_sentinel = _stub_boundary_deps(monkeypatch)

        used = {}

        def _fake_ack_details(ack, body, _deps=None):
            used["deps"] = _deps
            ack(
                response_action="update",
                view={
                    "type": "modal",
                    "callback_id": "details_submit_modal",
                    "private_metadata": json.dumps({"cloud_provider": "github"}),
                },
            )

        monkeypatch.setattr("src.handlers.modals._ack_github_details_modal", _fake_ack_details)

        response = boundary.handle_slack_request(_slack_event(_system_select_body()))

        assert "hit" not in forwarded, (
            "the github details screen resolves identity from the catalog; the general Slack Lambda cannot read it"
        )
        assert response["statusCode"] == 200
        document = json.loads(response["body"])
        assert document["response_action"] == "update"
        assert document["view"]["callback_id"] == "details_submit_modal"
        assert json.loads(document["view"]["private_metadata"])["cloud_provider"] == "github"
        assert used["deps"] is deps_sentinel, (
            "the details screen resolves identity from the catalog and must do it through boundary_deps()"
        )

    def test_the_actor_comes_from_the_assertion_not_the_payload(self, monkeypatch):
        """The alice/malice shape, on the screen that resolves an identity.

        THE TWO SOURCES MUST DIFFER OR THIS TEST PROVES NOTHING. In an
        ordinary request the assertion's ``actor_id`` is recovered FROM the
        body's ``user.id``, so they agree and an implementation that read the
        body would pass. So the assertion is forced to a different actor here:
        only an implementation that takes the ASSERTED one answers
        ``U_ASSERTED``. This is the "would be correct anyway without the
        guard" shape, made discriminating.
        """
        import src.app_identity_boundary as boundary
        from src.security.slack_ingress import SlackAssertion

        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})
        _stub_boundary_deps(monkeypatch)

        monkeypatch.setattr(
            "src.security.slack_ingress.assert_slack_request",
            lambda event, **kwargs: SlackAssertion(
                actor_id="U_ASSERTED",
                workspace_id=WORKSPACE,
                body_sha256="0" * 64,
                signed_at=int(time.time()),
                is_github_jit=False,
                action_id=None,
            ),
        )

        seen = {}

        def _fake_ack_details(ack, body, _deps=None):
            seen["user"] = body["user"]["id"]
            ack(response_action="update", view={"type": "modal"})

        monkeypatch.setattr("src.handlers.modals._ack_github_details_modal", _fake_ack_details)

        boundary.handle_slack_request(_slack_event(_system_select_body(user_id="U_MALICE")))

        assert seen["user"] == "U_ASSERTED", (
            "the identity must be resolved for the SIGNED actor. The body claims U_MALICE; "
            "only the assertion's actor is evidence, and reading the body here is the "
            "alice/malice substitution this repo has shipped before"
        )

    @pytest.mark.parametrize("provider", ["aws", "tencent", "alicloud"])
    def test_the_three_existing_providers_still_forward_untouched(self, monkeypatch, provider):
        """THE REGRESSION GUARD THE TASK CALLED THE BIGGEST RISK.

        ``/cloudaccess`` serves AWS, Tencent and Alicloud in production today.
        Each one's provider screen must still reach the general handler, with
        the ORIGINAL event, and must never touch the GitHub details path.
        """
        import src.app_identity_boundary as boundary

        forwarded = {}
        monkeypatch.setattr(
            boundary,
            "_forward",
            lambda event, token: forwarded.setdefault("event", event) or {"statusCode": 200, "body": "{}"},
        )
        monkeypatch.setattr(boundary, "_get_signer", lambda: type("S", (), {"sign": staticmethod(lambda a: "t")})())
        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})
        _stub_boundary_deps(monkeypatch)

        github_path = {}
        monkeypatch.setattr(
            "src.handlers.modals._ack_github_details_modal",
            lambda ack, body, _deps=None: github_path.setdefault("hit", True),
        )

        event = _slack_event(_system_select_body(provider=provider))
        boundary.handle_slack_request(event)

        assert "hit" not in github_path, f"{provider} must never reach the GitHub details path"
        assert forwarded.get("event") is not None, f"{provider} must still reach the general handler"
        assert forwarded["event"]["body"] == event["body"], (
            "the general handler must receive the ORIGINAL signed body -- a reshaped one would not verify"
        )


def test_the_boundary_forwards_the_tenant_step_to_main(monkeypatch):
    from urllib.parse import urlencode

    import src.app_identity_boundary as boundary

    forwarded = []
    monkeypatch.setattr(boundary, "_forward", lambda event, token: forwarded.append(event) or {"statusCode": 200})
    monkeypatch.setattr(boundary, "_get_signer", lambda: type("S", (), {"sign": staticmethod(lambda a: "t")})())
    monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})
    _stub_boundary_deps(monkeypatch)
    payload = {
        "type": "view_submission",
        "team": {"id": WORKSPACE},
        "user": {"id": "U_REQUESTER", "team_id": WORKSPACE},
        "view": {
            "id": "V1",
            "callback_id": "provider_group_select_modal",
            "private_metadata": json.dumps({"group": "group:azure"}),
            "state": {
                "values": {
                    "provider_group_block": {"provider_group_select": {"selected_option": {"value": "azure-dev"}}}
                }
            },
        },
    }
    event = _slack_event(urlencode({"payload": json.dumps(payload)}).encode())
    boundary.handle_slack_request(event)
    assert [item["body"] for item in forwarded] == [event["body"]]


# ---------------------------------------------------------------------------
# The second GitHub organization: the org step, the MAC-bound picker
# ---------------------------------------------------------------------------

ORG_A = "10000001"
ORG_B = "100000002"
ORG_KEY = b"k" * 32
ORG_NOW = datetime(2026, 12, 14, 12, 0, tzinfo=UTC)
PAUSED_COPY = (
    "GitHub access requests for this organization are paused right now. Existing grants are "
    "unaffected and will still expire and be revoked on schedule."
)


def _org_deps(*, orgs=("both",), catalogs=None):
    """A real ``github_jit.Deps`` with the REAL minter and verifier on a fixed key and clock.

    ``resolved`` records every resolver call, so a test can prove WHICH org's
    identity snapshot was asked for."""
    import types

    from src.github_jit.models import VerifiedGitHubIdentity
    from src.github_jit.org_config import GitHubOrganization, OrganizationConfig
    from src.handlers import github_jit
    from src.security.modal_metadata import mint_metadata, verify_metadata

    members = [GitHubOrganization(ORG_A, "acmesecurity")]
    if orgs == ("both",):
        members.append(GitHubOrganization(ORG_B, "acme-playground"))
    organizations = OrganizationConfig(tuple(members))
    catalogs = catalogs or {
        ORG_A: [("A1", "acmesecurity/alpha")],
        ORG_B: [("B1", "acme-playground/beta")],
    }
    resolved: list[dict] = []

    def _resolve(*, slack_user_id, organization_id):
        resolved.append({"slack_user_id": slack_user_id, "organization_id": organization_id})
        identity = VerifiedGitHubIdentity(
            actor_id=slack_user_id, github_user_id="1234", github_login="alice", evidence_ref="saml:alice@example.com"
        )
        return github_jit.SlackRequesterResolution(identity=identity, corporate_email="alice@example.com")

    def _read_catalog(*, organization_id):
        rows = [
            types.SimpleNamespace(repository_id=rid, name=name, writable=True)
            for rid, name in catalogs[organization_id]
        ]
        return types.SimpleNamespace(repositories=tuple(rows))

    def _verify(metadata, *, actor_id, view_id):
        return verify_metadata(
            metadata, key=ORG_KEY, actor_id=actor_id, view_id=view_id, now_epoch=int(ORG_NOW.timestamp())
        )

    deps = github_jit.Deps(
        resolve_identity=_resolve,
        read_catalog=_read_catalog,
        load_inputs=None,
        create_request=None,
        post_confirmation=None,
        read_entitlement=None,
        read_prior=None,
        organization_id=ORG_A,
        organizations=organizations,
        now=ORG_NOW,
        mint_modal_metadata=functools.partial(mint_metadata, key=ORG_KEY),
        verify_modal_metadata=_verify,
    )
    deps.resolved = resolved
    return deps


def _org_boundary(monkeypatch, deps, *, flag):
    """Wire the boundary to ``deps``; ``flag`` sets the multi-org rollout variable."""
    import src.app_identity_boundary as boundary
    from src.handlers import github_jit

    monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})
    monkeypatch.setattr(github_jit, "boundary_deps", lambda **_: deps)
    monkeypatch.setenv(env_var_name("github_jit.multi_org_picker"), "true" if flag else "false")
    return boundary


def _org_select_body(value: str, *, user_id: str = "U_REQUESTER") -> bytes:
    from urllib.parse import urlencode

    payload = {
        "type": "view_submission",
        "team": {"id": WORKSPACE},
        "user": {"id": user_id, "team_id": WORKSPACE},
        "trigger_id": "TRIGGER-ORG",
        "view": {
            "id": "V0",
            "callback_id": "github_org_select_modal",
            "private_metadata": "",
            "state": {"values": {"github_org_block": {"github_org_select": {"selected_option": {"value": value}}}}},
        },
    }
    return urlencode({"payload": json.dumps(payload)}).encode()


def _minted_org_blob(*, org: str, actor: str = "U_REQUESTER", view_id: str = "V9") -> dict:
    from src.security.modal_metadata import mint_metadata

    return mint_metadata(
        key=ORG_KEY,
        organization_id=org,
        shown_subject={"github_user_id": "1234", "github_login": "alice"},
        actor_id=actor,
        view_id=view_id,
        issued_at=int(ORG_NOW.timestamp()),
    )


def _picker_event(metadata, *, user_id: str = "U_REQUESTER", view_id: str = "V9", value: str = "") -> dict:
    from urllib.parse import urlencode

    view = {"id": view_id, "callback_id": "details_submit_modal"}
    if metadata is not None:
        view["private_metadata"] = metadata if isinstance(metadata, str) else json.dumps(metadata)
    payload = {
        "type": "block_suggestion",
        "team": {"id": WORKSPACE},
        "user": {"id": user_id, "team_id": WORKSPACE},
        "action_id": "repository_select",
        "block_id": "repository_block",
        "value": value,
        "view": view,
    }
    return _slack_event(urlencode({"payload": json.dumps(payload)}).encode())


def _option_values(response) -> list[str]:
    assert response["statusCode"] == 200
    return [option["value"] for option in json.loads(response["body"])["options"]]


class TestOneOrgAndFlagOffAreByteIdentical:
    def test_one_org_provider_selection_is_byte_identical_to_the_previous_release(self, monkeypatch):
        from tests.security.github_provider_selection_golden import ONE_ORG_PROVIDER_SELECTION_BODY

        boundary = _org_boundary(monkeypatch, _org_deps(orgs=("one",)), flag=True)

        response = boundary.handle_slack_request(_slack_event(_system_select_body()))

        assert response["body"] == ONE_ORG_PROVIDER_SELECTION_BODY

    def test_flag_off_two_orgs_skip_the_org_step(self, monkeypatch):
        from tests.security.github_provider_selection_golden import ONE_ORG_PROVIDER_SELECTION_BODY

        deps = _org_deps()
        boundary = _org_boundary(monkeypatch, deps, flag=False)

        response = boundary.handle_slack_request(_slack_event(_system_select_body()))

        assert response["body"] == ONE_ORG_PROVIDER_SELECTION_BODY
        assert deps.resolved == [{"slack_user_id": "U_REQUESTER", "organization_id": ORG_A}]

    def test_a_form_minted_by_the_previous_release_still_serves_the_picker(self, monkeypatch):
        """The blob inside the golden was minted before this release: same key, same ``org``."""
        from tests.security.github_provider_selection_golden import ONE_ORG_PROVIDER_SELECTION_BODY

        old_blob = json.loads(json.loads(ONE_ORG_PROVIDER_SELECTION_BODY)["view"]["private_metadata"])
        boundary = _org_boundary(monkeypatch, _org_deps(), flag=False)

        response = boundary.handle_slack_request(_picker_event(old_blob, view_id="V0"))

        assert _option_values(response) == ["A1"]


class TestTheOrgStep:
    def test_flag_on_two_orgs_shows_the_org_view(self, monkeypatch):
        boundary = _org_boundary(monkeypatch, _org_deps(), flag=True)

        response = boundary.handle_slack_request(_slack_event(_system_select_body()))

        document = json.loads(response["body"])
        assert document["response_action"] == "update"
        assert document["view"]["callback_id"] == "github_org_select_modal"
        options = document["view"]["blocks"][0]["element"]["options"]
        assert [o["value"] for o in options] == [ORG_A, ORG_B]

    def test_flag_on_one_org_skips_the_org_step(self, monkeypatch):
        boundary = _org_boundary(monkeypatch, _org_deps(orgs=("one",)), flag=True)

        response = boundary.handle_slack_request(_slack_event(_system_select_body()))

        assert json.loads(response["body"])["view"]["callback_id"] == "details_submit_modal"

    def test_the_org_submission_is_routed_to_the_boundary_and_not_classified_github_jit(self, monkeypatch):
        boundary = _org_boundary(monkeypatch, _org_deps(), flag=True)
        forwarded = {}
        monkeypatch.setattr(boundary, "_forward", lambda event, token: forwarded.setdefault("hit", True) or {})
        event = _slack_event(_org_select_body(ORG_B))

        assertion = slack_ingress.assert_slack_request(event, signing_secret=SIGNING_SECRET, now=datetime.now(UTC))
        response = boundary.handle_slack_request(event)

        assert assertion.is_github_jit is False
        assert "hit" not in forwarded, "the org submission must be answered here, not forwarded"
        assert json.loads(response["body"])["view"]["callback_id"] == "details_submit_modal"

    def test_choosing_an_org_resolves_identity_in_that_org_and_macs_that_org(self, monkeypatch):
        deps = _org_deps()
        boundary = _org_boundary(monkeypatch, deps, flag=True)

        response = boundary.handle_slack_request(_slack_event(_org_select_body(ORG_B)))

        view = json.loads(response["body"])["view"]
        assert deps.resolved == [{"slack_user_id": "U_REQUESTER", "organization_id": ORG_B}]
        assert json.loads(view["private_metadata"])["organization_id"] == ORG_B

    def test_the_actor_of_the_org_step_comes_from_the_assertion(self, monkeypatch):
        from src.security.slack_ingress import SlackAssertion

        deps = _org_deps()
        boundary = _org_boundary(monkeypatch, deps, flag=True)
        monkeypatch.setattr(
            "src.security.slack_ingress.assert_slack_request",
            lambda event, **kwargs: SlackAssertion(
                actor_id="U_ASSERTED",
                workspace_id=WORKSPACE,
                body_sha256="0" * 64,
                signed_at=int(time.time()),
                is_github_jit=False,
                action_id=None,
            ),
        )

        boundary.handle_slack_request(_slack_event(_org_select_body(ORG_B, user_id="U_MALICE")))

        assert deps.resolved[0]["slack_user_id"] == "U_ASSERTED"

    def test_an_org_value_outside_the_list_is_refused(self, monkeypatch):
        deps = _org_deps()
        boundary = _org_boundary(monkeypatch, deps, flag=True)

        response = boundary.handle_slack_request(_slack_event(_org_select_body("4242")))

        assert boundary.GITHUB_FORM_STALE_MESSAGE in response["body"]
        assert deps.resolved == []

    def test_the_org_view_with_the_flag_off_is_refused(self, monkeypatch):
        """A stale view opened before a kill."""
        deps = _org_deps()
        boundary = _org_boundary(monkeypatch, deps, flag=False)

        response = boundary.handle_slack_request(_slack_event(_org_select_body(ORG_B)))

        assert PAUSED_COPY in response["body"]
        assert deps.resolved == []

    def test_a_malformed_org_submission_is_refused(self, monkeypatch):
        deps = _org_deps()
        boundary = _org_boundary(monkeypatch, deps, flag=True)
        body = _org_select_body(ORG_B).replace(b"%22github_org_select%22", b"%22somethingelse%22")

        response = boundary.handle_slack_request(_slack_event(body))

        assert boundary.GITHUB_FORM_STALE_MESSAGE in response["body"]
        assert deps.resolved == []


def test_the_boundarys_org_step_ids_match_the_handlers():
    """The classifier keys on literals defined here; the view that carries them is built in
    the handler. A rename on one side would silently unroute the org step."""
    import src.app_identity_boundary as boundary
    from src.handlers import github_jit

    assert boundary.GITHUB_ORG_SELECT_CALLBACK_ID == github_jit.GITHUB_ORG_SELECT_CALLBACK_ID
    assert boundary.GITHUB_ORG_BLOCK_ID == github_jit.GITHUB_ORG_BLOCK_ID
    assert boundary.GITHUB_ORG_ACTION_ID == github_jit.GITHUB_ORG_ACTION_ID
    view = github_jit.build_org_select_view(_org_deps().organizations)
    assert view["callback_id"] == boundary.GITHUB_ORG_SELECT_CALLBACK_ID
    assert view["blocks"][0]["block_id"] == boundary.GITHUB_ORG_BLOCK_ID
    assert view["blocks"][0]["element"]["action_id"] == boundary.GITHUB_ORG_ACTION_ID


class TestTheMacBoundPickerAtTheBoundary:
    def test_the_picker_serves_only_the_macd_orgs_catalog(self, monkeypatch):
        boundary = _org_boundary(monkeypatch, _org_deps(), flag=True)

        a = boundary.handle_slack_request(_picker_event(_minted_org_blob(org=ORG_A)))
        b = boundary.handle_slack_request(_picker_event(_minted_org_blob(org=ORG_B)))

        assert _option_values(a) == ["A1"]
        assert _option_values(b) == ["B1"]

    def test_a_mac_for_org_a_never_serves_org_bs_repositories(self, monkeypatch):
        boundary = _org_boundary(monkeypatch, _org_deps(), flag=True)
        edited = {**_minted_org_blob(org=ORG_A), "organization_id": ORG_B}

        assert _option_values(boundary.handle_slack_request(_picker_event(edited))) == []

    @pytest.mark.parametrize("metadata", [None, "", "{not json", "[]", {"cloud_provider": "github"}])
    def test_a_missing_or_bad_mac_returns_an_empty_list(self, monkeypatch, metadata):
        boundary = _org_boundary(monkeypatch, _org_deps(), flag=True)

        assert _option_values(boundary.handle_slack_request(_picker_event(metadata))) == []

    def test_a_non_primary_mac_with_the_flag_off_returns_an_empty_list(self, monkeypatch):
        boundary = _org_boundary(monkeypatch, _org_deps(), flag=False)

        response = boundary.handle_slack_request(_picker_event(_minted_org_blob(org=ORG_B)))

        assert _option_values(response) == []

    def test_the_primary_org_is_served_with_the_flag_off(self, monkeypatch):
        boundary = _org_boundary(monkeypatch, _org_deps(), flag=False)

        response = boundary.handle_slack_request(_picker_event(_minted_org_blob(org=ORG_A)))

        assert _option_values(response) == ["A1"]

    def test_the_picker_binds_the_assertions_actor_not_the_bodys(self, monkeypatch):
        """Metadata minted for U_MALICE must not serve a request the assertion says is U_ASSERTED."""
        from src.security.slack_ingress import SlackAssertion

        boundary = _org_boundary(monkeypatch, _org_deps(), flag=True)
        monkeypatch.setattr(
            "src.security.slack_ingress.assert_slack_request",
            lambda event, **kwargs: SlackAssertion(
                actor_id="U_ASSERTED",
                workspace_id=WORKSPACE,
                body_sha256="0" * 64,
                signed_at=int(time.time()),
                is_github_jit=False,
                action_id=None,
            ),
        )

        refused = boundary.handle_slack_request(
            _picker_event(_minted_org_blob(org=ORG_A, actor="U_MALICE"), user_id="U_MALICE")
        )
        served = boundary.handle_slack_request(
            _picker_event(_minted_org_blob(org=ORG_A, actor="U_ASSERTED"), user_id="U_MALICE")
        )

        assert _option_values(refused) == []
        assert _option_values(served) == ["A1"]


def test_the_boundary_constants_match_the_registrations_in_app_py():
    """ANTI-DRIFT. The two Task 28 predicates key on string literals that
    ``src/app.py`` also names when it registers the general Bolt listeners.

    Renaming either registration would silently UNROUTE the boundary: the
    payload would stop matching the predicate and fall through to ``_forward``
    -- back to the general Lambda, which cannot read the catalog. That is a
    dead picker with every test still green, so the two sources are pinned
    against each other here.

    Read from the SOURCE with comments stripped, so a literal that survives
    only inside a comment or docstring cannot satisfy this.
    """
    from pathlib import Path

    import src.app_identity_boundary as boundary

    app_source = (Path(__file__).parents[2] / "src" / "app.py").read_text()
    code = "\n".join(line for line in app_source.splitlines() if not line.strip().startswith("#"))

    assert f'app.options("{boundary.GITHUB_REPOSITORY_ACTION_ID}")' in code, (
        f"src/app.py no longer registers an options listener named "
        f"{boundary.GITHUB_REPOSITORY_ACTION_ID!r}. If the action_id was renamed, the "
        "boundary's repository-suggestion predicate stops matching and the picker falls "
        "back to the general Lambda, which cannot read the catalog table."
    )
    assert f'app.view("{boundary.SYSTEM_SELECT_CALLBACK_ID}")' in code, (
        f"src/app.py no longer registers a view listener named "
        f"{boundary.SYSTEM_SELECT_CALLBACK_ID!r}. If the callback_id was renamed, the "
        "boundary's provider-selection predicate stops matching and a GitHub selection "
        "reaches the general Lambda, which cannot resolve the identity."
    )


def _slash_command_body(*, command: str = "/cloudaccess", text: str = "request") -> bytes:
    """A slash command: FLAT FORM FIELDS, no ``payload`` envelope.

    This is why ``_interactive_payload`` answers ``None`` for one, and why the
    slash predicate parses the form directly instead of reusing it.
    """
    from urllib.parse import urlencode

    return urlencode(
        {
            "command": command,
            "text": text,
            "user_id": "U_REQUESTER",
            "team_id": WORKSPACE,
            "channel_id": "C1",
            "trigger_id": "TRIGGER-SLASH",
            "response_url": "https://hooks.slack.example/1",
        }
    ).encode()


def _home_button_body(*, action_id: str = "home_request_access") -> bytes:
    from urllib.parse import urlencode

    payload = {
        "type": "block_actions",
        "team": {"id": WORKSPACE},
        "user": {"id": "U_REQUESTER", "team_id": WORKSPACE},
        "trigger_id": "TRIGGER-HOME",
        "actions": [{"action_id": action_id, "type": "button"}],
    }
    return urlencode({"payload": json.dumps(payload)}).encode()


class TestTheModalOpensFromTheBoundary:
    """INGRESS (A) and (B). The two entry points that OPEN the first modal.

    ``build_request_access_modal`` calls ``_github_enabled()``, which requires
    ``GITHUB_CATALOG_TABLE``. The general Slack Lambda holds none and must
    not, so the GitHub option can only ever render on a process that does --
    this one. Moving these two is what makes ``SUBMIT_SEAM_BOUND`` honest.

    THE TRIGGER_ID BUDGET IS UNCHANGED OR BETTER: today the open costs
    API GW -> boundary -> Lambda invoke -> main -> config reads -> views.open.
    Served here it drops the invoke hop entirely.
    """

    @pytest.fixture(autouse=True)
    def _stub_bounded_dynamodb(self, monkeypatch):
        # A real first build of the bounded resource costs seconds under pytest,
        # and it runs inside the handler Deadline: the flake it caused is the
        # budget check firing. These tests do not read config through it.
        import src.app_identity_boundary as boundary

        monkeypatch.setattr(boundary, "_bounded_dynamodb", lambda: (object(), object()))

    def test_the_slash_command_opens_the_modal_here(self, monkeypatch):
        import src.app_identity_boundary as boundary

        forwarded = {}
        monkeypatch.setattr(boundary, "_forward", lambda event, token: forwarded.setdefault("hit", True) or {})
        monkeypatch.setattr(boundary, "_get_signer", lambda: type("S", (), {"sign": staticmethod(lambda a: "t")})())
        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})

        client = _ViewsOpenClient()

        monkeypatch.setattr(boundary, "_bolt_gateway_client", lambda: client)
        # A view only THIS process could build -- the option list includes
        # GitHub, which cannot render on the general Lambda at all.
        monkeypatch.setattr(
            "src.handlers.commands.build_request_access_modal",
            lambda **_kwargs: {"type": "modal", "callback_id": "system_select_modal", "blocks": ["github"]},
        )

        response = boundary.handle_slack_request(_slack_event(_slash_command_body()))

        assert "hit" not in forwarded, (
            "/cloudaccess request must open the modal here: the GitHub option cannot render "
            "on a process with no GITHUB_CATALOG_TABLE"
        )
        assert client.opened["trigger_id"] == "TRIGGER-SLASH"
        assert client.opened["view"]["callback_id"] == "system_select_modal"
        assert response["statusCode"] == 200

    def test_the_app_home_button_opens_the_modal_here(self, monkeypatch):
        import src.app_identity_boundary as boundary

        forwarded = {}
        monkeypatch.setattr(boundary, "_forward", lambda event, token: forwarded.setdefault("hit", True) or {})
        monkeypatch.setattr(boundary, "_get_signer", lambda: type("S", (), {"sign": staticmethod(lambda a: "t")})())
        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})

        client = _ViewsOpenClient()

        monkeypatch.setattr(boundary, "_bolt_gateway_client", lambda: client)
        monkeypatch.setattr(
            "src.handlers.home.build_request_access_modal",
            lambda **_kwargs: {"type": "modal", "callback_id": "system_select_modal"},
        )

        boundary.handle_slack_request(_slack_event(_home_button_body()))

        assert "hit" not in forwarded
        assert client.opened["trigger_id"] == "TRIGGER-HOME"
        assert client.opened["view"]["callback_id"] == "system_select_modal"

    def test_an_unknown_subcommand_is_still_answered_not_forwarded(self, monkeypatch):
        """``/cloudaccess`` with anything else still belongs to this process:
        the command as a whole moved, not just its ``request`` branch."""
        import src.app_identity_boundary as boundary

        forwarded = {}
        monkeypatch.setattr(boundary, "_forward", lambda event, token: forwarded.setdefault("hit", True) or {})
        monkeypatch.setattr(boundary, "_get_signer", lambda: type("S", (), {"sign": staticmethod(lambda a: "t")})())
        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})
        monkeypatch.setattr(boundary, "_bolt_gateway_client", lambda: object())

        response = boundary.handle_slack_request(_slack_event(_slash_command_body(text="nonsense")))

        assert "hit" not in forwarded
        assert "Unknown command" in json.loads(response["body"])["text"]

    def test_the_slash_actor_comes_from_the_assertion_not_the_form(self, monkeypatch):
        """A slash command's ``user_id`` is an ORDINARY FORM FIELD.

        THE TWO SOURCES MUST DIFFER OR THIS PROVES NOTHING: normally the
        assertion's actor is recovered from that same field, so they agree and
        an implementation reading the form would pass. Forcing them apart is
        what makes the guard observable -- and this field is what
        ``home.py``/``commands.py`` would use to address an ephemeral, so
        trusting the form here is the alice/malice shape on the entry point.
        """
        import src.app_identity_boundary as boundary
        from src.security.slack_ingress import SlackAssertion

        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})
        monkeypatch.setattr(
            "src.security.slack_ingress.assert_slack_request",
            lambda event, **kwargs: SlackAssertion(
                actor_id="U_ASSERTED",
                workspace_id=WORKSPACE,
                body_sha256="0" * 64,
                signed_at=int(time.time()),
                is_github_jit=False,
                action_id=None,
            ),
        )

        seen = {}
        monkeypatch.setattr(
            "src.handlers.commands.handle_cloudaccess_command",
            lambda ack, body, client, respond, **_kwargs: seen.update(user_id=body.get("user_id")),
        )
        monkeypatch.setattr(boundary, "_bolt_gateway_client", lambda: object())

        boundary.handle_slack_request(_slack_event(_slash_command_body()))

        assert seen["user_id"] == "U_ASSERTED", (
            "the handler must be told the SIGNED actor. The form claims U_REQUESTER; only "
            "the assertion is evidence of who sent this command"
        )

    def test_a_different_slash_command_still_forwards(self, monkeypatch):
        """THE CONTROL. A slash command that is not this boundary's must still
        forward, and a predicate matching every slash command would take it
        away. ``/somecommand`` is synthetic: the general handler no longer
        owns any slash command, but the forwarding rule must not depend on
        that."""
        import src.app_identity_boundary as boundary

        forwarded = {}
        monkeypatch.setattr(
            boundary,
            "_forward",
            lambda event, token: forwarded.setdefault("hit", True) or {"statusCode": 200, "body": "{}"},
        )
        monkeypatch.setattr(boundary, "_get_signer", lambda: type("S", (), {"sign": staticmethod(lambda a: "t")})())
        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})

        boundary.handle_slack_request(_slack_event(_slash_command_body(command="/somecommand")))

        assert forwarded.get("hit") is True

    def test_a_different_button_still_forwards(self, monkeypatch):
        """THE CONTROL for (B). ``approve_request`` and every other button
        stays with the general handler."""
        import src.app_identity_boundary as boundary

        forwarded = {}
        monkeypatch.setattr(
            boundary,
            "_forward",
            lambda event, token: forwarded.setdefault("hit", True) or {"statusCode": 200, "body": "{}"},
        )
        monkeypatch.setattr(boundary, "_get_signer", lambda: type("S", (), {"sign": staticmethod(lambda a: "t")})())
        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})

        boundary.handle_slack_request(_slack_event(_home_button_body(action_id="approve_request")))

        assert forwarded.get("hit") is True

    def test_the_three_existing_providers_all_appear_in_the_boundary_modal(self, monkeypatch):
        """THE FIRST LEG OF THE THREE-PROVIDER PROOF: they still APPEAR.

        The vocabulary fixture DIFFERS PER PROVIDER and leaves one provider
        empty, so the filter is proven to act: a modal builder that ignored
        the config and returned a fixed list would show the empty one too and
        fail here.
        """
        import src.app_identity_boundary as boundary

        from src.handlers import commands

        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})

        vocabulary = {
            "tencent": {"TencentReadOnly"},
            "aws": {"AWSAdmin", "AWSRead"},
            "alicloud": set(),  # deliberately EMPTY -- must be filtered out
        }
        monkeypatch.setattr(
            commands,
            "configured_permission_names",
            lambda provider, **_kwargs: vocabulary[provider],
        )
        monkeypatch.setenv("GITHUB_CATALOG_TABLE", "gh-catalog")

        client = _ViewsOpenClient()

        monkeypatch.setattr(boundary, "_bolt_gateway_client", lambda: client)

        boundary.handle_slack_request(_slack_event(_slash_command_body()))

        options = client.opened["view"]["blocks"][0]["element"]["options"]
        values = [option["value"] for option in options]
        assert "tencent" in values and "aws" in values, (
            "the providers with a configured vocabulary must still be offered"
        )
        assert "alicloud" not in values, (
            "a provider with an empty vocabulary must be filtered out -- if it appears, the "
            "builder is ignoring the config and this test proves nothing about the others"
        )


# ---------------------------------------------------------------------------
# TASK 18a: a signed SUBMIT click, end to end through lambda_handler.
# ---------------------------------------------------------------------------


class _AllowingRequestPolicy:
    """A permissive stub standing in for a real ``GitHubRequestPolicy``.

    ``_wire_boundary``'s stores dict carries no ``request_policy`` (the
    decision path tolerates its absence via ``dispatch_decision``'s optional
    parameter) -- but ``dispatch_submission`` REQUIRES one. These SUBMIT
    tests isolate the ack path's F/A/rerender wiring, not the eligibility
    re-check, which has its own dedicated tests elsewhere.
    """

    def authorize_request(self, intent):
        return True, {}


def _submit_body(*, intent_id: str, digest: str, channel: str, ts: str, user_id: str = "U_REQUESTER") -> bytes:
    import urllib.parse

    payload = {
        "type": "block_actions",
        "team": {"id": "T0000WORK"},
        "user": {"id": user_id, "team_id": "T0000WORK"},
        "trigger_id": "TRIGGER-1",
        "channel": {"id": channel},
        "container": {"type": "message", "message_ts": ts, "channel_id": channel},
        "actions": [
            {
                "action_id": "github_jit_submit",
                "value": json.dumps(
                    {"action": "submit", "intent_id": intent_id, "intent_digest": digest},
                    sort_keys=True,
                    separators=(",", ":"),
                ),
            }
        ],
    }
    return urllib.parse.urlencode({"payload": json.dumps(payload)}).encode()


def _submit_event(*, intent_id: str, digest: str, channel: str, ts: str, user_id: str = "U_REQUESTER") -> dict:
    """A genuinely signed ``github_jit_submit`` block_actions event, over the
    given (already-recorded) confirmation coordinate."""
    body = _submit_body(intent_id=intent_id, digest=digest, channel=channel, ts=ts, user_id=user_id)
    timestamp = str(int(time.time()))
    base = b"v0:" + timestamp.encode() + b":" + body
    signature = "v0=" + hmac.new("boundary-only-signing-secret".encode(), base, hashlib.sha256).hexdigest()
    return {
        "requestContext": {"http": {"method": "POST"}},
        "headers": {
            "x-slack-signature": signature,
            "x-slack-request-timestamp": timestamp,
            "content-type": "application/x-www-form-urlencoded",
        },
        "body": body.decode(),
        "isBase64Encoded": False,
    }


def _setup_submit_fixture(
    monkeypatch,
    *,
    harness,
    intent_id: str,
    requested_at=None,
    requires_human: bool = True,
    decision: str | None = None,
    request_policy=None,
):
    """Wire the boundary + seed a SUBMIT-ready intent, sharing the pattern
    every SUBMIT test below needs: a SEPARATE intent id (the harness's
    default ``intent-1`` already carries a pre-seeded PENDING approval row
    that a fresh SUBMIT's OWN first-ever-write condition would collide
    with), requested_at anchored to the REAL wall clock (this end-to-end
    path reads ``datetime.now(UTC)``, so the harness's fixed NOW would
    already be past the 24h confirm window), a CONFIRMATION coordinate
    (distinct from the harness's default "approval" one), and the
    evaluation row SUBMIT's own routing step reads.

    Returns ``(boundary, fake_lambda, slack, intent, digest, confirm_channel,
    confirm_ts)``.
    """
    import dataclasses

    from src.security.evidence import intent_digest
    from tests.security.test_decision_dispatch import _wire_boundary
    from tests.security.test_decision_dispatch import _intent as _decision_intent

    boundary, fake_lambda, slack = _wire_boundary(harness, monkeypatch)

    original_get_decision_stores = boundary._get_decision_stores
    monkeypatch.setattr(
        boundary,
        "_get_decision_stores",
        lambda *, bounded=False: {
            **original_get_decision_stores(bounded=bounded),
            "request_policy": request_policy or _AllowingRequestPolicy(),
        },
    )

    real_now = datetime.now(UTC)
    intent = dataclasses.replace(
        _decision_intent(), intent_id=intent_id, requested_at=requested_at if requested_at is not None else real_now
    )
    digest = intent_digest(intent)
    harness.authority.save_intent(intent, now=real_now)

    confirm_channel, confirm_ts = "D_REQUESTER", "555.666"
    harness.protected.record(confirm_channel, confirm_ts, intent_id, kind="confirmation")

    harness.authority.save_evidence(
        intent_id,
        evidence_id="evaluation",
        payload={"requester_email": "alice@acme.example", "rule_action": "allow", "requires_human": requires_human},
        now=real_now,
    )
    if decision is not None:
        # The auto-approve/execute route: a decision row already recorded
        # BEFORE the requester's own SUBMIT click, exactly as
        # create_from_boundary's auto-approve path would leave it.
        harness.authority.save_evidence(
            intent_id,
            evidence_id="decision",
            payload={"decision": decision, "approver_id": "authority:auto"},
            now=real_now,
        )

    return boundary, fake_lambda, slack, intent, digest, confirm_channel, confirm_ts


def test_a_signed_submit_click_survives_a_slow_runner(monkeypatch, slow_runner, frozen_handler_clock):
    """A >1 s stall after receipt must not make the button path answer "Busy"."""
    from src.core.flags import env_var_name
    from tests.security.test_decision_dispatch import _Harness

    monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")

    with mock_aws():
        harness = _Harness()
        boundary, _fake_lambda, _slack, intent, digest, confirm_channel, confirm_ts = _setup_submit_fixture(
            monkeypatch, harness=harness, intent_id="intent-submit-slow"
        )
        event = _submit_event(intent_id=intent.intent_id, digest=digest, channel=confirm_channel, ts=confirm_ts)

        response = boundary.lambda_handler(event, None)

        assert response == {"statusCode": 200, "body": "", "headers": {}}
        assert harness.authority.read_evidence(intent.intent_id, "submission") is not None


@pytest.mark.usefixtures("frozen_handler_clock")
def test_a_signed_submit_click_is_dispatched_end_to_end(monkeypatch):
    """The requester's own SUBMIT-button click, driven through the real
    ``lambda_handler`` -- real HMAC, real evidence verification, real
    gateway coordinate check, real claim and co-committed evidence.

    Asserts: a bare 200, a committed ``EVIDENCE#submission``, F fired FIRST
    (§6.6 step 1, mandatory), and NO authority (A) invoke on the approval
    route (only an execute-route SUBMIT invokes A).
    """
    from src.core.flags import env_var_name
    from tests.security.test_decision_dispatch import _Harness

    monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")

    with mock_aws():
        harness = _Harness()
        boundary, fake_lambda, slack, intent, digest, confirm_channel, confirm_ts = _setup_submit_fixture(
            monkeypatch, harness=harness, intent_id="intent-submit-1"
        )

        event = _submit_event(intent_id=intent.intent_id, digest=digest, channel=confirm_channel, ts=confirm_ts)
        response = boundary.lambda_handler(event, None)

        assert response == {"statusCode": 200, "body": "", "headers": {}}
        submitted = harness.authority.read_evidence(intent.intent_id, "submission")
        assert submitted is not None
        assert submitted["route"] == "approval"

        invokes = [c["FunctionName"] for c in fake_lambda.calls]
        assert invokes == ["cloud-access-bot-slack-boundary"], (
            "F fires first (mandatory); an APPROVAL-route submission never invokes A"
        )

        # THE CLICKED MESSAGE ITSELF is re-rendered -- and against the
        # CONFIRMATION coordinate the click actually landed on, not the
        # decision path's "approval" kind. A wrong expected_kind here would
        # make render_github_status's own coordinate check refuse this as
        # wrong_message_kind, silently (the failure is caught and logged,
        # never raised), so the update would never arrive.
        from src.security.slack_rendering import ACK_TEXT

        updates = [c for c in slack.calls if c[0] == "chat.update"]
        assert updates, "the confirm DM was never re-rendered"
        assert updates[0][1]["json"]["ts"] == confirm_ts
        assert updates[0][1]["json"]["text"] == ACK_TEXT["submitted_approval"]


# ---------------------------------------------------------------------------
# Fix round 1 (Opus review): the SUBMIT-side carried behaviours.
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("frozen_handler_clock")
def test_an_execute_route_submit_fires_F_then_A(monkeypatch):
    """M3: an auto-approved request's SUBMIT click sends the click straight
    to execution -- F fires (mandatory), THEN A (the authority invoke this
    route exists to trigger), unlike the approval route above."""
    from src.core.flags import env_var_name
    from tests.security.test_decision_dispatch import _Harness

    monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")

    with mock_aws():
        harness = _Harness()
        boundary, fake_lambda, slack, intent, digest, confirm_channel, confirm_ts = _setup_submit_fixture(
            monkeypatch,
            harness=harness,
            intent_id="intent-submit-execute",
            requires_human=False,
            decision="approve",
        )

        event = _submit_event(intent_id=intent.intent_id, digest=digest, channel=confirm_channel, ts=confirm_ts)
        response = boundary.lambda_handler(event, None)

        assert response == {"statusCode": 200, "body": "", "headers": {}}
        submitted = harness.authority.read_evidence(intent.intent_id, "submission")
        assert submitted is not None and submitted["route"] == "execute"

        invokes = [(c["FunctionName"], c.get("Qualifier")) for c in fake_lambda.calls]
        assert invokes == [
            ("cloud-access-bot-slack-boundary", "live"),
            ("cloud-access-bot-github-authority", None),
        ], "F fires first, then A -- the execute route's whole point is to invoke A"

        from src.security.slack_rendering import ACK_TEXT

        updates = [c for c in slack.calls if c[0] == "chat.update"]
        assert updates and updates[0][1]["json"]["text"] == ACK_TEXT["submitted_auto"]


@pytest.mark.usefixtures("frozen_handler_clock")
def test_an_approve_click_fires_F_then_A(monkeypatch):
    """FINAL WAVE, GROUP D (Task 27 M-16): the decision-path COPY of the
    same post-commit "invoke F before A" order (`_handle_decision`,
    ``app_identity_boundary.py`` ~line 2467) has no test of its own -- only
    the submit-path copy (`test_an_execute_route_submit_fires_F_then_A`
    above) was pinned. `_handle_decision` and `_handle_submit` have the
    IDENTICAL F-then-A call sequence, written independently, so a
    regression in one is invisible to a test that only exercises the other
    (Task 27's own mutation testing found exactly this gap: swapping the
    order in `_handle_decision` passed every existing test on this branch).

    Mirrors the submit-path test's own shape and assertions: a real,
    signed APPROVE click through ``boundary.lambda_handler``, asserting the
    exact ordered sequence of ``FunctionName``s the fake Lambda client
    recorded -- F (``cloud-access-bot-slack-boundary``, qualified ``live``)
    THEN A (``cloud-access-bot-github-authority``, no qualifier), never the
    reverse.
    """
    from src.security.evidence import intent_digest
    from tests.security.test_decision_dispatch import INTENT_ID, _Harness, _signed_interaction_event
    from tests.security.test_decision_dispatch import _intent as _decision_intent
    from tests.security.test_decision_dispatch import _wire_boundary

    with mock_aws():
        harness = _Harness()
        boundary, fake_lambda, slack = _wire_boundary(harness, monkeypatch)

        event = _signed_interaction_event(action_id="github_jit_approve", digest=intent_digest(_decision_intent()))
        response = boundary.lambda_handler(event, None)

        assert response == {"statusCode": 200, "body": "", "headers": {}}
        decision = harness.authority.read_evidence(INTENT_ID, "decision")
        assert decision is not None and decision["decision"] == "approve"

        invokes = [(c["FunctionName"], c.get("Qualifier")) for c in fake_lambda.calls]
        assert invokes == [
            ("cloud-access-bot-slack-boundary", "live"),
            ("cloud-access-bot-github-authority", None),
        ], "F fires first, then A -- an APPROVE always invokes A after F, never before"


@pytest.mark.usefixtures("frozen_handler_clock")
def test_a_replayed_submit_fires_F_again(monkeypatch):
    """M2: a replayed SUBMIT (spec §4.4) must not silently stop the pipeline
    -- the second delivery still fires F, from the ORIGINAL stored route."""
    from src.core.flags import env_var_name
    from tests.security.test_decision_dispatch import _Harness

    monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")

    with mock_aws():
        harness = _Harness()
        boundary, fake_lambda, slack, intent, digest, confirm_channel, confirm_ts = _setup_submit_fixture(
            monkeypatch, harness=harness, intent_id="intent-submit-replay"
        )
        event = _submit_event(intent_id=intent.intent_id, digest=digest, channel=confirm_channel, ts=confirm_ts)

        first = boundary.lambda_handler(event, None)
        fake_lambda.calls.clear()
        second = boundary.lambda_handler(event, None)

        assert first == {"statusCode": 200, "body": "", "headers": {}}
        assert second == {"statusCode": 200, "body": "", "headers": {}}
        assert [c["FunctionName"] for c in fake_lambda.calls] == ["cloud-access-bot-slack-boundary"], (
            "the replayed delivery must still fire F, not silently do nothing"
        )


@pytest.mark.usefixtures("frozen_handler_clock")
def test_a_confirmation_expired_submit_fires_F_and_an_ephemeral(monkeypatch):
    """A SUBMIT click that arrives after the 24h confirm window cancels the
    request (§3.4) -- and still fires F, so every coordinate is re-rendered
    to the closed state, plus an ephemeral telling the clicker why."""
    from src.core.flags import env_var_name
    from tests.security.test_decision_dispatch import _Harness

    monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")

    with mock_aws():
        harness = _Harness()
        stale_requested_at = datetime.now(UTC) - timedelta(hours=25)
        boundary, fake_lambda, slack, intent, digest, confirm_channel, confirm_ts = _setup_submit_fixture(
            monkeypatch,
            harness=harness,
            intent_id="intent-submit-expired",
            requested_at=stale_requested_at,
        )

        event = _submit_event(intent_id=intent.intent_id, digest=digest, channel=confirm_channel, ts=confirm_ts)
        response = boundary.lambda_handler(event, None)

        assert response == {"statusCode": 200, "body": "", "headers": {}}
        assert harness.authority.read_evidence(intent.intent_id, "submission") is None
        assert harness.authority.read_evidence(intent.intent_id, "cancellation") is not None

        assert [c["FunctionName"] for c in fake_lambda.calls] == ["cloud-access-bot-slack-boundary"]
        ((_, kwargs),) = [c for c in slack.calls if c[0] == "chat.postEphemeral"]
        assert kwargs["json"]["user"] == "U_REQUESTER"
        assert "Expired" in kwargs["json"]["text"]


@pytest.mark.usefixtures("frozen_handler_clock")
def test_a_config_blocked_submit_fires_no_invoke_and_only_an_ephemeral(monkeypatch):
    """M6: a CONFIGURATION refusal (I1) leaves the button live -- no F, no A,
    only the ephemeral. The reliable alert is the metric filter on
    submission_dispatch.py's own log line, never gated on an invoke here."""
    from src.core.flags import env_var_name
    from tests.security.test_decision_dispatch import _Harness

    monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")

    class _RaisingRequestPolicy:
        def authorize_request(self, intent):
            raise RuntimeError("policy inputs unreadable")

    with mock_aws():
        harness = _Harness()
        boundary, fake_lambda, slack, intent, digest, confirm_channel, confirm_ts = _setup_submit_fixture(
            monkeypatch,
            harness=harness,
            intent_id="intent-submit-config-blocked",
            request_policy=_RaisingRequestPolicy(),
        )

        event = _submit_event(intent_id=intent.intent_id, digest=digest, channel=confirm_channel, ts=confirm_ts)
        response = boundary.lambda_handler(event, None)

        assert response == {"statusCode": 200, "body": "", "headers": {}}
        assert harness.authority.read_evidence(intent.intent_id, "submission") is None
        assert harness.authority.read_evidence(intent.intent_id, "cancellation") is None

        assert fake_lambda.calls == [], "config_blocked must never invoke F or A -- the button stays live"
        ((_, kwargs),) = [c for c in slack.calls if c[0] == "chat.postEphemeral"]
        assert kwargs["json"]["user"] == "U_REQUESTER"
        assert "operators alerted" in kwargs["json"]["text"]


# ---------------------------------------------------------------------------
# Task 18b fix round 2: pin the SUBMIT path's own bounded switch and the
# gateway each dispatcher actually receives (Opus review findings 1 and 2).
# ---------------------------------------------------------------------------


@pytest.mark.usefixtures("frozen_handler_clock")
def test_a_signed_submit_click_asks_for_the_bounded_decision_stores(monkeypatch):
    """Fix round 2, finding 2: a real SUBMIT click must ALSO ask for the
    bounded decision stores (``_handle_submit``'s own
    ``_get_decision_stores(bounded=True)`` call, ``app_identity_boundary.py``
    around line 2330) -- fix round 1's pin covered only the DECISION path
    (approve/deny); a reviewer reverting THIS call site back to
    ``bounded=False`` would leave that pin, and every other test in the
    suite, green."""
    from src.core.flags import env_var_name
    from tests.security.test_decision_dispatch import _Harness

    monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")

    with mock_aws():
        harness = _Harness()
        boundary, fake_lambda, slack, intent, digest, confirm_channel, confirm_ts = _setup_submit_fixture(
            monkeypatch, harness=harness, intent_id="intent-submit-bounded-pin"
        )

        event = _submit_event(intent_id=intent.intent_id, digest=digest, channel=confirm_channel, ts=confirm_ts)
        response = boundary.lambda_handler(event, None)

        assert response == {"statusCode": 200, "body": "", "headers": {}}
        assert harness.bounded_calls, "the SUBMIT path recorded no _get_decision_stores call at all"
        assert all(harness.bounded_calls), (
            f"the SUBMIT path asked for the UNBOUNDED decision stores: {harness.bounded_calls} -- "
            "_handle_submit must call _get_decision_stores(bounded=True)"
        )


@pytest.mark.usefixtures("frozen_handler_clock")
def test_a_signed_approval_click_uses_the_ack_verify_gateway_not_the_egress_one(monkeypatch):
    """Fix round 2, finding 1 (decision half): ``dispatch_decision`` must
    receive ``_get_ack_verify_gateway()``'s object, never ``_get_gateway()``'s
    -- proven by handing each getter a DISTINCT, identifiable sentinel and
    spying on the exact ``gateway=`` keyword ``dispatch_decision`` was called
    with, so a call-site regression back to ``_get_gateway()`` fails WITHOUT
    relying on a missing-SLACK_BOT_TOKEN ``KeyError`` (the coincidental way
    fix round 1's own collateral breakage was first noticed)."""
    from unittest import mock

    from src.security.evidence import intent_digest
    from tests.security.test_decision_dispatch import _Harness, _wire_boundary
    from tests.security.test_decision_dispatch import _intent as _decision_intent
    from tests.security.test_decision_dispatch import _signed_interaction_event

    with mock_aws():
        harness = _Harness()
        boundary, fake_lambda, slack = _wire_boundary(harness, monkeypatch)

        ack_verify_sentinel = mock.Mock(name="ack_verify_sentinel")
        ack_verify_sentinel.verify_click_coordinate.return_value = None
        egress_sentinel = mock.Mock(name="egress_sentinel")

        monkeypatch.setattr(boundary, "_get_ack_verify_gateway", lambda: ack_verify_sentinel)
        monkeypatch.setattr(boundary, "_get_gateway", lambda: egress_sentinel)

        captured_gateways: list = []
        import src.security.decision_dispatch as decision_dispatch_mod

        real_dispatch_decision = decision_dispatch_mod.dispatch_decision

        def _spy(*args, **kwargs):
            captured_gateways.append(kwargs.get("gateway"))
            return real_dispatch_decision(*args, **kwargs)

        monkeypatch.setattr(decision_dispatch_mod, "dispatch_decision", _spy)

        boundary.lambda_handler(
            _signed_interaction_event(action_id="github_jit_approve", digest=intent_digest(_decision_intent())), None
        )

        assert captured_gateways == [ack_verify_sentinel], (
            f"dispatch_decision received {captured_gateways!r}, not [_get_ack_verify_gateway()'s sentinel] -- "
            "the coordinate check must never go through the unbounded egress gateway"
        )
        assert egress_sentinel.verify_click_coordinate.call_count == 0


@pytest.mark.usefixtures("frozen_handler_clock")
def test_a_signed_submit_click_uses_the_ack_verify_gateway_not_the_egress_one(monkeypatch):
    """Fix round 2, finding 1 (submit half): the same pin as the decision
    test above, for ``dispatch_submission`` (``_handle_submit``, the call
    site around line 2336)."""
    from unittest import mock

    from src.core.flags import env_var_name
    from tests.security.test_decision_dispatch import _Harness

    monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")

    with mock_aws():
        harness = _Harness()
        boundary, fake_lambda, slack, intent, digest, confirm_channel, confirm_ts = _setup_submit_fixture(
            monkeypatch, harness=harness, intent_id="intent-submit-gateway-pin"
        )

        ack_verify_sentinel = mock.Mock(name="ack_verify_sentinel")
        ack_verify_sentinel.verify_click_coordinate.return_value = None
        egress_sentinel = mock.Mock(name="egress_sentinel")

        monkeypatch.setattr(boundary, "_get_ack_verify_gateway", lambda: ack_verify_sentinel)
        monkeypatch.setattr(boundary, "_get_gateway", lambda: egress_sentinel)

        captured_gateways: list = []
        import src.security.submission_dispatch as submission_dispatch_mod

        real_dispatch_submission = submission_dispatch_mod.dispatch_submission

        def _spy(*args, **kwargs):
            captured_gateways.append(kwargs.get("gateway"))
            return real_dispatch_submission(*args, **kwargs)

        monkeypatch.setattr(submission_dispatch_mod, "dispatch_submission", _spy)

        event = _submit_event(intent_id=intent.intent_id, digest=digest, channel=confirm_channel, ts=confirm_ts)
        boundary.lambda_handler(event, None)

        assert captured_gateways == [ack_verify_sentinel], (
            f"dispatch_submission received {captured_gateways!r}, not [_get_ack_verify_gateway()'s sentinel] -- "
            "the coordinate check must never go through the unbounded egress gateway"
        )
        assert egress_sentinel.verify_click_coordinate.call_count == 0


# ---------------------------------------------------------------------------
# Task 18b: the github_jit_followup action (F's id-only async entry)
# ---------------------------------------------------------------------------


def _set_followup_env(monkeypatch):
    """Every env var ``handle_github_jit_followup``'s real getters need to
    CONSTRUCT (never to make a network call -- boto3 resource/client/table
    construction touches nothing). A test that mocks ``run_followup`` itself
    still reaches this construction, because the deps are built BEFORE
    ``run_followup`` is called."""
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.setenv("GITHUB_AUTHORITY_TABLE", "gh-authority")
    monkeypatch.setenv("GITHUB_AUTHORITY_AUDIT_TABLE", "gh-authority-audit")
    monkeypatch.setenv("EVIDENCE_REPLAY_TABLE", "gh-replay")
    monkeypatch.setenv("POLICY_AUTHORITY_TABLE", "gh-policy")
    monkeypatch.setenv("PROTECTED_MESSAGES_TABLE", "gh-protected-messages")
    monkeypatch.setenv("GITHUB_ENTITLEMENTS_TABLE", "gh-entitlements")
    monkeypatch.setenv("GITHUB_ORGANIZATIONS", "4242:acmesecurity")
    monkeypatch.setenv("GITHUB_CATALOG_TABLE", "gh-catalog")
    monkeypatch.setenv("GITHUB_AUTHORITY_FUNCTION_NAME", "cloud-access-bot-github-authority")


def test_a_missing_intent_id_is_refused_as_a_bare_400(monkeypatch):
    import src.app_identity_boundary as boundary

    calls = []
    monkeypatch.setattr("src.security.github_followup.run_followup", lambda *a, **k: calls.append((a, k)))

    response = boundary.lambda_handler({"action": "github_jit_followup"}, None)

    assert response == {"statusCode": 400}
    assert calls == []


@pytest.mark.parametrize(
    "bad_intent_id",
    [
        123,
        None,
        [],
        {},
        "x" * 129,
    ],
)
def test_a_malformed_intent_id_is_refused_as_a_bare_400(monkeypatch, bad_intent_id):
    import src.app_identity_boundary as boundary

    calls = []
    monkeypatch.setattr("src.security.github_followup.run_followup", lambda *a, **k: calls.append((a, k)))

    response = boundary.lambda_handler({"action": "github_jit_followup", "intent_id": bad_intent_id}, None)

    assert response == {"statusCode": 400}
    assert calls == []


def test_an_empty_intent_id_is_refused_as_a_bare_400(monkeypatch):
    import src.app_identity_boundary as boundary

    calls = []
    monkeypatch.setattr("src.security.github_followup.run_followup", lambda *a, **k: calls.append((a, k)))

    response = boundary.lambda_handler({"action": "github_jit_followup", "intent_id": ""}, None)

    assert response == {"statusCode": 400}
    assert calls == []


def test_a_well_formed_intent_id_reaches_run_followup_with_nothing_else_from_the_event(monkeypatch):
    """The action is id-only (spec 5.4/I8): every OTHER field on the payload
    -- however it got there -- must be ignored. ``run_followup`` is called
    with exactly the intent id this handler validated; nothing else from the
    event is threaded through. Its return value is passed back unchanged."""
    import src.app_identity_boundary as boundary

    _set_followup_env(monkeypatch)
    monkeypatch.setattr(
        boundary, "_config", lambda: {"SLACK_BOT_TOKEN": "xoxb-followup", "SLACK_SIGNING_SECRET": "warm-secret"}
    )

    calls = []

    def _fake_run_followup(intent_id, deps):
        calls.append((intent_id, deps))
        return {"intent_id": intent_id, "status": "granted", "reason": None}

    monkeypatch.setattr("src.security.github_followup.run_followup", _fake_run_followup)

    response = boundary.lambda_handler(
        {"action": "github_jit_followup", "intent_id": "intent-followup-1", "extra": "ignored", "status": "granted"},
        None,
    )

    assert len(calls) == 1
    intent_id, deps = calls[0]
    assert intent_id == "intent-followup-1"
    assert response == {"intent_id": "intent-followup-1", "status": "granted", "reason": None}


def test_the_followup_deps_are_built_from_production_getters(monkeypatch):
    """``FollowupDeps`` is assembled from the SAME cached objects every other
    ack-path caller uses -- ``_get_decision_stores()`` (unbounded: F runs
    async, outside the 3s ack budget) and the EGRESS gateway
    ``_get_gateway()``, never the bounded ack-path ones. Identity-checked,
    not merely type-checked, so a copy/rebuild that happens to look the same
    cannot pass this."""
    import src.app_identity_boundary as boundary
    from src.security.github_followup import FollowupDeps
    from src.services.dynamo import get_config_value

    _set_followup_env(monkeypatch)
    monkeypatch.setattr(
        boundary, "_config", lambda: {"SLACK_BOT_TOKEN": "xoxb-followup", "SLACK_SIGNING_SECRET": "warm-secret"}
    )

    captured: dict = {}

    def _fake_run_followup(intent_id, deps):
        captured["intent_id"] = intent_id
        captured["deps"] = deps
        return {"intent_id": intent_id, "status": "granted", "reason": None}

    monkeypatch.setattr("src.security.github_followup.run_followup", _fake_run_followup)

    boundary.lambda_handler({"action": "github_jit_followup", "intent_id": "intent-followup-deps"}, None)

    deps = captured["deps"]
    assert isinstance(deps, FollowupDeps)
    unbounded_stores = boundary._get_decision_stores()
    assert deps.authority_store is unbounded_stores["authority_store"]
    assert deps.replay_store is unbounded_stores["replay_store"]
    assert deps.gateway is boundary._get_gateway()
    assert deps.read_config is get_config_value


def test_the_followup_read_operation_closure_reuses_the_cached_entitlement_store(monkeypatch):
    """``FollowupDeps.read_operation`` must go through
    ``github_jit._entitlement_store``'s own ``@lru_cache(maxsize=8)`` (fix
    round 1, minor) -- the SAME cached ``EntitlementStore`` ``boundary_deps``/
    ``web_boundary_deps`` already build for this table/region, rather than a
    fresh construction per follow-up run."""
    import src.app_identity_boundary as boundary
    from src.handlers import github_jit

    _set_followup_env(monkeypatch)
    monkeypatch.setattr(
        boundary, "_config", lambda: {"SLACK_BOT_TOKEN": "xoxb-followup", "SLACK_SIGNING_SECRET": "warm-secret"}
    )

    captured: dict = {}
    monkeypatch.setattr(
        "src.security.github_followup.run_followup",
        lambda intent_id, deps: captured.__setitem__("deps", deps) or {"intent_id": intent_id, "status": "granted"},
    )

    seen_calls: list[tuple[str, str]] = []
    real_entitlement_store = github_jit._entitlement_store

    def _spy_entitlement_store(table_name, region):
        seen_calls.append((table_name, region))
        store = real_entitlement_store(table_name, region)
        monkeypatch.setattr(store, "read_operation_for_action", lambda key: f"operation-for-{key}")
        return store

    monkeypatch.setattr(github_jit, "_entitlement_store", _spy_entitlement_store)

    boundary.lambda_handler({"action": "github_jit_followup", "intent_id": "intent-followup-op"}, None)

    deps = captured["deps"]
    result = deps.read_operation("4242/840000002/12345")

    assert result == "operation-for-4242/840000002/12345"
    assert seen_calls == [("gh-entitlements", "us-east-1")]


def test_the_followup_invoke_authority_closure_sends_an_id_only_event_payload(monkeypatch):
    """``FollowupDeps.invoke_authority`` must send exactly ``{"intent_id":
    ...}`` as an ``Event`` invoke against ``GITHUB_AUTHORITY_FUNCTION_NAME``
    (fix round 1, minor).

    FINAL WAVE, GROUP D (Task 26 parked item): the invoke now goes through
    ``_get_ack_lambda_client()`` -- the SAME cached, bounded client the
    ack-path's own authority invoke uses (`_invoke_authority_if_budget_
    allows`) -- rather than a bare, per-call ``boto3.client("lambda")``, so
    this test patches THAT getter (matching the ack-path tests' own
    pattern), not ``boto3.client`` directly."""
    import src.app_identity_boundary as boundary

    _set_followup_env(monkeypatch)
    monkeypatch.setattr(
        boundary, "_config", lambda: {"SLACK_BOT_TOKEN": "xoxb-followup", "SLACK_SIGNING_SECRET": "warm-secret"}
    )

    captured: dict = {}
    monkeypatch.setattr(
        "src.security.github_followup.run_followup",
        lambda intent_id, deps: captured.__setitem__("deps", deps) or {"intent_id": intent_id, "status": "granted"},
    )

    invokes: list[dict] = []

    class _FakeLambdaClient:
        def invoke(self, **kwargs):
            invokes.append(kwargs)
            return {"StatusCode": 202}

    monkeypatch.setattr(boundary, "_get_ack_lambda_client", lambda: _FakeLambdaClient())

    boundary.lambda_handler({"action": "github_jit_followup", "intent_id": "intent-followup-invoke"}, None)

    deps = captured["deps"]
    deps.invoke_authority("intent-to-nudge")

    assert len(invokes) == 1
    kwargs = invokes[0]
    assert kwargs["FunctionName"] == "cloud-access-bot-github-authority"
    assert kwargs["InvocationType"] == "Event"
    assert "Qualifier" not in kwargs
    assert json.loads(kwargs["Payload"]) == {"intent_id": "intent-to-nudge"}


def test_the_followup_invoke_authority_closure_uses_the_cached_bounded_client(monkeypatch):
    """FINAL WAVE, GROUP D (Task 26 parked item): F's authority invoke must
    reuse ``_get_ack_lambda_client()`` -- a cached, bounded (connect 0.5s /
    read 1.0s / one botocore attempt) client, per spec §6.1's "Boundary
    Lambda client (I4)" -- not build a fresh, unbounded default
    ``boto3.client("lambda")`` per call. The prior docstring here claimed
    shared, cached objects while actually building a fresh default client
    every time; this asserts the getter is actually called (identity, not
    merely a client that happens to work)."""
    import src.app_identity_boundary as boundary

    _set_followup_env(monkeypatch)
    monkeypatch.setattr(
        boundary, "_config", lambda: {"SLACK_BOT_TOKEN": "xoxb-followup", "SLACK_SIGNING_SECRET": "warm-secret"}
    )

    captured: dict = {}
    monkeypatch.setattr(
        "src.security.github_followup.run_followup",
        lambda intent_id, deps: captured.__setitem__("deps", deps) or {"intent_id": intent_id, "status": "granted"},
    )

    calls = []

    class _FakeLambdaClient:
        def invoke(self, **kwargs):
            return {"StatusCode": 202}

    fake_client = _FakeLambdaClient()

    def _spy_get_ack_lambda_client():
        calls.append(1)
        return fake_client

    monkeypatch.setattr(boundary, "_get_ack_lambda_client", _spy_get_ack_lambda_client)

    boundary.lambda_handler({"action": "github_jit_followup", "intent_id": "intent-followup-cached-client"}, None)

    deps = captured["deps"]
    deps.invoke_authority("intent-to-nudge-1")
    deps.invoke_authority("intent-to-nudge-2")

    assert calls == [1, 1], "invoke_authority must call _get_ack_lambda_client(), the cached getter, on every call"


def test_the_followup_invoke_authority_closure_logs_on_a_failed_send(monkeypatch, caplog):
    """Fix round 1, minor: an F-side log token when ``invoke_event`` reports
    the send failed, so a stuck-in-dispatch intent leaves a trace of WHY the
    authority was never nudged."""
    import logging

    import src.app_identity_boundary as boundary

    _set_followup_env(monkeypatch)
    monkeypatch.setattr(
        boundary, "_config", lambda: {"SLACK_BOT_TOKEN": "xoxb-followup", "SLACK_SIGNING_SECRET": "warm-secret"}
    )

    captured: dict = {}
    monkeypatch.setattr(
        "src.security.github_followup.run_followup",
        lambda intent_id, deps: captured.__setitem__("deps", deps) or {"intent_id": intent_id, "status": "granted"},
    )

    class _AlwaysFailingLambdaClient:
        def invoke(self, **kwargs):
            raise RuntimeError("lambda unavailable")

    monkeypatch.setattr(boundary, "_get_ack_lambda_client", lambda: _AlwaysFailingLambdaClient())

    boundary.lambda_handler({"action": "github_jit_followup", "intent_id": "intent-followup-failed-invoke"}, None)

    deps = captured["deps"]
    with caplog.at_level(logging.WARNING):
        deps.invoke_authority("intent-to-nudge")

    assert any(
        "github_jit.followup.authority_invoke_failed" in record.message and "intent-to-nudge" in record.message
        for record in caplog.records
    )


def test_the_followup_repository_name_closure_is_the_boundary_deps_point_reader(monkeypatch):
    """``FollowupDeps.repository_name`` must be
    ``github_jit.boundary_deps().read_repository_name`` -- the existing POINT
    read (one ``GetItem``), never ``read_catalog()``'s whole-generation
    snapshot query (fix round 1's own repository_name deviation note)."""
    import src.app_identity_boundary as boundary
    from src.handlers import github_jit

    _set_followup_env(monkeypatch)
    monkeypatch.setattr(
        boundary, "_config", lambda: {"SLACK_BOT_TOKEN": "xoxb-followup", "SLACK_SIGNING_SECRET": "warm-secret"}
    )

    captured: dict = {}
    monkeypatch.setattr(
        "src.security.github_followup.run_followup",
        lambda intent_id, deps: captured.__setitem__("deps", deps) or {"intent_id": intent_id, "status": "granted"},
    )

    real_boundary_deps = github_jit.boundary_deps

    def _spy_boundary_deps():
        deps = real_boundary_deps()
        return dataclasses.replace(
            deps, read_repository_name=lambda repository_id, *, organization_id: f"name-for-{repository_id}"
        )

    monkeypatch.setattr(github_jit, "boundary_deps", _spy_boundary_deps)

    boundary.lambda_handler({"action": "github_jit_followup", "intent_id": "intent-followup-repo"}, None)

    deps = captured["deps"]
    assert deps.repository_name("900000019", organization_id="1") == "name-for-900000019"


def test_a_followup_exception_propagates_so_the_async_retry_re_drives_f(monkeypatch):
    """Task 18a CARRY: a ``run_followup`` exception must PROPAGATE, never be
    swallowed into a bare 400/200 -- Lambda's own asynchronous-invoke retry
    (``maximum_retry_attempts``) is what re-drives F on a transient failure,
    exactly the same contract Task 15's "a DM raising" carry already
    established for F's own internals."""
    import src.app_identity_boundary as boundary

    _set_followup_env(monkeypatch)
    monkeypatch.setattr(
        boundary, "_config", lambda: {"SLACK_BOT_TOKEN": "xoxb-followup", "SLACK_SIGNING_SECRET": "warm-secret"}
    )

    def _boom(intent_id, deps):
        raise RuntimeError("F blew up")

    monkeypatch.setattr("src.security.github_followup.run_followup", _boom)

    with pytest.raises(RuntimeError, match="F blew up"):
        boundary.lambda_handler({"action": "github_jit_followup", "intent_id": "intent-followup-boom"}, None)


# ---------------------------------------------------------------------------
# Task 25: operator resolution of an unresolved approval post
# ---------------------------------------------------------------------------


def _http_shaped_extra() -> dict:
    """The keys T25-R1 requires the two new operator actions to refuse on --
    an event that looks like it was forwarded from API Gateway, whichever
    proxy integration built it (REST payload format 1.0 or HTTP API v2)."""
    return {
        "requestContext": {"http": {"method": "POST"}},
        "headers": {"content-type": "application/json"},
        "httpMethod": "POST",
        "routeKey": "POST /slack/events",
        "body": "irrelevant",
    }


@pytest.mark.parametrize("action", ["github_jit_resolve_approval_post", "github_jit_authorize_repost"])
def test_an_http_shaped_event_carrying_the_action_at_top_level_is_refused_untouched(monkeypatch, action):
    """T25-R1: the shape guard runs BEFORE input validation and touches
    neither store nor gateway. The event otherwise carries a well-formed
    ``intent_id``/``ts`` -- if the payload were malformed, a 400 would come
    from ordinary validation and the mutation below could not tell the two
    apart."""
    import src.app_identity_boundary as boundary

    stores_calls = []
    gateway_calls = []
    monkeypatch.setattr(boundary, "_get_decision_stores", lambda *a, **k: stores_calls.append((a, k)) or {})
    monkeypatch.setattr(boundary, "_get_gateway", lambda: gateway_calls.append(()) or object())

    event = {
        "action": action,
        "intent_id": "intent-http-shaped",
        "ts": "1725600000.000100",
        **_http_shaped_extra(),
    }

    response = boundary.lambda_handler(event, None)

    assert response == {"statusCode": 400}
    assert stores_calls == []
    assert gateway_calls == []


@pytest.mark.parametrize("action", ["github_jit_resolve_approval_post", "github_jit_authorize_repost"])
@pytest.mark.parametrize("http_key", ["requestContext", "headers", "httpMethod", "routeKey", "body"])
def test_a_single_http_shape_key_alone_is_enough_to_refuse(monkeypatch, action, http_key):
    """Fix round 1, I4: `_is_http_shaped` ORs five keys together -- a bug
    that dropped any ONE of them from the tuple would only show up on an
    event carrying THAT key alone. Parametrized one key at a time so a
    mutation removing any single key from `_is_http_shaped`'s tuple fails
    exactly the corresponding case here, not a vaguer "some HTTP-shaped
    event got through" failure."""
    import src.app_identity_boundary as boundary

    stores_calls = []
    monkeypatch.setattr(boundary, "_get_decision_stores", lambda *a, **k: stores_calls.append((a, k)) or {})
    monkeypatch.setattr(boundary, "_get_gateway", lambda: object())

    single_key_value = _http_shaped_extra()[http_key]
    event = {
        "action": action,
        "intent_id": "intent-http-shaped",
        "ts": "1725600000.000100",
        http_key: single_key_value,
    }

    response = boundary.lambda_handler(event, None)

    assert response == {"statusCode": 400}
    assert stores_calls == []


@pytest.mark.parametrize("action", ["github_jit_resolve_approval_post", "github_jit_authorize_repost"])
def test_an_http_shaped_event_carrying_the_action_only_in_the_body_never_reaches_the_operator_handler(
    monkeypatch, action
):
    """The companion half: ``action`` inside the SIGNED body (never at the
    top level) is not this handler's business at all -- ``event.get(
    "action")`` is ``None``, so the event falls through to the ordinary
    Slack ingress path, which refuses it as an unsigned/malformed request.
    Neither operator function may be reached."""
    import src.app_identity_boundary as boundary

    calls = []
    monkeypatch.setattr(
        "src.security.github_followup.resolve_unresolved_by_ts",
        lambda *a, **k: calls.append(("resolve", a, k)),
    )
    monkeypatch.setattr(
        "src.security.github_followup.authorize_repost",
        lambda *a, **k: calls.append(("authorize", a, k)),
    )

    body = json.dumps({"action": action, "intent_id": "intent-body-only", "ts": "1725600000.000100"}).encode()
    event = _slack_event(body)

    response = boundary.lambda_handler(event, None)

    assert response == {"statusCode": 401, "body": "unauthorized", "headers": {}}
    assert calls == []


@pytest.mark.parametrize("bad_intent_id", [None, 123, [], {}, "", "x" * 129])
def test_resolve_approval_post_rejects_a_malformed_intent_id_with_a_bare_400(monkeypatch, bad_intent_id):
    import src.app_identity_boundary as boundary

    calls = []
    monkeypatch.setattr(
        "src.security.github_followup.resolve_unresolved_by_ts",
        lambda *a, **k: calls.append((a, k)),
    )

    response = boundary.lambda_handler(
        {"action": "github_jit_resolve_approval_post", "intent_id": bad_intent_id, "ts": "1725600000.000100"}, None
    )

    assert response == {"statusCode": 400}
    assert calls == []


@pytest.mark.parametrize("bad_ts", [None, 123, [], {}, "", "abc", "1.2.3", "1758700000", ".000100", "1758700000."])
def test_resolve_approval_post_rejects_a_malformed_ts_with_a_bare_400(monkeypatch, bad_ts):
    import src.app_identity_boundary as boundary

    calls = []
    monkeypatch.setattr(
        "src.security.github_followup.resolve_unresolved_by_ts",
        lambda *a, **k: calls.append((a, k)),
    )

    response = boundary.lambda_handler(
        {"action": "github_jit_resolve_approval_post", "intent_id": "intent-op-1", "ts": bad_ts}, None
    )

    assert response == {"statusCode": 400}
    assert calls == []


def test_resolve_approval_post_rejects_an_oversized_ts_with_a_bare_400(monkeypatch):
    """Fix round 1, I4 (minor): an explicit length cap on `ts`, checked
    BEFORE the regex, independent of whether `_TS_PATTERN`'s own
    quantifiers are trusted to bound it."""
    import src.app_identity_boundary as boundary

    calls = []
    monkeypatch.setattr(
        "src.security.github_followup.resolve_unresolved_by_ts",
        lambda *a, **k: calls.append((a, k)),
    )

    oversized_ts = "1" * 200 + ".000100"

    response = boundary.lambda_handler(
        {"action": "github_jit_resolve_approval_post", "intent_id": "intent-op-1", "ts": oversized_ts}, None
    )

    assert response == {"statusCode": 400}
    assert calls == []


def test_resolve_approval_post_rejects_unicode_digits_in_ts_with_a_bare_400(monkeypatch):
    """Fix round 2 (Opus re-review, Minor 1): Python's ``\\d`` matches ANY
    Unicode decimal digit by default, not just ASCII 0-9 -- an Arabic-Indic
    ts (visually similar to, but byte-for-byte different from, a real Slack
    timestamp) would pass ``\\d{1,10}\\.\\d{1,10}`` even though it is not
    the digits.digits shape a genuine Slack ts is. ``_TS_PATTERN`` uses
    ``[0-9]`` specifically to exclude this."""
    import src.app_identity_boundary as boundary

    calls = []
    monkeypatch.setattr(
        "src.security.github_followup.resolve_unresolved_by_ts",
        lambda *a, **k: calls.append((a, k)),
    )

    # Arabic-Indic digits for "1758700000.000100"
    unicode_digit_ts = "١٧٥٨٧٠٠٠٠٠.٠٠٠١٠٠"

    response = boundary.lambda_handler(
        {"action": "github_jit_resolve_approval_post", "intent_id": "intent-op-1", "ts": unicode_digit_ts}, None
    )

    assert response == {"statusCode": 400}
    assert calls == []


@pytest.mark.parametrize("bad_intent_id", [None, 123, [], {}, "", "x" * 129])
def test_authorize_repost_rejects_a_malformed_intent_id_with_a_bare_400(monkeypatch, bad_intent_id):
    import src.app_identity_boundary as boundary

    calls = []
    monkeypatch.setattr(
        "src.security.github_followup.authorize_repost",
        lambda *a, **k: calls.append((a, k)),
    )

    response = boundary.lambda_handler({"action": "github_jit_authorize_repost", "intent_id": bad_intent_id}, None)

    assert response == {"statusCode": 400}
    assert calls == []


def test_resolve_approval_post_routes_to_resolve_unresolved_by_ts_and_logs_at_warning(monkeypatch, caplog):
    """Positive routing: a well-formed direct invoke reaches
    ``resolve_unresolved_by_ts`` with exactly the deps the boundary builds
    from its own cached getters, and the operator's action is logged at
    WARNING without the intent ID, timestamp or message text."""
    import logging

    import src.app_identity_boundary as boundary
    from src.security.github_followup import FollowupDeps

    _set_followup_env(monkeypatch)
    monkeypatch.setattr(
        boundary, "_config", lambda: {"SLACK_BOT_TOKEN": "xoxb-op", "SLACK_SIGNING_SECRET": "warm-secret"}
    )

    captured = {}

    def _fake_resolve(intent_id, ts, deps):
        captured["intent_id"] = intent_id
        captured["ts"] = ts
        captured["deps"] = deps
        return "resolved"

    monkeypatch.setattr("src.security.github_followup.resolve_unresolved_by_ts", _fake_resolve)

    with caplog.at_level(logging.WARNING):
        response = boundary.lambda_handler(
            {"action": "github_jit_resolve_approval_post", "intent_id": "intent-op-1", "ts": "1758700000.000100"},
            None,
        )

    assert captured["intent_id"] == "intent-op-1"
    assert captured["ts"] == "1758700000.000100"
    assert isinstance(captured["deps"], FollowupDeps)
    assert response == {"statusCode": 200, "outcome": "resolved"}
    assert any(
        r.levelno == logging.WARNING and "github_jit.operator.github_jit_resolve_approval_post" in r.message
        for r in caplog.records
    )
    assert "intent-op-1" not in caplog.text
    # never the ts, never any message text, in any log record this call produced
    assert not any("1758700000.000100" in r.message for r in caplog.records)


def test_authorize_repost_routes_to_authorize_repost_and_logs_at_warning(monkeypatch, caplog):
    import logging

    import src.app_identity_boundary as boundary
    from src.security.github_followup import FollowupDeps

    _set_followup_env(monkeypatch)
    monkeypatch.setattr(
        boundary, "_config", lambda: {"SLACK_BOT_TOKEN": "xoxb-op", "SLACK_SIGNING_SECRET": "warm-secret"}
    )

    captured = {}

    def _fake_authorize(intent_id, deps):
        captured["intent_id"] = intent_id
        captured["deps"] = deps
        return {"intent_id": intent_id, "status": "awaiting_approval", "reason": None}

    monkeypatch.setattr("src.security.github_followup.authorize_repost", _fake_authorize)

    with caplog.at_level(logging.WARNING):
        response = boundary.lambda_handler({"action": "github_jit_authorize_repost", "intent_id": "intent-op-2"}, None)

    assert captured["intent_id"] == "intent-op-2"
    assert isinstance(captured["deps"], FollowupDeps)
    assert response == {
        "statusCode": 200,
        "outcome": {"intent_id": "intent-op-2", "status": "awaiting_approval", "reason": None},
    }
    assert any(
        r.levelno == logging.WARNING and "github_jit.operator.github_jit_authorize_repost" in r.message
        for r in caplog.records
    )
    assert "intent-op-2" not in caplog.text


# ---------------------------------------------------------------------------
# Task 25 fix round 1 (Opus review, I3): the malformed-request WARNING must
# never carry the rejected value itself -- only its type and length. A
# malformed intent_id/ts could be operator-typo'd secret material (a pasted
# token, an internal id) and a WARNING log is not a place to echo it back.
# ---------------------------------------------------------------------------


def test_a_malformed_operator_request_never_logs_the_raw_intent_id_or_ts(monkeypatch, caplog):
    import logging

    import src.app_identity_boundary as boundary

    calls = []
    monkeypatch.setattr(
        "src.security.github_followup.resolve_unresolved_by_ts",
        lambda *a, **k: calls.append((a, k)),
    )

    secret_intent_id = "SECRET-INTENT-XYZ" * 20  # oversized AND distinctive
    secret_ts = "9999999999.999999999999"

    with caplog.at_level(logging.WARNING):
        response = boundary.lambda_handler(
            {"action": "github_jit_resolve_approval_post", "intent_id": secret_intent_id, "ts": secret_ts}, None
        )

    assert response == {"statusCode": 400}
    assert calls == []
    for record in caplog.records:
        message = record.getMessage()
        assert secret_intent_id not in message
        assert secret_ts not in message


class TestTheSubmitPathIsBoundedByTheIngressDeadline:
    def _signed_submission(self):
        return _slack_event(_view_submission_body())

    def test_the_submission_handler_receives_the_ingress_deadline(self, monkeypatch):
        import src.app_identity_boundary as boundary

        from src.security.deadline import Deadline

        seen = {}
        monkeypatch.setattr(
            boundary,
            "handle_github_jit_submission",
            lambda event, assertion, deadline=None: seen.update(deadline=deadline) or {"statusCode": 200, "body": ""},
        )
        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET})
        deadline = Deadline.start()

        boundary.handle_slack_request(self._signed_submission(), deadline=deadline)

        assert seen["deadline"] is deadline

    def _submit_with_users_info_error(self, backend, monkeypatch, error):
        import dataclasses

        import slack_sdk

        import src.app_identity_boundary as boundary

        from src.handlers import github_jit
        from tests.security.test_github_submit_on_create import (
            created_intent_ids,
            signed_submit,
            submit_deps,
        )

        monkeypatch.setattr(
            boundary, "_config", lambda: {"SLACK_SIGNING_SECRET": SIGNING_SECRET, "SLACK_BOT_TOKEN": "xoxb-test"}
        )

        class _FlakyClient:
            calls = 0

            def __init__(self, **kwargs):
                pass

            def users_info(self, *, user):
                type(self).calls += 1
                raise error

        monkeypatch.setattr(slack_sdk, "WebClient", _FlakyClient)

        def _deps(*, deadline=None):
            return dataclasses.replace(
                submit_deps(backend, requires_human=False),
                resolve_identity=github_jit._production_identity_resolver(object(), deadline=deadline),
            )

        monkeypatch.setattr(github_jit, "boundary_deps", _deps)

        response = signed_submit()
        return boundary, response, created_intent_ids(backend), _FlakyClient

    def test_a_transient_users_info_failure_is_busy_not_a_saml_refusal(self, submit_backend, monkeypatch):
        """Review Focus 1. A Slack blip on the submit path must not tell the
        requester an operator has to repair their SAML link."""
        boundary, response, created, client = self._submit_with_users_info_error(
            submit_backend, monkeypatch, TimeoutError("read timed out")
        )

        assert response["statusCode"] == 200
        document = json.loads(response["body"])
        assert document["response_action"] == "errors"
        assert document["errors"] == {"repository_block": boundary.GITHUB_SUBMIT_BUSY_MESSAGE}
        assert "SAML" not in response["body"]
        assert created == []
        assert client.calls == 1

    def test_a_permanent_slack_fault_answers_busy_but_the_log_names_the_cause(
        self, submit_backend, monkeypatch, caplog
    ):
        """Mapping every users.info failure to busy must not swallow WHY: an
        invalid_auth would otherwise read "Busy" forever with nothing in the
        logs to find it by."""
        import logging

        from slack_sdk.errors import SlackApiError

        error = SlackApiError("users_info failed", response={"ok": False, "error": "invalid_auth"})
        with caplog.at_level(logging.WARNING, logger="src.app_identity_boundary"):
            boundary, response, created, _client = self._submit_with_users_info_error(
                submit_backend, monkeypatch, error
            )

        document = json.loads(response["body"])
        assert document["errors"] == {"repository_block": boundary.GITHUB_SUBMIT_BUSY_MESSAGE}
        assert created == []
        busy_records = [r for r in caplog.records if "github_jit.submission.busy" in r.getMessage()]
        assert len(busy_records) == 1
        assert "invalid_auth" in busy_records[0].getMessage()
        assert "SlackApiError" in busy_records[0].getMessage()
        assert "xoxb-test" not in caplog.text

    def test_modal_errors_is_a_field_error_on_the_repository_block(self):
        import src.app_identity_boundary as boundary

        response = boundary._modal_errors("try again")

        assert response["statusCode"] == 200
        assert json.loads(response["body"]) == {
            "response_action": "errors",
            "errors": {"repository_block": "try again"},
        }


@pytest.mark.parametrize("encoded", [False, True])
@pytest.mark.parametrize("signed,challenge,status", [(True, "probe", 200), (False, "probe", 401), (True, None, 400)])
def test_slack_url_verification_stays_at_signed_boundary(encoded, signed, challenge, status):
    from unittest import mock

    import src.app_identity_boundary as boundary

    body = json.dumps({"type": "url_verification", "challenge": challenge}).encode()
    event = _slack_event(body, base64_encoded=encoded, secret=SIGNING_SECRET if signed else "wrong")
    event["headers"]["content-type"] = "application/json"
    with (
        mock.patch.object(boundary, "_config", return_value={"SLACK_SIGNING_SECRET": SIGNING_SECRET}),
        mock.patch.object(boundary, "_get_signer", side_effect=AssertionError("unexpected signing")),
        mock.patch.object(boundary, "_forward", side_effect=AssertionError("unexpected downstream call")),
    ):
        response = boundary.handle_slack_request(event)
    assert response["statusCode"] == status
    if status == 200:
        assert json.loads(response["body"]) == {"challenge": "probe"}
    else:
        assert "probe" not in response["body"]


def test_the_followup_lookup_gateway_has_no_retry_handlers_and_the_configured_timeout(monkeypatch):
    """Task 14b item 1: the result-DM email lookup gets its own client (no resend, bounded timeout)."""
    import slack_sdk

    import src.app_identity_boundary as boundary
    from src.security.deadline import SLACK_EMAIL_LOOKUP_TIMEOUT_SECONDS

    _set_followup_env(monkeypatch)
    built = []

    class FakeClient:
        def __init__(self, **kwargs):
            built.append(kwargs)

        def api_call(self, *a, **k):
            return {}

    monkeypatch.setattr(slack_sdk, "WebClient", FakeClient)
    monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_BOT_TOKEN": "x", "SLACK_SIGNING_SECRET": "s"})

    deps = boundary._followup_deps()
    built.clear()
    gateway = deps.lookup_gateway()

    assert gateway is not None
    (kwargs,) = built
    assert kwargs["retry_handlers"] == []
    assert SLACK_EMAIL_LOOKUP_TIMEOUT_SECONDS - 0.5 < kwargs["timeout"] <= SLACK_EMAIL_LOOKUP_TIMEOUT_SECONDS


def test_the_approver_sees_the_plain_refusal(monkeypatch):
    """A signed approve click on a stored request of another kind: the clicker is told, nothing else happens."""
    from unittest import mock

    import src.app_identity_boundary as boundary
    from src.github_jit.authority_store import UnsupportedTargetKind
    from src.security.deadline import Deadline

    monkeypatch.setenv("SLACK_WORKSPACE_ID", WORKSPACE)
    authority_store = mock.MagicMock()
    authority_store.read_intent_for_action.side_effect = UnsupportedTargetKind("INT-1", "team")
    stores = {
        "authority_store": authority_store,
        "replay_store": mock.MagicMock(),
        "policy_authority": mock.MagicMock(),
    }
    ack_gateway = mock.MagicMock()

    with (
        mock.patch.object(boundary, "_config", return_value={"SLACK_SIGNING_SECRET": SIGNING_SECRET}),
        mock.patch.object(boundary, "_get_decision_stores", return_value=stores),
        mock.patch.object(boundary, "_get_ack_verify_gateway", return_value=_AcceptingGateway()),
        mock.patch.object(boundary, "_ack_gateway", return_value=ack_gateway),
        mock.patch.object(boundary, "_invoke_followup") as followup,
        mock.patch.object(boundary, "_invoke_authority_if_budget_allows") as authority,
    ):
        # A frozen clock, so a slow runner cannot spend the handler budget before the refusal.
        result = boundary.handle_slack_request(
            _slack_event(_interaction_body(action_id="github_jit_approve")),
            deadline=Deadline.start(0.0, clock=lambda: 0.0),
        )

    assert result == {"statusCode": 200, "body": "", "headers": {}}
    (method, args), _ = ack_gateway.call.call_args
    assert ack_gateway.call.call_count == 1
    assert method == "chat.postEphemeral"
    assert args["text"] == "This request can't be decided right now. Nothing was recorded. Please try again later."
    followup.assert_not_called()
    authority.assert_not_called()
