"""The verified-evidence layer (plan Task 5; design section 4 points 1 and 3).

Every test here is written to FAIL if the specific check it names is removed.
Three cases are deliberately shaped against the vacuous version of
themselves, because the vacuous version passes for the wrong reason:

* STALE SIGNATURES -- the signature is computed OVER the stale timestamp.
  Signing a fresh timestamp and then delivering a stale one in the header
  fails on the signature, not on freshness, so it would still pass with the
  freshness check deleted.
* DIGEST SUBSTITUTION -- the attacker's payload carries a VALID signature
  over a digest of a DIFFERENT intent. Merely corrupting the signature would
  test signature verification a second time, not binding.
* DURABLE REPLAY -- the second delivery must return the FIRST result (same
  recorded bytes, same timestamp, taken from storage) and the authorization
  side effect must fire exactly ONCE. Asserting only "a duplicate is
  detected" passes even when the second delivery re-authorizes.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import urllib.parse
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws
from src.github_jit.authority_store import StoredIntent
from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity
from src.security.evidence import (
    Action,
    CanonicalizationError,
    EvidenceRejected,
    action_binding_digest,
    bind_action,
    canonical_bytes,
    intent_digest,
    loads_strict_json,
    verify_slack_request,
)
from src.security.store import (
    ClaimInProgress,
    EvidenceReplayStore,
)

REPLAY_TABLE = "CloudAccess-EvidenceReplay"
SIGNING_SECRET = "test-secret-" + "0" * 20
WORKSPACE = "T0000WORK"
NOW = datetime(2026, 9, 6, 12, 0, tzinfo=UTC)


# -- fixtures ---------------------------------------------------------------


def _identity(actor_id: str = "U_ALICE", github_user_id: str = "gh-1") -> VerifiedGitHubIdentity:
    return VerifiedGitHubIdentity(
        actor_id=actor_id,
        github_user_id=github_user_id,
        github_login="octocat",
        evidence_ref="evidence://slack/123",
    )


def _intent(intent_id: str = "intent-1", role: str = "write", **kwargs) -> GrantIntent:
    identity = kwargs.pop("identity", _identity())
    return GrantIntent(
        intent_id=intent_id,
        identity=identity,
        actor_id=identity.actor_id,
        organization_id="org-1",
        repository_id="repo-1",
        role=role,
        requested_duration_hours=4,
        justification="incident 42",
        requested_at=NOW - timedelta(hours=1),
        **kwargs,
    )


def _stored(intent: GrantIntent, *, cancelled_at=None) -> StoredIntent:
    return StoredIntent(
        intent=intent,
        cancelled_at=cancelled_at,
        cancellation_reason="operator" if cancelled_at else None,
        created_at=NOW - timedelta(hours=1),
    )


def _slack_payload(
    *,
    action: str = "approve",
    intent_id: str = "intent-1",
    digest: str,
    user: str = "U_APPROVER",
    team: str = WORKSPACE,
    trigger_id: str = "trigger-1",
    channel_id: str | None = "C_APPROVALS",
    message_ts: str | None = "222.333",
) -> dict:
    """A block_actions payload shaped the way Slack actually sends one."""
    payload = {
        "type": "block_actions",
        "team": {"id": team},
        "user": {"id": user, "team_id": team},
        "trigger_id": trigger_id,
        "actions": [
            {
                "action_id": f"github_jit_{action}",
                "value": json.dumps({"action": action, "intent_id": intent_id, "intent_digest": digest}),
            }
        ],
    }
    # Slack sends the click's origin in ``container`` (and ``channel`` for a
    # chat message). Both are inside the signed body, which is what makes the
    # coordinate trustworthy enough to check against the protected-message
    # store: an attacker who could choose it would just name a real message.
    if channel_id is not None:
        payload["channel"] = {"id": channel_id}
    if message_ts is not None:
        payload["container"] = {"type": "message", "message_ts": message_ts, "channel_id": channel_id}
    return payload


def _encode(payload: dict) -> bytes:
    return urllib.parse.urlencode({"payload": json.dumps(payload)}).encode()


def _sign(raw_body: bytes, timestamp: int, secret: str = SIGNING_SECRET) -> str:
    base = b"v0:" + str(timestamp).encode() + b":" + raw_body
    return "v0=" + hmac.new(secret.encode(), base, hashlib.sha256).hexdigest()


def _headers(raw_body: bytes, *, timestamp: int, secret: str = SIGNING_SECRET, **extra) -> dict:
    headers = {
        "X-Slack-Request-Timestamp": str(timestamp),
        "X-Slack-Signature": _sign(raw_body, timestamp, secret),
        "Content-Type": "application/x-www-form-urlencoded",
    }
    headers.update(extra)
    return headers


def _verify(raw_body: bytes, headers: dict, *, now: datetime = NOW, workspace: str = WORKSPACE):
    return verify_slack_request(
        raw_body,
        headers,
        signing_secret=SIGNING_SECRET,
        expected_workspace_id=workspace,
        now=now,
    )


@pytest.fixture
def replay_store():
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=REPLAY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "replay_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "replay_key", "AttributeType": "S"}],
        )
        yield EvidenceReplayStore(
            table_name=REPLAY_TABLE,
            region_name="us-east-1",
            dynamodb_resource=boto3.resource("dynamodb", region_name="us-east-1"),
            dynamodb_client=client,
        )


# -- raw Slack body / timestamp verification --------------------------------


def test_a_correctly_signed_raw_body_yields_verified_evidence():
    intent = _intent()
    digest = intent_digest(intent)
    raw = _encode(_slack_payload(digest=digest))
    evidence = _verify(raw, _headers(raw, timestamp=int(NOW.timestamp())))

    assert evidence.workspace_id == WORKSPACE
    assert evidence.actor_id == "U_APPROVER"
    assert evidence.action is Action.APPROVE
    assert evidence.intent_id == "intent-1"
    assert evidence.claimed_intent_digest == digest
    # The evidence carries a body HASH for audit, never the body itself.
    assert evidence.body_sha256 == hashlib.sha256(raw).hexdigest()


def test_verification_runs_over_the_exact_raw_bytes_not_a_reserialization():
    """A JSON round-trip changes bytes. If the implementation reserialized
    before verifying, THIS body -- whose signature is over the original
    spacing -- would fail. It must pass."""
    intent = _intent()
    payload = _slack_payload(digest=intent_digest(intent))
    # Non-canonical spacing/ordering that json.dumps() would never emit.
    body_json = json.dumps(payload, indent=2, sort_keys=True)
    raw = urllib.parse.urlencode({"payload": body_json}).encode()

    evidence = _verify(raw, _headers(raw, timestamp=int(NOW.timestamp())))
    assert evidence.body_sha256 == hashlib.sha256(raw).hexdigest()


def test_a_body_altered_after_signing_is_rejected():
    intent = _intent()
    signed = _encode(_slack_payload(digest=intent_digest(intent), action="approve"))
    headers = _headers(signed, timestamp=int(NOW.timestamp()))
    # Same signature, different body: the classic tamper.
    tampered = _encode(_slack_payload(digest=intent_digest(intent), action="approve", user="U_ATTACKER"))
    assert tampered != signed

    with pytest.raises(EvidenceRejected) as caught:
        _verify(tampered, headers)
    assert caught.value.reason == "invalid_signature"


def test_a_signature_from_a_different_signing_secret_is_rejected():
    raw = _encode(_slack_payload(digest=intent_digest(_intent())))
    headers = _headers(raw, timestamp=int(NOW.timestamp()), secret="0000000000000000000000000000000f")

    with pytest.raises(EvidenceRejected) as caught:
        _verify(raw, headers)
    assert caught.value.reason == "invalid_signature"


def test_a_missing_signature_header_is_rejected_not_crashed():
    raw = _encode(_slack_payload(digest=intent_digest(_intent())))
    with pytest.raises(EvidenceRejected) as caught:
        _verify(raw, {"X-Slack-Request-Timestamp": str(int(NOW.timestamp()))})
    assert caught.value.reason == "invalid_signature"


def test_a_non_numeric_timestamp_header_is_a_typed_rejection_not_a_valueerror():
    raw = _encode(_slack_payload(digest=intent_digest(_intent())))
    headers = _headers(raw, timestamp=int(NOW.timestamp()))
    headers["X-Slack-Request-Timestamp"] = "not-a-number"

    with pytest.raises(EvidenceRejected) as caught:
        _verify(raw, headers)
    # A two-reason assertion cannot discriminate; the implementation is
    # deterministic here, so pin the exact code.
    assert caught.value.reason == "malformed_timestamp"


def test_an_unrecognised_action_id_is_rejected():
    """The module's own named threat (evidence.py: "a prefix-strip convention
    would silently accept ``github_jit_approve_all`` as APPROVE"). Nothing
    else pins the explicit map, so a later "simplification" to a prefix strip
    would reopen it silently."""
    payload = _slack_payload(digest=intent_digest(_intent()))
    payload["actions"][0]["action_id"] = "github_jit_approve_all"
    raw = _encode(payload)

    with pytest.raises(EvidenceRejected) as caught:
        _verify(raw, _headers(raw, timestamp=int(NOW.timestamp())))
    assert caught.value.reason == "unknown_action"


def test_an_action_id_that_disagrees_with_the_signed_value_is_rejected():
    """Two signed statements of the same fact that disagree: the button says
    approve, the value inside says deny. One is being used to mislead a reader
    of the other, so neither may be trusted."""
    payload = _slack_payload(digest=intent_digest(_intent()), action="approve")
    inner = json.loads(payload["actions"][0]["value"])
    inner["action"] = "deny"
    payload["actions"][0]["value"] = json.dumps(inner)
    raw = _encode(payload)

    with pytest.raises(EvidenceRejected) as caught:
        _verify(raw, _headers(raw, timestamp=int(NOW.timestamp())))
    assert caught.value.reason == "malformed_payload"


def test_a_str_body_is_refused_so_callers_cannot_pass_a_lossy_decode():
    """Tasks 6/7 inherit the bytes contract: a str here means someone already
    decoded upstream, and the signature covers bytes."""
    raw = _encode(_slack_payload(digest=intent_digest(_intent())))
    headers = _headers(raw, timestamp=int(NOW.timestamp()))

    with pytest.raises(EvidenceRejected) as caught:
        verify_slack_request(
            raw.decode(),
            headers,
            signing_secret=SIGNING_SECRET,
            expected_workspace_id=WORKSPACE,
            now=NOW,
        )
    assert caught.value.reason == "malformed_body"


def test_a_non_utf8_body_is_a_typed_rejection_not_a_unicode_error():
    """The SDK decodes the body to build its base string; a non-UTF-8 body
    must not escape as UnicodeDecodeError from the trust boundary."""
    raw = b"payload=%80%81\xff\xfe"
    ts = int(NOW.timestamp())
    headers = {"X-Slack-Request-Timestamp": str(ts), "X-Slack-Signature": "v0=" + "0" * 64}

    with pytest.raises(EvidenceRejected) as caught:
        _verify(raw, headers)
    assert caught.value.reason == "malformed_body"


def test_a_non_ascii_signature_header_is_a_typed_rejection_not_a_typeerror():
    """hmac.compare_digest refuses non-ASCII str. The header is fully
    attacker-controlled, so an uncaught TypeError here is a 500 at the trust
    boundary on demand."""
    raw = _encode(_slack_payload(digest=intent_digest(_intent())))
    headers = _headers(raw, timestamp=int(NOW.timestamp()))
    headers["X-Slack-Signature"] = "v0=caf\u00e9" + "0" * 60

    with pytest.raises(EvidenceRejected) as caught:
        _verify(raw, headers)
    assert caught.value.reason == "invalid_signature"


# -- rejection messages must not carry authentication material --------------


def test_a_rejection_message_never_echoes_the_request_body():
    """spec section 7: "Do not log secrets or raw authentication assertions."
    parse_qs's own ValueError text embeds the offending raw chunk, so
    interpolating it puts body bytes into an exception Task 6 will log."""
    secret_bearing = b"MYSECRETVALUE_ABC123"
    ts = int(NOW.timestamp())
    headers = {"X-Slack-Request-Timestamp": str(ts), "X-Slack-Signature": _sign(secret_bearing, ts)}

    with pytest.raises(EvidenceRejected) as caught:
        _verify(secret_bearing, headers)
    assert caught.value.reason == "malformed_payload"
    assert "MYSECRETVALUE_ABC123" not in str(caught.value)
    assert "MYSECRETVALUE_ABC123" not in repr(caught.value)
    assert str(caught.value) == "body is not valid form-encoded UTF-8"


def test_a_rejection_message_never_echoes_the_outer_payload_json():
    """A DUPLICATE KEY, not truncated JSON.

    The earlier version of this test fed truncated JSON, whose
    JSONDecodeError reports a POSITION and no content -- so it passed with
    the leak fully restored. A duplicate key is the input that actually
    echoes caller-controlled text (``duplicate JSON key '<name>'``), which is
    what makes this a real canary."""
    raw = urllib.parse.urlencode({"payload": '{"SENSITIVE_OUTER_KEY": 1, "SENSITIVE_OUTER_KEY": 2}'}).encode()

    with pytest.raises(EvidenceRejected) as caught:
        _verify(raw, _headers(raw, timestamp=int(NOW.timestamp())))
    assert caught.value.reason == "malformed_payload"
    assert "SENSITIVE_OUTER_KEY" not in str(caught.value)
    assert "SENSITIVE_OUTER_KEY" not in repr(caught.value)
    # DEFENCE IN DEPTH, PINNED SEPARATELY. Two independent things keep this
    # clean: the inner CanonicalizationError no longer echoes the key, AND
    # this site does not interpolate the inner error at all. Asserting only
    # the absence of the key would pass if EITHER held, so restoring the
    # interpolation alone would not be caught. Pin the message exactly.
    assert str(caught.value) == "payload is not canonical JSON"


def test_a_rejection_message_never_echoes_the_inner_action_value_json():
    """The third leak site. Round 1's sabotage matched only one of the three
    interpolation strings, so this site was never mutated and its absence of
    coverage went unnoticed."""
    payload = _slack_payload(digest=intent_digest(_intent()))
    payload["actions"][0]["value"] = '{"SENSITIVE_INNER_KEY": 1, "SENSITIVE_INNER_KEY": 2}'
    raw = _encode(payload)

    with pytest.raises(EvidenceRejected) as caught:
        _verify(raw, _headers(raw, timestamp=int(NOW.timestamp())))
    assert caught.value.reason == "malformed_payload"
    assert "SENSITIVE_INNER_KEY" not in str(caught.value)
    # Pins the interpolation site independently of the inner exception's own
    # cleanliness -- see the outer-payload test for why the key-absence
    # assertion alone is not sufficient.
    assert str(caught.value) == "action value is not canonical JSON"


def test_canonicalization_errors_carry_a_reason_and_do_not_echo_field_names():
    """``loads_strict_json``/``canonical_bytes`` are PUBLIC helpers the
    contract tells Task 7 to reuse for OIDC claims. A caller there can only
    log ``str(exc)``, so a CanonicalizationError without a structured reason
    -- echoing caller-controlled key names -- is the same leak one layer out,
    outside EvidenceRejected entirely."""
    with pytest.raises(CanonicalizationError) as dup:
        loads_strict_json('{"SENSITIVE_CLAIM": 1, "SENSITIVE_CLAIM": 2}')
    assert dup.value.reason == "duplicate_json_key"
    assert "SENSITIVE_CLAIM" not in str(dup.value)

    with pytest.raises(CanonicalizationError) as unknown:
        canonical_bytes({"repository_id": "r", "role": "w", "hours": 4, "SENSITIVE_EXTRA": 1}, _SCHEMA)
    assert unknown.value.reason == "unknown_field"
    assert "SENSITIVE_EXTRA" not in str(unknown.value)

    # Every rejection this module raises carries a structured reason, so
    # contract point 1 ("log .reason, never str(exc)") holds for both classes.
    with pytest.raises(CanonicalizationError) as missing:
        canonical_bytes({"repository_id": "r"}, _SCHEMA)
    assert missing.value.reason == "missing_field"


def test_a_payload_carrying_two_actions_is_rejected():
    """One signed document must express exactly one decision. A deny+approve
    pair leaves which one 'the' action to the reader's choice of index."""
    payload = _slack_payload(digest=intent_digest(_intent()), action="deny")
    approve = dict(payload["actions"][0])
    approve["action_id"] = "github_jit_approve"
    approve["value"] = json.dumps(
        {"action": "approve", "intent_id": "intent-1", "intent_digest": intent_digest(_intent())}
    )
    payload["actions"].append(approve)
    raw = _encode(payload)

    with pytest.raises(EvidenceRejected) as caught:
        _verify(raw, _headers(raw, timestamp=int(NOW.timestamp())))
    assert caught.value.reason == "malformed_payload"


def test_a_body_with_two_payload_fields_is_rejected():
    """HTTP parameter pollution: same class as the duplicate-JSON-key rule --
    two readers of one signed document must not be able to disagree about
    which value is 'the' payload."""
    good = json.dumps(_slack_payload(digest=intent_digest(_intent())))
    evil = json.dumps(_slack_payload(digest=intent_digest(_intent()), action="approve", user="U_ATTACKER"))
    raw = urllib.parse.urlencode([("payload", good), ("payload", evil)]).encode()

    with pytest.raises(EvidenceRejected) as caught:
        _verify(raw, _headers(raw, timestamp=int(NOW.timestamp())))
    assert caught.value.reason == "malformed_payload"


# -- stale signatures -------------------------------------------------------


def test_a_stale_but_correctly_signed_request_is_rejected_for_staleness():
    """The signature is computed OVER the stale timestamp, so it is VALID.
    Only the freshness check can reject this -- deleting that check makes
    this test fail."""
    stale = int((NOW - timedelta(minutes=10)).timestamp())
    raw = _encode(_slack_payload(digest=intent_digest(_intent())))
    headers = _headers(raw, timestamp=stale)

    # Proof the signature really is valid for that timestamp: the same body
    # and headers verify when "now" is contemporaneous with the signing.
    contemporaneous = _verify(raw, headers, now=datetime.fromtimestamp(stale, tz=UTC))
    assert contemporaneous.actor_id == "U_APPROVER"

    with pytest.raises(EvidenceRejected) as caught:
        _verify(raw, headers, now=NOW)
    assert caught.value.reason == "stale_timestamp"


def test_a_future_dated_signature_beyond_allowance_is_rejected():
    future = int((NOW + timedelta(minutes=10)).timestamp())
    raw = _encode(_slack_payload(digest=intent_digest(_intent())))

    with pytest.raises(EvidenceRejected) as caught:
        _verify(raw, _headers(raw, timestamp=future), now=NOW)
    assert caught.value.reason == "stale_timestamp"


# -- workspace mismatch -----------------------------------------------------


def test_a_validly_signed_request_from_another_workspace_is_rejected():
    """The signing secret is per-APP, not per-workspace: a second workspace
    with the same app installed produces genuinely valid signatures. Only an
    explicit workspace check stops it.

    The envelope team is the ONLY thing wrong here -- ``user.team_id`` is
    omitted, so the separate acting-user check cannot fire and cover for a
    missing envelope check. (With both set to the foreign team, deleting the
    envelope check left this test green; the user check was silently doing
    all the work.)"""
    payload = _slack_payload(digest=intent_digest(_intent()), team="T_OTHER")
    del payload["user"]["team_id"]
    raw = _encode(payload)
    headers = _headers(raw, timestamp=int(NOW.timestamp()))

    # The signature is valid -- it verifies when that workspace is expected.
    assert _verify(raw, headers, workspace="T_OTHER").workspace_id == "T_OTHER"

    with pytest.raises(EvidenceRejected) as caught:
        _verify(raw, headers, workspace=WORKSPACE)
    assert caught.value.reason == "workspace_mismatch"


def test_a_user_from_a_foreign_workspace_inside_a_matching_envelope_is_rejected():
    """team.id matches, but the acting user belongs elsewhere (Slack Connect
    shape). Checking only the envelope team lets a foreign actor through."""
    payload = _slack_payload(digest=intent_digest(_intent()))
    payload["user"]["team_id"] = "T_FOREIGN"
    raw = _encode(payload)

    with pytest.raises(EvidenceRejected) as caught:
        _verify(raw, _headers(raw, timestamp=int(NOW.timestamp())))
    assert caught.value.reason == "workspace_mismatch"


# -- a supplied actor identifier is IGNORED ---------------------------------


def test_a_supplied_actor_header_is_ignored_in_favour_of_the_signed_body():
    raw = _encode(_slack_payload(digest=intent_digest(_intent()), user="U_ALICE"))
    headers = _headers(raw, timestamp=int(NOW.timestamp()))
    headers.update(
        {
            "X-Actor-Id": "U_ATTACKER",
            "X-Slack-User-Id": "U_ATTACKER",
            "X-On-Behalf-Of": "U_ATTACKER",
        }
    )

    evidence = _verify(raw, headers)
    assert evidence.actor_id == "U_ALICE"
    assert "U_ATTACKER" not in repr(evidence)


def test_an_actor_header_cannot_substitute_for_a_missing_signed_actor():
    """With no user in the signed body there is no verified identity at all.
    A header fallback would turn this into an attacker-chosen actor."""
    payload = _slack_payload(digest=intent_digest(_intent()))
    del payload["user"]
    raw = _encode(payload)
    headers = _headers(raw, timestamp=int(NOW.timestamp()))
    headers["X-Actor-Id"] = "U_ATTACKER"

    with pytest.raises(EvidenceRejected) as caught:
        _verify(raw, headers)
    assert caught.value.reason == "malformed_payload"


def test_the_verifier_takes_no_caller_supplied_actor_parameter():
    """Structural, not behavioural: if no parameter exists, no call site in
    Tasks 6/7/8 can pass one."""
    import inspect

    parameters = set(inspect.signature(verify_slack_request).parameters)
    assert not parameters & {"actor", "actor_id", "user", "user_id", "principal", "on_behalf_of"}


# -- canonical digesting ----------------------------------------------------

_SCHEMA = {"repository_id": str, "role": str, "hours": int}


def test_canonical_bytes_are_stable_across_key_order():
    a = canonical_bytes({"repository_id": "r", "role": "write", "hours": 4}, _SCHEMA)
    b = canonical_bytes({"hours": 4, "role": "write", "repository_id": "r"}, _SCHEMA)
    assert a == b


def test_canonicalization_rejects_an_unknown_field():
    with pytest.raises(CanonicalizationError):
        canonical_bytes({"repository_id": "r", "role": "write", "hours": 4, "extra": "x"}, _SCHEMA)


def test_canonicalization_rejects_a_missing_field():
    with pytest.raises(CanonicalizationError):
        canonical_bytes({"repository_id": "r", "role": "write"}, _SCHEMA)


def test_canonicalization_rejects_a_boolean_masquerading_as_an_integer():
    """bool is an int subclass in Python: a plain isinstance(v, int) accepts
    True. True and 1 must not canonicalize to the same bytes."""
    with pytest.raises(CanonicalizationError):
        canonical_bytes({"repository_id": "r", "role": "write", "hours": True}, _SCHEMA)


def test_canonicalization_rejects_a_float_in_an_integer_field():
    with pytest.raises(CanonicalizationError):
        canonical_bytes({"repository_id": "r", "role": "write", "hours": 4.0}, _SCHEMA)


def test_canonicalization_rejects_nan_and_infinity():
    schema = {"value": float}
    for bad in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(CanonicalizationError):
            canonical_bytes({"value": bad}, schema)


def test_canonicalization_rejects_duplicate_json_keys_when_parsing():
    """Two parsers disagreeing about which duplicate wins is how a signed
    document means one thing to the verifier and another to the executor."""
    from src.security.evidence import loads_strict_json

    with pytest.raises(CanonicalizationError):
        loads_strict_json('{"a": 1, "a": 2}')


def test_intent_digest_changes_when_any_bound_field_changes():
    base = _intent()
    baseline = intent_digest(base)
    import dataclasses as _dc

    variants = {
        "role": _dc.replace(base, role="admin"),
        "repository_id": _dc.replace(base, repository_id="repo-2"),
        "organization_id": _dc.replace(base, organization_id="org-2"),
        "duration": _dc.replace(base, requested_duration_hours=8),
        "subject": _dc.replace(base, identity=_identity(github_user_id="gh-2")),
        "intent_id": _dc.replace(base, intent_id="intent-2"),
    }
    for name, variant in variants.items():
        assert intent_digest(variant) != baseline, f"{name} is not bound into the digest"

    # Same values, rebuilt from scratch -> same digest (it is a function of
    # content, not object identity).
    assert intent_digest(_intent()) == baseline


def test_the_intent_and_binding_domains_are_distinct():
    """Defence in depth: collapsing the two domain tags would let a digest
    computed for one purpose be substituted into the other."""
    from src.security.evidence import _BINDING_DOMAIN, _INTENT_DOMAIN, _REPLAY_DOMAIN

    assert len({_INTENT_DOMAIN, _BINDING_DOMAIN, _REPLAY_DOMAIN}) == 3
    payload = {"a": "1"}
    schema = {"a": str}
    from src.security.evidence import canonical_digest

    assert canonical_digest(_INTENT_DOMAIN, payload, schema) != canonical_digest(_BINDING_DOMAIN, payload, schema)


def test_the_action_binding_digest_differs_per_action():
    intent = _intent()
    digest = intent_digest(intent)
    bindings = {
        action: action_binding_digest(action=action, intent_id=intent.intent_id, intent_digest_value=digest)
        for action in Action
    }
    assert len(set(bindings.values())) == len(Action)


# -- intent digest substitution ---------------------------------------------


def test_a_valid_signature_over_a_different_intents_digest_is_rejected():
    """The attacker signs correctly -- they control their own workspace app
    only in the sense that this body IS validly signed. What they alter is
    WHICH intent the digest names. Binding must recompute the digest from the
    authority's OWN stored snapshot and refuse the mismatch."""
    real = _intent(intent_id="intent-1", role="read")
    other = _intent(intent_id="intent-1", role="admin")
    assert intent_digest(other) != intent_digest(real)

    # Valid signature; the digest inside names the ADMIN snapshot.
    raw = _encode(_slack_payload(intent_id="intent-1", digest=intent_digest(other)))
    evidence = _verify(raw, _headers(raw, timestamp=int(NOW.timestamp())))
    # Signature verification passes -- this is not a signature test.
    assert evidence.claimed_intent_digest == intent_digest(other)

    with pytest.raises(EvidenceRejected) as caught:
        bind_action(evidence, _stored(real), now=NOW, cancelled=False)
    assert caught.value.reason == "intent_digest_mismatch"


def test_evidence_for_one_intent_id_cannot_be_bound_to_another_snapshot():
    intent_a = _intent(intent_id="intent-a")
    intent_b = _intent(intent_id="intent-b")
    raw = _encode(_slack_payload(intent_id="intent-a", digest=intent_digest(intent_a)))
    evidence = _verify(raw, _headers(raw, timestamp=int(NOW.timestamp())))

    with pytest.raises(EvidenceRejected) as caught:
        bind_action(evidence, _stored(intent_b), now=NOW, cancelled=False)
    assert caught.value.reason == "intent_id_mismatch"


def test_an_approval_cannot_be_redeemed_as_a_different_action():
    """Design section 4 point 3: approval "cannot be reused for a modified
    role, subject, repository, or duration" -- nor for a different decision."""
    intent = _intent()
    raw = _encode(_slack_payload(action="approve", digest=intent_digest(intent)))
    evidence = _verify(raw, _headers(raw, timestamp=int(NOW.timestamp())))
    approve = bind_action(evidence, _stored(intent), now=NOW, cancelled=False)

    deny_raw = _encode(_slack_payload(action="deny", digest=intent_digest(intent), trigger_id="trigger-2"))
    deny = bind_action(
        _verify(deny_raw, _headers(deny_raw, timestamp=int(NOW.timestamp()))),
        _stored(intent),
        now=NOW,
        cancelled=False,
    )

    assert approve.action is Action.APPROVE
    assert deny.action is Action.DENY
    # The binding digest is what a worker consumes; the two must not collide.
    assert approve.binding_digest != deny.binding_digest


def test_binding_a_cancelled_intent_is_refused():
    """BOTH channels, because only one of them is reachable in production.

    ``cancelled_at`` is an UpdateItem the Put-only trusted boundary cannot
    perform, so a real denial or revocation records the append-only
    ``EVIDENCE#cancellation`` row instead -- surfaced here as ``cancelled``.
    A version of this test covering only the first channel passed while a
    revoke-then-approve click committed an "approved" decision row against a
    withdrawn intent (Task 11).
    """
    intent = _intent()
    raw = _encode(_slack_payload(digest=intent_digest(intent)))
    evidence = _verify(raw, _headers(raw, timestamp=int(NOW.timestamp())))

    # Channel 1: the authority's own UpdateItem.
    with pytest.raises(EvidenceRejected) as caught:
        bind_action(
            evidence,
            _stored(intent, cancelled_at=NOW - timedelta(minutes=1)),
            now=NOW,
            cancelled=False,
        )
    assert caught.value.reason == "intent_cancelled"

    # Channel 2: THE ONE PRODUCTION ACTUALLY USES -- the evidence row, with
    # cancelled_at left None exactly as a real revocation leaves it.
    with pytest.raises(EvidenceRejected) as caught:
        bind_action(evidence, _stored(intent), now=NOW, cancelled=True)
    assert caught.value.reason == "intent_cancelled"


# -- evidence expiry --------------------------------------------------------


def test_evidence_expires_and_cannot_be_bound_afterwards():
    intent = _intent()
    raw = _encode(_slack_payload(digest=intent_digest(intent)))
    evidence = _verify(raw, _headers(raw, timestamp=int(NOW.timestamp())))
    assert evidence.expires_at > NOW

    # Just inside the window it binds.
    assert bind_action(evidence, _stored(intent), now=evidence.expires_at - timedelta(seconds=1), cancelled=False)

    with pytest.raises(EvidenceRejected) as caught:
        bind_action(evidence, _stored(intent), now=evidence.expires_at + timedelta(seconds=1), cancelled=False)
    assert caught.value.reason == "evidence_expired"


def test_evidence_expiry_is_anchored_to_the_signed_timestamp_not_to_verification_time():
    """Anchoring to "now" would let evidence captured at the edge of the
    freshness window live a full TTL past its signature."""
    signed_at = NOW - timedelta(seconds=200)
    raw = _encode(_slack_payload(digest=intent_digest(_intent())))
    evidence = _verify(raw, _headers(raw, timestamp=int(signed_at.timestamp())), now=NOW)
    assert evidence.expires_at <= signed_at + timedelta(seconds=300)


# -- durable replay detection -----------------------------------------------


def test_the_replay_key_is_derived_from_signed_material():
    intent = _intent()
    raw = _encode(_slack_payload(digest=intent_digest(intent), trigger_id="trigger-xyz"))
    evidence = _verify(raw, _headers(raw, timestamp=int(NOW.timestamp())))
    assert evidence.replay_key
    # Not the raw trigger_id: a domain-separated hash, so the key space of
    # one evidence source cannot collide with another's.
    assert "trigger-xyz" not in evidence.replay_key


def test_two_distinct_interactions_on_the_same_intent_get_distinct_replay_keys():
    """Deduplicating at the INTENT level here would silently swallow a
    second, genuinely distinct approver decision. That policy belongs to the
    authority (Task 8), not to this store."""
    intent = _intent()
    digest = intent_digest(intent)
    keys = set()
    for trigger in ("trigger-1", "trigger-2"):
        raw = _encode(_slack_payload(digest=digest, trigger_id=trigger))
        keys.add(_verify(raw, _headers(raw, timestamp=int(NOW.timestamp()))).replay_key)
    assert len(keys) == 2


def test_a_payload_without_a_trigger_id_is_rejected_rather_than_keyed_on_a_fallback():
    payload = _slack_payload(digest=intent_digest(_intent()))
    del payload["trigger_id"]
    raw = _encode(payload)

    with pytest.raises(EvidenceRejected) as caught:
        _verify(raw, _headers(raw, timestamp=int(NOW.timestamp())))
    assert caught.value.reason == "malformed_payload"


def test_a_duplicate_delivery_returns_the_original_result_and_authorizes_once(replay_store):
    """The load-bearing replay test. It asserts THREE things, each of which
    a different sabotage breaks:
      1. the second call reports itself as a replay,
      2. it returns the FIRST call's recorded result byte-for-byte, and
      3. the authorization side effect ran exactly ONCE.
    An unconditional PutItem breaks (1) and (3); returning a freshly computed
    result breaks (2)."""
    authorizations: list[str] = []

    def process(key: str, *, now: datetime) -> dict:
        claim = replay_store.begin_claim(key, claimant=f"worker@{now.isoformat()}", now=now)
        if claim.replayed:
            return claim.result
        authorizations.append(f"authorization-{len(authorizations) + 1}")
        result = {"authorization_id": authorizations[-1], "decided_at": now.isoformat()}
        replay_store.complete_claim(key, claimant=claim.claimant, result=result, now=now)
        return result

    intent = _intent()
    raw = _encode(_slack_payload(digest=intent_digest(intent), trigger_id="trigger-dup"))
    headers = _headers(raw, timestamp=int(NOW.timestamp()))
    key = _verify(raw, headers).replay_key

    first = process(key, now=NOW)
    # A LATER clock on the redelivery: a result recomputed on the second pass
    # would carry this timestamp instead of the first one.
    later = NOW + timedelta(seconds=45)
    second = process(key, now=later)

    assert second == first
    assert second["decided_at"] == NOW.isoformat()
    assert authorizations == ["authorization-1"]


def test_a_numeric_result_value_is_refused_so_replays_cannot_differ_by_type(replay_store):
    """DynamoDB returns numbers as Decimal, so {"generation": 1} would come
    back from the replay path as Decimal("1"). Equality still holds, hiding
    it, until a caller json.dumps the replayed result and crashes on the
    DUPLICATE delivery only. Refuse numbers at the door instead."""
    claim = replay_store.begin_claim("key-numeric", claimant="worker-1", now=NOW)

    with pytest.raises(TypeError, match="Decimal"):
        replay_store.complete_claim("key-numeric", claimant=claim.claimant, result={"generation": 1}, now=NOW)


def test_a_replayed_result_is_type_identical_to_the_original(replay_store):
    """Not just ``==``: the replayed value must be the SAME TYPE, or a caller
    that serializes it succeeds on first delivery and fails on the retry."""
    original = {"authorization_id": "a1", "decision": "approve", "auto_approved": False}
    claim = replay_store.begin_claim("key-types", claimant="worker-1", now=NOW)
    replay_store.complete_claim("key-types", claimant=claim.claimant, result=original, now=NOW)

    replayed = replay_store.begin_claim("key-types", claimant="worker-2", now=NOW + timedelta(seconds=5)).result
    assert replayed == original
    assert {k: type(v) for k, v in replayed.items()} == {k: type(v) for k, v in original.items()}
    # Proof the replayed result survives the serialization a caller will do.
    assert json.loads(json.dumps(replayed)) == original


def test_replay_detection_survives_a_new_store_instance(replay_store):
    """Durable, not in-memory: a second Lambda invocation has a fresh object
    graph and must still see the first delivery."""
    replay_store.begin_claim("key-durable", claimant="worker-1", now=NOW)
    replay_store.complete_claim("key-durable", claimant="worker-1", result={"authorization_id": "a1"}, now=NOW)

    reopened = EvidenceReplayStore(
        table_name=REPLAY_TABLE,
        region_name="us-east-1",
        dynamodb_resource=boto3.resource("dynamodb", region_name="us-east-1"),
        dynamodb_client=boto3.client("dynamodb", region_name="us-east-1"),
    )
    outcome = reopened.begin_claim("key-durable", claimant="worker-2", now=NOW + timedelta(seconds=5))
    assert outcome.replayed
    assert outcome.result == {"authorization_id": "a1"}


def test_a_transaction_conflict_is_not_mistaken_for_a_duplicate_delivery(replay_store):
    """A TransactionCanceledException is not always a lost conditional write.
    A TransactionConflict (concurrent write to the same item) cancels the
    transaction too; treating it as a duplicate would report a replay that
    never happened and send an operator to the wrong bug."""
    from unittest.mock import patch

    from botocore.exceptions import ClientError

    conflict = ClientError(
        {
            "Error": {"Code": "TransactionCanceledException", "Message": "cancelled"},
            "CancellationReasons": [{"Code": "TransactionConflict"}],
        },
        "TransactWriteItems",
    )
    with (
        patch.object(replay_store._client, "transact_write_items", side_effect=conflict),
        pytest.raises(ClientError) as caught,
    ):
        replay_store.begin_claim("key-conflict", claimant="worker-1", now=NOW)
    assert caught.value.response["CancellationReasons"][0]["Code"] == "TransactionConflict"


def test_the_deciding_read_is_strongly_consistent(replay_store):
    """moto serves every read consistently, so no test can OBSERVE stale data
    here -- but the contract is that the flag is passed, and that is directly
    assertable. An eventually consistent read that missed a just-completed
    claim would report "not processed" and authorize a second time."""
    from unittest.mock import patch

    replay_store.begin_claim("key-consistent", claimant="worker-1", now=NOW)
    replay_store.complete_claim("key-consistent", claimant="worker-1", result={"authorization_id": "a1"}, now=NOW)

    with patch.object(replay_store._table, "get_item", wraps=replay_store._table.get_item) as spy:
        outcome = replay_store.begin_claim("key-consistent", claimant="worker-2", now=NOW + timedelta(seconds=1))

    assert outcome.replayed
    assert spy.call_args.kwargs["ConsistentRead"] is True


def test_a_concurrent_second_claim_while_the_first_is_in_flight_is_refused(replay_store):
    """Not yet completed: the second worker must NOT be handed a result and
    must NOT proceed to authorize. Anything other than a refusal here is a
    double authorization under concurrency.

    The assertions below check WHY it was refused, not merely that something
    raised. Deleting the live-lease branch makes the call fall through to the
    takeover path, whose own condition then fails and raises the SAME
    exception type -- so a bare ``pytest.raises`` passed even with the
    in-flight check removed. The message and the untouched row are what
    distinguish the two."""
    first = replay_store.begin_claim("key-inflight", claimant="worker-1", now=NOW)

    with pytest.raises(ClaimInProgress) as caught:
        replay_store.begin_claim("key-inflight", claimant="worker-2", now=NOW + timedelta(seconds=1))
    assert "worker-1" in str(caught.value)
    assert "claimed by" in str(caught.value)

    # The incumbent still owns the row: no takeover was even attempted.
    item = (
        boto3.resource("dynamodb", region_name="us-east-1")
        .Table(REPLAY_TABLE)
        .get_item(Key={"replay_key": "key-inflight"}, ConsistentRead=True)["Item"]
    )
    assert item["claimant"] == "worker-1"
    assert item["lease_expires_at"] == first.lease_expires_at.isoformat()


def test_an_abandoned_claim_is_recoverable_after_its_lease_expires(replay_store):
    """A worker that crashes between claim and completion must not strand the
    approval forever -- that is a denial-of-approval bug wearing replay
    protection's clothes."""
    first = replay_store.begin_claim("key-crashed", claimant="worker-1", now=NOW)
    after_lease = first.lease_expires_at + timedelta(seconds=1)

    retaken = replay_store.begin_claim("key-crashed", claimant="worker-2", now=after_lease)
    assert not retaken.replayed
    replay_store.complete_claim("key-crashed", claimant="worker-2", result={"authorization_id": "a2"}, now=after_lease)

    final = replay_store.begin_claim("key-crashed", claimant="worker-3", now=after_lease + timedelta(seconds=1))
    assert final.replayed
    assert final.result == {"authorization_id": "a2"}


def test_a_worker_that_lost_its_lease_cannot_complete_the_claim(replay_store):
    """Fencing: worker-1 wakes up after worker-2 took over. Its completion
    must be refused, not overwrite the winner's result."""
    from src.security.store import ClaimLost

    first = replay_store.begin_claim("key-fenced", claimant="worker-1", now=NOW)
    after_lease = first.lease_expires_at + timedelta(seconds=1)
    replay_store.begin_claim("key-fenced", claimant="worker-2", now=after_lease)

    with pytest.raises(ClaimLost):
        replay_store.complete_claim(
            "key-fenced", claimant="worker-1", result={"authorization_id": "stale"}, now=after_lease
        )


def test_the_stored_replay_row_holds_no_raw_body_signature_or_secret(replay_store):
    intent = _intent()
    raw = _encode(_slack_payload(digest=intent_digest(intent), trigger_id="trigger-leak"))
    headers = _headers(raw, timestamp=int(NOW.timestamp()))
    evidence = _verify(raw, headers)

    claim = replay_store.begin_claim(evidence.replay_key, claimant="worker-1", now=NOW)
    replay_store.complete_claim(
        evidence.replay_key,
        claimant=claim.claimant,
        result={"authorization_id": "a1", "body_sha256": evidence.body_sha256},
        now=NOW,
    )

    item = (
        boto3.resource("dynamodb", region_name="us-east-1")
        .Table(REPLAY_TABLE)
        .get_item(Key={"replay_key": evidence.replay_key}, ConsistentRead=True)["Item"]
    )
    serialized = json.dumps(item, default=str)
    assert SIGNING_SECRET not in serialized
    assert headers["X-Slack-Signature"] not in serialized
    assert "incident 42" not in serialized  # the justification, i.e. request body content
    assert raw.decode() not in serialized


def test_verified_evidence_never_carries_the_body_or_signature_in_its_repr():
    intent = _intent()
    raw = _encode(_slack_payload(digest=intent_digest(intent)))
    headers = _headers(raw, timestamp=int(NOW.timestamp()))
    evidence = _verify(raw, headers)

    rendered = repr(evidence)
    assert headers["X-Slack-Signature"] not in rendered
    assert SIGNING_SECRET not in rendered
    assert "incident 42" not in rendered


# ---------------------------------------------------------------------------
# The click coordinate travels with the evidence (Task 8, obligation 1)
# ---------------------------------------------------------------------------


def test_verified_evidence_carries_the_click_coordinate_from_the_signed_body():
    """``verify_click_coordinate`` needs a coordinate it can TRUST.

    Task 6 built that check but nothing could call it, because
    ``VerifiedSlackAction`` did not carry where the click came from. Recovering
    it here -- from bytes covered by the HMAC, exactly like every other field
    on this dataclass -- is what makes the check meaningful: a coordinate the
    caller could choose would let an attacker simply name a genuine approval
    message.
    """
    raw = _encode(_slack_payload(digest="d" * 64, channel_id="C_APPROVALS", message_ts="222.333"))
    timestamp = int(NOW.timestamp())

    evidence = verify_slack_request(
        raw,
        _headers(raw, timestamp=timestamp),
        signing_secret=SIGNING_SECRET,
        expected_workspace_id=WORKSPACE,
        now=NOW,
    )

    assert evidence.channel_id == "C_APPROVALS"
    assert evidence.message_ts == "222.333"


def test_a_payload_with_no_container_yields_no_coordinate_rather_than_a_guess():
    """Absent is absent -- never an empty string that might match a stored row.

    ``verify_click_coordinate`` refuses an unrecognised coordinate, so ``None``
    here fails closed. Substituting ``""`` would risk matching a malformed
    protected-message row.
    """
    raw = _encode(_slack_payload(digest="d" * 64, channel_id=None, message_ts=None))
    timestamp = int(NOW.timestamp())

    evidence = verify_slack_request(
        raw,
        _headers(raw, timestamp=timestamp),
        signing_secret=SIGNING_SECRET,
        expected_workspace_id=WORKSPACE,
        now=NOW,
    )

    assert evidence.channel_id is None
    assert evidence.message_ts is None
