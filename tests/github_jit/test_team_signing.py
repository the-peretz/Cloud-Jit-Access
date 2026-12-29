"""The signed envelope for GitHub team requests.

Refusals on the verify side are presented as genuinely signed bytes, so they
cannot pass merely because the signature is bad.
"""

from __future__ import annotations

import base64
import dataclasses
import json
from datetime import timedelta

import pytest

from src.security.evidence import CanonicalizationError
from tests.github_jit import test_signing
from tests.github_jit.test_signing import ENVELOPE, NOW

# The repository envelope's KMS fixtures, so both envelopes share one key.
kms = test_signing.kms
signer = test_signing.signer

TEMPORARY_PAYLOAD = {
    "schema_version": 1,
    "audience": "github-team-grant-worker",
    "action": "add_team_member",
    "request_id": "gh_team_0001",
    "organization_id": "10000001",
    "installation_id": "90000014",
    "team_id": "1234567",
    "user_id": "7654321",
    "grant_mode": "temporary",
    "approved_duration_hours": 4,
    "policy_version": "8",
    "operation_generation": 1,
    "nonce": "n-0001",
    "issued_at": int(NOW.timestamp()),
    "expires_at": int((NOW + timedelta(seconds=120)).timestamp()),
}
PERMANENT_PAYLOAD = {k: v for k, v in TEMPORARY_PAYLOAD.items() if k != "approved_duration_hours"} | {
    "grant_mode": "permanent"
}
PAYLOADS = {"temporary": TEMPORARY_PAYLOAD, "permanent": PERMANENT_PAYLOAD}


def _authorization(mode="temporary", **overrides):
    from src.github_jit.team_signing import TeamExecutionAuthorization

    values = dict(PAYLOADS[mode], issued_at=NOW, expires_at=NOW + timedelta(seconds=120))
    values.setdefault("approved_duration_hours", None)
    values.update(overrides)
    return TeamExecutionAuthorization(**values)


def _signed(signer, payload):
    """Sign any payload, bypassing every sign-side check."""
    from src.github_jit.signing import _encode_token

    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return _encode_token(raw, signer[0].sign_bytes(raw))


def _verify(signer, token, *, now=NOW):
    from src.github_jit.team_signing import verify_team_authorization

    _, spy, key_id = signer
    return verify_team_authorization(token, kms_client=spy, key_id=key_id, now=now)


def _payload_of(token):
    return json.loads(base64.b64decode(json.loads(base64.b64decode(token))["payload"]))


def _rejection(signer, token, *, now=NOW):
    from src.github_jit.signing import AuthorizationRejected

    with pytest.raises(AuthorizationRejected) as raised:
        _verify(signer, token, now=now)
    return raised.value.reason


def test_the_names_of_the_audience_and_action():
    from src.github_jit import team_signing

    assert team_signing.TEAM_GRANT_AUDIENCE == "github-team-grant-worker"
    assert team_signing.ADD_TEAM_MEMBER_ACTION == "add_team_member"


@pytest.mark.parametrize("mode", ["temporary", "permanent"])
def test_round_trip(signer, mode):
    from src.github_jit.signing import SIGNING_ALGORITHM
    from src.github_jit.team_signing import sign_team_authorization

    signing, spy, key_id = signer
    authorization = _authorization(mode)

    token = sign_team_authorization(signing, authorization)

    assert _verify(signer, token) == authorization
    assert _payload_of(token) == PAYLOADS[mode]
    assert ("approved_duration_hours" in _payload_of(token)) == (mode == "temporary")
    for call in spy.sign_calls + spy.verify_calls:
        assert (call["KeyId"], call["SigningAlgorithm"], call["MessageType"]) == (key_id, SIGNING_ALGORITHM, "RAW")


def test_the_authorization_is_frozen():
    authorization = _authorization()
    with pytest.raises(dataclasses.FrozenInstanceError):
        authorization.team_id = "1"


def test_a_repository_envelope_is_refused_by_the_team_verifier(signer):
    token = signer[0].sign(dict(ENVELOPE))

    assert _rejection(signer, token) == "unknown_field"


@pytest.mark.parametrize("audience", ["github-grant-worker", "github-revoke-worker"])
@pytest.mark.parametrize("mode", ["temporary", "permanent"])
def test_a_team_envelope_is_refused_by_the_repository_verifier(signer, audience, mode):
    from src.github_jit.signing import AuthorizationRejected, AuthorizationVerifier
    from src.github_jit.team_signing import sign_team_authorization

    signing, spy, key_id = signer
    token = sign_team_authorization(signing, _authorization(mode))
    repository = AuthorizationVerifier(kms_client=spy, key_id=key_id, audience=audience)

    with pytest.raises(AuthorizationRejected) as raised:
        repository.verify(token, now=NOW)
    assert raised.value.reason == "unknown_field"


@pytest.mark.parametrize(
    ("mode", "field", "value"),
    [("temporary", "grant_mode", "permanent"), ("permanent", "grant_mode", "temporary")],
)
def test_a_changed_mode_does_not_verify(signer, mode, field, value):
    envelope = json.loads(base64.b64decode(_signed(signer, PAYLOADS[mode])))
    payload = json.loads(base64.b64decode(envelope["payload"]))
    payload[field] = value
    envelope["payload"] = base64.b64encode(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).decode()
    forged = base64.b64encode(json.dumps(envelope).encode()).decode()

    assert _rejection(signer, forged) == "invalid_signature"


@pytest.mark.parametrize(
    ("offset", "reason"),
    [(120, "authorization_expired"), (-1, "authorization_not_yet_valid")],
)
def test_expired_and_not_yet_valid(signer, offset, reason):
    token = _signed(signer, TEMPORARY_PAYLOAD)

    assert _rejection(signer, token, now=NOW + timedelta(seconds=offset)) == reason


@pytest.mark.parametrize(
    ("payload", "reason"),
    [
        (PERMANENT_PAYLOAD | {"approved_duration_hours": 4}, "malformed_envelope"),
        (PERMANENT_PAYLOAD | {"approved_duration_hours": None}, "invalid_type"),
        (PERMANENT_PAYLOAD | {"grant_mode": "temporary"}, "malformed_envelope"),
        (TEMPORARY_PAYLOAD | {"approved_duration_hours": None}, "invalid_type"),
        (TEMPORARY_PAYLOAD | {"approved_duration_hours": True}, "invalid_type"),
        (TEMPORARY_PAYLOAD | {"approved_duration_hours": "4"}, "invalid_type"),
        (TEMPORARY_PAYLOAD | {"approved_duration_hours": 0}, "malformed_envelope"),
        (TEMPORARY_PAYLOAD | {"approved_duration_hours": -1}, "malformed_envelope"),
        (TEMPORARY_PAYLOAD | {"operation_generation": True}, "invalid_type"),
        (TEMPORARY_PAYLOAD | {"operation_generation": -1}, "malformed_envelope"),
        (TEMPORARY_PAYLOAD | {"schema_version": True}, "invalid_type"),
        (TEMPORARY_PAYLOAD | {"grant_mode": "forever"}, "malformed_envelope"),
        (PERMANENT_PAYLOAD | {"grant_mode": "Permanent"}, "malformed_envelope"),
        (TEMPORARY_PAYLOAD | {"organization_id": "1"}, "malformed_envelope"),
        (TEMPORARY_PAYLOAD | {"team_id": ""}, "malformed_envelope"),
        (TEMPORARY_PAYLOAD | {"team_id": "007"}, "malformed_envelope"),
        (TEMPORARY_PAYLOAD | {"team_id": "12a"}, "malformed_envelope"),
        (TEMPORARY_PAYLOAD | {"team_id": 1234567}, "invalid_type"),
        (TEMPORARY_PAYLOAD | {"user_id": ""}, "malformed_envelope"),
        (TEMPORARY_PAYLOAD | {"expires_at": int(NOW.timestamp())}, "malformed_envelope"),
        (TEMPORARY_PAYLOAD | {"expires_at": 10**20}, "malformed_envelope"),
        (TEMPORARY_PAYLOAD | {"repository_id": "1"}, "unknown_field"),
        ({k: v for k, v in TEMPORARY_PAYLOAD.items() if k != "team_id"}, "missing_field"),
        (TEMPORARY_PAYLOAD | {"schema_version": 2}, "schema_mismatch"),
        (TEMPORARY_PAYLOAD | {"action": "grant"}, "unknown_action"),
        (TEMPORARY_PAYLOAD | {"audience": "github-grant-worker"}, "audience_mismatch"),
    ],
)
def test_a_genuinely_signed_bad_payload_is_refused(signer, payload, reason):
    assert _rejection(signer, _signed(signer, payload)) == reason


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        (json.dumps(TEMPORARY_PAYLOAD, indent=2).encode(), "not_canonical"),
        (json.dumps(TEMPORARY_PAYLOAD).encode()[:-1] + b', "team_id": "9"}', "duplicate_json_key"),
        (json.dumps(TEMPORARY_PAYLOAD | {"approved_duration_hours": float("nan")}).encode(), "json_constant"),
        (b"[]", "malformed_token"),
        (b"\xff", "malformed_token"),
    ],
)
def test_signed_bytes_that_are_not_the_canonical_object_are_refused(signer, raw, reason):
    from src.github_jit.signing import _encode_token

    token = _encode_token(raw, signer[0].sign_bytes(raw))

    assert _rejection(signer, token) == reason


def test_a_malformed_token_is_refused_without_reaching_kms(signer):
    for bad in ("", "not-base64!!", base64.b64encode(b"{}").decode()):
        assert _rejection(signer, bad) == "malformed_token"
    assert signer[1].verify_calls == []


@pytest.mark.parametrize(
    ("mode", "overrides"),
    [
        ("permanent", {"approved_duration_hours": 4}),
        ("temporary", {"approved_duration_hours": None}),
        ("temporary", {"approved_duration_hours": 0}),
        ("temporary", {"approved_duration_hours": True}),
        ("temporary", {"grant_mode": "forever"}),
        ("temporary", {"organization_id": "1"}),
        ("temporary", {"team_id": "007"}),
        ("temporary", {"nonce": ""}),
        ("temporary", {"operation_generation": True}),
        ("temporary", {"expires_at": NOW}),
        ("temporary", {"issued_at": NOW.replace(tzinfo=None)}),
    ],
)
def test_an_invalid_authorization_cannot_be_built(mode, overrides):
    with pytest.raises(ValueError, match="TeamExecutionAuthorization"):
        _authorization(mode, **overrides)


@pytest.mark.parametrize(
    ("mode", "field", "value"),
    [
        ("permanent", "approved_duration_hours", 4),
        ("temporary", "approved_duration_hours", None),
        ("temporary", "approved_duration_hours", True),
        ("temporary", "grant_mode", "forever"),
        ("temporary", "team_id", "007"),
    ],
)
def test_the_signer_never_signs_what_the_verifier_would_refuse(signer, mode, field, value):
    """The model is forced invalid, as if its construction checks were bypassed."""
    from src.github_jit.signing import AuthorizationRejected
    from src.github_jit.team_signing import sign_team_authorization

    authorization = _authorization(mode)
    object.__setattr__(authorization, field, value)

    with pytest.raises((AuthorizationRejected, CanonicalizationError)):
        sign_team_authorization(signer[0], authorization)
    assert signer[1].sign_calls == []


WRONGLY_ADDRESSED = [
    ("schema_version", 2, "schema_mismatch"),
    ("audience", "github-grant-worker", "audience_mismatch"),
    ("action", "grant", "unknown_action"),
]


@pytest.mark.parametrize(("field", "value", "reason"), WRONGLY_ADDRESSED)
def test_the_signer_refuses_a_wrong_version_audience_or_action(signer, field, value, reason):
    from src.github_jit.signing import AuthorizationRejected
    from src.github_jit.team_signing import sign_team_authorization

    with pytest.raises(AuthorizationRejected) as raised:
        sign_team_authorization(signer[0], _authorization(**{field: value}))

    assert raised.value.reason == reason
    assert signer[1].sign_calls == []


@pytest.mark.parametrize(("field", "value", "reason"), WRONGLY_ADDRESSED)
def test_the_verifier_refuses_them_when_signed_directly(signer, field, value, reason):
    assert _rejection(signer, _signed(signer, TEMPORARY_PAYLOAD | {field: value})) == reason


def test_the_accepted_schema_version_is_public():
    from src.github_jit.team_signing import TEAM_ENVELOPE_SCHEMA_VERSION

    assert TEAM_ENVELOPE_SCHEMA_VERSION == 1


# ---------------------------------------------------------------------------
# Parity: the same kind of bad token, the same refusal from both verifiers
# ---------------------------------------------------------------------------


def _wrap(payload_bytes, signature):
    envelope = {"payload": base64.b64encode(payload_bytes).decode()}
    if signature is not None:
        envelope["signature"] = base64.b64encode(signature).decode()
    return base64.b64encode(json.dumps(envelope).encode()).decode()


def _compact(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def _signed_bytes(signer, raw):
    return _wrap(raw, signer[0].sign_bytes(raw))


# Each case: how to make the token from a valid payload, the clock offset from
# NOW in seconds, and the reason both verifiers must give.
PARITY_CASES = {
    "empty_token": (lambda s, p: "", 0, "malformed_token"),
    "not_base64": (lambda s, p: "not-base64!!", 0, "malformed_token"),
    "no_signature": (lambda s, p: _wrap(_compact(p), None), 0, "malformed_token"),
    "tampered_payload": (
        lambda s, p: _wrap(_compact(p | {"nonce": "n-forged"}), s[0].sign_bytes(_compact(p))),
        0,
        "invalid_signature",
    ),
    "non_canonical": (lambda s, p: _signed_bytes(s, json.dumps(p, indent=2).encode()), 0, "not_canonical"),
    "duplicate_key": (
        lambda s, p: _signed_bytes(s, _compact(p)[:-1] + b',"nonce":"n-2"}'),
        0,
        "duplicate_json_key",
    ),
    "non_object": (lambda s, p: _signed_bytes(s, b"[]"), 0, "malformed_token"),
    "non_utf8": (lambda s, p: _signed_bytes(s, b"\xff"), 0, "malformed_token"),
    "unknown_key": (lambda s, p: _signed_bytes(s, _compact(p | {"extra": "x"})), 0, "unknown_field"),
    "missing_key": (
        lambda s, p: _signed_bytes(s, _compact({k: v for k, v in p.items() if k != "nonce"})),
        0,
        "missing_field",
    ),
    "bool_for_int": (
        lambda s, p: _signed_bytes(s, _compact(p | {"operation_generation": True})),
        0,
        "invalid_type",
    ),
    "expired_at_expires_at": (lambda s, p: _signed_bytes(s, _compact(p)), 120, "authorization_expired"),
    "not_yet_valid": (lambda s, p: _signed_bytes(s, _compact(p)), -1, "authorization_not_yet_valid"),
    "schema_mismatch": (lambda s, p: _signed_bytes(s, _compact(p | {"schema_version": 2})), 0, "schema_mismatch"),
    "unknown_action": (lambda s, p: _signed_bytes(s, _compact(p | {"action": "other"})), 0, "unknown_action"),
    "audience_mismatch": (lambda s, p: _signed_bytes(s, _compact(p | {"audience": "other"})), 0, "audience_mismatch"),
    "kms_raises": (lambda s, p: _signed_bytes(s, _compact(p)), 0, "invalid_signature"),
}


class _RaisingKms:
    def verify(self, **kwargs):
        raise RuntimeError("KMSInvalidSignatureException")


@pytest.mark.parametrize("case", list(PARITY_CASES))
def test_both_verifiers_refuse_the_same_bad_token_for_the_same_reason(signer, case):
    from src.github_jit.signing import AuthorizationRejected, AuthorizationVerifier
    from src.github_jit.team_signing import verify_team_authorization

    make, offset, expected = PARITY_CASES[case]
    _, spy, key_id = signer
    kms_client = _RaisingKms() if case == "kms_raises" else spy
    now = NOW + timedelta(seconds=offset)
    repository = AuthorizationVerifier(kms_client=kms_client, key_id=key_id)

    with pytest.raises(AuthorizationRejected) as from_repository:
        repository.verify(make(signer, ENVELOPE), now=now)
    with pytest.raises(AuthorizationRejected) as from_team:
        verify_team_authorization(make(signer, TEMPORARY_PAYLOAD), kms_client=kms_client, key_id=key_id, now=now)

    assert from_team.value.reason == from_repository.value.reason == expected
