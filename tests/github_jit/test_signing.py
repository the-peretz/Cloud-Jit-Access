"""The KMS-signed execution authorization: minting, verification, and every
refusal that stands between a forged envelope and a GitHub write.

WHY THIS FILE'S TESTS ARE WORTH ANYTHING, given that they run under moto.

Moto's KMS is NOT a stub for asymmetric SIGN_VERIFY: it drives real
``cryptography`` RSA primitives. Probed before a line of this file was
written -- a one-byte message change, a different key id, and a different
signing algorithm each return ``SignatureValid: False``, and an algorithm off
the key's spec raises ``ValidationException`` at ``sign``. So the
field-alteration and key/algorithm-substitution tests below fail for a real
cryptographic reason rather than because a mock said so.

What moto CANNOT see, and what is therefore tested a different way:

* **IAM.** Under ``mock_aws`` every principal may sign. "Only the authority
  holds ``kms:Sign``" is proved in ``tests/terraform/test_github_jit.py`` by
  set-equality over the HCL, never here.
* **That the verifier ignores a caller-supplied key id or algorithm.** A
  crypto oracle cannot show this, because a verifier that honoured an
  attacker's ``alg`` would still produce a valid signature -- under the
  attacker's chosen algorithm. That is the JWT ``alg`` confusion, and it is
  proved here as a CODE PROPERTY, in two places that meet in the middle:

  - On the SIGN path the schema has no key or algorithm field, so the
    authority cannot mint an envelope carrying one: ``unknown_field``.
  - On the VERIFY path the signature is checked FIRST, against the PINNED
    key and algorithm, before the payload is parsed at all. So an envelope
    carrying ``key_id``/``alg`` never reaches the canonicalizer -- it dies
    at ``invalid_signature``, because nobody but the authority can hold a
    valid signature over off-schema bytes. Every ``verify`` call is spied to
    confirm the PINNED constants are what reach KMS.
"""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws

NOW = datetime(2026, 9, 6, 12, 0, tzinfo=UTC)

ENVELOPE = {
    "schema_version": 1,
    "audience": "github-grant-worker",
    "action": "grant",
    "request_id": "gh_sign_0001",
    "organization_id": "O_kgDOAcmeSec",
    "installation_id": "82000002",
    "repository_id": "R_kgDOAbCdEf",
    "user_id": "MDQ6VXNlcjE=",
    "role": "write",
    "approved_duration_hours": 4,
    "policy_version": "8",
    "operation_generation": 1,
    "nonce": "n-0001",
    "issued_at": int(NOW.timestamp()),
    "expires_at": int((NOW + timedelta(seconds=120)).timestamp()),
}


class _SpyKms:
    """Wraps a real (moto) KMS client and records what it was asked to do.

    Wrapping rather than faking: the cryptography stays real, so a test that
    tampers with a byte still fails for a cryptographic reason, while the
    ``KeyId``/``SigningAlgorithm`` a caller actually passed remain
    inspectable. A fake would make the pinning assertions circular.
    """

    def __init__(self, inner):
        self._inner = inner
        self.sign_calls: list[dict] = []
        self.verify_calls: list[dict] = []

    def sign(self, **kwargs):
        self.sign_calls.append(kwargs)
        return self._inner.sign(**kwargs)

    def verify(self, **kwargs):
        self.verify_calls.append(kwargs)
        return self._inner.verify(**kwargs)


@pytest.fixture
def kms():
    with mock_aws():
        client = boto3.client("kms", region_name="us-east-1")
        yield client


@pytest.fixture
def signer(kms):
    from src.github_jit.signing import SIGNING_ALGORITHM, AuthorizationSigner

    key_id = kms.create_key(KeyUsage="SIGN_VERIFY", KeySpec="RSA_4096")["KeyMetadata"]["KeyId"]
    assert SIGNING_ALGORITHM.startswith("RSASSA"), "the pinned algorithm must match the key spec created here"
    spy = _SpyKms(kms)
    return AuthorizationSigner(kms_client=spy, key_id=key_id), spy, key_id


@pytest.fixture
def verifier(signer):
    from src.github_jit.signing import AuthorizationVerifier

    _, spy, key_id = signer
    return AuthorizationVerifier(kms_client=spy, key_id=key_id)


def _mint(signer, **overrides):
    signing, _, _ = signer
    return signing.sign(dict(ENVELOPE, **overrides))


# ---------------------------------------------------------------------------
# The happy path exists so the refusals below cannot pass vacuously
# ---------------------------------------------------------------------------


def test_a_freshly_minted_authorization_verifies_and_round_trips(signer, verifier):
    token = _mint(signer)

    authorization = verifier.verify(token, now=NOW)

    assert authorization.request_id == "gh_sign_0001"
    assert authorization.role == "write"
    assert authorization.approved_duration_hours == 4
    assert authorization.operation_generation == 1
    assert authorization.nonce == "n-0001"
    assert authorization.issued_at == NOW
    assert authorization.expires_at == NOW + timedelta(seconds=120)


def test_signing_and_verification_both_pin_the_key_and_the_algorithm(signer, verifier):
    """THE ``alg`` CONFUSION, as a code property.

    No crypto oracle can prove this: a verifier honouring an attacker's
    algorithm produces a valid signature under THAT algorithm. The only proof
    is that the pinned constants are what reach KMS on every call.
    """
    from src.github_jit.signing import SIGNING_ALGORITHM

    _, spy, key_id = signer
    token = _mint(signer)
    verifier.verify(token, now=NOW)

    assert spy.sign_calls and spy.verify_calls
    for call in spy.sign_calls + spy.verify_calls:
        assert call["KeyId"] == key_id
        assert call["SigningAlgorithm"] == SIGNING_ALGORITHM
        assert call["MessageType"] == "RAW"


# ---------------------------------------------------------------------------
# Key and algorithm substitution
# ---------------------------------------------------------------------------


def test_an_envelope_signed_by_a_different_key_is_refused(signer, verifier, kms):
    """A second KMS key an attacker controls must not mint usable authority."""
    from src.github_jit.signing import SIGNING_ALGORITHM, AuthorizationRejected, AuthorizationSigner

    attacker_key = kms.create_key(KeyUsage="SIGN_VERIFY", KeySpec="RSA_4096")["KeyMetadata"]["KeyId"]
    attacker = AuthorizationSigner(kms_client=kms, key_id=attacker_key)
    assert SIGNING_ALGORITHM  # the attacker uses the SAME algorithm; only the key differs
    token = attacker.sign(dict(ENVELOPE))

    with pytest.raises(AuthorizationRejected) as raised:
        verifier.verify(token, now=NOW)
    assert raised.value.reason == "invalid_signature"


def test_an_envelope_signed_under_a_different_algorithm_is_refused(signer, verifier, kms):
    """Same key, different algorithm. The verifier must not adapt to it."""
    from src.github_jit.signing import SIGNING_ALGORITHM, AuthorizationRejected, canonical_envelope_bytes

    _, _, key_id = signer
    other = "RSASSA_PKCS1_V1_5_SHA_256" if SIGNING_ALGORITHM != "RSASSA_PKCS1_V1_5_SHA_256" else "RSASSA_PSS_SHA_256"
    payload = canonical_envelope_bytes(dict(ENVELOPE))
    signature = kms.sign(KeyId=key_id, Message=payload, MessageType="RAW", SigningAlgorithm=other)["Signature"]
    token = base64.b64encode(
        json.dumps(
            {
                "payload": base64.b64encode(payload).decode(),
                "signature": base64.b64encode(signature).decode(),
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).decode()

    with pytest.raises(AuthorizationRejected) as raised:
        verifier.verify(token, now=NOW)
    assert raised.value.reason == "invalid_signature"


def test_a_key_id_or_algorithm_carried_IN_the_envelope_is_refused_before_verification(signer, verifier):
    """THE CLASSIC JWT HOLE, stated in the envelope's own vocabulary.

    An attacker who controls the bytes will try naming the key and algorithm
    inside them. Two separate refusals meet here and neither alone is enough:

    * The AUTHORITY cannot mint such an envelope -- the schema has no such
      fields, so ``sign`` dies as ``unknown_field``.
    * The VERIFIER never reads them, because the signature is checked FIRST
      against the pinned key. The hostile envelope below therefore dies at
      ``invalid_signature``, NOT at ``unknown_field``: an attacker cannot
      hold a valid signature over off-schema bytes in the first place.

    So the assertion that matters is not "zero verify calls" but that exactly
    ONE verify call was made and its ``KeyId``/``SigningAlgorithm`` are OURS.
    A verifier that read the payload's key first and validated afterwards
    would have already chosen the attacker's key, and the call arguments
    would show it.
    """
    from src.github_jit.signing import SIGNING_ALGORITHM, AuthorizationRejected, CanonicalizationError

    signing, spy, _ = signer
    with pytest.raises((AuthorizationRejected, CanonicalizationError)):
        signing.sign(dict(ENVELOPE, key_id="attacker-key", alg="none"))

    before = len(spy.verify_calls)
    hostile = base64.b64encode(
        json.dumps(
            {
                "payload": base64.b64encode(
                    json.dumps(dict(ENVELOPE, key_id="attacker-key", alg="none"), sort_keys=True).encode()
                ).decode(),
                "signature": base64.b64encode(b"x" * 256).decode(),
            }
        ).encode()
    ).decode()
    with pytest.raises(AuthorizationRejected):
        verifier.verify(hostile, now=NOW)
    assert len(spy.verify_calls) == before + 1, (
        "the signature must be checked exactly once, against the PINNED key -- "
        "never after reading a caller-supplied one"
    )
    assert spy.verify_calls[-1]["KeyId"] == verifier.key_id
    assert spy.verify_calls[-1]["SigningAlgorithm"] == SIGNING_ALGORITHM


def test_a_genuinely_signed_authorization_for_the_OTHER_worker_is_refused(signer, kms):
    """AUDIENCE SUBSTITUTION, which no signature check can catch.

    This envelope is not forged: the authority really did mint it, under the
    real key, and its signature verifies perfectly. It is simply addressed to
    the revoke worker. The grant worker must still refuse it -- otherwise a
    revoke authorization (which the authority issues far more freely, on
    every expiry) is redeemable as a grant.

    The tamper parametrization cannot cover this: it breaks the signature, so
    it would pass even if the audience were never compared.
    """
    from src.github_jit.signing import (
        GRANT_AUDIENCE,
        REVOKE_AUDIENCE,
        AuthorizationRejected,
        AuthorizationVerifier,
    )

    signing, spy, key_id = signer
    revoke_token = signing.sign(dict(ENVELOPE, audience=REVOKE_AUDIENCE, action="revoke"))

    # The worker it IS addressed to accepts it -- so the refusal below is
    # about the audience, not about the envelope being broken.
    revoke_worker = AuthorizationVerifier(kms_client=spy, key_id=key_id, audience=REVOKE_AUDIENCE)
    assert revoke_worker.verify(revoke_token, now=NOW).action == "revoke"

    grant_worker = AuthorizationVerifier(kms_client=spy, key_id=key_id, audience=GRANT_AUDIENCE)
    with pytest.raises(AuthorizationRejected) as raised:
        grant_worker.verify(revoke_token, now=NOW)
    assert raised.value.reason == "audience_mismatch"


def test_an_unrecognised_schema_version_is_refused(signer, verifier):
    """A validly signed envelope from a future schema. Its fields may mean
    something else entirely; tolerating it is how a v2 field gets read under
    v1 semantics."""
    from src.github_jit.signing import AuthorizationRejected

    token = _mint(signer, schema_version=2)

    with pytest.raises(AuthorizationRejected) as raised:
        verifier.verify(token, now=NOW)
    assert raised.value.reason == "schema_mismatch"


# ---------------------------------------------------------------------------
# Every grant-bound field, altered
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("field", "tampered"),
    [
        ("schema_version", 2),
        ("audience", "github-revoke-worker"),
        ("action", "revoke"),
        ("request_id", "gh_someone_elses"),
        ("organization_id", "O_kgDOAttacker"),
        ("installation_id", "99999999"),
        ("repository_id", "R_kgDOSecretRepo"),
        ("user_id", "MDQ6VXNlcjk5OQ=="),
        ("role", "admin"),
        ("approved_duration_hours", 720),
        ("policy_version", "1"),
        ("operation_generation", 99),
        ("nonce", "n-forged"),
        ("issued_at", int((NOW - timedelta(hours=1)).timestamp())),
        ("expires_at", int((NOW + timedelta(days=30)).timestamp())),
    ],
)
def test_altering_any_grant_bound_field_breaks_the_signature(signer, verifier, field, tampered):
    """EVERY field is bound, and the parametrization is exhaustive over the
    envelope. A field the signature did not cover could be edited in flight --
    ``role: admin`` and a thirty-day ``expires_at`` are the two that matter
    most, and they are only safe because the whole payload is signed.
    """
    from src.github_jit.signing import AuthorizationRejected, canonical_envelope_bytes

    token = _mint(signer)
    envelope = json.loads(base64.b64decode(token))
    payload = json.loads(base64.b64decode(envelope["payload"]))
    assert payload[field] != tampered, f"the {field} mutation must actually change the value"
    payload[field] = tampered
    envelope["payload"] = base64.b64encode(canonical_envelope_bytes(payload)).decode()
    forged = base64.b64encode(json.dumps(envelope).encode()).decode()

    with pytest.raises(AuthorizationRejected) as raised:
        verifier.verify(forged, now=NOW)
    assert raised.value.reason == "invalid_signature"


def test_the_tamper_parametrization_covers_every_envelope_field():
    """The guard on the guard: a field added to the envelope without a tamper
    case would be signed but never PROVEN signed.

    Compares the PARAMETRIZE LIST itself, read off the test function -- not
    just the fixture dict. A field can be present in ``ENVELOPE`` and still
    have no tamper case, which is precisely the gap this closes.
    """
    import dataclasses

    from src.github_jit.models import ExecutionAuthorization
    from src.github_jit.signing import ENVELOPE_SCHEMA

    model_fields = {f.name for f in dataclasses.fields(ExecutionAuthorization)}
    assert set(ENVELOPE_SCHEMA) == model_fields
    assert set(ENVELOPE) == model_fields

    marks = test_altering_any_grant_bound_field_breaks_the_signature.pytestmark
    parametrized = next(m for m in marks if m.name == "parametrize")
    tampered = {case[0] for case in parametrized.args[1]}
    assert tampered == model_fields, (
        f"every envelope field needs a tamper case; missing: {sorted(model_fields - tampered)}"
    )


# ---------------------------------------------------------------------------
# Canonicalization -- Task 5's helpers, reused rather than reimplemented
# ---------------------------------------------------------------------------


def test_an_unknown_field_is_refused(signer):
    from src.security.evidence import CanonicalizationError

    signing, _, _ = signer
    with pytest.raises(CanonicalizationError) as raised:
        signing.sign(dict(ENVELOPE, extra="smuggled"))
    assert raised.value.reason == "unknown_field"


def test_a_missing_field_is_refused(signer):
    from src.security.evidence import CanonicalizationError

    signing, _, _ = signer
    payload = dict(ENVELOPE)
    del payload["role"]
    with pytest.raises(CanonicalizationError) as raised:
        signing.sign(payload)
    assert raised.value.reason == "missing_field"


def test_a_boolean_masquerading_as_an_integer_is_refused(signer):
    """``True`` is an ``int`` in Python and would canonicalize as ``1`` --
    an ``operation_generation`` of ``True`` must not become generation 1."""
    from src.security.evidence import CanonicalizationError

    signing, _, _ = signer
    with pytest.raises(CanonicalizationError) as raised:
        signing.sign(dict(ENVELOPE, operation_generation=True))
    assert raised.value.reason == "invalid_type"


def test_a_float_where_an_integer_is_declared_is_refused(signer):
    from src.security.evidence import CanonicalizationError

    signing, _, _ = signer
    with pytest.raises(CanonicalizationError) as raised:
        signing.sign(dict(ENVELOPE, approved_duration_hours=4.0))
    assert raised.value.reason == "invalid_type"


def test_a_duplicate_json_key_in_a_presented_envelope_is_refused(signer, verifier):
    """THE ATTACK THIS EXISTS FOR. JSON does not say which duplicate wins:
    Python keeps the LAST, other parsers the FIRST. A payload meaning
    ``role: read`` to one reader and ``role: admin`` to another is exactly the
    ambiguity a signed document must not tolerate.
    """
    from src.github_jit.signing import AuthorizationRejected

    signing, _, _ = signer
    raw = json.dumps(ENVELOPE, sort_keys=True, separators=(",", ":"))
    duplicated = raw[:-1] + ',"role":"admin"}'
    assert duplicated.count('"role"') == 2
    signature = signing.sign_bytes(duplicated.encode())
    token = base64.b64encode(
        json.dumps(
            {
                "payload": base64.b64encode(duplicated.encode()).decode(),
                "signature": base64.b64encode(signature).decode(),
            }
        ).encode()
    ).decode()

    with pytest.raises(AuthorizationRejected) as raised:
        verifier.verify(token, now=NOW)
    assert raised.value.reason in {"duplicate_json_key", "not_canonical"}


def test_nan_in_a_presented_envelope_is_refused(signer, verifier):
    from src.github_jit.signing import AuthorizationRejected

    signing, _, _ = signer
    raw = json.dumps(dict(ENVELOPE, approved_duration_hours=float("nan")), sort_keys=True, separators=(",", ":"))
    assert "NaN" in raw
    signature = signing.sign_bytes(raw.encode())
    token = base64.b64encode(
        json.dumps(
            {
                "payload": base64.b64encode(raw.encode()).decode(),
                "signature": base64.b64encode(signature).decode(),
            }
        ).encode()
    ).decode()

    with pytest.raises(AuthorizationRejected) as raised:
        verifier.verify(token, now=NOW)
    assert raised.value.reason in {"json_constant", "not_canonical"}


def test_a_validly_signed_but_NON_CANONICAL_payload_is_refused(signer, verifier):
    """A signature over equivalent-but-differently-encoded bytes.

    Whitespace and key order do not change what the JSON MEANS, so a verifier
    that parsed and then trusted would accept this. It must not: two byte
    strings that verify against the same key are two distinct authorizations,
    and dedupe/audit downstream key on bytes. Re-canonicalizing and requiring
    byte-equality is what closes it.
    """
    from src.github_jit.signing import AuthorizationRejected

    signing, _, _ = signer
    loose = json.dumps(ENVELOPE, indent=2).encode()
    signature = signing.sign_bytes(loose)
    token = base64.b64encode(
        json.dumps(
            {
                "payload": base64.b64encode(loose).decode(),
                "signature": base64.b64encode(signature).decode(),
            }
        ).encode()
    ).decode()

    with pytest.raises(AuthorizationRejected) as raised:
        verifier.verify(token, now=NOW)
    assert raised.value.reason == "not_canonical"


# ---------------------------------------------------------------------------
# Lifetime
# ---------------------------------------------------------------------------


def test_an_expired_envelope_is_refused_even_though_its_signature_is_perfect(signer, verifier):
    """The signature proves the envelope was MINTED. It says nothing about
    whether the 120-second execution window has passed."""
    from src.github_jit.signing import AuthorizationRejected

    token = _mint(signer)
    verifier.verify(token, now=NOW)  # valid a moment ago

    with pytest.raises(AuthorizationRejected) as raised:
        verifier.verify(token, now=NOW + timedelta(seconds=121))
    assert raised.value.reason == "authorization_expired"


def test_an_envelope_from_the_future_is_refused(signer, verifier):
    from src.github_jit.signing import AuthorizationRejected

    token = _mint(
        signer,
        issued_at=int((NOW + timedelta(minutes=10)).timestamp()),
        expires_at=int((NOW + timedelta(minutes=12)).timestamp()),
    )

    with pytest.raises(AuthorizationRejected) as raised:
        verifier.verify(token, now=NOW)
    assert raised.value.reason == "authorization_not_yet_valid"


def test_a_malformed_token_is_refused_without_reaching_kms(signer, verifier):
    from src.github_jit.signing import AuthorizationRejected

    _, spy, _ = signer
    before = len(spy.verify_calls)
    for bad in ("", "not-base64!!", base64.b64encode(b"{}").decode()):
        with pytest.raises(AuthorizationRejected):
            verifier.verify(bad, now=NOW)
    assert len(spy.verify_calls) == before
