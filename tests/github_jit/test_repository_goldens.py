"""Freezes today's repository values: a one-byte shift would stop every open approval button working."""

import hashlib
import json
from datetime import UTC, datetime, timedelta

from src.github_jit.models import ExecutionAuthorization, GrantIntent, VerifiedGitHubIdentity
from src.github_jit.signing import canonical_envelope_bytes, envelope_from_authorization
from src.handlers import github_jit
from src.handlers.modals import _DURATION_OPTIONS
from src.security import modal_metadata, slack_rendering
from src.security.evidence import intent_digest

AT = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
IDENTITY = VerifiedGitHubIdentity(actor_id="U1", github_user_id="42", github_login="octo", evidence_ref="saml:golden")
INTENT = GrantIntent(
    intent_id="gh_golden",
    identity=IDENTITY,
    actor_id="U1",
    organization_id="10000001",
    repository_id="123",
    role="write",
    requested_duration_hours=4,
    justification="golden",
    requested_at=AT,
)
CONTEXT = slack_rendering.RenderContext(repository_name="demo", approved_duration_hours=4, requires_human=True)


def sha(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def test_the_repository_digest_is_unchanged():
    assert intent_digest(INTENT) == "ab350093570eae1a1ca109f19485faf89ad232318d5ec3bea8f8006928fa8c47"


def test_the_repository_envelope_is_unchanged():
    authorization = ExecutionAuthorization(
        schema_version=1,
        audience="github-grant-worker",
        action="grant",
        request_id="gh_golden",
        organization_id="10000001",
        installation_id="1",
        repository_id="123",
        user_id="42",
        role="write",
        approved_duration_hours=4,
        policy_version="1",
        operation_generation=1,
        nonce="n_1",
        issued_at=AT,
        expires_at=AT + timedelta(seconds=300),
    )
    raw = canonical_envelope_bytes(envelope_from_authorization(authorization))
    assert hashlib.sha256(raw).hexdigest() == "d93f622609ea9e03d359f8cb5ae90a7e869dc8640078abada285ab6d4973645e"


def test_the_repository_slack_messages_are_unchanged():
    r = slack_rendering
    assert {
        "approval": sha(r.render_github_approval(INTENT, CONTEXT)),
        "receipt": sha(r.render_github_receipt(INTENT, CONTEXT, status="submitted_approval")),
        "granted": sha(r.render_github_status(INTENT, CONTEXT, status="granted", reason=None, actor_id="U2", until=AT)),
        "audit": sha(r.render_github_audit_notice(INTENT, CONTEXT)),
    } == {
        "approval": "e4b3847af2729f417b67dc52633808c480338bbdf26885fffad38bc07256425c",
        "receipt": "d7428f76d198dcc2786e8aacd8c44627b5927fbbb436985c7d6c6f031020c32c",
        "granted": "66921c1dcb423fa3c25db82fd298191a62b09e74c55bfef0529a0d9269fc7bc6",
        "audit": "61fc5f638840c9b3eb6a4e9a8ea246fde4d147a7fb4148e5ba732a629125ae91",
    }


def test_the_repository_form_and_its_metadata_are_unchanged():
    form = github_jit.build_details_blocks(identity=IDENTITY, duration_options=_DURATION_OPTIONS)
    assert sha(form) == "5214b12dc3a8a67e2ac1295efc1d00ffed1cc6d9af0fe8079ea7a71a46947d0b"
    minted = modal_metadata.mint_metadata(
        key=modal_metadata.derive_metadata_key("secret"),
        organization_id="10000001",
        shown_subject={"github_user_id": "42", "github_login": "octo"},
        actor_id="U1",
        view_id="V1",
        issued_at=1767323045,
    )
    assert minted["mac"] == "677acc54f7ceeb5d283bc596c8093e91550911501e5d8c7eca2795dc3453a52f"
    assert set(minted) == {"cloud_provider", "organization_id", "shown_subject", "issued_at", "mac"}
