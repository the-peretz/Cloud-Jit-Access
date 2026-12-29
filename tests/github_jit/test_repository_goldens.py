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
        "approval": "8fa6767c7c1e7f1be8ef37ca52f42ddddf6fb8466095b77587d171d31f2ebdd5",
        "receipt": "fe84255c6cf27cc7fe428faa7d4b41e98d9dd694db2507fc75a7c1989b1aa273",
        "granted": "66921c1dcb423fa3c25db82fd298191a62b09e74c55bfef0529a0d9269fc7bc6",
        "audit": "139f33937e7783232e5653382af3473c09a283cadca3fdc1cea5d4dce1f91f2a",
    }


def test_the_repository_form_and_its_metadata_are_unchanged():
    form = github_jit.build_details_blocks(identity=IDENTITY, duration_options=_DURATION_OPTIONS)
    assert sha(form) == "747b25ae9220312ea480c2ac09bf5d42e6e616cee1046d39671fca8bd91382d8"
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
