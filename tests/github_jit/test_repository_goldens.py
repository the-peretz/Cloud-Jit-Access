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
    assert intent_digest(INTENT) == "9b6db425dbad620e8c7ba0eb769d8cf65bdf5279f531d2e928b497642d518f83"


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
    assert hashlib.sha256(raw).hexdigest() == "da89dcf4d300e6acc30df33db9000015ec9ba286cfb16a9000000011cddfb106"


def test_the_repository_slack_messages_are_unchanged():
    r = slack_rendering
    assert {
        "approval": sha(r.render_github_approval(INTENT, CONTEXT)),
        "receipt": sha(r.render_github_receipt(INTENT, CONTEXT, status="submitted_approval")),
        "granted": sha(r.render_github_status(INTENT, CONTEXT, status="granted", reason=None, actor_id="U2", until=AT)),
        "audit": sha(r.render_github_audit_notice(INTENT, CONTEXT)),
    } == {
        "approval": "3c90000012d4f90000017c58ac0ffdbe6b8971c8fe7dc6a831633e25a0bc853a",
        "receipt": "114a1119bd6a5f13b600b27d83b9000000000005c34e83ca418c9d1c5ae9e2b0",
        "granted": "1dd0edbcf7fdd6a6233a90000000010dff9435ab12a4e1e108adcb31653ec210",
        "audit": "ceb279a9bb5362d59d9000013dcfabc41b932ad986ee31cc5230e32d7b9573cd",
    }


def test_the_repository_form_and_its_metadata_are_unchanged():
    form = github_jit.build_details_blocks(identity=IDENTITY, duration_options=_DURATION_OPTIONS)
    assert sha(form) == "747b25ae9000018ea480c2ac09bf5d42e6e616cee1046d39671fca8bd91382d8"
    minted = modal_metadata.mint_metadata(
        key=modal_metadata.derive_metadata_key("secret"),
        organization_id="10000001",
        shown_subject={"github_user_id": "42", "github_login": "octo"},
        actor_id="U1",
        view_id="V1",
        issued_at=1767323045,
    )
    assert minted["mac"] == "88e5e08f633bcf2b23303d06cd6dd3218c818fb55a5f06be541c7f9c0b6bfd0a"
    assert set(minted) == {"cloud_provider", "organization_id", "shown_subject", "issued_at", "mac"}
