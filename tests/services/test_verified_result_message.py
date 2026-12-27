"""The approval DM says whether the grant was independently verified."""

from src.services.notifications import build_request_result_blocks


def _text(**kwargs):
    blocks = build_request_result_blocks(
        status="approved",
        account_name="Production",
        permission="AdminAccess",
        cloud_provider="aws",
        account_id="100012345678",
        **kwargs,
    )
    return blocks[1]["text"]["text"]


def test_verified_grant_says_so():
    assert "verified" in _text(verified=True).lower()


def test_unverified_grant_makes_no_verification_claim():
    """Absence of proof must not read as proof."""
    assert "verified" not in _text().lower()
    assert "verified" not in _text(verified=None).lower()


def test_denied_message_never_claims_verification():
    blocks = build_request_result_blocks(
        status="denied",
        account_name="Production",
        permission="AdminAccess",
        cloud_provider="aws",
        verified=True,
    )
    assert "verified" not in blocks[1]["text"]["text"].lower()


def test_verification_line_survives_alongside_expiry():
    text = _text(verified=True, expires_at="2026-07-13T20:01:00+00:00")
    assert "verified" in text.lower()
    assert "Expires" in text
