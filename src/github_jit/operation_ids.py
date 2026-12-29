"""Deterministic operation identifiers, stdlib-only so any module can import
them without pulling in the revoke path (breaks the store/revoke cycle)."""

from __future__ import annotations


def revoke_operation_nonce(grant_id: str) -> str:
    """DETERMINISTIC, so a redelivery replays rather than starting a second
    cleanup. One grant is revoked once; the nonce marker is what makes that
    true across deliveries."""
    return f"revoke-{grant_id}"
