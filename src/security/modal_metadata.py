"""Boundary-issued MAC over the GitHub JIT details modal's private_metadata.

Standard library only and environment-free: the caller derives and passes the key.
The MAC binds the shown subject and organization to the Slack actor and the view,
so a blob copied to another user or another modal fails verification.
"""

import hashlib
import hmac
import json
from collections.abc import Mapping
from dataclasses import dataclass

MODAL_METADATA_KEY_LABEL = b"cloud-access/github-modal-metadata/v1"
MODAL_METADATA_VERSION = 1
MODAL_METADATA_TTL_SECONDS = 3600
MODAL_METADATA_FUTURE_SKEW_SECONDS = 60
#: The only kind that is written into the metadata. A repository form carries no
#: ``target_kind`` at all, so its MAC is the one earlier releases minted.
_TEAM_KIND = "team"


class MetadataRejected(Exception):
    """reason is one of "missing", "bad_mac", "expired"."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class VerifiedMetadata:
    organization_id: str
    shown_subject: dict
    issued_at: int
    target_kind: str = "repository"


def derive_metadata_key(signing_secret: str) -> bytes:
    return hmac.new(signing_secret.encode(), MODAL_METADATA_KEY_LABEL, hashlib.sha256).digest()


def _mac(
    key: bytes,
    *,
    organization_id: str,
    shown_subject: Mapping,
    actor_id: str,
    view_id: str,
    issued_at: int,
    target_kind: str | None,
) -> str:
    # Subject values are serialised as given: their JSON types are part of the MAC.
    signed = {
        "v": MODAL_METADATA_VERSION,
        "org": organization_id,
        "subject": dict(shown_subject),
        "actor": actor_id,
        "view": view_id,
        "iat": issued_at,
    }
    if target_kind == _TEAM_KIND:
        signed["target_kind"] = _TEAM_KIND
    payload = json.dumps(signed, sort_keys=True, separators=(",", ":"))
    return hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()


def mint_metadata(
    *,
    key: bytes,
    organization_id: str,
    shown_subject: Mapping[str, str],
    actor_id: str,
    view_id: str,
    issued_at: int,
    target_kind: str | None = None,
) -> dict:
    subject = dict(shown_subject)
    kind = {"target_kind": _TEAM_KIND} if target_kind == _TEAM_KIND else {}
    return {
        **kind,
        "cloud_provider": "github",
        "organization_id": organization_id,
        "shown_subject": subject,
        "issued_at": issued_at,
        "mac": _mac(
            key,
            organization_id=organization_id,
            shown_subject=subject,
            actor_id=actor_id,
            view_id=view_id,
            issued_at=issued_at,
            target_kind=target_kind,
        ),
    }


def verify_metadata(
    metadata: Mapping | None,
    *,
    key: bytes,
    actor_id: str,
    view_id: str,
    now_epoch: int,
) -> VerifiedMetadata:
    if not isinstance(metadata, Mapping):
        raise MetadataRejected("missing")
    mac = metadata.get("mac")
    issued_at = metadata.get("issued_at")
    subject = metadata.get("shown_subject")
    organization_id = metadata.get("organization_id")
    # bool is an int subclass; a JSON true must not pass as an epoch.
    if (
        not isinstance(mac, str)
        or not isinstance(issued_at, int)
        or isinstance(issued_at, bool)
        or not isinstance(subject, dict)
        or "github_user_id" not in subject
        or "github_login" not in subject
        or not isinstance(organization_id, str)
        or ("target_kind" in metadata and metadata["target_kind"] != _TEAM_KIND)
    ):
        raise MetadataRejected("missing")

    expected = _mac(
        key,
        organization_id=organization_id,
        shown_subject=subject,
        actor_id=actor_id,
        view_id=view_id,
        issued_at=issued_at,
        target_kind=metadata.get("target_kind"),
    )
    # Bytes, not str: compare_digest raises TypeError on non-ASCII str input.
    if not hmac.compare_digest(expected.encode(), mac.encode("utf-8", errors="replace")):
        raise MetadataRejected("bad_mac")

    if now_epoch - issued_at > MODAL_METADATA_TTL_SECONDS or issued_at - now_epoch > MODAL_METADATA_FUTURE_SKEW_SECONDS:
        raise MetadataRejected("expired")

    return VerifiedMetadata(
        organization_id=organization_id,
        shown_subject=dict(subject),
        issued_at=issued_at,
        target_kind=metadata.get("target_kind", "repository"),
    )
