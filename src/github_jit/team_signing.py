"""The KMS-signed authorization to add one person to one GitHub team.

It is signed with the same pinned key and algorithm as the repository envelope
and verified in the same order (see ``signing.py``), under its own schemas, so
neither verifier accepts the other's bytes. A permanent grant carries no
duration key at all.
"""

from __future__ import annotations

import dataclasses
from datetime import UTC, datetime
from typing import Any

from src.github_jit.signing import (
    SIGNING_ALGORITHM,
    AuthorizationRejected,
    AuthorizationSigner,
    _decode_token,
    _encode_token,
)
from src.github_jit.team_models import PERMANENT, TEMPORARY, is_team_id
from src.github_jit.team_policy import TEAM_ORGANIZATION_ID
from src.security.evidence import CanonicalizationError, canonical_bytes, loads_strict_json

TEAM_GRANT_AUDIENCE = "github-team-grant-worker"
ADD_TEAM_MEMBER_ACTION = "add_team_member"
TEAM_ENVELOPE_SCHEMA_VERSION = 1

_DURATION = "approved_duration_hours"

_PERMANENT_SCHEMA: dict[str, type] = {
    "schema_version": int,
    "audience": str,
    "action": str,
    "request_id": str,
    "organization_id": str,
    "installation_id": str,
    "team_id": str,
    "user_id": str,
    "grant_mode": str,
    "policy_version": str,
    "operation_generation": int,
    "nonce": str,
    # Epoch seconds, so one instant has exactly one encoding.
    "issued_at": int,
    "expires_at": int,
}
_TEMPORARY_SCHEMA: dict[str, type] = {**_PERMANENT_SCHEMA, _DURATION: int}


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclasses.dataclass(frozen=True)
class TeamExecutionAuthorization:
    """One authorized team addition. ``issued_at``/``expires_at`` bound how long
    the envelope may be redeemed, not how long the membership lasts.
    """

    schema_version: int
    audience: str
    action: str
    request_id: str
    organization_id: str
    installation_id: str
    team_id: str
    user_id: str
    grant_mode: str
    approved_duration_hours: int | None
    policy_version: str
    operation_generation: int
    nonce: str
    issued_at: datetime
    expires_at: datetime

    def __post_init__(self) -> None:
        for name in ("audience", "action", "request_id", "installation_id", "user_id", "policy_version", "nonce"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value:
                raise ValueError(f"TeamExecutionAuthorization.{name} must be a non-empty string")
        if not _is_int(self.schema_version):
            raise ValueError("TeamExecutionAuthorization.schema_version must be an int")
        if self.organization_id != TEAM_ORGANIZATION_ID:
            raise ValueError("TeamExecutionAuthorization.organization_id does not allow team requests")
        if not is_team_id(self.team_id):
            raise ValueError("TeamExecutionAuthorization.team_id must be a positive number")
        hours = self.approved_duration_hours
        if self.grant_mode == PERMANENT:
            if hours is not None:
                raise ValueError("TeamExecutionAuthorization.approved_duration_hours must be None when permanent")
        elif self.grant_mode == TEMPORARY:
            if not _is_int(hours) or hours <= 0:
                raise ValueError("TeamExecutionAuthorization.approved_duration_hours must be a positive int")
        else:
            raise ValueError("TeamExecutionAuthorization.grant_mode must be temporary or permanent")
        if not _is_int(self.operation_generation) or self.operation_generation < 0:
            raise ValueError("TeamExecutionAuthorization.operation_generation must be a non-negative int")
        for name in ("issued_at", "expires_at"):
            value = getattr(self, name)
            if value.tzinfo is None or value.utcoffset() is None:
                raise ValueError(f"TeamExecutionAuthorization.{name} must be timezone-aware")
        if self.expires_at <= self.issued_at:
            raise ValueError("TeamExecutionAuthorization.expires_at must be after issued_at")


def _canonical(payload: dict) -> bytes:
    # The key's presence picks the schema; the model judges it against the mode.
    return canonical_bytes(payload, _TEMPORARY_SCHEMA if _DURATION in payload else _PERMANENT_SCHEMA)


def _from_payload(payload: dict) -> TeamExecutionAuthorization:
    try:
        kwargs = dict(payload)
        kwargs.setdefault(_DURATION, None)
        kwargs["issued_at"] = datetime.fromtimestamp(payload["issued_at"], tz=UTC)
        kwargs["expires_at"] = datetime.fromtimestamp(payload["expires_at"], tz=UTC)
        return TeamExecutionAuthorization(**kwargs)
    except (ValueError, TypeError, KeyError, OverflowError, OSError) as error:
        raise AuthorizationRejected("malformed_envelope", "envelope contents are not a valid authorization") from error


def _check_addressing(authorization: TeamExecutionAuthorization) -> None:
    """Shared by signer and verifier, so they cannot disagree."""
    if authorization.schema_version != TEAM_ENVELOPE_SCHEMA_VERSION:
        raise AuthorizationRejected("schema_mismatch", "authorization schema version is not recognised")
    if authorization.action != ADD_TEAM_MEMBER_ACTION:
        raise AuthorizationRejected("unknown_action", "authorization names an unrecognised action")
    if authorization.audience != TEAM_GRANT_AUDIENCE:
        raise AuthorizationRejected("audience_mismatch", "authorization is addressed to a different worker")


def sign_team_authorization(signer: AuthorizationSigner, authorization: TeamExecutionAuthorization) -> str:
    """Sign one authorization, refusing first whatever the verifier would."""
    payload = dataclasses.asdict(authorization)
    payload["issued_at"] = int(authorization.issued_at.timestamp())
    payload["expires_at"] = int(authorization.expires_at.timestamp())
    if payload[_DURATION] is None:
        del payload[_DURATION]
    payload_bytes = _canonical(payload)
    _check_addressing(_from_payload(payload))
    return _encode_token(payload_bytes, signer.sign_bytes(payload_bytes))


def _parse_team_payload(payload_bytes: bytes) -> dict:
    """``signing._parse_canonical`` under the team schemas; that one only knows
    the repository schema.
    """
    try:
        payload = loads_strict_json(payload_bytes.decode())
    except CanonicalizationError as error:
        raise AuthorizationRejected(error.reason, "authorization payload is not strict JSON") from error
    except UnicodeDecodeError as error:
        raise AuthorizationRejected("malformed_token", "authorization payload is not UTF-8") from error
    if not isinstance(payload, dict):
        raise AuthorizationRejected("malformed_token", "authorization payload is not a JSON object")
    try:
        recanonicalized = _canonical(payload)
    except CanonicalizationError as error:
        raise AuthorizationRejected(error.reason, "authorization payload does not match the envelope schema") from error
    if recanonicalized != payload_bytes:
        raise AuthorizationRejected("not_canonical", "authorization payload is not canonically encoded")
    return payload


def verify_team_authorization(token: str, *, kms_client: Any, key_id: str, now: datetime) -> TeamExecutionAuthorization:
    """Return the authorization this token proves, or raise
    ``AuthorizationRejected``. Nothing in the payload is read before the
    signature has been checked.
    """
    payload_bytes, signature = _decode_token(token)
    try:
        valid = kms_client.verify(
            KeyId=key_id,
            Message=payload_bytes,
            MessageType="RAW",
            Signature=signature,
            SigningAlgorithm=SIGNING_ALGORITHM,
        )["SignatureValid"]
    except Exception as error:
        # Real KMS raises for a bad signature; moto returns False.
        raise AuthorizationRejected("invalid_signature", "authorization signature was refused") from error
    if not valid:  # pragma: no cover - the moto shape
        raise AuthorizationRejected("invalid_signature", "authorization signature does not verify")

    authorization = _from_payload(_parse_team_payload(payload_bytes))

    _check_addressing(authorization)
    if now >= authorization.expires_at:
        raise AuthorizationRejected("authorization_expired", "authorization execution window has closed")
    if now < authorization.issued_at:
        raise AuthorizationRejected("authorization_not_yet_valid", "authorization is not yet valid")
    return authorization
