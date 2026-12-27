"""Pydantic response models and the two serializers every endpoint shares.

Every list endpoint returns the same envelope -- ``{"items": [...],
"next_token": str | None}`` -- so a client writes one pagination loop.

Two conventions worth stating outright:

* **Timestamps stay strings.** They are already ISO-8601 UTC with a ``+00:00``
  offset (``datetime.now(timezone.utc).isoformat()``), so passing them through
  untouched keeps that form exactly. Re-typing them as ``datetime`` would only
  invite re-serialization drift.
* **These models are an allowlist, not a dump.** ``AccessRequest`` carries
  scheduler ARNs, delivery bookkeeping, provider principal ids and Slack user
  ids; naming fields explicitly is what keeps that internal state off the API
  surface.
"""

from typing import Literal, Optional

from pydantic import BaseModel, Field

from src.models.request import AccessRequest
from src.security.console_permissions import AREAS


class RequestSummary(BaseModel):
    request_id: str
    requester: str
    provider: str
    account_id: str
    account_name: Optional[str] = None
    role: str
    status: str
    justification: str
    source: str
    created_at: str
    approver: Optional[str] = None
    resolved_at: Optional[str] = None
    granted_at: Optional[str] = None
    expires_at: Optional[str] = None
    denial_reason: Optional[str] = None
    # What the requester asked for and what the decision granted, so a capped
    # requester can see 12 -> 4. Both Optional and defaulted: every existing
    # caller constructs this model without them.
    #
    # approval_mode is deliberately NOT exposed. "workflow:wf_abc123" names an
    # internal rule id; the requester's need is the two durations, and an admin
    # reads the deciding rule from the audit row, which carries it.
    requested_duration_hours: Optional[int] = None
    approved_duration_hours: Optional[int] = None
    # GitHub JIT (Task 21). ``account_id`` above is a COMPATIBILITY SLOT: for
    # a github row it carries the repository id, so every existing client's
    # list rendering keeps working unchanged. ``target_kind`` says what that
    # slot actually holds ("account" / "repository") and ``target_label`` is
    # the human name for it, so a screen can label a repository as a
    # repository instead of silently calling it an account -- design section
    # 2: "do not pretend repositories are AWS accounts in user-facing
    # labels".
    #
    # Both are DISPLAY metadata. ``authority_intent_id`` is deliberately NOT
    # exposed: it names an authority-owned record, and publishing an internal
    # authority id on a public read surface invites a client to treat it as
    # something it can act on. An operator reads it from the audit row, which
    # is the same split ``approval_mode`` above already makes.
    target_kind: Optional[str] = None
    target_label: Optional[str] = None


class AuditEvent(BaseModel):
    event_id: str
    timestamp: str
    actor: str
    actor_type: str
    action: str
    provider: Optional[str] = None
    request_id: Optional[str] = None
    details: Optional[dict] = None


class RequestDetail(BaseModel):
    request: RequestSummary
    audit_timeline: list[AuditEvent]


class GrantSummary(BaseModel):
    request_id: str
    requester: str
    provider: str
    account_id: str
    account_name: Optional[str] = None
    role: str
    status: str
    granted_at: Optional[str] = None
    expires_at: Optional[str] = None
    source: str
    # Same compatibility-slot labelling as RequestSummary above.
    target_kind: Optional[str] = None
    target_label: Optional[str] = None


class SandboxAccountLabel(BaseModel):
    """A leased sandbox pool account's holder and end: the console's "Sandbox · holder · ends date"."""

    #: Null for any caller that is not a first-party human in the console (an MCP client, an api key, an
    #: agent): they learn only that the account is leased and until when.
    holder_email: Optional[str] = None
    expires_at: str


class AccountSummary(BaseModel):
    account_id: str
    account_name: str
    provider: str
    label: str
    #: Set only on a pool account a lease holds right now; null for every ordinary account.
    sandbox: Optional[SandboxAccountLabel] = None


class RoleSummary(BaseModel):
    name: str
    provider: str
    time_limited: bool = False
    duration_hours: Optional[int] = None


class SandboxCapability(BaseModel):
    visible: bool
    accepting: bool


class Identity(BaseModel):
    """The authenticated caller, mirroring ``src.api.auth.Principal``.

    Deliberately omits ``Principal.claims``: the raw JWT payload is an
    authentication detail and never belongs in a response body.
    """

    email: str
    actor_type: str
    is_admin: bool
    #: The sandbox section's capability. The default is the closed one: a code path that forgets to
    #: compute it hides the section rather than showing it.
    sandbox: SandboxCapability = Field(default_factory=lambda: SandboxCapability(visible=False, accepting=False))
    #: Per-area console level. Every area is always present; the default is the closed one (all none).
    permissions: dict[str, Literal["none", "read", "edit"]] = Field(
        default_factory=lambda: {area: "none" for area in AREAS}
    )


class RequestListResponse(BaseModel):
    items: list[RequestSummary]
    next_token: Optional[str] = None


class GrantListResponse(BaseModel):
    items: list[GrantSummary]
    next_token: Optional[str] = None


class AuditListResponse(BaseModel):
    items: list[AuditEvent]
    next_token: Optional[str] = None


class AccountListResponse(BaseModel):
    items: list[AccountSummary]
    next_token: Optional[str] = None


class RoleListResponse(BaseModel):
    items: list[RoleSummary]
    next_token: Optional[str] = None


def _target_kind(request: AccessRequest) -> str:
    """What the ``account_id`` slot holds on THIS row.

    Derived from ``cloud_provider`` when the stored ``target_kind`` is absent
    rather than defaulting to the empty string, so a github row written
    before this field existed still labels correctly. The stored value wins
    when present -- a later provider may need a third word this function
    cannot guess.
    """
    stored = request.target_kind
    if isinstance(stored, str) and stored.strip():
        return stored.strip()
    return "repository" if request.cloud_provider == "github" else "account"


def request_summary(request: AccessRequest, *, account_name: Optional[str] = None) -> RequestSummary:
    return RequestSummary(
        request_id=request.request_id,
        requester=request.user_email,
        provider=request.cloud_provider,
        account_id=request.account_id,
        account_name=account_name or request.submission_account_name,
        role=request.permission,
        status=request.status,
        justification=request.justification,
        # Phase-2 rule: source is additive and absent means "slack".
        source=request.source or "slack",
        created_at=request.created_at,
        approver=request.approver_id,
        resolved_at=request.resolved_at,
        granted_at=request.granted_at,
        expires_at=request.expires_at,
        denial_reason=request.denial_reason,
        requested_duration_hours=request.requested_duration_hours,
        approved_duration_hours=request.approved_duration_hours,
        target_kind=_target_kind(request),
        target_label=request.target_label,
    )


def grant_summary(request: AccessRequest, *, account_name: Optional[str] = None) -> GrantSummary:
    return GrantSummary(
        request_id=request.request_id,
        requester=request.user_email,
        provider=request.cloud_provider,
        account_id=request.account_id,
        account_name=account_name or request.submission_account_name,
        role=request.permission,
        status=request.status,
        granted_at=request.granted_at,
        expires_at=request.expires_at,
        source=request.source or "slack",
        target_kind=_target_kind(request),
        target_label=request.target_label,
    )


def audit_event(item: dict) -> AuditEvent:
    # event_time is the bare ISO timestamp; the stored "timestamp" attribute is
    # the composite "<iso>#<event_id>" sort key and must never leak to clients.
    timestamp = item.get("event_time")
    if not timestamp:
        timestamp = str(item.get("timestamp", "")).split("#", 1)[0]
    details = item.get("details")
    return AuditEvent(
        event_id=str(item.get("event_id", "")),
        timestamp=timestamp,
        actor=str(item.get("actor", "")),
        actor_type=str(item.get("actor_type", "")),
        action=str(item.get("action", "")),
        provider=item.get("provider"),
        request_id=item.get("request_id"),
        details=dict(details) if isinstance(details, dict) else None,
    )
