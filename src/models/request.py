import uuid
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from decimal import Decimal
from typing import ClassVar, Optional


def _optional_int(value) -> Optional[int]:
    """A stored duration as a plain ``int``, or ``None``.

    boto3's resource API deserializes every numeric attribute as
    ``decimal.Decimal``, never ``int`` -- the same reason
    ``services.revocation._positive_integer`` and
    ``api/routers/accounts._as_int`` both branch on that type. A Decimal
    reaching Task 7's ``min()`` arithmetic yields a Decimal duration, which
    then renders as ``Decimal('4')`` in a Slack block or fails a Pydantic
    ``int`` field. Coerce once, here, at the single hydration boundary.

    ``bool`` is excluded explicitly: it is a subclass of ``int``, so a stored
    ``True`` would otherwise hydrate as a one-hour duration.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, Decimal):
        if not value.is_finite() or value != value.to_integral_value():
            return None
        return int(value)
    if isinstance(value, str) and value.isascii() and value.isdigit():
        return int(value)
    return None


def chosen_duration_hours(request: "AccessRequest") -> Optional[int]:
    """The shortest time asked for or approved on the request, or None when neither was chosen."""
    values = (_optional_int(request.requested_duration_hours), _optional_int(request.approved_duration_hours))
    return min((hours for hours in values if hours is not None and hours >= 1), default=None)


@dataclass
class AccessRequest:
    request_id: str
    user_email: str
    slack_user_id: str
    account_id: str
    cloud_provider: str
    permission: str
    justification: str
    status: str
    created_at: str
    approver_id: Optional[str] = None
    resolved_at: Optional[str] = None
    granted_at: Optional[str] = None
    status_updated_at: Optional[str] = None
    processing_started_at: Optional[str] = None
    processing_attempt_id: Optional[str] = None
    provider_operation_id: Optional[str] = None
    provider_principal_id: Optional[str] = None
    provider_permission_id: Optional[str] = None
    # "required", "declined" or the attempt id that passed the check; see services.direct_assignment.
    direct_assignment_check: Optional[str] = None
    # The sandbox lease this request was authorized under (Plan 2, F2). Stamped
    # with a conditional write, so it can never move to another lease; absent
    # for every non-sandbox request.
    sandbox_lease_id: Optional[str] = None
    grant_started_at: Optional[str] = None
    # When the current approval attempt began. A reclaim keeps ``grant_started_at`` (the expiry anchor) but
    # restamps this; the offboarding check compares against it.
    approval_started_at: Optional[str] = None
    # A queued retire/revoke met this row while its grant was still being made (core.sandbox.retire,
    # ruling R5-12). The intent is recorded here so convergence can finish it once the row settles; cleared
    # by every terminal revocation write. ``retire_enqueue_alerted_at`` makes the "could not queue the
    # expiry" ops alert once-per-request.
    retire_requested_at: Optional[str] = None
    retire_requested_by: Optional[str] = None
    retire_actor_type: Optional[str] = None
    retire_reason: Optional[str] = None
    retire_source: Optional[str] = None
    retire_final_status: Optional[str] = None
    retire_enqueue_alerted_at: Optional[str] = None
    grant_expiry_due_at: Optional[str] = None
    reconciliation_generation: Optional[int] = None
    reconciliation_owner: Optional[str] = None
    reconciliation_claimed_at: Optional[str] = None
    reconciliation_alerted_at: Optional[str] = None
    reconciliation_manual_review_at: Optional[str] = None
    finalization_started_at: Optional[str] = None
    finalization_attempt_id: Optional[str] = None
    denial_attempt_id: Optional[str] = None
    denial_reason: Optional[str] = None
    expires_at: Optional[str] = None
    scheduler_arn: Optional[str] = None
    scheduler_name: Optional[str] = None
    submission_identity: Optional[str] = None
    submission_account_name: Optional[str] = None
    submission_approval_channel: Optional[str] = None
    submission_admin_user_ids: Optional[list[str]] = None
    submission_message_kind: Optional[str] = None
    submission_requester_target: Optional[str] = None
    submission_rejection_reason: Optional[str] = None
    submission_delivery_status: Optional[str] = None
    submission_delivery_owner: Optional[str] = None
    submission_delivery_started_at: Optional[str] = None
    submission_delivery_transition_owner: Optional[str] = None
    submission_delivery_transitioned_at: Optional[str] = None
    submission_delivered_destinations: Optional[list[str]] = None
    submission_delivered_at: Optional[str] = None
    source: Optional[str] = None
    origin_source: Optional[str] = None
    revoked_by: Optional[str] = None
    revoked_at: Optional[str] = None
    # What the requester ASKED for, what the decision GRANTED, and WHICH rung
    # of the approval ladder decided. All three are additive and absent on
    # every row written before this branch; ``to_item`` drops None, so an
    # absent-duration record stays byte-identical to a legacy one.
    #
    # approval_mode is deliberately a free string, not an enum: the vocabulary
    # ("workflow:<id>" / "policy" / "global" / "manual") is owned by
    # services.submission_delivery._resolve_submission_snapshot, which is the
    # only writer, and pinned by that module's tests. An enum here would force
    # a model edit for every new rung and buy no safety the writer's own tests
    # do not already provide.
    requested_duration_hours: Optional[int] = None
    approved_duration_hours: Optional[int] = None
    expiry_attempts: Optional[int] = None
    # The sweep's own re-drive claim (src.services.dynamo.claim_sweep_redrive), separate from expiry_attempts.
    sweep_redrive_at: Optional[str] = None
    sweep_redrive_count: Optional[int] = None
    # Set once per failed expiry (src.services.dynamo.mark_expiry_failed); expiry_failed_for is the expires_at it covers.
    expiry_failed_at: Optional[str] = None
    expiry_failed_for: Optional[str] = None
    approval_mode: Optional[str] = None
    # Where the button-carrying approval message lives, so a HEADLESS resolver
    # (the scheduled grant reconciliation) can re-render it to its terminal
    # state. Without these, a request that resolves out of `grant_pending`
    # leaves the channel message showing an actionable "still pending" forever.
    #
    # Display metadata, deliberately outside every fenced transition helper:
    # nothing about the lifecycle depends on them, and a failure to record them
    # must never fail a grant. DynamoDB is schemaless, so rows written before
    # this branch simply lack the keys and hydrate as None.
    approval_message_channel: Optional[str] = None
    approval_message_ts: Optional[str] = None
    # Every Slack copy of the approval message (channel, admin DMs) plus the
    # Auto-Approved notice, as {"channel", "ts", "kind"}, so a decision can
    # update ALL of them. Display metadata written only by the targeted
    # ``append_approval_message_refs``; never read by a lifecycle decision.
    approval_message_refs: Optional[list] = None
    # Set when this request was closed as a duplicate of an identical in-flight
    # one (the id of that request). core.approvals.auto_approve reads it so no
    # manual-approval fallback is posted for a settled duplicate.
    superseded_by_request_id: Optional[str] = None
    # Set on a DENIED row that its own requester replaced by filing a new
    # web/Slack request (core.request_replacement). NOT superseded_by_request_id,
    # which marks a FAILED duplicate whose identical sibling owns the
    # assignment and is read by auto_approve -- a different concept.
    replaced_by_request_id: Optional[str] = None
    # True only when the submitting principal was proven to BE the requester
    # at write time (core.requests.create_request, first-party web caller).
    # Absent means "not proven" and fails closed. Read only by
    # core.request_replacement.replacement_permitted.
    self_submitted: Optional[bool] = None
    # The address an API, web or MCP request was filed under, as given at creation; None for Slack requests.
    requester_address: Optional[str] = None
    # Agent-session grant fields: what kind of grant this is, which vending
    # generation minted it, the scopes/resources actually requested, the
    # captured request facts (and their integrity hash), and the two-stage
    # owner-confirmation / admin-decision state machine an agent-initiated
    # request runs through before a credential is issued. All additive and
    # absent on every row written before this branch; ``to_item`` drops
    # None, so an absent-agent record stays byte-identical to a legacy one.
    grant_kind: Optional[str] = None
    vending_generation: Optional[str] = None
    requested_scopes: Optional[list[str]] = None
    resource_selector: Optional[dict] = None
    request_facts_json: Optional[str] = None
    request_facts_sha256: Optional[str] = None
    owner_confirmation_status: Optional[str] = None
    owner_confirmed_by: Optional[str] = None
    owner_confirmed_at: Optional[str] = None
    admin_decision_status: Optional[str] = None
    admin_approver_id: Optional[str] = None
    admin_decided_at: Optional[str] = None
    credential_ttl_class: Optional[str] = None
    # GitHub JIT (Task 21). Purely DESCRIPTIVE, and deliberately so: these
    # three name what a row's ``account_id`` slot MEANS and where the real
    # authority record lives, so a screen can render "repository R_kgDO..."
    # instead of "account R_kgDO...". They carry NO authority of their own --
    # nothing in this codebase grants, revokes, or approves on the strength
    # of them, and a row that set ``target_kind="repository"`` by itself
    # gains exactly nothing, because every general mutation path refuses a
    # ``cloud_provider == "github"`` row outright (src/core/github_requests.py).
    #
    # ``authority_intent_id`` is a REFERENCE, not evidence. It names an
    # authority-owned intent so an operator reading a public row can find
    # the real record; it is not a credential, not a signature, and reading
    # it back proves nothing. Design section 4: "signing an existing request
    # row ... is insufficient" -- so this field must never become an input
    # to a decision, only a pointer for a human or a projection lookup.
    #
    # Additive and absent on every row written before this branch;
    # ``to_item`` drops None, so an unset record stays byte-identical to a
    # legacy one.
    target_kind: Optional[str] = None
    target_label: Optional[str] = None
    authority_intent_id: Optional[str] = None
    # Oracle Cloud add-window fence (services.lane_request_store). ``lane_add_until`` is the stamped deadline of an
    # in-flight add and is cleared on revocation; ``lane_end_requested_at`` (the end-intent mark) and
    # ``lane_add_confirmed_at`` stay on the terminal row as a record; ``lane_alerted_at`` is the once-only alert claim.
    lane_add_until: Optional[str] = None
    lane_end_requested_at: Optional[str] = None
    lane_add_confirmed_at: Optional[str] = None
    lane_alerted_at: Optional[str] = None
    # Lane-neutral: True only when the lane reported the user's work email unverified at the granted write. Lets a
    # resumed finalization still tell the requester and admins. Additive; ``to_item`` drops None.
    lane_email_unverified: Optional[bool] = None
    # Lane-neutral, additive: the member string the lane stored at the granted write, the first-removal-sent mark and
    # the lane's removal outcome ("removed" / "absent"). All ``to_item``-dropped when None.
    lane_member: Optional[str] = None
    lane_end_outcome: Optional[str] = None
    lane_remove_sent_at: Optional[str] = None
    invariant_alerted_at: Optional[str] = None
    invariant_alerted_kind: Optional[str] = None

    @classmethod
    def create(
        cls,
        user_email: str,
        slack_user_id: str,
        account_id: str,
        cloud_provider: str,
        permission: str,
        justification: str,
        request_id: Optional[str] = None,
        source: Optional[str] = None,
        requested_duration_hours: Optional[int] = None,
        origin_source: Optional[str] = None,
        self_submitted: Optional[bool] = None,
    ) -> "AccessRequest":
        return cls(
            request_id=request_id or str(uuid.uuid4()),
            user_email=user_email,
            slack_user_id=slack_user_id,
            account_id=account_id,
            cloud_provider=cloud_provider,
            permission=permission,
            justification=justification,
            status="pending",
            created_at=datetime.now(timezone.utc).isoformat(),
            source=source,
            requested_duration_hours=requested_duration_hours,
            origin_source=origin_source,
            self_submitted=self_submitted,
        )

    # Set in memory by core.grants.revoke_now on an agent session it revoked, for the caller's answer. ClassVar, so
    # neither is a field: never stored or hydrated.
    issued_credentials_expire_at: ClassVar[Optional[str]] = None
    issued_credentials_unreadable: ClassVar[bool] = False

    def to_item(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v is not None}

    @classmethod
    def from_item(cls, item: dict) -> "AccessRequest":
        return cls(
            request_id=item["request_id"],
            user_email=item["user_email"],
            slack_user_id=item["slack_user_id"],
            account_id=item["account_id"],
            cloud_provider=item["cloud_provider"],
            permission=item["permission"],
            justification=item["justification"],
            status=item["status"],
            created_at=item["created_at"],
            approver_id=item.get("approver_id"),
            resolved_at=item.get("resolved_at"),
            granted_at=item.get("granted_at"),
            status_updated_at=item.get("status_updated_at"),
            processing_started_at=item.get("processing_started_at"),
            processing_attempt_id=item.get("processing_attempt_id"),
            provider_operation_id=item.get("provider_operation_id"),
            provider_principal_id=item.get("provider_principal_id"),
            provider_permission_id=item.get("provider_permission_id"),
            direct_assignment_check=item.get("direct_assignment_check"),
            sandbox_lease_id=item.get("sandbox_lease_id"),
            grant_started_at=item.get("grant_started_at"),
            approval_started_at=item.get("approval_started_at"),
            retire_requested_at=item.get("retire_requested_at"),
            retire_requested_by=item.get("retire_requested_by"),
            retire_actor_type=item.get("retire_actor_type"),
            retire_reason=item.get("retire_reason"),
            retire_source=item.get("retire_source"),
            retire_final_status=item.get("retire_final_status"),
            retire_enqueue_alerted_at=item.get("retire_enqueue_alerted_at"),
            grant_expiry_due_at=item.get("grant_expiry_due_at"),
            reconciliation_generation=(
                int(item["reconciliation_generation"]) if item.get("reconciliation_generation") is not None else None
            ),
            reconciliation_owner=item.get("reconciliation_owner"),
            reconciliation_claimed_at=item.get("reconciliation_claimed_at"),
            reconciliation_alerted_at=item.get("reconciliation_alerted_at"),
            reconciliation_manual_review_at=item.get("reconciliation_manual_review_at"),
            finalization_started_at=item.get("finalization_started_at"),
            finalization_attempt_id=item.get("finalization_attempt_id"),
            denial_attempt_id=item.get("denial_attempt_id"),
            denial_reason=item.get("denial_reason"),
            expires_at=item.get("expires_at"),
            scheduler_arn=item.get("scheduler_arn"),
            scheduler_name=item.get("scheduler_name"),
            submission_identity=item.get("submission_identity"),
            submission_account_name=item.get("submission_account_name"),
            submission_approval_channel=item.get("submission_approval_channel"),
            submission_admin_user_ids=item.get("submission_admin_user_ids"),
            submission_message_kind=item.get("submission_message_kind"),
            submission_requester_target=item.get("submission_requester_target"),
            submission_rejection_reason=item.get("submission_rejection_reason"),
            submission_delivery_status=item.get("submission_delivery_status"),
            submission_delivery_owner=item.get("submission_delivery_owner"),
            submission_delivery_started_at=item.get("submission_delivery_started_at"),
            submission_delivery_transition_owner=item.get("submission_delivery_transition_owner"),
            submission_delivery_transitioned_at=item.get("submission_delivery_transitioned_at"),
            submission_delivered_destinations=item.get("submission_delivered_destinations"),
            submission_delivered_at=item.get("submission_delivered_at"),
            source=item.get("source"),
            origin_source=item.get("origin_source"),
            revoked_by=item.get("revoked_by"),
            revoked_at=item.get("revoked_at"),
            requested_duration_hours=_optional_int(item.get("requested_duration_hours")),
            approved_duration_hours=_optional_int(item.get("approved_duration_hours")),
            expiry_attempts=_optional_int(item.get("expiry_attempts")),
            sweep_redrive_at=item.get("sweep_redrive_at"),
            sweep_redrive_count=_optional_int(item.get("sweep_redrive_count")),
            expiry_failed_at=item.get("expiry_failed_at"),
            expiry_failed_for=item.get("expiry_failed_for"),
            approval_mode=item.get("approval_mode"),
            approval_message_channel=item.get("approval_message_channel"),
            approval_message_ts=item.get("approval_message_ts"),
            approval_message_refs=item.get("approval_message_refs"),
            superseded_by_request_id=item.get("superseded_by_request_id"),
            replaced_by_request_id=item.get("replaced_by_request_id"),
            self_submitted=item.get("self_submitted"),
            requester_address=item.get("requester_address"),
            grant_kind=item.get("grant_kind"),
            vending_generation=item.get("vending_generation"),
            requested_scopes=item.get("requested_scopes"),
            resource_selector=item.get("resource_selector"),
            request_facts_json=item.get("request_facts_json"),
            request_facts_sha256=item.get("request_facts_sha256"),
            owner_confirmation_status=item.get("owner_confirmation_status"),
            owner_confirmed_by=item.get("owner_confirmed_by"),
            owner_confirmed_at=item.get("owner_confirmed_at"),
            admin_decision_status=item.get("admin_decision_status"),
            admin_approver_id=item.get("admin_approver_id"),
            admin_decided_at=item.get("admin_decided_at"),
            credential_ttl_class=item.get("credential_ttl_class"),
            target_kind=item.get("target_kind"),
            target_label=item.get("target_label"),
            authority_intent_id=item.get("authority_intent_id"),
            lane_add_until=item.get("lane_add_until"),
            lane_end_requested_at=item.get("lane_end_requested_at"),
            lane_add_confirmed_at=item.get("lane_add_confirmed_at"),
            lane_alerted_at=item.get("lane_alerted_at"),
            lane_email_unverified=item.get("lane_email_unverified"),
            lane_member=item.get("lane_member"),
            lane_end_outcome=item.get("lane_end_outcome"),
            lane_remove_sent_at=item.get("lane_remove_sent_at"),
            invariant_alerted_at=item.get("invariant_alerted_at"),
            invariant_alerted_kind=item.get("invariant_alerted_kind"),
        )
