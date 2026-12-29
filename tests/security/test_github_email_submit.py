"""The email-surface submit core, over in-memory fakes of every injected seam."""

from __future__ import annotations

import dataclasses
import logging
import types
from datetime import UTC, datetime
from unittest import mock

import pytest
from botocore.exceptions import ClientError

from src.core.errors import CoreError
from src.github_jit.authority import AuthorityRefused, RequestRecord, RequesterIdentityInconsistent
from src.github_jit.authority_store import IntentNotFound
from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity
from src.github_jit.org_config import GitHubOrganization, OrganizationConfig
from src.github_jit.policy import PolicyBlocked
from src.github_jit.requester_ids import mcp_actor_id, web_actor_id
from src.handlers import github_jit
from src.handlers.github_jit import (
    IdentityUnresolved,
    PreflightRefusal,
    PreflightRefused,
    RepositoryNotInOrganization,
    RepositoryNotRequestable,
    SubjectMismatch,
    SubmitBusy,
)
from src.security import github_email_submit as core
from src.security.deadline import Deadline
from src.security.github_email_submit import (
    EmailSubmitRequest,
    EmailSubmitServices,
    mcp_claim_key,
    submit_email_request,
    web_claim_key,
)
from src.security.github_followup import REQUESTER_SLACK_USER_EVIDENCE_ID
from src.security.store import ClaimInProgress
from src.security.submission_dispatch import SubmissionRefused

ORG_A = "5550001"
ORG_B = "5550002"
REPO = "9990001"
EMAIL = "alice@example.test"
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
KEY = "GHWEB#fixed"
DIGEST = "d" * 64
ORGS = OrganizationConfig((GitHubOrganization(ORG_A, "orga"), GitHubOrganization(ORG_B, "orgb")))


def _clock():
    return types.SimpleNamespace(t=0.0)


class FakeClaimStore:
    def __init__(self, *, replayed_result=None, begin_error=None, readback=None):
        self.replayed_result = replayed_result
        self.begin_error = begin_error
        self.begun: list[str] = []
        self.readback = readback

    def begin_claim(self, key, *, claimant, now):
        self.begun.append(key)
        if self.begin_error is not None:
            raise self.begin_error
        return types.SimpleNamespace(replayed=self.replayed_result is not None, result=self.replayed_result)

    def read_claim(self, key):
        return self.readback


class FakeAuthority:
    def __init__(self, evidence=None):
        self.evidence = evidence or {}
        self.saved: list[tuple] = []
        self.save_error = None

    def read_evidence(self, intent_id, evidence_id):
        return self.evidence.get((intent_id, evidence_id))

    def save_evidence(self, intent_id, *, evidence_id, payload, now):
        if self.save_error:
            raise self.save_error
        self.saved.append((intent_id, evidence_id, payload))


def _intent(surface="web", intent_id="gh_1", email=EMAIL):
    actor = (web_actor_id if surface == "web" else mcp_actor_id)(email)
    return GrantIntent(
        intent_id=intent_id,
        identity=VerifiedGitHubIdentity(
            actor_id=actor, github_user_id="77001", github_login="octocat", evidence_ref=f"saml:{email}"
        ),
        actor_id=actor,
        organization_id=ORG_A,
        repository_id=REPO,
        role="write",
        requested_duration_hours=2,
        justification="why",
        requested_at=NOW,
    )


def _approval_evidence(intent_id="gh_1", *, route="approval", floor=None):
    evaluation = {"requires_human": route == "approval"}
    if floor:
        evaluation["approval_floor"] = floor
    evidence = {(intent_id, "evaluation"): evaluation}
    if route == "execute":
        evidence[(intent_id, "decision")] = {"decision": "approve"}
    return evidence


class Harness:
    """Builds a services bundle over fakes and records every call."""

    def __init__(self, *, surface="web", route="approval", floor=None, claims=None, slack_id="U9", **overrides):
        self.surface = surface
        self.calls: list[tuple] = []
        self.claims = claims or FakeClaimStore()
        self.authority = FakeAuthority(_approval_evidence(route=route, floor=floor))
        self.record = RequestRecord(intent=_intent(surface), evaluation={}, eligible=True)
        self.commits: list[dict] = []
        self.creates: list[dict] = []
        self.create_error = None
        self.commit_error = None
        self.intake = True
        self.surface_on = True
        self.non_primary_allowed = True
        self.snapshot = None
        self.snapshot_error = None
        self.lookups: list = []
        self.slack_id = slack_id
        self.lookup_error = None
        self.gateway_available = True
        self.sub_deadlines: list = []
        self.landed = True
        self.released: list[str] = []
        self.clock = _clock()
        self.deadline = Deadline.start(clock=lambda: self.clock.t, budget_seconds=12.0)
        for name, value in overrides.items():
            setattr(self, name, value)

    def _create(self, **kwargs):
        self.calls.append(("create",))
        self.creates.append(kwargs)
        if self.create_error is not None:
            raise self.create_error
        return self.record

    def _commit(self, **kwargs):
        self.calls.append(("commit",))
        self.commits.append(kwargs)
        if self.commit_error is not None:
            raise self.commit_error
        return {}

    def _gateway(self, sub_deadline):
        self.sub_deadlines.append(sub_deadline)
        if not self.gateway_available:
            return None
        outer = self

        class Gateway:
            def lookup_user_by_email(self, *, email):
                outer.calls.append(("lookup",))
                outer.lookups.append(email)
                if outer.lookup_error:
                    raise outer.lookup_error
                return outer.slack_id

        return Gateway()

    def _read_snapshot(self, intent_id):
        if self.snapshot_error:
            raise self.snapshot_error
        return self.snapshot

    def services(self) -> EmailSubmitServices:
        deps = types.SimpleNamespace(organizations=ORGS)
        return EmailSubmitServices(
            deps=deps,
            deadline=self.deadline,
            now=lambda: NOW,
            intake_open=lambda: self.intake,
            non_primary_orgs_allowed=lambda _deps: self.non_primary_allowed,
            get_stores=lambda: {"view_claim_store": self.claims, "authority_store": self.authority},
            release_claim=lambda store, key, *, claimant, reason: self.released.append(reason),
            commit_landed=lambda store, key, *, intent_id: self.landed,
            invoke_followup=lambda intent_id, deadline: self.calls.append(("followup", intent_id)),
            invoke_authority=lambda intent_id, deadline: self.calls.append(("authority", intent_id)),
            slack_gateway=self._gateway,
            read_snapshot=self._read_snapshot,
            create=self._create,
            commit=self._commit,
        )

    def request(self, *, org=ORG_A, **fields):
        body = {
            "organization_id": org,
            "repository_id": REPO,
            "role": "write",
            "justification": "why",
            "requested_duration_hours": 2,
        }
        body.update(fields)
        shown = {"github_user_id": "77001", "github_login": "octocat"} if self.surface == "web" else None
        return EmailSubmitRequest(
            surface=self.surface,
            email=EMAIL,
            fields=body,
            shown_subject=shown,
            claim_key=KEY,
            body_sha256=DIGEST,
        )

    def run(self, **request_fields):
        request = self.request(**request_fields)
        return submit_email_request(request, surface_enabled=lambda: self.surface_on, services=self.services())

    def called(self, name):
        return [c for c in self.calls if c[0] == name]


# ---------------------------------------------------------------------------
# Gates
# ---------------------------------------------------------------------------


class TestGates:
    def test_gates_run_in_order(self):
        h = Harness(intake=False, surface_on=False)
        assert h.run().code == "github_intake_paused"

        h = Harness(intake=True, surface_on=False)
        assert h.run().code == "github_confirm_in_slack"

        h = Harness(surface="mcp", intake=True, surface_on=False)
        assert h.run().code == "github_mcp_requests_disabled"

        h = Harness()
        assert h.run(org="404").code == "github_organization_unknown"

        h = Harness(non_primary_allowed=False)
        assert h.run(org=ORG_B).code == "github_organization_paused"

    @pytest.mark.parametrize(
        "overrides, request_fields",
        [
            ({"intake": False}, {}),
            ({"surface_on": False}, {}),
            ({}, {"org": "404"}),
            ({"non_primary_allowed": False}, {"org": ORG_B}),
        ],
    )
    def test_no_gate_refusal_begins_a_claim(self, overrides, request_fields):
        h = Harness(**overrides)
        h.run(**request_fields)
        assert h.claims.begun == []
        assert h.creates == []

    def test_a_non_primary_org_runs_when_the_multi_org_flag_allows_it(self):
        h = Harness()
        assert h.run(org=ORG_B).code == "created"

    def test_no_budget_before_the_claim_is_busy(self):
        h = Harness()
        h.clock.t = 11.5
        assert h.run().code == "github_busy"
        assert h.claims.begun == []


# ---------------------------------------------------------------------------
# The happy paths
# ---------------------------------------------------------------------------


class TestCreate:
    def test_a_new_web_request_commits_and_runs_the_tail(self):
        h = Harness(route="execute")
        outcome = h.run()

        assert outcome.code == "created"
        assert outcome.route == "execute"
        assert outcome.status == "approved_dispatching"
        assert outcome.intent_id == "gh_1"
        assert outcome.github_login == "octocat"
        (commit,) = h.commits
        payload = commit["submission_payload"]
        assert payload["source"] == "web"
        assert payload["actor_id"] == "web:alice@example.test"
        assert payload["body_sha256"] == DIGEST
        assert payload["claim_key"] == KEY
        assert payload["shown_subject"] == {"github_user_id": "77001", "github_login": "octocat"}
        assert commit["claim_key"] == KEY
        assert commit["route"] == "execute"
        assert len(h.called("followup")) == 1
        assert len(h.called("authority")) == 1

        # Slack id looked up BEFORE the create and passed to it; the evidence row is saved AFTER the commit.
        names = [c[0] for c in h.calls]
        assert names.index("lookup") < names.index("create") < names.index("commit")
        assert h.creates[0]["requester_slack_user_id"] == "U9"
        assert h.authority.saved == [("gh_1", REQUESTER_SLACK_USER_EVIDENCE_ID, {"user_id": "U9"})]
        # No receipt DM exists on this surface (owner O9): the core has no receipt seam at all.
        assert "receipt" not in " ".join(f.name for f in core.dataclasses.fields(EmailSubmitServices))

    def test_an_mcp_request_takes_the_approval_route_and_skips_the_authority_invoke(self):
        h = Harness(surface="mcp", route="approval")
        outcome = h.run()

        assert outcome.code == "created"
        assert outcome.route == "approval"
        assert outcome.status == "awaiting_approval"
        assert h.commits[0]["submission_payload"]["source"] == "mcp"
        assert "shown_subject" not in h.commits[0]["submission_payload"]
        assert h.creates[0]["shown_subject"] is None
        assert len(h.called("followup")) == 1
        assert h.called("authority") == []

    def test_a_missing_slack_user_never_fails_the_request(self):
        for case in ("none", "raises", "no_gateway"):
            h = Harness(surface="mcp", route="approval")
            if case == "none":
                h.slack_id = None
            elif case == "raises":
                h.lookup_error = RuntimeError("slack down")
            else:
                h.gateway_available = False
            outcome = h.run()
            assert outcome.code == "created", case
            assert outcome.route == "approval"
            assert h.creates[0]["requester_slack_user_id"] is None
            assert h.authority.saved == [], "no evidence row without a Slack id"

    def test_an_approvers_mcp_submit_takes_the_execute_route(self):
        h = Harness(surface="mcp", route="execute", floor="skipped_approver")
        outcome = h.run()
        assert outcome.code == "created"
        assert outcome.route == "execute"
        assert outcome.status == "approved_dispatching"
        assert len(h.called("authority")) == 1

    def test_an_mcp_submit_on_the_execute_route_without_the_approver_skip_refuses(self):
        for floor in (None, "mcp"):
            h = Harness(surface="mcp", route="execute", floor=floor)
            outcome = h.run()
            assert outcome.code == "inconsistent_state"
            assert h.commits == []
            assert h.released == ["mcp_execute_without_exemption"]

    def test_a_web_execute_route_does_not_need_the_approver_skip(self):
        assert Harness(surface="web", route="execute").run().code == "created"

    def test_the_slack_lookup_is_bounded_by_a_sub_deadline(self):
        h = Harness(surface="mcp")
        h.run()
        (sub,) = h.sub_deadlines
        assert sub.remaining() == pytest.approx(2.0, abs=0.05)

        h = Harness(surface="mcp")
        h.clock.t = 5.0  # 7 s left: 7 - 8 < 0, so no lookup budget at all
        h.run()
        assert h.sub_deadlines == []
        assert h.lookups == []
        assert h.creates[0]["requester_slack_user_id"] is None

    def test_the_lookup_budget_never_exceeds_what_is_left_after_the_reserve(self):
        h = Harness(surface="mcp")
        h.clock.t = 2.5  # 9.5 left -> 1.5 s lookup
        h.run()
        assert h.sub_deadlines[0].remaining() == pytest.approx(1.5, abs=0.05)

    def test_a_failed_evidence_save_does_not_fail_the_request(self):
        h = Harness(route="execute")
        h.authority.save_error = RuntimeError("boom")
        assert h.run().code == "created"
        assert len(h.called("followup")) == 1
        assert len(h.called("authority")) == 1

    def test_a_failing_tail_never_raises(self):
        h = Harness(route="execute")
        services = h.services()
        services = core.dataclasses.replace(
            services,
            invoke_followup=mock.Mock(side_effect=RuntimeError("x")),
            invoke_authority=mock.Mock(side_effect=RuntimeError("y")),
        )
        outcome = submit_email_request(h.request(), surface_enabled=lambda: True, services=services)
        assert outcome.code == "created"

    def test_the_actor_must_match_the_email_surface_id(self):
        h = Harness()
        h.record = RequestRecord(intent=_intent("web", email="other@example.test"), evaluation={}, eligible=True)
        assert h.run().code == "inconsistent_state"
        assert h.commits == []
        assert h.released == ["actor_mismatch"]

    def test_no_budget_before_the_commit_is_busy_and_releases(self):
        h = Harness()
        original = h._create

        def create_then_burn_budget(**kwargs):
            record = original(**kwargs)
            h.clock.t = 11.5
            return record

        h._create = create_then_burn_budget
        assert h.run().code == "github_busy"
        assert h.commits == []
        assert h.released == ["busy_before_commit"]

    def test_an_unrouteable_stored_state_is_inconsistent_and_releases(self):
        h = Harness()
        h.authority.evidence = {("gh_1", "evaluation"): {"requires_human": False}}
        assert h.run().code == "inconsistent_state"
        assert h.commits == []
        assert h.released == ["inconsistent_state"]


# ---------------------------------------------------------------------------
# Replay and idempotency
# ---------------------------------------------------------------------------


def _snapshot(*, body_sha=DIGEST, status="denied", surface="web", route="approval"):
    return types.SimpleNamespace(
        intent=_intent(surface),
        evaluation={"requires_human": True},
        submission={"body_sha256": body_sha, "route": route},
        status=(status, None),
    )


class TestReplay:
    def test_a_replayed_claim_returns_the_original_intent_with_its_current_status(self):
        h = Harness(claims=FakeClaimStore(replayed_result={"intent_id": "gh_1", "route": "approval"}))
        h.snapshot = _snapshot(status="denied")
        outcome = h.run()

        assert outcome.code == "replayed"
        assert outcome.intent_id == "gh_1"
        assert outcome.status == "denied"
        assert outcome.route == "approval"
        assert outcome.github_login == "octocat"
        assert outcome.record.intent.intent_id == "gh_1"
        assert h.creates == [] and h.commits == [] and h.lookups == []
        assert h.released == [], "a completed claim is never released"
        assert len(h.called("followup")) == 1

    def test_a_reused_idempotency_key_with_a_different_body_is_refused(self):
        h = Harness(claims=FakeClaimStore(replayed_result={"intent_id": "gh_1", "route": "approval"}))
        h.snapshot = _snapshot(body_sha="e" * 64)
        outcome = h.run()
        assert outcome.code == "idempotency_key_reused"
        assert outcome.intent_id is None
        assert h.creates == [] and h.commits == []
        assert h.called("followup") == []

    def test_an_mcp_replay_skips_the_digest_check(self):
        h = Harness(surface="mcp", claims=FakeClaimStore(replayed_result={"intent_id": "gh_1", "route": "approval"}))
        h.snapshot = _snapshot(body_sha="e" * 64, surface="mcp")
        assert h.run().code == "replayed"

    def test_a_replay_of_another_actors_intent_is_inconsistent(self):
        h = Harness(claims=FakeClaimStore(replayed_result={"intent_id": "gh_1"}))
        h.snapshot = _snapshot()
        h.snapshot.intent = _intent("web", email="other@example.test")
        assert h.run().code == "inconsistent_state"

    def test_a_replay_without_an_intent_id_is_inconsistent(self):
        h = Harness(claims=FakeClaimStore(replayed_result={"route": "approval"}))
        assert h.run().code == "inconsistent_state"

    def test_a_replay_whose_intent_vanished_is_inconsistent(self):
        h = Harness(claims=FakeClaimStore(replayed_result={"intent_id": "gh_1"}))
        h.snapshot_error = IntentNotFound("gone")
        assert h.run().code == "inconsistent_state"

    def test_a_replay_read_fault_is_busy_and_does_not_release(self):
        h = Harness(claims=FakeClaimStore(replayed_result={"intent_id": "gh_1"}))
        h.snapshot_error = _client_error("ProvisionedThroughputExceededException")
        assert h.run().code == "github_busy"
        assert h.released == []


# ---------------------------------------------------------------------------
# Refusals
# ---------------------------------------------------------------------------


def _client_error(code="InternalServerError"):
    return ClientError({"Error": {"Code": code}, "ResponseMetadata": {"HTTPStatusCode": 500}}, "op")


_REFUSALS = [
    (RepositoryNotInOrganization(), "github_repository_unavailable"),
    (RepositoryNotRequestable(), "github_repository_unavailable"),
    (IdentityUnresolved("identity_snapshot_unavailable"), "github_identity_unresolved"),
    (
        SubjectMismatch(shown_id="1", shown_login="a", bound_id="2", bound_login="b"),
        "github_subject_mismatch",
    ),
    (PreflightRefused(PreflightRefusal("already_has_access", "You already have access.")), "already_has_access"),
    (PolicyBlocked("ineligible_request", "no"), "ineligible_request"),
    (RequesterIdentityInconsistent("bad"), "github_identity_inconsistent"),
    (AuthorityRefused("x", "refused"), "github_request_refused"),
    (CoreError("core"), "github_request_refused"),
    (SubmitBusy("policy_floor"), "github_busy"),
]


class TestRefusals:
    @pytest.mark.parametrize("error, code", _REFUSALS, ids=[c for _, c in _REFUSALS])
    def test_each_create_refusal_releases_the_claim_and_maps_its_code(self, error, code):
        h = Harness()
        h.create_error = error
        outcome = h.run()
        assert outcome.code == code
        assert len(h.released) == 1
        assert h.commits == []
        assert outcome.intent_id is None

    def test_a_catalog_that_is_not_published_is_a_503_class_outcome(self):
        from src.github_jit.catalog import SnapshotNotPublished

        h = Harness()
        h.create_error = SnapshotNotPublished(ORG_A)
        outcome = h.run()
        assert outcome.code == "github_catalog_unavailable"
        assert h.released == ["catalog_unavailable"]

    def test_any_other_lookup_error_propagates_after_releasing(self):
        h = Harness()
        h.create_error = KeyError("organization_id")
        with pytest.raises(KeyError):
            h.run()
        assert h.released == ["unexpected_exception"]

    def test_an_unexpected_create_exception_releases_and_raises(self):
        h = Harness()
        h.create_error = RuntimeError("boom")
        with pytest.raises(RuntimeError):
            h.run()
        assert h.released == ["unexpected_exception"]

    def test_a_create_transport_fault_is_busy_and_releases(self):
        h = Harness()
        h.create_error = _client_error()
        assert h.run().code == "github_busy"
        assert h.released == ["transport_create"]

    def test_policy_blocked_is_mapped_before_core_error(self):
        # A PolicyBlocked that is ALSO a CoreError must still map to its own reason.
        class Both(PolicyBlocked, CoreError):
            pass

        h = Harness()
        h.create_error = Both("requester_inactive", "inactive")
        outcome = h.run()
        assert outcome.code == "requester_inactive"
        assert outcome.code != "github_request_refused"

    def test_messages_never_echo_caller_or_exception_text(self):
        h = Harness()
        h.create_error = SubjectMismatch(shown_id="SECRET1", shown_login="shownlogin", bound_id="2", bound_login="b")
        outcome = h.run()
        assert "shownlogin" not in outcome.message and "SECRET1" not in outcome.message

        h = Harness()
        h.create_error = AuthorityRefused("r", "text from the exception")
        assert "text from the exception" not in h.run().message

    def test_claim_in_progress_is_reported_and_not_released(self):
        h = Harness(claims=FakeClaimStore(begin_error=ClaimInProgress("held")))
        outcome = h.run()
        assert outcome.code == "github_submit_in_progress"
        assert h.released == []
        assert h.creates == []

    def test_a_begin_claim_transport_fault_is_busy(self):
        h = Harness(claims=FakeClaimStore(begin_error=_client_error()))
        assert h.run().code == "github_busy"

    def test_a_read_back_transport_fault_is_busy_and_releases(self):
        h = Harness()

        def boom(intent_id, evidence_id):
            raise _client_error()

        h.authority.read_evidence = boom
        assert h.run().code == "github_busy"
        assert h.released == ["transport_read_back"]


# ---------------------------------------------------------------------------
# The commit arms
# ---------------------------------------------------------------------------


class TestCommit:
    def test_an_unknown_commit_that_landed_is_reported_as_created(self):
        h = Harness(route="execute", landed=True)
        h.commit_error = SubmissionRefused("commit_unknown", "unknown", outcome_unknown=True)
        outcome = h.run()
        assert outcome.code == "created"
        assert outcome.intent_id == "gh_1"
        assert len(h.called("followup")) == 1
        assert h.released == []

    def test_an_unknown_commit_that_did_not_land_is_busy(self):
        h = Harness(landed=False)
        h.commit_error = SubmissionRefused("commit_unknown", "unknown", outcome_unknown=True)
        outcome = h.run()
        assert outcome.code == "github_busy"
        assert h.called("followup") == []
        assert h.released == []

    def test_a_busy_commit_is_busy_and_not_released(self):
        h = Harness()
        h.commit_error = SubmissionRefused("busy", "busy")
        assert h.run().code == "github_busy"
        assert h.released == []

    def test_a_refused_commit_is_inconsistent(self):
        h = Harness()
        h.commit_error = SubmissionRefused("claim_lost", "lost")
        assert h.run().code == "inconsistent_state"

    def test_a_commit_transport_fault_releases(self):
        h = Harness()
        h.commit_error = _client_error()
        assert h.run().code == "github_busy"
        assert h.released == ["transport_commit"]

    def test_an_unexpected_commit_exception_releases_and_raises(self):
        h = Harness()
        h.commit_error = RuntimeError("x")
        with pytest.raises(RuntimeError):
            h.run()
        assert h.released == ["commit_unexpected_exception"]


# ---------------------------------------------------------------------------
# Config, keys and the code-to-status map
# ---------------------------------------------------------------------------


class TestClientsAndKeys:
    def test_email_surface_clients_retry_and_are_not_the_ack_clients(self, monkeypatch):
        from src.security.deadline import email_surface_client_config

        config = email_surface_client_config()
        assert config.retries["total_max_attempts"] == 3
        assert config.read_timeout == 2.0

        import src.app_identity_boundary as boundary

        for name, value in {
            "GITHUB_CATALOG_TABLE": "catalog",
            "GITHUB_AUTHORITY_TABLE": "auth",
            "GITHUB_AUTHORITY_AUDIT_TABLE": "audit",
            "EVIDENCE_REPLAY_TABLE": "replay",
            "POLICY_AUTHORITY_TABLE": "policy",
            "PROTECTED_MESSAGES_TABLE": "protected",
            "AWS_REGION": "us-east-1",
        }.items():
            monkeypatch.setenv(name, value)
        email_stores = boundary._get_email_surface_stores()
        assert email_stores is not boundary._get_decision_stores(bounded=True)
        assert boundary._get_email_surface_stores() is email_stores, "cached per process"
        assert set(email_stores) >= {"view_claim_store", "authority_store", "replay_store", "request_policy"}
        assert email_stores["view_claim_store"]._client.meta.config.read_timeout == 2.0
        assert email_stores["view_claim_store"]._client.meta.config.retries["total_max_attempts"] == 3
        assert email_stores["view_claim_store"]._lease_seconds != email_stores["replay_store"]._lease_seconds

    def test_the_boundary_wires_the_core_to_its_own_helpers(self, monkeypatch):
        import src.app_identity_boundary as boundary
        from src.security.web_github import accepting_requests

        deps = types.SimpleNamespace(organizations=ORGS)
        deadline = Deadline.start(budget_seconds=12.0)
        services = boundary._email_submit_services(deps=deps, deadline=deadline)

        assert services.deps is deps and services.deadline is deadline
        assert services.get_stores is boundary._get_email_surface_stores
        assert services.release_claim is boundary._release_view_claim
        assert services.commit_landed is boundary._commit_landed
        assert services.invoke_followup is boundary._invoke_followup
        assert services.invoke_authority is boundary._invoke_authority_if_budget_allows
        assert services.non_primary_orgs_allowed is boundary._non_primary_orgs_allowed
        assert services.slack_gateway is boundary._email_lookup_gateway, "never the ack-path gateway"
        assert services.intake_open is accepting_requests
        assert services.now is boundary._now

    def test_claim_keys_are_stable_and_distinct(self):
        base = dict(
            email=EMAIL,
            organization_id=ORG_A,
            repository_id=REPO,
            role="write",
            duration_hours=2,
            justification="why",
            hour="2026-12-20T12",
        )
        assert mcp_claim_key(**base) == mcp_claim_key(**base)
        assert mcp_claim_key(**base) != mcp_claim_key(**{**base, "hour": "2026-12-20T13"})
        assert mcp_claim_key(**base).startswith("GHMCP#")

        assert web_claim_key("web:a@example.test", "k" * 16) == web_claim_key("web:a@example.test", "k" * 16)
        assert web_claim_key("web:a@example.test", "k" * 16) != web_claim_key("web:b@example.test", "k" * 16)
        assert web_claim_key("web:a@example.test", "k" * 16) != web_claim_key("web:a@example.test", "j" * 16)
        assert web_claim_key("web:a@example.test", "k" * 16).startswith("GHWEB#")

    def test_the_keys_match_the_spelled_formulae(self):
        import uuid

        expected_web = "GHWEB#" + str(uuid.uuid5(uuid.NAMESPACE_URL, "github-web-submit:web:a@example.test\x1fkey"))
        assert web_claim_key("web:a@example.test", "key") == expected_web
        expected_mcp = "GHMCP#" + str(
            uuid.uuid5(uuid.NAMESPACE_URL, "github-mcp-submit:a@example.test\x1f1\x1f2\x1fread\x1f\x1fj\x1fh")
        )
        assert (
            mcp_claim_key(
                email="a@example.test",
                organization_id="1",
                repository_id="2",
                role="read",
                duration_hours=None,
                justification="j",
                hour="h",
            )
            == expected_mcp
        )

    def test_every_outcome_code_has_an_http_status_and_the_spellings_agree(self):
        from src.security import web_github

        assert core.INTAKE_PAUSED == web_github.GITHUB_INTAKE_PAUSED
        assert core.CONFIRM_IN_SLACK == web_github.GITHUB_CONFIRM_IN_SLACK
        for code in core.FIXED_CODES:
            if code in (core.CREATED, core.REPLAYED):
                continue
            assert code in web_github.ERROR_STATUS, code
        assert web_github.ERROR_STATUS["inconsistent_state"] == 500
        assert web_github.ERROR_STATUS["github_catalog_unavailable"] == 503
        assert web_github.ERROR_STATUS["idempotency_key_reused"] == 409
        assert web_github.ERROR_STATUS["github_busy"] == 503
        assert web_github.status_for_code("already_has_access") == 409
        assert web_github.status_for_code("ineligible_request") == 409

    def test_the_core_does_not_import_the_boundary_entrypoint(self):
        import ast
        import pathlib

        tree = ast.parse(pathlib.Path(core.__file__).read_text())
        modules = {
            node.module if isinstance(node, ast.ImportFrom) else alias.name
            for node in ast.walk(tree)
            for alias in (node.names if isinstance(node, ast.Import | ast.ImportFrom) else [])
            if isinstance(node, ast.Import) or node.module
        }
        assert "src.app_identity_boundary" not in modules
        assert "src.core.slack_identity" not in modules

    def test_logs_carry_no_email_or_justification(self, caplog):
        h = Harness(surface="mcp", route="approval")
        h.create_error = PolicyBlocked("ineligible_request", "no")
        with caplog.at_level(logging.DEBUG):
            h.run(justification="a very secret justification")
        text = caplog.text
        assert EMAIL not in text
        assert "a very secret justification" not in text


def test_the_replay_digest_is_not_read_for_a_fresh_claim():
    h = Harness()
    h.snapshot_error = RuntimeError("must not be read")
    assert h.run().code == "created"


def test_the_github_jit_module_still_exposes_the_create_seam():
    assert callable(github_jit.create_from_email_boundary)


class TestReviewFixRound1:
    def test_the_binding_digest_covers_the_created_intent_and_submit(self):
        from src.security.evidence import Action, action_binding_digest, intent_digest

        h = Harness()
        h.run()
        expected = action_binding_digest(
            action=Action.SUBMIT, intent_id="gh_1", intent_digest_value=intent_digest(h.record.intent)
        )
        assert h.commits[0]["submission_payload"]["binding_digest"] == expected
        other = action_binding_digest(
            action=Action.APPROVE, intent_id="gh_1", intent_digest_value=intent_digest(h.record.intent)
        )
        assert expected != other

    def test_the_boundary_intake_callable_follows_the_real_kill_switch(self, monkeypatch):
        import src.app_identity_boundary as boundary
        from src.core.flags import env_var_name

        deps = types.SimpleNamespace(organizations=ORGS)
        services = boundary._email_submit_services(deps=deps, deadline=Deadline.start(budget_seconds=12.0))

        monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "false")
        assert services.intake_open() is False
        h = Harness()
        wired = core.dataclasses.replace(h.services(), intake_open=services.intake_open)
        outcome = submit_email_request(h.request(), surface_enabled=lambda: True, services=wired)
        assert outcome.code == "github_intake_paused"
        assert h.claims.begun == []

        monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")
        assert services.intake_open() is True

    def test_the_lookup_gateway_has_no_retries_and_the_configured_timeout(self, monkeypatch):
        import src.app_identity_boundary as boundary
        from src.security.deadline import SLACK_EMAIL_LOOKUP_TIMEOUT_SECONDS

        built = []

        class FakeClient:
            def __init__(self, **kwargs):
                built.append(kwargs)

            def api_call(self, *a, **k):
                return {}

        import slack_sdk

        monkeypatch.setattr(slack_sdk, "WebClient", FakeClient)
        monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_BOT_TOKEN": "x"})
        ack_stores = mock.Mock(side_effect=AssertionError("ack-path stores must not be built"))
        monkeypatch.setattr(boundary, "_get_decision_stores", ack_stores)
        ack_gateway = mock.Mock(side_effect=AssertionError("ack gateway must not be built"))
        monkeypatch.setattr(boundary, "_ack_gateway", ack_gateway)

        gateway = boundary._email_lookup_gateway(Deadline.start(budget_seconds=2.0))
        assert gateway is not None
        (kwargs,) = built
        assert kwargs["retry_handlers"] == []
        assert kwargs["timeout"] <= min(SLACK_EMAIL_LOOKUP_TIMEOUT_SECONDS, 2.0)
        assert kwargs["timeout"] > 1.0

        # A sub-deadline smaller than the configured constant bounds the timeout.
        built.clear()
        boundary._email_lookup_gateway(Deadline.start(budget_seconds=1.0))
        assert built[0]["timeout"] <= 1.0

        # Under the floor there is no gateway at all.
        built.clear()
        assert boundary._email_lookup_gateway(Deadline.start(budget_seconds=0.2)) is None
        assert built == []

    def test_the_email_path_never_builds_ack_path_stores_or_gateway(self, monkeypatch):
        import src.app_identity_boundary as boundary

        for name in ("_get_decision_stores", "_ack_gateway"):
            monkeypatch.setattr(boundary, name, mock.Mock(side_effect=AssertionError(name)))
        deps = types.SimpleNamespace(organizations=ORGS)
        services = boundary._email_submit_services(deps=deps, deadline=Deadline.start(budget_seconds=12.0))
        assert services.slack_gateway is not boundary._ack_gateway

    def test_the_core_reads_no_environment(self):
        import pathlib

        text = pathlib.Path(core.__file__).read_text()
        assert "environ" not in text and "getenv" not in text

    def test_surface_gate_precedes_the_organization_gate(self):
        h = Harness(surface_on=False)
        assert h.run(org="404").code == "github_confirm_in_slack"


class TestControlCharacterEmail:
    @pytest.mark.parametrize("surface", ["web", "mcp"])
    def test_an_email_with_a_control_character_is_identity_unresolved_before_any_claim(self, surface):
        h = Harness(surface=surface)
        request = dataclasses.replace(h.request(), email="a\n*Role:* `admin`@example.test")
        outcome = submit_email_request(request, surface_enabled=lambda: True, services=h.services())
        assert outcome.code == "github_identity_unresolved"
        assert h.called("begin_claim") == [] and h.creates == []
