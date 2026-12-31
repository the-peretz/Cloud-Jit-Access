"""Shared fixtures for ``tests/core/``.

``fake_dynamo`` is an in-memory stand-in for the small slice of
``src.services.dynamo`` that ``src.core.agent_grants`` calls: request
CRUD/query plus the conditional slot and decision-transition helpers. It
implements the SAME conditional put/update/delete semantics the real
DynamoDB-backed functions provide (a failed condition returns False/raises
where the real function does, never crashes differently) so
``agent_grants``'s replay/race logic exercises real branches, not a mock
that always says yes.

Deliberately narrow: only the functions ``agent_grants.py`` actually calls
are faked. A test that needs a collaborator this fixture does not cover
patches it directly, exactly like every other fixture in this package.
"""

import copy
from datetime import datetime, timezone
from unittest.mock import patch

import pytest


class _FakeDynamo:
    """In-memory access_requests table + agent-slot rows."""

    def __init__(self):
        self.requests: dict[str, object] = {}
        self.slots: dict[str, dict] = {}

    # -- request CRUD/query -------------------------------------------------

    def save_access_request(self, request) -> None:
        self.requests[request.request_id] = copy.deepcopy(request)

    def get_access_request(self, request_id: str, *, consistent: bool = False):
        stored = self.requests.get(request_id)
        return copy.deepcopy(stored) if stored is not None else None

    def query_requests_by_status(self, status: str, *, limit: int = 25, start_key=None):
        matches = [r for r in self.requests.values() if r.status == status]
        # Newest first, matching the real by_status GSI's ScanIndexForward=False.
        matches.sort(key=lambda r: r.created_at, reverse=True)
        return [copy.deepcopy(r) for r in matches[:limit]], None

    # -- Task 12: rolling per-user request limits ----------------------------
    #
    # No page cap here (the fake table is an in-memory dict, not a paged
    # DynamoDB query) -- so this fake can never itself exercise the
    # truncation/fail-open/rate_limit_degraded path. That path is real
    # DynamoDB pagination behavior and is covered by the moto-backed tests
    # in tests/test_dynamo.py instead (TestAgentRequestRollingLimitQueries),
    # which monkeypatch dynamo.AGENT_REQUEST_COUNT_MAX_PAGES down to force it
    # deterministically.

    def _countable_agent_requests_since(self, email: str, since_iso: str):
        # Imports (not a duplicated literal) the real countable-status tuple
        # -- an earlier version of this fake hard-coded a copy "so it fails
        # loudly if the two diverge", which is backwards: a duplicated
        # literal diverges SILENTLY (nothing here would notice
        # dynamo.AGENT_REQUEST_COUNTABLE_STATUSES changing), giving every
        # rolling-limit unit test in this file false confidence. Importing
        # the real tuple makes divergence structurally impossible instead.
        from src.services.dynamo import AGENT_REQUEST_COUNTABLE_STATUSES

        wanted = email.strip().casefold() if isinstance(email, str) else ""
        if not wanted:
            return []
        return [
            r
            for r in self.requests.values()
            if r.grant_kind == "agent_session"
            and r.status in AGENT_REQUEST_COUNTABLE_STATUSES
            and (r.user_email or "").strip().casefold() == wanted
            and isinstance(r.created_at, str)
            and r.created_at > since_iso
        ]

    def count_agent_requests_since(self, email: str, since_iso: str) -> tuple[int, bool]:
        # truncated is always False here -- see the module-level note above.
        return len(self._countable_agent_requests_since(email, since_iso)), False

    def nth_oldest_agent_request_created_at_since(self, email: str, since_iso: str, n: int):
        created_ats = sorted(r.created_at for r in self._countable_agent_requests_since(email, since_iso))
        if not isinstance(n, int) or n < 1 or n > len(created_ats):
            return None
        return created_ats[n - 1]

    # -- agent DM slot --------------------------------------------------------

    @staticmethod
    def _slot_key(email: str) -> str:
        # Casefolded, mirroring the real dynamo._agent_dm_slot_key -- the
        # dedupe walk also casefolds user_email, and the two must agree or
        # "Dev@Acme.Example" and "dev@acme.example" claim separate slots
        # for what is really one owner.
        return f"agent-slot#{email.strip().casefold() if isinstance(email, str) else email}"

    def claim_agent_dm_slot(self, email: str, request_id: str) -> bool:
        key = self._slot_key(email)
        if key in self.slots:
            return False
        # No "status" attribute on this row, mirroring the real helper --
        # tests assert on this to pin the sparse-GSI leak guard. claimed_at
        # mirrors the real dynamo.claim_agent_dm_slot, which always stamps
        # this fresh at claim time -- the self-heal path's fallback staleness
        # check reads it when the holder's own request row is malformed.
        self.slots[key] = {
            "request_id": key,
            "held_by": request_id,
            "claimed_at": datetime.now(timezone.utc).isoformat(),
        }
        return True

    def get_agent_dm_slot(self, email: str) -> dict | None:
        row = self.slots.get(self._slot_key(email))
        if row is None:
            return None
        return {"held_by": row.get("held_by"), "claimed_at": row.get("claimed_at")}

    def delete_agent_dm_slot_if_orphaned(self, email: str, held_by: str) -> bool:
        key = self._slot_key(email)
        row = self.slots.get(key)
        if row is not None and row["held_by"] == held_by:
            del self.slots[key]
            return True
        return False

    def release_agent_dm_slot(self, email: str, request_id: str) -> None:
        key = self._slot_key(email)
        row = self.slots.get(key)
        if row is not None and row["held_by"] == request_id:
            del self.slots[key]
        # Conditional-failure-equivalent (wrong holder, already released) is
        # swallowed, exactly like the real DeleteItem's ConditionExpression.

    # -- generic status transition (used for deny + timeout) -----------------

    def transition_request_status(
        self, request_id: str, *, expected_statuses, status: str, resolved: bool = False, **_kwargs
    ) -> bool:
        request = self.requests.get(request_id)
        if request is None or request.status not in expected_statuses:
            return False
        request.status = status
        if resolved:
            request.resolved_at = "resolved"
        return True

    # -- agent-specific decision transitions ----------------------------------

    def transition_agent_owner_decision(
        self,
        request_id: str,
        *,
        expected_status: str,
        next_status: str,
        owner_confirmed_by: str,
        owner_confirmed_at: str,
        resolved: bool,
        denial_reason: str | None = None,
    ) -> bool:
        request = self.requests.get(request_id)
        if request is None or request.status != expected_status:
            return False
        request.status = next_status
        request.owner_confirmation_status = next_status
        request.owner_confirmed_by = owner_confirmed_by
        request.owner_confirmed_at = owner_confirmed_at
        if denial_reason is not None:
            request.denial_reason = denial_reason
        if resolved:
            request.resolved_at = "resolved"
        return True

    def transition_agent_admin_decision(
        self,
        request_id: str,
        *,
        expected_status: str,
        next_status: str,
        admin_approver_id: str,
        admin_decided_at: str,
        denial_reason: str | None = None,
    ) -> bool:
        request = self.requests.get(request_id)
        if request is None or request.status != expected_status:
            return False
        request.status = next_status
        request.admin_decision_status = next_status
        request.admin_approver_id = admin_approver_id
        request.admin_decided_at = admin_decided_at
        if denial_reason is not None:
            request.denial_reason = denial_reason
        request.resolved_at = "resolved"
        return True


@pytest.fixture
def fake_dynamo():
    """Patch every dynamo collaborator ``src.core.agent_grants`` calls.

    Patched on ``src.core.agent_grants.dynamo_service`` -- the module object
    ``agent_grants`` holds via ``from src.services import dynamo as
    dynamo_service`` -- so every call site inside ``agent_grants`` resolves
    through the fake without needing per-function ``@patch`` decorators in
    every test.
    """
    fake = _FakeDynamo()
    with (
        patch("src.core.agent_grants.dynamo_service.save_access_request", side_effect=fake.save_access_request),
        patch("src.core.agent_grants.dynamo_service.get_access_request", side_effect=fake.get_access_request),
        patch(
            "src.core.agent_grants.dynamo_service.query_requests_by_status", side_effect=fake.query_requests_by_status
        ),
        patch(
            "src.core.agent_grants.dynamo_service.count_agent_requests_since",
            side_effect=fake.count_agent_requests_since,
        ),
        patch(
            "src.core.agent_grants.dynamo_service.nth_oldest_agent_request_created_at_since",
            side_effect=fake.nth_oldest_agent_request_created_at_since,
        ),
        patch("src.core.agent_grants.dynamo_service.claim_agent_dm_slot", side_effect=fake.claim_agent_dm_slot),
        patch("src.core.agent_grants.dynamo_service.get_agent_dm_slot", side_effect=fake.get_agent_dm_slot),
        patch(
            "src.core.agent_grants.dynamo_service.delete_agent_dm_slot_if_orphaned",
            side_effect=fake.delete_agent_dm_slot_if_orphaned,
        ),
        patch("src.core.agent_grants.dynamo_service.release_agent_dm_slot", side_effect=fake.release_agent_dm_slot),
        patch(
            "src.core.agent_grants.dynamo_service.transition_request_status", side_effect=fake.transition_request_status
        ),
        patch(
            "src.core.agent_grants.dynamo_service.transition_agent_owner_decision",
            side_effect=fake.transition_agent_owner_decision,
        ),
        patch(
            "src.core.agent_grants.dynamo_service.transition_agent_admin_decision",
            side_effect=fake.transition_agent_admin_decision,
        ),
    ):
        yield fake
