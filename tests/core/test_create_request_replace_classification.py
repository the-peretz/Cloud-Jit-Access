"""create_request is CLASSIFY-ONLY for replacement (M1): a replaceable pending
mcp/api blocker falls through to begin_submission; everything else is refused
pre-write exactly as today. The write happens at the seam."""

from unittest.mock import MagicMock, patch

import pytest

from src.api.principal import OAUTH_ACTOR_TYPE, principal_from_oauth_token_record
from src.core import requests as core_requests
from src.core.errors import PolicyViolation
from src.models.request import AccessRequest

REQUESTER = "dana@acme.example"


def _row(*, request_id="req-old", status="pending", source="mcp", created_at="2026-09-06T11:02:00+00:00"):
    record = AccessRequest.create(
        user_email=REQUESTER,
        slack_user_id="U01ABCDEFGH",
        account_id="900000001002",
        cloud_provider="aws",
        permission="AdministratorAccess",
        justification="renewal bot",
        request_id=request_id,
        source=source,
    )
    record.status = status
    record.created_at = created_at
    return record


def _query(rows):
    def query(status, *, limit=25, start_key=None):
        return [r for r in rows if r.status == status], None

    return query


def _console_principal(email=REQUESTER):
    """A REAL first-party OAuth principal -- never a hand-written actor_type
    (c28b0d6's tests used actor_type="user", which no console request carries)."""
    return principal_from_oauth_token_record({"email": email, "first_party": True, "session_id": "s"}, admin_emails=[])


def _create(rows, *, principal=None, requester_email=REQUESTER, source="web"):
    principal = principal or _console_principal()
    processed = MagicMock()
    with (
        patch("src.core.requests.check_eligibility"),
        patch("src.core.requests.query_requests_by_status", _query(rows)),
        patch("src.core.requests.begin_submission") as begin,
        patch("src.core.requests.resume_submission", return_value=processed),
        patch("src.core.requests.route_approval", return_value=processed),
        patch("src.core.requests.audit.emit") as emit,
    ):
        core_requests.create_request(
            requester_email=requester_email,
            provider="aws",
            account_id="900000001002",
            role="ReadOnly",
            justification="j",
            source=source,
            idempotency_token="tok-1",
            client=MagicMock(),
            slack_user_id="U01ABCDEFGH",
            actor=principal.actor,
            actor_type=principal.actor_type,
        )
    return begin, emit


def test_the_core_literal_matches_the_api_constant():
    """core may not import src.api (tests/core/test_layering.py), so the
    literal is pinned to the real constant here."""
    assert core_requests._OAUTH_ACTOR_TYPE == OAUTH_ACTOR_TYPE


@pytest.mark.parametrize("replace_flag_state", ["on"], indirect=True)
class TestFlagOn:
    def test_a_console_request_falls_through_and_is_stamped(self, replace_flag_state):
        begin, emit = _create([_row()])
        begin.assert_called_once()
        assert begin.call_args.kwargs["self_submitted"] is True
        assert not [c for c in emit.call_args_list if c.args[0] == "request.duplicate_refused"]

    def test_an_admin_filing_on_behalf_of_someone_is_refused_and_their_row_survives(self, replace_flag_state):
        """Case 13 (T4.1). The admin is a real OAuth principal on the admin list."""
        admin = principal_from_oauth_token_record(
            {"email": "admin@acme.example", "first_party": True, "session_id": "s"},
            admin_emails=["admin@acme.example"],
        )
        with pytest.raises(PolicyViolation):
            _create([_row()], principal=admin)

    def test_an_api_key_caller_is_never_self(self, replace_flag_state):
        with pytest.raises(PolicyViolation):
            with (
                patch("src.core.requests.check_eligibility"),
                patch("src.core.requests.query_requests_by_status", _query([_row()])),
            ):
                core_requests.create_request(
                    requester_email=REQUESTER,
                    provider="aws",
                    account_id="900000001002",
                    role="ReadOnly",
                    justification="j",
                    source="api",
                    idempotency_token="tok-1",
                    client=MagicMock(),
                    slack_user_id="U01ABCDEFGH",
                    actor="key-123",
                    actor_type="api_key",
                )

    def test_an_mcp_caller_never_replaces_even_as_itself(self, replace_flag_state):
        principal = principal_from_oauth_token_record({"email": REQUESTER, "first_party": False}, admin_emails=[])
        with pytest.raises(PolicyViolation):
            _create([_row()], principal=principal, source="mcp")

    def test_a_case_mismatched_self_is_still_self(self, replace_flag_state):
        """Case 14: casefold."""
        begin, _ = _create([_row()], principal=_console_principal("Dana@Acme.Example"))
        begin.assert_called_once()

    def test_a_second_blocker_still_refuses_and_is_named(self, replace_flag_state):
        """Correction 6: a replaceable pending row must not mask an in-flight one."""
        in_flight = _row(request_id="req-granting", status="grant_pending", source="web")
        with pytest.raises(PolicyViolation, match="req-granting"):
            _create([_row(), in_flight])

    def test_a_processing_automated_row_is_an_admin_decision_and_refuses(self, replace_flag_state):
        from datetime import datetime, timezone

        claimed = _row(status="processing")
        claimed.processing_started_at = datetime.now(timezone.utc).isoformat()
        with pytest.raises(PolicyViolation, match="being granted right now"):
            _create([claimed])

    def test_a_failed_automated_row_never_blocks_or_is_replaced(self, replace_flag_state):
        """Case 10: failed is not in DUPLICATE_BLOCKING_STATUSES, so it neither
        blocks nor is touched -- the new request proceeds on its own."""
        begin, _ = _create([_row(status="failed")])
        begin.assert_called_once()


@pytest.mark.parametrize("replace_flag_state", ["never_enabled", "killed"], indirect=True)
def test_flag_off_is_todays_zero_write_refusal(replace_flag_state):
    with pytest.raises(PolicyViolation, match="req-old"):
        with (
            patch("src.core.requests.check_eligibility"),
            patch("src.core.requests.query_requests_by_status", _query([_row()])),
            patch("src.core.requests.begin_submission") as begin,
        ):
            principal = _console_principal()
            core_requests.create_request(
                requester_email=REQUESTER,
                provider="aws",
                account_id="900000001002",
                role="ReadOnly",
                justification="j",
                source="web",
                idempotency_token="tok-1",
                client=MagicMock(),
                slack_user_id="U01ABCDEFGH",
                actor=principal.actor,
                actor_type=principal.actor_type,
            )
    begin.assert_not_called()


@pytest.mark.parametrize("replace_flag_state", ["never_enabled"], indirect=True)
def test_the_stamp_is_written_even_while_dark(replace_flag_state):
    begin, _ = _create([])
    assert begin.call_args.kwargs["self_submitted"] is True


def test_on_behalf_requests_are_never_stamped():
    admin = principal_from_oauth_token_record(
        {"email": "admin@acme.example", "first_party": True}, admin_emails=["admin@acme.example"]
    )
    begin, _ = _create([], principal=admin)
    assert begin.call_args.kwargs["self_submitted"] is None


@pytest.mark.parametrize("replace_flag_state", ["on"], indirect=True)
def test_the_second_walk_excludes_the_target_with_a_tuple(replace_flag_state):
    """Carried review item: also_exclude must be a tuple (a bare str would be
    splatted into characters) and must name the replace target."""
    calls = []
    real = core_requests.pending_request_for_account

    def spy(*args, **kwargs):
        calls.append(kwargs)
        return real(*args, **kwargs)

    with patch("src.core.requests.pending_request_for_account", spy):
        begin, _ = _create([_row()])
    begin.assert_called_once()
    assert len(calls) == 2
    assert calls[1]["also_exclude"] == ("req-old",)
    assert isinstance(calls[1]["also_exclude"], tuple)


def test_only_a_web_source_is_stamped_even_for_an_oauth_self_caller():
    principal = principal_from_oauth_token_record({"email": REQUESTER, "first_party": False}, admin_emails=[])
    begin, _ = _create([], principal=principal, source="mcp")
    assert begin.call_args.kwargs["self_submitted"] is None


@pytest.mark.parametrize("actor_type", ["api_key", "user", None, ""])
def test_a_non_oauth_actor_type_is_never_self_even_when_the_actor_matches(actor_type):
    assert core_requests.submitted_by_requester(REQUESTER, actor_type, REQUESTER) is False
