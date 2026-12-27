"""A second identical request within two minutes of an identical grant is refused.

Incident 2026-11-02: two Slack Re-request clicks 13 s apart produced two
auto-approved grants for ONE Identity Center assignment and two expiry
schedules. The only discriminator in prod data is elapsed time: extensions are
>= 10 min apart, every double submit < 60 s. Decision D2 (approved/granted do
not block in general) stays true; this rule is time-bounded.

``query_requests_by_status_created_after`` is patched on the consuming module
(``src.core.requests``), as the duplicate-guard tests do.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.core import requests as core_requests
from src.core.errors import PolicyViolation
from src.models.request import AccessRequest

NOW = datetime(2026, 11, 2, 4, 18, 5, tzinfo=timezone.utc)
EMAIL = "dana@acme.example"
ACCOUNT = "900000001009"
PERMISSION = "DevAdministratorAccess"


def _row(
    *,
    status="approved",
    age_seconds=13,
    user_email=EMAIL,
    account_id=ACCOUNT,
    permission=PERMISSION,
    cloud_provider="aws",
    request_id="req-earlier",
    expires_at="2026-11-02T08:17:52+00:00",
):
    record = AccessRequest.create(
        user_email=user_email,
        slack_user_id="U01ABCDEFGH",
        account_id=account_id,
        cloud_provider=cloud_provider,
        permission=permission,
        justification="j",
    )
    record.request_id = request_id
    record.status = status
    record.created_at = (NOW - timedelta(seconds=age_seconds)).isoformat()
    record.expires_at = expires_at
    return record


def _index(*rows):
    """A by_status GSI double honouring the status key and the created_at bound."""
    calls = []

    def query(status, created_after_iso, *, limit=100, start_key=None):
        calls.append({"status": status, "created_after": created_after_iso, "limit": limit})
        return [r for r in rows if r.status == status and r.created_at > created_after_iso], None

    query.calls = calls
    return query


def _consistent(*rows):
    """get_access_request(consistent=True) double: the current row by id."""
    by_id = {r.request_id: r for r in rows}
    return lambda request_id, consistent=False: by_id.get(request_id)


def _find(*rows, **kwargs):
    query = _index(*rows)
    args = {"exclude_request_id": "req-new", "now": NOW}
    args.update(kwargs)
    with (
        patch("src.core.requests.query_requests_by_status_created_after", query),
        patch("src.core.requests.get_access_request", _consistent(*rows)),
    ):
        found = core_requests.recent_identical_request(EMAIL, "aws", ACCOUNT, PERMISSION, **args)
    return found, query


@pytest.mark.parametrize("recent_identical_flag_state", ["on"], indirect=True)
class TestLookup:
    @pytest.fixture(autouse=True)
    def _flag(self, recent_identical_flag_state):
        pass

    @pytest.mark.parametrize("status", ["approved", "granted", "finalizing", "grant_pending"])
    def test_a_recent_identical_request_is_found(self, status):
        found, _ = _find(_row(status=status))
        assert found is not None and found.request_id == "req-earlier"

    def test_a_processing_row_with_a_live_lease_is_found(self):
        with patch("src.core.approvals.processing_lease_is_live", return_value=True):
            found, _ = _find(_row(status="processing"))
        assert found is not None

    def test_a_processing_row_with_a_dead_lease_does_not_block(self):
        with patch("src.core.approvals.processing_lease_is_live", return_value=False):
            found, _ = _find(_row(status="processing"))
        assert found is None

    @pytest.mark.parametrize("status", ["denied", "failed", "expired", "revoked", "rejected", "pending"])
    def test_other_statuses_do_not_block(self, status):
        found, _ = _find(_row(status=status))
        assert found is None

    def test_an_identical_request_121_seconds_old_is_allowed(self):
        found, _ = _find(_row(age_seconds=121))
        assert found is None

    def test_an_identical_request_exactly_120_seconds_old_is_allowed(self):
        """The cutoff is a strict created_at > now - 120 s: the boundary itself is allowed."""
        found, _ = _find(_row(age_seconds=120))
        assert found is None

    def test_a_hit_the_consistent_read_contradicts_does_not_refuse(self):
        """The GSI is eventually consistent: the row was revoked a moment ago."""
        stale = _row(status="approved")
        current = _row(status="revoked")
        query = _index(stale)
        with (
            patch("src.core.requests.query_requests_by_status_created_after", query),
            patch("src.core.requests.get_access_request", _consistent(current)),
        ):
            found = core_requests.recent_identical_request(EMAIL, "aws", ACCOUNT, PERMISSION, now=NOW)
        assert found is None

    def test_a_hit_that_no_longer_exists_does_not_refuse(self):
        query = _index(_row())
        with (
            patch("src.core.requests.query_requests_by_status_created_after", query),
            patch("src.core.requests.get_access_request", _consistent()),
        ):
            assert core_requests.recent_identical_request(EMAIL, "aws", ACCOUNT, PERMISSION, now=NOW) is None

    def test_the_returned_row_is_the_consistent_one(self):
        found, _ = _find(_row())
        assert found.request_id == "req-earlier"

    def test_an_identical_request_119_seconds_old_is_refused(self):
        found, _ = _find(_row(age_seconds=119))
        assert found is not None

    def test_the_window_is_120_seconds(self):
        assert core_requests.RECENT_IDENTICAL_WINDOW_SECONDS == 120

    def test_the_query_is_bounded_by_created_at(self):
        _, query = _find()
        assert {c["created_after"] for c in query.calls} == {(NOW - timedelta(seconds=120)).isoformat()}
        assert {c["status"] for c in query.calls} == {
            "approved",
            "granted",
            "finalizing",
            "processing",
            "grant_pending",
        }

    def test_a_different_permission_is_allowed(self):
        found, _ = _find(_row(permission="ReadOnlyAccess"))
        assert found is None

    def test_a_different_account_is_allowed(self):
        found, _ = _find(_row(account_id="900000001007"))
        assert found is None

    def test_a_different_provider_is_allowed(self):
        found, _ = _find(_row(cloud_provider="tencent"))
        assert found is None

    def test_a_different_user_is_allowed(self):
        found, _ = _find(_row(user_email="sam@acme.example"))
        assert found is None

    def test_email_matches_case_insensitively(self):
        found, _ = _find(_row(user_email="Dana@Acme.Example"))
        assert found is not None

    def test_the_request_itself_is_excluded(self):
        found, _ = _find(_row(request_id="req-new"))
        assert found is None

    def test_only_an_older_row_counts_when_a_reference_is_given(self):
        newer = _row(age_seconds=5)
        found, _ = _find(newer, before_created_at=(NOW - timedelta(seconds=10)).isoformat())
        assert found is None

    def test_a_blank_requester_never_matches_and_costs_no_query(self):
        query = _index(_row(user_email=""))
        with patch("src.core.requests.query_requests_by_status_created_after", query):
            found = core_requests.recent_identical_request("", "aws", ACCOUNT, PERMISSION, now=NOW)
        assert found is None and query.calls == []


class TestFlag:
    @pytest.mark.parametrize("recent_identical_flag_state", ["never_enabled", "killed"], indirect=True)
    def test_off_and_killed_do_no_lookup_at_all(self, recent_identical_flag_state):
        query = _index(_row())
        with patch("src.core.requests.query_requests_by_status_created_after", query):
            found = core_requests.recent_identical_request(EMAIL, "aws", ACCOUNT, PERMISSION, now=NOW)
        assert found is None
        assert query.calls == []

    @pytest.mark.parametrize("recent_identical_flag_state", ["on"], indirect=True)
    def test_on_looks_up(self, recent_identical_flag_state):
        found, _ = _find(_row())
        assert found is not None


def _kwargs(**overrides):
    fields = {
        "requester_email": EMAIL,
        "provider": "aws",
        "account_id": ACCOUNT,
        "role": PERMISSION,
        "justification": "j",
        "source": "web",
        "idempotency_token": "tok-1",
        "client": MagicMock(),
        "slack_user_id": "U12345678",
    }
    fields.update(overrides)
    return fields


def _create(*rows, **overrides):
    processed = MagicMock()
    pending = overrides.pop("pending", None)
    # First walk finds the pending blocker (if any); the "any OTHER blocker" walk finds none.
    lookups = [pending, None] if pending is not None else [None]
    with (
        patch("src.core.requests.query_requests_by_status_created_after", _index(*rows)),
        patch("src.core.requests.get_access_request", _consistent(*rows)),
        patch("src.core.requests._utc_now", return_value=NOW),
        patch("src.core.requests.pending_request_for_account", side_effect=lookups),
        patch("src.core.requests.begin_submission") as begin,
        patch("src.core.requests.resume_submission", return_value=processed),
        patch("src.core.requests.route_approval", return_value=processed),
    ):
        result = core_requests.create_request(**_kwargs(**overrides))
    return result, processed, begin


@pytest.mark.parametrize("recent_identical_flag_state", ["on"], indirect=True)
class TestCreateRequestSite:
    def test_a_double_submit_is_refused_naming_the_earlier_request(self, recent_identical_flag_state):
        with pytest.raises(PolicyViolation) as caught:
            _create(_row(status="granted"))
        message = str(caught.value)
        assert "req-earlier" in message
        assert PERMISSION in message and ACCOUNT in message
        assert "granted" in message
        assert "2026-11-02T08:17:52+00:00" in message
        assert "not submitted twice" in message

    def test_the_message_omits_expiry_when_unknown(self, recent_identical_flag_state):
        with pytest.raises(PolicyViolation) as caught:
            _create(_row(expires_at=None))
        assert "expires" not in str(caught.value)

    def test_the_refusal_is_audited_with_its_reason_and_precedes_any_write(self, recent_identical_flag_state):
        with (
            patch("src.core.requests.audit.emit") as emit,
            patch("src.core.requests.begin_submission") as begin,
            pytest.raises(PolicyViolation),
        ):
            _create(_row())
        refusals = [c for c in emit.call_args_list if c.args and c.args[0] == "request.duplicate_refused"]
        assert len(refusals) == 1
        details = refusals[0].kwargs["details"]
        assert details["reason"] == "recent_identical_grant"
        assert details["blocking_request_id"] == "req-earlier"
        assert details["role"] == PERMISSION and details["account_id"] == ACCOUNT
        begin.assert_not_called()

    def test_an_extension_121_seconds_later_proceeds(self, recent_identical_flag_state):
        result, processed, _ = _create(_row(age_seconds=121))
        assert result is processed

    def test_a_different_permission_proceeds(self, recent_identical_flag_state):
        result, processed, _ = _create(_row(permission="ReadOnlyAccess"))
        assert result is processed

    def test_a_different_user_proceeds(self, recent_identical_flag_state):
        result, processed, _ = _create(_row(user_email="sam@acme.example"))
        assert result is processed

    def test_a_replaceable_pending_row_cannot_bypass_the_rule(self, recent_identical_flag_state):
        pending = _row(status="pending", request_id="req-pending")
        pending.source = "mcp"
        with (
            patch("src.core.requests.replacement_permitted", return_value=True),
            pytest.raises(PolicyViolation) as caught,
        ):
            _create(_row(status="approved"), pending=pending)
        assert "req-earlier" in str(caught.value)

    def test_an_idempotent_replay_of_the_same_request_is_not_refused(self, recent_identical_flag_state):
        request_id, _ = core_requests.build_idempotency_identity("web", "tok-1")
        result, processed, _ = _create(_row(request_id=request_id))
        assert result is processed


@pytest.mark.parametrize("recent_identical_flag_state", ["never_enabled", "killed"], indirect=True)
def test_flag_off_or_killed_create_request_is_unchanged(recent_identical_flag_state):
    result, processed, _ = _create(_row())
    assert result is processed
