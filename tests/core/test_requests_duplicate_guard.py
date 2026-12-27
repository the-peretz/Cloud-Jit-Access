"""Task 8: the duplicate-request guard's lookup and its create_request site.

The rule: same requester AND same account AND status ``pending`` -> refuse.
PER-USER, not account-wide. ``pending`` ONLY -- ``approved`` is terminal
success and ``granted`` is intermediate, and a live grant deliberately does
not block because the expiry-window re-request flow (``RequestAgainButton``)
depends on being able to ask again.

The Slack half of the guard (the second enforcement call site, in
``submission_delivery._resolve_submission_snapshot``) lives in
``tests/services/test_submission_duplicate_guard.py`` per the mirrored-test
convention.

``query_requests_by_status`` is patched on the CONSUMING module's binding
(``src.core.requests.query_requests_by_status``) because ``core.requests``
does a ``from ... import`` -- patching ``src.services.dynamo`` would be a
silent no-op. Same reasoning the ``denying_policy`` fixture in
``tests/core/test_eligibility_entry_paths.py`` spells out.
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.core import requests as core_requests
from src.core.errors import PolicyViolation
from src.models.request import AccessRequest


def _row(
    *,
    user_email="dana@acme.example",
    account_id="900000001002",
    status="pending",
    request_id=None,
    created_at="2026-08-20T10:00:00+00:00",
):
    """A persisted AccessRequest row as the by_status GSI would hydrate it."""
    record = AccessRequest.create(
        user_email=user_email,
        slack_user_id="U01ABCDEFGH",
        account_id=account_id,
        cloud_provider="aws",
        permission="ReadOnly",
        justification="investigating alert 4821",
    )
    record.status = status
    record.created_at = created_at
    if request_id is not None:
        record.request_id = request_id
    return record


def _pages(*pages, status="pending"):
    """A query_requests_by_status double: ``pages`` are served for ``status``;
    every other status is an empty single page, as the real GSI returns for an
    empty partition."""
    sequence = [(list(rows), key) for rows, key in pages]
    calls = []
    served = {"n": 0}

    def query(queried_status, *, limit=25, start_key=None):
        calls.append({"status": queried_status, "limit": limit, "start_key": start_key})
        if queried_status != status:
            return [], None
        served["n"] += 1
        return sequence[served["n"] - 1]

    query.calls = calls
    return query


def _lookup(*pages, email="dana@acme.example", account="900000001002", **kwargs):
    query = _pages(*pages, status=kwargs.pop("pages_status", "pending"))
    with patch("src.core.requests.query_requests_by_status", query):
        found = core_requests.pending_request_for_account(email, account, **kwargs)
    return found, query


class TestPendingRequestForAccount:
    def test_none_when_no_pending_requests(self):
        found, _ = _lookup(([], None))
        assert found is None

    def test_finds_the_requesters_pending_request(self):
        existing = _row()
        found, _ = _lookup(([existing], None))
        assert found is not None
        assert found.request_id == existing.request_id

    def test_ignores_another_requesters_pending_request(self):
        found, _ = _lookup(([_row(user_email="sam@acme.example")], None))
        assert found is None

    def test_ignores_another_account(self):
        found, _ = _lookup(([_row(account_id="900000001007")], None))
        assert found is None

    def test_email_comparison_is_case_insensitive(self):
        found, _ = _lookup(([_row(user_email="Dana@Acme.Example")], None))
        assert found is not None

    def test_the_query_is_keyed_on_each_blocking_status_in_order(self):
        """Keyed queries, never a post-filter over a broader read: one bounded
        by_status walk per blocking status, pending first."""
        _, query = _lookup(([], None))
        assert [c["status"] for c in query.calls] == ["pending", "processing", "grant_pending"]

    @pytest.mark.parametrize(
        "status",
        ["approved", "granted", "finalizing", "denied", "expired", "revoked", "failed", "rejected"],
    )
    def test_non_pending_statuses_do_not_block(self, status):
        """approved is TERMINAL success and granted is INTERMEDIATE -- neither
        is an open ask. A live grant deliberately does not block: the
        expiry-window re-request flow (RequestAgainButton) depends on it.

        The real query is keyed on status so such a row is never returned;
        this feeds one in anyway, so the guard stays correct even if the
        query's page ever contains one.
        """
        found, _ = _lookup(([_row(status=status)], None))
        assert found is None

    def test_a_blank_requester_email_never_matches(self):
        """core.requests.build_provisional hardcodes user_email="" for every
        source, so treating two blanks as equal would refuse an unrelated
        requester's FIRST ask."""
        found, query = _lookup(([_row(user_email="")], None), email="")
        assert found is None
        # ...and it short-circuits without spending a query at all.
        assert query.calls == []

    def test_a_blank_stored_email_never_matches_a_real_requester(self):
        found, _ = _lookup(([_row(user_email="")], None))
        assert found is None

    def test_a_blank_account_returns_none(self):
        found, query = _lookup(([_row()], None), account="")
        assert found is None
        assert query.calls == []

    def test_it_walks_past_a_page_with_no_match(self):
        existing = _row()
        found, query = _lookup(
            ([_row(user_email="sam@acme.example")], {"request_id": {"S": "r-1"}}),
            ([existing], None),
        )
        assert found is not None
        assert found.request_id == existing.request_id
        assert query.calls[1]["start_key"] == {"request_id": {"S": "r-1"}}

    def test_the_page_walk_is_bounded_per_status_and_logged_on_exhaustion(self, caplog):
        pages = [([], {"request_id": {"S": f"r-{n}"}}) for n in range(50)]
        with caplog.at_level("WARNING"):
            found, query = _lookup(*pages)
        assert found is None
        pending_calls = [c for c in query.calls if c["status"] == "pending"]
        assert len(pending_calls) == core_requests._DUPLICATE_SCAN_MAX_PAGES
        assert "duplicate" in caplog.text.lower()

    def test_it_excludes_the_named_request_inside_the_walk(self):
        """The self-exclusion MUST happen inside the walk, not in the caller.

        query_requests_by_status returns newest-first, and at the Slack seam
        the request being resolved is itself the newest pending row for
        (email, account). A caller-side ``!=`` comparison would therefore see
        only the request itself and skip the guard entirely -- the exact
        bypass this guard exists to close.
        """
        mine = _row(request_id="req-mine", created_at="2026-08-20T10:05:00+00:00")
        older = _row(request_id="req-older", created_at="2026-08-20T10:00:00+00:00")
        found, _ = _lookup(([mine, older], None), exclude_request_id="req-mine")
        assert found is not None
        assert found.request_id == "req-older"

    def test_excluding_the_only_row_finds_nothing(self):
        mine = _row(request_id="req-mine")
        found, _ = _lookup(([mine], None), exclude_request_id="req-mine")
        assert found is None

    def test_it_reads_nothing_and_writes_nothing(self):
        """PURE decision input: it reads the index and audits/writes nothing."""
        with patch("src.core.requests.audit.emit") as emit:
            found, _ = _lookup(([_row()], None))
        assert found is not None
        emit.assert_not_called()


def test_duplicate_refused_is_a_registered_audit_action():
    """ACTIONS is a CLOSED allow-list and emit() does NOT raise on an unknown
    action -- it logs a warning and returns None. Absent this registration,
    every refusal is un-audited in production while the tests stay green."""
    from src.core import audit

    assert "request.duplicate_refused" in audit.ACTIONS


def _kwargs(**overrides):
    """The create_request call shape, reused from
    tests/core/test_requests_eligibility.py.

    ``slack_user_id`` is supplied so the Slack-ID resolver -- which raises
    PolicyViolation of its own -- can never be the thing that raised.
    """
    fields = {
        "requester_email": "dana@acme.example",
        "provider": "aws",
        "account_id": "900000001002",
        "role": "ReadOnly",
        "justification": "j",
        "source": "api",
        "idempotency_token": "tok-1",
        "client": MagicMock(),
        "slack_user_id": "U12345678",
    }
    fields.update(overrides)
    return fields


class TestCreateRequestRefusesDuplicates:
    def test_duplicate_is_refused_and_names_the_blocking_request(self):
        existing = _row(request_id="req-blocking")
        with (
            patch("src.core.requests.pending_request_for_account", return_value=existing),
            pytest.raises(PolicyViolation) as caught,
        ):
            core_requests.create_request(**_kwargs())
        message = str(caught.value)
        # TOLD, not merely blocked: the id and the filing time are both named.
        assert "req-blocking" in message
        assert existing.created_at in message

    def test_refusal_happens_before_any_durable_write(self):
        with (
            patch("src.core.requests.pending_request_for_account", return_value=_row()),
            patch("src.core.requests.begin_submission") as begin,
            patch("src.services.dynamo.create_or_get_submission_request") as raw_write,
            pytest.raises(PolicyViolation),
        ):
            core_requests.create_request(**_kwargs())
        begin.assert_not_called()
        raw_write.assert_not_called()

    def test_the_refusal_is_audited(self):
        with (
            patch(
                "src.core.requests.pending_request_for_account",
                return_value=_row(request_id="req-blocking"),
            ),
            patch("src.core.requests.audit.emit") as emit,
            pytest.raises(PolicyViolation),
        ):
            core_requests.create_request(**_kwargs())

        refusals = [c for c in emit.call_args_list if c.args and c.args[0] == "request.duplicate_refused"]
        assert len(refusals) == 1
        call = refusals[0]
        assert call.args[1] == "dana@acme.example"
        assert call.args[2] == "user"
        assert call.kwargs["provider"] == "aws"
        assert call.kwargs["details"]["account_id"] == "900000001002"
        assert call.kwargs["details"]["blocking_request_id"] == "req-blocking"

    def test_the_lookup_is_called_with_the_requester_email_and_account(self):
        processed = MagicMock()
        with (
            patch(
                "src.core.requests.pending_request_for_account",
                return_value=None,
            ) as lookup,
            patch("src.core.requests.begin_submission"),
            patch("src.core.requests.resume_submission", return_value=processed),
            patch("src.core.requests.route_approval", return_value=processed),
        ):
            core_requests.create_request(**_kwargs())
        assert lookup.call_args.args[:2] == ("dana@acme.example", "900000001002")

    def test_no_duplicate_proceeds_normally(self):
        processed = MagicMock()
        with (
            patch(
                "src.core.requests.pending_request_for_account",
                return_value=None,
            ),
            patch("src.core.requests.begin_submission"),
            patch("src.core.requests.resume_submission", return_value=processed),
            patch("src.core.requests.route_approval", return_value=processed),
        ):
            result = core_requests.create_request(**_kwargs())
        assert result is processed

    def test_a_different_account_still_succeeds(self):
        """PER-USER, PER-ACCOUNT: the real lookup runs, against a pending row
        for a DIFFERENT account, and must not block."""
        processed = MagicMock()
        query = _pages(([_row(account_id="900000001007")], None))
        with (
            patch("src.core.requests.query_requests_by_status", query),
            patch("src.core.requests.begin_submission"),
            patch("src.core.requests.resume_submission", return_value=processed),
            patch("src.core.requests.route_approval", return_value=processed),
        ):
            result = core_requests.create_request(**_kwargs())
        assert result is processed

    def test_a_colleagues_pending_request_does_not_block(self):
        """PER-USER, not account-wide: one person's pending request must not
        block their colleagues. The REAL lookup runs here."""
        processed = MagicMock()
        query = _pages(([_row(user_email="sam@acme.example")], None))
        with (
            patch("src.core.requests.query_requests_by_status", query),
            patch("src.core.requests.begin_submission"),
            patch("src.core.requests.resume_submission", return_value=processed),
            patch("src.core.requests.route_approval", return_value=processed),
        ):
            result = core_requests.create_request(**_kwargs())
        assert result is processed

    def test_the_guard_runs_after_eligibility(self):
        """An ineligible requester is refused as ineligible, not as a
        duplicate: the eligibility door stays first so its message and its
        audit action are the ones the requester gets."""
        with (
            patch("src.core.requests.check_eligibility", side_effect=PolicyViolation("nope")),
            patch("src.core.requests.pending_request_for_account") as lookup,
            pytest.raises(PolicyViolation, match="nope"),
        ):
            core_requests.create_request(**_kwargs())
        lookup.assert_not_called()


class TestIdempotentReplayIsNotADuplicate:
    """A repeated Idempotency-Key must stay an idempotent SUCCESS.

    ``build_provisional`` -> ``AccessRequest.create`` writes ``status="pending"``,
    so a SUCCESSFUL first attempt leaves exactly the row this guard looks for.
    Without excluding this request's own deterministic id, a client that timed
    out and retried with the same key would get a 4xx "you already have an open
    request" instead of the same result -- turning the idempotency contract
    (``create_or_get_submission_request``) into a duplicate refusal.

    This is the api/web/mcp analogue of the Slack seam's self-exclusion, and it
    needs the real lookup running over a real pending row, because the autouse
    ``_stub_pending_request_scan`` fixture hides it.
    """

    def test_a_replayed_idempotency_token_is_not_refused(self):
        processed = MagicMock()
        # The row attempt 1 committed: same deterministic request_id the same
        # (source, token) derives, and pending, exactly as create() wrote it.
        request_id, _ = core_requests.build_idempotency_identity("api", "tok-1")
        own_row = _row(request_id=request_id)
        query = _pages(([own_row], None))
        with (
            patch("src.core.requests.query_requests_by_status", query),
            patch("src.core.requests.begin_submission"),
            patch("src.core.requests.resume_submission", return_value=processed),
            patch("src.core.requests.route_approval", return_value=processed),
        ):
            result = core_requests.create_request(**_kwargs(idempotency_token="tok-1"))
        assert result is processed

    def test_a_different_token_with_a_pending_row_is_still_refused(self):
        """The guard must still fire for a genuinely NEW ask -- the exclusion
        is scoped to this request's own id, not a blanket bypass."""
        request_id, _ = core_requests.build_idempotency_identity("api", "tok-1")
        own_row = _row(request_id=request_id)
        query = _pages(([own_row], None))
        with (
            patch("src.core.requests.query_requests_by_status", query),
            patch("src.core.requests.begin_submission"),
            pytest.raises(PolicyViolation) as caught,
        ):
            core_requests.create_request(**_kwargs(idempotency_token="tok-2"))
        assert request_id in str(caught.value)


#: An account whose catalog caps AdminPermissions at 8 hours, so a 99-hour ask
#: trips the duration ceiling.
_DURATION_ACCOUNT = {
    "cloud_provider": "tencent",
    "available_roles": [{"name": "AdminPermissions", "time_limited": True, "duration_hours": 8}],
}


class TestMalformedIdempotencyTokenPrecedence:
    """Which error wins when the request is malformed in more than one way.

    Hoisting ``build_idempotency_identity`` above the duplicate guard (so the
    guard can exclude this request's own row) also moved an error boundary:
    that function VALIDATES its inputs, raising ValueError on a blank token or
    a non-derivable source. So a caller who sends a blank Idempotency-Key AND
    an over-ask duration now hears about the key first, where previously the
    duration-ceiling PolicyViolation surfaced.

    That precedence is DELIBERATE -- a malformed idempotency key is a
    malformed request and failing fast on it is defensible -- but it was
    previously unpinned, so nothing stopped a future reorder from flipping it
    back silently. These tests pin it in both directions.
    """

    def _call(self, **overrides):
        fields = {
            "requester_email": "dana@acme.example",
            "provider": "tencent",
            "account_id": "100012345678",
            "role": "AdminPermissions",
            "justification": "j",
            "source": "api",
            "idempotency_token": "tok-1",
            "client": MagicMock(),
            "slack_user_id": "U12345678",
        }
        fields.update(overrides)
        with (
            patch("src.core.requests.get_account", return_value=_DURATION_ACCOUNT),
            patch("src.core.requests.begin_submission"),
            patch("src.core.requests.resume_submission"),
            patch("src.core.requests.route_approval"),
        ):
            return core_requests.create_request(**fields)

    def test_a_blank_token_beats_the_duration_ceiling(self):
        """Both are wrong; the malformed key is the one reported."""
        with pytest.raises(ValueError, match="idempotency_token must be a non-empty string"):
            self._call(idempotency_token="   ", requested_duration_hours=99)

    def test_a_blank_token_beats_a_duplicate_refusal(self):
        with (
            patch(
                "src.core.requests.pending_request_for_account",
                return_value=_row(request_id="req-blocking"),
            ),
            pytest.raises(ValueError, match="idempotency_token must be a non-empty string"),
        ):
            self._call(idempotency_token="")

    def test_eligibility_still_beats_a_blank_token(self):
        """The eligibility door stays FIRST of all: it is the only one of these
        that is about authorization rather than a malformed payload."""
        with (
            patch("src.core.requests.check_eligibility", side_effect=PolicyViolation("nope")),
            pytest.raises(PolicyViolation, match="nope"),
        ):
            self._call(idempotency_token="")

    def test_a_valid_token_still_reaches_the_duration_ceiling(self):
        """The fence that proves the test above is about PRECEDENCE, not about
        the duration check having been lost in the hoist."""
        with pytest.raises(PolicyViolation, match="8"):
            self._call(requested_duration_hours=99)

    def test_a_non_derivable_source_is_rejected(self):
        with pytest.raises(ValueError, match="no derivable idempotency identity"):
            self._call(source="slack")


def _ago(seconds):
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat()


class TestInFlightRequestsBlock:
    """2026-09-30: B was filed while A was `processing` and sailed through a
    pending-only guard. In-flight rows block exactly like pending ones."""

    def test_a_grant_pending_request_blocks(self):
        existing = _row(status="grant_pending")
        found, _ = _lookup(([existing], None), pages_status="grant_pending")
        assert found is not None and found.request_id == existing.request_id

    def test_a_processing_request_inside_its_lease_blocks(self):
        existing = _row(status="processing")
        existing.processing_started_at = _ago(30)
        found, _ = _lookup(([existing], None), pages_status="processing")
        assert found is not None

    def test_a_processing_request_past_its_lease_does_not_block(self):
        """D1 default: an ownerless processing row (lease expired, nobody
        reclaimed it) must not lock the requester out of that account."""
        from src.core.approvals import PROCESSING_LEASE_SECONDS

        stale = _row(status="processing")
        stale.processing_started_at = _ago(PROCESSING_LEASE_SECONDS + 60)
        found, _ = _lookup(([stale], None), pages_status="processing")
        assert found is None

    def test_a_processing_row_without_a_readable_start_blocks(self):
        """Conservative: a refused duplicate is recoverable, a duplicate grant is not."""
        existing = _row(status="processing")
        existing.processing_started_at = None
        found, _ = _lookup(([existing], None), pages_status="processing")
        assert found is not None

    @pytest.mark.parametrize("stamp", ["reconciliation_manual_review_at", "reconciliation_alerted_at"])
    def test_a_grant_pending_row_an_operator_already_owns_does_not_block(self, stamp):
        """Reconciliation never re-drives a row it alerted or sent to manual
        review, and deny only accepts pending/failed, so blocking it would lock
        the requester out of the account indefinitely."""
        owned = _row(status="grant_pending")
        setattr(owned, stamp, _ago(3600))
        found, _ = _lookup(([owned], None), pages_status="grant_pending")
        assert found is None

    def test_an_owned_grant_pending_row_does_not_hide_a_live_one_behind_it(self):
        owned = _row(status="grant_pending", request_id="req-owned")
        owned.reconciliation_manual_review_at = _ago(3600)
        live = _row(status="grant_pending", request_id="req-live")
        found, _ = _lookup(([owned, live], None), pages_status="grant_pending")
        assert found is not None and found.request_id == "req-live"

    def test_a_pending_row_stamped_with_a_stale_review_marker_still_blocks(self):
        """The skip is grant_pending-only; it must not widen to pending."""
        pending = _row(status="pending")
        pending.reconciliation_manual_review_at = _ago(3600)
        found, _ = _lookup(([pending], None))
        assert found is not None

    def test_the_own_row_is_excluded_even_when_in_flight(self):
        """An Idempotency-Key replay whose first attempt is now `processing`
        must still replay, not be refused by its own row."""
        mine = _row(status="processing", request_id="req-mine")
        mine.processing_started_at = _ago(5)
        found, _ = _lookup(([mine], None), pages_status="processing", exclude_request_id="req-mine")
        assert found is None


class TestIncidentRegression20260930:
    def test_b_is_refused_while_a_is_processing(self):
        """A: joel, AWS 900000001003 DevAdministratorAccess, auto-approved and
        in flight. B: same requester and account, 3 s later, via the web."""
        a = _row(
            user_email="joel@acme.example",
            account_id="900000001003",
            status="processing",
            request_id="e96e0ae3-0000-5000-8000-000000000000",
        )
        a.permission = "DevAdministratorAccess"
        a.processing_started_at = _ago(3)
        query = _pages(([a], None), status="processing")
        with (
            patch("src.core.requests.query_requests_by_status", query),
            patch("src.core.requests.begin_submission") as begin,
            pytest.raises(PolicyViolation) as caught,
        ):
            core_requests.create_request(
                **_kwargs(
                    requester_email="joel@acme.example",
                    account_id="900000001003",
                    role="DevAdministratorAccess",
                    source="web",
                    idempotency_token="tok-b",
                )
            )
        begin.assert_not_called()
        message = str(caught.value)
        assert a.request_id in message
        assert "being granted right now" in message

    def test_a_pending_blocker_keeps_todays_exact_copy(self):
        existing = _row(request_id="req-blocking")
        with (
            patch("src.core.requests.pending_request_for_account", return_value=existing),
            pytest.raises(PolicyViolation) as caught,
        ):
            core_requests.create_request(**_kwargs())
        assert str(caught.value) == (
            "You already have an open request for account 900000001002 "
            f"(request req-blocking, submitted {existing.created_at}). "
            "Wait for it to be approved or denied before asking again."
        )
