"""Tests for src.core.requests -- submission entry points over the durable machinery."""

import uuid
from unittest.mock import MagicMock, patch

import pytest

from src.core import requests as core_requests
from src.core.errors import IdempotencyConflict
from src.models.request import AccessRequest


def _fields(**overrides):
    identity = overrides.pop("submission_identity", "identity-1")
    fields = {
        "request_id": str(uuid.uuid5(uuid.NAMESPACE_URL, identity)),
        "submission_identity": identity,
        "slack_user_id": "U12345678",
        "provider": "tencent",
        "account_id": "100012345678",
        "role": "AdminPermissions",
        "justification": "Need access for debugging",
    }
    fields.update(overrides)
    return fields


class _FakeTable:
    """Records every submission put, reconciling like create_or_get_submission_request."""

    def __init__(self):
        self.stored = {}
        self.calls = []

    def __call__(self, request):
        self.calls.append(request)
        existing = self.stored.get(request.request_id)
        if existing is None:
            self.stored[request.request_id] = request
            return request, True
        immutable = (
            "submission_identity",
            "slack_user_id",
            "account_id",
            "cloud_provider",
            "permission",
            "justification",
        )
        if any(getattr(existing, name) != getattr(request, name) for name in immutable):
            raise ValueError("existing request does not match immutable submission payload")
        return existing, False


class TestSources:
    def test_sources_frozenset_contents(self):
        assert core_requests.SOURCES == frozenset({"slack", "web", "api", "mcp", "scim"})


class TestBeginSubmission:
    def test_idempotent_begin_same_token_twice_puts_once_and_returns_stored(self):
        persist = _FakeTable()
        first = core_requests.begin_submission(**_fields(), _persist=persist)
        second = core_requests.begin_submission(**_fields(), _persist=persist)

        assert len(persist.stored) == 1
        assert first.request_id == second.request_id
        # The second call returns the STORED record, not a fresh provisional.
        assert second is persist.stored[first.request_id]
        assert second.created_at == first.created_at

    def test_same_token_different_payload_raises_idempotency_conflict(self):
        persist = _FakeTable()
        core_requests.begin_submission(**_fields(), _persist=persist)

        with pytest.raises(IdempotencyConflict):
            core_requests.begin_submission(
                **_fields(justification="A totally different reason"),
                _persist=persist,
            )

    def test_begin_submission_makes_exactly_one_dynamo_call(self):
        """R8: handle_details_submission runs before ack() inside a 3s budget."""
        persist = MagicMock(side_effect=lambda request: (request, True))
        with (
            patch("src.services.dynamo.get_access_request") as dynamo_read,
            patch("src.services.submission_delivery.get_access_request") as delivery_read,
            patch("src.services.dynamo.create_or_get_submission_request") as unrouted_persist,
        ):
            core_requests.begin_submission(**_fields(), _persist=persist)

        assert persist.call_count == 1
        # Proves "exactly one": no extra strong read sneaks onto the happy path
        # through either binding of get_access_request, and no second write.
        dynamo_read.assert_not_called()
        delivery_read.assert_not_called()
        unrouted_persist.assert_not_called()

    def test_begin_submission_returns_provisional_shaped_record(self):
        persist = _FakeTable()
        request = core_requests.begin_submission(**_fields(), _persist=persist)

        assert isinstance(request, AccessRequest)
        assert request.user_email == ""
        assert request.status == "pending"
        assert request.submission_delivery_status == "initializing"
        assert request.submission_delivered_destinations == []
        assert request.cloud_provider == "tencent"
        assert request.permission == "AdminPermissions"

    def test_begin_submission_defaults_source_to_slack(self):
        """The Slack modal adapters call begin_submission without overriding
        source, relying on its default. Prove that default is "slack" and
        that it is what actually gets persisted on the provisional record --
        this is the modal-submission-writes-source assertion Task 7 requires.
        """
        persist = _FakeTable()
        request = core_requests.begin_submission(**_fields(), _persist=persist)

        assert request.source == "slack"
        assert request.to_item()["source"] == "slack"
        assert persist.stored[request.request_id].source == "slack"

    def test_begin_submission_rejects_unknown_source(self):
        with pytest.raises(ValueError):
            core_requests.begin_submission(**_fields(), source="carrier-pigeon", _persist=_FakeTable())

    def test_begin_submission_persists_source(self):
        """Task 7: source is now a real persisted field, not just validated."""
        persist = _FakeTable()
        request = core_requests.begin_submission(**_fields(), source="api", _persist=persist)
        assert request.to_item()["source"] == "api"
        assert persist.stored[request.request_id].source == "api"

    def test_begin_submission_propagates_non_conflict_errors_unwrapped(self):
        persist = MagicMock(side_effect=RuntimeError("Dynamo unavailable"))
        with pytest.raises(RuntimeError, match="Dynamo unavailable"):
            core_requests.begin_submission(**_fields(), _persist=persist)

    def test_begin_submission_tolerates_non_tuple_persist_result(self):
        """Legacy/mocked persist doubles may not return the (request, created) pair."""
        persist = MagicMock(return_value=MagicMock())
        request = core_requests.begin_submission(**_fields(), _persist=persist)
        assert isinstance(request, AccessRequest)
        assert request.request_id == _fields()["request_id"]


class TestResumeSubmission:
    def test_resume_delegates_to_process_submission_request(self):
        client = MagicMock()
        processed = MagicMock()
        expected = MagicMock()
        with patch(
            "src.services.submission_delivery.process_submission_request",
            return_value=processed,
        ) as process:
            result = core_requests.resume_submission(client, "req-1", expected=expected, owner_id="owner-9")

        assert result is processed
        process.assert_called_once_with(client, "req-1", expected=expected, owner_id="owner-9")

    def test_resume_returns_none_when_record_missing(self):
        with patch(
            "src.services.submission_delivery.process_submission_request",
            return_value=None,
        ):
            assert core_requests.resume_submission(MagicMock(), "req-1") is None

    def test_resume_re_raises_transient_leaving_status_initializing(self):
        """R7: Lambda retry IS the durability mechanism -- never swallow Transient."""
        from src.services.submission_delivery import (
            _SubmissionInitializationTransient,
        )

        request = AccessRequest.create(
            user_email="",
            slack_user_id="U12345678",
            account_id="100012345678",
            cloud_provider="tencent",
            permission="AdminPermissions",
            justification="Need access for debugging",
            request_id="req-transient",
        )
        request.submission_identity = "identity-1"
        request.submission_delivery_status = "initializing"

        with (
            patch(
                "src.services.submission_delivery.get_access_request",
                return_value=request,
            ),
            patch(
                "src.services.submission_delivery._resolve_submission_snapshot",
                side_effect=_SubmissionInitializationTransient("profile_email_unavailable"),
            ),
            patch("src.services.submission_delivery.reject_submission_request") as reject,
        ):
            with pytest.raises(_SubmissionInitializationTransient) as raised:
                core_requests.resume_submission(MagicMock(), "req-transient")

        assert raised.value.reason_code == "profile_email_unavailable"
        # Left retryable for the redrive path, NOT rejected.
        reject.assert_not_called()
        assert request.submission_delivery_status == "initializing"


def _processed(message_kind="approval", request_id="req-auto-1"):
    processed = MagicMock()
    processed.request_id = request_id
    processed.submission_message_kind = message_kind
    processed.submission_account_name = "Production-Main"
    processed.submission_approval_channel = "C12345678"
    processed.submission_admin_user_ids = ["U87654321"]
    processed.account_id = "100012345678"
    return processed


class TestRouteApproval:
    def test_approval_kind_never_triggers_auto_approve(self):
        client = MagicMock()
        with (
            patch("src.core.approvals.auto_approve") as auto,
            patch("src.services.notifications.send_approval_request") as fallback,
        ):
            result = core_requests.route_approval(client, _processed("approval"))

        auto.assert_not_called()
        fallback.assert_not_called()
        assert result.submission_message_kind == "approval"

    def test_auto_approved_success_skips_manual_fallback(self):
        client = MagicMock()
        request = _processed("auto_approved")
        with (
            patch("src.core.approvals.auto_approve", return_value=True) as auto,
            patch("src.services.notifications.send_approval_request") as fallback,
        ):
            core_requests.route_approval(client, request)

        auto.assert_called_once_with(client, "req-auto-1")
        fallback.assert_not_called()

    def test_auto_approved_async_grant_pending_skips_manual_fallback(self):
        """Exercises the REAL core_approvals.auto_approve (not a boolean mock),
        the only end-to-end pin of route_approval + auto_approve for an async
        grant reloaded as "grant_pending". Must not double-post the manual
        Approve/Deny message on top of the buttonless auto-approved notice.
        """
        client = MagicMock()
        request = _processed("auto_approved")
        # auto_approve now reads the persisted approval_mode before driving the
        # engine (the two-gate fix); "global" is what a toggle-driven decision
        # persists, which is what this test is actually exercising via the
        # patched toggle below.
        pending_request = MagicMock(status="grant_pending", approval_mode="global")
        with (
            patch("src.core.approvals._auto_approve_enabled", return_value=True),
            patch("src.core.approvals.approve"),
            patch("src.core.approvals.get_access_request", return_value=pending_request),
            patch("src.services.notifications.send_approval_request") as fallback,
        ):
            core_requests.route_approval(client, request)

        fallback.assert_not_called()

    def test_auto_approved_failure_posts_exactly_one_approval_request(self):
        client = MagicMock()
        request = _processed("auto_approved")
        with (
            patch("src.core.approvals.auto_approve", return_value=False),
            patch("src.services.notifications.send_approval_request") as fallback,
        ):
            core_requests.route_approval(client, request)

        fallback.assert_called_once_with(
            client,
            request,
            "Production-Main",
            "C12345678",
            ["U87654321"],
            "100012345678",
        )

    def test_rejection_kind_triggers_neither_auto_approve_nor_fallback(self):
        client = MagicMock()
        with (
            patch("src.core.approvals.auto_approve") as auto,
            patch("src.services.notifications.send_approval_request") as fallback,
        ):
            core_requests.route_approval(client, _processed("rejection"))

        auto.assert_not_called()
        fallback.assert_not_called()

    def test_route_approval_never_raises_when_notification_fails(self):
        client = MagicMock()
        request = _processed("auto_approved")
        with (
            patch("src.core.approvals.auto_approve", return_value=False),
            patch(
                "src.services.notifications.send_approval_request",
                side_effect=RuntimeError("Slack is down"),
            ),
        ):
            result = core_requests.route_approval(client, request)
        assert result is request

    def test_route_approval_skips_fallback_when_account_name_missing(self):
        client = MagicMock()
        request = _processed("auto_approved")
        request.submission_account_name = None
        with (
            patch("src.core.approvals.auto_approve", return_value=False),
            patch("src.services.notifications.send_approval_request") as fallback,
        ):
            core_requests.route_approval(client, request)
        fallback.assert_not_called()

    def test_route_approval_skips_fallback_when_channel_missing(self):
        client = MagicMock()
        request = _processed("auto_approved")
        request.submission_approval_channel = "   "
        with (
            patch("src.core.approvals.auto_approve", return_value=False),
            patch("src.services.notifications.send_approval_request") as fallback,
        ):
            core_requests.route_approval(client, request)
        fallback.assert_not_called()

    def test_route_approval_propagates_a_raise_from_an_injected_auto_approve(self):
        """route_approval no longer swallows exceptions from _auto_approve.

        core_approvals.auto_approve (the default) never raises -- it wraps its
        own body in except Exception -- so this only exercises the injection
        point. That is the point: _auto_approve is a seam a future collaborator
        could plug something raising into, and this pins that such a raise
        propagates instead of being silently downgraded to a manual fallback.
        """
        client = MagicMock()
        request = _processed("auto_approved")
        with patch("src.services.notifications.send_approval_request") as fallback:
            with pytest.raises(RuntimeError, match="collaborator exploded"):
                core_requests.route_approval(
                    client,
                    request,
                    _auto_approve=MagicMock(side_effect=RuntimeError("collaborator exploded")),
                )
        fallback.assert_not_called()


class TestBuildIdempotencyIdentity:
    def test_returns_request_id_and_identity_for_each_new_source(self):
        for source in ("api", "web", "mcp"):
            request_id, identity = core_requests.build_idempotency_identity(source, "token-abc")
            assert identity.endswith("token-abc")
            assert request_id == str(uuid.uuid5(uuid.NAMESPACE_URL, identity))

    def test_identities_are_namespaced_per_source(self):
        api_id, _ = core_requests.build_idempotency_identity("api", "token-abc")
        web_id, _ = core_requests.build_idempotency_identity("web", "token-abc")
        mcp_id, _ = core_requests.build_idempotency_identity("mcp", "token-abc")
        assert len({api_id, web_id, mcp_id}) == 3

    def test_is_deterministic(self):
        first = core_requests.build_idempotency_identity("api", "token-abc")
        second = core_requests.build_idempotency_identity("api", "token-abc")
        assert first == second

    def test_rejects_unknown_source(self):
        with pytest.raises(ValueError):
            core_requests.build_idempotency_identity("carrier-pigeon", "token-abc")

    def test_rejects_blank_token(self):
        with pytest.raises(ValueError):
            core_requests.build_idempotency_identity("api", "   ")

    def test_slack_source_has_no_idempotency_prefix(self):
        """The Slack modal path keeps its FROZEN derive_submission_identity strings."""
        assert "slack" not in core_requests._IDEMPOTENCY_PREFIXES

    def test_does_not_collide_with_frozen_slack_prefix(self):
        _, identity = core_requests.build_idempotency_identity("api", "token-abc")
        assert not identity.startswith("cloud-access-slack-view-submission:")
        assert not identity.startswith("re_request:")


class TestCreateRequest:
    def test_rejects_unknown_source(self):
        with pytest.raises(ValueError):
            core_requests.create_request(
                requester_email="a@b.com",
                provider="tencent",
                account_id="100012345678",
                role="AdminPermissions",
                justification="why",
                source="carrier-pigeon",
                idempotency_token="token-abc",
                slack_user_id="U12345678",
            )

    def test_rejects_none_slack_user_id_without_a_client(self):
        """Task 4: slack_user_id=None now resolves via the email->Slack-ID
        seam instead of raising outright -- but resolution itself requires a
        client, so a None slack_user_id with a None client still raises
        ValueError (the client guard), without ever calling the resolver."""
        with patch("src.core.requests.resolve_slack_user_id") as mock_resolve:
            with pytest.raises(ValueError, match="client"):
                core_requests.create_request(
                    requester_email="a@b.com",
                    provider="tencent",
                    account_id="100012345678",
                    role="AdminPermissions",
                    justification="why",
                    source="api",
                    idempotency_token="token-abc",
                    slack_user_id=None,
                    client=None,
                )
        mock_resolve.assert_not_called()

    def test_composes_begin_resume_and_route(self):
        client = MagicMock()
        persist = _FakeTable()
        processed = _processed("approval")
        with (
            patch(
                "src.services.submission_delivery.process_submission_request",
                return_value=processed,
            ) as process,
            patch(
                "src.services.dynamo.create_or_get_submission_request",
                side_effect=persist,
            ),
        ):
            result = core_requests.create_request(
                requester_email="a@b.com",
                provider="tencent",
                account_id="100012345678",
                role="AdminPermissions",
                justification="why",
                source="api",
                idempotency_token="token-abc",
                slack_user_id="U12345678",
                client=client,
            )

        assert len(persist.calls) == 1
        expected_id, _ = core_requests.build_idempotency_identity("api", "token-abc")
        assert persist.calls[0].request_id == expected_id
        assert process.call_args.args[:2] == (client, expected_id)
        assert result is processed

        # begin_submission's returned/reconciled record is passed through as
        # `expected=` rather than being discarded and re-derived -- it is the
        # exact object begin_submission handed back (persist.calls[0]), so
        # resume_submission verifies the resumed row against what was just
        # committed instead of skipping that check.
        assert process.call_args.kwargs["expected"] is persist.calls[0]

    def test_rejects_a_none_client_before_touching_delivery(self):
        """A None client must not reach process_submission_request(None, ...)."""
        with (
            patch(
                "src.services.dynamo.create_or_get_submission_request",
                side_effect=_FakeTable(),
            ),
            patch("src.services.submission_delivery.process_submission_request") as process,
        ):
            with pytest.raises(ValueError, match="client"):
                core_requests.create_request(
                    requester_email="a@b.com",
                    provider="tencent",
                    account_id="100012345678",
                    role="AdminPermissions",
                    justification="why",
                    source="api",
                    idempotency_token="token-abc",
                    slack_user_id="U12345678",
                    client=None,
                )
        process.assert_not_called()

    def test_raises_when_provisional_disappeared(self):
        with (
            patch(
                "src.services.submission_delivery.process_submission_request",
                return_value=None,
            ),
            patch(
                "src.services.dynamo.create_or_get_submission_request",
                side_effect=_FakeTable(),
            ),
        ):
            with pytest.raises(RuntimeError):
                core_requests.create_request(
                    requester_email="a@b.com",
                    provider="tencent",
                    account_id="100012345678",
                    role="AdminPermissions",
                    justification="why",
                    source="api",
                    idempotency_token="token-abc",
                    slack_user_id="U12345678",
                    client=MagicMock(),
                )


class TestCreateRequestDurationCeiling:
    """Task 9's load-bearing point: create_request validates a requested
    duration against the account's role catalog BEFORE begin_submission, so
    an over-ask costs no durable write and the caller's Idempotency-Key stays
    reusable. Pins the plan's own mandate (line 4505: "Add this in Step 4 and
    pin it with a test") -- without this test, tests/api/test_write_requests_
    duration.py's and tests/api/test_mcp_duration.py's over-ask assertions
    both pass with create_request mocked out entirely, exercising only the
    routers' pre-existing CoreError-mapping and never this new code."""

    def test_an_over_ask_raises_policy_violation_before_any_durable_write(self):
        from src.core.errors import PolicyViolation

        account = {
            "cloud_provider": "tencent",
            "available_roles": [
                {"name": "AdminPermissions", "time_limited": True, "duration_hours": 8},
            ],
        }
        with (
            patch("src.core.requests.get_account", return_value=account),
            patch(
                "src.services.dynamo.create_or_get_submission_request",
                side_effect=_FakeTable(),
            ) as persist,
        ):
            with pytest.raises(PolicyViolation, match="8"):
                core_requests.create_request(
                    requester_email="a@b.com",
                    provider="tencent",
                    account_id="100012345678",
                    role="AdminPermissions",
                    justification="why",
                    source="api",
                    idempotency_token="token-over-ask",
                    slack_user_id="U12345678",
                    client=MagicMock(),
                    requested_duration_hours=24,
                )
        # The whole point: no durable write happened, so the caller's
        # Idempotency-Key stays reusable once corrected.
        persist.assert_not_called()

    def test_an_off_catalog_role_is_also_a_policy_violation_not_a_bare_valueerror(self):
        """validate_role_policy raises a bare ValueError (not
        RoleCatalogValidationError) when the account's catalog does not offer
        the requested role at all -- a case check_eligibility does not catch
        (that is a group/policy decision, not a catalog lookup). This must
        still surface as PolicyViolation, not escape as an unhandled
        ValueError -- RoleCatalogValidationError subclasses ValueError, so a
        single ValueError clause covers both without over-widening past it."""
        from src.core.errors import PolicyViolation

        account = {
            "cloud_provider": "tencent",
            "available_roles": [
                {"name": "SomeOtherRole", "time_limited": False},
            ],
        }
        with (
            patch("src.core.requests.get_account", return_value=account),
            patch(
                "src.services.dynamo.create_or_get_submission_request",
                side_effect=_FakeTable(),
            ) as persist,
        ):
            with pytest.raises(PolicyViolation):
                core_requests.create_request(
                    requester_email="a@b.com",
                    provider="tencent",
                    account_id="100012345678",
                    role="AdminPermissions",
                    justification="why",
                    source="api",
                    idempotency_token="token-off-catalog",
                    slack_user_id="U12345678",
                    client=MagicMock(),
                    requested_duration_hours=4,
                )
        persist.assert_not_called()

    def test_an_account_read_failure_propagates_rather_than_falling_through(self):
        """Unlike the modal's pre-ack convenience check (_over_ask_error,
        which swallows a read failure and lets the submission proceed
        unvalidated), this IS the boundary for the api/web/mcp doors: a
        genuine read failure (not a validation failure) must propagate so an
        unvalidated duration is never stored."""
        with (
            patch("src.core.requests.get_account", side_effect=RuntimeError("dynamo blip")),
            patch(
                "src.services.dynamo.create_or_get_submission_request",
                side_effect=_FakeTable(),
            ) as persist,
        ):
            with pytest.raises(RuntimeError, match="dynamo blip"):
                core_requests.create_request(
                    requester_email="a@b.com",
                    provider="tencent",
                    account_id="100012345678",
                    role="AdminPermissions",
                    justification="why",
                    source="api",
                    idempotency_token="token-read-blip",
                    slack_user_id="U12345678",
                    client=MagicMock(),
                    requested_duration_hours=4,
                )
        persist.assert_not_called()

    def test_an_absent_duration_never_reads_the_account(self):
        """The read only happens when a duration was actually requested --
        the happy path for every caller that omits it pays nothing extra."""
        client = MagicMock()
        persist = _FakeTable()
        processed = _processed("approval")
        with (
            patch("src.core.requests.get_account") as mock_get_account,
            patch(
                "src.services.submission_delivery.process_submission_request",
                return_value=processed,
            ),
            patch(
                "src.services.dynamo.create_or_get_submission_request",
                side_effect=persist,
            ),
        ):
            core_requests.create_request(
                requester_email="a@b.com",
                provider="tencent",
                account_id="100012345678",
                role="AdminPermissions",
                justification="why",
                source="api",
                idempotency_token="token-no-duration",
                slack_user_id="U12345678",
                client=client,
            )
        mock_get_account.assert_not_called()


class TestCreateRequestResolvesSlackId:
    """Task 4: the email->Slack-ID seam (src.core.slack_identity) is spent at
    the very top of create_request, before build_idempotency_identity and
    before begin_submission. See the module-level ordering note in
    src/core/requests.py -- resolving late would write a record whose
    slack_user_id (immutable) could not then be corrected, and would spend a
    durable write on a requester who turns out to have no Slack account.
    """

    @patch("src.core.requests.route_approval")
    @patch("src.core.requests.resume_submission")
    @patch("src.core.requests.begin_submission")
    @patch("src.core.requests.resolve_slack_user_id")
    def test_none_slack_user_id_resolves_via_seam(self, mock_resolve, mock_begin, mock_resume, mock_route):
        mock_resolve.return_value = "URESOLVED"
        client = MagicMock()
        core_requests.create_request(
            requester_email="alice@example.test",
            provider="aws",
            account_id="123456789012",
            role="ReadOnly",
            justification="debugging",
            source="api",
            idempotency_token="tok-1",
            client=client,
        )
        mock_resolve.assert_called_once_with("alice@example.test", client=client)
        assert mock_begin.call_args.kwargs["slack_user_id"] == "URESOLVED"

    @patch("src.core.requests.begin_submission")
    @patch("src.core.requests.resolve_slack_user_id")
    def test_explicit_slack_user_id_skips_the_seam(self, mock_resolve, mock_begin):
        """A caller that already knows the Slack ID (e.g. the Slack modal
        path, via its own two-phase begin_submission/resume_submission/
        route_approval calls -- create_request itself only accepts
        api/web/mcp sources, see build_idempotency_identity) must not spend
        a lookup on it."""
        with patch("src.core.requests.resume_submission"), patch("src.core.requests.route_approval"):
            core_requests.create_request(
                requester_email="alice@example.test",
                provider="aws",
                account_id="123456789012",
                role="ReadOnly",
                justification="debugging",
                source="api",
                idempotency_token="tok-2",
                slack_user_id="UKNOWN",
                client=MagicMock(),
            )
        mock_resolve.assert_not_called()
        assert mock_begin.call_args.kwargs["slack_user_id"] == "UKNOWN"

    @patch("src.core.requests.begin_submission")
    @patch("src.core.requests.resolve_slack_user_id")
    def test_unresolvable_email_writes_nothing(self, mock_resolve, mock_begin):
        """422 must leave the idempotency token reusable -- no durable write."""
        from src.core.errors import PolicyViolation

        mock_resolve.side_effect = PolicyViolation("requester has no Slack account")
        with pytest.raises(PolicyViolation):
            core_requests.create_request(
                requester_email="ghost@acme.example",
                provider="aws",
                account_id="123456789012",
                role="ReadOnly",
                justification="debugging",
                source="api",
                idempotency_token="tok-3",
                client=MagicMock(),
            )
        mock_begin.assert_not_called()

    def test_unresolvable_email_performs_zero_durable_writes(self):
        """Same requirement as above, asserted against the actual persistence
        seam (create_or_get_submission_request) rather than begin_submission
        being uncalled -- this is the assertion that would survive someone
        inserting a different writer above begin_submission, and it is the
        one the ordering mutation-test must falsify when resolution is moved
        after begin_submission."""
        from src.core.errors import PolicyViolation

        persist = _FakeTable()
        with (
            patch(
                "src.services.dynamo.create_or_get_submission_request",
                side_effect=persist,
            ),
            patch(
                "src.core.requests.resolve_slack_user_id",
                side_effect=PolicyViolation("requester has no Slack account"),
            ),
        ):
            with pytest.raises(PolicyViolation):
                core_requests.create_request(
                    requester_email="ghost@acme.example",
                    provider="aws",
                    account_id="123456789012",
                    role="ReadOnly",
                    justification="debugging",
                    source="api",
                    idempotency_token="tok-3b",
                    client=MagicMock(),
                )
        assert len(persist.calls) == 0

    @patch("src.core.requests.resolve_slack_user_id")
    def test_resolution_requires_a_client(self, mock_resolve):
        with pytest.raises(ValueError, match="client"):
            core_requests.create_request(
                requester_email="alice@example.test",
                provider="aws",
                account_id="123456789012",
                role="ReadOnly",
                justification="debugging",
                source="api",
                idempotency_token="tok-4",
                client=None,
            )
        mock_resolve.assert_not_called()


class TestSourceParityContract:
    # Named so TestSlackApiEndToEndContract (Task 6) can reference this exact
    # set rather than redefining a parallel literal that could silently drift
    # out of step with it.
    ALLOWED_PROVISIONAL_DIFFERENCES = frozenset({"request_id", "submission_identity", "created_at", "source"})

    def test_api_and_slack_records_differ_only_in_identity_fields(self):
        """Same payload via api vs slack yields structurally identical records.

        Task 7 persists `source`, so an api-vs-slack record now differs ONLY
        by `source`, plus the identity-derived fields (`request_id`,
        `submission_identity`) and the creation timestamp (`created_at`).
        Every other field -- including `user_email`, which stays "" for both
        since `requester_email` is reserved and not yet wired through -- must
        be identical.
        """
        slack_persist = _FakeTable()
        api_persist = _FakeTable()

        slack_id, slack_identity = (
            str(uuid.uuid5(uuid.NAMESPACE_URL, "cloud-access-slack-view-submission:x")),
            "x",
        )
        slack_record = core_requests.begin_submission(
            request_id=slack_id,
            submission_identity=slack_identity,
            slack_user_id="U12345678",
            provider="tencent",
            account_id="100012345678",
            role="AdminPermissions",
            justification="Need access for debugging",
            source="slack",
            _persist=slack_persist,
        )

        api_id, api_identity = core_requests.build_idempotency_identity("api", "token-abc")
        api_record = core_requests.begin_submission(
            request_id=api_id,
            submission_identity=api_identity,
            slack_user_id="U12345678",
            provider="tencent",
            account_id="100012345678",
            role="AdminPermissions",
            justification="Need access for debugging",
            source="api",
            _persist=api_persist,
        )

        allowed_differences = self.ALLOWED_PROVISIONAL_DIFFERENCES
        slack_item = slack_record.to_item()
        api_item = api_record.to_item()
        assert set(slack_item) == set(api_item)
        differing = {key for key in slack_item if slack_item[key] != api_item.get(key)}
        assert differing <= allowed_differences

        # Positive assertions: source really is persisted, and per-source,
        # not just "absent from both" (which would vacuously satisfy the
        # subset check above).
        assert slack_item["source"] == "slack"
        assert api_item["source"] == "api"

        # Same delivery fan-out: identical destination shape for both sources.
        from src.services.submission_delivery import _delivery_destinations

        for record in (slack_record, api_record):
            record.submission_message_kind = "approval"
            record.submission_account_name = "Production-Main"
            record.submission_approval_channel = "C12345678"
            record.submission_admin_user_ids = ["U87654321"]

        slack_kinds = {(kind, target) for _, kind, target in _delivery_destinations(slack_record)}
        api_kinds = {(kind, target) for _, kind, target in _delivery_destinations(api_record)}
        assert slack_kinds == api_kinds


class _FakeSlackResponse:
    """Non-dict, ``.data``-bearing -- the shape ``slack_sdk`` actually returns.

    ``isinstance(resp, dict)`` is False for a real ``SlackResponse``; the
    payload lives at ``.data``. A double built only from dict literals would
    not exercise ``_to_payload_dict`` / the ``users_info`` ``.data`` unwrap and
    would not prove anything about production (see submission_delivery.py
    ~95-110 and slack_identity.py's ``_to_payload_dict``).
    """

    def __init__(self, data):
        self.data = data

    def get(self, key, default=None):
        return self.data.get(key, default)

    def __getitem__(self, key):
        return self.data[key]


class TestSlackApiEndToEndContract:
    """Spec section 8, end to end: an API-created request must be delivered,
    audited and persisted identically to a Slack-created one -- not merely
    structurally identical at the provisional stage.

    ``TestSourceParityContract`` (above) already pins: the provisional
    ``to_item()`` key set and values are equal under a 4-field exclusion
    (``source``, ``request_id``, ``submission_identity``, ``created_at``);
    ``source`` really is persisted per-path (not vacuously absent from both);
    and ``_delivery_destinations`` produces the same destination *shape* for
    hand-stuffed ``submission_*`` fields. All of that runs with a fake
    in-memory persist double, no real DynamoDB, no outbox execution, no
    audit, and both paths are *handed* the same ``slack_user_id`` -- so it
    proves nothing about whether the API path's seam-resolved identity
    actually survives real delivery, or whether delivery/audit actually fire.

    This class extends the guarantee through the real machinery: moto
    DynamoDB, the real durable outbox (``resume_submission`` /
    ``process_submission_request`` / ``deliver_submission_notifications``),
    the real email->Slack-ID seam (``resolve_slack_user_id``), and real
    (mocked-client) Slack sends -- for the API path only; the Slack path is
    driven through its own real composition
    (``begin_submission`` -> ``resume_submission`` -> ``route_approval``,
    exactly as ``src.core.requests``'s module docstring describes the modal
    path using its own frozen identity), never through
    ``create_request(source="slack", ...)``, which is rejected on purpose
    (``build_idempotency_identity`` has no ``"slack"`` entry -- see
    ``TestBuildIdempotencyIdentity.test_slack_source_has_no_idempotency_prefix``).
    """

    ACCOUNT_ID = "123456789012"
    ROLE = "ReadOnly"
    REQUESTER_EMAIL = "alice@example.test"
    SLACK_USER_ID = "U12345678"
    APPROVAL_CHANNEL = "C12345678"
    ADMIN_USER_ID = "U87654321"

    # Fields that legitimately differ after REAL delivery even though the
    # provisional-stage contract above does not need to exclude them. Each
    # entry says why in one line; this is deliberately its own named
    # constant, not a widening of the phase-2 set.
    # Empirically narrowed (verified by temporarily emptying this set and
    # observing exactly which keys diverge on two independently-delivered,
    # completed records): submission_delivery_owner, submission_delivery_
    # lease_expires_at and status_updated_at turn out EQUAL once delivery
    # completes -- dynamo.py's complete_submission_delivery REMOVEs the
    # lease/owner attributes on the completion write, and status_updated_at
    # is not touched by a request that never leaves "pending". Only these
    # three actually diverge:
    DELIVERY_NONDETERMINISM = {
        # Same owner_id family, but written on the completion CAS itself
        # (dynamo.py's complete_submission_delivery), unlike the lease
        # owner/expiry above -- a fresh uuid4() per deliver_submission_
        # notifications() call, so it survives completion and differs.
        "submission_delivery_transition_owner",
        # Wall-clock timestamp written by complete_submission_delivery.
        "submission_delivery_transitioned_at",
        # Wall-clock timestamp: when the outbox actually finished for THIS
        # record; the two requests do not complete delivery in the same instant.
        "submission_delivered_at",
    }

    @pytest.fixture
    def _submission_table(self):
        import boto3
        from moto import mock_aws

        with mock_aws():
            boto3.client("dynamodb", region_name="us-east-1").create_table(
                TableName="test-access-requests",
                KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
                AttributeDefinitions=[
                    {"AttributeName": "request_id", "AttributeType": "S"},
                    {"AttributeName": "status", "AttributeType": "S"},
                    {
                        "AttributeName": "submission_delivery_status",
                        "AttributeType": "S",
                    },
                ],
                GlobalSecondaryIndexes=[
                    {
                        "IndexName": "status-index",
                        "KeySchema": [{"AttributeName": "status", "KeyType": "HASH"}],
                        "Projection": {"ProjectionType": "ALL"},
                    },
                    {
                        "IndexName": "submission-delivery-status-index",
                        "KeySchema": [
                            {
                                "AttributeName": "submission_delivery_status",
                                "KeyType": "HASH",
                            }
                        ],
                        "Projection": {"ProjectionType": "ALL"},
                    },
                ],
                BillingMode="PAY_PER_REQUEST",
            )
            import src.services.dynamo as dynamo_service

            dynamo_service.reset_dynamodb()
            yield
            dynamo_service.reset_dynamodb()

    def _fake_client(self):
        """One double serving every Slack call both paths make.

        ``users_lookupByEmail`` (the API seam) and ``users_info`` (delivery's
        requester-email resolution) return non-dict ``.data``-bearing
        responses -- the SlackResponse trap this repo hit in production.
        ``chat_postMessage``'s return value is never consumed by
        ``notifications.py``, so it stays a bare MagicMock.
        """
        client = MagicMock()
        client.users_lookupByEmail.return_value = _FakeSlackResponse(
            {
                "ok": True,
                "user": {
                    "id": self.SLACK_USER_ID,
                    "deleted": False,
                    "is_bot": False,
                    "profile": {"email": self.REQUESTER_EMAIL},
                },
            }
        )
        client.users_info.return_value = _FakeSlackResponse({"user": {"profile": {"email": self.REQUESTER_EMAIL}}})
        return client

    def _snapshot_collaborators(self, monkeypatch):
        """Patch the account/config lookups delivery needs, without standing
        up separate accounts/config moto tables -- exactly the pattern
        ``tests/test_submission_delivery.py``'s processor tests use."""
        import src.services.submission_delivery as delivery_service

        account = {
            "account_id": self.ACCOUNT_ID,
            "account_name": "Production-Main",
            "cloud_provider": "aws",
            "available_roles": [{"name": self.ROLE, "time_limited": True, "duration_hours": 1}],
        }
        monkeypatch.setattr(delivery_service, "get_account", MagicMock(return_value=account))
        monkeypatch.setattr(
            delivery_service,
            "get_config_value",
            MagicMock(
                side_effect=lambda key, *, consistent=False: {
                    "approval_channel": self.APPROVAL_CHANNEL,
                    "admin_users": [self.ADMIN_USER_ID],
                }[key]
            ),
        )
        monkeypatch.setattr(
            "src.core.config.get_config_value",
            MagicMock(side_effect=lambda key, *, consistent=False: {"auto_approve": False}[key]),
        )

    def _drive_slack_path(self, client, monkeypatch, *, request_id_seed="V-slack-1"):
        """Compose begin_submission -> resume_submission -> route_approval,
        exactly as the Slack modal path does -- never through
        create_request(source="slack", ...), which build_idempotency_identity
        rejects on purpose (frozen live identities, see module docstring)."""
        from src.services.submission_delivery import derive_submission_identity

        request_id, submission_identity = derive_submission_identity(
            {
                "api_app_id": "A123",
                "team": {"id": "T123"},
                "enterprise": None,
                "user": {"id": self.SLACK_USER_ID},
                "view": {"id": request_id_seed},
            }
        )
        provisional = core_requests.begin_submission(
            request_id=request_id,
            submission_identity=submission_identity,
            slack_user_id=self.SLACK_USER_ID,
            provider="aws",
            account_id=self.ACCOUNT_ID,
            role=self.ROLE,
            justification="debugging",
            source="slack",
        )
        processed = core_requests.resume_submission(client, request_id, expected=provisional)
        return core_requests.route_approval(client, processed)

    def _drive_api_path(self, client, *, token="api-tok-1"):
        return core_requests.create_request(
            requester_email=self.REQUESTER_EMAIL,
            provider="aws",
            account_id=self.ACCOUNT_ID,
            role=self.ROLE,
            justification="debugging",
            source="api",
            idempotency_token=token,
            slack_user_id=None,  # forces the real email->Slack-ID seam
            client=client,
        )

    @patch("src.core.slack_identity.put_cached_slack_user_id")
    @patch("src.core.slack_identity.get_cached_slack_user_id")
    def test_delivered_records_match_slack_created_one(
        self, mock_get_cached, mock_put_cached, monkeypatch, _submission_table
    ):
        mock_get_cached.return_value = None
        self._snapshot_collaborators(monkeypatch)
        client = self._fake_client()

        slack_record = self._drive_slack_path(client, monkeypatch)
        api_record = self._drive_api_path(client)

        # The seam resolved the SAME Slack identity the Slack path was handed.
        assert api_record.slack_user_id == slack_record.slack_user_id == self.SLACK_USER_ID

        # Extension over TestSourceParityContract: that contract pins
        # user_email == "" for BOTH paths at the provisional stage (by
        # design -- build_provisional hardcodes it). End to end, delivery's
        # _resolve_requester_email fills it in for both, converging on the
        # SAME real, non-empty value.
        assert api_record.user_email == slack_record.user_email == self.REQUESTER_EMAIL
        assert api_record.user_email != ""

        # Both requests actually completed the durable outbox.
        assert slack_record.submission_delivery_status == "delivered"
        assert api_record.submission_delivery_status == "delivered"

        excluded = set(TestSourceParityContract.ALLOWED_PROVISIONAL_DIFFERENCES) | self.DELIVERY_NONDETERMINISM
        slack_item = slack_record.to_item()
        api_item = api_record.to_item()
        # Only a request named by address records it.
        assert api_item.pop("requester_address") == self.REQUESTER_EMAIL.lower()
        assert set(slack_item) == set(api_item)
        differing = {key for key in slack_item if slack_item[key] != api_item.get(key)}
        undeclared = differing - excluded
        assert not undeclared, f"undeclared divergence on {undeclared}"

        assert slack_item["source"] == "slack"
        assert api_item["source"] == "api"

        # Delivered-destination parity: same SET of destinations, and it
        # actually contains the approval channel + requester DM.
        slack_destinations = set(slack_record.submission_delivered_destinations or [])
        api_destinations = set(api_record.submission_delivered_destinations or [])
        assert slack_destinations == api_destinations
        assert f"approval:{self.APPROVAL_CHANNEL}" in api_destinations
        assert f"requester:{self.SLACK_USER_ID}" in api_destinations

    @patch("src.core.slack_identity.put_cached_slack_user_id")
    @patch("src.core.slack_identity.get_cached_slack_user_id")
    def test_slack_notifications_actually_fire_for_api_created_request(
        self, mock_get_cached, mock_put_cached, monkeypatch, _submission_table
    ):
        """Assert the outbox/delivery actually happened -- real chat_postMessage
        calls with the expected channels -- not merely that a mock was built."""
        mock_get_cached.return_value = None
        self._snapshot_collaborators(monkeypatch)
        client = self._fake_client()

        self._drive_slack_path(client, monkeypatch, request_id_seed="V-slack-2")
        slack_channels = {call.kwargs.get("channel") for call in client.chat_postMessage.call_args_list}
        client.chat_postMessage.reset_mock()

        self._drive_api_path(client, token="api-tok-2")
        api_channels = {call.kwargs.get("channel") for call in client.chat_postMessage.call_args_list}

        assert api_channels == slack_channels
        assert self.APPROVAL_CHANNEL in api_channels
        assert self.ADMIN_USER_ID in api_channels
        assert self.SLACK_USER_ID in api_channels

    @patch("src.core.slack_identity.put_cached_slack_user_id")
    @patch("src.core.slack_identity.get_cached_slack_user_id")
    def test_audit_events_match_except_source(self, mock_get_cached, mock_put_cached, monkeypatch, _submission_table):
        """Both paths emit request.created (already in core.audit.ACTIONS) from
        resume_submission, with the same actor/provider/request_id/details
        shape -- only details.source is the intended, deliberate asymmetry."""
        mock_get_cached.return_value = None
        self._snapshot_collaborators(monkeypatch)
        client = self._fake_client()

        captured = []
        with patch("src.core.audit.put_audit_event", side_effect=captured.append):
            slack_record = self._drive_slack_path(client, monkeypatch, request_id_seed="V-slack-3")
            slack_events = [row for row in captured if row["action"] == "request.created"]
            captured.clear()

            api_record = self._drive_api_path(client, token="api-tok-3")
            api_events = [row for row in captured if row["action"] == "request.created"]

        assert len(slack_events) == 1
        assert len(api_events) == 1
        slack_event, api_event = slack_events[0], api_events[0]

        # resume_submission emits actor = request.user_email or slack_user_id;
        # by emission time both records already resolved the same real email
        # (see test_delivered_records_match_slack_created_one), so a
        # half-resolved user_email on one path would surface here as an email
        # on one side and a raw Slack ID on the other.
        # actor/actor_type are EXPECTED to differ by principal -- do not
        # "restore" equality here. Both paths in THIS test drive
        # resume_submission with its default actor/actor_type (neither
        # _drive_slack_path nor _drive_api_path passes actor=/actor_type=),
        # so both resolve to the SAME default here: actor falls back to
        # request.user_email (already resolved to the same real email on
        # both paths, see test_delivered_records_match_slack_created_one) and
        # actor_type falls back to "user". A real API caller going through
        # POST /v1/requests -> create_request(actor=principal.email,
        # actor_type=principal.actor_type) would instead carry the
        # principal's real actor_type (e.g. "api_key") here -- see
        # tests/api/test_write_requests.py and
        # tests/core/test_audit_wiring.py for that divergence pinned
        # end to end.
        assert slack_event["actor"] == api_event["actor"] == self.REQUESTER_EMAIL
        assert slack_event["actor_type"] == api_event["actor_type"] == "user"
        assert slack_event["provider"] == api_event["provider"] == "aws"
        assert slack_event["request_id"] == slack_record.request_id
        assert api_event["request_id"] == api_record.request_id
        assert slack_event["details"]["account_id"] == api_event["details"]["account_id"] == self.ACCOUNT_ID
        assert slack_event["details"]["role"] == api_event["details"]["role"] == self.ROLE
        # The deliberate asymmetry: source is the audit trail, not a bug.
        assert slack_event["details"]["source"] == "slack"
        assert api_event["details"]["source"] == "api"
