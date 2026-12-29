"""Tests for the raising wrappers ``approve_for_actor`` / ``deny_for_actor``.

WHY THESE EXIST (see the phase-4 reconciliation note, "The approve/deny
contradiction"): ``core.approvals.approve`` and ``deny`` return ``None``
unconditionally and route every failure -- request-not-found, load failure,
wrong status -- through ``presenter.notify_actor`` / ``presenter.render_status``.
With ``presenter=NULL_PRESENTER``, which the API layer must use because there
is no Slack surface to update, those failures are COMPLETELY SILENT: an HTTP
route would answer 200 for a nonexistent request and 200 for an
already-denied one.

The wrappers close that by raising ``NotFound`` / ``InvalidState`` BEFORE
delegating, and by re-reading afterwards so the caller gets the persisted
record. The Slack path keeps calling ``approve``/``deny`` directly with a real
presenter and is untouched -- ``TestSlackPathUntouched`` pins that.
"""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.core.approvals import approve_for_actor, deny_for_actor
from src.core.errors import InvalidState, NotFound, PolicyViolation, SelfApproval
from src.models.request import AccessRequest


def _make_request(status="pending", **overrides):
    request = AccessRequest(
        request_id="req-1",
        user_email="user@example.com",
        slack_user_id="U123",
        account_id="900000001000",
        cloud_provider="tencent",
        permission="Billing",
        justification="testing",
        status=status,
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    for key, value in overrides.items():
        setattr(request, key, value)
    return request


# Derived from the engine, not chosen by taste:
#   approve acts on pending/failed/processing (processing = lease reclaim) and
#   ALSO routes granted/finalizing -> finalize_approval and grant_pending ->
#   process_grant_pending. Those are legitimate resume paths, so they must NOT
#   raise. Everything else falls to presenter.render_status() and returns.
APPROVE_PERMITTED = ("pending", "failed", "processing", "granted", "finalizing", "grant_pending")
APPROVE_REJECTED = ("denied", "expired", "revoked", "approved", "initializing")

# Derived from the DynamoDB conditional write that actually claims the denial:
#   src/services/dynamo.py deny_access_request ->
#   ConditionExpression="#status IN (:pending, :failed)".
# Any other status makes the conditional refuse (returns False), which the
# engine reports through the presenter and then returns -- i.e. exactly the
# silent-200 hole these wrappers exist to close. So the permitted set is the
# conditional's own set, no wider.
DENY_PERMITTED = ("pending", "failed")
DENY_REJECTED = (
    "processing",
    "granted",
    "finalizing",
    "grant_pending",
    "denied",
    "expired",
    "revoked",
    "approved",
    "initializing",
)


class TestApproveForActorNotFound:
    def test_absent_request_raises_not_found(self):
        with (
            patch("src.core.approvals.get_access_request", return_value=None),
            patch("src.core.approvals.approve") as engine,
        ):
            with pytest.raises(NotFound):
                approve_for_actor(
                    request_id="req-1",
                    approver_id="admin@x.com",
                    client=MagicMock(),
                    source="web",
                )
            engine.assert_not_called()

    def test_not_found_carries_the_request_id(self):
        with patch("src.core.approvals.get_access_request", return_value=None):
            with pytest.raises(NotFound) as caught:
                approve_for_actor(
                    request_id="req-missing",
                    approver_id="admin@x.com",
                    client=MagicMock(),
                    source="web",
                )
        assert "req-missing" in str(caught.value)


class TestApproveForActorInvalidState:
    @pytest.mark.parametrize("status", APPROVE_REJECTED)
    def test_rejected_status_raises_invalid_state(self, status):
        request = _make_request(status=status)
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.approve") as engine,
        ):
            with pytest.raises(InvalidState) as caught:
                approve_for_actor(
                    request_id="req-1",
                    approver_id="admin@x.com",
                    client=MagicMock(),
                    source="web",
                )
            engine.assert_not_called()
        assert caught.value.current_status == status

    @pytest.mark.parametrize("status", APPROVE_PERMITTED)
    def test_permitted_status_delegates_to_the_engine(self, status):
        request = _make_request(status=status)
        after = _make_request(status="approved")
        with (
            patch("src.core.approvals.get_access_request", side_effect=[request, after]),
            patch("src.core.approvals.approve") as engine,
        ):
            result = approve_for_actor(
                request_id="req-1",
                approver_id="admin@x.com",
                client=MagicMock(),
                source="web",
            )
            engine.assert_called_once()
        assert result is after


class TestApproveForActorDelegation:
    def test_engine_is_called_with_keyword_arguments_only(self):
        request = _make_request(status="pending")
        client = MagicMock()
        with (
            patch("src.core.approvals.get_access_request", side_effect=[request, _make_request(status="approved")]),
            patch("src.core.approvals.approve") as engine,
        ):
            approve_for_actor(
                request_id="req-1",
                approver_id="admin@x.com",
                client=client,
                source="api",
            )
        assert engine.call_args.args == ()
        kwargs = engine.call_args.kwargs
        assert kwargs["request_id"] == "req-1"
        assert kwargs["approver_id"] == "admin@x.com"
        assert kwargs["source"] == "api"
        assert kwargs["client"] is client

    def test_null_presenter_is_the_default(self):
        from src.core.presenter import NULL_PRESENTER

        request = _make_request(status="pending")
        with (
            patch("src.core.approvals.get_access_request", side_effect=[request, _make_request(status="approved")]),
            patch("src.core.approvals.approve") as engine,
        ):
            approve_for_actor(
                request_id="req-1",
                approver_id="admin@x.com",
                client=MagicMock(),
                source="web",
            )
        assert engine.call_args.kwargs["presenter"] is NULL_PRESENTER

    def test_returns_the_reread_record_not_the_prechecked_one(self):
        """The engine mutates durable state; the pre-check snapshot is stale
        by the time it returns, so the wrapper must re-read."""
        before = _make_request(status="pending")
        after = _make_request(status="approved")
        with (
            patch("src.core.approvals.get_access_request", side_effect=[before, after]),
            patch("src.core.approvals.approve"),
        ):
            result = approve_for_actor(
                request_id="req-1",
                approver_id="admin@x.com",
                client=MagicMock(),
                source="web",
            )
        assert result.status == "approved"
        assert result is not before

    def test_actor_type_is_threaded_to_the_engine(self):
        """Task 6's precedent: core owns emission, the caller threads actor
        identity. An api_key admin must not be audited as a human 'user'."""
        request = _make_request(status="pending")
        with (
            patch("src.core.approvals.get_access_request", side_effect=[request, _make_request(status="approved")]),
            patch("src.core.approvals.approve") as engine,
        ):
            approve_for_actor(
                request_id="req-1",
                approver_id="bot@x.com",
                client=MagicMock(),
                source="api",
                actor_type="api_key",
            )
        assert engine.call_args.kwargs["actor_type"] == "api_key"

    def test_actor_is_threaded_to_the_engine(self):
        """Task 5: the separate audit-actor override (e.g. an api_key's
        key_id) must reach ``approve`` unchanged -- ``approver_id`` (the
        stored/displayed identity) stays whatever the caller passed."""
        request = _make_request(status="pending")
        with (
            patch("src.core.approvals.get_access_request", side_effect=[request, _make_request(status="approved")]),
            patch("src.core.approvals.approve") as engine,
        ):
            approve_for_actor(
                request_id="req-1",
                approver_id="bot@x.com",
                client=MagicMock(),
                source="api",
                actor_type="api_key",
                actor="key-abc123",
            )
        assert engine.call_args.kwargs["actor"] == "key-abc123"
        assert engine.call_args.kwargs["approver_id"] == "bot@x.com"

    def test_actor_defaults_to_none_when_omitted(self):
        """Every existing caller omits ``actor`` -- it must default to
        ``None`` so the engine's own ``actor or approver_id`` fallback
        applies, not an empty string or some other truthy sentinel."""
        request = _make_request(status="pending")
        with (
            patch("src.core.approvals.get_access_request", side_effect=[request, _make_request(status="approved")]),
            patch("src.core.approvals.approve") as engine,
        ):
            approve_for_actor(
                request_id="req-1",
                approver_id="admin@x.com",
                client=MagicMock(),
                source="web",
            )
        assert engine.call_args.kwargs["actor"] is None


class TestDenyForActorNotFound:
    def test_absent_request_raises_not_found(self):
        with (
            patch("src.core.approvals.get_access_request", return_value=None),
            patch("src.core.approvals.deny") as engine,
        ):
            with pytest.raises(NotFound):
                deny_for_actor(
                    request_id="req-1",
                    approver_id="admin@x.com",
                    reason="not justified",
                    client=MagicMock(),
                    source="web",
                )
            engine.assert_not_called()


class TestDenyForActorInvalidState:
    @pytest.mark.parametrize("status", DENY_REJECTED)
    def test_rejected_status_raises_invalid_state(self, status):
        request = _make_request(status=status)
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.deny") as engine,
        ):
            with pytest.raises(InvalidState) as caught:
                deny_for_actor(
                    request_id="req-1",
                    approver_id="admin@x.com",
                    reason="no",
                    client=MagicMock(),
                    source="web",
                )
            engine.assert_not_called()
        assert caught.value.current_status == status

    @pytest.mark.parametrize("status", DENY_PERMITTED)
    def test_permitted_status_delegates_to_the_engine(self, status):
        request = _make_request(status=status)
        after = _make_request(status="denied")
        with (
            patch("src.core.approvals.get_access_request", side_effect=[request, after]),
            patch("src.core.approvals.deny") as engine,
        ):
            result = deny_for_actor(
                request_id="req-1",
                approver_id="admin@x.com",
                reason="no",
                client=MagicMock(),
                source="web",
            )
            engine.assert_called_once()
        assert result is after

    def test_permitted_set_matches_the_dynamo_conditional_write(self):
        """The permitted set is DERIVED from deny_access_request's
        ConditionExpression ("#status IN (:pending, :failed)"), not chosen.
        If that conditional ever widens or narrows, this pins that the
        wrapper's gate must move with it -- a wrapper that permits a status
        the conditional then refuses reopens the silent-200 hole.
        """
        import inspect

        from src.services import dynamo

        source = inspect.getsource(dynamo.deny_access_request)
        assert '"#status IN (:pending, :failed)"' in source.replace("\n", "")
        assert set(DENY_PERMITTED) == {"pending", "failed"}


class TestDenyForActorPostCondition:
    def test_lost_race_after_the_precheck_still_raises_invalid_state(self):
        """TOCTOU: the pre-check passes, then a concurrent writer moves the
        row, so the engine's conditional write refuses and it returns silently.
        The post-call re-read must catch that rather than answer success.
        """
        before = _make_request(status="pending")
        after = _make_request(status="approved")  # someone else won the race
        with (
            patch("src.core.approvals.get_access_request", side_effect=[before, after]),
            patch("src.core.approvals.deny"),
        ):
            with pytest.raises(InvalidState) as caught:
                deny_for_actor(
                    request_id="req-1",
                    approver_id="admin@x.com",
                    reason="no",
                    client=MagicMock(),
                    source="web",
                )
        assert caught.value.current_status == "approved"

    def test_confirmed_denial_returns_the_record(self):
        with (
            patch(
                "src.core.approvals.get_access_request",
                side_effect=[_make_request(status="pending"), _make_request(status="denied")],
            ),
            patch("src.core.approvals.deny"),
        ):
            result = deny_for_actor(
                request_id="req-1",
                approver_id="admin@x.com",
                reason="no",
                client=MagicMock(),
                source="web",
            )
        assert result.status == "denied"


class TestDenyForActorDelegation:
    def test_reason_and_keywords_are_forwarded(self):
        client = MagicMock()
        with (
            patch(
                "src.core.approvals.get_access_request",
                side_effect=[_make_request(status="pending"), _make_request(status="denied")],
            ),
            patch("src.core.approvals.deny") as engine,
        ):
            deny_for_actor(
                request_id="req-1",
                approver_id="admin@x.com",
                reason="  spaced  ",
                client=client,
                source="api",
                actor_type="api_key",
            )
        assert engine.call_args.args == ()
        kwargs = engine.call_args.kwargs
        assert kwargs["reason"] == "  spaced  "  # core strips; wrapper does not
        assert kwargs["source"] == "api"
        assert kwargs["client"] is client
        assert kwargs["actor_type"] == "api_key"

    def test_actor_is_threaded_to_the_engine(self):
        """Task 5: mirrors approve_for_actor's identical guarantee."""
        client = MagicMock()
        with (
            patch(
                "src.core.approvals.get_access_request",
                side_effect=[_make_request(status="pending"), _make_request(status="denied")],
            ),
            patch("src.core.approvals.deny") as engine,
        ):
            deny_for_actor(
                request_id="req-1",
                approver_id="bot@x.com",
                reason="no",
                client=client,
                source="api",
                actor_type="api_key",
                actor="key-abc123",
            )
        assert engine.call_args.kwargs["actor"] == "key-abc123"
        assert engine.call_args.kwargs["approver_id"] == "bot@x.com"

    def test_actor_defaults_to_none_when_omitted(self):
        with (
            patch(
                "src.core.approvals.get_access_request",
                side_effect=[_make_request(status="pending"), _make_request(status="denied")],
            ),
            patch("src.core.approvals.deny") as engine,
        ):
            deny_for_actor(
                request_id="req-1",
                approver_id="admin@x.com",
                reason="no",
                client=MagicMock(),
                source="web",
            )
        assert engine.call_args.kwargs["actor"] is None

    def test_blank_reason_still_raises_value_error_from_core(self):
        """The wrapper must not swallow the engine's own reason guard."""
        with patch("src.core.approvals.get_access_request", return_value=_make_request(status="pending")):
            with pytest.raises(ValueError):
                deny_for_actor(
                    request_id="req-1",
                    approver_id="admin@x.com",
                    reason="   ",
                    client=MagicMock(),
                    source="web",
                )


class TestSlackPathUntouched:
    """The wrappers are ADDITIVE. src/handlers/ keeps calling approve/deny
    directly with a real presenter, and those engines keep their old
    silent-return behavior for the Slack surface."""

    def test_engine_approve_still_returns_none_on_a_missing_request(self):
        from src.core.approvals import approve

        presenter = MagicMock()
        with patch("src.core.approvals.get_access_request", return_value=None):
            assert (
                approve(
                    request_id="req-1",
                    approver_id="U1",
                    client=MagicMock(),
                    presenter=presenter,
                )
                is None
            )
        presenter.notify_actor.assert_called_once()

    def test_engine_approve_still_renders_status_on_a_rejected_status(self):
        from src.core.approvals import approve

        presenter = MagicMock()
        request = _make_request(status="denied")
        with patch("src.core.approvals.get_access_request", return_value=request):
            assert (
                approve(
                    request_id="req-1",
                    approver_id="U1",
                    client=MagicMock(),
                    presenter=presenter,
                )
                is None
            )
        presenter.render_status.assert_called_once_with(request)

    def test_handlers_do_not_import_the_wrappers(self):
        """A wrapper leaking into the Slack adapter would change Slack
        behavior; the whole point is that it did not."""
        import pathlib

        handlers = pathlib.Path(__file__).resolve().parents[2] / "src" / "handlers"
        offenders = [
            str(path)
            for path in handlers.rglob("*.py")
            if "approve_for_actor" in path.read_text() or "deny_for_actor" in path.read_text()
        ]
        assert offenders == []


class TestApproveForActorSelfApproval:
    """``forbid_self_approval_by``: a person admitted by a console role cannot approve their own request."""

    @staticmethod
    def _approve(request, **kwargs):
        after = _make_request(status="approved")
        with (
            patch("src.core.approvals.get_access_request", side_effect=[request, after]),
            patch("src.core.approvals.approve") as engine,
        ):
            try:
                approve_for_actor(request_id="req-1", approver_id="dana@example.com", client=MagicMock(), **kwargs)
            except SelfApproval as error:
                engine.assert_not_called()
                return error
            engine.assert_called_once()
            return None

    @pytest.mark.parametrize(
        "requester,actor",
        [
            ("dana@example.com", "dana@example.com"),
            ("Dana@Example.COM", "dana@example.com"),
            ("dana@example.com", "  DANA@example.com  "),
            (" dana@example.com\n", "dana@example.com"),
            ("", "dana@example.com"),
            ("   ", "dana@example.com"),
            (None, "dana@example.com"),
            ("user@example.com", ""),
            ("user@example.com", "  "),
        ],
    )
    def test_own_or_unprovable_request_is_refused(self, requester, actor):
        error = self._approve(_make_request(user_email=requester), forbid_self_approval_by=actor)
        assert error is not None
        assert (error.code, str(error)) == ("self_approval", "You cannot approve your own request.")

    def test_someone_elses_request_is_approved(self):
        assert self._approve(_make_request(), forbid_self_approval_by="dana@example.com") is None

    @pytest.mark.parametrize("requester", ["dana@example.com", ""])
    def test_without_the_argument_nothing_changes(self, requester):
        # The rules re-check refuses a blank requester by itself; stubbed so only the new guard could differ.
        with patch("src.core.approvals.evaluate_request", return_value=MagicMock(action="allow")):
            assert self._approve(_make_request(user_email=requester)) is None

    @pytest.mark.parametrize("status", APPROVE_REJECTED + APPROVE_PERMITTED)
    def test_the_refusal_does_not_depend_on_the_status(self, status):
        request = _make_request(status=status, user_email="dana@example.com")
        assert self._approve(request, forbid_self_approval_by="dana@example.com") is not None

    def test_the_github_refusal_still_comes_first(self):
        request = _make_request(cloud_provider="github", user_email="dana@example.com")
        with patch("src.core.approvals.get_access_request", return_value=request):
            with pytest.raises(PolicyViolation):
                approve_for_actor(
                    request_id="req-1",
                    approver_id="dana@example.com",
                    client=MagicMock(),
                    forbid_self_approval_by="dana@example.com",
                )
