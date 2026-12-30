"""Reconciliation re-renders the approval message to its terminal state.

The incident: a request that goes ``grant_pending`` leaves the approval-channel
message showing "Cloud grant is still pending" with a live button. The
scheduled reconciliation later resolves the request, but it ran headless under
NULL_PRESENTER, so the message stayed stale and actionable forever.
"""

from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.models.request import AccessRequest


def pending_request(*, with_coordinates=True):
    request = AccessRequest(
        request_id="req-1",
        user_email="user@example.com",
        slack_user_id="U_REQUESTER",
        account_id="100012345678",
        cloud_provider="alicloud",
        permission="AdminAccess",
        justification="Need access",
        status="grant_pending",
        created_at="2026-08-25T08:00:00+00:00",
        approver_id="U_ADMIN",
    )
    request.processing_attempt_id = "attempt-1"
    request.provider_operation_id = "task-1"
    request.grant_started_at = "2026-08-25T08:01:00+00:00"
    request.granted_at = request.grant_started_at
    request.scheduler_arn = "arn:schedule"
    request.scheduler_name = "revoke-req-1"
    request.expires_at = "2026-08-25T20:01:00+00:00"
    request.reconciliation_generation = 0
    if with_coordinates:
        request.approval_message_channel = "C_APPROVALS"
        request.approval_message_ts = "1723456789.000100"
    return request


def event(generation=0):
    return {
        "action": "reconcile_grant",
        "request_id": "req-1",
        "generation": generation,
    }


def _slack_presenter_factory(client):
    """The production factory: the handler layer builds it, app.py injects it."""
    from src.handlers.slack_presenter import approval_message_presenter

    return lambda channel_id, message_ts: approval_message_presenter(client, channel_id, message_ts)


def _run(event_payload, client, *, request, provider, transition=True, factory=True):
    from src.services.grant_reconciliation import handle_grant_reconciliation_event

    kwargs = {}
    if factory:
        kwargs["presenter_factory"] = _slack_presenter_factory(client)
    with (
        patch(
            "src.services.grant_reconciliation._utc_now",
            return_value=datetime(2026, 8, 25, 12, 0, tzinfo=timezone.utc),
        ),
        patch("src.services.grant_reconciliation.get_access_request", return_value=request),
        patch("src.services.grant_reconciliation.get_provider", return_value=provider),
        patch(
            "src.services.grant_reconciliation.claim_grant_reconciliation",
            return_value=True,
        ),
        patch(
            "src.services.grant_reconciliation.transition_grant_pending_request",
            return_value=transition,
        ),
        patch(
            "src.services.grant_reconciliation.cancel_revocation_schedule",
            return_value=True,
        ),
    ):
        return handle_grant_reconciliation_event(event_payload, client, owner_id="lambda-1", **kwargs)


def _success_provider():
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "success",
        "success": True,
        "operation_id": "task-1",
    }
    return provider


def _failure_provider():
    provider = MagicMock()
    provider.check_role_assignment.return_value = {
        "status": "failure",
        "success": False,
        "operation_id": "task-1",
        "error": "AccessDenied",
    }
    return provider


class TestSuccessBranch:
    def test_the_message_is_updated_to_the_approved_rendering(self):
        request = pending_request()
        client = MagicMock()

        with patch("src.core.approvals.finalize_approval") as finalize:
            result = _run(event(), client, request=request, provider=_success_provider())

        assert result == {"statusCode": 200, "result": "granted"}
        presenter = finalize.call_args.kwargs["presenter"]
        # The presenter handed to finalize_approval must target the stored
        # message; finalize_approval ends with show_resolved("approved", ...).
        presenter.show_resolved("approved", "U_ADMIN")
        client.chat_update.assert_called_once()
        update = client.chat_update.call_args.kwargs
        assert update["channel"] == "C_APPROVALS"
        assert update["ts"] == "1723456789.000100"
        assert "Approved" in update["blocks"][0]["text"]["text"]
        # No stale pending affordance survives.
        assert "approve_request" not in str(update["blocks"])

    def test_without_coordinates_nothing_is_rendered(self):
        request = pending_request(with_coordinates=False)
        client = MagicMock()

        with patch("src.core.approvals.finalize_approval") as finalize:
            result = _run(event(), client, request=request, provider=_success_provider())

        assert result == {"statusCode": 200, "result": "granted"}
        presenter = finalize.call_args.kwargs["presenter"]
        from src.core.presenter import NULL_PRESENTER

        assert presenter is NULL_PRESENTER
        # finalize_approval still DMs the requester on the real path, so the
        # assertion is specifically that no MESSAGE EDIT happens.
        client.chat_update.assert_not_called()

    def test_without_an_injected_factory_the_null_presenter_is_used(self):
        """app.py injects the factory; every other caller keeps headless
        behaviour rather than reaching into the handler layer from services."""
        request = pending_request()
        client = MagicMock()

        with patch("src.core.approvals.finalize_approval") as finalize:
            _run(
                event(),
                client,
                request=request,
                provider=_success_provider(),
                factory=False,
            )

        from src.core.presenter import NULL_PRESENTER

        assert finalize.call_args.kwargs["presenter"] is NULL_PRESENTER
        client.chat_update.assert_not_called()

    def test_a_raising_factory_falls_back_to_the_null_presenter(self):
        """Rendering is a nicety; it must never break the terminal write."""
        from src.services.grant_reconciliation import handle_grant_reconciliation_event

        request = pending_request()
        client = MagicMock()

        def boom(channel_id, message_ts):
            raise RuntimeError("presenter construction failed")

        with (
            patch(
                "src.services.grant_reconciliation._utc_now",
                return_value=datetime(2026, 8, 25, 12, 0, tzinfo=timezone.utc),
            ),
            patch(
                "src.services.grant_reconciliation.get_access_request",
                return_value=request,
            ),
            patch(
                "src.services.grant_reconciliation.get_provider",
                return_value=_success_provider(),
            ),
            patch(
                "src.services.grant_reconciliation.claim_grant_reconciliation",
                return_value=True,
            ),
            patch(
                "src.services.grant_reconciliation.transition_grant_pending_request",
                return_value=True,
            ),
            patch("src.core.approvals.finalize_approval") as finalize,
        ):
            result = handle_grant_reconciliation_event(event(), client, owner_id="lambda-1", presenter_factory=boom)

        from src.core.presenter import NULL_PRESENTER

        assert result == {"statusCode": 200, "result": "granted"}
        assert finalize.call_args.kwargs["presenter"] is NULL_PRESENTER


class TestFailureBranch:
    def test_the_message_is_updated_to_the_failure_rendering(self):
        request = pending_request()
        client = MagicMock()

        result = _run(event(), client, request=request, provider=_failure_provider())

        assert result == {"statusCode": 200, "result": "failed"}
        client.chat_update.assert_called_once()
        update = client.chat_update.call_args.kwargs
        assert update["channel"] == "C_APPROVALS"
        assert update["ts"] == "1723456789.000100"
        # The failure rendering, NOT the "still pending" one: at this point the
        # fenced write has landed but the in-memory object still says
        # grant_pending unless the branch advances it.
        rendered = str(update["blocks"])
        assert "Access grant failed" in update["text"] or "failed" in rendered
        assert "still pending" not in rendered
        # An admin can act from here.
        assert "approve_request" in rendered
        assert "deny_request" in rendered

    def test_a_failure_redraws_every_other_stored_copy_too(self):
        """Issue #44: an off-Slack approve drew the pending view on every copy;
        a failure must not leave "Check grant status" (an approve_request
        button) on the DM copies."""
        request = pending_request()
        request.approval_message_refs = [
            {"channel": "C_APPROVALS", "ts": "1723456789.000100", "kind": "approval"},
            {"channel": "D_ADMIN1", "ts": "2.2", "kind": "approval"},
        ]
        client = MagicMock()

        result = _run(event(), client, request=request, provider=_failure_provider())

        assert result == {"statusCode": 200, "result": "failed"}
        updated = [(c.kwargs["channel"], c.kwargs["ts"]) for c in client.chat_update.call_args_list]
        assert updated == [("C_APPROVALS", "1723456789.000100"), ("D_ADMIN1", "2.2")]
        for call in client.chat_update.call_args_list:
            rendered = str(call.kwargs["blocks"])
            assert "still pending" not in rendered
            assert "deny_request" in rendered

    def test_a_raising_copy_sync_never_changes_the_failed_result(self):
        request = pending_request()
        client = MagicMock()

        with patch(
            "src.handlers.slack_presenter.SlackMessagePresenter.sync_copies",
            side_effect=RuntimeError("boom"),
        ) as sync:
            result = _run(event(), client, request=request, provider=_failure_provider())

        assert result == {"statusCode": 200, "result": "failed"}
        sync.assert_called_once()

    def test_the_operator_notice_still_goes_out(self):
        request = pending_request()
        client = MagicMock()

        with patch("src.services.grant_reconciliation._notify_ops", return_value=True) as notify:
            _run(event(), client, request=request, provider=_failure_provider())

        notify.assert_called_once()
        assert "definitive failure" in notify.call_args.args[1]

    def test_without_coordinates_nothing_is_rendered(self):
        request = pending_request(with_coordinates=False)
        client = MagicMock()

        result = _run(event(), client, request=request, provider=_failure_provider())

        assert result == {"statusCode": 200, "result": "failed"}
        client.chat_update.assert_not_called()


class TestStalePathsNeverRender:
    @pytest.mark.parametrize("provider_factory", [_success_provider, _failure_provider])
    def test_a_lost_transition_returns_stale_without_touching_the_message(self, provider_factory):
        """Another writer owns the row -- rendering here would fight them."""
        request = pending_request()
        client = MagicMock()

        with patch(
            "src.services.grant_reconciliation._requeue_late_expiry_tombstone",
            return_value=None,
        ):
            result = _run(
                event(),
                client,
                request=request,
                provider=provider_factory(),
                transition=False,
            )

        assert result == {"statusCode": 200, "result": "stale"}
        client.chat_update.assert_not_called()

    def test_a_lost_claim_returns_stale_without_touching_the_message(self):
        from src.services.grant_reconciliation import handle_grant_reconciliation_event

        request = pending_request()
        client = MagicMock()

        with (
            patch(
                "src.services.grant_reconciliation._utc_now",
                return_value=datetime(2026, 8, 25, 12, 0, tzinfo=timezone.utc),
            ),
            patch(
                "src.services.grant_reconciliation.get_access_request",
                return_value=request,
            ),
            patch(
                "src.services.grant_reconciliation.claim_grant_reconciliation",
                return_value=False,
            ),
        ):
            result = handle_grant_reconciliation_event(
                event(),
                client,
                owner_id="lambda-1",
                presenter_factory=_slack_presenter_factory(client),
            )

        assert result == {"statusCode": 200, "result": "stale"}
        client.chat_update.assert_not_called()


class TestAppWiring:
    def test_app_injects_a_slack_presenter_factory(self):
        """The service never imports src.handlers; app.py supplies the factory."""
        import src.app as app

        context = MagicMock()
        context.aws_request_id = "lambda-1"
        bolt_app = MagicMock()
        with (
            patch.object(app, "_get_app", return_value=bolt_app),
            patch.object(app, "handle_grant_reconciliation_event") as handler,
        ):
            handler.return_value = {"statusCode": 200, "result": "granted"}
            app.lambda_handler(event(), context)

        factory = handler.call_args.kwargs["presenter_factory"]
        presenter = factory("C_APPROVALS", "1723456789.000100")
        presenter.show_resolved("approved", "U_ADMIN")
        bolt_app.client.chat_update.assert_called_once()
        assert bolt_app.client.chat_update.call_args.kwargs["channel"] == "C_APPROVALS"


class TestSuccessPathEndToEnd:
    """The success rendering, proven by REACHING it -- not by construction.

    ``TestSuccessBranch`` patches ``finalize_approval`` out and then calls
    ``show_resolved`` by hand. That proves the presenter is wired to the right
    (channel, ts); it does NOT prove the success path actually arrives at
    ``show_resolved``. This class runs the real ``finalize_approval`` against a
    real (moto) DynamoDB, mocking only the true externals -- the provider, the
    Slack client and the EventBridge scheduler -- so the whole chain has to hold:

        handle_grant_reconciliation_event
          -> _terminal_presenter (stored coordinates)
          -> finalize_approval (claim -> finalizing -> approved)
          -> presenter.show_resolved("approved", ...)
          -> SlackMessagePresenter.replace_source
          -> client.chat_update on the stored (channel, ts)
    """

    @pytest.fixture
    def dynamodb(self):
        import boto3
        from moto import mock_aws

        with mock_aws():
            client = boto3.client("dynamodb", region_name="us-east-1")
            client.create_table(
                TableName="test-access-requests",
                KeySchema=[{"AttributeName": "request_id", "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": "request_id", "AttributeType": "S"}],
                BillingMode="PAY_PER_REQUEST",
            )
            client.create_table(
                TableName="test-accounts",
                KeySchema=[{"AttributeName": "account_id", "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": "account_id", "AttributeType": "S"}],
                BillingMode="PAY_PER_REQUEST",
            )
            client.create_table(
                TableName="CloudAccess-DeprovisionMarkers",
                KeySchema=[{"AttributeName": "email", "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": "email", "AttributeType": "S"}],
                BillingMode="PAY_PER_REQUEST",
            )
            from src.services import dynamo

            dynamo.reset_dynamodb()
            yield boto3.resource("dynamodb", region_name="us-east-1")
            dynamo.reset_dynamodb()

    def _seed(self, dynamodb, request):
        from src.services.dynamo import save_access_request

        save_access_request(request)
        dynamodb.Table("test-accounts").put_item(
            Item={
                "account_id": request.account_id,
                "account_name": "prod-account",
                "cloud_provider": request.cloud_provider,
                "available_roles": [{"name": request.permission, "time_limited": False}],
            }
        )

    def _reconcile(self, client, request):
        from src.services.grant_reconciliation import handle_grant_reconciliation_event

        with (
            patch(
                "src.services.grant_reconciliation._utc_now",
                return_value=datetime(2026, 8, 25, 12, 0, tzinfo=timezone.utc),
            ),
            patch(
                "src.services.grant_reconciliation.get_provider",
                return_value=_success_provider(),
            ),
        ):
            return handle_grant_reconciliation_event(
                event(),
                client,
                owner_id="lambda-1",
                presenter_factory=_slack_presenter_factory(client),
            )

    def test_the_success_path_reaches_the_approved_rendering(self, dynamodb):
        request = pending_request()
        self._seed(dynamodb, request)
        client = MagicMock()

        result = self._reconcile(client, request)

        assert result == {"statusCode": 200, "result": "granted"}

        # The row really reached the TERMINAL success status -- `granted` is
        # only intermediate, so asserting it here would pass on a half-run
        # finalization.
        from src.services.dynamo import get_access_request

        stored = get_access_request("req-1", consistent=True)
        assert stored.status == "approved"

        # ...and the approval message really was edited, by the real
        # finalize_approval, onto the stored coordinates.
        #
        # TWO edits, in order -- a detail only an end-to-end run surfaces:
        # finalize_approval calls show_finalizing on the way through, THEN
        # show_resolved at the end. Both must land on the same stored message,
        # and the LAST one is what the channel is left showing.
        assert client.chat_update.call_count == 2
        for call in client.chat_update.call_args_list:
            assert call.kwargs["channel"] == "C_APPROVALS"
            assert call.kwargs["ts"] == "1723456789.000100"

        interim = client.chat_update.call_args_list[0].kwargs
        assert interim["text"] == "Finalizing approved access"

        final = client.chat_update.call_args_list[-1].kwargs
        assert final["text"] == "Request approved"
        assert final["blocks"] == [
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": "*Approved* by <@U_ADMIN>"},
            }
        ]
        # No stale pending copy and no live button survive the FINAL edit --
        # the interim "Finalizing" rendering does still carry a Retry button,
        # which is correct while finalization is genuinely in flight.
        rendered = str(final["blocks"])
        assert "still pending" not in rendered
        assert "approve_request" not in rendered

    def test_without_coordinates_the_same_path_edits_nothing(self, dynamodb):
        """Same real chain, coordinates absent: the grant must still complete.

        Pins that the NULL_PRESENTER fallback is inert rather than merely
        untested -- and that ``send_request_result``'s requester DM (a real
        chat_postMessage) is not what the chat_update assertions above are
        picking up.
        """
        request = pending_request(with_coordinates=False)
        self._seed(dynamodb, request)
        client = MagicMock()

        result = self._reconcile(client, request)

        assert result == {"statusCode": 200, "result": "granted"}

        from src.services.dynamo import get_access_request

        assert get_access_request("req-1", consistent=True).status == "approved"
        client.chat_update.assert_not_called()
        # The requester DM still goes out -- proving the run really did traverse
        # finalize_approval's notification tail, so the absent chat_update above
        # is a genuine no-op and not a path that never executed.
        client.chat_postMessage.assert_called_once()
        assert client.chat_postMessage.call_args.kwargs["channel"] == "U_REQUESTER"


class TestOffboardedBeforeReconciliation(TestSuccessPathEndToEnd):
    """A pending assignment confirmed after its requester was offboarded is removed, not completed."""

    def _offboard(self, dynamodb, at="2026-08-25T09:00:00+00:00"):
        dynamodb.Table("CloudAccess-DeprovisionMarkers").put_item(
            Item={"email": "user@example.com", "deprovisioned_at": at}
        )

    def test_the_access_is_removed(self, dynamodb):
        from src.services.dynamo import get_access_request

        self._seed(dynamodb, pending_request())
        self._offboard(dynamodb)
        with patch("src.core.grants.revoke", return_value=MagicMock(status="revoked")) as revoke:
            result = self._reconcile(MagicMock(), pending_request())

        assert result == {"statusCode": 200, "result": "revoked"}
        assert revoke.call_args.args[0] == "req-1"
        assert get_access_request("req-1", consistent=True).status == "grant_pending"  # revoke is stubbed

    def test_a_failed_removal_alerts_and_is_retried(self, dynamodb):
        from src.services.dynamo import get_access_request

        self._seed(dynamodb, pending_request())
        self._offboard(dynamodb)
        with (
            patch("src.core.grants.revoke", side_effect=RuntimeError("provider down")),
            patch("src.core.grants.notify_reconciliation_operators") as alert,
            patch("src.services.grant_reconciliation.enqueue_grant_reconciliation") as enqueue,
        ):
            result = self._reconcile(MagicMock(), pending_request())

        assert result == {"statusCode": 202, "result": "pending"}
        alert.assert_called_once()
        enqueue.assert_called_once()
        assert get_access_request("req-1", consistent=True).status == "grant_pending"

    def test_a_queued_removal_is_not_reported_as_done(self, dynamodb):
        self._seed(dynamodb, pending_request())
        self._offboard(dynamodb)
        client = MagicMock()
        with (
            patch("src.core.grants.revoke", return_value=MagicMock(status="grant_pending")),
            patch("src.services.grant_reconciliation.enqueue_grant_reconciliation") as enqueue,
        ):
            result = self._reconcile(client, pending_request())

        assert result == {"statusCode": 202, "result": "pending"}
        enqueue.assert_called_once()
        client.chat_update.assert_not_called()

    def test_a_removal_which_keeps_failing_alerts_once(self, dynamodb):
        from src.core import grants

        self._seed(dynamodb, pending_request())
        with (
            patch("src.core.grants.revoke", side_effect=RuntimeError("provider down")),
            patch("src.core.grants.notify_reconciliation_operators", side_effect=[False, True, True]) as alert,
        ):
            outcomes = [grants.end_offboarded_grant("req-1", client=MagicMock(), alert_once=True) for _ in range(4)]

        assert outcomes == [grants.NOT_REMOVED] * 4
        # An undelivered alert is tried again; a delivered one is not repeated.
        assert alert.call_count == 2

    def test_an_offboarding_before_the_approval_does_not_block_it(self, dynamodb):
        from src.services.dynamo import get_access_request

        self._seed(dynamodb, pending_request())
        self._offboard(dynamodb, at="2026-08-25T08:00:30+00:00")  # reactivated, then approved at 08:01

        assert self._reconcile(MagicMock(), pending_request()) == {"statusCode": 200, "result": "granted"}
        assert get_access_request("req-1", consistent=True).status == "approved"

    # The inherited cases are already run by the parent class.
    test_the_success_path_reaches_the_approved_rendering = None
    test_without_coordinates_the_same_path_edits_nothing = None
