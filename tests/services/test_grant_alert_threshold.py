"""The operator alert for a grant that never lands.

Two properties: it fires after ~3 minutes of genuinely-unconfirmed time, and
it says enough for an operator to act without opening DynamoDB.
"""

from unittest.mock import MagicMock, patch

from src.models.request import AccessRequest


def pending_request():
    request = AccessRequest(
        request_id="req-1",
        user_email="user@example.com",
        slack_user_id="U_REQUESTER",
        account_id="100012345678",
        cloud_provider="aws",
        permission="AdminAccess",
        justification="Need access",
        status="grant_pending",
        created_at="2026-07-13T08:00:00+00:00",
        approver_id="U_ADMIN",
    )
    request.processing_attempt_id = "attempt-1"
    request.provider_operation_id = "task-1"
    request.reconciliation_generation = 3
    request.reconciliation_owner = "lambda-1"
    request.reconciliation_claimed_at = "2026-07-13T08:03:00+00:00"
    request.provider_principal_id = "user-abc"
    request.provider_permission_id = "arn:ps"
    return request


def test_threshold_is_three_minutes_of_unconfirmed_time():
    """Generations fire at t=0,60,120,180s. The alert must land on the one
    that represents 3 minutes -- not 4."""
    from src.services import grant_reconciliation as gr

    assert gr.RECONCILE_RETRY_DELAY_SECONDS == 60
    assert gr.MAX_RECONCILE_ATTEMPTS == 4
    elapsed = (gr.MAX_RECONCILE_ATTEMPTS - 1) * gr.RECONCILE_RETRY_DELAY_SECONDS
    assert elapsed == 180


def _fire(request, **kwargs):
    from src.services.grant_reconciliation import _handle_alert_threshold

    client = MagicMock()
    with (
        patch("src.services.ops_notify._notify_ops", return_value=True) as notify,
        patch(
            "src.services.grant_reconciliation.mark_grant_reconciliation_alerted",
            return_value=True,
        ),
    ):
        result = _handle_alert_threshold(request, client, **kwargs)
    return result, notify


def _admin_text(notify):
    """The detailed message, which reaches admin DMs only."""
    return notify.call_args.kwargs["admin_text"]


class TestAlertContent:
    def test_alert_identifies_the_stuck_request(self):
        result, notify = _fire(pending_request())

        text = _admin_text(notify)
        assert "req-1" in text
        assert "AdminAccess" in text
        assert "100012345678" in text
        assert "user@example.com" in text
        assert result == {"statusCode": 202, "result": "pending_alerted"}

    def test_alert_states_how_long_it_has_been_unconfirmed(self):
        _, notify = _fire(pending_request())

        assert "3 minutes" in _admin_text(notify)

    def test_unconfirmed_creation_and_unlisted_assignment_read_differently(self):
        """Two very different failures must not share one message."""
        _, unconfirmed = _fire(pending_request())
        _, unlisted = _fire(pending_request(), unverified=True)

        assert _admin_text(unconfirmed) != _admin_text(unlisted)
        assert "not listed" in _admin_text(unlisted).lower()

    def test_alert_still_fires_when_details_are_missing(self):
        """A partial record must never cost us the alert itself."""
        request = pending_request()
        request.user_email = None
        request.permission = None

        result, notify = _fire(request)

        assert notify.called
        assert "req-1" in _admin_text(notify)
        assert result == {"statusCode": 202, "result": "pending_alerted"}


class TestDestinationSplit:
    """The ops_channel may be shared, so it gets the generic message; admins
    are individuals and get the detail they need to act.
    """

    def _fire_real_notify(self, request, *, admins, ops_channel="C_OPS", **kwargs):
        from src.services.grant_reconciliation import _handle_alert_threshold

        client = MagicMock()
        config = {"ops_channel": ops_channel, "admin_users": admins}
        with (
            patch(
                "src.services.grant_reconciliation.get_config_value",
                side_effect=lambda key: config.get(key),
            ),
            patch(
                "src.services.ops_notify.get_config_value",
                side_effect=lambda key: config.get(key),
            ),
            patch(
                "src.services.grant_reconciliation.mark_grant_reconciliation_alerted",
                return_value=True,
            ),
        ):
            result = _handle_alert_threshold(request, client, **kwargs)
        sent = {call.kwargs["channel"]: call.kwargs["text"] for call in client.chat_postMessage.call_args_list}
        return result, sent

    def test_shared_channel_gets_no_identifiers(self):
        result, sent = self._fire_real_notify(pending_request(), admins=["U_ADMIN"])

        channel_text = sent["C_OPS"]
        assert "req-1" not in channel_text
        assert "task-1" not in channel_text
        assert "user@example.com" not in channel_text
        assert "100012345678" not in channel_text
        assert result == {"statusCode": 202, "result": "pending_alerted"}

    def test_admin_dm_gets_the_full_detail(self):
        _, sent = self._fire_real_notify(pending_request(), admins=["U_ADMIN"])

        admin_text = sent["U_ADMIN"]
        assert "req-1" in admin_text
        assert "user@example.com" in admin_text
        assert "100012345678" in admin_text
        assert "AdminAccess" in admin_text
        assert "3 minutes" in admin_text

    def test_every_admin_is_reached(self):
        _, sent = self._fire_real_notify(pending_request(), admins=["U_A", "U_B"])

        assert "req-1" in sent["U_A"]
        assert "req-1" in sent["U_B"]

    def test_unlisted_assignment_reads_differently_for_admins(self):
        _, plain = self._fire_real_notify(pending_request(), admins=["U_ADMIN"])
        _, unlisted = self._fire_real_notify(pending_request(), admins=["U_ADMIN"], unverified=True)

        assert "not listed" in unlisted["U_ADMIN"].lower()
        assert plain["U_ADMIN"] != unlisted["U_ADMIN"]

    def test_admin_only_configuration_still_alerts(self):
        result, sent = self._fire_real_notify(pending_request(), admins=["U_ADMIN"], ops_channel=None)

        assert "req-1" in sent["U_ADMIN"]
        assert result == {"statusCode": 202, "result": "pending_alerted"}


def test_alert_fires_once_because_the_claim_is_fenced_on_alerted_at():
    """`claimed_generation % MAX_RECONCILE_ATTEMPTS == 0` would also be true
    at 2x, 3x... the threshold. It never gets there: claim_grant_reconciliation
    requires attribute_not_exists(reconciliation_alerted_at), so once the
    alert is written no worker can claim the request again. Shortening the
    threshold must not turn a single page into a recurring one.
    """
    import inspect

    from src.services import dynamo

    source = inspect.getsource(dynamo.claim_grant_reconciliation)
    assert "attribute_not_exists(reconciliation_alerted_at)" in source
    assert "attribute_not_exists(reconciliation_manual_review_at)" in source
