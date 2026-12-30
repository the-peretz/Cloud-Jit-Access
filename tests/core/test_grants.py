from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.core.errors import InvalidState, NotFound, Transient
from src.models.request import AccessRequest


def _make_request(request_id="req-123", permission="AdminPermissions", cloud_provider="tencent"):
    return AccessRequest(
        request_id=request_id,
        user_email="user@example.com",
        slack_user_id="U123",
        account_id="900000001000",
        cloud_provider=cloud_provider,
        permission=permission,
        justification="testing",
        status="approved",
        created_at=datetime.now(timezone.utc).isoformat(),
    )


@patch("src.core.grants.get_account")
def test_emit_access_ended_posts_expected_dm_kwargs(mock_get_account):
    from src.core.grants import emit_access_ended

    mock_get_account.return_value = {
        "account_id": "900000001000",
        "account_name": "Prod",
        "cloud_provider": "tencent",
    }
    client = MagicMock()
    request = _make_request()

    emit_access_ended(
        client,
        request,
        role_name="AdminPermissions",
        account_id="900000001000",
        cloud_provider="tencent",
        reason="expired after 12 hours",
    )

    client.chat_postMessage.assert_called_once()
    kwargs = client.chat_postMessage.call_args[1]
    assert kwargs["channel"] == "U123"
    assert kwargs["text"] == "Your AdminPermissions access to Prod (900000001000) has ended — expired after 12 hours."
    blocks = kwargs["blocks"]
    button = blocks[1]["elements"][0]
    assert button["action_id"] == "re_request_access"
    assert button["value"] == "req-123"
    assert "Prod (900000001000)" in blocks[0]["text"]["text"]


@patch("src.core.grants.build_access_ended_blocks")
@patch("src.core.grants.get_account")
def test_emit_access_ended_passes_bare_reason_to_blocks_builder(mock_get_account, mock_build_blocks):
    from src.core.grants import emit_access_ended

    mock_get_account.return_value = {
        "account_id": "900000001000",
        "account_name": "Prod",
        "cloud_provider": "tencent",
    }
    mock_build_blocks.return_value = []
    client = MagicMock()
    request = _make_request()

    emit_access_ended(
        client,
        request,
        role_name="AdminPermissions",
        account_id="900000001000",
        cloud_provider="tencent",
        reason="expired after 12 hours",
    )

    mock_build_blocks.assert_called_once_with(
        "req-123",
        "AdminPermissions",
        "Prod (900000001000)",
        "expired after 12 hours",
        None,
    )
    kwargs = client.chat_postMessage.call_args[1]
    assert "—" in kwargs["text"]
    assert kwargs["text"].endswith(".")


@patch("src.core.grants.get_account")
def test_emit_access_ended_swallows_slack_failure(mock_get_account, caplog):
    from src.core.grants import emit_access_ended

    mock_get_account.return_value = {
        "account_id": "900000001000",
        "account_name": "Prod",
        "cloud_provider": "tencent",
    }
    client = MagicMock()
    client.chat_postMessage.side_effect = RuntimeError("boom")
    request = _make_request()

    emit_access_ended(
        client,
        request,
        role_name="AdminPermissions",
        account_id="900000001000",
        cloud_provider="tencent",
        reason="expired after 12 hours",
    )

    assert "Failed to send expiry notification" in caplog.text
    assert "exception_class=RuntimeError" in caplog.text


@patch("src.core.grants.get_account")
def test_emit_access_ended_falsy_request_emits_nothing(mock_get_account):
    from src.core.grants import emit_access_ended

    client = MagicMock()

    emit_access_ended(
        client,
        None,
        role_name="AdminPermissions",
        account_id="900000001000",
        cloud_provider="tencent",
        reason="expired after 12 hours",
    )

    client.chat_postMessage.assert_not_called()
    mock_get_account.assert_not_called()


# --- Task 9: active-grant queries + manual revoke engine ---


def _active(request_id="req-active", status="granted", **kwargs):
    request = _make_request(request_id=request_id, **kwargs)
    request.status = status
    return request


def _ok():
    return {"success": True}


def test_active_grant_statuses_is_the_agreed_tuple():
    from src.core.grants import ACTIVE_GRANT_STATUSES

    assert ACTIVE_GRANT_STATUSES == ("approved", "granted", "finalizing", "grant_pending")


@patch("src.core.grants.list_requests_by_status_newest_first")
def test_list_active_grants_spans_every_active_status(mock_list):
    from src.core.grants import ACTIVE_GRANT_STATUSES, list_active_grants

    by_status = {status: [_active(request_id=f"req-{status}", status=status)] for status in ACTIVE_GRANT_STATUSES}
    mock_list.side_effect = lambda status, **kwargs: (by_status.get(status, []), None)

    grants, cursor = list_active_grants()

    assert [g.request_id for g in grants] == [f"req-{status}" for status in ACTIVE_GRANT_STATUSES]
    assert cursor is None
    assert [call[0][0] for call in mock_list.call_args_list] == list(ACTIVE_GRANT_STATUSES)


@patch("src.core.grants.list_requests_by_status_newest_first")
def test_list_active_grants_filters_by_requester_scope_provider_and_account(mock_list):
    """``requester_scope`` is EXACT match (case-insensitive), never substring.

    It is the authorization boundary the router pins a non-admin to
    (``routers/grants.py``'s ``effective_requester``), so it must behave
    exactly as the old single ``requester_email`` parameter did -- an
    admin-only substring rule belongs to the separate ``requester_filter``
    parameter (see ``test_list_active_grants_requester_filter_matches_partial_email``).
    """
    from src.core.grants import list_active_grants

    wanted = _active(request_id="req-wanted")
    wanted.user_email = "me@example.com"
    other_email = _active(request_id="req-other-email")
    other_email.user_email = "someone@example.com"
    other_provider = _active(request_id="req-other-provider", cloud_provider="aws")
    other_provider.user_email = "me@example.com"
    other_account = _active(request_id="req-other-account")
    other_account.user_email = "me@example.com"
    other_account.account_id = "999999999999"

    mock_list.side_effect = lambda status, **kwargs: (
        ([wanted, other_email, other_provider, other_account] if status == "granted" else []),
        None,
    )

    grants, _ = list_active_grants(
        requester_scope="ME@example.com",
        provider="tencent",
        account_id="900000001000",
    )

    assert [g.request_id for g in grants] == ["req-wanted"]


@patch("src.core.grants.list_requests_by_status_newest_first")
def test_list_active_grants_requester_scope_is_never_a_substring_match(mock_list):
    """THE SECURITY INVARIANT: a substring-matching name must not widen scope.

    ``alice@corp.com`` is a literal substring of ``malice@corp.com``. If
    ``requester_scope`` (the non-admin authorization parameter) ever behaved
    like a substring filter, alice would see malice's grants too. It must
    not.
    """
    from src.core.grants import list_active_grants

    alice_grant = _active(request_id="req-alice")
    alice_grant.user_email = "alice@corp.com"
    malice_grant = _active(request_id="req-malice")
    malice_grant.user_email = "malice@corp.com"

    mock_list.side_effect = lambda status, **kwargs: (
        ([alice_grant, malice_grant] if status == "granted" else []),
        None,
    )

    grants, _ = list_active_grants(requester_scope="alice@corp.com")

    assert [g.request_id for g in grants] == ["req-alice"]


@patch("src.core.grants.list_requests_by_status_newest_first")
def test_list_active_grants_requester_filter_matches_partial_email(mock_list):
    """``requester_filter`` (admin-only) IS a case-insensitive substring match."""
    from src.core.grants import list_active_grants

    wanted = _active(request_id="req-wanted")
    wanted.user_email = "alice@example.test"
    other = _active(request_id="req-other")
    other.user_email = "someone-else@acme.example"

    mock_list.side_effect = lambda status, **kwargs: (
        ([wanted, other] if status == "granted" else []),
        None,
    )

    grants, _ = list_active_grants(requester_filter="alice")

    assert [g.request_id for g in grants] == ["req-wanted"]


@patch("src.core.grants.list_requests_by_status_newest_first")
def test_list_active_grants_requester_filter_is_case_insensitive_and_trims(mock_list):
    from src.core.grants import list_active_grants

    wanted = _active(request_id="req-wanted")
    wanted.user_email = "Alice@Example.Test"

    mock_list.side_effect = lambda status, **kwargs: (
        ([wanted] if status == "granted" else []),
        None,
    )

    grants, _ = list_active_grants(requester_filter="  ALICE  ")

    assert [g.request_id for g in grants] == ["req-wanted"]


@patch("src.core.grants.list_requests_by_status_newest_first")
def test_list_active_grants_requester_scope_and_filter_both_apply(mock_list):
    """Both parameters may be supplied together: scope narrows, filter narrows further.

    This is the shape an admin's own ``?requester=`` narrowing would take if
    ever combined with a forced scope -- exercised here directly at core to
    pin that neither parameter silently overrides the other.
    """
    from src.core.grants import list_active_grants

    wanted = _active(request_id="req-wanted")
    wanted.user_email = "alice@example.test"
    same_scope_no_filter_match = _active(request_id="req-scope-only")
    same_scope_no_filter_match.user_email = "alice@example.test"

    mock_list.side_effect = lambda status, **kwargs: (
        ([wanted, same_scope_no_filter_match] if status == "granted" else []),
        None,
    )

    grants, _ = list_active_grants(
        requester_scope="alice@example.test",
        requester_filter="alice",
    )

    assert {g.request_id for g in grants} == {"req-wanted", "req-scope-only"}


@patch("src.core.grants.list_requests_by_status_newest_first")
def test_list_active_grants_returns_resumable_cursor_naming_its_status(mock_list):
    from src.core.grants import list_active_grants

    def fake(status, **kwargs):
        if status == "approved":
            return ([_active(request_id="req-a", status="approved")], {"request_id": "req-a"})
        return ([], None)

    mock_list.side_effect = fake

    grants, cursor = list_active_grants(limit=1)

    assert [g.request_id for g in grants] == ["req-a"]
    assert cursor is not None
    assert cursor["status"] == "approved"
    assert cursor["key"] == {"request_id": "req-a"}

    # resuming must continue from that status, not restart at the beginning
    mock_list.reset_mock()
    mock_list.side_effect = lambda status, **kwargs: ([], None)
    list_active_grants(limit=1, start_key=cursor)
    first_call = mock_list.call_args_list[0]
    assert first_call[0][0] == "approved"
    assert first_call[1]["start_key"] == {"request_id": "req-a"}


@patch("src.core.grants.list_requests_by_status_newest_first")
def test_list_active_grants_reads_via_the_newest_first_sibling_reader(mock_list):
    """The ordering fix: ``list_active_grants`` calls the ``by_status`` /
    newest-first sibling reader, NOT ``list_requests_by_status`` (the
    ``status-index`` reader with no defined order, shared with
    ``grant_reconciliation`` -- see
    ``test_list_requests_by_status_still_queries_status_index_unchanged`` for
    the pin that the old reader itself is untouched).

    Ordering here is delegated entirely to the reader: this test only proves
    ``list_active_grants`` preserves whatever order the reader returns within
    one status partition -- it must not re-sort or otherwise disturb it.
    """
    from src.core.grants import list_active_grants

    newest = _active(request_id="req-newest", status="granted")
    middle = _active(request_id="req-middle", status="granted")
    oldest = _active(request_id="req-oldest", status="granted")

    mock_list.side_effect = lambda status, **kwargs: (
        ([newest, middle, oldest] if status == "granted" else []),
        None,
    )

    grants, _ = list_active_grants()

    assert [g.request_id for g in grants] == ["req-newest", "req-middle", "req-oldest"]
    mock_list.assert_called()


@patch("src.core.grants.get_access_request")
def test_get_grant_uses_a_strong_read(mock_get):
    from src.core.grants import get_grant

    request = _active()
    mock_get.return_value = request

    assert get_grant("req-active") is request
    mock_get.assert_called_once_with("req-active", consistent=True)


@patch("src.core.grants.get_access_request")
def test_get_grant_raises_not_found(mock_get):
    from src.core.grants import get_grant

    mock_get.return_value = None

    with pytest.raises(NotFound):
        get_grant("missing")


@patch("src.core.grants.get_access_request")
def test_revoke_raises_not_found_for_missing_request(mock_get):
    from src.core.grants import revoke

    mock_get.return_value = None

    with pytest.raises(NotFound):
        revoke("missing", "U-ADMIN", "slack", client=MagicMock())


@pytest.mark.parametrize("status", ["pending", "denied", "expired", "revoked", "failed", "processing"])
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_on_non_active_status_raises_without_touching_the_provider(
    mock_get, mock_get_provider, mock_write, status
):
    from src.core.grants import revoke

    mock_get.return_value = _active(status=status)
    client = MagicMock()

    with pytest.raises(InvalidState) as excinfo:
        revoke("req-active", "U-ADMIN", "slack", client=client)

    assert excinfo.value.current_status == status
    mock_get_provider.assert_not_called()
    mock_write.assert_not_called()
    client.chat_postMessage.assert_not_called()


@patch("src.core.grants.emit_access_ended")
@patch("src.core.grants.cancel_revocation_schedule")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_calls_the_provider_before_it_writes_revoked(
    mock_get, mock_get_provider, mock_write, mock_cancel, mock_emit
):
    """FAIL-SAFE ORDERING: the cloud grant must be gone before the record says so.

    Writing first and then failing the provider call would leave a record
    claiming access was revoked while the grant is still live.
    """
    from unittest.mock import call

    from src.core.grants import revoke

    request = _active()
    request.scheduler_arn = "arn:aws:scheduler:us-east-1:1:schedule/g/revoke-req-active"
    mock_get.return_value = request
    provider = MagicMock()
    provider.revoke_role.return_value = _ok()
    mock_get_provider.return_value = provider
    mock_write.return_value = True

    parent = MagicMock()
    parent.attach_mock(mock_get_provider, "get_provider")
    parent.attach_mock(mock_write, "revoke_request_for_actor")
    parent.attach_mock(mock_emit, "emit_access_ended")

    revoke("req-active", "U-ADMIN", "slack", client=MagicMock())

    names = [entry[0] for entry in parent.mock_calls]
    provider_index = next(i for i, n in enumerate(names) if "revoke_role" in n)
    write_index = next(i for i, n in enumerate(names) if "revoke_request_for_actor" in n)
    emit_index = next(i for i, n in enumerate(names) if "emit_access_ended" in n)
    assert provider_index < write_index, f"provider revoke must precede the durable write; saw {names}"
    assert write_index < emit_index
    assert call.get_provider("tencent") in parent.mock_calls


@pytest.mark.parametrize("result", [{"success": False}, {"success": "yes"}, {}, None, "granted"])
@patch("src.core.grants.emit_access_ended")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_leaves_the_record_untouched_when_the_provider_declines(
    mock_get, mock_get_provider, mock_write, mock_emit, result
):
    from src.core.grants import revoke

    mock_get.return_value = _active()
    provider = MagicMock()
    provider.revoke_role.return_value = result
    mock_get_provider.return_value = provider

    with pytest.raises(Transient) as excinfo:
        revoke("req-active", "U-ADMIN", "slack", client=MagicMock())

    assert excinfo.value.reason_code == "provider_revoke_failed"
    mock_write.assert_not_called()
    mock_emit.assert_not_called()


@patch("src.core.grants.emit_access_ended")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_leaves_the_record_untouched_when_the_provider_raises(
    mock_get, mock_get_provider, mock_write, mock_emit
):
    from src.core.grants import revoke

    mock_get.return_value = _active()
    provider = MagicMock()
    provider.revoke_role.side_effect = RuntimeError("provider down")
    mock_get_provider.return_value = provider

    with pytest.raises(RuntimeError):
        revoke("req-active", "U-ADMIN", "slack", client=MagicMock())

    mock_write.assert_not_called()
    mock_emit.assert_not_called()


@patch("src.core.grants.emit_access_ended")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_raises_invalid_state_and_sends_no_dm_on_conditional_write_failure(
    mock_get, mock_get_provider, mock_write, mock_emit
):
    from src.core.grants import revoke

    mock_get.return_value = _active()
    provider = MagicMock()
    provider.revoke_role.return_value = _ok()
    mock_get_provider.return_value = provider
    mock_write.return_value = False
    client = MagicMock()

    with pytest.raises(InvalidState):
        revoke("req-active", "U-ADMIN", "slack", client=client)

    mock_emit.assert_not_called()
    client.chat_postMessage.assert_not_called()


@patch("src.core.grants.get_account")
@patch("src.core.grants.cancel_revocation_schedule")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_happy_path_emits_exactly_one_dm_and_returns_revoked_request(
    mock_get, mock_get_provider, mock_write, mock_cancel, mock_get_account
):
    from src.core.grants import revoke

    mock_get_account.return_value = {
        "account_id": "900000001000",
        "account_name": "Prod",
        "cloud_provider": "tencent",
    }
    request = _active()
    scheduler_arn = "arn:aws:scheduler:us-east-1:1:schedule/g/revoke-req-active"
    request.scheduler_arn = scheduler_arn
    mock_get.return_value = request
    provider = MagicMock()
    provider.revoke_role.return_value = _ok()
    mock_get_provider.return_value = provider
    mock_write.return_value = True
    client = MagicMock()

    result = revoke("req-active", "UADMIN01", "slack", client=client)

    assert result.status == "revoked"
    client.chat_postMessage.assert_called_once()
    kwargs = client.chat_postMessage.call_args[1]
    assert kwargs["channel"] == "U123"
    assert kwargs["text"] == ("Your AdminPermissions access to Prod (900000001000) has ended — revoked by <@UADMIN01>.")
    # captured before the call: revoke() nulls scheduler_arn on the returned
    # snapshot to match the row's REMOVE, so reading it back would now be None
    mock_cancel.assert_called_once_with(scheduler_arn)


@patch("src.core.grants.emit_access_ended")
@patch("src.core.grants.cancel_revocation_schedule")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_passes_the_bare_reason_phrase_to_the_emitter(
    mock_get, mock_get_provider, mock_write, mock_cancel, mock_emit
):
    from src.core.grants import revoke

    mock_get.return_value = _active()
    provider = MagicMock()
    provider.revoke_role.return_value = _ok()
    mock_get_provider.return_value = provider
    mock_write.return_value = True

    revoke("req-active", "UADMIN01", "slack", client=MagicMock())

    kwargs = mock_emit.call_args[1]
    assert kwargs["revoked_by"] == "UADMIN01"
    assert kwargs["reason"] is None
    assert kwargs["role_name"] == "AdminPermissions"
    assert kwargs["account_id"] == "900000001000"
    assert kwargs["cloud_provider"] == "tencent"


@patch("src.core.grants.emit_access_ended")
@patch("src.core.grants.cancel_revocation_schedule")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_appends_a_caller_supplied_reason(mock_get, mock_get_provider, mock_write, mock_cancel, mock_emit):
    from src.core.grants import revoke

    mock_get.return_value = _active()
    provider = MagicMock()
    provider.revoke_role.return_value = _ok()
    mock_get_provider.return_value = provider
    mock_write.return_value = True

    revoke("req-active", "UADMIN01", "slack", client=MagicMock(), reason="incident 42")

    assert mock_emit.call_args[1]["revoked_by"] == "UADMIN01"
    assert mock_emit.call_args[1]["reason"] == "incident 42"


@pytest.mark.parametrize(
    "actor,expected",
    [
        ("U01ABCDEF", "<@U01ABCDEF>"),
        ("W01ABCDEF", "<@W01ABCDEF>"),
        ("alice@example.test", "alice@example.test"),
        ("scim-deprovision", "scim-deprovision"),
        ("U-ADMIN", "U-ADMIN"),
        ("u01abcdef", "u01abcdef"),
    ],
)
def test_format_actor_for_slack_mentions_only_slack_user_ids(actor, expected):
    from src.services.notifications import format_actor_for_slack

    assert format_actor_for_slack(actor) == expected


@patch("src.core.grants.emit_access_ended")
@patch("src.core.grants.cancel_revocation_schedule")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_console_revoke_by_email_is_plain_text_and_keeps_the_stored_actor(
    mock_get, mock_get_provider, mock_write, mock_cancel, mock_emit
):
    from src.core.grants import revoke

    mock_get.return_value = _active()
    provider = MagicMock()
    provider.revoke_role.return_value = _ok()
    mock_get_provider.return_value = provider
    mock_write.return_value = True

    result = revoke("req-active", "alice@example.test", "web", client=MagicMock(), reason="incident 42")

    assert mock_emit.call_args[1]["revoked_by"] == "alice@example.test"
    assert mock_emit.call_args[1]["reason"] == "incident 42"
    assert result.revoked_by == "alice@example.test"


@patch("src.core.grants.emit_access_ended")
@patch("src.core.grants.notify_reconciliation_operators")
@patch("src.core.grants.cancel_revocation_schedule")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_notifies_operators_when_schedule_cancellation_fails_and_still_dms(
    mock_get, mock_get_provider, mock_write, mock_cancel, mock_notify, mock_emit
):
    from src.core.grants import revoke

    request = _active()
    request.scheduler_arn = "arn:aws:scheduler:us-east-1:1:schedule/g/revoke-req-active"
    mock_get.return_value = request
    provider = MagicMock()
    provider.revoke_role.return_value = _ok()
    mock_get_provider.return_value = provider
    mock_write.return_value = True
    mock_cancel.side_effect = RuntimeError("scheduler down")
    client = MagicMock()

    result = revoke("req-active", "U-ADMIN", "slack", client=client)

    assert result.status == "revoked"
    mock_notify.assert_called_once_with(client, reason="cancel_failed")
    mock_emit.assert_called_once()


@patch("src.core.grants.emit_access_ended")
@patch("src.core.grants.notify_reconciliation_operators")
@patch("src.core.grants.cancel_revocation_schedule")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_survives_a_failing_operator_notification(
    mock_get, mock_get_provider, mock_write, mock_cancel, mock_notify, mock_emit
):
    from src.core.grants import revoke

    request = _active()
    request.scheduler_arn = "arn:aws:scheduler:us-east-1:1:schedule/g/revoke-req-active"
    mock_get.return_value = request
    provider = MagicMock()
    provider.revoke_role.return_value = _ok()
    mock_get_provider.return_value = provider
    mock_write.return_value = True
    mock_cancel.side_effect = RuntimeError("scheduler down")
    mock_notify.side_effect = RuntimeError("slack down")

    result = revoke("req-active", "U-ADMIN", "slack", client=MagicMock())

    assert result.status == "revoked"
    mock_emit.assert_called_once()


@patch("src.core.grants.emit_access_ended")
@patch("src.core.grants.notify_reconciliation_operators")
@patch("src.core.grants.cancel_revocation_schedule")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_skips_schedule_cancellation_when_there_is_no_schedule(
    mock_get, mock_get_provider, mock_write, mock_cancel, mock_notify, mock_emit
):
    from src.core.grants import revoke

    request = _active()
    request.scheduler_arn = None
    mock_get.return_value = request
    provider = MagicMock()
    provider.revoke_role.return_value = _ok()
    mock_get_provider.return_value = provider
    mock_write.return_value = True

    revoke("req-active", "U-ADMIN", "slack", client=MagicMock())

    mock_cancel.assert_not_called()
    mock_notify.assert_not_called()
    mock_emit.assert_called_once()


@patch("src.core.grants.emit_access_ended")
@patch("src.core.grants.cancel_revocation_schedule")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_forwards_the_provider_identifier_snapshot_when_present(
    mock_get, mock_get_provider, mock_write, mock_cancel, mock_emit
):
    from src.core.grants import revoke

    request = _active()
    request.provider_principal_id = "principal-1"
    request.provider_permission_id = "permission-1"
    mock_get.return_value = request
    provider = MagicMock()
    provider.revoke_role.return_value = _ok()
    mock_get_provider.return_value = provider
    mock_write.return_value = True

    revoke("req-active", "U-ADMIN", "slack", client=MagicMock())

    provider.revoke_role.assert_called_once_with(
        "user@example.com",
        "900000001000",
        "AdminPermissions",
        provider_principal_id="principal-1",
        provider_permission_id="permission-1",
    )


@patch("src.core.grants.emit_access_ended")
@patch("src.core.grants.cancel_revocation_schedule")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_omits_a_partial_provider_identifier_snapshot(
    mock_get, mock_get_provider, mock_write, mock_cancel, mock_emit
):
    from src.core.grants import revoke

    request = _active()
    request.provider_principal_id = "principal-1"
    request.provider_permission_id = None
    mock_get.return_value = request
    provider = MagicMock()
    provider.revoke_role.return_value = _ok()
    mock_get_provider.return_value = provider
    mock_write.return_value = True

    revoke("req-active", "U-ADMIN", "slack", client=MagicMock())

    provider.revoke_role.assert_called_once_with("user@example.com", "900000001000", "AdminPermissions")


@patch("src.core.grants.emit_access_ended")
@patch("src.core.grants.cancel_revocation_schedule")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_writes_the_actor_and_gates_on_active_statuses(
    mock_get, mock_get_provider, mock_write, mock_cancel, mock_emit
):
    from src.core.grants import ACTIVE_GRANT_STATUSES, revoke

    mock_get.return_value = _active()
    provider = MagicMock()
    provider.revoke_role.return_value = _ok()
    mock_get_provider.return_value = provider
    mock_write.return_value = True

    revoke("req-active", "U-ADMIN", "slack", client=MagicMock())

    args, kwargs = mock_write.call_args
    assert args[0] == "req-active"
    assert kwargs["actor"] == "U-ADMIN"
    assert kwargs["expected_statuses"] == ACTIVE_GRANT_STATUSES
    assert isinstance(kwargs["revoked_at"], str) and kwargs["revoked_at"]


@patch("src.core.grants.emit_access_ended")
@patch("src.core.grants.cancel_revocation_schedule")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_records_the_actor_and_source_in_the_audit_log(
    mock_get, mock_get_provider, mock_write, mock_cancel, mock_emit, caplog
):
    from src.core.grants import revoke

    mock_get.return_value = _active()
    provider = MagicMock()
    provider.revoke_role.return_value = _ok()
    mock_get_provider.return_value = provider
    mock_write.return_value = True

    with caplog.at_level("INFO"):
        revoke("req-active", "U-ADMIN", "api", client=MagicMock())

    assert "request_id=req-active" in caplog.text
    assert "actor=U-ADMIN" in caplog.text
    assert "source=api" in caplog.text


@patch("src.core.grants.emit_access_ended")
@patch("src.core.grants.cancel_revocation_schedule")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_audit_log_coerces_a_missing_source_to_slack(
    mock_get, mock_get_provider, mock_write, mock_cancel, mock_emit, caplog
):
    """Legacy records predate the source field; None must not reach the log."""
    from src.core.grants import revoke

    mock_get.return_value = _active()
    provider = MagicMock()
    provider.revoke_role.return_value = _ok()
    mock_get_provider.return_value = provider
    mock_write.return_value = True

    with caplog.at_level("INFO"):
        revoke("req-active", "U-ADMIN", None, client=MagicMock())

    assert "source=slack" in caplog.text
    assert "source=None" not in caplog.text


@patch("src.core.grants.get_access_request")
def test_revoke_rejects_an_unknown_source_before_touching_anything(mock_get):
    """Same contract core.requests enforces: unknown source is a ValueError.

    The rejection must happen before the strong read (mock_get is never
    called) so an unknown source can never reach the provider call either --
    validating first keeps this consistent with the fail-safe ordering rather
    than adding a second gate after it.
    """
    from src.core.grants import revoke

    with pytest.raises(ValueError):
        revoke("req-active", "U-ADMIN", "carrier-pigeon", client=MagicMock())

    mock_get.assert_not_called()


@patch("src.core.grants.emit_access_ended")
@patch("src.core.grants.cancel_revocation_schedule")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_audit_log_coerces_a_blank_source_to_slack(
    mock_get, mock_get_provider, mock_write, mock_cancel, mock_emit, caplog
):
    """Blank-after-strip is the same legacy-absent case as None, not a rejection."""
    from src.core.grants import revoke

    mock_get.return_value = _active()
    provider = MagicMock()
    provider.revoke_role.return_value = _ok()
    mock_get_provider.return_value = provider
    mock_write.return_value = True

    with caplog.at_level("INFO"):
        revoke("req-active", "U-ADMIN", "   ", client=MagicMock())

    assert "source=slack" in caplog.text


@patch("src.core.grants.emit_access_ended")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_does_not_report_a_stale_status_when_it_loses_the_race(
    mock_get, mock_get_provider, mock_write, mock_emit
):
    """The row moved off the status we read; reporting that stale value would lie."""
    from src.core.grants import revoke

    mock_get.return_value = _active(status="granted")
    provider = MagicMock()
    provider.revoke_role.return_value = _ok()
    mock_get_provider.return_value = provider
    mock_write.return_value = False

    with pytest.raises(InvalidState) as excinfo:
        revoke("req-active", "U-ADMIN", "slack", client=MagicMock())

    assert excinfo.value.current_status is None


@patch("src.core.grants.emit_access_ended")
@patch("src.core.grants.cancel_revocation_schedule")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_returns_a_snapshot_faithful_to_the_persisted_row(
    mock_get, mock_get_provider, mock_write, mock_cancel, mock_emit
):
    """The returned object must not carry the attributes the write REMOVEd.

    save_access_request is a whole-item put_item, not a merge, so a caller
    doing `request = revoke(...)` then `save_access_request(request)` with a
    stale snapshot would resurrect scheduling and reconciliation metadata onto
    a terminal row and re-arm the machinery just torn down.
    """
    from src.services.dynamo import REVOCATION_CLEARED_ATTRIBUTES

    from src.core.grants import revoke

    request = _active()
    populated = {
        "provider_operation_id": "task-1",
        "processing_attempt_id": "attempt-1",
        "processing_started_at": "2026-08-09T07:58:00+00:00",
        "reconciliation_generation": 3,
        "reconciliation_owner": "owner-1",
        "reconciliation_claimed_at": "2026-08-09T07:59:00+00:00",
        "reconciliation_alerted_at": "2026-08-09T07:59:30+00:00",
        "reconciliation_manual_review_at": "2026-08-09T07:59:45+00:00",
        "grant_expiry_due_at": "2026-08-09T18:00:00+00:00",
        "scheduler_arn": "arn:aws:scheduler:us-east-1:1:schedule/g/revoke-req-active",
        "scheduler_name": "revoke-req-active",
        "expires_at": "2026-08-09T20:00:00+00:00",
        "finalization_started_at": "2026-08-09T08:00:00+00:00",
        "finalization_attempt_id": "final-1",
        "retire_requested_at": "2026-08-09T08:01:00+00:00",
        "retire_requested_by": "sandbox-sweep",
        "retire_actor_type": "system",
        "retire_reason": "the sandbox lease ended or changed",
        "retire_source": "sandbox",
        "retire_final_status": "revoked",
        "retire_enqueue_alerted_at": "2026-08-09T08:02:00+00:00",
        "lane_add_until": "2026-08-09T08:03:00+00:00",
        "lane_alerted_at": "2026-08-09T08:04:00+00:00",
    }
    # the fixture must actually exercise every cleared attribute
    assert set(populated) == set(REVOCATION_CLEARED_ATTRIBUTES)
    for field, value in populated.items():
        setattr(request, field, value)
    mock_get.return_value = request
    provider = MagicMock()
    provider.revoke_role.return_value = _ok()
    mock_get_provider.return_value = provider
    mock_write.return_value = True

    result = revoke("req-active", "U-ADMIN", "slack", client=MagicMock())

    assert result.status == "revoked"
    for field in REVOCATION_CLEARED_ATTRIBUTES:
        assert getattr(result, field) is None, f"{field} survived on the snapshot"
    # to_item is what save_access_request would persist
    item = result.to_item()
    for field in REVOCATION_CLEARED_ATTRIBUTES:
        assert field not in item, f"{field} would be resurrected by a re-save"


@patch("src.core.grants.emit_access_ended")
@patch("src.core.grants.cancel_revocation_schedule")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_returns_the_audit_fields_it_persisted(mock_get, mock_get_provider, mock_write, mock_cancel, mock_emit):
    from src.core.grants import revoke

    mock_get.return_value = _active()
    provider = MagicMock()
    provider.revoke_role.return_value = _ok()
    mock_get_provider.return_value = provider
    mock_write.return_value = True

    result = revoke("req-active", "U-ADMIN", "slack", client=MagicMock())

    assert result.revoked_by == "U-ADMIN"
    # the returned revoked_at must be the exact value written to DynamoDB
    assert result.revoked_at == mock_write.call_args[1]["revoked_at"]
    item = result.to_item()
    assert item["revoked_by"] == "U-ADMIN"
    assert item["revoked_at"] == result.revoked_at


@patch("src.core.grants.get_account")
@patch("src.core.grants.cancel_revocation_schedule")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_still_dms_the_requester_after_clearing_the_snapshot(
    mock_get, mock_get_provider, mock_write, mock_cancel, mock_get_account
):
    """Clearing attributes must not disturb the fields emit_access_ended reads."""
    from src.core.grants import revoke

    mock_get_account.return_value = {
        "account_id": "900000001000",
        "account_name": "Prod",
        "cloud_provider": "tencent",
    }
    request = _active()
    request.scheduler_arn = "arn:aws:scheduler:us-east-1:1:schedule/g/revoke-req-active"
    mock_get.return_value = request
    provider = MagicMock()
    provider.revoke_role.return_value = _ok()
    mock_get_provider.return_value = provider
    mock_write.return_value = True
    client = MagicMock()

    revoke("req-active", "U-ADMIN", "slack", client=client)

    client.chat_postMessage.assert_called_once()
    kwargs = client.chat_postMessage.call_args[1]
    assert kwargs["channel"] == "U123"
    assert kwargs["blocks"][1]["elements"][0]["value"] == "req-active"


@patch("src.core.grants.list_requests_by_status_newest_first")
def test_list_active_grants_account_filter_matches_partial_id(mock_list):
    """The account post-filter is a case-insensitive SUBSTRING match, not equality.

    Explorer's Account box feeds this filter straight from what the user types,
    so an exact-match filter returned an empty list -- and an authoritative
    "no grants match" empty state -- for every partial id. Matching the
    substring semantics ``dynamo.get_accounts_by_provider`` already uses keeps
    one search rule across the product.
    """
    from src.core.grants import list_active_grants

    wanted = _active(request_id="req-wanted")
    wanted.account_id = "900000001000"
    other = _active(request_id="req-other")
    other.account_id = "999999999999"

    mock_list.side_effect = lambda status, **kwargs: (
        ([wanted, other] if status == "granted" else []),
        None,
    )

    # a partial id now narrows instead of returning nothing
    grants, _ = list_active_grants(account_id="9000000")
    assert [g.request_id for g in grants] == ["req-wanted"]

    # a full id still resolves to exactly that one account
    grants, _ = list_active_grants(account_id="900000001000")
    assert [g.request_id for g in grants] == ["req-wanted"]

    # a substring shared by neither matches neither
    grants, _ = list_active_grants(account_id="7777")
    assert grants == []


@patch("src.core.grants.list_requests_by_status_newest_first")
def test_list_active_grants_account_filter_is_case_insensitive(mock_list):
    """Account ids are digits today, but the filter must not depend on that."""
    from src.core.grants import list_active_grants

    wanted = _active(request_id="req-wanted")
    wanted.account_id = "acct-Security-01"

    mock_list.side_effect = lambda status, **kwargs: (
        ([wanted] if status == "granted" else []),
        None,
    )

    grants, _ = list_active_grants(account_id="SECURITY")
    assert [g.request_id for g in grants] == ["req-wanted"]


@patch("src.core.grants.list_requests_by_status_newest_first")
def test_list_active_grants_account_filter_trims_the_needle(mock_list):
    """A padded id must still match, and whitespace-only must mean "no filter".

    The client helper (web/src/lib/accountSearch.ts) trims before matching, so
    an untrimmed server made the same input behave differently on either side:
    a copy-pasted " 111111111111 " matched in the picker and returned nothing
    here. A whitespace-only value is truthy in Python, so it filtered
    everything out -- producing empty pages under a non-null cursor, the exact
    misleading empty state this work set out to remove.
    """
    from src.core.grants import list_active_grants

    wanted = _active(request_id="req-wanted")
    wanted.account_id = "111111111111"

    mock_list.side_effect = lambda status, **kwargs: (
        ([wanted] if status == "granted" else []),
        None,
    )

    # padded exact id (the copy-paste case)
    grants, _ = list_active_grants(account_id=" 111111111111 ")
    assert [g.request_id for g in grants] == ["req-wanted"]

    # padded partial id
    grants, _ = list_active_grants(account_id="  1111  ")
    assert [g.request_id for g in grants] == ["req-wanted"]

    # whitespace-only is not a filter at all
    grants, _ = list_active_grants(account_id="   ")
    assert [g.request_id for g in grants] == ["req-wanted"]




@patch("src.core.grants.tombstone_grant")
@patch("src.core.grants.emit_access_ended")
@patch("src.core.grants.cancel_revocation_schedule")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_agent_session_grant_skips_the_provider_entirely(
    mock_get, mock_get_provider, mock_write, mock_cancel, mock_emit, mock_tombstone
):
    from src.core.grants import revoke

    request = _active(status="approved")
    request.grant_kind = "agent_session"
    mock_get.return_value = request
    mock_write.return_value = True

    result = revoke("req-active", "U-ADMIN", "slack", client=MagicMock())

    mock_get_provider.assert_not_called()
    mock_write.assert_called_once()
    assert result.status == "revoked"
    assert result.revoked_by == "U-ADMIN"
    assert result.revoked_at


@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_agent_session_grant_raises_invalid_state_when_it_loses_the_race(
    mock_get, mock_get_provider, mock_write
):
    from src.core.grants import revoke

    request = _active(status="approved")
    request.grant_kind = "agent_session"
    mock_get.return_value = request
    mock_write.return_value = False

    with pytest.raises(InvalidState):
        revoke("req-active", "U-ADMIN", "slack", client=MagicMock())

    mock_get_provider.assert_not_called()


@patch("src.core.grants.tombstone_grant")
@patch("src.core.grants.audit.emit")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_agent_session_grant_still_audits_grant_revoked(
    mock_get, mock_get_provider, mock_write, mock_audit, mock_tombstone
):
    from src.core.grants import revoke

    request = _active(status="approved")
    request.grant_kind = "agent_session"
    mock_get.return_value = request
    mock_write.return_value = True

    revoke("req-active", "U-ADMIN", "slack", client=MagicMock())

    mock_audit.assert_called_once()
    assert mock_audit.call_args[0][0] == "grant.revoked"
    assert mock_audit.call_args[1]["details"]["grant_kind"] == "agent_session"


# --- Task 16: tombstones wired into the agent_session revoke branch. An
# agent_session revoke must ALSO write an existence-based tombstone (spec
# 3.9) after the status transition succeeds -- never before. If the
# tombstone write itself fails, revoke() must raise (fail loudly) even
# though the status transition already committed: an operator who believes
# a revoke succeeded must not be left trusting a grant that can still be
# vended just because the extra tombstone defense silently failed to land.


@patch("src.core.grants.tombstone_grant")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_agent_session_grant_tombstones_after_transition(
    mock_get, mock_get_provider, mock_write, mock_tombstone
):
    from src.core.grants import revoke

    request = _active(status="approved")
    request.grant_kind = "agent_session"
    mock_get.return_value = request
    mock_write.return_value = True

    result = revoke("req-active", "U-ADMIN", "slack", client=MagicMock())

    mock_write.assert_called_once()
    mock_tombstone.assert_called_once_with("req-active", reason="revoked by U-ADMIN")
    assert result.status == "revoked"


@patch("src.core.grants.tombstone_grant")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_agent_session_grant_does_not_tombstone_when_transition_fails(
    mock_get, mock_get_provider, mock_write, mock_tombstone
):
    """A failed status transition must not leave a tombstone behind."""
    from src.core.grants import revoke

    request = _active(status="approved")
    request.grant_kind = "agent_session"
    mock_get.return_value = request
    mock_write.return_value = False

    with pytest.raises(InvalidState):
        revoke("req-active", "U-ADMIN", "slack", client=MagicMock())

    mock_tombstone.assert_not_called()


@patch("src.core.grants.tombstone_grant")
@patch("src.core.grants.revoke_request_for_actor")
@patch("src.core.grants.get_provider")
@patch("src.core.grants.get_access_request")
def test_revoke_agent_session_grant_raises_loudly_when_tombstone_write_fails(
    mock_get, mock_get_provider, mock_write, mock_tombstone
):
    """The tombstone write failing must raise, not be swallowed like the
    audit emit is -- a revoke the caller believes happened must not silently
    skip its existence-based tombstone defense.
    """
    from src.core.grants import revoke

    request = _active(status="approved")
    request.grant_kind = "agent_session"
    mock_get.return_value = request
    mock_write.return_value = True
    mock_tombstone.side_effect = RuntimeError("dynamodb unavailable")

    with pytest.raises(RuntimeError, match="dynamodb unavailable"):
        revoke("req-active", "U-ADMIN", "slack", client=MagicMock())

    # The status transition itself already committed via
    # revoke_request_for_actor (a real DynamoDB write in production) before
    # the tombstone call ran -- this test only proves the exception
    # propagates; it does not re-assert the durable write, which
    # test_revoke_agent_session_grant_tombstones_after_transition already
    # covers.
    mock_write.assert_called_once()


def test_revoking_an_agent_session_tombstones_before_reading_the_ledger_and_audits_a_failed_tombstone():
    from src.core.grants import revoke

    request = _active(status="approved")
    request.grant_kind = "agent_session"
    order = []

    def tombstone(*_args, **_kwargs):
        order.append("tombstone")
        raise RuntimeError("dynamodb unavailable")

    with (
        patch("src.core.grants.get_access_request", return_value=request),
        patch("src.core.grants.revoke_request_for_actor", return_value=True),
        patch("src.core.grants.tombstone_grant", side_effect=tombstone),
        patch("src.core.grants.latest_agent_credential_expiry", side_effect=lambda _id: order.append("ledger")),
        patch("src.core.grants.audit.emit", side_effect=lambda *_a, **_k: order.append("audit")) as mock_audit,
        pytest.raises(RuntimeError, match="dynamodb unavailable"),
    ):
        revoke("req-active", "UADMIN", "api", client=MagicMock())

    assert order == ["tombstone", "ledger", "audit"]
    details = mock_audit.call_args[1]["details"]
    assert "issued_credentials_expire_at" not in details
    assert "issued_credentials_unreadable" not in details


@patch("src.core.grants.list_requests_by_status_newest_first")
def test_list_active_grants_excludes_agent_session_rows(mock_list):
    from src.core.grants import list_active_grants

    human_row = _active(request_id="req-human")
    agent_row = _active(request_id="req-agent")
    agent_row.grant_kind = "agent_session"

    mock_list.side_effect = lambda status, **kwargs: (
        ([human_row, agent_row] if status == "granted" else []),
        None,
    )

    grants, _ = list_active_grants()

    assert [g.request_id for g in grants] == ["req-human"]


def _ended_text(**kwargs):
    from src.services.notifications import build_access_ended_blocks

    return build_access_ended_blocks("req-1", "ReadOnly", "Prod (1)", **kwargs)[0]["text"]["text"]


def test_block_mentions_a_slack_id_revoker_unescaped():
    text = _ended_text(reason=None, revoked_by="UADMIN01")
    assert "has ended — revoked by <@UADMIN01>." in text


def test_block_shows_an_email_revoker_as_plain_text():
    text = _ended_text(reason=None, revoked_by="alice@example.test")
    assert "revoked by alice@example.test." in text
    assert "<@" not in text and "&lt;@" not in text


def test_block_keeps_the_admin_reason_escaped_next_to_a_mention():
    text = _ended_text(reason="<!channel> x", revoked_by="UADMIN01")
    assert "revoked by <@UADMIN01>: &lt;!channel&gt; x." in text
    assert "<!channel>" not in text


def test_block_does_not_treat_an_injected_revoker_as_an_id():
    text = _ended_text(reason=None, revoked_by="U123> <!here")
    assert "&lt;!here" in text
    assert "<!here" not in text and "<@U123" not in text


def test_emit_text_fallback_mentions_slack_id_and_keeps_email_plain():
    from src.core.grants import emit_access_ended

    for who, shown in (("UADMIN01", "<@UADMIN01>"), ("a@b.co", "a@b.co")):
        client = MagicMock()
        with patch("src.core.grants.get_account", return_value={"account_id": "1", "account_name": "Prod"}):
            emit_access_ended(
                client,
                _make_request(),
                role_name="R",
                account_id="1",
                cloud_provider="tencent",
                reason="why",
                revoked_by=who,
            )
        assert f"revoked by {shown}: why." in client.chat_postMessage.call_args[1]["text"]


@pytest.mark.parametrize(
    "ledger, expected",
    [
        ({"return_value": "2026-01-01T01:00:00+00:00"}, {"issued_credentials_expire_at": "2026-01-01T01:00:00+00:00"}),
        ({"side_effect": RuntimeError("denied")}, {"issued_credentials_unreadable": True}),
    ],
)
def test_revoking_an_agent_session_reports_issued_credentials_and_never_fails_on_the_read(ledger, expected):
    from src.core.grants import revoke

    request = _active(status="approved")
    request.grant_kind = "agent_session"
    with (
        patch("src.core.grants.get_access_request", return_value=request),
        patch("src.core.grants.revoke_request_for_actor", return_value=True),
        patch("src.core.grants.tombstone_grant"),
        patch("src.core.grants.latest_agent_credential_expiry", **ledger),
        patch("src.core.grants.audit.emit") as mock_audit,
    ):
        result = revoke("req-active", "UADMIN", "api", client=MagicMock())

    assert result.status == "revoked"
    assert expected.items() <= mock_audit.call_args[1]["details"].items()
    for name, value in expected.items():
        assert getattr(result, name) == value
        assert name not in result.to_item()
