from unittest.mock import MagicMock, patch

import pytest

from src.handlers.modals import (
    handle_details_submission,
    handle_details_submission_lazy,
    handle_system_select_submission,
)
from src.services.submission_delivery import derive_submission_identity


def _details_submission_body(permission="AdminPermissions", view_id="V123"):
    return {
        "api_app_id": "A123",
        "team": {"id": "T123"},
        "enterprise": None,
        "user": {"id": "U12345"},
        "view": {
            "id": view_id,
            "private_metadata": '{"cloud_provider": "tencent"}',
            "state": {
                "values": {
                    "account_block": {"account_select": {"selected_option": {"value": "100012345678"}}},
                    "permission_block": {"permission_select": {"selected_option": {"value": permission}}},
                    "justification_block": {"justification_input": {"value": "Need access for debugging"}},
                }
            },
        },
    }


def test_details_submission_persists_provisional_before_ack():
    ack = MagicMock()
    body = _details_submission_body()
    captured = []

    def create(request, **_kwargs):
        assert ack.call_count == 0
        captured.append(request)
        return request, True

    with patch(
        "src.handlers.modals.create_or_get_submission_request",
        side_effect=create,
    ):
        handle_details_submission(ack, body)

    ack.assert_called_once_with()
    provisional = captured[0]
    assert provisional.request_id == derive_submission_identity(body)[0]
    assert provisional.user_email == ""
    assert provisional.status == "pending"
    assert provisional.submission_delivery_status == "initializing"
    assert provisional.submission_account_name is None
    assert provisional.submission_approval_channel is None
    assert provisional.submission_admin_user_ids is None
    assert provisional.submission_delivered_destinations == []


def test_details_submission_dynamo_failure_answers_a_retryable_error_not_success():
    # Task 3b: an unconfirmed write answers the form with a retryable error and
    # never a success ack (it used to raise out of the handler).
    ack = MagicMock()
    with patch(
        "src.handlers.modals.create_or_get_submission_request",
        side_effect=RuntimeError("Dynamo unavailable"),
    ):
        handle_details_submission(ack, _details_submission_body())
    ack.assert_called_once()
    assert ack.call_args.kwargs["response_action"] == "errors"


def test_duplicate_details_submission_reconciles_before_each_ack():
    body = _details_submission_body()
    first_ack = MagicMock()
    retry_ack = MagicMock()
    stored = []

    def create(request, **_kwargs):
        if not stored:
            stored.append(request)
            return request, True
        assert request.request_id == stored[0].request_id
        assert request.submission_identity == stored[0].submission_identity
        assert request.justification == stored[0].justification
        return stored[0], False

    with patch(
        "src.handlers.modals.create_or_get_submission_request",
        side_effect=create,
    ) as mock_create:
        handle_details_submission(first_ack, body)
        handle_details_submission(retry_ack, body)

    assert mock_create.call_count == 2
    first_ack.assert_called_once_with()
    retry_ack.assert_called_once_with()


def test_details_submission_invalid_identity_never_creates_or_acks():
    ack = MagicMock()
    with patch("src.handlers.modals.create_or_get_submission_request") as create:
        with pytest.raises(ValueError, match="identity"):
            handle_details_submission(ack, _details_submission_body(view_id=None))
    create.assert_not_called()
    ack.assert_not_called()


def test_details_submission_lazy_uses_shared_strong_load_processor():
    body = _details_submission_body()
    client = MagicMock()
    with patch(
        "src.handlers.modals.process_submission_request",
        return_value=MagicMock(),
    ) as process:
        handle_details_submission_lazy(body, client)

    expected = process.call_args.kwargs["expected"]
    assert process.call_args.args[:2] == (
        client,
        derive_submission_identity(body)[0],
    )
    assert expected.user_email == ""
    assert expected.submission_delivery_status == "initializing"
    assert expected.justification == "Need access for debugging"


def test_details_submission_lazy_missing_provisional_raises_for_retry():
    client = MagicMock()
    with patch(
        "src.handlers.modals.process_submission_request",
        return_value=None,
    ):
        with pytest.raises(RuntimeError, match="provisional submission is missing"):
            handle_details_submission_lazy(_details_submission_body(), client)
    client.chat_postMessage.assert_not_called()


def test_system_select_updates_to_details_modal():
    ack = MagicMock()
    body = {
        "view": {"state": {"values": {"system_block": {"system_select": {"selected_option": {"value": "tencent"}}}}}}
    }
    with patch(
        "src.handlers.modals.get_config_value",
        return_value=[{"name": "AdminPermissions"}],
    ):
        handle_system_select_submission(ack, body, MagicMock())
    call_kwargs = ack.call_args.kwargs
    assert call_kwargs["response_action"] == "update"
    assert call_kwargs["view"]["callback_id"] == "details_submit_modal"


@patch("src.handlers.modals.get_config_value")
def test_get_provider_permissions_alicloud(mock_get_config_value):
    from src.handlers.modals import _get_provider_permissions

    mock_get_config_value.side_effect = lambda key, **_kwargs: {
        "available_permissions": None,
        "alicloud_access_config_ids": {
            "AdminAccess": "ac-1",
            "ReadAccess": "ac-2",
            "Billing": "ac-3",
        },
    }.get(key)
    names = [option["value"] for option in _get_provider_permissions("alicloud")]
    assert names == ["AdminAccess", "Billing", "ReadAccess"]


@patch("src.handlers.modals.get_config_value")
def test_unknown_provider_uses_available_permissions_fallback(mock_get_config_value):
    from src.handlers.modals import _get_configured_permissions

    mock_get_config_value.return_value = [{"name": "Generic"}]
    assert _get_configured_permissions("il") == {"Generic"}
    mock_get_config_value.assert_called_once_with("available_permissions")


@patch("src.handlers.modals.get_config_value")
def test_get_provider_permissions_tencent_prefers_specific_config(mock_get_config_value):
    from src.handlers.modals import _get_provider_permissions

    mock_get_config_value.side_effect = lambda key, **_kwargs: {
        "available_permissions": [{"name": "AdminRole"}],
        "role_config_ids": {
            "AdminPermissions": "rc-1",
            "Billing": "rc-2",
            "ReadOnly": "rc-3",
        },
    }.get(key)
    names = [option["value"] for option in _get_provider_permissions("tencent")]
    assert names == ["AdminPermissions", "Billing", "ReadOnly"]


# --------------------------------------------------------------------------
# Task 11: the Slack permission dropdown hides ineligible roles -- UX, never
# the boundary. handle_details_submission_lazy's check_eligibility call
# (Task 9) is what actually refuses a hand-crafted submit for a hidden
# permission; see tests/core/test_eligibility_entry_paths.py::
# TestAHiddenPermissionIsStillRefusedAtSubmit, deliberately not duplicated
# here.
# --------------------------------------------------------------------------

from src.core import policies as _policies  # noqa: E402

#: A group the policy allows. Nobody in these tests is a member of it unless
#: they resolve to "member@acme.example".
_GROUP_ALLOWED = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
#: A group the outsider IS a member of -- proves the denial is a genuine
#: mismatch, not a missing-user fail-closed shortcut.
_GROUP_ELSEWHERE = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"

_MODAL_PROVIDER = "tencent"
_MODAL_PERMISSION = "AdminPermissions"


@pytest.fixture
def modal_denying_policy(monkeypatch):
    """Install a REAL ruleset document denying ``_MODAL_PERMISSION`` on
    ``_MODAL_PROVIDER``.

    Same shape as tests/core/test_eligibility_entry_paths.py::denying_policy
    and tests/api/test_accounts_endpoints.py::denying_role_policy: patched on
    the ``src.core.policies`` bindings (the module does
    ``from src.core.policy_store import get_ruleset``, so patching
    ``policy_store.get_ruleset`` would be a silent no-op), overriding the
    autouse ``_stub_role_policy_read`` fixture that otherwise defaults every
    test's ruleset document to an open, ruleless one.

    ``accounts: ["*"]`` is required, not cosmetic: this module's picker calls
    ``is_eligible``/``eligible_permissions`` with ``account_id=None`` (the
    accountless resolution), which only ever matches a wildcard-account rule.
    """
    ruleset = {
        "policy_id": "ruleset",
        "version": 1,
        "default_action": "allow",
        "rules": [
            {
                "rule_id": "r_allow_member",
                "providers": [_MODAL_PROVIDER],
                "accounts": ["*"],
                "permissions": [_MODAL_PERMISSION],
                "principal": {"groups": [_GROUP_ALLOWED], "users": []},
                "action": "allow",
                "enabled": True,
            },
            {
                "rule_id": "r_deny_rest",
                "providers": [_MODAL_PROVIDER],
                "accounts": ["*"],
                "permissions": [_MODAL_PERMISSION],
                "principal": {"everyone": True},
                "action": "deny",
                "enabled": True,
            },
        ],
    }

    monkeypatch.setattr(_policies, "get_ruleset", lambda: ruleset)
    monkeypatch.setattr(
        _policies,
        "get_scim_user_by_email",
        lambda email: {
            "email": email,
            "active": True,
            "group_ids": [_GROUP_ALLOWED] if email == "member@acme.example" else [_GROUP_ELSEWHERE],
        },
    )
    monkeypatch.setattr(_policies, "get_scim_group_ids", lambda *_a: {_GROUP_ALLOWED, _GROUP_ELSEWHERE})
    return ruleset


def _system_select_body(slack_user_id="U12345678"):
    return {
        "user": {"id": slack_user_id},
        "view": {
            "state": {"values": {"system_block": {"system_select": {"selected_option": {"value": _MODAL_PROVIDER}}}}}
        },
    }


def _client_with_email(email):
    client = MagicMock()
    client.users_info.return_value = {"user": {"profile": {"email": email}}}
    return client


def _dropdown_option_values(ack) -> list[str]:
    blocks = ack.call_args.kwargs["view"]["blocks"]
    permission_block = next(block for block in blocks if block.get("block_id") == "permission_block")
    return [o["value"] for o in permission_block["element"]["options"]]


@patch("src.handlers.modals.get_config_value")
def test_the_fixture_really_denies(mock_get_config_value, modal_denying_policy):
    """Fence: every dropdown test below is worthless if this policy silently
    permits, which is exactly what the autouse ``_stub_role_policy_read``
    fixture would produce if the override failed to take.
    """
    assert _policies.is_eligible("outsider@acme.example", _MODAL_PROVIDER, None, _MODAL_PERMISSION) is False
    assert _policies.is_eligible("member@acme.example", _MODAL_PROVIDER, None, _MODAL_PERMISSION) is True


@patch("src.handlers.modals.get_config_value")
def test_permission_dropdown_hides_an_ineligible_role(mock_get_config_value, modal_denying_policy):
    mock_get_config_value.side_effect = lambda key, **_kwargs: {
        "available_permissions": [{"name": _MODAL_PERMISSION}, {"name": "ReadOnly"}],
        "role_config_ids": None,
    }.get(key)
    ack = MagicMock()
    client = _client_with_email("outsider@acme.example")

    handle_system_select_submission(ack, _system_select_body(), client)

    names = _dropdown_option_values(ack)
    assert _MODAL_PERMISSION not in names
    assert "ReadOnly" in names


@patch("src.handlers.modals.get_config_value")
def test_permission_dropdown_keeps_an_eligible_role(mock_get_config_value, modal_denying_policy):
    mock_get_config_value.side_effect = lambda key, **_kwargs: {
        "available_permissions": [{"name": _MODAL_PERMISSION}, {"name": "ReadOnly"}],
        "role_config_ids": None,
    }.get(key)
    ack = MagicMock()
    client = _client_with_email("member@acme.example")

    handle_system_select_submission(ack, _system_select_body(), client)

    names = _dropdown_option_values(ack)
    assert _MODAL_PERMISSION in names
    assert "ReadOnly" in names


@patch("src.handlers.modals.get_config_value")
def test_permission_dropdown_is_unfiltered_when_no_policies_exist(mock_get_config_value):
    """Open-default regression fence: with no policy rows (today's platform
    default, driven by the autouse ``_stub_role_policy_read`` fixture), the
    dropdown's output must be identical to before this task."""
    mock_get_config_value.side_effect = lambda key, **_kwargs: {
        "available_permissions": [{"name": _MODAL_PERMISSION}, {"name": "ReadOnly"}],
        "role_config_ids": None,
    }.get(key)
    ack = MagicMock()
    client = _client_with_email("anyone@acme.example")

    handle_system_select_submission(ack, _system_select_body(), client)

    assert set(_dropdown_option_values(ack)) == {_MODAL_PERMISSION, "ReadOnly"}


@patch("src.handlers.modals.get_config_value")
@patch("src.handlers.modals.logger")
def test_a_failed_email_lookup_shows_the_unfiltered_dropdown(mock_logger, mock_get_config_value, modal_denying_policy):
    """Fail-OPEN on the filter only, never on the check: if the modal-open
    email lookup fails, the dropdown must show the UNFILTERED list -- a
    filter failure must not lock a legitimate user out of a picker. The
    submit-time check_eligibility call still refuses anything they may not
    have, regardless of what this dropdown showed.
    """
    mock_get_config_value.side_effect = lambda key, **_kwargs: {
        "available_permissions": [{"name": _MODAL_PERMISSION}, {"name": "ReadOnly"}],
        "role_config_ids": None,
    }.get(key)
    ack = MagicMock()
    client = MagicMock()
    client.users_info.side_effect = RuntimeError("Slack is down")

    handle_system_select_submission(ack, _system_select_body(), client)

    assert set(_dropdown_option_values(ack)) == {_MODAL_PERMISSION, "ReadOnly"}
    mock_logger.warning.assert_called_once()


@patch("src.handlers.modals.get_config_value")
def test_the_email_lookup_happens_once_per_modal_open(mock_get_config_value, modal_denying_policy):
    mock_get_config_value.side_effect = lambda key, **_kwargs: {
        "available_permissions": [{"name": _MODAL_PERMISSION}, {"name": "ReadOnly"}, {"name": "Billing"}],
        "role_config_ids": None,
    }.get(key)
    ack = MagicMock()
    client = _client_with_email("member@acme.example")

    handle_system_select_submission(ack, _system_select_body(), client)

    assert client.users_info.call_count == 1


@patch("src.handlers.modals.get_config_value")
def test_a_requester_eligible_for_nothing_sees_the_unfiltered_dropdown(mock_get_config_value, modal_denying_policy):
    """Slack rejects a static_select with an empty `options` array, so a
    filter that would leave zero options falls back to the full list. Still
    UX-only: the submit-time check_eligibility call refuses whichever one
    this requester picks -- this is a rendering necessity, not a widening of
    who may actually request AdminPermissions.
    """
    mock_get_config_value.side_effect = lambda key, **_kwargs: {
        "available_permissions": [{"name": _MODAL_PERMISSION}],
        "role_config_ids": None,
    }.get(key)
    ack = MagicMock()
    client = _client_with_email("outsider@acme.example")

    handle_system_select_submission(ack, _system_select_body(), client)

    assert _dropdown_option_values(ack) == [_MODAL_PERMISSION]


@patch("src.handlers.modals.get_config_value")
def test_a_hand_crafted_submit_for_a_hidden_role_is_still_refused_by_the_core_check(
    mock_get_config_value, modal_denying_policy
):
    """Cross-reference, not a duplicate of Task 10's
    tests/core/test_eligibility_entry_paths.py::
    TestAHiddenPermissionIsStillRefusedAtSubmit: proves this dropdown really
    hides AdminPermissions for the outsider, then that the SAME outsider's
    hand-crafted submit for exactly that permission is refused by the real
    core enforcement seam, independent of what the dropdown showed.
    """
    mock_get_config_value.side_effect = lambda key, **_kwargs: {
        "available_permissions": [{"name": _MODAL_PERMISSION}, {"name": "ReadOnly"}],
        "role_config_ids": None,
    }.get(key)
    ack = MagicMock()
    client = _client_with_email("outsider@acme.example")
    handle_system_select_submission(ack, _system_select_body(), client)
    assert _MODAL_PERMISSION not in _dropdown_option_values(ack)

    from src.core.errors import PolicyViolation

    with pytest.raises(PolicyViolation):
        _policies.check_eligibility("outsider@acme.example", _MODAL_PROVIDER, "100012345678", _MODAL_PERMISSION)


class TestZeroAuditRowsFromDropdownFiltering:
    """``check_eligibility``/``eligible_permissions`` are PURE (Task 8). A
    modal open that hides N roles for this requester must write ZERO audit
    rows -- an emit per hidden role would flood the audit log on every modal
    open, drowning the real denials ``request.eligibility_denied`` exists to
    record.
    """

    @patch("src.handlers.modals.get_config_value")
    def test_no_audit_rows_are_written_while_hiding_a_role(self, mock_get_config_value, modal_denying_policy):
        mock_get_config_value.side_effect = lambda key, **_kwargs: {
            "available_permissions": [{"name": _MODAL_PERMISSION}, {"name": "ReadOnly"}],
            "role_config_ids": None,
        }.get(key)
        ack = MagicMock()
        client = _client_with_email("outsider@acme.example")

        with patch("src.core.audit.emit") as emit, patch("src.core.audit.put_audit_event") as put_event:
            handle_system_select_submission(ack, _system_select_body(), client)

        assert _MODAL_PERMISSION not in _dropdown_option_values(ack)
        emit.assert_not_called()
        put_event.assert_not_called()


def _processed_submission(message_kind="approval"):
    processed = MagicMock()
    processed.request_id = "req-auto-1"
    processed.submission_message_kind = message_kind
    processed.submission_account_name = "Production-Main"
    processed.submission_approval_channel = "C12345678"
    processed.submission_admin_user_ids = ["U87654321"]
    processed.account_id = "100012345678"
    return processed


def test_details_lazy_manual_kind_does_not_trigger_auto_approve():
    body = _details_submission_body()
    client = MagicMock()
    with (
        patch(
            "src.handlers.modals.process_submission_request",
            return_value=_processed_submission("approval"),
        ),
        patch("src.handlers.modals.maybe_auto_approve") as auto_approve,
    ):
        handle_details_submission_lazy(body, client)
    auto_approve.assert_not_called()


def test_details_lazy_auto_approved_success_skips_manual_fallback():
    body = _details_submission_body()
    client = MagicMock()
    with (
        patch(
            "src.handlers.modals.process_submission_request",
            return_value=_processed_submission("auto_approved"),
        ),
        patch("src.handlers.modals.maybe_auto_approve", return_value=True) as auto_approve,
        patch("src.handlers.modals.send_approval_request") as fallback,
    ):
        handle_details_submission_lazy(body, client)
    auto_approve.assert_called_once_with(client, "req-auto-1")
    fallback.assert_not_called()


def test_details_lazy_auto_approve_failure_posts_manual_approval():
    body = _details_submission_body()
    client = MagicMock()
    processed = _processed_submission("auto_approved")
    with (
        patch(
            "src.handlers.modals.process_submission_request",
            return_value=processed,
        ),
        patch("src.handlers.modals.maybe_auto_approve", return_value=False),
        patch("src.handlers.modals.send_approval_request") as fallback,
    ):
        handle_details_submission_lazy(body, client)
    fallback.assert_called_once_with(
        client,
        processed,
        "Production-Main",
        "C12345678",
        ["U87654321"],
        "100012345678",
    )
