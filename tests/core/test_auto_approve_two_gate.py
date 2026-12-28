"""The two-gate regression: policy says yes, global toggle says no.

Written RED against the shipped behavior. Before the fix, a per-policy
auto_approve=True with the global toggle OFF produces TWO messages (the
buttonless "Auto-Approved" channel notice from the decision layer, and the
Approve/Deny fallback from the enforcement layer disagreeing with it) and ZERO
grants. After the fix, exactly one grant and no fallback.

The fix is not "make auto_approve read policies too" -- that would put the
same decision in two places and let them drift again. It is "auto_approve
reads what the decision layer already WROTE", which is structurally
single-sourced.
"""

from __future__ import annotations

from unittest.mock import patch

from src.models.request import AccessRequest


def _delivered_request(approval_mode: str | None) -> AccessRequest:
    request = AccessRequest.create(
        user_email="dana@acme.example",
        slack_user_id="U01ABCDEFGH",
        account_id="123456789012",
        cloud_provider="aws",
        permission="ReadOnly",
        justification="investigating alert 4821",
    )
    request.submission_message_kind = "auto_approved"
    request.submission_delivery_status = "delivered"
    request.approval_mode = approval_mode
    return request


class TestPolicyApprovalWithTheGlobalToggleOff:
    """The live bug. One request must produce ONE grant and ONE message."""

    def test_a_policy_decision_grants_even_though_the_global_toggle_is_off(self):
        request = _delivered_request("policy")

        with (
            patch("src.core.approvals.core_config.auto_approve_enabled", return_value=False),
            patch("src.core.approvals.approve") as approve,
            patch("src.core.approvals.get_access_request") as reload,
        ):
            granted_copy = _delivered_request("policy")
            granted_copy.status = "approved"
            reload.return_value = granted_copy

            from src.core.approvals import auto_approve

            result = auto_approve(client=object(), request_id=request.request_id)

        assert result is True, (
            "a request whose persisted approval_mode is 'policy' must grant "
            "regardless of the global toggle -- the policy IS the decision"
        )
        assert approve.call_count == 1

    def test_route_approval_does_not_also_post_the_manual_fallback(self):
        """The user-visible half of the bug: two messages for one request.
        route_approval posts the fallback only when auto_approve returns
        False, so this asserts the whole path, not just the gate."""
        from src.core import requests as core_requests

        request = _delivered_request("policy")
        fallback_calls = []

        with patch("src.core.approvals.core_config.auto_approve_enabled", return_value=False):
            core_requests.route_approval(
                client=object(),
                request=request,
                _auto_approve=lambda client, request_id: True,
                _post_fallback=lambda client, req: fallback_calls.append(req),
            )

        assert fallback_calls == [], (
            "the Approve/Deny fallback must not be posted alongside the auto-approved channel notice"
        )


class TestPolicyDenialBeatsTheGlobalToggle:
    def test_a_manual_mode_never_grants_even_with_the_global_toggle_on(self):
        """The mirror image, and the property that must NOT regress: a policy
        pinning a sensitive role to manual approval overrides a global
        toggle that is on. Before this change that precedence lived only in
        the decision layer; now the enforcement layer honors it too."""
        request = _delivered_request("manual")

        with (
            patch("src.core.approvals.core_config.auto_approve_enabled", return_value=True),
            patch("src.core.approvals.approve") as approve,
            # Patched even though this case refuses BEFORE reaching the engine:
            # post-fix, auto_approve loads the request to read its mode, and an
            # unpatched load would hit real boto3 and fail -- making this test
            # pass because the LOAD broke, not because the mode was honored.
            patch("src.core.approvals.get_access_request", return_value=request),
        ):
            from src.core.approvals import auto_approve

            result = auto_approve(client=object(), request_id=request.request_id)

        assert result is False
        assert approve.call_count == 0


class TestGlobalMode:
    def test_a_global_mode_grants(self):
        request = _delivered_request("global")

        with (
            patch("src.core.approvals.core_config.auto_approve_enabled", return_value=True),
            patch("src.core.approvals.approve") as approve,
            patch("src.core.approvals.get_access_request") as reload,
        ):
            granted_copy = _delivered_request("global")
            granted_copy.status = "approved"
            reload.return_value = granted_copy

            from src.core.approvals import auto_approve

            assert auto_approve(client=object(), request_id=request.request_id) is True

        assert approve.call_count == 1


class TestAbsentModeShipsDark:
    """The deploy-boundary property. A row written by the OLD code has no
    approval_mode at all; it must behave exactly as it does today, or every
    request in flight when the new image goes live changes meaning."""

    def test_an_absent_mode_falls_back_to_the_global_toggle_when_on(self):
        request = _delivered_request(None)

        with (
            patch("src.core.approvals.core_config.auto_approve_enabled", return_value=True),
            patch("src.core.approvals.approve") as approve,
            patch("src.core.approvals.get_access_request") as reload,
        ):
            granted_copy = _delivered_request(None)
            granted_copy.status = "approved"
            reload.return_value = granted_copy

            from src.core.approvals import auto_approve

            assert auto_approve(client=object(), request_id=request.request_id) is True

        assert approve.call_count == 1

    def test_an_absent_mode_refuses_when_the_global_toggle_is_off(self):
        request = _delivered_request(None)

        with (
            patch("src.core.approvals.core_config.auto_approve_enabled", return_value=False),
            patch("src.core.approvals.approve") as approve,
            # Same reason as TestPolicyDenialBeatsTheGlobalToggle above: a real
            # load here would fail and produce this same False for the wrong
            # reason, hiding a regression in the toggle fallback.
            patch("src.core.approvals.get_access_request", return_value=request),
        ):
            from src.core.approvals import auto_approve

            assert auto_approve(client=object(), request_id=request.request_id) is False

        assert approve.call_count == 0


class TestTheLoadItself:
    def test_a_load_failure_refuses_rather_than_granting(self):
        """The gate cannot read the decision, so it must not act on a guess.
        Refusing means the request falls back to the manual Approve/Deny
        message -- a human looks at it, which is the safe direction."""
        with (
            patch("src.core.approvals.core_config.auto_approve_enabled", return_value=True),
            patch("src.core.approvals.approve") as approve,
            patch(
                "src.core.approvals.get_access_request",
                side_effect=RuntimeError("dynamo unavailable"),
            ),
        ):
            from src.core.approvals import auto_approve

            assert auto_approve(client=object(), request_id="r-1") is False

        assert approve.call_count == 0

    def test_a_missing_request_refuses(self):
        with (
            patch("src.core.approvals.core_config.auto_approve_enabled", return_value=True),
            patch("src.core.approvals.approve") as approve,
            patch("src.core.approvals.get_access_request", return_value=None),
        ):
            from src.core.approvals import auto_approve

            assert auto_approve(client=object(), request_id="r-missing") is False

        assert approve.call_count == 0


def test_new_guardrail_blocks_stored_and_legacy_auto_decisions(monkeypatch):
    from src.core.approvals import auto_approve

    monkeypatch.setenv("RISK_APPROVALS", '{"accounts":["123456789012"]}')
    for mode in ("workflow:wf_123", "global", None):
        request = _delivered_request(mode)
        with (
            patch("src.core.approvals.core_config.auto_approve_enabled", return_value=True),
            patch("src.core.approvals.approve") as approve,
            patch("src.core.approvals.get_access_request", return_value=request),
        ):
            assert not auto_approve(object(), request.request_id)
            approve.assert_not_called()
