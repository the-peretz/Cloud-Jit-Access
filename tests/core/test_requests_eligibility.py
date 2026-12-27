"""Task 9: the eligibility boundary inside ``core.requests.create_request``.

This is the enforcement call site that covers the api/web/mcp entry paths --
the ones that already know the requester's email. The Slack path is covered by
the second call site in ``submission_delivery._resolve_submission_snapshot``
(``tests/test_submission_delivery.py``).

Everything here is about ORDER: the check must run before the Slack lookup and
before any durable write, so a refusal costs nothing and leaves the caller's
``Idempotency-Key`` reusable.
"""

from unittest.mock import MagicMock, patch

import pytest

from src.core import requests as core_requests
from src.core.errors import PolicyViolation


def _kwargs(**overrides):
    fields = {
        "requester_email": "a@acme.example",
        "provider": "tencent",
        "account_id": "100012345678",
        "role": "AdminPermissions",
        "justification": "j",
        "source": "api",
        "idempotency_token": "tok-1",
        "client": MagicMock(),
    }
    fields.update(overrides)
    return fields


class TestCreateRequestChecksEligibilityFirst:
    def test_an_ineligible_requester_raises_policy_violation(self):
        # slack_user_id is supplied so the Slack-ID resolver -- which raises
        # PolicyViolation of its own for an unresolvable requester -- can never
        # be the thing that raised. Without this the test survives deleting the
        # eligibility check outright.
        with (
            patch(
                "src.core.requests.check_eligibility",
                side_effect=PolicyViolation("nope"),
            ),
            patch("src.core.requests.resolve_slack_user_id") as resolve,
            patch("src.core.requests.begin_submission"),
            patch("src.core.requests.resume_submission"),
            patch("src.core.requests.route_approval"),
        ):
            with pytest.raises(PolicyViolation, match="nope"):
                core_requests.create_request(**_kwargs(slack_user_id="U12345678"))
        resolve.assert_not_called()

    def test_no_durable_write_happens_on_refusal(self):
        """Same guarantee resolve_slack_user_id's ordering gives: a refusal
        leaves the caller's Idempotency-Key reusable."""
        with (
            patch(
                "src.core.requests.check_eligibility",
                side_effect=PolicyViolation("nope"),
            ),
            patch("src.core.requests.begin_submission") as begin,
            patch("src.services.dynamo.create_or_get_submission_request") as raw_write,
        ):
            with pytest.raises(PolicyViolation):
                core_requests.create_request(**_kwargs())
        begin.assert_not_called()
        raw_write.assert_not_called()

    def test_the_check_runs_with_the_requester_email_not_a_slack_id(self):
        with (
            patch("src.core.requests.check_eligibility") as check,
            patch("src.core.requests.begin_submission"),
            patch("src.core.requests.resume_submission"),
            patch("src.core.requests.route_approval"),
        ):
            core_requests.create_request(**_kwargs(slack_user_id="U12345678"))

        args = check.call_args.args
        kwargs = check.call_args.kwargs
        assert (args[0] if args else kwargs["email"]) == "a@acme.example"
        # ... and the rest of the tuple is the request's own coordinates.
        positional = list(args) + [
            kwargs.get(name) for name in ("provider", "account_id", "permission") if name in kwargs
        ]
        assert "tencent" in positional
        assert "100012345678" in positional
        assert "AdminPermissions" in positional

    def test_the_check_runs_before_slack_id_resolution(self):
        """Ordering fence: an ineligible requester must not cost a Slack lookup."""
        with (
            patch(
                "src.core.requests.check_eligibility",
                side_effect=PolicyViolation("nope"),
            ),
            patch("src.core.requests.resolve_slack_user_id") as resolve,
        ):
            with pytest.raises(PolicyViolation):
                core_requests.create_request(**_kwargs(slack_user_id=None))
        resolve.assert_not_called()

    def test_an_eligible_requester_proceeds_normally(self):
        """Regression fence: the open default must not break the happy path."""
        processed = MagicMock()
        with (
            patch("src.core.requests.check_eligibility") as check,
            patch("src.core.requests.begin_submission"),
            patch("src.core.requests.resume_submission", return_value=processed),
            patch("src.core.requests.route_approval", return_value=processed),
        ):
            result = core_requests.create_request(**_kwargs(slack_user_id="U12345678"))
        check.assert_called_once()
        assert result is processed

    def test_no_policy_is_open_end_to_end(self):
        """The un-policied default must still permit -- with the REAL
        check_eligibility (only the ruleset document stubbed to an explicit
        open, ruleless one), not a patched-out one.

        Patched on ``src.core.policies.get_ruleset`` -- the seam
        ``evaluate_request``/``load_ruleset_snapshot`` actually reads.
        ``src.core.policies.get_policy`` is the OLD per-row seam Task 3
        rewired eligibility away from; patching it here would be a silent
        no-op and this test would pass only because the autouse
        ``tests/conftest.py::_stub_role_policy_read`` fixture already
        defaults the document to open -- proving nothing about THIS test's
        own setup.

        Also stubs ``get_scim_user_by_email`` to a real, active user: Finding
        3 (2026-08-21 review) made ``evaluate_request`` resolve the
        requester's identity through a STRICT reader that raises on a read
        exception rather than folding it into "no active row" -- so this
        test would otherwise hit real, uncredentialed boto3 and fail on
        ``NoCredentialsError`` before the open-default assertion is ever
        reached. An active user with no groups is exactly what "unpolicied
        and open" should permit regardless of identity.
        """
        processed = MagicMock()
        open_ruleset = {"policy_id": "ruleset", "version": 1, "default_action": "allow", "rules": []}
        with (
            patch("src.core.policies.get_ruleset", return_value=open_ruleset),
            patch(
                "src.core.policies.get_scim_user_by_email",
                return_value={"email": "a@acme.example", "active": True, "group_ids": []},
            ),
            patch("src.core.requests.begin_submission"),
            patch("src.core.requests.resume_submission", return_value=processed),
            patch("src.core.requests.route_approval", return_value=processed),
        ):
            result = core_requests.create_request(**_kwargs(slack_user_id="U12345678"))
        assert result is processed

    def test_the_denial_is_audited(self):
        with (
            patch(
                "src.core.requests.check_eligibility",
                side_effect=PolicyViolation("nope"),
            ),
            patch("src.core.requests.audit.emit") as emit,
        ):
            with pytest.raises(PolicyViolation):
                core_requests.create_request(**_kwargs())

        denials = [c for c in emit.call_args_list if c.args and c.args[0] == "request.eligibility_denied"]
        assert len(denials) == 1
        call = denials[0]
        assert call.args[1] == "a@acme.example"
        assert call.args[2] == "user"
        assert call.kwargs["provider"] == "tencent"
        assert call.kwargs["details"]["account_id"] == "100012345678"
        assert call.kwargs["details"]["role"] == "AdminPermissions"
        assert call.kwargs["details"]["source"] == "api"

    def test_the_denial_audit_row_actually_reaches_dynamo(self):
        """Out-of-band proof through the REAL audit.emit: ACTIONS is a closed
        frozenset and emit silently returns None for an unknown action, so a
        typo'd action name would write NOTHING with every emit-patching test
        still green. Patch only the storage seam."""
        with (
            patch(
                "src.core.requests.check_eligibility",
                side_effect=PolicyViolation("nope"),
            ),
            patch("src.core.audit.put_audit_event") as put_event,
        ):
            with pytest.raises(PolicyViolation):
                core_requests.create_request(**_kwargs())

        put_event.assert_called_once()
        item = put_event.call_args.args[0]
        assert item["action"] == "request.eligibility_denied"
        assert item["actor"] == "a@acme.example"
        assert item["actor_type"] == "user"
