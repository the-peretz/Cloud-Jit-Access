import uuid
from unittest.mock import patch, MagicMock

import pytest


def _body(user_id="U123", original_id="req-orig", action_ts="1700000000.000100"):
    return {
        "user": {"id": user_id},
        "actions": [{"action_id": "re_request_access", "value": original_id, "action_ts": action_ts}],
    }


def _original_request(**overrides):
    request = MagicMock()
    request.request_id = "req-orig"
    request.slack_user_id = "U123"
    request.account_id = "123456789012"
    request.cloud_provider = "aws"
    request.permission = "ReadOnly"
    request.justification = "debugging prod"
    # Explicit None (not left as an auto-speccing MagicMock attribute, which
    # would be truthy): every pre-existing test in this module relies on the
    # legacy-record shape where source is unset, and a bare MagicMock would
    # make _validate_source (source.py) reject it as an unknown source.
    request.source = None
    # Same reason as `source` above: a bare MagicMock attribute is truthy, so
    # it would be preferred over `source` by re_request's root-propagating
    # `original.origin_source or original.source` and silently break every
    # test here. None is the shape of a record that is not itself a
    # re-request.
    request.origin_source = None
    for key, value in overrides.items():
        setattr(request, key, value)
    return request


class TestReRequest:
    @pytest.mark.parametrize("rollout,killed", [("false", False), ("true", True)], ids=["never-enabled", "killed"])
    def test_re_request_dms_the_disabled_copy(self, monkeypatch, rollout, killed):
        from src.core import flags
        from src.handlers import re_request

        monkeypatch.setattr(
            re_request, "get_access_request", lambda *args, **kwargs: _original_request(cloud_provider="aws-gov")
        )
        monkeypatch.setattr(
            re_request,
            "get_account",
            lambda *args, **kwargs: {"account_id": "123456789012", "cloud_provider": "aws-gov"},
        )
        monkeypatch.setattr(re_request, "validate_account_role_catalog", lambda *args, **kwargs: [{"name": "ReadOnly"}])
        monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", rollout)
        monkeypatch.setattr(flags, "_killed", lambda name: killed)
        client = MagicMock()

        re_request.handle_re_request_lazy(_body(), client)

        client.chat_postMessage.assert_called_once_with(channel="U123", text="AWS GovCloud is currently unavailable")

    def test_re_request_reaches_resume_when_aws_gov_enabled(self, monkeypatch):
        from src.core import flags
        from src.handlers import re_request

        monkeypatch.setattr(
            re_request, "get_access_request", lambda *args, **kwargs: _original_request(cloud_provider="aws-gov")
        )
        monkeypatch.setattr(
            re_request,
            "get_account",
            lambda *args, **kwargs: {"account_id": "123456789012", "cloud_provider": "aws-gov"},
        )
        monkeypatch.setattr(re_request, "validate_account_role_catalog", lambda *args, **kwargs: [{"name": "ReadOnly"}])
        monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", "true")
        monkeypatch.setattr(flags, "_killed", lambda name: False)
        processed = MagicMock(submission_message_kind="approval")
        client = MagicMock()
        with (
            patch.object(re_request, "create_or_get_submission_request") as persist,
            patch.object(re_request.core_requests, "resume_submission", return_value=processed) as resume,
        ):
            re_request.handle_re_request_lazy(_body(), client)
        persist.assert_called_once()
        resume.assert_called_once()

    @patch("src.handlers.re_request.maybe_auto_approve")
    @patch("src.handlers.re_request.process_submission_request")
    @patch("src.handlers.re_request.create_or_get_submission_request")
    @patch("src.handlers.re_request.validate_account_role_catalog")
    @patch("src.handlers.re_request.get_account")
    @patch("src.handlers.re_request.get_access_request")
    def test_happy_path_submits_new_request(
        self,
        mock_get_request,
        mock_get_account,
        mock_validate,
        mock_create,
        mock_process,
        mock_auto,
    ):
        from src.handlers.re_request import handle_re_request_lazy

        mock_get_request.return_value = _original_request()
        mock_get_account.return_value = {
            "account_id": "123456789012",
            "account_name": "Acme Prod",
            "cloud_provider": "aws",
        }
        mock_validate.return_value = [{"name": "ReadOnly", "time_limited": True, "duration_hours": 12}]
        processed = MagicMock()
        processed.submission_message_kind = "approval"
        mock_process.return_value = processed
        client = MagicMock()

        handle_re_request_lazy(_body(), client)

        mock_get_request.assert_called_once_with("req-orig", consistent=True)
        mock_get_account.assert_called_once_with("123456789012", consistent=True)
        mock_create.assert_called_once()
        provisional = mock_create.call_args[0][0]
        assert provisional.justification == "Re-request: debugging prod"
        assert provisional.cloud_provider == "aws"
        expected_identity = "re_request:U123:req-orig:1700000000.000100"
        assert provisional.request_id == str(uuid.uuid5(uuid.NAMESPACE_URL, expected_identity))
        mock_auto.assert_not_called()

    @patch("src.handlers.re_request.maybe_auto_approve")
    @patch("src.handlers.re_request.process_submission_request")
    @patch("src.handlers.re_request.create_or_get_submission_request")
    @patch("src.handlers.re_request.validate_account_role_catalog")
    @patch("src.handlers.re_request.get_account")
    @patch("src.handlers.re_request.get_access_request")
    def test_rejected_submission_does_not_dm_success(
        self,
        mock_get_request,
        mock_get_account,
        mock_validate,
        mock_create,
        mock_process,
        mock_auto,
    ):
        from src.handlers.re_request import handle_re_request_lazy

        mock_get_request.return_value = _original_request()
        mock_get_account.return_value = {
            "account_id": "123456789012",
            "account_name": "Acme Prod",
            "cloud_provider": "aws",
        }
        mock_validate.return_value = [{"name": "ReadOnly", "time_limited": True, "duration_hours": 12}]
        processed = MagicMock()
        processed.submission_message_kind = "rejection"
        mock_process.return_value = processed
        client = MagicMock()

        handle_re_request_lazy(_body(), client)

        mock_auto.assert_not_called()
        client.chat_postMessage.assert_not_called()

    @patch("src.handlers.re_request.get_access_request")
    def test_missing_original_dms_error(self, mock_get_request):
        from src.handlers.re_request import handle_re_request_lazy

        mock_get_request.return_value = None
        client = MagicMock()
        handle_re_request_lazy(_body(), client)
        client.chat_postMessage.assert_called_once()
        assert "no longer" in client.chat_postMessage.call_args[1]["text"]

    @patch("src.handlers.re_request.get_access_request")
    def test_wrong_user_rejected(self, mock_get_request):
        from src.handlers.re_request import handle_re_request_lazy

        mock_get_request.return_value = _original_request(slack_user_id="U999")
        client = MagicMock()
        handle_re_request_lazy(_body(user_id="U123"), client)
        client.chat_postMessage.assert_called_once()
        assert "original requester" in client.chat_postMessage.call_args[1]["text"]

    @patch("src.handlers.re_request.validate_account_role_catalog")
    @patch("src.handlers.re_request.get_account")
    @patch("src.handlers.re_request.get_access_request")
    def test_role_no_longer_offered_rejected(self, mock_get_request, mock_get_account, mock_validate):
        from src.handlers.re_request import handle_re_request_lazy
        from src.services.revocation import RoleCatalogValidationError

        mock_get_request.return_value = _original_request()
        mock_get_account.return_value = {"account_id": "123456789012", "cloud_provider": "aws"}
        mock_validate.side_effect = RoleCatalogValidationError("missing_roles", "no roles")
        client = MagicMock()
        handle_re_request_lazy(_body(), client)
        client.chat_postMessage.assert_called_once()
        assert "no longer available" in client.chat_postMessage.call_args[1]["text"]

    @patch("src.handlers.re_request.maybe_auto_approve")
    @patch("src.handlers.re_request.process_submission_request")
    @patch("src.handlers.re_request.create_or_get_submission_request")
    @patch("src.handlers.re_request.validate_account_role_catalog")
    @patch("src.handlers.re_request.get_account")
    @patch("src.handlers.re_request.get_access_request")
    def test_falls_back_to_account_id_when_account_name_is_none(
        self,
        mock_get_request,
        mock_get_account,
        mock_validate,
        mock_create,
        mock_process,
        mock_auto,
    ):
        """account_name present but None (not merely missing) must still fall back to account_id."""
        from src.handlers.re_request import handle_re_request_lazy

        mock_get_request.return_value = _original_request()
        mock_get_account.return_value = {
            "account_id": "123456789012",
            "account_name": None,
            "cloud_provider": "aws",
        }
        mock_validate.return_value = [{"name": "ReadOnly", "time_limited": True, "duration_hours": 12}]
        processed = MagicMock()
        processed.submission_message_kind = "approval"
        mock_process.return_value = processed
        client = MagicMock()
        handle_re_request_lazy(_body(), client)
        client.chat_postMessage.assert_called_once()
        assert "123456789012 (123456789012)" in client.chat_postMessage.call_args[1]["text"]

    @patch("src.handlers.re_request.maybe_auto_approve")
    @patch("src.handlers.re_request.process_submission_request")
    @patch("src.handlers.re_request.create_or_get_submission_request")
    @patch("src.handlers.re_request.validate_account_role_catalog")
    @patch("src.handlers.re_request.get_account")
    @patch("src.handlers.re_request.get_access_request")
    def test_chained_re_request_does_not_compound_prefix(
        self,
        mock_get_request,
        mock_get_account,
        mock_validate,
        mock_create,
        mock_process,
        mock_auto,
    ):
        """A re-request of a re-request must not stack 'Re-request: Re-request: ...'."""
        from src.handlers.re_request import handle_re_request_lazy

        mock_get_request.return_value = _original_request(justification="Re-request: debugging prod")
        mock_get_account.return_value = {
            "account_id": "123456789012",
            "account_name": "Acme Prod",
            "cloud_provider": "aws",
        }
        mock_validate.return_value = [{"name": "ReadOnly", "time_limited": True, "duration_hours": 12}]
        processed = MagicMock()
        processed.submission_message_kind = "approval"
        mock_process.return_value = processed
        client = MagicMock()

        handle_re_request_lazy(_body(), client)

        provisional = mock_create.call_args[0][0]
        assert provisional.justification == "Re-request: debugging prod"


class TestReRequestRecordsTheClickSurfaceNotTheAncestorOrigin:
    """The re-request button is a SLACK interaction, so the record it writes
    stores ``source="slack"`` -- the surface the CLICK actually arrived on.

    This INVERTS the earlier pin (TestReRequestPropagatesTheOriginalSource,
    commit fafe103), which copied the ancestor's source onto every
    re-request. That inheritance was aimed at a real hole, but at the wrong
    layer: MANUAL_APPROVAL_SOURCES exists to stop a NON-HUMAN CALLER from
    self-completing a grant ("an api_key caller must never auto-approve",
    submission_delivery.py). A re-request cannot be such a caller --
    handle_re_request_lazy refuses unless ``original.slack_user_id ==
    user_id``, so the click is always the human requester acting in Slack.

    The lineage is not lost -- it moves to ``origin_source``, which is
    recorded for audit and read by NO decision code. The floor itself is
    untouched: a genuine mcp/api submission still floors to manual (see
    tests/services/test_submission_ladder.py).
    """

    @patch("src.handlers.re_request.maybe_auto_approve")
    @patch("src.handlers.re_request.process_submission_request")
    @patch("src.handlers.re_request.create_or_get_submission_request")
    @patch("src.handlers.re_request.validate_account_role_catalog")
    @patch("src.handlers.re_request.get_account")
    @patch("src.handlers.re_request.get_access_request")
    def test_an_mcp_original_re_requested_in_slack_is_sourced_slack(
        self,
        mock_get_request,
        mock_get_account,
        mock_validate,
        mock_create,
        mock_process,
        mock_auto,
    ):
        """THE regression: the Sep 15/16/22 production rows."""
        from src.handlers.re_request import handle_re_request_lazy

        mock_get_request.return_value = _original_request(source="mcp")
        mock_get_account.return_value = {
            "account_id": "123456789012",
            "account_name": "Acme Prod",
            "cloud_provider": "aws",
        }
        mock_validate.return_value = [{"name": "ReadOnly", "time_limited": True, "duration_hours": 12}]
        processed = MagicMock()
        processed.submission_message_kind = "approval"
        mock_process.return_value = processed
        client = MagicMock()

        handle_re_request_lazy(_body(), client)

        provisional = mock_create.call_args[0][0]
        assert provisional.source == "slack"

    @patch("src.handlers.re_request.maybe_auto_approve")
    @patch("src.handlers.re_request.process_submission_request")
    @patch("src.handlers.re_request.create_or_get_submission_request")
    @patch("src.handlers.re_request.validate_account_role_catalog")
    @patch("src.handlers.re_request.get_account")
    @patch("src.handlers.re_request.get_access_request")
    def test_the_ancestor_origin_is_still_recorded_for_audit(
        self,
        mock_get_request,
        mock_get_account,
        mock_validate,
        mock_create,
        mock_process,
        mock_auto,
    ):
        """The lineage is preserved, just not as the submission source."""
        from src.handlers.re_request import handle_re_request_lazy

        mock_get_request.return_value = _original_request(source="mcp")
        mock_get_account.return_value = {
            "account_id": "123456789012",
            "account_name": "Acme Prod",
            "cloud_provider": "aws",
        }
        mock_validate.return_value = [{"name": "ReadOnly", "time_limited": True, "duration_hours": 12}]
        processed = MagicMock()
        processed.submission_message_kind = "approval"
        mock_process.return_value = processed
        client = MagicMock()

        handle_re_request_lazy(_body(), client)

        provisional = mock_create.call_args[0][0]
        assert provisional.origin_source == "mcp"

    @patch("src.handlers.re_request.maybe_auto_approve")
    @patch("src.handlers.re_request.process_submission_request")
    @patch("src.handlers.re_request.create_or_get_submission_request")
    @patch("src.handlers.re_request.validate_account_role_catalog")
    @patch("src.handlers.re_request.get_account")
    @patch("src.handlers.re_request.get_access_request")
    def test_a_legacy_none_source_records_slack_and_no_origin(
        self,
        mock_get_request,
        mock_get_account,
        mock_validate,
        mock_create,
        mock_process,
        mock_auto,
    ):
        """A pre-Task-7 original stored no source at all. The click is still
        Slack; there is no ancestor origin to record, so origin_source stays
        None rather than inventing one."""
        from src.handlers.re_request import handle_re_request_lazy

        mock_get_request.return_value = _original_request(source=None)
        mock_get_account.return_value = {
            "account_id": "123456789012",
            "account_name": "Acme Prod",
            "cloud_provider": "aws",
        }
        mock_validate.return_value = [{"name": "ReadOnly", "time_limited": True, "duration_hours": 12}]
        processed = MagicMock()
        processed.submission_message_kind = "approval"
        mock_process.return_value = processed
        client = MagicMock()

        handle_re_request_lazy(_body(), client)

        provisional = mock_create.call_args[0][0]
        assert provisional.source == "slack"
        assert provisional.origin_source is None

    @patch("src.handlers.re_request.maybe_auto_approve")
    @patch("src.handlers.re_request.process_submission_request")
    @patch("src.handlers.re_request.create_or_get_submission_request")
    @patch("src.handlers.re_request.validate_account_role_catalog")
    @patch("src.handlers.re_request.get_account")
    @patch("src.handlers.re_request.get_access_request")
    def test_a_web_original_re_requested_in_slack_is_also_sourced_slack(
        self,
        mock_get_request,
        mock_get_account,
        mock_validate,
        mock_create,
        mock_process,
        mock_auto,
    ):
        """Not just the mcp case: the click surface is Slack whatever the
        ancestor was. Behaviour is unchanged for web (neither is floored),
        but the STORED value now tells the truth."""
        from src.handlers.re_request import handle_re_request_lazy

        mock_get_request.return_value = _original_request(source="web")
        mock_get_account.return_value = {
            "account_id": "123456789012",
            "account_name": "Acme Prod",
            "cloud_provider": "aws",
        }
        mock_validate.return_value = [{"name": "ReadOnly", "time_limited": True, "duration_hours": 12}]
        processed = MagicMock()
        processed.submission_message_kind = "approval"
        mock_process.return_value = processed
        client = MagicMock()

        handle_re_request_lazy(_body(), client)

        provisional = mock_create.call_args[0][0]
        assert provisional.source == "slack"
        assert provisional.origin_source == "web"

    @patch("src.handlers.re_request.maybe_auto_approve")
    @patch("src.handlers.re_request.process_submission_request")
    @patch("src.handlers.re_request.create_or_get_submission_request")
    @patch("src.handlers.re_request.validate_account_role_catalog")
    @patch("src.handlers.re_request.get_account")
    @patch("src.handlers.re_request.get_access_request")
    def test_the_root_origin_survives_a_chain_of_re_requests(
        self,
        mock_get_request,
        mock_get_account,
        mock_validate,
        mock_create,
        mock_process,
        mock_auto,
    ):
        """The SECOND hop and beyond. Once this fix beds in, every re-request
        stores source="slack", so reading only the parent's `source` would
        collapse to "slack" and lose the origin entirely from hop two on.
        Preferring the parent's own origin_source walks back to the root --
        here a parent that is itself a Slack re-request of an mcp original.
        """
        from src.handlers.re_request import handle_re_request_lazy

        mock_get_request.return_value = _original_request(source="slack", origin_source="mcp")
        mock_get_account.return_value = {
            "account_id": "123456789012",
            "account_name": "Acme Prod",
            "cloud_provider": "aws",
        }
        mock_validate.return_value = [{"name": "ReadOnly", "time_limited": True, "duration_hours": 12}]
        processed = MagicMock()
        processed.submission_message_kind = "approval"
        mock_process.return_value = processed
        client = MagicMock()

        handle_re_request_lazy(_body(), client)

        provisional = mock_create.call_args[0][0]
        assert provisional.source == "slack"
        assert provisional.origin_source == "mcp"


class TestGitHubReRequestIsRefusedOnTheGeneralLambda:
    """The general Lambda never creates authority state (design section 3):
    a ``gh_``-prefixed value must be refused with a DM, not routed into
    ``github_jit.re_request``, which crashes in production either way --
    ``KeyError`` with no ``GITHUB_*`` env (main's real environment) or
    ``TypeError`` with it set (``read_prior=None`` in ``default_deps``).

    These two cases are the regression proof: they FAIL at the branch base
    (12404ed) with the named exception, and pass once the general door
    refuses instead of calling ``github_jit.re_request``.
    """

    def test_the_refusal_text_is_exactly_the_reviewed_wording(self):
        """The wording itself, pinned exactly. Every other test in this class
        reads ``GITHUB_RE_REQUEST_REFUSAL`` off the module rather than
        hardcoding the string, which proves the DM carries WHATEVER that
        constant holds but proves nothing about what it actually SAYS. A
        prior version of this text sent the requester to a surface that does
        not exist ("Start a new request from the GitHub access form"); this
        pins the corrected, reviewed copy so a future edit cannot silently
        regress to something similarly wrong without a visible test failure.
        """
        import src.handlers.re_request as re_request_module

        assert re_request_module.GITHUB_RE_REQUEST_REFUSAL == (
            "GitHub access can't be re-requested from this button. To ask again, run "
            "`/cloudaccess request` (or click *Request access* on the app's Home tab), "
            "choose GitHub and pick the repository."
        )

    def test_a_github_re_request_click_is_refused_with_no_github_env(self, monkeypatch):
        """Reproduces the KeyError: main's real environment carries no
        GITHUB_* variables (infrastructure/terraform/lambda.tf), so
        default_deps() raises KeyError('GITHUB_ORGANIZATIONS') today.

        Imports the MODULE, not the constant, and reads the constant off it
        AFTER the call: at the branch base ``GITHUB_RE_REQUEST_REFUSAL``
        does not exist yet, and importing it directly would fail with
        ImportError before ``handle_re_request_lazy`` is ever called -- a
        green-for-the-wrong-reason failure that would prove nothing about
        the KeyError this test exists to catch.
        """
        import src.handlers.re_request as re_request_module

        for name in ("GITHUB_ORGANIZATIONS", "GITHUB_CATALOG_TABLE", "GITHUB_ENTITLEMENTS_TABLE"):
            monkeypatch.delenv(name, raising=False)
        client = MagicMock()
        body = {
            "user": {"id": "U123"},
            "actions": [{"action_id": "re_request_access", "value": "gh_prior", "action_ts": "1725800000.000100"}],
        }

        re_request_module.handle_re_request_lazy(body, client)

        client.chat_postMessage.assert_called_once_with(
            channel="U123", text=re_request_module.GITHUB_RE_REQUEST_REFUSAL
        )

    def test_no_authority_or_general_seam_is_ever_reached(self, monkeypatch):
        """The refusal must be unconditional and must not touch ANY seam that
        could create state, general or GitHub. Every seam a working re-request
        would have used is patched to explode; none must be called."""
        from src.handlers import github_jit as github_jit_module
        from src.handlers import re_request as re_request_module
        from src.handlers.re_request import handle_re_request_lazy

        def _boom(*_args, **_kwargs):
            raise AssertionError("a refused GitHub re-request must not touch this seam")

        monkeypatch.setattr(github_jit_module, "default_deps", _boom)
        monkeypatch.setattr(github_jit_module, "boundary_deps", _boom, raising=False)
        monkeypatch.setattr(re_request_module.core_requests, "begin_submission", _boom)
        monkeypatch.setattr(re_request_module, "get_access_request", _boom)
        monkeypatch.setattr(re_request_module, "create_or_get_submission_request", _boom)
        client = MagicMock()
        body = {
            "user": {"id": "U123"},
            "actions": [{"action_id": "re_request_access", "value": "gh_prior", "action_ts": "1725800000.000100"}],
        }

        handle_re_request_lazy(body, client)  # must not raise

        client.chat_postMessage.assert_called_once()

    @pytest.mark.parametrize("intake_open", [True, False])
    def test_refusal_is_flag_independent(self, monkeypatch, intake_open):
        """Neither state of the intake flag changes the outcome, and
        ``accepting_requests`` -- which itself reads ``is_enabled`` for
        ``github_jit.accept_requests`` -- is never even consulted. This
        proves the refusal is not a gate that happens to be closed today, but
        an unconditional refusal on this Lambda that a future flag flip
        cannot open."""
        import src.handlers.re_request as re_request_module
        from src.core import flags as flags_module
        from src.security import web_github

        def _must_not_be_called(*_args, **_kwargs):
            raise AssertionError("the refusal must not consult is_enabled/accepting_requests at all")

        # Both patched: is_enabled underneath accepting_requests (set to the
        # parametrized state, so a future accidental read would still exercise
        # both flag states) AND accepting_requests itself, so a call through
        # either path is caught.
        monkeypatch.setattr(flags_module, "is_enabled", lambda name: intake_open)
        monkeypatch.setattr(web_github, "accepting_requests", _must_not_be_called)
        client = MagicMock()
        body = {
            "user": {"id": "U123"},
            "actions": [{"action_id": "re_request_access", "value": "gh_prior", "action_ts": "1725800000.000100"}],
        }

        re_request_module.handle_re_request_lazy(body, client)

        client.chat_postMessage.assert_called_once_with(
            channel="U123", text=re_request_module.GITHUB_RE_REQUEST_REFUSAL
        )

    def test_a_different_clicker_gets_the_same_refusal(self):
        """The refusal does not depend on reading a prior record at all, so a
        clicker who is not the original requester is refused identically --
        documenting that there is no self-only check to bypass because
        nothing is read in the first place."""
        import src.handlers.re_request as re_request_module

        client = MagicMock()
        body = {
            "user": {"id": "U_SOMEONE_ELSE"},
            "actions": [{"action_id": "re_request_access", "value": "gh_prior", "action_ts": "1725800000.000100"}],
        }

        re_request_module.handle_re_request_lazy(body, client)

        client.chat_postMessage.assert_called_once_with(
            channel="U_SOMEONE_ELSE", text=re_request_module.GITHUB_RE_REQUEST_REFUSAL
        )

    def test_a_github_re_request_click_is_refused_with_github_env_set(self, monkeypatch):
        """Reproduces the TypeError: even with GITHUB_* set, default_deps()
        binds read_prior=None, so github_jit.re_request(...) would raise
        TypeError('NoneType' object is not callable) today.

        Same import shape as the KeyError test above and for the same
        reason: the module is imported, not the constant, so this test fails
        with the TypeError the fix is meant to catch rather than an
        unrelated ImportError at the branch base.
        """
        import src.handlers.re_request as re_request_module

        from src.handlers import github_jit as github_jit_module

        monkeypatch.setenv("GITHUB_ORGANIZATIONS", "4242:acmesecurity")
        monkeypatch.setenv("GITHUB_CATALOG_TABLE", "gh-catalog")
        monkeypatch.setenv("GITHUB_ENTITLEMENTS_TABLE", "gh-entitlements")
        # With the NEW env shape set, a bundle WOULD build; the refusal must come from the
        # unconditional guard, so building one at all is a failure (not merely a wrong answer).
        monkeypatch.setattr(
            github_jit_module,
            "default_deps",
            lambda: (_ for _ in ()).throw(AssertionError("a GitHub re-request must not build a bundle")),
        )
        client = MagicMock()
        body = {
            "user": {"id": "U123"},
            "actions": [{"action_id": "re_request_access", "value": "gh_prior", "action_ts": "1725800000.000100"}],
        }

        re_request_module.handle_re_request_lazy(body, client)

        client.chat_postMessage.assert_called_once_with(
            channel="U123", text=re_request_module.GITHUB_RE_REQUEST_REFUSAL
        )

    def test_the_refusal_is_logged_at_warning_with_the_clicker_but_never_the_raw_value(self, caplog):
        """This is a fail-closed refusal on a security boundary, not an
        ordinary informational event -- it belongs at WARNING, not INFO, so
        it is not lost in default log filtering. The clicker's own Slack user
        id is safe to log (it is the SIGNED body's own field, never
        caller-controlled content); the raw ``gh_...`` value is NOT logged at
        all, even truncated -- it is attacker-influenced under the only
        threat model that reaches this branch (compromise), so nothing about
        it belongs in a log line beyond the fact that it matched the prefix.
        """
        import logging

        import src.handlers.re_request as re_request_module

        client = MagicMock()
        body = {
            "user": {"id": "U_CLICKER"},
            "actions": [{"action_id": "re_request_access", "value": "gh_super_secret_value_xyz", "action_ts": "1.1"}],
        }

        with caplog.at_level(logging.WARNING, logger="src.handlers.re_request"):
            re_request_module.handle_re_request_lazy(body, client)

        assert len(caplog.records) == 1
        record = caplog.records[0]
        assert record.levelno == logging.WARNING
        assert "U_CLICKER" in record.getMessage()
        assert "gh_super_secret_value_xyz" not in record.getMessage()
