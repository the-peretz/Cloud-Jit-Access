"""Task 22: the Slack self-service GitHub repository JIT flow.

THE BOUNDARY THIS FILE EXISTS TO PIN. Task 21 established that a github row
must never reach the general request table: ``core.requests.create_request``
refuses one as its first act after ``_validate_source``, because a row created
there is one the general path "can neither execute nor revoke". Task 22 adds a
GitHub option to the Slack picker, and the naive way to do that -- appending a
fourth entry to ``commands.SYSTEM_OPTIONS`` and letting the existing submit
path carry it -- routes the selection straight into ``build_provisional`` and
onto that refusal.

So the submit handler BRANCHES on the provider before any general-path work,
and the github branch reaches ``src.github_jit.authority.create_request``,
which builds its own immutable snapshot from authenticated submission
evidence.

``TestTheBoundaryHoldsBothWays`` proves the branch in both directions. A
refusal-only test would pass on a handler that refused everything, so the
non-github half is pinned with the same force as the github half.
"""

from __future__ import annotations

import dataclasses
import json
import logging
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock, patch

import pytest
from src.github_jit.catalog import SnapshotNotPublished
from src.github_jit.models import (
    DirectBaseline,
    OperationLifecycleState,
    ProviderOutcome,
    VerifiedGitHubIdentity,
)

from src.github_jit.org_config import GitHubOrganization, OrganizationConfig
from src.handlers import github_jit as handler
from src.handlers import modals
from src.security.modal_metadata import derive_metadata_key, mint_metadata, verify_metadata

ORG_ID = "O_kgDOAcmeSec"
ORG_B = "100000002"
ONE_ORG = OrganizationConfig((GitHubOrganization(ORG_ID, "acme-security"),))
TWO_ORGS = OrganizationConfig(
    (GitHubOrganization(ORG_ID, "acme-security"), GitHubOrganization(ORG_B, "acme-playground"))
)
REPO_ID = "512400001"
REPO_NAME = "acme-security/cloud-access-bot"
SLACK_USER = "U01ABCDEFGH"
EMAIL = "dana@acme.example"
GITHUB_USER_ID = "MDQ6VXNlcjE="
GITHUB_LOGIN = "dana"
SUBJECT = {"github_user_id": GITHUB_USER_ID, "github_login": GITHUB_LOGIN}
TEST_KEY = derive_metadata_key("test-signing-secret")


# ---------------------------------------------------------------------------
# Fixtures: the smallest doubles that still drive the REAL handler code.
# ---------------------------------------------------------------------------


def _present(role: str) -> DirectBaseline:
    return DirectBaseline(
        state=DirectBaseline.State.PRESENT,
        direct_role=role,
        source=DirectBaseline.Source.PERMISSION_SOURCES,
        observed_at=datetime.now(UTC),
        evidence_ref="probe:present",
    )


def _absent() -> DirectBaseline:
    return DirectBaseline(
        state=DirectBaseline.State.ABSENT,
        direct_role=None,
        source=DirectBaseline.Source.PERMISSION_SOURCES,
        observed_at=datetime.now(UTC),
        evidence_ref="probe:absent",
    )


def _unknown() -> DirectBaseline:
    return DirectBaseline(
        state=DirectBaseline.State.UNKNOWN,
        direct_role=None,
        source=None,
        observed_at=datetime.now(UTC),
        evidence_ref=None,
        reason="permission_sources_unavailable",
    )


def _identity() -> VerifiedGitHubIdentity:
    return VerifiedGitHubIdentity(
        actor_id=SLACK_USER,
        github_user_id=GITHUB_USER_ID,
        github_login=GITHUB_LOGIN,
        evidence_ref=f"saml:{EMAIL}",
    )


def _resolution(identity: VerifiedGitHubIdentity | None = None, *, email: str = EMAIL):
    """The shape ``deps.resolve_identity`` returns in production
    (``handler.SlackRequesterResolution``): the identity AND the plain
    corporate email that resolved it, travelling together -- never just the
    bare identity, which is exactly what let ``identity.evidence_ref``
    (``"saml:<email>"``) leak into policy evaluation undetected."""
    return handler.SlackRequesterResolution(identity=identity or _identity(), corporate_email=email)


class _Repo:
    def __init__(self, repository_id=REPO_ID, name=REPO_NAME, writable=True, archived=False):
        self.repository_id = repository_id
        self.node_id = f"R_{repository_id}"
        self.name = name
        self.organization_id = ORG_ID
        self.organization_login = "acme-security"
        self.private = True
        self.archived = archived
        self.writable = writable


class _Snapshot:
    def __init__(self, repositories):
        self.generation = 7
        self.published_at = datetime.now(UTC)
        self.item_count = len(repositories)
        self.organization_id = ORG_ID
        self.repositories = tuple(repositories)

    def is_stale(self, *, now, config):  # picker freshness is not this file's subject
        return False


def _github_metadata(**overrides) -> str:
    metadata = {"cloud_provider": "github", "organization_id": ORG_ID}
    metadata.update(overrides)
    return json.dumps(metadata)


def _minted_github_metadata(
    *, actor=SLACK_USER, view="V01ABCDEFGH", subject=SUBJECT, issued_at=None, key=TEST_KEY
) -> str:
    """A boundary-minted blob. ``issued_at=None`` reads the clock at CALL time."""
    return json.dumps(
        mint_metadata(
            key=key,
            organization_id=ORG_ID,
            shown_subject=subject,
            actor_id=actor,
            view_id=view,
            issued_at=int(datetime.now(UTC).timestamp()) if issued_at is None else issued_at,
        )
    )


def _recording_minter():
    """A fake ``Deps.mint_modal_metadata`` that returns the REAL minted dict."""
    calls: list[dict] = []

    def mint(**kwargs):
        calls.append(kwargs)
        return mint_metadata(key=TEST_KEY, **kwargs)

    mint.calls = calls
    return mint


def _github_view_body(
    *,
    repository_id: str = REPO_ID,
    role: str = "write",
    duration: str | None = "4",
    justification: str = "investigating incident 4821",
    metadata: str | None = None,
) -> dict:
    values: dict = {
        "repository_block": {"repository_select": {"selected_option": {"value": repository_id}}},
        "role_block": {"role_select": {"selected_option": {"value": role}}},
        "justification_block": {"justification_input": {"value": justification}},
    }
    if duration is not None:
        values["duration_block"] = {"duration_select": {"selected_option": {"value": duration}}}
    return {
        "team": {"id": "T01ABCDEFGH"},
        "api_app_id": "A01ABCDEFGH",
        "user": {"id": SLACK_USER},
        "view": {
            "id": "V01ABCDEFGH",
            "private_metadata": _github_metadata() if metadata is None else metadata,
            "state": {"values": values},
        },
    }


def _aws_view_body() -> dict:
    """The SHIPPED aws submission, byte-for-byte as ``test_modals_duration``
    builds it. The non-github half of the boundary test must drive a payload
    the existing flow really produces, not a github payload with the provider
    swapped."""
    return {
        "team": {"id": "T01ABCDEFGH"},
        "api_app_id": "A01ABCDEFGH",
        "user": {"id": SLACK_USER},
        "view": {
            "id": "V01ABCDEFGH",
            "private_metadata": json.dumps({"cloud_provider": "aws"}),
            "state": {
                "values": {
                    "account_block": {"account_select": {"selected_option": {"value": "123456789012"}}},
                    "permission_block": {"permission_select": {"selected_option": {"value": "ReadOnly"}}},
                    "justification_block": {"justification_input": {"value": "investigating alert 4821"}},
                    "duration_block": {"duration_select": {"selected_option": {"value": "4"}}},
                }
            },
        },
    }


class _Record:
    def __init__(self, intent, evaluation=None, eligible=True):
        self.intent = intent
        self.evaluation = evaluation or {
            "rule_action": "allow",
            "approval_mode": "manual",
            "requires_human": True,
            "approved_duration_hours": 4,
            "policy_versions": {"ruleset": "8"},
        }
        self.eligible = eligible


def _intent(role="write", hours=4):
    from src.github_jit.models import GrantIntent

    return GrantIntent(
        intent_id="gh_deadbeef",
        identity=_identity(),
        actor_id=SLACK_USER,
        organization_id=ORG_ID,
        repository_id=REPO_ID,
        role=role,
        requested_duration_hours=hours,
        justification="investigating incident 4821",
        requested_at=datetime.now(UTC),
    )


def _empty_render_context():
    from src.security.slack_rendering import RenderContext

    return RenderContext(repository_name=None, approved_duration_hours=None)


#: These tests exercise rendering only incidentally (routing, buttons, the
#: limits note); C1's own coverage of context-driven display lives in
#: tests/security/test_slack_rendering.py.
_EMPTY_CONTEXT = _empty_render_context()


def _real_verifier(now):
    """The REAL verifier bound to TEST_KEY, as ``boundary_deps`` binds it."""

    def verify(metadata, *, actor_id, view_id):
        return verify_metadata(
            metadata, key=TEST_KEY, actor_id=actor_id, view_id=view_id, now_epoch=int(now().timestamp())
        )

    return verify


class _Deps:
    """The collaborator bundle the handler resolves at its own boundary.

    A bundle rather than a pile of patches so a test states WHAT it varies.
    Every default is the success path; a test overrides one field at a time.
    """

    def __init__(self, **overrides):
        self.resolve_identity = MagicMock(return_value=_resolution())
        self.read_catalog = MagicMock(return_value=_Snapshot([_Repo()]))
        self.load_inputs = MagicMock(return_value=MagicMock())
        self.create_request = MagicMock(side_effect=lambda **kw: _Record(_intent(role=kw["role"])))
        self.post_confirmation = MagicMock(return_value={"ok": True, "ts": "111.222"})
        self.read_entitlement = MagicMock(return_value=None)
        self.read_prior = MagicMock(return_value=MagicMock(intent=_intent()))
        self.organization_id = ORG_ID
        self.organizations = ONE_ORG
        self.now = datetime.now(UTC)
        self.read_approval_channel = None
        self.read_repository_name = MagicMock(return_value=REPO_NAME)
        self.mint_modal_metadata = _recording_minter()
        self.verify_modal_metadata = _real_verifier(lambda: self.now)
        self.repository_in_catalog = MagicMock(return_value=True)
        self.repository_record = MagicMock(return_value=_Repo())
        self.deadline = None
        for key, value in overrides.items():
            setattr(self, key, value)


# ---------------------------------------------------------------------------
# THE BOUNDARY -- both directions.
# ---------------------------------------------------------------------------


class TestTheBoundaryHoldsBothWays:
    """A github selection reaches the AUTHORITY and never ``build_provisional``;
    an aws/tencent/alicloud selection still flows the shipped path unchanged.

    Both halves matter. A boundary that refused everything would pass the
    first assertion alone, and the general flow breaking silently is the more
    likely regression of the two.
    """

    def test_a_github_submission_never_reaches_build_provisional(self):
        deps = _Deps()
        with (
            patch("src.core.requests.build_provisional") as build,
            patch("src.core.requests.create_request") as general_create,
            patch("src.core.requests.begin_submission") as begin,
        ):
            modals.handle_details_submission(MagicMock(), _github_view_body(), _deps=deps)

        assert build.call_count == 0, "a github submission must not build a general provisional row"
        assert general_create.call_count == 0
        assert begin.call_count == 0

    def test_a_github_submission_reaches_the_authority(self):
        deps = _Deps()
        modals.handle_details_submission(MagicMock(), _github_view_body(), _deps=deps)

        assert deps.create_request.call_count == 1, (
            "the github branch must CREATE an authority snapshot -- asserting only that the "
            "general path was skipped would pass on a handler that did nothing at all"
        )
        kwargs = deps.create_request.call_args.kwargs
        assert kwargs["repository_id"] == REPO_ID
        assert kwargs["role"] == "write"

    @pytest.mark.parametrize("provider", ["aws", "tencent", "alicloud"])
    def test_a_non_github_submission_still_flows_the_shipped_path(self, provider):
        body = _aws_view_body()
        body["view"]["private_metadata"] = json.dumps({"cloud_provider": provider})
        deps = _Deps()

        with (
            patch("src.handlers.modals._over_ask_error", return_value=None),
            patch("src.core.requests.begin_submission") as begin,
        ):
            modals.handle_details_submission(MagicMock(), body, _deps=deps)

        assert begin.call_count == 1, f"{provider} must still reach the general submission path"
        assert begin.call_args.kwargs["provider"] == provider
        assert deps.create_request.call_count == 0, "a non-github submission must not touch the authority"

    def test_a_mixed_case_github_value_is_still_routed_to_the_authority(self):
        """``core.github_requests`` normalises with ``.strip().casefold()`` and
        the router must use THAT predicate. A branch comparing
        ``provider == "github"`` exactly would send ``"GitHub"`` down the
        general path and onto the refusal -- a 500, not a flow."""
        deps = _Deps()
        body = _github_view_body(metadata=json.dumps({"cloud_provider": " GitHub ", "organization_id": ORG_ID}))

        with patch("src.core.requests.build_provisional") as build:
            modals.handle_details_submission(MagicMock(), body, _deps=deps)

        assert build.call_count == 0
        assert deps.create_request.call_count == 1


class TestThePickerOffersGitHub:
    def test_github_appears_in_the_system_picker_once_submit_is_wired(self, monkeypatch):
        """Offered to the requester, and offered from OUTSIDE ``SYSTEM_OPTIONS``.

        The second half is the security-bearing one: ``SYSTEM_OPTIONS`` is the
        list whose values the general submit path carries into
        ``build_provisional``, so github must reach the picker without joining
        it.

        ``create_request`` is bound here because ``_github_enabled`` requires a
        wired submit seam -- see the dark-by-default test below, which is the
        live production state today.
        """
        from src.handlers import commands

        monkeypatch.setenv("GITHUB_CATALOG_TABLE", "gh-catalog")
        monkeypatch.setenv("FLAG_GITHUB_JIT_ACCEPT_REQUESTS", "true")
        monkeypatch.setattr("src.handlers.github_jit.SUBMIT_SEAM_BOUND", True)
        with patch("src.handlers.commands.configured_permission_names", return_value={"ReadOnly"}):
            view = commands.build_request_access_modal()

        offered = [option["value"] for option in view["blocks"][0]["element"]["options"]]
        assert "github" in offered
        assert "github" not in [option["value"] for option in commands.system_options()], (
            "github must NOT be a member of the list the general path iterates"
        )

    def test_github_stays_dark_if_the_submit_seam_is_ever_unbound(self, monkeypatch):
        """The gate is a real condition, not decoration.

        The seam IS bound today -- the trusted boundary creates the snapshot --
        so this drives the gate with the constant forced False. Offering a
        picker whose submit cannot complete is the dead-end
        ``build_request_access_modal`` refuses for every other provider.
        """
        from src.handlers import commands

        monkeypatch.setenv("GITHUB_CATALOG_TABLE", "gh-catalog")
        monkeypatch.setattr("src.handlers.github_jit.SUBMIT_SEAM_BOUND", False)
        with patch("src.handlers.commands.configured_permission_names", return_value={"ReadOnly"}):
            view = commands.build_request_access_modal()

        offered = [option["value"] for option in view["blocks"][0]["element"]["options"]]
        assert "github" not in offered

    def test_github_is_not_offered_when_the_catalog_is_unconfigured(self, monkeypatch):
        """The control for the presence test: without it, an option hardcoded
        unconditionally would pass."""
        from src.handlers import commands

        monkeypatch.delenv("GITHUB_CATALOG_TABLE", raising=False)
        with patch("src.handlers.commands.configured_permission_names", return_value={"ReadOnly"}):
            view = commands.build_request_access_modal()

        offered = [option["value"] for option in view["blocks"][0]["element"]["options"]]
        assert "github" not in offered

    def test_the_github_details_modal_labels_the_target_repository_not_account(self):
        ack = MagicMock()
        body = {
            "view": {
                "id": "V1",
                "state": {"values": {"system_block": {"system_select": {"selected_option": {"value": "github"}}}}},
            },
            "user": {"id": SLACK_USER},
        }
        deps = _Deps()

        modals.handle_system_select_submission(ack, body, client=MagicMock(), _deps=deps)

        blocks = ack.call_args.kwargs["view"]["blocks"]
        block_ids = {block.get("block_id") for block in blocks}
        assert "repository_block" in block_ids
        assert "account_block" not in block_ids, "GitHub's target is a repository, not an account"
        repository = next(block for block in blocks if block.get("block_id") == "repository_block")
        assert repository["label"]["text"] == "Repository"

    def test_the_github_modal_offers_all_five_roles(self):
        from src.github_jit.models import ROLE_ORDER

        ack = MagicMock()
        body = {
            "view": {
                "id": "V1",
                "state": {"values": {"system_block": {"system_select": {"selected_option": {"value": "github"}}}}},
            },
            "user": {"id": SLACK_USER},
        }

        modals.handle_system_select_submission(ack, body, client=MagicMock(), _deps=_Deps())

        blocks = ack.call_args.kwargs["view"]["blocks"]
        role_block = next(block for block in blocks if block.get("block_id") == "role_block")
        offered = [option["value"] for option in role_block["element"]["options"]]
        assert offered == list(ROLE_ORDER), "all five built-in GitHub repository roles, in ladder order"

    def test_the_github_modal_keeps_the_shipped_duration_options(self):
        """DEFAULT/MAX PARITY. The picker must offer the same ladder the AWS
        modal offers, including "Role default" as the initial option -- a
        second, divergent ladder would make the two providers disagree about
        what a requester may ask for, and the authority's own ceiling is what
        actually validates."""
        ack = MagicMock()
        body = {
            "view": {
                "id": "V1",
                "state": {"values": {"system_block": {"system_select": {"selected_option": {"value": "github"}}}}},
            },
            "user": {"id": SLACK_USER},
        }

        modals.handle_system_select_submission(ack, body, client=MagicMock(), _deps=_Deps())

        blocks = ack.call_args.kwargs["view"]["blocks"]
        duration = next(block for block in blocks if block.get("block_id") == "duration_block")
        assert duration["optional"] is True
        assert duration["element"]["options"] == modals._DURATION_OPTIONS
        assert duration["element"]["initial_option"] == modals._DURATION_OPTIONS[0]

    def test_the_github_modal_requires_a_justification(self):
        ack = MagicMock()
        body = {
            "view": {
                "id": "V1",
                "state": {"values": {"system_block": {"system_select": {"selected_option": {"value": "github"}}}}},
            },
            "user": {"id": SLACK_USER},
        }

        modals.handle_system_select_submission(ack, body, client=MagicMock(), _deps=_Deps())

        blocks = ack.call_args.kwargs["view"]["blocks"]
        justification = next(block for block in blocks if block.get("block_id") == "justification_block")
        assert justification.get("optional") is not True


class TestTheVerifiedSelfPrincipalIsNotEditable:
    """Property 1. This repo has shipped the alice/malice substitution bug
    before; a principal the requester can type into is exactly how it returns.
    """

    def test_the_principal_is_rendered_as_static_text(self):
        ack = MagicMock()
        body = {
            "view": {
                "id": "V1",
                "state": {"values": {"system_block": {"system_select": {"selected_option": {"value": "github"}}}}},
            },
            "user": {"id": SLACK_USER},
        }

        modals.handle_system_select_submission(ack, body, client=MagicMock(), _deps=_Deps())

        blocks = ack.call_args.kwargs["view"]["blocks"]
        rendered = json.dumps(blocks)
        assert GITHUB_LOGIN in rendered, "the resolved identity must be SHOWN"
        for block in blocks:
            if block.get("type") != "input":
                continue
            element = block.get("element", {})
            assert element.get("type") != "plain_text_input" or block.get("block_id") == "justification_block", (
                "the only free-text input on this modal is the justification"
            )
            assert "principal" not in str(block.get("block_id", "")), "the principal must never be an input block"

    def test_the_submitted_principal_comes_from_resolution_not_from_the_payload(self):
        """A hand-crafted submission naming another GitHub login must not
        change who the request is FOR. The handler re-resolves and passes the
        resolved identity; the payload's claim is never read."""
        deps = _Deps()
        body = _github_view_body()
        body["view"]["state"]["values"]["principal_block"] = {"principal_input": {"value": "malice"}}
        body["view"]["private_metadata"] = json.dumps(
            {"cloud_provider": "github", "organization_id": ORG_ID, "github_login": "malice"}
        )

        modals.handle_details_submission(MagicMock(), body, _deps=deps)

        # WHICH USER WAS ASKED ABOUT, not merely what came back. ``resolve_identity``
        # is a MagicMock returning a fixed identity regardless of argument, so
        # asserting on its RETURN cannot see a substituted subject: an
        # implementation reading ``metadata["on_behalf_of"]`` and resolving THAT
        # would return the same fixture and pass. The argument is the assertion.
        assert deps.resolve_identity.call_args.kwargs["slack_user_id"] == SLACK_USER, (
            "the subject resolved must be the SIGNED Slack user, never a value the payload supplied"
        )
        identity = deps.create_request.call_args.kwargs["identity"]
        assert identity.github_login == GITHUB_LOGIN
        assert identity.github_user_id == GITHUB_USER_ID
        assert deps.create_request.call_args.kwargs["verified_actor_id"] == SLACK_USER

    def test_no_payload_field_can_redirect_which_user_is_resolved(self):
        """The alice/malice class, asserted on the ARGUMENT at every door.

        A MagicMock that ignores its arguments cannot pin which argument it was
        called with -- so a mutant resolving ``metadata["on_behalf_of"]``
        instead of the signed user returns the same fixture and passes every
        assertion about the RESULT. This test asserts on ``call_args``.

        Both doors that resolve an identity are covered: a guard on one of two
        is the Task 20 shape. The re-request door is exercised too, but it no
        longer resolves an identity at all -- the general Lambda refuses a
        GitHub re-request click unconditionally, so its assertion below is
        that resolution never happens, not that it happens correctly.
        """
        planted = json.dumps(
            {
                "cloud_provider": "github",
                "organization_id": ORG_ID,
                "on_behalf_of": "U_MALICE",
                "github_login": "malice",
                "slack_user_id": "U_MALICE",
            }
        )
        body = _github_view_body(metadata=planted)
        body["view"]["state"]["values"]["principal_block"] = {"principal_input": {"value": "U_MALICE"}}

        for label, drive in (
            ("submit", lambda d: modals.handle_details_submission(MagicMock(), body, _deps=d)),
            ("submit_lazy", lambda d: modals.handle_details_submission_lazy(body, MagicMock(), _deps=d)),
        ):
            deps = _Deps()
            drive(deps)
            assert deps.resolve_identity.call_args.kwargs["slack_user_id"] == SLACK_USER, label

        # The re-request door no longer resolves an identity at all: the
        # general Lambda refuses a `gh_` click outright, before any seam on
        # `_Deps` is touched. There is no argument to assert on the resolved
        # subject because no resolution happens -- the strongest form of
        # "this door cannot be tricked into resolving the wrong user" is that
        # it resolves nobody.
        from src.handlers import re_request as re_request_module

        deps = _Deps()
        re_request_module.handle_re_request_lazy(
            {
                "user": {"id": SLACK_USER},
                "actions": [{"value": "gh_prior", "action_ts": "1.1", "on_behalf_of": "U_MALICE"}],
            },
            MagicMock(),
            _deps=deps,
        )
        assert deps.resolve_identity.call_count == 0, "re_request"

    def test_an_unresolvable_identity_blocks_the_request(self):
        """Design section 5: "Missing, duplicate, stale, inactive, or
        conflicting mapping blocks grants with an actionable
        identity-resolution error." No manual self-service override."""
        deps = _Deps(resolve_identity=MagicMock(side_effect=handler.IdentityUnresolved("identity_not_linked")))
        ack = MagicMock()

        modals.handle_details_submission(ack, _github_view_body(), _deps=deps)

        assert deps.create_request.call_count == 0
        errors = ack.call_args.kwargs.get("errors") or {}
        assert errors, "the requester must be told, in the modal, why this is blocked"
        assert "identity" in " ".join(errors.values()).lower()


class TestTrustedRenderingBindsToImmutableSnapshots:
    """Property 2. A control must carry the snapshot it was rendered from and
    must not re-derive state at click time."""

    def test_a_missing_catalog_row_shows_an_unknown_name_not_a_crash(self):
        """The point-read seam returns ``None`` for a repository absent from
        the current generation (never published, or since removed) -- a
        different case from the read itself raising, and both must degrade
        the same way: no display name, confirm DM still sent."""
        deps = _Deps(read_repository_name=MagicMock(return_value=None))

        modals.handle_details_submission(MagicMock(), _github_view_body(), _deps=deps)

        assert deps.post_confirmation.call_count == 1
        context = deps.post_confirmation.call_args.kwargs["context"]
        assert context.repository_name is None

    def test_the_handler_never_posts_the_confirmation_itself(self):
        """The bot token lives behind the gateway. A handler that composed and
        posted its own confirm button would be exactly the impersonation
        ``slack_gateway`` rule 2 refuses -- and the refusal is a runtime
        denial, so the handler must not try."""
        client = MagicMock()
        deps = _Deps()

        # The lazy half is where a handler would have a client to misuse at
        # all; the pre-ack half takes none, which is itself the point.
        modals.handle_details_submission_lazy(_github_view_body(), client, _deps=deps)

        for call in client.chat_postMessage.call_args_list:
            assert "github_jit_" not in json.dumps(call.kwargs)


class TestTheApprovalChannelReadDistinguishesUnconfiguredFromInvalid:
    """Task 4 fix round 1, item 5. ``display_context`` alone can only ever
    see ``None`` back from ``deps.read_approval_channel`` -- it has no way to
    tell "nothing configured" (ordinary, silent) apart from "something
    configured that failed validation" (worth a WARNING, because a human
    typo'd a config value that this system will now silently drop). Only
    ``_validated_approval_channel``, which still holds the raw value, can
    make that distinction, so it is tested directly rather than through the
    handler."""

    def test_a_valid_channel_passes_through_with_no_warning(self, caplog):
        result = handler._validated_approval_channel(lambda: "C0APPROVALS1")

        assert result == "C0APPROVALS1"
        assert "invalid" not in caplog.text

    def test_nothing_configured_is_silent(self, caplog):
        result = handler._validated_approval_channel(lambda: None)

        assert result is None
        assert caplog.text == ""

    def test_a_present_but_invalid_value_logs_a_warning(self, caplog):
        with caplog.at_level("WARNING"):
            result = handler._validated_approval_channel(lambda: "not-a-channel-id")

        assert result is None
        assert "github_jit.display_context.approval_channel_invalid" in caplog.text

    def test_a_raising_read_degrades_through_display_context_with_no_channel_mention(self, caplog):
        """The other half of the distinction: the READ ITSELF failing (a
        DynamoDB error, say) is a different failure mode from an invalid
        value, handled by ``display_context``'s own try/except -- exercised
        end to end here because that catch lives one level up from
        ``_validated_approval_channel``. Also asserts the WARNING fires: a
        degrade that swallows the exception silently would be
        indistinguishable, in production logs, from an operator who never
        configured a channel at all."""
        deps = _Deps(read_approval_channel=MagicMock(side_effect=RuntimeError("config table down")))

        with caplog.at_level("WARNING"):
            modals.handle_details_submission(MagicMock(), _github_view_body(), _deps=deps)

        assert deps.post_confirmation.call_count == 1
        context = deps.post_confirmation.call_args.kwargs["context"]
        assert context.approval_channel is None
        assert "github_jit.display_context.approval_channel_read_failed" in caplog.text


class TestGitHubReRequestIsRefusedOnTheGeneralLambda:
    """Formerly ``TestReRequestNeverReplaysExpiredAuthority`` (property 3).

    That class exercised a capability -- ``github_jit.re_request`` replaying
    identity/policy checks from scratch -- that production never had: the
    function it drove was reachable only through a hand-built ``_Deps`` with
    every authority seam bound, while ``default_deps()`` (what main actually
    calls) left ``read_prior``/``create_request``/``post_confirmation`` all
    ``None`` and crashed. ``github_jit.re_request`` is deleted; the general
    Lambda now refuses a ``gh_`` re-request click unconditionally, before any
    seam on ``_Deps`` is touched. These four tests replace the four above
    one-for-one, each asserting the same "no authority write happens" property
    the old ones asserted, but against the refusal rather than against a
    capability that could never run.
    """

    def test_a_github_re_request_click_never_calls_any_deps_seam(self):
        from src.handlers import re_request

        deps = _Deps()
        body = {
            "user": {"id": SLACK_USER},
            "actions": [{"value": "gh_prior", "action_ts": "1725800000.000100"}],
        }

        with patch("src.core.requests.begin_submission") as begin:
            re_request.handle_re_request_lazy(body, MagicMock(), _deps=deps)

        assert begin.call_count == 0, "a github re-request must not create a general row either"
        assert deps.create_request.call_count == 0, "the refusal must not create an authority snapshot"
        assert deps.read_prior.call_count == 0
        assert deps.post_confirmation.call_count == 0

    def test_the_refusal_is_a_plain_dm_not_a_rendered_confirmation(self):
        """Where the old test asserted the confirm DM's RenderContext came
        from the new record's own evaluation, the refusal has no record and
        no RenderContext at all -- just the fixed refusal text."""
        from src.handlers import re_request

        deps = _Deps(read_approval_channel=MagicMock(return_value="C0APPROVALS1"))
        client = MagicMock()
        body = {
            "user": {"id": SLACK_USER},
            "actions": [{"value": "gh_prior", "action_ts": "1725800000.000100"}],
        }

        re_request.handle_re_request_lazy(body, client, _deps=deps)

        assert deps.post_confirmation.call_count == 0
        client.chat_postMessage.assert_called_once_with(channel=SLACK_USER, text=re_request.GITHUB_RE_REQUEST_REFUSAL)

    def test_an_expired_authoritys_id_still_gets_refused_not_replayed(self):
        """The old test proved an expired authority confers nothing because
        it is re-evaluated from scratch. The refusal makes the same property
        true a stronger way: an expired intent id is refused identically to
        any other ``gh_`` value, with no read of the prior record at all."""
        from src.handlers import re_request

        expired = _intent()
        deps = _Deps(
            read_prior=MagicMock(
                return_value=MagicMock(
                    intent=expired,
                    state=OperationLifecycleState.EXPIRED,
                    expires_at=datetime.now(UTC) - timedelta(hours=2),
                )
            )
        )
        body = {
            "user": {"id": SLACK_USER},
            "actions": [{"value": expired.intent_id, "action_ts": "1725800000.000100"}],
        }

        re_request.handle_re_request_lazy(body, MagicMock(), _deps=deps)

        assert deps.create_request.call_count == 0
        assert deps.read_prior.call_count == 0, "the refusal never reads the prior authority record"
        assert deps.load_inputs.call_count == 0
        assert deps.resolve_identity.call_count == 0

    def test_a_re_request_by_someone_else_is_refused_the_same_way(self):
        from src.handlers import re_request

        deps = _Deps()
        client = MagicMock()
        body = {
            "user": {"id": "U_SOMEONE_ELSE"},
            "actions": [{"value": "gh_prior", "action_ts": "1725800000.000100"}],
        }

        re_request.handle_re_request_lazy(body, client, _deps=deps)

        assert deps.create_request.call_count == 0
        client.chat_postMessage.assert_called_once_with(
            channel="U_SOMEONE_ELSE", text=re_request.GITHUB_RE_REQUEST_REFUSAL
        )


class TestAdminDetailsExplainThePersistenceLimit:
    """Property 4. Spec section 7: these limits "must be explained in operator
    documentation and the Admin request/approval details, without representing
    role expiry as a full rollback"."""

    def test_the_approval_details_carry_the_limits_note(self):
        from src.security import slack_rendering

        _text, blocks = slack_rendering.render_github_approval(_intent(role="admin"), _EMPTY_CONTEXT)
        rendered = json.dumps(blocks).lower()

        assert "persistent" in rendered
        assert "not every possible source of effective access" in rendered

    def test_the_note_does_not_claim_expiry_is_a_rollback(self):
        from src.security import slack_rendering

        _text, blocks = slack_rendering.render_github_approval(_intent(role="admin"), _EMPTY_CONTEXT)
        rendered = json.dumps(blocks).lower()
        for forbidden in ("fully reverted", "full rollback", "undoes everything"):
            assert forbidden not in rendered


class TestTheThreeStatesAreSurfacedDistinctly:
    """Property 5. already-has-access, baseline-unresolved and
    revocation-pending are THREE states with three messages. One generic error
    would make them indistinguishable to the requester, and
    ``baseline-unresolved`` is the UNKNOWN arm of the tri-state -- rendering it
    as "no access" is the exact collapse ``DirectBaseline`` exists to prevent.
    """

    def _message(self, deps) -> str:
        ack = MagicMock()
        modals.handle_details_submission(ack, _github_view_body(), _deps=deps)
        errors = ack.call_args.kwargs.get("errors") or {}
        return " ".join(errors.values())

    def test_already_has_access_is_its_own_message(self):
        """Spec section 6: "If effective access already satisfies the request,
        report ``already_has_access`` without creating an artificial temporary
        grant"."""
        live = MagicMock(role="maintain", revoked=False, expires_at=datetime.now(UTC) + timedelta(hours=1))
        view = MagicMock(baseline=_absent(), grants=(live,), state=None)
        deps = _Deps(read_entitlement=MagicMock(return_value=view))

        message = self._message(deps)

        assert "already" in message.lower()
        assert deps.create_request.call_count == 0, "no artificial temporary grant"

    def test_baseline_unresolved_is_its_own_message_and_never_says_no_access(self):
        baseline = _unknown()
        deps = _Deps(read_entitlement=MagicMock(return_value=MagicMock(baseline=baseline, grants=(), state=None)))

        message = self._message(deps)

        assert "could not" in message.lower() or "unresolved" in message.lower()
        assert "no access" not in message.lower(), (
            "UNKNOWN is not a known absence -- rendering it as 'no access' is the collapse "
            "DirectBaseline was built to prevent"
        )
        assert deps.create_request.call_count == 0

    def test_revocation_pending_is_its_own_message(self):
        baseline = _absent()
        deps = _Deps(
            read_entitlement=MagicMock(
                return_value=MagicMock(baseline=baseline, grants=(), state=OperationLifecycleState.REVOCATION_PENDING)
            )
        )

        message = self._message(deps)

        assert "revocation" in message.lower() or "being removed" in message.lower()
        assert deps.create_request.call_count == 0

    def test_the_three_messages_are_pairwise_DISTINCT(self):
        """The property is not "each has a message" -- it is that a requester
        can TELL THEM APART. Three calls to one generic string would satisfy
        every assertion above and none of this one."""
        present = _present("maintain")
        unknown = _unknown()
        absent = _absent()

        messages = [
            self._message(
                _Deps(read_entitlement=MagicMock(return_value=MagicMock(baseline=present, grants=(), state=None)))
            ),
            self._message(
                _Deps(read_entitlement=MagicMock(return_value=MagicMock(baseline=unknown, grants=(), state=None)))
            ),
            self._message(
                _Deps(
                    read_entitlement=MagicMock(
                        return_value=MagicMock(
                            baseline=absent, grants=(), state=OperationLifecycleState.REVOCATION_PENDING
                        )
                    )
                )
            ),
        ]

        assert len(set(messages)) == 3, f"three states must read differently; got {messages}"

    def test_an_absent_baseline_with_no_pending_work_proceeds(self):
        """The CONTROL. Without it, a handler that refused every submission
        would pass all three refusal tests above."""
        baseline = _absent()
        deps = _Deps(read_entitlement=MagicMock(return_value=MagicMock(baseline=baseline, grants=(), state=None)))

        modals.handle_details_submission(MagicMock(), _github_view_body(), _deps=deps)

        assert deps.create_request.call_count == 1


def _picker_body(value: str = "", *, org: str = ORG_ID, actor: str = SLACK_USER, view: str = "V01PICKER") -> dict:
    """A block_suggestion body carrying a boundary-MINTED blob for ``org``."""
    blob = mint_metadata(
        key=TEST_KEY,
        organization_id=org,
        shown_subject=SUBJECT,
        actor_id=actor,
        view_id=view,
        issued_at=int(datetime.now(UTC).timestamp()),
    )
    return {"value": value, "user": {"id": actor}, "view": {"id": view, "private_metadata": json.dumps(blob)}}


def _two_org_catalogs():
    """Distinct A and B catalogs, so an empty answer can only mean a refusal."""
    return {
        ORG_ID: _Snapshot([_Repo("A1", "acme-security/alpha")]),
        ORG_B: _Snapshot([_Repo("B1", "acme-playground/beta")]),
    }


def _two_org_deps(**overrides):
    catalogs = _two_org_catalogs()
    base = {
        "organizations": TWO_ORGS,
        "read_catalog": MagicMock(side_effect=lambda *, organization_id: catalogs[organization_id]),
    }
    return _Deps(**{**base, **overrides})


class TestTheMacBoundPicker:
    def test_the_picker_serves_only_the_macd_orgs_catalog(self):
        ack, deps = MagicMock(), _two_org_deps()

        handler.handle_repository_options(ack, _picker_body(org=ORG_B), _deps=deps, allow_non_primary=True)

        assert [o["value"] for o in ack.call_args.kwargs["options"]] == ["B1"]
        deps.read_catalog.assert_called_once_with(organization_id=ORG_B)

    def test_the_primary_org_control_is_served_with_the_default_arguments(self):
        ack, deps = MagicMock(), _two_org_deps()

        handler.handle_repository_options(ack, _picker_body(org=ORG_ID), _deps=deps)

        assert [o["value"] for o in ack.call_args.kwargs["options"]] == ["A1"]

    def test_a_mac_for_org_a_never_serves_org_bs_repositories(self):
        """The attacker edits organization_id to B but keeps A's MAC."""
        ack, deps = MagicMock(), _two_org_deps()
        body = _picker_body(org=ORG_ID)
        blob = json.loads(body["view"]["private_metadata"])
        blob["organization_id"] = ORG_B
        body["view"]["private_metadata"] = json.dumps(blob)

        handler.handle_repository_options(ack, body, _deps=deps, allow_non_primary=True)

        assert ack.call_args.kwargs["options"] == []
        deps.read_catalog.assert_not_called()

    @pytest.mark.parametrize("breakage", ["no_mac", "bad_mac", "not_json", "no_metadata", "other_actor", "other_view"])
    def test_a_missing_or_bad_mac_returns_an_empty_list(self, breakage):
        ack, deps = MagicMock(), _two_org_deps()
        body = _picker_body(org=ORG_ID)
        blob = json.loads(body["view"]["private_metadata"])
        if breakage == "no_mac":
            del blob["mac"]
        elif breakage == "bad_mac":
            blob["mac"] = "0" * 64
        if breakage == "not_json":
            body["view"]["private_metadata"] = "{not json"
        elif breakage == "no_metadata":
            del body["view"]["private_metadata"]
        else:
            body["view"]["private_metadata"] = json.dumps(blob)
        if breakage == "other_actor":
            body["user"] = {"id": "U_SOMEONE_ELSE"}
        if breakage == "other_view":
            body["view"]["id"] = "V_ANOTHER"

        handler.handle_repository_options(ack, body, _deps=deps, allow_non_primary=True)

        assert ack.call_args.kwargs["options"] == []
        deps.read_catalog.assert_not_called()

    def test_an_organization_supplied_beside_the_blob_is_never_read(self):
        """Only the MAC-verified blob names the organization. A stray organization_id on the
        view, the body or the blob's siblings must not move the catalog read."""
        ack, deps = MagicMock(), _two_org_deps()
        body = _picker_body(org=ORG_ID)
        body["view"]["organization_id"] = ORG_B
        body["organization_id"] = ORG_B

        handler.handle_repository_options(ack, body, _deps=deps, allow_non_primary=True)

        assert [o["value"] for o in ack.call_args.kwargs["options"]] == ["A1"]
        deps.read_catalog.assert_called_once_with(organization_id=ORG_ID)

    def test_an_unbound_verifier_returns_an_empty_list(self):
        ack, deps = MagicMock(), _two_org_deps(verify_modal_metadata=None)

        handler.handle_repository_options(ack, _picker_body(), _deps=deps)

        assert ack.call_args.kwargs["options"] == []
        deps.read_catalog.assert_not_called()

    def test_an_org_outside_the_list_returns_an_empty_list(self):
        """A genuine MAC over an org the deployment no longer lists."""
        ack, deps = MagicMock(), _two_org_deps(organizations=ONE_ORG)

        handler.handle_repository_options(ack, _picker_body(org=ORG_B), _deps=deps, allow_non_primary=True)

        assert ack.call_args.kwargs["options"] == []
        deps.read_catalog.assert_not_called()

    def test_a_non_primary_mac_with_the_flag_off_returns_an_empty_list(self):
        ack, deps = MagicMock(), _two_org_deps()

        handler.handle_repository_options(ack, _picker_body(org=ORG_B), _deps=deps, allow_non_primary=False)
        handler.handle_repository_options(ack, _picker_body(org=ORG_B), _deps=deps)

        assert [c.kwargs["options"] for c in ack.call_args_list] == [[], []]
        deps.read_catalog.assert_not_called()

    def test_the_handler_module_never_reads_a_flag(self):
        """Every multi_org_picker read lives in the boundary (the reader-set pin)."""
        import ast
        import inspect

        names = {n.id for n in ast.walk(ast.parse(inspect.getsource(handler))) if isinstance(n, ast.Name)}
        attrs = {n.attr for n in ast.walk(ast.parse(inspect.getsource(handler))) if isinstance(n, ast.Attribute)}
        assert "is_enabled" not in names | attrs


class TestTheOrgStepAndOrgBoundDetails:
    def test_the_org_view_lists_the_logins_with_the_ids_as_values(self):
        view = handler.build_org_select_view(TWO_ORGS)

        assert view["type"] == "modal"
        assert view["callback_id"] == "github_org_select_modal"
        assert view["title"] == {"type": "plain_text", "text": "GitHub Access Request"}
        assert view["submit"] == {"type": "plain_text", "text": "Next"}
        assert view["close"] == {"type": "plain_text", "text": "Cancel"}
        (block,) = view["blocks"]
        assert block["type"] == "input"
        assert block["block_id"] == "github_org_block"
        element = block["element"]
        assert element["type"] == "static_select" and element["action_id"] == "github_org_select"
        assert "initial_option" not in element
        assert element["options"] == [
            {"text": {"type": "plain_text", "text": "acme-security"}, "value": ORG_ID},
            {"text": {"type": "plain_text", "text": "acme-playground"}, "value": ORG_B},
        ]

    def test_the_constants_are_the_contract(self):
        assert handler.GITHUB_ORG_SELECT_CALLBACK_ID == "github_org_select_modal"
        assert handler.GITHUB_ORG_BLOCK_ID == "github_org_block"
        assert handler.GITHUB_ORG_ACTION_ID == "github_org_select"

    def test_choosing_an_org_resolves_identity_in_that_org_and_macs_that_org(self):
        ack, deps = MagicMock(), _two_org_deps()
        body = {"user": {"id": SLACK_USER}, "view": {"id": "V1"}}

        modals._ack_github_details_modal(ack, body, _deps=deps, organization_id=ORG_B)

        assert deps.resolve_identity.call_args.kwargs == {"slack_user_id": SLACK_USER, "organization_id": ORG_B}
        assert deps.mint_modal_metadata.calls[0]["organization_id"] == ORG_B

    def test_no_organization_means_the_primary_org(self):
        ack, deps = MagicMock(), _two_org_deps()
        body = {"user": {"id": SLACK_USER}, "view": {"id": "V1"}}

        modals._ack_github_details_modal(ack, body, _deps=deps)

        assert deps.resolve_identity.call_args.kwargs == {"slack_user_id": SLACK_USER, "organization_id": ORG_ID}
        assert deps.mint_modal_metadata.calls[0]["organization_id"] == ORG_ID

    def test_the_submit_halves_resolve_identity_in_the_primary_org(self):
        deps = _Deps()
        body = _github_view_body(metadata=_minted_github_metadata())

        handler.submit(MagicMock(), body, _deps=deps)

        assert deps.resolve_identity.call_args.kwargs["organization_id"] == ORG_ID


class TestTheBoundaryCatalogMembership:
    def _fields(self, org=ORG_ID):
        return {
            "slack_user_id": SLACK_USER,
            "organization_id": org,
            "repository_id": REPO_ID,
            "role": "write",
            "justification": "investigating incident 4821",
            "requested_duration_hours": None,
        }

    def test_a_repository_outside_the_org_is_refused_before_identity_and_authority(self):
        deps = _Deps(repository_in_catalog=MagicMock(return_value=False))

        with pytest.raises(handler.RepositoryNotInOrganization):
            handler.create_from_boundary(
                fields=self._fields(), verified_actor_id=SLACK_USER, deps=deps, shown_subject=SUBJECT, now=deps.now
            )

        deps.repository_in_catalog.assert_called_once_with(organization_id=ORG_ID, repository_id=REPO_ID)
        deps.resolve_identity.assert_not_called()
        deps.create_request.assert_not_called()

    def test_an_unbound_seam_refuses_rather_than_skips(self):
        deps = _Deps(repository_in_catalog=None)

        with pytest.raises(handler.RepositoryNotInOrganization):
            handler.create_from_boundary(
                fields=self._fields(), verified_actor_id=SLACK_USER, deps=deps, shown_subject=SUBJECT, now=deps.now
            )

        deps.create_request.assert_not_called()

    def test_a_member_repository_proceeds_and_identity_is_resolved_in_the_orgs_snapshot(self):
        deps = _Deps()

        handler.create_from_boundary(
            fields=self._fields(), verified_actor_id=SLACK_USER, deps=deps, shown_subject=SUBJECT, now=deps.now
        )

        assert deps.resolve_identity.call_args.kwargs == {"slack_user_id": SLACK_USER, "organization_id": ORG_ID}
        assert deps.create_request.call_count == 1


class TestTheDisplayContextOrgLogin:
    def test_two_configured_orgs_fill_the_login(self):
        deps = _Deps(organizations=TWO_ORGS)
        record = _Record(_intent())

        assert handler.display_context(record, deps).organization_login == "acme-security"

    def test_one_configured_org_keeps_todays_id_only_line(self):
        assert handler.display_context(_Record(_intent()), _Deps()).organization_login is None

    def test_an_intent_org_missing_from_the_list_has_no_login(self):
        record = _Record(dataclasses.replace(_intent(), organization_id="999"))

        assert handler.display_context(record, _Deps(organizations=TWO_ORGS)).organization_login is None


class TestRepositorySearchAndPagination:
    def test_the_repository_options_come_from_the_published_catalog(self):
        ack = MagicMock()
        deps = _Deps(read_catalog=MagicMock(return_value=_Snapshot([_Repo(), _Repo("2", "acme-security/api")])))
        body = _picker_body("")

        handler.handle_repository_options(ack, body, _deps=deps)

        options = ack.call_args.kwargs["options"]
        assert [option["value"] for option in options] == [REPO_ID, "2"]

    def test_the_search_term_filters_the_options(self):
        ack = MagicMock()
        deps = _Deps(read_catalog=MagicMock(return_value=_Snapshot([_Repo(), _Repo("2", "acme-security/api-gateway")])))
        body = _picker_body("gateway")

        handler.handle_repository_options(ack, body, _deps=deps)

        assert [option["value"] for option in ack.call_args.kwargs["options"]] == ["2"]

    def test_unwritable_repositories_are_not_offered(self):
        """A collaborator permission cannot be applied to an archived or
        unwritable repository, so offering one produces a grant that fails at
        the provider."""
        ack = MagicMock()
        deps = _Deps(
            read_catalog=MagicMock(
                return_value=_Snapshot([_Repo(), _Repo("2", "acme-security/old", writable=False, archived=True)])
            )
        )
        body = _picker_body("")

        handler.handle_repository_options(ack, body, _deps=deps)

        assert [option["value"] for option in ack.call_args.kwargs["options"]] == [REPO_ID]

    def test_the_option_list_is_paginated_to_the_slack_limit(self):
        ack = MagicMock()
        repos = [_Repo(str(index), f"acme-security/repo-{index}") for index in range(150)]
        deps = _Deps(read_catalog=MagicMock(return_value=_Snapshot(repos)))
        body = _picker_body("")

        handler.handle_repository_options(ack, body, _deps=deps)

        assert len(ack.call_args.kwargs["options"]) == 100, "Slack rejects more than 100 options"

    def test_an_unpublished_catalog_acks_empty_rather_than_raising(self):
        """Slack shows "no results"; a raise would leave the picker spinning."""
        ack = MagicMock()
        deps = _Deps(read_catalog=MagicMock(side_effect=LookupError("no catalog snapshot has been published")))
        body = _picker_body("")

        handler.handle_repository_options(ack, body, _deps=deps)

        assert ack.call_args.kwargs["options"] == []


class TestPendingAndExpiredStatusText:
    def test_a_pending_verification_never_reads_as_granted(self):
        from src.github_jit.projection import ACTIVE_PUBLIC_STATUSES, projection_from_operation

        projection = projection_from_operation(
            entitlement_key="k",
            state=OperationLifecycleState.GRANT_PENDING,
            outcome=ProviderOutcome.UNKNOWN,
            manual_review=False,
            repository_id=REPO_ID,
            role="write",
            expires_at=None,
        )

        assert projection.status not in ACTIVE_PUBLIC_STATUSES
        assert projection.verified is False
        assert handler.status_text(projection).lower() != "granted"

    def test_an_expired_grant_reads_as_expired(self):
        from src.github_jit.projection import projection_from_operation

        projection = projection_from_operation(
            entitlement_key="k",
            state=OperationLifecycleState.EXPIRED,
            outcome=ProviderOutcome.OBSERVED_SUCCESS,
            manual_review=False,
            repository_id=REPO_ID,
            role="write",
            expires_at=datetime.now(UTC) - timedelta(hours=1),
        )

        assert "expired" in handler.status_text(projection).lower()

    def test_a_manual_review_grant_says_so(self):
        from src.github_jit.projection import projection_from_operation

        projection = projection_from_operation(
            entitlement_key="k",
            state=OperationLifecycleState.REVOCATION_PENDING,
            outcome=ProviderOutcome.UNKNOWN,
            manual_review=True,
            repository_id=REPO_ID,
            role="write",
            expires_at=None,
        )

        assert "review" in handler.status_text(projection).lower()


class TestAcknowledgementAndLazyBehaviour:
    """Bolt must ack fast and do the slow work lazily. A test that calls the
    handler function directly may never exercise the split production uses, so
    these assert on the REGISTRATION as well as on the functions."""

    def test_the_repository_options_listener_is_registered(self):
        """Registration, not just the function's existence. A handler nothing
        routes to is one production never runs -- and every other test in this
        file calls it directly, so none of them would notice.

        Asserted by driving the REAL ``_get_app`` against a recording double
        for Bolt's decorator surface: the alternative, matching a string in
        ``src/app.py``, is the source-text-test vacuity this build has been
        hit by three times."""
        import src.app as app_module

        registered = []

        class _Recorder:
            def __getattr__(self, name):
                def decorator(*args, **kwargs):
                    if name == "options" and args:
                        registered.append(args[0])

                    def bind(*fa, **fk):
                        return fa[0] if fa else None

                    return bind

                return decorator

        with patch.object(app_module, "App", lambda **kwargs: _Recorder()):
            app_module._app = None
            try:
                app_module._get_app()
            except Exception:  # noqa: BLE001,S110 -- the double stops short of a usable App on purpose
                pass
            finally:
                app_module._app = None

        assert "repository_select" in registered, (
            f"the repository_select options listener must be registered; got {registered}"
        )

    def test_the_github_submit_acks_before_the_authority_call(self):
        """The ack must not wait on identity resolution, a catalog read and an
        authority write. Ordering is asserted against a shared call log, not
        by mock call counts, because counts cannot express "which came
        first"."""
        order = []
        ack = MagicMock(side_effect=lambda *a, **k: order.append("ack"))
        deps = _Deps(
            create_request=MagicMock(
                side_effect=lambda **kw: (order.append("authority"), _Record(_intent(role=kw["role"])))[1]
            )
        )

        modals.handle_details_submission(ack, _github_view_body(), _deps=deps)
        modals.handle_details_submission_lazy(_github_view_body(), MagicMock(), _deps=deps)

        assert order[0] == "ack", f"the ack must come first; got {order}"
        assert "authority" in order

    def test_the_lazy_listener_does_the_authority_work(self):
        deps = _Deps()

        modals.handle_details_submission_lazy(_github_view_body(), MagicMock(), _deps=deps)

        assert deps.create_request.call_count == 1
        assert deps.post_confirmation.call_count == 1


class TestGuardsTimesEntryPoints:
    """The guards x entry-points matrix, asserted rather than described.

    Task 20's Critical was a guard applied to one door of two. Every door that
    can carry a provider selection is enumerated here, and each is asserted to
    route github away from the general path.
    """

    def test_every_provider_carrying_door_routes_github_away(self):
        doors = []

        deps = _Deps()
        with patch("src.core.requests.build_provisional") as build:
            modals.handle_details_submission(MagicMock(), _github_view_body(), _deps=deps)
            doors.append(("modals.handle_details_submission", build.call_count))

        deps = _Deps()
        with patch("src.core.requests.build_provisional") as build:
            modals.handle_details_submission_lazy(_github_view_body(), MagicMock(), _deps=deps)
            doors.append(("modals.handle_details_submission_lazy", build.call_count))

        from src.handlers import re_request

        deps = _Deps()
        with patch("src.core.requests.build_provisional") as build:
            re_request.handle_re_request_lazy(
                {"user": {"id": SLACK_USER}, "actions": [{"value": "gh_prior", "action_ts": "1.1"}]},
                MagicMock(),
                _deps=deps,
            )
            doors.append(("re_request.handle_re_request_lazy", build.call_count))

        assert [count for _name, count in doors] == [0, 0, 0], doors
        assert len(doors) == 3

        # The re-request door goes further than "routes github away": it
        # refuses outright and calls NOTHING on _Deps -- there is no
        # authority path here to route away FROM.
        for name in (
            "resolve_identity",
            "read_catalog",
            "load_inputs",
            "create_request",
            "post_confirmation",
            "read_entitlement",
            "read_prior",
        ):
            assert getattr(deps, name).call_count == 0, f"{name} must not be called by the refusal"


class TestTheGitHubStatusRender:
    """``slack_presenter.github_status_blocks``. A render that is not exercised
    is a render nothing proves, and the two statuses this feature adds are
    precisely the ones a generic fall-through would get wrong."""

    def _projection(self, state, outcome, *, manual_review=False, expires_at=None):
        from src.github_jit.projection import projection_from_operation

        return projection_from_operation(
            entitlement_key="k",
            state=state,
            outcome=outcome,
            manual_review=manual_review,
            repository_id=REPO_ID,
            role="write",
            expires_at=expires_at,
        )

    def test_a_confirmed_active_grant_states_that_access_is_live(self):
        from src.handlers import slack_presenter

        blocks = slack_presenter.github_status_blocks(
            self._projection(OperationLifecycleState.ACTIVE, ProviderOutcome.OBSERVED_SUCCESS)
        )

        assert "live and confirmed" in json.dumps(blocks)

    def test_a_grant_pending_render_never_states_that_access_is_live(self):
        from src.handlers import slack_presenter

        blocks = slack_presenter.github_status_blocks(
            self._projection(OperationLifecycleState.GRANT_PENDING, ProviderOutcome.UNKNOWN)
        )
        rendered = json.dumps(blocks)

        assert "live and confirmed" not in rendered
        assert "not yet confirmed" in rendered.lower()

    def test_a_revocation_pending_render_never_reads_as_removed(self):
        """Spec section 7: a 204 alone is insufficient proof of effective
        removal, so cleanup in flight must not read as cleanup done."""
        from src.handlers import slack_presenter

        rendered = json.dumps(
            slack_presenter.github_status_blocks(
                self._projection(OperationLifecycleState.REVOCATION_PENDING, ProviderOutcome.UNKNOWN)
            )
        ).lower()

        assert "being removed" in rendered
        assert "revoked" not in rendered

    def test_verified_alone_decides_the_live_claim_with_state_pinned(self):
        """ONE VARIABLE. ``state`` is pinned at ACTIVE across every outcome, so
        only the outcome half moves -- Task 21's lockstep defect, avoided."""
        from src.handlers import slack_presenter

        for outcome in ProviderOutcome:
            projection = self._projection(OperationLifecycleState.ACTIVE, outcome)
            rendered = json.dumps(slack_presenter.github_status_blocks(projection))
            claims_live = "live and confirmed" in rendered
            assert claims_live is (outcome is ProviderOutcome.OBSERVED_SUCCESS), (
                f"outcome {outcome} with state pinned ACTIVE: claims_live={claims_live}"
            )

    def test_state_alone_decides_the_live_claim_with_outcome_pinned(self):
        """The MIRROR sweep: outcome pinned at OBSERVED_SUCCESS across every
        state. Together with the sweep above, neither conjunct is explained by
        the other."""
        from src.handlers import slack_presenter

        for state in OperationLifecycleState:
            projection = self._projection(state, ProviderOutcome.OBSERVED_SUCCESS)
            rendered = json.dumps(slack_presenter.github_status_blocks(projection))
            claims_live = "live and confirmed" in rendered
            assert claims_live is (state is OperationLifecycleState.ACTIVE), (
                f"state {state} with outcome pinned OBSERVED_SUCCESS: claims_live={claims_live}"
            )

    def test_manual_review_is_flagged_on_top_of_the_state(self):
        """A FLAG ON a state, not a state of its own -- spec section 6 calls it
        "a flagged unresolved condition, never successful expiry", so the
        underlying state must still be visible."""
        from src.handlers import slack_presenter

        rendered = json.dumps(
            slack_presenter.github_status_blocks(
                self._projection(OperationLifecycleState.EXPIRED, ProviderOutcome.UNKNOWN, manual_review=True)
            )
        ).lower()

        assert "manual review" in rendered
        assert "expired" in rendered, "the flag must not replace the state it flags"

    def test_every_public_status_has_a_sentence(self):
        """Totality. ``status_text`` reads a no-default dict, so a status added
        by a later task must fail LOUDLY here rather than at the one request
        that happened to reach it."""
        from src.github_jit.projection import _PUBLIC_STATUS

        for state in OperationLifecycleState:
            projection = self._projection(state, ProviderOutcome.UNKNOWN)
            assert handler.status_text(projection)
        assert set(_PUBLIC_STATUS.values()) <= set(handler._STATUS_TEXT)


class TestTheApproveDoorsStillRefuseGitHub:
    """Task 21's guards, re-asserted from this task's vantage point.

    Not redundant: Task 22 adds the first path that CREATES a github request a
    human can click on, so "the general approve engine refuses a github row"
    stops being hypothetical. The guards are Task 21's; the reason they matter
    is Task 22's.
    """

    def test_the_slack_approve_engine_refuses_a_github_request(self):
        """The refusal must be the SPECIFIC one, and it must be the ONLY thing
        that happens. An earlier draft of this test asserted merely that the
        presenter was called at all -- which passed with the guard deleted,
        because the ordinary approval path calls the presenter too. Asserting
        that nothing went wrong proves nothing unless it also proves the
        refusal is what happened."""
        from src.core import approvals

        request = MagicMock(cloud_provider="github", request_id="gh_x", status="pending")
        presenter = MagicMock()
        with (
            patch("src.core.approvals.get_access_request", return_value=request),
            patch("src.core.approvals.claim_request_processing") as claim,
        ):
            approvals.approve(request_id="gh_x", approver_id="U_ADMIN", client=MagicMock(), presenter=presenter)

        assert presenter.notify_actor.call_count == 1
        message = presenter.notify_actor.call_args.args[1]
        assert "GitHub authority" in message
        assert claim.call_count == 0, "a refused approval must not claim the row for processing"

    def test_the_shared_predicate_is_what_every_door_asks(self):
        """One predicate, not a per-door spelling. ``core.github_requests`` owns
        it precisely so the call sites can be enumerated -- the Task 20 lesson."""
        from src.core import github_requests

        assert github_requests.is_github_provider("github")
        assert github_requests.is_github_provider(" GitHub ")
        assert not github_requests.is_github_provider("aws")
        assert not github_requests.is_github_provider(None)


class TestTheProductionWiringIsReal:
    """Every test above injects ``_Deps``, so the production bundle is typed but
    never run. These pin that its collaborators EXIST and that the keyword
    arguments this module passes match the real signatures.

    Three assumptions in the first draft of this module were wrong and were
    caught only by writing these: ``EntitlementStore.read_entitlement`` (no
    such method -- it is three separate reads), ``GitHubApiClient.for_sync``
    (a client needs a broker-issued token), and
    ``slack_client.lookup_user_email``. A signature mismatch here is a
    production AttributeError that no other test in this file can see.
    """

    def test_every_collaborator_default_deps_reaches_exists(self):
        from src.app_identity_boundary import _get_gateway  # noqa: F401
        from src.github_jit.authority import create_request  # noqa: F401
        from src.github_jit.authority_store import AuthorityStore  # noqa: F401
        from src.github_jit.catalog import CatalogStore, read_catalog_snapshot  # noqa: F401
        from src.github_jit.config import GitHubJitConfig  # noqa: F401
        from src.github_jit.entitlement_store import EntitlementStore
        from src.github_jit.identity import (  # noqa: F401
            read_identity_snapshot,
            resolve_identity_from_snapshot,
        )
        from src.github_jit.inputs import load_policy_inputs  # noqa: F401
        from src.security.slack_gateway import SlackGateway
        from src.security.store import EvidenceReplayStore  # noqa: F401

        from src.services.slack_client import get_slack_client  # noqa: F401
        from src.services.submission_delivery import _resolve_requester_email  # noqa: F401

        # The entitlement view is composed from THREE reads; there is no single
        # read_entitlement, and assuming one was a real defect in this module.
        for method in (
            "read_baseline_for_action",
            "read_operation_for_action",
            "read_active_grants_for_action",
        ):
            assert hasattr(EntitlementStore, method), method
        assert hasattr(SlackGateway, "post_github_confirmation")

    def test_the_general_lambda_bundle_can_never_write_authority_state(self, monkeypatch):
        """DESIGN SECTION 3, asserted on the PRODUCTION bundle.

        The general Slack Lambda runs as ``lambda_exec``, and
        ``github_jit.tf`` pins the authority table's writers to exactly
        ``{github_authority_exec, slack_boundary_authority}``. So
        ``default_deps()`` -- the bundle for THAT process -- must leave every
        authority seam unbound, whatever the feature's overall state. The
        submission is created by the boundary's own bundle instead.
        """
        for name in ("GITHUB_CATALOG_TABLE", "GITHUB_ENTITLEMENTS_TABLE"):
            monkeypatch.setenv(name, "x")
        monkeypatch.setenv("GITHUB_ORGANIZATIONS", "4242:acmesecurity")

        deps = handler.default_deps()

        assert deps.create_request is None, (
            "creating an authority snapshot from the public Slack Lambda would need a write "
            "grant on the authority table that lambda_exec must never hold"
        )
        assert deps.read_prior is None
        assert deps.post_confirmation is None
        # The reads it legitimately performs are still wired.
        assert deps.read_catalog is not None
        assert deps.read_entitlement is not None
        assert deps.resolve_identity is not None

    def test_the_boundary_bundle_binds_the_seams_the_general_one_refuses(self, monkeypatch):
        """The mirror, and the reason the feature is not blocked.

        Without this the test above is satisfied by a feature that simply does
        not exist. The boundary process holds
        ``aws_iam_role_policy.slack_boundary_authority``, so ITS bundle binds
        creation -- and ``SUBMIT_SEAM_BOUND`` reports that.
        """
        for name in (
            "GITHUB_CATALOG_TABLE",
            "GITHUB_ENTITLEMENTS_TABLE",
            "GITHUB_AUTHORITY_TABLE",
            "GITHUB_AUTHORITY_AUDIT_TABLE",
            "EVIDENCE_REPLAY_TABLE",
        ):
            monkeypatch.setenv(name, "x")
        monkeypatch.setenv("GITHUB_ORGANIZATIONS", "4242:acmesecurity")

        deps = handler.boundary_deps()

        assert deps.create_request is not None
        assert deps.post_confirmation is not None
        assert deps.read_prior is not None

    def test_the_picker_gate_is_false_in_the_general_lambdas_REAL_environment(self):
        """THE TEST THAT SHOULD HAVE CAUGHT THE INERT FLAG, AND DID NOT.

        The version this replaces did ``monkeypatch.setenv("GITHUB_CATALOG_
        TABLE", ...)`` and then asserted ``_github_enabled() is True``. **That
        setenv was the only reason it passed.** The process that really calls
        this function is the general Slack Lambda, and ``lambda.tf`` sets no
        ``GITHUB_*`` variable on it at all -- so the assertion described an
        environment production can never have. Mechanism: "a test whose
        environment is more permissive than production's", the same class that
        shipped this task inert once already.

        This version reconstructs ``main``'s environment FROM TERRAFORM -- the
        variable names that resource actually sets -- and asserts the honest
        answer.

        WHAT IT ASSERTS AFTER TASK 28, which is NOT what it asserted before.
        The gate is still False here, and that is now the CORRECT and
        permanent answer rather than a limitation: the modal-open path moved
        to the boundary, so nothing on ``main`` calls this gate any more. This
        test therefore pins that the move did not smuggle the variable back
        onto the public handler -- it no longer pins the flag, because the
        flag is about a different process. The joint property (gate satisfied
        exactly where the catalog is readable) lives in
        ``tests/terraform/test_github_jit.py``'s
        ``..._are_satisfied_BY_LOCATION``.
        """
        import os
        import re
        from pathlib import Path

        terraform = Path(__file__).parents[2] / "infrastructure" / "terraform" / "lambda.tf"
        block = terraform.read_text().split('resource "aws_lambda_function" "main"', 1)[1]
        block = block.split("\nresource ", 1)[0]
        names = {
            match.group(1)
            for line in block.splitlines()
            if not line.strip().startswith("#")
            for match in [re.match(r"\s*([A-Z][A-Z0-9_]*)\s*=", line)]
            if match
        }
        assert names, "the terraform-derived env reconstruction found nothing"
        assert not [name for name in names if name.startswith("GITHUB_")], (
            "aws_lambda_function.main must set no GITHUB_* variable -- if this fires, the "
            "public-handler invariant was breached rather than this test being stale"
        )

        from src.handlers import commands

        preserved = {name: os.environ.pop(name) for name in list(os.environ) if name.startswith("GITHUB_")}
        try:
            assert commands._github_enabled() is False, (
                "the GitHub option cannot render on the general Slack Lambda: it holds no "
                "GITHUB_CATALOG_TABLE and must not. Flipping SUBMIT_SEAM_BOUND does not "
                "change that -- the modal-open path has to move to the trusted boundary."
            )
        finally:
            os.environ.update(preserved)

    def test_the_gate_LIGHTS_in_the_boundarys_REAL_environment(self, monkeypatch):
        """The MIRROR, so the test above is not satisfied by a permanently
        dead gate -- and reconstructed FROM TERRAFORM for the same reason that
        one is.

        THE SHAPE THIS REPLACES USED ``monkeypatch.setenv``, which is the
        mechanism that hid this whole defect for 27 reviews: a setenv answers
        "would the gate light if the variable were present", which is a
        question about the test process, not about any process that exists.
        The honest question is "does the gate light in the environment the
        BOUNDARY actually has", and only terraform knows that.

        So the env is rebuilt from ``aws_lambda_function.slack_boundary``'s own
        variable NAMES: every ``GITHUB_*`` is cleared first, then exactly the
        terraform-derived names are set. If ``_github_enabled`` ever grows a
        conjunct naming a variable the boundary does not carry, this fails --
        which a setenv-based version, updated to set whatever the new conjunct
        wanted, never would.
        """
        import os
        import re
        from pathlib import Path

        from src.handlers import commands

        terraform = Path(__file__).parents[2] / "infrastructure" / "terraform" / "trusted_authority.tf"
        block = terraform.read_text().split('resource "aws_lambda_function" "slack_boundary"', 1)[1]
        block = block.split("\nresource ", 1)[0]
        names = {
            match.group(1)
            for line in block.splitlines()
            if not line.strip().startswith("#")
            for match in [re.match(r"\s*([A-Z][A-Z0-9_]*)\s*=", line)]
            if match
        }
        assert "GITHUB_CATALOG_TABLE" in names, (
            "the terraform-derived env reconstruction found nothing recognisable -- this "
            "test is stale rather than the boundary being misconfigured"
        )

        preserved = {name: os.environ.pop(name) for name in list(os.environ) if name.startswith("GITHUB_")}
        try:
            for name in names:
                monkeypatch.setenv(name, f"terraform-derived-{name.lower()}")
            monkeypatch.setenv("FLAG_GITHUB_JIT_ACCEPT_REQUESTS", "false")
            assert not commands._github_enabled()
            monkeypatch.setenv("FLAG_GITHUB_JIT_ACCEPT_REQUESTS", "true")
            assert commands._github_enabled() is True, (
                "the GitHub option must render on the trusted boundary: it carries "
                "GITHUB_CATALOG_TABLE and holds the catalog read grant. If this fails, the "
                "modal path was moved to a process that still cannot serve it."
            )
            # And it really reaches the requester, not just the gate.
            monkeypatch.setattr(commands, "configured_permission_names", lambda provider, **_kw: {"Some" + provider})
            view = commands.build_request_access_modal()
            values = [option["value"] for option in view["blocks"][0]["element"]["options"]]
            assert "github" in values, "the gate answers True but GITHUB_SYSTEM_OPTION never reaches the modal"
        finally:
            os.environ.update(preserved)

    def test_the_authority_call_uses_the_real_signature(self):
        """The kwargs ``_create_and_confirm`` passes must all be parameters the
        authority actually accepts -- a mismatch is a TypeError on the first
        real submission and is invisible to every mocked test above."""
        import inspect

        from src.github_jit.authority import create_request

        accepted = set(inspect.signature(create_request).parameters)
        passed = {
            "verified_actor_id",
            "identity",
            "organization_id",
            "repository_id",
            "role",
            "requested_duration_hours",
            "justification",
            "inputs",
            "now",
        }
        assert passed <= accepted, f"not accepted by the authority: {sorted(passed - accepted)}"
        # default_deps binds these two itself.
        assert {"store", "replay_store"} <= accepted

    def test_a_stored_baseline_or_an_ended_grant_is_not_current_access(self):
        now = datetime.now(UTC)
        ended = MagicMock(role="admin", revoked=False, expires_at=now - timedelta(seconds=1))
        revoked = MagicMock(role="admin", revoked=True, expires_at=now + timedelta(hours=1))
        view = handler.EntitlementView(baseline=_present("write"), grants=(ended, revoked), state=None)

        assert handler.preflight(view, requested_role="write", now=now) is None

    def test_the_entitlement_view_shape_matches_what_preflight_reads(self):
        """``preflight`` reads ``.baseline``, ``.grants`` and ``.state``."""
        view = handler.EntitlementView(baseline=_absent(), grants=(), state=None)

        assert handler.preflight(view, requested_role="write", now=datetime.now(UTC)) is None
        assert (
            handler.preflight(
                handler.EntitlementView(baseline=_unknown(), grants=(), state=None),
                requested_role="write",
                now=datetime.now(UTC),
            ).reason
            == "baseline_unresolved"
        )


class TestThePolicyEvaluationReceivesTheCorporateEmailNotTheEvidenceRef:
    """PRODUCTION BUG, live 2026-09-27: every GitHub request was refused
    ``requester_inactive`` even for an ACTIVE SCIM row.

    ``_create_and_confirm`` (the Slack path) and ``create_from_email_boundary``
    (the web path) both called ``deps.load_inputs(requester_email=identity.
    evidence_ref)``. ``evidence_ref`` is ``f"saml:{email}"``, never a bare
    email (see ``VerifiedGitHubIdentity``'s own field and
    ``_production_identity_resolver``/``_web_identity_resolver``, both of
    which build it that way) -- so the SCIM lookup underneath
    ``load_policy_inputs`` received ``"saml:dana@acme.example"``, matched no
    row, and ``core.policies._user_group_ids_strict`` returned ``None`` for an
    unresolvable identity, which ``authority._evaluate`` turns into
    ``PolicyBlocked("requester_inactive", ...)`` -- for a real, active
    requester.

    BUG 2, latent and worse: neither call site passed ``requester_email`` to
    ``deps.create_request`` at all, so ``authority.create_request`` stored
    ``requester_email=""`` on the evaluation row. Fixing only the
    ``load_inputs`` call would let a request past CREATE and then fail
    identically at SUBMIT, when ``GitHubRequestPolicy.authorize_request``
    re-evaluates from that same stored (now empty) email.

    THIS CLASS DRIVES THE REAL SLACK RESOLVER
    (``_production_identity_resolver``), not a hand-rolled double returning a
    bare identity -- a resolver double that ignores its own internals cannot
    prove what the HANDLER forwarded to ``load_inputs``/``create_request``,
    only what the test author decided to hand back. Only
    ``read_identity_snapshot``/``resolve_identity_from_snapshot`` are
    monkeypatched (the harness ``TestTheBoundaryResolvesIdentityWithItsOwnClient``
    already uses below), so the resolver's REAL body -- including the
    ``evidence_ref=f"saml:{email}"`` construction -- runs unmodified.
    """

    PLAIN_EMAIL = "dana@acme.example"

    def _wire_real_slack_resolver(self, monkeypatch, *, email=PLAIN_EMAIL, corporate_identity_seen: dict | None = None):
        """Drive ``_production_identity_resolver``'s REAL body. Only the two
        catalog-snapshot seams are doubled; the email lookup, the
        ``VerifiedGitHubIdentity`` construction (with its real
        ``evidence_ref=f"saml:{email}"``), and every argument the resolver
        forwards are all real handler code.

        ``resolve_identity_from_snapshot``'s fake takes the EXPLICIT real
        signature (``snapshot, *, corporate_identity, now, config``) rather
        than ``**_kwargs`` -- a wildcard fake accepts a resolver that stopped
        passing ``corporate_identity`` at all and would never notice.
        ``corporate_identity_seen``, when given, RECORDS the value in the
        test's own dict (an assert inside the fake can be swallowed by a
        catch-all somewhere in the call chain; recording and asserting in the
        test body cannot).
        """
        client = MagicMock()
        client.users_info.return_value = {"ok": True, "user": {"profile": {"email": email}}}

        def _fake_read_identity_snapshot(*_args, **_kwargs):
            return object()

        def _fake_resolve_identity_from_snapshot(snapshot, *, corporate_identity, now, config):
            del snapshot, now, config
            if corporate_identity_seen is not None:
                corporate_identity_seen["value"] = corporate_identity
            return type(
                "Resolved",
                (),
                {"blocked_reason": None, "github_user_id": GITHUB_USER_ID, "github_login": GITHUB_LOGIN},
            )()

        monkeypatch.setattr("src.github_jit.identity.read_identity_snapshot", _fake_read_identity_snapshot)
        monkeypatch.setattr(
            "src.github_jit.identity.resolve_identity_from_snapshot", _fake_resolve_identity_from_snapshot
        )
        return client

    def test_the_slack_submit_path_passes_the_plain_email_to_load_inputs(self, monkeypatch):
        """RED on master: ``load_inputs`` receives ``"saml:dana@acme.example"``,
        not ``"dana@acme.example"`` -- ``identity.evidence_ref`` verbatim."""
        client = self._wire_real_slack_resolver(monkeypatch)
        deps = _Deps(resolve_identity=handler._production_identity_resolver(MagicMock()))
        # Route the resolver's Slack client through our fake rather than the
        # real factory: the resolver's default path calls
        # ``src.services.slack_client.get_slack_client()``, which needs a live
        # Lambda/gateway environment this unit test has no business standing
        # up. This is the SAME seam ``TestTheBoundaryResolvesIdentityWithItsOwnClient``
        # patches for exactly this reason.
        monkeypatch.setattr("src.services.slack_client.get_slack_client", lambda: client)

        modals.handle_details_submission(MagicMock(), _github_view_body(), _deps=deps)

        assert deps.load_inputs.call_count == 1
        got = deps.load_inputs.call_args.kwargs["requester_email"]
        assert got == self.PLAIN_EMAIL, (
            f"load_inputs got {got!r} -- the SAML evidence_ref must never reach policy evaluation, "
            "only the corporate email the resolver already looked up"
        )
        assert not got.startswith("saml:"), "evidence_ref leaked into the policy evaluation input"

    def test_the_slack_submit_path_passes_the_plain_email_to_create_request(self, monkeypatch):
        """RED on master: ``create_request`` is called with NO
        ``requester_email`` kwarg at all, so the authority stores ``""`` on
        the evaluation row -- the bug that survives past CREATE and fails at
        SUBMIT re-evaluation instead."""
        client = self._wire_real_slack_resolver(monkeypatch)
        deps = _Deps(resolve_identity=handler._production_identity_resolver(MagicMock()))
        monkeypatch.setattr("src.services.slack_client.get_slack_client", lambda: client)

        modals.handle_details_submission(MagicMock(), _github_view_body(), _deps=deps)

        assert deps.create_request.call_count == 1
        kwargs = deps.create_request.call_args.kwargs
        assert kwargs.get("requester_email") == self.PLAIN_EMAIL, (
            f"create_request got requester_email={kwargs.get('requester_email')!r} -- the stored "
            "evaluation row must carry the real corporate email so SUBMIT/approve/execution "
            "re-evaluation can resolve this requester's groups"
        )

    def test_the_github_subject_and_the_scim_subject_are_resolved_from_the_same_email(self, monkeypatch):
        """THE GITHUB SUBJECT AND THE SCIM SUBJECT MUST COME FROM THE SAME
        EMAIL. ``resolve_identity_from_snapshot(corporate_identity=email)``
        picks WHICH GitHub user this intent names; ``load_inputs``/
        ``create_request``'s ``requester_email`` picks WHOSE SCIM row
        eligibility is evaluated against. If the two ever diverged, a request
        could be authorized against one person's directory membership while
        binding to a DIFFERENT person's GitHub identity -- so this test pins
        that both reads are keyed on the identical value, not merely that
        each one individually looks like an email.

        ``corporate_identity_seen`` records what the resolver actually
        forwarded to ``resolve_identity_from_snapshot``; asserting on that
        recorded value (rather than trusting an assert inside the fake) is
        what keeps this test meaningful if some future exception handler
        started swallowing an internal assertion.
        """
        corporate_identity_seen: dict = {}
        client = self._wire_real_slack_resolver(monkeypatch, corporate_identity_seen=corporate_identity_seen)
        deps = _Deps(resolve_identity=handler._production_identity_resolver(MagicMock()))
        monkeypatch.setattr("src.services.slack_client.get_slack_client", lambda: client)

        modals.handle_details_submission(MagicMock(), _github_view_body(), _deps=deps)

        assert corporate_identity_seen.get("value") == self.PLAIN_EMAIL
        assert deps.load_inputs.call_args.kwargs["requester_email"] == corporate_identity_seen["value"]
        assert deps.create_request.call_args.kwargs.get("requester_email") == corporate_identity_seen["value"]

    def test_the_boundary_create_path_passes_the_plain_email_to_load_inputs_and_create_request(self, monkeypatch):
        """THE LIVE SLACK ROUTE. ``create_from_boundary`` is what
        ``app_identity_boundary.handle_github_jit_submission`` actually calls
        (the only process holding the authority write grant) -- neither
        ``submit`` nor ``modals.handle_details_submission`` runs in
        production; that ack-then-lazy pair is dead code kept for the
        general Lambda's own routing tests. A defect that only ``submit``'s
        test would catch says nothing about what a real requester
        experiences.

        Fixture note: ``_wire_real_slack_resolver`` fakes
        ``read_identity_snapshot``/``resolve_identity_from_snapshot`` only;
        ``slack_client_factory=lambda: client`` reaches the fake client the
        way ``boundary_deps`` really wires it (a WebClient the bundle names
        directly), never the ``get_slack_client()`` module-level patch the
        ``default_deps``-driven tests above need.
        """
        client = self._wire_real_slack_resolver(monkeypatch)
        deps = _Deps(
            resolve_identity=handler._production_identity_resolver(MagicMock(), slack_client_factory=lambda: client)
        )
        fields = handler.parse_submission(_github_view_body())

        handler.create_from_boundary(
            fields=fields, verified_actor_id=SLACK_USER, deps=deps, shown_subject=SUBJECT, now=deps.now
        )

        assert client.users_info.call_args.kwargs["user"] == SLACK_USER, (
            "the resolver must look the requester up by the VERIFIED actor id, not a payload claim"
        )
        assert deps.load_inputs.call_args.kwargs["requester_email"] == self.PLAIN_EMAIL
        assert deps.create_request.call_args.kwargs.get("requester_email") == self.PLAIN_EMAIL

    def test_the_lazy_submit_path_passes_the_plain_email_to_load_inputs_and_create_request(self, monkeypatch):
        """``submit_lazy`` re-runs identity resolution independently of the
        pre-ack half (Bolt dispatches it regardless) and is the second live
        producer of a ``_create_and_confirm`` call on the general Lambda's
        own ack/lazy pair -- so it needs the same pin ``submit`` already has,
        driven through the SAME real resolver."""
        client = self._wire_real_slack_resolver(monkeypatch)
        deps = _Deps(resolve_identity=handler._production_identity_resolver(MagicMock()))
        monkeypatch.setattr("src.services.slack_client.get_slack_client", lambda: client)

        handler.submit_lazy(_github_view_body(), client=MagicMock(), _deps=deps)

        assert deps.load_inputs.call_args.kwargs["requester_email"] == self.PLAIN_EMAIL
        assert deps.create_request.call_args.kwargs.get("requester_email") == self.PLAIN_EMAIL

    def test_the_web_submission_path_passes_the_plain_email_to_load_inputs_and_create_request(self):
        """The web sibling of the two tests above. ``create_from_email_boundary``
        already has the verified email as a local variable (``email``,
        stripped from ``verified_email``) -- it must be what travels to both
        seams, never ``identity.evidence_ref``."""
        # The WEB resolver's real contract: a bare identity, never a
        # SlackRequesterResolution -- see _web_identity_resolver's docstring
        # ("the two resolvers are not interchangeable"). ``_Deps()``'s
        # default now matches the SLACK contract, so it is overridden here.
        deps = _Deps(resolve_identity=MagicMock(return_value=_identity()))
        verified_email = "alice@example.test"

        handler.create_from_email_boundary(
            fields={
                "organization_id": ORG_ID,
                "repository_id": REPO_ID,
                "role": "write",
                "justification": "investigating incident 4821",
                "requested_duration_hours": 4,
            },
            verified_email=verified_email,
            surface="web",
            shown_subject=None,
            requester_slack_user_id=None,
            deps=deps,
            now=deps.now,
            deadline=None,
        )

        assert deps.load_inputs.call_args.kwargs["requester_email"] == verified_email
        assert deps.create_request.call_args.kwargs.get("requester_email") == verified_email


class TestTheBoundaryResolvesIdentityWithItsOwnClient:
    """THE TWELFTH ``test env more permissive than prod`` IN THIS FEATURE.

    ``_production_identity_resolver`` calls
    ``src.services.slack_client.get_slack_client()``. In the Lambda runtime
    that factory returns the GATEWAY ADAPTER, keyed on
    ``SLACK_GATEWAY_FUNCTION_NAME`` -- and ``trusted_authority.tf`` omits that
    variable from the boundary DELIBERATELY, so the boundary cannot invoke
    itself forever. The lookup is ``os.environ[...]``, not ``.get``, so on the
    boundary it raises ``KeyError`` before any Slack call is made.

    ``create_from_boundary`` already calls ``deps.resolve_identity`` in
    shipped code, and ``handle_github_jit_submission`` catches only
    ``IdentityUnresolved``/``PreflightRefused``/``AuthorityRefused``/
    ``CoreError`` -- so this surfaces as a Lambda 500, not a refusal message.

    IT SURVIVED because the picker is dark (the path is never reached in
    production) and because ``conftest`` leaves ``AWS_LAMBDA_FUNCTION_NAME``
    unset, so every test took the factory's LOCAL-token branch instead of the
    gateway branch production takes. The environment reconstruction below is
    derived from the deployment artifact, not from what the test process
    happens to permit.
    """

    def test_the_boundary_terraform_really_omits_the_gateway_variable(self):
        """THE DISCRIMINATING FACT, read from the .tf with comments stripped.

        Without this pin the fix below could be 'satisfied' by somebody adding
        ``SLACK_GATEWAY_FUNCTION_NAME`` to the boundary -- which would make the
        boundary invoke ITSELF for every ``users.info``, the exact recursion
        that variable's absence exists to prevent.
        """
        import re
        from pathlib import Path

        terraform = Path(__file__).parents[2] / "infrastructure" / "terraform" / "trusted_authority.tf"
        block = terraform.read_text().split('resource "aws_lambda_function" "slack_boundary"', 1)[1]
        block = block.split("\nresource ", 1)[0]
        names = {
            match.group(1)
            for line in block.splitlines()
            if not line.strip().startswith("#")
            for match in [re.match(r"\s*([A-Z][A-Z0-9_]*)\s*=", line)]
            if match
        }

        assert "GITHUB_CATALOG_TABLE" in names, (
            "the terraform-derived env reconstruction found nothing recognisable -- "
            "this pin is stale rather than the invariant being satisfied"
        )
        assert "SLACK_GATEWAY_FUNCTION_NAME" not in names, (
            "aws_lambda_function.slack_boundary must NOT carry "
            "SLACK_GATEWAY_FUNCTION_NAME: get_slack_client() would hand the boundary a "
            "gateway adapter pointed at the boundary itself"
        )

    def test_the_boundary_bundle_resolves_identity_in_the_lambda_runtime(self, monkeypatch):
        """RED REASON: ``KeyError: 'SLACK_GATEWAY_FUNCTION_NAME'``.

        The runtime is reconstructed as production's is: ``AWS_LAMBDA_
        FUNCTION_NAME`` SET (so the factory takes its Lambda branch) and
        ``SLACK_GATEWAY_FUNCTION_NAME`` ABSENT (as the terraform pin above
        proves it is).
        """
        from unittest.mock import MagicMock

        for name in (
            "GITHUB_CATALOG_TABLE",
            "GITHUB_ENTITLEMENTS_TABLE",
            "GITHUB_AUTHORITY_TABLE",
            "GITHUB_AUTHORITY_AUDIT_TABLE",
            "EVIDENCE_REPLAY_TABLE",
        ):
            monkeypatch.setenv(name, "x")
        monkeypatch.setenv("GITHUB_ORGANIZATIONS", "4242:acmesecurity")
        monkeypatch.setenv("AWS_LAMBDA_FUNCTION_NAME", "cloud-access-bot-slack-boundary")
        monkeypatch.delenv("SLACK_GATEWAY_FUNCTION_NAME", raising=False)

        # The boundary's OWN client. Its users_info answer is a value no other
        # source in this test could supply, so an assertion on it proves the
        # resolver used THIS client rather than one the factory built.
        boundary_client = MagicMock()
        boundary_client.users_info.return_value = {
            "ok": True,
            "user": {"profile": {"email": "boundary-client-only@example.com"}},
        }
        monkeypatch.setattr("src.app_identity_boundary._get_slack_client", lambda: boundary_client)

        captured = {}

        def _fake_read_identity_snapshot(*_args, **_kwargs):
            captured["reached"] = True
            raise handler.IdentityUnresolved("mapping_missing")

        monkeypatch.setattr("src.github_jit.identity.read_identity_snapshot", _fake_read_identity_snapshot)

        deps = handler.boundary_deps()

        # IdentityUnresolved is the HONEST refusal; a KeyError is the defect.
        with pytest.raises(handler.IdentityUnresolved):
            deps.resolve_identity(slack_user_id="U_BOUNDARY", organization_id=ORG_ID)

        assert captured.get("reached"), (
            "the resolver never reached the identity snapshot -- it failed earlier, "
            "which is the gateway-factory KeyError this test exists to catch"
        )
        assert boundary_client.users_info.call_args.kwargs["user"] == "U_BOUNDARY", (
            "the resolver must look the requester up through the boundary's own client, "
            "and must pass the slack_user_id it was given"
        )

    def test_the_general_bundle_still_resolves_through_the_gateway_factory(self, monkeypatch):
        """THE CONTROL, and it is what makes the fix a CHOICE between two
        sources rather than a hardcode.

        ``default_deps`` runs on the general Slack Lambda, which DOES hold
        ``SLACK_GATEWAY_FUNCTION_NAME`` -- there the gateway adapter is the
        correct client and a raw token would be the bypass the gateway exists
        to remove. The two fixtures return DIFFERENT emails, so an
        implementation that ignored the parameter and always used one source
        fails one of these two tests.
        """
        from unittest.mock import MagicMock

        for name in ("GITHUB_CATALOG_TABLE", "GITHUB_ENTITLEMENTS_TABLE"):
            monkeypatch.setenv(name, "x")
        monkeypatch.setenv("GITHUB_ORGANIZATIONS", "4242:acmesecurity")

        factory_client = MagicMock()
        factory_client.users_info.return_value = {
            "ok": True,
            "user": {"profile": {"email": "gateway-factory-only@example.com"}},
        }
        monkeypatch.setattr("src.services.slack_client.get_slack_client", lambda: factory_client)

        boundary_client = MagicMock()
        boundary_client.users_info.return_value = {
            "ok": True,
            "user": {"profile": {"email": "boundary-client-only@example.com"}},
        }
        monkeypatch.setattr("src.app_identity_boundary._get_slack_client", lambda: boundary_client)

        seen = {}

        def _fake_read_identity_snapshot(*_args, **kwargs):
            seen.update(kwargs)
            raise handler.IdentityUnresolved("mapping_missing")

        monkeypatch.setattr("src.github_jit.identity.read_identity_snapshot", _fake_read_identity_snapshot)

        deps = handler.default_deps()
        with pytest.raises(handler.IdentityUnresolved):
            deps.resolve_identity(slack_user_id="U_GENERAL", organization_id=ORG_ID)

        assert factory_client.users_info.called, (
            "default_deps must keep resolving through src.services.slack_client, whose "
            "Lambda branch is the gateway adapter -- the general Lambda holds no bot token"
        )
        assert not boundary_client.users_info.called, "the general bundle must NOT reach for the boundary's raw client"


def test_ineligible_request_has_authored_text_not_the_fallback():
    from src.handlers.github_jit import policy_blocked_message

    text = policy_blocked_message("ineligible_request")
    assert "ineligible_request" not in text, "fell through to the code-naming fallback"
    assert "not eligible" in text


_RECEIPT_RESPONSE = {"ok": True, "ts": "111.222", "channel": "D_DM", "recorded": True}


class TestPostReceiptRendersFromTheCreatedIntent:
    """The buttonless receipt is rendered by the gateway from the snapshot the
    authority just created, with a context from that record's own evaluation
    and a point catalog read -- never composed by the handler."""

    def _post(self, record, deps, *, gateway=None, status="submitted_auto"):
        gateway = gateway or MagicMock(post_github_receipt=MagicMock(return_value=_RECEIPT_RESPONSE))
        result = handler.post_receipt(
            gateway=gateway,
            authority_store=MagicMock(),
            record=record,
            deps=deps,
            status=status,
            now=datetime.now(UTC),
        )
        return gateway, result

    def test_the_receipt_is_rendered_by_the_gateway_from_the_created_intent(self):
        record = _Record(_intent())

        gateway, _result = self._post(record, _Deps(), status="submitted_approval")

        assert gateway.post_github_receipt.call_count == 1
        kwargs = gateway.post_github_receipt.call_args.kwargs
        assert kwargs["intent"] is record.intent, (
            "the receipt must be bound to the intent the authority just created, "
            "not to a re-derivation from the payload"
        )
        assert kwargs["channel"] == record.intent.actor_id
        assert kwargs["status"] == "submitted_approval"

    def test_the_receipt_context_carries_the_records_own_evaluation_and_the_catalog_name(self):
        """``_Record``'s evaluation default is ``approved_duration_hours=4,
        requires_human=True``."""
        deps = _Deps(read_approval_channel=MagicMock(return_value="C0APPROVALS1"))

        gateway, _result = self._post(_Record(_intent()), deps)

        context = gateway.post_github_receipt.call_args.kwargs["context"]
        assert context.repository_name == REPO_NAME
        assert context.approved_duration_hours == 4
        assert context.requires_human is True
        assert context.approval_channel == "C0APPROVALS1"

    def test_a_broken_catalog_read_still_lets_the_receipt_through(self):
        deps = _Deps(read_repository_name=MagicMock(side_effect=RuntimeError("catalog down")))

        gateway, result = self._post(_Record(_intent()), deps)

        assert result.outcome == "posted"
        context = gateway.post_github_receipt.call_args.kwargs["context"]
        assert context.repository_name is None
        assert context.approved_duration_hours == 4

    def test_a_context_built_by_the_caller_is_used_as_given(self):
        context = _empty_render_context()
        deps = _Deps(read_repository_name=MagicMock(side_effect=AssertionError("must not be read again")))
        gateway = MagicMock(post_github_receipt=MagicMock(return_value=_RECEIPT_RESPONSE))

        handler.post_receipt(
            gateway=gateway,
            authority_store=MagicMock(),
            record=_Record(_intent()),
            deps=deps,
            status="submitted_auto",
            now=datetime.now(UTC),
            context=context,
        )

        assert gateway.post_github_receipt.call_args.kwargs["context"] is context

    def test_the_receipt_the_gateway_posts_carries_the_limits_note(self):
        from src.security.slack_gateway import SlackGateway
        from tests.security.test_slack_gateway import _MemoryProtectedStore, _RecordingSlack

        slack = _RecordingSlack()
        gateway = SlackGateway(slack_client=slack, protected_store=_MemoryProtectedStore())

        _gateway, result = self._post(_Record(_intent(role="admin")), _Deps(), gateway=gateway)

        assert result.outcome == "posted"
        ((method, kwargs),) = slack.calls
        assert method == "chat.postMessage"
        assert "persistent" in json.dumps(kwargs["json"]["blocks"]).lower()


class TestPostReceiptReportsEachOutcomeAndNeverRaises:
    def _run(self, *, gateway, authority_store=None):
        authority_store = authority_store or MagicMock()
        result = handler.post_receipt(
            gateway=gateway,
            authority_store=authority_store,
            record=_Record(_intent()),
            deps=_Deps(),
            status="submitted_auto",
            now=datetime.now(UTC),
        )
        return result, authority_store

    def test_a_recorded_post_is_posted_and_writes_the_confirmation_evidence(self):
        gateway = MagicMock(post_github_receipt=MagicMock(return_value=_RECEIPT_RESPONSE))

        result, store = self._run(gateway=gateway)

        assert result == handler.ReceiptResult(outcome="posted", channel="D_DM", ts="111.222")
        store.save_evidence.assert_called_once()
        assert store.save_evidence.call_args.args == ("gh_deadbeef",)
        assert store.save_evidence.call_args.kwargs["evidence_id"] == "slack_confirmation"
        assert store.save_evidence.call_args.kwargs["payload"] == {"channel": "D_DM", "ts": "111.222"}

    def test_the_result_channel_falls_back_to_the_posted_to_channel_when_slack_echoes_none(self):
        gateway = MagicMock(post_github_receipt=MagicMock(return_value={"ok": True, "ts": "1.2", "recorded": True}))

        result, store = self._run(gateway=gateway)

        assert result.channel == SLACK_USER
        assert store.save_evidence.call_args.kwargs["payload"] == {"channel": SLACK_USER, "ts": "1.2"}

    def test_an_unrecorded_post_writes_no_evidence_and_reports_channel_and_ts(self):
        response = {"ok": True, "ts": "9.9", "channel": "D_DM", "recorded": False}
        gateway = MagicMock(post_github_receipt=MagicMock(return_value=response))

        result, store = self._run(gateway=gateway)

        assert result == handler.ReceiptResult(outcome="unrecorded", channel="D_DM", ts="9.9")
        store.save_evidence.assert_not_called()

    @pytest.mark.parametrize(
        "error",
        [
            pytest.param(RuntimeError("transport-detail"), id="transport"),
            pytest.param(ConnectionResetError("reset-detail"), id="connection_reset"),
        ],
    )
    def test_a_post_that_raised_is_not_posted_and_logs_the_class_only(self, error, caplog):
        gateway = MagicMock(post_github_receipt=MagicMock(side_effect=error))

        with caplog.at_level("INFO"):
            result, store = self._run(gateway=gateway)

        assert result == handler.ReceiptResult(outcome="not_posted", channel=None, ts=None)
        store.save_evidence.assert_not_called()
        (line,) = [m for m in caplog.messages if "github_jit.submission.receipt_not_posted" in m]
        assert type(error).__name__ in line
        assert str(error) not in line

    def test_a_slack_api_error_and_a_gateway_error_are_not_posted(self):
        from slack_sdk.errors import SlackApiError

        from src.security.slack_gateway import GatewayError

        for error in (
            SlackApiError("boom", {"ok": False, "error": "channel_not_found"}),
            GatewayError("receipt_not_posted"),
        ):
            gateway = MagicMock(post_github_receipt=MagicMock(side_effect=error))

            result, _store = self._run(gateway=gateway)

            assert result.outcome == "not_posted"

    def test_a_response_without_a_ts_is_not_posted(self):
        gateway = MagicMock(post_github_receipt=MagicMock(return_value={"ok": True, "recorded": True}))

        result, store = self._run(gateway=gateway)

        assert result.outcome == "not_posted"
        store.save_evidence.assert_not_called()

    def test_a_failed_evidence_write_is_swallowed_and_the_result_is_still_posted(self, caplog):
        from botocore.exceptions import ClientError

        store = MagicMock()
        store.save_evidence.side_effect = ClientError(
            {"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "boom"}}, "PutItem"
        )
        gateway = MagicMock(post_github_receipt=MagicMock(return_value=_RECEIPT_RESPONSE))

        with caplog.at_level("ERROR"):
            result, _store = self._run(gateway=gateway, authority_store=store)

        assert result == handler.ReceiptResult(outcome="posted", channel="D_DM", ts="111.222")
        assert any(
            r.levelno == logging.ERROR and "github_jit.submission.confirm_evidence_write_failed" in r.getMessage()
            for r in caplog.records
        )

    def test_the_result_is_frozen(self):
        result = handler.ReceiptResult(outcome="posted", channel="D", ts="1.2")

        with pytest.raises(dataclasses.FrozenInstanceError):
            result.outcome = "not_posted"


class TestPostReceiptRecordsConfirmationEvidenceAgainstTheRealStores:
    """``post_receipt`` through the REAL gateway, protected-message store and
    ``AuthorityStore`` (moto): the payload shape written is exactly what
    ``github_followup.read_snapshot`` reads back with
    ``read_evidence(intent_id, "slack_confirmation")``, and a fake that did
    not round-trip through DynamoDB's attribute encoding could hide a shape
    mismatch only the real store shows."""

    AUTHORITY_TABLE = "authority-receipt"
    AUDIT_TABLE = "audit-receipt"
    PROTECTED_TABLE = "protected-receipt"

    def _tables(self):
        import boto3

        client = boto3.client("dynamodb", region_name="us-east-1")
        for name in (self.AUTHORITY_TABLE, self.AUDIT_TABLE):
            client.create_table(
                TableName=name,
                BillingMode="PAY_PER_REQUEST",
                KeySchema=[
                    {"AttributeName": "pk", "KeyType": "HASH"},
                    {"AttributeName": "sk", "KeyType": "RANGE"},
                ],
                AttributeDefinitions=[
                    {"AttributeName": "pk", "AttributeType": "S"},
                    {"AttributeName": "sk", "AttributeType": "S"},
                ],
            )
        client.create_table(
            TableName=self.PROTECTED_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "message_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "message_key", "AttributeType": "S"}],
        )

    def _protected_store(self):
        import boto3

        from src.security.protected_messages import ProtectedMessageStore

        return ProtectedMessageStore(
            table=boto3.resource("dynamodb", region_name="us-east-1").Table(self.PROTECTED_TABLE)
        )

    def _authority_store(self):
        from src.github_jit.authority_store import AuthorityStore

        return AuthorityStore(
            table_name=self.AUTHORITY_TABLE, audit_table_name=self.AUDIT_TABLE, region_name="us-east-1"
        )

    @contextmanager
    def _post(self, *, gateway_response):
        from moto import mock_aws

        from src.security.slack_gateway import SlackGateway

        class _FakeSlack:
            def api_call(self, api_method, **kwargs):
                del api_method, kwargs
                return dict(gateway_response)

        with mock_aws():
            self._tables()
            gateway = SlackGateway(slack_client=_FakeSlack(), protected_store=self._protected_store())
            yield lambda: handler.post_receipt(
                gateway=gateway,
                authority_store=self._authority_store(),
                record=_Record(_intent()),
                deps=_Deps(),
                status="submitted_auto",
                now=datetime.now(UTC),
            )

    def test_a_successful_post_records_slack_confirmation_evidence(self):
        with self._post(gateway_response={"ok": True, "ts": "111.222", "channel": "C_DM"}) as post:
            result = post()

            assert result.outcome == "posted"
            stored = self._authority_store().read_evidence("gh_deadbeef", "slack_confirmation")
            assert stored == {"channel": "C_DM", "ts": "111.222"}
            assert self._protected_store().lookup("C_DM", "111.222") == ("gh_deadbeef", "confirmation")

    def test_the_recorded_channel_mirrors_the_gateways_own_fallback(self):
        """Slack does not always echo ``channel`` back; the evidence must use the
        SAME fallback as the protected coordinate, or every F re-render refuses
        ``GatewayDenied`` for good."""
        with self._post(gateway_response={"ok": True, "ts": "333.444"}) as post:
            result = post()

            assert result == handler.ReceiptResult(outcome="posted", channel=SLACK_USER, ts="333.444")
            stored = self._authority_store().read_evidence("gh_deadbeef", "slack_confirmation")
            assert stored == {"channel": SLACK_USER, "ts": "333.444"}

    def test_a_response_with_no_ts_is_not_posted_and_records_nothing(self):
        with self._post(gateway_response={"ok": True, "channel": "C_DM"}) as post:
            result = post()

            assert result.outcome == "not_posted"
            assert self._authority_store().read_evidence("gh_deadbeef", "slack_confirmation") is None

    def test_a_client_error_from_the_evidence_write_does_not_undo_a_successful_post(self, monkeypatch, caplog):
        from botocore.exceptions import ClientError

        from src.github_jit.authority_store import AuthorityStore

        def _explode(self, *args, **kwargs):
            del self, args, kwargs
            raise ClientError(
                {"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "boom"}}, "PutItem"
            )

        monkeypatch.setattr(AuthorityStore, "save_evidence", _explode)

        with (
            self._post(gateway_response={"ok": True, "ts": "555.666", "channel": "C_DM"}) as post,
            caplog.at_level(logging.ERROR),
        ):
            result = post()

            assert result == handler.ReceiptResult(outcome="posted", channel="C_DM", ts="555.666")
            assert any(
                "github_jit.submission.confirm_evidence_write_failed" in message for message in caplog.messages
            ), "an operator must see this in logs even though the caller sees success"
            assert self._protected_store().lookup("C_DM", "555.666") == ("gh_deadbeef", "confirmation"), (
                "the protected coordinate exists regardless of the evidence write that follows it"
            )


def _details_body(*, view_id: str | None = "V1") -> dict:
    view: dict = {"state": {"values": {"system_block": {"system_select": {"selected_option": {"value": "github"}}}}}}
    if view_id is not None:
        view["id"] = view_id
    return {"view": view, "user": {"id": SLACK_USER}}


class TestTheDetailsModalMintsTheMetadataMac:
    def test_the_details_modal_metadata_is_minted_for_the_actor_and_view(self):
        ack = MagicMock()
        deps = _Deps()

        modals.handle_system_select_submission(ack, _details_body(view_id="V_DETAILS"), client=MagicMock(), _deps=deps)

        assert len(deps.mint_modal_metadata.calls) == 1
        kwargs = deps.mint_modal_metadata.calls[0]
        assert kwargs["actor_id"] == SLACK_USER
        assert kwargs["view_id"] == "V_DETAILS"
        assert kwargs["organization_id"] == ORG_ID
        assert kwargs["shown_subject"] == {"github_user_id": GITHUB_USER_ID, "github_login": GITHUB_LOGIN}
        assert kwargs["issued_at"] == int(deps.now.timestamp())
        view = ack.call_args.kwargs["view"]
        assert view["callback_id"] == "details_submit_modal"
        assert json.loads(view["private_metadata"]) == mint_metadata(key=TEST_KEY, **kwargs)

    def test_default_deps_cannot_mint_so_the_general_lambda_renders_no_form(self, monkeypatch, caplog):
        import logging

        monkeypatch.setenv("GITHUB_ORGANIZATIONS", "4242:acmesecurity")
        monkeypatch.setenv("GITHUB_CATALOG_TABLE", "catalog")
        deps = handler.default_deps()
        assert deps.mint_modal_metadata is None
        deps.resolve_identity = MagicMock(return_value=_resolution())
        ack = MagicMock()

        with caplog.at_level(logging.ERROR):
            modals.handle_system_select_submission(ack, _details_body(), client=MagicMock(), _deps=deps)

        view = ack.call_args.kwargs["view"]
        assert view["callback_id"] == "github_blocked_modal"
        assert "submit" not in view
        assert "could not be loaded just now" in json.dumps(view["blocks"])
        assert any("github_jit.modal.metadata_seam_unbound" in m for m in caplog.messages)

    def test_a_selection_body_without_a_view_id_renders_the_blocked_view(self):
        ack = MagicMock()
        deps = _Deps()

        modals.handle_system_select_submission(ack, _details_body(view_id=None), client=MagicMock(), _deps=deps)

        view = ack.call_args.kwargs["view"]
        assert view["callback_id"] == "github_blocked_modal"
        assert "submit" not in view
        assert deps.mint_modal_metadata.calls == []

    def test_boundary_deps_binds_the_minter_and_default_deps_does_not(self, monkeypatch):
        import src.app_identity_boundary as boundary

        monkeypatch.setenv("GITHUB_ORGANIZATIONS", "4242:acmesecurity")
        monkeypatch.setenv("GITHUB_CATALOG_TABLE", "catalog")
        monkeypatch.setenv("GITHUB_AUTHORITY_TABLE", "authority")
        monkeypatch.setenv("GITHUB_AUTHORITY_AUDIT_TABLE", "audit")
        monkeypatch.setenv("EVIDENCE_REPLAY_TABLE", "replay")
        monkeypatch.setattr(handler, "_boundary_stores", lambda *a, **k: (MagicMock(), MagicMock(), MagicMock()))
        # Resolved at MINT time: patching after the bundle is built must still take effect.
        deps = handler.boundary_deps()
        monkeypatch.setattr(boundary, "_github_modal_metadata_key", lambda: TEST_KEY)

        assert callable(deps.mint_modal_metadata)
        assert handler.default_deps().mint_modal_metadata is None
        # The web surface has no modal, so its bundle must leave the minter unbound.
        assert handler.web_boundary_deps().mint_modal_metadata is None
        minted = deps.mint_modal_metadata(
            organization_id=ORG_ID, shown_subject=SUBJECT, actor_id=SLACK_USER, view_id="V1", issued_at=1000
        )
        verified = verify_metadata(minted, key=TEST_KEY, actor_id=SLACK_USER, view_id="V1", now_epoch=1000)
        assert verified.shown_subject == SUBJECT

    def test_boundary_deps_verifies_what_it_mints_and_default_deps_cannot_verify(self, monkeypatch):
        """THE PRODUCTION WIRING of the picker: the real bundle's verifier accepts its own
        minter's blob for the same actor and view, and refuses another actor or view."""
        import src.app_identity_boundary as boundary
        from src.security.modal_metadata import MetadataRejected

        monkeypatch.setenv("GITHUB_ORGANIZATIONS", "4242:acmesecurity")
        monkeypatch.setenv("GITHUB_CATALOG_TABLE", "catalog")
        monkeypatch.setenv("GITHUB_AUTHORITY_TABLE", "authority")
        monkeypatch.setenv("GITHUB_AUTHORITY_AUDIT_TABLE", "audit")
        monkeypatch.setenv("EVIDENCE_REPLAY_TABLE", "replay")
        monkeypatch.setattr(handler, "_boundary_stores", lambda *a, **k: (MagicMock(), MagicMock(), MagicMock()))
        deps = handler.boundary_deps()
        monkeypatch.setattr(boundary, "_github_modal_metadata_key", lambda: TEST_KEY)

        assert callable(deps.verify_modal_metadata)
        assert handler.default_deps().verify_modal_metadata is None
        assert handler.web_boundary_deps().verify_modal_metadata is None
        blob = deps.mint_modal_metadata(
            organization_id="4242",
            shown_subject=SUBJECT,
            actor_id=SLACK_USER,
            view_id="V1",
            issued_at=int(deps.now.timestamp()),
        )
        verified = deps.verify_modal_metadata(blob, actor_id=SLACK_USER, view_id="V1")
        assert (verified.organization_id, verified.shown_subject) == ("4242", SUBJECT)
        with pytest.raises(MetadataRejected):
            deps.verify_modal_metadata(blob, actor_id="U_OTHER", view_id="V1")
        with pytest.raises(MetadataRejected):
            deps.verify_modal_metadata(blob, actor_id=SLACK_USER, view_id="V2")

    def test_the_minted_metadata_fits_slacks_3000_character_limit(self):
        ack = MagicMock()
        deps = _Deps()
        deps.resolve_identity = MagicMock(
            return_value=_resolution(
                VerifiedGitHubIdentity(
                    actor_id=SLACK_USER,
                    github_user_id="MDQ6VXNlcjE=" * 4,
                    github_login="a" * 39,
                    evidence_ref=f"saml:{EMAIL}",
                )
            )
        )

        modals.handle_system_select_submission(ack, _details_body(), client=MagicMock(), _deps=deps)

        private_metadata = ack.call_args.kwargs["view"]["private_metadata"]
        assert "mac" in json.loads(private_metadata)
        assert len(private_metadata) < 3000

    def test_parse_submission_returns_the_raw_metadata_and_tolerates_old_code_metadata(self):
        fields = handler.parse_submission(_github_view_body(metadata=_github_metadata()))
        assert fields["metadata"] == {"cloud_provider": "github", "organization_id": ORG_ID}

    def test_parse_submission_carries_minted_metadata_verbatim(self):
        blob = _minted_github_metadata()
        fields = handler.parse_submission(_github_view_body(metadata=blob))
        assert fields["metadata"] == json.loads(blob)
        assert fields["organization_id"] == ORG_ID

    @pytest.mark.parametrize("shown_subject", ["dana", None, ["a"], 7])
    def test_parse_submission_tolerates_a_non_dict_shown_subject(self, shown_subject):
        blob = _github_metadata(shown_subject=shown_subject, mac="x", issued_at=1)
        assert handler.parse_submission(_github_view_body(metadata=blob))["metadata"]["shown_subject"] == shown_subject

    def test_parse_submission_still_rejects_non_dict_metadata(self):
        with pytest.raises(ValueError, match="metadata is invalid"):
            handler.parse_submission(_github_view_body(metadata="[1, 2]"))

    def test_no_interactive_element_in_the_details_view_dispatches_block_actions(self):
        from src.app_identity_boundary import GITHUB_REPOSITORY_ACTION_ID

        blocks = handler.build_details_blocks(identity=_identity(), duration_options=modals._DURATION_OPTIONS)
        assert not [b for b in blocks if b["type"] == "actions"]
        assert not [b for b in blocks if b.get("dispatch_action")]
        assert [b["element"]["action_id"] for b in blocks if b.get("element", {}).get("type") == "external_select"] == [
            GITHUB_REPOSITORY_ACTION_ID
        ]


_BOUNDED_ENV = {
    "AWS_REGION": "us-east-1",
    "GITHUB_ORGANIZATIONS": "4242:acmesecurity",
    "GITHUB_CATALOG_TABLE": "gh-catalog",
    "GITHUB_AUTHORITY_TABLE": "gh-authority",
    "GITHUB_AUTHORITY_AUDIT_TABLE": "gh-authority-audit",
    "EVIDENCE_REPLAY_TABLE": "gh-replay",
    "GITHUB_ENTITLEMENTS_TABLE": "gh-entitlements",
    "POLICY_AUTHORITY_TABLE": "gh-policy",
    "PROTECTED_MESSAGES_TABLE": "gh-protected",
}


def _assert_ack_config(client) -> None:
    config = client.meta.config
    assert config.connect_timeout == 0.5
    assert config.read_timeout == 1.0
    assert config.retries["total_max_attempts"] == 1


def _deadline(*, elapsed: float = 0.0):
    from src.security.deadline import Deadline

    return Deadline.start(received_at=0.0, clock=lambda: elapsed)


class _FakeWebClient:
    instances: list = []
    response: object = {"user": {"profile": {"email": EMAIL}}}

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.users_info_calls: list = []
        type(self).instances.append(self)

    def users_info(self, *, user):
        self.users_info_calls.append(user)
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


@pytest.fixture
def bounded_env(monkeypatch):
    import src.app_identity_boundary as boundary

    for name, value in _BOUNDED_ENV.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setattr(boundary, "_config", lambda: {"SLACK_BOT_TOKEN": "xoxb-test", "SLACK_SIGNING_SECRET": "s"})
    return boundary


@pytest.fixture
def fake_web_client(monkeypatch):
    import slack_sdk

    monkeypatch.setattr(slack_sdk, "WebClient", _FakeWebClient)
    monkeypatch.setattr(_FakeWebClient, "instances", [])
    monkeypatch.setattr(_FakeWebClient, "response", {"user": {"profile": {"email": EMAIL}}})
    return _FakeWebClient


class TestBoundedSubmitDeps:
    def test_bounded_boundary_deps_builds_every_store_on_ack_client_config(self, bounded_env, monkeypatch):
        import src.github_jit.catalog as catalog_module
        import src.services.dynamo as dynamo_module

        catalog_stores: list = []
        monkeypatch.setattr(catalog_module, "read_catalog_snapshot", lambda store, **_kw: catalog_stores.append(store))
        config_resources: list = []
        monkeypatch.setattr(
            dynamo_module,
            "get_config_value",
            lambda key, *, consistent=False, dynamodb_resource=None: config_resources.append(dynamodb_resource),
        )
        entitlement_stores: list = []
        real_entitlement = handler._bounded_entitlement_store

        def _spy_entitlement(table, region):
            store = real_entitlement(table, region)
            entitlement_stores.append(store)
            return MagicMock(read_baseline_for_action=lambda key: None)

        monkeypatch.setattr(handler, "_bounded_entitlement_store", _spy_entitlement)

        deps = handler.boundary_deps(deadline=_deadline())
        deps.read_catalog(organization_id="4242")
        # The submit-time membership check reads through the SAME bounded catalog store.
        pointer_stores: list = []

        def _spy_pointer(store, kind, *, organization_id):
            pointer_stores.append(store)
            raise SnapshotNotPublished(organization_id)

        monkeypatch.setattr("src.github_jit.catalog.read_current_pointer", _spy_pointer)
        assert deps.repository_in_catalog(organization_id="4242", repository_id="1") is False
        deps.read_approval_channel()
        deps.read_entitlement(organization_id=ORG_ID, repository_id=REPO_ID, github_user_id=GITHUB_USER_ID)

        (catalog_store,) = catalog_stores
        assert pointer_stores == [catalog_store], "repository_in_catalog must use the bounded catalog store"
        _assert_ack_config(catalog_store.table.meta.client)
        (config_resource,) = config_resources
        _assert_ack_config(config_resource.meta.client)
        (entitlement_store,) = entitlement_stores
        _assert_ack_config(entitlement_store._table.meta.client)
        _assert_ack_config(entitlement_store._client)

        policy_store = deps.load_inputs.keywords["store"]
        _assert_ack_config(policy_store._table.meta.client)

        stores = bounded_env._get_decision_stores(bounded=True)
        _assert_ack_config(stores["authority_store"]._table.meta.client)
        _assert_ack_config(stores["authority_store"]._client)
        _assert_ack_config(stores["replay_store"]._table.meta.client)
        _assert_ack_config(stores["replay_store"]._client)
        _assert_ack_config(stores["view_claim_store"]._table.meta.client)
        _assert_ack_config(stores["view_claim_store"]._client)

    def test_the_bounded_stores_share_one_resource_and_client_pair(self, bounded_env):
        resource, client = bounded_env._bounded_dynamodb()
        stores = bounded_env._get_decision_stores(bounded=True)

        assert all(a is b for a, b in zip(bounded_env._bounded_dynamodb(), (resource, client), strict=True))
        assert stores["replay_store"]._client is client
        assert stores["view_claim_store"]._client is client
        assert stores["view_claim_store"]._table.meta.client is resource.meta.client

    def test_bounded_create_request_writes_through_the_decision_stores(self, bounded_env, monkeypatch):
        import src.github_jit.authority as authority_module

        seen: dict = {}
        monkeypatch.setattr(authority_module, "create_request", lambda **kwargs: seen.update(kwargs))

        deps = handler.boundary_deps(deadline=_deadline())
        deps.create_request(role="read")

        stores = bounded_env._get_decision_stores(bounded=True)
        assert seen["store"] is stores["authority_store"]
        assert seen["replay_store"] is stores["replay_store"]
        assert seen["role"] == "read"

    def test_unbounded_boundary_deps_is_unchanged_for_the_picker(self, monkeypatch):
        for name, value in _BOUNDED_ENV.items():
            monkeypatch.setenv(name, value)
        monkeypatch.delenv("POLICY_AUTHORITY_TABLE")
        import src.app_identity_boundary as boundary

        monkeypatch.setattr(
            boundary,
            "_get_decision_stores",
            lambda **kwargs: (_ for _ in ()).throw(AssertionError("the picker must not touch the bounded stores")),
        )
        monkeypatch.setattr(
            boundary,
            "_bounded_dynamodb",
            lambda: (_ for _ in ()).throw(AssertionError("the picker must not build a bounded client")),
        )
        from src.github_jit.inputs import load_policy_inputs

        deps = handler.boundary_deps()

        assert deps.load_inputs is load_policy_inputs

    def test_the_submit_path_calls_users_info_once_with_the_deadline_timeout(
        self, bounded_env, fake_web_client, monkeypatch
    ):
        import src.github_jit.identity as identity_module

        monkeypatch.setattr(
            identity_module, "read_identity_snapshot", lambda store, **_kw: (_ for _ in ()).throw(LookupError("none"))
        )
        deadline = _deadline(elapsed=0.4)
        resolve = handler._production_identity_resolver(MagicMock(), deadline=deadline)

        with pytest.raises(handler.IdentityUnresolved) as excinfo:
            resolve(slack_user_id=SLACK_USER, organization_id=ORG_ID)

        assert excinfo.value.reason == "identity_snapshot_unavailable"
        (client,) = fake_web_client.instances
        assert client.users_info_calls == [SLACK_USER]
        assert client.kwargs["timeout"] <= deadline.slack_timeout()
        assert client.kwargs["retry_handlers"] == []
        assert client.kwargs["token"] == "xoxb-test"

    def test_no_slack_budget_raises_submit_busy_before_any_slack_call(self, bounded_env, fake_web_client):
        resolve = handler._production_identity_resolver(MagicMock(), deadline=_deadline(elapsed=2.4))

        with pytest.raises(handler.SubmitBusy) as excinfo:
            resolve(slack_user_id=SLACK_USER, organization_id=ORG_ID)

        assert excinfo.value.reason == "no_budget"
        assert fake_web_client.instances == []

    def test_a_users_info_failure_is_submit_busy_not_identity_unresolved(
        self, bounded_env, fake_web_client, monkeypatch
    ):
        resolve = handler._production_identity_resolver(MagicMock(), deadline=_deadline())
        monkeypatch.setattr(fake_web_client, "response", TimeoutError("read timed out"))

        with pytest.raises(handler.SubmitBusy) as excinfo:
            resolve(slack_user_id=SLACK_USER, organization_id=ORG_ID)

        assert excinfo.value.reason == "users_info_failed"
        assert isinstance(excinfo.value.__cause__, TimeoutError)

    def test_a_profile_without_email_is_still_identity_unresolved(self, bounded_env, fake_web_client, monkeypatch):
        resolve = handler._production_identity_resolver(MagicMock(), deadline=_deadline())
        monkeypatch.setattr(fake_web_client, "response", {"user": {"profile": {}}})

        with pytest.raises(handler.IdentityUnresolved) as excinfo:
            resolve(slack_user_id=SLACK_USER, organization_id=ORG_ID)

        assert excinfo.value.reason == "corporate_identity_unavailable"
        assert len(fake_web_client.instances[0].users_info_calls) == 1


class TestCreateFromBoundaryReturnsTheRecordAndWritesNothingBeforeTheChecks:
    """Spec §4.2/§6.2: ``create_from_boundary`` posts nothing, and every check
    (identity, subject comparison, preflight, policy floor) precedes the first
    authority write."""

    def _call(self, deps, *, shown_subject=SUBJECT, deadline=None):
        return handler.create_from_boundary(
            fields=handler.parse_submission(_github_view_body()),
            verified_actor_id=SLACK_USER,
            deps=deps,
            shown_subject=shown_subject,
            now=deps.now,
            deadline=deadline,
        )

    def test_it_returns_the_record_and_posts_nothing(self):
        deps = _Deps()

        record = self._call(deps)

        assert record.intent.role == "write"
        assert deps.create_request.call_args.kwargs["now"] == deps.now
        deps.post_confirmation.assert_not_called()

    def test_a_different_subject_id_raises_before_preflight_and_any_write(self):
        deps = _Deps()

        with pytest.raises(handler.SubjectMismatch) as raised:
            self._call(deps, shown_subject={"github_user_id": "OTHER", "github_login": "other"})

        assert (raised.value.shown_id, raised.value.bound_id) == ("OTHER", GITHUB_USER_ID)
        deps.read_entitlement.assert_not_called()
        deps.load_inputs.assert_not_called()
        deps.create_request.assert_not_called()

    def test_a_login_only_difference_proceeds(self):
        deps = _Deps()

        self._call(deps, shown_subject={"github_user_id": GITHUB_USER_ID, "github_login": "renamed"})

        deps.create_request.assert_called_once()

    def test_a_json_integer_id_equal_to_the_bound_id_is_not_a_mismatch(self):
        deps = _Deps(resolve_identity=MagicMock(return_value=_resolution(_identity_with_id("1234"))))

        self._call(deps, shown_subject={"github_user_id": 1234, "github_login": GITHUB_LOGIN})

        deps.create_request.assert_called_once()

    def test_an_exhausted_budget_raises_busy_before_load_inputs(self):
        deps = _Deps()

        with pytest.raises(handler.SubmitBusy) as raised:
            self._call(deps, deadline=_deadline(elapsed=2.0))

        assert raised.value.reason == "policy_floor"
        deps.load_inputs.assert_not_called()
        deps.create_request.assert_not_called()


def _identity_with_id(github_user_id: str) -> VerifiedGitHubIdentity:
    return VerifiedGitHubIdentity(
        actor_id=SLACK_USER,
        github_user_id=github_user_id,
        github_login=GITHUB_LOGIN,
        evidence_ref=f"saml:{EMAIL}",
    )


class TestTheOrganizationReachesEverySnapshotReader:
    """The organization is a per-call input to every snapshot reader, not a
    value the reader recovers on its own. Each fake RECORDS what it received
    and the test body asserts it, so a seam that dropped or hardcoded the
    organization fails here."""

    @staticmethod
    def _record_identity_reads(monkeypatch):
        seen: list = []

        def _read(store, **kwargs):
            seen.append(kwargs)
            return object()

        def _resolve(snapshot, *, corporate_identity, now, config):
            del snapshot, corporate_identity, now, config
            return type(
                "Resolved",
                (),
                {"blocked_reason": None, "github_user_id": GITHUB_USER_ID, "github_login": GITHUB_LOGIN},
            )()

        monkeypatch.setattr("src.github_jit.identity.read_identity_snapshot", _read)
        monkeypatch.setattr("src.github_jit.identity.resolve_identity_from_snapshot", _resolve)
        return seen

    def test_the_slack_resolver_reads_the_identity_snapshot_of_its_organization(self, monkeypatch):
        seen = self._record_identity_reads(monkeypatch)
        client = MagicMock()
        client.users_info.return_value = {"ok": True, "user": {"profile": {"email": "dana@acme.example"}}}

        resolve = handler._production_identity_resolver(MagicMock(), slack_client_factory=lambda: client)
        resolve(slack_user_id="U1", organization_id="ORG-SLACK")

        assert seen == [{"organization_id": "ORG-SLACK"}]

    def test_the_web_resolver_reads_the_identity_snapshot_of_its_organization(self, monkeypatch):
        seen = self._record_identity_reads(monkeypatch)

        handler._web_identity_resolver(MagicMock())(
            corporate_identity="dana@example.test", organization_id="ORG-WEB", surface="web"
        )

        assert seen == [{"organization_id": "ORG-WEB"}]

    def test_display_context_asks_for_the_name_in_the_intents_organization(self):
        deps = _Deps(read_repository_name=MagicMock(return_value="repo"))
        record = MagicMock()
        record.intent.repository_id = "R1"
        record.intent.organization_id = "ORG-INTENT"
        record.evaluation = {}

        handler.display_context(record, deps)

        deps.read_repository_name.assert_called_once_with("R1", organization_id="ORG-INTENT")

    def test_the_default_bundle_passes_the_callers_organization_to_every_reader(self, monkeypatch):
        calls: list = []
        monkeypatch.setenv("GITHUB_ORGANIZATIONS", "4242:acmesecurity,5151:acme-playground")
        monkeypatch.setenv("GITHUB_CATALOG_TABLE", "T")
        monkeypatch.setattr(
            "src.github_jit.catalog.read_catalog_snapshot", lambda store, **kw: calls.append(("catalog", kw))
        )

        bundle = handler.default_deps()
        bundle.read_catalog(organization_id="5151")

        assert (bundle.organization_id, bundle.organizations.ids) == ("4242", ("4242", "5151"))
        assert calls == [("catalog", {"organization_id": "5151"})]


class TestTheWebBoundaryBundleTakesTheOrganizationPerCall:
    def test_web_boundary_deps_reads_the_catalog_of_the_requested_organization(self, monkeypatch):
        calls: list = []
        for name in (
            "GITHUB_CATALOG_TABLE",
            "GITHUB_AUTHORITY_TABLE",
            "GITHUB_AUTHORITY_AUDIT_TABLE",
            "EVIDENCE_REPLAY_TABLE",
        ):
            monkeypatch.setenv(name, "T")
        monkeypatch.setenv("GITHUB_ORGANIZATIONS", "4242:acmesecurity,5151:acme-playground")
        monkeypatch.setattr(handler, "_email_surface_stores", lambda *a, **k: (MagicMock(), MagicMock(), MagicMock()))
        monkeypatch.setattr(handler, "_production_entitlement_reader", lambda region, **kw: None)
        monkeypatch.setattr("src.github_jit.catalog.read_catalog_snapshot", lambda store, **kw: calls.append(kw))

        bundle = handler.web_boundary_deps()
        bundle.read_catalog(organization_id="5151")

        assert bundle.organization_id == "4242"
        assert bundle.repository_in_catalog is not None, "bound on the web bundle too (the web routes need it)"
        assert bundle.repository_record is not None, "the email create refuses without the record seam"
        assert calls == [{"organization_id": "5151"}]


class TestRepositoryRecordReaderCatalogGate:
    """Review A11: the email surfaces must tell "not published" (503) from "not in the catalog" (400)."""

    def test_an_unpublished_catalog_raises_for_the_record_reader_only(self, monkeypatch):
        def not_published(store, kind, *, organization_id):
            raise SnapshotNotPublished(organization_id)

        monkeypatch.setattr("src.github_jit.catalog.read_current_pointer", not_published)
        store = MagicMock()
        record = handler._catalog_record_reader(store)
        with pytest.raises(SnapshotNotPublished):
            record(organization_id="4242", repository_id="1")
        assert handler.is_catalog_not_published(SnapshotNotPublished("4242"))

        # The Slack path's membership reader keeps answering False for the same state.
        assert handler._catalog_membership_reader(store)(organization_id="4242", repository_id="1") is False

    def test_a_pointer_naming_another_organization_is_still_none(self, monkeypatch):
        from src.github_jit.catalog import SnapshotOrganizationMismatch

        def mismatch(store, kind, *, organization_id):
            raise SnapshotOrganizationMismatch("other")

        monkeypatch.setattr("src.github_jit.catalog.read_current_pointer", mismatch)
        assert handler._catalog_record_reader(MagicMock())(organization_id="4242", repository_id="1") is None
