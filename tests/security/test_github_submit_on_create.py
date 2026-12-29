"""GitHub JIT submit-on-create: the modal submit verifies, claims, creates and commits.

The shared backend for the submit-on-create tests (Tasks 8, 9 and 10 reuse it): the
moto ``_Harness`` and ``_wire_boundary`` from the decision-dispatch tests, plus a
``github_jit.Deps`` whose ``create_request`` is the REAL authority over the harness
stores. Only the resolver, the entitlement read and the policy inputs are faked, so
a passing test proves the real claim, create, read-back and commit sequence.
"""

from __future__ import annotations

import contextlib
import dataclasses
import json
import logging
import types
from unittest import mock
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

import boto3
import pytest
from botocore.exceptions import BotoCoreError, ClientError
from moto import mock_aws

import src.app_identity_boundary as boundary
from src.core.flags import env_var_name
from src.github_jit import authority, pending
from src.github_jit.models import VerifiedGitHubIdentity
from src.github_jit.org_config import GitHubOrganization, OrganizationConfig
from src.handlers import github_jit
from src.security import slack_gateway
from src.security.deadline import Deadline
from src.security.evidence import Action, action_binding_digest, intent_digest
from src.security.modal_metadata import derive_metadata_key, mint_metadata
from src.security.slack_rendering import ACK_TEXT
from src.security.store import ClaimLost, CoCommitConflict, EvidenceReplayStore, ReplayStoreError
from src.security.view_submission_identity import view_claim_key
from tests.github_jit.policy_fixtures import allow_all_inputs
from tests.github_jit.test_grant import GH_LOGIN, ORG_ID, REPO_ID
from tests.github_jit.test_grant import GH_USER_ID as GH_ID
from tests.security.test_decision_dispatch import (
    AUTHORITY_TABLE,
    INTENT_ID as SEEDED_INTENT_ID,
    REPLAY_TABLE,
    SIGNING_SECRET,
    WORKSPACE,
    _Harness,
    _wire_boundary,
)
from tests.security.test_slack_boundary import _slack_event

REQUESTER = "U_REQUESTER"
EMAIL = "alice@acme.example"
EMPTY_200 = {"statusCode": 200, "body": "", "headers": {}}
API_APP_ID = "A_CLOUDACCESS"
ORG_B = "100000002"
TWO_ORGS = OrganizationConfig(
    (GitHubOrganization(ORG_ID, "acmesecurity"), GitHubOrganization(ORG_B, "acme-playground"))
)
#: Org A's catalog holds REPO_ID; org B's holds only REPO_B. Neither contains the other's.
CATALOG_MEMBERS = {(ORG_ID, REPO_ID), (ORG_B, "512400777")}


# ---------------------------------------------------------------------------
# the shared backend
# ---------------------------------------------------------------------------


def submit_deps(harness, *, requires_human, resolved=(GH_ID, GH_LOGIN), **overrides) -> github_jit.Deps:
    """A real ``Deps`` over the harness: the REAL authority, a faked resolver and policy."""

    def _resolve(*, slack_user_id, organization_id):
        identity = VerifiedGitHubIdentity(
            actor_id=slack_user_id,
            github_user_id=resolved[0],
            github_login=resolved[1],
            evidence_ref=f"saml:{EMAIL}",
        )
        return github_jit.SlackRequesterResolution(identity, EMAIL)

    def _load_inputs(*, role, requester_email):
        return allow_all_inputs(
            policy_store=harness.policy_store,
            requires_human=requires_human,
            requester_email=requester_email,
            expected_email=EMAIL,
            repository_id=REPO_ID,
            now=datetime.now(UTC),
        )

    def _create(**kwargs):
        return authority.create_request(store=harness.authority, replay_store=harness.replay, **kwargs)

    deps = github_jit.Deps(
        resolve_identity=_resolve,
        read_catalog=None,
        load_inputs=_load_inputs,
        create_request=_create,
        post_confirmation=None,
        read_entitlement=lambda **_: None,
        read_prior=None,
        organization_id=ORG_ID,
        organizations=TWO_ORGS,
        repository_in_catalog=lambda *, organization_id, repository_id: (
            (organization_id, repository_id) in CATALOG_MEMBERS
        ),
        now=boundary._now(),
        read_approval_channel=lambda: "C0APPROVALS",
        read_repository_name=lambda _id, *, organization_id: "repo",
        mint_modal_metadata=lambda **kwargs: mint_metadata(key=derive_metadata_key(SIGNING_SECRET), **kwargs),
    )
    return dataclasses.replace(deps, **overrides)


def install_deps(harness, monkeypatch, *, requires_human, resolved=(GH_ID, GH_LOGIN), **overrides) -> github_jit.Deps:
    """Patch ``boundary_deps`` to the shared bundle; returns it so a test can wrap one seam."""
    deps = submit_deps(harness, requires_human=requires_human, resolved=resolved, **overrides)
    monkeypatch.setattr(github_jit, "boundary_deps", lambda **_: deps)
    return deps


@contextlib.contextmanager
def open_backend(monkeypatch, *, requires_human=False):
    with mock_aws():
        harness = _Harness()
        harness.boundary, harness.lambda_, harness.slack = _wire_boundary(harness, monkeypatch)
        monkeypatch.setenv(env_var_name("github_jit.accept_requests"), "true")
        install_deps(harness, monkeypatch, requires_human=requires_human)
        yield harness


@pytest.fixture
def harness(monkeypatch):
    with open_backend(monkeypatch) as opened:
        yield opened


def mint_blob(
    *,
    view_id="V1",
    actor=REQUESTER,
    shown=(GH_ID, GH_LOGIN),
    issued_at=None,
    organization_id=ORG_ID,
    key=None,
) -> dict:
    return mint_metadata(
        key=key or derive_metadata_key(SIGNING_SECRET),
        organization_id=organization_id,
        shown_subject={"github_user_id": shown[0], "github_login": shown[1]},
        actor_id=actor,
        view_id=view_id,
        issued_at=int(boundary._now().timestamp()) if issued_at is None else issued_at,
    )


def build_document(
    *,
    view_id="V1",
    repository_id=REPO_ID,
    metadata=None,
    actor=REQUESTER,
    mac_actor=None,
    shown=(GH_ID, GH_LOGIN),
    justification="incident 4821",
    drop=(),
) -> dict:
    if metadata is None:
        metadata = mint_blob(view_id=view_id, actor=mac_actor or actor, shown=shown)
    document = {
        "type": "view_submission",
        "team": {"id": WORKSPACE},
        "api_app_id": API_APP_ID,
        "user": {"id": actor, "team_id": WORKSPACE},
        "trigger_id": "TRIGGER-SUBMIT",
        "view": {
            "id": view_id,
            "callback_id": "details_submit_modal",
            "private_metadata": json.dumps(metadata),
            "state": {
                "values": {
                    "repository_block": {"repository_select": {"selected_option": {"value": repository_id}}},
                    "role_block": {"role_select": {"selected_option": {"value": "write"}}},
                    "duration_block": {"duration_select": {"selected_option": {"value": "4"}}},
                    "justification_block": {"justification_input": {"value": justification}},
                }
            },
        },
    }
    for path in drop:
        container = document
        *parents, leaf = path.split(".")
        for parent in parents:
            container = container[parent]
        container.pop(leaf)
    return document


class _Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def deadline(self) -> Deadline:
        return Deadline.start(0.0, clock=self)


def signed_submit(*, deadline=None, **kwargs) -> dict:
    """Drive the boundary on a FROZEN clock unless a test passes its own deadline.

    The real-clock default would make every outcome depend on the runner not
    stalling for ~1 s (POLICY_FLOOR_SECONDS); tests of the deadline pass theirs.
    """
    body = urlencode({"payload": json.dumps(build_document(**kwargs))}).encode()
    event = _slack_event(body)
    if deadline is None:
        deadline = _Clock().deadline()
    return boundary.handle_slack_request(event, deadline=deadline)


def claim_key_for(*, view_id="V1", actor=REQUESTER) -> str:
    return view_claim_key(build_document(view_id=view_id, actor=actor), actor_id=actor)


# -- reading the harness -------------------------------------------------------


def _scan(table_name: str) -> list[dict]:
    table = boto3.resource("dynamodb", region_name="us-east-1").Table(table_name)
    items = table.scan()["Items"]
    return items


def authority_keys(harness) -> set[tuple[str, str]]:
    return {(item["pk"], item["sk"]) for item in _scan(AUTHORITY_TABLE)}


def replay_keys(harness) -> set[str]:
    return {item["replay_key"] for item in _scan(REPLAY_TABLE)}


def created_intent_ids(harness) -> list[str]:
    return sorted(
        item["intent_id"]
        for item in _scan(AUTHORITY_TABLE)
        if item["sk"] == "INTENT" and item["intent_id"] != SEEDED_INTENT_ID
    )


def only_intent(harness) -> str:
    (intent_id,) = created_intent_ids(harness)
    return intent_id


def submission_count(harness) -> int:
    return sum(1 for item in _scan(AUTHORITY_TABLE) if item["sk"] == "EVIDENCE#submission")


def followups(harness) -> list[str]:
    payloads = [json.loads(call["Payload"]) for call in harness.lambda_.calls]
    return [p["intent_id"] for p in payloads if p.get("action") == "github_jit_followup"]


def receipt_posts(harness) -> list[dict]:
    """The ``json`` argument of every ``chat.postMessage`` the boundary made."""
    return [kwargs["json"] for method, kwargs in harness.slack.calls if method == "chat.postMessage"]


def authority_invokes(harness) -> list[str]:
    payloads = [
        json.loads(call["Payload"])
        for call in harness.lambda_.calls
        if call["FunctionName"] == "cloud-access-bot-github-authority"
    ]
    return [p["intent_id"] for p in payloads]


def refusal_text(response: dict) -> str:
    assert response["statusCode"] == 200
    document = json.loads(response["body"])
    assert document["response_action"] == "update"
    return document["view"]["blocks"][0]["text"]["text"]


def errors_text(response: dict) -> str:
    assert response["statusCode"] == 200
    document = json.loads(response["body"])
    assert document["response_action"] == "errors"
    (text,) = document["errors"].values()
    return text


def _wrapping_create(harness, deps, *, after=None, before=None):
    real = deps.create_request

    def _create(**kwargs):
        if before:
            before()
        record = real(**kwargs)
        if after:
            return after(record) or record
        return record

    return _create


# ---------------------------------------------------------------------------
# the commit
# ---------------------------------------------------------------------------


def test_an_auto_route_submit_commits_submission_and_dispatch_pending(harness):
    assert signed_submit() == EMPTY_200

    intent_id = only_intent(harness)
    submission = harness.authority.read_evidence(intent_id, "submission")
    assert submission["source"] == "modal"
    assert submission["route"] == "execute"
    assert harness.authority.read_pending(intent_id)["phase"] == "dispatch"
    claim = harness.replay.read_claim(claim_key_for())
    assert claim["state"] == "complete"
    assert claim["result"]["intent_id"] == intent_id
    assert harness.replay.read_claim("SUBMIT#" + intent_id) is None


def test_an_approval_route_submit_commits_a_48h_approval_pending(harness, monkeypatch):
    install_deps(harness, monkeypatch, requires_human=True)

    assert signed_submit() == EMPTY_200

    intent_id = only_intent(harness)
    submission = harness.authority.read_evidence(intent_id, "submission")
    assert submission["route"] == "approval"
    row = harness.authority.read_pending(intent_id)
    assert row["phase"] == "approval"
    submitted_at = datetime.fromisoformat(submission["submitted_at"])
    assert row["approval_deadline"] == pending.iso(submitted_at + timedelta(hours=48))


def test_the_submission_evidence_has_exactly_the_modal_shape(harness):
    signed_submit()

    intent_id = only_intent(harness)
    evidence = harness.authority.read_evidence(intent_id, "submission")
    stored = harness.authority.read_intent_for_action(intent_id)
    assert set(evidence) == {
        "source",
        "actor_id",
        "binding_digest",
        "body_sha256",
        "route",
        "submitted_at",
        "view_claim_key",
        "shown_subject",
        "metadata_issued_at",
    }
    assert evidence["binding_digest"] == action_binding_digest(
        action=Action.SUBMIT, intent_id=intent_id, intent_digest_value=intent_digest(stored.intent)
    )
    assert evidence["actor_id"] == REQUESTER
    assert evidence["view_claim_key"] == claim_key_for()
    assert evidence["shown_subject"] == {"github_user_id": GH_ID, "github_login": GH_LOGIN}
    assert len(evidence["body_sha256"]) == 64
    datetime.fromisoformat(evidence["submitted_at"])


def test_a_replayed_body_creates_one_intent_and_refires_f(harness):
    document = build_document()
    body = urlencode({"payload": json.dumps(document)}).encode()
    assert boundary.handle_slack_request(_slack_event(body)) == EMPTY_200
    intent_id = only_intent(harness)
    before = len(followups(harness))

    assert boundary.handle_slack_request(_slack_event(body)) == EMPTY_200

    assert created_intent_ids(harness) == [intent_id]
    assert followups(harness)[before:] == [intent_id]


def test_an_edited_resubmit_of_the_same_view_submits_once(harness):
    assert signed_submit() == EMPTY_200
    intent_id = only_intent(harness)

    assert signed_submit(justification="a different reason") == EMPTY_200

    assert created_intent_ids(harness) == [intent_id]
    assert submission_count(harness) == 1
    assert harness.authority.read_intent_for_action(intent_id).intent.justification == "incident 4821"


def test_a_different_view_is_a_second_submitted_request(harness):
    assert signed_submit(view_id="V1") == EMPTY_200
    assert signed_submit(view_id="V2") == EMPTY_200

    assert len(created_intent_ids(harness)) == 2
    assert submission_count(harness) == 2


def test_a_resubmit_while_the_first_holds_the_claim_keeps_the_form_open(harness):
    from src.security.store import EvidenceReplayStore

    key = claim_key_for()
    other = EvidenceReplayStore(table_name=REPLAY_TABLE, region_name="us-east-1")
    other.begin_claim(key, claimant="the-other-invocation", now=boundary._now())
    intents_before = authority_keys(harness)

    response = signed_submit()

    assert errors_text(response) == boundary.GITHUB_SUBMIT_IN_PROGRESS_MESSAGE
    assert authority_keys(harness) == intents_before
    assert created_intent_ids(harness) == []

    other.complete_claim(
        key,
        claimant="the-other-invocation",
        result={"route": "execute", "intent_id": "gh_other"},
        now=boundary._now(),
    )
    before = len(followups(harness))

    assert signed_submit() == EMPTY_200
    assert followups(harness)[before:] == ["gh_other"]


# ---------------------------------------------------------------------------
# every exit before the commit releases the view claim
# ---------------------------------------------------------------------------


def _assert_released(harness, key):
    claim = harness.replay.read_claim(key)
    assert claim is not None, "the claim must have been taken before the refusal"
    assert claim["state"] == "pending"
    assert claim.get("released_reason"), "a pre-commit exit must release the view claim"


@pytest.mark.parametrize(
    "refusal",
    [
        "identity_unresolved",
        "subject_mismatch",
        "preflight",
        "policy_blocked",
        "identity_inconsistent",
        "submit_busy",
    ],
)
def test_every_pre_commit_refusal_releases_the_view_claim(harness, monkeypatch, refusal):
    from src.github_jit.policy import PolicyBlocked

    def _raiser(exception):
        def _raise(**_):
            raise exception

        return _raise

    if refusal == "identity_unresolved":
        install_deps(
            harness,
            monkeypatch,
            requires_human=False,
            resolve_identity=_raiser(github_jit.IdentityUnresolved("corporate_identity_unavailable")),
        )
    elif refusal == "subject_mismatch":
        install_deps(harness, monkeypatch, requires_human=False, resolved=("99999", "someone-else"))
    elif refusal == "preflight":
        install_deps(
            harness,
            monkeypatch,
            requires_human=False,
            read_entitlement=lambda **_: types.SimpleNamespace(baseline=types.SimpleNamespace(known=False)),
        )
    elif refusal == "policy_blocked":
        install_deps(
            harness,
            monkeypatch,
            requires_human=False,
            create_request=_raiser(PolicyBlocked("requester_inactive", "inactive")),
        )
    elif refusal == "identity_inconsistent":
        install_deps(
            harness,
            monkeypatch,
            requires_human=False,
            create_request=_raiser(authority.RequesterIdentityInconsistent("mismatch")),
        )
    else:
        install_deps(
            harness,
            monkeypatch,
            requires_human=False,
            resolve_identity=_raiser(github_jit.SubmitBusy("users_info_failed")),
        )

    response = signed_submit()

    assert json.loads(response["body"])["response_action"] in {"update", "errors"}
    _assert_released(harness, claim_key_for())
    assert submission_count(harness) == 0

    install_deps(harness, monkeypatch, requires_human=False)
    assert signed_submit() == EMPTY_200, "a released claim must not answer the resubmit as still in progress"


def test_an_unexpected_exception_before_commit_releases_then_raises(harness, monkeypatch):
    def _boom(**_):
        raise RuntimeError("boom")

    install_deps(harness, monkeypatch, requires_human=False, create_request=_boom)

    with pytest.raises(RuntimeError, match="boom"):
        signed_submit()

    _assert_released(harness, claim_key_for())


# ---------------------------------------------------------------------------
# the metadata MAC: no claim, no write
# ---------------------------------------------------------------------------


def _metadata_for(case: str) -> dict:
    now = int(boundary._now().timestamp())
    subject = {"github_user_id": GH_ID, "github_login": GH_LOGIN}
    if case == "general_lambda_fake_no_mac":
        return {
            "cloud_provider": "github",
            "organization_id": ORG_ID,
            "shown_subject": subject,
            "issued_at": now,
        }
    if case == "wrong_mac":
        return {**mint_blob(), "mac": "0" * 64}
    if case == "other_view_id":
        return mint_blob(view_id="V_OTHER")
    if case == "other_actor":
        return mint_blob(actor="U_OTHER")
    if case == "expired":
        return mint_blob(issued_at=now - 7200)
    if case == "future":
        return mint_blob(issued_at=now + 3600)
    if case == "old_code":
        return {"cloud_provider": "github", "organization_id": ORG_ID}
    raise AssertionError(case)


_METADATA_REASON = {
    "general_lambda_fake_no_mac": "missing",
    "old_code": "missing",
    "wrong_mac": "bad_mac",
    "other_view_id": "bad_mac",
    "other_actor": "bad_mac",
    "expired": "expired",
    "future": "expired",
}


@pytest.mark.parametrize(
    "case",
    [
        "general_lambda_fake_no_mac",
        "wrong_mac",
        "other_view_id",
        "other_actor",
        "expired",
        "future",
        "old_code",
    ],
)
def test_a_metadata_failure_is_refused_with_no_claim_and_no_write(harness, caplog, case):
    authority_before = authority_keys(harness)
    replay_before = replay_keys(harness)

    with caplog.at_level(logging.INFO):
        response = signed_submit(metadata=_metadata_for(case))

    assert refusal_text(response) == boundary.GITHUB_FORM_STALE_MESSAGE
    assert harness.replay.read_claim(claim_key_for()) is None
    assert authority_keys(harness) == authority_before
    assert replay_keys(harness) == replay_before
    expected_reason = _METADATA_REASON[case]
    assert [m for m in caplog.messages if "github_jit.submission.metadata_rejected" in m] == [
        f"github_jit.submission.metadata_rejected reason={expected_reason}"
    ]


def test_a_fake_modal_without_an_organization_is_refused_unreadable_with_no_claim_no_write(harness):
    authority_before = authority_keys(harness)
    replay_before = replay_keys(harness)

    response = signed_submit(metadata={"cloud_provider": "github"})

    assert "could not be read" in refusal_text(response)
    assert authority_keys(harness) == authority_before
    assert replay_keys(harness) == replay_before


def test_old_code_metadata_is_refused_as_stale_not_unreadable(harness, caplog):
    for metadata in (
        {"cloud_provider": "github", "organization_id": ORG_ID},
        {**mint_blob(), "shown_subject": "not-a-dict"},
    ):
        caplog.clear()
        with caplog.at_level(logging.INFO):
            text = refusal_text(signed_submit(metadata=metadata))
        assert text == boundary.GITHUB_FORM_STALE_MESSAGE
        assert "could not be read" not in text
        assert "github_jit.submission.metadata_rejected reason=missing" in caplog.messages


# ---------------------------------------------------------------------------
# the shown subject
# ---------------------------------------------------------------------------


def test_a_subject_id_mismatch_refuses_before_any_authority_write(harness, monkeypatch, caplog):
    install_deps(harness, monkeypatch, requires_human=False, resolved=("424242", "bound-login"))
    authority_before = authority_keys(harness)

    with caplog.at_level(logging.INFO):
        response = signed_submit()

    text = refusal_text(response)
    assert GH_LOGIN in text and GH_ID in text
    assert "bound-login" in text and "424242" in text
    assert "Nothing was requested" in text
    assert authority_keys(harness) == authority_before
    mismatch = [m for m in caplog.messages if "github_jit.submission.subject_mismatch" in m]
    assert len(mismatch) == 1
    assert GH_ID in mismatch[0] and "424242" in mismatch[0]


def test_a_login_only_rename_proceeds_and_logs(harness, monkeypatch, caplog):
    install_deps(harness, monkeypatch, requires_human=False, resolved=(GH_ID, "renamed-login"))

    with caplog.at_level(logging.INFO):
        response = signed_submit()

    assert response == EMPTY_200
    intent = harness.authority.read_intent_for_action(only_intent(harness)).intent
    assert intent.identity.github_login == "renamed-login"
    assert any("github_jit.submission.subject_login_changed" in m for m in caplog.messages)


def test_metadata_never_becomes_the_subject(harness, monkeypatch):
    install_deps(harness, monkeypatch, requires_human=False, resolved=("B-ID", "b-login"))

    response = signed_submit(shown=("A-ID", "a-login"))

    assert "Nothing was requested" in refusal_text(response)
    assert created_intent_ids(harness) == []


def test_a_shown_id_that_differs_only_in_json_type_is_not_a_mismatch(harness):
    metadata = mint_metadata(
        key=derive_metadata_key(SIGNING_SECRET),
        organization_id=ORG_ID,
        shown_subject={"github_user_id": int(GH_ID), "github_login": GH_LOGIN},
        actor_id=REQUESTER,
        view_id="V1",
        issued_at=int(boundary._now().timestamp()),
    )

    assert signed_submit(metadata=metadata) == EMPTY_200
    assert len(created_intent_ids(harness)) == 1


def test_a_submit_on_a_slightly_skewed_clock_verifies(harness):
    now = int(boundary._now().timestamp())

    assert signed_submit(view_id="V_AHEAD", metadata=mint_blob(view_id="V_AHEAD", issued_at=now + 30)) == EMPTY_200
    assert signed_submit(view_id="V_BEHIND", metadata=mint_blob(view_id="V_BEHIND", issued_at=now - 3500)) == EMPTY_200

    assert len(created_intent_ids(harness)) == 2


def test_the_mismatch_message_escapes_mrkdwn_in_logins(harness, monkeypatch):
    install_deps(harness, monkeypatch, requires_human=False, resolved=("22", "a&b"))

    text = refusal_text(signed_submit(shown=("11", "<!channel>")))

    assert "&lt;!channel&gt;" in text
    assert "a&amp;b" in text
    assert "<!channel>" not in text


@pytest.mark.parametrize("drop", [("view.id",), ("api_app_id",), ("view.id", "api_app_id")])
def test_a_body_without_view_id_or_app_id_is_unreadable_not_a_500(harness, drop):
    response = signed_submit(drop=drop)

    assert "could not be read" in refusal_text(response)
    assert replay_keys(harness) == set()
    assert created_intent_ids(harness) == []


def test_the_payload_cannot_choose_the_actor(harness, monkeypatch):
    seen = {}
    deps = install_deps(harness, monkeypatch, requires_human=False)
    real_resolve = deps.resolve_identity
    real_create = deps.create_request

    def _resolve(*, slack_user_id, organization_id):
        seen["asked"] = slack_user_id
        return real_resolve(slack_user_id=slack_user_id, organization_id=organization_id)

    def _create(**kwargs):
        seen["actor"] = kwargs["verified_actor_id"]
        return real_create(**kwargs)

    monkeypatch.setattr(
        github_jit,
        "boundary_deps",
        lambda **_: dataclasses.replace(deps, resolve_identity=_resolve, create_request=_create),
    )

    from src.security import slack_ingress

    real_assert = slack_ingress.assert_slack_request

    def _assert_as_alice(event, **kwargs):
        return dataclasses.replace(real_assert(event, **kwargs), actor_id="U_ALICE")

    monkeypatch.setattr(slack_ingress, "assert_slack_request", _assert_as_alice)

    response = signed_submit(actor="U_MALICE", mac_actor="U_ALICE")

    assert response == EMPTY_200
    assert seen == {"asked": "U_ALICE", "actor": "U_ALICE"}
    intent = harness.authority.read_intent_for_action(only_intent(harness)).intent
    assert intent.actor_id == "U_ALICE"
    assert harness.authority.read_evidence(intent.intent_id, "submission")["actor_id"] == "U_ALICE"
    assert [json_args["channel"] for json_args in receipt_posts(harness)] == ["U_ALICE"], (
        "the receipt goes to the SIGNED actor, never the payload's user"
    )


# ---------------------------------------------------------------------------
# budget floors
# ---------------------------------------------------------------------------


def test_no_budget_before_the_claim_is_errors_with_no_claim(harness):
    clock = _Clock()
    deadline = clock.deadline()
    clock.now = 1.8

    response = signed_submit(deadline=deadline)

    assert errors_text(response) == boundary.GITHUB_SUBMIT_BUSY_MESSAGE
    assert harness.replay.read_claim(claim_key_for()) is None
    assert created_intent_ids(harness) == []


def test_a_slow_identity_lookup_trips_the_policy_floor_before_any_write(harness, monkeypatch):
    clock = _Clock()
    deadline = clock.deadline()
    calls = []
    deps = install_deps(harness, monkeypatch, requires_human=False)
    real_resolve = deps.resolve_identity

    def _slow(*, slack_user_id, organization_id):
        clock.now += 1.2
        return real_resolve(slack_user_id=slack_user_id, organization_id=organization_id)

    install_deps(
        harness,
        monkeypatch,
        requires_human=False,
        resolve_identity=_slow,
        load_inputs=lambda **kw: calls.append("load_inputs"),
        create_request=lambda **kw: calls.append("create_request"),
    )
    authority_before = authority_keys(harness)

    response = signed_submit(deadline=deadline)

    assert errors_text(response) == boundary.GITHUB_SUBMIT_BUSY_MESSAGE
    assert calls == []
    assert authority_keys(harness) == authority_before
    _assert_released(harness, claim_key_for())


def test_no_budget_after_create_before_commit_releases_and_errors(harness, monkeypatch):
    clock = _Clock()
    deadline = clock.deadline()
    deps = install_deps(harness, monkeypatch, requires_human=False)
    install_deps(
        harness,
        monkeypatch,
        requires_human=False,
        create_request=_wrapping_create(harness, deps, after=lambda record: clock.__setattr__("now", 1.7)),
    )

    response = signed_submit(deadline=deadline)

    assert errors_text(response) == boundary.GITHUB_SUBMIT_BUSY_MESSAGE
    _assert_released(harness, claim_key_for())
    assert submission_count(harness) == 0
    intent_id = only_intent(harness)
    assert harness.authority.read_pending(intent_id) is None


# ---------------------------------------------------------------------------
# the read-back and the commit's own refusals
# ---------------------------------------------------------------------------


def test_a_route_inconsistency_releases_and_refuses(harness, monkeypatch, caplog):
    deps = install_deps(harness, monkeypatch, requires_human=False)

    def _drop_decision(record):
        table = boto3.resource("dynamodb", region_name="us-east-1").Table(AUTHORITY_TABLE)
        table.delete_item(Key={"pk": f"INTENT#{record.intent.intent_id}", "sk": "EVIDENCE#decision"})

    install_deps(
        harness,
        monkeypatch,
        requires_human=False,
        create_request=_wrapping_create(harness, deps, after=_drop_decision),
    )

    with caplog.at_level(logging.INFO):
        response = signed_submit()

    assert refusal_text(response) == boundary.GITHUB_SUBMIT_FAILED_MESSAGE
    _assert_released(harness, claim_key_for())
    assert submission_count(harness) == 0
    assert any(r.levelno == logging.ERROR and "inconsistent_state" in r.getMessage() for r in caplog.records)


def test_an_intent_for_a_different_actor_is_refused_and_released(harness, monkeypatch, caplog):
    deps = install_deps(harness, monkeypatch, requires_human=False)

    def _other_actor(record):
        return types.SimpleNamespace(
            intent=types.SimpleNamespace(intent_id=record.intent.intent_id, actor_id="U_OTHER"),
            evaluation=record.evaluation,
        )

    install_deps(
        harness,
        monkeypatch,
        requires_human=False,
        create_request=_wrapping_create(harness, deps, after=_other_actor),
    )

    with caplog.at_level(logging.INFO):
        response = signed_submit()

    assert refusal_text(response) == boundary.GITHUB_SUBMIT_FAILED_MESSAGE
    _assert_released(harness, claim_key_for())
    assert submission_count(harness) == 0
    assert any(r.levelno == logging.ERROR for r in caplog.records)


@pytest.mark.parametrize("reason", ["busy", "inconsistent_state"])
def test_a_refused_commit_answers_busy_or_failed(harness, monkeypatch, reason):
    from src.security import submission_dispatch

    def _refuse(**_):
        raise submission_dispatch.SubmissionRefused(reason, "x")

    monkeypatch.setattr(submission_dispatch, "commit_submission", _refuse)

    response = signed_submit()

    if reason == "busy":
        assert errors_text(response) == boundary.GITHUB_SUBMIT_BUSY_MESSAGE
    else:
        assert refusal_text(response) == boundary.GITHUB_SUBMIT_FAILED_MESSAGE
    assert submission_count(harness) == 0


# ---------------------------------------------------------------------------
# the tail: receipt, then F, then A
# ---------------------------------------------------------------------------


def test_the_intent_organization_is_the_macd_organization(harness, monkeypatch):
    real_parse = github_jit.parse_submission

    def _tampered(document):
        return {**real_parse(document), "organization_id": "O_OTHER_ORG"}

    monkeypatch.setattr(github_jit, "parse_submission", _tampered)

    assert signed_submit() == EMPTY_200

    intent = harness.authority.read_intent_for_action(only_intent(harness)).intent
    assert intent.organization_id == ORG_ID


def test_the_receipt_is_buttonless_and_recorded(harness):
    assert signed_submit() == EMPTY_200

    intent_id = only_intent(harness)
    (post,) = receipt_posts(harness)
    assert post["channel"] == REQUESTER
    assert "actions" not in {block["type"] for block in post["blocks"]}
    assert "github_jit_" not in json.dumps(post)
    # The fake echoes a DM channel that differs from the user id: the coordinate and the
    # evidence must carry the channel Slack returned, which is what chat.update needs.
    assert harness.protected.lookup("C1", "111.222") == (intent_id, "confirmation")
    assert harness.protected.lookup(REQUESTER, "111.222") is None
    assert harness.authority.read_evidence(intent_id, "slack_confirmation") == {"channel": "C1", "ts": "111.222"}


def test_the_receipt_precedes_f_which_precedes_a(harness, monkeypatch):
    order: list[str] = []
    real_api_call = harness.slack.api_call
    real_invoke = harness.lambda_.invoke

    def _slack(api_method, **kwargs):
        order.append(f"slack:{api_method}")
        return real_api_call(api_method, **kwargs)

    def _invoke(**kwargs):
        order.append("F" if kwargs["FunctionName"] == "cloud-access-bot-slack-boundary" else "A")
        return real_invoke(**kwargs)

    monkeypatch.setattr(harness.slack, "api_call", _slack)
    monkeypatch.setattr(harness.lambda_, "invoke", _invoke)

    assert signed_submit() == EMPTY_200

    assert order == ["slack:chat.postMessage", "F", "A"]


def test_the_execute_route_invokes_f_and_a(harness):
    assert signed_submit() == EMPTY_200

    intent_id = only_intent(harness)
    assert followups(harness) == [intent_id]
    assert authority_invokes(harness) == [intent_id]
    assert receipt_posts(harness)[0]["blocks"][0]["text"]["text"] == ACK_TEXT["submitted_auto"]


def test_the_approval_route_invokes_f_and_never_a(harness, monkeypatch):
    install_deps(harness, monkeypatch, requires_human=True)

    assert signed_submit() == EMPTY_200

    intent_id = only_intent(harness)
    assert followups(harness) == [intent_id]
    assert authority_invokes(harness) == []
    assert receipt_posts(harness)[0]["blocks"][0]["text"]["text"] == ACK_TEXT["submitted_approval"]


def test_a_replay_does_not_post_a_second_receipt(harness):
    body = urlencode({"payload": json.dumps(build_document())}).encode()
    assert boundary.handle_slack_request(_slack_event(body)) == EMPTY_200
    assert len(receipt_posts(harness)) == 1
    authority_before = len(authority_invokes(harness))

    assert boundary.handle_slack_request(_slack_event(body)) == EMPTY_200

    assert len(receipt_posts(harness)) == 1
    assert len(authority_invokes(harness)) == authority_before, "a replay only refires F"


def test_a_failed_receipt_post_never_unwinds_the_commit_and_still_invokes_f_and_a(harness, caplog):
    harness.slack.raise_on("chat.postMessage")

    with caplog.at_level(logging.INFO):
        response = signed_submit()

    assert refusal_text(response) == boundary.GITHUB_SUBMITTED_NO_STATUS_MESSAGE
    intent_id = only_intent(harness)
    assert harness.authority.read_pending(intent_id)["phase"] == "dispatch"
    assert harness.authority.read_evidence(intent_id, "slack_confirmation") is None
    assert followups(harness) == [intent_id]
    assert authority_invokes(harness) == [intent_id]
    assert any("github_jit.submission.receipt_not_posted" in m and "SlackApiError" in m for m in caplog.messages)


def test_an_unrecorded_receipt_is_neutralised_once_and_the_tail_still_runs(harness, monkeypatch, caplog):
    def _no_record(*args, **kwargs):
        from botocore.exceptions import ClientError

        raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, "PutItem")

    monkeypatch.setattr(harness.protected, "record", _no_record)

    with caplog.at_level(logging.INFO):
        response = signed_submit()

    assert refusal_text(response) == boundary.GITHUB_SUBMITTED_NO_STATUS_MESSAGE
    intent_id = only_intent(harness)
    assert harness.authority.read_evidence(intent_id, "slack_confirmation") is None
    updates = [kwargs["json"] for method, kwargs in harness.slack.calls if method == "chat.update"]
    assert len(updates) == 1
    assert updates[0]["channel"] == "C1" and updates[0]["ts"] == "111.222"
    assert updates[0]["text"] == slack_gateway.GITHUB_RECEIPT_NEUTRALISED_TEXT
    assert followups(harness) == [intent_id]
    assert authority_invokes(harness) == [intent_id]
    assert any(r.levelno == logging.ERROR and "receipt_record_failed" in r.getMessage() for r in caplog.records)


def test_signed_submit_is_immune_to_a_slow_runner(harness, slow_runner):
    """A >1 s stall after receipt must not turn a normal submit into "Busy"."""
    response = signed_submit()

    assert response == EMPTY_200
    assert submission_count(harness) == 1


def test_a_failed_neutralise_never_unwinds_the_commit(harness, monkeypatch, caplog):
    def _no_record(*args, **kwargs):
        from botocore.exceptions import ClientError

        raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, "PutItem")

    monkeypatch.setattr(harness.protected, "record", _no_record)
    harness.slack.raise_on("chat.update")

    with caplog.at_level(logging.INFO):
        response = signed_submit()

    assert refusal_text(response) == boundary.GITHUB_SUBMITTED_NO_STATUS_MESSAGE
    intent_id = only_intent(harness)
    assert followups(harness) == [intent_id]
    assert any("github_jit.submission.receipt_neutralise_failed" in m for m in caplog.messages)


def test_the_receipt_context_is_built_before_the_post_timeout_is_taken(harness, monkeypatch):
    clock = _Clock()
    deadline = clock.deadline()

    def _slow_name(_repository_id, *, organization_id):
        clock.now = 1.9  # the budget is spent by the catalog read, after the commit
        return "repo"

    install_deps(harness, monkeypatch, requires_human=False, read_repository_name=_slow_name)

    assert refusal_text(signed_submit(deadline=deadline)) == boundary.GITHUB_SUBMITTED_NO_STATUS_MESSAGE

    assert receipt_posts(harness) == [], "a post whose timeout is taken before the slow reads could overrun"
    intent_id = only_intent(harness)
    assert followups(harness) == [intent_id], "F is always attempted"
    assert authority_invokes(harness) == [], "A is skipped when the budget is short"


def test_no_slack_budget_after_commit_skips_the_receipt_and_still_invokes_f(harness, monkeypatch):
    clock = _Clock()
    deadline = clock.deadline()
    monkeypatch.setattr(boundary, "_post_commit_deadline_hook", lambda d: clock.__setattr__("now", 1.9))

    assert refusal_text(signed_submit(deadline=deadline)) == boundary.GITHUB_SUBMITTED_NO_STATUS_MESSAGE

    assert receipt_posts(harness) == []
    assert followups(harness) == [only_intent(harness)]


def test_no_slack_budget_after_commit_does_not_spend_it_on_the_display_reads(harness, monkeypatch):
    clock = _Clock()
    deadline = clock.deadline()
    monkeypatch.setattr(boundary, "_post_commit_deadline_hook", lambda d: clock.__setattr__("now", 1.9))
    reads: list = []
    monkeypatch.setattr(github_jit, "display_context", lambda *args, **kwargs: reads.append(args))

    assert refusal_text(signed_submit(deadline=deadline)) == boundary.GITHUB_SUBMITTED_NO_STATUS_MESSAGE

    assert reads == [], "the catalog/config reads (up to ~1.5 s each) are skipped when there is no Slack budget"
    assert receipt_posts(harness) == []
    assert followups(harness) == [only_intent(harness)]


# ---------------------------------------------------------------------------
# the failure matrix: transport errors, unknown commit outcome, receipt and record failures
# ---------------------------------------------------------------------------

_TRANSPORT_FAULTS = {
    "client_error": lambda: ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow"}}, "GetItem"),
    "botocore_error": lambda: BotoCoreError(),
    "claim_lost": lambda: ClaimLost("x"),
    "co_commit_conflict": lambda: CoCommitConflict("x"),
    "replay_store_error": lambda: ReplayStoreError("x"),
}


def _cancelled(*codes: str) -> ClientError:
    """What DynamoDB raises for a cancelled ``TransactWriteItems``, with the per-item reasons."""
    return ClientError(
        {
            "Error": {"Code": "TransactionCanceledException", "Message": "cancelled"},
            "CancellationReasons": [{"Code": code} for code in codes],
        },
        "TransactWriteItems",
    )


class _FaultyTransactClient:
    """Wraps a store's low-level client; ``on_commit`` replaces ``complete_claim``'s transaction
    (the only call carrying co-committed items) and may still run the real one."""

    def __init__(self, real, on_commit):
        self._real = real
        self._on_commit = on_commit

    def transact_write_items(self, **kwargs):
        if len(kwargs["TransactItems"]) > 1:
            return self._on_commit(self._real, kwargs)
        return self._real.transact_write_items(**kwargs)

    def __getattr__(self, name):
        return getattr(self._real, name)


def fault_view_claim_commit(monkeypatch, on_commit):
    """Every ``EvidenceReplayStore`` built from now on (the view-claim store the boundary builds
    per request; ``harness.replay`` already exists) faults its co-committing transaction."""
    real_init = EvidenceReplayStore.__init__

    def _init(self, *args, **kwargs):
        real_init(self, *args, **kwargs)
        self._client = _FaultyTransactClient(self._client, on_commit)

    monkeypatch.setattr(EvidenceReplayStore, "__init__", _init)


def _once(exception, real):
    """A stand-in for ``real`` that raises ``exception`` on its first call only."""
    fired = []

    def _call(*args, **kwargs):
        if not fired:
            fired.append(True)
            raise exception
        return real(*args, **kwargs)

    return _call


def _assert_busy_and_the_form_stays_open(response):
    assert errors_text(response) == boundary.GITHUB_SUBMIT_BUSY_MESSAGE


@pytest.mark.parametrize("fault", sorted(_TRANSPORT_FAULTS))
@pytest.mark.parametrize("site", ["begin_claim", "create_request", "read_back_decision", "read_back_evaluation"])
def test_a_transport_error_anywhere_before_commit_is_busy_not_500(harness, monkeypatch, caplog, site, fault):
    exception = _TRANSPORT_FAULTS[fault]()
    key = claim_key_for()
    if site == "begin_claim":
        monkeypatch.setattr(
            EvidenceReplayStore,
            "begin_claim",
            _once_for_key(EvidenceReplayStore.begin_claim, key, exception),
        )
    elif site == "create_request":
        deps = install_deps(harness, monkeypatch, requires_human=False)
        install_deps(
            harness,
            monkeypatch,
            requires_human=False,
            create_request=_once(exception, deps.create_request),
        )
    else:
        wanted = "decision" if site == "read_back_decision" else "evaluation"
        deps = install_deps(harness, monkeypatch, requires_human=False)
        created = []
        install_deps(
            harness,
            monkeypatch,
            requires_human=False,
            create_request=_wrapping_create(harness, deps, after=created.append),
        )
        real_read = harness.authority.read_evidence
        fired = []

        def _read(intent_id, evidence_id, *args, **kwargs):
            if created and evidence_id == wanted and not fired:
                fired.append(True)
                raise exception
            return real_read(intent_id, evidence_id, *args, **kwargs)

        monkeypatch.setattr(harness.authority, "read_evidence", _read)

    with caplog.at_level(logging.INFO):
        response = signed_submit()

    _assert_busy_and_the_form_stays_open(response)
    assert submission_count(harness) == 0
    claim = harness.replay.read_claim(key)
    if site == "begin_claim":
        assert claim is None, "the claim Put never landed, so there is nothing to release"
    else:
        _assert_released(harness, key)
    stage = "read_back" if site.startswith("read_back") else ("create" if site == "create_request" else site)
    assert any(
        "github_jit.submission.transport_failure" in m
        and f"stage={stage}" in m
        and f"exception_class={type(exception).__name__}" in m
        for m in caplog.messages
    ), "the cause of a busy answer must be logged"

    assert signed_submit() == EMPTY_200, "the form stays open and the resubmit commits"
    assert submission_count(harness) == 1


def _once_for_key(real, key, exception):
    fired = []

    def _call(self, replay_key, **kwargs):
        if replay_key == key and not fired:
            fired.append(True)
            raise exception
        return real(self, replay_key, **kwargs)

    return _call


def test_claim_in_progress_survives_the_transport_catch(harness):
    key = claim_key_for()
    other = EvidenceReplayStore(table_name=REPLAY_TABLE, region_name="us-east-1")
    other.begin_claim(key, claimant="the-other-invocation", now=boundary._now())

    response = signed_submit()

    assert errors_text(response) == boundary.GITHUB_SUBMIT_IN_PROGRESS_MESSAGE
    claim = harness.replay.read_claim(key)
    assert claim["state"] == "pending"
    assert claim["claimant"] == "the-other-invocation"
    assert not claim.get("released_reason"), "someone else's claim is never released"
    assert created_intent_ids(harness) == []


def test_a_real_co_commit_conflict_inside_create_request_is_busy_and_releases_the_view_claim(
    harness, monkeypatch, caplog
):
    harness.replay._client = _FaultyTransactClient(
        harness.replay._client, lambda real, kwargs: (_ for _ in ()).throw(_cancelled("None", "TransactionConflict"))
    )

    with caplog.at_level(logging.INFO):
        response = signed_submit()

    _assert_busy_and_the_form_stays_open(response)
    _assert_released(harness, claim_key_for())
    assert submission_count(harness) == 0
    assert len(created_intent_ids(harness)) == 1, "the intent was saved before the decision failed: an inert orphan"
    assert any("github_jit.submission.transport_failure" in m and "CoCommitConflict" in m for m in caplog.messages)


@pytest.mark.parametrize(
    ("reasons", "released"),
    [(("None", "TransactionConflict", "None"), True), (("ConditionalCheckFailed", "None", "None"), False)],
    ids=["co_commit_conflict", "claim_lost"],
)
def test_known_commit_failures_answer_busy(harness, monkeypatch, reasons, released):
    def _fail(real, kwargs):
        raise _cancelled(*reasons)

    fault_view_claim_commit(monkeypatch, _fail)

    response = signed_submit()

    _assert_busy_and_the_form_stays_open(response)
    assert submission_count(harness) == 0
    claim = harness.replay.read_claim(claim_key_for())
    assert claim["state"] == "pending"
    assert bool(claim.get("released_reason")) is released, (
        "a conflict releases the claim; a lost claim belongs to someone else and is left alone"
    )
    assert receipt_posts(harness) == []
    assert followups(harness) == [], "nothing committed, so no tail runs"


def test_an_unknown_commit_that_landed_runs_the_tail_and_closes(harness, monkeypatch, caplog):
    def _landed_then_reset(real, kwargs):
        real.transact_write_items(**kwargs)
        raise BotoCoreError()

    fault_view_claim_commit(monkeypatch, _landed_then_reset)

    with caplog.at_level(logging.INFO):
        response = signed_submit()

    assert response == EMPTY_200
    intent_id = only_intent(harness)
    claim = harness.replay.read_claim(claim_key_for())
    assert claim["state"] == "complete"
    assert claim["result"]["intent_id"] == intent_id
    assert submission_count(harness) == 1
    assert len(receipt_posts(harness)) == 1
    assert followups(harness) == [intent_id]
    assert authority_invokes(harness) == [intent_id]


def test_an_unknown_commit_that_did_not_land_is_busy_and_a_resubmit_commits_once(harness, monkeypatch):
    fired = []

    def _reset_before_landing(real, kwargs):
        if fired:
            return real.transact_write_items(**kwargs)
        fired.append(True)
        raise BotoCoreError()

    fault_view_claim_commit(monkeypatch, _reset_before_landing)

    response = signed_submit()

    _assert_busy_and_the_form_stays_open(response)
    assert submission_count(harness) == 0
    assert receipt_posts(harness) == []
    assert followups(harness) == []
    _assert_released(harness, claim_key_for())

    assert signed_submit() == EMPTY_200
    assert submission_count(harness) == 1
    assert signed_submit() == EMPTY_200
    assert submission_count(harness) == 1, "a third press replays the committed request"


def test_an_unknown_commit_whose_claim_cannot_be_read_back_is_busy(harness, monkeypatch, caplog):
    def _landed_then_reset(real, kwargs):
        real.transact_write_items(**kwargs)
        raise BotoCoreError()

    fault_view_claim_commit(monkeypatch, _landed_then_reset)
    monkeypatch.setattr(
        EvidenceReplayStore,
        "read_claim",
        lambda self, key: (_ for _ in ()).throw(
            ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow"}}, "GetItem")
        ),
    )

    with caplog.at_level(logging.WARNING):
        response = signed_submit()

    _assert_busy_and_the_form_stays_open(response)
    unreadable = [r for r in caplog.records if "commit_outcome_unreadable" in r.getMessage()]
    assert len(unreadable) == 1
    # The AWS error code is what locates the fault; the cause rides along as exc_info.
    assert "error_code=ThrottlingException" in unreadable[0].getMessage()
    assert unreadable[0].exc_info and isinstance(unreadable[0].exc_info[1], ClientError)
    assert receipt_posts(harness) == [], "an unverified commit never posts a receipt"
    # ``read_claim`` is patched class-wide above, so read the row directly: the landed commit stands.
    row = boto3.client("dynamodb", region_name="us-east-1").get_item(
        TableName=REPLAY_TABLE,
        Key={"replay_key": {"S": claim_key_for()}},
        ConsistentRead=True,
    )["Item"]
    assert row["state"]["S"] == "complete"
    assert submission_count(harness) == 1


@pytest.mark.parametrize("failure", ["slack_api_error", "ok_without_ts", "connection_reset"])
def test_a_receipt_failure_keeps_the_request_and_never_says_try_again(harness, monkeypatch, failure):
    import slack_sdk

    served_by: list = []
    sent: list = []
    if failure == "slack_api_error":
        harness.slack.raise_on("chat.postMessage")
    elif failure == "ok_without_ts":
        monkeypatch.setattr(harness.slack, "_response", {"ok": True, "channel": "C1"})
    else:
        # The REAL client over a stubbed transport: only the real retry machinery can resend.
        client = slack_sdk.WebClient(token="xoxb-test")

        def _reset(url, req):
            sent.append(url)
            raise ConnectionResetError("peer reset")

        client._perform_urllib_http_request_internal = _reset

        def _gateway(deadline):
            gateway = slack_gateway.SlackGateway(slack_client=client, protected_store=harness.protected)
            served_by.append(gateway)
            return gateway

        monkeypatch.setattr(boundary, "_ack_gateway", _gateway)

    response = signed_submit()

    text = refusal_text(response)
    assert text == boundary.GITHUB_SUBMITTED_NO_STATUS_MESSAGE
    assert "try again" not in text.lower()
    intent_id = only_intent(harness)
    assert harness.authority.read_pending(intent_id) is not None
    assert harness.authority.read_evidence(intent_id, "slack_confirmation") is None
    assert followups(harness) == [intent_id], "F is invoked in every case"
    if failure == "connection_reset":
        assert len(sent) == 1, "a connection reset must not resend the receipt post"
        assert [g._approval_slack.retry_handlers for g in served_by] == [[]]
        assert client.retry_handlers, "the real client does carry default retry handlers the gateway had to drop"


@pytest.mark.parametrize("route", ["execute", "approval"])
def test_a_failed_receipt_still_fires_f_and_a_per_route(harness, monkeypatch, route):
    install_deps(harness, monkeypatch, requires_human=route == "approval")
    harness.slack.raise_on("chat.postMessage")

    assert refusal_text(signed_submit()) == boundary.GITHUB_SUBMITTED_NO_STATUS_MESSAGE

    intent_id = only_intent(harness)
    assert followups(harness) == [intent_id]
    assert authority_invokes(harness) == ([intent_id] if route == "execute" else [])


def test_a_record_failure_after_the_post_neutralises_the_receipt_once(harness, monkeypatch, caplog):
    def _no_record(*args, **kwargs):
        raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, "PutItem")

    monkeypatch.setattr(harness.protected, "record", _no_record)

    with caplog.at_level(logging.INFO):
        response = signed_submit()

    assert refusal_text(response) == boundary.GITHUB_SUBMITTED_NO_STATUS_MESSAGE
    intent_id = only_intent(harness)
    assert harness.authority.read_evidence(intent_id, "slack_confirmation") is None
    updates = [kwargs["json"] for method, kwargs in harness.slack.calls if method == "chat.update"]
    assert [u["text"] for u in updates] == [slack_gateway.GITHUB_RECEIPT_NEUTRALISED_TEXT]
    assert followups(harness) == [intent_id]


def test_the_neutralise_runs_after_f_and_a_so_it_cannot_spend_the_budget_a_needs(harness, monkeypatch):
    order: list[str] = []
    real_api_call = harness.slack.api_call
    real_invoke = harness.lambda_.invoke

    def _slack(api_method, **kwargs):
        order.append(f"slack:{api_method}")
        return real_api_call(api_method, **kwargs)

    def _invoke(**kwargs):
        order.append("F" if kwargs["FunctionName"] == "cloud-access-bot-slack-boundary" else "A")
        return real_invoke(**kwargs)

    def _no_record(*args, **kwargs):
        raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, "PutItem")

    monkeypatch.setattr(harness.slack, "api_call", _slack)
    monkeypatch.setattr(harness.lambda_, "invoke", _invoke)
    monkeypatch.setattr(harness.protected, "record", _no_record)

    signed_submit()

    assert order == ["slack:chat.postMessage", "F", "A", "slack:chat.update"]


def test_the_cause_of_a_slack_receipt_failure_is_logged_with_its_error_code(harness, caplog):
    harness.slack.raise_on("chat.postMessage")

    with caplog.at_level(logging.INFO):
        signed_submit()

    (record,) = [r for r in caplog.records if "github_jit.submission.receipt_not_posted" in r.getMessage()]
    assert record.levelno == logging.WARNING
    assert "slack_error=boom" in record.getMessage()


def test_a_programming_fault_while_posting_the_receipt_is_logged_at_error_with_a_traceback(
    harness, monkeypatch, caplog
):
    def _broken(self, **kwargs):
        raise TypeError("a programming fault")

    monkeypatch.setattr(slack_gateway.SlackGateway, "post_github_receipt", _broken)

    with caplog.at_level(logging.INFO):
        response = signed_submit()

    assert refusal_text(response) == boundary.GITHUB_SUBMITTED_NO_STATUS_MESSAGE
    (record,) = [r for r in caplog.records if "github_jit.submission.receipt_not_posted" in r.getMessage()]
    assert record.levelno == logging.ERROR
    assert record.exc_info is not None and record.exc_info[0] is TypeError


def test_a_gateway_denial_while_posting_the_receipt_is_an_error_not_a_quiet_degrade(harness, monkeypatch, caplog):
    def _denied(self, **kwargs):
        raise slack_gateway.GatewayDenied("protected_action_impersonation")

    monkeypatch.setattr(slack_gateway.SlackGateway, "post_github_receipt", _denied)

    with caplog.at_level(logging.INFO):
        signed_submit()

    (record,) = [r for r in caplog.records if "github_jit.submission.receipt_not_posted" in r.getMessage()]
    assert record.levelno == logging.ERROR


def test_a_is_invoked_from_the_ack_when_budget_allows(harness):
    assert signed_submit() == EMPTY_200

    assert authority_invokes(harness) == [only_intent(harness)]


def test_a_is_skipped_when_short_and_f_would_invoke_it(harness, monkeypatch):
    from src.security.github_followup import should_invoke_authority

    clock = _Clock()
    deadline = clock.deadline()
    # 0.9 s left after the commit: enough for the receipt post and F, short of A's 1.5 s worst case.
    monkeypatch.setattr(boundary, "_post_commit_deadline_hook", lambda d: clock.__setattr__("now", 1.6))

    assert signed_submit(deadline=deadline) == EMPTY_200

    intent_id = only_intent(harness)
    assert len(receipt_posts(harness)) == 1
    assert followups(harness) == [intent_id]
    assert authority_invokes(harness) == []
    assert should_invoke_authority(harness.authority.read_pending(intent_id), datetime.now(UTC)) is True


# ---------------------------------------------------------------------------
# legacy coexistence (spec 12.2 #15): the click path survives for one release
# ---------------------------------------------------------------------------


def test_a_forged_submit_click_on_a_receipt_coordinate_writes_nothing(harness, caplog):
    from tests.security.test_slack_boundary import _submit_event

    assert signed_submit() == EMPTY_200
    intent_id = only_intent(harness)
    recorded = harness.authority.read_evidence(intent_id, "slack_confirmation")
    digest = intent_digest(harness.authority.read_intent_for_action(intent_id).intent)
    submission = harness.authority.read_evidence(intent_id, "submission")
    authority_before, replay_before = authority_keys(harness), replay_keys(harness)
    followups_before = len(followups(harness))

    with caplog.at_level(logging.WARNING):
        response = boundary.handle_slack_request(
            _submit_event(
                intent_id=intent_id, digest=digest, channel=recorded["channel"], ts=recorded["ts"], user_id=REQUESTER
            )
        )

    assert response == EMPTY_200
    assert "Refused a GitHub JIT submission: inconsistent_state" in caplog.text
    assert "reason=submit_claim_retention_elapsed" in caplog.text, "refused at check 5b, not by a commit rejection"
    assert "co_commit_rejected" not in caplog.text
    assert harness.replay.read_claim("SUBMIT#" + intent_id) is None
    assert harness.authority.read_evidence(intent_id, "submission") == submission
    assert authority_keys(harness) == authority_before
    assert replay_keys(harness) == replay_before
    assert len(followups(harness)) == followups_before
    ephemerals = [kwargs["json"] for method, kwargs in harness.slack.calls if method == "chat.postEphemeral"]
    assert [e["user"] for e in ephemerals] == [REQUESTER]


def _busy_with_cause(cause):
    def _raise(**_):
        busy = github_jit.SubmitBusy("users_info_failed")
        busy.__cause__ = cause
        raise busy

    return _raise


@pytest.mark.parametrize(
    ("code", "refreshes"),
    [
        ("invalid_auth", True),
        ("token_revoked", True),
        ("ratelimited", False),
        ("missing_scope", False),
    ],
)
def test_a_busy_submit_caused_by_a_bot_token_auth_error_triggers_the_gated_refresh(
    harness, monkeypatch, code, refreshes
):
    import src.config as config
    from slack_sdk.errors import SlackApiError

    refresh = mock.Mock(return_value=False)
    monkeypatch.setattr(config, "refresh_slack_secret", refresh)
    cause = SlackApiError("x", {"ok": False, "error": code})
    install_deps(harness, monkeypatch, requires_human=False, resolve_identity=_busy_with_cause(cause))

    response = signed_submit()

    assert json.loads(response["body"])["response_action"] in {"update", "errors"}
    assert refresh.call_args_list == ([mock.call("SLACK_BOT_TOKEN")] if refreshes else [])


def test_a_busy_submit_with_no_cause_does_not_refresh(harness, monkeypatch):
    import src.config as config

    refresh = mock.Mock(return_value=False)
    monkeypatch.setattr(config, "refresh_slack_secret", refresh)
    install_deps(harness, monkeypatch, requires_human=False, resolve_identity=_busy_with_cause(None))
    signed_submit()
    refresh.assert_not_called()


# ---------------------------------------------------------------------------
# the organization checks (second GitHub org)
# ---------------------------------------------------------------------------

PAUSED_COPY = (
    "GitHub access requests for this organization are paused right now. Existing grants are "
    "unaffected and will still expire and be revoked on schedule."
)


def _flag_on(monkeypatch):
    monkeypatch.setenv(env_var_name("github_jit.multi_org_picker"), "true")


def test_a_repository_of_org_b_with_a_mac_for_org_a_is_refused_before_the_authority_write(harness, monkeypatch):
    """The cross-tenant boundary. The MAC names A; the repository is B's."""
    _flag_on(monkeypatch)

    response = signed_submit(repository_id="512400777", metadata=mint_blob(organization_id=ORG_ID))

    assert "not in the selected GitHub organization" in refusal_text(response)
    assert created_intent_ids(harness) == []
    assert submission_count(harness) == 0
    claim = harness.replay.read_claim(claim_key_for())
    assert claim is None or claim["state"] != "complete"


def test_the_positive_control_a_repository_of_the_macd_org_is_created(harness, monkeypatch):
    _flag_on(monkeypatch)
    install_deps(
        harness,
        monkeypatch,
        requires_human=False,
        load_inputs=lambda *, role, requester_email: allow_all_inputs(
            policy_store=harness.policy_store,
            requires_human=False,
            requester_email=requester_email,
            expected_email=EMAIL,
            repository_id="512400777",
            now=datetime.now(UTC),
        ),
    )

    assert signed_submit(repository_id="512400777", metadata=mint_blob(organization_id=ORG_B)) == EMPTY_200

    intent_id = only_intent(harness)
    assert harness.authority.read_intent_for_action(intent_id).intent.organization_id == ORG_B


def test_a_missing_membership_seam_refuses_rather_than_skips(harness, monkeypatch):
    install_deps(harness, monkeypatch, requires_human=False, repository_in_catalog=None)

    response = signed_submit()

    assert "not in the selected GitHub organization" in refusal_text(response)
    assert created_intent_ids(harness) == []


def test_a_transport_error_on_the_membership_read_is_busy_not_a_refusal(harness, monkeypatch):
    def _boom(*, organization_id, repository_id):
        raise ClientError({"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "x"}}, "GetItem")

    install_deps(harness, monkeypatch, requires_human=False, repository_in_catalog=_boom)

    response = signed_submit()

    assert errors_text(response) == github_jit_busy()
    assert created_intent_ids(harness) == []


def github_jit_busy() -> str:
    return boundary.GITHUB_SUBMIT_BUSY_MESSAGE


def test_a_macd_org_no_longer_configured_is_refused(harness, monkeypatch):
    _flag_on(monkeypatch)

    response = signed_submit(metadata=mint_blob(organization_id="999"))

    assert refusal_text(response) == boundary.GITHUB_FORM_STALE_MESSAGE
    assert created_intent_ids(harness) == []
    assert harness.replay.read_claim(claim_key_for()) is None, "refused before the claim"


def test_a_non_primary_submission_with_the_flag_off_is_refused_with_the_paused_copy(harness):
    response = signed_submit(repository_id="512400777", metadata=mint_blob(organization_id=ORG_B))

    assert refusal_text(response) == PAUSED_COPY
    assert created_intent_ids(harness) == []
    assert harness.replay.read_claim(claim_key_for()) is None, "refused before the claim"


def test_the_primary_org_with_the_flag_off_is_unaffected(harness):
    assert signed_submit() == EMPTY_200
