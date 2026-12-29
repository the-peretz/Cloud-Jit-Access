# ruff: noqa: F811 -- imported pytest fixtures are re-declared as test arguments
"""R1 end to end: POST /v1/github/requests through the REAL ``_email_submit_services`` and the REAL
``commit_submission`` over moto DynamoDB (the backend the Slack submit-on-create tests use).

Every other web test fakes the commit. This one proves the claim, the stored ``body_sha256`` and the
replay / key-reuse answers on the actual transaction, with a ``source: "web"`` payload.
"""

from __future__ import annotations

import dataclasses
import json
import types
from datetime import UTC, datetime

import pytest

from src import app_identity_boundary as boundary
from src.core.flags import env_var_name
from src.github_jit import authority
from src.github_jit.models import VerifiedGitHubIdentity
from src.handlers import github_jit
from src.security.store import EvidenceReplayStore
from src.security.view_submission_identity import VIEW_CLAIM_LEASE_SECONDS
from tests.github_jit.policy_fixtures import allow_all_inputs
from tests.github_jit.test_grant import ORG_ID, REPO_ID
from tests.security.test_decision_dispatch import REPLAY_TABLE
from tests.security.test_github_submit_on_create import (
    TWO_ORGS,
    created_intent_ids,
    open_backend,
    submission_count,
)
from tests.security.test_web_github_boundary import (  # noqa: F401 -- fixtures
    ASSERTED_EMAIL,
    _web_event,
    asserted_human,
    no_forwarding,
)

KEY = "a" * 16  # Synthetic idempotency key.
GH_ID = "77001"
GH_LOGIN = "octocat"


def _body(**overrides) -> bytes:
    payload = {
        "organization_id": ORG_ID,
        "repository_id": REPO_ID,
        "role": "write",
        "justification": "Shipping the release branch",
        "requested_duration_hours": 2,
        "shown_github_user_id": GH_ID,
        "shown_github_login": GH_LOGIN,
    }
    payload.update(overrides)
    return json.dumps(payload).encode()


def _post(body: bytes, key: str = KEY) -> dict:
    event = _web_event(body=body)
    event["headers"]["idempotency-key"] = key
    response = boundary.handle_web_request(event)
    return response["statusCode"], json.loads(response["body"])


@pytest.fixture
def backend(monkeypatch, asserted_human):
    monkeypatch.setenv(env_var_name("github_jit.web_requests"), "true")
    monkeypatch.setenv("GITHUB_ENTITLEMENTS_TABLE", "test-entitlements")
    with open_backend(monkeypatch) as harness:
        harness.boundary_deps_seen = []

        def resolve(*, corporate_identity, organization_id, surface):
            return VerifiedGitHubIdentity(
                actor_id=f"web:{corporate_identity}",
                github_user_id=GH_ID,
                github_login=GH_LOGIN,
                evidence_ref=f"saml:{corporate_identity}",
            )

        base = github_jit.boundary_deps()

        def web_deps(**kwargs):
            def load_inputs(*, role, requester_email):
                return allow_all_inputs(
                    policy_store=harness.policy_store,
                    requires_human=False,
                    requester_email=requester_email,
                    expected_email=ASSERTED_EMAIL,
                    repository_id=REPO_ID,
                    now=datetime.now(UTC),
                )

            def create(**create_kwargs):
                return authority.create_request(store=harness.authority, replay_store=harness.replay, **create_kwargs)

            return dataclasses.replace(
                base,
                organizations=TWO_ORGS,
                resolve_identity=resolve,
                load_inputs=load_inputs,
                create_request=create,
                deadline=kwargs.get("deadline"),
                repository_record=lambda **_: types.SimpleNamespace(name="acme/repo", archived=False, writable=True),
            )

        monkeypatch.setattr(github_jit, "web_boundary_deps", web_deps)
        # The REAL _email_submit_services stays; only the store dict is the moto-backed one.
        stores = {
            "authority_store": harness.authority,
            "replay_store": harness.replay,
            "policy_authority": harness.policy,
            "protected_store": harness.protected,
            "view_claim_store": EvidenceReplayStore(
                table_name=REPLAY_TABLE, region_name="us-east-1", lease_seconds=VIEW_CLAIM_LEASE_SECONDS
            ),
        }
        monkeypatch.setattr(boundary, "_get_email_surface_stores", lambda: stores)
        # Status projection only: no grant operation exists yet, and the entitlements table is out of scope here.
        monkeypatch.setattr(
            github_jit,
            "_email_surface_entitlement_store",
            lambda *_a, **_k: types.SimpleNamespace(read_operation_for_action=lambda _key: None),
        )
        monkeypatch.setattr(boundary, "_email_lookup_gateway", lambda *a, **k: None)
        yield harness


def test_submit_replay_and_key_reuse_through_the_real_commit(backend):
    status, created = _post(_body())
    assert status == 201, created
    request_id = created["request_id"]
    assert len(created_intent_ids(backend)) == 1
    assert submission_count(backend) == 1

    status, replayed = _post(_body())
    assert status == 200, replayed
    assert replayed["request_id"] == request_id
    assert replayed["replayed"] is True

    status, reused = _post(_body(justification="A different justification"))
    assert status == 409, reused
    assert reused["code"] == "idempotency_key_reused"

    assert len(created_intent_ids(backend)) == 1
    assert submission_count(backend) == 1
