"""Task 9: ``create_from_email_boundary`` -- the email-keyed create for web and MCP.

The fakes record calls, so each test pins WHICH argument reached which seam.
"""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest

from src.github_jit.catalog import RepositoryRecord
from src.github_jit.models import DirectBaseline, VerifiedGitHubIdentity
from src.handlers import github_jit as handler
from src.security.deadline import Deadline

EMAIL = "alice@example.test"
ORG = "100000002"
PRIMARY_ORG = "999"
REPO = "512400001"
GITHUB_ID = "MDQ6VXNlcjE="
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)


class _Clock:
    def __init__(self, t=100.0):
        self.t = t

    def __call__(self):
        return self.t


def _deadline(left=12.0):
    return Deadline.start(100.0, clock=_Clock(), budget_seconds=left)


def _repo(*, archived=False, writable=True):
    return RepositoryRecord(
        repository_id=REPO,
        node_id="R_1",
        name="org/repo",
        organization_id=ORG,
        organization_login="org",
        private=True,
        archived=archived,
        writable=writable,
    )


def _absent():
    return DirectBaseline(
        state=DirectBaseline.State.ABSENT,
        direct_role=None,
        source=DirectBaseline.Source.PERMISSION_SOURCES,
        observed_at=NOW,
        evidence_ref="probe:absent",
    )


def _deps(*, record=None, github_user_id=GITHUB_ID, login="alice"):
    calls: dict = {"resolve": [], "create": []}

    def resolve(*, corporate_identity, organization_id, surface):
        calls["resolve"].append(
            {"corporate_identity": corporate_identity, "organization_id": organization_id, "surface": surface}
        )
        from src.github_jit.requester_ids import mcp_actor_id, web_actor_id

        make = web_actor_id if surface == "web" else mcp_actor_id
        return VerifiedGitHubIdentity(
            actor_id=make(corporate_identity),
            github_user_id=github_user_id,
            github_login=login,
            evidence_ref=f"saml:{corporate_identity}",
        )

    def create(**kwargs):
        calls["create"].append(kwargs)
        return "RECORD"

    deps = handler.Deps(
        resolve_identity=resolve,
        read_catalog=MagicMock(),
        load_inputs=MagicMock(return_value="INPUTS"),
        create_request=create,
        post_confirmation=None,
        read_entitlement=MagicMock(return_value=handler.EntitlementView(baseline=_absent(), grants=(), state=None)),
        read_prior=MagicMock(),
        organization_id=PRIMARY_ORG,
        organizations=MagicMock(),
        now=NOW,
        repository_record=MagicMock(return_value=_repo() if record is None else record),
    )
    return deps, calls


def _fields(**over):
    base = {
        "organization_id": ORG,
        "repository_id": REPO,
        "role": "push",
        "justification": "Shipping",
        "requested_duration_hours": 4,
    }
    base.update(over)
    return base


def _create(deps, *, fields=None, email=EMAIL, surface="web", shown=None, slack_id=None, deadline=None):
    return handler.create_from_email_boundary(
        fields=fields or _fields(),
        verified_email=email,
        surface=surface,
        shown_subject=shown,
        requester_slack_user_id=slack_id,
        deps=deps,
        now=NOW,
        deadline=deadline,
    )


def test_identity_resolves_in_the_requested_org_not_the_primary():
    deps, calls = _deps()
    _create(deps, fields=_fields(organization_id="100000002"))
    assert calls["resolve"][0]["organization_id"] == "100000002"
    assert calls["resolve"][0]["organization_id"] != deps.organization_id


def test_principal_claims_in_fields_are_discarded():
    deps, calls = _deps()
    _create(deps, fields=_fields(slack_user_id="U0MALICE", requester_email="malice@example.test"))
    kwargs = calls["create"][0]
    assert kwargs["verified_actor_id"] == f"web:{EMAIL}"
    assert kwargs["requester_email"] == EMAIL
    assert "U0MALICE" not in repr(kwargs) and "malice" not in repr(kwargs)


def test_a_repository_outside_the_org_catalog_is_refused_before_identity():
    deps, calls = _deps()
    deps.repository_record = MagicMock(return_value=None)
    with pytest.raises(handler.RepositoryNotInOrganization):
        _create(deps)
    assert calls["resolve"] == []
    assert calls["create"] == []


def test_an_unbound_repository_seam_refuses():
    deps, calls = _deps()
    deps.repository_record = None
    with pytest.raises(handler.RepositoryNotInOrganization):
        _create(deps)
    assert calls["resolve"] == []


@pytest.mark.parametrize("record", [_repo(archived=True), _repo(writable=False)])
def test_an_archived_or_unwritable_repository_is_refused(record):
    deps, calls = _deps(record=record)
    with pytest.raises(handler.RepositoryNotRequestable):
        _create(deps)
    assert calls["resolve"] == []
    assert calls["create"] == []


def test_the_catalog_is_asked_for_the_requested_org_and_repository():
    deps, _ = _deps()
    _create(deps)
    deps.repository_record.assert_called_once_with(organization_id=ORG, repository_id=REPO)


def test_a_shown_subject_with_a_different_id_is_refused():
    deps, calls = _deps()
    with pytest.raises(handler.SubjectMismatch) as mismatch:
        _create(deps, shown={"github_user_id": "OTHER", "github_login": "alice"})
    assert mismatch.value.bound_id == GITHUB_ID
    assert calls["create"] == []


def test_a_renamed_login_with_the_same_id_passes():
    deps, calls = _deps()
    _create(deps, shown={"github_user_id": GITHUB_ID, "github_login": "old-name"})
    assert len(calls["create"]) == 1


def test_mcp_surface_mints_an_mcp_actor_and_takes_no_shown_subject():
    deps, calls = _deps()
    result = _create(deps, surface="mcp", shown=None)
    assert result == "RECORD"
    assert calls["resolve"][0]["surface"] == "mcp"
    assert calls["create"][0]["verified_actor_id"] == f"mcp:{EMAIL}"


def test_requester_slack_user_id_is_passed_to_create_request():
    deps, calls = _deps()
    _create(deps, slack_id="U0APPROVER")
    assert calls["create"][0]["requester_slack_user_id"] == "U0APPROVER"
    deps2, calls2 = _deps()
    _create(deps2)
    assert calls2["create"][0]["requester_slack_user_id"] is None


@pytest.mark.parametrize("blank", ["", "   ", None])
def test_blank_email_raises_identity_unresolved(blank):
    deps, calls = _deps()
    with pytest.raises(handler.IdentityUnresolved):
        _create(deps, email=blank)
    assert calls["create"] == []


def test_no_policy_floor_budget_raises_submit_busy():
    deps, calls = _deps()
    with pytest.raises(handler.SubmitBusy) as busy:
        _create(deps, deadline=_deadline(left=1.0))
    assert busy.value.reason == "policy_floor"
    assert calls["create"] == []


def test_enough_budget_creates():
    deps, calls = _deps()
    _create(deps, deadline=_deadline(left=12.0))
    assert len(calls["create"]) == 1


def test_preflight_refusal_raises_and_creates_nothing():
    unknown = DirectBaseline(
        state=DirectBaseline.State.UNKNOWN,
        direct_role=None,
        source=None,
        observed_at=NOW,
        evidence_ref=None,
        reason="permission_sources_unavailable",
    )
    deps, calls = _deps()
    deps.read_entitlement = MagicMock(return_value=handler.EntitlementView(baseline=unknown, grants=(), state=None))
    with pytest.raises(handler.PreflightRefused):
        _create(deps)
    assert calls["create"] == []


def test_the_old_web_seam_is_gone():
    assert not hasattr(handler, "create_from_web_boundary")


def test_email_surface_client_config_is_the_spec_value():
    from src.security.deadline import email_surface_client_config

    config = email_surface_client_config()
    assert config.connect_timeout == 1.0
    assert config.read_timeout == 2.0
    assert config.retries == {"total_max_attempts": 3, "mode": "standard"}


def test_the_slack_email_lookup_timeout_is_configured_beside_it():
    from src.security.deadline import SLACK_EMAIL_LOOKUP_TIMEOUT_SECONDS

    assert 0 < SLACK_EMAIL_LOOKUP_TIMEOUT_SECONDS < 30


def test_the_email_surface_dynamodb_pair_is_built_on_the_email_surface_config(monkeypatch):
    import boto3

    from src.security.deadline import ack_client_config, email_surface_client_config

    seen = []
    monkeypatch.setattr(boto3, "resource", lambda *a, **kw: seen.append(("resource", kw["config"])) or MagicMock())
    monkeypatch.setattr(boto3, "client", lambda *a, **kw: seen.append(("client", kw["config"])) or MagicMock())
    handler._email_surface_dynamodb.cache_clear()
    try:
        handler._email_surface_dynamodb("us-east-1")
    finally:
        handler._email_surface_dynamodb.cache_clear()

    assert {kind for kind, _ in seen} == {"resource", "client"}
    for _, config in seen:
        assert config.retries == email_surface_client_config().retries
        assert config.read_timeout == email_surface_client_config().read_timeout
        assert config.read_timeout != ack_client_config().read_timeout


@pytest.mark.parametrize(("surface", "prefix"), [("web", "web:"), ("mcp", "mcp:")])
def test_the_resolver_mints_the_actor_for_its_surface_in_the_requested_org(monkeypatch, surface, prefix):
    from src.github_jit import identity as identity_module

    reads = []
    monkeypatch.setattr(
        identity_module,
        "read_identity_snapshot",
        lambda store, *, organization_id: reads.append(organization_id) or "SNAPSHOT",
    )
    monkeypatch.setattr(
        identity_module,
        "resolve_identity_from_snapshot",
        lambda snapshot, **kw: MagicMock(blocked_reason=None, github_user_id=GITHUB_ID, github_login="alice"),
    )

    resolve = handler._web_identity_resolver(object())
    identity = resolve(corporate_identity=EMAIL, organization_id=ORG, surface=surface)

    assert identity.actor_id == f"{prefix}{EMAIL}"
    assert reads == [ORG]
    with pytest.raises(ValueError):
        resolve(corporate_identity=EMAIL, organization_id=ORG, surface="slack")
