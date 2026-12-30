"""Task 13: the de-provisioning chain end to end.

The seam tests in Tasks 6, 7 and 12 each stub the other side: the router tests
patch ``enqueue_scim_deprovision`` and assert it was *called*, the worker tests
hand-build an event dict and assert what it *does*. Neither can catch a drift
between the two -- a renamed payload key would leave both suites green while
production silently stopped de-provisioning anybody.

So this file wires them together, and the wiring choice is the point:

**Approach (a): capture the real invoke, replay the captured bytes.** Only
``boto3.client("lambda")`` is stubbed. The router runs for real, calls the real
``enqueue_scim_deprovision``, which builds the real payload and hands it to the
stubbed invoke; the test JSON-decodes exactly those bytes and feeds the
resulting dict *verbatim* into ``process_scim_deprovision``. Nothing in this
file constructs a worker event by hand, so router output IS worker input and a
key rename fails here. The alternative -- patching ``enqueue_scim_deprovision``
to call the worker synchronously -- would have re-introduced the very seam this
task exists to close.

``REVOKE_LAMBDA_NAME`` has no runtime default, and the routers swallow every
enqueue failure by design. An unset env var would therefore leave the SCIM
response a healthy 200 with an empty capture list and no error anywhere -- a
silently void test. ``_captured_payloads`` asserts the capture is non-empty
before decoding, and the enqueue fixture sets the env var, so that failure mode
cannot present as a pass.

**What is real here and what is stubbed.**

* Real: the FastAPI app and both SCIM routers, ``src/api/scim/store.py`` against
  moto (so ``group_ids`` is written by production code), ``core.policies``'
  entire resolution including the live-group intersection, the worker's cursor
  walk and branching, ``core.grants.revoke``'s orchestration, and
  ``core.audit.emit``'s closed-vocabulary check.
* Stubbed: ``boto3.client("lambda")`` (a cross-Lambda invoke), the grant
  *storage* seams under ``core.grants`` (``get_access_request``,
  ``revoke_request_for_actor``, ``list_requests_by_status``), the cloud provider,
  the scheduler, the Slack client, and ``get_ruleset`` -- the one document
  row, so the test does not need a fourth moto table.

**Audit is captured at ``src.core.audit.put_audit_event``, never at ``emit``.**
Patching ``emit`` would skip the closed ``ACTIONS``/``ACTOR_TYPES`` frozensets,
so a typo'd action name would write nothing and still pass. Capturing one level
lower means every asserted row genuinely survived the vocabulary check. Task 12
established that the worker emits no audit of its own -- ``core.grants.revoke``
owns ``grant.revoked`` and takes ``actor_type`` -- so this file is the first
place the end-to-end provenance is observable at all: ``actor_type="scim"`` on
the IdP's mutation, ``actor_type="system"`` on the machinery's revokes.

**The autouse policy trap.** ``tests/conftest.py::_stub_role_policy_read``
defaults every test's policy table to empty, which is OPEN, which is
everyone-eligible. A member-removal test that forgot to install a policy would
find the user still eligible, revoke nothing, and pass while proving nothing.
Every member-removal test here installs a real policy and is fenced by
``TestThePolicyFenceIsReal``, which asserts the same policy denies once the
group is gone AND permits while it is still there -- so the denial is caused by
the membership change and not by a policy that denies unconditionally.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock, Mock, patch

import boto3
import pytest
from fastapi.testclient import TestClient
from moto import mock_aws

# TASK 8: SCIM moved to the trusted boundary, so these contract tests drive
# the boundary's app. The ROUTERS and the store are unchanged -- only the
# process that mounts them moved -- so every assertion below still pins the
# same behaviour, now proving the boundary serves it.
from src.security.directory_ingress import create_scim_app as create_app
from src.core import policies
from src.models.request import AccessRequest
from src.core import scim_store
from src.services import dynamo, lane_request_store, scim_deprovision, tombstones

SCIM_RECORD = {"token_id": "aaaabbbbccccdddd", "revoked": False}
AUTH = {"Authorization": "Bearer scim_aaaabbbbccccdddd_secret"}
USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"

EMAIL = "dana@acme.example"
REVOKE_FUNCTION = "cloud-access-bot-revoke"


def _grant(
    request_id, *, permission="AdminPermissions", account_id="900000001000", provider="tencent", status="granted"
) -> AccessRequest:
    """A real ``AccessRequest`` in an active state, as ``list_active_grants``
    would hand one to the worker."""
    request = AccessRequest(
        request_id=request_id,
        user_email=EMAIL,
        slack_user_id="U123",
        account_id=account_id,
        cloud_provider=provider,
        permission=permission,
        justification="testing",
        status="approved",
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    request.status = status
    return request


@pytest.fixture
def audit_rows():
    """Every audit item that survived ``emit``'s closed-vocabulary check.

    Patched at ``put_audit_event`` -- the write -- rather than at ``emit``, so
    an action name outside ``ACTIONS`` produces no row here instead of a green
    assertion on a call that would never have been persisted.
    """
    rows: list[dict] = []
    with patch("src.core.audit.put_audit_event", side_effect=rows.append):
        yield rows


@pytest.fixture
def lambda_invoke(monkeypatch):
    """The one boto3 seam. Returns the stubbed lambda client.

    ``REVOKE_LAMBDA_NAME`` is set HERE because without it
    ``enqueue_scim_deprovision`` raises before invoking, the router swallows it
    (by design -- the SCIM response must never depend on the sweep), and the
    test would capture nothing while everything still looked healthy.
    """
    monkeypatch.setenv("REVOKE_LAMBDA_NAME", REVOKE_FUNCTION)
    monkeypatch.setenv("SELF_INVOKE_QUALIFIER", "live")
    fake = Mock()
    fake.invoke.return_value = {"StatusCode": 202}
    with patch.object(scim_deprovision.boto3, "client", return_value=fake):
        yield fake


@pytest.fixture(autouse=True)
def _stub_scim_user_read():
    """Override ``tests/conftest.py``'s autouse identity stub for this module.

    This whole file is an end-to-end SCIM integration suite: it provisions
    real users and groups through the live SCIM router over moto-backed
    DynamoDB tables (``scim_tables``/``client``), then asserts
    ``policies.is_eligible`` resolves eligibility from what was actually
    written there. The global fixture unconditionally patches
    ``src.core.policies.get_scim_user_by_email`` to a fixed, group-less
    fake -- exactly right for suites that never provision a real SCIM user,
    but wrong here, where the whole point is reading back the real record.
    Redefining the same fixture name in this module shadows the conftest
    one for every test collected under it, restoring the real seam.
    """
    yield


@pytest.fixture
def client(scim_tables):
    """The real app over the moto SCIM tables, with SCIM auth stubbed."""
    with patch("src.api.auth.authenticate_scim_token", return_value=SCIM_RECORD):
        yield TestClient(create_app())


def _captured_payloads(lambda_invoke) -> list[dict]:
    """The enqueued payloads, decoded from the bytes the router actually sent.

    Asserting non-empty first is not decoration: an empty capture is the exact
    shape a missing ``REVOKE_LAMBDA_NAME`` or a deleted enqueue call takes, and
    ``[]`` compared against ``[]`` would pass.
    """
    assert lambda_invoke.invoke.call_count >= 1, (
        "no SCIM de-provision was enqueued -- the router did not invoke the revoke Lambda"
    )
    return [json.loads(call.kwargs["Payload"].decode("utf-8")) for call in lambda_invoke.invoke.call_args_list]


def _create_user(client, *, email=EMAIL) -> str:
    response = client.post(
        "/scim/v2/Users",
        json={
            "schemas": [USER_SCHEMA],
            "userName": email,
            "emails": [{"value": email, "type": "work", "primary": True}],
            "active": True,
        },
        headers=AUTH,
    )
    assert response.status_code == 201, response.text
    return response.json()["id"]


def _create_group(client, *, display_name="SRE", members=()) -> str:
    response = client.post(
        "/scim/v2/Groups",
        json={
            "schemas": [GROUP_SCHEMA],
            "displayName": display_name,
            "members": [{"value": member} for member in members],
        },
        headers=AUTH,
    )
    assert response.status_code == 201, response.text
    return response.json()["id"]


def _remove_member_patch(user_id: str) -> dict:
    return {
        "schemas": [PATCH_SCHEMA],
        "Operations": [{"op": "remove", "path": "members", "value": [{"value": user_id}]}],
    }


def _deactivate_patch() -> dict:
    return {
        "schemas": [PATCH_SCHEMA],
        "Operations": [{"op": "replace", "path": "active", "value": False}],
    }


def _policy(group_ids, *, permission="AdminPermissions", provider="tencent") -> dict:
    """A ruleset document, deny-by-default for this ONE permission, granting
    it only to ``group_ids``. Named/shaped after the OLD ``allowed_groups``
    policy row it replaces (Task 3 rewired eligibility onto the ordered
    ruleset) so every call site below is untouched -- callers patch
    ``policies.get_ruleset`` with this return value exactly as they used to
    patch ``policies.get_policy``.

    ``default_action="deny"`` (not the platform's real open default)
    reproduces the OLD per-row semantics this helper always encoded: a
    resolved policy denies a non-member outright rather than deferring to
    the un-policied posture, so an emptied ``group_ids`` (the post-removal
    case) must deny, not fall through to open.
    """
    return {
        "policy_id": "ruleset",
        "version": 1,
        "default_action": "deny",
        "rules": [
            {
                "rule_id": f"{provider}#{permission}#allow",
                "providers": [provider],
                "accounts": ["*"],
                "permissions": [permission],
                "principal": {"groups": list(group_ids), "users": []},
                "action": "allow",
                "enabled": True,
            }
        ],
    }


def _merge_policies(*rulesets: dict) -> dict:
    """Combine several ``_policy(...)`` documents into one, concatenating
    their rules -- for a caller that needs distinct group-gates on more than
    one permission in the SAME ``get_ruleset`` double (the old per-row seam
    let each ``(provider, permission)`` resolve independently; the document
    seam has exactly one document, so this is that document's equivalent)."""
    return {
        "policy_id": "ruleset",
        "version": 1,
        "default_action": "deny",
        "rules": [rule for ruleset in rulesets for rule in ruleset["rules"]],
    }


class _RevokeHarness:
    """The grant layer with only its storage/provider seams stubbed.

    ``core.grants.revoke`` itself runs for real -- its status check, its
    provider-before-write ordering, and crucially its ``audit.emit`` of
    ``grant.revoked`` with the ``actor_type`` the worker threaded in. Patching
    ``scim_deprovision.revoke`` instead would have made the provenance
    assertions in this file assertions about a Mock's kwargs.
    """

    def __init__(self, grants, pages=None):
        self.grants = {grant.request_id: grant for grant in grants}
        self.revoked: list[str] = []
        # Default: one page, exhausted (cursor None).
        self.pages = pages if pages is not None else [(list(grants), None)]

    def _get_access_request(self, request_id, consistent=False):
        return self.grants.get(request_id)

    def _revoke_request_for_actor(self, request_id, *, actor, expected_statuses, revoked_at):
        self.revoked.append(request_id)
        return True

    def __enter__(self):
        self._patches = [
            patch("src.core.grants.get_access_request", side_effect=self._get_access_request),
            patch("src.core.grants.revoke_request_for_actor", side_effect=self._revoke_request_for_actor),
            patch("src.core.grants.get_provider"),
            patch("src.core.grants.cancel_revocation_schedule"),
            patch("src.core.grants.emit_access_ended"),
            patch(
                "src.core.grants.get_account",
                return_value={
                    "account_id": "900000001000",
                    "account_name": "Prod",
                    "cloud_provider": "tencent",
                },
            ),
            # Task 10: the Oracle Cloud marker, processing walk and config read are pinned in
            # tests/services/test_lane_deprovision.py; here they must not reach real boto3.
            patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker"),
            patch.object(scim_deprovision.dynamo_service, "list_requests_by_status", return_value=([], None)),
            patch.object(scim_deprovision.dynamo_service, "get_config_value", return_value=None),
            patch.object(scim_deprovision, "list_active_grants", side_effect=list(self.pages)),
        ]
        entered = [item.start() for item in self._patches]
        provider = MagicMock()
        provider.revoke_role.return_value = {"success": True}
        entered[2].return_value = provider
        self.listing = entered[-1]
        return self

    def __exit__(self, *exc):
        for item in reversed(self._patches):
            item.stop()
        return False


def _run_worker(payload: dict) -> dict:
    """The worker, on the payload the router produced. Verbatim: no rebuild."""
    return scim_deprovision.process_scim_deprovision(payload, client=MagicMock())


class TestThePolicyFenceIsReal:
    """Both halves of the fence, against REAL store state.

    The autouse ``_stub_role_policy_read`` fixture makes an unpolicied table the
    default, and an unpolicied table is OPEN, which is everyone-eligible. These
    two tests prove the denial the removal tests rely on is caused by the group
    membership changing and by nothing else -- the same policy permits while the
    membership stands.
    """

    def test_the_policy_permits_while_the_member_is_still_in_the_group(self, client):
        user_id = _create_user(client)
        group_id = _create_group(client, members=[user_id])
        with patch.object(policies, "get_ruleset", return_value=_policy([group_id])):
            assert policies.is_eligible(EMAIL, "tencent", "900000001000", "AdminPermissions") is True

    def test_the_same_policy_denies_once_the_member_is_removed(self, client, lambda_invoke):
        user_id = _create_user(client)
        group_id = _create_group(client, members=[user_id])
        response = client.patch(
            f"/scim/v2/Groups/{group_id}",
            json=_remove_member_patch(user_id),
            headers=AUTH,
        )
        assert response.status_code == 200, response.text
        with patch.object(policies, "get_ruleset", return_value=_policy([group_id])):
            assert policies.is_eligible(EMAIL, "tencent", "900000001000", "AdminPermissions") is False

    def test_an_unpolicied_permission_stays_open_throughout(self, client, lambda_invoke):
        """The inverse of the fence: the removal must not deny everything.

        If this ever failed, the removal tests below would be revoking because
        the platform flipped to deny-by-default, not because a policy applied.
        """
        user_id = _create_user(client)
        group_id = _create_group(client, members=[user_id])
        client.patch(
            f"/scim/v2/Groups/{group_id}",
            json=_remove_member_patch(user_id),
            headers=AUTH,
        )
        # No get_policy patch: the autouse fixture's empty table == open.
        assert policies.is_eligible(EMAIL, "tencent", "900000001000", "ReadOnly") is True


class TestDeactivationEndToEnd:
    """``PATCH active=false`` -> every active grant revoked, policy not consulted."""

    def test_every_active_grant_is_revoked(self, client, lambda_invoke, audit_rows):
        user_id = _create_user(client)
        response = client.patch(f"/scim/v2/Users/{user_id}", json=_deactivate_patch(), headers=AUTH)
        assert response.status_code == 200, response.text

        payload = _captured_payloads(lambda_invoke)[0]
        assert payload["reason"] == "deactivated"

        grants = [_grant("req-1"), _grant("req-2", permission="ReadOnly")]
        with _RevokeHarness(grants) as harness:
            result = _run_worker(payload)
        assert result["revoked"] == 2
        assert sorted(harness.revoked) == ["req-1", "req-2"]

    def test_an_unpolicied_grant_goes_too_because_offboarding_never_asks(self, client, lambda_invoke):
        """Offboarding must not depend on eligibility coinciding with it.

        The policy installed here would leave the user ELIGIBLE (they are still
        in the allowed group), so a deactivation sweep that consulted policy
        would keep the grant. It must revoke anyway.
        """
        user_id = _create_user(client)
        group_id = _create_group(client, members=[user_id])
        response = client.patch(f"/scim/v2/Users/{user_id}", json=_deactivate_patch(), headers=AUTH)
        assert response.status_code == 200

        payload = _captured_payloads(lambda_invoke)[0]
        with patch.object(policies, "get_ruleset", return_value=_policy([group_id])):
            with _RevokeHarness([_grant("req-1")]) as harness:
                result = _run_worker(payload)
        assert result["revoked"] == 1
        assert harness.revoked == ["req-1"]

    def test_the_scim_response_is_200_even_when_the_sweep_would_fail(self, client, lambda_invoke):
        """The response went out before the sweep, so nothing it does can move it."""
        user_id = _create_user(client)
        lambda_invoke.invoke.side_effect = RuntimeError("lambda is down")
        response = client.patch(f"/scim/v2/Users/{user_id}", json=_deactivate_patch(), headers=AUTH)
        assert response.status_code == 200, response.text
        assert response.json()["active"] is False

    def test_a_worker_that_fails_every_revoke_still_leaves_the_response_alone(self, client, lambda_invoke):
        """The other half: the response is already 200 and stays 200 while the
        sweep reports failures, which are counted rather than raised."""
        user_id = _create_user(client)
        response = client.patch(f"/scim/v2/Users/{user_id}", json=_deactivate_patch(), headers=AUTH)
        assert response.status_code == 200

        payload = _captured_payloads(lambda_invoke)[0]
        with (
            patch.object(scim_deprovision, "list_active_grants", return_value=([_grant("req-1")], None)),
            patch.object(scim_deprovision, "revoke", side_effect=RuntimeError("provider down")),
            patch.object(scim_deprovision, "notify_reconciliation_operators"),
            patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker"),
            patch.object(scim_deprovision.dynamo_service, "list_requests_by_status", return_value=([], None)),
            patch.object(scim_deprovision.dynamo_service, "get_config_value", return_value=None),
        ):
            result = _run_worker(payload)
        assert result["failed"] == 1
        assert result["revoked"] == 0
        assert response.status_code == 200

    def test_the_cursor_is_walked_to_exhaustion(self, client, lambda_invoke):
        """A short first page is NOT exhaustion. A single call would leave a
        departed user's second grant live."""
        user_id = _create_user(client)
        client.patch(f"/scim/v2/Users/{user_id}", json=_deactivate_patch(), headers=AUTH)
        payload = _captured_payloads(lambda_invoke)[0]

        first, second = _grant("req-1"), _grant("req-2")
        pages = [
            ([first], {"status": "granted", "key": {"request_id": "req-1"}}),
            ([second], None),
        ]
        with _RevokeHarness([first, second], pages=pages) as harness:
            result = _run_worker(payload)
        assert harness.listing.call_count == 2
        assert result["revoked"] == 2


class TestDeleteEndToEnd:
    """``DELETE /Users/{id}`` -> 204, ``reason="deleted"``, everything revoked."""

    def test_delete_answers_204_and_sweeps_every_grant(self, client, lambda_invoke):
        user_id = _create_user(client)
        response = client.delete(f"/scim/v2/Users/{user_id}", headers=AUTH)
        assert response.status_code == 204, response.text
        assert response.content == b""

        payload = _captured_payloads(lambda_invoke)[0]
        assert payload["reason"] == "deleted"
        assert payload["user_scim_id"] == user_id

        grants = [_grant("req-1"), _grant("req-2", permission="ReadOnly")]
        with _RevokeHarness(grants) as harness:
            result = _run_worker(payload)
        assert result["revoked"] == 2
        assert sorted(harness.revoked) == ["req-1", "req-2"]

    def test_the_payload_carries_the_email_read_before_the_row_was_deleted(self, client, lambda_invoke):
        """The row is gone by the time the worker runs, so the email MUST have
        travelled in the payload -- there is nothing left to fall back to."""
        user_id = _create_user(client)
        client.delete(f"/scim/v2/Users/{user_id}", headers=AUTH)
        payload = _captured_payloads(lambda_invoke)[0]
        assert payload["email"] == EMAIL

        with _RevokeHarness([_grant("req-1")]) as harness:
            result = _run_worker(payload)
        assert result["unresolved"] is False
        assert harness.revoked == ["req-1"]

    def test_the_scim_response_is_204_even_when_the_enqueue_fails(self, client, lambda_invoke):
        user_id = _create_user(client)
        lambda_invoke.invoke.return_value = {"StatusCode": 500}
        response = client.delete(f"/scim/v2/Users/{user_id}", headers=AUTH)
        assert response.status_code == 204, response.text


class TestGroupRemovalEndToEnd:
    """The whole Stage-1-to-3 chain, with only the invoke and the grant seams
    stubbed: a real PATCH flips real store state, which flips real eligibility,
    which the real worker acts on."""

    def test_removal_flips_eligibility_then_the_worker_revokes(self, client, lambda_invoke):
        user_id = _create_user(client)
        group_id = _create_group(client, members=[user_id])
        policy = _policy([group_id])

        with patch.object(policies, "get_ruleset", return_value=policy):
            assert policies.is_eligible(EMAIL, "tencent", "900000001000", "AdminPermissions") is True

            response = client.patch(
                f"/scim/v2/Groups/{group_id}",
                json=_remove_member_patch(user_id),
                headers=AUTH,
            )
            assert response.status_code == 200, response.text
            assert response.json()["members"] == []

            assert policies.is_eligible(EMAIL, "tencent", "900000001000", "AdminPermissions") is False

            payload = _captured_payloads(lambda_invoke)[0]
            assert payload["reason"] == "group_membership_removed"

            with _RevokeHarness([_grant("req-1")]) as harness:
                result = _run_worker(payload)
        assert result["revoked"] == 1
        assert harness.revoked == ["req-1"]

    def test_only_the_newly_ineligible_grant_goes_and_the_other_survives(self, client, lambda_invoke):
        """The load-bearing asymmetry. ``AdminPermissions`` was gated on the
        group they just lost; ``ReadOnly`` is gated on a group they are still
        in. Exactly one grant may be revoked, and it must be the right one."""
        user_id = _create_user(client)
        lost_group = _create_group(client, display_name="Admins", members=[user_id])
        kept_group = _create_group(client, display_name="Readers", members=[user_id])

        merged_ruleset = _merge_policies(
            _policy([lost_group]),
            _policy([kept_group], permission="ReadOnly"),
        )

        with patch.object(policies, "get_ruleset", return_value=merged_ruleset):
            assert policies.is_eligible(EMAIL, "tencent", "900000001000", "AdminPermissions") is True
            assert policies.is_eligible(EMAIL, "tencent", "900000001000", "ReadOnly") is True

            response = client.patch(
                f"/scim/v2/Groups/{lost_group}",
                json=_remove_member_patch(user_id),
                headers=AUTH,
            )
            assert response.status_code == 200, response.text

            payload = _captured_payloads(lambda_invoke)[0]
            doomed = _grant("req-admin", permission="AdminPermissions")
            survivor = _grant("req-read", permission="ReadOnly")
            with _RevokeHarness([doomed, survivor]) as harness:
                result = _run_worker(payload)

        assert harness.revoked == ["req-admin"], "the still-eligible ReadOnly grant must survive a membership removal"
        assert "req-read" not in harness.revoked
        assert result["revoked"] == 1

    def test_an_unpolicied_grant_survives_a_membership_removal(self, client, lambda_invoke):
        """Open is the platform default: losing a group cannot revoke access
        that never required a group. An explicit open document (rather than
        removing the patch and relying on the autouse fixture's own open
        default) states that intent at the call site, and -- unlike the OLD
        ``get_policy`` seam -- ``get_ruleset`` returning ``None`` would mean
        "document missing" and raise, not "open", so ``None`` is not a valid
        substitute here."""
        user_id = _create_user(client)
        group_id = _create_group(client, members=[user_id])
        open_ruleset = {"policy_id": "ruleset", "version": 1, "default_action": "allow", "rules": []}
        with patch.object(policies, "get_ruleset", return_value=open_ruleset):
            client.patch(
                f"/scim/v2/Groups/{group_id}",
                json=_remove_member_patch(user_id),
                headers=AUTH,
            )
            payload = _captured_payloads(lambda_invoke)[0]
            with _RevokeHarness([_grant("req-1")]) as harness:
                result = _run_worker(payload)
        assert result["revoked"] == 0
        assert harness.revoked == []

    def test_a_group_delete_deprovisions_every_member(self, client, lambda_invoke):
        """Deleting a group sweeps every member.

        The mechanism asserted here is the store's fail-closed DELETE ordering:
        the group is dropped from every member's derived ``group_ids`` BEFORE
        the group row goes, so by worker time the member is denied on the
        derived index alone. A dangling group reference left behind in a
        rule's ``principal.groups`` is a SECOND, independent denial --
        verified empirically not to be what drives this test (gutting the
        ruleset walk's live-group intersection, ``_principal_matches``'s
        ``groups & live_group_ids``, leaves it green), and isolated with its
        own fence in
        ``tests/services/test_scim_deprovision.py::TestFailClosedThroughRealPolicies``.
        """
        first = _create_user(client)
        second = _create_user(client, email="ravit@acme.example")
        group_id = _create_group(client, members=[first, second])

        response = client.delete(f"/scim/v2/Groups/{group_id}", headers=AUTH)
        assert response.status_code == 204, response.text

        # The stated mechanism, asserted rather than assumed: the members were
        # dropped from the derived index before the group row was deleted.
        from src.api.scim import store

        assert store.get_user(first)["group_ids"] == []
        assert store.get_user(second)["group_ids"] == []

        payloads = _captured_payloads(lambda_invoke)
        assert {payload["user_scim_id"] for payload in payloads} == {first, second}
        assert {payload["reason"] for payload in payloads} == {"group_membership_removed"}

        with patch.object(policies, "get_ruleset", return_value=_policy([group_id])):
            with _RevokeHarness([_grant("req-1")]) as harness:
                result = _run_worker(payloads[0])
        assert result["revoked"] == 1
        assert harness.revoked == ["req-1"]

    def test_a_re_add_restores_eligibility(self, client, lambda_invoke):
        """The mover case: removed then re-added leaves the derived index
        consistent and the user eligible again."""
        user_id = _create_user(client)
        group_id = _create_group(client, members=[user_id])
        client.patch(
            f"/scim/v2/Groups/{group_id}",
            json=_remove_member_patch(user_id),
            headers=AUTH,
        )
        response = client.patch(
            f"/scim/v2/Groups/{group_id}",
            json={
                "schemas": [PATCH_SCHEMA],
                "Operations": [{"op": "add", "path": "members", "value": [{"value": user_id}]}],
            },
            headers=AUTH,
        )
        assert response.status_code == 200, response.text
        assert [member["value"] for member in response.json()["members"]] == [user_id]

        with patch.object(policies, "get_ruleset", return_value=_policy([group_id])):
            assert policies.is_eligible(EMAIL, "tencent", "900000001000", "AdminPermissions") is True

    def test_an_addition_never_enqueues_a_sweep(self, client, lambda_invoke):
        user_id = _create_user(client)
        group_id = _create_group(client, display_name="SRE")
        client.patch(
            f"/scim/v2/Groups/{group_id}",
            json={
                "schemas": [PATCH_SCHEMA],
                "Operations": [{"op": "add", "path": "members", "value": [{"value": user_id}]}],
            },
            headers=AUTH,
        )
        assert lambda_invoke.invoke.call_count == 0

    def test_the_scim_response_is_200_even_when_the_enqueue_raises(self, client, lambda_invoke):
        user_id = _create_user(client)
        group_id = _create_group(client, members=[user_id])
        lambda_invoke.invoke.side_effect = RuntimeError("lambda is down")
        response = client.patch(
            f"/scim/v2/Groups/{group_id}",
            json=_remove_member_patch(user_id),
            headers=AUTH,
        )
        assert response.status_code == 200, response.text
        assert response.json()["members"] == []


class TestThePayloadContract:
    """Router output IS worker input. This is the seam a rename would break
    while every seam test in Tasks 6, 7 and 12 stayed green."""

    def test_the_captured_payload_is_exactly_what_the_worker_expects(self, client, lambda_invoke):
        user_id = _create_user(client)
        client.patch(f"/scim/v2/Users/{user_id}", json=_deactivate_patch(), headers=AUTH)
        payload = _captured_payloads(lambda_invoke)[0]

        assert payload == {
            "action": scim_deprovision.SCIM_DEPROVISION_ACTION,
            "user_scim_id": user_id,
            "reason": "deactivated",
            "email": EMAIL,
        }
        # The worker accepts it without a KeyError or a ValueError, which is the
        # part a key rename would break.
        with _RevokeHarness([_grant("req-1")]):
            result = _run_worker(payload)
        assert result["unresolved"] is False

    def test_the_invoke_targets_the_revoke_lambda_asynchronously(self, client, lambda_invoke):
        user_id = _create_user(client)
        client.delete(f"/scim/v2/Users/{user_id}", headers=AUTH)
        kwargs = lambda_invoke.invoke.call_args.kwargs
        assert kwargs["FunctionName"] == REVOKE_FUNCTION
        assert kwargs["InvocationType"] == "Event"
        assert kwargs["Qualifier"] == "live"

    def test_every_enqueued_reason_is_one_the_worker_accepts(self, client, lambda_invoke):
        """All three reasons the routers can emit, collected from real requests
        and checked against the worker's own closed vocabulary."""
        user_id = _create_user(client)
        group_id = _create_group(client, members=[user_id])
        client.patch(
            f"/scim/v2/Groups/{group_id}",
            json=_remove_member_patch(user_id),
            headers=AUTH,
        )
        client.patch(f"/scim/v2/Users/{user_id}", json=_deactivate_patch(), headers=AUTH)
        client.delete(f"/scim/v2/Users/{user_id}", headers=AUTH)

        reasons = {payload["reason"] for payload in _captured_payloads(lambda_invoke)}
        assert reasons == {"group_membership_removed", "deactivated", "deleted"}
        assert reasons <= scim_deprovision.DEPROVISION_REASONS

    def test_the_revoke_lambda_dispatches_the_captured_payload_to_the_worker(self, client, lambda_invoke):
        """The last hop: ``src/app_revoke.py`` must route these bytes to the
        worker.

        Asserted by CALLING the handler, not by comparing the payload's
        ``action`` to ``app_revoke.SCIM_DEPROVISION_ACTION`` -- that constant is
        the same object imported from ``scim_deprovision``, so the comparison
        would be the constant against itself and a hardcoded literal in the
        branch would sail through it.
        """
        user_id = _create_user(client)
        client.delete(f"/scim/v2/Users/{user_id}", headers=AUTH)
        payload = _captured_payloads(lambda_invoke)[0]

        from src import app_revoke

        with (
            patch.object(app_revoke, "process_scim_deprovision") as worker,
            patch.object(app_revoke, "_get_slack_client"),
        ):
            worker.return_value = {"revoked": 1, "skipped": 0, "failed": 0}
            context = MagicMock(invoked_function_arn="")
            context.get_remaining_time_in_millis.return_value = 25_000
            app_revoke.lambda_handler(payload, context)
        worker.assert_called_once()
        assert worker.call_args.args[0] == payload
        assert worker.call_args.kwargs["in_revoke_worker"] is True


class TestAuditProvenanceEndToEnd:
    """Task 12's worker emits no audit of its own, so the two ``actor_type``
    values are only observable together HERE -- through the real ``emit``, whose
    closed ``ACTIONS``/``ACTOR_TYPES`` frozensets a patched ``emit`` would skip.
    """

    def test_the_scim_mutation_audits_as_scim(self, client, lambda_invoke, audit_rows):
        user_id = _create_user(client)
        client.patch(f"/scim/v2/Users/{user_id}", json=_deactivate_patch(), headers=AUTH)

        deactivations = [row for row in audit_rows if row["action"] == "scim.user_deactivated"]
        assert len(deactivations) == 1
        assert deactivations[0]["actor_type"] == "scim"
        assert deactivations[0]["actor"] == "scim-aaaabbbbccccdddd"

    def test_the_membership_removal_audits_as_scim(self, client, lambda_invoke, audit_rows):
        user_id = _create_user(client)
        group_id = _create_group(client, members=[user_id])
        client.patch(
            f"/scim/v2/Groups/{group_id}",
            json=_remove_member_patch(user_id),
            headers=AUTH,
        )
        removals = [row for row in audit_rows if row["action"] == "scim.group_member_removed"]
        assert len(removals) == 1
        assert removals[0]["actor_type"] == "scim"
        assert removals[0]["details"]["user_id"] == user_id
        assert removals[0]["details"]["group_id"] == group_id

    def test_the_workers_revokes_audit_as_system(self, client, lambda_invoke, audit_rows):
        user_id = _create_user(client)
        client.patch(f"/scim/v2/Users/{user_id}", json=_deactivate_patch(), headers=AUTH)
        payload = _captured_payloads(lambda_invoke)[0]

        with _RevokeHarness([_grant("req-1")]):
            _run_worker(payload)

        revocations = [row for row in audit_rows if row["action"] == "grant.revoked"]
        assert len(revocations) == 1
        assert revocations[0]["actor_type"] == "system", (
            "the async worker's own revokes are 'system'; 'scim' is reserved for the IdP-inbound mutation"
        )
        assert revocations[0]["actor"] == scim_deprovision.DEPROVISION_ACTOR
        assert revocations[0]["details"]["action_source"] == "scim"

    def test_both_halves_appear_on_one_end_to_end_removal(self, client, lambda_invoke, audit_rows):
        """The two provenances side by side, from one PATCH: the IdP's mutation
        and our machinery's revoke, distinguishable in the audit log."""
        user_id = _create_user(client)
        group_id = _create_group(client, members=[user_id])
        with patch.object(policies, "get_ruleset", return_value=_policy([group_id])):
            client.patch(
                f"/scim/v2/Groups/{group_id}",
                json=_remove_member_patch(user_id),
                headers=AUTH,
            )
            payload = _captured_payloads(lambda_invoke)[0]
            with _RevokeHarness([_grant("req-1")]):
                _run_worker(payload)

        by_action = {row["action"]: row for row in audit_rows}
        assert by_action["scim.group_member_removed"]["actor_type"] == "scim"
        assert by_action["grant.revoked"]["actor_type"] == "system"


OLD, NEW = EMAIL, "dana.new@acme.example"


def _put_user(client, user_id, email, *, active=True):
    response = client.put(
        f"/scim/v2/Users/{user_id}",
        json={
            "schemas": [USER_SCHEMA],
            "userName": email,
            "emails": [{"value": email, "type": "work", "primary": True}],
            "active": active,
        },
        headers=AUTH,
    )
    assert response.status_code == 200, response.text


def _sweep_by_address(payload, grants_by_address):
    """Run the worker; grants are listed only under the address they were created with."""
    revoked, tokens = [], []
    with (
        patch.object(
            scim_deprovision,
            "list_active_grants",
            side_effect=lambda *, requester_scope, start_key, statuses: (
                grants_by_address.get(requester_scope, []),
                None,
            ),
        ),
        patch.object(scim_deprovision, "revoke", side_effect=lambda request_id, *a, **k: revoked.append(request_id)),
        patch.object(scim_deprovision, "revoke_oauth_tokens_for_email", side_effect=lambda e, **k: tokens.append(e) or 0),
        patch.object(scim_deprovision, "list_oauth_token_records", return_value=[]),
        patch.object(scim_deprovision.tombstones_service, "close_sign_ins"),
        patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker"),
        patch.object(scim_deprovision.dynamo_service, "list_requests_by_status", return_value=([], None)),
        patch.object(scim_deprovision.dynamo_service, "query_requests_by_status", return_value=([], None)),
        patch.object(scim_deprovision.dynamo_service, "get_config_value", return_value=None),
    ):
        _run_worker(payload)
    return revoked, tokens


BOTH = {OLD: [_grant("req-old")], NEW: [_grant("req-new")]}


class TestOffboardingAfterAChangeOfAddress:
    def test_the_change_ends_the_sessions_under_the_old_address_only(self, client, lambda_invoke):
        user_id = _create_user(client)
        _put_user(client, user_id, NEW)

        (payload,) = _captured_payloads(lambda_invoke)
        assert payload["reason"] == "address_changed"
        revoked, tokens = _sweep_by_address(payload, BOTH)
        assert tokens == [OLD]
        assert revoked == []

    def test_a_later_deactivation_covers_both_addresses(self, client, lambda_invoke):
        user_id = _create_user(client)
        _put_user(client, user_id, NEW)
        client.patch(f"/scim/v2/Users/{user_id}", json=_deactivate_patch(), headers=AUTH)

        revoked, tokens = _sweep_by_address(_captured_payloads(lambda_invoke)[-1], BOTH)
        assert revoked == ["req-new", "req-old"]
        assert tokens == [NEW, OLD]

    def test_one_put_that_renames_and_deactivates_covers_both(self, client, lambda_invoke):
        user_id = _create_user(client)
        _put_user(client, user_id, NEW, active=False)

        renamed, payload = _captured_payloads(lambda_invoke)
        assert (renamed["reason"], payload["reason"]) == ("address_changed", "deactivated")
        assert _sweep_by_address(renamed, BOTH)[1] == [OLD]
        assert _sweep_by_address(payload, BOTH)[0] == ["req-new", "req-old"]

    def test_deletion_passes_the_earlier_addresses_on(self, client, lambda_invoke):
        user_id = _create_user(client)
        _put_user(client, user_id, NEW)
        assert client.delete(f"/scim/v2/Users/{user_id}", headers=AUTH).status_code == 204

        assert _sweep_by_address(_captured_payloads(lambda_invoke)[-1], BOTH)[0] == ["req-new", "req-old"]

    def test_a_group_removal_covers_earlier_addresses_and_judges_the_current_one(self, client, lambda_invoke):
        user_id = _create_user(client)
        group_id = _create_group(client, members=[user_id])
        _put_user(client, user_id, NEW)
        client.patch(f"/scim/v2/Groups/{group_id}", json=_remove_member_patch(user_id), headers=AUTH)

        payload = _captured_payloads(lambda_invoke)[-1]
        with patch.object(scim_deprovision, "is_eligible", side_effect=lambda email, *a: email != NEW) as eligible:
            revoked, _ = _sweep_by_address(payload, BOTH)
        assert revoked == ["req-new", "req-old"]
        assert {call.args[0] for call in eligible.call_args_list} == {NEW}

    @pytest.mark.parametrize("deleted", [False, True])
    def test_what_the_next_holder_creates_is_left_alone(self, client, lambda_invoke, deleted):
        user_id = _create_user(client)
        mine = _grant("req-mine")
        _put_user(client, user_id, NEW)
        other = _create_user(client, email=OLD)
        theirs = _grant("req-theirs")
        _put_user(client, other, "third@acme.example")
        if deleted:
            client.delete(f"/scim/v2/Users/{user_id}", headers=AUTH)
        else:
            client.patch(f"/scim/v2/Users/{user_id}", json=_deactivate_patch(), headers=AUTH)

        revoked, _ = _sweep_by_address(_captured_payloads(lambda_invoke)[-1], {OLD: [mine, theirs]})

        assert revoked == ["req-mine"]

    def test_an_address_change_ends_sessions_even_when_somebody_holds_it_already(self, client, lambda_invoke):
        user_id = _create_user(client)
        _put_user(client, user_id, NEW)
        payload = _captured_payloads(lambda_invoke)[-1]
        _create_user(client, email=OLD)

        assert _sweep_by_address(payload, {})[1] == [OLD]


def test_the_sweep_reads_states_in_the_order_requests_move_through_them():
    """A request advancing while the sweep runs is still ahead of it, including one not yet granted."""
    reads = []

    def listing(*, requester_scope, start_key, statuses):
        reads.extend(statuses)
        return [], None

    with (
        patch.object(scim_deprovision, "list_active_grants", side_effect=listing),
        patch.object(
            scim_deprovision.lane_deprovision,
            "sweep_processing_rows",
            side_effect=lambda *a, **k: reads.append("processing") or False,
        ),
        patch.object(scim_deprovision, "revoke_oauth_tokens_for_email", return_value=0),
        patch.object(scim_deprovision.lane_request_store, "put_deprovision_marker"),
        patch.object(scim_deprovision, "_end_sessions"),
        patch.object(scim_deprovision, "current_ownership", return_value=None),
    ):
        scim_deprovision.process_scim_deprovision(
            {"action": "scim_deprovision", "email": "a@example.com", "user_scim_id": "u-1", "reason": "deactivated"},
            client=MagicMock(),
        )

    assert reads == ["processing", "grant_pending", "granted", "finalizing", "approved"]


class TestWhatAnEarlierAddressCovers:
    """``core.scim_store.AddressHistory``: whose was something created under an earlier address."""

    T = ["2026-01-0%dT00:00:00+00:00" % day for day in range(1, 8)]

    def _history(self, previous, rows=()):
        with patch.object(scim_store, "list_user_records", return_value=list(rows)):
            (history,) = scim_store.earlier_ownership("me", "new@acme.example", previous)
        return history

    def _entry(self, since, until):
        entry = {"address": OLD, "until": self.T[until]}
        return entry if since is None else {**entry, "since": self.T[since]}

    def test_only_the_recorded_period_is_covered(self):
        history = self._history([self._entry(1, 3)], [{"scim_id": "b", "email": OLD, "email_since": self.T[4]}])
        assert [history.covers(self.T[day]) for day in (0, 2, 5)] == [False, True, False]
        assert history.covers(None) is None

    def test_an_unrecorded_start_is_unclear_only_where_another_row_may_have_held_it(self):
        earlier_holder = {"scim_id": "b", "previous_emails": [self._entry(None, 1)]}
        history = self._history([self._entry(None, 3)], [earlier_holder])
        assert [history.covers(self.T[day]) for day in (0, 2, 5)] == [None, True, False]

    def test_with_no_other_holder_an_unreadable_time_is_covered_and_one_outside_is_reported(self):
        history = self._history([self._entry(1, 3)])
        assert history.covers("") is True
        assert history.covers(self.T[5]) is None

    def test_an_entry_without_a_period_is_ignored(self):
        with patch.object(scim_store, "list_user_records", return_value=[]):
            assert scim_store.earlier_ownership("me", "new@acme.example", [OLD]) == []


class TestOtherHoldersAtOffboarding:
    def _offboard_after_somebody_else_took_the_address(self, client, lambda_invoke, grants):
        user_id = _create_user(client)
        _put_user(client, user_id, NEW)
        other = _create_user(client, email=OLD)
        client.delete(f"/scim/v2/Users/{user_id}", headers=AUTH)
        github, teams, reports = [], [], []
        with (
            patch.object(scim_deprovision, "enqueue_github_jit_cleanup", side_effect=lambda email: github.append(email) or 0),
            patch.object(scim_deprovision, "enqueue_github_team_cleanup", side_effect=lambda email: teams.append(email)),
            patch.object(
                scim_deprovision.lane_deprovision, "post_ops_text", side_effect=lambda c, text: reports.append(text)
            ),
        ):
            revoked, _ = _sweep_by_address(_captured_payloads(lambda_invoke)[-1], {OLD: grants})
        return revoked, github, teams, reports, other

    def test_github_cleanup_is_skipped_and_reported_once_with_what_is_unclear(self, client, lambda_invoke):
        undated = _grant("req-undated")
        undated.created_at = ""

        revoked, github, teams, reports, other = self._offboard_after_somebody_else_took_the_address(
            client, lambda_invoke, [undated]
        )

        assert revoked == []
        assert github == teams == [NEW]
        (report,) = reports
        assert "request req-undated" in report and other in report


class TestOffboardingSomebodyWhoTookOverAnAddress:
    """The current address was another user's before: what that user created under it stays."""

    def _take_over(self, client, *, renamed: bool):
        previous = _create_user(client)
        theirs = _grant("req-theirs")
        _put_user(client, previous, "moved@acme.example")
        if renamed:
            user_id = _create_user(client, email=NEW)
            _put_user(client, user_id, OLD)
        else:
            user_id = _create_user(client, email=OLD)
        return user_id, theirs, _grant("req-mine")

    @pytest.mark.parametrize("renamed", [False, True])
    @pytest.mark.parametrize("deleted", [False, True])
    def test_only_what_was_created_since_the_person_took_it_is_removed(self, client, lambda_invoke, renamed, deleted):
        hook = MagicMock()
        client.app.state.offboard_api_keys = hook
        user_id, theirs, mine = self._take_over(client, renamed=renamed)
        undated = _grant("req-undated")
        undated.created_at = ""
        if deleted:
            client.delete(f"/scim/v2/Users/{user_id}", headers=AUTH)
        else:
            client.patch(f"/scim/v2/Users/{user_id}", json=_deactivate_patch(), headers=AUTH)

        (keys,) = [c.kwargs for c in hook.call_args_list if c.args[0] == OLD]
        assert keys["covers"](theirs.created_at) is False
        assert keys["covers"](mine.created_at) is True
        reports = []
        with patch.object(
            scim_deprovision.lane_deprovision, "post_ops_text", side_effect=lambda c, text: reports.append(text)
        ):
            revoked, _ = _sweep_by_address(_captured_payloads(lambda_invoke)[-1], {OLD: [theirs, mine, undated]})

        assert revoked == ["req-mine"]
        (report,) = reports
        assert "request req-undated" in report and "req-theirs" not in report

    def test_a_group_removal_leaves_the_earlier_holders_grants(self, client, lambda_invoke):
        user_id, theirs, mine = self._take_over(client, renamed=False)
        group_id = _create_group(client, members=[user_id])
        client.patch(f"/scim/v2/Groups/{group_id}", json=_remove_member_patch(user_id), headers=AUTH)

        with patch.object(scim_deprovision, "is_eligible", return_value=False):
            revoked, _ = _sweep_by_address(_captured_payloads(lambda_invoke)[-1], {OLD: [theirs, mine]})

        assert revoked == ["req-mine"]


def test_a_closure_or_marker_dated_in_the_past_never_moves_a_later_one_back(monkeypatch):
    early, late = "2026-01-01T00:00:00+00:00", "2026-02-01T00:00:00+00:00"
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with mock_aws():
        db = boto3.resource("dynamodb")
        for variable, name, key in (
            ("TOKEN_FAMILY_TOMBSTONES_TABLE", "closures", "family_id"),
            ("DEPROVISION_MARKERS_TABLE", "markers", "email"),
        ):
            monkeypatch.setenv(variable, name)
            db.create_table(
                TableName=name,
                KeySchema=[{"AttributeName": key, "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"}],
                BillingMode="PAY_PER_REQUEST",
            )
        tombstones.reset_dynamodb()
        dynamo.reset_dynamodb()
        tombstones.close_sign_ins(OLD, reason="r", at=late)
        tombstones.close_sign_ins(OLD, reason="r", at=early)
        lane_request_store.put_deprovision_marker(OLD, deprovisioned_at=late)
        lane_request_store.put_deprovision_marker(OLD, deprovisioned_at=early, only_forward=True)

        assert tombstones.sign_ins_closed_at(OLD) == late
        assert db.Table("markers").scan()["Items"][0]["deprovisioned_at"] == late
    tombstones.reset_dynamodb()
    dynamo.reset_dynamodb()
