"""SCIM Users contract tests.

Shape sources: RFC 7643/7644 for everything structural, and JumpCloud's
documented attribute mapping for the payload bodies (see the plan's Verified
SCIM research section). Where JumpCloud's exact wire format is UNVERIFIED --
notably the deactivation PatchOp -- BOTH observed shapes are tested, because
betting on one would be a guess dressed as a contract.
"""

from unittest.mock import Mock, patch

import pytest
from fastapi.testclient import TestClient

# TASK 8: SCIM moved to the trusted boundary, so these contract tests drive
# the boundary's app. The ROUTERS and the store are unchanged -- only the
# process that mounts them moved -- so every assertion below still pins the
# same behaviour, now proving the boundary serves it.
from src.security.directory_ingress import create_scim_app as create_app

SCIM_RECORD = {"token_id": "aaaabbbbccccdddd", "revoked": False}
PATCH_OP_URN = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
AUTH = {"Authorization": "Bearer scim_aaaabbbbccccdddd_secret"}
USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"

# The body JumpCloud's documented attribute mapping produces:
#   email -> userName, toScimEmails(email) -> emails, name.givenName/familyName,
#   displayName (with fallback chain), externalId (falls back to jcUser.id), active
JUMPCLOUD_CREATE_USER = {
    "schemas": [USER_SCHEMA],
    "userName": "dana@acme.example",
    "name": {"givenName": "Dana", "familyName": "Levi"},
    "displayName": "Dana Levi",
    "emails": [{"value": "dana@acme.example", "type": "work", "primary": True}],
    "externalId": "5f1c0a9b8e7d6c5b4a392817",
    "active": True,
}


@pytest.fixture
def client(scim_tables):
    """scim_tables: the moto fixture from tests/api/scim/conftest.py (Task 3)."""
    with patch("src.api.auth.authenticate_scim_token", return_value=SCIM_RECORD):
        yield TestClient(create_app())


@pytest.fixture(autouse=True)
def stub_audit():
    with patch("src.api.scim.routers.users.emit") as mock:
        yield mock


class TestCreateUser:
    def test_jumpcloud_create_payload_is_accepted(self, client):
        response = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH)
        assert response.status_code == 201, response.text
        body = response.json()
        assert body["schemas"] == [USER_SCHEMA]
        assert body["userName"] == "dana@acme.example"
        assert body["active"] is True
        assert body["externalId"] == "5f1c0a9b8e7d6c5b4a392817"
        assert body["name"] == {"givenName": "Dana", "familyName": "Levi"}
        assert body["emails"][0]["value"] == "dana@acme.example"

    def test_id_is_a_json_string(self, client):
        """JumpCloud hard requirement: it rejects a non-string id outright."""
        body = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()
        assert isinstance(body["id"], str)
        assert body["id"]

    def test_response_media_type_is_scim_json(self, client):
        response = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH)
        assert response.headers["content-type"].startswith("application/scim+json")

    def test_location_header_points_at_the_resource(self, client):
        response = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH)
        assert response.headers["location"].endswith(f"/scim/v2/Users/{response.json()['id']}")

    def test_meta_carries_resource_type_and_timestamps(self, client):
        meta = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["meta"]
        assert meta["resourceType"] == "User"
        assert meta["created"] and meta["lastModified"]

    def test_unknown_attributes_are_accepted_and_ignored(self, client):
        payload = dict(
            JUMPCLOUD_CREATE_USER,
            nickName="dl",
            phoneNumbers=[{"value": "+1"}],
            **{"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"department": "Platform"}},
        )
        response = client.post("/scim/v2/Users", json=payload, headers=AUTH)
        assert response.status_code == 201
        assert "nickName" not in response.json()

    def test_duplicate_username_is_409_uniqueness(self, client):
        client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH)
        response = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH)
        assert response.status_code == 409
        body = response.json()
        assert body["schemas"] == [ERROR_SCHEMA]
        assert body["status"] == "409"  # RFC 7644 3.12: a STRING
        assert body["scimType"] == "uniqueness"

    def test_missing_username_is_400_invalid_value(self, client):
        response = client.post("/scim/v2/Users", json={"schemas": [USER_SCHEMA], "active": True}, headers=AUTH)
        assert response.status_code == 400
        assert response.json()["scimType"] == "invalidValue"

    def test_active_defaults_to_true_when_absent(self, client):
        payload = {k: v for k, v in JUMPCLOUD_CREATE_USER.items() if k != "active"}
        assert client.post("/scim/v2/Users", json=payload, headers=AUTH).json()["active"] is True

    def test_creation_is_audited_as_user_provisioned(self, client, stub_audit):
        client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH)
        actions = [call.args[0] for call in stub_audit.call_args_list]
        assert "scim.user_provisioned" in actions
        provisioned = next(c for c in stub_audit.call_args_list if c.args[0] == "scim.user_provisioned")
        assert provisioned.args[1] == "scim-aaaabbbbccccdddd"
        assert provisioned.args[2] == "scim"


class TestGetAndListUsers:
    def test_get_by_id_returns_the_resource(self, client):
        created = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()
        response = client.get(f"/scim/v2/Users/{created['id']}", headers=AUTH)
        assert response.status_code == 200
        assert response.json()["id"] == created["id"]

    def test_get_unknown_id_is_404(self, client):
        response = client.get("/scim/v2/Users/does-not-exist", headers=AUTH)
        assert response.status_code == 404
        assert response.json()["schemas"] == [ERROR_SCHEMA]
        assert response.json()["status"] == "404"

    def test_test_connection_filter_finds_the_user(self, client):
        """JumpCloud's Test Connection issues exactly this request."""
        client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH)
        response = client.get('/scim/v2/Users?filter=userName eq "dana@acme.example"', headers=AUTH)
        assert response.status_code == 200
        body = response.json()
        assert body["schemas"] == [LIST_SCHEMA]
        assert body["totalResults"] == 1
        assert body["Resources"][0]["userName"] == "dana@acme.example"

    def test_filter_on_an_absent_user_is_an_empty_list_not_404(self, client):
        """Test Connection requires a MISS here to be a clean empty ListResponse."""
        response = client.get('/scim/v2/Users?filter=userName eq "nobody@acme.example"', headers=AUTH)
        assert response.status_code == 200
        assert response.json()["totalResults"] == 0
        assert response.json()["Resources"] == []

    def test_filter_matching_is_case_insensitive(self, client):
        client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH)
        response = client.get('/scim/v2/Users?filter=userName eq "DANA@ACME.EXAMPLE"', headers=AUTH)
        assert response.json()["totalResults"] == 1

    def test_an_unsupported_filter_is_400_invalidFilter(self, client):
        response = client.get('/scim/v2/Users?filter=name.familyName sw "Le"', headers=AUTH)
        assert response.status_code == 400
        assert response.json()["scimType"] == "invalidFilter"

    def test_pagination_start_index_is_one_based(self, client):
        for n in range(3):
            client.post(
                "/scim/v2/Users",
                json=dict(
                    JUMPCLOUD_CREATE_USER,
                    userName=f"u{n}@acme.example",
                    emails=[{"value": f"u{n}@acme.example", "primary": True}],
                ),
                headers=AUTH,
            )
        first = client.get("/scim/v2/Users?startIndex=1&count=2", headers=AUTH).json()
        assert first["startIndex"] == 1
        assert first["itemsPerPage"] == 2
        assert first["totalResults"] == 3
        second = client.get("/scim/v2/Users?startIndex=3&count=2", headers=AUTH).json()
        assert second["startIndex"] == 3
        assert len(second["Resources"]) == 1

    def test_start_index_below_one_clamps_to_one(self, client):
        """RFC 7644 3.4.2.4: 'a value less than 1 SHALL be interpreted as 1'."""
        client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH)
        assert client.get("/scim/v2/Users?startIndex=0", headers=AUTH).json()["startIndex"] == 1
        assert client.get("/scim/v2/Users?startIndex=-5", headers=AUTH).json()["startIndex"] == 1


class TestDeactivation:
    """JumpCloud deactivates via PATCH active=false, NOT via DELETE (verified).
    The exact PatchOp body is UNVERIFIED, so both observed shapes must work.
    """

    def _create(self, client):
        return client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]

    def test_pathed_active_false_deactivates(self, client):
        scim_id = self._create(client)
        response = client.patch(
            f"/scim/v2/Users/{scim_id}",
            json={"schemas": [PATCH_SCHEMA], "Operations": [{"op": "replace", "path": "active", "value": False}]},
            headers=AUTH,
        )
        assert response.status_code == 200
        assert response.json()["active"] is False

    def test_pathless_value_object_also_deactivates(self, client):
        """The other shape seen in the wild: no path, value is an object."""
        scim_id = self._create(client)
        response = client.patch(
            f"/scim/v2/Users/{scim_id}",
            json={"schemas": [PATCH_SCHEMA], "Operations": [{"op": "replace", "value": {"active": False}}]},
            headers=AUTH,
        )
        assert response.status_code == 200
        assert response.json()["active"] is False

    def test_capitalized_op_is_accepted(self, client):
        """Entra emits 'Replace'; JumpCloud's case is UNVERIFIED. Case-fold."""
        scim_id = self._create(client)
        response = client.patch(
            f"/scim/v2/Users/{scim_id}",
            json={"schemas": [PATCH_SCHEMA], "Operations": [{"op": "Replace", "path": "active", "value": False}]},
            headers=AUTH,
        )
        assert response.status_code == 200
        assert response.json()["active"] is False

    @pytest.mark.parametrize("raw", ["false", "False", False])
    def test_string_and_bool_false_both_deactivate(self, client, raw):
        """Some clients send the boolean as a JSON string."""
        scim_id = self._create(client)
        response = client.patch(
            f"/scim/v2/Users/{scim_id}",
            json={"schemas": [PATCH_SCHEMA], "Operations": [{"op": "replace", "path": "active", "value": raw}]},
            headers=AUTH,
        )
        assert response.json()["active"] is False

    def test_reactivation_works(self, client):
        scim_id = self._create(client)
        client.patch(
            f"/scim/v2/Users/{scim_id}",
            json={"schemas": [PATCH_SCHEMA], "Operations": [{"op": "replace", "path": "active", "value": False}]},
            headers=AUTH,
        )
        response = client.patch(
            f"/scim/v2/Users/{scim_id}",
            json={"schemas": [PATCH_SCHEMA], "Operations": [{"op": "replace", "path": "active", "value": True}]},
            headers=AUTH,
        )
        assert response.json()["active"] is True

    def test_deactivation_is_audited_and_enqueues_deprovision(self, client, stub_audit):
        scim_id = self._create(client)
        with patch("src.api.scim.routers.users.enqueue_scim_deprovision") as enqueue:
            client.patch(
                f"/scim/v2/Users/{scim_id}",
                json={"schemas": [PATCH_SCHEMA], "Operations": [{"op": "replace", "path": "active", "value": False}]},
                headers=AUTH,
            )
        assert "scim.user_deactivated" in [c.args[0] for c in stub_audit.call_args_list]
        enqueue.assert_called_once()
        assert enqueue.call_args.kwargs["reason"] == "deactivated"

    def test_reactivation_does_NOT_enqueue_deprovision(self, client):
        scim_id = self._create(client)
        client.patch(
            f"/scim/v2/Users/{scim_id}",
            json={"schemas": [PATCH_SCHEMA], "Operations": [{"op": "replace", "path": "active", "value": False}]},
            headers=AUTH,
        )
        with patch("src.api.scim.routers.users.enqueue_scim_deprovision") as enqueue:
            client.patch(
                f"/scim/v2/Users/{scim_id}",
                json={"schemas": [PATCH_SCHEMA], "Operations": [{"op": "replace", "path": "active", "value": True}]},
                headers=AUTH,
            )
        enqueue.assert_not_called()

    def test_an_already_inactive_user_does_not_re_enqueue(self, client):
        """Idempotency: a repeated active=false must not fan out a second sweep."""
        scim_id = self._create(client)
        client.patch(
            f"/scim/v2/Users/{scim_id}",
            json={"schemas": [PATCH_SCHEMA], "Operations": [{"op": "replace", "path": "active", "value": False}]},
            headers=AUTH,
        )
        with patch("src.api.scim.routers.users.enqueue_scim_deprovision") as enqueue:
            client.patch(
                f"/scim/v2/Users/{scim_id}",
                json={"schemas": [PATCH_SCHEMA], "Operations": [{"op": "replace", "path": "active", "value": False}]},
                headers=AUTH,
            )
        enqueue.assert_not_called()

    def test_a_failed_enqueue_never_fails_the_scim_response(self, client):
        """Spec section 6: de-provisioning identity must not be blocked by a
        downstream hiccup. The IdP sees 200 regardless."""
        scim_id = self._create(client)
        with patch("src.api.scim.routers.users.enqueue_scim_deprovision", side_effect=RuntimeError("lambda down")):
            response = client.patch(
                f"/scim/v2/Users/{scim_id}",
                json={"schemas": [PATCH_SCHEMA], "Operations": [{"op": "replace", "path": "active", "value": False}]},
                headers=AUTH,
            )
        assert response.status_code == 200
        assert response.json()["active"] is False


class TestPutAndDelete:
    def test_put_replaces_attributes(self, client):
        scim_id = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]
        response = client.put(
            f"/scim/v2/Users/{scim_id}",
            json=dict(JUMPCLOUD_CREATE_USER, displayName="Dana L.", name={"givenName": "Dana", "familyName": "L."}),
            headers=AUTH,
        )
        assert response.status_code == 200
        assert response.json()["displayName"] == "Dana L."

    def test_put_active_false_enqueues_deprovision(self, client):
        """JumpCloud sends PUT for profile edits; a PUT can also flip active."""
        scim_id = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]
        with patch("src.api.scim.routers.users.enqueue_scim_deprovision") as enqueue:
            client.put(f"/scim/v2/Users/{scim_id}", json=dict(JUMPCLOUD_CREATE_USER, active=False), headers=AUTH)
        enqueue.assert_called_once()

    def test_put_unknown_id_is_404(self, client):
        assert client.put("/scim/v2/Users/nope", json=JUMPCLOUD_CREATE_USER, headers=AUTH).status_code == 404

    # --- the PUT side of the True -> False transition rule -------------------
    #
    # ADDED IN TASK 6 (not in the plan's draft of this file), because a mutation
    # test found the gap: deliberately weakening PUT's transition comparison to
    # a bare `not is_active` -- so that ANY PUT carrying active=false fans out a
    # sweep -- broke NO test. The plan pins the rule for BOTH verbs ("Both PATCH
    # and PUT compare the resulting active against the PRIOR value and enqueue
    # only on a True -> False transition"), and PATCH's half is pinned by
    # test_an_already_inactive_user_does_not_re_enqueue and
    # test_reactivation_does_NOT_enqueue_deprovision. These three are PUT's.
    #
    # The consequence of the gap was not cosmetic: JumpCloud re-PUTs an
    # unchanged profile routinely, so an un-guarded PUT would re-run a full
    # revocation sweep for every idempotent sync of every already-inactive user.

    def test_put_leaving_an_already_inactive_user_inactive_does_not_re_enqueue(self, client):
        """Idempotency on the verb JumpCloud actually uses for profile edits."""
        scim_id = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]
        with patch("src.api.scim.routers.users.enqueue_scim_deprovision"):
            client.put(f"/scim/v2/Users/{scim_id}", json=dict(JUMPCLOUD_CREATE_USER, active=False), headers=AUTH)
        with patch("src.api.scim.routers.users.enqueue_scim_deprovision") as enqueue:
            response = client.put(
                f"/scim/v2/Users/{scim_id}",
                json=dict(JUMPCLOUD_CREATE_USER, active=False, displayName="Dana L."),
                headers=AUTH,
            )
        assert response.status_code == 200
        assert response.json()["displayName"] == "Dana L."
        enqueue.assert_not_called()

    def test_put_reactivation_does_not_enqueue_deprovision(self, client):
        scim_id = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]
        with patch("src.api.scim.routers.users.enqueue_scim_deprovision"):
            client.put(f"/scim/v2/Users/{scim_id}", json=dict(JUMPCLOUD_CREATE_USER, active=False), headers=AUTH)
        with patch("src.api.scim.routers.users.enqueue_scim_deprovision") as enqueue:
            response = client.put(
                f"/scim/v2/Users/{scim_id}", json=dict(JUMPCLOUD_CREATE_USER, active=True), headers=AUTH
            )
        assert response.json()["active"] is True
        enqueue.assert_not_called()

    def test_put_active_false_enqueues_with_the_deactivated_reason(self, client):
        """The reason string must be one of Task 12's DEPROVISION_REASONS; a PUT
        that flips active is a deactivation, not a distinct fourth reason."""
        scim_id = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]
        with patch("src.api.scim.routers.users.enqueue_scim_deprovision") as enqueue:
            client.put(f"/scim/v2/Users/{scim_id}", json=dict(JUMPCLOUD_CREATE_USER, active=False), headers=AUTH)
        assert enqueue.call_args.kwargs["reason"] == "deactivated"

    def test_put_deactivation_is_audited_as_user_deactivated(self, client, stub_audit):
        """A PUT that flips active is a deactivation event in the audit log, not
        a generic update -- an offboarding must be findable by its action name."""
        scim_id = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]
        with patch("src.api.scim.routers.users.enqueue_scim_deprovision"):
            client.put(f"/scim/v2/Users/{scim_id}", json=dict(JUMPCLOUD_CREATE_USER, active=False), headers=AUTH)
        assert "scim.user_deactivated" in [c.args[0] for c in stub_audit.call_args_list]

    def test_a_plain_put_is_audited_as_user_updated(self, client, stub_audit):
        scim_id = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]
        client.put(f"/scim/v2/Users/{scim_id}", json=dict(JUMPCLOUD_CREATE_USER, displayName="Dana L."), headers=AUTH)
        assert "scim.user_updated" in [c.args[0] for c in stub_audit.call_args_list]

    def test_a_failed_enqueue_never_fails_a_put(self, client):
        """The same guarantee PATCH has (spec section 6), on the verb JumpCloud
        uses for profile edits."""
        scim_id = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]
        with patch("src.api.scim.routers.users.enqueue_scim_deprovision", side_effect=RuntimeError("lambda down")):
            response = client.put(
                f"/scim/v2/Users/{scim_id}", json=dict(JUMPCLOUD_CREATE_USER, active=False), headers=AUTH
            )
        assert response.status_code == 200
        assert response.json()["active"] is False

    def test_a_put_never_clobbers_the_derived_group_index(self, client, scim_tables):
        """JumpCloud sends a full PUT on any profile edit. group_ids is a
        Group-resource-owned derived index, so a PUT must leave it alone -- else
        every name change would silently de-provision eligibility."""
        from src.api.scim import store

        scim_id = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]
        store.set_user_group_ids(scim_id, ["g-1", "g-2"], expected=[])
        client.put(f"/scim/v2/Users/{scim_id}", json=dict(JUMPCLOUD_CREATE_USER, displayName="Dana L."), headers=AUTH)
        assert store.get_user(scim_id)["group_ids"] == ["g-1", "g-2"]

    def test_delete_is_204_and_enqueues_deprovision(self, client):
        scim_id = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]
        with patch("src.api.scim.routers.users.enqueue_scim_deprovision") as enqueue:
            response = client.delete(f"/scim/v2/Users/{scim_id}", headers=AUTH)
        assert response.status_code == 204
        assert response.content == b""
        enqueue.assert_called_once()
        assert enqueue.call_args.kwargs["reason"] == "deleted"

    def test_delete_removes_the_user(self, client):
        scim_id = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]
        with patch("src.api.scim.routers.users.enqueue_scim_deprovision"):
            client.delete(f"/scim/v2/Users/{scim_id}", headers=AUTH)
        assert client.get(f"/scim/v2/Users/{scim_id}", headers=AUTH).status_code == 404

    def test_delete_unknown_id_is_404(self, client):
        assert client.delete("/scim/v2/Users/nope", headers=AUTH).status_code == 404


class TestApiKeyOffboardingHook:
    """The key-revoking hook runs before the enqueue and never fails the response."""

    OFF = {"schemas": [PATCH_SCHEMA], "Operations": [{"op": "replace", "path": "active", "value": False}]}
    ON = {"schemas": [PATCH_SCHEMA], "Operations": [{"op": "replace", "path": "active", "value": True}]}

    def _create(self, client):
        return client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]

    def _recorder(self, client, order):
        calls = []

        def hook(*args, **kwargs):
            order.append("hook")
            calls.append((args, kwargs))

        client.app.state.offboard_api_keys = hook
        return calls

    def _enqueue(self, order):
        return patch(
            "src.api.scim.routers.users.enqueue_scim_deprovision",
            side_effect=lambda *a, **k: order.append("enqueue"),
        )

    def test_patch_deactivation_calls_the_hook_with_email_and_reason_before_enqueue(self, client):
        scim_id = self._create(client)
        order = []
        calls = self._recorder(client, order)
        with self._enqueue(order):
            client.patch(f"/scim/v2/Users/{scim_id}", json=self.OFF, headers=AUTH)
        assert order == ["hook", "enqueue"]
        assert calls == [(("dana@acme.example",), {"reason": "deactivated"})]

    def test_put_deactivation_calls_the_hook(self, client):
        scim_id = self._create(client)
        order = []
        calls = self._recorder(client, order)
        with self._enqueue(order):
            response = client.put(
                f"/scim/v2/Users/{scim_id}", json={**JUMPCLOUD_CREATE_USER, "active": False}, headers=AUTH
            )
        assert response.status_code == 200
        assert order == ["hook", "enqueue"]
        assert calls == [(("dana@acme.example",), {"reason": "deactivated"})]

    def test_delete_calls_the_hook_with_reason_deleted(self, client):
        scim_id = self._create(client)
        order = []
        calls = self._recorder(client, order)
        with self._enqueue(order):
            response = client.delete(f"/scim/v2/Users/{scim_id}", headers=AUTH)
        assert response.status_code == 204
        assert order == ["hook", "enqueue"]
        assert calls == [(("dana@acme.example",), {"reason": "deleted"})]

    def test_reactivation_does_not_call_the_hook(self, client):
        scim_id = self._create(client)
        client.patch(f"/scim/v2/Users/{scim_id}", json=self.OFF, headers=AUTH)
        order = []
        calls = self._recorder(client, order)
        with self._enqueue(order):
            client.patch(f"/scim/v2/Users/{scim_id}", json=self.ON, headers=AUTH)
        assert calls == [] and order == []

    def test_an_already_inactive_user_does_not_call_the_hook(self, client):
        scim_id = self._create(client)
        client.patch(f"/scim/v2/Users/{scim_id}", json=self.OFF, headers=AUTH)
        order = []
        calls = self._recorder(client, order)
        with self._enqueue(order):
            client.patch(f"/scim/v2/Users/{scim_id}", json=self.OFF, headers=AUTH)
        assert calls == [] and order == []

    def test_put_changing_email_and_deactivating_revokes_old_and_new_email(self, client):
        scim_id = self._create(client)
        order = []
        calls = self._recorder(client, order)
        body = {
            **JUMPCLOUD_CREATE_USER,
            "userName": "dana.new@acme.example",
            "emails": [{"value": "dana.new@acme.example", "primary": True}],
            "active": False,
        }
        with self._enqueue(order):
            assert client.put(f"/scim/v2/Users/{scim_id}", json=body, headers=AUTH).status_code == 200
        assert sorted(c[0][0] for c in calls) == ["dana.new@acme.example", "dana@acme.example"]
        assert all(c[1]["reason"] == "deactivated" for c in calls)
        # One run ends the old address's sessions, one offboards.
        assert order.count("enqueue") == 2

    def test_put_deactivation_with_unchanged_email_calls_the_hook_once(self, client):
        scim_id = self._create(client)
        order = []
        calls = self._recorder(client, order)
        body = {**JUMPCLOUD_CREATE_USER, "emails": [{"value": "Dana@Acme.example", "primary": True}], "active": False}
        with self._enqueue(order):
            client.put(f"/scim/v2/Users/{scim_id}", json=body, headers=AUTH)
        assert len(calls) == 1

    def test_a_failing_hook_still_returns_200_still_enqueues_and_logs_the_lost_token(self, client, caplog):
        scim_id = self._create(client)

        def boom(*args, **kwargs):
            raise RuntimeError("keys down")

        client.app.state.offboard_api_keys = boom
        order = []
        with self._enqueue(order), caplog.at_level("ERROR"):
            response = client.patch(f"/scim/v2/Users/{scim_id}", json=self.OFF, headers=AUTH)
        assert response.status_code == 200
        assert order == ["enqueue"]
        lost = [r for r in caplog.records if r.levelname == "ERROR"]
        assert len(lost) == 1
        assert "cloud_access.scim.deprovision_lost stage=api_keys reason=deactivated" in lost[0].getMessage()

    def test_a_missing_hook_is_an_error_but_never_fails_the_response(self, client, caplog):
        scim_id = self._create(client)
        del client.app.state.offboard_api_keys
        order = []
        with self._enqueue(order), caplog.at_level("ERROR"):
            response = client.patch(f"/scim/v2/Users/{scim_id}", json=self.OFF, headers=AUTH)
        assert response.status_code == 200 and order == ["enqueue"]
        assert "stage=api_keys" in caplog.text

    def test_create_scim_app_installs_the_offboarding_hook(self):
        from src.security.directory_ingress import create_scim_app, offboard_api_keys

        assert create_scim_app().state.offboard_api_keys is offboard_api_keys

    def test_a_failed_enqueue_logs_the_lost_token(self, client, caplog):
        scim_id = self._create(client)
        with (
            patch("src.api.scim.routers.users.enqueue_scim_deprovision", side_effect=RuntimeError("lambda down")),
            caplog.at_level("ERROR"),
        ):
            client.patch(f"/scim/v2/Users/{scim_id}", json=self.OFF, headers=AUTH)
        assert "cloud_access.scim.deprovision_lost stage=enqueue reason=deactivated" in caplog.text


class TestJumpCloudRequestShapes:
    """Verify connector behavior using synthetic directory records."""

    FIXTURE_IDENTITY = {
        "schemas": [USER_SCHEMA],
        "externalId": "5f1c0a9b8e7d6c5b4a392817",
        "userName": "fixture.user@example.com",
        "name": {"givenName": "Fixture", "familyName": "User"},
        "displayName": "Fixture User",
        "emails": [{"value": "fixture.user@example.com", "type": "work", "primary": True}],
        "active": True,
    }

    def _jumpcloud_put_deactivation_body(self, scim_id: str) -> dict:
        return {
            **self.FIXTURE_IDENTITY,
            "id": scim_id,
            "addresses": [],
            "locale": "en-US",
            "active": False,
            "meta": {
                "resourceType": "User",
                "created": "2026-08-12T18:09:00Z",
                "lastModified": "2026-08-12T18:09:00Z",
                "location": f"/scim/v2/Users/{scim_id}",
            },
        }

    def test_full_resource_put_active_false_enqueues_the_deprovision_sweep(self, client):
        """The real JumpCloud deactivation shape -- a full-resource PUT, never
        a PATCH -- must still trip the True->False transition guard exactly
        as the plan's PUT-side tests already assert for the reconstructed
        JUMPCLOUD_CREATE_USER body. The user is provisioned with the SAME
        fixture identity the PUT re-sends, so the only delta is `active`."""
        scim_id = client.post("/scim/v2/Users", json=self.FIXTURE_IDENTITY, headers=AUTH).json()["id"]
        with patch("src.api.scim.routers.users.enqueue_scim_deprovision") as enqueue:
            response = client.put(
                f"/scim/v2/Users/{scim_id}",
                json=self._jumpcloud_put_deactivation_body(scim_id),
                headers=AUTH,
            )
        assert response.status_code == 200
        assert response.json()["active"] is False
        enqueue.assert_called_once()
        assert enqueue.call_args.kwargs["reason"] == "deactivated"


class TestMalformedPatch:
    def test_a_pathless_remove_is_400_noTarget(self, client):
        """RFC 7644 3.5.2: path is REQUIRED for remove."""
        scim_id = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]
        response = client.patch(
            f"/scim/v2/Users/{scim_id}",
            json={"schemas": [PATCH_SCHEMA], "Operations": [{"op": "remove"}]},
            headers=AUTH,
        )
        assert response.status_code == 400
        assert response.json()["scimType"] == "noTarget"

    def test_an_unknown_op_is_400_invalidSyntax(self, client):
        scim_id = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]
        response = client.patch(
            f"/scim/v2/Users/{scim_id}",
            json={"schemas": [PATCH_SCHEMA], "Operations": [{"op": "upsert", "path": "active", "value": True}]},
            headers=AUTH,
        )
        assert response.status_code == 400
        assert response.json()["scimType"] == "invalidSyntax"

    def test_missing_operations_is_400_invalidSyntax(self, client):
        scim_id = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]
        response = client.patch(f"/scim/v2/Users/{scim_id}", json={"schemas": [PATCH_SCHEMA]}, headers=AUTH)
        assert response.status_code == 400
        assert response.json()["scimType"] == "invalidSyntax"

    def test_a_patch_touching_only_ignored_attributes_is_a_no_op_200(self, client):
        """SCIM tolerance: an attribute we do not model is not an error."""
        scim_id = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]
        response = client.patch(
            f"/scim/v2/Users/{scim_id}",
            json={"schemas": [PATCH_SCHEMA], "Operations": [{"op": "replace", "path": "nickName", "value": "dl"}]},
            headers=AUTH,
        )
        assert response.status_code == 200
        assert response.json()["active"] is True


class TestWireLogging:
    """Mutation logs must exclude identifiers and request bodies."""

    def _create(self, client):
        return client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]

    def test_patch_deactivation_logs_only_operation(self, client, caplog):
        import logging

        scim_id = self._create(client)
        caplog.set_level(logging.INFO)
        caplog.clear()  # POST /Users isn't instrumented, but clear defensively
        client.patch(
            f"/scim/v2/Users/{scim_id}",
            json={"schemas": [PATCH_SCHEMA], "Operations": [{"op": "replace", "path": "active", "value": False}]},
            headers=AUTH,
        )

        records = [r for r in caplog.records if r.name == "src.api.scim.wirelog"]
        assert len(records) == 1
        message = records[0].getMessage()
        assert message == "scim PATCH Users"

    def test_put_logs_only_operation(self, client, caplog):
        import logging

        scim_id = self._create(client)
        caplog.set_level(logging.INFO)
        caplog.clear()  # POST /Users isn't instrumented, but clear defensively
        client.put(
            f"/scim/v2/Users/{scim_id}",
            json=dict(JUMPCLOUD_CREATE_USER, active=False),
            headers=AUTH,
        )

        records = [r for r in caplog.records if r.name == "src.api.scim.wirelog"]
        assert len(records) == 1
        message = records[0].getMessage()
        assert message == "scim PUT Users"

    def test_create_user_does_not_log_the_wire_body(self, client, caplog):
        """POST /Users is routine PII provisioning, already verified -- Task 17
        explicitly excludes it from wire logging."""
        import logging

        caplog.set_level(logging.INFO)
        client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH)

        records = [r for r in caplog.records if r.name == "src.api.scim.wirelog"]
        assert records == []


class TestApiKeysUnderEarlierAddresses:
    def test_deactivation_after_a_rename_covers_the_old_address(self, client):
        scim_id = client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]
        hook = Mock()
        client.app.state.offboard_api_keys = hook
        renamed = {
            **JUMPCLOUD_CREATE_USER,
            "userName": "dana.new@acme.example",
            "emails": [{"value": "dana.new@acme.example", "primary": True}],
        }
        with patch("src.api.scim.routers.users.enqueue_scim_deprovision"):
            client.put(f"/scim/v2/Users/{scim_id}", json=renamed, headers=AUTH)
            assert hook.call_count == 0
            client.put(f"/scim/v2/Users/{scim_id}", json={**renamed, "active": False}, headers=AUTH)

        assert sorted(call.args[0] for call in hook.call_args_list) == ["dana.new@acme.example", "dana@acme.example"]


class TestPatchAppliesProfileAttributes:
    def _create(self, client):
        return client.post("/scim/v2/Users", json=JUMPCLOUD_CREATE_USER, headers=AUTH).json()["id"]

    def _patch(self, client, scim_id, *operations):
        body = {"schemas": [PATCH_OP_URN], "Operations": list(operations)}
        with patch("src.api.scim.routers.users.enqueue_scim_deprovision") as enqueue:
            response = client.patch(f"/scim/v2/Users/{scim_id}", json=body, headers=AUTH)
        return response, enqueue

    @pytest.mark.parametrize(
        "operation",
        [
            {"op": "Replace", "path": 'emails[type eq "work"].value', "value": "Dana.New@acme.example"},
            {"op": "replace", "path": "userName", "value": "dana.new@acme.example"},
            {"op": "replace", "value": {"emails": [{"value": "dana.new@acme.example", "primary": "True"}]}},
            {"op": "add", "value": {'emails[type eq "work"].value': "dana.new@acme.example"}},
            {
                "op": "replace",
                "path": "urn:ietf:params:scim:schemas:core:2.0:User:userName",
                "value": "dana.new@acme.example",
            },
        ],
    )
    def test_a_new_address_is_stored(self, client, operation):
        response, enqueue = self._patch(client, self._create(client), operation)

        assert response.status_code == 200, response.text
        assert response.json()["emails"][0]["value"] == "dana.new@acme.example"
        assert enqueue.call_args.kwargs["reason"] == "address_changed"
        assert [entry["address"] for entry in enqueue.call_args.kwargs["previous_emails"]] == ["dana@acme.example"]

    def test_names_are_stored(self, client):
        response, enqueue = self._patch(
            client,
            self._create(client),
            {"op": "replace", "path": "displayName", "value": "Dana N"},
            {"op": "replace", "value": {"name.givenName": "Dee", "name": {"familyName": "New"}}},
        )

        assert response.json()["displayName"] == "Dana N"
        assert response.json()["name"] == {"givenName": "Dee", "familyName": "New"}
        enqueue.assert_not_called()

    def test_another_email_type_is_ignored(self, client):
        response, _ = self._patch(
            client,
            self._create(client),
            {"op": "replace", "path": 'emails[type eq "home"].value', "value": "d@home.example"},
        )

        assert response.json()["emails"][0]["value"] == "dana@acme.example"

    @pytest.mark.parametrize(
        "value",
        [
            [{"value": "d@home.example", "type": "home"}],
            [{"value": "d@home.example"}],
            {"value": "d@home.example", "type": "other"},
            "d@home.example",
        ],
    )
    def test_an_added_address_which_is_neither_primary_nor_work_is_ignored(self, client, value):
        response, enqueue = self._patch(client, self._create(client), {"op": "add", "path": "emails", "value": value})

        assert response.status_code == 200, response.text
        assert response.json()["emails"][0]["value"] == "dana@acme.example"
        enqueue.assert_not_called()

    @pytest.mark.parametrize("marker", [{"type": "Work"}, {"primary": True}])
    def test_the_added_primary_or_work_address_is_taken(self, client, marker):
        value = [{"value": "d@home.example", "type": "home"}, {"value": "dana.new@acme.example", **marker}]

        response, _ = self._patch(client, self._create(client), {"op": "add", "path": "emails", "value": value})

        assert response.json()["emails"][0]["value"] == "dana.new@acme.example"

    def test_a_taken_address_is_409_and_nothing_changes(self, client):
        scim_id = self._create(client)
        client.post(
            "/scim/v2/Users",
            json={"userName": "taken@acme.example", "emails": [{"value": "taken@acme.example"}]},
            headers=AUTH,
        )

        response, enqueue = self._patch(
            client,
            scim_id,
            {"op": "replace", "path": "userName", "value": "taken@acme.example"},
            {"op": "replace", "path": "active", "value": "False"},
        )

        assert response.status_code == 409
        stored = client.get(f"/scim/v2/Users/{scim_id}", headers=AUTH).json()
        assert stored["active"] is True and stored["userName"] == "dana@acme.example"
        enqueue.assert_not_called()

    def test_address_and_active_change_together(self, client):
        response, enqueue = self._patch(
            client,
            self._create(client),
            {"op": "replace", "value": {"userName": "dana.new@acme.example", "active": "False"}},
        )

        assert response.json()["active"] is False
        assert response.json()["userName"] == "dana.new@acme.example"
        assert enqueue.call_args.kwargs["reason"] == "deactivated"
