"""SCIM Groups contract tests.

Same conventions as ``test_users_contract.py``: ``id`` is a JSON string
(JumpCloud rejects anything else), every body is ``application/scim+json``,
errors are RFC 7644 3.12 documents whose ``status`` is a STRING, only
``displayName eq`` is an accepted filter, ``startIndex`` is 1-based and clamps,
and DELETE answers 204 with a genuinely empty body.

The PATCH matrix is the reason this file exists. JumpCloud's exact member-ops
PATCH body is UNVERIFIED (see the plan's Verified SCIM research), so there is one
test per observed shape, and each asserts the STORE side-effect on BOTH rows --
the authoritative ``member_ids`` on the group and the derived ``group_ids`` on
the user. Asserting only the response body would pass against a router that
parsed the shape and then wrote nothing, which is precisely the silent-no-op
failure the tolerant parser exists to prevent.
"""

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

# TASK 8: SCIM moved to the trusted boundary, so these contract tests drive
# the boundary's app. The ROUTERS and the store are unchanged -- only the
# process that mounts them moved -- so every assertion below still pins the
# same behaviour, now proving the boundary serves it.
from src.security.directory_ingress import create_scim_app as create_app
from src.api.scim import store

SCIM_RECORD = {"token_id": "aaaabbbbccccdddd", "revoked": False}
AUTH = {"Authorization": "Bearer scim_aaaabbbbccccdddd_secret"}
USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
PATCH_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"

# The shape JumpCloud's documented Group mapping produces.
JUMPCLOUD_CREATE_GROUP = {
    "schemas": [GROUP_SCHEMA],
    "displayName": "data-team",
    "externalId": "5f1c0a9b8e7d6c5b4a392817",
    "members": [],
}


@pytest.fixture
def client(scim_tables):
    with patch("src.api.auth.authenticate_scim_token", return_value=SCIM_RECORD):
        yield TestClient(create_app())


@pytest.fixture(autouse=True)
def stub_audit():
    with patch("src.api.scim.routers.groups.emit") as mock:
        yield mock


@pytest.fixture(autouse=True)
def stub_enqueue():
    """Autouse so no test accidentally exercises Task 12's seam for real."""
    with patch("src.api.scim.routers.groups.enqueue_scim_deprovision") as mock:
        yield mock


def _actions(stub_audit):
    return [call.args[0] for call in stub_audit.call_args_list]


def _membership_rows(stub_audit, action):
    return [call.kwargs["details"] for call in stub_audit.call_args_list if call.args[0] == action]


def _make_user(client, local_part):
    """One provisioned SCIM user, returning its id."""
    return client.post(
        "/scim/v2/Users",
        json={
            "schemas": [USER_SCHEMA],
            "userName": f"{local_part}@acme.example",
            "emails": [{"value": f"{local_part}@acme.example", "primary": True}],
            "active": True,
        },
        headers=AUTH,
    ).json()["id"]


def _make_group(client, **overrides):
    payload = dict(JUMPCLOUD_CREATE_GROUP, **overrides)
    return client.post("/scim/v2/Groups", json=payload, headers=AUTH).json()["id"]


def _patch(client, group_id, *operations):
    return client.patch(
        f"/scim/v2/Groups/{group_id}",
        json={"schemas": [PATCH_SCHEMA], "Operations": list(operations)},
        headers=AUTH,
    )


class TestCreateGroup:
    def test_jumpcloud_create_payload_is_accepted(self, client):
        response = client.post("/scim/v2/Groups", json=JUMPCLOUD_CREATE_GROUP, headers=AUTH)
        assert response.status_code == 201, response.text
        body = response.json()
        assert body["schemas"] == [GROUP_SCHEMA]
        assert body["displayName"] == "data-team"
        assert body["externalId"] == "5f1c0a9b8e7d6c5b4a392817"
        assert body["members"] == []

    def test_id_is_a_json_string(self, client):
        body = client.post("/scim/v2/Groups", json=JUMPCLOUD_CREATE_GROUP, headers=AUTH).json()
        assert isinstance(body["id"], str) and body["id"]

    def test_response_media_type_is_scim_json(self, client):
        response = client.post("/scim/v2/Groups", json=JUMPCLOUD_CREATE_GROUP, headers=AUTH)
        assert response.headers["content-type"].startswith("application/scim+json")

    def test_location_header_points_at_the_resource(self, client):
        response = client.post("/scim/v2/Groups", json=JUMPCLOUD_CREATE_GROUP, headers=AUTH)
        assert response.headers["location"].endswith(f"/scim/v2/Groups/{response.json()['id']}")

    def test_meta_carries_resource_type_and_timestamps(self, client):
        meta = client.post("/scim/v2/Groups", json=JUMPCLOUD_CREATE_GROUP, headers=AUTH).json()["meta"]
        assert meta["resourceType"] == "Group"
        assert meta["created"] and meta["lastModified"]

    def test_missing_display_name_is_400_invalidValue(self, client):
        response = client.post("/scim/v2/Groups", json={"schemas": [GROUP_SCHEMA]}, headers=AUTH)
        assert response.status_code == 400
        assert response.json()["scimType"] == "invalidValue"
        assert response.json()["status"] == "400"

    def test_unknown_attributes_are_accepted_and_ignored(self, client):
        payload = dict(JUMPCLOUD_CREATE_GROUP, nickName="dt", extra={"a": 1})
        response = client.post("/scim/v2/Groups", json=payload, headers=AUTH)
        assert response.status_code == 201
        assert "nickName" not in response.json()

    def test_seed_members_are_stored_on_both_rows(self, client):
        user_id = _make_user(client, "dana")
        body = client.post(
            "/scim/v2/Groups",
            json=dict(JUMPCLOUD_CREATE_GROUP, members=[{"value": user_id}]),
            headers=AUTH,
        ).json()
        assert body["members"] == [{"value": user_id, "$ref": f"/scim/v2/Users/{user_id}", "type": "User"}]
        assert store.get_group(body["id"])["member_ids"] == [user_id]
        assert store.get_user(user_id)["group_ids"] == [body["id"]]

    def test_seed_member_that_does_not_exist_is_400_invalidValue(self, client):
        response = client.post(
            "/scim/v2/Groups",
            json=dict(JUMPCLOUD_CREATE_GROUP, members=[{"value": "nope"}]),
            headers=AUTH,
        )
        assert response.status_code == 400
        assert response.json()["scimType"] == "invalidValue"

    def test_creation_is_audited_as_group_created(self, client, stub_audit):
        client.post("/scim/v2/Groups", json=JUMPCLOUD_CREATE_GROUP, headers=AUTH)
        created = next(c for c in stub_audit.call_args_list if c.args[0] == "scim.group_created")
        assert created.args[1] == "scim-aaaabbbbccccdddd"
        assert created.args[2] == "scim"


class TestGetAndListGroups:
    def test_get_by_id_returns_the_resource(self, client):
        group_id = _make_group(client)
        response = client.get(f"/scim/v2/Groups/{group_id}", headers=AUTH)
        assert response.status_code == 200
        assert response.json()["id"] == group_id

    def test_get_unknown_id_is_404(self, client):
        response = client.get("/scim/v2/Groups/does-not-exist", headers=AUTH)
        assert response.status_code == 404
        assert response.json()["schemas"] == [ERROR_SCHEMA]
        assert response.json()["status"] == "404"

    def test_display_name_filter_finds_the_group(self, client):
        _make_group(client)
        response = client.get('/scim/v2/Groups?filter=displayName eq "data-team"', headers=AUTH)
        assert response.status_code == 200
        body = response.json()
        assert body["schemas"] == [LIST_SCHEMA]
        assert body["totalResults"] == 1
        assert body["Resources"][0]["displayName"] == "data-team"

    def test_filter_on_an_absent_group_is_an_empty_list_not_404(self, client):
        response = client.get('/scim/v2/Groups?filter=displayName eq "nope"', headers=AUTH)
        assert response.status_code == 200
        assert response.json()["totalResults"] == 0
        assert response.json()["Resources"] == []

    def test_filter_matching_is_case_insensitive(self, client):
        _make_group(client)
        response = client.get('/scim/v2/Groups?filter=displayName eq "DATA-TEAM"', headers=AUTH)
        assert response.json()["totalResults"] == 1

    def test_an_unsupported_filter_is_400_invalidFilter(self, client):
        response = client.get('/scim/v2/Groups?filter=members sw "a"', headers=AUTH)
        assert response.status_code == 400
        assert response.json()["scimType"] == "invalidFilter"

    def test_pagination_start_index_is_one_based(self, client):
        for n in range(3):
            _make_group(client, displayName=f"team-{n}")
        first = client.get("/scim/v2/Groups?startIndex=1&count=2", headers=AUTH).json()
        assert first["startIndex"] == 1
        assert first["itemsPerPage"] == 2
        assert first["totalResults"] == 3
        second = client.get("/scim/v2/Groups?startIndex=3&count=2", headers=AUTH).json()
        assert second["startIndex"] == 3
        assert len(second["Resources"]) == 1

    def test_start_index_below_one_clamps_to_one(self, client):
        _make_group(client)
        assert client.get("/scim/v2/Groups?startIndex=0", headers=AUTH).json()["startIndex"] == 1
        assert client.get("/scim/v2/Groups?startIndex=-5", headers=AUTH).json()["startIndex"] == 1


class TestPatchShape1AddWithValueArray:
    """{"op":"add","path":"members","value":[{"value":"<id>"}]} -- Okta, Entra."""

    def test_add_moves_membership_on_both_rows(self, client):
        user_id = _make_user(client, "dana")
        group_id = _make_group(client)
        response = _patch(client, group_id, {"op": "add", "path": "members", "value": [{"value": user_id}]})
        assert response.status_code == 200
        assert response.json()["members"][0]["value"] == user_id
        assert store.get_group(group_id)["member_ids"] == [user_id]
        assert store.get_user(user_id)["group_ids"] == [group_id]

    def test_add_is_audited_once_per_member_with_both_ids(self, client, stub_audit):
        first = _make_user(client, "dana")
        second = _make_user(client, "eli")
        group_id = _make_group(client)
        _patch(client, group_id, {"op": "add", "path": "members", "value": [{"value": first}, {"value": second}]})
        rows = _membership_rows(stub_audit, "scim.group_member_added")
        assert [row["user_id"] for row in rows] == [first, second]
        assert all(row["group_id"] == group_id for row in rows)


class TestPatchShape2RemoveWithFilteredPath:
    """{"op":"remove","path":'members[value eq "<id>"]'} -- Okta, StrongDM, RFC."""

    def test_filtered_remove_moves_membership_on_both_rows(self, client):
        user_id = _make_user(client, "dana")
        group_id = _make_group(client, members=[{"value": user_id}])
        response = _patch(client, group_id, {"op": "remove", "path": f'members[value eq "{user_id}"]'})
        assert response.status_code == 200
        assert response.json()["members"] == []
        assert store.get_group(group_id)["member_ids"] == []
        assert store.get_user(user_id)["group_ids"] == []

    def test_filtered_remove_is_audited_as_group_member_removed(self, client, stub_audit):
        user_id = _make_user(client, "dana")
        group_id = _make_group(client, members=[{"value": user_id}])
        _patch(client, group_id, {"op": "remove", "path": f'members[value eq "{user_id}"]'})
        rows = _membership_rows(stub_audit, "scim.group_member_removed")
        assert rows == [{"group_id": group_id, "user_id": user_id}]


class TestPatchShape3RemoveWithPlainPathAndValue:
    """{"op":"remove","path":"members","value":[...]} -- Entra legacy, Bitwarden."""

    def test_entra_legacy_remove_moves_membership_on_both_rows(self, client):
        user_id = _make_user(client, "dana")
        group_id = _make_group(client, members=[{"value": user_id}])
        response = _patch(client, group_id, {"op": "remove", "path": "members", "value": [{"value": user_id}]})
        assert response.status_code == 200
        assert response.json()["members"] == []
        assert store.get_group(group_id)["member_ids"] == []
        assert store.get_user(user_id)["group_ids"] == []

    def test_bare_members_remove_clears_the_whole_group(self, client, stub_audit, stub_enqueue):
        """The full clear (RFC 7644 3.5.2) applied THROUGH the router.

        The parser test pins ``replaced == ()``; this pins that the router
        honors it. A router that read a full clear as a no-op would leave every
        member of a cleared group eligible -- the highest-consequence bug in
        this task.
        """
        first = _make_user(client, "dana")
        second = _make_user(client, "eli")
        group_id = _make_group(client, members=[{"value": first}, {"value": second}])
        response = _patch(client, group_id, {"op": "remove", "path": "members"})
        assert response.status_code == 200
        assert response.json()["members"] == []
        assert store.get_group(group_id)["member_ids"] == []
        assert store.get_user(first)["group_ids"] == []
        assert store.get_user(second)["group_ids"] == []
        removed = [row["user_id"] for row in _membership_rows(stub_audit, "scim.group_member_removed")]
        assert sorted(removed) == sorted([first, second])
        assert sorted(call.args[0] for call in stub_enqueue.call_args_list) == sorted([first, second])


class TestPatchShape4ReplaceWholeArray:
    """{"op":"replace","path":"members","value":[...]} -- Okta in some flows."""

    def test_replace_sets_the_exact_membership_on_both_rows(self, client):
        first = _make_user(client, "dana")
        second = _make_user(client, "eli")
        group_id = _make_group(client, members=[{"value": first}])
        response = _patch(client, group_id, {"op": "replace", "path": "members", "value": [{"value": second}]})
        assert response.status_code == 200
        assert [m["value"] for m in response.json()["members"]] == [second]
        assert store.get_group(group_id)["member_ids"] == [second]
        assert store.get_user(first)["group_ids"] == []
        assert store.get_user(second)["group_ids"] == [group_id]

    def test_replace_audits_both_the_add_and_the_removal(self, client, stub_audit):
        first = _make_user(client, "dana")
        second = _make_user(client, "eli")
        group_id = _make_group(client, members=[{"value": first}])
        stub_audit.reset_mock()  # drop the seed member's own creation rows
        _patch(client, group_id, {"op": "replace", "path": "members", "value": [{"value": second}]})
        assert _membership_rows(stub_audit, "scim.group_member_added") == [{"group_id": group_id, "user_id": second}]
        assert _membership_rows(stub_audit, "scim.group_member_removed") == [{"group_id": group_id, "user_id": first}]


class TestPatchContract:
    def test_patch_returns_200_with_the_full_group(self, client):
        user_id = _make_user(client, "dana")
        group_id = _make_group(client)
        response = _patch(client, group_id, {"op": "add", "path": "members", "value": [{"value": user_id}]})
        assert response.status_code == 200
        body = response.json()
        assert body["schemas"] == [GROUP_SCHEMA]
        assert body["id"] == group_id
        assert body["displayName"] == "data-team"
        assert body["meta"]["resourceType"] == "Group"
        assert response.headers["content-type"].startswith("application/scim+json")

    def test_add_of_an_unknown_user_id_is_400_invalidValue(self, client):
        """Fail loudly: a membership naming a nonexistent user is a client bug,
        and admitting it would create a member_ids entry check_eligibility could
        never resolve."""
        group_id = _make_group(client)
        response = _patch(client, group_id, {"op": "add", "path": "members", "value": [{"value": "no-such-user"}]})
        assert response.status_code == 400
        assert response.json()["scimType"] == "invalidValue"
        assert store.get_group(group_id)["member_ids"] == []

    def test_add_of_an_existing_member_is_idempotent_200_and_audits_nothing(self, client, stub_audit):
        user_id = _make_user(client, "dana")
        group_id = _make_group(client, members=[{"value": user_id}])
        stub_audit.reset_mock()
        response = _patch(client, group_id, {"op": "add", "path": "members", "value": [{"value": user_id}]})
        assert response.status_code == 200
        assert store.get_group(group_id)["member_ids"] == [user_id]
        assert "scim.group_member_added" not in _actions(stub_audit)

    def test_remove_of_a_non_member_is_idempotent_200_and_audits_nothing(self, client, stub_audit, stub_enqueue):
        user_id = _make_user(client, "dana")
        group_id = _make_group(client)
        stub_audit.reset_mock()
        response = _patch(client, group_id, {"op": "remove", "path": f'members[value eq "{user_id}"]'})
        assert response.status_code == 200
        assert "scim.group_member_removed" not in _actions(stub_audit)
        # A named removal is always queued: an earlier attempt may have removed the member and then failed.
        assert [call.args[0] for call in stub_enqueue.call_args_list] == [user_id]

    def test_member_removal_enqueues_deprovision_with_the_removed_user_ids(self, client, stub_enqueue):
        first = _make_user(client, "dana")
        second = _make_user(client, "eli")
        group_id = _make_group(client, members=[{"value": first}, {"value": second}])
        _patch(client, group_id, {"op": "remove", "path": "members", "value": [{"value": first}, {"value": second}]})
        assert sorted(call.args[0] for call in stub_enqueue.call_args_list) == sorted([first, second])
        assert all(call.kwargs["reason"] == "group_membership_removed" for call in stub_enqueue.call_args_list)

    def test_member_addition_does_NOT_enqueue_deprovision(self, client, stub_enqueue):
        user_id = _make_user(client, "dana")
        group_id = _make_group(client)
        _patch(client, group_id, {"op": "add", "path": "members", "value": [{"value": user_id}]})
        stub_enqueue.assert_not_called()

    def test_replace_enqueues_only_for_the_dropped_members(self, client, stub_enqueue):
        first = _make_user(client, "dana")
        second = _make_user(client, "eli")
        group_id = _make_group(client, members=[{"value": first}])
        _patch(client, group_id, {"op": "replace", "path": "members", "value": [{"value": second}]})
        assert [call.args[0] for call in stub_enqueue.call_args_list] == [first]

    def test_a_failed_enqueue_never_fails_the_group_patch(self, client, stub_enqueue):
        user_id = _make_user(client, "dana")
        group_id = _make_group(client, members=[{"value": user_id}])
        stub_enqueue.side_effect = RuntimeError("lambda down")
        response = _patch(client, group_id, {"op": "remove", "path": f'members[value eq "{user_id}"]'})
        assert response.status_code == 200
        assert response.json()["members"] == []

    def test_a_failed_membership_enqueue_logs_the_lost_token(self, client, stub_enqueue, caplog):
        user_id = _make_user(client, "dana")
        group_id = _make_group(client, members=[{"value": user_id}])
        stub_enqueue.side_effect = RuntimeError("lambda down")
        with caplog.at_level("ERROR"):
            _patch(client, group_id, {"op": "remove", "path": f'members[value eq "{user_id}"]'})
        assert "cloud_access.scim.deprovision_lost stage=enqueue reason=group_membership_removed" in caplog.text

    def test_patch_on_an_unknown_group_is_404(self, client):
        response = _patch(client, "no-such-group", {"op": "add", "path": "members", "value": []})
        assert response.status_code == 404
        assert response.json()["schemas"] == [ERROR_SCHEMA]

    def test_capitalized_op_is_accepted(self, client):
        """Entra emits 'Add'; JumpCloud's case is UNVERIFIED."""
        user_id = _make_user(client, "dana")
        group_id = _make_group(client)
        response = _patch(client, group_id, {"op": "Add", "path": "Members", "value": [{"value": user_id}]})
        assert response.status_code == 200
        assert store.get_group(group_id)["member_ids"] == [user_id]

    def test_a_patch_touching_only_displayName_changes_no_membership(self, client, stub_audit):
        user_id = _make_user(client, "dana")
        group_id = _make_group(client, members=[{"value": user_id}])
        stub_audit.reset_mock()
        response = _patch(client, group_id, {"op": "replace", "path": "displayName", "value": "Data Team"})
        assert response.status_code == 200
        assert store.get_group(group_id)["member_ids"] == [user_id]
        assert store.get_group(group_id)["display_name"] == "Data Team"
        assert _actions(stub_audit) == ["scim.group_updated"]

    def test_an_unparseable_member_filter_is_400_invalidPath(self, client):
        user_id = _make_user(client, "dana")
        group_id = _make_group(client, members=[{"value": user_id}])
        response = _patch(client, group_id, {"op": "remove", "path": 'members[display sw "a"]'})
        assert response.status_code == 400
        assert response.json()["scimType"] == "invalidPath"
        # And nothing was applied -- an unparseable filter must not clear a group.
        assert store.get_group(group_id)["member_ids"] == [user_id]

    def test_a_pathless_remove_is_400_noTarget(self, client):
        group_id = _make_group(client)
        response = _patch(client, group_id, {"op": "remove"})
        assert response.status_code == 400
        assert response.json()["scimType"] == "noTarget"

    def test_an_unknown_op_is_400_invalidSyntax(self, client):
        group_id = _make_group(client)
        response = _patch(client, group_id, {"op": "merge", "path": "members", "value": []})
        assert response.status_code == 400
        assert response.json()["scimType"] == "invalidSyntax"


class TestPutGroup:
    def test_put_replaces_display_name(self, client):
        group_id = _make_group(client)
        response = client.put(
            f"/scim/v2/Groups/{group_id}",
            json=dict(JUMPCLOUD_CREATE_GROUP, displayName="data-team-renamed"),
            headers=AUTH,
        )
        assert response.status_code == 200
        assert response.json()["displayName"] == "data-team-renamed"
        assert store.get_group(group_id)["display_name"] == "data-team-renamed"

    def test_put_recomputes_membership_on_both_rows(self, client):
        first = _make_user(client, "dana")
        second = _make_user(client, "eli")
        group_id = _make_group(client, members=[{"value": first}])
        response = client.put(
            f"/scim/v2/Groups/{group_id}",
            json=dict(JUMPCLOUD_CREATE_GROUP, members=[{"value": second}]),
            headers=AUTH,
        )
        assert [m["value"] for m in response.json()["members"]] == [second]
        assert store.get_group(group_id)["member_ids"] == [second]
        assert store.get_user(first)["group_ids"] == []
        assert store.get_user(second)["group_ids"] == [group_id]

    def test_put_is_audited_as_group_updated(self, client, stub_audit):
        group_id = _make_group(client)
        stub_audit.reset_mock()
        client.put(f"/scim/v2/Groups/{group_id}", json=JUMPCLOUD_CREATE_GROUP, headers=AUTH)
        assert "scim.group_updated" in _actions(stub_audit)

    def test_put_that_drops_a_member_enqueues_deprovision(self, client, stub_enqueue):
        user_id = _make_user(client, "dana")
        group_id = _make_group(client, members=[{"value": user_id}])
        client.put(f"/scim/v2/Groups/{group_id}", json=dict(JUMPCLOUD_CREATE_GROUP, members=[]), headers=AUTH)
        assert [call.args[0] for call in stub_enqueue.call_args_list] == [user_id]
        assert stub_enqueue.call_args.kwargs["reason"] == "group_membership_removed"

    def test_put_unknown_id_is_404(self, client):
        assert client.put("/scim/v2/Groups/nope", json=JUMPCLOUD_CREATE_GROUP, headers=AUTH).status_code == 404

    def test_put_with_an_unknown_member_is_400_invalidValue(self, client):
        group_id = _make_group(client)
        response = client.put(
            f"/scim/v2/Groups/{group_id}",
            json=dict(JUMPCLOUD_CREATE_GROUP, members=[{"value": "nope"}]),
            headers=AUTH,
        )
        assert response.status_code == 400
        assert response.json()["scimType"] == "invalidValue"

    def test_put_missing_display_name_is_400_invalidValue(self, client):
        group_id = _make_group(client)
        response = client.put(f"/scim/v2/Groups/{group_id}", json={"schemas": [GROUP_SCHEMA]}, headers=AUTH)
        assert response.status_code == 400
        assert response.json()["scimType"] == "invalidValue"


class TestDeleteGroup:
    def test_delete_is_204_with_an_empty_body(self, client):
        group_id = _make_group(client)
        response = client.delete(f"/scim/v2/Groups/{group_id}", headers=AUTH)
        assert response.status_code == 204
        assert response.content == b""
        assert store.get_group(group_id) is None

    def test_delete_clears_every_members_group_ids(self, client):
        first = _make_user(client, "dana")
        second = _make_user(client, "eli")
        group_id = _make_group(client, members=[{"value": first}, {"value": second}])
        client.delete(f"/scim/v2/Groups/{group_id}", headers=AUTH)
        assert store.get_user(first)["group_ids"] == []
        assert store.get_user(second)["group_ids"] == []

    def test_delete_is_audited_as_group_deleted(self, client, stub_audit):
        group_id = _make_group(client)
        client.delete(f"/scim/v2/Groups/{group_id}", headers=AUTH)
        deleted = next(c for c in stub_audit.call_args_list if c.args[0] == "scim.group_deleted")
        assert deleted.kwargs["details"]["group_id"] == group_id
        assert deleted.args[2] == "scim"

    def test_delete_enqueues_deprovision_for_every_member(self, client, stub_enqueue):
        """Deleting a group makes every member newly ineligible for whatever it
        gated, so the sweep runs for each of them."""
        first = _make_user(client, "dana")
        second = _make_user(client, "eli")
        group_id = _make_group(client, members=[{"value": first}, {"value": second}])
        client.delete(f"/scim/v2/Groups/{group_id}", headers=AUTH)
        assert sorted(call.args[0] for call in stub_enqueue.call_args_list) == sorted([first, second])
        assert all(call.kwargs["reason"] == "group_membership_removed" for call in stub_enqueue.call_args_list)

    def test_delete_unknown_id_is_404(self, client):
        response = client.delete("/scim/v2/Groups/nope", headers=AUTH)
        assert response.status_code == 404
        assert response.json()["schemas"] == [ERROR_SCHEMA]


class TestGroupAuditActionsReachThePersistenceLayer:
    """Out-of-band check that the group actions are not silently swallowed.

    Every other test in this file patches ``emit``, so the closed-vocabulary
    check inside it never runs there. ``core.audit.ACTIONS`` is a frozenset and
    ``emit`` LOGS A WARNING AND RETURNS None for an unknown action -- so a typo
    in an action name would make every SCIM audit row vanish with the whole
    suite still green. This drives the REAL ``emit`` and asserts the row reaches
    ``put_audit_event``.
    """

    @pytest.mark.parametrize(
        "action",
        [
            "scim.group_created",
            "scim.group_updated",
            "scim.group_member_added",
            "scim.group_member_removed",
            "scim.group_deleted",
        ],
    )
    def test_each_group_action_reaches_put_audit_event(self, action):
        from src.core.audit import emit as real_emit

        with patch("src.core.audit.put_audit_event") as put_event:
            real_emit(action, "scim-aaaabbbbccccdddd", "scim", details={"group_id": "g", "user_id": "u"})
        put_event.assert_called_once()
        stored = put_event.call_args.args[0]
        assert stored["action"] == action
        assert stored["actor_type"] == "scim"

    def test_the_router_emits_only_actions_that_reach_put_audit_event(self, client):
        """The same check, driven through a real request rather than a literal
        list -- so an action name the router invents that this file's parametrize
        does not enumerate is still caught."""
        user_id = _make_user(client, "dana")
        group_id = _make_group(client)
        with patch("src.core.audit.put_audit_event") as put_event:
            with patch("src.api.scim.routers.groups.emit") as router_emit:
                from src.core.audit import emit as real_emit

                router_emit.side_effect = real_emit
                _patch(client, group_id, {"op": "add", "path": "members", "value": [{"value": user_id}]})
                _patch(client, group_id, {"op": "remove", "path": f'members[value eq "{user_id}"]'})
                client.delete(f"/scim/v2/Groups/{group_id}", headers=AUTH)
        emitted = [call.args[0]["action"] for call in put_event.call_args_list]
        assert "scim.group_member_added" in emitted
        assert "scim.group_member_removed" in emitted
        assert "scim.group_deleted" in emitted
        # One stored row per emit call: nothing was dropped by the vocabulary
        # check on the way through.
        assert len(emitted) == router_emit.call_count


class TestJumpCloudRequestShapes:
    """Verify connector behavior using synthetic directory records."""

    def test_single_filtered_remove_mirrors_the_captured_shape(self, client):
        """Mirrors capture #1: one Operation, one filtered-path remove."""
        user_id = _make_user(client, "dana")
        group_id = _make_group(client, members=[{"value": user_id}])
        response = _patch(client, group_id, {"op": "remove", "path": f'members[value eq "{user_id}"]'})
        assert response.status_code == 200
        assert response.json()["members"] == []
        assert store.get_group(group_id)["member_ids"] == []
        assert store.get_user(user_id)["group_ids"] == []

    def test_batched_three_member_filtered_remove_mirrors_the_captured_shape(self, client, stub_audit):
        """Mirrors capture #2: one PatchOp carrying THREE separate filtered-path
        remove Operations (one per member) -- JumpCloud's actual batching
        shape for a multi-member removal, rather than a single Operation
        naming several ids. Asserts all three are applied from one request."""
        first = _make_user(client, "dana")
        second = _make_user(client, "eli")
        third = _make_user(client, "kai")
        group_id = _make_group(client, members=[{"value": first}, {"value": second}, {"value": third}])
        response = _patch(
            client,
            group_id,
            {"op": "remove", "path": f'members[value eq "{first}"]'},
            {"op": "remove", "path": f'members[value eq "{second}"]'},
            {"op": "remove", "path": f'members[value eq "{third}"]'},
        )
        assert response.status_code == 200
        assert response.json()["members"] == []
        assert store.get_group(group_id)["member_ids"] == []
        for user_id in (first, second, third):
            assert store.get_user(user_id)["group_ids"] == []
        removed = [row["user_id"] for row in _membership_rows(stub_audit, "scim.group_member_removed")]
        assert sorted(removed) == sorted([first, second, third])

    def test_plain_path_add_mirrors_the_captured_shape(self, client):
        """Mirrors capture #3: {"op":"add","path":"members","value":[{"value":id}]}."""
        user_id = _make_user(client, "dana")
        group_id = _make_group(client)
        response = _patch(client, group_id, {"op": "add", "path": "members", "value": [{"value": user_id}]})
        assert response.status_code == 200
        assert response.json()["members"][0]["value"] == user_id
        assert store.get_group(group_id)["member_ids"] == [user_id]
        assert store.get_user(user_id)["group_ids"] == [group_id]


class TestWireLogging:
    """Mutation logs must exclude identifiers and request bodies."""

    def test_patch_logs_only_operation(self, client, caplog):
        import logging

        user_id = _make_user(client, "dana")
        group_id = _make_group(client)
        caplog.set_level(logging.INFO)
        caplog.clear()  # drop the setup POST /Groups' own now-instrumented record
        _patch(client, group_id, {"op": "add", "path": "members", "value": [{"value": user_id}]})

        records = [r for r in caplog.records if r.name == "src.api.scim.wirelog"]
        assert len(records) == 1
        message = records[0].getMessage()
        assert message == "scim PATCH Groups"

    def test_create_group_logs_only_operation(self, client, caplog):
        import logging

        caplog.set_level(logging.INFO)
        client.post("/scim/v2/Groups", json=JUMPCLOUD_CREATE_GROUP, headers=AUTH)

        records = [r for r in caplog.records if r.name == "src.api.scim.wirelog"]
        assert len(records) == 1
        message = records[0].getMessage()
        assert message == "scim POST Groups"

    def test_put_group_logs_only_operation(self, client, caplog):
        import logging

        group_id = _make_group(client)
        caplog.set_level(logging.INFO)
        caplog.clear()  # drop the setup POST /Groups' own now-instrumented record
        client.put(
            f"/scim/v2/Groups/{group_id}",
            json=dict(JUMPCLOUD_CREATE_GROUP, displayName="data-team-renamed"),
            headers=AUTH,
        )

        records = [r for r in caplog.records if r.name == "src.api.scim.wirelog"]
        assert len(records) == 1
        message = records[0].getMessage()
        assert message == "scim PUT Groups"

    def test_get_and_delete_are_not_instrumented(self, client, caplog):
        """GET carries no body and DELETE carries no body either -- there is
        nothing to capture, so neither should emit a wire-log record."""
        import logging

        group_id = _make_group(client)
        caplog.set_level(logging.INFO)
        caplog.clear()  # drop the setup POST /Groups' own now-instrumented record
        client.get(f"/scim/v2/Groups/{group_id}", headers=AUTH)
        client.delete(f"/scim/v2/Groups/{group_id}", headers=AUTH)

        records = [r for r in caplog.records if r.name == "src.api.scim.wirelog"]
        assert records == []


class TestRepeatedRequestsRepairTheUserRow:
    def test_removal_of_an_unlisted_member_cleans_the_row_and_deprovisions(self, client, stub_enqueue):
        from src.api.scim import store

        user_id = _make_user(client, "ann")
        group_id = _make_group(client)
        store.set_user_group_ids(user_id, [group_id], expected=[])

        response = _patch(client, group_id, {"op": "remove", "path": f'members[value eq "{user_id}"]'})

        assert response.status_code == 200
        assert store.get_user(user_id)["group_ids"] == []
        assert stub_enqueue.call_args.args[0] == user_id

    def test_adding_a_listed_member_again_completes_the_row(self, client):
        from src.api.scim import store

        user_id = _make_user(client, "ann")
        group_id = _make_group(client, members=[{"value": user_id}])
        store.set_user_group_ids(user_id, [], expected=[group_id])

        response = _patch(client, group_id, {"op": "add", "path": "members", "value": [{"value": user_id}]})

        assert response.status_code == 200
        assert store.get_user(user_id)["group_ids"] == [group_id]


class TestPatchRenamesTheGroup:
    @pytest.mark.parametrize(
        "operation",
        [
            {"op": "Replace", "path": "displayName", "value": "prod-readers"},
            {"op": "replace", "value": {"id": "x", "displayName": "prod-readers"}},
            {"op": "replace", "path": f"{GROUP_SCHEMA}:displayName", "value": "prod-readers"},
        ],
    )
    def test_the_new_name_is_stored_and_audited(self, client, stub_audit, operation):
        group_id = _make_group(client)

        response = _patch(client, group_id, operation)

        assert response.json()["displayName"] == "prod-readers"
        assert client.get(f"/scim/v2/Groups/{group_id}", headers=AUTH).json()["displayName"] == "prod-readers"
        assert "scim.group_updated" in _actions(stub_audit)

    def test_a_blank_name_is_400_invalidValue(self, client):
        response = _patch(client, _make_group(client), {"op": "replace", "path": "displayName", "value": " "})

        assert response.status_code == 400
        assert response.json()["scimType"] == "invalidValue"


class TestNamedRemovalsSurviveARetry:
    @pytest.mark.parametrize("method", ["patch", "put"])
    def test_a_removal_which_failed_part_way_is_still_queued(self, client, stub_enqueue, method):
        user_id = _make_user(client, "dana")
        group_id = _make_group(client, members=[{"value": user_id}])
        real = store.remove_group_member

        def removed_then_failed(*args):
            real(*args)
            raise store.ConcurrentUpdate("lost the response")

        with patch.object(store, "remove_group_member", side_effect=removed_then_failed):
            if method == "patch":
                _patch(client, group_id, {"op": "remove", "path": f'members[value eq "{user_id}"]'})
            else:
                client.put(f"/scim/v2/Groups/{group_id}", json={**JUMPCLOUD_CREATE_GROUP, "members": []}, headers=AUTH)

        assert [call.args[0] for call in stub_enqueue.call_args_list] == [user_id]

    def test_the_retry_of_a_patch_removal_is_queued_again(self, client, stub_enqueue):
        user_id = _make_user(client, "dana")
        group_id = _make_group(client, members=[{"value": user_id}])
        operation = {"op": "remove", "path": f'members[value eq "{user_id}"]'}

        _patch(client, group_id, operation)
        stub_enqueue.reset_mock()
        _patch(client, group_id, operation)

        assert [call.args[0] for call in stub_enqueue.call_args_list] == [user_id]


class TestAnUnchangedPutReadsLittle:
    def test_members_are_read_in_batches_and_nothing_is_written(self, client, stub_audit, stub_enqueue):
        members = [{"value": _make_user(client, f"user{index}")} for index in range(5)]
        group_id = _make_group(client, members=members)
        stub_audit.reset_mock()
        core = store._scim_store_core

        with (
            patch.object(core, "get_user_record", wraps=core.get_user_record) as one_user,
            patch.object(core, "get_user_records", wraps=core.get_user_records) as batches,
            patch.object(core, "get_group_record", wraps=core.get_group_record) as groups,
            patch.object(core, "write_user_group_ids") as user_writes,
            patch.object(core, "write_group_member_ids") as group_writes,
        ):
            body = {**JUMPCLOUD_CREATE_GROUP, "members": members}
            response = client.put(f"/scim/v2/Groups/{group_id}", json=body, headers=AUTH)

        assert response.status_code == 200
        assert one_user.call_count == 0
        assert batches.call_count <= 2
        assert groups.call_count <= 2
        user_writes.assert_not_called()
        group_writes.assert_not_called()
        assert _actions(stub_audit) == ["scim.group_updated"]
        stub_enqueue.assert_not_called()

    def test_only_the_member_whose_row_disagrees_is_repaired(self, client):
        members = [_make_user(client, "dana"), _make_user(client, "eli")]
        group_id = _make_group(client, members=[{"value": member} for member in members])
        store.set_user_group_ids(members[1], [], expected=[group_id])

        with patch.object(store, "add_group_member", wraps=store.add_group_member) as add:
            body = {**JUMPCLOUD_CREATE_GROUP, "members": [{"value": member} for member in members]}
            client.put(f"/scim/v2/Groups/{group_id}", json=body, headers=AUTH)

        assert [call.args[1] for call in add.call_args_list] == [members[1]]
        assert store.get_user(members[1])["group_ids"] == [group_id]
