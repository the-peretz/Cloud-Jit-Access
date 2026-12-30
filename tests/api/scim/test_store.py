"""Tests for the SCIM user/group store.

The load-bearing part of this file is ``TestWriteOrderIsFailClosed``:
``ScimGroup.member_ids`` is authoritative and ``ScimUser.group_ids`` is a
derived index, so the two writes of every membership mutation must be ordered
such that a crash between them leaves the derived index NO MORE PERMISSIVE
than the authoritative row. That single principle dictates opposite orders for
addition and removal, and those two tests are what pin it. Get a direction
backwards and a departed user stays eligible.
"""

import re
from unittest.mock import MagicMock, patch

import boto3
import pytest

from src.api.scim import store
from src.api.scim.store import DuplicateUserName

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


class TestCreateUser:
    def test_scim_id_is_a_uuid_string(self, scim_tables):
        """JumpCloud only supports a string ``id`` ("We only support the id as
        type string in adherence with the SCIM schema definition") -- an int
        id produces unmarshal errors. Pin the type, not just the shape."""
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        assert isinstance(user["scim_id"], str)
        assert UUID_RE.match(user["scim_id"])

    def test_email_is_lowercased_for_the_gsi_key(self, scim_tables):
        user = store.create_user(user_name="A@Acme.Example", email="A@Acme.Example")
        assert user["email"] == "a@acme.example"

    def test_active_defaults_to_true(self, scim_tables):
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        assert user["active"] is True

    def test_active_false_is_honoured(self, scim_tables):
        user = store.create_user(user_name="a@acme.example", email="a@acme.example", active=False)
        assert user["active"] is False

    def test_group_ids_defaults_to_empty_list(self, scim_tables):
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        assert user["group_ids"] == []

    def test_optional_attributes_round_trip(self, scim_tables):
        user = store.create_user(
            user_name="a@acme.example",
            email="a@acme.example",
            external_id="jc-1",
            display_name="A Person",
            given_name="A",
            family_name="Person",
        )
        fetched = store.get_user(user["scim_id"])
        assert fetched["external_id"] == "jc-1"
        assert fetched["display_name"] == "A Person"
        assert fetched["given_name"] == "A"
        assert fetched["family_name"] == "Person"

    def test_timestamps_are_set(self, scim_tables):
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        assert user["created_at"]
        assert user["updated_at"]

    def test_duplicate_email_raises_DuplicateUserName(self, scim_tables):
        store.create_user(user_name="a@acme.example", email="a@acme.example")
        with pytest.raises(DuplicateUserName):
            store.create_user(user_name="a@acme.example", email="a@acme.example")

    def test_duplicate_detection_is_case_insensitive(self, scim_tables):
        """SCIM userName matching is case-insensitive and email is stored
        lowercased, so a differently-cased duplicate is still a duplicate."""
        store.create_user(user_name="a@acme.example", email="a@acme.example")
        with pytest.raises(DuplicateUserName):
            store.create_user(user_name="A@ACME.EXAMPLE", email="A@ACME.EXAMPLE")

    @pytest.mark.parametrize("bad", ["", "   ", None])
    def test_malformed_email_raises_ValueError(self, scim_tables, bad):
        with pytest.raises(ValueError):
            store.create_user(user_name="a@acme.example", email=bad)

    @pytest.mark.parametrize("bad", ["", "   ", None])
    def test_malformed_user_name_raises_ValueError(self, scim_tables, bad):
        with pytest.raises(ValueError):
            store.create_user(user_name=bad, email="a@acme.example")


class TestGetUserByEmail:
    def test_finds_the_user(self, scim_tables):
        created = store.create_user(user_name="a@acme.example", email="a@acme.example")
        found = store.get_user_by_email("a@acme.example")
        assert found["scim_id"] == created["scim_id"]

    def test_lookup_is_case_insensitive(self, scim_tables):
        created = store.create_user(user_name="a@acme.example", email="a@acme.example")
        assert store.get_user_by_email("A@Acme.Example")["scim_id"] == created["scim_id"]

    def test_miss_returns_None(self, scim_tables):
        assert store.get_user_by_email("nobody@acme.example") is None

    @pytest.mark.parametrize("bad", ["", "   ", None])
    def test_malformed_email_returns_None(self, scim_tables, bad):
        assert store.get_user_by_email(bad) is None

    def test_lookup_is_a_query_not_a_scan(self, scim_tables):
        """The GSI exists so this is a Query. A Scan would work functionally
        and degrade linearly with directory size, so pin the mechanism.

        The boto3 call lives in ``src/services/dynamo.py`` (``src/api/`` never
        touches DynamoDB directly -- see ``tests/api/test_api_layering.py``),
        so the patch target is the resource factory THERE. Patching anything on
        ``store`` would make this assertion vacuous.
        """
        from src.services import dynamo

        table = MagicMock()
        table.query.return_value = {"Items": []}
        resource = MagicMock()
        resource.Table.return_value = table
        with patch.object(dynamo, "_get_dynamodb", return_value=resource):
            store.get_user_by_email("a@acme.example")
        assert table.query.called
        assert not table.scan.called


class TestSetUserActive:
    def test_deactivation_persists(self, scim_tables):
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        updated = store.set_user_active(user["scim_id"], False)
        assert updated["active"] is False
        assert store.get_user(user["scim_id"])["active"] is False

    def test_reactivation_persists(self, scim_tables):
        user = store.create_user(user_name="a@acme.example", email="a@acme.example", active=False)
        assert store.set_user_active(user["scim_id"], True)["active"] is True

    def test_bumps_updated_at(self, scim_tables):
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        updated = store.set_user_active(user["scim_id"], False)
        assert updated["updated_at"] >= user["updated_at"]

    def test_unknown_user_returns_None(self, scim_tables):
        assert store.set_user_active("no-such-id", False) is None

    def test_group_ids_survive_deactivation(self, scim_tables):
        group = store.create_group(display_name="data-team")
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        store.add_group_member(group["scim_id"], user["scim_id"])
        store.set_user_active(user["scim_id"], False)
        assert store.get_user(user["scim_id"])["group_ids"] == [group["scim_id"]]


class TestReplaceUser:
    def test_overwrites_the_named_attributes(self, scim_tables):
        user = store.create_user(
            user_name="a@acme.example",
            email="a@acme.example",
            display_name="Old Name",
        )
        replaced = store.replace_user(
            user["scim_id"],
            user_name="b@acme.example",
            email="b@acme.example",
            display_name="New Name",
            given_name="B",
            family_name="Person",
        )
        assert replaced["user_name"] == "b@acme.example"
        assert replaced["email"] == "b@acme.example"
        assert replaced["display_name"] == "New Name"
        assert replaced["given_name"] == "B"

    def test_email_is_lowercased_on_replace(self, scim_tables):
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        replaced = store.replace_user(user["scim_id"], email="B@Acme.Example")
        assert replaced["email"] == "b@acme.example"
        assert store.get_user_by_email("b@acme.example")["scim_id"] == user["scim_id"]

    def test_preserves_group_ids(self, scim_tables):
        """A PUT /Users must NOT clobber the derived index. Group membership is
        not a User-resource attribute -- it is owned by the Group resource --
        so a full profile replace (what JumpCloud sends on a name/email edit)
        must leave ``group_ids`` exactly as it found it. Without this, every
        profile edit silently de-provisions the user's eligibility.
        """
        group_a = store.create_group(display_name="data-team")
        group_b = store.create_group(display_name="platform")
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        store.add_group_member(group_a["scim_id"], user["scim_id"])
        store.add_group_member(group_b["scim_id"], user["scim_id"])

        replaced = store.replace_user(user["scim_id"], display_name="Renamed")

        assert sorted(replaced["group_ids"]) == sorted([group_a["scim_id"], group_b["scim_id"]])
        assert sorted(store.get_user(user["scim_id"])["group_ids"]) == sorted([group_a["scim_id"], group_b["scim_id"]])

    def test_group_ids_kwarg_cannot_smuggle_a_membership_change(self, scim_tables):
        """Even an explicit ``group_ids=`` is ignored: the authoritative side
        is ``ScimGroup.member_ids``, so the only legal writer of the derived
        index is ``set_user_group_ids`` driven by a group mutation."""
        group = store.create_group(display_name="data-team")
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        store.add_group_member(group["scim_id"], user["scim_id"])
        replaced = store.replace_user(user["scim_id"], group_ids=["forged-group-id"])
        assert replaced["group_ids"] == [group["scim_id"]]

    def test_preserves_created_at_and_bumps_updated_at(self, scim_tables):
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        replaced = store.replace_user(user["scim_id"], display_name="Renamed")
        assert replaced["created_at"] == user["created_at"]
        assert replaced["updated_at"] >= user["updated_at"]

    def test_unknown_user_returns_None(self, scim_tables):
        assert store.replace_user("no-such-id", display_name="x") is None

    def test_replace_onto_another_users_email_raises_DuplicateUserName(self, scim_tables):
        """``email`` is the ``email-index`` hash key AND the join key between
        SCIM identity and the platform's ``user_email``. Two rows sharing it
        would make ``get_user_by_email`` (Limit=1) return whichever the GSI
        hands back first, so eligibility could resolve against the wrong
        user's ``group_ids``. JumpCloud sends a full PUT on any email edit, so
        this is the live path, not a hypothetical."""
        store.create_user(user_name="a@acme.example", email="a@acme.example")
        victim = store.create_user(user_name="b@acme.example", email="b@acme.example")
        with pytest.raises(DuplicateUserName):
            store.replace_user(victim["scim_id"], email="a@acme.example")

    def test_collision_check_is_case_insensitive(self, scim_tables):
        store.create_user(user_name="a@acme.example", email="a@acme.example")
        victim = store.create_user(user_name="b@acme.example", email="b@acme.example")
        with pytest.raises(DuplicateUserName):
            store.replace_user(victim["scim_id"], email="A@ACME.EXAMPLE")

    def test_a_collision_writes_nothing(self, scim_tables):
        store.create_user(user_name="a@acme.example", email="a@acme.example")
        victim = store.create_user(user_name="b@acme.example", email="b@acme.example", display_name="Before")
        with pytest.raises(DuplicateUserName):
            store.replace_user(victim["scim_id"], email="a@acme.example", display_name="After")
        unchanged = store.get_user(victim["scim_id"])
        assert unchanged["email"] == "b@acme.example"
        assert unchanged["display_name"] == "Before"

    def test_replacing_with_your_own_unchanged_email_is_legal(self, scim_tables):
        """JumpCloud re-PUTs the unchanged email on any profile edit, so a
        self-replace must not be mistaken for a duplicate."""
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        replaced = store.replace_user(user["scim_id"], email="a@acme.example", display_name="Renamed")
        assert replaced["email"] == "a@acme.example"
        assert replaced["display_name"] == "Renamed"

    def test_self_replace_with_a_recased_own_email_is_legal(self, scim_tables):
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        replaced = store.replace_user(user["scim_id"], email="A@Acme.Example")
        assert replaced["email"] == "a@acme.example"

    def test_replace_to_a_genuinely_free_email_succeeds(self, scim_tables):
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        replaced = store.replace_user(user["scim_id"], email="fresh@acme.example")
        assert replaced["email"] == "fresh@acme.example"
        assert store.get_user_by_email("fresh@acme.example")["scim_id"] == user["scim_id"]
        assert store.get_user_by_email("a@acme.example") is None


class TestListUsers:
    def _make(self, n):
        return [store.create_user(user_name=f"user{i}@acme.example", email=f"user{i}@acme.example") for i in range(n)]

    def test_start_index_is_1_based(self, scim_tables):
        self._make(3)
        first, _ = store.list_users(start_index=1, count=1)
        second, _ = store.list_users(start_index=2, count=1)
        assert len(first) == 1 and len(second) == 1
        assert first[0]["scim_id"] != second[0]["scim_id"]

    @pytest.mark.parametrize("start_index", [0, -1, -100])
    def test_start_index_below_one_clamps_to_one(self, scim_tables, start_index):
        """RFC 7644 3.4.2.4: "a value less than 1 SHALL be interpreted as 1"."""
        self._make(3)
        clamped, _ = store.list_users(start_index=start_index, count=1)
        first, _ = store.list_users(start_index=1, count=1)
        assert clamped[0]["scim_id"] == first[0]["scim_id"]

    def test_count_bounds_the_page(self, scim_tables):
        self._make(5)
        page, _ = store.list_users(start_index=1, count=2)
        assert len(page) == 2

    def test_total_is_true_and_independent_of_the_page(self, scim_tables):
        self._make(5)
        page, total = store.list_users(start_index=1, count=2)
        assert len(page) == 2
        assert total == 5

    def test_start_index_past_the_end_is_an_empty_page_with_a_true_total(self, scim_tables):
        self._make(3)
        page, total = store.list_users(start_index=99, count=10)
        assert page == []
        assert total == 3

    def test_count_zero_is_an_empty_page_with_a_true_total(self, scim_tables):
        """RFC 7644: count=0 is the "just tell me the total" probe."""
        self._make(3)
        page, total = store.list_users(start_index=1, count=0)
        assert page == []
        assert total == 3

    def test_user_name_filter_matches_exactly(self, scim_tables):
        self._make(3)
        page, total = store.list_users(user_name="user1@acme.example")
        assert total == 1
        assert page[0]["user_name"] == "user1@acme.example"

    def test_user_name_filter_is_case_insensitive(self, scim_tables):
        self._make(3)
        page, total = store.list_users(user_name="USER1@ACME.EXAMPLE")
        assert total == 1
        assert page[0]["user_name"] == "user1@acme.example"

    def test_user_name_filter_does_not_substring_match(self, scim_tables):
        """`eq` is equality. A prefix must not match, or the IdP's Test
        Connection lookup could take over the wrong account."""
        self._make(3)
        page, total = store.list_users(user_name="user1")
        assert page == []
        assert total == 0

    def test_user_name_filter_miss_is_empty(self, scim_tables):
        self._make(3)
        page, total = store.list_users(user_name="nobody@acme.example")
        assert page == []
        assert total == 0

    def test_empty_directory(self, scim_tables):
        page, total = store.list_users()
        assert page == []
        assert total == 0


class TestGroups:
    def test_create_group_shape(self, scim_tables):
        group = store.create_group(display_name="data-team", external_id="jc-g1")
        assert isinstance(group["scim_id"], str)
        assert UUID_RE.match(group["scim_id"])
        assert group["display_name"] == "data-team"
        assert group["external_id"] == "jc-g1"
        assert group["member_ids"] == []
        assert group["created_at"] and group["updated_at"]

    def test_create_group_with_seed_members(self, scim_tables):
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        group = store.create_group(display_name="data-team", member_ids=[user["scim_id"]])
        assert group["member_ids"] == [user["scim_id"]]
        assert store.get_user(user["scim_id"])["group_ids"] == [group["scim_id"]]

    def test_seed_members_that_do_not_exist_are_not_admitted(self, scim_tables):
        """The unknown-id rule applies to the seed list too, not just
        add_group_member -- one rule in all three admitting paths."""
        real = store.create_user(user_name="a@acme.example", email="a@acme.example")
        group = store.create_group(display_name="data-team", member_ids=[real["scim_id"], "no-such-user"])
        assert group["member_ids"] == [real["scim_id"]]
        assert store.get_group(group["scim_id"])["member_ids"] == [real["scim_id"]]

    def test_seed_members_are_deduplicated(self, scim_tables):
        real = store.create_user(user_name="a@acme.example", email="a@acme.example")
        group = store.create_group(display_name="data-team", member_ids=[real["scim_id"], real["scim_id"]])
        assert group["member_ids"] == [real["scim_id"]]

    @pytest.mark.parametrize("bad", ["", "   ", None])
    def test_malformed_display_name_raises_ValueError(self, scim_tables, bad):
        with pytest.raises(ValueError):
            store.create_group(display_name=bad)

    def test_get_group_miss_returns_None(self, scim_tables):
        assert store.get_group("no-such-id") is None

    def test_list_groups_paginates_and_totals(self, scim_tables):
        for i in range(4):
            store.create_group(display_name=f"team-{i}")
        page, total = store.list_groups(start_index=1, count=2)
        assert len(page) == 2
        assert total == 4

    def test_list_groups_start_index_below_one_clamps(self, scim_tables):
        for i in range(3):
            store.create_group(display_name=f"team-{i}")
        clamped, _ = store.list_groups(start_index=0, count=1)
        first, _ = store.list_groups(start_index=1, count=1)
        assert clamped[0]["scim_id"] == first[0]["scim_id"]

    def test_list_groups_display_name_filter_is_case_insensitive(self, scim_tables):
        store.create_group(display_name="Data-Team")
        store.create_group(display_name="platform")
        page, total = store.list_groups(display_name="data-team")
        assert total == 1
        assert page[0]["display_name"] == "Data-Team"

    def test_list_groups_filter_miss_is_empty(self, scim_tables):
        store.create_group(display_name="data-team")
        page, total = store.list_groups(display_name="nope")
        assert page == []
        assert total == 0


class TestReplaceGroupAttributes:
    """``replace_group_attributes`` is the group-rename writer the Groups PUT
    route uses (Task 7). Its central promise is NEGATIVE: it must never write
    ``member_ids``.

    Why that needs its own test rather than trusting the docstring: it writes
    through ``core.scim_store.update_group_attributes``, which bypasses
    ``_write_group_member_ids`` entirely -- so a future widening of its attribute
    passthrough to include ``member_ids`` would sidestep the fail-closed ordering
    seam that ``TestWriteOrderIsFailClosed`` patches by name, with the whole
    suite still green. This is the guard against that.
    """

    def test_it_renames_without_touching_membership(self, scim_tables):
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        group = store.create_group(display_name="data-team", member_ids=[user["scim_id"]])
        updated = store.replace_group_attributes(
            group["scim_id"],
            display_name="data-team-renamed",
            member_ids=["no-such-user"],  # must be ignored outright
        )
        assert updated["display_name"] == "data-team-renamed"
        assert updated["member_ids"] == [user["scim_id"]]
        stored = store.get_group(group["scim_id"])
        assert stored["display_name"] == "data-team-renamed"
        assert stored["member_ids"] == [user["scim_id"]]
        assert store.get_user(user["scim_id"])["group_ids"] == [group["scim_id"]]

    def test_it_replaces_external_id(self, scim_tables):
        group = store.create_group(display_name="data-team", external_id="jc-g1")
        updated = store.replace_group_attributes(group["scim_id"], display_name="data-team", external_id="jc-g2")
        assert updated["external_id"] == "jc-g2"

    @pytest.mark.parametrize("bad", ["", "   ", None])
    def test_a_malformed_display_name_raises_ValueError(self, scim_tables, bad):
        group = store.create_group(display_name="data-team")
        with pytest.raises(ValueError):
            store.replace_group_attributes(group["scim_id"], display_name=bad)

    def test_an_unknown_group_returns_None(self, scim_tables):
        assert store.replace_group_attributes("no-such-group", display_name="x") is None


class TestGroupMembership:
    @pytest.fixture
    def pair(self, scim_tables):
        group = store.create_group(display_name="data-team")
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        return group["scim_id"], user["scim_id"]

    def test_add_updates_both_sides(self, pair):
        group_id, user_id = pair
        assert store.add_group_member(group_id, user_id) is True
        assert user_id in store.get_group(group_id)["member_ids"]
        assert group_id in store.get_user(user_id)["group_ids"]

    def test_add_twice_returns_False_and_does_not_duplicate(self, pair):
        group_id, user_id = pair
        store.add_group_member(group_id, user_id)
        assert store.add_group_member(group_id, user_id) is False
        assert store.get_group(group_id)["member_ids"] == [user_id]
        assert store.get_user(user_id)["group_ids"] == [group_id]

    def test_idempotent_add_writes_nothing(self, pair):
        group_id, user_id = pair
        store.add_group_member(group_id, user_id)
        before = store.get_group(group_id)["updated_at"]
        with (
            patch.object(store, "set_user_group_ids") as user_write,
            patch.object(store, "_write_group_member_ids") as group_write,
        ):
            assert store.add_group_member(group_id, user_id) is False
        assert not user_write.called
        assert not group_write.called
        assert store.get_group(group_id)["updated_at"] == before

    def test_remove_returns_True_then_False(self, pair):
        group_id, user_id = pair
        store.add_group_member(group_id, user_id)
        assert store.remove_group_member(group_id, user_id) is True
        assert store.remove_group_member(group_id, user_id) is False

    def test_remove_updates_both_sides(self, pair):
        group_id, user_id = pair
        store.add_group_member(group_id, user_id)
        store.remove_group_member(group_id, user_id)
        assert store.get_group(group_id)["member_ids"] == []
        assert store.get_user(user_id)["group_ids"] == []

    def test_remove_of_a_non_member_writes_nothing(self, pair):
        group_id, user_id = pair
        before = store.get_group(group_id)["updated_at"]
        with (
            patch.object(store, "set_user_group_ids") as user_write,
            patch.object(store, "_write_group_member_ids") as group_write,
        ):
            assert store.remove_group_member(group_id, user_id) is False
        assert not user_write.called
        assert not group_write.called
        assert store.get_group(group_id)["updated_at"] == before

    def test_add_to_an_unknown_group_returns_False_and_writes_nothing(self, pair):
        _, user_id = pair
        with patch.object(store, "set_user_group_ids") as user_write:
            assert store.add_group_member("no-such-group", user_id) is False
        assert not user_write.called
        assert store.get_user(user_id)["group_ids"] == []

    def test_add_of_an_unknown_user_returns_False_and_writes_nothing(self, pair):
        """Writing the group row for a phantom user would manufacture exactly
        the orphaned reference the delete-order rule exists to prevent."""
        group_id, _ = pair
        with patch.object(store, "_write_group_member_ids") as group_write:
            assert store.add_group_member(group_id, "no-such-user") is False
        assert not group_write.called
        assert store.get_group(group_id)["member_ids"] == []

    def test_remove_from_an_unknown_group_returns_False(self, pair):
        _, user_id = pair
        assert store.remove_group_member("no-such-group", user_id) is False

    def test_membership_of_several_groups_accumulates(self, scim_tables):
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        groups = [store.create_group(display_name=f"g{i}") for i in range(3)]
        for group in groups:
            store.add_group_member(group["scim_id"], user["scim_id"])
        assert sorted(store.get_user(user["scim_id"])["group_ids"]) == sorted(g["scim_id"] for g in groups)

    def test_removing_one_group_leaves_the_others(self, scim_tables):
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        groups = [store.create_group(display_name=f"g{i}") for i in range(3)]
        for group in groups:
            store.add_group_member(group["scim_id"], user["scim_id"])
        store.remove_group_member(groups[1]["scim_id"], user["scim_id"])
        assert sorted(store.get_user(user["scim_id"])["group_ids"]) == sorted(
            [groups[0]["scim_id"], groups[2]["scim_id"]]
        )


class TestWriteOrderIsFailClosed:
    """A crash between the two writes must never leave the DERIVED index
    (ScimUser.group_ids) more permissive than the AUTHORITATIVE row
    (ScimGroup.member_ids). That principle dictates opposite orders for the two
    directions; these two tests are what pin it.
    """

    def test_addition_crash_leaves_user_not_yet_eligible(self, scim_tables):
        group = store.create_group(display_name="data-team")
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        with patch.object(store, "set_user_group_ids", side_effect=RuntimeError("boom")):
            with pytest.raises(RuntimeError):
                store.add_group_member(group["scim_id"], user["scim_id"])
        # Group row (authoritative) took the write; user row (derived) did not.
        assert user["scim_id"] in store.get_group(group["scim_id"])["member_ids"]
        assert store.get_user(user["scim_id"])["group_ids"] == []

    def test_removal_crash_leaves_user_already_denied(self, scim_tables):
        group = store.create_group(display_name="data-team")
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        store.add_group_member(group["scim_id"], user["scim_id"])
        with patch.object(store, "_write_group_member_ids", side_effect=RuntimeError("boom")):
            with pytest.raises(RuntimeError):
                store.remove_group_member(group["scim_id"], user["scim_id"])
        # User row (derived) took the write first, so eligibility is already gone.
        assert store.get_user(user["scim_id"])["group_ids"] == []
        assert user["scim_id"] in store.get_group(group["scim_id"])["member_ids"]

    def test_replace_crash_leaves_the_group_row_unwritten(self, scim_tables):
        """The single group write is LAST in ``replace_group_members``, so a
        crash there leaves the derived index no more permissive than the
        authoritative row: the added user's own row may already name the
        group, but the group row does not yet list them, and eligibility is
        decided from the group row's members on the way in."""
        group = store.create_group(display_name="data-team")
        newcomer = store.create_user(user_name="new@acme.example", email="new@acme.example")
        with patch.object(store, "_write_group_member_ids", side_effect=RuntimeError("boom")):
            with pytest.raises(RuntimeError):
                store.replace_group_members(group["scim_id"], [newcomer["scim_id"]])
        assert store.get_group(group["scim_id"])["member_ids"] == []


class TestDeleteGroupCleansEveryMember:
    def test_every_member_loses_the_group_id(self, scim_tables):
        group = store.create_group(display_name="data-team")
        users = [store.create_user(user_name=f"u{i}@acme.example", email=f"u{i}@acme.example") for i in range(2)]
        for user in users:
            store.add_group_member(group["scim_id"], user["scim_id"])

        assert store.delete_group(group["scim_id"]) is True

        assert store.get_group(group["scim_id"]) is None
        for user in users:
            assert group["scim_id"] not in store.get_user(user["scim_id"])["group_ids"]

    def test_other_memberships_survive(self, scim_tables):
        doomed = store.create_group(display_name="doomed")
        keeper = store.create_group(display_name="keeper")
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        store.add_group_member(doomed["scim_id"], user["scim_id"])
        store.add_group_member(keeper["scim_id"], user["scim_id"])

        store.delete_group(doomed["scim_id"])

        assert store.get_user(user["scim_id"])["group_ids"] == [keeper["scim_id"]]

    def test_members_are_cleaned_before_the_group_row_is_deleted(self, scim_tables):
        """Members FIRST. Deleting the group row first would orphan every
        ``group_ids`` entry pointing at a nonexistent group -- exactly the
        stale-reference case ``check_eligibility`` must fail closed on, which
        our own writes must never create."""
        group = store.create_group(display_name="data-team")
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        store.add_group_member(group["scim_id"], user["scim_id"])

        with patch.object(store, "_delete_group_row", side_effect=RuntimeError("boom")):
            with pytest.raises(RuntimeError):
                store.delete_group(group["scim_id"])

        # User already denied (fail-closed); group row still present to repair from.
        assert store.get_user(user["scim_id"])["group_ids"] == []
        assert store.get_group(group["scim_id"]) is not None

    def test_deleting_an_unknown_group_returns_False(self, scim_tables):
        assert store.delete_group("no-such-group") is False

    def test_delete_is_idempotent(self, scim_tables):
        group = store.create_group(display_name="data-team")
        assert store.delete_group(group["scim_id"]) is True
        assert store.delete_group(group["scim_id"]) is False


class TestDeleteUserCleansEveryGroup:
    def test_every_group_loses_the_member(self, scim_tables):
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        groups = [store.create_group(display_name=f"g{i}") for i in range(2)]
        for group in groups:
            store.add_group_member(group["scim_id"], user["scim_id"])

        assert store.delete_user(user["scim_id"]) is True

        assert store.get_user(user["scim_id"]) is None
        for group in groups:
            assert user["scim_id"] not in store.get_group(group["scim_id"])["member_ids"]

    def test_other_members_of_those_groups_survive(self, scim_tables):
        doomed = store.create_user(user_name="doomed@acme.example", email="doomed@acme.example")
        keeper = store.create_user(user_name="keeper@acme.example", email="keeper@acme.example")
        group = store.create_group(display_name="data-team")
        store.add_group_member(group["scim_id"], doomed["scim_id"])
        store.add_group_member(group["scim_id"], keeper["scim_id"])

        store.delete_user(doomed["scim_id"])

        assert store.get_group(group["scim_id"])["member_ids"] == [keeper["scim_id"]]

    def test_groups_are_cleaned_before_the_user_row_is_deleted(self, scim_tables):
        """The user row's absence is what denies, so it goes last."""
        group = store.create_group(display_name="data-team")
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        store.add_group_member(group["scim_id"], user["scim_id"])

        with patch.object(store, "_delete_user_row", side_effect=RuntimeError("boom")):
            with pytest.raises(RuntimeError):
                store.delete_user(user["scim_id"])

        assert store.get_group(group["scim_id"])["member_ids"] == []
        assert store.get_user(user["scim_id"]) is not None

    def test_deleting_an_unknown_user_returns_False(self, scim_tables):
        assert store.delete_user("no-such-user") is False

    def test_email_is_freed_for_reuse(self, scim_tables):
        user = store.create_user(user_name="a@acme.example", email="a@acme.example")
        store.delete_user(user["scim_id"])
        assert store.get_user_by_email("a@acme.example") is None
        recreated = store.create_user(user_name="a@acme.example", email="a@acme.example")
        assert recreated["scim_id"] != user["scim_id"]


class TestReplaceGroupMembers:
    @pytest.fixture
    def three_users(self, scim_tables):
        return [store.create_user(user_name=f"u{i}@acme.example", email=f"u{i}@acme.example") for i in range(3)]

    def test_added_users_gain_the_group_id(self, three_users):
        group = store.create_group(display_name="data-team")
        ids = [u["scim_id"] for u in three_users]
        replaced = store.replace_group_members(group["scim_id"], ids)
        assert sorted(replaced["member_ids"]) == sorted(ids)
        for user_id in ids:
            assert group["scim_id"] in store.get_user(user_id)["group_ids"]

    def test_dropped_users_lose_the_group_id(self, three_users):
        group = store.create_group(display_name="data-team")
        ids = [u["scim_id"] for u in three_users]
        store.replace_group_members(group["scim_id"], ids)

        store.replace_group_members(group["scim_id"], [ids[0]])

        assert store.get_group(group["scim_id"])["member_ids"] == [ids[0]]
        assert group["scim_id"] in store.get_user(ids[0])["group_ids"]
        for user_id in ids[1:]:
            assert group["scim_id"] not in store.get_user(user_id)["group_ids"]

    def test_unchanged_members_are_not_rewritten(self, three_users):
        """A large group replace must not rewrite every row. An unchanged
        member's ``updated_at`` is the observable proof no write touched it."""
        group = store.create_group(display_name="data-team")
        ids = [u["scim_id"] for u in three_users]
        store.replace_group_members(group["scim_id"], ids)
        untouched_before = store.get_user(ids[0])["updated_at"]

        # Drop one, keep two, add nobody.
        store.replace_group_members(group["scim_id"], [ids[0], ids[1]])

        assert store.get_user(ids[0])["updated_at"] == untouched_before

    def test_replace_with_an_empty_list_clears_the_group(self, three_users):
        group = store.create_group(display_name="data-team")
        ids = [u["scim_id"] for u in three_users]
        store.replace_group_members(group["scim_id"], ids)

        replaced = store.replace_group_members(group["scim_id"], [])

        assert replaced["member_ids"] == []
        for user_id in ids:
            assert store.get_user(user_id)["group_ids"] == []

    def test_replace_deduplicates(self, three_users):
        group = store.create_group(display_name="data-team")
        user_id = three_users[0]["scim_id"]
        replaced = store.replace_group_members(group["scim_id"], [user_id, user_id])
        assert replaced["member_ids"] == [user_id]
        assert store.get_user(user_id)["group_ids"] == [group["scim_id"]]

    def test_replace_is_idempotent(self, three_users):
        group = store.create_group(display_name="data-team")
        ids = [u["scim_id"] for u in three_users]
        store.replace_group_members(group["scim_id"], ids)
        again = store.replace_group_members(group["scim_id"], ids)
        assert sorted(again["member_ids"]) == sorted(ids)
        for user_id in ids:
            assert store.get_user(user_id)["group_ids"] == [group["scim_id"]]

    def test_other_group_memberships_are_untouched(self, three_users):
        target = store.create_group(display_name="target")
        other = store.create_group(display_name="other")
        user_id = three_users[0]["scim_id"]
        store.add_group_member(other["scim_id"], user_id)
        store.replace_group_members(target["scim_id"], [user_id])

        assert sorted(store.get_user(user_id)["group_ids"]) == sorted([target["scim_id"], other["scim_id"]])

        store.replace_group_members(target["scim_id"], [])
        assert store.get_user(user_id)["group_ids"] == [other["scim_id"]]

    def test_unknown_group_returns_None(self, three_users):
        assert store.replace_group_members("no-such-group", []) is None

    def test_unknown_member_ids_are_not_admitted(self, three_users):
        """Same rule as add_group_member's unknown-user guard: an id no user
        row backs must never enter the authoritative member_ids, or we
        manufacture the orphaned reference the delete ordering prevents."""
        group = store.create_group(display_name="data-team")
        real = three_users[0]["scim_id"]
        replaced = store.replace_group_members(group["scim_id"], [real, "no-such-user"])
        assert replaced["member_ids"] == [real]
        assert store.get_group(group["scim_id"])["member_ids"] == [real]

    def test_bumps_group_updated_at(self, three_users):
        group = store.create_group(display_name="data-team")
        replaced = store.replace_group_members(group["scim_id"], [three_users[0]["scim_id"]])
        assert replaced["updated_at"] >= group["updated_at"]


def _run_once_before(monkeypatch, name, interfering):
    """Run ``interfering`` once, between a change's read and its write through ``store.<name>``."""
    real = getattr(store, name)
    pending = [interfering]

    def write(*args, **kwargs):
        if pending:
            pending.pop()()
        return real(*args, **kwargs)

    monkeypatch.setattr(store, name, write)


class TestOverlappingMembershipChanges:
    @pytest.fixture
    def world(self, scim_tables):
        ann = store.create_user(user_name="ann@acme.example", email="ann@acme.example")["scim_id"]
        ben = store.create_user(user_name="ben@acme.example", email="ben@acme.example")["scim_id"]
        admins = store.create_group(display_name="admins")["scim_id"]
        readers = store.create_group(display_name="readers")["scim_id"]
        return ann, ben, admins, readers

    def test_an_add_does_not_restore_a_group_removed_meanwhile(self, world, monkeypatch):
        ann, _, admins, readers = world
        store.add_group_member(admins, ann)
        _run_once_before(monkeypatch, "set_user_group_ids", lambda: store.remove_group_member(admins, ann))

        store.add_group_member(readers, ann)

        assert store.get_user(ann)["group_ids"] == [readers]
        assert store.get_group(admins)["member_ids"] == []

    def test_two_additions_to_one_group_both_stay_listed(self, world, monkeypatch):
        ann, ben, admins, _ = world
        _run_once_before(monkeypatch, "_write_group_member_ids", lambda: store.add_group_member(admins, ben))

        store.add_group_member(admins, ann)

        assert sorted(store.get_group(admins)["member_ids"]) == sorted([ann, ben])

    def test_a_removal_between_the_two_writes_of_an_add_wins(self, world, monkeypatch):
        ann, _, admins, _ = world
        _run_once_before(monkeypatch, "set_user_group_ids", lambda: store.remove_group_member(admins, ann))

        store.add_group_member(admins, ann)

        assert store.get_group(admins)["member_ids"] == []
        assert store.get_user(ann)["group_ids"] == []

    def test_removal_cleans_a_user_row_the_group_does_not_list(self, world):
        ann, _, admins, _ = world
        store.set_user_group_ids(ann, [admins], expected=[])

        assert store.remove_group_member(admins, ann) is True
        assert store.get_user(ann)["group_ids"] == []

    def test_a_repeated_add_completes_the_user_row(self, world):
        ann, _, admins, _ = world
        with patch.object(store, "set_user_group_ids", side_effect=RuntimeError("boom")):
            with pytest.raises(RuntimeError):
                store.add_group_member(admins, ann)

        assert store.add_group_member(admins, ann) is True
        assert store.get_user(ann)["group_ids"] == [admins]

    def test_rows_without_the_list_attributes_still_work(self, world):
        ann, _, admins, _ = world
        boto3.resource("dynamodb", region_name="us-east-1").Table("CloudAccess-ScimUsers").update_item(
            Key={"scim_id": ann}, UpdateExpression="REMOVE group_ids"
        )
        boto3.resource("dynamodb", region_name="us-east-1").Table("CloudAccess-ScimGroups").update_item(
            Key={"scim_id": admins}, UpdateExpression="REMOVE member_ids"
        )

        assert store.add_group_member(admins, ann) is True
        assert store.get_user(ann)["group_ids"] == [admins]
        assert store.get_group(admins)["member_ids"] == [ann]

    def test_a_row_that_keeps_changing_is_reported(self, world):
        ann, _, admins, _ = world
        with patch.object(store, "_write_group_member_ids", return_value=False):
            with pytest.raises(store.ConcurrentUpdate):
                store.add_group_member(admins, ann)


class TestEarlierAddresses:
    def _make(self):
        return store.create_user(user_name="a0@acme.example", email="a0@acme.example")["scim_id"]

    def test_the_list_is_bounded_and_keeps_each_period_newest_first(self, scim_tables):
        scim_id = self._make()
        for index in range(1, store.MAX_PREVIOUS_EMAILS + 3):
            row = store.replace_user(scim_id, email=f"A{index}@acme.example")

        entries = row["previous_emails"]
        assert len(entries) == store.MAX_PREVIOUS_EMAILS
        assert entries[0]["address"] == f"a{store.MAX_PREVIOUS_EMAILS + 1}@acme.example"
        assert entries[0]["since"] <= entries[0]["until"] == row["email_since"]
        assert entries[0]["since"] == entries[1]["until"]
        assert store.get_user(scim_id)["previous_emails"] == entries

    def test_the_first_address_has_no_recorded_start(self, scim_tables):
        row = store.replace_user(self._make(), email="b@acme.example")

        (entry,) = row["previous_emails"]
        assert "since" not in entry and entry["until"] == row["email_since"]

    def test_a_change_made_meanwhile_is_not_lost(self, scim_tables, monkeypatch):
        scim_id = self._make()
        core = store._scim_store_core
        real = core.update_user_attributes
        pending = ["b@acme.example"]

        def write(*args, **kwargs):
            if pending:
                store.replace_user(scim_id, email=pending.pop())
            return real(*args, **kwargs)

        monkeypatch.setattr(core, "update_user_attributes", write)

        row = store.replace_user(scim_id, email="c@acme.example")

        assert [entry["address"] for entry in row["previous_emails"]] == ["b@acme.example", "a0@acme.example"]
