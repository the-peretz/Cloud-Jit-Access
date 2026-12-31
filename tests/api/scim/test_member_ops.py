"""The tolerant member-ops parser.

JumpCloud's exact PATCH body for group membership is NOT publicly documented
(see the plan's Verified SCIM research section) -- so this parser accepts every
shape observed across the SCIM ecosystem, with one test class per shape. This is
deliberate: a parser that recognized only one shape would silently no-op on the
others, and the shape that matters most is REMOVAL, whose silent failure leaves
a departed user's access in place. Fail loudly or handle it; never ignore.
"""

import pytest

from src.api.scim.errors import ScimError
from src.api.scim.patchops import parse_member_operations

U1 = "11111111-1111-4111-8111-111111111111"
U2 = "22222222-2222-4222-8222-222222222222"


class TestShape1AddWithValueArray:
    def test_single_member_add(self):
        ops = parse_member_operations([{"op": "add", "path": "members", "value": [{"value": U1}]}])
        assert ops.added == (U1,)
        assert ops.removed == ()
        assert ops.replaced is None

    def test_multiple_members_in_one_add(self):
        ops = parse_member_operations([{"op": "add", "path": "members", "value": [{"value": U1}, {"value": U2}]}])
        assert ops.added == (U1, U2)

    def test_add_with_a_bare_value_object_not_a_list(self):
        """Some clients send a single object instead of a one-element list."""
        ops = parse_member_operations([{"op": "add", "path": "members", "value": {"value": U1}}])
        assert ops.added == (U1,)

    def test_add_with_a_pathless_operation_targeting_members(self):
        """RFC: path is OPTIONAL for add; the value then names the attribute."""
        ops = parse_member_operations([{"op": "add", "value": {"members": [{"value": U1}]}}])
        assert ops.added == (U1,)

    def test_add_with_bare_string_ids(self):
        ops = parse_member_operations([{"op": "add", "path": "members", "value": [U1, U2]}])
        assert ops.added == (U1, U2)


class TestShape2RemoveWithFilteredPath:
    def test_filtered_path_remove(self):
        ops = parse_member_operations([{"op": "remove", "path": f'members[value eq "{U1}"]'}])
        assert ops.removed == (U1,)
        assert ops.added == ()

    def test_filtered_path_with_single_quotes(self):
        ops = parse_member_operations([{"op": "remove", "path": f"members[value eq '{U1}']"}])
        assert ops.removed == (U1,)

    def test_filtered_path_is_whitespace_tolerant(self):
        ops = parse_member_operations([{"op": "remove", "path": f'members[ value   eq  "{U1}" ]'}])
        assert ops.removed == (U1,)

    def test_filtered_path_with_a_trailing_value_subattribute(self):
        """members[value eq "id"].value -- seen from some clients."""
        ops = parse_member_operations([{"op": "remove", "path": f'members[value eq "{U1}"].value'}])
        assert ops.removed == (U1,)


class TestShape3RemoveWithPlainPathAndValue:
    def test_entra_legacy_remove(self):
        ops = parse_member_operations([{"op": "remove", "path": "members", "value": [{"value": U1}]}])
        assert ops.removed == (U1,)

    def test_multiple_removals_in_one_operation(self):
        ops = parse_member_operations([{"op": "remove", "path": "members", "value": [{"value": U1}, {"value": U2}]}])
        assert ops.removed == (U1, U2)

    def test_bare_path_members_with_NO_value_is_a_full_clear(self):
        """RFC 7644 3.5.2: no filter and no value removes the attribute and ALL
        values. Modeled as replace-with-empty, NOT as a silent no-op -- treating
        it as a no-op would leave every member of a cleared group still eligible.
        """
        ops = parse_member_operations([{"op": "remove", "path": "members"}])
        assert ops.replaced == ()
        assert ops.removed == ()


class TestShape4ReplaceWholeArray:
    def test_replace_sets_the_exact_membership(self):
        ops = parse_member_operations([{"op": "replace", "path": "members", "value": [{"value": U1}, {"value": U2}]}])
        assert ops.replaced == (U1, U2)
        assert ops.added == ()
        assert ops.removed == ()

    def test_replace_with_an_empty_array_clears_membership(self):
        ops = parse_member_operations([{"op": "replace", "path": "members", "value": []}])
        assert ops.replaced == ()

    def test_pathless_replace_with_a_members_object(self):
        ops = parse_member_operations([{"op": "replace", "value": {"members": [{"value": U1}]}}])
        assert ops.replaced == (U1,)


class TestOpCaseFolding:
    """Entra emits 'Add'/'Remove'/'Replace'; JumpCloud's case is UNVERIFIED, and
    RFC 7644 does NOT actually mandate case-insensitivity -- so this is a
    deliberate tolerance, not a spec obligation."""

    @pytest.mark.parametrize("op", ["add", "Add", "ADD", "aDd"])
    def test_add_in_any_case(self, op):
        ops = parse_member_operations([{"op": op, "path": "members", "value": [{"value": U1}]}])
        assert ops.added == (U1,)

    @pytest.mark.parametrize("op", ["remove", "Remove", "REMOVE"])
    def test_remove_in_any_case(self, op):
        ops = parse_member_operations([{"op": op, "path": f'members[value eq "{U1}"]'}])
        assert ops.removed == (U1,)

    @pytest.mark.parametrize("path", ["members", "Members", "MEMBERS"])
    def test_path_attribute_name_in_any_case(self, path):
        ops = parse_member_operations([{"op": "add", "path": path, "value": [{"value": U1}]}])
        assert ops.added == (U1,)


class TestMixedAndOrderedOperations:
    def test_add_and_remove_in_one_request(self):
        ops = parse_member_operations(
            [
                {"op": "add", "path": "members", "value": [{"value": U1}]},
                {"op": "remove", "path": f'members[value eq "{U2}"]'},
            ]
        )
        assert ops.added == (U1,)
        assert ops.removed == (U2,)

    def test_a_replace_after_adds_wins_and_discards_them(self):
        """A replace states absolute membership, so anything before it is moot.
        Silently keeping the earlier adds would produce a membership the client
        never asked for."""
        ops = parse_member_operations(
            [
                {"op": "add", "path": "members", "value": [{"value": U1}]},
                {"op": "replace", "path": "members", "value": [{"value": U2}]},
            ]
        )
        assert ops.replaced == (U2,)
        assert ops.added == ()

    def test_adds_after_a_replace_are_kept(self):
        ops = parse_member_operations(
            [
                {"op": "replace", "path": "members", "value": [{"value": U1}]},
                {"op": "add", "path": "members", "value": [{"value": U2}]},
            ]
        )
        assert ops.replaced == (U1,)
        assert ops.added == (U2,)

    def test_duplicate_ids_are_deduped_preserving_order(self):
        ops = parse_member_operations(
            [
                {"op": "add", "path": "members", "value": [{"value": U1}, {"value": U1}]},
            ]
        )
        assert ops.added == (U1,)

    def test_an_id_both_added_and_removed_keeps_the_last_word(self):
        ops = parse_member_operations(
            [
                {"op": "add", "path": "members", "value": [{"value": U1}]},
                {"op": "remove", "path": f'members[value eq "{U1}"]'},
            ]
        )
        assert ops.added == ()
        assert ops.removed == (U1,)


class TestNonMemberOperationsAreIgnored:
    def test_a_displayName_replace_yields_no_member_ops(self):
        ops = parse_member_operations([{"op": "replace", "path": "displayName", "value": "Data Team"}])
        assert ops == parse_member_operations([])

    def test_an_unmodeled_attribute_is_ignored_not_an_error(self):
        ops = parse_member_operations([{"op": "replace", "path": "externalId", "value": "x"}])
        assert ops.added == () and ops.removed == () and ops.replaced is None


class TestVerifiedJumpCloudWireCapture20260812:
    """VERIFIED: JumpCloud wire capture 2026-08-12.

    Real ``Operations`` bodies captured via CloudWatch (``/aws/lambda/cloud-
    access-bot-api``, 2026-08-12 18:09-18:11 UTC) through the wire-shape
    logging landed in ``e26c380``. Each fixture below is the FULL PatchOp
    body exactly as JumpCloud sent it, byte-for-byte -- these are not
    reconstructions. ``parse_member_operations`` takes the ``Operations``
    list rather than the envelope (see the module docstring), so each test
    feeds ``BODY["Operations"]`` to the parser -- the ``schemas`` envelope
    itself is kept in the fixture purely for provenance/readability.

    All three shapes fall within the four the parser already accepted
    (shape 2 for single/batched removes, shape 1 for adds); JumpCloud's `op`
    casing is lowercase only in every capture. No parser change was needed.
    """

    # 1. Group member REMOVE (single member).
    JUMPCLOUD_REMOVE_SINGLE = {
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [
            {
                "op": "remove",
                "path": 'members[value eq "54a3db70-cf5f-4508-bafa-4cece5390632"]',
            }
        ],
    }

    # 2. Group member REMOVE, batched -- one Operation per member, one PatchOp.
    JUMPCLOUD_REMOVE_BATCHED = {
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [
            {
                "op": "remove",
                "path": 'members[value eq "8a281487-ed63-4dfc-86cd-844daf595325"]',
            },
            {
                "op": "remove",
                "path": 'members[value eq "54a3db70-cf5f-4508-bafa-4cece5390632"]',
            },
            {
                "op": "remove",
                "path": 'members[value eq "caea078a-cdea-4fc9-922a-bb5d22399ba2"]',
            },
        ],
    }

    # 3. Group member ADD -- plain path + value array of {value} objects.
    JUMPCLOUD_ADD = {
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
        "Operations": [
            {
                "op": "add",
                "path": "members",
                "value": [{"value": "54a3db70-cf5f-4508-bafa-4cece5390632"}],
            }
        ],
    }

    def test_single_member_remove_is_parsed_as_shape_2(self):
        ops = parse_member_operations(self.JUMPCLOUD_REMOVE_SINGLE["Operations"])
        assert ops.removed == ("54a3db70-cf5f-4508-bafa-4cece5390632",)
        assert ops.added == ()
        assert ops.replaced is None

    def test_batched_three_member_remove_is_parsed_in_wire_order(self):
        """One PatchOp, three Operations, each removing one member -- exactly
        the shape JumpCloud sent for a multi-member removal. Order matters:
        this pins that batching multiple same-op Operations inside a single
        PatchOp is actually exercised, which nothing before this capture did."""
        ops = parse_member_operations(self.JUMPCLOUD_REMOVE_BATCHED["Operations"])
        assert ops.removed == (
            "8a281487-ed63-4dfc-86cd-844daf595325",
            "54a3db70-cf5f-4508-bafa-4cece5390632",
            "caea078a-cdea-4fc9-922a-bb5d22399ba2",
        )
        assert ops.added == ()
        assert ops.replaced is None

    def test_member_add_is_parsed_as_shape_1(self):
        ops = parse_member_operations(self.JUMPCLOUD_ADD["Operations"])
        assert ops.added == ("54a3db70-cf5f-4508-bafa-4cece5390632",)
        assert ops.removed == ()
        assert ops.replaced is None


class TestMalformedIsLoud:
    def test_operations_must_be_a_list(self):
        with pytest.raises(ScimError) as excinfo:
            parse_member_operations({"op": "add"})
        assert excinfo.value.status == 400
        assert excinfo.value.scim_type == "invalidSyntax"

    def test_an_operation_must_be_an_object(self):
        with pytest.raises(ScimError) as excinfo:
            parse_member_operations(["add members"])
        assert excinfo.value.scim_type == "invalidSyntax"

    def test_a_missing_op_is_invalidSyntax(self):
        with pytest.raises(ScimError) as excinfo:
            parse_member_operations([{"path": "members", "value": [{"value": U1}]}])
        assert excinfo.value.scim_type == "invalidSyntax"

    def test_an_unknown_op_is_invalidSyntax(self):
        with pytest.raises(ScimError) as excinfo:
            parse_member_operations([{"op": "merge", "path": "members", "value": []}])
        assert excinfo.value.scim_type == "invalidSyntax"

    def test_a_pathless_remove_is_noTarget(self):
        """RFC 7644 3.5.2: path is REQUIRED for remove."""
        with pytest.raises(ScimError) as excinfo:
            parse_member_operations([{"op": "remove"}])
        assert excinfo.value.scim_type == "noTarget"

    def test_an_unparseable_member_filter_is_invalidPath(self):
        with pytest.raises(ScimError) as excinfo:
            parse_member_operations([{"op": "remove", "path": 'members[display sw "a"]'}])
        assert excinfo.value.scim_type == "invalidPath"

    def test_an_add_to_members_with_no_value_is_invalidValue(self):
        """RFC: value is required for add. Silently ignoring it would drop a
        membership grant on the floor."""
        with pytest.raises(ScimError) as excinfo:
            parse_member_operations([{"op": "add", "path": "members"}])
        assert excinfo.value.scim_type == "invalidValue"

    def test_a_member_entry_without_an_id_is_invalidValue(self):
        with pytest.raises(ScimError) as excinfo:
            parse_member_operations([{"op": "add", "path": "members", "value": [{"display": "Dana"}]}])
        assert excinfo.value.scim_type == "invalidValue"

    def test_a_blank_member_id_is_invalidValue(self):
        with pytest.raises(ScimError) as excinfo:
            parse_member_operations([{"op": "add", "path": "members", "value": [{"value": "   "}]}])
        assert excinfo.value.scim_type == "invalidValue"

    def test_a_non_string_member_id_is_invalidValue(self):
        """JumpCloud requires string ids; accepting an int here would let a
        numeric id round-trip and then never match a stored scim_id."""
        with pytest.raises(ScimError) as excinfo:
            parse_member_operations([{"op": "add", "path": "members", "value": [{"value": 12345}]}])
        assert excinfo.value.scim_type == "invalidValue"


@pytest.mark.parametrize(
    "path",
    [
        'members[value eq "a" or value eq "b"]',
        "members[value eq 'a' or value eq 'b']",
        'urn:ietf:params:scim:schemas:core:2.0:Group:members[value eq "a" and value eq "b"]',
    ],
)
def test_a_compound_member_filter_is_refused(path):
    with pytest.raises(ScimError) as error:
        parse_member_operations([{"op": "remove", "path": path}])
    assert error.value.scim_type == "invalidPath"


@pytest.mark.parametrize(
    "prefix",
    ["urn:ietf:params:scim:schemas:core:2.0:Group:", "URN:IETF:PARAMS:SCIM:SCHEMAS:CORE:2.0:GROUP:"],
)
def test_the_group_schema_prefix_is_understood(prefix):
    path = prefix + "members"
    assert parse_member_operations([{"op": "remove", "path": path}]).replaced == ()
    assert parse_member_operations([{"op": "replace", "path": path, "value": []}]).replaced == ()
    assert parse_member_operations([{"op": "remove", "path": path, "value": [{"value": "a"}]}]).removed == ("a",)
    assert parse_member_operations([{"op": "remove", "path": path + '[value eq "a"]'}]).removed == ("a",)
    assert parse_member_operations([{"op": "add", "value": {path: [{"value": "a"}]}}]).added == ("a",)
