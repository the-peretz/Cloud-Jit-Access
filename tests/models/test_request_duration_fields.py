"""The three duration/approval fields on AccessRequest.

The load-bearing property is the LEGACY-ABSENT one: a request created without
a requested duration must serialize to a dict indistinguishable from one the
pre-branch code wrote. ``to_item`` already drops None, so this is free -- but
"free" is exactly the kind of property that silently stops being true when
someone gives a field a non-None default, so it is pinned rather than assumed.
"""

from __future__ import annotations

from src.models.request import AccessRequest


def _base_kwargs() -> dict:
    return {
        "user_email": "dana@acme.example",
        "slack_user_id": "U01ABCDEFGH",
        "account_id": "123456789012",
        "cloud_provider": "aws",
        "permission": "ReadOnly",
        "justification": "investigating alert 4821",
    }


class TestDurationFieldsExist:
    def test_create_defaults_all_three_to_none(self):
        request = AccessRequest.create(**_base_kwargs())

        assert request.requested_duration_hours is None
        assert request.approved_duration_hours is None
        assert request.approval_mode is None

    def test_create_accepts_a_requested_duration(self):
        request = AccessRequest.create(**_base_kwargs(), requested_duration_hours=12)

        assert request.requested_duration_hours == 12

    def test_to_item_omits_all_three_when_absent(self):
        """The byte-identical guarantee. A record with no duration asked must
        produce the SAME item the pre-branch code produced -- not one carrying
        three explicit nulls, which would be a schema change disguised as a
        default."""
        item = AccessRequest.create(**_base_kwargs()).to_item()

        assert "requested_duration_hours" not in item
        assert "approved_duration_hours" not in item
        assert "approval_mode" not in item

    def test_to_item_includes_them_when_set(self):
        request = AccessRequest.create(**_base_kwargs(), requested_duration_hours=12)
        request.approved_duration_hours = 4
        request.approval_mode = "workflow:wf_abc123"

        item = request.to_item()

        assert item["requested_duration_hours"] == 12
        assert item["approved_duration_hours"] == 4
        assert item["approval_mode"] == "workflow:wf_abc123"


class TestFromItemRoundTrip:
    def test_a_legacy_item_hydrates_with_all_three_none(self):
        """A row written before these fields existed has no such attributes.
        from_item must produce None, never raise a KeyError -- every row in
        the live table today is this shape."""
        legacy = AccessRequest.create(**_base_kwargs()).to_item()

        hydrated = AccessRequest.from_item(legacy)

        assert hydrated.requested_duration_hours is None
        assert hydrated.approved_duration_hours is None
        assert hydrated.approval_mode is None

    def test_a_full_item_round_trips(self):
        request = AccessRequest.create(**_base_kwargs(), requested_duration_hours=24)
        request.approved_duration_hours = 8
        request.approval_mode = "policy"

        hydrated = AccessRequest.from_item(request.to_item())

        assert hydrated.requested_duration_hours == 24
        assert hydrated.approved_duration_hours == 8
        assert hydrated.approval_mode == "policy"

    def test_decimal_durations_from_dynamodb_hydrate_as_ints(self):
        """boto3's resource API deserializes EVERY numeric attribute as
        decimal.Decimal, never int -- the same reason
        revocation._positive_integer and api/routers/accounts._as_int both
        branch on it. A Decimal reaching min() arithmetic in Task 7 would
        produce a Decimal duration, and a Decimal reaching a Pydantic int
        field or a Slack block string would render as "4" or "Decimal('4')"
        depending on the path. Coerce at the hydration boundary, once."""
        from decimal import Decimal

        item = AccessRequest.create(**_base_kwargs()).to_item()
        item["requested_duration_hours"] = Decimal("12")
        item["approved_duration_hours"] = Decimal("4")

        hydrated = AccessRequest.from_item(item)

        assert hydrated.requested_duration_hours == 12
        assert isinstance(hydrated.requested_duration_hours, int)
        assert hydrated.approved_duration_hours == 4
        assert isinstance(hydrated.approved_duration_hours, int)
