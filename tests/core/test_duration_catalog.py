"""The provider duration catalog: one protected row per provider, resolved
in core so Azure/GCP reuse it unchanged.

Every refusal is asserted by its STABLE reason with ``match=``, never by type
alone -- a type-only ``pytest.raises`` cannot tell which layer refused
(open-problems doc §5).
"""

from __future__ import annotations

import dataclasses
from decimal import Decimal

import pytest

from src.core import duration_catalog as dc


@dataclasses.dataclass(frozen=True)
class _Doc:
    value: object
    version: int = 3


def _github_value(**overrides):
    base = {
        "read": {"maximum_hours": 12, "default_hours": 8},
        "triage": {"maximum_hours": 12, "default_hours": 8},
        "write": {"maximum_hours": 12, "default_hours": 4},
        "maintain": {"maximum_hours": 8, "default_hours": 2},
        "admin": {"maximum_hours": 4, "default_hours": 1},
    }
    base.update(overrides)
    return base


class TestProviderRegistry:
    def test_github_roles_are_the_five_repository_roles_in_order(self):
        assert dc.PROVIDER_ROLES["github"] == ("read", "triage", "write", "maintain", "admin")

    def test_team_durations_are_a_separate_document(self):
        value = {"member": {"maximum_hours": 168, "default_hours": 9}}
        assert dc.validate_document("github-team", value) == value
        assert "member" not in dc.PROVIDER_ROLES["github"]

    def test_an_unknown_provider_is_refused_at_validation(self):
        with pytest.raises(dc.DurationCatalogInvalid, match="unknown_provider") as raised:
            dc.validate_document("bitbucket", _github_value())
        assert raised.value.reason == "unknown_provider"


class TestValidateDocument:
    def test_a_complete_document_round_trips_with_int_values(self):
        validated = dc.validate_document("github", _github_value())
        assert validated == _github_value()
        assert all(isinstance(v, int) for entry in validated.values() for v in entry.values())

    def test_decimals_from_dynamodb_are_coerced_to_int(self):
        raw = {role: {k: Decimal(v) for k, v in entry.items()} for role, entry in _github_value().items()}
        validated = dc.validate_document("github", raw)
        assert validated["admin"] == {"maximum_hours": 4, "default_hours": 1}
        assert type(validated["admin"]["maximum_hours"]) is int

    def test_a_non_object_is_refused(self):
        with pytest.raises(dc.DurationCatalogInvalid, match="not_an_object"):
            dc.validate_document("github", ["read"])

    def test_a_missing_role_is_refused_not_defaulted(self):
        value = _github_value()
        del value["maintain"]
        with pytest.raises(dc.DurationCatalogInvalid, match="missing_role.*maintain"):
            dc.validate_document("github", value)

    def test_an_unknown_role_is_refused(self):
        with pytest.raises(dc.DurationCatalogInvalid, match="unknown_role.*owner"):
            dc.validate_document("github", _github_value(owner={"maximum_hours": 1, "default_hours": 1}))

    def test_role_names_are_case_sensitive(self):
        value = _github_value()
        value["Read"] = value.pop("read")
        with pytest.raises(dc.DurationCatalogInvalid, match="unknown_role.*Read"):
            dc.validate_document("github", value)

    def test_an_unexpected_field_is_refused(self):
        with pytest.raises(dc.DurationCatalogInvalid, match="unexpected_field.*ceiling_override"):
            dc.validate_document(
                "github", _github_value(read={"maximum_hours": 12, "default_hours": 8, "ceiling_override": 720})
            )

    def test_a_missing_field_is_refused(self):
        with pytest.raises(dc.DurationCatalogInvalid, match="bad_hours.*default_hours"):
            dc.validate_document("github", _github_value(read={"maximum_hours": 12}))

    @pytest.mark.parametrize("bad", [0, -1, True, "12", 12.0, Decimal("12.5"), None])
    def test_a_non_positive_or_non_integer_ceiling_is_refused(self, bad):
        with pytest.raises(dc.DurationCatalogInvalid, match="bad_hours"):
            dc.validate_document("github", _github_value(read={"maximum_hours": bad, "default_hours": 1}))

    @pytest.mark.parametrize("bad", [0, -1, True, "8", 8.0, None])
    def test_a_non_positive_or_non_integer_default_is_refused(self, bad):
        with pytest.raises(dc.DurationCatalogInvalid, match="bad_hours"):
            dc.validate_document("github", _github_value(read={"maximum_hours": 12, "default_hours": bad}))

    def test_a_default_above_the_ceiling_is_refused(self):
        with pytest.raises(dc.DurationCatalogInvalid, match="default_above_ceiling"):
            dc.validate_document("github", _github_value(read={"maximum_hours": 4, "default_hours": 5}))

    def test_a_default_equal_to_the_ceiling_is_accepted(self):
        validated = dc.validate_document("github", _github_value(read={"maximum_hours": 4, "default_hours": 4}))
        assert validated["read"] == {"maximum_hours": 4, "default_hours": 4}

    def test_an_entry_that_is_not_an_object_is_refused(self):
        with pytest.raises(dc.DurationCatalogInvalid, match="not_an_object.*read"):
            dc.validate_document("github", _github_value(read=12))


class TestTeamDocument:
    @pytest.mark.parametrize(
        ("value", "reason"),
        [
            ({}, "missing_role"),
            (["member"], "not_an_object"),
            ({"member": 168}, "not_an_object"),
            ({"member": {"maximum_hours": 168}}, "bad_hours"),
            ({"member": {"maximum_hours": "168", "default_hours": 9}}, "bad_hours"),
            ({"member": {"maximum_hours": 8, "default_hours": 9}}, "default_above_ceiling"),
            (
                {
                    "member": {"maximum_hours": 168, "default_hours": 9},
                    "maintainer": {"maximum_hours": 1, "default_hours": 1},
                },
                "unknown_role",
            ),
        ],
        ids=["empty", "list", "entry_not_object", "no_default", "string_hours", "default_above", "extra_role"],
    )
    def test_a_bad_team_document_blocks_with_its_reason(self, value, reason):
        with pytest.raises(dc.DurationCatalogInvalid) as raised:
            dc.validate_document("github-team", value)
        assert raised.value.reason == reason
        with pytest.raises(dc.DurationCatalogBlocked, match="duration_catalog_invalid"):
            dc.resolve("github-team", "member", _Doc(value))

    def test_member_is_refused_in_the_repository_document(self):
        with pytest.raises(dc.DurationCatalogInvalid, match="unknown_role.*member"):
            dc.validate_document("github", _github_value(member={"maximum_hours": 168, "default_hours": 9}))


class TestResolve:
    def test_returns_the_seeded_ceiling_default_provider_and_version(self):
        policy = dc.resolve("github", "admin", _Doc(_github_value(), version=7))
        assert policy == dc.DurationPolicy(maximum_hours=4, default_hours=1, provider="github", catalog_version=7)

    def test_an_absent_document_blocks_with_unconfigured(self):
        with pytest.raises(dc.DurationCatalogBlocked, match="duration_catalog_unconfigured") as raised:
            dc.resolve("github", "read", None)
        assert raised.value.reason == "duration_catalog_unconfigured"

    def test_an_unknown_role_blocks(self):
        with pytest.raises(dc.DurationCatalogBlocked, match="unknown_role") as raised:
            dc.resolve("github", "owner", _Doc(_github_value()))
        assert raised.value.reason == "unknown_role"

    def test_an_unknown_provider_blocks_before_reading_the_document(self):
        with pytest.raises(dc.DurationCatalogBlocked, match="unknown_role"):
            # ``owner`` is unknown to every provider; an unknown provider has NO
            # roles, so the same refusal fires and no attribute of ``document``
            # is touched -- ``object()`` has neither ``.value`` nor ``.version``.
            dc.resolve("bitbucket", "owner", object())

    def test_a_stored_document_that_fails_validation_blocks_with_invalid(self):
        broken = _github_value(read={"maximum_hours": 4, "default_hours": 5})
        with pytest.raises(dc.DurationCatalogBlocked, match="duration_catalog_invalid") as raised:
            dc.resolve("github", "read", _Doc(broken))
        assert raised.value.reason == "duration_catalog_invalid"
        assert "default_above_ceiling" in raised.value.message

    def test_a_decimal_document_resolves_to_ints(self):
        raw = {role: {k: Decimal(v) for k, v in entry.items()} for role, entry in _github_value().items()}
        policy = dc.resolve("github", "write", _Doc(raw, version=Decimal(2)))
        assert policy.maximum_hours == 12 and type(policy.maximum_hours) is int
        assert policy.default_hours == 4 and type(policy.default_hours) is int
        assert policy.catalog_version == 2 and type(policy.catalog_version) is int

    def test_a_document_valid_for_one_provider_is_refused_for_another(self, monkeypatch):
        """Proves the REGISTRY is consulted, not a constant: register a
        provider whose vocabulary differs and the same document fails."""
        monkeypatch.setitem(dc.PROVIDER_ROLES, "example", ("viewer", "editor"))
        with pytest.raises(dc.DurationCatalogInvalid, match="unknown_role"):
            dc.validate_document("example", _github_value())
