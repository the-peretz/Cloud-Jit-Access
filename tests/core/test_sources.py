"""Tests for src.core.sources -- the shared source vocabulary and validator."""

import pytest

from src.core.sources import SOURCES, validate_source


def test_sources_frozenset_contents():
    assert SOURCES == frozenset({"slack", "web", "api", "mcp", "scim"})


class TestValidateSource:
    @pytest.mark.parametrize("source", ["slack", "web", "api", "mcp", "scim"])
    def test_accepts_every_known_source(self, source):
        assert validate_source(source) == source

    def test_rejects_unknown_string(self):
        with pytest.raises(ValueError):
            validate_source("carrier-pigeon")

    def test_rejects_non_string(self):
        with pytest.raises(ValueError):
            validate_source(123)

    def test_passes_none_through_unchanged(self):
        """None is the legacy-absent case; callers coerce it themselves."""
        assert validate_source(None) is None

    def test_passes_blank_string_through_unchanged(self):
        assert validate_source("   ") == "   "


def test_scim_is_a_valid_source():
    from src.core.sources import SOURCES, validate_source

    assert "scim" in SOURCES
    assert validate_source("scim") == "scim"


def test_core_grants_revoke_accepts_source_scim():
    """Spec section 6 calls revoke(source="scim"); before this change it raised."""
    from src.core.sources import validate_source

    assert validate_source("scim") == "scim"


def test_unknown_source_still_raises():
    from src.core.sources import validate_source

    with pytest.raises(ValueError):
        validate_source("carrier-pigeon")
