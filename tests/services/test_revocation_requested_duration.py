"""validate_requested_duration -- the ONE rule every door reuses.

Placed in src/services/revocation.py beside validate_role_policy because that
is the seam where permission-to-role matching already happens: the Slack
modal, POST /v1/requests, the MCP tool and the web form all reach it, so a
rule enforced here cannot be bypassed by adding a fifth door later.
"""

from __future__ import annotations

import pytest

from src.services.revocation import (
    RoleCatalogValidationError,
    validate_requested_duration,
    validate_role_policy,
)


TIME_LIMITED_ROLE = {"name": "ReadOnly", "time_limited": True, "duration_hours": 8}
PERMANENT_ROLE = {"name": "Billing", "time_limited": False}


class TestAbsentRequest:
    def test_none_returns_none_for_a_time_limited_role(self):
        """The legacy path: no duration asked means the role default applies,
        and that must stay expressible as None rather than being silently
        materialized into the role's own number here. Task 3 depends on the
        distinction -- an explicit 8 and an absent value schedule the same
        revocation but render differently in the channel notice."""
        assert validate_requested_duration(TIME_LIMITED_ROLE, None) is None

    def test_none_returns_none_for_a_permanent_role(self):
        assert validate_requested_duration(PERMANENT_ROLE, None) is None


class TestPermanentRoles:
    def test_asking_for_a_duration_on_a_permanent_role_is_rejected(self):
        """A non-time-limited role has no expiry to shorten. Accepting the
        number and ignoring it would tell the requester they got 4 hours of a
        grant that in fact never expires."""
        with pytest.raises(RoleCatalogValidationError) as caught:
            validate_requested_duration(PERMANENT_ROLE, 4)

        assert caught.value.code == "duration_not_supported"


class TestBounds:
    def test_the_role_maximum_is_accepted(self):
        assert validate_requested_duration(TIME_LIMITED_ROLE, 8) == 8

    def test_one_hour_is_accepted(self):
        assert validate_requested_duration(TIME_LIMITED_ROLE, 1) == 1

    def test_over_the_role_maximum_is_rejected(self):
        with pytest.raises(RoleCatalogValidationError) as caught:
            validate_requested_duration(TIME_LIMITED_ROLE, 12)

        assert caught.value.code == "duration_above_maximum"

    def test_the_rejection_message_names_the_maximum(self):
        """Every door renders this message (in-modal error, 400 body,
        ToolError). A message that does not name the number leaves the
        requester guessing at what to retype."""
        with pytest.raises(RoleCatalogValidationError) as caught:
            validate_requested_duration(TIME_LIMITED_ROLE, 12)

        assert "8" in str(caught.value)

    def test_zero_is_rejected(self):
        with pytest.raises(RoleCatalogValidationError) as caught:
            validate_requested_duration(TIME_LIMITED_ROLE, 0)

        assert caught.value.code == "invalid_duration"

    def test_a_negative_duration_is_rejected(self):
        with pytest.raises(RoleCatalogValidationError) as caught:
            validate_requested_duration(TIME_LIMITED_ROLE, -4)

        assert caught.value.code == "invalid_duration"


class TestTypes:
    def test_a_decimal_from_dynamodb_is_accepted_and_returned_as_int(self):
        from decimal import Decimal

        result = validate_requested_duration(TIME_LIMITED_ROLE, Decimal("4"))

        assert result == 4
        assert isinstance(result, int)

    def test_a_fractional_duration_is_rejected(self):
        from decimal import Decimal

        with pytest.raises(RoleCatalogValidationError) as caught:
            validate_requested_duration(TIME_LIMITED_ROLE, Decimal("2.5"))

        assert caught.value.code == "invalid_duration"

    def test_a_boolean_is_rejected(self):
        """bool is a subclass of int in Python, so `isinstance(True, int)` is
        True and an unguarded check would read True as a one-hour request.
        _positive_integer in this same module rejects bool first for exactly
        this reason; this reuses it rather than repeating the guard."""
        with pytest.raises(RoleCatalogValidationError) as caught:
            validate_requested_duration(TIME_LIMITED_ROLE, True)

        assert caught.value.code == "invalid_duration"

    def test_a_string_is_rejected(self):
        with pytest.raises(RoleCatalogValidationError) as caught:
            validate_requested_duration(TIME_LIMITED_ROLE, "4")

        assert caught.value.code == "invalid_duration"


class TestReusesTheRealCatalog:
    def test_the_role_entry_from_validate_role_policy_is_the_expected_input(self):
        """Callers pass validate_role_policy's OUTPUT, never a hand-built
        dict. This pins the two functions' shapes together so a future change
        to the catalog format breaks here rather than in production."""
        account = {
            "account_id": "123456789012",
            "cloud_provider": "aws",
            "available_roles": [
                {"name": "ReadOnly", "time_limited": True, "duration_hours": 8},
            ],
        }

        role_entry = validate_role_policy(account, "aws", "ReadOnly")

        assert validate_requested_duration(role_entry, 4) == 4
