"""core.policies.user_group_ids -- the public face of _user_group_ids.

A wrapper rather than a rename: every shipped caller of the private name (and
every test that patches it) keeps working untouched, and core.workflows gets a
supported entry point instead of reaching into another module's privates.
"""

from __future__ import annotations

from unittest.mock import patch

from src.core.policies import user_group_ids


class TestSemanticsMatchThePrivateFunction:
    def test_an_active_user_returns_their_group_ids(self):
        with patch(
            "src.core.policies.get_scim_user_by_email",
            return_value={"active": True, "group_ids": ["g-1", "g-2"]},
        ):
            assert user_group_ids("dana@acme.example") == {"g-1", "g-2"}

    def test_an_active_user_in_no_groups_returns_an_empty_set(self):
        """Distinct from None. An empty set means "provisioned, active, in no
        groups" -- a group condition simply does not match. None means the
        requester could not be resolved at all."""
        with patch(
            "src.core.policies.get_scim_user_by_email",
            return_value={"active": True, "group_ids": []},
        ):
            assert user_group_ids("dana@acme.example") == set()

    def test_an_unknown_user_returns_none(self):
        with patch("src.core.policies.get_scim_user_by_email", return_value=None):
            assert user_group_ids("ghost@acme.example") is None

    def test_an_inactive_user_returns_none(self):
        with patch(
            "src.core.policies.get_scim_user_by_email",
            return_value={"active": False, "group_ids": ["g-1"]},
        ):
            assert user_group_ids("departed@acme.example") is None

    def test_a_read_failure_returns_none(self):
        """Fail-closed. A directory blip must not be readable as "this person
        is in no groups", which would let a group condition be evaluated
        against a lie."""
        with patch(
            "src.core.policies.get_scim_user_by_email",
            side_effect=RuntimeError("dynamo unavailable"),
        ):
            assert user_group_ids("dana@acme.example") is None

    def test_the_email_is_normalized(self):
        """The email-index hash key is the lowercased address, and the
        wrapper must inherit that normalization rather than reimplementing it
        -- a mixed-case Slack profile email would otherwise miss the index and
        resolve to None, silently failing every group condition."""
        with patch(
            "src.core.policies.get_scim_user_by_email",
            return_value={"active": True, "group_ids": ["g-1"]},
        ) as lookup:
            user_group_ids("Dana@Acme.Example")

        assert lookup.call_args.args[0] == "dana@acme.example"


class TestItIsTheSameFunction:
    def test_the_wrapper_delegates_rather_than_duplicating(self):
        """If these two ever diverge, the platform has two answers to "who is
        this person" -- one used by eligibility and one by workflows."""
        with patch("src.core.policies._user_group_ids", return_value={"g-9"}) as private:
            assert user_group_ids("dana@acme.example") == {"g-9"}

        private.assert_called_once_with("dana@acme.example")
