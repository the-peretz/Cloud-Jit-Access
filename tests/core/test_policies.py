"""Eligibility resolution and the single decision function (Phase 6 Task 8).

Task 7 deleted the old per-row resolution engine (``resolve_policy``,
``PolicyIndex``, ``put_policy``, ``account_blocked``, and their siblings).
This file is scoped down to what survives: the pure requester-identity
helpers (``_user_group_ids``/``user_group_ids``), the eligibility boundary
(``is_eligible``/``check_eligibility``) proven through the real ordered-
ruleset seam, and its no-audit-side-effect guarantee. Everything else that
used to live here -- per-row resolution order, the posture toggle, "Everyone"
policy matching, stale-group reporting, the account-block predicate, and the
``PolicyIndex`` bulk-read parity characterization -- pinned semantics that no
longer exist; their equivalent NEW-seam coverage lives in
``tests/core/test_ruleset_evaluation.py`` and
``tests/core/test_eligibility_entry_paths.py``. Deleted with intent, not
commented out.
"""

from unittest.mock import patch

import pytest

from src.core import policies
from src.core.errors import PolicyViolation

GROUP_DATA = "11111111-1111-4111-8111-111111111111"
GROUP_SRE = "22222222-2222-4222-8222-222222222222"


def _user(state, email, group_ids=(), active=True):
    state["users"][email.lower()] = {
        "scim_id": f"u-{email}",
        "email": email.lower(),
        "active": active,
        "group_ids": list(group_ids),
    }


@pytest.fixture
def scim_users(monkeypatch):
    """In-memory double for ``policies.get_scim_user_by_email`` only -- the
    single seam ``_user_group_ids``/``_user_group_ids_strict`` read. NOTE the
    lookup does NOT lowercase on its own side; any case/whitespace tolerance
    must come from production code inside ``src/core/policies.py`` (mirrors
    reality: ``src/core/scim_store.get_user_record_by_email`` passes the
    string straight to the ``email-index`` GSI Query, an exact-match hash
    key).
    """
    state = {"users": {}}
    monkeypatch.setattr(policies, "get_scim_user_by_email", lambda email: state["users"].get(email))
    return state


def _denying_ruleset(provider, permission, allowed_group):
    """A minimal ordered-ruleset document: ``allowed_group`` may request
    ``permission`` on ``provider``; everyone else is denied."""
    return {
        "policy_id": "ruleset",
        "version": 1,
        "default_action": "allow",
        "rules": [
            {
                "rule_id": "r_allow",
                "providers": [provider],
                "accounts": ["*"],
                "permissions": [permission],
                "principal": {"groups": [allowed_group], "users": []},
                "action": "allow",
                "enabled": True,
            },
            {
                "rule_id": "r_deny_rest",
                "providers": [provider],
                "accounts": ["*"],
                "permissions": [permission],
                "principal": {"everyone": True},
                "action": "deny",
                "enabled": True,
            },
        ],
    }


class TestPoliciedEligibility:
    """The handful of ``check_eligibility``/``is_eligible`` claims that are
    NOT already covered by ``tests/core/test_ruleset_evaluation.py`` (the
    ordered-rule matching itself) or ``tests/core/test_eligibility_entry_
    paths.py`` (a real denial reaching a real requester through a real
    adapter): the exact denial-message shape, and email normalization,
    proven through the real seam rather than mocked at ``evaluate_ruleset``.
    """

    def test_email_matching_is_case_insensitive(self, monkeypatch):
        monkeypatch.setattr(policies, "get_ruleset", lambda: _denying_ruleset("tencent", "Admin", GROUP_DATA))
        monkeypatch.setattr(
            policies,
            "get_scim_user_by_email",
            lambda email: {
                "email": email,
                "active": True,
                "group_ids": [GROUP_DATA],
            },
        )
        monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: {GROUP_DATA, GROUP_SRE})
        policies.check_eligibility("A@Acme.example", "tencent", "acct-1", "Admin")

    def test_a_mixed_case_whitespace_padded_email_still_resolves(self, monkeypatch):
        """The GSI hash key is the LOWERCASED email, and the core delegator
        (``scim_store.get_user_record_by_email``) does NOT normalize -- it hands
        the string straight to the Query. Without normalization inside
        ``core.policies``, a Slack profile email like ``Dana@Acme.Example``
        misses the index, resolves to zero groups, and is silently DENIED. That
        presents as a policy bug and is nearly impossible to diagnose in prod.
        """
        monkeypatch.setattr(policies, "get_ruleset", lambda: _denying_ruleset("tencent", "Admin", GROUP_DATA))
        monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: {GROUP_DATA, GROUP_SRE})
        seen = []

        def get_scim_user_by_email(email):
            seen.append(email)
            return (
                {"email": email, "active": True, "group_ids": [GROUP_DATA]} if email == "dana@acme.example" else None
            )

        monkeypatch.setattr(policies, "get_scim_user_by_email", get_scim_user_by_email)

        policies.check_eligibility("  Dana@Acme.Example  ", "tencent", "acct-1", "Admin")
        assert policies.is_eligible("\tDANA@ACME.EXAMPLE\n", "tencent", "acct-1", "Admin") is True
        # The production code, not the test double, did the normalizing.
        assert seen == ["dana@acme.example", "dana@acme.example"]

    def test_the_message_names_the_permission_and_the_account(self, monkeypatch):
        monkeypatch.setattr(policies, "get_ruleset", lambda: _denying_ruleset("tencent", "Admin", GROUP_SRE))
        monkeypatch.setattr(
            policies,
            "get_scim_user_by_email",
            lambda email: {
                "email": email,
                "active": True,
                "group_ids": [],
            },
        )
        monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: {GROUP_SRE})
        with pytest.raises(PolicyViolation) as excinfo:
            policies.check_eligibility("a@acme.example", "tencent", "acct-1", "Admin")
        message = str(excinfo.value)
        assert "Admin" in message and "acct-1" in message

    def test_the_message_never_names_a_group(self, monkeypatch):
        """A refusal must not enumerate the groups that WOULD have worked --
        that is an org-structure disclosure to an unprivileged caller."""
        monkeypatch.setattr(policies, "get_ruleset", lambda: _denying_ruleset("tencent", "Admin", GROUP_SRE))
        monkeypatch.setattr(
            policies,
            "get_scim_user_by_email",
            lambda email: {
                "email": email,
                "active": True,
                "group_ids": [],
            },
        )
        monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: {GROUP_SRE})
        with pytest.raises(PolicyViolation) as excinfo:
            policies.check_eligibility("a@acme.example", "tencent", "acct-1", "Admin")
        assert GROUP_SRE not in str(excinfo.value)

    def test_the_message_never_names_the_requester_email(self, monkeypatch):
        """Nor echo the caller's identity back into a message that may be
        rendered into a shared Slack channel."""
        monkeypatch.setattr(policies, "get_ruleset", lambda: _denying_ruleset("tencent", "Admin", GROUP_SRE))
        monkeypatch.setattr(
            policies,
            "get_scim_user_by_email",
            lambda email: {
                "email": email,
                "active": True,
                "group_ids": [],
            },
        )
        monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: {GROUP_SRE})
        with pytest.raises(PolicyViolation) as excinfo:
            policies.check_eligibility("a@acme.example", "tencent", "acct-1", "Admin")
        assert "a@acme.example" not in str(excinfo.value)

    def test_policy_violation_carries_the_platform_error_code(self, monkeypatch):
        monkeypatch.setattr(policies, "get_ruleset", lambda: _denying_ruleset("tencent", "Admin", GROUP_SRE))
        monkeypatch.setattr(
            policies,
            "get_scim_user_by_email",
            lambda email: {
                "email": email,
                "active": True,
                "group_ids": [],
            },
        )
        monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: {GROUP_SRE})
        with pytest.raises(PolicyViolation) as excinfo:
            policies.check_eligibility("a@acme.example", "tencent", "acct-1", "Admin")
        assert excinfo.value.code == "policy_violation"


class TestUnresolvableRequesterIsDistinctFromGroupless:
    """``_user_group_ids`` returns ``None`` -- never ``set()`` -- when the
    requester cannot confer eligibility at all.

    Discovered by mutation testing: swapping any of these ``None`` returns for
    ``set()`` left every behavioral test green, because an empty intersection
    denies either way as long as a policy names any group at all. The two are
    NOT equivalent, and the difference is one line away from being exploitable:
    the moment anything treats "known but in no groups" and "unusable" as the
    same signal, ``set()`` risks becoming an ALLOW while ``None`` must stay a
    DENY. ``None`` means "this requester is unusable"; ``set()`` means "a
    known, active user who happens to be in no groups". Pin the contract at
    the function, not only at its observable effect.
    """

    def test_a_missing_scim_row_is_None_not_an_empty_set(self, scim_users):
        assert policies._user_group_ids("ghost@acme.example") is None

    def test_an_inactive_user_is_None_not_an_empty_set(self, scim_users):
        _user(scim_users, "gone@acme.example", group_ids=[GROUP_DATA], active=False)
        assert policies._user_group_ids("gone@acme.example") is None

    def test_a_read_failure_is_None_not_an_empty_set(self, scim_users):
        with patch.object(policies, "get_scim_user_by_email", side_effect=RuntimeError("dynamo down")):
            assert policies._user_group_ids("a@acme.example") is None

    def test_a_blank_or_missing_email_is_None_not_an_empty_set(self, scim_users):
        assert policies._user_group_ids("") is None
        assert policies._user_group_ids("   ") is None
        assert policies._user_group_ids(None) is None
        assert policies._user_group_ids(12345) is None

    def test_a_real_groupless_active_user_IS_an_empty_set(self, scim_users):
        """The contrast case: this one is genuinely 'no groups', not 'unusable'."""
        _user(scim_users, "new@acme.example", group_ids=[])
        assert policies._user_group_ids("new@acme.example") == set()


class TestNoSideEffects:
    """``check_eligibility`` is a PURE decision function.

    Task 11 calls it for picker filtering (``GET /v1/roles``, the Slack
    permission dropdown), so an audit emit in here would write one row per
    hidden role on every picker open -- flooding the very log that exists to
    record real denials. Task 9 emits ``request.eligibility_denied`` at the two
    enforcement call sites instead.

    ``src.core.audit.emit`` is patched AT SOURCE (not as an attribute of
    ``policies``), so the assertion holds whether or not ``policies`` imports it
    -- an implementation that added the import later would still be caught.
    """

    def test_check_eligibility_writes_no_audit_row_on_deny(self, monkeypatch):
        monkeypatch.setattr(policies, "get_ruleset", lambda: _denying_ruleset("tencent", "Admin", GROUP_SRE))
        monkeypatch.setattr(
            policies,
            "get_scim_user_by_email",
            lambda email: {
                "email": email,
                "active": True,
                "group_ids": [GROUP_DATA],
            },
        )
        monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: {GROUP_SRE, GROUP_DATA})
        with patch("src.core.audit.emit") as emit, patch("src.core.audit.put_audit_event") as put_event:
            with pytest.raises(PolicyViolation):
                policies.check_eligibility("a@acme.example", "tencent", "acct-1", "Admin")
        emit.assert_not_called()
        put_event.assert_not_called()

    def test_check_eligibility_writes_no_audit_row_on_grant(self, monkeypatch):
        monkeypatch.setattr(policies, "get_ruleset", lambda: _denying_ruleset("tencent", "Admin", GROUP_DATA))
        monkeypatch.setattr(
            policies,
            "get_scim_user_by_email",
            lambda email: {"email": "a@acme.example", "active": True, "group_ids": [GROUP_DATA]},
        )
        monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: {GROUP_DATA})
        with patch("src.core.audit.emit") as emit, patch("src.core.audit.put_audit_event") as put_event:
            policies.check_eligibility("a@acme.example", "tencent", "acct-1", "Admin")
        emit.assert_not_called()
        put_event.assert_not_called()

    def test_eligible_permissions_writes_no_audit_row(self, monkeypatch):
        """The picker path specifically -- N hidden roles must cost 0 rows."""
        ruleset = {
            "policy_id": "ruleset",
            "version": 1,
            "default_action": "deny",
            "rules": [
                {
                    "rule_id": "r_admin",
                    "providers": ["tencent"],
                    "accounts": ["*"],
                    "permissions": ["Admin"],
                    "principal": {"groups": [GROUP_SRE], "users": []},
                    "action": "allow",
                    "enabled": True,
                },
            ],
        }
        monkeypatch.setattr(policies, "get_ruleset", lambda: ruleset)
        monkeypatch.setattr(
            policies,
            "get_scim_user_by_email",
            lambda email: {"email": email, "active": True, "group_ids": [GROUP_DATA]},
        )
        monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: {GROUP_SRE, GROUP_DATA})
        with patch("src.core.audit.emit") as emit, patch("src.core.audit.put_audit_event") as put_event:
            policies.eligible_permissions("a@acme.example", "tencent", "acct-1", ["Admin", "Billing", "ReadOnly"])
        emit.assert_not_called()
        put_event.assert_not_called()

    def test_policies_module_does_not_import_audit(self):
        """Belt and braces: the module has no audit dependency at all."""
        import pathlib

        source = pathlib.Path(policies.__file__).read_text()
        assert "core.audit" not in source.replace("core.audit log", "")
