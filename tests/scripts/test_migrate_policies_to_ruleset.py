"""Tests for scripts/migrate_policies_to_ruleset.py.

convert(): blocks first, then per-account, then global; shadow pairs only
where the old engine's resolve-then-judge would deny a fall-through.

replay(): the OUTCOME BOUNDARY comparison between legacy_decide (the frozen
old per-row engine) and evaluate_ruleset (the new pure evaluator) across a
domain of subjects x triples. Two subtleties drive most of this file:

1. Production's actual boundary is evaluate_request, not evaluate_ruleset --
   and evaluate_request pre-walk-denies any requester whose group_ids is
   None (see src/core/policies.py:evaluate_request, case 3) BEFORE ever
   consulting the ruleset. evaluate_ruleset alone would fall through to
   default_action for such a requester if no everyone-deny rule matched
   first. So replay() must apply that same pre-walk gate itself: for a
   subject with group_ids=None, the "new engine" answer is always deny,
   never delegated to evaluate_ruleset's own (looser) None-handling.

2. legacy_decide, for group_ids=None, denies ONLY when a policy resolves
   (per-account or global row exists for the triple); an UNPOLICIED triple
   under "open" posture falls through to `posture != "deny"` == True. That
   disagrees with the new pre-walk gate (which always denies group_ids=None,
   policied or not). This is a RULED, accepted divergence (spec Sec.4 step
   1) -- not a bug the replay should fail on -- so it is reported separately
   and does not count as a mismatch.
"""

import pytest
from scripts.migrate_policies_to_ruleset import convert, legacy_decide, replay

G_SEC = "11111111-1111-1111-1111-111111111111"
G_STALE = "22222222-2222-2222-2222-222222222222"  # deleted group: named by a row, absent from LIVE
LIVE = {G_SEC}

BLOCK = {
    "policy_id": "aws#*#900000001002",
    "provider": "aws",
    "permission": "*",
    "account_id": "900000001002",
    "allowed_groups": [],
}
GLOBAL_DEVADMIN = {
    "policy_id": "aws#DevAdministratorAccess#*",
    "provider": "aws",
    "permission": "DevAdministratorAccess",
    "allowed_groups": [G_SEC],
}
PER_ACCOUNT = {
    "policy_id": "aws#DevAdministratorAccess#111",
    "provider": "aws",
    "permission": "DevAdministratorAccess",
    "account_id": "111",
    "allowed_groups": [G_SEC],
}
EVERYONE_ROW = {
    "policy_id": "alicloud#ReadAccess#*",
    "provider": "alicloud",
    "permission": "ReadAccess",
    "allowed_groups": [],
    "everyone": True,
}


class TestConvert:
    def test_blocks_come_first_as_everyone_denies(self):
        rs = convert([GLOBAL_DEVADMIN, BLOCK], posture="deny")
        first = rs["rules"][0]
        assert first["action"] == "deny"
        assert first["accounts"] == ["900000001002"]
        assert first["permissions"] == ["*"]
        assert first["principal"] == {"everyone": True}

    def test_rows_become_allow_rules_and_posture_becomes_default(self):
        rs = convert([EVERYONE_ROW], posture="deny")
        assert rs["default_action"] == "deny"
        [r] = rs["rules"]
        assert (r["action"], r["principal"]) == ("allow", {"everyone": True})
        assert (r["providers"], r["accounts"], r["permissions"]) == (["alicloud"], ["*"], ["ReadAccess"])

    def test_per_account_over_global_overlap_gets_a_shadow_deny(self):
        # Old engine: the per-account row SHADOWS the global row entirely --
        # a non-member of the per-account groups is denied even if the global
        # row would admit them. First-match falls through, so a paired
        # everyone-deny must sit between them.
        rs = convert([GLOBAL_DEVADMIN, PER_ACCOUNT], posture="deny")
        actions = [(r["action"], r["accounts"]) for r in rs["rules"]]
        assert actions == [("allow", ["111"]), ("deny", ["111"]), ("allow", ["*"])]

    def test_open_posture_pairs_every_row_with_a_deny(self):
        # Under open, "policy resolved but not matched" denied while the
        # default allows -- every migrated allow needs its shadow deny.
        rs = convert([GLOBAL_DEVADMIN], posture="open")
        assert rs["default_action"] == "allow"
        assert [r["action"] for r in rs["rules"]] == ["allow", "deny"]

    def test_deny_posture_without_overlap_emits_no_pairs(self):
        rs = convert([GLOBAL_DEVADMIN, EVERYONE_ROW, BLOCK], posture="deny")
        assert [r["action"] for r in rs["rules"]] == ["deny", "allow", "allow"]

    def test_a_row_carrying_auto_approve_fails_the_migration(self):
        with pytest.raises(SystemExit, match="auto_approve"):
            convert([dict(GLOBAL_DEVADMIN, auto_approve=True)], posture="deny")

    def test_a_row_resolving_to_no_groups_becomes_an_everyone_deny(self):
        # A row with allowed_groups=[] (all entries blank/removed) and not
        # everyone=True would otherwise produce principal={"groups": [],
        # "users": []}, which validate_ruleset rejects outright -- and
        # legacy_decide agrees this row admits NOBODY (group_ids & {} is
        # always false, and None already denies). The faithful translation
        # is an everyone-deny for that row's scope, not a dropped row: a
        # dropped row would let a later global allow leak through to a
        # subject the old engine denied.
        empty_groups_row = dict(GLOBAL_DEVADMIN, allowed_groups=[])
        rs = convert([empty_groups_row], posture="deny")
        [r] = rs["rules"]
        assert r["action"] == "deny"
        assert r["principal"] == {"everyone": True}
        assert r["permissions"] == ["DevAdministratorAccess"]


class TestLegacyDecideIsAFaithfulFreeze:
    """Direct coverage of legacy_decide, one case per branch of the old
    engine's resolution order (block -> per-account -> global -> posture)
    plus its eligibility judgment (None denies; everyone is True allows;
    group ∩ allowed ∩ live). Every replay assertion in this file is only as
    trustworthy as this function being a faithful freeze -- without a direct
    test, a sabotage of legacy_decide itself (e.g. dropping the live-group
    intersection) is invisible: convert() never calls legacy_decide, and
    every other test in this file happens to use allowed_groups == LIVE, so
    `allowed & set(live_group_ids)` is a no-op they can't distinguish from
    a bare `allowed`."""

    def test_account_block_short_circuits_before_any_resolution(self):
        rows = [BLOCK, GLOBAL_DEVADMIN]  # global row would otherwise admit
        assert (
            legacy_decide(
                rows,
                "deny",
                email=None,
                group_ids={G_SEC},
                live_group_ids=LIVE,
                provider="aws",
                account_id="900000001002",
                permission="DevAdministratorAccess",
            )
            is False
        )

    def test_per_account_row_wins_over_a_global_row_for_the_same_triple(self):
        # PER_ACCOUNT names G_SEC; the global row also names G_SEC, but a
        # subject NOT in the per-account row's groups must be denied even
        # though the global row would admit them -- the per-account
        # resolution wins outright, no fallthrough to global.
        rows = [GLOBAL_DEVADMIN, dict(PER_ACCOUNT, allowed_groups=["99999999-9999-9999-9999-999999999999"])]
        assert (
            legacy_decide(
                rows,
                "deny",
                email=None,
                group_ids={G_SEC},
                live_group_ids=LIVE,
                provider="aws",
                account_id="111",
                permission="DevAdministratorAccess",
            )
            is False
        )

    def test_everyone_is_true_allows_regardless_of_group_ids(self):
        assert (
            legacy_decide(
                [EVERYONE_ROW],
                "deny",
                email=None,
                group_ids=set(),
                live_group_ids=set(),
                provider="alicloud",
                account_id=None,
                permission="ReadAccess",
            )
            is True
        )

    def test_group_ids_none_denies_on_any_resolved_policy_regardless_of_posture(self):
        for posture in ("deny", "open"):
            assert (
                legacy_decide(
                    [GLOBAL_DEVADMIN],
                    posture,
                    email=None,
                    group_ids=None,
                    live_group_ids=LIVE,
                    provider="aws",
                    account_id=None,
                    permission="DevAdministratorAccess",
                )
                is False
            )

    def test_unpolicied_triple_falls_through_to_posture(self):
        assert (
            legacy_decide(
                [GLOBAL_DEVADMIN],
                "open",
                email=None,
                group_ids={G_SEC},
                live_group_ids=LIVE,
                provider="aws",
                account_id=None,
                permission="ReadOnly",  # no row names this permission
            )
            is True
        )
        assert (
            legacy_decide(
                [GLOBAL_DEVADMIN],
                "deny",
                email=None,
                group_ids={G_SEC},
                live_group_ids=LIVE,
                provider="aws",
                account_id=None,
                permission="ReadOnly",
            )
            is False
        )

    def test_membership_in_a_stale_deleted_group_does_not_grant_access(self):
        # The row names G_STALE (present in allowed_groups) but LIVE only
        # contains G_SEC -- G_STALE no longer exists as a real SCIM group.
        # `allowed & set(live_group_ids)` must exclude it: a subject whose
        # ONLY qualifying membership is a deleted group must be denied. This
        # is the exact case a sabotage that drops the live-group
        # intersection (`bool(group_ids & allowed)` instead of
        # `bool(group_ids & (allowed & set(live_group_ids)))`) would get
        # WRONG -- it would admit this subject.
        stale_row = dict(GLOBAL_DEVADMIN, allowed_groups=[G_STALE])
        assert (
            legacy_decide(
                [stale_row],
                "deny",
                email=None,
                group_ids={G_STALE},
                live_group_ids=LIVE,  # G_STALE deliberately absent
                provider="aws",
                account_id=None,
                permission="DevAdministratorAccess",
            )
            is False
        )

    def test_membership_in_a_live_group_the_row_names_grants_access(self):
        stale_row = dict(GLOBAL_DEVADMIN, allowed_groups=[G_STALE, G_SEC])
        assert (
            legacy_decide(
                [stale_row],
                "deny",
                email=None,
                group_ids={G_SEC},
                live_group_ids=LIVE,
                provider="aws",
                account_id=None,
                permission="DevAdministratorAccess",
            )
            is True
        )


class TestReplayIsExhaustiveAndPassesOnItsOwnOutput:
    def test_replay_finds_no_mismatch_for_a_faithful_conversion(self):
        rows = [BLOCK, GLOBAL_DEVADMIN, PER_ACCOUNT, EVERYONE_ROW]
        rs = convert(rows, posture="deny")
        subjects = [
            ("member@acme.example", {G_SEC}),
            ("outsider@acme.example", set()),
            ("ghost@acme.example", None),  # unresolvable
        ]
        triples = [
            ("aws", a, p) for a in ("900000001002", "111", "999", None) for p in ("DevAdministratorAccess", "ReadOnly")
        ] + [("alicloud", "555", "ReadAccess"), ("alicloud", None, "ReadAccess")]
        assert replay(rows, "deny", rs, subjects, LIVE, triples) == []

    def test_replay_catches_a_deliberately_broken_conversion(self):
        rows = [BLOCK, GLOBAL_DEVADMIN]
        rs = convert(rows, posture="deny")
        rs["rules"] = [r for r in rs["rules"] if r["action"] != "deny"]  # sabotage
        mismatches = replay(
            rows,
            "deny",
            rs,
            [("member@acme.example", {G_SEC})],
            LIVE,
            [("aws", "900000001002", "DevAdministratorAccess")],
        )
        assert mismatches, "sabotaged conversion must be caught"


class TestGroupIdsNoneMirrorsTheProductionPreWalkGate:
    """evaluate_request denies ANY group_ids=None requester before consulting
    the ruleset at all (src/core/policies.py case 3) -- an everyone-deny rule
    is not required for that denial in production. evaluate_ruleset alone
    (the pure function) is looser: with no everyone-deny rule present, it
    falls through to default_action, which could be "allow". replay() must
    apply the same pre-walk gate the live wrapper does, or it would certify
    a ruleset that is actually unsafe in production for unresolvable
    requesters under an "allow" default."""

    def test_none_subject_is_denied_even_when_default_action_is_allow(self):
        # No everyone-deny rule anywhere, default_action="allow" (open
        # posture, no rows at all) -- evaluate_ruleset's pure answer for
        # group_ids=None here is "allow" (falls through to default). The
        # replay boundary must still call it deny, mirroring
        # evaluate_request's pre-walk gate, and legacy_decide agrees:
        # this triple is UNPOLICIED, so under "open" legacy also allows --
        # meaning this is exactly the ruled-divergence case, not silence.
        rs = convert([], posture="open")
        assert rs["default_action"] == "allow"
        mismatches, ruled = replay(
            [],
            "open",
            rs,
            [("ghost@acme.example", None)],
            set(),
            [("aws", "111", "DevAdministratorAccess")],
            with_ruled_divergences=True,
        )
        assert mismatches == []
        assert len(ruled) == 1
        assert ruled[0]["email"] == "ghost@acme.example"
        assert ruled[0]["provider"] == "aws"
        assert "spec" in ruled[0]["reason"].lower()

    def test_none_subject_against_a_resolved_policy_agrees_under_any_posture(self):
        # Here BOTH engines deny: legacy_decide denies group_ids=None
        # whenever a policy resolves (regardless of posture), and the
        # pre-walk gate denies unconditionally. No divergence, ruled or
        # otherwise.
        rows = [GLOBAL_DEVADMIN]
        rs = convert(rows, posture="deny")
        mismatches, ruled = replay(
            rows,
            "deny",
            rs,
            [("ghost@acme.example", None)],
            LIVE,
            [("aws", None, "DevAdministratorAccess")],
            with_ruled_divergences=True,
        )
        assert mismatches == []
        assert ruled == []


class TestRuledDivergenceUnderOpenVsDenyPosture:
    """Spec Sec.4 step 1 accepts exactly one semantic change from the old
    engine: an unpolicied triple, requested by an unresolvable (group_ids is
    None) subject, under "open" posture. legacy_decide falls through to
    `posture != "deny"` == True for that case; the new engine's pre-walk gate
    always says deny. This divergence is REPORTED, never a replay failure --
    but only for this exact combination. Under "deny" posture (production
    today) the legacy fall-through is also False, so the set is provably
    empty."""

    def test_open_posture_reports_divergences_but_does_not_fail(self):
        rows = [GLOBAL_DEVADMIN]  # only DevAdministratorAccess is policied at all
        rs = convert(rows, posture="open")
        subjects = [("ghost@acme.example", None)]
        triples = [
            ("aws", "111", "ReadOnly"),  # UNPOLICIED -- no row names this permission
            ("aws", "*", "DevAdministratorAccess"),  # POLICIED (global row resolves)
        ]
        mismatches, ruled = replay(rows, "open", rs, subjects, LIVE, triples, with_ruled_divergences=True)
        assert mismatches == []
        assert len(ruled) == 1
        assert ruled[0]["permission"] == "ReadOnly"
        assert "ruled divergence" in ruled[0]["reason"].lower()
        assert "sec.4" in ruled[0]["reason"].lower() or "section 4" in ruled[0]["reason"].lower()

    def test_deny_posture_has_zero_ruled_divergences(self):
        rows = [GLOBAL_DEVADMIN]
        rs = convert(rows, posture="deny")
        subjects = [("ghost@acme.example", None)]
        triples = [("aws", "111", "DevAdministratorAccess"), ("aws", "*", "DevAdministratorAccess")]
        mismatches, ruled = replay(rows, "deny", rs, subjects, LIVE, triples, with_ruled_divergences=True)
        assert mismatches == []
        assert ruled == []

    def test_replay_default_signature_still_returns_a_plain_mismatch_list(self):
        # The brief's original call shape (6 positionals, no keyword) must
        # keep working and keep returning a flat list -- callers (and the
        # brief's own tests above) rely on `replay(...) == []` meaning "no
        # real mismatches", not a tuple. Uses ("aws", "111", "ReadOnly"),
        # which the open-posture test above proves IS a genuine ruled
        # divergence (unpolicied triple, group_ids=None, open posture) --
        # unlike a policied triple, where both engines agree and the
        # assertion below would pass vacuously.
        rows = [GLOBAL_DEVADMIN]
        rs = convert(rows, posture="open")
        result = replay(rows, "open", rs, [("ghost@acme.example", None)], LIVE, [("aws", "111", "ReadOnly")])
        assert isinstance(result, list)
        assert result == []  # the ruled divergence is filtered out, not surfaced, by default


class TestScimSubjectsPassesTheNamedGroups:
    def test_the_live_lookup_is_given_the_ids_the_script_validates(self):
        from unittest.mock import patch

        from scripts import migrate_policies_to_ruleset as script

        with (
            patch.object(script.dynamo, "scan_scim_user_items", return_value=[]),
            patch.object(
                script.policy_store,
                "get_scim_group_ids",
                autospec=True,
                return_value={"11111111-1111-1111-1111-111111111111"},
            ) as lookup,
        ):
            _subjects, live = script._scim_subjects(
                {"11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"}
            )

        lookup.assert_called_once_with({"11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"})
        assert live == {"11111111-1111-1111-1111-111111111111"}
