"""The pure ordered evaluator: first-match-wins over the ruleset document."""

import pytest

from src.core import policies
from src.core.errors import PolicyViolation
from src.core.policies import RuleDecision, evaluate_ruleset, validate_ruleset

G_SEC = "11111111-1111-1111-1111-111111111111"
G_SUP = "22222222-2222-2222-2222-222222222222"
G_GONE = "33333333-3333-3333-3333-333333333333"  # not in LIVE
LIVE = {G_SEC, G_SUP}


def rule(**overrides):
    base = {
        "rule_id": "r_base",
        "providers": ["aws"],
        "accounts": ["*"],
        "permissions": ["*"],
        "principal": {"everyone": True},
        "action": "allow",
        "enabled": True,
    }
    base.update(overrides)
    return base


def ruleset(rules, default_action="deny"):
    return {"policy_id": "ruleset", "version": 1, "default_action": default_action, "rules": rules}


def decide(
    rs, *, email="dana@acme.example", group_ids=frozenset(), provider="aws", account_id="111", permission="ReadOnly"
):
    return evaluate_ruleset(
        rs,
        email=email,
        group_ids=set(group_ids) if group_ids is not None else None,
        live_group_ids=LIVE,
        provider=provider,
        account_id=account_id,
        permission=permission,
    )


class TestFirstMatchWins:
    def test_earlier_allow_beats_later_deny_the_motivating_scenario(self):
        rs = ruleset(
            [
                rule(rule_id="r_exc", accounts=["900000001002"], principal={"groups": [G_SEC], "users": []}),
                rule(rule_id="r_blk", accounts=["900000001002"], action="deny"),
            ]
        )
        d = decide(rs, group_ids={G_SEC}, account_id="900000001002")
        assert d == RuleDecision(action="allow", rule_id="r_exc")

    def test_non_member_falls_through_to_the_deny(self):
        rs = ruleset(
            [
                rule(rule_id="r_exc", accounts=["900000001002"], principal={"groups": [G_SEC], "users": []}),
                rule(rule_id="r_blk", accounts=["900000001002"], action="deny"),
            ]
        )
        d = decide(rs, group_ids={G_SUP}, account_id="900000001002")
        assert d == RuleDecision(action="deny", rule_id="r_blk")

    def test_no_match_falls_to_default_action(self):
        assert decide(ruleset([], default_action="deny")).action == "deny"
        allow = decide(ruleset([], default_action="allow"))
        assert (allow.action, allow.rule_id) == ("allow", None)

    def test_garbage_default_action_degrades_to_deny(self):
        # An unvalidated/hand-edited document with an unrecognized
        # default_action must fail closed, not raise or pass it through.
        d = decide(ruleset([], default_action="garbage"))
        assert d == RuleDecision(action="deny", rule_id=None)


class TestMatching:
    @pytest.mark.parametrize(
        "field,value,candidate_kwargs,matches",
        [
            ("providers", ["aws"], {"provider": "aws"}, True),
            ("providers", ["aws"], {"provider": "tencent"}, False),
            ("providers", ["*"], {"provider": "tencent"}, True),
            ("accounts", ["111", "222"], {"account_id": "222"}, True),
            ("accounts", ["111", "222"], {"account_id": "333"}, False),
            ("permissions", ["ReadOnly", "Billing"], {"permission": "Billing"}, True),
            ("permissions", ["ReadOnly"], {"permission": "Billing"}, False),
        ],
    )
    def test_dimension_matching(self, field, value, candidate_kwargs, matches):
        rs = ruleset([rule(rule_id="r_x", **{field: value})])
        d = decide(rs, **candidate_kwargs)
        assert (d.rule_id == "r_x") is matches

    def test_blank_account_matches_only_wildcard_account_rules(self):
        # Parity with the old engine: an accountless resolution (the Slack
        # permission dropdown passes account_id=None) sees only global rules.
        rs = ruleset([rule(rule_id="r_specific", accounts=["111"]), rule(rule_id="r_global", accounts=["*"])])
        assert decide(rs, account_id=None).rule_id == "r_global"

    def test_disabled_rule_is_skipped_but_keeps_its_slot(self):
        rs = ruleset([rule(rule_id="r_off", enabled=False, action="deny"), rule(rule_id="r_on")])
        assert decide(rs).rule_id == "r_on"

    def test_enabled_must_be_literally_true_or_raise(self):
        rs = ruleset([rule(rule_id="r_str", enabled="true")])
        with pytest.raises(ValueError, match="enabled"):
            decide(rs)


class TestPrincipals:
    def test_group_member_matches(self):
        rs = ruleset([rule(rule_id="r_g", principal={"groups": [G_SEC], "users": []})])
        assert decide(rs, group_ids={G_SEC}).rule_id == "r_g"

    def test_stale_group_grants_nothing(self):
        rs = ruleset([rule(rule_id="r_g", principal={"groups": [G_GONE], "users": []})])
        assert decide(rs, group_ids={G_GONE}).rule_id is None

    def test_user_email_matches_case_insensitively(self):
        rs = ruleset([rule(rule_id="r_u", principal={"groups": [], "users": ["dana@acme.example"]})])
        assert decide(rs, email="Dana@Acme.Example").rule_id == "r_u"

    def test_unresolvable_requester_matches_no_allow_rule(self):
        # group_ids=None == no SCIM row / inactive / read failed. Everyone
        # does not rescue it — unchanged invariant from the old engine.
        rs = ruleset([rule(rule_id="r_e")], default_action="deny")
        assert decide(rs, group_ids=None).action == "deny"

    def test_unresolvable_requester_DOES_match_an_everyone_deny(self):
        # Deny is eager where allow is not (spec §4): the paired/migrated
        # deny must stop an unresolvable requester from falling through to
        # a default_action of allow.
        rs = ruleset([rule(rule_id="r_d", action="deny")], default_action="allow")
        d = decide(rs, group_ids=None)
        assert d == RuleDecision(action="deny", rule_id="r_d")

    def test_unresolvable_requester_does_not_match_a_group_scoped_deny(self):
        rs = ruleset(
            [rule(rule_id="r_d", action="deny", principal={"groups": [G_SEC], "users": []})], default_action="allow"
        )
        assert decide(rs, group_ids=None).rule_id is None

    def test_require_approval_action_is_returned_verbatim(self):
        rs = ruleset([rule(rule_id="r_ra", action="require_approval")])
        assert decide(rs).action == "require_approval"

    def test_unresolvable_requester_does_not_match_an_everyone_require_approval(self):
        # The deny-eager branch in _principal_matches is DENY-only: an
        # unresolvable requester must not be rescued by an everyone-scoped
        # require_approval rule either.
        rs = ruleset([rule(rule_id="r_ra", action="require_approval")], default_action="deny")
        assert decide(rs, group_ids=None).rule_id is None


class TestValidateRuleset:
    def ok(self, **overrides):
        base = {"rule_id": "r_ok", "principal": {"groups": [G_SEC], "users": []}}
        base.update(overrides)
        return rule(**base)

    @pytest.mark.parametrize(
        "mutation,fragment",
        [
            (lambda r: r.update(action="block"), "action"),
            (lambda r: r.update(providers=[]), "providers"),
            (lambda r: r.update(accounts=["*", "111"]), "accounts"),  # no mixing * with ids
            (lambda r: r.update(permissions=[""]), "permissions"),
            (lambda r: r.update(principal={"groups": ["SRE Team"], "users": []}), "scim"),
            (lambda r: r.update(principal={"groups": [], "users": []}), "principal"),
            (lambda r: r.update(principal={"everyone": True, "groups": [G_SEC], "users": []}), "principal"),
            (lambda r: r.update(principal={"groups": [], "users": ["not-an-email"]}), "users"),
            (lambda r: r.update(enabled="yes"), "enabled"),
            (lambda r: r.update(auto_approve=True), "auto_approve"),  # field not implemented
            (lambda r: r.update(rule_id=""), "rule_id"),
        ],
    )
    def test_bad_rules_are_rejected(self, mutation, fragment):
        bad = self.ok()
        mutation(bad)
        with pytest.raises(ValueError, match=fragment):
            validate_ruleset("deny", [bad])

    def test_duplicate_rule_ids_are_rejected(self):
        with pytest.raises(ValueError, match="rule_id"):
            validate_ruleset("deny", [self.ok(), self.ok()])

    def test_bad_default_action(self):
        with pytest.raises(ValueError, match="default_action"):
            validate_ruleset("require_approval", [])

    def test_unknown_group_rejected_only_when_live_ids_given(self):
        rule_with_gone = self.ok(principal={"groups": [G_GONE], "users": []})
        validate_ruleset("deny", [rule_with_gone])  # shape-only: fine
        with pytest.raises(ValueError, match="exist"):
            validate_ruleset("deny", [rule_with_gone], live_group_ids=LIVE)


class TestEvaluatorHardening:
    """Defense-in-depth at evaluation time against documents that were never
    (or no longer) validated: hand-edited, or written before a stricter
    validate_ruleset shipped. These must never silently fail-open.

    Finding 1 (2026-08-21 review) tightened the contract: a rule that fails
    ANY structural check now RAISES ValueError rather than being skipped
    "like disabled". Skipping let a malformed deny sitting above a broad
    allow fall through to that allow -- fail-open against exactly the
    hand-edited-document threat this module exists to guard against. Several
    tests below are DELIBERATE INVERSIONS of the pre-fix pins that asserted
    a clean skip; see the prod-shape regression class further down for the
    end-to-end scenario that motivated the change."""

    def test_unstripped_wildcard_account_still_matches_a_concrete_account(self):
        # A validated rule can carry untrimmed whitespace (validate_ruleset
        # strips before persisting, but the evaluator must not assume the
        # stored document actually went through it).
        rs = ruleset([rule(rule_id="r_w", accounts=[" * "])])
        assert decide(rs, account_id="900000001002").rule_id == "r_w"

    def test_unstripped_concrete_account_still_matches(self):
        rs = ruleset([rule(rule_id="r_c", accounts=[" 900000001002"])])
        assert decide(rs, account_id="900000001002").rule_id == "r_c"

    def test_string_permissions_field_raises_instead_of_matching_as_a_substring(self):
        # INVERTED (was: matches nothing silently). A stored scalar (not a
        # list) is structurally invalid -- Finding 1 requires a raise, not a
        # silent non-match that could mask itself as a legitimate deny.
        rs = ruleset([rule(rule_id="r_s", permissions="AdministratorAccess")])
        with pytest.raises(ValueError, match="permissions"):
            decide(rs, permission="Admin")

    def test_wrong_case_action_raises_instead_of_being_skipped(self):
        # INVERTED (was: skipped like a disabled rule).
        rs = ruleset([rule(rule_id="r_bad", action="Allow"), rule(rule_id="r_ok")])
        with pytest.raises(ValueError, match="action"):
            decide(rs)

    def test_missing_action_raises_instead_of_being_skipped(self):
        # INVERTED (was: skipped without raising).
        bad = rule(rule_id="r_missing")
        del bad["action"]
        rs = ruleset([bad, rule(rule_id="r_ok")])
        with pytest.raises(ValueError, match="action"):
            decide(rs)

    def test_missing_rule_id_raises_instead_of_being_skipped(self):
        # INVERTED (was: skipped without raising).
        bad = rule()
        del bad["rule_id"]
        rs = ruleset([bad, rule(rule_id="r_ok")])
        with pytest.raises(ValueError, match="rule_id"):
            decide(rs)

    @pytest.mark.parametrize("garbage_entry", [123, "", None])
    def test_mixed_garbage_account_list_raises_with_a_concrete_account(self, garbage_entry):
        # INVERTED (was: matches nothing silently). A wildcard alongside even
        # one bad entry is structurally invalid -- must raise, not merely
        # fail to match (which could bury a deny rule's non-match against a
        # later permissive rule).
        rs = ruleset([rule(rule_id="r_mixed", accounts=["*", garbage_entry])])
        with pytest.raises(ValueError, match="accounts"):
            decide(rs, account_id="900000001002")

    @pytest.mark.parametrize("garbage_entry", [123, "", None])
    def test_mixed_garbage_account_list_raises_on_the_accountless_branch(self, garbage_entry):
        # INVERTED (was: matches nothing silently).
        rs = ruleset([rule(rule_id="r_mixed", accounts=["*", garbage_entry])])
        with pytest.raises(ValueError, match="accounts"):
            decide(rs, account_id=None)

    def test_disabled_false_rule_still_skips_cleanly_even_amid_other_malformation(self):
        # The one legitimate skip Finding 1 preserves: enabled is literally
        # False. Paired with a later valid rule to prove the walk continues
        # past it rather than raising.
        rs = ruleset([rule(rule_id="r_off", enabled=False, action="not-a-real-action"), rule(rule_id="r_ok")])
        assert decide(rs).rule_id == "r_ok"

    def test_non_dict_rule_entry_raises(self):
        rs = ruleset(["not-a-rule-object", rule(rule_id="r_ok")])
        with pytest.raises(ValueError, match="object"):
            decide(rs)


class TestProdShapeFailClosedRegression:
    """Finding 1 (2026-08-21 review), the exact prod-shape scenario: an
    everyone-deny block on one account, ABOVE a broad wildcard allow, default
    deny. This is the live document's actual shape. A hand-edited
    malformation on the deny rule must never let the request fall through to
    the allow beneath it -- evaluate_request must RAISE, never return
    ``allow``, for every malformation variant."""

    ACCOUNT = "900000001002"

    MUTATIONS = [
        lambda r: r.update(action="Deny"),  # wrong case
        lambda r: r.__delitem__("action"),  # missing action
        lambda r: r.__delitem__("rule_id"),  # missing rule_id
        lambda r: r.update(enabled="true"),  # enabled not a bool
        lambda r: r.update(accounts=["*", 123]),  # mixed-garbage dimension
        lambda r: r.update(permissions="AdministratorAccess"),  # scalar, not a list
    ]
    MUTATION_IDS = [
        "wrong-case-action",
        "missing-action",
        "missing-rule_id",
        "enabled-string",
        "garbage-accounts",
        "scalar-permissions",
    ]

    def _document(self, deny_block: dict):
        return ruleset(
            [deny_block, rule(rule_id="r_allow", accounts=["*"], action="allow")],
            default_action="deny",
        )

    @pytest.mark.parametrize("mutate", MUTATIONS, ids=MUTATION_IDS)
    def test_malformed_deny_block_never_falls_through_to_the_allow(self, monkeypatch, mutate):
        deny_block = rule(rule_id="r_block", accounts=[self.ACCOUNT], action="deny")
        mutate(deny_block)
        rs = self._document(deny_block)
        with pytest.raises(ValueError):
            decide(rs, account_id=self.ACCOUNT, permission="AdminPermissions")

    @pytest.mark.parametrize("mutate", MUTATIONS, ids=MUTATION_IDS)
    def test_evaluate_request_raises_for_the_same_malformed_document(self, monkeypatch, mutate):
        # The pure-function pin above (decide == evaluate_ruleset) skips
        # everything evaluate_request does first, including
        # RulesetSnapshot.has_group_scoped_rules() ->
        # _any_enabled_rule_names_groups, which walks the SAME rule list
        # before the authoritative walk ever runs. This exercises the real
        # boundary end to end so a regression there (e.g. an AttributeError
        # instead of the documented ValueError) is caught here, not just at
        # the pure-function level.
        deny_block = rule(rule_id="r_block", accounts=[self.ACCOUNT], action="deny")
        mutate(deny_block)
        rs = self._document(deny_block)
        install(rs, monkeypatch)
        with pytest.raises(ValueError):
            policies.evaluate_request("dana@acme.example", "aws", self.ACCOUNT, "AdminPermissions")

    def test_evaluate_request_raises_valueerror_not_attributeerror_on_a_non_dict_rule(self, monkeypatch):
        # The discriminating case for _any_enabled_rule_names_groups's
        # non-dict guard: without it, this raises AttributeError (a probe
        # bug leaking out) instead of the documented ValueError (a
        # structural-defect raise) -- a caller that catches ValueError
        # specifically would let the AttributeError escape uncaught.
        rs = ruleset(["not-a-rule-object", rule(rule_id="r_allow", accounts=[self.ACCOUNT])])
        install(rs, monkeypatch)
        with pytest.raises(ValueError):
            policies.evaluate_request("dana@acme.example", "aws", self.ACCOUNT, "AdminPermissions")

    def test_picker_offers_nothing_for_the_same_malformed_document(self, monkeypatch):
        deny_block = rule(rule_id="r_block", accounts=[self.ACCOUNT], action="Deny")
        rs = self._document(deny_block)
        install(rs, monkeypatch)
        out = policies.eligible_permissions("dana@acme.example", "aws", self.ACCOUNT, ["AdminPermissions", "ReadOnly"])
        assert out == []


def install(rs, monkeypatch, group_ids=frozenset({G_SEC}), live=LIVE):
    """``group_ids=None`` means "no active SCIM row" -- it now patches the
    STRICT resolver's own read seam (``get_scim_user_by_email``), not
    ``_user_group_ids``, which ``evaluate_request`` no longer calls (Finding
    3: the evaluation path needs to tell "read failed" apart from "resolved,
    no active row", so it has its own resolver, ``_user_group_ids_strict``,
    that reads ``get_scim_user_by_email`` directly rather than delegating to
    ``_user_group_ids``)."""
    monkeypatch.setattr(policies, "get_ruleset", lambda: rs)
    monkeypatch.setattr(
        policies,
        "get_scim_user_by_email",
        lambda email: (
            {"email": email, "active": True, "group_ids": sorted(group_ids)} if group_ids is not None else None
        ),
    )
    monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: set(live))


class TestEvaluateRequestWiring:
    def test_check_eligibility_raises_on_deny(self, monkeypatch):
        install(ruleset([rule(rule_id="r_d", action="deny")]), monkeypatch)
        with pytest.raises(PolicyViolation):
            policies.check_eligibility("dana@acme.example", "aws", "111", "ReadOnly")

    def test_is_eligible_true_for_allow_and_require_approval(self, monkeypatch):
        for action in ("allow", "require_approval"):
            install(ruleset([rule(rule_id="r", action=action)]), monkeypatch)
            assert policies.is_eligible("dana@acme.example", "aws", "111", "ReadOnly") is True

    def test_missing_document_fails_closed_loudly(self, monkeypatch):
        install(None, monkeypatch)
        with pytest.raises(RuntimeError, match="migration"):
            policies.evaluate_request("dana@acme.example", "aws", "111", "ReadOnly")

    def test_read_failure_propagates_never_falls_open(self, monkeypatch):
        monkeypatch.setattr(policies, "get_ruleset", lambda: (_ for _ in ()).throw(RuntimeError("dynamo down")))
        with pytest.raises(RuntimeError, match="dynamo down"):
            policies.evaluate_request("dana@acme.example", "aws", "111", "ReadOnly")

    def test_a_group_lookup_failure_is_fail_closed_not_fail_open(self, monkeypatch):
        """Resurrects the deleted ``test_policies.py::TestStaleGroupIsFailClosed::
        test_a_group_lookup_failure_is_fail_closed_not_fail_open`` at the new
        seam. A group-scoped rule that cannot verify its groups must not let
        evaluation fall through to ``default_action`` -- EVEN when that
        default is "allow" -- because a directory read failure is not a
        legitimate basis for either an allow or a deny decision. It must
        raise, the same fail-closed class as an unreadable ruleset document,
        and ``check_eligibility`` (which never catches) must propagate it."""
        rs = ruleset([rule(rule_id="r_g", principal={"groups": [G_SEC], "users": []})], default_action="allow")
        monkeypatch.setattr(policies, "get_ruleset", lambda: rs)
        monkeypatch.setattr(
            policies, "get_scim_user_by_email", lambda email: {"email": email, "active": True, "group_ids": [G_SEC]}
        )
        monkeypatch.setattr(
            policies, "get_scim_group_ids", lambda *_a: (_ for _ in ()).throw(RuntimeError("dynamo down"))
        )
        with pytest.raises(RuntimeError, match="dynamo down"):
            policies.evaluate_request("dana@acme.example", "aws", "111", "ReadOnly")
        with pytest.raises(RuntimeError, match="dynamo down"):
            policies.check_eligibility("dana@acme.example", "aws", "111", "ReadOnly")

    def test_an_everyone_only_document_never_reads_live_groups(self, monkeypatch):
        """The lazy-read half of the fix: a document with no group-scoped
        rule must not pay (or be exposed to a failure from) a read nothing
        in it depends on."""
        rs = ruleset([rule(rule_id="r_e", principal={"everyone": True})])
        monkeypatch.setattr(policies, "get_ruleset", lambda: rs)
        monkeypatch.setattr(
            policies, "get_scim_user_by_email", lambda email: {"email": email, "active": True, "group_ids": []}
        )
        spy_calls = []
        monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: spy_calls.append(1) or set(LIVE))
        policies.evaluate_request("dana@acme.example", "aws", "111", "ReadOnly")
        assert spy_calls == []

    def test_a_stale_group_id_with_a_healthy_read_still_simply_does_not_match(self, monkeypatch):
        """Unchanged behavior: the read SUCCEEDING and returning a live set
        that does not include the stale id is not a failure at all -- the
        rule just does not match, and evaluation legitimately falls through."""
        rs = ruleset([rule(rule_id="r_g", principal={"groups": [G_GONE], "users": []})], default_action="deny")
        install(rs, monkeypatch, group_ids={G_GONE})
        assert policies.evaluate_request("dana@acme.example", "aws", "111", "ReadOnly").action == "deny"

    def test_a_requester_identity_read_failure_raises_even_under_default_allow(self, monkeypatch):
        """Finding 3: the twin of the group-read-failure fix, for the
        REQUESTER'S OWN identity read. ``_user_group_ids``/``user_group_ids``
        fold a read exception into the same ``None`` a missing/inactive user
        produces -- correct for their OTHER callers (core.workflows,
        scim_deprovision), but wrong for evaluation: if that folded ``None``
        reached the rule walk, it would fall through to ``default_action``
        exactly like the deleted group-read hole, and an "allow" default
        would PERMIT a request whose requester the platform could not even
        resolve. It must raise instead -- same fail-closed class as an
        unreadable ruleset document or a failed group-existence read."""
        rs = ruleset([rule(rule_id="r_e", principal={"everyone": True})], default_action="allow")
        monkeypatch.setattr(policies, "get_ruleset", lambda: rs)
        monkeypatch.setattr(
            policies, "get_scim_user_by_email", lambda email: (_ for _ in ()).throw(RuntimeError("dynamo down"))
        )
        with pytest.raises(RuntimeError, match="dynamo down"):
            policies.evaluate_request("dana@acme.example", "aws", "111", "ReadOnly")
        with pytest.raises(RuntimeError, match="dynamo down"):
            policies.check_eligibility("dana@acme.example", "aws", "111", "ReadOnly")

    def test_an_unresolvable_requester_denies_outright_before_the_rule_walk(self, monkeypatch):
        """Spec §4 step 1: "no active SCIM row ... -> deny", decided BEFORE
        the walk. A missing/inactive requester (a CLEAN read, not a
        failure) must deny even against an everyone-ALLOW rule and even
        under ``default_action="allow"`` -- and must not need the rule walk
        to get there at all, pinned by ``rule_id is None`` (no rule ever
        decided this; the pre-walk short-circuit did)."""
        rs = ruleset([rule(rule_id="r_e", principal={"everyone": True}, action="allow")], default_action="allow")
        install(rs, monkeypatch, group_ids=None)
        decision = policies.evaluate_request("dana@acme.example", "aws", "111", "ReadOnly")
        assert decision.action == "deny"
        assert decision.rule_id is None


class TestEligiblePermissionsOverRules:
    def test_filters_by_action_deny_only(self, monkeypatch):
        rs = ruleset(
            [
                rule(rule_id="r_ro", permissions=["ReadOnly"]),
                rule(rule_id="r_adm", permissions=["Admin"], action="require_approval"),
                rule(rule_id="r_bil", permissions=["Billing"], action="deny"),
            ]
        )
        install(rs, monkeypatch)
        out = policies.eligible_permissions("dana@acme.example", "aws", "111", ["ReadOnly", "Admin", "Billing"])
        assert out == ["ReadOnly", "Admin"]  # require_approval is still OFFERED

    def test_ruleset_read_failure_empties_the_picker(self, monkeypatch):
        monkeypatch.setattr(policies, "load_ruleset_snapshot", lambda: (_ for _ in ()).throw(RuntimeError("blip")))
        out = policies.eligible_permissions("dana@acme.example", "aws", "111", ["ReadOnly"])
        assert out == []  # UX path fails closed to empty, never raises into Slack

    def test_snapshot_reads_groups_at_most_once(self, monkeypatch):
        calls = []
        monkeypatch.setattr(
            policies,
            "get_scim_user_by_email",
            lambda email: calls.append(email) or {"email": email, "active": True, "group_ids": [G_SEC]},
        )
        snap = policies.RulesetSnapshot(ruleset([rule(rule_id="r", principal={"groups": [G_SEC], "users": []})]))
        monkeypatch.setattr(policies, "get_scim_group_ids", lambda *_a: LIVE)
        policies.eligible_permissions("d@o.io", "aws", "1", ["A", "B", "C"], snapshot=snap)
        assert len(calls) == 1

    def test_a_group_lookup_failure_empties_the_picker(self, monkeypatch):
        """The UX twin of ``TestEvaluateRequestWiring::
        test_a_group_lookup_failure_is_fail_closed_not_fail_open``: the
        boundary raises, but the picker must degrade gracefully to an empty
        offer rather than raising into Slack's ack budget."""
        rs = ruleset([rule(rule_id="r_g", principal={"groups": [G_SEC], "users": []})], default_action="allow")
        monkeypatch.setattr(policies, "get_ruleset", lambda: rs)
        monkeypatch.setattr(
            policies, "get_scim_user_by_email", lambda email: {"email": email, "active": True, "group_ids": [G_SEC]}
        )
        monkeypatch.setattr(
            policies, "get_scim_group_ids", lambda *_a: (_ for _ in ()).throw(RuntimeError("dynamo down"))
        )
        out = policies.eligible_permissions("dana@acme.example", "aws", "111", ["ReadOnly"])
        assert out == []

    def test_a_requester_identity_read_failure_empties_the_picker(self, monkeypatch):
        """The UX twin of ``TestEvaluateRequestWiring::
        test_a_requester_identity_read_failure_raises_even_under_default_allow``."""
        rs = ruleset([rule(rule_id="r_e", principal={"everyone": True})], default_action="allow")
        monkeypatch.setattr(policies, "get_ruleset", lambda: rs)
        monkeypatch.setattr(
            policies, "get_scim_user_by_email", lambda email: (_ for _ in ()).throw(RuntimeError("dynamo down"))
        )
        out = policies.eligible_permissions("dana@acme.example", "aws", "111", ["ReadOnly"])
        assert out == []

    def test_an_unresolvable_requester_sees_only_what_the_default_denies_to_everyone(self, monkeypatch):
        """The UX twin of ``TestEvaluateRequestWiring::
        test_an_unresolvable_requester_denies_outright_before_the_rule_walk``:
        a clean "no active row" resolution empties the picker exactly like a
        real DENY does for every candidate -- no exception, just an offer of
        nothing."""
        rs = ruleset([rule(rule_id="r_e", principal={"everyone": True}, action="allow")], default_action="allow")
        install(rs, monkeypatch, group_ids=None)
        out = policies.eligible_permissions("dana@acme.example", "aws", "111", ["ReadOnly", "Admin"])
        assert out == []


class TestSaveRuleset:
    def test_assigns_ids_preserves_created_at_bumps_version(self, monkeypatch):
        current = ruleset([dict(rule(rule_id="r_old"), created_at="2026-08-01T00:00:00+00:00")])
        current["version"] = 6
        written = {}
        monkeypatch.setattr(policies, "get_ruleset", lambda: current)
        monkeypatch.setattr(
            policies.policy_store,
            "put_ruleset_record",
            lambda item, *, expected_version: written.update(item=item, ev=expected_version),
        )
        result = policies.save_ruleset(
            "deny",
            [dict(rule(rule_id="r_old")), {k: v for k, v in rule().items() if k != "rule_id"}],
            expected_version=6,
            updated_by="alice@example.test",
        )
        assert written["ev"] == 6
        assert result["version"] == 7
        assert result["rules"][0]["created_at"] == "2026-08-01T00:00:00+00:00"
        assert result["rules"][1]["rule_id"].startswith("r_")
        assert result["updated_by"] == "alice@example.test"

    def test_expected_version_none_writes_version_one_without_reading_current(self, monkeypatch):
        """The first-ever save (no document exists yet): there is no current
        version to condition on, so no current-doc read happens at all, and
        the written version starts at 1."""
        written = {}
        get_ruleset_spy = []
        monkeypatch.setattr(policies, "get_ruleset", lambda: get_ruleset_spy.append(1) or None)
        monkeypatch.setattr(
            policies.policy_store,
            "put_ruleset_record",
            lambda item, *, expected_version: written.update(item=item, ev=expected_version),
        )
        result = policies.save_ruleset(
            "deny",
            [dict(rule(rule_id="r_new"))],
            expected_version=None,
            updated_by="alice@example.test",
        )
        assert get_ruleset_spy == []
        assert written["ev"] is None
        assert result["version"] == 1
