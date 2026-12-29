"""Spec 4.5 flag bullets, plus the kill-switch table's wiring.

Text scans, not hcl2: python-hcl2 is not installed in this repo's venv and
every existing module in tests/terraform/ is a bounded text scan. The two
rules those modules bought with defects apply here verbatim -- comments are
stripped before any source-text assertion, and every per-resource search is
bounded to that resource's block. See tests/terraform/_hcl.py's module
docstring for both rules, and tests/terraform/test_github_jit_deploy.py's
docstring for the concrete near-misses that motivated them.

The helpers come from the shared tests/terraform/_hcl.py rather than being
redeclared here: its ``block`` is brace-depth, quote- and heredoc-aware,
where a local split-at-the-next-``resource`` cut leaks any ``data``,
``output`` or ``locals`` block that happens to sit between this resource and
the next one into the returned body.
"""

import re

from tests.terraform._hcl import TERRAFORM_DIR
from tests.terraform._hcl import all_tf_text as _all_tf
from tests.terraform._hcl import block as _block
from tests.terraform._hcl import env_block as _env_block
from tests.terraform._hcl import env_names as _env_names
from tests.terraform._hcl import no_comments as _no_comments
from tests.terraform._hcl import policy_statements as _policy_statements
from tests.terraform._hcl import tf_text as _tf
from tests.terraform._hcl import variable_block as _variable_block


class TestKillSwitchTable:
    def _table(self) -> str:
        return _no_comments(_block(_tf("kill_switches.tf"), "aws_dynamodb_table", "kill_switches"))

    def test_table_is_named_and_on_demand(self):
        block = self._table()
        assert 'name         = "CloudAccess-KillSwitches"' in block
        assert 'billing_mode = "PAY_PER_REQUEST"' in block

    def test_partition_key_is_flag_name_as_a_string(self):
        block = self._table()
        assert 'hash_key     = "flag_name"' in block
        attribute = block.split("attribute {", maxsplit=1)[1].split("}", maxsplit=1)[0]
        assert 'name = "flag_name"' in attribute
        assert 'type = "S"' in attribute

    def test_no_range_key_and_no_secondary_index(self):
        """The reader Scans the whole table. A range key or a GSI would imply a
        query pattern that does not exist and would cost writes."""
        block = self._table()
        assert "range_key" not in block
        assert "global_secondary_index" not in block

    def test_pitr_sse_and_deletion_protection_are_on(self):
        """Follows github_jit.tf's stricter convention (its four tables all carry
        the same three), NOT dynamodb.tf's older tables which carry none. This
        table decides whether a lane is live -- losing it or having it silently
        deleted is an availability event."""
        block = self._table()
        pitr = block.split("point_in_time_recovery {", maxsplit=1)[1].split("}", maxsplit=1)[0]
        assert "enabled = true" in pitr
        sse = block.split("server_side_encryption {", maxsplit=1)[1].split("}", maxsplit=1)[0]
        assert "enabled = true" in sse
        assert "deletion_protection_enabled = true" in block

    def test_the_table_carries_tags(self):
        """FIRST TABLE IN THIS REPO WITH TAGS. No tag convention exists today --
        no aws_dynamodb_table anywhere sets `tags`, and domains.tf:27 is the only
        `tags` block in the whole directory, on an unrelated resource type. These
        three keys are this table's, and a later convention may supersede them."""
        block = self._table()
        tags = block.split("tags = {", maxsplit=1)[1].split("}", maxsplit=1)[0]
        assert re.search(r'Name\s*=\s*"CloudAccess-KillSwitches"', tags)
        assert re.search(r'Component\s*=\s*"release-engineering"', tags)
        assert re.search(r'ManagedBy\s*=\s*"terraform"', tags)


def test_config_maps_the_logical_table_name():
    from src.config import TABLE_DEFAULTS, TABLE_MAP

    assert TABLE_MAP["kill_switches"] == "KILL_SWITCHES_TABLE"
    assert TABLE_DEFAULTS["kill_switches"] == "CloudAccess-KillSwitches"


def test_the_default_matches_the_terraform_name():
    """A drift between the HCL name and the Python default is invisible until a
    Lambda deploys without the env var and silently Scans a table that does not
    exist -- which the cache treats as a read failure and answers 'not killed'."""
    from src.config import TABLE_DEFAULTS

    block = _no_comments(_block(_tf("kill_switches.tf"), "aws_dynamodb_table", "kill_switches"))
    assert f'name         = "{TABLE_DEFAULTS["kill_switches"]}"' in block


#: Every aws_lambda_function that runs the SHARED application image, by
#: terraform resource name, paired with the file it lives in.
#:
#: The standalone workers are excluded deliberately and asserted BY
#: NAME below, so it reads as a decision rather than as a function someone
#: forgot:
#:
#: - aws_lambda_function.deploy_hook (deploy_hook.tf) is Plan 3's CodeDeploy
#:   readiness hook: a zip on the managed runtime with no application code at
#:   all, so there is nothing in it that could consult a kill switch.
FUNCTIONS_WITH_FLAGS = (
    ("main", "lambda.tf"),
    ("revoke", "lambda.tf"),
    ("api", "api_v1.tf"),
    ("agent_vend", "agent_vending.tf"),
    ("grant_worker", "grant_worker.tf"),
    ("slack_boundary", "trusted_authority.tf"),
    ("github_broker_grant", "github_jit.tf"),
    ("github_broker_revoke", "github_jit.tf"),
    ("github_broker_sync", "github_jit.tf"),
    ("github_team_broker_grant", "github_jit.tf"),
    ("github_team_broker_revoke", "github_jit.tf"),
    ("github_sync", "github_jit.tf"),
    ("github_authority", "github_jit.tf"),
    ("github_grant_worker", "github_jit.tf"),
    ("github_team_grant_worker", "github_jit.tf"),
    ("github_revoke_worker", "github_jit.tf"),
    ("github_team_revoke_worker", "github_jit.tf"),
    ("github_reconcile", "github_jit.tf"),
    ("oci_lane", "oci_lane.tf"),
    ("gcp_lane", "gcp_lane.tf"),
    ("azure_lane", "azure_lane.tf"),
)

#: Standalone workers excluded by name, paired with its file. Kept beside
#: FUNCTIONS_WITH_FLAGS because the set-equality test below needs the union of
#: the two to be EVERY aws_lambda_function in the configuration.
FUNCTIONS_WITHOUT_FLAGS = (
    ("deploy_hook", "deploy_hook.tf"),
    ("access_reviews", "access_reviews.tf"),
    ("siem", "siem.tf"),
)


def _declared_lambda_functions() -> dict[str, str]:
    """Every ``aws_lambda_function`` resource name in the root module, mapped
    to the file that declares it, DERIVED from the .tf files.

    Derived rather than hardcoded so a new function cannot be added
    without either being projected onto or being excluded by name -- a
    hardcoded count would go stale silently and leave the new function's
    flags permanently un-killable.

    Comment-stripped first (RULE 1): this configuration's comments name
    resources at length, and an un-stripped scan invents functions out of
    prose. The name character class includes ``-``: terraform resource names
    may contain a hyphen, and a ``\\w+``-only scan would not see such a
    function at all -- leaving the count unchanged, set equality passing, and the
    new function's flags silently un-killable.
    """
    found: dict[str, str] = {}
    for filename, text in _all_tf().items():
        for name in re.findall(r'resource\s+"aws_lambda_function"\s+"([\w-]+)"', _no_comments(text)):
            found[name] = filename
    return found


class TestTheFunctionInventoryIsComplete:
    def test_every_declared_function_is_either_projected_onto_or_excluded_by_name(self):
        """Set equality, not a count: the failure this catches is a NEW Lambda
        that nobody added to either tuple, whose flags would then be
        un-killable while every other test in this class still passed."""
        declared = _declared_lambda_functions()
        assert len(declared) == 24, sorted(declared)

        accounted = {name for name, _ in FUNCTIONS_WITH_FLAGS} | {name for name, _ in FUNCTIONS_WITHOUT_FLAGS}
        assert set(declared) == accounted, (
            "a declared aws_lambda_function is in neither FUNCTIONS_WITH_FLAGS nor "
            f"FUNCTIONS_WITHOUT_FLAGS (or vice versa): {sorted(set(declared) ^ accounted)}"
        )

    def test_the_tuples_name_the_file_each_function_actually_lives_in(self):
        """A wrong filename would make _env_block read a DIFFERENT resource of
        the same name, or raise -- both hide the real state of the function."""
        declared = _declared_lambda_functions()
        for name, filename in FUNCTIONS_WITH_FLAGS + FUNCTIONS_WITHOUT_FLAGS:
            assert declared[name] == filename, f"{name} lives in {declared[name]}, not {filename}"

    def test_twenty_one_functions_carry_the_flags(self):
        """Pins the split the spec states (21 of 24, with three standalone workers), so a deletion from
        FUNCTIONS_WITH_FLAGS cannot pass by moving the name into the excluded
        tuple without that showing up here."""
        assert len(FUNCTIONS_WITH_FLAGS) == 21
        assert FUNCTIONS_WITHOUT_FLAGS == (
            ("deploy_hook", "deploy_hook.tf"),
            ("access_reviews", "access_reviews.tf"),
            ("siem", "siem.tf"),
        )


class TestKillSwitchesTableIsOnEveryFunction:
    def test_every_shared_image_function_gets_the_table_name(self):
        missing = [
            name
            for name, tf_file in FUNCTIONS_WITH_FLAGS
            if "KILL_SWITCHES_TABLE" not in _env_names(_tf(tf_file), name)
        ]
        assert missing == [], (
            "these functions cannot read the kill-switch table, so every flag "
            f"on them is permanently un-killable: {missing}"
        )

    def test_the_value_is_the_table_resource_and_not_a_literal(self):
        """A literal drifts silently if the table is ever renamed; a reference
        cannot. Matched as a whole assignment rather than by substring so a
        name that merely appears inside some other value cannot satisfy it."""
        for name, tf_file in FUNCTIONS_WITH_FLAGS:
            env = _env_block(_tf(tf_file), name)
            assert re.search(
                r"^\s*KILL_SWITCHES_TABLE\s*=\s*aws_dynamodb_table\.kill_switches\.name\s*$",
                env,
                re.MULTILINE,
            ), f"{name} does not assign KILL_SWITCHES_TABLE from the table resource"

    def test_siem_has_only_destination_references(self):
        assert _env_names(_tf("siem.tf"), "siem") == {"HOST", "SECRET_ARN"}

    def test_standalone_reviews_have_no_flags(self):
        assert _env_names(_tf("access_reviews.tf"), "access_reviews") == {"REQUESTS", "REVIEWS", "REVIEWERS"}

    def test_the_deploy_hook_is_deliberately_excluded(self):
        """Plan 3's CodeDeploy readiness hook: a zip on the managed runtime
        carrying no application code, so it consults no flag and needs no
        table."""
        assigned = _env_names(_tf("deploy_hook.tf"), "deploy_hook")
        assert assigned, "the scan found no variables at all -- this exclusion would pass vacuously"
        assert "KILL_SWITCHES_TABLE" not in assigned
        assert not [name for name in assigned if name.startswith("FLAG_")]


#: The kill-switch grant, exactly. Set equality, not membership: a role that
#: also held PutItem on this table turns a subtract-only operational store
#: into something a compromised function can flip.
KILL_SWITCH_ACTIONS = frozenset({"dynamodb:Scan", "dynamodb:DescribeTable"})

KILL_SWITCH_TABLE_REF = "aws_dynamodb_table.kill_switches.arn"


def _role_of_function(name: str, filename: str) -> str:
    """The ``aws_iam_role`` resource name one Lambda runs as, DERIVED from its
    own bounded, comment-stripped block.

    Derived rather than hardcoded because the mapping is what the grant is
    FOR: a hardcoded table that drifts from the configuration would assert
    the grant onto a role no function uses and leave the real one un-killable.
    """
    body = _block(_no_comments(_tf(filename)), "aws_lambda_function", name)
    match = re.search(r"^\s*role\s*=\s*aws_iam_role\.([\w-]+)(?:\[0\]|\[each\.key\])?\.arn", body, re.MULTILINE)
    assert match, f"{name} declares no `role = aws_iam_role.<x>.arn`"
    return match.group(1)


def _policies_attached_to(role: str) -> list[str]:
    """Every ``aws_iam_role_policy`` body attached to one role, anywhere in
    the configuration.

    AGGREGATED ACROSS FILES AND RESOURCES ON PURPOSE. Several of these roles
    carry more than one inline policy (api_role carries four,
    slack_boundary_exec four, github_sync_exec three), and they are spread
    over iam.tf, boundary_api_keys.tf, admin_write_cutover.tf,
    trusted_authority.tf and github_jit.tf. "Exactly one statement per role"
    is only meaningful over the union; checking a single hand-picked policy
    resource would miss a duplicate grant added to a sibling policy.
    """
    bodies = []
    for text in _all_tf().values():
        stripped = _no_comments(text)
        for policy_name in re.findall(r'resource\s+"aws_iam_role_policy"\s+"([\w-]+)"', stripped):
            body = _block(stripped, "aws_iam_role_policy", policy_name)
            if re.search(
                rf"^\s*role\s*=\s*aws_iam_role\.{re.escape(role)}(?:\[0\]|\[each\.key\])?\.(?:id|name)\b", body, re.MULTILINE
            ):
                bodies.append(body)
    return bodies


def _kill_switch_statements_of(role: str) -> list[str]:
    """The statements naming the kill-switch table across ALL of a role's
    policies, split by brace depth (``policy_statements``), never by the
    indentation the statements happen to carry today."""
    found = []
    for body in _policies_attached_to(role):
        for statement in _policy_statements(body):
            if KILL_SWITCH_TABLE_REF in statement:
                found.append(statement)
    return found


def _quoted_actions(statement: str) -> set[str]:
    """The ``Action = [...]`` entries of one statement, as a set.

    Bounded to the Action assignment rather than scanned over the whole
    statement: an action-shaped string appearing in a ``Condition`` would
    otherwise be counted as granted.
    """
    match = re.search(r"Action\s*=\s*\[([^\]]*)\]", statement)
    assert match, f"statement declares no `Action = [...]` list: {statement!r}"
    return set(re.findall(r'"([^"]+)"', match.group(1)))


def _resource_refs(statement: str) -> list[str]:
    match = re.search(r"Resource\s*=\s*\[([^\]]*)\]", statement)
    assert match, f"statement declares no `Resource = [...]` list: {statement!r}"
    return [item.strip() for item in match.group(1).split(",") if item.strip()]


class TestKillSwitchIamIsReadOnlyAndEverywhere:
    """Spec 4.4: 'Lambda roles get dynamodb:Scan only.'

    Two failure modes, and both are silent. A role WITHOUT the grant reads the
    table as an AccessDeniedException, which src/core/kill_switches.py treats
    as a read failure and answers 'not killed' -- an un-killable function that
    looks healthy. A role WITH write actions on this table turns an operational
    subtract-only store into something a compromised Lambda can flip.

    Asserted PER ROLE, not per statement-in-the-file. The 14 functions map to
    14 distinct roles today, but nothing in the configuration guarantees that:
    if two functions were ever put on one role, a count of statements would
    demand a duplicate statement inside one policy (invalid) while a per-role
    check stays correct either way.
    """

    def test_the_fifteen_functions_resolve_to_roles(self):
        roles = {name: _role_of_function(name, f) for name, f in FUNCTIONS_WITH_FLAGS}

        assert len(roles) == len(FUNCTIONS_WITH_FLAGS)
        assert all(roles.values()), sorted(roles)

    def test_every_flagged_function_role_carries_exactly_one_grant(self):
        """One statement. Not zero (un-killable), not two (a duplicate inside
        one policy is invalid HCL intent and hides which one the plan shows)."""
        assert FUNCTIONS_WITH_FLAGS
        for name, filename in FUNCTIONS_WITH_FLAGS:
            role = _role_of_function(name, filename)
            statements = _kill_switch_statements_of(role)
            assert len(statements) == 1, (
                f"{name} runs as aws_iam_role.{role}, which carries {len(statements)} kill-switch statements, not 1"
            )

    def test_every_grant_is_exactly_scan_and_describetable(self):
        """Set equality. A denylist of write verbs cannot see the action
        nobody thought to forbid."""
        assert FUNCTIONS_WITH_FLAGS
        for name, filename in FUNCTIONS_WITH_FLAGS:
            role = _role_of_function(name, filename)
            statements = _kill_switch_statements_of(role)
            assert statements, name
            for statement in statements:
                assert _quoted_actions(statement) == set(KILL_SWITCH_ACTIONS), (
                    f"{name} ({role}) grants {sorted(_quoted_actions(statement))}"
                )
                assert re.search(r'Effect\s*=\s*"Allow"', statement), name

    def test_every_grant_names_the_kill_switch_table_and_nothing_else(self):
        """The arn must appear ONLY in a statement whose Resource list is that
        one table. Folding it into an existing read/write statement -- the easy
        edit -- would hand the writes on that statement to this table too."""
        assert FUNCTIONS_WITH_FLAGS
        for name, filename in FUNCTIONS_WITH_FLAGS:
            role = _role_of_function(name, filename)
            statements = _kill_switch_statements_of(role)
            assert statements, name
            for statement in statements:
                assert _resource_refs(statement) == [KILL_SWITCH_TABLE_REF], (
                    f"{name} ({role}) scopes the grant to {_resource_refs(statement)}"
                )

    def test_the_excluded_functions_roles_hold_no_grant(self):
        """deploy_hook carries no KILL_SWITCHES_TABLE (Task 2), so a Scan
        grant on its role would be access with no reader."""
        assert FUNCTIONS_WITHOUT_FLAGS
        for name, filename in FUNCTIONS_WITHOUT_FLAGS:
            role = _role_of_function(name, filename)
            assert _kill_switch_statements_of(role) == [], (
                f"{name} runs as aws_iam_role.{role}, which must hold no kill-switch grant"
            )

    def test_no_role_outside_the_flagged_set_references_the_table(self):
        """The whole-configuration total. A grant landing on a role that backs
        no flagged function -- a scheduler, a CI role, a broker's sibling --
        is invisible to the per-role loops above."""
        total = 0
        for text in _all_tf().values():
            stripped = _no_comments(text)
            for policy_name in re.findall(r'resource\s+"aws_iam_role_policy"\s+"([\w-]+)"', stripped):
                body = _block(stripped, "aws_iam_role_policy", policy_name)
                total += sum(1 for s in _policy_statements(body) if KILL_SWITCH_TABLE_REF in s)
        expected = len({_role_of_function(n, f) for n, f in FUNCTIONS_WITH_FLAGS})
        assert total == expected, (
            f"{total} kill-switch statements exist across the configuration, but only "
            f"{expected} distinct flagged-function roles need one"
        )

    def test_every_reference_to_the_table_arn_is_one_of_those_grants(self):
        """The whole-configuration equality, and the only check here with no
        empty-collection escape.

        ``aws_iam_policy`` (standalone, attachable) is one other shape a grant
        could take and is invisible to every scan above, which reads only
        ``aws_iam_role_policy`` -- but so are ``data.aws_iam_policy_document``,
        a ``locals`` fragment, and an ``output``. Counting raw occurrences of
        the table's arn across every .tf file and requiring the total to equal
        the statements found INSIDE role policies closes all of them at once,
        rather than enumerating the shapes anyone happened to think of.
        """
        whole = "\n".join(_no_comments(text) for text in _all_tf().values())
        references = whole.count(KILL_SWITCH_TABLE_REF)
        expected = len({_role_of_function(n, f) for n, f in FUNCTIONS_WITH_FLAGS})

        assert references == expected, (
            f"the kill-switch table arn is referenced {references} times across the "
            f"configuration but only {expected} role grants should name it -- the extra "
            "reference is in a shape the per-role scan cannot see (aws_iam_policy, a "
            "policy_document data source, locals or an output)"
        )


# ---------------------------------------------------------------------------
# Task 10: the flag_<name> variables and the FLAG_* projection.
# ---------------------------------------------------------------------------

#: The two count-gate flags, paired with the github_jit.tf functions whose own
#: `count` they gate, and onto which they are projected anyway (Decision 3).
#:
#: NOT derived from a manifest, unlike every other projection below: the six
#: JIT entrypoints are not in src.core.manifest.ENTRYPOINT_MODULES (they are
#: count-gated and not deployed), so there is no MANIFEST.flags_read to derive
#: from. Inside ``github_grant_worker`` both values are tautologically "true"
#: -- the function only exists when its own gates are on -- and are projected
#: so the readiness action and these contracts see every rollout flag
#: uniformly, with no terraform-only exemption attribute to keep in sync.
#:
#: ``github_authority`` is DIFFERENT (Task 19a / spec 6.3 I5): its `count` is
#: gated on `github_jit.workers_enabled` alone, but `github_jit.grant_enabled`
#: is ALSO projected onto it -- NOT tautologically, because the authority
#: keeps running (signing) with granting off, and this function's OWN HANDLER
#: reads the value at runtime to decide whether to mint new authorizations
#: (that handler gate lands in Task 19b; the env projection lands now so the
#: later read does not regress this contract). A grant-lane outage that never
#: reaches the authority's own env would otherwise be invisible to it.
COUNT_GATE_PROJECTION = {
    "github_authority": ("github_jit.workers_enabled", "github_jit.grant_enabled"),
    "github_grant_worker": ("github_jit.workers_enabled", "github_jit.grant_enabled"),
    # Gated on both switches, but reads only the grant one at runtime.
    "github_team_grant_worker": ("github_jit.grant_enabled",),
}

#: Flags projected onto a github_jit.tf function that gate NO count: a runtime
#: read only. Kept apart from COUNT_GATE_PROJECTION, which is named for the two
#: count gates. ``github_jit.multi_org_picker`` is read by the authority and the
#: grant worker, and ``github_jit.team_requests`` by the authority and the team
#: grant worker; none of them has a MANIFEST to derive it from.
FLAG_ONLY_PROJECTION = {
    "github_authority": ("github_jit.multi_org_picker", "github_jit.team_requests"),
    "github_grant_worker": ("github_jit.multi_org_picker",),
    "github_team_grant_worker": ("github_jit.team_requests",),
}

#: The six rollout flags' terraform variable names. Hand written for the same
#: reason test_release_contracts.FUTURE_FLAG_VARIABLES is: deriving it by
#: calling the snake-casing helper would make the set-equality check below
#: tautological and launder a typo in the convention into agreement.
ROLLOUT_VARIABLES = {
    "provider.revoke_via_worker": "flag_provider_revoke_via_worker",
    "provider.grant_via_worker": "flag_provider_grant_via_worker",
    "provider.aws_gov": "flag_provider_aws_gov",
    "provider.oci": "flag_provider_oci",
    "provider.gcp": "flag_provider_gcp",
    "provider.azure_primary": "flag_provider_azure_primary",
    "provider.azure_dev": "flag_provider_azure_dev",
    "provider.azure_research": "flag_provider_azure_research",
    "slack.account_scoped_permission_picker": "flag_slack_account_scoped_permission_picker",
    "requests.replace_automated_pending": "flag_requests_replace_automated_pending",
    "requests.refuse_recent_identical_grant": "flag_requests_refuse_recent_identical_grant",
    "github_jit.accept_requests": "flag_github_jit_accept_requests",
    "github_jit.workers_enabled": "flag_github_jit_workers_enabled",
    "revoke.expiry_verify_close": "flag_revoke_expiry_verify_close",
    "revoke.expiry_retry": "flag_revoke_expiry_retry",
    "revoke.expiry_sweep": "flag_revoke_expiry_sweep",
    "revoke.expiry_sweep_auto_revoke": "flag_revoke_expiry_sweep_auto_revoke",
    "revoke.coverage_truncation_holds": "flag_revoke_coverage_truncation_holds",
    "agent_sessions.close_expired": "flag_agent_sessions_close_expired",
    "lanes.gcp_prune_expired_bindings": "flag_lanes_gcp_prune_expired_bindings",
    "revoke.tencent_absent_codes": "flag_revoke_tencent_absent_codes",
    "revoke.alicloud_exact_absent_codes": "flag_revoke_alicloud_exact_absent_codes",
    "revoke.aws_confirm_deletion": "flag_revoke_aws_confirm_deletion",
    "grants.keep_schedule_on_decline": "flag_grants_keep_schedule_on_decline",
    "console.roles": "flag_console_roles",
    "api_keys.revoke_on_offboarding": "flag_api_keys_revoke_on_offboarding",
    "grants.create_conflict_retry": "flag_grants_create_conflict_retry",
    "grants.refuse_permanent_roles": "flag_grants_refuse_permanent_roles",
    "github_jit.grant_enabled": "flag_github_jit_grant_enabled",
    "github_jit.multi_org_picker": "flag_github_jit_multi_org_picker",
    "github_jit.web_requests": "flag_github_jit_web_requests",
    "github_jit.mcp_requests": "flag_github_jit_mcp_requests",
    "github_jit.team_requests": "flag_github_jit_team_requests",
    "slack.account_search_projection": "flag_slack_account_search_projection",
    "sync.provider_role_catalogs": "flag_sync_provider_role_catalogs",
    "sandbox.leases": "flag_sandbox_leases",
}


def _rollout_flags():
    from src.core.flags import FLAGS

    return [flag for flag in FLAGS.values() if flag.tier == "rollout"]


class TestEveryRolloutFlagHasABoolVariableDefaultFalse:
    """Spec 4.5: every rollout flag has a terraform variable with default
    false and is projected to at least one function."""

    def test_the_variable_map_covers_exactly_the_rollout_tier(self):
        flags = {flag.name for flag in _rollout_flags()}
        assert flags, "no rollout-tier flags -- every check in this class would be vacuous"
        assert set(ROLLOUT_VARIABLES) == flags, "a rollout flag was added or removed without updating ROLLOUT_VARIABLES"

    def test_each_has_a_variable(self):
        variables = _no_comments(_tf("variables.tf"))
        missing = [
            flag.name
            for flag in _rollout_flags()
            if not re.search(rf'variable\s+"{ROLLOUT_VARIABLES[flag.name]}"\s*\{{', variables)
        ]
        assert missing == [], missing

    def test_each_variable_is_a_bool_defaulting_false(self):
        """Matched by regex, not by the exact column alignment `terraform fmt`
        happens to produce today: a realigned block is not a contract change."""
        assert _rollout_flags()
        for flag in _rollout_flags():
            body = _variable_block(_tf("variables.tf"), ROLLOUT_VARIABLES[flag.name])
            assert re.search(r"type\s*=\s*bool", body), flag.name
            assert re.search(r"default\s*=\s*false", body), flag.name

    def test_no_kill_tier_flag_has_a_terraform_variable(self):
        """A kill-tier flag's rollout value is always True by construction. A
        variable for it would be a second, contradictory source of truth that
        `make kill` could not see."""
        from src.core.flags import FLAGS

        variables = _no_comments(_tf("variables.tf"))
        kill_flags = [flag for flag in FLAGS.values() if flag.tier == "kill"]
        assert kill_flags, "no kill-tier flags -- this exclusion would pass vacuously"
        for flag in kill_flags:
            assert flag.default is True, flag.name
            variable = "flag_" + flag.name.replace(".", "_")
            assert not re.search(rf'variable\s+"{variable}"\s*\{{', variables), flag.name


class TestTheProjectionMatchesTheManifests:
    'Testtheprojectionmatchesthemanifests.'

    def _manifest_expectation(self):
        from src.core.flags import env_var_name
        from src.core.manifest import all_manifests
        from tests.terraform.test_entrypoint_manifests import TERRAFORM_FUNCTIONS

        manifests = all_manifests()
        return {
            resource: (filename, {env_var_name(name) for name in manifests[dotted].flags_read})
            for dotted, (filename, resource) in TERRAFORM_FUNCTIONS.items()
        }

    def test_each_shared_image_function_declares_exactly_its_manifests_flags(self):
        expectation = self._manifest_expectation()
        assert any(expected for _, expected in expectation.values()), (
            "no manifest declares flags_read -- this contract is untested, not satisfied"
        )
        for resource, (filename, expected) in expectation.items():
            declared = {name for name in _env_names(_tf(filename), resource) if name.startswith("FLAG_")}
            assert declared == expected, f"{resource}: declares {sorted(declared)}, manifest wants {sorted(expected)}"

    def test_each_projection_uses_tostring_of_its_own_variable(self):
        """tostring(var.flag_x), never a literal and never another flag's
        variable. A crossed wire here is invisible in review and silent in
        production."""
        from src.core.flags import env_var_name

        checked = 0
        for resource, (filename, expected) in self._manifest_expectation().items():
            env = _env_block(_tf(filename), resource)
            for flag_name, variable in ROLLOUT_VARIABLES.items():
                env_var = env_var_name(flag_name)
                if env_var not in expected:
                    continue
                checked += 1
                assert re.search(rf"^\s*{env_var}\s*=\s*tostring\(var\.{variable}\)\s*$", env, re.MULTILINE), (
                    f"{resource}/{flag_name} is not tostring(var.{variable})"
                )
        assert checked, "no projection was checked -- this contract is untested, not satisfied"

    def test_the_count_gated_functions_carry_their_own_gates(self):
        """The two count gates have no manifest to derive from (the JIT
        entrypoints are not in ENTRYPOINT_MODULES), so they are pinned here
        by name against the github_jit.tf function blocks they gate."""
        from src.core.flags import env_var_name

        assert COUNT_GATE_PROJECTION
        assert set(FLAG_ONLY_PROJECTION) <= set(COUNT_GATE_PROJECTION)
        for resource, count_gates in COUNT_GATE_PROJECTION.items():
            flag_names = count_gates + FLAG_ONLY_PROJECTION.get(resource, ())
            env = _env_block(_tf("github_jit.tf"), resource)
            declared = {n for n in _env_names(_tf("github_jit.tf"), resource) if n.startswith("FLAG_")}
            expected = {env_var_name(name) for name in flag_names}
            assert declared == expected, (
                f"{resource}: declares {sorted(declared)}, its own count gates are {sorted(expected)}"
            )
            for flag_name in flag_names:
                env_var = env_var_name(flag_name)
                variable = ROLLOUT_VARIABLES[flag_name]
                assert re.search(rf"^\s*{env_var}\s*=\s*tostring\(var\.{variable}\)\s*$", env, re.MULTILINE), (
                    f"{resource} does not project {env_var} from var.{variable}"
                )

    def test_every_rollout_flag_is_projected_onto_at_least_one_function(self):
        """A variable nobody projects cannot change anything, and a reviewer
        flipping it would get a green apply and no effect."""
        from src.core.flags import env_var_name

        assert _rollout_flags()
        projected = set()
        for name, tf_file in FUNCTIONS_WITH_FLAGS:
            projected |= {n for n in _env_names(_tf(tf_file), name) if n.startswith("FLAG_")}
        for flag in _rollout_flags():
            assert env_var_name(flag.name) in projected, f"{flag.name} projects to no function"


class TestTheGrantWorkerTernaryKeepsTheAliasForm:
    """P4-R9. The seam variable is renamed, but the VALUE stays Plan 3's
    published-alias form. Reverting it to the bare function name would point
    every invoke at $LATEST -- unversioned, unshiftable by CodeDeploy, and
    invisible to a rollback."""

    TERNARY = (
        r"GRANT_WORKER_FUNCTION_NAME\s*=\s*var\.flag_provider_grant_via_worker\s*\?\s*"
        r'"\$\{aws_lambda_alias\.grant_worker_live\.function_name\}:live"\s*:\s*""'
    )

    def test_main_and_api_both_keep_the_live_alias_ternary(self):
        for resource, tf_file in (("main", "lambda.tf"), ("api", "api_v1.tf")):
            env = _env_block(_tf(tf_file), resource)
            assert re.search(self.TERNARY, env), (
                f"{resource}'s GRANT_WORKER_FUNCTION_NAME is not the :live alias ternary "
                "driven by var.flag_provider_grant_via_worker"
            )

    def test_neither_uses_the_bare_function_name(self):
        """The specific regression: `aws_lambda_function.grant_worker.function_name`
        resolves to an unqualified name, which invokes $LATEST."""
        for resource, tf_file in (("main", "lambda.tf"), ("api", "api_v1.tf")):
            env = _env_block(_tf(tf_file), resource)
            line = next(line for line in env.splitlines() if "GRANT_WORKER_FUNCTION_NAME" in line)
            assert "aws_lambda_function.grant_worker.function_name" not in line, line.strip()


class TestTheOldVariableNamesAreGone:
    """A half-migrated tree is the worst state: an old variable still in
    tfvars silently does nothing while the new one takes its default false,
    which for two of these five means turning a LIVE seam off."""

    OLD = (
        "provider_revoke_via_worker",
        "enable_grant_worker_seam",
        "github_jit_workers_enabled",
        "github_jit_accept_requests",
        "github_jit_grant_enabled",
    )

    def _all_hcl(self) -> str:
        return "\n".join(_no_comments(text) for text in _all_tf().values())

    def test_no_old_variable_is_declared(self):
        variables = _no_comments(_tf("variables.tf"))
        assert self.OLD
        for old in self.OLD:
            assert not re.search(rf'variable\s+"{old}"\s*\{{', variables), old

    def test_no_old_variable_is_referenced(self):
        """`var.flag_provider_revoke_via_worker` CONTAINS `provider_revoke_via_worker`
        as a substring, but never immediately after `var.` -- the prefix sits
        between them -- so anchoring the match to `var.<old>` is what
        distinguishes a real stale reference from the new name."""
        text = self._all_hcl()
        assert self.OLD
        for old in self.OLD:
            assert not re.search(rf"var\.{old}\b", text), old

    def test_no_old_name_survives_in_tfvars(self):
        tfvars = _no_comments((TERRAFORM_DIR / "terraform.tfvars.example").read_text())
        assert self.OLD
        for old in self.OLD:
            assert not re.search(rf"(?<!flag_)\b{old}\s*=", tfvars), old


def test_no_old_env_var_name_survives():
    """The old env KEYS are gone from every function's environment.

    Matched as an assignment KEY with a negative lookbehind rather than as a
    bare substring: the new names CONTAIN the old ones
    (FLAG_PROVIDER_REVOKE_VIA_WORKER contains PROVIDER_REVOKE_VIA_WORKER), so a
    substring scan could never pass. A stale key left behind would be read by
    nothing after Task 11 moved the readers onto FLAG_* -- a variable an
    operator could flip during an incident to no effect at all.
    """
    text = "\n".join(_no_comments(t) for t in _all_tf().values())
    old_names = ("PROVIDER_REVOKE_VIA_WORKER", "GITHUB_JIT_ACCEPT_REQUESTS")
    assert old_names
    for old_env in old_names:
        assert not re.search(rf"(?<!FLAG_){old_env}\s*=", text), old_env


def test_public_example_enables_worker_paths_but_no_provider_intake():
    sample = _no_comments((TERRAFORM_DIR / "terraform.tfvars.example").read_text())
    assert re.search(r"^jit_providers\s*=\s*\[\]", sample, re.M)
    for verb in ("grant", "revoke"):
        assert re.search(rf"^flag_provider_{verb}_via_worker\s*=\s*true", sample, re.M)
    for flag in ("provider_oci", "provider_gcp", "provider_aws_gov", "github_jit_workers_enabled",
                 "github_jit_accept_requests", "github_jit_grant_enabled"):
        assert not re.search(rf"^flag_{flag}\s*=\s*true", sample, re.M)


def test_public_example_limits_new_rollouts():
    sample = _no_comments((TERRAFORM_DIR / "terraform.tfvars.example").read_text())
    assert re.search(r"^flag_grants_refuse_permanent_roles\s*=\s*true$", sample, re.M)
    enabled = set(re.findall(r"^(flag_\w+)\s*=\s*true$", sample, re.M))
    assert enabled == {
        "flag_grants_refuse_permanent_roles",
        "flag_provider_grant_via_worker",
        "flag_provider_revoke_via_worker",
    }


def test_operator_guide_distinguishes_cleanup_from_intake():
    setup = (TERRAFORM_DIR.parents[1] / "docs/setup.md").read_text()
    assert "Disable new intake first" in setup
    assert "revocation" in setup
    assert "Reconcile" in setup
