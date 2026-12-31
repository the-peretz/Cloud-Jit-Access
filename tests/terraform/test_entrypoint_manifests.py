"""Spec 4.5, first bullet, and the direct guard against Consequence A.

The outage: an apply put version N+1's configuration on version
N's image, and `main` lost an env var its running image read AT IMPORT. The
function 500'd at init. Nothing in Python could see it -- the variable was
present in every test environment. This module is where it becomes visible:
each entrypoint DECLARES what it needs, and the HCL must agree.

FIX ROUND 1 (post-review). Three classes of prior defect, all now guarded:

1.  Five of six manifests under-declared a variable genuinely read on a live
    path (not just import-reachable) -- caught only by tracing the real call
    graph, which no AST scan alone can do. See each manifest's own comment
    for the specific evidence.
2.  ``delegated_table_env_vars`` matched only the literal alias ``dynamo``;
    ``core/vending.py``, ``core/requests.py`` and ``core/agent_grants.py``
    all write ``from src.services import dynamo as dynamo_service``, so
    every one of their delegate calls was invisible. Fixed in
    ``tests/terraform/_env_closure.py`` (alias-aware now) and extended to
    also follow ``services/tombstones.py`` (the same leaf-module shape,
    reached the same two ways).
3.  A handful of reads are structurally undiscoverable by ANY file-scoped
    AST scan -- ``src/config.py``'s ``_get_ssm_secret`` reads a variable
    name that is itself a variable, not a string literal, and
    ``handlers/github_jit.py``'s ``boundary_deps()`` sits outside the
    boundary's own scan prefix. These are hand-declared in NOT_DERIVABLE
    below, each pinned by a test that the cited read still exists in source
    -- so a refactor that removes the read fails a test instead of leaving
    a silently-stale manifest entry.

Plan 2 may not change any Lambda's environment (the alias/Provisioned-
Concurrency deploy dance), so a live-path read the function's own HCL does
not yet set is NOT fixed here -- it is RECORDED in CONSEQUENCE_A_BACKLOG.
Plan 3's cutover apply (which already changes each function's environment
with a digest bump) is expected to set these; each falls back to
TABLE_DEFAULTS today, i.e. the production table name BY COINCIDENCE, which
is exactly the silent-wrong-table hazard tests/terraform/_env_closure.py's
table_env_vars docstring documents.
"""

import ast
from functools import cache

import pytest

from src.core.manifest import ENTRYPOINT_MODULES, all_manifests
from tests.terraform._env_closure import (
    DELEGATE_MODULES,
    delegated_table_env_vars,
    direct_env_reads,
    import_closure,
    table_env_vars,
)
from tests.terraform._hcl import env_names, function_block, tf_text

#: Each entrypoint's terraform (file, resource name). The mapping itself is
#: asserted below against image_config.command, so a rename in HCL fails
#: here rather than silently skipping a function.
TERRAFORM_FUNCTIONS = {
    "src.app": ("lambda.tf", "main"),
    "src.app_revoke": ("lambda.tf", "revoke"),
    "src.api.handler": ("api_v1.tf", "api"),
    "src.app_vend": ("agent_vending.tf", "agent_vend"),
    "src.app_grant_worker": ("grant_worker.tf", "grant_worker"),
    "src.app_identity_boundary": ("trusted_authority.tf", "slack_boundary"),
    "src.app_lane_oci": ("oci_lane.tf", "oci_lane"),
    "src.app_lane_gcp": ("gcp_lane.tf", "gcp_lane"),
    "src.app_lane_azure": ("azure_lane.tf", "azure_lane"),
}

#: Set by the Lambda runtime itself, so it can never be missing and
#: demanding it would force a redundant terraform assignment. Mirrors the
#: prior art's own AWS_REGION exclusion (test_github_jit_deploy.py's
#: _env_vars_the_authority_reads).
#: GIT_SHA is different in kind (image-baked via the Dockerfile's
#: ARG GIT_SHA / ENV GIT_SHA, not runtime-supplied) but is present in every
#: build the same way, so it is excluded here too.
ALWAYS_PRESENT = {"AWS_REGION", "AWS_LAMBDA_FUNCTION_NAME", "GIT_SHA"}

#: (handler path relative to src/, scan prefixes). See
#: tests/terraform/_env_closure.py's docstring for why the scan boundary is
#: narrower than the import closure. services/dynamo.py and
#: services/tombstones.py are deliberately excluded from the DIRECT scan
#: (see _derive below) -- whole-file scanning either floods every function
#: that reaches it (dynamo.py alone has ~24 TABLE_MAP names);
#: delegated_table_env_vars is run separately, over the full scanned set, to
#: follow only the delegate calls each entrypoint's own closure actually
#: makes into either leaf module.
SCAN_BOUNDARIES = {
    "src.app": ("app.py", ("core/", "handlers/", "services/", "security/")),
    "src.app_revoke": ("app_revoke.py", ("core/", "services/")),
    "src.api.handler": ("api/handler.py", ("api/", "core/")),
    "src.app_vend": ("app_vend.py", ("core/",)),
    "src.app_grant_worker": ("app_grant_worker.py", ("core/", "services/")),
    "src.app_identity_boundary": ("app_identity_boundary.py", ("core/", "security/")),
    "src.app_lane_oci": ("app_lane_oci.py", ("core/", "lanes/")),
    "src.app_lane_gcp": ("app_lane_gcp.py", ("core/", "lanes/")),
    "src.app_lane_azure": ("app_lane_azure.py", ("core/", "lanes/")),
}

#: Leaf modules whose ``get_table_name(...)`` calls are followed via
#: ``delegated_table_env_vars`` rather than by whole-file scanning (see
#: SCAN_BOUNDARIES's docstring). Passed explicitly here (rather than relying
#: on the helper's dynamo-only default) so this module gets the tombstones
#: leaf too -- test_github_jit_deploy.py's own wrapper keeps the default,
#: unchanged, since the authority handler's own scan boundary never reaches
#: services/tombstones.py.
_DELEGATE_LEAVES = DELEGATE_MODULES
_EXCLUDE_WHOLE_FILE_SCAN = {"services/dynamo.py", "services/tombstones.py"}

#: Names the whole-file/delegate derivation finds for an entrypoint that are
#: NOT declared in its MANIFEST, with the reason each is a derivation
#: artifact rather than a real requirement -- i.e. import-reachable but
#: never actually called on this entrypoint's live path. Every reason here
#: was checked against the actual call graph (not just the AST closure)
#: before being recorded -- see task-4-report.md (and its fix-round-1
#: appendix) for the full per-name evidence.
#:
#: THIS TABLE ITSELF IS CHECKED BELOW: each exclusion must still appear in
#: the raw derivation (or it is stale) and must be pairwise disjoint from
#: both required_env and CONSEQUENCE_A_BACKLOG (or it should be declared,
#: not excluded). NEITHER of those two checks can tell "dead" from "live but
#: unconfigured" on its own -- that distinction is made by reading code, once,
#: when the entry is written; the tests only keep a made distinction honest,
#: they cannot re-derive it.
NOT_REQUIRED = {
    "src.app": {
        # handlers/github_jit.py, security/web_github.py and
        # services/scim_deprovision.py are all in main's whole-file scan
        # boundary because main imports them, but their GitHub-JIT/SCIM
        # code paths never run on main -- Task 28 routed every GitHub JIT
        # ingress (including the picker default_deps() reads) to the
        # trusted boundary, and process_scim_deprovision is app_revoke's
        # job. lambda.tf's own comment: "GITHUB_CATALOG_TABLE reappeared on
        # aws_lambda_function.main. That is still the wrong fix."
        # Only the trusted identity boundary handles console setup and OIDC exchange.
        "GITHUB_REVOKE_QUEUE_URL",
        "GITHUB_TEAM_ENTITLEMENTS_TABLE",
        "GITHUB_TEAM_REVOKE_QUEUE_URL",
        "OAUTH_CLIENTS_TABLE",
        "OAUTH_FLOWS_TABLE",
        "OAUTH_TOKENS_TABLE",
        "TOKEN_FAMILY_TOMBSTONES_TABLE",
        "API_KEYS_TABLE",
        "AUDIT_LOG_TABLE",
        "EVIDENCE_REPLAY_TABLE",
        "GITHUB_AUTHORITY_AUDIT_TABLE",
        "GITHUB_AUTHORITY_TABLE",
        "GITHUB_CATALOG_TABLE",
        "GITHUB_ENTITLEMENTS_TABLE",
        "GITHUB_ORGANIZATIONS",
        "WORKFLOWS_TABLE",
        # security/*.py's POLICY_AUTHORITY_TABLE reads are for the admin
        # authoring/workflow surfaces the trusted boundary and API serve;
        # main imports those modules transitively but does not call them.
        "POLICY_AUTHORITY_TABLE",
        # Fix round 1: verified by call-graph tracing (not just AST) that
        # neither is reached on main's live path. core/grants.py's revoke()
        # (which calls tombstone_grant) is only called from
        # src/api/routers/admin_actions.py; core/agent_grants.py's
        # create_agent_request (which calls is_grant_tombstoned) is only
        # called from src/api/mcp_agent_tools.py. Both modules are
        # import-reachable from main (core/grants.py, core/agent_grants.py
        # are both under core/) but neither function main calls.
        "GRANT_TOMBSTONES_TABLE",
        # core/grants.py's revoke() reads the issuance ledger only for an
        # agent_session row, whose callers are the api and revoke functions.
        "AGENT_ISSUANCES_TABLE",
    },
    "src.app_revoke": {
        # Same shared-module pattern as main: services/scim_deprovision.py's
        # enqueue helper (SCIM webhook processing is this Lambda's job, but
        # the ENQUEUE half is not -- REVOKE_LAMBDA_NAME is read by that
        # helper, not by anything app_revoke calls), OAuth tables (not this
        # Lambda's job at all).
        "OAUTH_CLIENTS_TABLE",
        "OAUTH_FLOWS_TABLE",
        "OAUTH_TOKENS_TABLE",
        "REVOKE_LAMBDA_NAME",
        "WORKFLOWS_TABLE",
        # Fix round 1: GRANT_TOMBSTONES_TABLE is reached only via
        # core/grants.py's revoke() / core/agent_grants.py's
        # create_agent_request -- same verified-dead pair as main's, neither
        # is app_revoke's (they belong to src/api/routers/admin_actions.py
        # and src/api/mcp_agent_tools.py respectively).
        "GRANT_TOMBSTONES_TABLE",
        # Task 6 (readiness action): src/core/readiness.py's
        # _default_store() reads POLICY_AUTHORITY_TABLE, and core/ is this
        # entrypoint's scan prefix so the read is import-reachable from
        # every entrypoint that imports readiness.py -- which is all six.
        # It is genuinely CALLED only when readiness() is passed no
        # protected_store and the invoked MANIFEST's required_protected_docs
        # is non-empty (readiness._missing_protected_docs short-circuits to
        # [] otherwise, never calling _default_store()). app_revoke's own
        # MANIFEST declares required_protected_docs=(), so this read never
        # executes on its live path.
        "POLICY_AUTHORITY_TABLE",
    },
    "src.api.handler": {
        # src/api/app.py's own comment: OAuth endpoints are served by
        # src/security/oauth_boundary.py inside the trusted boundary
        # Lambda, deliberately not mounted here --
        # tests/security/test_oauth_boundary.py pins the absence.
        "OAUTH_CLIENTS_TABLE",
        "OAUTH_FLOWS_TABLE",
        "OAUTH_TOKENS_TABLE",
        # Task 6 (readiness action): same reasoning as src.app_revoke above
        # -- import-reachable via src/core/readiness.py, never called
        # because this entrypoint's own MANIFEST declares
        # required_protected_docs=().
        "POLICY_AUTHORITY_TABLE",
    },
    "src.app_vend": {
        # src/core/vending.py's _external_id() tries
        # SSM_AGENT_VENDOR_EXTERNAL_ID first and only falls back to this
        # direct var when that SSM parameter name is unset; agent_vending.tf
        # sets the SSM parameter, so the fallback is dead in this
        # deployment.
        "AGENT_VENDOR_EXTERNAL_ID",
        # Task 6 (readiness action): same reasoning as src.app_revoke above
        # -- import-reachable via src/core/readiness.py, never called
        # because this entrypoint's own MANIFEST declares
        # required_protected_docs=().
        "POLICY_AUTHORITY_TABLE",
    },
    # Fix round 1: app_grant_worker previously excluded
    # TOKEN_FAMILY_TOMBSTONES_TABLE here (this worker imports exactly one
    # name from services/tombstones.py -- is_grant_tombstoned -- and never
    # calls tombstone_token_family/is_token_family_tombstoned; that pair's
    # real callers are src/api/mcp_agent_tools.py's
    # get_agent_session_credentials and
    # src/services/scim_deprovision.py's _tombstone_token_families_for_email).
    # Now that services/tombstones.py
    # is excluded from whole-file scanning (delegated_table_env_vars follows
    # only the specific delegate this worker calls), the derivation no
    # longer finds that name AT ALL for this worker -- there is nothing left
    # to exclude, so the entry is empty rather than stale.
    #
    # Azure grants use only the protected ruleset. The worker passes that document
    # directly to the evaluator, never calling the imported public ruleset loader.
    "src.app_grant_worker": {"ROLE_POLICIES_TABLE"},
    "src.app_identity_boundary": {
        # SLACK_USERS_TABLE, GRANT_TOMBSTONES_TABLE (route corrected in fix
        # round 4 -- the old text named a groups.py -> core/grants.py hop
        # that does not exist: api/scim/routers/groups.py imports neither
        # core/grants.py nor core/agent_grants.py, and calls neither
        # get_access_request nor is_grant_tombstoned). They are derived
        # because core/ IS this entrypoint's scan prefix, so the delegate
        # follow reads them straight out of core/slack_identity.py's
        # sync_users (SLACK_USERS_TABLE) and core/grants.py's /
        # core/agent_grants.py's tombstone helpers (GRANT_TOMBSTONES_TABLE)
        # -- no SCIM router is involved in the derivation at all. Those core
        # modules enter the closure through API-side importers
        # (api/mcp_tools.py, api/routers/*.py, api/mcp_agent_tools.py,
        # services/grant_reconciliation.py), none of whose call paths this
        # Lambda's own Slack/gateway/SCIM dispatch invokes. Import-time
        # reachable, not call-time reachable.
        "SLACK_USERS_TABLE",
        "GRANT_TOMBSTONES_TABLE",
        # Same: this function revokes no agent session.
        "AGENT_ISSUANCES_TABLE",
        # ACCESS_REQUESTS_TABLE (fix round 2, corrected again in fix round 3
        # -- the round-2 reason was ITSELF wrong, see below): dead here, but
        # NOT for the same reason as the two names above. The SCIM routers
        # ARE live on this Lambda -- users.py's/groups.py's
        # enqueue_scim_deprovision call IS how REVOKE_LAMBDA_NAME
        # (declared in NOT_DERIVABLE below) is genuinely required here.
        # ACCESS_REQUESTS_TABLE is dead for a narrower, more specific reason:
        # neither router's own body imports or calls get_access_request at
        # all (verified: grep finds zero hits in either file).
        # get_access_request is reached only through
        # services/scim_deprovision.py's process_scim_deprovision, and
        # process_scim_deprovision's only caller anywhere in src/ is
        # src/app_revoke.py's lambda_handler dispatch -- a different function
        # in the same shared module, not one either SCIM router calls.
        "ACCESS_REQUESTS_TABLE",
    },
    # The Oracle lane reads its credentials through src.config._get_ssm_secret (outside its scan boundary), so the only
    # derived name is the one every entrypoint with required_protected_docs=() has: core/readiness.py's
    # _default_store() reads POLICY_AUTHORITY_TABLE, import-reachable via core/ but never called here (see
    # src.app_grant_worker above). NOTE: the Task 13 ruling F13-1 said frozenset(); the contract test derives this one
    # name, so the grant_worker precedent applies. Subscripted without .get by the tests below.
    "src.app_lane_oci": {"POLICY_AUTHORITY_TABLE"},
    # The Google lane's skeleton answers readiness only; the one derived name is the same readiness default store as above.
    "src.app_lane_gcp": {"POLICY_AUTHORITY_TABLE"},
    "src.app_lane_azure": set(),
}

#: Reads that no file-scoped AST scan can find, hand-declared with the exact
#: evidence trail, each pinned by test_not_derivable_reads_still_exist below
#: so a refactor that removes the read fails a test rather than leaving a
#: stale manifest entry nobody notices.
#:
#: Shape: dotted entrypoint -> {var: (read_module_rel_to_src, read_function,
#: chain, one-line evidence)}.
#:
#: ``chain`` is the sequence of (file_rel_to_src, symbol) hops from the
#: entrypoint's own handler file down to the function that actually performs
#: the read -- each hop names something the pinning test asserts is still a
#: literal substring of its own file, so the test fails if EITHER the read
#: itself is removed OR the call path connecting the entrypoint to that read
#: is severed (fix round 2: the entrypoint-side half of the original pin
#: fell back to a same-module "stem" check that could pass for an unrelated
#: reason and was flagged as vacuous for _production_entitlement_reader).
NOT_DERIVABLE = {
    "src.app_identity_boundary": {
        # handlers/github_jit.py is outside this entrypoint's core/+security/
        # scan prefix -- reached only via handle_repository_suggestion's
        # function-local `from src.handlers import github_jit` (this file,
        # "INGRESS (D)") -- so no whole-file/delegate scan of the boundary's
        # own scan boundary ever sees these two bare os.environ[...] reads
        # inside boundary_deps().
        #
        # GITHUB_ENTITLEMENTS_TABLE used to be hand-declared here too (the
        # SAME reasoning: only reachable via boundary_deps()'s entitlement
        # reader). Task 18b's handle_github_jit_followup adds a SECOND,
        # in-scan read of the same variable (a plain
        # `os.environ["GITHUB_ENTITLEMENTS_TABLE"]` inside this file's own
        # _read_operation closure), so the AST derivation now finds it on its
        # own -- test_not_derivable_vars_are_required_and_not_derived rejects
        # a NOT_DERIVABLE entry the derivation already covers, so the entry is
        # deleted rather than kept as a redundant, untested duplicate.
        #
        # Task 4 fix round 1: boundary_deps() also now wires
        # read_approval_channel=functools.partial(_validated_approval_channel,
        # lambda: get_config_value("approval_channel")), a NEW call site for
        # CONFIG_TABLE from this same scan-invisible function. It gets NO
        # entry here, deliberately: CONFIG_TABLE is already derived for this
        # entrypoint (core/config.py's get_approval_channel() is inside the
        # boundary's own core/ scan prefix and reaches
        # dynamo.get_config_value -> get_table_name("config") ->
        # TABLE_MAP["config"] via delegated_table_env_vars), and
        # test_not_derivable_vars_are_required_and_not_derived (below) rejects
        # a NOT_DERIVABLE entry for a variable the derivation already finds.
        # This is a second, scan-invisible call site of an ALREADY-required
        # variable, not a new requirement -- there is nothing for this
        # dictionary to hand-declare.
        "GITHUB_ORGANIZATIONS": (
            "handlers/github_jit.py",
            "boundary_deps",
            (("app_identity_boundary.py", "boundary_deps"),),
            "handle_repository_suggestion calls github_jit.boundary_deps(), which reads os.environ['GITHUB_ORGANIZATIONS'] directly",
        ),
        # src/config.py's _get_ssm_secret does
        # os.environ.get(param_name_env_var) -- a VARIABLE, not a string
        # literal -- so the read site itself is invisible to any AST scan;
        # the literal names appear only as call-site ARGUMENTS one frame out,
        # in get_slack_config().
        "SSM_SLACK_BOT_TOKEN": (
            "config.py",
            "get_slack_config",
            (("app_identity_boundary.py", "_config"), ("config.py", "get_slack_config")),
            (
                "this file's _config() calls get_slack_config(), which calls "
                '_get_ssm_secret("SSM_SLACK_BOT_TOKEN", "SLACK_BOT_TOKEN")'
            ),
        ),
        "SSM_SLACK_SIGNING_SECRET": (
            "config.py",
            "get_slack_config",
            (("app_identity_boundary.py", "_config"), ("config.py", "get_slack_config")),
            (
                "this file's _config() calls get_slack_config(), which calls "
                '_get_ssm_secret("SSM_SLACK_SIGNING_SECRET", "SLACK_SIGNING_SECRET")'
            ),
        ),
        # Fix round 2: services/scim_deprovision.py is outside this
        # entrypoint's core/+security/ scan prefix (reached only via the
        # SCIM routers' function-local import, mounted by security/
        # directory_ingress.py). REVOKE_LAMBDA_NAME is genuinely read on the
        # live SCIM deactivate/DELETE path this Lambda's own routers serve.
        "REVOKE_LAMBDA_NAME": (
            "services/scim_deprovision.py",
            "enqueue_scim_deprovision",
            (
                ("app_identity_boundary.py", "is_scim_path"),
                ("security/directory_ingress.py", "scim_users"),
                ("api/scim/routers/users.py", "enqueue_scim_deprovision"),
            ),
            (
                "api/scim/routers/users.py's and groups.py's SCIM handlers call "
                'enqueue_scim_deprovision, which reads os.environ.get("REVOKE_LAMBDA_NAME") '
                "and raises if it is unset"
            ),
        ),
        # Fix round 3: this Lambda's lambda_handler dispatches is_oauth_path
        # requests to security/oauth_boundary.py's app, which mounts
        # src/api/routers/oauth.py (NOT src/api/app.py -- that mounts only
        # oauth_discovery.router, pinned absent by
        # tests/security/test_oauth_boundary.py). oauth.py's own
        # get_broker_config (src/api/oauth/config.py, under api/, outside
        # this entrypoint's core/+security/ scan prefix) reads
        # SSM_JUMPCLOUD_BROKER_CLIENT_SECRET the same variable-argument way
        # as the two SSM_SLACK_* entries above.
        "SSM_JUMPCLOUD_BROKER_CLIENT_SECRET": (
            "api/oauth/config.py",
            "get_broker_config",
            (
                ("app_identity_boundary.py", "is_oauth_path"),
                ("security/oauth_boundary.py", "create_oauth_app"),
                ("api/routers/oauth.py", "get_broker_config"),
            ),
            (
                "security/oauth_boundary.py's app mounts api/routers/oauth.py, whose token/callback "
                "handlers call get_broker_config(), which reads SSM_JUMPCLOUD_BROKER_CLIENT_SECRET "
                "via _get_ssm_secret"
            ),
        ),
    },
    # Fix round 2: services/slack_client.py's get_slack_client() does
    # `os.environ[GATEWAY_FUNCTION_ENV_VAR]` -- GATEWAY_FUNCTION_ENV_VAR is a
    # module-level CONSTANT-NAME INDIRECTION (an ast.Name, not an
    # ast.Constant), so direct_env_reads' isinstance(node.slice, ast.Constant)
    # check cannot see it no matter which prefix set includes this file. The
    # boundary is deliberately absent from this entry: it builds its own
    # direct slack_sdk.WebClient (_get_slack_client(), this file) rather than
    # calling services/slack_client.py's get_slack_client() at all.
    "src.app": {
        "SLACK_GATEWAY_FUNCTION_NAME": (
            "services/slack_client.py",
            "get_slack_client",
            (("app.py", "get_slack_client"),),
            (
                "app.py's _get_app() calls get_slack_client(), whose in-Lambda branch reads "
                'os.environ[GATEWAY_FUNCTION_ENV_VAR] (== "SLACK_GATEWAY_FUNCTION_NAME") directly'
            ),
        ),
    },
    "src.app_revoke": {
        "SLACK_GATEWAY_FUNCTION_NAME": (
            "services/slack_client.py",
            "get_slack_client",
            (("app_revoke.py", "_get_slack_client"),),
            (
                "app_revoke.py's lambda_handler calls _get_slack_client() (a re-export of "
                "get_slack_client), whose in-Lambda branch reads os.environ[GATEWAY_FUNCTION_ENV_VAR] "
                "directly"
            ),
        ),
        # Fix round 3, corrected in fix round 4: NOT the same structural
        # reason as src.app's entry above. The provider modules are NOT
        # invisible to this entrypoint -- app_revoke.py imports
        # src.services.sync, whose module-level imports pull
        # services/providers/{tencent,alicloud,aws,base}.py into both this
        # entrypoint's closure and its scanned set, which is how
        # TENCENT_USERS_TABLE/ALICLOUD_USERS_TABLE were derived in round 1.
        # The six SSM names are NOT_DERIVABLE here for the OTHER reason
        # alone: _get_ssm_secret reads os.environ[direct_env_var] on a
        # parameter, so the literal names exist only as call-site arguments.
        # (main/api.handler/app_grant_worker have no provider file in their
        # closures at all -- there the get_provider import shape IS the
        # reason; verified per-entrypoint with import_closure.)
        # Here the six SSM names ARE genuinely required (this worker's IAM
        # grant was not removed the way main's/api's were): process_provider_revoke
        # calls get_provider(...).revoke_role, which for Tencent/Alicloud
        # reads them via _get_ssm_secret.
        "SSM_TENCENT_SECRET_ID": (
            "services/providers/tencent.py",
            "_get_credentials",
            (("app_revoke.py", "process_provider_revoke"), ("services/providers/tencent.py", "_get_credentials")),
            (
                "process_provider_revoke calls get_provider(...).revoke_role; "
                "services/providers/tencent.py's _get_credentials calls "
                '_get_ssm_secret("SSM_TENCENT_SECRET_ID", "TENCENTCLOUD_SECRET_ID")'
            ),
        ),
        "SSM_TENCENT_SECRET_KEY": (
            "services/providers/tencent.py",
            "_get_credentials",
            (("app_revoke.py", "process_provider_revoke"), ("services/providers/tencent.py", "_get_credentials")),
            (
                "same call path as SSM_TENCENT_SECRET_ID; "
                '_get_credentials also calls _get_ssm_secret("SSM_TENCENT_SECRET_KEY", "TENCENTCLOUD_SECRET_KEY")'
            ),
        ),
        "SSM_AWS_GOV_ACCESS_KEY_ID": (
            "services/providers/aws.py",
            "_get_assumed_session",
            (("app_revoke.py", "process_provider_revoke"), ("services/providers/aws.py", "_get_assumed_session")),
            "dynamic-provider-name: AWS access-key provider uses ssm_env_name(entry, 'ACCESS_KEY_ID')",
        ),
        "SSM_AWS_GOV_SECRET_ACCESS_KEY": (
            "services/providers/aws.py",
            "_get_assumed_session",
            (("app_revoke.py", "process_provider_revoke"), ("services/providers/aws.py", "_get_assumed_session")),
            "dynamic-provider-name: AWS access-key provider uses ssm_env_name(entry, 'SECRET_ACCESS_KEY')",
        ),
        "SSM_TENCENT_ZONE_ID": (
            "services/providers/tencent.py",
            "_get_zone_id",
            (("app_revoke.py", "process_provider_revoke"), ("services/providers/tencent.py", "_get_zone_id")),
            (
                "process_provider_revoke calls get_provider(...).revoke_role; "
                "services/providers/tencent.py's _get_zone_id calls "
                '_get_ssm_secret("SSM_TENCENT_ZONE_ID", "TENCENT_ZONE_ID")'
            ),
        ),
        "SSM_ALICLOUD_ACCESS_KEY_ID": (
            "services/providers/alicloud.py",
            "_get_client",
            (("app_revoke.py", "process_provider_revoke"), ("services/providers/alicloud.py", "_get_client")),
            (
                "process_provider_revoke calls get_provider(...).revoke_role; "
                "services/providers/alicloud.py's _get_client calls "
                '_get_ssm_secret("SSM_ALICLOUD_ACCESS_KEY_ID", "ALICLOUD_ACCESS_KEY_ID")'
            ),
        ),
        "SSM_ALICLOUD_ACCESS_KEY_SECRET": (
            "services/providers/alicloud.py",
            "_get_client",
            (("app_revoke.py", "process_provider_revoke"), ("services/providers/alicloud.py", "_get_client")),
            (
                "same call path as SSM_ALICLOUD_ACCESS_KEY_ID; _get_client also calls "
                '_get_ssm_secret("SSM_ALICLOUD_ACCESS_KEY_SECRET", "ALICLOUD_ACCESS_KEY_SECRET")'
            ),
        ),
        "SSM_ALICLOUD_DIRECTORY_ID": (
            "services/providers/alicloud.py",
            "_get_directory_id",
            (("app_revoke.py", "process_provider_revoke"), ("services/providers/alicloud.py", "_get_directory_id")),
            (
                "process_provider_revoke calls get_provider(...).revoke_role; "
                "services/providers/alicloud.py's _get_directory_id calls "
                '_get_ssm_secret("SSM_ALICLOUD_DIRECTORY_ID", "ALICLOUD_DIRECTORY_ID")'
            ),
        ),
    },
    "src.api.handler": {
        "SLACK_GATEWAY_FUNCTION_NAME": (
            "services/slack_client.py",
            "get_slack_client",
            (("api/deps.py", "get_slack_client"),),
            (
                "src/api/deps.py re-exports get_slack_client for every router "
                "(admin_actions.py, write_requests.py, mcp_tools.py, mcp_agent_tools.py) and "
                "handler.py's own lambda_handler calls it directly; its in-Lambda branch reads "
                "os.environ[GATEWAY_FUNCTION_ENV_VAR] directly"
            ),
        ),
        # Fix round 3: same get_provider import shape as the other two
        # entries above; and, as with main, these six are documented
        # non-functional on this Lambda (api_v1.tf) because the grant/revoke
        # worker seams are what actually call the providers now.
    },
    # Fix round 4: this entrypoint's six were MISSING. src/app_grant_worker.py's
    # manifest comment has declared them "NOT DERIVABLE two ways at once"
    # since round 3, but no entries were ever added here -- six
    # hand-declared requirements with nothing pinning that their reads still
    # exist, which is the one guarantee this table is for. (Round 3's own
    # count gave it away: "17 entries across 4 entrypoints (7+7+1+1)" sums
    # to 16.) Both stated reasons are true here, unlike on app_revoke: the
    # closure walker cannot resolve `from src.services.providers import
    # get_provider` to the package, and this entrypoint's closure really
    # does contain no provider file (verified with import_closure); and
    # _get_ssm_secret's read is the variable-argument shape regardless.
    # grant_worker.tf sets all six, so these are required, not backlog.
    "src.app_grant_worker": {
        "SSM_TENCENT_SECRET_ID": (
            "services/providers/tencent.py",
            "_get_credentials",
            (("app_grant_worker.py", "_handle_create"), ("services/providers/tencent.py", "_get_credentials")),
            (
                "_handle_create calls get_provider(...).assign_role; "
                "services/providers/tencent.py's _get_credentials calls "
                '_get_ssm_secret("SSM_TENCENT_SECRET_ID", "TENCENTCLOUD_SECRET_ID")'
            ),
        ),
        "SSM_TENCENT_SECRET_KEY": (
            "services/providers/tencent.py",
            "_get_credentials",
            (("app_grant_worker.py", "_handle_create"), ("services/providers/tencent.py", "_get_credentials")),
            (
                "same _handle_create -> assign_role path; "
                "services/providers/tencent.py's _get_credentials calls "
                '_get_ssm_secret("SSM_TENCENT_SECRET_KEY", "TENCENTCLOUD_SECRET_KEY")'
            ),
        ),
        "SSM_AWS_GOV_ACCESS_KEY_ID": (
            "services/providers/aws.py",
            "_get_assumed_session",
            (("app_grant_worker.py", "_handle_create"), ("services/providers/aws.py", "_get_assumed_session")),
            "dynamic-provider-name: AWS access-key provider uses ssm_env_name(entry, 'ACCESS_KEY_ID')",
        ),
        "SSM_AWS_GOV_SECRET_ACCESS_KEY": (
            "services/providers/aws.py",
            "_get_assumed_session",
            (("app_grant_worker.py", "_handle_create"), ("services/providers/aws.py", "_get_assumed_session")),
            "dynamic-provider-name: AWS access-key provider uses ssm_env_name(entry, 'SECRET_ACCESS_KEY')",
        ),
        "SSM_TENCENT_ZONE_ID": (
            "services/providers/tencent.py",
            "_get_zone_id",
            (("app_grant_worker.py", "_handle_create"), ("services/providers/tencent.py", "_get_zone_id")),
            (
                "same _handle_create -> assign_role path; "
                "services/providers/tencent.py's _get_zone_id calls "
                '_get_ssm_secret("SSM_TENCENT_ZONE_ID", "TENCENT_ZONE_ID")'
            ),
        ),
        "SSM_ALICLOUD_ACCESS_KEY_ID": (
            "services/providers/alicloud.py",
            "_get_client",
            (("app_grant_worker.py", "_handle_create"), ("services/providers/alicloud.py", "_get_client")),
            (
                "_handle_create calls get_provider(...).assign_role; "
                "services/providers/alicloud.py's _get_client calls "
                '_get_ssm_secret("SSM_ALICLOUD_ACCESS_KEY_ID", "ALICLOUD_ACCESS_KEY_ID")'
            ),
        ),
        "SSM_ALICLOUD_ACCESS_KEY_SECRET": (
            "services/providers/alicloud.py",
            "_get_client",
            (("app_grant_worker.py", "_handle_create"), ("services/providers/alicloud.py", "_get_client")),
            (
                "same _handle_create -> assign_role path; "
                "services/providers/alicloud.py's _get_client calls "
                '_get_ssm_secret("SSM_ALICLOUD_ACCESS_KEY_SECRET", "ALICLOUD_ACCESS_KEY_SECRET")'
            ),
        ),
        "SSM_ALICLOUD_DIRECTORY_ID": (
            "services/providers/alicloud.py",
            "_get_directory_id",
            (("app_grant_worker.py", "_handle_create"), ("services/providers/alicloud.py", "_get_directory_id")),
            (
                "same _handle_create -> assign_role path; "
                "services/providers/alicloud.py's _get_directory_id calls "
                '_get_ssm_secret("SSM_ALICLOUD_DIRECTORY_ID", "ALICLOUD_DIRECTORY_ID")'
            ),
        ),
    },
    # Fix round 4. These four differ in KIND from every other provider-SSM
    # entry above: the vending worker does NOT reach the providers through
    # get_provider. core/vending.py imports vend_tencent/vend_alicloud at
    # MODULE level and routes to them from _DISPATCH, so both modules ARE in
    # this entrypoint's import closure -- they are simply under
    # services/providers/, outside its core/ scan prefix, and the read
    # itself is _get_ssm_secret's os.environ[direct_env_var] on a parameter,
    # the same variable-argument shape as SSM_SLACK_BOT_TOKEN's. Unlike the
    # revoke/grant workers, agent_vending.tf sets none of the four: see
    # CONSEQUENCE_A_BACKLOG below, including the IAM half Plan 3 also owes.
    "src.app_vend": {
        "SSM_TENCENT_SECRET_ID": (
            "services/providers/tencent_agent_vend.py",
            "vend_tencent",
            (("app_vend.py", "vend"), ("core/vending.py", "vend_tencent")),
            (
                "app_vend.py's lambda_handler calls vending.vend, whose _DISPATCH routes "
                'cloud_provider "tencent" to vend_tencent, which calls '
                '_get_ssm_secret("SSM_TENCENT_SECRET_ID", "TENCENTCLOUD_SECRET_ID")'
            ),
        ),
        "SSM_TENCENT_SECRET_KEY": (
            "services/providers/tencent_agent_vend.py",
            "vend_tencent",
            (("app_vend.py", "vend"), ("core/vending.py", "vend_tencent")),
            (
                "same vend -> _DISPATCH['tencent'] -> vend_tencent path, which calls "
                '_get_ssm_secret("SSM_TENCENT_SECRET_KEY", "TENCENTCLOUD_SECRET_KEY")'
            ),
        ),
        "SSM_ALICLOUD_ACCESS_KEY_ID": (
            "services/providers/alicloud_agent_vend.py",
            "vend_alicloud",
            (("app_vend.py", "vend"), ("core/vending.py", "vend_alicloud")),
            (
                "app_vend.py's lambda_handler calls vending.vend, whose _DISPATCH routes "
                'cloud_provider "alicloud" to vend_alicloud, which calls '
                '_get_ssm_secret("SSM_ALICLOUD_ACCESS_KEY_ID", "ALICLOUD_ACCESS_KEY_ID")'
            ),
        ),
        "SSM_ALICLOUD_ACCESS_KEY_SECRET": (
            "services/providers/alicloud_agent_vend.py",
            "vend_alicloud",
            (("app_vend.py", "vend"), ("core/vending.py", "vend_alicloud")),
            (
                "same vend -> _DISPATCH['alicloud'] -> vend_alicloud path, which calls "
                '_get_ssm_secret("SSM_ALICLOUD_ACCESS_KEY_SECRET", "ALICLOUD_ACCESS_KEY_SECRET")'
            ),
        ),
        "SSM_AWS_GOV_VEND_ACCESS_KEY_ID": (
            "core/vending.py",
            "_hub_credentials",
            (("app_vend.py", "vend"), ("core/vending.py", "_hub_credentials")),
            "dynamic-provider-name: _hub_credentials uses ssm_env_name(entry, 'VEND_ACCESS_KEY_ID')",
        ),
        "SSM_AWS_GOV_VEND_SECRET_ACCESS_KEY": (
            "core/vending.py",
            "_hub_credentials",
            (("app_vend.py", "vend"), ("core/vending.py", "_hub_credentials")),
            "dynamic-provider-name: _hub_credentials uses ssm_env_name(entry, 'VEND_SECRET_ACCESS_KEY')",
        ),
        "SSM_AWS_GOV_AGENT_VENDOR_EXTERNAL_ID": (
            "core/vending.py",
            "_read_external_id",
            (("app_vend.py", "vend"), ("core/vending.py", "_read_external_id")),
            "dynamic-provider-name: _read_external_id uses ssm_env_name(entry, 'AGENT_VENDOR_EXTERNAL_ID')",
        ),
    },
}

CONSEQUENCE_A_BACKLOG: dict[str, frozenset[str]] = {
    # Task 18a opened a KNOWN gap here (app_identity_boundary.py's ack path
    # genuinely reads GITHUB_AUTHORITY_FUNCTION_NAME, the A-invoke gated on
    # the deadline budget, §6.6/ruling P8, and terraform did not yet set it).
    # Task 18d closed it: aws_lambda_function.slack_boundary
    # (trusted_authority.tf) now sets the variable and the matching
    # lambda:InvokeFunction grant exists on slack_boundary_authority
    # (github_jit.tf) -- so this entrypoint carries no entry any more.
}


@cache
def _derive(dotted: str) -> set[str]:
    """The full DERIVED requirement for one entrypoint: direct reads plus
    table names, over the scan boundary with the delegate leaf modules
    excluded from whole-file scanning (see SCAN_BOUNDARIES's docstring),
    unioned with the delegated table names dynamo.*/tombstones.* callers in
    the FULL scanned set actually resolve."""
    handler_rel, prefixes = SCAN_BOUNDARIES[dotted]
    _closure, scanned = import_closure(handler_rel, prefixes)
    whole = scanned - _EXCLUDE_WHOLE_FILE_SCAN
    return (
        direct_env_reads(whole) | table_env_vars(whole) | delegated_table_env_vars(scanned, _DELEGATE_LEAVES)
    ) - ALWAYS_PRESENT


def test_every_entrypoint_module_has_a_terraform_function():
    assert set(ENTRYPOINT_MODULES) == set(TERRAFORM_FUNCTIONS)


def test_each_terraform_function_runs_the_module_it_is_mapped_to():
    """A mapping is only as good as the command it claims. Asserted against
    image_config.command so a copy-paste in the table above cannot make a
    manifest test silently check the wrong function."""
    for dotted, (filename, resource) in TERRAFORM_FUNCTIONS.items():
        block = function_block(tf_text(filename), resource)

        assert f'command = ["{dotted}.lambda_handler"]' in block, dotted


def test_every_entrypoint_declares_a_manifest():
    manifests = all_manifests()

    assert set(manifests) == set(ENTRYPOINT_MODULES)


@pytest.mark.parametrize("dotted", sorted(TERRAFORM_FUNCTIONS))
def test_the_terraform_environment_declares_every_required_variable(dotted):
    """Lesson 1 / Consequence A -- for everything NOT already a known,
    recorded backlog item. A required var that terraform does not set and
    that is not in CONSEQUENCE_A_BACKLOG is a 500 at init that no Python
    test can see and that nobody has yet decided to accept."""
    manifest = all_manifests()[dotted]
    filename, resource = TERRAFORM_FUNCTIONS[dotted]
    configured = env_names(tf_text(filename), resource)
    backlog = CONSEQUENCE_A_BACKLOG.get(dotted, frozenset())

    missing = set(manifest.required_env) - configured - backlog

    assert not missing, (
        f"{dotted} reads {sorted(missing)} but {filename}'s {resource} does not set them, and they are not "
        "in CONSEQUENCE_A_BACKLOG -- either terraform is missing an assignment, or this is a new backlog item"
    )


@pytest.mark.parametrize("dotted", sorted(TERRAFORM_FUNCTIONS))
def test_the_backlog_shrinks_only(dotted):
    """CONSEQUENCE_A_BACKLOG records a KNOWN gap, not a permanent exemption.

    Two directions kept honest: an entry must still be true (terraform still
    doesn't set it -- the moment Plan 3's cutover sets it, this test forces
    the entry's removal, which is the whole point of calling it a backlog
    rather than a permanent NOT_REQUIRED-style exclusion), and it must be a
    var the manifest actually claims to need (a backlog entry for a var
    outside required_env would be recording a gap for a requirement nobody
    declared)."""
    filename, resource = TERRAFORM_FUNCTIONS[dotted]
    configured = env_names(tf_text(filename), resource)
    backlog = CONSEQUENCE_A_BACKLOG.get(dotted, frozenset())
    manifest = all_manifests()[dotted]

    already_set = backlog & configured
    assert not already_set, (
        f"{dotted}'s CONSEQUENCE_A_BACKLOG still lists {sorted(already_set)}, but {filename}'s {resource} "
        "now sets them -- remove these entries, the gap is closed"
    )

    undeclared = backlog - set(manifest.required_env)
    assert not undeclared, (
        f"{dotted}'s CONSEQUENCE_A_BACKLOG lists {sorted(undeclared)}, which the MANIFEST doesn't require"
    )


@pytest.mark.parametrize("dotted", sorted(TERRAFORM_FUNCTIONS))
def test_the_manifest_is_not_vacuous(dotted):
    """A derivation that found nothing would make the test above pass for
    every function forever. Every one of these six reads at least a table
    name or a key id."""
    manifest = all_manifests()[dotted]

    assert manifest.required_env, f"{dotted}'s manifest is empty -- derive it, do not ship a placeholder"


def test_the_revoke_closure_reads_github_organizations():
    """SCIM offboarding enumerates leases in every configured organization, so
    the revoke Lambda's services/ scan must derive ``GITHUB_ORGANIZATIONS`` --
    from a literal subscript, never an allowlist entry."""
    assert "GITHUB_ORGANIZATIONS" in _derive("src.app_revoke")
    assert "GITHUB_ORGANIZATIONS" in all_manifests()["src.app_revoke"].required_env


@pytest.mark.parametrize("dotted", sorted(TERRAFORM_FUNCTIONS))
def test_the_manifest_covers_everything_the_import_closure_reads(dotted):
    """DERIVED, NOT LISTED. A variable added to a handler tomorrow without a
    matching manifest entry fails here -- unless it is in NOT_REQUIRED with a
    reason, which the next two tests keep honest."""
    derived = _derive(dotted)
    not_required = NOT_REQUIRED[dotted]

    undeclared = derived - set(all_manifests()[dotted].required_env) - not_required

    assert not undeclared, f"{dotted} reads {sorted(undeclared)} but its MANIFEST does not declare them"


def _function_def(tree, name: str):
    """The first ``FunctionDef``/``AsyncFunctionDef`` named ``name`` anywhere
    in ``tree`` -- ``ast.walk`` rather than ``tree.body`` only, so a function
    nested inside another (``_production_entitlement_reader``'s own inner
    ``read``) is still found."""
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name == name:
            return node
    return None


def _references_symbol(tree, symbol: str) -> bool:
    """True iff ``symbol`` is a REAL code reference anywhere in ``tree`` --
    a function/class definition named ``symbol``, a ``Name`` node (a bare
    reference, call, or assignment target), an ``Attribute`` access
    (``x.symbol``), or an import/re-export of it (``from X import symbol``,
    with or without ``as``, or ``import X.symbol``). Deliberately NOT a
    substring search over the source text: fix round 3's own finding was
    that a chain hop pinned only by ``symbol in file_source`` is satisfied
    by a COMMENT containing the symbol's name, which proves nothing about
    whether the code still calls it. Docstrings and comments are not part
    of the AST outside string literals, so they cannot satisfy this."""
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) and node.name == symbol:
            return True
        if isinstance(node, ast.Name) and node.id == symbol:
            return True
        if isinstance(node, ast.Attribute) and node.attr == symbol:
            return True
        if isinstance(node, ast.ImportFrom) and any(alias.name == symbol for alias in node.names):
            return True
        if isinstance(node, ast.Import) and any(alias.name.rsplit(".", 1)[-1] == symbol for alias in node.names):
            return True
    return False


def _module_level_string_aliases(tree, value: str) -> set[str]:
    """Every module-level name assigned the literal string ``value`` --
    e.g. ``GATEWAY_FUNCTION_ENV_VAR = "SLACK_GATEWAY_FUNCTION_NAME"`` yields
    ``{"GATEWAY_FUNCTION_ENV_VAR"}``. Catches the constant-indirection shape
    (``os.environ[SOME_NAME]``) that no direct string search can see."""
    aliases: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and node.value.value == value:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    aliases.add(target.id)
    return aliases


@pytest.mark.parametrize("dotted", sorted(NOT_DERIVABLE))
def test_not_derivable_reads_still_exist(dotted):
    """NOT_DERIVABLE hand-declares reads no AST scan can find. That is only
    honest as long as the cited read is still there -- this is the guarantee
    part B of fix round 1 asked for: a future refactor that removes the read
    fails HERE rather than leaving a manifest entry nobody can explain.

    Fix round 2 replaced the original text-slice pin (which fell back to a
    same-module "stem" check that could pass for an unrelated reason -- e.g.
    it never actually verified ``_production_entitlement_reader`` was still
    referenced, only that ``github_jit`` appeared SOMEWHERE in the boundary's
    62 other mentions of it) with two AST-precise checks per entry:

    1. The cited READ FUNCTION, found anywhere in its module's tree
       (``ast.walk``, not top-level only, so a function nested inside
       another -- the shape ``_production_entitlement_reader`` itself
       uses -- is still found), references the variable name either as a
       literal string constant OR via a module-level alias assigned that
       same literal (the ``GATEWAY_FUNCTION_ENV_VAR = "SLACK_..."`` shape).
       Either the constant or the alias disappearing fails this.
    2. Every hop in the entry's CHAIN -- the sequence of (file, symbol) this
       entrypoint actually goes through to reach the read -- is still a
       literal substring of its own file. A chain of one hop still checks
       something specific (the read function's own name in the entrypoint's
       handler); a longer chain checks every intermediate hand-off too, so a
       severed call path fails on the SPECIFIC hop that broke, not on a
       generic "mentions this module somewhere" fallback.
    """
    from tests.terraform._env_closure import SRC_DIR

    for var, (module_rel, function_name, chain, _evidence) in NOT_DERIVABLE[dotted].items():
        module_path = SRC_DIR / module_rel
        assert module_path.is_file(), f"{dotted}'s NOT_DERIVABLE cites {module_rel}, which no longer exists"

        module_source = module_path.read_text()
        tree = ast.parse(module_source, filename=module_rel)
        fn = _function_def(tree, function_name)
        assert fn is not None, (
            f"{dotted}'s NOT_DERIVABLE claims {module_rel} defines {function_name}, but it no longer does"
        )

        literal_hits = {n.value for n in ast.walk(fn) if isinstance(n, ast.Constant) and n.value == var}
        aliases = _module_level_string_aliases(tree, var)
        name_hits = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} & aliases

        dynamic_provider_name = _evidence.startswith("dynamic-provider-name:")
        if dynamic_provider_name:
            suffixes = {
                "SSM_AWS_GOV_ACCESS_KEY_ID": "ACCESS_KEY_ID",
                "SSM_AWS_GOV_SECRET_ACCESS_KEY": "SECRET_ACCESS_KEY",
                "SSM_AWS_GOV_VEND_ACCESS_KEY_ID": "VEND_ACCESS_KEY_ID",
                "SSM_AWS_GOV_VEND_SECRET_ACCESS_KEY": "VEND_SECRET_ACCESS_KEY",
                "SSM_AWS_GOV_AGENT_VENDOR_EXTERNAL_ID": "AGENT_VENDOR_EXTERNAL_ID",
            }
            function_names = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)}
            function_constants = {n.value for n in ast.walk(fn) if isinstance(n, ast.Constant)}
            assert "ssm_env_name" in function_names and suffixes[var] in function_constants, (
                f"{dotted}'s {function_name} no longer derives provider SSM names dynamically"
            )
        assert literal_hits or name_hits or dynamic_provider_name, (
            f"{dotted}'s NOT_DERIVABLE claims {function_name} (in {module_rel}) reads {var}, but neither "
            f"that literal nor a module-level alias of it ({sorted(aliases) or 'none found'}) appears in "
            "its body -- the read may have been removed; update or delete this NOT_DERIVABLE entry"
        )

        for file_rel, symbol in chain:
            hop_path = SRC_DIR / file_rel
            assert hop_path.is_file(), (
                f"{dotted}'s NOT_DERIVABLE chain for {var} cites {file_rel}, which no longer exists"
            )
            hop_tree = ast.parse(hop_path.read_text(), filename=file_rel)
            assert _references_symbol(hop_tree, symbol), (
                f"{dotted}'s NOT_DERIVABLE chain for {var} cites {file_rel} referencing {symbol}, but that "
                "name is not a real definition, call, or attribute access there (only a comment or docstring "
                "mention, if anything) -- the call path may be severed"
            )


def test_references_symbol_rejects_comment_only_mentions():
    """Negative test for fix round 3's own finding: the chain-hop check in
    test_not_derivable_reads_still_exist previously did a plain substring
    search, which a COMMENT containing the symbol's name would satisfy even
    though the call path it claims to pin no longer exists. Proves
    _references_symbol does not make that mistake: a symbol appearing only
    in a comment (or only in a plain string literal, the docstring-adjacent
    case) must NOT count as a reference, while the same symbol genuinely
    called, assigned, or accessed as an attribute MUST count."""
    comment_only = ast.parse("# this module definitely calls get_slack_client() somewhere\nx = 1\n")
    assert not _references_symbol(comment_only, "get_slack_client"), (
        "a symbol mentioned only in a comment must not satisfy the chain-hop check"
    )

    string_literal_only = ast.parse('doc = "calls get_slack_client for real"\n')
    assert not _references_symbol(string_literal_only, "get_slack_client"), (
        "a symbol mentioned only inside a string literal must not satisfy the chain-hop check"
    )

    real_call = ast.parse("def f():\n    return get_slack_client()\n")
    assert _references_symbol(real_call, "get_slack_client"), "a genuine call must satisfy the chain-hop check"

    real_def = ast.parse("def get_slack_client():\n    pass\n")
    assert _references_symbol(real_def, "get_slack_client"), (
        "a genuine function definition must satisfy the chain-hop check"
    )

    real_attribute = ast.parse("x = deps.get_slack_client()\n")
    assert _references_symbol(real_attribute, "get_slack_client"), (
        "a genuine attribute access must satisfy the chain-hop check"
    )


@pytest.mark.parametrize("dotted", sorted(TERRAFORM_FUNCTIONS))
def test_not_derivable_vars_are_required_and_not_derived(dotted):
    """A NOT_DERIVABLE entry is only honest while it is BOTH declared in the
    manifest (it is a real requirement) AND absent from the AST derivation
    (if the derivation started finding it, the hand-declaration is now
    redundant and should be deleted, not kept as an untested duplicate)."""
    not_derivable = set(NOT_DERIVABLE.get(dotted, {}))
    if not not_derivable:
        return

    derived = _derive(dotted)
    manifest = all_manifests()[dotted]

    missing_from_manifest = not_derivable - set(manifest.required_env)
    assert not missing_from_manifest, (
        f"{dotted}'s NOT_DERIVABLE names {sorted(missing_from_manifest)}, which the MANIFEST doesn't require"
    )

    now_derivable = not_derivable & derived
    assert not now_derivable, (
        f"{dotted}'s NOT_DERIVABLE names {sorted(now_derivable)}, which the AST derivation now finds on its "
        "own -- remove these entries from NOT_DERIVABLE, they no longer need hand-declaration"
    )


@pytest.mark.parametrize("dotted", sorted(TERRAFORM_FUNCTIONS))
def test_not_required_exclusions_are_still_real_derivation_artifacts(dotted):
    """A NOT_REQUIRED entry that the derivation no longer finds is stale --
    the code changed under it and the exclusion's reason may no longer hold."""
    derived = _derive(dotted)
    stale = NOT_REQUIRED[dotted] - derived

    assert not stale, f"{dotted}'s NOT_REQUIRED names {sorted(stale)} the derivation no longer finds -- remove them"


@pytest.mark.parametrize("dotted", sorted(TERRAFORM_FUNCTIONS))
def test_not_required_exclusions_are_not_secretly_configured(dotted):
    """If terraform DOES set an excluded name, it should be declared instead
    of excluded -- an excluded-but-configured name is a manifest that
    understates what the function actually gets.

    WHAT THIS DOES NOT CATCH (fix round 1 made this explicit rather than
    implicit): a name excluded here can still be genuinely read on a live
    path terraform simply hasn't been told about -- that is exactly the
    review's finding, and no static check over NOT_REQUIRED's own membership
    can distinguish "dead" from "live but unconfigured" the way reading the
    call graph did. The two assertions below instead enforce that the three
    per-entrypoint tables this module keeps (NOT_REQUIRED, backlog,
    required_env) stay MUTUALLY EXCLUSIVE, so a name can only ever be
    tracked in the one bucket whose meaning was actually verified for it."""
    filename, resource = TERRAFORM_FUNCTIONS[dotted]
    configured = env_names(tf_text(filename), resource)
    not_required = NOT_REQUIRED[dotted]
    backlog = CONSEQUENCE_A_BACKLOG.get(dotted, frozenset())
    required = set(all_manifests()[dotted].required_env)

    wrongly_excluded = not_required & configured
    assert not wrongly_excluded, (
        f"{dotted} excludes {sorted(wrongly_excluded)} as unnecessary, but {filename}'s {resource} "
        "sets them -- declare them in the MANIFEST instead of excluding them"
    )

    overlap_with_backlog = not_required & backlog
    assert not overlap_with_backlog, (
        f"{dotted} lists {sorted(overlap_with_backlog)} in BOTH NOT_REQUIRED and CONSEQUENCE_A_BACKLOG -- "
        "a name is either dead (NOT_REQUIRED) or live-but-unconfigured (backlog), never both"
    )

    overlap_with_required = not_required & required
    assert not overlap_with_required, (
        f"{dotted} lists {sorted(overlap_with_required)} in BOTH NOT_REQUIRED and the MANIFEST's required_env -- "
        "a name that is required cannot also be excluded as unnecessary"
    )
