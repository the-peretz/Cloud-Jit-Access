"""TASK 11 -- CROSS-CUTTING terraform invariants for the authority boundary.

WHY A SECOND FILE, and what belongs in which.

``test_trusted_authority_terraform.py`` (Task 6/7/8) pins the BOUNDARY: its
role, its env, its tables. ``test_github_jit.py`` (Tasks 4/10) pins the GITHUB
resources: the tables, the signing key, the worker roles. Both are per-subject
and both are thorough.

What neither can express is an invariant that RANGES OVER BOTH -- "signing
authority, everywhere in the tree, belongs to exactly these two roles on
exactly these two disjoint key sets". Each file can only see its own half, so
a grant that moves a capability ACROSS the split is invisible to both. That is
the class of defect this file exists for.

Nothing here duplicates an assertion in either file. Duplication would be
worse than useless: it is vacuity mechanism 2 (a two-layer defence where
fixing one silently makes the other's test pass for free), which this feature
has already been bitten by.

TERRAFORM IS NOT DEPLOYED IAM. Every assertion here reads HCL. It proves what
the next ``terraform apply`` WOULD create, never what is live in the account
right now -- drift, a manual console edit, or an unapplied plan are all
invisible. The live half is
``docs/github-jit-authority-cutover.md``'s negative-check matrix, which must
be executed against the real account before GitHub is enabled.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

TERRAFORM_DIR = Path(__file__).parents[2] / "infrastructure" / "terraform"
SRC_DIR = Path(__file__).parents[2] / "src"

#: Roles that serve PUBLIC, attacker-reachable traffic. If any of these gains
#: a write on authority state, the whole gate is void regardless of what the
#: application code does.
PUBLIC_TIER_ROLES = frozenset(
    {
        "lambda_exec",  # the general Slack bot
        "api_role",  # the general API / console / MCP
        "grant_worker_exec",  # the AWS grant worker
        "revoke_exec",  # the AWS revoke worker
        "agent_vend_exec",
        "scheduler_role",
    }
)

#: Tables whose contents DECIDE a GitHub authorization. A public-tier write on
#: any of these forges authority rather than merely observing it.
AUTHORITY_STATE_TABLES = (
    "aws_dynamodb_table.github_authority",
    "aws_dynamodb_table.github_authority_audit",
    "aws_dynamodb_table.policy_authority",
    "aws_dynamodb_table.evidence_replay",
    "aws_dynamodb_table.protected_messages",
)

WRITE_ACTIONS = ("dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:*")


def _every_tf_file() -> dict[str, str]:
    return {path.name: path.read_text() for path in sorted(TERRAFORM_DIR.glob("*.tf"))}


def _role_policies() -> list[tuple[str, str]]:
    """``(role_name, policy_body)`` for every ``aws_iam_role_policy`` in the tree.

    Derived by walking every ``.tf`` file, so a policy added in a NEW file is
    covered without anyone remembering to extend a list. A hand-maintained
    file list is exactly the failure mode the env-var pin in
    ``test_trusted_authority_terraform.py`` documents.
    """
    found: list[tuple[str, str]] = []
    for text in _every_tf_file().values():
        for chunk in text.split('resource "aws_iam_role_policy" ')[1:]:
            body = chunk.split("\nresource ", maxsplit=1)[0]
            match = re.search(r"role\s*=\s*aws_iam_role\.(\w+)\.(?:id|name)", body)
            if match is not None:
                found.append((match.group(1), body))
    return found


def _roles_holding(action: str, *, on_resource: str) -> set[str]:
    """Every role granted ``action`` on ``on_resource``, ACROSS ALL FILES."""
    from tests.test_terraform_security import _statements_granting

    # ``.arn`` is REQUIRED in the match, not optional. Without it
    # "aws_dynamodb_table.github_authority" is a PREFIX of
    # "aws_dynamodb_table.github_authority_audit", so a PutItem on the audit
    # table would be reported as a write on the authority table -- which is
    # exactly the false positive this helper produced before the anti-vacuity
    # test below caught it. The workers legitimately Put to the audit table
    # and are Get/Query-only on the authority table (github_jit.tf:499).
    needle = on_resource if on_resource.endswith(".arn") else on_resource + ".arn"

    holders: set[str] = set()
    for role, body in _role_policies():
        for statement in _statements_granting(body, action):
            if needle in statement:
                holders.add(role)
    return holders


# ---------------------------------------------------------------------------
# 1. SIGNING AUTHORITY, AS ONE SET, ACROSS THE WHOLE TREE
# ---------------------------------------------------------------------------


def test_kms_Sign_exists_in_exactly_two_places_on_two_DISJOINT_key_sets():
    """The cross-file invariant neither per-subject file can state.

    ``test_github_jit.py`` proves only ``github_authority_exec`` signs the
    AUTHORIZATION key. ``test_trusted_authority_terraform.py`` proves only
    ``slack_boundary_exec`` signs the ASSERTION keys. Neither can see the
    other's half -- so neither would notice a role acquiring BOTH, which is
    the single grant that would collapse the two-process split: one principal
    able to mint an identity assertion AND the execution envelope it
    authorizes.

    Set equality on the whole tree, and DISJOINTNESS asserted explicitly.
    """
    from tests.test_terraform_security import _statements_granting

    signers: dict[str, set[str]] = {}
    for role, body in _role_policies():
        for statement in _statements_granting(body, "kms:Sign"):
            keys = set(re.findall(r"aws_kms_key\.(\w+)\.arn", statement))
            if keys:
                signers.setdefault(role, set()).update(keys)

    assert set(signers) == {"github_authority_exec", "slack_boundary_exec"}, (
        f"kms:Sign is held by roles other than the two authorities: {sorted(signers)}"
    )
    assert signers["github_authority_exec"] == {"github_authorization"}
    assert signers["slack_boundary_exec"] == {"slack_assertion", "web_assertion"}
    assert signers["github_authority_exec"].isdisjoint(signers["slack_boundary_exec"]), (
        "one role can now sign both an identity assertion and the execution "
        "envelope it authorizes -- the two-process split is void"
    )


def test_no_role_anywhere_holds_a_kms_wildcard_on_ANY_signing_key():
    """A denylist on ``kms:Sign`` is defeated by ``kms:*``.

    ``test_github_jit.py`` refuses the wildcard on the AUTHORIZATION key only.
    This covers all three signing keys in one assertion, so a wildcard added
    against the assertion keys -- which that file cannot see -- is caught.
    """
    from tests.test_terraform_security import _statements_granting

    for role, body in _role_policies():
        for statement in _statements_granting(body, "kms:*"):
            for key in ("github_authorization", "slack_assertion", "web_assertion"):
                assert key not in statement, f"{role} holds kms:* over the {key} key"


# ---------------------------------------------------------------------------
# 2. NO PUBLIC-TIER WRITE ON ANY AUTHORITY-DECIDING TABLE
# ---------------------------------------------------------------------------


def test_no_PUBLIC_TIER_role_can_write_ANY_authority_state_table():
    """THE SINGLE ASSERTION THE WHOLE GATE RESTS ON.

    If a public-tier role can write ``github_authority``, an attacker who
    compromises the general API forges an ``EVIDENCE#decision`` row directly
    and every downstream signature, binding and cancellation check is
    decorative -- they all verify a row the attacker authored.

    The existing per-file pins cover single tables from a single file's point
    of view. This crosses BOTH dimensions at once: every public role x every
    authority table x every write action x every file.

    NO TEST IN tests/security/ CAN SEE THIS. moto authorizes everything, so
    the attack suite's "no decision row was written" assertions would hold
    just as well over a system that granted the API role full write access.
    This pin is the ONLY code-level proof, and it is still only a proof about
    terraform -- see the module docstring.
    """
    violations = []
    for table in AUTHORITY_STATE_TABLES:
        for action in WRITE_ACTIONS:
            for role in _roles_holding(action, on_resource=table):
                if role in PUBLIC_TIER_ROLES:
                    violations.append(f"{role} holds {action} on {table}")

    assert violations == [], "public-tier roles can forge authority state: " + "; ".join(violations)


def test_the_sweep_above_is_actually_LOOKING_at_something():
    """Anti-vacuity for the pin above.

    If the resource names or the helper drifted, every lookup would return the
    empty set and the sweep would pass over a tree granting anything. So the
    same machinery is asserted to FIND the writers we know exist.
    """
    authority_writers = set()
    for action in ("dynamodb:PutItem", "dynamodb:UpdateItem"):
        authority_writers |= _roles_holding(action, on_resource="aws_dynamodb_table.github_authority")

    assert authority_writers == {"github_authority_exec", "slack_boundary_exec"}, (
        f"the sweep cannot see the known authority-table writers, so its "
        f"negative result means nothing. Found: {sorted(authority_writers)}"
    )


def test_the_authority_role_cannot_WRITE_the_protected_policy_documents():
    """Read-only, and the asymmetry is load-bearing.

    ``github_authority_exec`` reads ``policy_authority`` on every
    authorization -- including the ``github_installation`` document. A process
    that could WRITE that document could redirect every future grant at an
    installation it controls, and it would be doing so with a perfectly valid
    signature, because it also holds ``kms:Sign``.

    Sign + write-the-installation-document in one role is the exact
    combination that makes the envelope meaningless.
    """
    for action in WRITE_ACTIONS:
        holders = _roles_holding(action, on_resource="aws_dynamodb_table.policy_authority")
        assert "github_authority_exec" not in holders, (
            f"the signing authority holds {action} on the protected policy table"
        )


# ---------------------------------------------------------------------------
# 3. THE HAND-MAINTAINED MODULE LIST
# ---------------------------------------------------------------------------


def test_the_boundary_env_pin_covers_every_module_the_boundary_IMPORTS():
    """The env-var pin's module list is HAND-MAINTAINED. This checks it.

    ``test_trusted_authority_terraform.py:293`` scans a literal list of
    modules for the env vars the boundary needs. That list has already been
    wrong once, in exactly the way that matters: ``scim_deprovision.py`` runs
    on the boundary but was not listed, ``REVOKE_LAMBDA_NAME`` went unset,
    the enqueue raised, the routers swallowed it by design, and offboarding
    died silently while 13 tests stayed green.

    So this derives the boundary's FIRST-PARTY IMPORTS from the AST of
    ``app_identity_boundary.py`` -- including the function-local imports,
    which is how that module loads almost everything -- and requires each to
    be either listed or consciously excluded.

    This is deliberately about the LIST, not the env vars: it does not re-run
    the other file's scan (that would be the two-layer duplication this file
    avoids). It only ensures the other file's list has not gone stale.
    """
    pin_source = (Path(__file__).parent / "test_trusted_authority_terraform.py").read_text()
    listed = set(re.findall(r'^\s+"((?:\w+/)?\w+\.py)",', pin_source, flags=re.MULTILINE))
    assert listed, "could not recover the module list from the env-var pin"

    boundary = SRC_DIR / "app_identity_boundary.py"
    tree = ast.parse(boundary.read_text())

    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("src."):
            parts = node.module.split(".")[1:]
            # ``from src.security import web_ingress`` -> security/web_ingress.py
            for alias in node.names:
                imported.add("/".join([*parts, alias.name]) + ".py")
            # ``from src.security.web_ingress import X`` -> security/web_ingress.py
            imported.add("/".join(parts) + ".py")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("src."):
                    imported.add("/".join(alias.name.split(".")[1:]) + ".py")

    # Only modules that EXIST as files, and only the security/github_jit
    # surface the pin is about -- the pin covers the boundary's own
    # authorization-relevant reads, not every helper it touches.
    relevant = {
        module
        for module in imported
        if (SRC_DIR / module).is_file() and module.split("/")[0] in {"security", "github_jit"}
    }

    #: Consciously excluded, with reasons. Each reads NO table and therefore
    #: contributes no env var the pin could check.
    EXCLUDED = {
        "security/evidence.py",  # pure verification over bytes; no I/O
        "security/slack_gateway.py",  # env read via the boundary itself
        "security/protected_messages.py",  # table injected by the caller
        "security/store.py",  # table name injected by the caller
        "security/policy_authority.py",  # table name injected by the caller
        "github_jit/authority_store.py",  # table names injected by the caller
        # TASK 18b. handle_github_jit_followup imports both of these
        # function-locally. Neither reads an env var directly -- entitlement_
        # store.py's EntitlementStore takes its table name as a constructor
        # argument (the SAME injected-by-caller shape as authority_store.py/
        # store.py/policy_authority.py above), and github_followup.py reads
        # no table at all: run_followup's own FollowupDeps carries every
        # store/callable it needs, already resolved by its caller.
        "github_jit/entitlement_store.py",  # table name injected by the caller
        "security/github_followup.py",  # reads no table; every store arrives via FollowupDeps
        "github_jit/models.py",  # dataclasses only
        "github_jit/signing.py",  # KMS only, no table
        "github_jit/config.py",  # plan-given defaults, no table
        "security/oauth_boundary.py",  # reached via web_ingress, which IS listed
        "security/slack_rendering.py",  # rendering only
        # TASK 23B. Both read NO table, so neither contributes an env var this
        # pin could check -- the web GitHub routes' table reads all go through
        # github_jit.web_boundary_deps(), which IS covered (its own env-var pin
        # is derived from its AST in tests/terraform/test_github_jit_web.py).
        "security/web_github.py",  # path predicate + payload shaping; no I/O
        # Reads no env var and no table: every store, claim and seam arrives through
        # EmailSubmitServices, resolved by the boundary (the same shape as github_followup.py).
        "security/github_email_submit.py",
        "github_jit/projection.py",  # pure: "reads no store and can write nothing"
        # TASK 18a. The handler-wide deadline/ack-path clients: bounded
        # botocore Config objects and a monotonic clock, no table name or
        # SSM secret anywhere in it -- contributes no env var this pin could
        # check.
        "security/deadline.py",
        # Boundary-issued MAC over the details modal metadata: stdlib HMAC over
        # bytes, environment-free by design -- the caller derives and passes the
        # key, so it reads no table and no env var.
        "security/modal_metadata.py",
        # Per-view claim key and lease constant: stdlib only, environment-free;
        # enforced by test_the_module_is_stdlib_only_and_reads_no_environment in
        # tests/security/test_view_submission_identity.py.
        "security/view_submission_identity.py",
        # Post-claim failure helpers (release_best_effort): the pin in
        # tests/security/test_dispatch_common.py allows `import logging`, and
        # `from` imports of __future__, datetime and botocore.exceptions ONLY
        # (so botocore.session, which reads env, cannot slip in), and fails on
        # any `environ`/`getenv` in the source.
        "security/dispatch_common.py",
        # Console roles resolver: the store arrives from web_ingress._policy_authority(),
        # which IS listed and owns the POLICY_AUTHORITY_TABLE read; this module reads no env var.
        "security/console_roles.py",
        # Stdlib-only logging filter (SCIM alarm-token neutraliser): no table, no env var.
        "security/log_token_guard.py",
        # Request-path helpers (route normalisation, canonical path): stdlib only, no table, no env var.
        "security/web_request.py",
    }

    missing = sorted(relevant - listed - EXCLUDED)
    assert missing == [], (
        "app_identity_boundary imports these modules, but the HAND-MAINTAINED "
        "list in test_trusted_authority_terraform.py's env-var pin does not "
        "cover them and they are not consciously excluded here. A table read "
        "from one of them resolves to src/config.py's DEFAULT name, which in "
        "this deployment is a table that does not exist: " + ", ".join(missing)
    )


# ---------------------------------------------------------------------------
# 4. THE FOURTH LAMBDA `make deploy` DOES NOT KNOW ABOUT
# ---------------------------------------------------------------------------


def test_reserved_concurrency_does_NOT_isolate_slack_from_a_web_burst():
    """Documented as a LIMITATION, pinned so it cannot be silently 'fixed'.

    The boundary serves four surfaces in ONE function -- Slack ingress, Slack
    egress, web/OAuth and SCIM. A reserved-concurrency setting is per
    FUNCTION, so a JumpCloud provisioning burst or a console stampede shares
    the pool with the 3-second Slack ack path. Only a SECOND Lambda resource
    isolates them.

    This test asserts the situation is as described, so that a future reader
    who sees ``reserved_concurrent_executions`` appear does not conclude the
    isolation problem was solved by it.
    """
    text = (TERRAFORM_DIR / "trusted_authority.tf").read_text()

    functions = text.count('resource "aws_lambda_function"')
    assert functions == 1, (
        f"the boundary is no longer one function ({functions}); if the "
        "surfaces have been split, the runbook's concurrency warning and the "
        "env-var pin's module list must both be split with it"
    )


# ---------------------------------------------------------------------------
# 5. SPEC 4.4: WHICH AUTHORIZATION INPUTS ARE STILL PUBLIC-WRITABLE
# ---------------------------------------------------------------------------


def test_the_GitHub_decision_reads_NO_public_writable_policy_table():
    """BLOCKER 1. Derived from the SOURCE, because IAM alone cannot say this.

    THE GREEN-FOR-THE-WRONG-REASON THIS REPLACES. The previous version derived
    its answer purely from ``iam.tf``: it listed which public-tier roles hold
    writes on six tables, and asserted that set. That set is UNCHANGED by
    blocker 1 -- ``api_role`` still writes ``role_policies`` and ``workflows``
    for the AWS/Tencent/Alicloud admin authoring surface, which is correct and
    must keep working. So the old assertion would have stayed green while the
    exposure it named was closed, and equally would have stayed green if the
    fix were reverted. It measured the wrong thing.

    What actually decides the exposure is WHICH TABLES THE GITHUB DECISION
    READS. So this walks ``src/github_jit/inputs.py`` and asserts it names no
    public reader at all: every authorization input now comes from
    ``PolicyAuthorityStore``. Re-introducing a public read -- the "fallback"
    blocker 1 forbids -- puts a name back and fails here.

    SCIM IS THE DELIBERATE EXCEPTION AND IS ASSERTED AS ONE. The requester's
    group membership is still read from ``scim_users``/``scim_groups``, which
    ``api_role`` writes. That is the IDENTITY store rather than the policy
    store, moving it is a provisioning change, and it is scoped out of blocker
    1 -- recorded here as a named remainder rather than left as an oversight.
    """
    tree = ast.parse((SRC_DIR / "github_jit" / "inputs.py").read_text())

    # COMMENTS AND DOCSTRINGS STRIPPED. A pin on this branch passed once
    # because the name it looked for survived in a comment beside the code
    # that no longer used it. Comments are already absent from the AST;
    # docstrings are blanked explicitly, so only EXECUTABLE code is searched.
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and node.body
            and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
        ):
            node.body[0].value.value = ""

    # CALL TARGETS AND IMPORTS, not every bare name. A reader is only reached
    # by being CALLED or IMPORTED; matching every ``ast.Name`` also caught
    # ``PolicyInputs``' own ``auto_approve_enabled`` FIELD, which is part of
    # this module's contract (``authority.py`` reads it) and shares a reader's
    # spelling by coincidence. Renaming the field to satisfy a test would be
    # the test dictating the design; narrowing the scan to the positions that
    # can actually constitute a read is the honest fix, and it does not weaken
    # the pin -- a public read has to appear in one of these positions.
    called: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                called.add(func.id)
            elif isinstance(func, ast.Attribute):
                called.add(func.attr)
    imported = {
        alias.asname or alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
    }
    names = called | imported

    #: The public readers whose presence in this module WOULD be the exposure.
    public_readers = {
        "get_ruleset",
        "load_ruleset_snapshot",
        "list_workflows",
        "list_workflow_records",
        "auto_approve_enabled",
        "get_account",
        "get_config_value",
    }
    reached = sorted(public_readers & names)

    assert reached == [], (
        "the GitHub decision path reads a PUBLIC-WRITABLE table again via "
        f"{reached}. Every authorization input must come from "
        "PolicyAuthorityStore, with no protected-first-public-fallback: an "
        "attacker who deletes the protected row would otherwise get the "
        "writable copy honoured again."
    )

    # AND THE PROTECTED STORE IS ACTUALLY REACHED -- without this a module
    # that read NOTHING would satisfy the assertion above.
    assert "PolicyAuthorityStore" in names, (
        "inputs.py no longer reaches the protected store at all; the assertion above has gone vacuous"
    )

    # THE NAMED REMAINDER: identity, still public-writable, deliberately.
    scim_exposure = {}
    for table in ("scim_users", "scim_groups"):
        writers = set()
        for action in WRITE_ACTIONS:
            writers |= _roles_holding(action, on_resource=f"aws_dynamodb_table.{table}")
        public = writers & PUBLIC_TIER_ROLES
        if public:
            scim_exposure[table] = sorted(public)

    assert scim_exposure == {
        "scim_groups": ["api_role"],
        "scim_users": ["api_role"],
    }, (
        "the SCIM identity exposure -- the one input blocker 1 deliberately "
        f"left public -- has changed: {scim_exposure}. Closing it is a "
        "provisioning change and must shrink this pin deliberately."
    )
