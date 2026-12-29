"""Task 23b: the terraform pins for the WEB GitHub boundary.

WHY THESE TESTS CANNOT BE WRITTEN IN PYTHON-WITH-MOTO. moto AUTHORIZES
EVERYTHING -- ten defects in this feature landed that way, and the eleventh is
fixed by this file's first test. No mocked-AWS test can see a missing IAM grant,
a missing env var or a missing queue permission: every call succeeds against the
mock and fails AccessDenied only in production. So the ONLY proof is a pin that
parses the .tf source, and it parses it WITH COMMENTS STRIPPED -- an earlier pin
in this feature passed because the variable name it looked for survived in the
comment beside the assignment rather than in the assignment.

WHAT IS PINNED HERE.

1. The boundary role holds the READS its GitHub deps perform. This gap predates
   Task 23b: ``boundary_deps()`` (Task 22) already builds a CatalogStore and an
   EntitlementStore, and the role held a grant on neither.
2. It still holds NO WRITE on those two tables. The read grant must not have
   been widened into one while nobody was looking.
3. The general API Lambda still carries no GITHUB_* variable. Task 23b routes
   web GitHub reads through the boundary specifically so this stays true; if a
   later change routed them through the general API instead, this fails -- and
   per the standing ruling, the pin is right and the routing would be wrong.
"""

from __future__ import annotations

import re

from tests.terraform._hcl import TERRAFORM_DIR
from tests.terraform._hcl import block as _block
from tests.terraform._hcl import no_comments as _strip_comments


def _boundary_authority_policy() -> str:
    return _strip_comments(
        _block(
            (TERRAFORM_DIR / "github_jit.tf").read_text(),
            "aws_iam_role_policy",
            "slack_boundary_authority",
        )
    )


# ---------------------------------------------------------------------------
# 1. The boundary holds the reads its deps perform
# ---------------------------------------------------------------------------


def test_the_boundary_holds_the_catalog_and_entitlement_reads_its_deps_perform():
    """THE ELEVENTH MOTO-AUTHORIZES-EVERYTHING DEFECT, closed.

    ``boundary_deps()`` and ``web_boundary_deps()`` both build a
    ``CatalogStore`` (read by the identity resolver's
    ``read_identity_snapshot``) and an ``EntitlementStore`` (read by
    ``preflight``). Without a grant on those two tables the FIRST real GitHub
    submission -- Slack or web -- fails AccessDenied inside the identity
    resolver, and the requester is told their identity could not be resolved:
    a message that sends an operator to the SAML link rather than to IAM.
    """
    policy = _boundary_authority_policy()

    for table in ("github_catalog", "github_entitlements"):
        assert f"aws_dynamodb_table.{table}.arn" in policy, (
            f"aws_iam_role_policy.slack_boundary_authority must grant a read on {table}: "
            "github_jit.boundary_deps() and web_boundary_deps() both read it, and moto "
            "authorizes everything so no mocked test can see this missing"
        )

    assert "dynamodb:Query" in policy, (
        "query_generation (catalog/identity snapshots) and read_active_grants_for_action "
        "(grant rows) are both Query calls -- GetItem alone is not enough"
    )
    assert "dynamodb:GetItem" in policy, "the pointer and baseline/operation rows are GetItem reads"


def test_the_boundary_read_grant_names_no_index():
    """The two Query calls run on the tables' OWN keys, not a GSI.

    ``read_active_grants_for_action`` is explicit that it queries the table key
    rather than the index so the read is STRONGLY CONSISTENT -- the maximum-role
    computation that decides what GitHub should hold must never run on
    eventually consistent data, and a GSI cannot be consistent. So no
    ``/index/`` ARN is needed here, and granting one would be an unearned
    standing capability rather than a convenience.
    """
    policy = _boundary_authority_policy()

    # The sanctioned indexes, each in its own statement: project 2's "my GitHub
    # requests" list (pinned in test_github_jit.py), and one person's open team
    # grants, which only an index can list (pinned in test_team_boundary_wiring.py).
    allowed = {
        f'Resource = ["${{aws_dynamodb_table.{index}"]'
        for index in (
            "github_authority.arn}/index/github-subject-index",
            "github_team_entitlements.arn}/index/subject-index",
        )
    }
    offenders = [line.strip() for line in policy.splitlines() if "/index/" in line and line.strip() not in allowed]
    assert not offenders, (
        f"the boundary's github read grant names an index: {offenders}. Both of its Query "
        "calls are consistent reads on the table key; an index ARN here is unearned."
    )


# ---------------------------------------------------------------------------
# 2. And still no write
# ---------------------------------------------------------------------------


def test_the_boundary_cannot_write_the_catalog_or_entitlement_tables():
    """READ-ONLY, and this is the half that stops the grant creeping.

    The boundary creates the authority INTENT and nothing else. Baselines,
    grants, generations and leases belong to the grant worker: a boundary that
    could write them could author the very state its own intent is later checked
    against, which is the separation design section 3 exists for.

    Asserted per-STATEMENT rather than over the whole policy, because the policy
    legitimately contains ``dynamodb:PutItem`` -- on the authority table, in a
    different statement. A whole-document search for the string would either
    fail on that legitimate grant or, if inverted, pass while a write on these
    two tables sat in the same statement as the read.
    """
    raw = _boundary_authority_policy()
    # Recover the statement structure without an HCL parser: each Resource list
    # and its sibling Action list share one `{ ... }` block.
    blocks = re.findall(r"\{[^{}]*Action[^{}]*Resource[^{}]*\}", raw, flags=re.DOTALL)
    assert blocks, "the statement extraction found nothing -- the derivation is broken"

    write_actions = {"PutItem", "UpdateItem", "DeleteItem", "BatchWriteItem", "TransactWriteItems"}
    for block in blocks:
        if "github_catalog" not in block and "github_entitlements" not in block:
            continue
        found = sorted(action for action in write_actions if action in block)
        assert not found, (
            f"the statement granting the boundary access to the catalog/entitlement tables "
            f"also grants {found}. The boundary writes the authority intent and nothing else."
        )


def test_the_authority_table_write_stays_in_its_own_statement():
    """The CONTROL for the test above.

    A per-statement write check would pass trivially if the policy had stopped
    granting the boundary its authority PutItem at all -- which would break every
    GitHub submission, Slack and web. This pins that the legitimate write is
    still there, so the test above is refusing a real widening rather than
    describing an empty policy.
    """
    raw = _boundary_authority_policy()
    blocks = re.findall(r"\{[^{}]*Action[^{}]*Resource[^{}]*\}", raw, flags=re.DOTALL)

    authority_writes = [block for block in blocks if "github_authority.arn" in block and "PutItem" in block]
    assert authority_writes, (
        "the boundary must still hold dynamodb:PutItem on the authority table -- without it "
        "no GitHub request can be created on any surface"
    )


# ---------------------------------------------------------------------------
# 3. The general API Lambda is still GitHub-free
# ---------------------------------------------------------------------------


def test_the_general_api_lambda_carries_no_github_variable():
    """RULING 2, re-pinned for the WEB surface specifically.

    Task 22 pinned this for ``aws_lambda_function.main`` (the public Slack
    handler). Task 23b's web reads had a second tempting home: the general API
    Lambda, which already serves every other console read. Routing them there
    would need a GITHUB_* variable and a grant on the protected tables, and
    design section 3 keeps those "separate from public-writable request/
    projection tables" -- a read grant for a presentation convenience is the
    first step toward arguing a write is fine too.

    So the reads go through the boundary, and this pin is what makes that a
    property rather than a preference. If a later change routes them through the
    API Lambda, THIS TEST IS RIGHT AND THE ROUTING IS WRONG.
    """
    api_function = _strip_comments(_block((TERRAFORM_DIR / "api_v1.tf").read_text(), "aws_lambda_function", "api"))

    offenders = [line.strip() for line in api_function.splitlines() if "GITHUB_" in line]
    assert not offenders, (
        f"aws_lambda_function.api must carry no GITHUB_* variable; found {offenders}. "
        "The web GitHub routes are served in the trusted boundary, which holds the grants."
    )


def test_the_api_lambda_role_holds_no_grant_on_any_github_table():
    """The other half: a variable is a promise, a grant is the capability.

    Checked across EVERY policy attached to the API role rather than one named
    policy, because the failure this guards against is a grant added in a file
    nobody thought to look in.
    """
    api_role_policies: list[tuple[str, str]] = []
    for path in TERRAFORM_DIR.glob("*.tf"):
        text = path.read_text()
        for match in re.finditer(r'resource\s+"aws_iam_role_policy"\s+"([^"]+)"', text):
            block = _strip_comments(_block(text, "aws_iam_role_policy", match.group(1)))
            if "aws_iam_role.api_exec" in block or "aws_iam_role.lambda_exec" in block:
                api_role_policies.append((f"{path.name}:{match.group(1)}", block))

    assert api_role_policies, "no policy for the api/lambda exec roles was found -- the scan is broken"

    for name, block in api_role_policies:
        offenders = [line.strip() for line in block.splitlines() if "aws_dynamodb_table.github_" in line]
        assert not offenders, (
            f"{name} grants the public handler role access to a github table: {offenders}. "
            "Those tables are the authority's; public handlers reach them through the boundary."
        )


# ---------------------------------------------------------------------------
# 4. The boundary's env still covers what the WEB deps read
# ---------------------------------------------------------------------------


def test_the_boundary_environment_covers_the_web_deps_env_reads():
    """DERIVED FROM THE AST, not from a hand-written list.

    A list would stay green the day ``web_boundary_deps`` reads one more
    variable -- which is exactly how variables have gone missing in this feature
    before. Extracting the requirement from the function's own
    ``os.environ[...]`` subscripts means a new read is a new requirement
    automatically.

    ``AWS_REGION`` is discarded because it is provided by the Lambda runtime,
    and ``GITHUB_ENTITLEMENTS_TABLE`` is added because it is read by the helper
    ``web_boundary_deps`` builds rather than by its own body.
    """
    import ast

    root = TERRAFORM_DIR.parents[1]
    tree = ast.parse((root / "src" / "handlers" / "github_jit.py").read_text())

    web_deps = next(
        node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == "web_boundary_deps"
    )
    required = {
        node.slice.value
        for node in ast.walk(web_deps)
        if isinstance(node, ast.Subscript)
        and isinstance(node.slice, ast.Constant)
        and isinstance(node.slice.value, str)
        and isinstance(node.value, ast.Attribute)
        and node.value.attr == "environ"
    }
    required.add("GITHUB_ENTITLEMENTS_TABLE")
    required.discard("AWS_REGION")

    assert required, "the env-var extraction found nothing -- the derivation is broken"

    boundary = _strip_comments(
        _block(
            (TERRAFORM_DIR / "trusted_authority.tf").read_text(),
            "aws_lambda_function",
            "slack_boundary",
        )
    )

    missing = sorted(name for name in required if f"{name} " not in boundary and f"{name}=" not in boundary)
    assert not missing, (
        f"aws_lambda_function.slack_boundary is missing {missing}, which "
        "github_jit.web_boundary_deps() reads from os.environ -- without them a console "
        "GitHub request fails inside the boundary"
    )


def test_the_terraform_still_parses_as_json_where_it_claims_to():
    """A cheap guard that the policy edit did not break the jsonencode body.

    ``terraform validate`` is the real check and is run separately; this catches
    the specific mistake of an unbalanced brace inside the statement list, which
    would make every test above match against a truncated block and pass.
    """
    policy = _boundary_authority_policy()

    assert policy.count("{") == policy.count("}"), "unbalanced braces in the boundary policy block"
    assert policy.count("[") == policy.count("]"), "unbalanced brackets in the boundary policy block"
    # Sanity: the extraction really did capture a statement list.
    assert "Version" in policy and "Statement" in policy


# ---------------------------------------------------------------------------
# 5. The intake kill switch is actually CONSUMED (fix round 1)
# ---------------------------------------------------------------------------
#
# THE GAP THIS CLOSES. test_github_jit_deploy.py already pins that
# ``var.flag_github_jit_accept_requests`` reaches the boundary's ENVIRONMENT. That is
# a strictly weaker claim than "anything reads it", and for one release it was
# the only claim that held: the variable was set by terraform and read NOWHERE
# in src/. An operator would have flipped it during an incident, seen no error,
# and believed intake had stopped.
#
# So this pins BOTH ENDS -- terraform sets it, and src/ consumes it -- because
# either half alone is satisfiable by a dead switch.


def _src_root():
    import pathlib

    import src

    return pathlib.Path(src.__file__).parent


def test_the_intake_variable_is_consumed_by_source_and_not_merely_set():
    """BOTH ENDS OF THE WIRE, in one test, so neither can be orphaned.

    Comments stripped on the terraform side for the reason this file's header
    gives: a pin in this feature once passed because the identifier it searched
    for survived in the comment beside the assignment. On the source side the
    same stripping is not needed -- a Python comment mentioning the variable
    cannot read it -- but the ASSIGNMENT is what is matched either way.
    """
    boundary_env = _strip_comments(
        _block(
            (TERRAFORM_DIR / "trusted_authority.tf").read_text(),
            "aws_lambda_function",
            "slack_boundary",
        )
    )
    assert re.search(
        r"FLAG_GITHUB_JIT_ACCEPT_REQUESTS\s*=\s*tostring\(var\.flag_github_jit_accept_requests\)", boundary_env
    ), "terraform must set the intake flag on the boundary"

    # CODE, NOT COMMENTS, on both scans below. src/app.py's manifest carries a
    # comment explaining that main does NOT read intake (it creates no GitHub
    # JIT request); a raw-text scan pins that file into the consumer set on the
    # strength of prose that says the opposite of what the set means.
    code = {
        path.relative_to(_src_root()).as_posix(): re.sub(r"#.*", "", path.read_text())
        for path in _src_root().rglob("*.py")
    }

    consumers = sorted(path for path, text in code.items() if "github_jit.accept_requests" in text)
    assert consumers, (
        "terraform sets FLAG_GITHUB_JIT_ACCEPT_REQUESTS but no source file names the "
        "registry flag github_jit.accept_requests. "
        "A kill switch that gates nothing is worse than no switch: an operator "
        "flips it during an incident, sees no error, and believes intake stopped."
    )
    assert consumers == ["app_identity_boundary.py", "core/flags.py", "security/web_github.py"], (
        f"the flag is named in code by {consumers}, and each of the three has a distinct "
        "reason to be there: core/flags.py registers it, security/web_github.py names it in "
        "INTAKE_FLAG and asks is_enabled, and app_identity_boundary.py -- the trusted "
        "boundary, the only process that creates a GitHub JIT request -- declares it in "
        "EntrypointManifest.flags_read so readiness reports it. A FOURTH file naming this "
        "flag is a second place that decides whether intake is open, one edit away from "
        "disagreeing with the first."
    )
    # And exactly one of them READS the environment for it.
    parsers = sorted(
        path for path in consumers if "FLAG_GITHUB_JIT_ACCEPT_REQUESTS" in code[path] or "env_var_name" in code[path]
    )
    assert parsers == ["core/flags.py"], (
        f"the intake env var is read in {parsers}; only src/core/flags.py may read it, so "
        "there is one definition of 'accepting requests'"
    )


def test_the_intake_gate_fails_closed_in_source(monkeypatch):
    """THE DEFAULT IS THE SAFETY PROPERTY, and it is pinned against the source.

    ``var.flag_github_jit_accept_requests`` defaults to ``false``, so an UNSET
    environment variable must refuse.

    WHERE THIS PROPERTY MOVED (Plan 4 Task 11). It used to live in
    ``accepting_requests`` itself as ``os.environ.get(INTAKE_FLAG, "")`` --
    one character away from ``"true"`` and an open intake path -- and was
    pinned here by AST over that call. The reader is now
    ``is_enabled(INTAKE_FLAG)``, so the default is the REGISTRY's:
    ``FLAGS["github_jit.accept_requests"].default``, which rollout_value
    returns when the variable is absent. Both halves are asserted below,
    plus the behaviour itself with the variable genuinely unset -- the
    property, not its current spelling.
    """
    from src.core.flags import FLAGS, env_var_name
    from src.security.web_github import INTAKE_FLAG, accepting_requests

    assert INTAKE_FLAG in FLAGS, "the intake flag must be registered, or is_enabled raises UnknownFlag"
    assert FLAGS[INTAKE_FLAG].default is False, (
        "the intake flag's registered default is what an unset environment variable resolves to; "
        "True here would make every deployment that forgot the variable an open intake path"
    )

    source = (_src_root() / "security" / "web_github.py").read_text()
    assert "os.environ" not in source.split("def accepting_requests")[1].split("\ndef ")[0], (
        "accepting_requests must read the flag only through src.core.flags.is_enabled, "
        "never with a second os.environ parse that could disagree with the registry"
    )

    monkeypatch.delenv(env_var_name(INTAKE_FLAG), raising=False)

    assert accepting_requests() is False, "an unset intake flag must accept nothing"


def test_the_cleanup_lanes_never_read_the_intake_flag():
    """THE PROPERTY THAT MAKES THE SWITCH SAFE, asserted over SOURCE this time.

    test_github_jit_deploy.py pins that no cleanup RESOURCE is gated by the
    flag in terraform. This is the complementary claim in Python: no module on
    the revoke, reconciliation or expiry path READS it either -- because a
    resource that exists but whose code refuses is stranding by a different
    route, and it is the route a `count`-based pin cannot see.

    Derived by scanning the modules rather than naming a checked list, so a
    later task that starts consulting the flag from the revoke worker fails
    here instead of shipping.
    """
    cleanup_modules = [
        path
        for path in _src_root().rglob("*.py")
        if any(
            token in path.name for token in ("revoke", "reconcil", "expiry", "scheduling", "sweep", "entitlement_store")
        )
    ]
    assert cleanup_modules, "the cleanup-module scan found nothing -- the derivation is broken"

    offenders = sorted(
        path.relative_to(_src_root()).as_posix()
        for path in cleanup_modules
        if "github_jit.accept_requests" in path.read_text() or "accepting_requests" in path.read_text()
    )
    assert not offenders, (
        f"these cleanup modules read the intake kill switch: {offenders}. Pausing intake "
        "must never end cleanup for grants already outstanding -- expiry, revocation and "
        "the reconciliation sweep have to keep running with intake off."
    )


def test_the_decision_path_never_reads_the_intake_flag():
    """APPROVE AND DENY SURVIVE THE SWITCH.

    A request in flight when intake was paused must still be decidable. If the
    decision path read this flag, pausing intake would freeze every pending
    request as unapprovable AND undeniable -- and a deny is itself a cleanup
    action, so that is stranding reached through the wrong door.
    """
    for module in ("security/decision_dispatch.py", "github_jit/authority.py"):
        text = (_src_root() / module).read_text()
        assert "github_jit.accept_requests" not in text, module
        assert "accepting_requests" not in text, module
