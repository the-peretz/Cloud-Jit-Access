"""Read-only live-inventory script for rollout step 1 (2026-09-01 minimal
public-exposure reduction, spec section 4 step 1: "Step 1: Read-only
inventory"). An operator runs this with standing AdministratorAccess (see
docs/runbooks/minimal-public-exposure-reduction.md section 8's audit of that
deploy path), so it MUST be incapable of changing anything.

READ-ONLY BY CONSTRUCTION. This module calls only List*/Get*/Describe* boto3
APIs -- no create_*/delete_*/update_*/put_*/attach_*/detach_*/add_*/
remove_*/tag_*/untag_*/invoke* call appears anywhere below. That invariant is
pinned by tests/scripts/test_exposure_inventory.py's
test_the_script_contains_no_mutating_api_call, which sweeps this file's own
source for those verb prefixes as a broad regex, not a curated denylist.

Note for future edits: apigatewayv2.get_apis, apigateway.get_rest_apis and
ecr.describe_repositories are all Get*/Describe* calls despite "get"/
"describe" not being in the forbidden-prefix list below -- they are
deliberately safe. The forbidden sweep would catch a real slip (e.g. a stray
put_function_concurrency or tag_resource call) but reads like get_apis are
correctly never flagged.
"""

from __future__ import annotations

import os
import sys

import boto3

# The five Lambda functions this stack's Task 1-8 work created/touched
# (derived from terraform, not guessed): lambda.tf (main, SAM-named --
# Makefile's MAIN_FUNCTION), lambda.tf (revoke), api_v1.tf (api),
# agent_vending.tf (agent-vend), grant_worker.tf (grant-worker).
EXPECTED_LAMBDAS: tuple[str, ...] = (
    "cloud-access-bot-main",
    "cloud-access-bot-revoke",
    "cloud-access-bot-api",
    "cloud-access-bot-agent-vend",
    "cloud-access-bot-grant-worker",
)

_ROLE_PREFIX = "cloud-access-bot"


def collect_inventory(session: boto3.Session) -> dict:
    """Collect the live inventory using ONLY the injected session -- never
    boto3.Session()/boto3.client() at module scope, so this is unit-testable
    with a stubbed session and so main() is the only place that decides which
    profile/region a real run targets.
    """
    inventory: dict = {
        "lambdas": [],
        "function_urls": [],
        "roles": [],
        "apis": [],
        "ecr": [],
    }

    # Scoped to _ROLE_PREFIX ("cloud-access-bot"), same prefix the IAM-role
    # collector below already filters on -- a shared account can hold many
    # unrelated functions, and listing every one of them here would flood
    # render_report's UNEXPECTED section with noise that has nothing to do
    # with this stack. This does mean a rogue function this stack's operator
    # deliberately renamed to dodge the prefix would not show up as
    # UNEXPECTED; that trade-off is noted in the report itself (see
    # render_report's scope line) rather than left implicit.
    lambda_client = session.client("lambda")
    paginator = lambda_client.get_paginator("list_functions")
    function_names: list[str] = []
    for page in paginator.paginate():
        for fn in page.get("Functions", []):
            name = fn["FunctionName"]
            if name.startswith(_ROLE_PREFIX):
                function_names.append(name)
    inventory["lambdas"] = function_names

    for name in function_names:
        try:
            lambda_client.get_function_url_config(FunctionName=name)
        except lambda_client.exceptions.ResourceNotFoundException:
            # The good case -- no Function URL configured for this function.
            # Deliberately NOT a bare `except Exception`: this call is the
            # script's only BLOCKER check (spec section 6 requires zero
            # Function URLs), so an AccessDenied, a throttle, or a typo'd
            # kwarg must propagate and fail the run loudly instead of being
            # read as "no URL, all clear" alongside a real live Function URL.
            continue
        inventory["function_urls"].append(name)

    # All remaining collectors go through get_paginator too -- not for
    # pagination correctness alone (IAM roles, APIs and ECR repos can all
    # exceed one page live), but so a stubbed session that implements
    # get_paginator generically (this module's own unit test does exactly
    # that) exercises the real collection code path instead of silently
    # skipping it. A prior version of this function wrapped each of these in
    # `except AttributeError: pass` so a minimal test stub wouldn't blow up
    # the whole inventory -- that is exactly the false-negative shape this
    # script exists to prevent: a real typo (`get_rol` instead of `get_role`)
    # would raise AttributeError on a live botocore client too, get silently
    # swallowed, and the operator would read an empty section as "nothing
    # found" instead of "collection broke". No section here catches broadly;
    # a real failure now propagates.
    iam_client = session.client("iam")
    role_paginator = iam_client.get_paginator("list_roles")
    roles: list[dict] = []
    for page in role_paginator.paginate():
        for role in page.get("Roles", []):
            role_name = role.get("RoleName", "")
            if not role_name.startswith(_ROLE_PREFIX):
                continue
            detail = iam_client.get_role(RoleName=role_name)
            trust_policy = detail.get("Role", {}).get("AssumeRolePolicyDocument")
            roles.append({"RoleName": role_name, "AssumeRolePolicyDocument": trust_policy})
    inventory["roles"] = roles

    apis: list[dict] = []
    apigatewayv2_client = session.client("apigatewayv2")
    v2_paginator = apigatewayv2_client.get_paginator("get_apis")
    for page in v2_paginator.paginate():
        for api in page.get("Items", []):
            apis.append({"ApiId": api.get("ApiId"), "Name": api.get("Name"), "kind": "HTTP"})

    apigateway_client = session.client("apigateway")
    rest_paginator = apigateway_client.get_paginator("get_rest_apis")
    for page in rest_paginator.paginate():
        for api in page.get("items", []):
            apis.append({"ApiId": api.get("id"), "Name": api.get("name"), "kind": "REST"})
    inventory["apis"] = apis

    ecr_client = session.client("ecr")
    ecr_paginator = ecr_client.get_paginator("describe_repositories")
    ecr_repos: list[str] = []
    for page in ecr_paginator.paginate():
        for repo in page.get("repositories", []):
            ecr_repos.append(repo.get("repositoryName"))
    inventory["ecr"] = ecr_repos

    return inventory


def render_report(inventory: dict) -> str:
    lines: list[str] = ["# Exposure inventory report", ""]
    lines.append(
        "Scope: Lambda functions and Function URL probes are filtered to the "
        "'cloud-access-bot' name prefix (matches the IAM-role filter below); "
        "a function deliberately renamed to dodge that prefix would not "
        "appear here."
    )
    lines.append("")

    lines.append("## Lambda functions")
    for name in inventory.get("lambdas", []):
        if name in EXPECTED_LAMBDAS:
            lines.append(f"- {name}")
        else:
            lines.append(f"- {name}  ** UNEXPECTED ** -- not one of the five expected functions")

    lines.append("")
    lines.append("## Lambda Function URLs")
    function_urls = inventory.get("function_urls", [])
    if not function_urls:
        lines.append("- none found (expected -- spec section 6 requires zero)")
    else:
        for name in function_urls:
            lines.append(f"- {name}  ** BLOCKER ** -- a live Function URL exists; spec section 6 requires none")

    lines.append("")
    lines.append("## IAM roles (cloud-access-bot*)")
    for role in inventory.get("roles", []):
        lines.append(f"- {role.get('RoleName')}")

    lines.append("")
    lines.append("## API Gateway APIs")
    for api in inventory.get("apis", []):
        lines.append(f"- {api.get('kind')} {api.get('ApiId')} {api.get('Name')}")

    lines.append("")
    lines.append("## ECR repositories")
    for repo in inventory.get("ecr", []):
        lines.append(f"- {repo}")

    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv

    profile_name = os.environ.get("AWS_PROFILE")
    region_name = os.environ.get("AWS_DEFAULT_REGION") or os.environ.get("AWS_REGION")

    it = iter(argv)
    for arg in it:
        if arg == "--profile":
            profile_name = next(it, profile_name)
        elif arg == "--region":
            region_name = next(it, region_name)

    session = boto3.Session(profile_name=profile_name, region_name=region_name)
    inventory = collect_inventory(session)
    print(render_report(inventory))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
