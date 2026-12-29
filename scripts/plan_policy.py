"""Fail a PR on a terraform plan that breaks a release invariant (design 4.1).

Reads `terraform show -json <plan>` on stdin or from --plan-json and exits
non-zero with one line per violation.

WHY A POLICY AND NOT A REVIEW. Every rule here is a mistake that was made,
reviewed, approved, and applied on 2026-09-10. A human reading a 900-line
plan does not reliably notice that one of 40 integrations changed and the
stage deployment did not.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass

#: Destroying or replacing one of these loses data or breaks every caller.
#: Spec 4.1 step 4, first bullet.
STATEFUL_TYPES = frozenset(
    {
        "aws_dynamodb_table",
        "aws_ecr_repository",
        "aws_s3_bucket",
        "aws_ssm_parameter",
        "aws_lambda_alias",
        "aws_codedeploy_deployment_group",
    }
)

#: A change to any of these must be accompanied by a stage redeployment.
API_SURFACE_TYPES = frozenset({"aws_api_gateway_integration", "aws_api_gateway_method", "aws_api_gateway_resource"})


@dataclass(frozen=True)
class Violation:
    rule: str
    address: str
    detail: str
    #: False only for image_uri_unpinned under --legacy-image-uri warn, or
    #: pc_on_alias under --legacy-pc-on-alias warn: it still prints
    #: (prefixed WARN by main) but does not fail the build.
    blocking: bool = True

    def __str__(self) -> str:
        return f"{self.rule}: {self.address}: {self.detail}"


def _actions(change: dict) -> list[str]:
    return list(change.get("change", {}).get("actions") or [])


def list_imports(plan: dict) -> list[str]:
    """Addresses the plan adopts into state (`importing` on a resource change).

    Informational only: an import never fails the gate, so it is listed and
    kept out of `evaluate()`.
    """
    return [
        change.get("address", "?")
        for change in plan.get("resource_changes") or []
        if change.get("mode", "managed") == "managed" and (change.get("change") or {}).get("importing")
    ]


def _is_destroy_or_replace(change: dict) -> bool:
    actions = _actions(change)
    return "delete" in actions


def _is_unknown(change: dict, attribute: str) -> bool:
    """Whether `attribute` is UNRESOLVED rather than removed.

    See the module docstring. `after_unknown` is terraform's own signal and
    the only thing that distinguishes "I cannot compute this yet" from "this
    is going away".
    """
    unknown = change.get("change", {}).get("after_unknown") or {}
    value = unknown.get(attribute)
    if value is True:
        return True
    if isinstance(value, list):
        return any(item is True or (isinstance(item, dict) and any(v is True for v in item.values())) for item in value)
    if isinstance(value, dict):
        return any(v is True for v in value.values())
    return False


def _rule_stateful_destroy(plan: dict) -> list[Violation]:
    found = []
    for change in plan.get("resource_changes") or []:
        if change.get("mode", "managed") != "managed":
            continue
        if change.get("type") in STATEFUL_TYPES and _is_destroy_or_replace(change):
            found.append(
                Violation(
                    "stateful_destroy",
                    change.get("address", "?"),
                    f"actions {_actions(change)} on a stateful resource; "
                    "split the removal into its own reviewed infrastructure release",
                )
            )
    return found


def _rule_api_deployment_trigger(plan: dict) -> list[Violation]:
    """Lesson 4: a REST integration change with no stage redeployment is a
    change that exists in the configuration and not in the traffic path."""
    changes = plan.get("resource_changes") or []
    surface_moved = [
        c
        for c in changes
        if c.get("mode", "managed") == "managed" and c.get("type") in API_SURFACE_TYPES and _actions(c) != ["no-op"]
    ]
    if not surface_moved:
        return []
    deployment_moved = any(
        c.get("mode", "managed") == "managed"
        and c.get("type") == "aws_api_gateway_deployment"
        and _actions(c) not in ([], ["no-op"])
        for c in changes
    )
    if deployment_moved:
        return []
    return [
        Violation(
            "api_deployment_trigger",
            c.get("address", "?"),
            "REST API surface changes with no aws_api_gateway_deployment in the same plan; "
            "the stage would keep serving the old integration",
        )
        for c in surface_moved
    ]


#: Not captured by a published version, so REMOVING one breaks every
#: retained version that still needs it -- and with it both rollback paths
#: (design 4.2).
NON_VERSIONED_TYPES = frozenset(
    {"aws_iam_role_policy", "aws_iam_policy", "aws_lambda_permission", "aws_lambda_event_source_mapping"}
)

#: Attachment of a managed policy. Carries no `policy` document to diff --
#: only the attachment relationship itself, so any non-additive action on
#: one is a shrink.
NON_VERSIONED_ATTACHMENT_TYPE = "aws_iam_role_policy_attachment"


def _configuration_resources(plan: dict) -> dict[str, dict]:
    return {
        r.get("address"): r
        for r in plan.get("configuration", {}).get("root_module", {}).get("resources") or []
        if r.get("mode", "managed") == "managed"
    }


def _references(resource: dict, attribute: str) -> list[str]:
    return list(((resource.get("expressions") or {}).get(attribute) or {}).get("references") or [])


def _has_expression(resource: dict, attribute: str) -> bool:
    return attribute in (resource.get("expressions") or {})


def _constant_value(resource: dict, attribute: str):
    expr = (resource.get("expressions") or {}).get(attribute) or {}
    return expr.get("constant_value")


# All image expressions retain the shared fallback. Only worker expressions may override it.
PINNED_IMAGE_REFERENCES = frozenset({"var.image_digest"})
GITHUB_WORKERS = frozenset(
    f"aws_lambda_function.github_{name}"
    for name in (
        "authority",
        "grant_worker",
        "revoke_worker",
        "sync",
        "reconcile",
        "broker_grant",
        "broker_revoke",
        "broker_sync",
        "team_broker_grant",
        "team_broker_revoke",
        "team_grant_worker",
        "team_revoke_worker",
    )
)


WORKER_INSTANCES = frozenset(f"{name}[0]" for name in GITHUB_WORKERS)


def _contains_unknown(value) -> bool:
    if isinstance(value, dict):
        return any(_contains_unknown(v) for v in value.values())
    if isinstance(value, list):
        return any(_contains_unknown(v) for v in value)
    return value is True


def _worker_image_only(item: dict, digest: str) -> bool:
    if item.get("address") not in WORKER_INSTANCES:
        return False
    if item.get("type") != "aws_lambda_function" or _actions(item) != ["update"]:
        return False
    change = item["change"]
    before, after = change["before"], change["after"]
    repository, sep, old = before.get("image_uri", "").partition("@")
    if not repository or not sep or old == digest or after.get("image_uri") != f"{repository}@{digest}":
        return False
    # Only computed provider metadata may become unknown during a code update.
    computed = {
        "last_modified",
        "source_code_size",
        "code_sha256",
        "qualified_arn",
        "qualified_invoke_arn",
        "version",
        "signing_job_arn",
        "signing_profile_version_arn",
    }
    for key in (before.keys() | after.keys() | change.get("after_unknown", {}).keys()) - computed:
        if _contains_unknown(change.get("after_unknown", {}).get(key)) or (
            key != "image_uri" and before.get(key) != after.get(key)
        ):
            return False
    return True


def release_scope(plan: dict, scope: str) -> list[Violation]:
    """Reject incomplete plans and isolate worker releases inside the shared state."""
    if plan.get("errored") or not plan.get("complete", True) or plan.get("deferred_changes"):
        return [Violation("release_scope", "plan", "incomplete plan")]
    if scope == "platform":
        for item in plan["resource_changes"]:
            if item.get("type") != "aws_lambda_function" or _actions(item) == ["delete"]:
                continue
            change = item["change"]
            old = (change.get("before") or {}).get("image_uri")
            after = change.get("after") or {}
            new = after.get("image_uri")
            if _is_unknown(item, "image_uri") or (
                (old or new or after.get("package_type") == "Image")
                and not re.fullmatch(r"[^@\s]+@sha256:[0-9a-f]{64}", new or "")
            ):
                return [Violation("release_scope", item["address"], "expected immutable resolved image")]
            if item.get("address") in WORKER_INSTANCES and old and old != new:
                return [
                    Violation("release_scope", item["address"], "pin current worker digest before platform release")
                ]
        return []
    if plan.get("resource_drift"):
        return [Violation("release_scope", "plan", "reconcile drift before a worker release")]
    digest = plan.get("variables", {}).get("github_jit_image_digest", {}).get("value")
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest or ""):
        return [Violation("release_scope", "plan", "missing immutable worker override")]
    updates = 0
    for item in plan["resource_changes"]:
        if item.get("previous_address") or item.get("change", {}).get("importing"):
            return [Violation("release_scope", "plan", "state migration")]
        if _actions(item) == ["no-op"] or (item.get("mode") == "data" and _actions(item) == ["read"]):
            continue
        if not _worker_image_only(item, digest):
            return [Violation("release_scope", item.get("address", "?"), "expected worker image update only")]
        updates += 1
    for name, change in plan.get("output_changes", {}).items():
        if change["actions"] == ["no-op"]:
            continue
        before = change.get("before") or {}
        if (
            name != "github_jit_rollout_flags"
            or change["actions"] != ["update"]
            or change.get("after") != {**before, "image_digest": digest}
            or _contains_unknown(change.get("after_unknown"))
        ):
            return [Violation("release_scope", name, "unrelated output change")]
    if not updates:
        return [Violation("release_scope", "plan", "no worker image updates")]
    return []


#: Functions deliberately outside the shared-image digest contract, with the
#: reason each is exempt. EMPTY since the debug-agent (the one function that
#: used a separate ECR repository) was removed: every Image-packaged Lambda
#: is now on the shared image. The mechanism stays, so an exemption that is
#: not written down and printed is still impossible (P3-R27, Task 10 review
#: I2). A new image-based Lambda outside this registry and outside the shared
#: image is NOT exempt: it fails `image_uri_unpinned` until someone adds it
#: here (with a reason) or migrates it onto var.image_digest.
IMAGE_URI_EXEMPT_FUNCTIONS: dict[str, str] = {}


def _rule_image_uri_unpinned(plan: dict, legacy_image_uri: str) -> tuple[list[Violation], list[tuple[str, str]]]:
    """Every shared-image Lambda must derive image_uri from var.image_digest.

    Read from `configuration`, not `resource_changes`: the plan's resolved
    `after.image_uri` string cannot distinguish HCL that pins the variable
    from HCL that hard-codes a digest which will go stale on the next build.

    Under --legacy-image-uri warn the violation is still produced (so a
    human reading CI output sees the migration debt) but marked
    non-blocking; `main` prints it prefixed WARN and excludes it from the
    exit code and violation count.

    Returns (violations, exempt) -- exempt is the list of (address, reason)
    pairs this plan actually exercised IMAGE_URI_EXEMPT_FUNCTIONS for, so
    `main` can print each one visibly rather than let the exemption vanish.
    """
    found = []
    exempt: list[tuple[str, str]] = []
    for address, resource in _configuration_resources(plan).items():
        if resource.get("type") != "aws_lambda_function":
            continue
        if not _has_expression(resource, "image_uri"):
            # Zip-packaged function (package_type != "Image"): no image_uri
            # attribute exists to pin in the first place.
            continue
        if address in IMAGE_URI_EXEMPT_FUNCTIONS:
            exempt.append((address, IMAGE_URI_EXEMPT_FUNCTIONS[address]))
            continue
        references = set(_references(resource, "image_uri"))
        override = "var.github_jit_image_digest" in references
        if not PINNED_IMAGE_REFERENCES & references or (override and address not in GITHUB_WORKERS):
            found.append(
                Violation(
                    "image_uri_unpinned",
                    address,
                    "image_uri does not reference var.image_digest; a tag resolves to whatever "
                    "manifest the registry last cached",
                    blocking=legacy_image_uri != "warn",
                )
            )
    return found, exempt


def _qualifier_is_alias(resource: dict) -> bool:
    """Whether a PC config's `qualifier` names an alias rather than a
    published version.

    Three vectors, in order:
    1. A `references` entry naming `aws_lambda_alias.*` -- e.g.
       `qualifier = aws_lambda_alias.main_live.name`.
    2. A literal `constant_value` -- e.g. `qualifier = "live"`. All-digit
       strings ("73") are version numbers; "$LATEST" is the unpublished
       head, not an alias; anything else literal is an alias name.
    3. A reference to a Lambda's `.version` attribute (Plan 3's
       `aws_lambda_function.x.version`) is a version, not an alias, and has
       no constant_value at all -- absent evidence of an alias, this is not
       one.
    """
    if any(ref.startswith("aws_lambda_alias.") for ref in _references(resource, "qualifier")):
        return True
    constant = _constant_value(resource, "qualifier")
    return isinstance(constant, str) and constant != "$LATEST" and not constant.isdigit()


def _rule_pc_on_alias(plan: dict, legacy_pc_on_alias: str) -> list[Violation]:
    """AWS rejects weighted routing on an alias carrying Provisioned
    Concurrency, so a CodeDeploy canary is impossible while one exists.

    Read from `configuration`, not `resource_changes`: this is a state
    invariant, not a change invariant -- a canary is impossible while PC
    sits on an alias whether or not this plan touches it, so (unlike
    `_rule_api_deployment_trigger` / `_rule_expand_contract`) this
    deliberately does NOT filter to changed resources.

    Under --legacy-pc-on-alias warn the violation is still produced (so a
    human reading CI output sees the migration debt) but marked
    non-blocking; `main` prints it prefixed WARN and excludes it from the
    exit code and violation count. This mirrors --legacy-image-uri exactly
    (same Violation shape, same exit-code semantics). The three CURRENT
    live alias-PC configs (main, api, slack-boundary -- the sanctioned
    phase-2 shape, R1) all trip this rule today, so fail mode would block
    every PR from the moment this lands. THIS WAIVER IS REMOVED IN PLAN 3
    when Provisioned Concurrency moves from aliases onto versions.
    """
    found = []
    for address, resource in _configuration_resources(plan).items():
        if resource.get("type") != "aws_lambda_provisioned_concurrency_config":
            continue
        if _qualifier_is_alias(resource):
            found.append(
                Violation(
                    "pc_on_alias",
                    address,
                    "qualifier is an alias; AWS rejects weighted routing on an alias with "
                    "Provisioned Concurrency, so this blocks every canary",
                    blocking=legacy_pc_on_alias != "warn",
                )
            )
    return found


def _as_list(value) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _is_permissive(statement: dict) -> bool:
    """Allow + Action + Resource: adding atoms can only add access."""
    return (
        statement.get("Effect") == "Allow"
        and "Action" in statement
        and "Resource" in statement
        and "NotAction" not in statement
        and "NotResource" not in statement
    )


def _statement_atoms(statement: dict) -> set[str]:
    """One canonical JSON atom per (Effect, Action entry, Resource entry),
    carrying the statement's Condition and Principal. Permissive statements only.

    Widening a Resource list, adding an Action or splitting a statement keeps
    every old atom, so it is not a removal. Deliberately NO wildcard
    subsumption: '*' replaced by a specific ARN removes the '*' atom, which is
    the conservative reading. Case is not normalised for the same reason.
    """
    effect = statement.get("Effect")
    condition = statement.get("Condition")
    principal = {k: statement[k] for k in ("Principal", "NotPrincipal") if k in statement}
    return {
        json.dumps(
            {
                "Effect": effect,
                "Action": action,
                "Resource": resource,
                "Condition": condition,
                "Principal": principal,
            },
            sort_keys=True,
        )
        for action in _as_list(statement.get("Action"))
        for resource in _as_list(statement.get("Resource"))
    }


def _policy_parts(policy_json: str | None) -> tuple[set[str], set[str]]:
    """(permissive atoms, restrictive whole statements) of an IAM policy document.

    Restrictive statements (Deny, or any NotAction/NotResource, or an unknown
    Effect) invert the meaning of "more entries": adding an Action to a Deny
    or an entry to NotAction narrows access. They are therefore compared as
    whole canonical statements (Sid ignored), in both directions.
    An unparseable document yields empty sets (no removal, as before).
    """
    if not policy_json:
        return set(), set()
    try:
        document = json.loads(policy_json)
    except (TypeError, ValueError):
        return set(), set()
    statements = document.get("Statement") or []
    if isinstance(statements, dict):
        statements = [statements]
    atoms: set[str] = set()
    restrictive: set[str] = set()
    for statement in statements:
        if not isinstance(statement, dict):
            continue
        if _is_permissive(statement):
            atoms |= _statement_atoms(statement)
        else:
            restrictive.add(json.dumps({k: v for k, v in statement.items() if k != "Sid"}, sort_keys=True))
    return atoms, restrictive


def _rule_expand_contract(plan: dict) -> list[Violation]:
    """A digest change may not ride in the same plan as the REMOVAL of a
    non-versioned attribute (design 4.2).

    The 2026-09-10 v68 rollback failed on exactly this: the retained version
    still read an env var, and the role no longer carried the grant, so
    moving the alias back to it was impossible. Additions ride freely; only
    removals need their own infrastructure-only release.
    """
    changes = [c for c in (plan.get("resource_changes") or []) if c.get("mode", "managed") == "managed"]
    digest_moved = any(
        c.get("type") == "aws_lambda_function"
        and not _is_unknown(c, "image_uri")
        and (c.get("change", {}).get("before") or {}).get("image_uri")
        != (c.get("change", {}).get("after") or {}).get("image_uri")
        for c in changes
    )
    if not digest_moved:
        return []

    found = []
    for change in changes:
        change_type = change.get("type")
        actions = _actions(change)
        address = change.get("address", "?")

        if change_type == NON_VERSIONED_ATTACHMENT_TYPE:
            if actions != ["no-op"] and actions != ["create"]:
                found.append(
                    Violation(
                        "expand_contract",
                        address,
                        f"actions {actions} on a policy attachment in the same plan as an "
                        "image_digest change; a retained version may still need the grant, which "
                        "breaks both rollback paths",
                    )
                )
            continue

        if change_type not in NON_VERSIONED_TYPES:
            continue

        if "delete" in actions:
            found.append(
                Violation(
                    "expand_contract",
                    address,
                    "deleted in the same plan as an image_digest change; a retained version may "
                    "still need it, which breaks both rollback paths",
                )
            )
            continue

        if _is_unknown(change, "policy"):
            continue
        before_atoms, before_restrictive = _policy_parts((change.get("change", {}).get("before") or {}).get("policy"))
        after_atoms, after_restrictive = _policy_parts((change.get("change", {}).get("after") or {}).get("policy"))
        tail = (
            " in the same plan as an image_digest change; ship the removal in its own "
            "infrastructure-only release, after every version that needed it has left the "
            "three-version retention window"
        )
        removed = before_atoms - after_atoms
        if removed:
            found.append(Violation("expand_contract", address, f"removes {sorted(removed)}{tail}"))
        removed_restrictive = before_restrictive - after_restrictive
        if removed_restrictive:
            found.append(
                Violation(
                    "expand_contract",
                    address,
                    f"removes restrictive statement(s) {sorted(removed_restrictive)} (changing a Deny/NotAction/"
                    f"NotResource statement is compared whole){tail}",
                )
            )
        added_restrictive = after_restrictive - before_restrictive
        if added_restrictive:
            found.append(
                Violation(
                    "expand_contract",
                    address,
                    f"adds restrictive statement(s) {sorted(added_restrictive)} (a Deny/NotAction/NotResource "
                    f"statement narrows access){tail}",
                )
            )
    return found


def evaluate(plan: dict, *, legacy_image_uri: str = "fail", legacy_pc_on_alias: str = "fail") -> list[Violation]:
    """Every violation in `plan`, in rule order.

    Does not surface IMAGE_URI_EXEMPT_FUNCTIONS exemptions -- callers that
    need those (currently only `main`, for the visible `exempt:` notice) use
    `_rule_image_uri_unpinned` directly. `evaluate`'s contract (a flat
    Violation list) predates the exemption registry and every existing
    caller/test relies on it staying that shape.
    """
    image_uri_violations, _exempt = _rule_image_uri_unpinned(plan, legacy_image_uri)
    return [
        *_rule_stateful_destroy(plan),
        *_rule_api_deployment_trigger(plan),
        *image_uri_violations,
        *_rule_pc_on_alias(plan, legacy_pc_on_alias),
        *_rule_expand_contract(plan),
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scope", choices=("platform", "github-jit"))
    parser.add_argument("--plan-json", help="path to `terraform show -json` output; default stdin")
    parser.add_argument(
        "--legacy-image-uri",
        choices=("warn", "fail"),
        default="fail",
        help=(
            "How to treat a Lambda whose image_uri is not var.image_digest. 'warn' while "
            "Plan 3 migrates function by function; 'fail' once every function is migrated."
        ),
    )
    parser.add_argument(
        "--legacy-pc-on-alias",
        choices=("warn", "fail"),
        default="fail",
        help=(
            "How to treat Provisioned Concurrency configured on an alias. 'warn' while "
            "the three live functions (main, api, slack-boundary) still carry PC on an "
            "alias; 'fail' once Plan 3 moves PC onto versions."
        ),
    )
    args = parser.parse_args(argv)

    try:
        if args.plan_json:
            with open(args.plan_json) as fh:
                raw = fh.read()
        else:
            raw = sys.stdin.read()
    except OSError as exc:
        print(f"plan_policy: unusable input: {exc}", file=sys.stderr)
        return 2

    try:
        plan = json.loads(raw)
    except json.JSONDecodeError as exc:
        print(f"plan_policy: unusable input: invalid JSON: {exc}", file=sys.stderr)
        return 2
    if not isinstance(plan, dict) or not isinstance(plan.get("resource_changes"), list):
        print("plan_policy: unusable input: missing 'resource_changes'", file=sys.stderr)
        return 2

    violations = evaluate(plan, legacy_image_uri=args.legacy_image_uri, legacy_pc_on_alias=args.legacy_pc_on_alias)
    if args.scope:
        violations.extend(release_scope(plan, args.scope))
    # Re-run just this one rule to get the exempt list `evaluate()` does not
    # surface (see its docstring) -- the violations it returns are identical
    # to what's already folded into `violations` above; only `_exempt` is new.
    _image_uri_violations, exempt = _rule_image_uri_unpinned(plan, args.legacy_image_uri)
    blocking = [v for v in violations if v.blocking]
    warnings = [v for v in violations if not v.blocking]

    for violation in violations:
        print(f"WARN {violation}" if not violation.blocking else str(violation))
    for address, reason in exempt:
        # VISIBLE, not silent: an exemption nobody sees is the warn-mode
        # problem again (P3-R27, Task 10 review I2).
        print(f"exempt: {address} ({reason})")
    for address in list_imports(plan):
        print(f"import: {address}")
    if blocking:
        print(f"\n{len(blocking)} plan-policy violation(s). Review the blocked resources before applying.")
        return 1
    if warnings:
        noun = "warning" if len(warnings) == 1 else "warnings"
        print(f"plan policy: clean ({len(warnings)} {noun})")
    else:
        print("plan policy: clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
