"""CodeDeploy promotion, rollback and recovery for the shared Lambda fleet.

Three entry points share one implementation on purpose -- deploy, rollback and
break-glass all end at create_deployment -- so the escape hatches exercise the
code the normal path uses, rather than a second implementation that is only
ever run in an emergency.

THE DEPLOYMENT-DESCRIPTION CONTRACT is defined here and consumed by
deploy/hook/handler.py's `expected_sha()`: the description's FIRST
whitespace-separated token is the git SHA the target version must report.
Everything after it is human context the hook never reads. See
`release_description` / `rollback_description` / `break_glass_description`.
"""

from __future__ import annotations

import argparse
import os
import json
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import boto3

# The workflows run `python scripts/release.py`, which puts scripts/ (not the repo root) on sys.path.
_REPO_ROOT = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from src.core import provider_catalog  # noqa: E402  # flag-free and dependency-free; after the sys.path bootstrap

#: aws_codedeploy_app.releases in infrastructure/terraform/deploy_hook.tf is
#: `"${var.project_name}-releases"`, and var.project_name defaults to
#: "cloud-access-bot" (variables.tf). NOT bare "cloud-access-bot": a wrong
#: application name is an ApplicationDoesNotExistException at the first
#: create_deployment of a release window. Pinned against the HCL by
#: tests/terraform/test_release_contracts.py.
PROJECT = os.getenv("JIT_RELEASE_PROJECT", "cloud-access-bot")
MAIN_NAME = os.getenv("JIT_RELEASE_MAIN", "cloud-access-bot-main")
APPLICATION = f"{PROJECT}-releases"

#: Every alias in this configuration is literally named "live" (outputs.tf's
#: release_aliases maps all six to it). `deploy` still reads that map and uses
#: the alias it names per function -- a rename there must not need a code
#: change -- but `rollback`, `cleanup`, `status` and `record-aliases` use this
#: constant as their SOLE source, because none of them is handed the outputs.
#: Threading --aliases-json through those four is the change to make if an
#: alias is ever named something else.
ALIAS = "live"

#: aws_lambda_function.deploy_hook (deploy_hook.tf). Standalone by design: a
#: hook inside the shared image that always reported Failed would roll back
#: every later release INCLUDING the one that fixed it.
HOOK_FUNCTION = f"{PROJECT}-deploy-hook"

MAIN = MAIN_NAME
API = f"{PROJECT}-api"
BOUNDARY = f"{PROJECT}-slack-boundary"

#: Shifted one at a time, callee first. The grant worker leads: the API and main functions record state on a
#: request that only a current worker reads.
SLACK_PATH_ORDER = [f"{PROJECT}-grant-worker", API, BOUNDARY, MAIN]

#: Lane functions (spec 5.1a), one per catalog entry that carries a `lane`. A lane is a pure executor with exactly
#: two direct callers (grant_worker, revoke) and NO deploy-hook invoke grant, so a hook probe cannot reach it: it
#: is the one function family exempt from BeforeAllowTraffic / AfterAllowTraffic, and it shifts after every shared
#: function so a bad lane build cannot hold the shared fleet back. Its readiness is read with the CI credentials
#: (`readiness_sha`, `cmd_status`), never through the hook.
LANE_FUNCTIONS = tuple(
    sorted({f"{PROJECT}-{entry.lane}-lane" for entry in provider_catalog.all_providers() if entry.lane})
)
HOOK_EXEMPT_FUNCTIONS = frozenset(LANE_FUNCTIONS)
LAST_FUNCTIONS = LANE_FUNCTIONS

ALL_FUNCTIONS = [
    MAIN,
    API,
    BOUNDARY,
    f"{PROJECT}-revoke",
    f"{PROJECT}-agent-vend",
    f"{PROJECT}-grant-worker",
    *LANE_FUNCTIONS,
]

#: The marker words that follow the SHA in a description. They are NOT the
#: first token -- see this module's docstring and the hook's `expected_sha`.
ROLLBACK_MARKER = "rollback"
BREAK_GLASS_MARKER = "break-glass"

_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


class ReleaseError(RuntimeError):
    """A refusal, printed without a traceback by main()."""


def validate_sha(sha: str, *, source: str) -> str:
    """A release SHA is a 40-hex git commit SHA, or this refuses.

    NOT cosmetic. readiness falls back to "unknown" when GIT_SHA is unset in
    the image (Task 11), and an unvalidated "unknown" in the description would
    make the hook compare "unknown" to "unknown" and report Succeeded -- a
    VACUOUS PASS of the exact check that exists to catch "the alias moved to a
    version running a different image than we think".
    """
    candidate = (sha or "").strip()
    if not _SHA_RE.match(candidate):
        raise ReleaseError(
            f"{source} is {candidate!r}, which is not a 40-hex git SHA. "
            "Refusing: a non-SHA description makes the hook's readiness "
            "comparison meaningless (an 'unknown' on both sides passes)."
        )
    return candidate


def lambda_version(value: str) -> str:
    """An argparse `type` accepting only a published Lambda version number.

    `--to-version` is interpolated straight into the readiness invoke
    (`<function>:<qualifier>`) and into the AppSpec's TargetVersion, so a free
    string reaches AWS unchecked.

    `$LATEST` IS THE DANGEROUS ONE. It answers readiness -- it is real,
    unversioned code -- so `validate_sha` and every other downstream refusal
    passes, and the deployment targets a MUTABLE qualifier on a PC-pinned
    alias: a target no future version publish holds still, and one that cannot
    carry Provisioned Concurrency at all. `0` is not a Lambda version either
    (they start at 1), and `v42`/`1.0` are typos that would otherwise surface
    late and confusingly, as a ResourceNotFound inside the readiness refusal.

    An argparse `type` rather than a check inside cmd_rollback: this way the
    refusal happens while parsing, before any client is constructed.
    """
    candidate = (value or "").strip()
    if not re.fullmatch(r"[1-9][0-9]*", candidate):
        raise argparse.ArgumentTypeError(
            f"{value!r} is not a published Lambda version number. Rollback targets a "
            "specific version (1, 2, 42...); an alias or $LATEST is a moving target that "
            "cannot carry Provisioned Concurrency."
        )
    return candidate


def release_description(sha: str) -> str:
    """A normal release: the SHA alone."""
    return validate_sha(sha, source="release sha")


def rollback_description(target_sha: str, reason: str) -> str:
    """`<sha of the target version> rollback <reason>`.

    SHA FIRST, MARKER SECOND. The hook takes the description's first token
    verbatim (ruling P3-R2), so a marker-first description would compare the
    literal "rollback" against git_sha and fail every rollback. Putting the
    marker second keeps the hook dumb -- it needs no knowledge of this
    module's vocabulary -- while leaving the SHA check fully in force on the
    rollback path.
    """
    validate_sha(target_sha, source="rollback target sha")
    reason = " ".join((reason or "").split()) or "no reason given"
    return f"{target_sha} {ROLLBACK_MARKER} {reason}"


def break_glass_description(reason: str, *, sha: str = "") -> str:
    """`<sha> break-glass <reason>`, or `break-glass <reason>` without a SHA.

    No hook runs -- the AppSpec carries no Hooks key at all -- so this string
    is never parsed. It still leads with the SHA when one is supplied (P3-R28)
    because the deployment record of the one path that SKIPPED the gate is the
    record most worth being able to trace back to a commit.

    The SHA-less shape stays valid: --no-hooks does not require --sha, since
    the gate is off precisely because something is too broken to gate.
    """
    reason = " ".join((reason or "").split()) or "no reason given"
    marker = f"{BREAK_GLASS_MARKER} {reason}"
    if not sha:
        return marker
    return f"{validate_sha(sha, source='break-glass sha')} {marker}"


def build_appspec(
    *,
    function: str,
    alias: str,
    current_version: str,
    target_version: str,
    hook_function: str | None,
) -> str:
    """The inline AppSpec CodeDeploy takes as a revision.

    hook_function=None is BREAK GLASS: no Hooks key at all, so no readiness
    gate runs. It exists for the case where the hook itself is wrong and the
    fix cannot wait for a revert PR (spec 4.3). Every use is recorded.

    A function in HOOK_EXEMPT_FUNCTIONS (a lane) never gets Hooks, whatever hook_function says: the hook role
    cannot invoke it, so a hook entry would fail the deployment rather than gate it.
    """
    spec: dict = {
        "version": "0.0",
        "Resources": [
            {
                function: {
                    "Type": "AWS::Lambda::Function",
                    "Properties": {
                        "Name": function,
                        "Alias": alias,
                        "CurrentVersion": str(current_version),
                        "TargetVersion": str(target_version),
                    },
                }
            }
        ],
    }
    if hook_function and function not in HOOK_EXEMPT_FUNCTIONS:
        spec["Hooks"] = [
            {"BeforeAllowTraffic": hook_function},
            {"AfterAllowTraffic": hook_function},
        ]
    return json.dumps(spec)


def changed_functions(*, before: dict[str, str], after: dict[str, str]) -> dict[str, str]:
    """Functions whose published version moved in this apply.

    A function terraform did not republish needs no deployment: its alias
    already serves the current version, and creating a deployment with
    CurrentVersion == TargetVersion is rejected by CodeDeploy.

    THIS IS NOT THE "NO-OP RELEASE" OF P3-R21/Task 16. That drill republishes
    (a cold-window commit A, or the readiness drill's env-var change), so the
    version DOES move and the function IS deployed here -- the release is a
    no-op in CODE, not in version, and it runs the hook exactly like any
    other. A function skipped by this function is one terraform did not
    republish at all, which has no alias move to make.
    """
    return {name: version for name, version in after.items() if str(before.get(name)) != str(version)}


def deployment_order(changed: dict[str, str]) -> tuple[list[str], list[str], list[str]]:
    """(sequential Slack-path functions in callee-first order, parallel workers, lanes shifted last)."""
    sequential = [f for f in SLACK_PATH_ORDER if f in changed]
    last = [f for f in LAST_FUNCTIONS if f in changed]
    parallel = [f for f in changed if f not in SLACK_PATH_ORDER and f not in LAST_FUNCTIONS]
    return sequential, sorted(parallel), last


def reconcile_maps(versions: dict[str, str], aliases: dict[str, str]) -> dict[str, str]:
    """The alias each function's traffic moves on, or a refusal.

    Task-2 F3. Both maps come from the same terraform outputs and are written
    by the same apply, so a key in one and not the other means the outputs
    have drifted -- a function about to be deployed with a guessed alias name,
    or an alias nobody deploys. Both are silent-wrong-traffic shapes, so this
    refuses rather than falling back to "live".
    """
    if set(versions) != set(aliases):
        only_versions = sorted(set(versions) - set(aliases))
        only_aliases = sorted(set(aliases) - set(versions))
        raise ReleaseError(
            "release_versions and release_aliases disagree: "
            f"only in release_versions={only_versions}, only in release_aliases={only_aliases}. "
            "Both come from the same apply; a mismatch means the outputs drifted."
        )
    return dict(aliases)


def create_deployment(
    client,
    *,
    function: str,
    alias: str,
    current_version: str,
    target_version: str,
    description: str,
    hook_function: str | None,
) -> str:
    revision = {
        "revisionType": "AppSpecContent",
        "appSpecContent": {
            "content": build_appspec(
                function=function,
                alias=alias,
                current_version=current_version,
                target_version=target_version,
                hook_function=hook_function,
            )
        },
    }
    response = client.create_deployment(
        applicationName=APPLICATION,
        deploymentGroupName=function,
        revision=revision,
        description=description,
    )
    return response["deploymentId"]


def wait_successful(client, deployment_id: str, *, timeout_s: int = 2400, poll_s: int = 15, sleep=time.sleep) -> None:
    """Block until the deployment succeeds; raise on anything else.

    Not client.get_waiter('deployment_successful'): its default polling gives
    up well before a 10%-for-5-minutes canary plus two hooks can finish, and a
    waiter timeout is indistinguishable from a failure in the logs.

    `sleep` is injected so the unit tests pin the polling loop without
    actually waiting; production never passes it.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        info = client.get_deployment(deploymentId=deployment_id)["deploymentInfo"]
        status = info["status"]
        if status == "Succeeded":
            return
        if status in ("Failed", "Stopped"):
            raise ReleaseError(
                f"deployment {deployment_id} ended {status}: "
                f"{info.get('errorInformation', {}).get('message', 'no message')}"
            )
        if time.monotonic() >= deadline:
            # ReleaseError, not TimeoutError: main() turns these into the one
            # sentence every other failure produces. A bare TimeoutError would
            # hand the operator a stack trace instead.
            raise ReleaseError(f"deployment {deployment_id} did not finish within {timeout_s}s")
        sleep(poll_s)


def readiness_sha(lambda_client, *, function: str, qualifier: str, require_ok: bool = False) -> str:
    """The git SHA the given qualifier reports, or a refusal.

    Invoked before a rollback so the description carries the SHA the target
    version ACTUALLY runs. Skipping the lookup (a free-text description) would
    make every rollback bypass the SHA half of the gate -- exactly the check
    that catches "the alias moved to a version running a different image than
    we think".

    require_ok is the lane rollback's gate (a lane has no deploy hook): the target must also report
    `ok: true`, not just a well-formed SHA.
    """
    try:
        payload = lambda_client.invoke(
            FunctionName=f"{function}:{qualifier}",
            InvocationType="RequestResponse",
            Payload=json.dumps({"action": "readiness"}).encode(),
        )["Payload"].read()
        result = json.loads(payload)
    except Exception as error:  # noqa: BLE001 -- any transport failure is a refusal
        raise ReleaseError(
            f"cannot read readiness from {function}:{qualifier} ({type(error).__name__}); "
            "refusing to roll back to a version that does not answer"
        ) from error
    if not isinstance(result, dict):
        raise ReleaseError(f"{function}:{qualifier} returned a non-dict readiness payload")
    if require_ok and result.get("ok") is not True:
        raise ReleaseError(
            f"{function}:{qualifier} reports it is not ready (ok={result.get('ok')!r}); refusing to roll back onto it. "
            "A lane has no readiness hook, so this check is its only gate. Fix what the target's readiness "
            "reports and re-run rollback.yml, or roll back to an earlier version whose readiness is ok. As a last "
            "resort a human with the admin profile moves the lane's live alias by hand "
            "(see docs/runbooks/release-escape-hatches.md). break-glass.yml cannot target a version."
        )
    return validate_sha(result.get("git_sha") or "", source=f"{function}:{qualifier} readiness git_sha")


def versions_to_prune(versions: list[str], *, keep: int, alias_version: str) -> list[str]:
    """Versions safe to delete: everything but the newest `keep` and the one
    the alias serves.

    The alias exclusion is not redundant with `keep`: after a rollback the
    alias points at an OLD version, which the newest-three rule would happily
    delete -- taking the rollback target away.
    """
    numeric = sorted((v for v in versions if v.isdigit()), key=int)
    keepers = set(numeric[-keep:]) | {str(alias_version)}
    return [v for v in numeric if v not in keepers]


def _deploy_one(codedeploy, *, function, target_version, current_version, alias, description, hook_function, sleep):
    if current_version is None:
        raise ReleaseError(
            f"no recorded pre-apply alias version for {function}; record-aliases must run BEFORE terraform apply"
        )
    dep_id = create_deployment(
        codedeploy,
        function=function,
        alias=alias,
        current_version=current_version,
        target_version=target_version,
        description=description,
        hook_function=hook_function,
    )
    print(f"{function}: deployment {dep_id} ({current_version} -> {target_version})", flush=True)
    wait_successful(codedeploy, dep_id, sleep=sleep)
    print(f"{function}: succeeded", flush=True)
    return dep_id


def _load_json(path: str) -> dict:
    with open(path) as handle:
        return json.load(handle)


def cmd_record_aliases(args, *, lambda_client=None) -> int:
    lam = lambda_client or boto3.client("lambda")
    out = {}
    for function in args.functions.split(","):
        function = function.strip()
        if not function:
            continue
        try:
            out[function] = lam.get_alias(FunctionName=function, Name=ALIAS)["FunctionVersion"]
        except lam.exceptions.ResourceNotFoundException:
            # A function not yet cut over has no alias. Recording nothing for
            # it is correct: it will not appear in release_versions either.
            print(f"{function}: no {ALIAS} alias, skipping", file=sys.stderr)
    with open(args.out, "w") as handle:
        json.dump(out, handle, indent=2)
    print(json.dumps(out, indent=2))
    return 0


def partition_first_cutovers(changed: dict[str, str], before: dict[str, str]) -> tuple[dict[str, str], list[str]]:
    """Split the changed set into (functions to deploy, first cutovers).

    A function present in release_versions but ABSENT from the pre-apply
    record had no `live` alias when record-aliases ran: this apply CREATED it,
    already pointing at the version terraform just published. There is no
    alias to shift, and CodeDeploy would reject a deployment whose
    CurrentVersion it cannot name.

    This is the shape of every first cutover, so getting it wrong fails the
    first real release of each function. The brief's record-aliases comment
    assumed such a function "will not appear in release_versions either",
    which is false once the same apply both adds the outputs entry and
    creates the alias -- exactly what Tasks 5-10 each do.
    """
    first_cutovers = [name for name in changed if name not in before]
    deployable = {name: version for name, version in changed.items() if name in before}
    return deployable, sorted(first_cutovers)


def _refuse_empty_break_glass(args, detail: str) -> None:
    """RULING P3-R30. A break-glass that shifts nothing must exit NON-ZERO.

    The asymmetry is the point. A NORMAL release that changes nothing is
    legitimate and stays exit 0: a docs-only merge, a terraform-only release,
    and the first cutover of every function all reach these branches honestly.
    A break-glass is only ever dispatched BECAUSE something must move right
    now, so "nothing moved" is never what was asked for -- it means the
    dispatcher named the wrong function, or the apply they are rescuing never
    published anything.

    Why this refusal has to live here rather than in the workflow: exit 0
    makes the `shift` step succeed, which makes the job succeed, which makes
    notify-success post "BREAK GLASS - readiness gate SKIPPED - <fn>:live now
    serves vN" into ops Slack. At 3 a.m., with six near-identical function
    names in the dropdown, that is a green line naming a skipped safety gate
    for a shift that never happened -- and it ends the investigation. The
    summary's `deployment_id=none` is discoverable, but discoverability in a
    run nobody re-opens is not the bar for this path.
    """
    if not getattr(args, "no_hooks", False):
        return
    raise ReleaseError(
        f"BREAK GLASS shifted nothing: {detail}. Refusing with a non-zero exit -- a break-glass "
        "is dispatched because something must move NOW, so 'nothing to deploy' means the wrong "
        "function was named or the apply being rescued published no new version. Check --only "
        "against the function you meant, and check that release_versions carries a version its "
        "alias does not already serve."
    )


def cmd_deploy(args, *, codedeploy=None, lambda_client=None, sleep=time.sleep) -> int:
    after = _load_json(args.versions_json)
    aliases = _load_json(args.aliases_json)
    before = _load_json(args.before_json)

    alias_of = reconcile_maps(after, aliases)
    if not after:
        # Task-2 F3: both outputs are empty until a cutover task populates
        # them. Zero deployments is the CORRECT outcome, and it must read as
        # a decision rather than as a workflow that did nothing silently.
        _refuse_empty_break_glass(args, "release_versions is empty, so no function is under CodeDeploy at all")
        print("release_versions is empty: no function is under CodeDeploy yet, nothing to deploy")
        return 0

    changed = changed_functions(before=before, after=after)
    if args.only:
        wanted = {f.strip() for f in args.only.split(",") if f.strip()}
        # M7: a typo'd name would otherwise filter everything away, print
        # "nothing to deploy", exit 0 and post a SUCCESS summary -- an
        # operator who asked for a release would be told it worked and
        # nothing would have shipped. Refuse names the release does not know.
        unknown = sorted(wanted - set(after))
        if unknown:
            raise ReleaseError(
                f"--only names {unknown} which are not in release_versions "
                f"(known: {sorted(after)}). Refusing: a typo here is a silent no-op release."
            )
        changed = {k: v for k, v in changed.items() if k in wanted}
    if not changed:
        # Name the function AND the version its alias already serves. "nothing
        # to deploy" alone is what sends an operator looking in the wrong
        # place; "main:live already serves 68" is the answer to the question
        # they are actually asking ("did I pick the wrong one?").
        scope = sorted(wanted) if args.only else sorted(after)
        serving = ", ".join(f"{name}:{alias_of.get(name, ALIAS)} already serves {after[name]}" for name in scope)
        _refuse_empty_break_glass(args, serving or "no function's version changed")
        print("no function's version changed; nothing to deploy")
        return 0

    changed, first_cutovers = partition_first_cutovers(changed, before)
    if first_cutovers:
        lam = lambda_client or boto3.client("lambda")
        for function in first_cutovers:
            serving = lam.get_alias(FunctionName=function, Name=alias_of[function])["FunctionVersion"]
            if str(serving) != str(after[function]):
                # The alias exists but serves something else, so it was NOT
                # created by this apply -- record-aliases simply did not run,
                # or ran against a different function list. Deploying with a
                # guessed CurrentVersion could shift traffic off a version
                # nobody inspected.
                raise ReleaseError(
                    f"{function} has no pre-apply record but its {alias_of[function]} alias serves {serving}, "
                    f"not the just-published {after[function]}; record-aliases must run BEFORE terraform apply"
                )
            print(
                f"{function}: first cutover -- the alias was created by this apply at version "
                f"{serving}, so there is no traffic to shift",
                flush=True,
            )

    if not changed:
        _refuse_empty_break_glass(
            args,
            f"every named function was a first cutover ({', '.join(first_cutovers)}), "
            "so its alias was created by the apply and there is no traffic to shift",
        )
        print("every changed function was a first cutover; no alias needs shifting")
        return 0

    if not args.no_hooks and not args.hook_function:
        # A falsy --hook-function makes build_appspec omit Hooks entirely, so
        # the gate would be skipped while the description still looks like a
        # normal gated release and the BREAK GLASS banner never prints.
        # Break-glass has exactly one door.
        raise ReleaseError("--hook-function cannot be empty; use --no-hooks to deploy without the readiness gate")

    if args.no_hooks:
        hook_function = None
        description = break_glass_description(args.reason, sha=args.sha)
        print(
            "BREAK GLASS: deploying with NO readiness hooks. "
            "This must be recorded in the release record with a reason.",
            file=sys.stderr,
        )
    else:
        hook_function = args.hook_function
        description = release_description(args.sha)

    codedeploy = codedeploy or boto3.client("codedeploy")
    sequential, parallel, last = deployment_order(changed)

    def one(function):
        return _deploy_one(
            codedeploy,
            function=function,
            target_version=changed[function],
            current_version=before.get(function),
            alias=alias_of[function],
            description=description,
            hook_function=hook_function,
            sleep=sleep,
        )

    # SEQUENTIAL, each waiting for Succeeded before the next starts: the whole
    # point of callee-first is that the caller's deployment does not begin
    # until the callee's traffic has actually moved.
    for function in sequential:
        one(function)

    if parallel:
        with ThreadPoolExecutor(max_workers=len(parallel)) as pool:
            futures = [pool.submit(one, f) for f in parallel]
            for future in futures:
                future.result()  # re-raises
    # Lanes shift only after every shared deployment succeeded. A lane failure therefore leaves the lane on its
    # previous version and never touches an already-shifted shared function; operator rollback is the recovery.
    for function in last:
        one(function)
    return 0


def cmd_rollback(args, *, codedeploy=None, lambda_client=None, sleep=time.sleep) -> int:
    if not args.hook_function and args.function not in HOOK_EXEMPT_FUNCTIONS:
        # A rollback moves traffic BACK onto an older version, whose
        # non-versioned dependencies may no longer satisfy it -- the readiness
        # gate is the thing that catches that. There is no break-glass rollback.
        raise ReleaseError("--hook-function cannot be empty on a rollback; the readiness gate is the point")

    lam = lambda_client or boto3.client("lambda")
    current = lam.get_alias(FunctionName=args.function, Name=ALIAS)["FunctionVersion"]
    if str(current) == str(args.to_version):
        print(f"{args.function}:{ALIAS} already serves version {current}")
        return 0

    if int(args.to_version) > int(current):
        raise ReleaseError(
            f"Rollback target {args.to_version} is newer than live version {current}. Use the release workflow."
        )

    target_sha = readiness_sha(
        lam,
        function=args.function,
        qualifier=str(args.to_version),
        require_ok=args.function in HOOK_EXEMPT_FUNCTIONS,
    )
    description = rollback_description(target_sha, args.reason)

    # HOOKS STAY ON for every shared function. A lane (HOOK_EXEMPT_FUNCTIONS) has no hook (the hook role cannot
    # invoke it), so its gate is the readiness_sha(require_ok=True) call above, made with the CI credentials: the
    # target must report ok and a valid SHA or the rollback is refused. For shared functions the readiness check
    # runs against the older version before traffic moves back onto it -- the invariant in spec 4.1: never move an
    # alias to a version whose non-versioned dependencies were removed. If the
    # old version's env or IAM no longer satisfies it, readiness says so and
    # the rollback is refused rather than half-completed.
    codedeploy = codedeploy or boto3.client("codedeploy")
    dep_id = create_deployment(
        codedeploy,
        function=args.function,
        alias=ALIAS,
        current_version=current,
        target_version=str(args.to_version),
        description=description,
        hook_function=None if args.function in HOOK_EXEMPT_FUNCTIONS else args.hook_function,
    )
    print(f"rollback deployment {dep_id}: {current} -> {args.to_version}")
    wait_successful(codedeploy, dep_id, sleep=sleep)
    return 0


def cmd_cleanup(args, *, lambda_client=None) -> int:
    lam = lambda_client or boto3.client("lambda")
    released = _load_json(args.versions_json)

    # The same --only the deploy was scoped to. An apply publishes new
    # versions for EVERY function and terraform creates PC on each new one
    # (skip_destroy = true), but a --only release shifts a single alias. The
    # functions left out did not shift, and cleaning them here would delete
    # the brand-new terraform-MANAGED PC while leaving the OLD version's PC
    # -- the capacity actually serving traffic -- as the unmanaged survivor.
    only = {f.strip() for f in getattr(args, "only", "").split(",") if f.strip()}
    if only:
        unknown = sorted(only - set(released))
        if unknown:
            raise ReleaseError(f"--only names {unknown} which are not in release_versions (known: {sorted(released)})")
        released = {name: version for name, version in released.items() if name in only}

    for function, released_version in released.items():
        alias_version = lam.get_alias(FunctionName=function, Name=ALIAS)["FunctionVersion"]

        # The self-guard, independent of --only: if the alias does not serve
        # what this release published, the function did not shift in this run
        # and every "superseded" judgement below would be measured against the
        # wrong baseline. Skipping is the only safe answer -- and it closes
        # the hazard at the source even when a caller forgets --only.
        if str(alias_version) != str(released_version):
            print(
                f"{function}: alias serves {alias_version}, not the released {released_version} "
                "-- did not shift in this run, leaving it untouched",
                flush=True,
            )
            continue

        # 1. PC on superseded versions. skip_destroy means terraform never
        #    removes one, so this is the only thing that does. An orphan costs
        #    real money (about $39/month for one main version).
        for config in lam.list_provisioned_concurrency_configs(FunctionName=function).get(
            "ProvisionedConcurrencyConfigs", []
        ):
            qualifier = config["FunctionArn"].rsplit(":", 1)[-1]
            if qualifier != str(alias_version):
                lam.delete_provisioned_concurrency_config(FunctionName=function, Qualifier=qualifier)
                print(f"{function}: deleted PC on version {qualifier}")

        # 2. Versions beyond the newest three, never the alias's own.
        paginator = lam.get_paginator("list_versions_by_function")
        versions = [
            v["Version"]
            for page in paginator.paginate(FunctionName=function)
            for v in page["Versions"]
            if v["Version"] != "$LATEST"
        ]
        for version in versions_to_prune(versions, keep=args.keep, alias_version=alias_version):
            lam.delete_function(FunctionName=function, Qualifier=version)
            print(f"{function}: deleted version {version}")
    return 0


def cmd_status(args, *, lambda_client=None, codedeploy=None) -> int:
    lam = lambda_client or boto3.client("lambda")
    codedeploy = codedeploy or boto3.client("codedeploy")
    rows = []
    for function in ALL_FUNCTIONS:
        row = {"function": function}
        try:
            alias = lam.get_alias(FunctionName=function, Name=ALIAS)
            row["version"] = alias["FunctionVersion"]
            row["weights"] = alias.get("RoutingConfig", {}).get("AdditionalVersionWeights") or "-"
        except Exception as error:  # noqa: BLE001 -- status must never fail loudly
            if function in LANE_FUNCTIONS and isinstance(error, lam.exceptions.ResourceNotFoundException):
                row["version"] = "optional alias absent"
            else:
                row["version"] = f"ERROR: {type(error).__name__}"
            row["weights"] = "-"
            rows.append(row)
            continue

        try:
            payload = lam.invoke(
                FunctionName=f"{function}:{ALIAS}",
                Payload=json.dumps({"action": "readiness"}).encode(),
            )["Payload"].read()
            row["git_sha"] = (json.loads(payload).get("git_sha") or "?")[:8]
        except Exception as error:  # noqa: BLE001
            row["git_sha"] = f"ERR:{type(error).__name__}"

        pcs = lam.list_provisioned_concurrency_configs(FunctionName=function).get("ProvisionedConcurrencyConfigs", [])
        row["pc"] = ", ".join(f"{c['FunctionArn'].rsplit(':', 1)[-1]}={c['Status']}" for c in pcs) or "-"

        try:
            deployments = codedeploy.list_deployments(applicationName=APPLICATION, deploymentGroupName=function)[
                "deployments"
            ]
            if deployments:
                info = codedeploy.get_deployment(deploymentId=deployments[0])["deploymentInfo"]
                row["last_deploy"] = f"{deployments[0]} {info['status']} {(info.get('description') or '')[:8]}"
            else:
                row["last_deploy"] = "none"
        except Exception as error:  # noqa: BLE001
            row["last_deploy"] = f"ERR:{type(error).__name__}"
        rows.append(row)

    width = max(len(r["function"]) for r in rows)
    print(f"{'function'.ljust(width)}  {'ver':>4}  {'sha':8}  {'pc':22}  weights  last deployment")
    for row in rows:
        print(
            f"{row['function'].ljust(width)}  {str(row.get('version', '?')):>4}  "
            f"{str(row.get('git_sha', '?')):8}  {str(row.get('pc', '-')):22}  "
            f"{str(row.get('weights', '-')):7}  {row.get('last_deploy', '?')}"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="release.py", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("record-aliases", help="write each alias's CURRENT version, pre-apply")
    # Defaults to ALL_FUNCTIONS (M2) so the workflow does not have to carry a
    # second copy of the list. A function with no alias yet is skipped with a
    # note, so the default is always safe to use.
    p.add_argument(
        "--functions",
        default=",".join(ALL_FUNCTIONS),
        help="comma-separated function names (default: every release function)",
    )
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_record_aliases)

    p = sub.add_parser("deploy", help="one CodeDeploy deployment per changed function")
    p.add_argument("--versions-json", required=True, help="terraform output -json release_versions")
    p.add_argument("--aliases-json", required=True, help="terraform output -json release_aliases")
    p.add_argument("--before-json", required=True, help="record-aliases output, taken BEFORE the apply")
    p.add_argument("--sha", default="", help="the 40-hex release SHA; required unless --no-hooks")
    p.add_argument("--only", default="")
    p.add_argument("--hook-function", default=HOOK_FUNCTION)
    p.add_argument("--no-hooks", action="store_true", help="BREAK GLASS: no Hooks key in the AppSpec at all")
    p.add_argument("--reason", default="", help="why the gate was skipped; recorded in the description")
    p.set_defaults(func=cmd_deploy)

    p = sub.add_parser("rollback", help="move one alias back to an older version, hooks ON")
    p.add_argument("--function", required=True)
    p.add_argument("--to-version", required=True, type=lambda_version)
    p.add_argument("--reason", default="", help="recorded after the SHA in the deployment description")
    p.add_argument("--hook-function", default=HOOK_FUNCTION)
    p.set_defaults(func=cmd_rollback)

    p = sub.add_parser("cleanup", help="delete superseded PC configs and old versions")
    p.add_argument("--versions-json", required=True)
    p.add_argument("--keep", type=int, default=3)
    p.add_argument(
        "--only",
        default="",
        help="restrict to these functions; must match the --only the deploy used",
    )
    p.set_defaults(func=cmd_cleanup)

    p = sub.add_parser("status", help="read-only report of every release function")
    p.set_defaults(func=cmd_status)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except ReleaseError as error:
        # A refusal is a message, not a traceback: the operator reading this
        # in a workflow log needs the sentence, not the call stack.
        print(f"release: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
