"""CodeDeploy lifecycle hook and Provisioned-Concurrency reconciler.

DELIBERATELY NOT IN THE APPLICATION IMAGE (design 4.3). A hook that lived
in the shared image and always reported Failed would roll back every later
release -- INCLUDING the release that fixed the hook. As a zip with no
alias and no deployment group of its own, a broken hook is fixed by a
revert PR whose apply replaces the zip directly.

Consequently this module imports NOTHING from src/ and nothing outside the
managed python3.12 runtime's boto3. Do not add a dependency here; the
isolation is the feature.

ONE FUNCTION, THREE JOBS, dispatched on the event shape:

  * a CodeDeploy hook event ({"DeploymentId", "LifecycleEventHookExecutionId"})
    -- which of the two lifecycle events is running is not in the payload,
    so it is read from GetDeploymentTarget's lambdaTarget.lifecycleEvents,
    where exactly one is InProgress, and the AppSpec (function name +
    TargetVersion) is read from GetApplicationRevision, NOT GetDeployment:
    GetDeployment returns only the AppSpec's sha256 (see `_deployment`);
  * {"action": "pc_reconcile"} from the daily EventBridge rule;
  * anything else -> Failed, loudly.

EVERY UNEXPECTED CONDITION REPORTS Failed. CodeDeploy treats a hook that
does not report within one hour as a failure anyway; an explicit, fast
Failed is the same outcome with a diagnosis attached.
"""

from __future__ import annotations

import json
import logging
import os

import boto3
from botocore.config import Config

# awslambdaric pre-installs a WARNING root handler, so basicConfig is a
# no-op in Lambda. Set the level explicitly or nothing below WARNING is
# ever emitted -- and every diagnosis this module offers is an INFO line.
logging.getLogger().setLevel(logging.INFO)
logger = logging.getLogger(__name__)

READINESS_ACTION = "readiness"

#: Functions the daily reconciler checks. Set by terraform so adding a
#: function to the release fleet is a variable change, not a code change.
#: Phase 2 value: the three PC-provisioned functions (main, api, boundary).
PC_FUNCTIONS = tuple(name for name in (os.environ.get("PC_RECONCILE_FUNCTIONS") or "").split(",") if name.strip())

#: Where the reconciler publishes its anomaly count.
METRIC_NAMESPACE = "CloudAccessBot/Deploy"

PROJECT = os.getenv("JIT_RELEASE_PROJECT", "cloud-access-bot")
MAIN_NAME = os.getenv("JIT_RELEASE_MAIN", "cloud-access-bot-main")
AFTER_TRAFFIC_PROBE: dict[str, str] = {
    MAIN_NAME: "readiness_via_alias",
    f"{PROJECT}-revoke": "readiness_via_alias",
    f"{PROJECT}-api": "readiness_via_alias",
    f"{PROJECT}-slack-boundary": "readiness_via_alias",
    f"{PROJECT}-agent-vend": "readiness_via_alias",
    f"{PROJECT}-grant-worker": "readiness_via_alias",
}

#: Probe kinds after_allow_traffic actually knows how to run. The single
#: source of truth for "is this probe kind wired up" -- both the dispatch
#: in after_allow_traffic and the table-consistency test check membership
#: here, so adding a probe kind to AFTER_TRAFFIC_PROBE without adding it
#: here (or vice versa) is caught rather than silently mismatched.
IMPLEMENTED_PROBES: frozenset[str] = frozenset({"readiness_via_alias"})

#: Readiness on the boundary is bounded at ~5s; the hook's own invoke
#: timeout must exceed that, and a single attempt only -- botocore must
#: never silently retry a readiness invoke against a Lambda that already
#: ran once.
_INVOKE_CONFIG = Config(read_timeout=30, connect_timeout=10, retries={"total_max_attempts": 1})


def _lambda_client():
    return boto3.client("lambda", config=_INVOKE_CONFIG)


def parse_appspec(content: str) -> tuple[str, str]:
    """`(function_name, target_version)` from an AppSpec body.

    `content` here comes from GetApplicationRevision (the only CodeDeploy
    call that returns the AppSpec body; GetDeployment returns its hash).

    JSON, not YAML: the managed python3.12 runtime ships boto3 and no
    PyYAML, and the deploy workflow writes appSpecContent as JSON for
    exactly this reason. CreateDeployment accepts either.
    """
    document = json.loads(content)
    resources = document["Resources"]
    entry = resources[0]
    name = next(iter(entry))
    properties = entry[name]["Properties"]
    return properties["Name"], str(properties["TargetVersion"])


def _lifecycle_events(deployment_id: str, *, codedeploy) -> list[dict]:
    """Every lifecycleEvents entry across all deployment targets, flattened."""
    targets = codedeploy.list_deployment_targets(deploymentId=deployment_id).get("targetIds") or []
    events: list[dict] = []
    for target_id in targets:
        target = codedeploy.get_deployment_target(deploymentId=deployment_id, targetId=target_id).get(
            "deploymentTarget", {}
        )
        events.extend((target.get("lambdaTarget") or {}).get("lifecycleEvents") or [])
    return events


def _in_progress_event(events: list[dict]) -> str | None:
    """Which lifecycle event name is InProgress among an already-fetched
    events list. Pure, so handler() can log the full list it already
    fetched instead of fetching twice to get both the verdict and the
    diagnostic."""
    return next((event.get("lifecycleEventName") for event in events if event.get("status") == "InProgress"), None)


def current_lifecycle_event(deployment_id: str, *, codedeploy) -> str | None:
    """Which lifecycle event is running.

    The hook payload does not say. The deployment target does: exactly one
    of lambdaTarget.lifecycleEvents is InProgress while its hook runs. The
    single source of truth for that scan is `_in_progress_event`; `handler`
    calls it too (via the same events list) rather than duplicating the
    scan inline.
    """
    return _in_progress_event(_lifecycle_events(deployment_id, codedeploy=codedeploy))


def expected_sha(description: str | None) -> str:
    """The git SHA a deployment's description claims, as its FIRST token.

    THE DESCRIPTION CONTRACT (defined in scripts/release.py, consumed here).
    The description is a whitespace-separated line whose first token is the
    SHA the target version must report; anything after it is human context
    the hook does not read:

      * a normal release  -> ``<40-hex sha>``
      * a rollback        -> ``<40-hex sha of the target version> rollback <reason>``
      * break-glass       -> ``break-glass <reason>``, which runs no hook at
        all (the AppSpec carries no Hooks key), so this parser only ever sees
        it if someone hand-creates such a deployment WITH hooks. It must not
        crash on that shape -- it yields "break-glass", which matches no
        readiness git_sha, so the deployment fails closed rather than
        exploding.

    FIRST TOKEN, NOT THE WHOLE STRING (ruling P3-R2). Comparing the entire
    description to git_sha made every multi-word description -- i.e. every
    rollback -- fail with a sha_mismatch naming the reason text rather than a
    SHA. Note the SHA comes FIRST even on the rollback path: a hook that
    special-cased the literal ``rollback`` marker would put release-script
    knowledge inside the component the release script is supposed to be gated
    by, so the marker follows the SHA instead of preceding it.

    An empty or whitespace-only description yields "", which _evaluate treats
    as no_expected_sha -- Failed, not skipped.
    """
    return ((description or "").split() or [""])[0]


def _deployment(deployment_id: str, *, codedeploy) -> tuple[str, str, str]:
    """`(function_name, target_version, expected_git_sha)`.

    TWO CALLS, AND THE SECOND ONE IS THE WHOLE POINT (2026-09-15, deployment
    d-9O17A5YPL). GetDeployment does NOT return the AppSpec body: its
    ``revision.appSpecContent`` carries only ``{"sha256": ...}``. Reading
    ``["content"]`` off it raised KeyError on every hook run, so the first
    real CodeDeploy-gated release failed BeforeAllowTraffic with
    ``hook.appspec_unreadable`` while the application itself was perfectly
    healthy. GetApplicationRevision is the call that returns ``content``.

    Both of its inputs come STRAIGHT OUT of the GetDeployment response --
    ``applicationName`` and the whole ``revision`` dict, passed through
    untouched. Nothing is reconstructed here: a locally rebuilt revision
    descriptor whose sha256 disagreed by one character would 404, and we
    would have swapped one unreadable-AppSpec failure for another.

    batch_get_deployment_targets is NOT an alternative: pre-traffic its
    ``lambdaTarget.lambdaFunctionInfo`` is ``{"targetVersionWeight": 0.0}``
    with no target version in it at all.

    Raises (KeyError / ClientError) rather than returning a sentinel --
    both callers already turn that into a Failed verdict logged as
    ``hook.appspec_unreadable``.
    """
    info = codedeploy.get_deployment(deploymentId=deployment_id)["deploymentInfo"]
    revision = codedeploy.get_application_revision(
        applicationName=info["applicationName"],
        revision=info["revision"],
    )["revision"]
    name, target = parse_appspec(revision["appSpecContent"]["content"])
    return name, target, expected_sha(info.get("description"))


def _probe(function_name: str, qualifier: str, *, lambda_client) -> dict | None:
    """Invoke the readiness action. None on any transport-level failure.

    Catches invoke() itself raising (ReadTimeoutError past the 30s config,
    a ClientError such as ResourceNotFoundException for a bad qualifier):
    the caller must not have to rely on an outer try/except to turn a
    transport failure into Failed -- a probe that can raise past its own
    boundary is a probe whose caller might forget to catch it.
    """
    try:
        response = lambda_client.invoke(
            FunctionName=function_name,
            Qualifier=qualifier,
            InvocationType="RequestResponse",
            Payload=json.dumps({"action": READINESS_ACTION}).encode(),
        )
    except Exception as error:  # noqa: BLE001 -- any transport failure is Failed
        logger.error(
            "hook.readiness.invoke_error function=%s qualifier=%s exception_class=%s",
            function_name,
            qualifier,
            type(error).__name__,
        )
        return None
    if response.get("FunctionError"):
        # StatusCode is 200 even when the function raised. Reading only the
        # status code would call a crashing version ready.
        logger.error("hook.readiness.function_error function=%s qualifier=%s", function_name, qualifier)
        return None
    try:
        # response["Payload"].read() is itself a network read (a
        # StreamingBody) and can raise a BotoCoreError such as
        # IncompleteReadError -- that must land here too, or the
        # docstring's "None on any transport-level failure" is false for
        # a connection that dies mid-read rather than at invoke() itself.
        payload = json.loads(response["Payload"].read())
    except Exception as error:  # noqa: BLE001 -- see the module docstring
        logger.error(
            "hook.readiness.unreadable_payload function=%s qualifier=%s exception_class=%s",
            function_name,
            qualifier,
            type(error).__name__,
        )
        return None
    if not isinstance(payload, dict):
        # A well-formed JSON scalar or list is not a readiness result --
        # `result.get("ok")` would raise on it (or, for some scalars,
        # silently miss the check). Treat it the same as an unreadable
        # payload: Failed, not a crash and not a false Succeeded.
        logger.error(
            "hook.readiness.non_dict_payload function=%s qualifier=%s payload_type=%s",
            function_name,
            qualifier,
            type(payload).__name__,
        )
        return None
    return payload


def _evaluate(function_name: str, qualifier: str, expected_sha: str, *, lambda_client) -> str:
    result = _probe(function_name, qualifier, lambda_client=lambda_client)
    if result is None:
        return "Failed"
    # Log the whole readiness dict so an operator can distinguish
    # protected_store_error (transient, retry) from missing_protected_docs
    # (a real config gap) at a glance.
    logger.info("hook.readiness.result function=%s qualifier=%s result=%s", function_name, qualifier, result)
    if not result.get("ok"):
        return "Failed"
    actual = result.get("git_sha")
    if not expected_sha:
        # A deployment with no description carries no SHA to check against.
        # Skipping the comparison would report Succeeded for readiness that
        # is "ok" about code we never identified -- fail closed instead.
        logger.error("hook.readiness.no_expected_sha function=%s qualifier=%s", function_name, qualifier)
        return "Failed"
    if actual != expected_sha:
        # Readiness saying "ok" about the WRONG code is how a stale image
        # ships with every check green.
        logger.error("hook.readiness.sha_mismatch expected=%s actual=%s", expected_sha, actual)
        return "Failed"
    logger.info("hook.readiness.ok function=%s qualifier=%s sha=%s", function_name, qualifier, actual)
    return "Succeeded"


def before_allow_traffic(deployment_id: str, *, codedeploy, lambda_client) -> str:
    'Probe the TARGET VERSION, never the alias.'
    try:
        name, target, expected_sha = _deployment(deployment_id, codedeploy=codedeploy)
    except Exception as error:  # noqa: BLE001 -- see the module docstring
        logger.error("hook.appspec_unreadable deployment=%s exception_class=%s", deployment_id, type(error).__name__)
        return "Failed"
    return _evaluate(name, target, expected_sha, lambda_client=lambda_client)


def after_allow_traffic(deployment_id: str, *, codedeploy, lambda_client) -> str:
    """Probe through the ALIAS, once traffic has moved.

    The mirror of the check above: what is worth proving now is that the
    qualifier every real caller invokes serves the new version. Dispatched
    through AFTER_TRAFFIC_PROBE so the table is load-bearing: a function
    missing from it, or mapped to a probe kind this module does not
    implement, fails rather than silently falling through to a probe that
    was never sanctioned for it.
    """
    try:
        name, _target, expected_sha = _deployment(deployment_id, codedeploy=codedeploy)
    except Exception as error:  # noqa: BLE001
        logger.error("hook.appspec_unreadable deployment=%s exception_class=%s", deployment_id, type(error).__name__)
        return "Failed"

    probe_kind = AFTER_TRAFFIC_PROBE.get(name)
    if probe_kind in IMPLEMENTED_PROBES:
        return _evaluate(name, "live", expected_sha, lambda_client=lambda_client)

    logger.error("hook.after_traffic.unknown_probe function=%s probe_kind=%s", name, probe_kind)
    return "Failed"


def pc_reconcile(*, functions=None, lambda_client=None, cloudwatch=None) -> dict:
    """Daily: exactly one PC config per function, healthy on either shape.

    Spec 4.6, ruling R1. A function is HEALTHY when it has EXACTLY ONE PC
    config whose qualifier is either the `live` alias name itself (today's
    shape, phase 2 -- PC is configured on the alias) or the version number
    the alias currently points to (Plan 3's shape, once PC moves to
    per-version configs during blue/green). Anything else -- zero configs,
    two or more, or a qualifier that is neither of those -- is an anomaly.

    `skip_destroy = true` means a failed cleanup step leaves an old version
    warm at full price (about $39/month for one orphaned main version).
    This REPORTS. It deletes nothing -- deletion stays a reviewed workflow
    step, because a reconciler that deletes is a reconciler that can delete
    the wrong thing at 3am with nobody watching.
    """
    lambda_client = lambda_client or _lambda_client()
    cloudwatch = cloudwatch or boto3.client("cloudwatch")
    names = list(functions if functions is not None else PC_FUNCTIONS)

    anomalies: list[str] = []
    if not names:
        # An empty list silently checks nothing and reports a green
        # metric=0 -- degrading silently instead of failing fast. A
        # misconfigured PC_RECONCILE_FUNCTIONS must show up as an anomaly,
        # not as "everything is fine."
        anomalies.append("no functions configured for PC reconciliation")

    for name in names:
        try:
            configs = (
                lambda_client.list_provisioned_concurrency_configs(FunctionName=name).get(
                    "ProvisionedConcurrencyConfigs"
                )
                or []
            )
            live_version = lambda_client.get_alias(FunctionName=name, Name="live")["FunctionVersion"]
        except Exception as error:  # noqa: BLE001 -- one unreadable function
            # must not stop the sweep over the others.
            anomalies.append(f"{name}: unreadable ({type(error).__name__})")
            continue

        qualifiers = [config["FunctionArn"].rsplit(":", 1)[-1] for config in configs]
        healthy_qualifiers = {"live", live_version}
        if len(qualifiers) != 1 or qualifiers[0] not in healthy_qualifiers:
            anomalies.append(
                f"{name}: provisioned concurrency on {sorted(qualifiers)} but the live alias serves {live_version}"
            )

    cloudwatch.put_metric_data(
        Namespace=METRIC_NAMESPACE,
        MetricData=[{"MetricName": "PcReconcileAnomalies", "Value": float(len(anomalies)), "Unit": "Count"}],
    )
    for anomaly in anomalies:
        logger.error("hook.pc_reconcile.anomaly %s", anomaly)
    logger.info("hook.pc_reconcile.done checked=%d anomalies=%d", len(names), len(anomalies))
    return {"checked": len(names), "anomalies": anomalies}


def handler(event, context, *, codedeploy=None, lambda_client=None, cloudwatch=None):
    """The Lambda entrypoint. The clients are injectable for tests only."""
    codedeploy = codedeploy or boto3.client("codedeploy")
    lambda_client = lambda_client or _lambda_client()

    if isinstance(event, dict) and event.get("action") == "pc_reconcile":
        return pc_reconcile(lambda_client=lambda_client, cloudwatch=cloudwatch)

    deployment_id = (event or {}).get("DeploymentId")
    hook_execution_id = (event or {}).get("LifecycleEventHookExecutionId")
    if not deployment_id or not hook_execution_id:
        logger.error("hook.unrecognised_event keys=%s", sorted((event or {}).keys()))
        return {"status": "Failed", "reason": "unrecognised event"}

    try:
        events = _lifecycle_events(deployment_id, codedeploy=codedeploy)
        # One scan, shared with current_lifecycle_event (via
        # _in_progress_event) -- not a second, duplicated InProgress loop.
        lifecycle_event = _in_progress_event(events)
        if lifecycle_event == "BeforeAllowTraffic":
            status = before_allow_traffic(deployment_id, codedeploy=codedeploy, lambda_client=lambda_client)
        elif lifecycle_event == "AfterAllowTraffic":
            status = after_allow_traffic(deployment_id, codedeploy=codedeploy, lambda_client=lambda_client)
        else:
            # An unknown lifecycle position (None, or anything CodeDeploy
            # might add later) must not silently guess which check applies.
            # Guessing "before" would probe the target version and could
            # report Succeeded for a hook run whose actual lifecycle stage
            # -- and therefore whose actual meaning -- was never confirmed.
            # Log the full events array (name + status) so a None is
            # diagnosable in Plan 3's live drill instead of a bare "None".
            logger.error(
                "hook.unknown_lifecycle_event deployment=%s lifecycle_event=%s events=%s",
                deployment_id,
                lifecycle_event,
                [{"name": event.get("lifecycleEventName"), "status": event.get("status")} for event in events],
            )
            status = "Failed"
    except Exception as error:  # noqa: BLE001 -- a hook that raises reports
        # nothing, and CodeDeploy waits an hour before timing out. This
        # guard is load-bearing on its own: it is what turns a CodeDeploy
        # API fault (e.g. list_deployment_targets erroring) into a
        # reported Failed, since that fault happens before any Lambda
        # invoke and so never reaches _probe's own exception handling.
        logger.error("hook.unhandled deployment=%s exception_class=%s", deployment_id, type(error).__name__)
        status = "Failed"

    codedeploy.put_lifecycle_event_hook_execution_status(
        deploymentId=deployment_id,
        lifecycleEventHookExecutionId=hook_execution_id,
        status=status,
    )
    return {"status": status}
