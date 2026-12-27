"""The scheduled catalog + identity sync Lambda -- ``cloud-access-bot-github-sync``.

Runs every five minutes on an EventBridge Scheduler schedule and refreshes the
two published snapshots the picker reads: the repository catalog
(``src/github_jit/catalog.py``) and the verified SAML identity set
(``src/github_jit/identity.py``). It is READ-ONLY against GitHub.

**THE EVENT IS NOT READ, AND THAT IS THE POINT.** Every value that decides what
this function enumerates comes from durable state or from configuration --
never from the payload. The broker is invoked with a literally empty ``{}``
body, carrying no identifiers and no ``lane``: the sync lane is a property of
WHICH FUNCTION was invoked (``src/app_github_broker.py``'s definition-time
binding), so there is nothing here to forge. A caller who could reach this
function still cannot aim it: an event carrying ``organization_id`` is not
rejected, it is simply never consulted, which is why the test asserts on the
payload actually sent rather than on a validation branch.

**THE ORGANIZATION IS CONFIGURED, THEN CROSS-CHECKED.** The plan requires
"Scope to configured organization; no caller-supplied organization hopping",
and this is where that lands. The scope is read from the ENVIRONMENT -- the one
input the caller does not control -- and then checked against the protected
``github_installation`` document via ``authority.resolve_installation``, which
refuses on mismatch. Neither source alone is sufficient:

* Not the event: caller-supplied is forgeable.
* Not the document alone: a stale or compromised document would define its own
  scope, which is precisely the cross-check Task 13 section 11 deferred here.

An unset or empty configured organization REFUSES rather than defaulting: an
empty scope must not silently become "any organization".

**THE TOKEN NEVER LEAVES THIS FRAME.** The broker's response contains a live
installation token. It is never logged, never persisted, never enqueued, never
returned, and the response dict is never logged wholesale -- only ``outcome``,
``reason`` and ``installation_id`` are ever named in a log line. Pinned by
``test_the_token_never_appears_in_anything_logged``.

**A FAILED SYNC ALERTS AND KEEPS THE LAST GOOD SNAPSHOT** (spec section 5).
Every known failure returns a structured result rather than raising, so a
GitHub outage does not become a Scheduler retry storm; the publication modules
record an alertable STATUS row and leave the pointer untouched. The two lanes
run INDEPENDENTLY: a catalog failure must not skip the identity sync, because
they fail for different reasons and a stale identity set blocks every grant.
"""

from __future__ import annotations

import json
import logging
import os

import boto3
from botocore.config import Config as BotoConfig

logger = logging.getLogger()
# logging.basicConfig is a NO-OP in Lambda: awslambdaric pre-installs a
# WARNING-level root handler, so the level must be set explicitly or every
# logger.info below is silently discarded (CLAUDE.md's recorded incident).
logger.setLevel(logging.INFO)

#: The synchronous broker invoke. ``max_attempts=0`` because a retried mint is
#: a second token, and ``read_timeout`` exceeds the broker's own 30s timeout so
#: this side does not give up while the broker is still working -- the
#: ambiguity that would produce is exactly what the quarantine exists for.
_INVOKE_CONFIG = BotoConfig(read_timeout=35, retries={"max_attempts": 0})

#: Refusals this handler itself produces, distinct from the broker's own codes
#: (which are namespaced ``broker_<reason>`` when they are recorded).
ORGANIZATION_UNCONFIGURED = "organization_unconfigured"
BROKER_UNAVAILABLE = "broker_unavailable"
BROKER_RESPONSE_MALFORMED = "broker_response_malformed"
#: Distinct from ORGANIZATION_UNCONFIGURED: a missing policy table and a
#: missing organization are different operator fixes, and a shared reason code
#: would make the STATUS row unactionable.
POLICY_TABLE_UNCONFIGURED = "policy_table_unconfigured"


def _mint_sync_token(function_name: str) -> dict:
    """Invoke the sync broker and return its parsed envelope.

    The payload is an EMPTY OBJECT. Nothing identifies what to mint, because
    for the sync lane there is nothing to identify: the lane comes from the
    function, and the installation comes from the protected document the broker
    reads for itself.
    """
    try:
        response = boto3.client("lambda", config=_INVOKE_CONFIG).invoke(
            FunctionName=function_name,
            InvocationType="RequestResponse",
            Payload=b"{}",
        )
    except Exception as error:  # noqa: BLE001 -- a transport failure of ANY shape must become a structured refusal, never escape as a Lambda function error
        # The MOST LIKELY real failure at first deploy, and it must not escape:
        # AccessDenied from IAM drift, ResourceNotFoundException if the broker
        # is gated off while this schedule is on, or a read timeout. An escaping
        # exception is a Lambda function error, and EventBridge Scheduler's
        # DEFAULT retry policy is ~185 attempts over 24 hours -- so a
        # misconfiguration would become a retry storm against the credential
        # broker. Only the exception CLASS is logged: a botocore error string
        # can carry AWS-composed text. House pattern:
        # src/services/grant_execution.py's worker invoke.
        logger.error("github_jit.sync.broker_invoke_raised exception_class=%s", type(error).__name__)
        raise _BrokerUnavailable(BROKER_UNAVAILABLE) from None
    if response.get("StatusCode") != 200 or response.get("FunctionError"):
        # FunctionError's payload is the broker's traceback. Not logged: it is
        # AWS-composed text from a process that had the token in scope.
        logger.error(
            "github_jit.sync.broker_invoke_failed status=%s function_error=%s",
            response.get("StatusCode"),
            bool(response.get("FunctionError")),
        )
        raise _BrokerUnavailable(BROKER_UNAVAILABLE)
    return json.loads(response["Payload"].read())


class _BrokerUnavailable(RuntimeError):
    """The broker could not be reached or did not answer usefully. Never a
    decision -- the sync simply does not run this cycle."""


def _required_env(name: str) -> str:
    """One required configuration value, or the empty string.

    ``.get()`` WITHOUT a default, deliberately: an ABSENT variable and an
    EMPTY one are the same condition -- this function is not configured -- and
    they must produce the same structured refusal. A subscript here would
    raise ``KeyError`` for the absent case only, which is the defect this
    replaced.

    The no-default ``.get()`` shape is also what keeps the terraform env pin
    alive: ``tests/terraform/test_github_jit.py::_env_vars_the_sync_handler_reads``
    derives the required set from this module's AST and recognises both
    ``os.environ["X"]`` and ``os.environ.get("X")`` with no default, so adding
    a read here and forgetting the terraform still fails the build.
    """
    return (os.environ.get(name) or "").strip()


def _resolve_scope() -> tuple[str, str]:
    """The configured organization, or refuse.

    **UNSET AND EMPTY BOTH REFUSE, and that is the point.** An escaping
    exception is a Lambda FUNCTION ERROR, and EventBridge Scheduler's default
    retry policy is ~185 attempts over 24 hours -- the same retry storm
    ``_mint_sync_token`` guards the broker invoke against. It is also worse
    than it looks: the refusal path is what writes the STATUS row, so an
    exception that escapes leaves ``read_status`` reporting the last GREEN
    sync while nothing has been refreshed. Silent staleness, not a visible
    crash.

    An empty scope is never widened to "every organization".
    """
    organization_id = _required_env("GITHUB_ORGANIZATION_ID")
    organization_login = _required_env("GITHUB_ORGANIZATION_LOGIN")
    if not organization_id or not organization_login:
        raise _ScopeUnconfigured(ORGANIZATION_UNCONFIGURED)
    return organization_id, organization_login


class _ScopeUnconfigured(RuntimeError):
    """No configured organization. An empty scope is not "every organization"."""


def _project_github_accounts(*, store, policy_store) -> None:
    """Publish writable repositories as account rows for the request UI.

    THE PROJECTION IS BEST EFFORT, DELIBERATELY. The catalog and identity
    snapshots are what the authority lane reads; this is only the request
    UI's read model. A projection failure must not fail the sync and strand
    the lane that actually authorizes grants -- so every exception below is
    caught, logged by CLASS ONLY (never the body, which can carry table/ARN
    detail), and swallowed.

    Reads the snapshot back through ``CatalogStore`` rather than reusing the
    just-completed enumeration: projecting what was actually PUBLISHED means
    a partially-published generation (a crash between staging and the
    pointer flip) can never produce account rows for repositories the picker
    itself never received. ``read_catalog_snapshot`` re-proves completeness
    (queried row count against the pointer's ``item_count``) before handing
    back a single row.
    """
    try:
        from src.core.duration_catalog import PROVIDER_ROLES, DurationCatalogError
        from src.core.duration_catalog import resolve as resolve_catalog_duration
        from src.github_jit.catalog import github_accounts_projection, read_catalog_snapshot
        from src.security.policy_authority import DURATION_CATALOG_PREFIX
        from src.services.dynamo import replace_provider_accounts

        snapshot = read_catalog_snapshot(store)

        # The catalog document is read ONCE via read_optional -- absence is a
        # legitimate rollout gate (no duration catalog seeded yet), not an
        # error: every role then fails to resolve below and durations stays
        # empty, which correctly publishes zero rows rather than raising.
        catalog_document = policy_store.read_optional(f"{DURATION_CATALOG_PREFIX}github")
        durations: dict = {}
        for role in PROVIDER_ROLES["github"]:
            try:
                policy = resolve_catalog_duration("github", role, catalog_document)
            except DurationCatalogError:
                # A role whose policy BLOCKS is omitted by the projection
                # rather than guessed -- see github_accounts_projection's
                # docstring.
                continue
            durations[role] = {
                "maximum_hours": policy.maximum_hours,
                "default_hours": policy.default_hours,
            }

        published = replace_provider_accounts(
            "github",
            github_accounts_projection(snapshot.repositories, durations=durations),
        )
        logger.info("github_jit.sync.accounts_projected count=%s", published)
    except Exception as error:  # noqa: BLE001 -- see the comment above
        logger.error("github_jit.sync.accounts_projection_failed exception_class=%s", type(error).__name__)


def lambda_handler(event, context):
    """One scheduled sync run.

    Ordered so that a misconfigured or mismatched scope REFUSES BEFORE a token
    is minted: there is no reason to hold a credential for work that is about
    to be refused.
    """
    from src.config import get_table_name
    from src.github_jit.authority import AuthorityRefused, resolve_installation
    from src.github_jit.catalog import CatalogStore, sync_catalog
    from src.github_jit.client import GitHubApiClient
    from src.github_jit.config import GitHubJitConfig
    from src.github_jit.identity import sync_identities
    from src.security.policy_authority import PolicyAuthorityStore

    del event, context  # nothing here is read for scope; see the module docstring

    region = os.environ.get("AWS_REGION")
    now = _now()
    store = CatalogStore(table_name=get_table_name("github_catalog"), region_name=region)

    def _refuse(reason: str) -> dict:
        """Record the refusal DURABLY, then return it.

        A log line alone is not enough. Without a STATUS row, a broker that
        refuses every five minutes for a day leaves ``read_status`` still
        reporting the last GREEN sync, so the operator-facing signal disagrees
        with reality. Recorded for BOTH kinds because a credential or scope
        failure stops both lanes, and neither snapshot is being refreshed.
        """
        logger.error("github_jit.sync.refused reason=%s", reason)
        for kind in ("CATALOG", "IDENTITY"):
            store.record_status(kind=kind, now=now, success_generation=None, failure_reason=reason)
        return {"outcome": "refused", "reason": reason}

    try:
        organization_id, organization_login = _resolve_scope()
    except _ScopeUnconfigured as refused:
        return _refuse(refused.args[0])

    # THE AUTHORIZATION BOUNDARY. The configured scope must be the one the
    # protected installation document covers. resolve_installation raises
    # installation_organization_mismatch when they disagree, and
    # installation_unconfigured when no document is seeded -- absence is a
    # rollout gate that blocks, never "proceed without one".
    # Same treatment as the scope: absent and empty are one condition. An
    # empty name is not merely useless, it raises ParamValidationError from
    # botocore three frames down -- an escaping exception with no STATUS row.
    policy_table = _required_env("POLICY_AUTHORITY_TABLE")
    if not policy_table:
        return _refuse(POLICY_TABLE_UNCONFIGURED)
    policy_store = PolicyAuthorityStore(table_name=policy_table, region_name=region)
    try:
        resolve_installation(policy_store, organization_id=organization_id)
    except AuthorityRefused as refused:
        # .reason, never str(exc): the message is a fixed code by construction,
        # but this stays explicit so a future message change cannot leak.
        return _refuse(refused.reason)

    try:
        envelope = _mint_sync_token(os.environ["GITHUB_SYNC_BROKER_FUNCTION_NAME"])
    except (_BrokerUnavailable, ValueError, KeyError) as error:
        reason = error.args[0] if isinstance(error, _BrokerUnavailable) else BROKER_RESPONSE_MALFORMED
        return _refuse(reason)

    outcome = envelope.get("outcome") if isinstance(envelope, dict) else None
    if outcome == "refused":
        # A refusal carries a reason and NO token. Namespaced when recorded so
        # an operator reading the STATUS row can tell a credential failure from
        # an enumeration failure.
        reason = str(envelope.get("reason") or "unknown")
        return _refuse(f"broker_{reason}")
    if outcome != "issued" or not envelope.get("token"):
        # Neither of the two documented outcomes, or an "issued" with nothing
        # in it. Never assumed to be success.
        return _refuse(BROKER_RESPONSE_MALFORMED)

    logger.info(
        "github_jit.sync.token_issued installation=%s organization=%s",
        envelope.get("installation_id"),
        organization_id,
    )

    config = GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180)
    # ONE client PER LANE per invocation (Task 12's rule): a client anchors a
    # worker deadline budget at construction, so a client reused across
    # invocations would hand later work an already-expired budget. The identity
    # lane gets its own client, built after the catalog lane, so its walk has a
    # full budget instead of whatever the catalog left of a shared one (normal
    # runs already used 22-30 s of it). Worst case 2 x worker_timeout_seconds
    # (60 s) sits far inside the function's 240 s timeout.
    client = GitHubApiClient(config=config, token=envelope["token"])

    granted = envelope.get("installation_permissions")
    token_can_administer = isinstance(granted, dict) and granted.get("administration") == "write"

    catalog_result = sync_catalog(
        client=client,
        store=store,
        organization_id=organization_id,
        organization_login=organization_login,
        config=config,
        now=now,
        token_can_administer=token_can_administer,
    )
    # INDEPENDENT of the catalog result: the two enumerations fail for
    # different reasons, and a stale identity set blocks every grant, so
    # skipping it because the catalog failed would widen one outage into two.
    identity_client = GitHubApiClient(config=config, token=envelope["token"])
    identity_result = sync_identities(
        client=identity_client,
        store=store,
        organization_id=organization_id,
        organization_login=organization_login,
        config=config,
        now=now,
    )

    if catalog_result.outcome.value == "published":
        _project_github_accounts(store=store, policy_store=policy_store)

    logger.info(
        "github_jit.sync.completed catalog=%s identity=%s",
        catalog_result.outcome.value,
        identity_result.outcome.value,
    )
    # Outcomes only. No token, no broker envelope, no row data.
    return {
        "outcome": "completed",
        "catalog": catalog_result.outcome.value,
        "identity": identity_result.outcome.value,
    }


def _now():
    from datetime import UTC, datetime

    return datetime.now(UTC)
