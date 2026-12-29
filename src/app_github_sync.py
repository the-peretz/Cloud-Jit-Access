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
and this is where that lands. The scope is read from the ENVIRONMENT (the
``GITHUB_ORGANIZATIONS`` list: ``<id>:<login>`` per organization, in sync
order) -- the one input the caller does not control -- and then, per
organization, checked against the protected ``github_installation#<id>``
document via ``authority.resolve_installation``, which refuses on mismatch. Neither source alone is sufficient:

* Not the event: caller-supplied is forgeable.
* Not the document alone: a stale or compromised document would define its own
  scope, which is precisely the cross-check Task 13 section 11 deferred here.

An unset or empty organization list REFUSES rather than defaulting: an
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

import dataclasses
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
#: An organization that could not start inside the remaining Lambda time is
#: recorded, not attempted: half an enumeration is never published.
SKIPPED_BUDGET = "skipped_budget"

#: The per-lane client budget (``GitHubJitConfig.worker_timeout_seconds``).
SYNC_WORKER_TIMEOUT_SECONDS = 60
#: Prefix of the bounded status reason for an unexpected exception (class name only).
UNEXPECTED_FAILURE_PREFIX = "unexpected_"

#: The time one organization needs in the worst case: one broker invoke
#: (``_INVOKE_CONFIG.read_timeout``, 35) plus two lane clients at
#: ``worker_timeout_seconds`` (60 each) plus 10 s for the publish and the
#: status writes. It must stay below the function's 240 s timeout (pinned in
#: ``tests/terraform/test_github_jit.py``).
SYNC_ORG_BUDGET_SECONDS = 35 + 2 * SYNC_WORKER_TIMEOUT_SECONDS + 10  # 165; _INVOKE_CONFIG.read_timeout is 35


#: The team list is published only with this much Lambda time left: its client's
#: budget plus room for the last request and the writes.
TEAM_STEP_MIN_REMAINING_SECONDS = 40
TEAM_CLIENT_TIMEOUT_SECONDS = 30
#: Per call: one page of the member query has taken up to 4.8 s, too close to the 5 s default.
TEAM_CLIENT_HTTP_TIMEOUT_SECONDS = 10


class _TeamHolder:
    """What the team step takes from its organization's sync. It lives for one
    run and is never logged, returned or kept."""

    def __init__(self) -> None:
        self.token: str | None = None
        self.installation_permissions: object = None

    def __repr__(self) -> str:
        return f"_TeamHolder(token={'<hidden>' if self.token else None})"


def _remaining_seconds(context) -> float | None:
    """Seconds the Lambda has left, or ``None`` when that cannot be read.

    ``None`` never skips an organization: an unreadable clock must not turn
    into a silent "nothing syncs".
    """
    try:
        millis = context.get_remaining_time_in_millis()
    except Exception:  # noqa: BLE001 -- a missing or broken getter is "unknown", never a reason to skip
        return None
    if isinstance(millis, bool) or not isinstance(millis, (int, float)):
        return None
    return millis / 1000


def _mint_sync_token(function_name: str, organization_id: str) -> dict:
    """Invoke the sync broker and return its parsed envelope.

    The payload is ONE organization id, taken from the configured list. It is
    a selector only: the broker re-checks it against its own allow-list and
    App list, and the lane and the installation come from the function and the
    protected document the broker reads for itself.
    """
    try:
        response = boto3.client("lambda", config=_INVOKE_CONFIG).invoke(
            FunctionName=function_name,
            InvocationType="RequestResponse",
            Payload=json.dumps({"organization_id": organization_id}).encode(),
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


def _resolve_scope():
    """The parsed organization list (its ``.primary`` is this run's scope), or refuse.

    **UNSET AND EMPTY BOTH REFUSE, and that is the point.** An escaping
    exception is a Lambda FUNCTION ERROR, and EventBridge Scheduler's default
    retry policy is ~185 attempts over 24 hours -- the same retry storm
    ``_mint_sync_token`` guards the broker invoke against. It is also worse
    than it looks: the refusal path is what writes the STATUS row, so an
    exception that escapes leaves ``read_status`` reporting the last GREEN
    sync while nothing has been refreshed. Silent staleness, not a visible
    crash.

    An empty scope is never widened to "every organization". A MALFORMED
    ``GITHUB_ORGANIZATIONS`` refuses the same way as an absent one: the parser
    is strict, and a half-readable list must not sync half the orgs.
    """
    from src.github_jit.org_config import OrgConfigError, parse_organizations

    raw = _required_env("GITHUB_ORGANIZATIONS")
    if not raw:
        raise _ScopeUnconfigured(ORGANIZATION_UNCONFIGURED)
    try:
        configured = parse_organizations(raw)
    except OrgConfigError:
        logger.error("github_jit.sync.organizations_malformed")
        raise _ScopeUnconfigured(ORGANIZATION_UNCONFIGURED) from None
    return configured


class _ScopeUnconfigured(RuntimeError):
    """No configured organization. An empty scope is not "every organization"."""


def _project_github_accounts(*, store, policy_store, organization_ids) -> None:
    """Publish writable repositories as account rows for the request UI.

    THE PROJECTION IS BEST EFFORT, DELIBERATELY. The catalog and identity
    snapshots are what the authority lane reads; this is only the request
    UI's read model. A projection failure must not fail the sync and strand
    the lane that actually authorizes grants -- so every exception below is
    caught, logged by CLASS ONLY (never the body, which can carry table/ARN
    detail), and swallowed.

    Reads every configured organization's snapshot back through
    ``CatalogStore`` rather than reusing the just-completed enumeration:
    projecting what was actually PUBLISHED means a partially-published
    generation can never produce account rows for repositories the picker
    itself never received. ``read_catalog_snapshot`` re-proves completeness
    (queried row count against the pointer's ``item_count``) before handing
    back a single row.

    The replace is all-or-nothing across providers' rows, so one organization
    whose snapshot cannot be read must NOT be treated as empty: an organization
    that was never published contributes no rows (it has none to lose), but any
    other failure skips the replace entirely and the last projection stands.
    """
    try:
        from src.core.duration_catalog import PROVIDER_ROLES, DurationCatalogError
        from src.core.duration_catalog import resolve as resolve_catalog_duration
        from src.github_jit.catalog import SnapshotNotPublished, github_accounts_projection, read_catalog_snapshot
        from src.security.policy_authority import DURATION_CATALOG_PREFIX
        from src.services.dynamo import replace_provider_accounts

        snapshots = []
        for organization_id in organization_ids:
            try:
                snapshots.append(read_catalog_snapshot(store, organization_id=organization_id))
            except SnapshotNotPublished:
                continue
            except Exception as error:  # noqa: BLE001 -- ANY unreadable snapshot must skip the replace, never wipe that org's rows
                logger.error(
                    "github_jit.sync.accounts_projection_skipped organization=%s exception_class=%s",
                    organization_id,
                    type(error).__name__,
                )
                return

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

        rows: list[dict] = []
        for snapshot in snapshots:
            rows.extend(github_accounts_projection(snapshot.repositories, durations=durations))
        published = replace_provider_accounts("github", rows)
        logger.info("github_jit.sync.accounts_projected count=%s", published)
    except Exception as error:  # noqa: BLE001 -- see the comment above
        logger.error("github_jit.sync.accounts_projection_failed exception_class=%s", type(error).__name__)


def _sync_team_list(*, holder, configured_organizations, store, config, now, context) -> None:
    """Publish the team list, the last step of a run.

    Nothing escapes and nothing else is touched: not the return value, not the
    catalog or identity rows. A step that runs without publishing logs exactly
    one ``github_jit.sync.teams_failed`` line.
    """
    try:
        from src.github_jit.catalog import CatalogSyncOutcome
        from src.github_jit.client import GitHubApiClient
        from src.github_jit.team_catalog import sync_teams
        from src.github_jit.team_policy import TEAM_ORGANIZATION_ID

        organization = next(
            (o for o in configured_organizations.organizations if o.organization_id == TEAM_ORGANIZATION_ID), None
        )
        if organization is None:
            return
        if not holder.token:
            logger.warning("github_jit.sync.teams_skipped reason=no_holder")
            return
        remaining = _remaining_seconds(context)
        if remaining is not None and remaining < TEAM_STEP_MIN_REMAINING_SECONDS:
            logger.warning("github_jit.sync.teams_skipped reason=budget")
            return
        permissions = holder.installation_permissions
        result = sync_teams(
            client=GitHubApiClient(
                config=dataclasses.replace(
                    config,
                    worker_timeout_seconds=TEAM_CLIENT_TIMEOUT_SECONDS,
                    github_http_timeout_seconds=TEAM_CLIENT_HTTP_TIMEOUT_SECONDS,
                ),
                token=holder.token,
            ),
            store=store,
            organization_login=organization.login,
            config=config,
            now=now,
            members_write=isinstance(permissions, dict) and permissions.get("members") == "write",
        )
        if result.outcome is not CatalogSyncOutcome.PUBLISHED:
            logger.error("github_jit.sync.teams_failed reason=%s", result.reason)
    except Exception as error:  # noqa: BLE001 -- the team list must never break the repository sync
        logger.error("github_jit.sync.teams_failed reason=%s", type(error).__name__)
        try:
            from src.github_jit.catalog import SnapshotLayout
            from src.github_jit.team_policy import TEAM_ORGANIZATION_ID

            store.record_status(
                layout=SnapshotLayout(TEAM_ORGANIZATION_ID),
                kind="TEAMS",
                now=now,
                success_generation=None,
                failure_reason=f"{UNEXPECTED_FAILURE_PREFIX}{type(error).__name__}",
            )
        except Exception as status_error:  # noqa: BLE001 -- best effort once already failing
            logger.error("github_jit.sync.teams_status_write_failed exception_class=%s", type(status_error).__name__)


def lambda_handler(event, context):
    """One scheduled sync run, over every configured organization in list order.

    Ordered so that a misconfigured scope REFUSES BEFORE a token is minted:
    there is no reason to hold a credential for work that is about to be
    refused. Each organization then runs ISOLATED -- its own installation
    check, token, clients and pointers -- so a broken or unpublished
    organization records its own status and the loop moves on; it can never
    touch another organization's catalog, identity snapshot or status.
    """
    from src.config import get_table_name
    from src.github_jit.authority import AuthorityRefused, resolve_installation
    from src.github_jit.catalog import CatalogStore, layouts_for, sync_catalog
    from src.github_jit.client import GitHubApiClient
    from src.github_jit.config import GitHubJitConfig
    from src.github_jit.identity import sync_identities
    from src.github_jit.team_policy import TEAM_ORGANIZATION_ID
    from src.security.policy_authority import PolicyAuthorityStore

    del event  # nothing here is read for scope; see the module docstring

    region = os.environ.get("AWS_REGION")
    now = _now()
    store = CatalogStore(table_name=get_table_name("github_catalog"), region_name=region)

    def _record_failure(layouts, reason: str) -> None:
        # Both kinds: a credential or scope failure stops both lanes, and
        # neither snapshot is being refreshed.
        for kind in ("CATALOG", "IDENTITY"):
            for layout in layouts:
                store.record_status(layout=layout, kind=kind, now=now, success_generation=None, failure_reason=reason)

    def _refuse(reason: str, layouts, organization_id: str | None = None) -> dict:
        """Log the refusal, record it DURABLY per organization, then return it.

        Where an organization is known, a STATUS row is written so that a broker
        refusing every five minutes for a day does not leave ``read_status``
        reporting the last GREEN sync. An org-less refusal (the scope itself is
        unconfigured) has no per-org STATUS key, so the log line is the signal:
        the ``github_jit.sync.refused`` metric filter alarms on it.
        """
        if organization_id is None:
            logger.error("github_jit.sync.refused reason=%s", reason)
        else:
            logger.error("github_jit.sync.refused organization=%s reason=%s", organization_id, reason)
        _record_failure(layouts, reason)
        return {"outcome": "refused", "reason": reason}

    # No organization is known until the list parses, so a config refusal has
    # no per-org STATUS key: it is log-only, and the refusal alarm is the signal.
    try:
        configured_organizations = _resolve_scope()
    except _ScopeUnconfigured as refused:
        return _refuse(refused.args[0], [])
    primary_id = configured_organizations.primary.organization_id

    def _layouts(organization_id: str):
        return layouts_for(organization_id)

    # Same treatment as the scope: absent and empty are one condition. An
    # empty name is not merely useless, it raises ParamValidationError from
    # botocore three frames down -- an escaping exception with no STATUS row.
    policy_table = _required_env("POLICY_AUTHORITY_TABLE")
    if not policy_table:
        every_layout = [
            layout for org in configured_organizations.organizations for layout in _layouts(org.organization_id)
        ]
        return _refuse(POLICY_TABLE_UNCONFIGURED, every_layout)
    policy_store = PolicyAuthorityStore(table_name=policy_table, region_name=region)

    config = GitHubJitConfig(
        clock_allowance_seconds=5,
        ambiguous_call_quarantine_seconds=180,
        worker_timeout_seconds=SYNC_WORKER_TIMEOUT_SECONDS,
    )
    results: dict[str, dict] = {}

    published_orgs: list[str] = []
    team_holder = _TeamHolder()

    def _sync_org(organization) -> dict:
        organization_id = organization.organization_id
        layouts = _layouts(organization_id)

        remaining = _remaining_seconds(context)
        if remaining is not None and remaining < SYNC_ORG_BUDGET_SECONDS:
            logger.error(
                "github_jit.sync.skipped_budget organization=%s remaining_seconds=%.0f", organization_id, remaining
            )
            _record_failure(layouts, SKIPPED_BUDGET)
            return {"outcome": SKIPPED_BUDGET}

        # THE AUTHORIZATION BOUNDARY, per organization. The configured scope
        # must be the one the protected installation document covers.
        # resolve_installation raises installation_organization_mismatch when
        # they disagree, and installation_unconfigured when no document is
        # seeded -- absence is a rollout gate that blocks, never "proceed
        # without one".
        try:
            resolve_installation(
                policy_store,
                organization_id=organization_id,
                configured_organizations=configured_organizations.ids,
            )
        except AuthorityRefused as refused:
            # .reason, never str(exc): the message is a fixed code by
            # construction, but this stays explicit so a future message
            # change cannot leak.
            return _refuse(refused.reason, layouts, organization_id)

        try:
            envelope = _mint_sync_token(os.environ["GITHUB_SYNC_BROKER_FUNCTION_NAME"], organization_id)
        except (_BrokerUnavailable, ValueError, KeyError) as error:
            reason = error.args[0] if isinstance(error, _BrokerUnavailable) else BROKER_RESPONSE_MALFORMED
            return _refuse(reason, layouts, organization_id)

        outcome = envelope.get("outcome") if isinstance(envelope, dict) else None
        if outcome == "refused":
            # A refusal carries a reason and NO token. Namespaced when recorded
            # so an operator reading the STATUS row can tell a credential
            # failure from an enumeration failure.
            reason = str(envelope.get("reason") or "unknown")
            return _refuse(f"broker_{reason}", layouts, organization_id)
        if outcome != "issued" or not envelope.get("token"):
            # Neither of the two documented outcomes, or an "issued" with
            # nothing in it. Never assumed to be success.
            return _refuse(BROKER_RESPONSE_MALFORMED, layouts, organization_id)

        logger.info(
            "github_jit.sync.token_issued installation=%s organization=%s",
            envelope.get("installation_id"),
            organization_id,
        )

        if organization_id == TEAM_ORGANIZATION_ID:
            team_holder.token = envelope["token"]
            team_holder.installation_permissions = envelope.get("installation_permissions")

        # ONE client PER LANE per organization (Task 12's rule): a client
        # anchors a worker deadline budget at construction, so a client reused
        # across lanes would hand later work an already-expired budget. Worst
        # case per organization is SYNC_ORG_BUDGET_SECONDS.
        client = GitHubApiClient(config=config, token=envelope["token"])

        # THE INSTALLATION'S capability, not this lane's. Sync is minted
        # `administration: read` by design and only `write` can add a
        # collaborator, so deriving from the lane's own scope made every
        # repository unwritable (docs/github-jit-empty-picker-findings.md).
        # `installation_permissions` is the broker's own capability lookup --
        # `None` on a failed/unknown lookup, which fails closed here exactly
        # like any other unrecognised shape. Computed PER organization: two
        # installations can hold different grants.
        granted = envelope.get("installation_permissions")
        token_can_administer = isinstance(granted, dict) and granted.get("administration") == "write"

        catalog_result = sync_catalog(
            client=client,
            store=store,
            organization_id=organization_id,
            organization_login=organization.login,
            config=config,
            now=now,
            token_can_administer=token_can_administer,
            layouts=layouts,
        )
        if catalog_result.outcome.value == "published":
            published_orgs.append(organization_id)
        # INDEPENDENT of the catalog result: the two enumerations fail for
        # different reasons, and a stale identity set blocks every grant, so
        # skipping it because the catalog failed would widen one outage into two.
        identity_client = GitHubApiClient(config=config, token=envelope["token"])
        identity_result = sync_identities(
            client=identity_client,
            store=store,
            organization_id=organization_id,
            organization_login=organization.login,
            config=config,
            now=now,
            layouts=layouts,
        )
        logger.info(
            "github_jit.sync.completed organization=%s catalog=%s identity=%s",
            organization_id,
            catalog_result.outcome.value,
            identity_result.outcome.value,
        )
        return {
            "catalog": catalog_result.outcome.value,
            "identity": identity_result.outcome.value,
        }

    for organization in configured_organizations.organizations:
        organization_id = organization.organization_id
        try:
            results[organization_id] = _sync_org(organization)
        except Exception as error:  # noqa: BLE001 -- one organization's unexpected failure must never stop the others or the projection
            # CLASS NAME ONLY: a botocore or HTTP error string can carry
            # AWS-composed text. The catalog token keeps the 2-of-2 sync alarm
            # (and its metric filter) seeing this failure.
            reason = f"{UNEXPECTED_FAILURE_PREFIX}{type(error).__name__}"
            logger.error(
                "github_jit.catalog.sync_failed organization=%s reason=%s -- last good snapshot retained",
                organization_id,
                reason,
            )
            try:
                _record_failure(_layouts(organization_id), reason)
            except Exception as status_error:  # noqa: BLE001 -- the status write is best effort once already failing
                logger.error(
                    "github_jit.sync.status_write_failed organization=%s exception_class=%s",
                    organization_id,
                    type(status_error).__name__,
                )
            results[organization_id] = {"outcome": "refused", "reason": reason}

    if published_orgs:
        _project_github_accounts(
            store=store,
            policy_store=policy_store,
            organization_ids=[org.organization_id for org in configured_organizations.organizations],
        )

    _sync_team_list(
        holder=team_holder,
        configured_organizations=configured_organizations,
        store=store,
        config=config,
        now=now,
        context=context,
    )

    # Outcomes only. No token, no broker envelope, no row data. The top level
    # mirrors the primary organization, so a single-org reader sees what it
    # always saw.
    primary_result = results[primary_id]
    top = dict(primary_result) if "outcome" in primary_result else {"outcome": "completed", **primary_result}
    return {**top, "organizations": results}


def _now():
    from datetime import UTC, datetime

    return datetime.now(UTC)
