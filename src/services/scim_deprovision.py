"""Async de-provisioning triggered by an inbound SCIM mutation.

**The SCIM handler has already responded by the time anything here runs on the
worker side.** The IdP's timeout budget is undocumented and vendor-specific, so
the SCIM routes never make it wait on a revocation sweep: they audit, call
:func:`enqueue_scim_deprovision` inside a ``try/except`` that swallows every
failure, and return. That ordering is the whole reason this module is split in
two -- a synchronous enqueue on the API Lambda, and a worker that runs later on
the revoke Lambda.

**Why the revoke Lambda is the target.** ``src/api/handler.py`` is a bare
``Mangum(app, lifespan="off")`` that expects an HTTP event, so dispatching an
action there would mean bolting a branch in front of Mangum. ``src/app_revoke.py``
already branches on event actions, and already owns the provider revoke path,
``emit_access_ended`` and the Slack client. The cost is a cross-function invoke
(``REVOKE_LAMBDA_NAME``) rather than a self-invoke, so Terraform must grant the
API role ``lambda:InvokeFunction`` on the revoke function and give the revoke
function the SCIM/policy tables.

**The cursor loop is mandatory, not an optimization.**
:func:`src.core.grants.list_active_grants` says so itself:

    ``requester_scope``/``requester_filter`` (case-insensitive), ``provider``,
    and ``account_id`` are **post-filters**: they are not index keys, so they
    are applied after the query returns. ``limit`` therefore bounds how much
    is *read* per status, not how many results come back -- callers must not
    treat a short page as proof the listing is exhausted; only a ``None``
    cursor means that.

A single call, or an ``if not grants: break`` shortcut, silently leaves grants
live. On an offboarding path that is a departed employee keeping cloud access --
exactly the failure this module exists to prevent. So the walk stops on
``cursor is None`` and on nothing else, with :data:`MAX_DEPROVISION_PAGES` as a
pure runaway guard that REPORTS (``truncated``) rather than pretending success.

**Two impact algorithms, because two different things happened.**

* ``deactivated`` / ``deleted`` -- the person is gone. Revoke **every** active
  grant, without consulting policy at all. This is deliberately not routed
  through eligibility: a deactivated SCIM row would make the evaluation
  path's identity resolver (``core.policies._user_group_ids_strict``) return
  ``None`` and deny everything anyway, so the outcome would usually
  coincide -- but offboarding must not depend on that coincidence. It must
  not ask.
* ``address_changed`` -- the person stays. Only the sessions under the old
  address end, so that they sign in again under the new one.

Every run covers the person's current address and the earlier ones kept on their
directory row. Under an earlier address it covers only what was created while
this person held it (``core.scim_store.AddressHistory``). The current one is bounded the same way when another user held it before. What cannot be placed,
and the steps which cannot use a period (GitHub) for an address another row
holds or held, are left alone and reported to operators in one alert. A change
of address ends every session under the old one regardless.

* ``group_membership_removed`` -- the person lost one group. Re-evaluate each
  grant with :func:`src.core.policies.is_eligible` and revoke only the
  **newly-ineligible** ones. A grant they are still eligible for stays.
  Whether a grant survives losing one group depends on whether any OTHER
  rule (or the ruleset's ``default_action``) still permits it -- there is no
  un-policied floor any more: under a ``deny`` default (production's
  setting), a grant nothing else permits after the removal IS revoked, not
  preserved.

  When a whole *group* is deleted, that group's row is gone by the time this
  runs, so a rule naming it in ``principal.groups`` has a dangling reference.
  ``core.policies`` is fail-closed there -- a stale group id is treated as empty
  and can never confer eligibility -- so the sweep correctly revokes.

**De-provisioning also revokes OAuth tokens (2026-08-13 MCP OAuth spec,
section 4).** Eligibility already dies via policy when a SCIM user is
deactivated -- ``core.policies`` fail-closes on an inactive row -- but that
only stops NEW requests. A departed employee still holds a live 12h access
token and a 30d refresh token, so every read tool keeps answering them until
both expire. Revoking their token rows closes authentication as well as
authorization.

Only for ``deactivated``/``deleted``, never for ``group_membership_removed``:
losing one group changes what you may REQUEST, not who you are, and the grant
sweep already re-evaluates each grant individually. Logging the person out of
the platform entirely for a group change would be a different, wrong action.

It runs BEFORE the grant walk, deliberately: kill authentication first, so a
walk that fails or truncates still leaves the departed user locked out. The
closure (session families and unfinished sign-ins) is recorded before the token
rows are listed, and the refresh and code grants check it. It
is also failure-isolated exactly like every revoke below -- a broken token
store must not abort the grant sweep.

**Idempotent and failure-isolated.** An already-revoked or vanished grant is a
``skipped``, not an error. A revoke that genuinely fails is counted, logged and
alerted, and the sweep **continues to the next grant**: one dead provider must
not leave the rest of a departed user's access live. Nothing here can fail the
SCIM response, which went out long ago.

**This module emits no audit rows of its own.** ``core.grants.revoke`` owns
``grant.revoked`` emission (the phase-4 duplicate-audit-row ruling) and takes
``actor_type`` as an argument, so the worker's provenance is recorded by
threading ``actor_type="system"`` into it rather than by emitting a second row.
``"system"``, not ``"scim"``: SCIM-*inbound* mutations are the IdP's doing and
audit as ``"scim"``; these revokes are our own machinery acting downstream of
that event, matching the shipped precedent that scheduled expiry is ``"system"``.

**Agent-session grants get their own sweep half (Task 18).**
:func:`list_active_grants` -- the human-grant walk above -- deliberately SKIPS
every ``grant_kind == "agent_session"`` row (see that function's own comment:
an agent_session row showing up in the human "what's currently granted"
surfaces would be misleading and would route into the wrong revoke branch).
Vending is real now (Task 17/18), so a departed employee's approved
agent-session grants are live, vendable cloud access exactly like any human
grant, and de-provisioning must close them too. :func:`_sweep_agent_rows`,
called AFTER the human-grant walk in :func:`process_scim_deprovision`, mirrors
that walk's own cursor-loop discipline (``AGENT_MAX_SWEEP_PAGES`` reports
``agent_grants_truncated`` rather than pretending completion) but queries only
the ``approved`` status GSI partition directly (mirroring
``src.core.agent_grants._find_dedupe_candidate``'s identical walk shape) --
querying ``approved`` alone (not also ``granted``/``finalizing``/
``grant_pending``, the other three members of ``core.grants.
ACTIVE_GRANT_STATUSES``) is sufficient and not an omission: those three
statuses belong exclusively to the HUMAN-grant reconciliation lifecycle
(``src.services.grant_reconciliation`` -- entered only via
``core.requests.claim_grant_reconciliation`` and friends), and
``src.core.agent_grants`` -- the ONLY module that ever writes an
``agent_session`` row's ``status`` -- has no code path that ever transitions
one into any of those three (its full status vocabulary is
``pending_owner_confirmation``, ``pending_admin_approval``, ``approved``,
``denied``, ``owner_confirmation_timeout``, and ``revoked``; see
``AGENT_REQUEST_COUNTABLE_STATUSES`` in ``src.services.dynamo``, which
enumerates every status an agent_session row can occupy and is itself
verified against real usage). An ``agent_session`` row in ``granted``/
``finalizing``/``grant_pending`` is therefore not a case this sweep merely
declines to handle -- it is a state that structurally cannot exist, so there
is nothing there to miss.

**Tombstone-retry-gap ruling: tombstone unconditionally, even on
``InvalidState``.** ``revoke()`` raising ``InvalidState`` for an agent_session
row means it already left ``approved`` before ``revoke()``'s own conditional
transition landed -- ordinarily treated as an idempotent no-op skip. But
``tombstone_grant`` is PutItem, replace-tolerant by design (see
``src.services.tombstones``'s own module docstring): calling it again for an
already-tombstoned row costs nothing, while a row that was revoked through
some OTHER path that never itself called ``tombstone_grant`` (a gap this
sweep cannot rule out just by observing ``InvalidState``) would stay
permanently un-tombstoned if this sweep only tombstoned on the ``revoked``
branch. So this sweep calls ``tombstones.tombstone_grant`` for every row it
attempts to sweep, unconditionally, regardless of whether ``revoke()`` itself
succeeded or raised ``InvalidState``.

**The bound on what this heals.** This unconditional tombstone only fires for
a row this sweep actually VISITS -- i.e. one that was still sitting in
``approved`` (this sweep's own query, above) at the moment
:func:`_sweep_agent_rows` read it. A row that was ALREADY fully revoked
before this sweep's query ran is not ``approved`` any more and is therefore
never returned by that query, never visited, and never tombstoned by this
mechanism at all -- this healing only catches a NARROW race (a row that was
``approved`` when queried but transitioned away, by something else, before
this sweep's own ``revoke()`` call landed on it a moment later), not every
possible revoked-but-untombstoned row in the table. A genuinely
revoked-but-untombstoned row that predates this sweep entirely is NOT
protected by this mechanism. What actually protects it is
``src.core.vending.vend``'s own ``not_approved`` guard (guard 4 in that
module's docstring): a row that is not ``approved`` can never be vended
regardless of whether it also carries a tombstone, so the tombstone table is
defense in depth for an ``approved``-shaped row specifically, not the only
thing standing between a revoked grant and a live STS call.

**Token-family tombstoning (Task 18, spec 3.9).** For the SAME
``deactivated``/``deleted`` reasons that already revoke OAuth token ROWS
above, this sweep additionally tombstones every distinct ``session_id`` the
departing user's token records carry (see :func:`_token_families_for_email`)
-- closing the family so a STOLEN refresh/access token pair that somehow
survives row-level revocation (a bug, a race, a token minted between the
revoke-tokens call and this walk) can never vend a fresh agent-session
credential through
:func:`src.api.mcp_agent_tools.get_agent_session_credentials`'s own
pre-invoke tombstone check. This reuses the SAME listing path
``revoke_oauth_tokens_for_email`` already depends on
(``src.core.oauth_store.list_oauth_token_records``, a full scan) -- verified
as the only per-user token listing this codebase has; there is no GSI on
``email`` or ``session_id`` for the OauthTokens table, so this stays a scan,
same cost class as the row revocation immediately above it, not a new query
pattern.
"""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from functools import partial

import boto3

# Imported at module level under exactly the names the tests patch. Every one
# of these is a plain function reference, so `patch.object(scim_deprovision,
# "revoke")` swaps what the worker actually calls.
from src.config import get_table_name
from src.core.errors import InvalidState, NotFound
from src.core.grants import list_active_grants, revoke
from src.core.oauth_store import list_oauth_token_records, revoke_oauth_tokens_for_email
from src.core.policies import evaluate_request, is_eligible
from src.core.scim_store import current_ownership, earlier_ownership, held_since
from src.core.scim_store import get_user_record as get_scim_user_by_scim_id
from src.services import dynamo as dynamo_service
from src.services import lane_deprovision, lane_request_store
from src.services import tombstones as tombstones_service
from src.services.deprovision_identity import (  # noqa: F401 -- re-export; tests and callers read them from here
    DEPROVISION_ACTOR,
    DEPROVISION_ACTOR_TYPE,
    DEPROVISION_SOURCE,
)
from src.services.grant_reconciliation import notify_reconciliation_operators

logger = logging.getLogger(__name__)

#: The event action the revoke Lambda branches on.
SCIM_DEPROVISION_ACTION = "scim_deprovision"

#: TASK 18. The action the github-revoke WORKER dispatches on for a departure
#: cleanup, as opposed to an expiry one-shot. The worker cancels the lease
#: (making it due immediately) and then runs the ordinary revoke path, so a
#: departure and an expiry converge on ONE cleanup implementation rather than
#: two that can drift.
GITHUB_DEPROVISION_ACTION = "deprovision_github_grant"

#: The same for a temporary team membership, sent to the team revoke worker
#: (src/github_jit/team_revoke.py). A literal, so that this module does not
#: import the worker.
GITHUB_TEAM_DEPROVISION_ACTION = "deprovision_team_grant"

#: The person stays, under a new address: only the sessions under the old one end.
ADDRESS_CHANGED_REASON = "address_changed"

#: The closed set of reasons a de-provision sweep may be enqueued for. Kept
#: here rather than in the router so the router cannot invent a fourth reason
#: the worker would silently drop on the floor.
DEPROVISION_REASONS = frozenset({"group_membership_removed", "deactivated", "deleted", ADDRESS_CHANGED_REASON})

#: Reasons that mean "this person is gone" -- revoke everything.
OFFBOARDING_REASONS = frozenset({"deactivated", "deleted"})

#: The order a request moves through the active states. Read in this order, a row that advances while the
#: sweep runs is still ahead of it.
SWEEP_STATUS_ORDER = ("grant_pending", "granted", "finalizing", "approved")

#: Runaway guard on the cursor walk. NOT a page budget the sweep is expected to
#: hit: at 100 rows read per status per page this is far beyond any real user's
#: grant count, so reaching it means the cursor never went ``None`` (an upstream
#: bug). Stopping and reporting ``truncated`` beats spinning to a Lambda timeout
#: and beats silently claiming the sweep completed.
MAX_DEPROVISION_PAGES = 50

#: Task 18: same runaway-guard shape as MAX_DEPROVISION_PAGES above, for the
#: agent-session sweep's own approved-status-GSI walk. A separate constant
#: (not a shared one) because the two walks paginate different GSI partitions
#: at different page sizes -- see _sweep_agent_rows.
AGENT_MAX_SWEEP_PAGES = 50
AGENT_SWEEP_PAGE_SIZE = 100

#: Log token for an offboarding step that did not happen; an alarm matches it.
DEPROVISION_LOST_EVENT = "cloud_access.scim.deprovision_lost"

#: Marks a record as emitted by a dedicated alarm-token helper so
#: ``src.security.log_token_guard`` leaves its namespace intact. Spelled here (not
#: imported) because ``src/api`` may import this module but not ``src.security``;
#: tests/security/test_log_token_guard.py pins it equal to the guard's own marker.
ALARM_TOKEN_EXTRA = {"scim_alarm_token": True}


def enqueue_scim_deprovision(
    user_scim_id: str,
    *,
    reason: str,
    email: str | None = None,
    previous_emails: list[dict] | None = None,
    unclear_keys: list[str] | None = None,
    held_since: str | None = None,
) -> None:
    """Queue an async de-provisioning sweep for one SCIM user.

    Validates BEFORE constructing a boto3 client, so a caller bug (blank id,
    unknown reason) is a cheap synchronous ``ValueError`` a test can see rather
    than a malformed payload the worker has to reject later.

    Raises ``RuntimeError`` if ``REVOKE_LAMBDA_NAME`` is unset or the invoke is
    not accepted. Every call site wraps this in ``try/except`` -- the SCIM
    response must never depend on it -- so raising here is a signal for logs and
    alarms, not something that reaches the IdP.

    Logs only a static queue outcome. The audit trail records who was
    de-provisioned.
    """
    if not isinstance(user_scim_id, str) or not user_scim_id.strip():
        raise ValueError("user_scim_id must be a non-empty string")
    if reason not in DEPROVISION_REASONS:
        raise ValueError(f"unknown deprovision reason: {reason!r}")

    function_name = os.environ.get("REVOKE_LAMBDA_NAME")
    if not isinstance(function_name, str) or not function_name:
        raise RuntimeError("Revoke Lambda function name is unavailable")

    body: dict = {
        "action": SCIM_DEPROVISION_ACTION,
        "user_scim_id": user_scim_id,
        "reason": reason,
    }
    # Omitted rather than sent as null when unknown, so the worker's "did the
    # payload carry an email?" test is a plain membership check.
    if isinstance(email, str) and email.strip():
        body["email"] = email
    # Carried in the payload because a deleted user's row is gone by the time the worker runs.
    if previous_emails:
        body["previous_emails"] = list(previous_emails)
    if unclear_keys:
        body["unclear_keys"] = list(unclear_keys)
    if held_since:
        body["held_since"] = held_since

    response = boto3.client("lambda").invoke(
        FunctionName=function_name,
        Qualifier=os.environ.get("SELF_INVOKE_QUALIFIER", "live"),
        InvocationType="Event",
        Payload=json.dumps(body).encode("utf-8"),
    )
    if response.get("StatusCode") != 202:
        raise RuntimeError("Async SCIM de-provisioning was not accepted")
    logger.info("scim deprovision queued")


def _github_jit_leases_for(email: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Every live GitHub JIT lease held by ``email`` across every configured
    organization, as ``((entitlement_key, grant_id) pairs, failed_org_ids)``.

    THE ENUMERATION PROBLEM, AND WHY THIS SHAPE. Entitlements are keyed
    ``ENT#<org>/<repo>/<user>`` and the table's only GSI is ``due-index``.
    There is NO index from a user to their entitlements, so "every lease this
    person holds" cannot be queried directly. A Scan is not an option: it
    reads every other user's rows to find one user's.

    What IS available is the pair of published snapshots. The identity
    snapshot maps a corporate ``name_id`` (the SCIM email) to the immutable
    ``github_user_id``; the catalog snapshot enumerates the organization's
    repositories. The entitlement key is built from exactly those three
    immutable ids, so the candidate keys are DERIVABLE -- a bounded fan-out of
    consistent point reads, one per repository.

    PER ORGANIZATION, NEVER MERGED. A person has a different ``github_user_id``
    in each organization (and may be unlinked in one), so each organization is
    read against ITS OWN identity and catalog snapshots and its keys are built
    from them alone. An organization with no usable snapshot is reported in
    ``failed`` (and logged) while the others still proceed: one unpublished or
    damaged organization must not leave a departed user's leases live in the
    rest.

    THE BOUND IS THE CATALOG, and that is a real limitation worth naming: a
    lease on a repository missing from the last published snapshot is not
    found here. It is still not lost -- every grant carries a due-index entry
    and its own expiry schedule, so it expires on time regardless. This path
    makes departure cleanup PROMPT, it is not the thing that makes it
    guaranteed.

    READ-ONLY. Nothing here can grant, extend or uncancel.
    """
    from src.github_jit.catalog import CatalogStore, read_catalog_snapshot
    from src.github_jit.entitlement_store import EntitlementStore
    from src.github_jit.identity import read_identity_snapshot
    from src.github_jit.org_config import parse_organizations

    # A malformed list raises (OrgConfigError is a ValueError): offboarding
    # must not guess which organizations to sweep. The caller isolates it and
    # the lost-token alarm fires.
    organizations = parse_organizations(os.environ["GITHUB_ORGANIZATIONS"])

    region = os.environ.get("AWS_REGION")
    catalog_store = CatalogStore(table_name=get_table_name("github_catalog"), region_name=region)
    entitlements = EntitlementStore(table_name=get_table_name("github_entitlements"), region_name=region)

    leases: list[tuple[str, str]] = []
    failed: list[str] = []
    for organization in organizations.organizations:
        try:
            identities = read_identity_snapshot(catalog_store, organization_id=organization.organization_id)
            catalog = read_catalog_snapshot(catalog_store, organization_id=organization.organization_id)
        except LookupError:
            # Nothing usable published for THIS organization. NOT an empty
            # answer -- "no snapshot" and "no leases" are different facts, and
            # the caller must not read this as "the user held nothing".
            logger.error("github_jit.scim.snapshot_unavailable organization=%s", organization.organization_id)
            failed.append(organization.organization_id)
            continue

        # EXACT match on the corporate identity, never a substring: the same
        # security invariant list_active_grants documents ("alice@corp.com" is
        # a substring of "malice@corp.com").
        user_ids = {
            identity.github_user_id
            for identity in identities.identities
            if identity.github_user_id and identity.name_id and identity.name_id.lower() == email.lower()
        }
        for user_id in sorted(user_ids):
            for repository in catalog.repositories:
                key = f"{catalog.organization_id}/{repository.repository_id}/{user_id}"
                for grant in entitlements.read_active_grants_for_action(key):
                    # Already revoked leases are done; the worker would refuse
                    # them as replays anyway, so they are not enqueued.
                    if not grant.revoked:
                        leases.append((key, grant.grant_id))
    return leases, failed


def enqueue_github_jit_cleanup(*, email: str) -> int:
    """Queue DENIAL-ONLY cleanup for every live GitHub JIT lease ``email``
    holds. Returns how many messages were sent.

    WHY A QUEUE RATHER THAN A DIRECT WRITE. This function runs in the revoke
    Lambda, whose role holds NO github_jit table access -- and giving a
    SCIM-reachable principal entitlement writes would be the opposite of the
    brief's "enqueue managed entitlements THROUGH THE PROTECTED AUTHORITY".
    The github-revoke WORKER already holds that write and already owns the
    restore-vs-delete decision, so the work goes there and this side only
    names what needs doing.

    DENIAL-ONLY, AND STRUCTURALLY SO. The message asks for cancellation and
    cleanup, and the worker's handling of it can reach exactly two operations:
    ``cancel_grant`` (truncate a lease) and the ordinary revoke path. Nothing
    reachable from a public SCIM event can grant, extend, or UNCANCEL access
    -- the worker holds no signing key and no authority-table write, and
    ``record_cancellation`` is append-only by construction.

    THE MESSAGE CARRIES IDENTITY ONLY -- no role, no login, no permission --
    exactly like the expiry one-shot's payload. The worker re-reads everything
    that decides WHAT happens from durable state.

    Sweeps every configured organization. If any organization has no usable
    snapshot, the others are still enqueued and THEN a ``RuntimeError`` names
    the failed organization ids (see ``_github_jit_leases_for``).

    Raises ``RuntimeError`` when the queue is unconfigured rather than
    returning 0. A silent skip here is the failure mode ``REVOKE_LAMBDA_NAME``
    has already caused twice in this codebase: nothing reports the missing
    variable and offboarding simply never runs. The caller isolates this.
    """
    queue_url = os.environ.get("GITHUB_REVOKE_QUEUE_URL")
    if not isinstance(queue_url, str) or not queue_url:
        raise RuntimeError("GitHub JIT revoke queue URL is unavailable")

    leases, failed = _github_jit_leases_for(email)
    sqs = boto3.client("sqs") if leases else None
    sent = 0
    for entitlement_key, grant_id in leases:
        sqs.send_message(
            QueueUrl=queue_url,
            MessageBody=json.dumps(
                {
                    "action": GITHUB_DEPROVISION_ACTION,
                    "entitlement_key": entitlement_key,
                    "grant_id": grant_id,
                }
            ),
        )
        sent += 1
    if sent:
        logger.info("Queued GitHub JIT cleanup for a de-provisioned user (leases=%d)", sent)
    if failed:
        # AFTER every lease that could be found was enqueued: the caller's
        # DEPROVISION_LOST_EVENT alarm fires for the organizations that could
        # not be swept, without having held back the ones that could.
        raise RuntimeError(f"no published GitHub JIT snapshot for organization(s) {', '.join(failed)}")
    return sent


def enqueue_github_team_cleanup(*, email: str) -> int:
    """Queue the end of every temporary GitHub team membership ``email`` holds.
    Returns how many messages were sent. Permanent memberships stay (owner
    decision, 2026-12-23).

    As for repositories, this only asks: the team revoke worker decides from the
    stored row. A grant still being added is queued too. The worker reports that
    message as failed and the queue delivers it again.

    Reads no flag: switching team requests off must not keep a leaver's access.

    This runs before the cloud revokes, so its DynamoDB and SQS calls give up
    quickly. A send that fails does not stop the others.

    Raises ``RuntimeError`` when the queue is unconfigured, ``LookupError`` when
    no identity snapshot is published, and ``RuntimeError`` AFTER queueing when a
    send failed or a grant row had to be skipped, so that this is never reported
    as complete.
    """
    from botocore.config import Config

    from src.github_jit.catalog import CatalogStore
    from src.github_jit.identity import read_identity_snapshot
    from src.github_jit.team_entitlement_store import TeamEntitlementStore
    from src.github_jit.team_policy import TEAM_ORGANIZATION_ID

    queue_url = os.environ.get("GITHUB_TEAM_REVOKE_QUEUE_URL")
    if not queue_url:
        raise RuntimeError("GitHub team revoke queue URL is unavailable")

    region = os.environ.get("AWS_REGION")
    # The limits of the team revoke worker: a call with no answer is given up
    # after about 17 s. The mode is set because the image sets legacy retries.
    short = Config(connect_timeout=3, read_timeout=5, retries={"mode": "standard", "total_max_attempts": 2})
    catalog_store = CatalogStore(
        table_name=get_table_name("github_catalog"),
        dynamodb_resource=boto3.resource("dynamodb", region_name=region, config=short),
    )
    identities = read_identity_snapshot(catalog_store, organization_id=TEAM_ORGANIZATION_ID)
    # EXACT match, as for repository leases: one address can be a substring of another.
    user_ids = {
        identity.github_user_id
        for identity in identities.identities
        if identity.github_user_id and identity.name_id and identity.name_id.lower() == email.lower()
    }

    store = TeamEntitlementStore(
        table_name=get_table_name("github_team_entitlements"),
        dynamodb_client=boto3.client("dynamodb", region_name=region, config=short),
    )
    grants, skipped = [], 0
    for user_id in sorted(user_ids):
        found, unread = store.read_open_temporary(user_id)
        grants += found
        skipped += unread

    sqs = boto3.client("sqs", region_name=region, config=short) if grants else None
    unsent = 0
    for grant in grants:
        try:
            sqs.send_message(
                QueueUrl=queue_url,
                MessageBody=json.dumps(
                    {
                        "action": GITHUB_TEAM_DEPROVISION_ACTION,
                        "entitlement_key": grant.entitlement_key,
                        "grant_id": grant.grant_id,
                    }
                ),
            )
        except Exception as error:  # noqa: BLE001 -- the other grants must still be queued
            # Class only: the text can quote what was sent or returned.
            logger.error(
                "GitHub team cleanup message not sent (grant_id=%s, exception_class=%s)",
                grant.grant_id,
                type(error).__name__,
            )
            unsent += 1
    if len(grants) > unsent:
        logger.info("Queued GitHub team cleanup for a de-provisioned user (grants=%d)", len(grants) - unsent)
    if unsent or skipped:
        raise RuntimeError(
            f"{unsent} GitHub team cleanup message(s) not sent, {skipped} grant row(s) could not be read"
        )
    return len(grants)


def _resolve_email(user_scim_id: str, payload_email) -> str | None:
    """The payload's email, else the SCIM row's, else ``None``.

    The payload carries it whenever the router could read it, which saves a
    GetItem. The fallback exists for the delete path, where the router may have
    enqueued before it had the row -- and it can legitimately come back empty
    there, because a deleted user's row is gone.
    """
    if isinstance(payload_email, str) and payload_email.strip():
        return payload_email.strip()
    try:
        user = get_scim_user_by_scim_id(user_scim_id)
    except Exception as error:
        logger.error(
            "Could not read the SCIM user for de-provisioning (user_scim_id=%s, exception_class=%s)",
            user_scim_id,
            type(error).__name__,
        )
        return None
    if not isinstance(user, dict):
        return None
    resolved = user.get("email")
    if isinstance(resolved, str) and resolved.strip():
        return resolved.strip()
    return None


def _held_since(user_scim_id: str, email: str) -> str | None:
    """From the user's row, if it still exists and still has ``email``."""
    row = get_scim_user_by_scim_id(user_scim_id)
    if not row or (row.get("email") or "").strip().lower() != email.strip().lower():
        return None
    return held_since(row)


def _alert_operators(client) -> None:
    """Best-effort operator alert. Never propagates: a Slack outage must not
    turn one failed revoke into an aborted sweep."""
    try:
        notify_reconciliation_operators(client, reason="scim_deprovision_failed")
    except Exception as error:
        logger.error(
            "Could not alert operators about a failed de-provision revoke (exception_class=%s)",
            type(error).__name__,
        )


def process_scim_deprovision(
    event: dict,
    *,
    client,
    followup_target_arn: str | None = None,
    in_revoke_worker: bool = False,
    deadline_ms: int | None = None,
) -> dict:
    """Sweep one user's active grants after an IdP de-provisioning event.

    Returns ``{"revoked", "skipped", "failed", "truncated", "unresolved",
    "oauth_tokens_revoked", "oauth_revocation_failed", "token_families_
    tombstoned", "agent_grants_revoked", "agent_grants_skipped",
    "agent_grants_failed", "agent_grants_truncated"}``. Every key is always
    present so a caller can read any of them unconditionally.

    Raises ``ValueError`` only for a payload that can never be processed (no
    ``user_scim_id``, unknown ``reason``) -- the revoke Lambda swallows that one
    rather than letting Lambda retry a poison payload forever. Everything else
    is reported in the counters.

    ``in_revoke_worker`` is True only when the revoke Lambda's handler calls this: a lane (Oracle) revoke then
    goes straight to the lane, because that Lambda has no REVOKE_LAMBDA_NAME to invoke itself with.
    """
    if not isinstance(event, dict):
        raise ValueError("invalid de-provision event")
    user_scim_id = event.get("user_scim_id")
    if not isinstance(user_scim_id, str) or not user_scim_id.strip():
        raise ValueError("invalid de-provision event: user_scim_id is required")
    reason = event.get("reason")
    if reason not in DEPROVISION_REASONS:
        raise ValueError(f"unknown deprovision reason: {reason!r}")

    result = {
        "revoked": 0,
        "skipped": 0,
        "failed": 0,
        "truncated": False,
        "unresolved": False,
        "oauth_tokens_revoked": 0,
        "oauth_revocation_failed": False,
        # Task 18: agent-session grants + token-family tombstoning. Always
        # present, same "read unconditionally" contract as every key above.
        "token_families_tombstoned": 0,
        "agent_grants_revoked": 0,
        "agent_grants_skipped": 0,
        "agent_grants_failed": 0,
        "agent_grants_truncated": False,
        # GitHub JIT (github-jit-access Task 18). Always present, same "read
        # unconditionally" contract as every key above.
        "github_leases_enqueued": 0,
        "github_cleanup_failed": False,
        "github_team_cleanup_failed": False,
    }

    email = _resolve_email(user_scim_id.strip(), event.get("email"))
    if email is None:
        # Not an exception: a deleted user's row may already be gone, and
        # raising would make Lambda retry a payload that can never resolve.
        logger.error(
            "%s stage=unresolved_email reason=%s; Could not resolve an email for de-provisioning; "
            "no grants swept (user_scim_id=%s)",
            DEPROVISION_LOST_EVENT,
            reason,
            user_scim_id,
            extra=ALARM_TOKEN_EXTRA,
        )
        result["unresolved"] = True
        return result

    if reason == ADDRESS_CHANGED_REASON:
        # Every session under the old address ends, also when another row holds it by now.
        for entry in event.get("previous_emails") or ():
            old = entry.get("address") if isinstance(entry, dict) else None
            if isinstance(old, str) and old.strip().lower() != email.lower():
                _end_sessions(old.strip().lower(), user_scim_id=user_scim_id, reason=reason, result=result)
        return result

    # ``email`` is the current address. The person's earlier addresses are swept too, for the periods
    # in which they were theirs. The current one is bounded in the same way if somebody else had it before.
    address_error: Exception | None = None
    current = None
    try:
        current = current_ownership(
            user_scim_id.strip(),
            email,
            event.get("previous_emails"),
            lambda: event.get("held_since") or _held_since(user_scim_id.strip(), email),
        )
        earlier = earlier_ownership(user_scim_id.strip(), email, event.get("previous_emails"))
    except Exception as error:
        # Sweep the current address now and retry the whole event for the rest.
        address_error = error
        earlier = []
        logger.error(
            "Could not check earlier addresses; retrying (user_scim_id=%s, exception_class=%s)",
            user_scim_id,
            type(error).__name__,
        )
    # (address, history); no history means everything under the address is this person's.
    scopes = [(email, current), *((history.address, history) for history in earlier)]
    left: list[str] = [f"API key {key_id}" for key_id in event.get("unclear_keys") or ()]

    revoke_everything = reason in OFFBOARDING_REASONS
    revoke_reason = f"access de-provisioned in the identity provider ({reason})"

    # The delayed pass looks only at ``processing`` rows whose approval began before the offboarding.
    before = event.get("processing_pass_before") if revoke_everything else None

    def _sweep_processing_row(row, history=None) -> None:
        # The marker compares when the approval started, which can be well before the row was claimed.
        if before and not (row.approval_started_at or row.processing_started_at or row.created_at or "") < before:
            return
        if not _is_theirs(history, row.request_id, row.created_at, left):
            return
        try:
            revocable = lane_deprovision.make_revocable(row)
        except Exception as error:
            logger.error(
                "Could not take over a processing request (request_id=%s, exception_class=%s)",
                row.request_id,
                type(error).__name__,
            )
            result["failed"] += 1
            _alert_operators(client)
            return
        if not revocable:
            if before:
                left.append(f"request {row.request_id} (still being approved)")
            return
        _sweep_one_grant(
            row,
            client=client,
            revoke_everything=True,
            email=email,
            revoke_reason=revoke_reason,
            result=result,
            followup_target_arn=followup_target_arn,
            in_revoke_worker=in_revoke_worker,
            deadline_ms=deadline_ms,
        )

    def _sweep_processing() -> None:
        for address, history in scopes:
            if lane_deprovision.sweep_processing_rows(
                address, sweep_one=partial(_sweep_processing_row, history=history), max_pages=MAX_DEPROVISION_PAGES
            ):
                result["truncated"] = True
                _alert_operators(client)

    if before:
        _sweep_processing()
        if left:
            lane_deprovision.report_left_for_review(client, user_scim_id, left)
        if address_error is not None:
            raise address_error
        return result

    deprovisioned_at = None
    marker_error: Exception | None = None

    if revoke_everything:
        # The Oracle Cloud marker goes BEFORE any revoke or walk: from here a request stamped or confirmed later
        # cannot reach ``granted``. It is the same formatter ``created_at`` uses, because the two are compared as
        # strings. A failed write must not stop the other clouds' revokes (the revoke Lambda has no DLQ, so a
        # persistently failing marker table would otherwise drop every offboarding): alert once, run the FULL sweep
        # (revoking without a marker is never unsafe), then re-raise at the end so the invoke retries.
        deprovisioned_at = datetime.now(timezone.utc).isoformat()
        for address, history in scopes:
            # For an address others held, the marker is dated to the end of this person's period.
            marker = {"deprovisioned_at": deprovisioned_at}
            if history is not None and history.shared and not history.current:
                marker = {"deprovisioned_at": history.ended_at, "only_forward": True}
            try:
                lane_request_store.put_deprovision_marker(address, **marker)
            except Exception as error:
                logger.error(
                    "De-provision marker write failed; sweeping anyway and retrying "
                    "(user_scim_id=%s, exception_class=%s)",
                    user_scim_id,
                    type(error).__name__,
                )
                if marker_error is None:
                    _alert_operators(client)
                marker_error = error

        # Authentication dies first -- see the module docstring on ordering.
        for address, history in scopes:
            # Nobody else can sign in under the current address: every session under it ends.
            period = None if history is current else history
            _end_sessions(
                address, user_scim_id=user_scim_id, reason=reason, result=result, history=period, left=left
            )

        for address, history in scopes:
            if history is not None and history.shared and not history.current:
                # GitHub cleanup goes by the person linked to the address today: it cannot use a period.
                others = ", ".join(history.other_ids)
                left.append(f"GitHub access under an earlier address also held by directory user(s) {others}")
                continue
            # GITHUB JIT LEASES (github-jit-access Task 18). Offboarding ONLY --
            # ``group_membership_removed`` is an eligibility change, and GitHub JIT
            # eligibility is decided by its own ordered ruleset at request time;
            # re-deriving it here would be a second, weaker copy of that decision.
            #
            # DENIAL-ONLY and failure-isolated, like every other subsystem in this
            # sweep. Nothing reachable from here can grant, extend or uncancel: the
            # enqueued message asks the github-revoke worker to cancel a lease and
            # clean it up, and that worker holds no signing key and no
            # authority-table write.
            #
            # A LOST ENQUEUE DELAYS CLEANUP, IT CANNOT LOSE IT: every managed grant
            # already carries its own expiry schedule and due-index entry, so it
            # still ends on time. This path exists to make departure cleanup
            # PROMPT, not to be the thing that guarantees it.
            try:
                result["github_leases_enqueued"] += enqueue_github_jit_cleanup(email=address)
            except Exception as error:
                logger.error(
                    "%s stage=github_cleanup reason=%s; GitHub JIT lease cleanup failed during de-provisioning "
                    "(user_scim_id=%s, exception_class=%s)",
                    DEPROVISION_LOST_EVENT,
                    reason,
                    user_scim_id,
                    type(error).__name__,
                    extra=ALARM_TOKEN_EXTRA,
                )
                result["github_cleanup_failed"] = True

            # Temporary GitHub team memberships, isolated from the leases above.
            try:
                enqueue_github_team_cleanup(email=address)
            except Exception as error:
                logger.error(
                    "%s stage=github_team_cleanup reason=%s; GitHub team cleanup failed during de-provisioning "
                    "(user_scim_id=%s, exception_class=%s)",
                    DEPROVISION_LOST_EVENT,
                    reason,
                    user_scim_id,
                    type(error).__name__,
                    extra=ALARM_TOKEN_EXTRA,
                )
                result["github_team_cleanup_failed"] = True

    if revoke_everything:
        # The reads live in lane_deprovision, not here: this module is part of the boundary's env-pin walk (it only
        # enqueues there), and a dynamo reader called from it would pin public tables on the boundary.
        _sweep_processing()

    for address, history in scopes:
        _sweep_grants(
            address,
            history=history,
            left=left,
            user_scim_id=user_scim_id,
            client=client,
            revoke_everything=revoke_everything,
            email=email,
            revoke_reason=revoke_reason,
            result=result,
            followup_target_arn=followup_target_arn,
            in_revoke_worker=in_revoke_worker,
            deadline_ms=deadline_ms,
        )

    if revoke_everything:
        for address, history in scopes:
            ownership = None
            if history is not None:
                ownership = {"user_scim_id": user_scim_id, "previous_emails": event.get("previous_emails")}
                if history.current:
                    ownership["held_since"] = history.held_since
            lane_deprovision.schedule_second_pass_if_configured(
                address, deprovisioned_at, client=client, target_arn=followup_target_arn, ownership=ownership
            )

    if revoke_everything:
        # An approval whose provider answer is lost stays ``processing``: look again once its lease has lapsed.
        payload = {
            key: event[key] for key in ("action", "user_scim_id", "reason", "previous_emails") if event.get(key)
        }
        payload.update(action=SCIM_DEPROVISION_ACTION, email=email, processing_pass_before=deprovisioned_at)
        held = event.get("held_since") or (current.held_since if current else None)
        if held:
            payload["held_since"] = held
        try:
            lane_deprovision.schedule_processing_pass(user_scim_id, payload, target_arn=followup_target_arn)
        except Exception as error:
            logger.error(
                "%s stage=processing_pass reason=%s; the delayed de-provision pass was not scheduled "
                "(user_scim_id=%s, exception_class=%s)",
                DEPROVISION_LOST_EVENT,
                reason,
                user_scim_id,
                type(error).__name__,
                extra=ALARM_TOKEN_EXTRA,
            )

    # Task 18: the agent-session half, unconditionally (regardless of
    # revoke_everything/reason) -- group_membership_removed must re-evaluate
    # an agent grant's eligibility exactly like a human one, not skip it.
    _sweep_agent_rows(
        email,
        scopes,
        left=left,
        client=client,
        revoke_everything=revoke_everything,
        revoke_reason=revoke_reason,
        result=result,
    )

    if left:
        lane_deprovision.report_left_for_review(client, user_scim_id, left)

    logger.info(
        "SCIM de-provision sweep finished (user_scim_id=%s, reason=%s, "
        "revoked=%d, skipped=%d, failed=%d, truncated=%s, "
        "agent_grants_revoked=%d, agent_grants_skipped=%d, agent_grants_failed=%d, "
        "agent_grants_truncated=%s, token_families_tombstoned=%d)",
        user_scim_id,
        reason,
        result["revoked"],
        result["skipped"],
        result["failed"],
        result["truncated"],
        result["agent_grants_revoked"],
        result["agent_grants_skipped"],
        result["agent_grants_failed"],
        result["agent_grants_truncated"],
        result["token_families_tombstoned"],
    )
    if marker_error is not None:
        raise marker_error
    if address_error is not None:
        raise address_error
    return result


def _is_theirs(history, row_id: str, created_at, left: list[str]) -> bool:
    """Whether a row under one of the person's addresses is theirs. What cannot be told goes to ``left``."""
    if history is None:
        return True
    covered = history.covers(created_at)
    if covered is None:
        left.append(f"request {row_id}")
    return covered is True


def _end_sessions(
    address: str,
    *,
    user_scim_id: str,
    reason: str,
    result: dict,
    history=None,
    left: list[str] | None = None,
) -> None:
    """End the sessions under ``address``: close first, then revoke. Never raises.

    With ``history`` (an earlier address at offboarding) only sessions of this person's period end.

    A refresh or code redemption running alongside checks the closure after it
    issues, so whatever the revoke does not list is refused there.
    """
    covers = None if history is None else history.covers
    # Unfinished sign-ins first, then the session families: see the module
    # docstring's "Token-family tombstoning" section.
    try:
        closed_until = history.ended_at if history is not None and history.shared else None
        extra = {"at": closed_until} if closed_until else {}
        tombstones_service.close_sign_ins(address, reason="scim deprovision sweep", **extra)
    except Exception as error:
        logger.error(
            "%s stage=sign_ins reason=%s; unfinished sign-ins were not closed (user_scim_id=%s, exception_class=%s)",
            DEPROVISION_LOST_EVENT,
            reason,
            user_scim_id,
            type(error).__name__,
            extra=ALARM_TOKEN_EXTRA,
        )

    # Failure-isolated: a broken tombstone table must not abort anything else in
    # this sweep, and vice versa.
    try:
        extra = {} if covers is None else {"covers": covers, "left": left}
        result["token_families_tombstoned"] += _tombstone_token_families_for_email(address, **extra)
    except Exception as error:
        logger.error(
            "Token-family tombstoning failed during de-provisioning (user_scim_id=%s, exception_class=%s)",
            user_scim_id,
            type(error).__name__,
        )

    # A broken token store must not abort the grant sweep, which is the half
    # that stops live cloud access.
    try:
        extra = {} if covers is None else {"covers": covers}
        result["oauth_tokens_revoked"] += revoke_oauth_tokens_for_email(address, **extra)
    except Exception as error:
        logger.error(
            "%s stage=oauth_tokens reason=%s; OAuth token revocation failed during de-provisioning "
            "(user_scim_id=%s, exception_class=%s)",
            DEPROVISION_LOST_EVENT,
            reason,
            user_scim_id,
            type(error).__name__,
            extra=ALARM_TOKEN_EXTRA,
        )
        result["oauth_revocation_failed"] = True


def _sweep_grants(
    address: str,
    *,
    user_scim_id: str,
    client,
    revoke_everything: bool,
    email: str,
    revoke_reason: str,
    result: dict,
    followup_target_arn: str | None,
    in_revoke_worker: bool,
    deadline_ms: int | None,
    history=None,
    left: list[str] | None = None,
) -> None:
    """Walk the active grants recorded under ``address``. Eligibility is judged for ``email``, the current one."""
    start_key = None
    pages = 0
    while True:
        try:
            grants, cursor = list_active_grants(
                # EXACT-match scope, deliberately NOT requester_filter: a
                # departed employee's deprovisioning sweep must never let a
                # substring match pull in someone else's live grants (e.g.
                # "alice@corp.com" is a substring of "malice@corp.com"). See
                # the security invariant in list_active_grants's docstring.
                requester_scope=address,
                start_key=start_key,
                statuses=SWEEP_STATUS_ORDER,
            )
        except Exception as error:
            # Report rather than raise: the grants already revoked on earlier
            # pages are real, and a retry would redo them. truncated says the
            # sweep is incomplete, which is what an operator needs to know.
            #
            # `break`, NOT `return result` (Task 18 fix -- an earlier version
            # of this returned directly, which silently skipped the agent-
            # session sweep below entirely: a departed employee's approved
            # agent grants would stay live and vendable, while the result
            # counters read as if the agent half completed cleanly with
            # nothing to do (agent_grants_truncated=False,
            # agent_grants_revoked=0). One dead subsystem (the human-grant
            # walk) must not leave the OTHER subsystem's live access
            # unswept -- same "failure isolation" posture this module
            # already applies to every individual grant revoke.
            logger.error(
                "De-provision grant listing failed mid-walk (user_scim_id=%s, exception_class=%s)",
                user_scim_id,
                type(error).__name__,
            )
            result["truncated"] = True
            _alert_operators(client)
            break

        pages += 1
        # NOTE: no `if not grants: break` here, ever. An empty page is an
        # ordinary post-filter artifact, not exhaustion.
        for grant in grants:
            if not _is_theirs(history, grant.request_id, grant.created_at, left):
                continue
            _sweep_one_grant(
                grant,
                client=client,
                revoke_everything=revoke_everything,
                email=email,
                revoke_reason=revoke_reason,
                result=result,
                followup_target_arn=followup_target_arn,
                in_revoke_worker=in_revoke_worker,
                deadline_ms=deadline_ms,
            )

        # Exhaustion is a None cursor and nothing else. This check comes FIRST
        # so a walk that legitimately finishes on its last allowed page is not
        # mislabelled truncated.
        if cursor is None:
            break
        if pages >= MAX_DEPROVISION_PAGES:
            logger.error(
                "De-provision walk hit its page bound with a live cursor (user_scim_id=%s, pages=%d)",
                user_scim_id,
                pages,
            )
            result["truncated"] = True
            _alert_operators(client)
            break
        start_key = cursor


def _sweep_one_grant(
    grant,
    *,
    client,
    revoke_everything: bool,
    email: str,
    revoke_reason: str,
    result: dict,
    followup_target_arn: str | None = None,
    in_revoke_worker: bool = False,
    deadline_ms: int | None = None,
) -> None:
    """Decide and act on exactly one grant, isolating every failure.

    Split out of the walk so that no exception path can ``break`` the loop: the
    caller's ``for`` body is a single call, and everything below either updates
    a counter or returns.
    """
    if not revoke_everything:
        try:
            # Positional, in the shipped order:
            # is_eligible(email, provider, account_id, permission)
            still_eligible = is_eligible(
                email,
                grant.cloud_provider,
                grant.account_id,
                grant.permission,
            )
        except Exception as error:
            # is_eligible already denies internally on a store failure, so
            # reaching here means something unforeseen. An ambiguous read must
            # not become a revocation decision in either direction: report it.
            logger.error(
                "Eligibility re-evaluation failed during de-provisioning (request_id=%s, exception_class=%s)",
                getattr(grant, "request_id", None),
                type(error).__name__,
            )
            result["failed"] += 1
            _alert_operators(client)
            return
        if still_eligible:
            return

    try:
        revoke(
            grant.request_id,
            DEPROVISION_ACTOR,
            DEPROVISION_SOURCE,
            client=client,
            reason=revoke_reason,
            actor_type=DEPROVISION_ACTOR_TYPE,
            followup_target_arn=followup_target_arn,
            in_revoke_worker=in_revoke_worker,
            deadline_ms=deadline_ms,
        )
    except (NotFound, InvalidState):
        # Already revoked, already expired, or gone. The desired end state --
        # no live access -- already holds, so this is idempotency, not an
        # incident: counted, not alerted.
        result["skipped"] += 1
        logger.info(
            "De-provision skipped an already-closed grant (request_id=%s)",
            grant.request_id,
        )
    except Exception as error:
        # One grant's failure must never abort the sweep: the remaining grants
        # are a departed user's live cloud access.
        result["failed"] += 1
        logger.error(
            "De-provision revoke failed (request_id=%s, exception_class=%s)",
            grant.request_id,
            type(error).__name__,
        )
        _alert_operators(client)
    else:
        result["revoked"] += 1


def _token_families_for_email(email: str, covers=None, left: list[str] | None = None) -> set[str]:
    """Every distinct non-blank ``session_id`` on ``email``'s token records.

    Reuses the SAME listing path ``src.core.oauth_store.revoke_oauth_tokens_
    for_email`` already depends on (a full scan) -- there is no per-user or
    per-family index on the OauthTokens table, so this is the only listing
    this codebase has. Includes REVOKED records too, deliberately: a family
    tombstone is about closing the FAMILY (so a stolen, already-rotated-away
    token from it can never be replayed into a fresh vend), not merely
    tidying up currently-live rows -- see src.services.tombstones' own
    "any row at the key = denied, irreversibly" contract, which this mirrors
    at the family level.
    """
    normalized = email.strip().lower() if isinstance(email, str) else ""
    if not normalized:
        return set()
    families: set[str] = set()
    for record in list_oauth_token_records():
        row_email = record.get("email")
        row_email = row_email.strip().lower() if isinstance(row_email, str) else ""
        if row_email != normalized:
            continue
        session_id = record.get("session_id")
        if not isinstance(session_id, str) or not session_id:
            continue
        if covers is not None:
            covered = covers(record.get("created_at"))
            if covered is not True:
                if covered is None and not record.get("revoked") and left is not None:
                    left.append(f"session {session_id}")
                continue
        families.add(session_id)
    return families


def _tombstone_token_families_for_email(email: str, covers=None, left: list[str] | None = None) -> int:
    """Tombstone every OAuth session family ``email`` has ever held a token
    in. Returns how many distinct families were tombstoned.

    See the module docstring's "Token-family tombstoning" section for why
    this exists alongside (not instead of) the row-level
    ``revoke_oauth_tokens_for_email`` call. Each family's tombstone write is
    isolated: one failing PutItem must not stop the rest of this user's
    families -- or the agent-grant sweep after it -- from being processed.
    """
    tombstoned = 0
    for family_id in _token_families_for_email(email, covers, left):
        try:
            tombstones_service.tombstone_token_family(family_id, reason="scim deprovision sweep")
            tombstoned += 1
        except Exception as error:
            logger.error(
                "Could not tombstone a token family during de-provisioning (exception_class=%s)",
                type(error).__name__,
            )
    return tombstoned


def _sweep_agent_rows(
    email: str,
    scopes: list,
    *,
    left: list[str],
    client,
    revoke_everything: bool,
    revoke_reason: str,
    result: dict,
) -> None:
    """The agent-session half of the sweep -- see the module docstring's
    "Agent-session grants get their own sweep half" section.

    Walks the ``approved`` status GSI partition directly (mirroring
    ``src.core.agent_grants._find_dedupe_candidate``'s identical walk shape:
    a plain page loop with an email + grant_kind post-filter, not a scan),
    since ``list_active_grants`` never returns agent_session rows at all.
    Querying ONLY ``approved`` -- not also ``granted``/``finalizing``/
    ``grant_pending`` -- is not a partial sweep: those three statuses are
    structurally unreachable for an ``agent_session`` row (see the module
    docstring's fuller explanation, sourced from
    ``src.services.dynamo.AGENT_REQUEST_COUNTABLE_STATUSES``, which
    enumerates every status this row type can ever occupy and excludes all
    three).
    """
    wanted = {address.strip().lower(): history for address, history in scopes}

    start_key = None
    pages = 0
    while True:
        try:
            # "approved" only -- see this function's own docstring above:
            # an agent_session row can never legitimately be in "granted"/
            # "finalizing"/"grant_pending" (those belong exclusively to the
            # human-grant reconciliation lifecycle), so there is no second
            # partition this walk is skipping.
            page, next_key = dynamo_service.query_requests_by_status(
                "approved",
                limit=AGENT_SWEEP_PAGE_SIZE,
                start_key=start_key,
            )
        except Exception as error:
            logger.error(
                "Agent-session de-provision listing failed mid-walk (exception_class=%s)",
                type(error).__name__,
            )
            result["agent_grants_truncated"] = True
            _alert_operators(client)
            return

        pages += 1
        for row in page:
            if row.grant_kind != "agent_session":
                continue
            address = (row.user_email or "").strip().lower()
            if address not in wanted or not _is_theirs(wanted[address], row.request_id, row.created_at, left):
                continue
            _sweep_one_agent_row(
                row,
                client=client,
                revoke_everything=revoke_everything,
                email=email,
                revoke_reason=revoke_reason,
                result=result,
            )

        # Same exhaustion rule as the human-grant walk above: a None cursor,
        # and nothing else. query_requests_by_status can legitimately return
        # an empty (post-filtered-to-nothing) page with a live cursor.
        if next_key is None:
            return
        if pages >= AGENT_MAX_SWEEP_PAGES:
            logger.error(
                "Agent-session de-provision walk hit its page bound with a live cursor (pages=%d)",
                pages,
            )
            result["agent_grants_truncated"] = True
            _alert_operators(client)
            return
        start_key = next_key


def _sweep_one_agent_row(
    row,
    *,
    client,
    revoke_everything: bool,
    email: str,
    revoke_reason: str,
    result: dict,
) -> None:
    """Decide and act on exactly one agent_session row, isolating every
    failure -- same shape as :func:`_sweep_one_grant`.

    Tombstone-retry-gap ruling (module docstring): ``tombstones.tombstone_
    grant`` is called for THIS row UNCONDITIONALLY once a revoke is
    attempted, regardless of whether ``revoke()`` itself succeeded or raised
    ``InvalidState`` -- never only on the success branch.
    """
    if not revoke_everything:
        try:
            scopes = row.requested_scopes or []
            # A row with no recorded scopes has nothing to re-evaluate --
            # treat as still-eligible (nothing to revoke on THIS reason) so a
            # malformed/legacy row is not blindly killed on a group change.
            #
            # evaluate_request(..., agent_initiated=True) directly, NOT
            # is_eligible (which has no agent_initiated parameter and always
            # evaluates as agent_initiated=False) -- this grant was
            # authorized under agent_initiated=True at BOTH create time and
            # owner-click time (agent_grants._evaluate_scopes calls
            # evaluate_request the same way). A rule keyed on that flag would
            # otherwise flip the answer here: re-evaluating as a human
            # request could wrongly keep a grant the agent ruleset denies,
            # or wrongly revoke one it still allows.
            still_eligible = all(
                evaluate_request(
                    email,
                    row.cloud_provider,
                    row.account_id,
                    permission=scope_id,
                    agent_initiated=True,
                ).action
                != "deny"
                for scope_id in scopes
            )
        except Exception as error:
            logger.error(
                "Eligibility re-evaluation failed during agent de-provisioning (request_id=%s, exception_class=%s)",
                getattr(row, "request_id", None),
                type(error).__name__,
            )
            result["agent_grants_failed"] += 1
            _alert_operators(client)
            return
        if still_eligible:
            return

    revoke_outcome = None
    try:
        revoke(
            row.request_id,
            DEPROVISION_ACTOR,
            DEPROVISION_SOURCE,
            client=client,
            reason=revoke_reason,
            actor_type=DEPROVISION_ACTOR_TYPE,
        )
    except (NotFound, InvalidState):
        revoke_outcome = "skipped"
    except Exception as error:
        revoke_outcome = "failed"
        logger.error(
            "Agent-session de-provision revoke failed (request_id=%s, exception_class=%s)",
            row.request_id,
            type(error).__name__,
        )
    else:
        revoke_outcome = "revoked"

    # Unconditional -- see this function's own docstring and the module
    # docstring's tombstone-retry-gap ruling. tombstone_grant is a plain
    # PutItem, replace-tolerant by design, so re-tombstoning an
    # already-tombstoned row (the "revoked" outcome, where core.grants.revoke
    # itself already tombstones on success) costs nothing; the "skipped"
    # outcome is exactly the case this ruling exists to heal.
    try:
        tombstones_service.tombstone_grant(row.request_id, reason="scim deprovision sweep")
    except Exception as error:
        logger.error(
            "Could not tombstone an agent-session grant during de-provisioning (request_id=%s, exception_class=%s)",
            row.request_id,
            type(error).__name__,
        )
        if revoke_outcome == "revoked":
            # The transition itself succeeded; only the healing tombstone
            # write failed. Do not downgrade a real revoke to "failed" --
            # that would double-count against the human-facing revoked/failed
            # totals for something that DID succeed. Still alert: an
            # unhealed tombstone gap on an agent row is the exact exposure
            # this ruling exists to close.
            _alert_operators(client)

    if revoke_outcome == "skipped":
        result["agent_grants_skipped"] += 1
        logger.info(
            "De-provision skipped an already-closed agent-session grant (request_id=%s)",
            row.request_id,
        )
    elif revoke_outcome == "failed":
        result["agent_grants_failed"] += 1
        _alert_operators(client)
    else:
        result["agent_grants_revoked"] += 1
