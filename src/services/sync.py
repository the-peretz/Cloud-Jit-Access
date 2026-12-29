import logging
import time
from collections.abc import Callable
from datetime import datetime, timezone
from decimal import Decimal
from src.services.providers import get_provider
from src.services.dynamo import (
    sync_accounts,
    sync_users,
    get_config_value,
    set_config_value,
    get_accounts_by_provider,
    update_account_available_roles,
    close_account_available_roles,
    set_account_pool_classification,
    set_pool_account_available_roles,
)
from src.config import get_table_name
from src.core.flags import is_enabled
from src.core.azure import clamp_azure_role
from src.core.azure_config import azure_role_config
from src.core.gcp import clamp_gcp_role
from src.core.oci import OCI_ROLE_DURATION_HOURS, OCI_ROLES, OCI_TENANCIES
from src.core.slack_identity import refresh_slack_user_cache, walk_slack_members
from src.services import sandbox_lease_store
from src.services.picker_projection import note_publication_skipped, publish_picker_projection
from src.services.ops_notify import notify_operators, post_ops_text
from src.services.ops_recipients import check_admin_destinations
from src.services.providers.errors import ProviderOperationFailed
from src.services.slack_client import get_slack_client
from src.core.provider_registry import (
    all_providers,
    get as get_provider_entry,
    is_enabled_entry,
    permission_config_key,
    users_table_logical_name,
)

logger = logging.getLogger(__name__)

AWS_ROLE_DURATION_HOURS = 12
# Slack's account picker pages the accounts table 100 rows at a time; past this many rows
# of one provider, pages get lost. That only matters while the picker is on the paged path,
# i.e. the projection flag is off, reverted or killed; while the projection serves, its own
# size and refusal alarms cover growth, so the warning is gated on the flag.
ACCOUNT_COUNT_WARN_ROWS = 300
# Literal, not imported from account_picker: the flag registry's call-site scan only resolves same-module constants.
PROJECTION_FLAG = "slack.account_search_projection"
# Literal for the same reason as PROJECTION_FLAG.
ROLE_CATALOG_FLAG = "sync.provider_role_catalogs"
# Tencent and Alicloud catalogs are rule-managed at 9h; AWS stays on AWS_ROLE_DURATION_HOURS.
ROLE_CATALOG_DURATION_HOURS = {"tencent": 9, "alicloud": 9}
# Spec 5.1a: one deadline per lane sync run, shared by every lane list call.
LANE_SYNC_DEADLINE_SECONDS = 25
ROLE_CATALOG_LABELS = {"tencent": "Tencent", "alicloud": "Alicloud", "aws": "AWS", "aws-gov": "AWS GovCloud"}

# An alert lists at most this many added names (then "and M more"): 15 names of 128 characters stay under 3000.
ROLE_CATALOG_ALERT_MAX_NAMES = 15

# A provider is not started with less than this left of the Lambda budget: the kill would
# strand it half-written and Lambda retries the whole run.
SYNC_PROVIDER_START_RESERVE_MS = 60_000
# Warn once the run has used 180 s of the 300 s revoke timeout (about 60%).
SYNC_HEADROOM_WARN_MS = 120_000


def _aws_role_entry(name: str) -> dict:
    return {"name": name, "time_limited": True, "duration_hours": AWS_ROLE_DURATION_HOURS}


DEFAULT_EXCLUDED_PERMISSION_SET_PREFIXES = ["ISB-"]
DEFAULT_EXCLUDED_PERMISSION_SET_SUBSTRINGS = ["Isb", "InnovationSandbox"]
SANDBOX_POOL_ROOT_OU_KEY = "sandbox_pool_root_ou_id"
SANDBOX_POOL_ROLES_KEY = "sandbox_pool_roles"
DEFAULT_SANDBOX_POOL_ROLES = ["DevAdminAccess", "ReadOnlyAccess"]
# Unchecked rows tag-checked per sync; the rest stay closed (empty catalog) until the next run.
POOL_CHECK_BATCH = 100


def _configured_strings(key: str, default: list[str]) -> tuple[str, ...]:
    configured = get_config_value(key)
    if isinstance(configured, list) and configured and all(isinstance(item, str) for item in configured):
        return tuple(configured)
    return tuple(default)


def _drop_excluded_permission_sets(permission_sets: dict) -> dict:
    """Drop permission sets owned by other systems (the ISB sandbox ones) before they reach any catalog."""
    prefixes = _configured_strings("aws_excluded_permission_set_prefixes", DEFAULT_EXCLUDED_PERMISSION_SET_PREFIXES)
    substrings = _configured_strings(
        "aws_excluded_permission_set_substrings", DEFAULT_EXCLUDED_PERMISSION_SET_SUBSTRINGS
    )
    return {
        name: arn
        for name, arn in permission_sets.items()
        if not name.startswith(prefixes) and not any(part in name for part in substrings)
    }


def sync_aws_permission_sets(provider, entry) -> dict:
    """Fetch permission sets and persist {name: arn} to config. {} skips the write."""
    permission_sets = _drop_excluded_permission_sets(provider.list_permission_sets())
    if not permission_sets:
        logger.warning("sync_aws_permission_sets: empty fetch result — skipping config write")
        return {}
    config_key = permission_config_key(entry)
    previous = get_config_value(config_key)
    set_config_value(config_key, permission_sets)
    logger.info(f"sync_aws_permission_sets: wrote {len(permission_sets)} permission sets")
    # A missing or empty previous map is the first run: alerting then would list every existing set as new.
    if isinstance(previous, dict) and previous:
        try:
            removed = {name: arn.rsplit("/", 1)[-1] for name, arn in previous.items() if name not in permission_sets}
            added = sorted(name for name in permission_sets if name not in previous)
        except Exception as e:
            logger.error("Role catalog alert exception provider=%s exception_class=%s", entry.id, type(e).__name__)
        else:
            if removed or added:
                _alert_removed_roles(entry.id, {"removed": removed, "added": added})
    return permission_sets


def pool_roles_catalog(synced_names: set[str] | None = None) -> list[dict]:
    """The roles a LEASED sandbox account offers: `sandbox_pool_roles`, kept to synced permission sets.

    `synced_names` defaults to the stored AWS permission-set map. A configured name that is not a
    synced permission set is dropped, never offered: a grant for it could not be assigned.
    """
    if synced_names is None:
        stored = get_config_value(permission_config_key(get_provider_entry("aws")))
        synced_names = set(stored) if isinstance(stored, dict) else set()
    wanted = _configured_strings(SANDBOX_POOL_ROLES_KEY, DEFAULT_SANDBOX_POOL_ROLES)
    return [_aws_role_entry(name) for name in wanted if name in synced_names]


def _leased_account_ids() -> frozenset[str]:
    """Accounts the (eventually consistent) status index lists as actively leased.

    Only shapes a role catalog, which is not authorization: the gate re-reads the lease itself,
    and convergence corrects the catalog within 15 minutes.
    """
    account_ids: set[str] = set()
    start_key = None
    while True:
        leases, start_key = sandbox_lease_store.leases_by_status("active", start_key=start_key)
        account_ids.update(lease["account_id"] for lease in leases if lease.get("account_id"))
        if not start_key:
            return frozenset(account_ids)


def _capped_hours(existing, ceiling: int) -> int:
    if isinstance(existing, bool) or not isinstance(existing, (int, Decimal)):
        return ceiling
    return min(int(existing), ceiling)


def _reconcile_available_roles(
    entry,
    names: set[str],
    full_catalog: list[dict],
    *,
    pool_account_ids: frozenset[str] = frozenset(),
    require_pool_check: bool = False,
    leased_account_ids: frozenset[str] = frozenset(),
    pool_catalog: list[dict] | None = None,
    catalog_by_account: dict[str, list[dict]] | None = None,
) -> int:
    """Return the number of account rows whose available_roles were rewritten.

    Managed accounts get `full_catalog`. Unmanaged accounts keep their existing dict entries
    whose name is in `names` (verbatim, old durations included); nothing is added back.
    Sandbox pool accounts get an empty catalog, managed or not. With `require_pool_check` the
    decision is made from the row being written: a row that is pool-marked or not yet
    `pool_checked` is closed, even if it is missing from the precomputed `pool_account_ids`
    (it may have appeared after the pool stage read the table).

    A pool account in `leased_account_ids` whose row is confirmed pool (marked AND checked) is the
    one exception: it gets `pool_catalog` (the pool roles), written without touching its stash.

    Closing never destroys the roles: they move to `available_roles_stash` (written once). An
    open unmanaged row whose roles are empty gets its stash back, filtered by `names`; an open
    row of either kind drops any stash it still carries.

    With `catalog_by_account` (lane providers: the catalog differs per account) a managed row gets
    that account's entry list (`[]` when absent). An unmanaged row keeps only entries named in that
    account's catalog, each with `duration_hours` capped at the catalog's value.
    """
    updated = 0
    for account in get_accounts_by_provider(entry.id):
        managed = account.get("roles_managed_by_sync") is not False
        current = account.get("available_roles")
        stash = account.get("available_roles_stash")
        if account["account_id"] in pool_account_ids or (
            require_pool_check and (account.get("sandbox_pool") is True or account.get("pool_checked") is not True)
        ):
            if (
                pool_catalog is not None
                and account["account_id"] in leased_account_ids
                and account.get("sandbox_pool") is True
                and account.get("pool_checked") is True
            ):
                if current != pool_catalog:
                    set_pool_account_available_roles(account["account_id"], pool_catalog)
                    updated += 1
                continue
            if current != []:
                close_account_available_roles(account["account_id"])
                updated += 1
            continue
        if catalog_by_account is not None:
            account_catalog = catalog_by_account.get(account["account_id"], [])
            if managed:
                desired = account_catalog
            else:
                ceilings = {entry["name"]: entry["duration_hours"] for entry in account_catalog}
                source = current or stash or []
                desired = [
                    {**role, "duration_hours": _capped_hours(role.get("duration_hours"), ceilings[role["name"]])}
                    for role in source
                    if isinstance(role, dict) and role.get("name") in ceilings
                ]
        elif managed:
            desired = full_catalog
        else:
            source = current or stash or []
            desired = [role for role in source if isinstance(role, dict) and role.get("name") in names]
        if current != desired or stash is not None:
            update_account_available_roles(account["account_id"], desired)
            updated += 1
    return updated


def apply_aws_available_roles(
    permission_set_names: set,
    entry,
    *,
    pool_account_ids: frozenset[str] = frozenset(),
    leased_account_ids: frozenset[str] = frozenset(),
) -> dict:
    """Reconcile available_roles on every AWS account row.

    Managed accounts (roles_managed_by_sync absent or True) get the full synced
    catalog. Unmanaged accounts (admin-pruned) only lose roles whose permission
    set no longer exists — nothing is added back. Pool accounts always get [].
    """
    full_catalog = [_aws_role_entry(name) for name in sorted(permission_set_names)]
    updated = _reconcile_available_roles(
        entry,
        permission_set_names,
        full_catalog,
        pool_account_ids=pool_account_ids,
        require_pool_check=entry.id == "aws",
        leased_account_ids=leased_account_ids,
        pool_catalog=pool_roles_catalog(permission_set_names) if entry.id == "aws" and leased_account_ids else None,
    )
    logger.info(f"apply_aws_available_roles: updated={updated}")
    return {"updated": updated}


def apply_oci_available_roles(entry, group_ids: dict) -> dict:
    """Write each OCI tenancy's roles (only those with a configured group) with the flat duration ceiling."""
    catalog_by_account = {
        tenancy: [
            {
                "name": role,
                "time_limited": True,
                "duration_hours": OCI_ROLE_DURATION_HOURS,
            }
            for role in sorted(OCI_ROLES)
            if tenancy in (group_ids.get(role) or {})
        ]
        for tenancy in OCI_TENANCIES
    }
    names = {role["name"] for roles in catalog_by_account.values() for role in roles}
    updated = _reconcile_available_roles(entry, names, [], catalog_by_account=catalog_by_account)
    logger.info(f"apply_oci_available_roles: updated={updated}")
    return {"updated": updated}


def apply_gcp_available_roles(entry, role_ids: dict) -> dict:
    """Write one clamped catalog to every Google Cloud project row.

    A role the lane may not grant (no limits entry, no id, or a legacy basic role) is left out with an
    error log; the catalog is identical for every project.
    """
    role_limits = get_config_value("gcp_role_limits") or {}
    if not isinstance(role_limits, dict):
        role_limits = {}
    catalog = []
    for name in sorted(role_ids):
        role = clamp_gcp_role({"name": name, "time_limited": True, "duration_hours": 10**9}, role_ids, role_limits)
        if role is None:
            logger.error("apply_gcp_available_roles: role %s is not grantable; leaving it out", name)
            continue
        catalog.append(role)
    updated = _reconcile_available_roles(entry, {role["name"] for role in catalog}, catalog)
    logger.info(f"apply_gcp_available_roles: updated={updated}")
    return {"updated": updated}


def apply_azure_available_roles(entry, role_ids: dict) -> dict:
    """Publish the tenant's clamped role catalog to all of its subscriptions."""
    role_ids, limits = azure_role_config(entry, role_ids=role_ids)
    catalog = []
    for name in sorted(role_ids):
        role = clamp_azure_role({"name": name, "time_limited": True, "duration_hours": float("inf")}, role_ids, limits)
        if role is not None:
            catalog.append(role)

    updated = 0
    for account in get_accounts_by_provider(entry.id):
        if account.get("available_roles") != catalog:
            update_account_available_roles(account["account_id"], catalog)
            updated += 1
    return {"updated": updated}


#: Role-catalog application per lane, keyed by provider id. A lane with no entry here gets no roles written (its sync
#: reports ``role_catalog`` failed) rather than another lane's catalog.
LANE_ROLE_CATALOG_APPLIERS = {
    "oci": apply_oci_available_roles,
    "gcp": apply_gcp_available_roles,
    **{entry.id: apply_azure_available_roles for entry in all_providers() if entry.family == "azure"},
}


def sync_provider_role_catalog(provider, entry) -> dict:
    """Sync a Tencent or Alicloud role catalog into config and every account's available_roles.

    Raises on a failed or empty fetch before any write. `removed` (name -> old id) and `added`
    (sorted names) are computed against the previous config map by name only, not by id.
    """
    fetched = provider.list_role_catalog()
    if not fetched:
        raise ProviderOperationFailed(entry.id, "list_role_catalog", "EmptyCatalog", "empty")

    config_key = permission_config_key(entry)
    previous = get_config_value(config_key)
    if not isinstance(previous, dict):
        previous = {}
    removed = {name: old_id for name, old_id in previous.items() if name not in fetched}
    added = sorted(name for name in fetched if name not in previous)

    # Before the account loop, a new name must already have its id, or accounts carry a role that
    # grants cannot resolve. The union keeps removed names, so a failed loop still re-alerts next run.
    stored = previous
    if added:
        stored = previous | fetched
        set_config_value(config_key, stored)
    # The new names are stored now and the next run will not count them as added, so announce them
    # here, not after the account loop: a failed loop would otherwise lose the alert for good.
    # With no previous map every role reads as added, which is not news.
    announced = bool(added and previous)
    if announced:
        _alert_removed_roles(entry.id, {"removed": removed, "added": added})

    hours = ROLE_CATALOG_DURATION_HOURS[entry.family]
    full_catalog = [{"name": name, "time_limited": True, "duration_hours": hours} for name in sorted(fetched)]
    updated = _reconcile_available_roles(entry, set(fetched), full_catalog)
    # Drops removed names only after every account is updated. If a Tencent/Alicloud account update raised above,
    # they stay stored, so the next run still sees `removed` and re-alerts.
    if stored != fetched:
        set_config_value(config_key, fetched)
    logger.info(
        f"sync_provider_role_catalog: provider={entry.id} updated={updated} added={len(added)} removed={len(removed)}"
    )
    return {"updated": updated, "removed": removed, "added": added, "announced": announced}


def _added_text(added: list[str]) -> str:
    shown = ", ".join(added[:ROLE_CATALOG_ALERT_MAX_NAMES])
    extra = len(added) - ROLE_CATALOG_ALERT_MAX_NAMES
    return f"{shown} and {extra} more" if extra > 0 else shown


def format_role_catalog_alert(provider_id: str, removed: dict[str, str], added: list[str]) -> str:
    if not removed:
        return (
            f"{ROLE_CATALOG_LABELS[provider_id]} role catalog changed: added {_added_text(added)}. "
            "New roles are offered on every synced account at once; "
            'a rule whose permissions include "*" now covers them. Review the rules in the console.'
        )
    removed_text = ", ".join(f"{name} ({removed[name]})" for name in sorted(removed))
    text = f"{ROLE_CATALOG_LABELS[provider_id]} role catalog changed: removed {removed_text}"
    if added:
        text += f"; added {_added_text(added)}"
    return f"{text}. Rules or workflows naming a removed permission no longer match; update them in the console."


def _alert_removed_roles(provider_id: str, catalog_result: dict) -> None:
    """Best effort alert for any catalog change (removed or added); a failure is logged, never fails the sync."""
    try:
        text = format_role_catalog_alert(provider_id, catalog_result["removed"], catalog_result["added"])
        delivered = post_ops_text(get_slack_client(), text)
    except Exception as e:
        logger.error("Role catalog alert exception provider=%s exception_class=%s", provider_id, type(e).__name__)
        delivered = False
    if not delivered:
        logger.error("Role catalog alert not delivered provider=%s", provider_id)


def _alert_sandbox_check_incomplete(detail: str) -> None:
    """Best effort: the sync has no Slack client of its own, and an alert failure never fails the sync."""
    try:
        notify_operators(get_slack_client(), reason="sandbox_check_incomplete", detail=detail)
    except Exception as e:
        logger.error("Sandbox sweep alert failed exception_class=%s", type(e).__name__)


def _sync_sandbox_pool(provider, entry) -> tuple[frozenset[str], list]:
    """Classify aws rows as sandbox pool or not; returns (account ids to keep closed, failures).

    A row is open to the role catalog only once it is `pool_checked` and not pool. Unchecked rows
    (new, pre-existing, or left behind by a failed run) are tag-checked every sync, whether or not
    the OU key is set, at most POOL_CHECK_BATCH per run. A failed tag lookup leaves the row
    unchecked and treated as pool. The OU listing and every write raise, so the caller skips the
    role catalog.
    """
    rows = get_accounts_by_provider(entry.id)
    marked = {a["account_id"] for a in rows if a.get("sandbox_pool") is True}
    checked = {a["account_id"] for a in rows if a.get("pool_checked") is True}
    root_ou_id = get_config_value(SANDBOX_POOL_ROOT_OU_KEY)
    if root_ou_id:
        ou_pool = frozenset(provider.list_pool_account_ids(root_ou_id))
    else:
        ou_pool = frozenset()
        if marked:
            _alert_sandbox_check_incomplete("pool marks exist but sandbox_pool_root_ou_id is unset")

    # Targets are (is_pool, checked). Absent from the dict means leave the row as it is.
    all_ids = {a["account_id"] for a in rows}
    target: dict[str, tuple[bool, bool]] = {account_id: (True, True) for account_id in ou_pool & all_ids}
    outside = sorted(all_ids - ou_pool)
    # Unchecked rows are batched whether or not the key is set, rows already flagged pool first: a
    # flag left by a failed lookup must be retried and cannot be stranded behind the cap. A checked
    # marked row is re-checked (the unmark rule) only when the OU is known.
    unchecked = [i for i in outside if i not in checked]
    lookups = ([i for i in unchecked if i in marked] + [i for i in unchecked if i not in marked])[:POOL_CHECK_BATCH]
    lookups += [i for i in outside if i in marked and i in checked and root_ou_id]
    failure = None
    for account_id in lookups:
        try:
            tagged = provider.account_has_pool_tag(account_id)
        except ProviderOperationFailed as e:
            logger.error("Pool tag lookup failed account_id=%s error_class=%s", account_id, type(e).__name__)
            failure = failure or e
            target[account_id] = (True, account_id in checked)
            continue
        target[account_id] = (tagged, True)

    for account_id, (is_pool, is_checked) in sorted(target.items()):
        if (account_id in marked, account_id in checked) != (is_pool, is_checked):
            set_account_pool_classification(account_id, is_pool=is_pool, checked=is_checked)
    final_pool = {i for i in all_ids if target.get(i, (i in marked, True))[0]}
    final_checked = {i for i in all_ids if target.get(i, (False, i in checked))[1]}
    return frozenset(final_pool | (all_ids - final_checked)), ([("sandbox_pool", failure)] if failure else [])


def sync_slack_users() -> dict:
    """Refresh the email -> Slack-ID cache from a full users.list walk.

    A sibling of sync_accounts_for_all_providers, not a member of its provider
    loop: Slack is not a CloudProvider, and a Slack outage must not abort
    provider syncs (or vice versa -- see the call order in
    src.app_revoke.lambda_handler, which runs this first specifically so a
    provider-sync explosion can never skip it). Never raises.
    """
    try:
        client = get_slack_client()
        members = walk_slack_members(client)
        result = refresh_slack_user_cache(client, members=members)
        logger.info(f"Slack user sync complete: upserted={result['upserted']} deleted={result['deleted']}")
        try:
            check_admin_destinations(members, client=client, now=datetime.now(timezone.utc))
        except Exception as e:
            logger.error("Admin destination check failed (exception_class=%s)", type(e).__name__)
        return result
    except Exception as e:
        logger.error(f"Slack user sync failed: {e}", exc_info=True)
        return {"upserted": 0, "deleted": 0}


def _emit_sync_audit(action: str, provider_name: str, details: dict) -> None:
    """Non-fatal sync audit emission. Function-local import avoids a core<->services cycle."""
    try:
        from src.core import audit

        audit.emit(action, audit.SYSTEM_ACTOR, "system", provider=provider_name, details=details)
    except Exception:
        logger.warning("Audit emission raised unexpectedly for %s", action)


def _publish_picker_projection(
    provider_name: str, accounts: list, accounts_ok: bool, permission_stage_ok: bool
) -> None:
    """Publish the picker projection, or record why not. Never raises into the sync (spec §4.2)."""
    try:
        if not accounts_ok or not permission_stage_ok:
            note_publication_skipped(provider_name, "stage_failed")
        elif not accounts:
            note_publication_skipped(provider_name, "empty")
        else:
            publish_picker_projection(provider_name, [account["account_id"] for account in accounts])
    except Exception as e:
        logger.error("picker_projection hook failed provider=%s exception_class=%s", provider_name, type(e).__name__)


def _sync_lane_provider(entry, provider, failures: list) -> tuple[list, dict | None, dict | None, bool]:
    """Fetch accounts and users through the lane under one deadline, then write; nothing is written on a fetch failure.

    Returns (accounts, account_result, user_result, roles_ok).
    """
    deadline_ms = int((time.time() + LANE_SYNC_DEADLINE_SECONDS) * 1000)
    # getattr: a bare entry without the field (older fakes) keeps the default of syncing users.
    users_sync = getattr(entry, "users_sync", True)
    accounts: list = []
    users: list = []
    fetch_ok = True
    try:
        accounts = provider.list_accounts(deadline_ms)
    except Exception as e:
        logger.error("Account fetch failed provider=%s error_class=%s", entry.id, type(e).__name__)
        failures.append(("accounts", e))
        fetch_ok = False
    if users_sync:
        try:
            users = provider.list_users(deadline_ms)
        except Exception as e:
            logger.error("User fetch failed provider=%s error_class=%s", entry.id, type(e).__name__)
            failures.append(("users", e))
            fetch_ok = False
    if not fetch_ok:
        return [], None, None, False

    account_result = user_result = None
    try:
        account_result = sync_accounts(entry.id, accounts)
        logger.info(
            f"Account sync complete [{entry.id}]: "
            f"added={account_result['added']} updated={account_result['updated']} deleted={account_result['deleted']}"
        )
    except Exception as e:
        logger.error("Account sync failed provider=%s error_class=%s", entry.id, type(e).__name__)
        failures.append(("accounts", e))
        return [], None, None, False
    if users_sync:
        try:
            user_result = sync_users(get_table_name(users_table_logical_name(entry)), users)
            logger.info(
                f"User sync complete [{entry.id}]: upserted={user_result['upserted']} deleted={user_result['deleted']}"
            )
        except Exception as e:
            logger.error("User sync failed provider=%s error_class=%s", entry.id, type(e).__name__)
            failures.append(("users", e))
    try:
        applier = LANE_ROLE_CATALOG_APPLIERS.get(entry.id)
        if applier is None:
            logger.error("sync.role_catalog_skipped provider=%s reason=no role catalog applier registered", entry.id)
            raise LookupError(f"no role catalog applier registered for lane {entry.id}")
        applier(entry, get_config_value(permission_config_key(entry)) or {})
    except Exception as e:
        logger.error("Role sync failed provider=%s error_class=%s", entry.id, type(e).__name__)
        failures.append(("role_catalog", e))
        return accounts, account_result, user_result, False
    return accounts, account_result, user_result, True


def sync_accounts_for_all_providers(remaining_ms: Callable[[], int] | None = None) -> None:
    """Fetch accounts and users from each cloud provider and sync to DynamoDB.

    Each provider is handled independently — an exception in one does not
    abort the others. Account sync and user sync are also independent per
    provider. Results are logged at INFO level. Exactly one audit event
    (sync.completed or sync.failed) is emitted per provider per run.

    remaining_ms: the Lambda clock; a provider is skipped, audited sync.failed stage=deadline,
    when fewer than 60 s remain at its start.
    """
    run_started = time.monotonic()
    listing_failed_providers = 0
    # Lane providers go last so a slow or failing lane never delays the shared providers' sync.
    for entry in sorted(all_providers(), key=lambda e: e.lane is not None):
        provider_name = entry.id
        if not is_enabled_entry(entry):
            logger.info("sync.skipped provider=%s reason=provider_disabled", provider_name)
            continue
        if remaining_ms is not None:
            left_ms = remaining_ms()
            if left_ms < SYNC_PROVIDER_START_RESERVE_MS:
                logger.error("sync.deadline_skipped provider=%s remaining_ms=%d", provider_name, left_ms)
                _emit_sync_audit(
                    "sync.failed",
                    provider_name,
                    {"stage": "deadline", "error_class": None, "error_code": None, "failed_stages": ["deadline"]},
                )
                continue
        provider_started = time.monotonic()
        try:
            provider = get_provider(provider_name)
        except Exception as e:
            logger.error("Failed to instantiate provider=%s error_class=%s", provider_name, type(e).__name__)
            _emit_sync_audit(
                "sync.failed",
                provider_name,
                {
                    "stage": "provider_init",
                    "error_class": type(e).__name__,
                    "error_code": getattr(e, "error_code", None),
                    "failed_stages": ["provider_init"],
                },
            )
            continue

        failures = []
        account_result = None
        user_result = None
        catalog_result = None
        accounts = []
        accounts_ok = False
        permission_stage_ok = True

        if entry.lane is not None:
            accounts, account_result, user_result, roles_ok = _sync_lane_provider(entry, provider, failures)
            accounts_ok = account_result is not None
            permission_stage_ok = roles_ok
        else:
            try:
                accounts = provider.list_accounts()
                account_result = sync_accounts(provider_name, accounts)
                logger.info(
                    f"Account sync complete [{provider_name}]: "
                    f"added={account_result['added']} updated={account_result['updated']} "
                    f"deleted={account_result['deleted']}"
                )
                if accounts:
                    rows = len(accounts)
                    logger.info("sync.account_count provider=%s rows=%d", provider_name, rows)
                    if rows >= ACCOUNT_COUNT_WARN_ROWS and not is_enabled(PROJECTION_FLAG):
                        logger.warning(
                            "sync.account_count_high provider=%s rows=%d limit=%d",
                            provider_name,
                            rows,
                            ACCOUNT_COUNT_WARN_ROWS,
                        )
                accounts_ok = True
            except Exception as e:
                logger.error("Account sync failed provider=%s error_class=%s", provider_name, type(e).__name__)
                failures.append(("accounts", e))

            try:
                users = provider.list_users()
                table_name = get_table_name(users_table_logical_name(entry))
                user_result = sync_users(table_name, users)
                logger.info(
                    f"User sync complete [{provider_name}]: "
                    f"upserted={user_result['upserted']} deleted={user_result['deleted']}"
                )
            except Exception as e:
                logger.error("User sync failed provider=%s error_class=%s", provider_name, type(e).__name__)
                failures.append(("users", e))

        pool_account_ids: frozenset[str] = frozenset()
        pool_stage_ok = True
        if provider_name == "aws":
            try:
                pool_account_ids, tag_failures = _sync_sandbox_pool(provider, entry)
                failures.extend(tag_failures)
            except Exception as e:
                logger.error("Sandbox pool stage failed provider=%s error_class=%s", provider_name, type(e).__name__)
                failures.append(("sandbox_pool", e))
                permission_stage_ok = False
                pool_stage_ok = False

        leased_account_ids: frozenset[str] = frozenset()
        if provider_name == "aws" and pool_stage_ok and pool_account_ids:
            # No pool accounts, nothing to open: skip the lease read entirely.
            try:
                leased_account_ids = _leased_account_ids()
            except Exception as e:
                # Fail closed for the catalog: with no leased set every pool account stays closed.
                logger.error("Sandbox lease read failed provider=%s error_class=%s", provider_name, type(e).__name__)
                failures.append(("sandbox_leases", e))

        if entry.family == "aws" and pool_stage_ok:
            try:
                permission_sets = sync_aws_permission_sets(provider, entry)
                if permission_sets:
                    apply_aws_available_roles(
                        set(permission_sets.keys()),
                        entry,
                        pool_account_ids=pool_account_ids,
                        leased_account_ids=leased_account_ids,
                    )
            except Exception as e:
                logger.error("Permission set sync failed provider=%s error_class=%s", provider_name, type(e).__name__)
                failures.append(("permission_sets", e))
                permission_stage_ok = False

        if entry.family in ROLE_CATALOG_DURATION_HOURS and is_enabled(ROLE_CATALOG_FLAG):
            try:
                catalog_result = sync_provider_role_catalog(provider, entry)
            except Exception as e:
                logger.error("Role catalog sync failed provider=%s error_class=%s", provider_name, type(e).__name__)
                failures.append(("role_catalog", e))
                permission_stage_ok = False
            # Added names are announced inside sync_provider_role_catalog; this covers a removal alone.
            if catalog_result and catalog_result["removed"] and not catalog_result["announced"]:
                _alert_removed_roles(provider_name, catalog_result)

        if is_enabled(PROJECTION_FLAG):
            _publish_picker_projection(provider_name, accounts, accounts_ok, permission_stage_ok)

        if any(name in ("accounts", "users") for name, _ in failures):
            listing_failed_providers += 1
        if failures:
            stage, error = failures[0]
            _emit_sync_audit(
                "sync.failed",
                provider_name,
                {
                    "stage": stage,
                    "error_class": type(error).__name__,
                    "error_code": getattr(error, "error_code", None),
                    "failed_stages": [name for name, _ in failures],
                },
            )
        else:
            _emit_sync_audit(
                "sync.completed",
                provider_name,
                {
                    "accounts": account_result or {},
                    "users": user_result or {},
                },
            )
        logger.info(
            "sync.provider_duration provider=%s duration_ms=%d",
            provider_name,
            (time.monotonic() - provider_started) * 1000,
        )
    if listing_failed_providers:
        # One line per run: the sync-listing-failed alarm counts runs, not failing providers or log lines.
        logger.error("sync.run_listing_failed providers=%d", listing_failed_providers)
    duration_ms = (time.monotonic() - run_started) * 1000
    logger.info("sync.run_duration duration_ms=%d", duration_ms)
    if remaining_ms is not None and remaining_ms() < SYNC_HEADROOM_WARN_MS:
        logger.warning("sync.run_slow duration_ms=%d remaining_ms=%d", duration_ms, remaining_ms())
