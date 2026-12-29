"""Picker data: accounts and the role catalog. Read-only, no business logic.

Both endpoints are reference-data reads with no per-user row scoping -- unlike
``requests.py``/``grants.py``/``audit.py`` there is no ``next_token`` here.
``dynamo.get_accounts_by_provider`` runs its own internal pagination loop
(``src/services/dynamo.py``) and returns the COMPLETE set for a provider with
no ``LastEvaluatedKey`` surfaced to the caller, so there is nothing to build a
resume cursor from. Given that, ``limit``-based truncation with a null
``next_token`` would be a genuine data-loss bug: it looks EXACTLY like the "no
more results" signal ``requests.py``/``grants.py``/``audit.py`` train clients
to trust, while actually dropping rows off the end of the list. So this module
never cuts a page -- it returns the full set every time. ``next_token`` is
always ``None`` and is kept only so the response shape matches the other list
endpoints and the sibling routers' calling convention (a client that always
loops on ``next_token`` stays correct here too, it just exits after one page).

**Authorization.** The two PICKER endpoints (``/v1/accounts``, ``/v1/roles``)
are open to any authenticated caller (``CurrentPrincipal``, not
``AdminPrincipal``). This is picker data with no per-user secrets, and per spec
any authenticated user may create a request -- which means the account/role
pickers must resolve for non-admins too, or the Slack UX (and this API's
equivalent) cannot function.

``/v1/admin/permissions`` (Task 16b) is the exception and is
``AdminPrincipal``-gated. It is not picker data: it is the UNFILTERED
policy-authoring vocabulary, which by definition shows every permission
regardless of who is asking. Exposing that to any authenticated caller would
publish the full permission surface of every provider to a user who may
request almost none of it -- and the route's whole reason for existing is that
it must NOT be narrowed to the caller.

**Role source.** Without ``account``, roles are the de-duplicated union of
``available_roles[].name`` across ``get_accounts_by_provider(provider)``,
filtered by eligibility without an account. With ``account``, roles come only
from that account's validated catalog and are filtered by eligibility for that
account. An unknown account or invalid catalog returns no roles. In both modes
metadata comes from the provider-wide union; there is no separate roles table.

**Accounts without a usable role catalog are excluded, not merely
included-with-an-empty-list.** ``src/handlers/options.py`` (the Slack account
picker) runs every candidate through
``revocation.validate_account_role_catalog``, which fails closed on a missing
or empty ``available_roles`` (``missing_roles``). An account that fails that
check cannot have a request submitted against it -- offering it here would be
a picker entry that is a dead end in the real submission flow. So this
endpoint applies the same non-empty-``available_roles`` gate before an account
is listed. A row missing ``account_id`` (or with a non-string/blank one) is
separately skipped as unusable data, never fatal to the whole response.
"""

import logging
from decimal import Decimal
from typing import Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel

from src.api.auth import Principal, admin_or_role
from src.api.deps import CurrentPrincipal
from src.api.errors import ApiError
from src.api.schemas import (
    AccountListResponse,
    AccountSummary,
    RoleListResponse,
    RoleSummary,
    SandboxAccountLabel,
)
from src.core.config import configured_permission_names
from src.core.azure import AZURE_PROVIDERS, RULE_TIMED_ROLES, clamp_azure_role
from src.core.azure_config import azure_role_config
from src.core.gcp import clamp_gcp_role
from src.core.gcp_config import gcp_role_config
from src.core.oci import clamp_oci_role
from src.core.policies import eligible_permissions
from src.core.requestable import azure_picker_hours, requestable_permissions
from src.core.sandbox import leases
from src.core.provider_registry import enabled_ids, get as get_provider_entry, registered_ids
from src.services.dynamo import get_accounts_by_provider
from src.services.notifications import format_account_label, resolve_account_name

logger = logging.getLogger(__name__)
router = APIRouter(tags=["catalog"])

# Known provider names for filter validation. Only enabled clouds appear in
# the account and role pickers. Repository discovery has its own endpoint.
SUPPORTED_PROVIDERS: tuple[str, ...] = registered_ids() + ("github",)


def _as_int(value) -> Optional[int]:
    """``duration_hours`` as a plain int, tolerating DynamoDB's own type.

    ``Table.query`` (boto3 resource API) deserializes every numeric attribute
    as ``decimal.Decimal``, never ``int``/``float`` -- ``available_roles[].
    duration_hours`` arrives as a ``Decimal`` in production even though test
    fixtures typically hand it a plain ``int``. ``revocation._positive_integer``
    branches on the same ``Decimal`` case for the same reason. Booleans are
    excluded because ``isinstance(True, int)`` is ``True`` in Python and a
    stray ``True``/``False`` is not a duration.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, Decimal) and value.is_finite() and value == value.to_integral_value():
        return int(value)
    return None


def _has_usable_role_catalog(account: dict) -> bool:
    """Mirrors options.py's picker gate: a non-empty available_roles list.

    Does not fully replay ``validate_account_role_catalog`` (that also checks
    ``cloud_provider`` field consistency and per-role shape, which is
    provider-policy validation the route body must not perform) -- narrowly
    the property that makes an account listable at all versus a dead end.
    """
    roles = account.get("available_roles")
    return isinstance(roles, list) and len(roles) > 0


def _account_summary(
    provider_name: str, account_id: str, account: dict, sandbox: Optional[SandboxAccountLabel] = None
) -> AccountSummary:
    name = resolve_account_name(account, account_id)
    return AccountSummary(
        account_id=account_id,
        account_name=name,
        provider=provider_name,
        label=format_account_label(name, account_id, provider_name),
        sandbox=sandbox,
    )


def _validated_providers(provider: Optional[str]) -> tuple[str, ...]:
    available = enabled_ids()
    if provider is None:
        return available
    if provider not in SUPPORTED_PROVIDERS:
        raise ApiError(
            "invalid_filter",
            f"Unknown provider '{provider}'; expected one of {', '.join(available)}",
            422,
        )
    # GitHub uses the separate repository catalog. Disabled providers may
    # still have records for cleanup, but never offer them for new access.
    return (provider,) if provider in available else ()


_ACCOUNTS_DESCRIPTION = """\
List accounts for the request pickers, across one provider or all of them.

**Not paginated -- this is always the complete set.** `get_accounts_by_provider`
already returns every matching row for a provider with no `LastEvaluatedKey`
surfaced to build a resume cursor from, so there is no `limit` parameter here:
a `limit` that silently truncated the response would leave `next_token: null`
looking exactly like "you have reached the end" while actually dropping rows.
`next_token` is present only to match the other list endpoints' response shape
and is always `null`.

Only accounts with a non-empty `available_roles` catalog are listed -- the
same gate the Slack account picker applies (`validate_account_role_catalog`).
An account with no usable roles cannot have a request submitted against it, so
it is excluded rather than returned as a dead end.
"""


@router.get(
    "/v1/accounts",
    response_model=AccountListResponse,
    summary="List accounts for the request pickers",
    description=_ACCOUNTS_DESCRIPTION,
)
def list_accounts(
    principal: CurrentPrincipal,
    provider: Optional[str] = None,
    search: Optional[str] = None,
) -> AccountListResponse:
    items: list[AccountSummary] = []
    pool_rows: list[tuple[str, str, dict]] = []
    for provider_name in _validated_providers(provider):
        # get_accounts_by_provider already matches name AND 12-digit id (dynamo.py),
        # which keeps API search behavior identical to the Slack picker.
        for account in get_accounts_by_provider(provider_name, search):
            account_id = account.get("account_id")
            if not isinstance(account_id, str) or not account_id:
                logger.warning("Skipping account row without an account_id")
                continue
            if not _has_usable_role_catalog(account):
                # Same gate the Slack picker applies: an account with no
                # usable role catalog is not a valid request target.
                continue
            if account.get("sandbox_pool") is True:
                # A pool account is listed only while a lease holds it (below).
                pool_rows.append((provider_name, account_id, account))
                continue
            items.append(_account_summary(provider_name, account_id, account))
    if pool_rows:
        labels = leases.sandbox_labels(account_id for _, account_id, _ in pool_rows)
        show_holder = principal.actor_type == "oauth_user" and principal.first_party and not principal.agent_context
        items.extend(
            _account_summary(
                provider_name,
                account_id,
                account,
                SandboxAccountLabel(
                    holder_email=labels[account_id]["holder_email"] if show_holder else None,
                    expires_at=labels[account_id]["expires_at"],
                ),
            )
            for provider_name, account_id, account in pool_rows
            if account_id in labels
        )
    items.sort(key=lambda a: (a.provider, a.account_name.casefold()))
    # See module docstring / _ACCOUNTS_DESCRIPTION: there is no `limit` here.
    # Truncating and still returning next_token=None would be indistinguishable
    # from "no more results" while actually dropping rows, so the full set is
    # always returned.
    return AccountListResponse(items=items, next_token=None)


def _role_catalog(provider_name: str) -> dict[str, RoleSummary]:
    """``{name: RoleSummary}`` for one provider, de-duplicated, UNFILTERED.

    Extracted from ``list_roles`` (Task 16b) so the admin authoring catalog
    below shares the exact collection this picker reads instead of a second
    copy that could drift from it. ``list_roles`` uses it for metadata in both
    modes; without ``account`` it also supplies candidates for global-rule
    eligibility, while with ``account`` candidates come from that account's
    validated catalog.

    Deliberately contains NO eligibility step of its own -- the one caller
    that filters does so at its own call site, so the admin route can reuse
    this and get the full catalog by construction rather than by remembering
    to pass a flag.
    """
    by_name: dict[str, RoleSummary] = {}
    # GitHub is a valid filter but has no cloud catalog entry.
    entry = get_provider_entry(provider_name) if provider_name in registered_ids() else None
    azure_config = azure_role_config(entry) if entry and entry.family == "azure" else None
    gcp_ids, gcp_limits = gcp_role_config() if provider_name == "gcp" else ({}, {})
    for acct in get_accounts_by_provider(provider_name):
        roles = acct.get("available_roles")
        if not isinstance(roles, list):
            continue
        for role in roles:
            if not isinstance(role, dict):
                continue
            name = role.get("name")
            if not isinstance(name, str) or not name:
                continue
            duration_hours = _as_int(role.get("duration_hours"))
            if provider_name == "oci":
                # Every OCI role shares the flat 12h ceiling; per-role times come from workflows, which can only shorten it.
                clamped = clamp_oci_role(
                    str(acct.get("account_id")), {**role, "duration_hours": duration_hours or 10**9}
                )
                if clamped is None:
                    continue
                duration_hours = clamped["duration_hours"]
                if name in by_name:
                    seen = by_name[name].duration_hours
                    if seen is None or duration_hours < seen:
                        by_name[name].duration_hours = duration_hours
                    continue
            elif provider_name == "gcp":
                clamped = clamp_gcp_role({**role, "duration_hours": duration_hours or 10**9}, gcp_ids, gcp_limits)
                if clamped is None:
                    continue
                duration_hours = clamped["duration_hours"]
                if name in by_name:
                    continue
            elif azure_config is not None:
                if name in by_name or role.get("time_limited") is not True or not duration_hours or duration_hours < 0:
                    continue
                clamped = clamp_azure_role({**role, "duration_hours": duration_hours}, *azure_config)
                if clamped is None:
                    continue
                duration_hours = clamped["duration_hours"]
            elif name in by_name:
                continue
            by_name[name] = RoleSummary(
                name=name,
                provider=provider_name,
                time_limited=bool(role.get("time_limited")),
                duration_hours=duration_hours,
            )
    return by_name


def _oci_account_hours(account_id: str) -> dict[str, int]:
    """Role name -> clamped duration for one OCI account's own catalog."""
    hours: dict[str, int] = {}
    for acct in get_accounts_by_provider("oci"):
        if acct.get("account_id") != account_id or not isinstance(acct.get("available_roles"), list):
            continue
        for role in acct["available_roles"]:
            if not isinstance(role, dict) or not isinstance(role.get("name"), str):
                continue
            clamped = clamp_oci_role(
                account_id, {**role, "duration_hours": _as_int(role.get("duration_hours")) or 10**9}
            )
            if clamped is not None:
                hours[role["name"]] = clamped["duration_hours"]
    return hours


_ROLES_DESCRIPTION = """\
Role catalog for a single provider. Without `account`, returns the
de-duplicated provider-wide union of `available_roles[].name`, filtered by
eligibility without an account. With `account`, returns only that account's
validated catalog, filtered by eligibility for that account. An unknown
account or invalid catalog returns empty items, with no fallback. Role metadata
comes from the provider-wide union in both modes, so duplicate names use the
first matching account's metadata.

**Ineligible roles are hidden, but this is UX, not the boundary.** A role this
caller is not eligible to request under an active eligibility policy is
omitted; the submit-time check (`core.policies.check_eligibility`) still runs
and is what actually refuses a hand-crafted request for a hidden role,
whether or not that role ever appeared here.

The no-account mode consults only the GLOBAL policy for each permission, so a
role restricted only at the per-account level still appears here. In account
mode, eligibility includes the supplied account. The submit-time check remains
authoritative in both modes.

Not paginated -- see `GET /v1/accounts` for why.
"""


class AdminPermission(BaseModel):
    """One policy-authorable permission name.

    Deliberately NOT ``RoleSummary``. ``time_limited``/``duration_hours`` are
    properties of an ``available_roles`` entry, and a CONFIG-declared
    permission (the only kind alicloud has) has neither -- emitting defaults
    for them would report ``time_limited: false`` as if it were a fact about
    the permission rather than an absence of data. Policy authoring needs the
    name and the provider and nothing else.
    """

    provider: str
    name: str


class AdminPermissionListResponse(BaseModel):
    items: list[AdminPermission]
    #: Always null. Reference data, same as the two routes above.
    next_token: Optional[str] = None


_ADMIN_PERMISSIONS_DESCRIPTION = """\
The COMPLETE permission catalog for policy authoring — **admin only, and
filtered by nothing**.

**Why this is not `GET /v1/roles`.** That route is eligibility-filtered (Task
11) and deliberately so: it feeds a REQUEST picker, where a role the caller
cannot request is noise. But an admin authoring a policy is writing the rule
that decides eligibility — sourcing their vocabulary from a filtered list
would make a permission un-policyable the moment the admin themselves became
ineligible for it. So this route applies no policy of any kind, and the
`(provider, permission)` pairs it returns are exactly the ones
`POST /v1/policies` accepts.

**The catalog is a UNION of two vocabularies.** Per-account
`available_roles[].name` (what `/v1/roles` reads) plus the CONFIG-declared
names (`role_config_ids` / `alicloud_access_config_ids` /
`aws_permission_set_ids`), which is the same vocabulary the Slack permission
dropdown offers. The union is what makes **alicloud** usable: its accounts
carry no `available_roles` at all, so an `available_roles`-only catalog is
empty for that provider — the exact gap this route exists to close.

`provider` is OPTIONAL here (unlike on `/v1/roles`, where it is required):
one call returns every provider, so a policy dialog can build its whole
per-provider vocabulary without a request per provider.

Not paginated — `next_token` is always `null`.
"""


@router.get(
    "/v1/admin/permissions",
    response_model=AdminPermissionListResponse,
    summary="Unfiltered permission catalog for policy authoring",
    description=_ADMIN_PERMISSIONS_DESCRIPTION,
)
def list_admin_permissions(
    principal: Principal = Depends(admin_or_role("GET /v1/admin/permissions")), provider: Optional[str] = None
) -> AdminPermissionListResponse:
    # NO eligibility call, by construction -- see the description above. This
    # route needs none of core.policies: it authors the vocabulary that
    # policies are written against, and never evaluates one.
    items: list[AdminPermission] = []
    for provider_name in _validated_providers(provider):
        names = set(_role_catalog(provider_name))
        # The config vocabulary, via the src/core reader (src/api/ may not
        # reach get_config_value directly, nor import src/handlers/). Fails
        # soft to an empty set, so an unavailable config row degrades this to
        # the available_roles names rather than 500ing the authoring UI.
        names |= configured_permission_names(provider_name)
        items.extend(AdminPermission(provider=provider_name, name=name) for name in names)
    items.sort(key=lambda p: (p.provider, p.name.casefold()))
    return AdminPermissionListResponse(items=items, next_token=None)


@router.get(
    "/v1/roles", response_model=RoleListResponse, summary="Role catalog for a provider", description=_ROLES_DESCRIPTION
)
def list_roles(principal: CurrentPrincipal, provider: str, account: Optional[str] = None) -> RoleListResponse:
    available = _validated_providers(provider)
    if not available:
        return RoleListResponse(items=[], next_token=None)
    (provider_name,) = available

    by_name = _role_catalog(provider_name)
    # Picker filtering only -- see module/description docstrings. The scoped
    # helper includes account-specific eligibility; the no-account branch
    # uses global-rule eligibility. Neither branch resolves policy here.
    # `principal.email` is present by construction for every
    # authenticated caller (human email or a key's owner_email), but an
    # unresolvable/blank one is handled fail-closed INSIDE
    # eligible_permissions -- it is never special-cased here.
    if account:
        names = requestable_permissions(principal.email, provider_name, account)
        items = []
        for name in names:
            role = by_name.get(name)
            if role is None:
                logger.warning(
                    "Role %s for provider %s account %s is missing from the provider catalog; omitting it",
                    name,
                    provider_name,
                    account,
                )
                continue
            items.append(role)
        if provider_name == "oci":
            # Both views show the clamped catalog hours (flat 12h ceiling; workflows can only shorten per role).
            own = _oci_account_hours(account)
            items = [r.model_copy(update={"duration_hours": own[r.name]}) if r.name in own else r for r in items]
    else:
        survivors = eligible_permissions(principal.email, provider_name, account, sorted(by_name))
        items = [by_name[name] for name in survivors]
    if provider_name in AZURE_PROVIDERS and any(role.name in RULE_TIMED_ROLES for role in items):
        hours = azure_picker_hours(principal.email, provider_name, account, [role.name for role in items])
        visible = []
        for role in items:
            if role.name in RULE_TIMED_ROLES:
                if role.name not in hours:
                    continue
                role = role.model_copy(update={"duration_hours": min(role.duration_hours, hours[role.name])})
            visible.append(role)
        items = visible
    items.sort(key=lambda r: r.name.casefold())
    return RoleListResponse(items=items, next_token=None)
