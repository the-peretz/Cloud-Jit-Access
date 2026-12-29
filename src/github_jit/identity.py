"""Task 14: verified SAML IDENTITY sync and resolution.

Spec section 5, in full, is this module's specification:

    Read GitHub organization-linked SAML external identities and bind the
    verified corporate identity to immutable GitHub user ID. Verify
    JumpCloud's actual NameID/attribute configuration in the test
    organization; SSO alone does not prove that NameID equals the corporate
    email. No public-profile email matching or username guessing. Missing,
    duplicate, stale, inactive, or conflicting mapping blocks grants with an
    actionable identity-resolution error. No manual self-service override.

**THE QUERY IS TASK 1'S, PLUS ONE FIELD.** ``SAML_IDENTITIES_QUERY`` is
imported from ``src/github_jit/saml_query.py``. Task 1's probe proved that
document against the real API shape; ``organization.databaseId`` was added
afterwards for the organization binding below and was verified against live
GitHub on 2026-11-11 (probe: status ok, saml_mapping ``mapped``). It reads
``organization.samlIdentityProvider.externalIdentities`` for ``guid``,
``samlIdentity.nameId`` and ``user.id``/``databaseId``/``login``. That module
holds the ONE definition and ``scripts/github_jit_probe.py`` imports it from
there, so a second, subtly different query -- exactly what the brief forbids
("Do not invent a second one") -- cannot exist rather than being asserted not
to. It used to be the other way round (this module imported from ``scripts/``),
which made the deployed Lambda fail at init because the image copies only
``src/``; see that module's docstring and
``tests/github_jit/test_src_imports.py``.

**WHAT THIS MODULE REFUSES TO DO.** There is no forward NameID-to-user guess,
no public-profile email lookup, no username derivation, no ``scimIdentity``
fallback, and no override parameter on any resolution function (pinned by
``test_there_is_no_override_parameter_anywhere_in_resolution``, which reads
the real signatures). ``nameId`` matching is EXACT with no normalization: a
case fold or domain rewrite here would answer "does NameID equal the
corporate email in this organization?" by assumption, and that question is
Task 24's live gate against JumpCloud's actual configuration.

**BLOCKING IS THE DEFAULT.** Every non-unique, non-active, non-fresh or
non-complete condition yields a ``blocked_reason``, never a best guess:

| condition | reason |
|---|---|
| no identity carries this corporate identity | ``identity_not_linked`` |
| two identities carry the same ``nameId`` | ``duplicate_name_id`` |
| one ``databaseId`` appears on two identities | ``duplicate_user_identity`` |
| the identity's ``user`` is ``null`` (deprovisioned/unlinked) | ``identity_inactive`` |
| the snapshot is older than the picker bound | ``identity_snapshot_stale`` |
| the enumeration did not complete | ``identity_enumeration_incomplete`` |
| the response describes a different organization | ``organization_login_mismatch`` |

**STALE vs FRESH, BY TYPE.** ``IdentitySnapshot``/``VerifiedIdentity`` are
picker data bounded by ``config.picker_cache_max_age_seconds``.
``resolve_identity_fresh`` returns ``FreshIdentityResolution`` -- a different
class, carrying no ``published_at`` -- and takes a ``client``, not a store, so
it cannot read the cache even by accident. Create-time authorization therefore
cannot be handed picker data: it is the wrong type.

**ONE SET OF RULES.** The snapshot path and the fresh path both call
``_resolve`` over a list of identities. The fresh path is not a second, laxer
implementation of the blocking conditions.
"""

from __future__ import annotations

import dataclasses
import enum
import logging
from datetime import UTC, datetime

from src.github_jit.catalog import (
    CATALOG_POINTER_PK,
    IDENTITY_POINTER_SK,
    CatalogStore,
    SnapshotIncomplete,
    SnapshotLayout,
    assert_layouts,
    existing_snapshot_pointer,
    prune_generations,
    read_current_pointer,
    split_retained_generations,
)
from src.github_jit.client import CallOutcome, GitHubApiClient, GraphQLPage
from src.github_jit.config import GitHubJitConfig
from src.github_jit.saml_query import SAML_IDENTITIES_QUERY

logger = logging.getLogger(__name__)

#: GraphQL page size is fixed inside the query document (``first: 100``); the
#: cursor is supplied per page by Task 12's ``paginate_graphql``.


class IdentitySyncOutcome(str, enum.Enum):
    """``NO_SAML_PROVIDER`` is its own member, not a failure.

    ``samlIdentityProvider: null`` is a COMPLETE and correct answer: SSO is
    not configured for this organization. It is not an incomplete
    enumeration, and it is not an empty identity set either -- publishing an
    empty set would let a later reader treat "SSO is off" as "this person has
    no identity", which is a much less actionable message. So nothing is
    published and the outcome names the actual condition, which is what an
    operator has to fix.
    """

    PUBLISHED = "published"
    FAILED_INCOMPLETE = "failed_incomplete"
    FAILED_PUBLICATION = "failed_publication"
    NO_SAML_PROVIDER = "no_saml_provider"


@dataclasses.dataclass(frozen=True)
class VerifiedIdentity:
    """One published identity row. PICKER DATA.

    ``github_user_id`` is the immutable numeric ``databaseId`` as a string --
    the thing every authorization decision keys on. ``github_login`` is
    presentation only and changes when the user renames.

    ``active`` is False for a node whose ``user`` is ``null``. The node is
    KEPT rather than dropped, because "this corporate identity is linked to a
    GitHub account that no longer exists" is a different, more actionable
    message than "this corporate identity is not linked at all".
    """

    name_id: str
    guid: str
    github_user_id: str | None
    github_node_id: str | None
    github_login: str | None
    active: bool

    def to_item(self, *, layout: SnapshotLayout, generation: int) -> dict:
        return {
            "pk": layout.snapshot_pk(generation),
            "sk": f"IDENTITY#{self.guid}",
            "name_id": self.name_id,
            "guid": self.guid,
            "github_user_id": self.github_user_id,
            "github_node_id": self.github_node_id,
            "github_login": self.github_login,
            "active": self.active,
        }

    @classmethod
    def from_item(cls, item: dict) -> VerifiedIdentity:
        user_id = item.get("github_user_id")
        return cls(
            name_id=str(item.get("name_id") or ""),
            guid=str(item.get("guid") or ""),
            github_user_id=None if user_id is None else str(user_id),
            github_node_id=None if item.get("github_node_id") is None else str(item["github_node_id"]),
            github_login=None if item.get("github_login") is None else str(item["github_login"]),
            active=bool(item.get("active")),
        )


@dataclasses.dataclass(frozen=True)
class ResolvedIdentity:
    """The result of resolving one corporate identity from a SNAPSHOT."""

    blocked_reason: str | None
    github_user_id: str | None = None
    github_node_id: str | None = None
    github_login: str | None = None


@dataclasses.dataclass(frozen=True)
class FreshIdentityResolution:
    """The result of resolving one corporate identity by a LIVE call.

    A DISTINCT TYPE from ``ResolvedIdentity`` and from ``VerifiedIdentity``:
    create-time identity/membership must use fresh provider checks rather than
    the 600-second picker cache, and having the fresh answer be its own class
    (with ``fresh = True`` and no ``published_at``) means a snapshot value
    cannot be substituted for it silently.
    """

    blocked_reason: str | None
    github_user_id: str | None = None
    github_node_id: str | None = None
    github_login: str | None = None
    fresh: bool = True


@dataclasses.dataclass(frozen=True)
class IdentityEnumerationResult:
    complete: bool
    identities: tuple[VerifiedIdentity, ...] = ()
    reason: str | None = None
    saml_provider_present: bool = True


@dataclasses.dataclass(frozen=True)
class IdentitySnapshot:
    generation: int
    published_at: datetime
    item_count: int
    organization_id: str
    identities: tuple[VerifiedIdentity, ...]

    def is_stale(self, *, now: datetime, config: GitHubJitConfig) -> bool:
        """Bounded by ``picker_cache_max_age_seconds``, read from config and
        never restated as a literal."""
        return (now - self.published_at).total_seconds() > config.picker_cache_max_age_seconds


@dataclasses.dataclass(frozen=True)
class IdentitySyncResult:
    outcome: IdentitySyncOutcome
    generation: int | None = None
    item_count: int = 0
    reason: str | None = None


# ---------------------------------------------------------------------------
# Enumeration
# ---------------------------------------------------------------------------


#: The refusal a response describing an organization other than the configured
#: one produces. Distinct from every enumeration failure, because the operator
#: action is different: reconcile the entry's ``login`` with its
#: ``organization_id`` in ``GITHUB_ORGANIZATIONS``, rather than retry.
ORGANIZATION_MISMATCH = "organization_login_mismatch"


class _NoSamlProvider(Exception):
    """``samlIdentityProvider: null`` -- raised out of the extract callback so
    Task 12's walk surfaces it, then translated to a distinct outcome. Not a
    transport error and not an empty page."""


class _OrganizationMismatch(Exception):
    """The response's ``organization.databaseId`` is not the configured one."""


class _IdentityExtractor:
    """Task 12's ``extract`` callback, bound to the CONFIGURED organization.

    **WHY A CLASS AND NOT A FUNCTION.** The walk catches every exception the
    callback raises and collapses it to ``malformed_response`` (see
    ``client.paginate_graphql``), so a mismatch raised from here is otherwise
    indistinguishable from an unreadable body -- and would be reported as a
    transport failure an operator retries forever, or worse, be re-probed and
    have the OTHER organization's SAML state choose the reason. The instance
    therefore records ``mismatch_seen`` as a side channel the caller reads
    back after the walk returns.

    **THE BINDING ITSELF.** ``organization(login: $organizationLogin)`` scopes
    the request by a MUTABLE login. ``organization_login`` and
    ``organization_id`` are independent environment reads
    (``src/app_github_sync.py::_resolve_scope``), so a typo or post-rename
    drift makes them name different organizations; without this comparison,
    whatever the response describes publishes under the configured
    organization's pointer. ``catalog.py::_record_from_payload`` already makes
    the equivalent check on ``owner.id``; this is the identity lane's.

    Whether an installation token scoped to one organization can actually read
    another organization's ``samlIdentityProvider`` is NOT established -- it
    has not been tested against live GitHub, and nothing here should be read
    as a claim either way. The comparison is made because the code must bind
    what it publishes to the organization it was configured for, which it
    currently does not.

    **FAILS CLOSED.** An absent ``databaseId`` is an UNKNOWN, and an unknown
    organization is not the configured one, so it refuses too. Both sides are
    string-normalised: GraphQL returns the id as a number.
    """

    def __init__(self, *, organization_id: str) -> None:
        self._organization_id = str(organization_id)
        self.mismatch_seen = False
        #: Which branch refused, so the operator gets the RIGHT advice. These
        #: need different actions: a differing id means the two configured
        #: values disagree, but an ABSENT id means the response did not carry
        #: the field at all -- which, since the edited query has not been run
        #: against live GitHub, is a real possibility on the first live run.
        #: Telling that operator to reconcile env vars that are correct would
        #: send them the wrong way.
        self.observed_organization_id: str | None = None

    def __call__(self, data: dict) -> GraphQLPage:
        organization = data.get("organization") or {}
        database_id = organization.get("databaseId")
        if database_id is None or str(database_id) != self._organization_id:
            self.mismatch_seen = True
            self.observed_organization_id = None if database_id is None else str(database_id)
            raise _OrganizationMismatch
        provider = organization.get("samlIdentityProvider")
        if provider is None:
            raise _NoSamlProvider
        connection = provider.get("externalIdentities") or {}
        page_info = connection.get("pageInfo") or {}
        return GraphQLPage(
            nodes=[edge.get("node") or {} for edge in (connection.get("edges") or [])],
            has_next_page=bool(page_info.get("hasNextPage")),
            end_cursor=page_info.get("endCursor"),
        )


def _identity_from_node(node: dict) -> VerifiedIdentity | None:
    """One ``externalIdentities`` node -> a row.

    ``user: null`` is KEPT as an inactive row (see ``VerifiedIdentity.active``).
    A node with no ``nameId`` is dropped: it carries no corporate identity to
    bind, so there is nothing it could ever be looked up by -- and dropping it
    is not an information loss, because no resolution could match it.
    """
    saml = node.get("samlIdentity") or {}
    name_id = saml.get("nameId")
    if not name_id:
        return None
    user = node.get("user")
    if not isinstance(user, dict):
        return VerifiedIdentity(
            name_id=str(name_id),
            guid=str(node.get("guid") or name_id),
            github_user_id=None,
            github_node_id=None,
            github_login=None,
            active=False,
        )
    database_id = user.get("databaseId")
    if database_id is None:
        return VerifiedIdentity(
            name_id=str(name_id),
            guid=str(node.get("guid") or name_id),
            github_user_id=None,
            github_node_id=None,
            github_login=None,
            active=False,
        )
    return VerifiedIdentity(
        name_id=str(name_id),
        guid=str(node.get("guid") or name_id),
        github_user_id=str(database_id),
        github_node_id=str(user.get("id") or ""),
        github_login=str(user.get("login") or ""),
        active=True,
    )


def enumerate_identities(
    *, client: GitHubApiClient, organization_login: str, organization_id: str
) -> IdentityEnumerationResult:
    """Every SAML external identity in the CONFIGURED organization.

    ``organization_login`` builds the request (it is the GraphQL variable) and
    ``organization_id`` binds the answer. BOTH are read from the environment by
    ``src/app_github_sync.py::_resolve_scope`` -- independently, so they can
    disagree -- and neither is ever read from an event. The login alone is not
    a scope: it is mutable, and a login naming a different organization than
    the id would otherwise publish that organization's response under this
    one's pointer. See ``_IdentityExtractor``.
    """
    extractor = _IdentityExtractor(organization_id=organization_id)
    walk = client.paginate_graphql(
        query=SAML_IDENTITIES_QUERY,
        variables={"organizationLogin": organization_login},
        extract=extractor,
    )
    if not walk.complete:
        if extractor.mismatch_seen:
            # BEFORE the provider re-probe: the re-probe asks the same
            # mismatched login again, so letting it run would spend a call to
            # have the other organization's SAML state pick the reason.
            if extractor.observed_organization_id is None:
                # The field was absent, not different. Do NOT tell the operator
                # to reconcile two env vars that may both be correct.
                logger.error(
                    "github_jit.identity.organization_databaseId_absent login=%s configured_organization=%s "
                    "-- the response carried no organization.databaseId; refusing to publish. "
                    "Verify the SAML query document against the live API (scripts/github_jit_probe.py)",
                    organization_login,
                    organization_id,
                )
            else:
                logger.error(
                    "github_jit.identity.organization_mismatch login=%s observed_organization=%s "
                    "configured_organization=%s -- refusing to publish; reconcile "
                    "the login with the organization_id in GITHUB_ORGANIZATIONS",
                    organization_login,
                    extractor.observed_organization_id,
                    organization_id,
                )
            return IdentityEnumerationResult(complete=False, reason=ORGANIZATION_MISMATCH)
        # Task 12 catches the extract callback's exception and reports
        # ``malformed_response``. The no-provider case is distinguished by
        # re-asking cheaply is NOT done here: instead the callback's signal is
        # recovered by re-running the extract over nothing, which is
        # impossible -- so the provider check is repeated on the walk's own
        # reason plus a single probing call below.
        if walk.reason == "malformed_response" and _provider_is_absent(
            client=client, organization_login=organization_login
        ):
            return IdentityEnumerationResult(complete=False, reason="no_saml_provider", saml_provider_present=False)
        logger.error(
            "github_jit.identity.enumeration_incomplete outcome=%s reason=%s status=%s",
            walk.outcome.value,
            walk.reason,
            walk.status,
        )
        return IdentityEnumerationResult(complete=False, reason=walk.reason or "identity_enumeration_incomplete")

    identities = [identity for identity in (_identity_from_node(node) for node in walk.items) if identity is not None]
    return IdentityEnumerationResult(complete=True, identities=tuple(identities))


def _provider_is_absent(*, client: GitHubApiClient, organization_login: str) -> bool:
    """Whether ``samlIdentityProvider`` is genuinely ``null``.

    One extra, read-only GraphQL call, made ONLY on the
    ``malformed_response`` path, so a real malformed body is not mistaken for
    a missing provider (and a missing provider is not mistaken for a malformed
    body -- the more dangerous direction, since it would be reported as a
    transport failure an operator would retry forever).
    """
    result = client.execute_graphql(
        query=SAML_IDENTITIES_QUERY,
        variables={"organizationLogin": organization_login, "after": None},
    )
    if result.outcome is not CallOutcome.SUCCESS or not isinstance(result.data, dict):
        return False
    organization = result.data.get("organization") or {}
    return organization.get("samlIdentityProvider") is None


# ---------------------------------------------------------------------------
# Resolution -- ONE implementation of the blocking rules
# ---------------------------------------------------------------------------


def _resolve(identities, corporate_identity: str) -> tuple[str | None, VerifiedIdentity | None]:
    """The blocking rules, in one place. Returns ``(blocked_reason, identity)``.

    Exact ``nameId`` equality. Duplicate checks run in BOTH directions
    (same corporate identity on two GitHub users; one GitHub user on two
    corporate identities), because either is a conflicting mapping and spec
    section 5 requires an actionable error for ambiguity rather than a pick.
    """
    matches = [identity for identity in identities if identity.name_id == corporate_identity]
    if not matches:
        return "identity_not_linked", None
    if len(matches) > 1:
        return "duplicate_name_id", None
    match = matches[0]
    if not match.active or not match.github_user_id:
        return "identity_inactive", None
    # The reverse direction: this GitHub user linked to more than one
    # corporate identity is equally a conflict, and picking the one we
    # happened to arrive from would authorize under an ambiguous binding.
    sharing_user = [
        identity
        for identity in identities
        if identity.github_user_id == match.github_user_id and identity.guid != match.guid
    ]
    if sharing_user:
        return "duplicate_user_identity", None
    return None, match


def resolve_identity_from_snapshot(
    snapshot: IdentitySnapshot, *, corporate_identity: str, now: datetime, config: GitHubJitConfig
) -> ResolvedIdentity:
    """Resolve from PICKER data. Blocks if the snapshot is stale.

    This is the picker's path. Create time must use
    ``resolve_identity_fresh`` -- and cannot use this one by mistake, because
    the two return different types.
    """
    if snapshot.is_stale(now=now, config=config):
        return ResolvedIdentity(blocked_reason="identity_snapshot_stale")
    reason, match = _resolve(snapshot.identities, corporate_identity)
    if match is None:
        return ResolvedIdentity(blocked_reason=reason)
    return ResolvedIdentity(
        blocked_reason=None,
        github_user_id=match.github_user_id,
        github_node_id=match.github_node_id,
        github_login=match.github_login,
    )


def resolve_identity_fresh(
    *, client: GitHubApiClient, organization_login: str, organization_id: str, corporate_identity: str
) -> FreshIdentityResolution:
    """Resolve by a LIVE provider call. THE create-time path.

    Takes a ``client``, not a store: there is no snapshot in reach, so the
    600-second picker cache cannot be trusted here even by accident.

    An incomplete enumeration blocks (``identity_enumeration_incomplete``): a
    walk that did not finish is not evidence that a corporate identity is
    unlinked, and treating it as such would block or admit on noise.
    """
    enumeration = enumerate_identities(
        client=client, organization_login=organization_login, organization_id=organization_id
    )
    if not enumeration.complete:
        if enumeration.reason == ORGANIZATION_MISMATCH:
            return FreshIdentityResolution(blocked_reason=ORGANIZATION_MISMATCH)
        if not enumeration.saml_provider_present:
            return FreshIdentityResolution(blocked_reason="no_saml_provider")
        return FreshIdentityResolution(blocked_reason="identity_enumeration_incomplete")
    reason, match = _resolve(enumeration.identities, corporate_identity)
    if match is None:
        return FreshIdentityResolution(blocked_reason=reason)
    return FreshIdentityResolution(
        blocked_reason=None,
        github_user_id=match.github_user_id,
        github_node_id=match.github_node_id,
        github_login=match.github_login,
    )


# ---------------------------------------------------------------------------
# Publication -- the same two-phase, generation-based mechanism as the catalog
# ---------------------------------------------------------------------------


def _publish_identity_layout(
    *,
    store: CatalogStore,
    layout: SnapshotLayout,
    identities: tuple[VerifiedIdentity, ...],
    config: GitHubJitConfig,
    now: datetime,
    generation: int,
) -> IdentitySyncResult:
    """The publish sequence for ONE layout: old pointer, empty-overwrite
    guard, stage, publish, status, prune."""
    # Read ONCE, before staging: reused by the empty-enumeration guard and as
    # the basis for the retained-generations history written into the new
    # pointer. A pre-change pointer has no ``previous_generations`` and so
    # prunes nothing on its first run.
    old_pointer = store.read_pointer(IDENTITY_POINTER_SK, layout=layout)

    if not identities and existing_snapshot_pointer(store, IDENTITY_POINTER_SK, layout=layout):
        # Complete, provider present, and zero identities, over an existing
        # snapshot. Same reasoning as the catalog's guard: publishing it
        # records success while erasing every verified mapping, and an empty
        # identity set blocks EVERY grant with ``identity_not_linked`` -- an
        # org-wide outage that reports as a healthy sync. Allowed on the
        # first-ever sync, where there is nothing to overwrite.
        store.record_status(
            layout=layout,
            kind="IDENTITY",
            now=now,
            success_generation=None,
            failure_reason="empty_enumeration_would_overwrite",
        )
        logger.error(
            "github_jit.identity.empty_enumeration_would_overwrite -- refusing to replace a non-empty identity snapshot"
        )
        return IdentitySyncResult(IdentitySyncOutcome.FAILED_PUBLICATION, reason="empty_enumeration_would_overwrite")

    items = [identity.to_item(layout=layout, generation=generation) for identity in identities]
    if not store.stage_items(items=items):
        store.record_status(
            layout=layout, kind="IDENTITY", now=now, success_generation=None, failure_reason="staging_incomplete"
        )
        return IdentitySyncResult(IdentitySyncOutcome.FAILED_PUBLICATION, reason="staging_incomplete")

    generations_to_keep, generations_to_prune = split_retained_generations(
        old_pointer, retained=config.catalog_retained_generations
    )
    if not store.publish_pointer(
        layout=layout,
        kind=IDENTITY_POINTER_SK,
        generation=generation,
        item_count=len(items),
        published_at=now,
        previous_generations=generations_to_keep,
    ):
        store.record_status(
            layout=layout, kind="IDENTITY", now=now, success_generation=None, failure_reason="pointer_not_advanced"
        )
        return IdentitySyncResult(IdentitySyncOutcome.FAILED_PUBLICATION, reason="pointer_not_advanced")

    store.record_status(layout=layout, kind="IDENTITY", now=now, success_generation=generation, failure_reason=None)
    logger.info(
        "github_jit.identity.published organization=%s generation=%s identities=%s",
        layout.organization_id,
        generation,
        len(items),
    )
    prune_generations(store, generations_to_prune, layout=layout, sk_prefix="IDENTITY#", kind="identity")
    return IdentitySyncResult(IdentitySyncOutcome.PUBLISHED, generation=generation, item_count=len(items))


def sync_identities(
    *,
    client: GitHubApiClient,
    store: CatalogStore,
    organization_id: str,
    organization_login: str,
    config: GitHubJitConfig,
    now: datetime,
    layouts: tuple[SnapshotLayout, ...],
) -> IdentitySyncResult:
    """One identity sync run. Publishes only a complete enumeration.

    Enumerates once, then publishes once per layout (see ``sync_catalog``);
    returns the result for ``layouts[0]``. A failure on a later layout logs
    the ``sync_failed`` token.
    """
    assert_layouts(layouts, organization_id)
    enumeration = enumerate_identities(
        client=client, organization_login=organization_login, organization_id=organization_id
    )
    if not enumeration.complete:
        if not enumeration.saml_provider_present:
            for layout in layouts:
                store.record_status(
                    layout=layout,
                    kind="IDENTITY",
                    now=now,
                    success_generation=None,
                    failure_reason="no_saml_provider",
                )
            logger.error("github_jit.identity.no_saml_provider -- SSO is not configured; grants stay blocked")
            return IdentitySyncResult(IdentitySyncOutcome.NO_SAML_PROVIDER, reason="no_saml_provider")
        for layout in layouts:
            store.record_status(
                layout=layout, kind="IDENTITY", now=now, success_generation=None, failure_reason=enumeration.reason
            )
        logger.error(
            "github_jit.identity.sync_failed organization=%s reason=%s -- last good snapshot retained",
            organization_id,
            enumeration.reason,
        )
        return IdentitySyncResult(IdentitySyncOutcome.FAILED_INCOMPLETE, reason=enumeration.reason)

    generation = store.next_generation(now=now)
    results: list[IdentitySyncResult] = []
    for index, layout in enumerate(layouts):
        result = _publish_identity_layout(
            store=store,
            layout=layout,
            identities=enumeration.identities,
            config=config,
            now=now,
            generation=generation,
        )
        if index > 0 and result.outcome is not IdentitySyncOutcome.PUBLISHED:
            logger.error(
                "github_jit.identity.sync_failed organization=%s reason=%s layout=%s -- last good snapshot retained",
                organization_id,
                result.reason,
                "legacy" if layout.legacy else "per_org",
            )
        results.append(result)
    return results[0]


def read_identity_snapshot(store: CatalogStore, *, organization_id: str) -> IdentitySnapshot:
    """The current published identity snapshot for ONE organization, or
    ``LookupError``.

    Pointer selection is the catalog's (``read_current_pointer``, per-org
    only); completeness is re-proven from the pointer's ``item_count``. A short
    generation raises ``SnapshotIncomplete``.
    """
    pointer, layout = read_current_pointer(store, IDENTITY_POINTER_SK, organization_id=organization_id)
    generation = int(pointer["generation"])
    item_count = int(pointer["item_count"])
    items = store.query_generation(layout=layout, generation=generation, sk_prefix="IDENTITY#")
    if len(items) != item_count:
        raise SnapshotIncomplete(
            f"identity generation {generation} holds {len(items)} rows but the pointer claims {item_count}"
        )
    return IdentitySnapshot(
        generation=generation,
        published_at=datetime.fromisoformat(str(pointer["published_at"])),
        item_count=item_count,
        organization_id=str(pointer["organization_id"]),
        identities=tuple(VerifiedIdentity.from_item(item) for item in items),
    )


_ = (CATALOG_POINTER_PK, UTC)  # re-exported constants kept referenced for linters
