"""Protected, versioned storage for the AUTHORIZATION INPUTS themselves.

Design section 4 point 4: "Policy/group/admin mutations affecting GitHub must
pass the trusted administrator boundary; a read-only authority consuming
public-writable policy would still be bypassable."

THE HOLE THIS CLOSES. Task 7 made it impossible for a compromised general API
to MINT a human session. That is worthless if the same compromised API can
instead edit the POLICY that decides what any session may do. Concretely, and
this was a live path before this module existed:

    ``src/security/web_ingress.py::authenticate_human`` -- running INSIDE the
    trusted boundary -- called ``src.core.config.get_admin_emails()``, which
    reads ``admin_emails`` from the PUBLIC ``CloudAccess-Config`` table that
    the general API can write. So the compromised API writes its operator's
    address into that row and the *boundary itself* mints an assertion saying
    ``is_admin=True``. Every downstream signature check passes, because
    nothing was forged: the authority was simply told the wrong thing by a
    table anyone could write. :func:`admin_emails` replaces that read.

WHAT LIVES HERE AND WHAT DELIBERATELY DOES NOT. This table holds the inputs
that DECIDE authorization: the ordered ruleset, the workflow/admin lists and
the duration catalog. It does not hold operational
configuration that decides only presentation or routing (``ops_channel``,
``approval_channel``): those cannot widen anyone's access, and moving them
would grow the trusted surface for no security gain. :data:`PROTECTED_CONFIG_KEYS`
is the explicit list, and a test pins it so the split is a decision rather
than an accident.

VERSIONED, AND THE VERSION IS THE CONCURRENCY CONTROL. Every document carries
an integer ``version``. A write states the version it believes it is replacing
and DynamoDB rejects it otherwise, so two administrators editing an ordered
ruleset cannot interleave into an order neither of them authored. This is the
same discipline ``dynamo.put_ruleset_item`` already applies to the public
document -- kept identical so behaviour does not diverge across the move.

READ PROJECTIONS, NOT A SECOND POLICY ENGINE. The AWS grant path must behave
EXACTLY as it did before this task. So this module exposes the authoritative
values and the boundary writes an unchanged public projection row through the
existing writers; ``src/core/policy_store.py`` and ``src/core/policies.py``
are not modified at all. The evaluation logic has exactly one implementation,
still the one in ``src/core/``, and no rule is re-interpreted here.

NEVER AUTO-IMPORTS. :meth:`seed_baseline` refuses when a baseline already
exists and records provenance beside it. There is deliberately NO runtime
fallback to the public table: a fallback would mean an attacker who deletes
the protected row gets the public one honoured again, which would make every
guarantee above vacuous. A missing baseline is an ERROR, never a silent
downgrade.
"""

from __future__ import annotations

import dataclasses
import hashlib
import logging
from datetime import UTC, datetime
from typing import Any

import boto3
from botocore.exceptions import ClientError

from src.core.provider_catalog import all_providers, config_key, permission_config_key

logger = logging.getLogger(__name__)

#: Partition keys. One table, one row per authoritative document.
#:
#: SCIM TOKENS ARE DELIBERATELY NOT HERE. They are protected the way Task 7
#: protected the OAuth tokens -- by IAM on their EXISTING table, which only the
#: boundary may read -- rather than by copying a digest into this one. Their
#: real format is ``scim_<token_id>_<secret>`` verified against a per-token
#: salt+hash by ``src.api.scim.tokens.authenticate_scim_token``; a second,
#: differently-shaped copy here could not verify the token the IdP actually
#: holds, and re-issuing it would be a provisioning outage.
RULESET_KEY = "ruleset"
ADMIN_USERS_KEY = "admin_users"
ADMIN_EMAILS_KEY = "admin_emails"
#: One protected duration catalog per provider: ``duration_catalog#<provider>``.
#: Holds ``{role: {maximum_hours, default_hours}}`` (schema in
#: ``src.core.duration_catalog``). Keyed per provider so adding Azure or GCP
#: is a create-only seed that never touches the row GitHub is governed by, each
#: row carries its own version for compare-and-swap, and a read stays a single
#: keyed ``GetItem`` -- the only read the authority role holds.
DURATION_CATALOG_PREFIX = "duration_catalog#"
WORKFLOW_PREFIX = "workflow#"
PROVENANCE_PREFIX = "PROVENANCE#"

#: BLOCKER 1. The three remaining authorization inputs a GitHub evaluation
#: consumes, now read from HERE rather than from the public tables the general
#: API role can write.
#:
#: WHY ``workflows`` IS ONE DOCUMENT AND NOT ``workflow#<id>`` ROWS, even
#: though :data:`WORKFLOW_PREFIX` exists for the latter. This table is
#: hash-key-only (``authority_key``), so ``Query`` cannot prefix-list a set of
#: rows -- listing them would need a ``Scan``, and the GitHub authority role
#: deliberately holds ``GetItem``/``Query`` only. A ``Scan`` grant added to
#: read policy would be a strictly larger capability than the one read
#: actually needs. One ordered document also gets the version-conditional
#: concurrency control for free across the whole SET, which is what a
#: priority-ordered list actually needs: two administrators reordering rows
#: cannot interleave into an order neither authored. ``WORKFLOW_PREFIX``
#: remains for the eventual admin-delegation work, which may want per-row
#: addressing on a surface that can afford a Scan.
WORKFLOWS_KEY = "workflows"

#: The ``auto_approve`` toggle. Already named in :data:`PROTECTED_CONFIG_KEYS`
#: -- this constant is what makes the READ match that declaration.
AUTO_APPROVE_KEY = "auto_approve"

#: The named console roles document (``{"roles": [...]}``). Membership grants
#: ``console:<area>:<level>`` scopes, so it can widen access and is protected.
CONSOLE_ROLES_KEY = "console_roles"

#: Configuration keys whose value can WIDEN someone's access, and which
#: therefore may not live in a table the general API can write.
#:
#: ``auto_approve`` is here because it removes the human approval rung
#: entirely (see MEMORY: "auto_approve=true + policy_default=deny => eligibility
#: is the ONLY gate"). The permission vocabularies are here because a rule
#: naming a permission that an attacker can redefine is not a constraint.
#: ``approval_channel``/``ops_channel`` are NOT here: they route notifications
#: and cannot grant anything.
PROTECTED_CONFIG_KEYS = frozenset(
    {
        "auto_approve",
        "admin_users",
        "admin_emails",
        "role_config_ids",
        "alicloud_access_config_ids",
        # Google Cloud: the role id map is already covered by the derived key below; these two decide how
        # long a role may be held and which folders are off limits.
        "gcp_role_limits",
        "gcp_excluded_folder_ids",
        *(config_key(entry, "role_limits") for entry in all_providers() if entry.family == "azure"),
        *(permission_config_key(entry) for entry in all_providers()),
        # BLOCKER 1. Declared here for the same reason the duration catalog
        # prefix is: this set's stated purpose is that an access-deciding key
        # being protected is a deliberate act, and an omission would make that
        # declaration false. ``workflows`` decides ROUTING -- a row with no
        # conditions auto-approves every request in the organization.
        WORKFLOWS_KEY,
        CONSOLE_ROLES_KEY,
        # The provider duration catalogs. Whoever writes one chooses how long
        # every grant of that provider's roles lasts, which is exactly the
        # "can widen access" test this set applies.
        DURATION_CATALOG_PREFIX,
    }
)


class PolicyAuthorityError(Exception):
    """Base class, so a caller can catch this store as a whole."""


class BaselineMissing(PolicyAuthorityError):
    """No protected baseline exists for a document the authority must read.

    Deliberately an ERROR and never a fallback to the public table. Returning
    the public value here would hand an attacker the whole bypass back: delete
    the protected row, and the writable one is honoured again.
    """


class BaselineExists(PolicyAuthorityError):
    """Refusing to re-seed over an existing baseline.

    Seeding is a ONE-TIME import from independently reviewed inventory. A
    second seed is either an accident or an attempt to launder a public-table
    change into protected storage, and the brief forbids both.
    """


class VersionConflict(PolicyAuthorityError):
    """The document changed since the caller read it. Surfaces as a 409."""

    def __init__(self, message: str, *, key: str, expected_version: int | None) -> None:
        super().__init__(message)
        self.key = key
        self.expected_version = expected_version


class ReservedKey(PolicyAuthorityError):
    """The ordinary write path was pointed at a reserved key.

    ``PROVENANCE#<key>`` records where a baseline came from -- the only
    evidence separating a reviewed import from an injected one. If it were an
    ordinary document, anyone who can reach :meth:`PolicyAuthorityStore.put`
    could name their own review of their own import, and deleting it is just
    as good as rewriting it (an absent record means nobody can tell the
    baseline was ever reviewed). So the reserved prefix is refused on both
    write paths; only :meth:`seed_baseline` may write one. :meth:`replace_baseline`
    can also replace one -- but the store itself now refuses to run
    :meth:`replace_baseline` against anything outside the
    ``duration_catalog#`` prefix, so a provenance record for any other
    protected document can never be reached through it.
    """


class ReplaceNotPermitted(PolicyAuthorityError):
    """``replace_baseline`` is sanctioned only for the provider duration
    catalogs; every other protected document is create-once."""

    def __init__(self, key: str) -> None:
        super().__init__(
            f"{key!r} is not a duration catalog key; replace_baseline is only permitted for "
            f"{DURATION_CATALOG_PREFIX!r}<provider> keys -- every other protected document is create-once"
        )
        self.key = key


def _reject_reserved(key: str) -> None:
    if isinstance(key, str) and key.startswith(PROVENANCE_PREFIX):
        raise ReservedKey(
            f"{key!r} is a provenance record and is not writable through the ordinary path; "
            "only seed_baseline or replace_baseline may write one"
        )


def _isoformat(value: datetime) -> str:
    return value.astimezone(UTC).isoformat()


def _is_conditional_failure(error: ClientError) -> bool:
    return error.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException"


def document_digest(value: Any) -> str:
    """A stable digest of a document's content, for provenance and evidence.

    NOT ``evidence.canonical_bytes``, deliberately: that encoder is
    schema-driven (it takes a ``Mapping`` plus a field-type schema and rejects
    unknown fields), which is exactly right for a fixed assertion envelope and
    exactly wrong for these documents -- a ruleset is a nested list of
    arbitrary admin-authored rules with no fixed field set.

    ``sort_keys`` with no whitespace is what makes this deterministic: two
    documents that differ only in key order or formatting must produce the
    same digest, or the provenance record would appear to change every time a
    JSON library reordered a dict.

    THE ``Decimal`` TRAP, and why ``default=str`` is NOT enough. DynamoDB
    returns every number as a ``Decimal``, so a digest taken after a round
    trip must equal one taken before. ``default=str`` would render
    ``Decimal("4")`` as the STRING ``"4"`` while a plain ``4`` renders as the
    NUMBER ``4`` -- different bytes, different digest, and a provenance record
    that appears to have been tampered with merely by being read back. So
    integral Decimals are normalised to ``int`` and the rest to ``float``
    BEFORE encoding, which is what makes ``document_digest`` a property of the
    document's meaning rather than of which table it came out of.
    """
    import json
    from decimal import Decimal

    def _normalise(node: Any) -> Any:
        if isinstance(node, Decimal):
            return int(node) if node == node.to_integral_value() else float(node)
        if isinstance(node, dict):
            return {key: _normalise(item) for key, item in node.items()}
        if isinstance(node, (list, tuple)):
            return [_normalise(item) for item in node]
        return node

    return hashlib.sha256(json.dumps(_normalise(value), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclasses.dataclass(frozen=True)
class ProtectedDocument:
    """One authoritative document plus the version a writer must quote."""

    key: str
    value: Any
    version: int
    updated_at: datetime
    updated_by: str


class PolicyAuthorityStore:
    """The protected home of every input that decides authorization.

    ``table_name`` is injected rather than read from the environment inside
    the class, matching ``AuthorityStore``/``EntitlementStore``/
    ``EvidenceReplayStore``, so tests and local tooling can point it at a
    fixture table.
    """

    def __init__(
        self,
        *,
        table_name: str,
        region_name: str | None = None,
        dynamodb_resource: Any = None,
    ) -> None:
        resource = dynamodb_resource or boto3.resource("dynamodb", region_name=region_name)
        self._table = resource.Table(table_name)
        self._table_name = table_name

    # -- reads --------------------------------------------------------------

    def read(self, key: str) -> ProtectedDocument:
        """The authoritative document for ``key``.

        ``ConsistentRead=True`` because an administrator who just changed a
        rule must see it ENFORCED on the very next request; an eventually
        consistent read here would look like the save silently not taking
        effect, and worse, would leave a window in which a just-revoked
        administrator is still authorized.
        """
        item = self._table.get_item(Key={"authority_key": key}, ConsistentRead=True).get("Item")
        if item is None:
            raise BaselineMissing(f"no protected baseline for {key!r}; refusing to fall back to the public table")
        return ProtectedDocument(
            key=key,
            value=item.get("value"),
            version=int(item["version"]),
            updated_at=datetime.fromisoformat(item["updated_at"]),
            updated_by=item["updated_by"],
        )

    def read_optional(self, key: str) -> ProtectedDocument | None:
        """``read`` but ``None`` for a genuinely absent document.

        For the handful of documents whose absence is a legitimate state (no
        workflows configured yet). NEVER for the admin list or the ruleset,
        whose absence must fail closed rather than read as "empty".
        """
        try:
            return self.read(key)
        except BaselineMissing:
            return None

    def exists(self, key: str) -> bool:
        """Whether a protected document is present. EXISTENCE ONLY.

        For the readiness action (design 4.3), which runs on a version that
        has not yet taken traffic and must never handle an authorization
        document's VALUE -- returning or logging one from there would put
        security data outside every audit path that covers the read path.
        ProjectionExpression pins that structurally rather than by
        convention: the value never leaves DynamoDB.

        ConsistentRead for the same reason read() uses it: a document an
        operator seeded seconds ago must count as present, or a deployment
        blocks on a stale replica.
        """
        response = self._table.get_item(
            Key={"authority_key": key},
            ConsistentRead=True,
            ProjectionExpression="authority_key",
        )
        return "Item" in response

    def admin_emails(self) -> list[str]:
        """The authoritative admin allowlist, normalized for comparison.

        Replaces ``src.core.config.get_admin_emails`` at the boundary. Note
        the difference in failure behaviour and why it is deliberate: the core
        reader logs and returns ``[]`` on any fault, which is a safe default
        for a PUBLIC advisory list. Here a fault RAISES, because silently
        returning ``[]`` would mean a DynamoDB blip demotes every real
        administrator -- and, more importantly, because the caller must never
        be unable to distinguish "nobody is an admin" from "I could not tell".
        """
        document = self.read(ADMIN_EMAILS_KEY)
        value = document.value
        if not isinstance(value, list):
            raise PolicyAuthorityError(f"admin_emails is {type(value).__name__}, expected a list")
        return [entry.strip().casefold() for entry in value if isinstance(entry, str) and entry.strip()]

    def is_admin_email(self, email: Any) -> bool:
        """Whether ``email`` is an administrator, per PROTECTED storage.

        The blank-email guard matters: a SCIM principal carries ``email=""``
        by design, and an empty allowlist entry would otherwise match it.
        """
        if not isinstance(email, str) or not email.strip():
            return False
        return email.strip().casefold() in set(self.admin_emails())

    # -- writes -------------------------------------------------------------

    def put(
        self,
        key: str,
        value: Any,
        *,
        expected_version: int | None,
        updated_by: str,
        now: datetime,
    ) -> ProtectedDocument:
        """Replace one authoritative document, conditionally.

        ``expected_version=None`` means CREATE-ONLY; an int means "replace
        exactly that version". The condition is what makes concurrent edits
        safe: an ordered ruleset written by two administrators who both read
        version 4 would otherwise silently resolve to whichever wrote last,
        in an order neither authored.

        ``updated_by`` is the ORIGINAL authenticated administrator, recorded
        so the row itself says who changed policy. It is supplied by the
        boundary from the credential it authenticated -- never by a
        downstream caller's claim, which is the whole point of this module.
        """
        if now.tzinfo is None:
            raise ValueError("now must be timezone-aware")
        if not updated_by:
            raise ValueError("updated_by must name the authenticated administrator")
        _reject_reserved(key)

        next_version = 1 if expected_version is None else expected_version + 1
        item = {
            "authority_key": key,
            "value": value,
            "version": next_version,
            "updated_at": _isoformat(now),
            "updated_by": updated_by,
            "content_sha256": document_digest(value),
        }
        if expected_version is None:
            condition = "attribute_not_exists(authority_key)"
            attribute_values = None
        else:
            condition = "version = :expected"
            attribute_values = {":expected": expected_version}

        try:
            kwargs: dict[str, Any] = {"Item": item, "ConditionExpression": condition}
            if attribute_values is not None:
                kwargs["ExpressionAttributeValues"] = attribute_values
            self._table.put_item(**kwargs)
        except ClientError as error:
            if not _is_conditional_failure(error):
                raise
            raise VersionConflict(
                f"{key} was modified concurrently; expected version {expected_version}",
                key=key,
                expected_version=expected_version,
            ) from error

        logger.info(
            "security.policy_authority.write key=%s version=%s actor=%s",
            key,
            next_version,
            updated_by,
        )
        return ProtectedDocument(
            key=key,
            value=value,
            version=next_version,
            updated_at=now,
            updated_by=updated_by,
        )

    def delete(self, key: str, *, expected_version: int, updated_by: str) -> None:
        """Remove a document, conditionally on its version.

        Conditional for the same reason ``put`` is: deleting a workflow that
        someone else just edited should fail loudly, not discard their edit.

        Refuses a provenance key: deleting the record of where a baseline came
        from is as good as forging it.
        """
        _reject_reserved(key)
        try:
            self._table.delete_item(
                Key={"authority_key": key},
                ConditionExpression="version = :expected",
                ExpressionAttributeValues={":expected": expected_version},
            )
        except ClientError as error:
            if not _is_conditional_failure(error):
                raise
            raise VersionConflict(
                f"{key} was modified concurrently; expected version {expected_version}",
                key=key,
                expected_version=expected_version,
            ) from error
        logger.info("security.policy_authority.delete key=%s actor=%s", key, updated_by)

    # -- seeding ------------------------------------------------------------

    def seed_baseline(
        self,
        key: str,
        value: Any,
        *,
        source: str,
        reviewed_by: str,
        now: datetime,
    ) -> ProtectedDocument:
        """Import ONE document from independently reviewed inventory, once.

        Refuses when a baseline already exists (:class:`BaselineExists`) --
        the brief's "seed the baseline once ... never auto-import future
        public-table changes" stated as a condition rather than a convention.
        Without the refusal, any later run of the seeding tool would launder
        whatever the public table currently says into protected storage, which
        is precisely the auto-import that must not happen.

        Provenance is written as a SEPARATE row rather than as fields on the
        document, so that ordinary administrative edits (which bump the
        document's version) cannot overwrite the record of where the baseline
        originally came from. (:meth:`replace_baseline` is the sanctioned
        exception the seed tool permits for ``duration_catalog#`` keys: it
        rewrites this row, keeping only ``previous_version`` of what it
        replaced.)
        """
        try:
            document = self.put(key, value, expected_version=None, updated_by=reviewed_by, now=now)
        except VersionConflict as error:
            raise BaselineExists(
                f"a baseline for {key!r} already exists; re-seeding would auto-import public changes"
            ) from error

        # Conditional, and deliberately NOT routed through ``put`` (which
        # refuses this prefix). A provenance record is written here once,
        # beside the baseline it describes -- a second seed that somehow got
        # past the check above cannot rewrite it. ``replace_baseline`` below
        # can still rewrite it, but the store now refuses to run that method
        # against anything outside ``duration_catalog#<provider>`` keys,
        # which legitimately change over time; it writes a fresh provenance
        # row recording who replaced what.
        self._table.put_item(
            ConditionExpression="attribute_not_exists(authority_key)",
            Item={
                "authority_key": f"{PROVENANCE_PREFIX}{key}",
                "value": {
                    "source": source,
                    "reviewed_by": reviewed_by,
                    "content_sha256": document_digest(value),
                    "seeded_at": _isoformat(now),
                },
                "version": 1,
                "updated_at": _isoformat(now),
                "updated_by": reviewed_by,
            },
        )
        logger.info(
            "security.policy_authority.seeded key=%s source=%s reviewed_by=%s digest=%s",
            key,
            source,
            reviewed_by,
            document_digest(value),
        )
        return document

    def replace_baseline(
        self,
        key: str,
        value: Any,
        *,
        expected_version: int,
        source: str,
        reviewed_by: str,
        now: datetime,
    ) -> ProtectedDocument:
        """Replace a baseline that legitimately changes over time, under CAS.

        ``seed_baseline`` is create-only because most protected documents are
        one-time imports. The provider duration catalogs are not: ceilings
        get tightened. This is the ONE sanctioned way to change one -- the
        caller quotes the version it reviewed, the write is conditional on
        that version, and a fresh provenance row records who replaced what.
        No delete path exists. The store itself refuses any key outside the
        ``duration_catalog#`` prefix (:class:`ReplaceNotPermitted`); every
        other protected document is create-once.
        """
        if not (isinstance(key, str) and key.startswith(DURATION_CATALOG_PREFIX)):
            raise ReplaceNotPermitted(key)
        current = self.read(key)  # BaselineMissing propagates: replace never creates.
        document = self.put(key, value, expected_version=expected_version, updated_by=reviewed_by, now=now)
        self._table.put_item(
            Item={
                "authority_key": f"{PROVENANCE_PREFIX}{key}",
                "value": {
                    "source": source,
                    "reviewed_by": reviewed_by,
                    "content_sha256": document_digest(value),
                    "seeded_at": _isoformat(now),
                    "previous_version": current.version,
                },
                "version": document.version,
                "updated_at": _isoformat(now),
                "updated_by": reviewed_by,
            },
        )
        logger.info(
            "security.policy_authority.replaced key=%s %s->%s source=%s reviewed_by=%s digest=%s",
            key,
            current.version,
            document.version,
            source,
            reviewed_by,
            document_digest(value),
        )
        return document

    def read_provenance(self, key: str) -> dict | None:
        """Where this baseline came from, or ``None`` if it was never seeded."""
        document = self.read_optional(f"{PROVENANCE_PREFIX}{key}")
        return None if document is None else dict(document.value)
