"""Seed the PROTECTED authorization documents a GitHub evaluation requires.

BLOCKER 1: ``src/github_jit/inputs.py`` reads every authorization input from
``PolicyAuthorityStore`` with NO FALLBACK to the public tables. That is the
point -- a protected-first-with-public-fallback read is defeated by deleting
the protected row -- but it means that with the feature enabled and the
documents unseeded, EVERY GitHub request raises ``BaselineMissing`` and blocks.
Seeding therefore precedes enablement, and this is the tool that does it.

THREE DOCUMENTS ARE REQUIRED (``workflows`` is optional -- "none configured" is
a real state that resolves to nothing, never to the public rows):

    ruleset             the ordered access ruleset
    auto_approve        the global toggle
    workflows           the admin workflow rows

OPTIONAL PER-ORG DOCUMENTS: ``github_installation#<organization_id>``, one per
``--github-installation`` (repeatable; the bare legacy ``github_installation`` key
is never written). Unlike the three above it
has no public-table source at all -- ``src/github_jit/authority.py::resolve_installation``
documents at length why (an installation id is a GitHub-side fact discovered
after the App is installed; Terraform cannot verify it, so it does not belong
there either). ``--github-installation ORG_ID:INSTALLATION_ID`` supplies it
directly on the command line instead of reading a table. Passed only when an
operator actually wants to seed it; every other document keeps flowing exactly
as it did before this document existed, and a run that omits the flag plans
and writes only the original three.

THE CROSS-TENANT CHECK IS THE SECURITY POINT OF THIS DOCUMENT.
``resolve_installation`` compares the document's ``organization_id`` against
the intent's organization specifically to stop one organization's installation
being aimed at another organization's repository -- a cross-tenant grant with
a perfectly valid signature on it. So this tool refuses, before writing
anything, unless the supplied ``organization_id`` matches
one of the ``organization_id`` values of ``var.github_organizations`` as configured in
``infrastructure/terraform/terraform.tfvars`` -- read directly rather than
taken as a second operator-typed argument, because an operator re-typing the
same number they just typed in ``--github-installation`` is not an independent
check; comparing against the reviewed local file is. It is also the same
list Terraform stamps into ``GITHUB_ORGANIZATIONS`` for every GitHub-JIT
Lambda (see ``infrastructure/terraform/github_jit.tf`` and
``trusted_authority.tf``), so the tool refuses against the same fact the
running system enforces, not a second copy of it that could drift.

A FIFTH, OPTIONAL DOCUMENT PER PROVIDER: ``duration_catalog#<provider>``, the
protected duration ceiling catalog (see ``src/core/duration_catalog.py``).
Seeded via ``--duration-catalog PROVIDER=PATH`` (repeatable, one per
provider), mirroring ``--github-installation`` in every respect that applies:
optional, planned only when the flag is passed, create-only, dry-run by
default, provenance-recorded. PATH is a JSON file whose top-level value is an
object mapping every role of that provider (``core.duration_catalog.PROVIDER_ROLES``)
to ``{maximum_hours, default_hours}``, validated by
``core.duration_catalog.validate_document`` -- the SAME validator the read
path uses, so a document this tool accepts can never be one the read path
then refuses. This tool has no second schema for the catalog.

    # Seed the GitHub duration catalog:
    python scripts/seed_protected_policy.py --reviewed-by alex@acme.example \\
        --duration-catalog github=github-durations.json --only duration_catalog#github --write

REPLACING A CATALOG. ``seed_baseline`` is create-only, so once a
``duration_catalog#<provider>`` document exists, tightening or loosening its
ceilings goes through ``--replace KEY --expected-version N`` instead --
compare-and-swap on the version the operator reviewed, never a blind
overwrite. ``--replace`` is permitted ONLY for ``duration_catalog#<provider>``
keys, requires exactly one matching ``--duration-catalog PROVIDER=PATH``, and
is incompatible with ``--only``/``--reproject``. Dry run by default, showing
``current_version``, ``current_digest``, ``new_digest`` and a per-role diff of
only the fields that changed; ``--write`` applies it through
``PolicyAuthorityStore.replace_baseline``, which refuses at write time if the
version moved since the plan. There is no delete path.

    python scripts/seed_protected_policy.py --reviewed-by alex@acme.example \\
        --duration-catalog github=github-durations-v2.json \\
        --replace duration_catalog#github --expected-version 1 --write

THE FOUR PROPERTIES THIS TOOL IS REQUIRED TO HAVE:

  * IDEMPOTENT -- running twice is running once. The second run reports
    ``already_seeded`` and exits 0, and it COMPARES DIGESTS: if the protected
    document no longer matches its source, that is surfaced as a warning
    rather than passed over, because a silent drift between the reviewed
    source and what is enforced is the thing this whole blocker is about.
  * DRY RUN BY DEFAULT -- printing exactly what it would write and changing
    nothing. ``--write`` is required to act. A seeding tool that writes by
    accident is the failure mode here, so the safe mode is the one you get
    when you forget a flag.
  * SOURCE/VERSION VALIDATED -- a malformed or unversioned document is
    refused BEFORE anything is written, and the whole plan is validated before
    the first write so a partial seed cannot result from a bad third document.
  * NEVER SILENTLY OVERWRITES -- ``seed_baseline`` is create-only
    (``expected_version=None``) and records provenance beside the document.
    An existing baseline is reported, never replaced. There is no
    ``--force``: re-seeding is exactly the auto-import of public changes the
    design forbids, and the remedy for a wrong baseline is an admin edit
    through the console, which is audited.

THE THREE DOCUMENTS A DRY RUN COVERS BY DEFAULT: ``ruleset``, ``auto_approve``
and ``workflows`` -- PLUS ``github_installation`` when ``--github-installation``
is passed and one ``duration_catalog#<provider>`` per ``--duration-catalog``.
``workflows`` joined the set with blocker 1's write side: the loader still
treats an absent document as "no workflows configured", but the AUTHORING
path refuses to create it, so it must exist before an admin can add the
first rule through the console.

``--only KEY[,KEY...]`` RESTRICTS THE PLAN TO A SUBSET OF THOSE DOCUMENTS.
It exists because the documents above are seeded IN ONE PLAN, and a rollout
that wants exactly one of them (most concretely: seeding ``github_installation``
or a ``duration_catalog#<provider>`` alone, late in a staged GitHub-JIT
rollout, without touching a ``ruleset`` that a prior stage deliberately left
absent -- see ``docs/github-jit-operations.md`` §6 /
``docs/github-jit-authority-cutover.md`` §6, "open the three GitHub gates one
at a time") has no other way to avoid seeding the rest as a side effect.
``--only`` applies identically to the dry run and to ``--write`` -- both
filter through the exact same selection before either reads or writes
anything, so the dry run is an honest preview of what ``--write`` will do,
never a different set. An unknown or unplannable key (a typo, or a key this
invocation never assembled -- e.g. selecting ``github_installation`` without
also passing ``--github-installation``, or a ``duration_catalog#<provider>``
without the matching ``--duration-catalog``) is refused before any I/O,
naming the bad key and the valid ones for this run. Omitting ``--only`` plans
every configured document, unchanged from before this option existed.

    # Seed ONLY the installation document, leaving ruleset/auto_approve/
    # workflows untouched even though they would otherwise be in the plan:
    python scripts/seed_protected_policy.py --reviewed-by alex@acme.example \\
        --github-installation 81000001:820000001 --only github_installation#81000001 --write

``--reproject`` IS A SEPARATE, NARROW REPAIR. It rewrites the PUBLIC ruleset
row from the PROTECTED document -- the documented recovery for a crash between
the two writes (protected committed, projection did not), which leaves GitHub
current and the AWS/Tencent/Alicloud evaluators stale. It writes only the
public copy and never the protected one, so it cannot change what GitHub
enforces.

Credentials/region come from the environment as CLAUDE.md documents:
``AWS_PROFILE`` and ``AWS_DEFAULT_REGION`` are BOTH required locally (profile
alone raises NoRegionError).

    # See the plan, change nothing:
    python scripts/seed_protected_policy.py --reviewed-by alex@acme.example

    # Actually seed:
    python scripts/seed_protected_policy.py --reviewed-by alex@acme.example --write

    # Also seed the GitHub App installation (organization_id must be one of the
    # github_organizations entries configured in terraform.tfvars):
    python scripts/seed_protected_policy.py --reviewed-by alex@acme.example \\
        --github-installation 81000001:820000001 --write

    # Seed ONLY the GitHub duration catalog, leaving ruleset/auto_approve/
    # workflows untouched:
    python scripts/seed_protected_policy.py --reviewed-by alex@acme.example \\
        --duration-catalog github=github-durations.json --only duration_catalog#github --write

    # Repair a stale public projection:
    python scripts/seed_protected_policy.py --reproject --write
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.core.duration_catalog import PROVIDER_ROLES, DurationCatalogInvalid, validate_document
from src.github_jit.authority import installation_document_key
from src.security.policy_authority import (
    AUTO_APPROVE_KEY,
    DURATION_CATALOG_PREFIX,
    RULESET_KEY,
    WORKFLOWS_KEY,
    BaselineExists,
    BaselineMissing,
    PolicyAuthorityStore,
    ReplaceNotPermitted,
    VersionConflict,
    document_digest,
)

#: Where the reviewed organization list lives. A module-level
#: constant, not a literal inline at the call site, so a test can point it at
#: a throwaway fixture file with ``monkeypatch.setattr`` rather than either
#: reading the real reviewed local tfvars (a "live-state pin" that can never fail)
#: or adding a CLI override (a bypass knob on the one check that matters).
TFVARS_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "infrastructure",
    "terraform",
    "terraform.tfvars",
)


def _is_ascii_digits(value: str) -> bool:
    """ASCII digits only, matching ``variables.tf``'s own
    ``organization_id`` regex in ``github_organizations``.

    Deliberately NOT ``str.isdigit()``: that also accepts fullwidth and
    superscript digits (``"８１０００００１".isdigit()`` is ``True``), which
    would let a Unicode-confusable id through a check whose entire job is an
    exact string comparison against the committed ASCII value.
    """
    return bool(re.fullmatch(r"[0-9]+", value))


class SeedRefused(Exception):
    """The plan is not safe to write. Raised BEFORE any write happens."""


def _denormalise(node: Any) -> Any:
    """DynamoDB returns every number as ``Decimal``; JSON cannot serialise one.

    Also what makes the digest comparison meaningful: ``Decimal(47)`` and
    ``47`` hash differently, so a document read back would never match its
    source and every idempotent re-run would cry drift.
    """
    if isinstance(node, list):
        return [_denormalise(entry) for entry in node]
    if isinstance(node, dict):
        return {key: _denormalise(value) for key, value in node.items()}
    if isinstance(node, Decimal):
        return int(node) if node == node.to_integral_value() else float(node)
    return node


# ---------------------------------------------------------------------------
# Validation -- everything is checked before anything is written.
# ---------------------------------------------------------------------------


def validate_ruleset_source(document: Any) -> dict:
    """A persistable, VERSIONED ruleset, or a refusal.

    The version check is not ceremony. The console submits the version it read
    and the boundary compares it against the stored document's; a source
    without one seeds a document whose first edit cannot state what it is
    replacing.
    """
    if not isinstance(document, dict):
        raise SeedRefused("the ruleset source is not an object")
    version = document.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise SeedRefused(f"the ruleset source has no usable integer version (got {version!r})")
    if document.get("default_action") not in ("allow", "deny"):
        raise SeedRefused(
            f"the ruleset's default_action must be allow or deny (got {document.get('default_action')!r})"
        )
    rules = document.get("rules")
    if not isinstance(rules, list):
        raise SeedRefused("the ruleset source has no rules list")

    # The REAL validator, not a second opinion: a document this tool accepts
    # but core rejects would seed a baseline that blocks every request.
    from src.core.policies import validate_ruleset

    try:
        validate_ruleset(document["default_action"], rules, live_group_ids=None)
    except ValueError as error:
        raise SeedRefused(f"the ruleset source is not persistable: {error}") from error
    return document


def validate_auto_approve_source(value: Any) -> bool:
    """A real boolean.

    ``None`` is refused rather than defaulted: this toggle removes the human
    approval rung entirely, so "I could not read it" must never resolve to a
    value at all, least of all a permissive one.
    """
    if not isinstance(value, bool):
        raise SeedRefused(f"auto_approve must be a boolean, got {value!r}")
    return value


def validate_workflows_source(rows: Any) -> list:
    """The workflow rows to seed, validated as a LIST.

    BLOCKER 1 (WRITE SIDE), SECOND SLICE. ``workflows`` used to be optional --
    ``github_jit.inputs`` reads it with ``read_optional`` because "no workflows
    configured" is a legitimate live state. It is now REQUIRED BEFORE
    AUTHORING, because ``security.admin_workflows`` reads it with ``store.read``
    and refuses to create it on a first POST: creating it there would leave the
    protected document holding only the newly-authored rule while the public
    table still held the older ones, so GitHub would silently enforce a subset
    of what the console displays.

    AN EMPTY LIST IS A VALID SEED and the common case: it means "no workflows
    configured", exactly what the loader's absent-document branch resolved to.
    Seeding it makes the document EXIST, which is what authoring requires.

    Each row is checked for a usable ``workflow_id`` -- a row without one is
    unaddressable (it can never be named in a PUT, DELETE or reorder) and
    inert in evaluation, so seeding it would protect a rule nobody can ever
    remove.
    """
    if not isinstance(rows, list):
        raise SeedRefused(f"the public workflows source is not a list: {type(rows).__name__}")
    for row in rows:
        if not isinstance(row, dict):
            raise SeedRefused("a public workflow row is not an object")
        if not isinstance(row.get("workflow_id"), str) or not row["workflow_id"].strip():
            raise SeedRefused(
                "a public workflow row has no usable workflow_id; it is unaddressable "
                "and would be impossible to edit or delete once protected"
            )
    return rows


def _organization_ids(text: str) -> tuple[str, ...]:
    """Read one top-level list of literal, flat objects from reviewed tfvars.

    Tokenize strings and comments before looking for the list. Fail closed on
    constructs whose contents could be mistaken for assignments, including
    heredocs and interpolated strings. No Terraform expressions are evaluated.
    """
    tokens = re.finditer(
        r'#[^\n]*|//[^\n]*|/\*.*?\*/|/\*|"(?:\\[^\n]|[^"\\\n])*"|"|<<|[\w-]+|\S',
        text,
        re.DOTALL,
    )
    stack = []
    closing = {"[": "]", "{": "}", "(": ")"}
    items = []
    found = False
    capture = False
    list_end = None
    for match in tokens:
        token = match.group()
        if token in ('"', "/*", "<<") or (token.startswith('"') and ("${" in token or "%{" in token)):
            raise SeedRefused("unsupported or incomplete tfvars syntax")
        if token.startswith(("#", "//", "/*")):
            continue
        if list_end is not None:
            if "\n" not in text[list_end : match.start()] or not re.fullmatch(r"[a-zA-Z_][\w-]*", token):
                raise SeedRefused("unexpected expression after github_organizations")
            list_end = None
        if not stack and token == "github_organizations":
            if found:
                raise SeedRefused("duplicate github_organizations assignment")
            found = capture = True
            continue
        if capture:
            items.append(token)
        if token in closing:
            stack.append(closing[token])
        elif token in closing.values():
            if not stack or stack.pop() != token:
                raise SeedRefused("unbalanced delimiters in tfvars")
            if capture and not stack:
                capture = False
                list_end = match.end()
    if stack or capture or items[:2] != ["=", "["] or items[-1:] != ["]"]:
        raise SeedRefused("expected one literal github_organizations list")

    ids = []
    fields = None
    index = 2
    while index < len(items) - 1:
        token = items[index]
        if token == "{" and fields is None:
            fields = {}
        elif token == "}" and fields is not None:
            if "organization_id" not in fields or not _is_ascii_digits(fields["organization_id"]):
                raise SeedRefused("each organization_id must be a non-empty ASCII digit string")
            ids.append(fields["organization_id"])
            fields = None
        elif token != ",":
            if (
                fields is None
                or token in fields
                or not re.fullmatch(r"[a-zA-Z_][\w-]*", token)
                or items[index + 1] != "="
                or index + 2 >= len(items)
                or not items[index + 2].startswith('"')
            ):
                raise SeedRefused("expected unique, literal string fields in github_organizations")
            fields[token] = items[index + 2][1:-1]
            index += 2
        index += 1
    if not ids:
        raise SeedRefused("github_organizations lists no organization_id")
    return tuple(ids)


def _read_committed_organization_ids() -> tuple[str, ...]:
    """The reviewed ``organization_id`` of every entry in ``github_organizations``.

    Read from the FILE, not accepted as a second CLI argument the operator
    also types: a value the same person types twice is not an independent
    check against anything. The reviewed local tfvars is what Terraform stamps
    into ``GITHUB_ORGANIZATIONS`` for every GitHub-JIT Lambda (see
    ``infrastructure/terraform/github_jit.tf`` and ``trusted_authority.tf``),
    so comparing against it means comparing against the same fact the running
    system enforces.

    Only literal organization records are accepted, in list order.
    """
    if not os.path.isfile(TFVARS_PATH):
        raise SeedRefused(f"cannot read the reviewed local tfvars at {TFVARS_PATH}; refusing to seed without it")
    try:
        with open(TFVARS_PATH, encoding="utf-8") as handle:
            text = handle.read()
    except OSError as error:
        raise SeedRefused(f"cannot read the reviewed local tfvars at {TFVARS_PATH}: {error}") from error

    return _organization_ids(text)


def _split_installation(raw: str) -> tuple[str, str]:
    """Shape-only half of ``--github-installation``: ``(organization_id, installation_id)``."""
    if not isinstance(raw, str) or raw.count(":") != 1:
        raise SeedRefused(f"--github-installation must be ORG_ID:INSTALLATION_ID (exactly one colon), got {raw!r}")
    organization_id, installation_id = raw.split(":", 1)
    if not _is_ascii_digits(organization_id):
        raise SeedRefused(
            f"--github-installation organization_id must be a non-empty digit string, got {organization_id!r}"
        )
    if not _is_ascii_digits(installation_id):
        raise SeedRefused(
            f"--github-installation installation_id must be a non-empty digit string, got {installation_id!r}"
        )
    return organization_id, installation_id


def parse_installation_args(raw_values: list[str] | None) -> dict[str, str]:
    """``--github-installation`` values -> ``{organization_id: raw}``, in order.

    Shape only, no I/O. A repeated organization in one run is refused rather
    than letting the last value win silently.
    """
    parsed: dict[str, str] = {}
    for raw in raw_values or []:
        organization_id, _installation_id = _split_installation(raw)
        if organization_id in parsed:
            raise SeedRefused(f"--github-installation names organization {organization_id!r} twice")
        parsed[organization_id] = raw
    return parsed


def validate_installation_source(raw: str, *, expected_organization_ids: tuple[str, ...]) -> dict:
    """Parse and validate ``--github-installation ORG_ID:INSTALLATION_ID``.

    The exact shape ``src/github_jit/authority.py::resolve_installation``
    reads: a dict with ``organization_id`` and ``installation_id``, BOTH
    strings.

    THE CROSS-TENANT CHECK. ``resolve_installation`` compares this document's
    ``organization_id`` against the intent's organization to stop one
    organization's installation being aimed at another organization's
    repository -- a cross-tenant grant with a perfectly valid signature on it.
    A mismatch here is refused before anything is written, never merely
    logged.
    """
    organization_id, installation_id = _split_installation(raw)
    if organization_id not in expected_organization_ids:
        raise SeedRefused(
            f"--github-installation organization_id {organization_id!r} is not in "
            f"github_organizations {list(expected_organization_ids)!r} configured in {TFVARS_PATH}; "
            "refusing to seed an installation for the wrong organization (cross-tenant grant risk)"
        )
    return {"organization_id": organization_id, "installation_id": installation_id}


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict:
    """``object_pairs_hook`` for ``json.loads``: refuse a literal duplicate key.

    ``json.loads`` normally keeps only the LAST value for a literal duplicate
    key (``{"read": A, "read": B}`` -> ``{"read": B}``), which is invisible to
    every check downstream: the parsed dict never had two "read" keys to
    begin with. ``object_pairs_hook`` sees every pair BEFORE that collapse
    happens, at every object depth, so a duplicate is refused here instead of
    silently discarding one entry.

    Module-level (not nested in a loader) so more than one loader can share
    it without duplicating the check.
    """
    seen: dict[str, Any] = {}
    for duplicate_key, _ in pairs:
        if duplicate_key in seen:
            raise SeedRefused(
                f"duplicate key {duplicate_key!r}; JSON silently keeps only the last value for a "
                "repeated key, so this is refused rather than seeding a document that dropped one "
                "of your entries"
            )
        seen[duplicate_key] = None
    return dict(pairs)


def parse_duration_catalog_args(raw_pairs: list[str]) -> dict[str, str]:
    """``PROVIDER=PATH`` pairs -> ``{provider: path}``. Shape only; no I/O."""
    catalogs: dict[str, str] = {}
    for raw in raw_pairs:
        provider, sep, path = raw.partition("=")
        if not sep or not provider or not path:
            raise SeedRefused(f"--duration-catalog must be PROVIDER=PATH, got {raw!r}")
        if provider not in PROVIDER_ROLES:
            raise SeedRefused(f"unknown_provider: {provider!r}; known providers are {sorted(PROVIDER_ROLES)!r}")
        if provider in catalogs:
            raise SeedRefused(f"--duration-catalog names provider {provider!r} twice")
        catalogs[provider] = path
    return catalogs


def load_duration_catalog_file(provider: str, path: str) -> dict:
    """Parse and validate one provider's catalog file BEFORE any table read."""
    if not os.path.isfile(path):
        raise SeedRefused(f"--duration-catalog file does not exist: {path}")
    try:
        with open(path, encoding="utf-8") as handle:
            value = json.loads(handle.read(), object_pairs_hook=_reject_duplicate_keys)
    except json.JSONDecodeError as error:
        raise SeedRefused(f"--duration-catalog file {path} is not valid JSON: {error}") from error
    try:
        return validate_document(provider, value)
    except DurationCatalogInvalid as error:
        raise SeedRefused(f"--duration-catalog {provider}: {error.reason}: {error.message}") from error


# ---------------------------------------------------------------------------
# Reading the sources -- the PUBLIC tables as they stand today.
# ---------------------------------------------------------------------------


def _candidate_keys(*, github_installation: list[str] | None, duration_catalogs: dict[str, str]) -> list[str]:
    """Every key THIS invocation could plan, before any I/O.

    The universe ``--only`` is validated against: it depends on what the
    operator asked for on this command line (whether ``--github-installation``
    was given, which ``--duration-catalog`` providers), not on the fixed set
    of documents the docstring describes, because a key that was never
    assembled (e.g. ``github_installation`` without the flag that supplies
    it) is exactly as unplannable as a typo and must be refused the same way.
    """
    keys = [RULESET_KEY, AUTO_APPROVE_KEY, WORKFLOWS_KEY]
    keys.extend(installation_document_key(org) for org in parse_installation_args(github_installation))
    keys.extend(f"{DURATION_CATALOG_PREFIX}{provider}" for provider in duration_catalogs)
    return keys


def resolve_selection(only: str | None, candidate_keys: list[str]) -> set[str] | None:
    """Validate ``--only`` against what THIS run could plan, before any I/O.

    Returns ``None`` when ``--only`` was omitted -- meaning "no restriction",
    so the caller plans every candidate exactly as it did before this flag
    existed. A non-``None`` result is always a non-empty subset of
    ``candidate_keys``.
    """
    if only is None:
        return None

    requested = [key.strip() for part in only.split(",") for key in [part] if key.strip()]
    if not requested:
        raise SeedRefused("--only was given but named no keys")

    valid = set(candidate_keys)
    unknown = [key for key in requested if key not in valid]
    if unknown:
        # A duration_catalog#<provider> key that was not supplied via
        # --duration-catalog gets its own hint, ahead of the generic
        # "unknown key" message -- naming the specific flag that would make
        # it plannable is more useful than a bare "unknown key" would be, and
        # it is what stops "--only duration_catalog#github" from reading as a
        # door into seeding the catalog without the reviewed file this tool
        # otherwise requires.
        hint = (
            " (a duration_catalog#<provider> key becomes valid once --duration-catalog <provider>=PATH is given)"
            if any(k.startswith(DURATION_CATALOG_PREFIX) for k in unknown)
            else ""
        )
        raise SeedRefused(
            f"--only named a key this run cannot plan: {unknown!r}; valid keys for this invocation are {sorted(valid)!r}{hint}"
        )

    return set(requested)


def read_sources(
    *,
    store: PolicyAuthorityStore,
    github_installation: list[str] | None = None,
    duration_catalogs: dict[str, dict] | None = None,
    only: set[str] | None = None,
) -> tuple[dict, dict]:
    """The documents to seed, read from the public tables, plus each one's
    provenance ``source`` label.

    Read through ``src.services.dynamo`` rather than a bespoke client so the
    values are exactly what the platform reads today -- the whole point is to
    protect the CURRENT configuration, not a re-derived approximation.

    ``only``, when given, is an already-VALIDATED key set (see
    ``resolve_selection``) restricting which documents are read and validated
    at all -- not merely which are later written. Skipping the read entirely
    for an unselected key means ``--only github_installation`` cannot be
    refused for a reason belonging to the ruleset, and the dry run and
    ``--write`` share this exact same filtering, which is what makes the dry
    run an honest preview of what ``--write`` will do.

    ``duration_catalogs`` is ``{provider: already-validated document}`` --
    ``load_duration_catalog_file`` runs in ``main`` before this function, so a
    malformed catalog file is refused before any of the reads below happen.

    Returns ``(sources, provenance_sources)``. ``provenance_sources`` is a
    second dict alongside ``sources`` because neither ``github_installation``
    nor an operator-supplied duration catalog came from a public table, and
    recording either as ``source="public_tables"`` would be a false
    provenance entry.
    """
    from src.core.workflows import sort_workflow_records
    from src.services.dynamo import get_config_value, get_role_policy_item, scan_workflow_items

    def _wanted(key: str) -> bool:
        return only is None or key in only

    sources: dict[str, Any] = {}
    provenance_sources: dict[str, str] = {}

    if _wanted(RULESET_KEY):
        ruleset = _denormalise(get_role_policy_item("ruleset"))
        if ruleset is None:
            raise SeedRefused(
                "no public ruleset document exists to seed from; run the migration "
                "(scripts/migrate_policies_to_ruleset.py) first"
            )
        sources[RULESET_KEY] = validate_ruleset_source(ruleset)
        provenance_sources[RULESET_KEY] = "public_tables"

    if _wanted(AUTO_APPROVE_KEY):
        sources[AUTO_APPROVE_KEY] = validate_auto_approve_source(
            _denormalise(get_config_value("auto_approve")) or False
        )
        provenance_sources[AUTO_APPROVE_KEY] = "public_tables"

    if _wanted(WORKFLOWS_KEY):
        # SORTED INTO EVALUATION ORDER BEFORE SEEDING, by core.workflows' own
        # key, so the protected document starts in the order the loader will
        # re-derive anyway. Not load-bearing -- github_jit.inputs re-sorts on
        # every read precisely so a document written in the wrong order cannot
        # change which rule wins -- but a baseline that already reads in
        # evaluation order is reviewable by eye, which a scan-ordered one is
        # not.
        sources[WORKFLOWS_KEY] = validate_workflows_source(
            sort_workflow_records(_denormalise(scan_workflow_items()) or [])
        )
        provenance_sources[WORKFLOWS_KEY] = "public_tables"

    # OPTIONAL FOURTH DOCUMENT. Only touched when the operator asks for it --
    # a run that omits --github-installation must plan and write exactly the
    # original three, unaffected by this document's existence.
    # Each ORG:INST writes ``github_installation#<org>``; the bare legacy key
    # is never written. Every org is checked against the committed list here,
    # before the caller writes anything.
    for organization_id, raw in parse_installation_args(github_installation).items():
        key = installation_document_key(organization_id)
        if _wanted(key):
            sources[key] = validate_installation_source(
                raw, expected_organization_ids=_read_committed_organization_ids()
            )
            provenance_sources[key] = "operator_argument"

    # THE PROVIDER DURATION CATALOG, one optional document per provider. Each
    # was already parsed and validated in ``main`` (before any table read);
    # this loop only decides whether ``--only`` wants it in this run's plan.
    for provider, validated in (duration_catalogs or {}).items():
        key = f"{DURATION_CATALOG_PREFIX}{provider}"
        if _wanted(key):
            sources[key] = validated
            provenance_sources[key] = "operator_file"

    return sources, provenance_sources


# ---------------------------------------------------------------------------
# The plan
# ---------------------------------------------------------------------------


def build_plan(store: PolicyAuthorityStore, sources: dict) -> list[dict]:
    """What each key WOULD do, without doing any of it.

    Every entry carries the digest, so a dry run is a reviewable artifact
    rather than a promise.
    """
    plan = []
    for key, value in sources.items():
        existing = store.read_optional(key)
        digest = document_digest(value)
        if existing is None:
            entry = {"key": key, "action": "seed", "digest": digest}
            if key == RULESET_KEY:
                # The one-time renumber, stated up front: the protected row
                # starts at 1, and the first admin edit stamps that sequence
                # into the document -- so a ruleset seeded at v47 becomes v2 on
                # the next save. Better seen here than discovered in the
                # console.
                entry["note"] = (
                    f"source version {value.get('version')} -> the protected row starts at 1; "
                    "the first admin edit will renumber the document to 2"
                )
        else:
            stored_digest = document_digest(_denormalise(existing.value))
            entry = {
                "key": key,
                "action": "already_seeded",
                "digest": digest,
                "stored_digest": stored_digest,
                "stored_version": existing.version,
            }
            if stored_digest != digest:
                # NOT AN ERROR, and not silence either. A protected document
                # that has diverged from its source is the EXPECTED state after
                # any admin edit -- that is what authoring is for. It is
                # surfaced so an operator can tell an intended edit from a
                # drift they did not make.
                entry["warning"] = (
                    "the protected document DIFFERS from the public source; this is normal "
                    "after an admin edit, but confirm the difference is one you made"
                )
        plan.append(entry)
    return plan


def apply_plan(
    store: PolicyAuthorityStore,
    sources: dict,
    plan: list[dict],
    *,
    reviewed_by: str,
    source: str,
    provenance_sources: dict | None = None,
) -> list[dict]:
    """Write only the entries the plan marked ``seed``.

    ``seed_baseline`` is create-only and races safely: if another operator
    seeded the same key between the plan and here, ``BaselineExists`` is
    reported rather than the document being replaced.

    ``provenance_sources`` overrides ``source`` per key -- needed because
    ``github_installation`` did not come from the public tables every other
    document did, and stamping it ``source="public_tables"`` would be a false
    provenance record.
    """
    provenance_sources = provenance_sources or {}
    results = []
    for entry in plan:
        if entry["action"] != "seed":
            results.append({**entry, "result": "skipped"})
            continue
        try:
            document = store.seed_baseline(
                entry["key"],
                sources[entry["key"]],
                source=provenance_sources.get(entry["key"], source),
                reviewed_by=reviewed_by,
                now=datetime.now(UTC),
            )
        except BaselineExists:
            results.append({**entry, "result": "already_seeded_concurrently"})
            continue
        results.append({**entry, "result": "seeded", "version": document.version})
    return results


def plan_replace(store: PolicyAuthorityStore, key: str, new_value: dict, expected_version: int) -> dict:
    """What a replace WOULD do: versions, digests and the per-role field diff."""
    if not key.startswith(DURATION_CATALOG_PREFIX):
        raise SeedRefused(f"--replace is only permitted for {DURATION_CATALOG_PREFIX}<provider> keys, got {key!r}")
    current = store.read_optional(key)
    if current is None:
        raise SeedRefused(f"{key!r} does not exist; --replace never creates -- seed it first without --replace")
    current_value = _denormalise(current.value)
    if current.version != expected_version:
        raise SeedRefused(
            f"{key!r} is at version {current.version}, not --expected-version {expected_version}; "
            "re-read the document and review the current values before replacing"
        )
    diff: dict[str, dict[str, list]] = {}
    for role in sorted(set(current_value) | set(new_value)):
        old_entry, new_entry = current_value.get(role, {}), new_value.get(role, {})
        for field in sorted(set(old_entry) | set(new_entry)):
            if old_entry.get(field) != new_entry.get(field):
                diff.setdefault(role, {})[field] = [old_entry.get(field), new_entry.get(field)]
    return {
        "action": "replace",
        "key": key,
        "current_version": current.version,
        "current_digest": document_digest(current_value),
        "new_digest": document_digest(new_value),
        "diff": diff,
    }


def apply_replace(
    store: PolicyAuthorityStore, key: str, new_value: dict, *, expected_version: int, reviewed_by: str
) -> dict:
    try:
        document = store.replace_baseline(
            key,
            new_value,
            expected_version=expected_version,
            source="operator_file_replace",
            reviewed_by=reviewed_by,
            now=datetime.now(UTC),
        )
    except VersionConflict as error:
        raise SeedRefused(f"{key!r} changed version between the plan and the write: {error}") from error
    except BaselineMissing as error:
        raise SeedRefused(f"{key!r} was deleted between the plan and the write: {error}") from error
    except ReplaceNotPermitted as error:
        raise SeedRefused(str(error)) from error
    return {"key": key, "result": "replaced", "version": document.version}


def reproject(store: PolicyAuthorityStore) -> dict:
    """Rewrite the PUBLIC ruleset row from the PROTECTED document.

    The documented repair for a crash between the boundary's two writes, which
    leaves GitHub current and the other three providers stale. Reuses the
    boundary's own projection writer so the repair and the normal path cannot
    disagree about what a projection looks like.

    Writes ONLY the public copy -- it cannot change what GitHub enforces.
    """
    from src.security.admin_authoring import project_ruleset_to_public

    protected = store.read(RULESET_KEY)
    document = _denormalise(protected.value)
    project_ruleset_to_public(document)
    return {
        "action": "reprojected",
        "protected_row_version": protected.version,
        "document_version": document.get("version"),
        "digest": document_digest(document),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Seed the protected GitHub authorization documents (dry run unless --write).",
    )
    parser.add_argument(
        "--reviewed-by",
        help="The person who reviewed this seed. Recorded as provenance beside each document.",
    )
    parser.add_argument(
        "--github-installation",
        action="append",
        default=None,
        metavar="ORG_ID:INSTALLATION_ID",
        help=(
            "Seed the optional per-org github_installation#<ORG_ID> document. Repeatable, once per "
            "organization. organization_id must be one of the "
            "github_organizations configured in infrastructure/terraform/terraform.tfvars, "
            "or the seed is refused (cross-tenant grant risk). Omit to leave these documents untouched."
        ),
    )
    parser.add_argument(
        "--duration-catalog",
        action="append",
        default=[],
        dest="duration_catalogs",
        metavar="PROVIDER=PATH",
        help=(
            "Seed the protected duration catalog for PROVIDER from a JSON file "
            "{role: {maximum_hours, default_hours}} covering every role of that provider. "
            "Validated before any table read. Repeatable. Omit to leave catalogs untouched."
        ),
    )
    parser.add_argument(
        "--only",
        default=None,
        metavar="KEY[,KEY...]",
        help=(
            "Restrict the plan to these document keys (comma-separated). Applies to BOTH "
            "the dry run and --write, so the dry run previews exactly what --write will do. "
            "An unknown or unplannable key is refused before anything is written. Omit to "
            "plan every configured document, exactly as before this option existed."
        ),
    )
    parser.add_argument(
        "--replace",
        default=None,
        metavar="KEY",
        help="Replace an EXISTING duration_catalog#<provider> document under compare-and-swap. "
        "Requires --expected-version and exactly one matching --duration-catalog.",
    )
    parser.add_argument(
        "--expected-version",
        default=None,
        type=int,
        help="The version of the document you reviewed. Required with --replace.",
    )
    parser.add_argument(
        "--write",
        action="store_true",
        help="Actually write. Without this the tool prints the plan and changes nothing.",
    )
    parser.add_argument(
        "--reproject",
        action="store_true",
        help="Repair the PUBLIC ruleset row from the protected document. Writes no protected state.",
    )
    parser.add_argument("--table", default=os.environ.get("POLICY_AUTHORITY_TABLE"))
    parser.add_argument("--region", default=os.environ.get("AWS_DEFAULT_REGION") or os.environ.get("AWS_REGION"))
    args = parser.parse_args(argv)

    if not args.table:
        sys.stderr.write("refused: --table or POLICY_AUTHORITY_TABLE is required\n")
        return 2
    if not args.region:
        # CLAUDE.md: the profile alone gives NoRegionError, so this is a named
        # refusal rather than a boto stack trace.
        sys.stderr.write("refused: --region or AWS_DEFAULT_REGION is required (a profile alone is not enough)\n")
        return 2

    # HOISTED ABOVE ``if args.reproject:``. These are pure argument-shape
    # checks with no dependency on ``--reproject``'s own early return -- the
    # review finding this fixes is that ``--reproject`` used to exit 0 BEFORE
    # either check ran, so `--replace ... --reproject` silently ran a
    # reproject dry-run and dropped `--replace` on the floor, and the
    # `or args.reproject` half of the second check was dead code no argv
    # could ever reach.
    if args.replace is not None or args.expected_version is not None:
        if args.replace is None or args.expected_version is None:
            sys.stderr.write("refused: --replace KEY and --expected-version N must be given together\n")
            return 2
        if args.only is not None or args.reproject:
            sys.stderr.write("refused: --replace cannot be combined with --only or --reproject\n")
            return 2

    store = PolicyAuthorityStore(table_name=args.table, region_name=args.region)

    if args.reproject:
        if not args.write:
            sys.stdout.write(
                json.dumps({"mode": "dry-run", "would": "rewrite the public ruleset row from the protected document"})
                + "\n"
            )
            return 0
        json.dump(reproject(store), sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 0

    if not args.reviewed_by:
        sys.stderr.write("refused: --reviewed-by is required; provenance names a person, never a tool\n")
        return 2

    if args.replace is not None:
        try:
            catalog_paths = parse_duration_catalog_args(args.duration_catalogs)
            provider = args.replace.removeprefix(DURATION_CATALOG_PREFIX)
            if not args.replace.startswith(DURATION_CATALOG_PREFIX):
                raise SeedRefused(
                    f"--replace is only permitted for {DURATION_CATALOG_PREFIX}<provider> keys, got {args.replace!r}"
                )
            if list(catalog_paths) != [provider]:
                raise SeedRefused(f"--replace {args.replace} requires exactly one --duration-catalog {provider}=PATH")
            new_value = load_duration_catalog_file(provider, catalog_paths[provider])
            plan = plan_replace(store, args.replace, new_value, args.expected_version)
            if not args.write:
                json.dump(
                    {"mode": "dry-run", "plan": plan, "hint": "re-run with --write to apply"},
                    sys.stdout,
                    indent=2,
                    sort_keys=True,
                    default=str,
                )
                sys.stdout.write("\n")
                return 0
            result = apply_replace(
                store, args.replace, new_value, expected_version=args.expected_version, reviewed_by=args.reviewed_by
            )
        except SeedRefused as error:
            sys.stderr.write(f"refused: {error}\n")
            return 2
        json.dump({"mode": "write", "plan": plan, "result": result}, sys.stdout, indent=2, sort_keys=True, default=str)
        sys.stdout.write("\n")
        return 0

    try:
        # RESOLVED BEFORE ANY I/O. An unknown or unplannable --only key is a
        # pure argument-shape error and must be refused before the tool reads
        # a single table -- not discovered only after the ruleset (or
        # whichever documents ARE plannable) already validated cleanly.
        catalog_paths = parse_duration_catalog_args(args.duration_catalogs)
        candidate_keys = _candidate_keys(github_installation=args.github_installation, duration_catalogs=catalog_paths)
        selected = resolve_selection(args.only, candidate_keys)

        # PARSED HERE, NOT INSIDE read_sources. A catalog file's shape is a
        # pure argument-shape check with no dependency on any table --
        # refusing it only at the end of read_sources, after the
        # ruleset/auto_approve/workflows reads have already run, would make
        # "refused before any I/O" false for this document exactly the way
        # the tool used to be wrong about the role mapping it has since
        # retired. Skipped entirely when the key was filtered out by --only,
        # mirroring how the installation branch skips validation when not
        # wanted.
        duration_catalogs = {
            provider: load_duration_catalog_file(provider, path)
            for provider, path in catalog_paths.items()
            if selected is None or f"{DURATION_CATALOG_PREFIX}{provider}" in selected
        }

        sources, provenance_sources = read_sources(
            store=store,
            github_installation=args.github_installation,
            duration_catalogs=duration_catalogs,
            only=selected,
        )
        plan = build_plan(store, sources)
    except SeedRefused as error:
        # REFUSED BEFORE ANY WRITE. The whole plan is validated first so a bad
        # document cannot leave the others seeded.
        sys.stderr.write(f"refused: {error}\n")
        return 2

    if not args.write:
        json.dump(
            {
                "mode": "dry-run",
                "plan": plan,
                "only": sorted(selected) if selected is not None else None,
                "hint": "re-run with --write to apply",
            },
            sys.stdout,
            indent=2,
            sort_keys=True,
            default=str,
        )
        sys.stdout.write("\n")
        return 0

    results = apply_plan(
        store,
        sources,
        plan,
        reviewed_by=args.reviewed_by,
        source="public_tables",
        provenance_sources=provenance_sources,
    )
    json.dump(
        {"mode": "write", "results": results, "only": sorted(selected) if selected is not None else None},
        sys.stdout,
        indent=2,
        sort_keys=True,
        default=str,
    )
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
