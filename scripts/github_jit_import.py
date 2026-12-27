"""Task 25: reviewable Axiom -> this-system lease-import manifest builder
(github-jit-axiom-cutover handoff; plan Tasks 12-24 own the rest of
``src/github_jit/`` in a peer worktree, actively rewriting
``entitlement_store``/``authority_store``/``authority`` under this work).

**What this is.** A standalone, read-only tool that turns an operator's
exported Axiom lease inventory (a JSON list of rows) into a REVIEWABLE
manifest: every row is validated, classified into exactly one disposition
bucket, and never written anywhere. There is no I/O seam in this module for
a write to happen through -- no boto3, no DynamoDB, no ``src.services``
import of any kind. Building a manifest is pure data transformation.

**Why dry-run is the load-bearing default, not a flag.** Requirement 1
(brief): default dry-run, ZERO writes; live adoption requires an explicit
flag. ``build_manifest`` alone can never write anything, by construction
(see the structural import test in ``tests/github_jit/test_import.py``).
``run_live`` is the only path that ever calls
``src.github_jit.import_adoption.adopt_imported_lease`` -- and that
function is a deliberate ``NotImplementedError`` stub the peer session
wires in after Task 20 (see that module's docstring). Live mode is
therefore, today, provably inert: every call it could make ends in that
raise, never a write.

**Why UNKNOWN never collapses to ABSENT (requirement 6).** A row without
COMPLETE baseline evidence (state, and for a known state: source,
observed_at, evidence_ref; for PRESENT: also a role from
``models.ROLE_ORDER``) is never handed to ``models.DirectBaseline``'s
constructor to let validation reject it -- that would conflate "the row
was malformed" with "the row legitimately marks a known role", both of
which raise the same ``ValueError`` from ``DirectBaseline.__post_init__``.
Instead this module checks completeness itself BEFORE construction, and
any incompleteness produces an explicit UNKNOWN evidence block with a
disposition reason, routed to ``needs_admin_resolution`` -- never to
``adoptable``, per the brief and ``models.DirectBaseline``'s own tri-state
invariant.

**Why duplicates and overlaps are different buckets (requirement 8).** An
EXACT duplicate (identical org/repo/user/role/deadline) is definitionally
the same restoration obligation observed twice -- the second copy is
deduped with a flag, no admin needed. An OVERLAP (same org/repo/user, but
a DIFFERING role or deadline) is two DIFFERENT obligations claiming to
manage the same direct assignment -- spec section 8's "never have two
independent restorers managing the same direct assignment" -- and that
disagreement is exactly what an admin must resolve, not something this
tool may guess at. Dedup runs first, so an exact triplicate collapses to
one adoptable row rather than tripping the overlap check against its own
copies.

**Why the deadline is echoed as ``parsed.isoformat()``, not the raw
string.** Requirement 3: never reset duration, never assume UTC on a naive
input. Echoing the input string verbatim would let a bug in the *parsing*
path (e.g. silently normalizing an offset, or capping the value) go
unnoticed by every test that only compares strings byte-for-byte against
the original. Round-tripping through ``datetime.fromisoformat`` and back
proves the value the manifest advertises is the value that was actually
parsed and will actually be adopted.

**expected_generation (requirement 11).** This script has no store to read
a generation from -- it CANNOT import ``entitlement_store`` (peer-owned,
being rewritten). ``expected_generation`` must come from the SAME
operator-supplied export/inventory as everything else in the row. A row
missing it is still eligible for the dry-run manifest (so an operator can
see it needs backfilling before going live) but ``run_live`` refuses it
before ever calling ``adopt_imported_lease``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import UTC, datetime

from src.github_jit import models
from src.github_jit.import_adoption import adopt_imported_lease

REQUIRED_IDENTITY_FIELDS = ("organization_id", "repository_id", "user_id")


class ManifestBindingError(Exception):
    """Raised when approver evidence does not bind to the exact manifest
    content it claims to approve (requirement 10) -- e.g. the manifest was
    edited after an approver reviewed and signed off on an earlier digest.
    This must never be caught and downgraded inside this module."""


def _normalize_id(value) -> str | None:
    """Accepts either an ``int`` or a decimal string and returns the
    canonical decimal-string form; returns ``None`` for anything else
    (including ``bool``, which is an ``int`` subclass, and any
    non-digit/negative string). GitHub's own exports emit these IDs as
    JSON integers, not strings -- refusing every int-shaped ID would refuse
    a real export wholesale, so both spellings are accepted on input.
    Every DOWNSTREAM use (dedupe/overlap keys, the manifest row itself)
    reads the normalized string, never the raw input, so two rows naming
    the same user as ``555`` and ``"555"`` are recognized as the same
    identity rather than silently treated as different ones.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str) and value.isdigit():
        return value
    return None


def _row_identity_disposition(row: dict) -> tuple[str | None, dict[str, str]]:
    """Returns ``(refusal_reason_or_None, normalized_ids)``.

    Login-only rows are refused even when every other field is present --
    requirement 2 requires IMMUTABLE NUMERIC IDs for org/repo/user; a login
    or slug is presentation only (mirrors
    ``models.VerifiedGitHubIdentity``'s ``github_login`` docstring) and
    must never substitute for the numeric ``user_id``. Accepts ``int`` or
    decimal-string form for each ID (see ``_normalize_id``).
    """
    missing = [f for f in REQUIRED_IDENTITY_FIELDS if row.get(f) is None]
    if missing:
        if "user_id" in missing and row.get("user_login"):
            return "identity_login_only", {}
        return "identity_incomplete", {}

    normalized: dict[str, str] = {}
    for field in REQUIRED_IDENTITY_FIELDS:
        value = _normalize_id(row[field])
        if value is None:
            return ("identity_login_only" if field == "user_id" else "identity_incomplete"), {}
        normalized[field] = value
    return None, normalized


def _parse_deadline(raw) -> tuple[datetime | None, str | None]:
    """Returns (parsed_datetime, refusal_reason). Never assumes UTC on a
    naive input (requirement 3) -- a naive value is refused, not coerced."""
    if not raw:
        return None, "deadline_missing"
    try:
        parsed = datetime.fromisoformat(raw)
    except (TypeError, ValueError):
        return None, "deadline_unparseable"
    if parsed.tzinfo is None or parsed.tzinfo.utcoffset(parsed) is None:
        return None, "deadline_naive"
    return parsed, None


_BASELINE_SOURCE_BY_NAME = {
    "permission_sources": models.DirectBaseline.Source.PERMISSION_SOURCES,
    "admin_import": models.DirectBaseline.Source.ADMIN_IMPORT,
}


def _unknown_baseline(*, now: datetime, reason: str) -> models.DirectBaseline:
    """The ONE place an UNKNOWN ``models.DirectBaseline`` is constructed in
    this module -- every incompleteness path below funnels into this, so
    "missing evidence" and "genuinely UNKNOWN evidence" can never diverge.
    """
    return models.DirectBaseline(
        state=models.DirectBaseline.State.UNKNOWN,
        direct_role=None,
        source=None,
        observed_at=now,
        evidence_ref=None,
        reason=reason,
    )


def _resolve_baseline_evidence(row: dict, *, now: datetime) -> models.DirectBaseline:
    """Bridges the operator export's baseline block (same {state, role,
    reason} + source/observed_at/evidence_ref vocabulary as
    ``scripts.github_jit_probe.DirectBaseline``/``BaselineState``) into a
    real ``models.DirectBaseline`` -- requirement 6 (brief) asks for the
    genuine tri-state to be REUSED, not re-invented as parallel string
    literals. This function pre-checks completeness itself (so a merely
    malformed row never raises the SAME ``ValueError`` a legitimately
    unresolved baseline would from ``DirectBaseline.__post_init__`` -- that
    conflation is exactly what would make "this row is broken" and "this
    row is honestly UNKNOWN" indistinguishable) and only constructs
    ``models.DirectBaseline`` once a candidate state/role/source/
    observed_at/evidence_ref combination is already known to be
    constructible. The model's own validation is still a REAL second gate
    here, not bypassed: any combination this function's pre-check judged
    complete but that the model itself still rejects (e.g. a role the
    pre-check missed) surfaces as an actual ``ValueError`` rather than a
    silently-accepted row -- there is no bare ``except`` around the
    construction calls below.
    """
    baseline = row.get("baseline")
    if not isinstance(baseline, dict):
        return _unknown_baseline(now=now, reason="baseline_missing")

    state = baseline.get("state")
    if state not in ("present", "absent", "unknown"):
        return _unknown_baseline(now=now, reason="baseline_state_invalid")

    if state == "unknown":
        return _unknown_baseline(now=now, reason=baseline.get("reason") or "baseline_unresolved")

    source_name = baseline.get("source")
    observed_at_raw = baseline.get("observed_at")
    evidence_ref = baseline.get("evidence_ref")
    if source_name not in _BASELINE_SOURCE_BY_NAME or not evidence_ref or not observed_at_raw:
        return _unknown_baseline(now=now, reason="baseline_evidence_incomplete")
    try:
        observed_at = datetime.fromisoformat(observed_at_raw)
    except (TypeError, ValueError):
        return _unknown_baseline(now=now, reason="baseline_observed_at_unparseable")
    if observed_at.tzinfo is None or observed_at.tzinfo.utcoffset(observed_at) is None:
        return _unknown_baseline(now=now, reason="baseline_observed_at_naive")

    role = baseline.get("role")
    source = _BASELINE_SOURCE_BY_NAME[source_name]
    if state == "present":
        if role not in models.ROLE_ORDER:
            return _unknown_baseline(now=now, reason="baseline_role_invalid")
        return models.DirectBaseline(
            state=models.DirectBaseline.State.PRESENT,
            direct_role=role,
            source=source,
            observed_at=observed_at,
            evidence_ref=evidence_ref,
        )

    # state == "absent"
    if role is not None:
        return _unknown_baseline(now=now, reason="baseline_absent_carries_role")
    return models.DirectBaseline(
        state=models.DirectBaseline.State.ABSENT,
        direct_role=None,
        source=source,
        observed_at=observed_at,
        evidence_ref=evidence_ref,
    )


def _baseline_to_manifest_dict(baseline: models.DirectBaseline) -> dict:
    """Manifest rows carry plain JSON-serializable dicts, not live
    ``DirectBaseline`` instances -- this is the one place that projection
    happens, using ``.known`` (never touching ``.direct_role`` on an
    unknown baseline, which would raise) so the manifest's JSON vocabulary
    stays field-for-field aligned with ``scripts.github_jit_probe``'s
    ``DirectBaseline.to_dict()``. Requirement 2: the manifest must carry
    "verified baseline evidence + provenance" -- a known (PRESENT/ABSENT)
    baseline's ``source``/``observed_at``/``evidence_ref`` are included,
    not just its state and role, so a reviewer can actually verify the
    claim rather than trust an unsourced assertion.
    """
    result = {
        "state": baseline.state.value,
        "role": baseline.direct_role if baseline.known else None,
        "reason": baseline.reason,
    }
    if baseline.known:
        result["source"] = baseline.source.value
        result["observed_at"] = baseline.observed_at.isoformat()
        result["evidence_ref"] = baseline.evidence_ref
    return result


def _resolve_revocation_owner(row: dict) -> tuple[dict | None, str | None]:
    """Requirement 7: never infer App/lease ownership from a collaborator
    listing. A ``collaborators`` field on the row (an operator export may
    legitimately carry one for other purposes) is NEVER consulted here --
    only an explicit ``revocation_owner`` block with an ``evidence_ref``
    counts as verified ownership.
    """
    owner = row.get("revocation_owner")
    if not isinstance(owner, dict) or not owner.get("kind") or not owner.get("evidence_ref"):
        return None, "revocation_owner_unverified"
    return {"kind": owner["kind"], "evidence_ref": owner["evidence_ref"]}, None


def _classify_row(row: dict, *, now: datetime) -> dict:
    """Validates one raw export row in isolation (no cross-row logic --
    dedup/overlap is a second pass in ``build_manifest``). Returns a dict
    with at least ``row_id`` and ``bucket`` in {"adoptable", "refused",
    "needs_admin_resolution"}, plus bucket-specific fields.

    Every result that resolves a normalized identity triple (organization,
    repository, user -- see ``_normalize_id``) carries it under
    ``identity_key``, REGARDLESS of bucket -- including a row later refused
    for its deadline or ownership. Overlap detection (``build_manifest``)
    needs that triple on every candidate sibling, not just rows that made
    it all the way to ``adoptable``: a competing claim on the same direct
    assignment is a real overlap (spec section 8) whether or not the OTHER
    row also happens to look clean. Only a row whose identity itself never
    resolved (login-only, or missing/malformed ids) carries no
    ``identity_key`` -- that is the one class of row an overlap cannot be
    detected against, since there is nothing to key it by; see
    ``docs/github-jit-axiom-cutover.md``.
    """
    row_id = row.get("row_id") or "<missing-row-id>"

    identity_reason, normalized_ids = _row_identity_disposition(row)
    if identity_reason is not None:
        return {"row_id": row_id, "bucket": "refused", "reason": identity_reason}

    identity_key = (normalized_ids["organization_id"], normalized_ids["repository_id"], normalized_ids["user_id"])

    if not row.get("role") or row["role"] not in models.ROLE_ORDER:
        return {"row_id": row_id, "bucket": "refused", "reason": "role_invalid", "identity_key": identity_key}

    deadline, deadline_reason = _parse_deadline(row.get("deadline"))
    if deadline_reason is not None:
        return {"row_id": row_id, "bucket": "refused", "reason": deadline_reason, "identity_key": identity_key}
    if deadline <= now:
        return {
            "row_id": row_id,
            "bucket": "refused",
            "reason": "expired_on_import",
            "identity_key": identity_key,
        }

    owner, owner_reason = _resolve_revocation_owner(row)
    if owner_reason is not None:
        return {"row_id": row_id, "bucket": "refused", "reason": owner_reason, "identity_key": identity_key}

    baseline = _resolve_baseline_evidence(row, now=now)
    baseline_evidence = _baseline_to_manifest_dict(baseline)

    # Requirement 6: the dangerous outcome (routing an unresolved baseline
    # to adoptable) must NEVER be the fall-through default. This checks
    # ``.known`` -- the model's own derived property, not a re-invented
    # string comparison -- and takes the SAFE branch
    # (needs_admin_resolution) as the explicit "if".
    #
    # This is NOT forward-safe against a new baseline state: ``.known`` is
    # defined as ``state is not UNKNOWN`` (models.py), so a third
    # not-really-known state added to ``DirectBaseline.State`` would read as
    # KNOWN here and route to adoptable. Anyone adding a state to that enum
    # must revisit this branch.
    if not baseline.known:
        return {
            "row_id": row_id,
            "bucket": "needs_admin_resolution",
            "disposition_reason": "baseline_unresolved",
            "baseline": baseline_evidence,
            "organization_id": normalized_ids["organization_id"],
            "repository_id": normalized_ids["repository_id"],
            "user_id": normalized_ids["user_id"],
            "role": row["role"],
            "deadline": deadline.isoformat(),
            "identity_key": identity_key,
        }

    manifest_row = {
        "row_id": row_id,
        "bucket": "adoptable",
        "organization_id": normalized_ids["organization_id"],
        "repository_id": normalized_ids["repository_id"],
        "user_id": normalized_ids["user_id"],
        "user_login": row.get("user_login"),
        "role": row["role"],
        "deadline": deadline.isoformat(),
        "baseline": baseline_evidence,
        "revocation_owner": owner,
        "expected_generation": row.get("expected_generation"),
        "adoption_sequence": ["register_cleanup", "switch_ownership"],
        "identity_key": identity_key,
    }
    if manifest_row["expected_generation"] is None:
        manifest_row["live_blockers"] = ["expected_generation_missing"]
    else:
        manifest_row["live_blockers"] = []
    return manifest_row


def _dedupe_key(row: dict) -> tuple:
    return (row["organization_id"], row["repository_id"], row["user_id"], row["role"], row["deadline"])


def _strip_internal_fields(row: dict) -> dict:
    """``identity_key`` is bookkeeping for this function only -- a tuple,
    not JSON-serializable as manifest content, and not part of this
    module's documented manifest contract. Every row is stripped of it
    before it is placed into a returned bucket.
    """
    return {k: v for k, v in row.items() if k != "identity_key"}


def build_manifest(raw_rows, *, now: datetime, export_ref: str) -> dict:
    """Pure transformation: operator-exported rows -> a reviewable
    manifest, no writes anywhere. ``now`` is always caller-supplied (never
    ``datetime.now()`` inside) so every test drives a fixed instant.

    Bucket order of operations: per-row validation first (identity, role,
    deadline, ownership, baseline; ``_classify_row``), THEN dedup among the
    ADOPTABLE rows that passed, THEN overlap across EVERY row -- in ANY
    bucket -- that resolved a normalized identity triple at all.

    Overlap is deliberately not limited to rows that also cleared every
    other check: a second Axiom lease naming the exact same (organization,
    repository, user) is a competing claim on the same direct assignment
    (spec section 8's "never have two independent restorers") the moment
    identity resolves, regardless of what ELSE is wrong with that sibling
    row -- an unresolved baseline, a naive deadline, an unverified
    revocation owner. An admin resolving one of these rows needs to see
    that a competing claim exists, not just whichever sibling happened to
    look clean in isolation. Only rows whose identity itself never
    resolved (login-only, or missing/malformed ids -- no ``identity_key``
    at all) are excluded from overlap detection: there is nothing to key
    them by (documented as a known gap in
    ``docs/github-jit-axiom-cutover.md``).

    A row found to overlap keeps its OWN original disposition and reason
    (an adoptable row moves to ``needs_admin_resolution`` with
    ``overlapping_lease``, since "adoptable" is no longer true once a
    competing claim exists; a row already refused or already routed to
    ``needs_admin_resolution`` for its own reason stays exactly where it
    was, with an added ``overlaps_with`` list) -- overlap augments a
    disposition, it never erases the ORIGINAL reason a non-adoptable
    sibling was already flagged for.

    Dedup runs first and only among adoptable candidates, so an exact
    triplicate collapses to one adoptable row instead of also tripping the
    overlap check against its own copies (requirement 8).
    """
    refused: list[dict] = []
    needs_admin_resolution: list[dict] = []
    deduplicated: list[dict] = []

    per_row_results = [_classify_row(row, now=now) for row in raw_rows]

    for result in per_row_results:
        if result["bucket"] == "refused":
            refused.append(result)

    candidates = [r for r in per_row_results if r["bucket"] == "adoptable"]

    seen_exact: dict[tuple, dict] = {}
    deduped_candidates: list[dict] = []
    for row in candidates:
        key = _dedupe_key(row)
        if key in seen_exact:
            deduplicated.append({"row_id": row["row_id"], "duplicate_of": seen_exact[key]["row_id"]})
            continue
        seen_exact[key] = row
        deduped_candidates.append(row)

    already_admin_rows = [r for r in per_row_results if r["bucket"] == "needs_admin_resolution"]
    refused_with_identity = [r for r in refused if "identity_key" in r]

    # Overlap pool: every row (from ANY bucket) that resolved an identity
    # triple -- deduped adoptable candidates, existing needs_admin rows,
    # AND refused rows whose identity nonetheless resolved (a naive
    # deadline or unverified owner does not erase who the row claims to be
    # about).
    overlap_pool: list[dict] = list(deduped_candidates) + list(already_admin_rows) + list(refused_with_identity)

    overlap_groups: dict[tuple, list[dict]] = {}
    for row in overlap_pool:
        overlap_groups.setdefault(row["identity_key"], []).append(row)

    overlapping_row_ids: dict[str, list[str]] = {}
    for group in overlap_groups.values():
        if len(group) <= 1:
            continue
        row_ids = [row["row_id"] for row in group]
        for row in group:
            overlapping_row_ids[row["row_id"]] = [rid for rid in row_ids if rid != row["row_id"]]

    adoptable: list[dict] = []
    for row in deduped_candidates:
        if row["row_id"] in overlapping_row_ids:
            needs_admin_resolution.append(
                _strip_internal_fields(
                    {
                        **row,
                        "bucket": "needs_admin_resolution",
                        "disposition_reason": "overlapping_lease",
                        "overlaps_with": overlapping_row_ids[row["row_id"]],
                    }
                )
            )
        else:
            adoptable.append(_strip_internal_fields(row))

    for row in already_admin_rows:
        if row["row_id"] in overlapping_row_ids:
            row = {**row, "overlaps_with": overlapping_row_ids[row["row_id"]]}
        needs_admin_resolution.append(_strip_internal_fields(row))

    refused = [
        _strip_internal_fields({**row, "overlaps_with": overlapping_row_ids[row["row_id"]]})
        if row["row_id"] in overlapping_row_ids
        else _strip_internal_fields(row)
        for row in refused
    ]

    body = {
        "export_ref": export_ref,
        "generated_at": now.isoformat(),
        "adoptable": adoptable,
        "refused": refused,
        "needs_admin_resolution": needs_admin_resolution,
        "deduplicated": deduplicated,
    }
    body["manifest_digest"] = compute_manifest_digest(body)
    return body


def compute_manifest_digest(manifest_body: dict) -> str:
    """SHA-256 over the manifest's canonical JSON serialization (sorted
    keys, no whitespace), EXCLUDING the digest field itself. Requirement
    10: this is what approver evidence must bind to, so a modified
    manifest (even one byte) is not coverable by evidence produced for an
    earlier version.
    """
    payload = {k: v for k, v in manifest_body.items() if k != "manifest_digest"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_approver_binding(manifest: dict, approver_evidence: dict) -> None:
    """Raises ``ManifestBindingError`` unless ``approver_evidence`` names
    the exact digest this manifest computes to right now."""
    expected = compute_manifest_digest(manifest)
    provided = (approver_evidence or {}).get("digest")
    if provided != expected:
        raise ManifestBindingError(
            f"approver_evidence digest {provided!r} does not match manifest content digest {expected!r} -- "
            "the manifest was modified after this evidence was produced"
        )


def run_live(manifest: dict, *, approver_evidence: dict) -> dict:
    """Live adoption path. Gate order: (1) approver evidence binds to the
    manifest's CURRENT content digest, (2) each adoptable row carries
    ``expected_generation`` -- rows lacking it are refused before ever
    calling ``adopt_imported_lease`` (requirement 11), (3) call
    ``adopt_imported_lease`` for each remaining row, IN ORDER, letting any
    exception it raises (today, always ``NotImplementedError`` -- the
    seam is unwired, see ``import_adoption.py``) propagate unmodified.
    This function must never catch that exception; a caller that wants to
    survive a partial run must not use this function's raise as a per-row
    signal -- it is a hard stop.
    """
    verify_approver_binding(manifest, approver_evidence)

    refused_live = []
    live_ready = []
    for row in manifest["adoptable"]:
        if row.get("expected_generation") is None:
            refused_live.append({"row_id": row["row_id"], "reason": "expected_generation_missing"})
            continue
        live_ready.append(row)

    adopted = []
    for row in live_ready:
        result = adopt_imported_lease(
            row,
            approver_evidence=approver_evidence,
            expected_generation=row["expected_generation"],
        )
        adopted.append(result)

    return {"adopted": adopted, "refused_live": refused_live}


def main(argv: list[str] | None = None) -> int:
    """Dry run (default): ``--export PATH`` builds and prints a fresh
    manifest -- always ``now``-dependent, never reused for approval.

    Live (``--live``): consumes the ALREADY-REVIEWED manifest artifact via
    ``--manifest PATH``, never rebuilds one from ``--export``. Requirement
    10 is a binding check against a manifest an approver actually saw; a
    manifest rebuilt from the export at live-run time would carry a fresh
    ``generated_at`` (and thus a fresh ``manifest_digest``) that could
    never match evidence produced against the manifest the approver
    reviewed earlier -- making ``--live`` permanently unreachable and,
    worse, creating pressure to weaken or bypass the binding check just to
    get it working. ``--live`` therefore REQUIRES ``--manifest`` (not
    ``--export``) and ``--approver-evidence``; using ``--export`` with
    ``--live`` is refused before any digest check runs.
    """
    parser = argparse.ArgumentParser(description="Build a reviewable Axiom lease-import manifest.")
    parser.add_argument("--export", help="Path to the operator-exported JSON row list (dry-run mode).")
    parser.add_argument(
        "--manifest",
        help="Path to a previously-built manifest JSON file (live mode; the artifact an approver reviewed).",
    )
    parser.add_argument("--live", action="store_true", help="Attempt live adoption (currently always refused/raises).")
    parser.add_argument("--approver-evidence", help="Path to a JSON file with {digest, approver_id, ...}.")
    args = parser.parse_args(argv)

    if args.live:
        if not args.manifest or not args.approver_evidence:
            sys.stderr.write("refused: --live requires --manifest and --approver-evidence\n")
            return 2
        with open(args.manifest, encoding="utf-8") as fh:
            manifest = json.load(fh)
        with open(args.approver_evidence, encoding="utf-8") as fh:
            approver_evidence = json.load(fh)

        try:
            result = run_live(manifest, approver_evidence=approver_evidence)
        except ManifestBindingError as error:
            sys.stderr.write(f"refused: {error}\n")
            return 2

        json.dump(result, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
        return 0

    if not args.export:
        sys.stderr.write("refused: dry-run mode requires --export\n")
        return 2

    with open(args.export, encoding="utf-8") as fh:
        raw_rows = json.load(fh)

    now = datetime.now(UTC)
    manifest = build_manifest(raw_rows, now=now, export_ref=args.export)

    json.dump(manifest, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
