"""Task 25: Axiom lease-import manifest builder (github-jit-axiom-cutover
handoff). Tests drive ``scripts/github_jit_import.py`` only through its
public pure functions -- ``build_manifest``, ``verify_approver_binding``,
``run_live`` -- never through ``main``'s argv/stdio plumbing, except the two
cases that specifically need it.

Every test constructs rows as plain dicts, the shape an operator's exported
Axiom inventory would produce (JSON in, JSON manifest out) -- never as
``models`` objects directly, because the whole point of this module is to
validate untrusted external input into those objects.
"""

from __future__ import annotations

import ast
import copy
import inspect
import json
from datetime import UTC, datetime, timedelta

import pytest
from src.github_jit import models

from scripts import github_jit_import as import_mod

NOW = datetime(2026, 9, 7, 12, 0, 0, tzinfo=UTC)
FAR_FUTURE = datetime(2099, 1, 1, tzinfo=UTC)


def _row(**overrides):
    """A fully valid, adoptable base row. Every mutation test starts from a
    deep copy of this and knocks out exactly one thing, so a fixture that
    goes RED under a mutation can only be reacting to that one change."""
    row = {
        "row_id": "row-1",
        "organization_id": "12345",
        "repository_id": "67890",
        "user_id": "555",
        "user_login": "octocat",
        "role": "write",
        "deadline": FAR_FUTURE.isoformat(),
        "baseline": {
            "state": "absent",
            "role": None,
            "reason": None,
            "source": "permission_sources",
            "observed_at": NOW.isoformat(),
            "evidence_ref": "axiom-export-2026-09-07#42",
        },
        "revocation_owner": {"kind": "axiom_app", "evidence_ref": "axiom-owner-record#42"},
        "expected_generation": 3,
    }
    row.update(overrides)
    return row


def _deep_row(**overrides):
    row = copy.deepcopy(_row())
    row.update(overrides)
    return row


def _build(rows, **kwargs):
    return import_mod.build_manifest(rows, now=NOW, export_ref="axiom-export-2026-09-07", **kwargs)


def _ids(bucket):
    return {row["row_id"] for row in bucket}


# ---------------------------------------------------------------------------
# Requirement 6: UNKNOWN baseline must never collapse to ABSENT
# ---------------------------------------------------------------------------


def test_missing_baseline_evidence_becomes_unknown_not_absent():
    row = _deep_row(row_id="r-unknown")
    del row["baseline"]
    manifest = _build([row])

    assert "r-unknown" not in _ids(manifest["adoptable"])
    resolved = {r["row_id"]: r for r in manifest["needs_admin_resolution"]}
    assert "r-unknown" in resolved
    assert resolved["r-unknown"]["baseline"]["state"] == "unknown"
    # Pins the SPECIFIC reason string, not just "some reason" -- a mutation
    # that swaps this literal for a different one must go red here.
    assert resolved["r-unknown"]["baseline"]["reason"] == "baseline_missing"
    assert resolved["r-unknown"]["disposition_reason"] == "baseline_unresolved"


def test_adoptable_row_baseline_carries_verified_provenance():
    """Requirement 2: the manifest must carry "verified baseline evidence
    + provenance", not just a bare state/role pair -- a reviewer must be
    able to see WHERE the baseline observation came from."""
    row = _row(row_id="r-provenance")
    manifest = _build([row])
    adopted = {r["row_id"]: r for r in manifest["adoptable"]}
    baseline = adopted["r-provenance"]["baseline"]
    assert baseline["state"] == "absent"
    assert baseline["source"] == "permission_sources"
    assert baseline["evidence_ref"] == "axiom-export-2026-09-07#42"
    assert baseline["observed_at"] == NOW.isoformat()


def test_baseline_present_missing_evidence_ref_becomes_unknown():
    """A row that CLAIMS a known state but omits the provenance
    models.DirectBaseline requires must still land as UNKNOWN -- the script
    must not construct DirectBaseline and let its own ValueError escape as
    an unrelated crash; incompleteness is itself an UNKNOWN reason."""
    row = _deep_row(row_id="r-incomplete")
    row["baseline"] = {"state": "present", "role": "read", "source": None, "observed_at": None, "evidence_ref": None}
    manifest = _build([row])

    assert "r-incomplete" not in _ids(manifest["adoptable"])
    resolved = {r["row_id"]: r for r in manifest["needs_admin_resolution"]}
    assert resolved["r-incomplete"]["baseline"]["state"] == "unknown"


def test_unknown_baseline_row_direct_role_access_raises_like_the_model():
    """Confirms the manifest's baseline evidence really is UNKNOWN in the
    models.DirectBaseline sense (not just a same-named string) by
    reconstructing the DirectBaseline the row implies and checking it
    raises on .direct_role, exactly as the frozen model documents."""
    row = _deep_row(row_id="r-unknown2")
    del row["baseline"]
    manifest = _build([row])
    resolved = {r["row_id"]: r for r in manifest["needs_admin_resolution"]}
    evidence = resolved["r-unknown2"]["baseline"]
    baseline = models.DirectBaseline(
        state=models.DirectBaseline.State(evidence["state"]),
        direct_role=evidence["role"],
        source=None,
        observed_at=NOW,
        evidence_ref=None,
        reason=evidence["reason"],
    )
    assert baseline.known is False
    with pytest.raises(ValueError, match="baseline_unresolved"):
        _ = baseline.direct_role


# ---------------------------------------------------------------------------
# Requirement 2/3: required identity fields, absolute deadline, tz-aware
# ---------------------------------------------------------------------------


def test_missing_expiry_is_refused():
    row = _deep_row(row_id="r-no-deadline")
    del row["deadline"]
    manifest = _build([row])
    refused = {r["row_id"]: r for r in manifest["refused"]}
    assert "r-no-deadline" in refused
    assert refused["r-no-deadline"]["reason"] == "deadline_missing"


def test_missing_identity_evidence_is_refused():
    row = _deep_row(row_id="r-no-org")
    del row["organization_id"]
    manifest = _build([row])
    refused = {r["row_id"]: r for r in manifest["refused"]}
    assert refused["r-no-org"]["reason"] == "identity_incomplete"


def test_login_only_row_without_numeric_user_id_is_refused():
    row = _deep_row(row_id="r-login-only")
    del row["user_id"]
    manifest = _build([row])
    assert "r-login-only" in _ids(manifest["refused"])
    refused = {r["row_id"]: r for r in manifest["refused"]}
    assert refused["r-login-only"]["reason"] == "identity_login_only"
    assert "r-login-only" not in _ids(manifest["adoptable"])


def test_integer_identity_fields_are_accepted_and_normalized_to_strings():
    """Minor finding: GitHub's own exports emit these IDs as JSON integers,
    not strings. Refusing every int-shaped id would refuse a real export
    wholesale -- accept int OR decimal-string, and normalize to string on
    the manifest so dedupe/overlap keys treat 555 and "555" as one
    identity."""
    row = _deep_row(row_id="r-int-ids", organization_id=12345, repository_id=67890, user_id=555)
    manifest = _build([row])
    adopted = {r["row_id"]: r for r in manifest["adoptable"]}
    assert "r-int-ids" in adopted
    assert adopted["r-int-ids"]["organization_id"] == "12345"
    assert adopted["r-int-ids"]["repository_id"] == "67890"
    assert adopted["r-int-ids"]["user_id"] == "555"


def test_boolean_identity_field_is_refused_not_accepted_as_an_int():
    """bool is an int subclass in Python -- must not silently coerce to
    '1'/'0' as a user id."""
    row = _deep_row(row_id="r-bool-id", user_id=True)
    manifest = _build([row])
    assert "r-bool-id" in _ids(manifest["refused"])


def test_naive_datetime_deadline_is_refused_not_assumed_utc():
    naive = (NOW + timedelta(days=10)).replace(tzinfo=None)
    row = _deep_row(row_id="r-naive", deadline=naive.isoformat())
    manifest = _build([row])
    assert "r-naive" in _ids(manifest["refused"])
    refused = {r["row_id"]: r for r in manifest["refused"]}
    assert refused["r-naive"]["reason"] == "deadline_naive"
    assert "r-naive" not in _ids(manifest["adoptable"])


def test_expired_on_import_row_is_refused_not_adopted():
    expired = NOW - timedelta(hours=1)
    row = _deep_row(row_id="r-expired", deadline=expired.isoformat())
    manifest = _build([row])
    refused = {r["row_id"]: r for r in manifest["refused"]}
    assert refused["r-expired"]["reason"] == "expired_on_import"
    assert "r-expired" not in _ids(manifest["adoptable"])


def test_unverified_revocation_ownership_is_refused():
    row = _deep_row(row_id="r-no-owner")
    del row["revocation_owner"]
    manifest = _build([row])
    refused = {r["row_id"]: r for r in manifest["refused"]}
    assert refused["r-no-owner"]["reason"] == "revocation_owner_unverified"


def test_collaborator_listing_never_substitutes_for_revocation_owner():
    """Requirement 7: a row that names the user in a collaborators listing
    but carries no explicit revocation-owner marker must still be refused
    -- the script must not treat 'they show up as a collaborator' as
    ownership evidence."""
    row = _deep_row(row_id="r-collab")
    del row["revocation_owner"]
    row["collaborators"] = [{"user_id": "555", "login": "octocat", "permission": "push"}]
    manifest = _build([row])
    assert "r-collab" in _ids(manifest["refused"])
    refused = {r["row_id"]: r for r in manifest["refused"]}
    assert refused["r-collab"]["reason"] == "revocation_owner_unverified"


# ---------------------------------------------------------------------------
# Requirement 3: never reset duration -- deadline preserved byte-for-byte
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("offset", ["+00:00", "+03:00"])
def test_deadline_preserved_exactly_across_offsets(offset):
    deadline = datetime(2030, 6, 15, 9, 30, 0, tzinfo=UTC).replace(tzinfo=None).isoformat() + offset
    row = _deep_row(row_id="r-preserve", deadline=deadline)
    manifest = _build([row])
    adopted = {r["row_id"]: r for r in manifest["adoptable"]}
    assert adopted["r-preserve"]["deadline"] == datetime.fromisoformat(deadline).isoformat()


def test_deadline_never_shortened_toward_a_default_duration():
    """Guards against a `min(deadline, now + default_duration)` mutation:
    uses a deadline far beyond any plausible default window."""
    far = NOW + timedelta(days=400)
    row = _deep_row(row_id="r-far", deadline=far.isoformat())
    manifest = _build([row])
    adopted = {r["row_id"]: r for r in manifest["adoptable"]}
    assert adopted["r-far"]["deadline"] == far.isoformat()


# ---------------------------------------------------------------------------
# Requirement 8: duplicates vs overlaps are different dispositions
# ---------------------------------------------------------------------------


def test_exact_duplicate_rows_are_deduped_with_a_flag():
    row_a = _deep_row(row_id="r-dup-a")
    row_b = _deep_row(row_id="r-dup-b")  # identical org/repo/user/role/deadline
    manifest = _build([row_a, row_b])

    assert _ids(manifest["adoptable"]) == {"r-dup-a"}
    deduped = {r["row_id"]: r for r in manifest["deduplicated"]}
    assert deduped["r-dup-b"]["duplicate_of"] == "r-dup-a"
    assert "r-dup-b" not in _ids(manifest["needs_admin_resolution"])


def test_overlapping_lease_differing_role_routes_to_admin_resolution():
    row_a = _deep_row(row_id="r-overlap-a", role="write")
    row_b = _deep_row(row_id="r-overlap-b", role="admin")  # same org/repo/user, different role
    manifest = _build([row_a, row_b])

    resolved_ids = _ids(manifest["needs_admin_resolution"])
    assert {"r-overlap-a", "r-overlap-b"} <= resolved_ids
    assert _ids(manifest["adoptable"]).isdisjoint({"r-overlap-a", "r-overlap-b"})
    assert _ids(manifest["deduplicated"]).isdisjoint({"r-overlap-a", "r-overlap-b"})


def test_overlap_detected_against_sibling_with_unknown_baseline():
    """I3: an overlap must be caught even when the competing sibling never
    reached 'adoptable' at all -- here because its baseline is UNKNOWN. The
    clean row must NOT be silently adopted alone while Axiom still holds a
    live, un-reconciled competing claim on the same direct assignment."""
    clean = _deep_row(row_id="r-clean-vs-unknown", role="admin")
    sibling = _deep_row(row_id="r-unknown-sibling", role="admin")
    del sibling["baseline"]
    manifest = _build([clean, sibling])

    assert "r-clean-vs-unknown" not in _ids(manifest["adoptable"])
    resolved = {r["row_id"]: r for r in manifest["needs_admin_resolution"]}
    assert resolved["r-clean-vs-unknown"]["disposition_reason"] == "overlapping_lease"
    # The sibling's OWN original disposition (still unknown baseline) must
    # survive -- overlap augments it, it does not erase or replace it.
    assert resolved["r-unknown-sibling"]["disposition_reason"] == "baseline_unresolved"
    assert "r-clean-vs-unknown" in resolved["r-unknown-sibling"]["overlaps_with"]


def test_overlap_detected_against_sibling_with_naive_deadline():
    """I3 variant 2: the competing sibling was refused for a naive
    deadline, not routed to needs_admin_resolution -- overlap detection
    must still catch it, since identity resolved before the deadline check
    ran."""
    clean = _deep_row(row_id="r-clean-vs-naive", role="admin")
    naive_deadline = (NOW + timedelta(days=5)).replace(tzinfo=None).isoformat()
    sibling = _deep_row(row_id="r-naive-sibling", role="admin", deadline=naive_deadline)
    manifest = _build([clean, sibling])

    assert "r-clean-vs-naive" not in _ids(manifest["adoptable"])
    resolved = {r["row_id"]: r for r in manifest["needs_admin_resolution"]}
    assert resolved["r-clean-vs-naive"]["disposition_reason"] == "overlapping_lease"
    refused = {r["row_id"]: r for r in manifest["refused"]}
    assert refused["r-naive-sibling"]["reason"] == "deadline_naive"
    assert "r-clean-vs-naive" in refused["r-naive-sibling"]["overlaps_with"]


def test_overlap_detected_against_sibling_with_no_revocation_owner():
    """I3 variant 3: the competing sibling was refused for an unverified
    revocation owner."""
    clean = _deep_row(row_id="r-clean-vs-no-owner", role="admin")
    sibling = _deep_row(row_id="r-no-owner-sibling", role="admin")
    del sibling["revocation_owner"]
    manifest = _build([clean, sibling])

    assert "r-clean-vs-no-owner" not in _ids(manifest["adoptable"])
    resolved = {r["row_id"]: r for r in manifest["needs_admin_resolution"]}
    assert resolved["r-clean-vs-no-owner"]["disposition_reason"] == "overlapping_lease"
    refused = {r["row_id"]: r for r in manifest["refused"]}
    assert refused["r-no-owner-sibling"]["reason"] == "revocation_owner_unverified"
    assert "r-clean-vs-no-owner" in refused["r-no-owner-sibling"]["overlaps_with"]


def test_login_only_sibling_cannot_be_checked_for_overlap():
    """Documents the one known gap: a row whose identity never resolved
    (login-only) carries no identity_key and so cannot be matched against
    a sibling for overlap -- both rows are handled independently. This is
    a known, documented limitation (see docs/github-jit-axiom-cutover.md),
    not a silent one."""
    clean = _deep_row(row_id="r-clean-alone", role="admin")
    login_only_sibling = _deep_row(row_id="r-login-only-sibling", role="admin")
    del login_only_sibling["user_id"]
    manifest = _build([clean, login_only_sibling])

    # The clean row is unaffected -- no overlap could be detected against
    # a sibling with no resolvable identity.
    assert "r-clean-alone" in _ids(manifest["adoptable"])
    refused = {r["row_id"]: r for r in manifest["refused"]}
    assert refused["r-login-only-sibling"]["reason"] == "identity_login_only"
    assert "overlaps_with" not in refused["r-login-only-sibling"]


def test_duplicate_and_overlap_dispositions_are_distinguishable():
    dup_a = _deep_row(row_id="dup-a")
    dup_b = _deep_row(row_id="dup-b")
    overlap_a = _deep_row(row_id="ov-a", user_id="999", role="write")
    overlap_b = _deep_row(row_id="ov-b", user_id="999", role="read")
    manifest = _build([dup_a, dup_b, overlap_a, overlap_b])

    assert _ids(manifest["deduplicated"]) == {"dup-b"}
    assert {"ov-a", "ov-b"} <= _ids(manifest["needs_admin_resolution"])
    # The two dispositions must never be conflated into one bucket.
    assert "dup-b" not in _ids(manifest["needs_admin_resolution"])
    assert "ov-a" not in _ids(manifest["deduplicated"])


# ---------------------------------------------------------------------------
# Requirement 4: never grant merely because a row exists (adoptable != write)
# ---------------------------------------------------------------------------


_ALLOWED_GITHUB_JIT_MODULES = {"src.github_jit.models", "src.github_jit.import_adoption"}


def _forbidden_imports(source_text: str) -> list[str]:
    """Returns every import statement in ``source_text`` that violates the
    zero-writes/peer-isolation contract: no ``boto3``/``botocore``/
    ``src.services`` import of any kind, and no ``src.github_jit`` import
    except exactly ``models`` or ``import_adoption``.

    A standalone, independently-testable function (not inlined into the
    test body) so THIS function's own correctness can be pinned by
    parametrized cases below, rather than trusting a single real-module
    walk to exercise every spelling an import could take. Handles all
    three shapes an offending import can take:
      * ``from src.github_jit import entitlement_store`` (module is the
        package, the alias names the forbidden submodule)
      * ``from src.github_jit.entitlement_store import X`` (module IS the
        forbidden submodule)
      * ``import src.github_jit.entitlement_store`` (bare Import, same)
    """
    tree = ast.parse(source_text)
    violations: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.name
                is_forbidden_prefix = name.startswith(("boto3", "botocore", "src.services"))
                is_forbidden_github_jit = name.startswith("src.github_jit") and name not in _ALLOWED_GITHUB_JIT_MODULES
                if is_forbidden_prefix or is_forbidden_github_jit:
                    violations.append(f"import {name}")
        elif isinstance(node, ast.ImportFrom) and node.module:
            module = node.module
            if module.startswith(("boto3", "botocore", "src.services")):
                violations.append(f"from {module} import ...")
            elif module == "src.github_jit":
                for alias in node.names:
                    full = f"{module}.{alias.name}"
                    if full not in _ALLOWED_GITHUB_JIT_MODULES:
                        violations.append(f"from {module} import {alias.name}")
            elif module.startswith("src.github_jit.") and module not in _ALLOWED_GITHUB_JIT_MODULES:
                violations.append(f"from {module} import ...")

    return violations


@pytest.mark.parametrize(
    "snippet",
    [
        "from src.github_jit import entitlement_store",
        "from src.github_jit.entitlement_store import EntitlementStore",
        "import src.github_jit.entitlement_store",
        "import boto3",
        "from src.services import dynamo",
    ],
)
def test_forbidden_imports_detects_every_offending_spelling(snippet):
    """Pins ``_forbidden_imports`` itself: each of these synthetic
    snippets must be flagged, covering both the dotted-module and the
    from-package-import-submodule spellings the same forbidden import can
    take (the exact gap a prior round of this guard missed for the dotted
    ``from src.github_jit import X`` form)."""
    assert _forbidden_imports(snippet) != []


def test_forbidden_imports_allows_models_and_import_adoption():
    snippet = "from src.github_jit import models\nfrom src.github_jit.import_adoption import adopt_imported_lease\n"
    assert _forbidden_imports(snippet) == []


def test_building_a_manifest_performs_zero_writes():
    """Structural guard: the module that builds manifests must not import
    boto3/botocore/dynamodb, or any peer-owned src.github_jit submodule
    beyond models and import_adoption -- there is no I/O seam through which
    a write could happen at all. Uses the same ``_forbidden_imports``
    pinned above against the module's own real source."""
    source = inspect.getsource(import_mod)
    violations = _forbidden_imports(source)
    assert violations == [], f"forbidden imports found: {violations}"


def test_dry_run_calls_adopt_imported_lease_zero_times(monkeypatch):
    """Requirement 4 + brief's dry-run hygiene bar: monkeypatch
    adopt_imported_lease to a sentinel that RAISES if invoked at all, then
    prove the dry-run path (build_manifest alone) never reaches it."""

    def _sentinel(*args, **kwargs):
        raise AssertionError("adopt_imported_lease must not be called during a dry run")

    monkeypatch.setattr(import_mod, "adopt_imported_lease", _sentinel)

    row = _row(row_id="r-dry")
    manifest = _build([row])
    assert "r-dry" in _ids(manifest["adoptable"])  # dry run still produces a reviewable manifest


# ---------------------------------------------------------------------------
# Requirement 10/11: content digest binding + expected_generation gating,
# and the live path hitting the REAL unwired stub
# ---------------------------------------------------------------------------


def test_manifest_carries_a_content_digest():
    manifest = _build([_row(row_id="r-digest")])
    assert manifest["manifest_digest"]
    assert isinstance(manifest["manifest_digest"], str)


def test_live_mode_refuses_when_approver_evidence_binds_to_a_different_digest():
    manifest = _build([_row(row_id="r-1")])
    tampered_manifest = copy.deepcopy(manifest)
    tampered_manifest["adoptable"][0]["role"] = "admin"  # one byte of drift after evidence was produced

    approver_evidence = {"digest": manifest["manifest_digest"], "approver_id": "admin-1"}

    with pytest.raises(import_mod.ManifestBindingError, match="digest"):
        import_mod.run_live(tampered_manifest, approver_evidence=approver_evidence)


def test_live_mode_refuses_row_lacking_expected_generation_before_calling_adopt(monkeypatch):
    row = _row(row_id="r-no-gen")
    del row["expected_generation"]
    manifest = _build([row])
    approver_evidence = {"digest": manifest["manifest_digest"], "approver_id": "admin-1"}

    def _sentinel(*args, **kwargs):
        raise AssertionError("adopt_imported_lease must not be called for a row lacking expected_generation")

    monkeypatch.setattr(import_mod, "adopt_imported_lease", _sentinel)

    result = import_mod.run_live(manifest, approver_evidence=approver_evidence)
    refused = {r["row_id"]: r for r in result["refused_live"]}
    assert refused["r-no-gen"]["reason"] == "expected_generation_missing"


def test_live_mode_against_real_stub_propagates_not_implemented_error():
    """The brief is explicit: do NOT stub adopt_imported_lease to succeed,
    and do NOT catch/swallow its NotImplementedError. This test imports the
    REAL src.github_jit.import_adoption.adopt_imported_lease (no
    monkeypatch) and proves run_live lets the raise propagate for a fully
    valid, otherwise-adoptable row."""
    manifest = _build([_row(row_id="r-live")])
    approver_evidence = {"digest": manifest["manifest_digest"], "approver_id": "admin-1"}

    with pytest.raises(NotImplementedError):
        import_mod.run_live(manifest, approver_evidence=approver_evidence)


def test_dedupe_and_overlap_rows_never_reach_adopt_imported_lease_in_live_mode(monkeypatch):
    """Only the adoptable bucket may ever reach adopt_imported_lease."""
    dup_a = _row(row_id="dup-a")
    dup_b = _row(row_id="dup-b")
    manifest = _build([dup_a, dup_b])
    approver_evidence = {"digest": manifest["manifest_digest"], "approver_id": "admin-1"}

    calls = []

    def _recording_stub(manifest_row, *, approver_evidence, expected_generation):
        calls.append(manifest_row["row_id"])
        raise NotImplementedError("stub")

    monkeypatch.setattr(import_mod, "adopt_imported_lease", _recording_stub)

    with pytest.raises(NotImplementedError):
        import_mod.run_live(manifest, approver_evidence=approver_evidence)

    assert calls == ["dup-a"]


# ---------------------------------------------------------------------------
# CLI smoke: dry-run through main() writes nothing and emits JSON
# ---------------------------------------------------------------------------


def test_main_dry_run_emits_manifest_json_and_exits_zero(tmp_path, capsys):
    export_path = tmp_path / "export.json"
    export_path.write_text(json.dumps([_row(row_id="r-cli")]))

    exit_code = import_mod.main(["--export", str(export_path)])

    assert exit_code == 0
    output = json.loads(capsys.readouterr().out)
    assert "r-cli" in {r["row_id"] for r in output["adoptable"]}


def test_main_live_without_approver_evidence_path_is_refused_before_any_adoption(tmp_path, capsys, monkeypatch):
    export_path = tmp_path / "export.json"
    export_path.write_text(json.dumps([_row(row_id="r-cli-live")]))

    def _sentinel(*args, **kwargs):
        raise AssertionError("must not be called without approver evidence")

    monkeypatch.setattr(import_mod, "adopt_imported_lease", _sentinel)

    exit_code = import_mod.main(["--export", str(export_path), "--live"])

    assert exit_code != 0


def test_main_live_with_export_instead_of_manifest_is_refused():
    """I2: --live must consume the ALREADY-REVIEWED manifest artifact
    (--manifest), never rebuild one from --export -- a rebuilt manifest's
    generated_at (and thus digest) is now-dependent and could never match
    evidence produced against the manifest an approver actually reviewed."""
    exit_code = import_mod.main(
        ["--export", "/does/not/matter.json", "--live", "--approver-evidence", "/also/unused.json"]
    )
    assert exit_code != 0


def test_main_live_end_to_end_reaches_the_real_stub(tmp_path, capsys):
    """I2's required end-to-end proof: dry-run through main() to produce a
    manifest file, save approver evidence binding to ITS digest, then run
    main() again in --live mode consuming that saved manifest -- and
    confirm the raise from the REAL (non-monkeypatched) adopt_imported_lease
    propagates all the way out of main(), not just out of run_live()."""
    export_path = tmp_path / "export.json"
    export_path.write_text(json.dumps([_row(row_id="r-e2e-live")]))

    exit_code = import_mod.main(["--export", str(export_path)])
    assert exit_code == 0
    manifest = json.loads(capsys.readouterr().out)

    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, sort_keys=True))

    evidence_path = tmp_path / "evidence.json"
    evidence_path.write_text(json.dumps({"digest": manifest["manifest_digest"], "approver_id": "admin-1"}))

    with pytest.raises(NotImplementedError):
        import_mod.main(
            ["--live", "--manifest", str(manifest_path), "--approver-evidence", str(evidence_path)],
        )


def test_main_live_refuses_a_manifest_file_tampered_after_saving(tmp_path, capsys):
    """A second end-to-end proof: evidence produced for the manifest as
    originally saved must NOT bind to a manifest file edited afterward --
    even by one field -- caught before adopt_imported_lease is ever
    reached."""
    export_path = tmp_path / "export.json"
    export_path.write_text(json.dumps([_row(row_id="r-e2e-tamper")]))

    exit_code = import_mod.main(["--export", str(export_path)])
    assert exit_code == 0
    manifest = json.loads(capsys.readouterr().out)

    evidence_path = tmp_path / "evidence.json"
    evidence_path.write_text(json.dumps({"digest": manifest["manifest_digest"], "approver_id": "admin-1"}))

    manifest["adoptable"][0]["role"] = "admin"  # tamper AFTER evidence was produced
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, sort_keys=True))

    exit_code = import_mod.main(
        ["--live", "--manifest", str(manifest_path), "--approver-evidence", str(evidence_path)],
    )
    assert exit_code != 0
