"""The seeding tool's four required properties, as executable assertions.

WHY SEEDING IS A BLOCKING CONCERN RATHER THAN A CONVENIENCE. The GitHub
decision path reads every authorization input from protected storage with NO
fallback, so with the feature enabled and the documents unseeded EVERY request
raises ``BaselineMissing``. That is the correct fail-closed behaviour, and it
makes this tool the thing standing between a rollout and a total block.

THE FOUR PROPERTIES, each with its own test below: idempotent, dry-run by
default, source/version validated, and never a silent overwrite.

THE VACUITY THIS FILE HAD TO AVOID. ``tests/conftest.py`` has an autouse stub
pinning ``dynamo.get_role_policy_item`` to a fixed permissive document for
every test in the suite. A test that let the tool read through that stub would
be checking a plan built from a document that is not in any table -- green, and
about nothing. Every assertion here reads the moto table DIRECTLY, and the
sources are written as real rows.
"""

from __future__ import annotations

import json
from decimal import Decimal
from io import StringIO
from unittest.mock import patch

import boto3
import pytest
from moto import mock_aws

#: Captured at IMPORT time, before any autouse fixture has patched the module.
#: ``_run`` restores this so the tool reads the real table.
from src.services.dynamo import get_role_policy_item as _UNSTUBBED_GET_ROLE_POLICY_ITEM

AUTHORITY_TABLE = "test-seed-authority"
GROUP_SEC = "11111111-1111-4111-8111-111111111111"


def _public_ruleset(version: int = 47) -> dict:
    return {
        "policy_id": "ruleset",
        "version": version,
        "default_action": "deny",
        "rules": [
            {
                "rule_id": "r_existing01",
                "action": "allow",
                "enabled": True,
                "providers": ["aws"],
                "accounts": ["*"],
                "permissions": ["ReadOnly"],
                "principal": {"groups": [GROUP_SEC], "users": []},
            }
        ],
    }


@pytest.fixture
def seeded_world(monkeypatch):
    """A protected table plus PUBLIC source rows, written for real.

    ``reset_dynamodb`` on both sides for the reason
    ``tests/github_jit/test_protected_inputs.py`` documents at length: the
    module caches its boto3 resource in a global, and a resource built outside
    ``mock_aws`` by another test file otherwise survives into this one and
    signs real requests.
    """
    from src.config import get_table_name
    from src.services.dynamo import reset_dynamodb

    for name, value in (
        ("AWS_ACCESS_KEY_ID", "testing"),
        ("AWS_SECRET_ACCESS_KEY", "testing"),
        ("AWS_SECURITY_TOKEN", "testing"),
        ("AWS_SESSION_TOKEN", "testing"),
        ("AWS_DEFAULT_REGION", "us-east-1"),
    ):
        monkeypatch.setenv(name, value)

    reset_dynamodb()
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=AUTHORITY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "authority_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "authority_key", "AttributeType": "S"}],
        )
        for logical, key in (("role_policies", "policy_id"), ("config", "config_key")):
            client.create_table(
                TableName=get_table_name(logical),
                BillingMode="PAY_PER_REQUEST",
                KeySchema=[{"AttributeName": key, "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"}],
            )

        resource = boto3.resource("dynamodb", region_name="us-east-1")
        resource.Table(get_table_name("role_policies")).put_item(Item=_public_ruleset())
        resource.Table(get_table_name("config")).put_item(Item={"config_key": "auto_approve", "config_value": False})
        try:
            yield resource
        finally:
            reset_dynamodb()


def _run(*argv) -> tuple[int, dict]:
    """The tool's real ``main``, with the suite's autouse ruleset stub LIFTED.

    THIS UN-PATCHING IS WHAT MAKES THE FILE NON-VACUOUS. ``tests/conftest.py``
    patches ``src.core.policy_store.dynamo.get_role_policy_item`` -- and that
    attribute is on the SAME module object as ``src.services.dynamo``, which is
    what this tool reads through. So without lifting it, every test here builds
    a plan from a fixed permissive document that exists in no table: the
    unversioned and malformed sources below would never be seen, and their
    refusal assertions would fail for the right-looking wrong reason.

    Restored to the module's own real function rather than to a fresh double,
    so the tool exercises the same reader production uses.
    """
    code, _, payload = _run_capture(*argv)
    return code, payload


def _run_capture(*argv) -> tuple[int, str, dict]:
    """Like ``_run`` but also returns captured stderr.

    Needed for the installation-document refusal tests: several distinct
    refusals (org mismatch, malformed pair, unreadable tfvars) all exit 2, so
    asserting only the exit code would pass even if the wrong refusal fired --
    or if the check silently never ran at all. The stderr text is what proves
    the RIGHT refusal fired.
    """
    import importlib

    from scripts import seed_protected_policy

    real_dynamo = importlib.import_module("src.services.dynamo")
    real_reader = (
        real_dynamo.get_role_policy_item.__wrapped__
        if hasattr(real_dynamo.get_role_policy_item, "__wrapped__")
        else _UNSTUBBED_GET_ROLE_POLICY_ITEM
    )

    out = StringIO()
    err = StringIO()
    with (
        patch("src.core.policy_store.dynamo.get_role_policy_item", new=real_reader),
        patch("sys.stdout", out),
        patch("sys.stderr", err),
    ):
        code = seed_protected_policy.main(["--table", AUTHORITY_TABLE, "--region", "us-east-1", *argv])
    text = out.getvalue()
    return code, err.getvalue(), (json.loads(text) if text.strip() else {})


def _protected(key: str):
    from src.security.policy_authority import PolicyAuthorityStore

    return PolicyAuthorityStore(table_name=AUTHORITY_TABLE, region_name="us-east-1").read_optional(key)


# ---------------------------------------------------------------------------
# PROPERTY 1: dry run is the DEFAULT.
# ---------------------------------------------------------------------------


def test_the_default_run_writes_NOTHING(seeded_world):
    """A seeding tool that writes when you forget a flag is the failure mode
    this property exists to prevent, so the assertion is on the TABLE, not on
    the word "dry-run" in the output."""
    from src.security.policy_authority import RULESET_KEY

    code, payload = _run("--reviewed-by", "alice@example.test")

    assert code == 0
    assert payload["mode"] == "dry-run"
    assert _protected(RULESET_KEY) is None, "the DRY RUN wrote a protected document"
    assert _protected("auto_approve") is None


def test_the_dry_run_names_every_document_and_its_digest(seeded_world):
    """The plan is a reviewable artifact: an operator approves THIS, so it must
    say what would be written, not merely that something would be."""
    code, payload = _run("--reviewed-by", "alice@example.test")

    assert code == 0
    keys = {entry["key"]: entry for entry in payload["plan"]}
    # THE THREE DOCUMENTS. ``workflows`` joined the set with blocker 1's write
    # side: the loader still treats an absent document as "no workflows
    # configured", but security.admin_workflows refuses to CREATE it on a first
    # POST -- creating it there would leave protected holding only the new rule
    # while the public table still held the older ones. So it must be seeded
    # before an admin can author the first workflow, and the owner asked for
    # the dry run to show it.
    assert set(keys) == {"ruleset", "auto_approve", "workflows"}
    assert all(entry["action"] == "seed" for entry in keys.values())
    assert all(entry["digest"] for entry in keys.values())
    # The one-time renumber is disclosed up front rather than discovered later.
    assert "renumber" in keys["ruleset"]["note"]


# ---------------------------------------------------------------------------
# PROPERTY 2: idempotent.
# ---------------------------------------------------------------------------


def test_running_twice_is_the_same_as_running_once(seeded_world):
    from src.security.policy_authority import RULESET_KEY

    first_code, first = _run("--reviewed-by", "alice@example.test", "--write")
    assert first_code == 0
    assert {r["result"] for r in first["results"]} == {"seeded"}

    seeded = _protected(RULESET_KEY)
    assert seeded is not None and seeded.version == 1

    second_code, second = _run("--reviewed-by", "alice@example.test", "--write")

    assert second_code == 0, "a second run must be a no-op, not an error"
    assert {r["result"] for r in second["results"]} == {"skipped"}
    after = _protected(RULESET_KEY)
    assert after.version == seeded.version, "the second run bumped the document"
    assert after.updated_at == seeded.updated_at


def test_a_document_that_has_DRIFTED_from_its_source_is_reported_not_overwritten(seeded_world):
    """The state after any admin edit -- normal, and worth saying out loud.

    An operator needs to tell an edit they made from a drift they did not, and
    a tool that silently re-imported the public copy would erase the edit and
    call it seeding.
    """
    from src.security.policy_authority import RULESET_KEY

    _run("--reviewed-by", "alice@example.test", "--write")
    before = _protected(RULESET_KEY)

    # The public copy moves on (an admin edit, or tampering).
    seeded_world.Table(__import__("src.config", fromlist=["x"]).get_table_name("role_policies")).put_item(
        Item={**_public_ruleset(version=48), "default_action": "allow"}
    )

    code, payload = _run("--reviewed-by", "alice@example.test", "--write")

    assert code == 0
    ruleset_entry = next(e for e in payload["results"] if e["key"] == RULESET_KEY)
    assert ruleset_entry["result"] == "skipped"
    assert "warning" in ruleset_entry and "DIFFERS" in ruleset_entry["warning"]
    assert _protected(RULESET_KEY).value["default_action"] == "deny", "the protected document was overwritten"
    assert _protected(RULESET_KEY).version == before.version


# ---------------------------------------------------------------------------
# PROPERTY 3: source/version validation, BEFORE any write.
# ---------------------------------------------------------------------------


def test_an_UNVERSIONED_ruleset_is_refused(seeded_world):
    """A source with no version seeds a document whose first admin edit cannot
    state what it is replacing."""
    from src.security.policy_authority import RULESET_KEY

    from src.config import get_table_name

    document = _public_ruleset()
    document.pop("version")
    seeded_world.Table(get_table_name("role_policies")).put_item(Item=document)

    code, _ = _run("--reviewed-by", "alice@example.test", "--write")

    assert code == 2
    assert _protected(RULESET_KEY) is None


def test_a_MALFORMED_ruleset_is_refused_by_the_REAL_validator(seeded_world):
    """Validated with ``core.validate_ruleset``, not a second opinion: a
    document this tool accepted but core rejected would seed a baseline that
    blocks every request."""
    from src.security.policy_authority import RULESET_KEY

    from src.config import get_table_name

    broken = _public_ruleset()
    broken["rules"][0]["action"] = "maybe"
    seeded_world.Table(get_table_name("role_policies")).put_item(Item=broken)

    code, _ = _run("--reviewed-by", "alice@example.test", "--write")

    assert code == 2
    assert _protected(RULESET_KEY) is None


def test_the_reviewer_is_required(seeded_world):
    """Provenance names a person. A tool that recorded itself as the reviewer
    would make the provenance row worthless."""
    code, _ = _run("--write")
    assert code == 2


# ---------------------------------------------------------------------------
# PROPERTY 4: never a silent overwrite, and never the role mapping.
# ---------------------------------------------------------------------------


def test_there_is_no_force_flag(seeded_world):
    """Re-seeding IS the auto-import of public changes the design forbids, so
    the escape hatch deliberately does not exist. Asserted structurally --
    a future ``--force`` has to delete this test to land, which is a visible
    act in review rather than a quiet addition.
    """
    import argparse
    from unittest.mock import patch as _patch

    from scripts import seed_protected_policy

    # Asserted against the PARSER's real options, not the file's text: the
    # module docstring explains WHY there is no --force, and a substring scan
    # would match that explanation and fail on a correct implementation. The
    # parser is the only place the flag could actually exist.
    registered = set()
    real_add_argument = argparse.ArgumentParser.add_argument

    def _record(self, *args, **kwargs):
        registered.update(a for a in args if isinstance(a, str) and a.startswith("--"))
        return real_add_argument(self, *args, **kwargs)

    with _patch.object(argparse.ArgumentParser, "add_argument", _record):
        try:
            seed_protected_policy.main(["--table", AUTHORITY_TABLE, "--region", "us-east-1"])
        except SystemExit:
            pass

    assert registered, "the option scan found nothing -- it has gone blind"
    assert "--force" not in registered
    assert "--overwrite" not in registered
    # The control: the scan DOES see the flags that exist, so the two
    # assertions above are about absence rather than about a broken scan.
    assert "--write" in registered and "--reproject" in registered


def test_provenance_is_recorded_beside_each_seeded_document(seeded_world):
    """Who seeded this, from where, and what digest -- the record that makes a
    later drift warning meaningful."""
    from src.security.policy_authority import RULESET_KEY, PolicyAuthorityStore

    _run("--reviewed-by", "alice@example.test", "--write")

    store = PolicyAuthorityStore(table_name=AUTHORITY_TABLE, region_name="us-east-1")
    provenance = store.read_provenance(RULESET_KEY)
    assert provenance is not None
    assert provenance["reviewed_by"] == "alice@example.test"
    assert provenance["source"] == "public_tables"
    assert provenance["content_sha256"]


# ---------------------------------------------------------------------------
# --reproject: the narrow repair.
# ---------------------------------------------------------------------------


def test_reproject_rewrites_the_public_row_from_the_PROTECTED_document(seeded_world):
    """The documented repair for a crash between the boundary's two writes.

    Asserts the public row actually CHANGES to match protected -- the failure
    it repairs is precisely that the two disagree.
    """
    from src.security.policy_authority import RULESET_KEY, PolicyAuthorityStore

    from src.config import get_table_name

    _run("--reviewed-by", "alice@example.test", "--write")

    store = PolicyAuthorityStore(table_name=AUTHORITY_TABLE, region_name="us-east-1")
    protected_doc = dict(store.read(RULESET_KEY).value)
    protected_doc["default_action"] = "allow"
    store.put(
        RULESET_KEY,
        protected_doc,
        expected_version=1,
        updated_by="admin",
        now=__import__("datetime").datetime.now(__import__("datetime").UTC),
    )

    # The public row is now STALE -- the state the repair exists for.
    table = seeded_world.Table(get_table_name("role_policies"))
    assert table.get_item(Key={"policy_id": "ruleset"})["Item"]["default_action"] == "deny"

    code, payload = _run("--reproject", "--write")

    assert code == 0
    assert payload["action"] == "reprojected"
    assert table.get_item(Key={"policy_id": "ruleset"})["Item"]["default_action"] == "allow"


def test_reproject_without_write_changes_nothing(seeded_world):
    from src.config import get_table_name

    _run("--reviewed-by", "alice@example.test", "--write")
    table = seeded_world.Table(get_table_name("role_policies"))
    before = table.get_item(Key={"policy_id": "ruleset"})["Item"]

    code, payload = _run("--reproject")

    assert code == 0
    assert payload["mode"] == "dry-run"
    assert table.get_item(Key={"policy_id": "ruleset"})["Item"] == before


def test_reproject_never_writes_PROTECTED_state(seeded_world):
    """It repairs the public copy only, so it cannot change what GitHub
    enforces -- which is what makes it safe to run during an incident."""
    from src.security.policy_authority import RULESET_KEY

    _run("--reviewed-by", "alice@example.test", "--write")
    before = _protected(RULESET_KEY)

    _run("--reproject", "--write")

    after = _protected(RULESET_KEY)
    assert after.version == before.version
    assert after.value == before.value


def test_the_decimals_dynamodb_returns_do_not_break_the_digest(seeded_world):
    """``Decimal(47)`` and ``47`` hash differently, so without normalisation a
    document read back would never match its source and EVERY re-run would
    report drift -- an idempotence claim that quietly fails."""
    from scripts.seed_protected_policy import _denormalise
    from src.security.policy_authority import document_digest

    assert document_digest(_denormalise({"v": Decimal(47)})) == document_digest({"v": 47})


# ---------------------------------------------------------------------------
# BLOCKER 1 (WRITE SIDE), SECOND SLICE: the workflows document.
# ---------------------------------------------------------------------------


def test_an_empty_workflows_table_still_seeds_the_DOCUMENT(seeded_world):
    """ "No workflows configured" must produce an EXISTING empty document, not
    an absent one.

    THE DISTINCTION IS THE WHOLE POINT. ``github_jit.inputs`` reads workflows
    with ``read_optional``, so absent and empty evaluate identically -- but
    ``security.admin_workflows`` reads with ``store.read`` and refuses to
    create the document on a first POST. An operator whose organization has no
    workflows yet would otherwise seed successfully, open the console, add
    their first rule and get a BaselineMissing 503 with nothing to point at.
    """
    from src.security.policy_authority import WORKFLOWS_KEY

    code, payload = _run("--reviewed-by", "alice@example.test", "--write")
    assert code == 0

    document = _protected(WORKFLOWS_KEY)
    assert document is not None, (
        "an empty workflows table seeded NO protected document, so the first console "
        "workflow save would fail BaselineMissing with nothing to point at"
    )
    assert document.value == []


def test_a_workflow_row_without_an_id_is_refused_before_anything_is_written(seeded_world):
    """A row with no usable ``workflow_id`` is unaddressable -- it can never be
    named in a PUT, DELETE or reorder -- and inert in evaluation. Seeding it
    would protect a rule nobody can ever remove.

    Refused BEFORE the first write, so a bad row cannot leave a partial seed.
    """
    from src.security.policy_authority import RULESET_KEY

    # Patched at the DYNAMO seam, which is where read_sources imports it from.
    with patch("src.services.dynamo.scan_workflow_items", return_value=[{"name": "nameless"}]):
        code, payload = _run("--reviewed-by", "alice@example.test", "--write")

    assert code != 0
    assert _protected(RULESET_KEY) is None, "a refused plan still wrote the ruleset -- the seed was partial"


# ---------------------------------------------------------------------------
# github_installation: the fifth, OPTIONAL document.
#
# Synthetic GitHub organization and installation for parser tests.
EXAMPLE_ORG_ID = "81000001"
EXAMPLE_INSTALLATION_ID = "820000001"


@pytest.fixture
def tfvars_org_id(monkeypatch, tmp_path):
    """    Never reads the committed ``infrastructure/terraform/terraform.tfvars`` in
    a test -- that would be exactly the "live-state pin" this repo's memory
    warns about (a fixture that can never fail because it always matches
    production). The path is monkeypatched at the module attribute the tool
    reads, and each test controls its own content.
    """
    from scripts import seed_protected_policy

    def _write(*org_ids: str) -> None:
        path = tmp_path / "terraform.tfvars"
        entries = "".join(
            "  {\n"
            f'    organization_id        = "{org_id}" # NUMERIC, verified via `gh api`\n'
            f'    login                  = "org-{org_id}"\n'
            '    app_id                 = "1234567"\n'
            '    private_key_secret_arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:k-AbCdEf"\n'
            "  },\n"
            for org_id in org_ids
        )
        path.write_text(f'other_value = "1"\ngithub_organizations = [\n{entries}]\nafter = "x"\n')
        monkeypatch.setattr(seed_protected_policy, "TFVARS_PATH", path)

    _write(EXAMPLE_ORG_ID)
    return _write


def test_local_tfvars_parses_to_digit_strings(tfvars_org_id):
    from scripts.seed_protected_policy import _read_committed_organization_ids

    organization_ids = _read_committed_organization_ids()

    assert isinstance(organization_ids, tuple) and organization_ids
    assert all(isinstance(value, str) and value.isdigit() for value in organization_ids)


def test_every_organization_id_in_the_list_is_read_in_order(tfvars_org_id):
    from scripts.seed_protected_policy import _read_committed_organization_ids

    tfvars_org_id("10000001", "11111111")

    assert _read_committed_organization_ids() == ("10000001", "11111111")


def test_a_commented_out_entry_is_not_read(monkeypatch, tmp_path):
    from scripts import seed_protected_policy

    path = tmp_path / "terraform.tfvars"
    path.write_text(
        "github_organizations = [\n"
        '  { organization_id = "10000001", login = "a", app_id = "1", private_key_secret_arn = "x" },\n'
        '  # { organization_id = "11111111", login = "b" },\n'
        '  // { organization_id = "22222222", login = "c" },\n'
        '  { organization_id = "33333333", login = "d" }, # organization_id = "44444444"\n'
        "]\n"
    )
    monkeypatch.setattr(seed_protected_policy, "TFVARS_PATH", path)

    assert seed_protected_policy._read_committed_organization_ids() == ("10000001", "33333333")


def test_an_installation_for_an_org_not_in_the_list_is_refused(seeded_world, tfvars_org_id):
    """The check is membership in the committed list, not equality with one
    value: either listed org is accepted, an unlisted one is refused before any
    write and the refusal names the given id."""
    tfvars_org_id(EXAMPLE_ORG_ID, "11111111")

    code, stderr, _ = _run_capture(
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        f"22222222:{EXAMPLE_INSTALLATION_ID}",
        "--write",
    )
    assert code == 2
    assert "22222222" in stderr

    code, _payload = _run(
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        f"11111111:{EXAMPLE_INSTALLATION_ID}",
        "--write",
    )
    assert code == 0, "the second listed organization was refused"


def test_two_installations_seed_two_per_org_documents(seeded_world, tfvars_org_id):
    from src.github_jit.authority import installation_document_key

    tfvars_org_id(EXAMPLE_ORG_ID, "100000002")

    code, _ = _run(
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        f"{EXAMPLE_ORG_ID}:{EXAMPLE_INSTALLATION_ID}",
        "--github-installation",
        "100000002:222222222",
        "--write",
    )

    assert code == 0
    assert _protected(installation_document_key(EXAMPLE_ORG_ID)).value == {
        "organization_id": EXAMPLE_ORG_ID,
        "installation_id": EXAMPLE_INSTALLATION_ID,
    }
    assert _protected(installation_document_key("100000002")).value == {
        "organization_id": "100000002",
        "installation_id": "222222222",
    }


def test_an_installation_for_an_org_missing_from_tfvars_is_refused_before_any_write(seeded_world, tfvars_org_id):
    from src.github_jit.authority import installation_document_key
    from src.security.policy_authority import RULESET_KEY

    code, stderr, _ = _run_capture(
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        f"{EXAMPLE_ORG_ID}:{EXAMPLE_INSTALLATION_ID}",
        "--github-installation",
        "100000002:222222222",  # not in the one-org tfvars
        "--write",
    )

    assert code == 2
    assert "100000002" in stderr
    assert _protected(RULESET_KEY) is None
    assert _protected(installation_document_key(EXAMPLE_ORG_ID)) is None, "the valid half was written anyway"


def test_the_bare_legacy_key_is_never_written(seeded_world, tfvars_org_id):
    code, _ = _run(
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        f"{EXAMPLE_ORG_ID}:{EXAMPLE_INSTALLATION_ID}",
        "--write",
    )

    assert code == 0
    assert _protected("github_installation") is None


def test_the_bare_legacy_key_is_not_an_accepted_only_key(seeded_world, tfvars_org_id):
    code, stderr, _ = _run_capture(
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        f"{EXAMPLE_ORG_ID}:{EXAMPLE_INSTALLATION_ID}",
        "--only",
        "github_installation",
        "--write",
    )

    assert code == 2
    assert _protected("github_installation") is None


def test_the_same_org_twice_in_one_run_is_refused(seeded_world, tfvars_org_id):
    code, stderr, _ = _run_capture(
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        f"{EXAMPLE_ORG_ID}:{EXAMPLE_INSTALLATION_ID}",
        "--github-installation",
        f"{EXAMPLE_ORG_ID}:999",
        "--write",
    )

    assert code == 2
    assert EXAMPLE_ORG_ID in stderr
    assert _protected(f"github_installation#{EXAMPLE_ORG_ID}") is None


def test_dry_run_with_github_installation_names_a_fourth_document_and_writes_nothing(seeded_world, tfvars_org_id):
    from src.github_jit.authority import installation_document_key

    code, payload = _run(
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        f"{EXAMPLE_ORG_ID}:{EXAMPLE_INSTALLATION_ID}",
    )

    assert code == 0
    keys = {entry["key"]: entry for entry in payload["plan"]}
    assert set(keys) == {"ruleset", "auto_approve", "workflows", installation_document_key(EXAMPLE_ORG_ID)}
    assert keys[installation_document_key(EXAMPLE_ORG_ID)]["action"] == "seed"
    assert _protected(installation_document_key(EXAMPLE_ORG_ID)) is None, "the DRY RUN wrote the installation document"


def test_omitting_github_installation_leaves_only_the_original_three_documents(seeded_world):
    """The flag is OPTIONAL: a run that does not pass it must not seed, or even
    plan, a fourth document -- rollouts that don't need GitHub JIT yet must be
    unaffected."""
    code, payload = _run("--reviewed-by", "alice@example.test")

    assert code == 0
    keys = {entry["key"] for entry in payload["plan"]}
    assert keys == {"ruleset", "auto_approve", "workflows"}


def test_write_seeds_the_installation_document_with_exactly_two_string_keys(seeded_world, tfvars_org_id):
    from src.github_jit.authority import installation_document_key

    code, payload = _run(
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        f"{EXAMPLE_ORG_ID}:{EXAMPLE_INSTALLATION_ID}",
        "--write",
    )

    assert code == 0
    document = _protected(installation_document_key(EXAMPLE_ORG_ID))
    assert document is not None
    assert document.value == {"organization_id": EXAMPLE_ORG_ID, "installation_id": EXAMPLE_INSTALLATION_ID}
    assert isinstance(document.value["organization_id"], str)
    assert isinstance(document.value["installation_id"], str)


def test_second_run_reports_already_seeded_for_the_installation_document(seeded_world, tfvars_org_id):
    from src.github_jit.authority import installation_document_key

    argv = (
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        f"{EXAMPLE_ORG_ID}:{EXAMPLE_INSTALLATION_ID}",
        "--write",
    )
    first_code, first = _run(*argv)
    assert first_code == 0
    assert {r["result"] for r in first["results"] if r["key"] == installation_document_key(EXAMPLE_ORG_ID)} == {"seeded"}

    second_code, second = _run(*argv)

    assert second_code == 0
    installation_result = next(r for r in second["results"] if r["key"] == installation_document_key(EXAMPLE_ORG_ID))
    assert installation_result["result"] == "skipped"
    assert installation_result["action"] == "already_seeded"


def test_installation_digest_drift_is_surfaced_not_silently_passed_over(seeded_world, tfvars_org_id):
    """A second run naming a DIFFERENT installation id must warn, not
    overwrite -- the same "normal after an admin edit, confirm it was yours"
    contract the ruleset drift test proves."""
    from src.github_jit.authority import installation_document_key

    _run(
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        f"{EXAMPLE_ORG_ID}:{EXAMPLE_INSTALLATION_ID}",
        "--write",
    )

    code, payload = _run(
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        f"{EXAMPLE_ORG_ID}:999999999",
        "--write",
    )

    assert code == 0
    entry = next(r for r in payload["results"] if r["key"] == installation_document_key(EXAMPLE_ORG_ID))
    assert entry["result"] == "skipped"
    assert "warning" in entry and "DIFFERS" in entry["warning"]
    stored = _protected(installation_document_key(EXAMPLE_ORG_ID))
    assert stored.value["installation_id"] == EXAMPLE_INSTALLATION_ID, "the installation document was overwritten"


def test_organization_id_mismatch_against_tfvars_is_refused_before_any_write(seeded_world, tfvars_org_id):
    """THE SECURITY POINT OF THE WHOLE DOCUMENT: a mismatched organization_id
    would let one organization's installation be aimed at another
    organization's repository. Must be refused before the first write, and the
    refusal must NAME the mismatch, not merely exit non-zero (several distinct
    refusals share exit code 2)."""
    from src.security.policy_authority import RULESET_KEY

    wrong_org = "11111111"
    code, stderr, _ = _run_capture(
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        f"{wrong_org}:{EXAMPLE_INSTALLATION_ID}",
        "--write",
    )

    assert code == 2
    assert "organization" in stderr.lower()
    assert wrong_org in stderr and EXAMPLE_ORG_ID in stderr, (
        "the refusal must name BOTH the given and expected organization"
    )
    assert _protected(RULESET_KEY) is None, "a refusal in the fifth document partially seeded the other four"


def test_the_expected_organization_id_comes_from_the_tfvars_FILE_not_a_constant(seeded_world, tfvars_org_id):
    """Proves the check reads the FIXTURE's tfvars content, not a hardcoded
    ``"81000001"`` baked into the tool. A hardcoded constant would pass every
    other test in this file (they all point ``tfvars_org_id`` at the real
    org id) -- this one repoints the fixture at a DIFFERENT organization and
    requires the tool to accept a matching installation for THAT id, which a
    hardcoded check could never do.
    """
    from src.github_jit.authority import installation_document_key

    different_org = "99999999"
    tfvars_org_id(different_org)

    code, payload = _run(
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        f"{different_org}:{EXAMPLE_INSTALLATION_ID}",
        "--write",
    )

    assert code == 0
    stored = _protected(installation_document_key(different_org))
    assert stored is not None
    assert stored.value["organization_id"] == different_org


def test_an_installation_matching_the_OLD_organization_is_refused_once_tfvars_changes(seeded_world, tfvars_org_id):
    'Test an installation matching the old organization is refused once tfvars changes.'
    tfvars_org_id("99999999")

    code, stderr, _ = _run_capture(
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        f"{EXAMPLE_ORG_ID}:{EXAMPLE_INSTALLATION_ID}",
        "--write",
    )

    assert code == 2
    assert EXAMPLE_ORG_ID in stderr and "99999999" in stderr


@pytest.mark.parametrize(
    "malformed",
    [
        "81000001",  # missing colon
        ":820000001",  # empty organization half
        "81000001:",  # empty installation half
        "abc:820000001",  # non-digit organization
        "81000001:xyz",  # non-digit installation
        "81000001:820000001:extra",  # too many colons
        "",  # empty entirely
        "８１０００００１:820000001",  # fullwidth digits -- str.isdigit() is True for these, but
        # they are not the ASCII string the tfvars comparison and Terraform's own
        # ^[0-9]+$ regex require; a looser check would let a Unicode-confusable
        # organization id through the one check that exists to catch a mismatch.
    ],
)
def test_malformed_github_installation_input_is_refused_before_any_write(seeded_world, tfvars_org_id, malformed):
    from src.security.policy_authority import RULESET_KEY

    code, stderr, _ = _run_capture(
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        malformed,
        "--write",
    )

    assert code == 2, f"{malformed!r} was not refused"
    assert "--github-installation" in stderr, (
        f"{malformed!r} was refused for the wrong reason -- the refusal does not name --github-installation"
    )
    assert _protected(RULESET_KEY) is None, f"{malformed!r} left a partial seed"


def test_a_refusal_in_the_installation_document_does_not_partially_seed_the_other_four(seeded_world, tfvars_org_id):
    from src.security.policy_authority import AUTO_APPROVE_KEY, RULESET_KEY, WORKFLOWS_KEY

    code, _ = _run(
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        "99999999:820000001",  # wrong organization
        "--write",
    )

    assert code == 2
    assert _protected(RULESET_KEY) is None
    assert _protected(AUTO_APPROVE_KEY) is None
    assert _protected(WORKFLOWS_KEY) is None


def test_provenance_for_the_installation_document_names_the_operator_argument_source(seeded_world, tfvars_org_id):
    """``apply_plan`` stamps every OTHER document ``source="public_tables"`` --
    but this one did not come from a public table, it came from the operator's
    ``--github-installation`` argument, and the provenance record must say so
    honestly rather than lie about where it came from."""
    from src.github_jit.authority import installation_document_key
    from src.security.policy_authority import PolicyAuthorityStore

    _run(
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        f"{EXAMPLE_ORG_ID}:{EXAMPLE_INSTALLATION_ID}",
        "--write",
    )

    store = PolicyAuthorityStore(table_name=AUTHORITY_TABLE, region_name="us-east-1")
    provenance = store.read_provenance(installation_document_key(EXAMPLE_ORG_ID))
    assert provenance is not None
    assert provenance["source"] != "public_tables"
    assert provenance["reviewed_by"] == "alice@example.test"


def test_github_installation_is_not_seeded_when_tfvars_is_unreadable(seeded_world, tmp_path, monkeypatch):
    """Sourcing the expected organization id from a file that cannot be read is
    a refusal, never a value that defaults permissively."""
    from scripts import seed_protected_policy
    from src.security.policy_authority import RULESET_KEY

    monkeypatch.setattr(seed_protected_policy, "TFVARS_PATH", tmp_path / "does-not-exist.tfvars")

    code, stderr, _ = _run_capture(
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        f"{EXAMPLE_ORG_ID}:{EXAMPLE_INSTALLATION_ID}",
        "--write",
    )

    assert code == 2
    assert _protected(RULESET_KEY) is None




def test_only_github_installation_plans_ONLY_that_key(seeded_world, tfvars_org_id):
    """The other keys must be ABSENT from the plan entirely -- not merely
    marked skip -- or a dry run reviewed for "only github_installation" would
    silently also commit to seeding the ruleset."""
    from src.github_jit.authority import installation_document_key

    code, payload = _run(
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        f"{EXAMPLE_ORG_ID}:{EXAMPLE_INSTALLATION_ID}",
        "--only",
        f"github_installation#{EXAMPLE_ORG_ID}",
    )

    assert code == 0
    keys = {entry["key"] for entry in payload["plan"]}
    assert keys == {installation_document_key(EXAMPLE_ORG_ID)}


def test_only_write_seeds_ONLY_the_selected_key_and_nothing_else(seeded_world, tfvars_org_id):
    """Live scenario from the bug report: the protected store already holds
    admin_emails/workflows/auto_approve/admin_users; ruleset is genuinely
    absent. ``--only github_installation --write`` must seed that key and
    leave ruleset/auto_approve/workflows UNSEEDED."""
    from src.github_jit.authority import installation_document_key
    from src.security.policy_authority import AUTO_APPROVE_KEY, RULESET_KEY, WORKFLOWS_KEY

    code, payload = _run(
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        f"{EXAMPLE_ORG_ID}:{EXAMPLE_INSTALLATION_ID}",
        "--only",
        f"github_installation#{EXAMPLE_ORG_ID}",
        "--write",
    )

    assert code == 0
    assert {r["key"] for r in payload["results"]} == {installation_document_key(EXAMPLE_ORG_ID)}
    assert _protected(installation_document_key(EXAMPLE_ORG_ID)) is not None
    assert _protected(RULESET_KEY) is None, "--only leaked into seeding the ruleset"
    assert _protected(AUTO_APPROVE_KEY) is None
    assert _protected(WORKFLOWS_KEY) is None


def test_only_dry_run_and_write_plan_the_SAME_set(seeded_world, tfvars_org_id):
    """THE HONESTY PROPERTY. A dry run that previews a different set than
    --write actually commits is worse than no dry run: an operator approves
    the preview, not the code."""
    from src.github_jit.authority import installation_document_key

    argv = (
        "--reviewed-by",
        "alice@example.test",
        "--github-installation",
        f"{EXAMPLE_ORG_ID}:{EXAMPLE_INSTALLATION_ID}",
        "--only",
        f"github_installation#{EXAMPLE_ORG_ID}",
    )

    dry_code, dry_payload = _run(*argv)
    assert dry_code == 0
    dry_keys = {entry["key"] for entry in dry_payload["plan"]}

    write_code, write_payload = _run(*argv, "--write")
    assert write_code == 0
    write_keys = {entry["key"] for entry in write_payload["results"]}

    assert dry_keys == write_keys == {installation_document_key(EXAMPLE_ORG_ID)}


def test_only_with_an_unknown_key_is_refused_before_any_write(seeded_world):
    """An unknown/unplannable key must be REFUSED, naming the key and the
    valid ones -- not silently ignored, which would make ``--only`` unsafe to
    trust for exactly the case it exists for (a typo)."""
    from src.security.policy_authority import RULESET_KEY

    code, stderr, _ = _run_capture(
        "--reviewed-by",
        "alice@example.test",
        "--only",
        "rulesett",
        "--write",
    )

    assert code == 2
    assert "rulesett" in stderr, "the refusal does not name the bad key"
    assert "ruleset" in stderr, "the refusal does not list the valid keys"
    assert _protected(RULESET_KEY) is None


def test_only_github_installation_without_the_flag_is_refused_as_unplannable(seeded_world):
    """Selecting a key that was never assembled (no --github-installation
    supplied) must refuse rather than silently produce an empty plan -- the
    operator asked for a specific document and got nothing, with no signal
    that anything was wrong."""
    code, stderr, _ = _run_capture(
        "--reviewed-by",
        "alice@example.test",
        "--only",
        f"github_installation#{EXAMPLE_ORG_ID}",
        "--write",
    )

    assert code == 2
    assert "github_installation" in stderr


def test_omitting_only_is_unchanged_from_today(seeded_world):
    """The default (no --only) must plan every configured document exactly as
    before this flag existed."""
    code, payload = _run("--reviewed-by", "alice@example.test")

    assert code == 0
    keys = {entry["key"] for entry in payload["plan"]}
    assert keys == {"ruleset", "auto_approve", "workflows"}


def test_only_with_several_keys_works(seeded_world):
    """A comma-separated list selects exactly that set."""
    code, payload = _run(
        "--reviewed-by",
        "alice@example.test",
        "--only",
        "ruleset,auto_approve",
    )

    assert code == 0
    keys = {entry["key"] for entry in payload["plan"]}
    assert keys == {"ruleset", "auto_approve"}


def test_only_ruleset_alone_plans_just_the_ruleset(seeded_world):
    """``--only ruleset`` must work as a general selection -- not a
    github_installation special case."""
    code, payload = _run("--reviewed-by", "alice@example.test", "--only", "ruleset")

    assert code == 0
    keys = {entry["key"] for entry in payload["plan"]}
    assert keys == {"ruleset"}


# ---------------------------------------------------------------------------
# THE PROVIDER DURATION CATALOG: optional, per provider, validated before I/O.
# ---------------------------------------------------------------------------

GITHUB_CATALOG = {
    "read": {"maximum_hours": 12, "default_hours": 8},
    "triage": {"maximum_hours": 12, "default_hours": 8},
    "write": {"maximum_hours": 12, "default_hours": 4},
    "maintain": {"maximum_hours": 8, "default_hours": 2},
    "admin": {"maximum_hours": 4, "default_hours": 1},
}


@pytest.fixture
def catalog_file(tmp_path):
    def _write(payload, name="github.json") -> str:
        path = tmp_path / name
        path.write_text(payload if isinstance(payload, str) else json.dumps(payload))
        return str(path)

    return _write


def test_dry_run_with_a_duration_catalog_plans_it_and_writes_nothing(seeded_world, catalog_file):
    code, payload = _run("--reviewed-by", "d@o.s", "--duration-catalog", f"github={catalog_file(GITHUB_CATALOG)}")
    assert code == 0
    keys = [entry["key"] for entry in payload["plan"]]
    assert "duration_catalog#github" in keys
    assert _protected("duration_catalog#github") is None


def test_omitting_the_flag_plans_no_catalog(seeded_world):
    code, payload = _run("--reviewed-by", "d@o.s")
    assert code == 0
    assert all(not entry["key"].startswith("duration_catalog#") for entry in payload["plan"])


def test_write_seeds_the_catalog_with_int_values_and_provenance(seeded_world, catalog_file):
    from decimal import Decimal

    code, _ = _run(
        "--reviewed-by",
        "d@o.s",
        "--duration-catalog",
        f"github={catalog_file(GITHUB_CATALOG)}",
        "--only",
        "duration_catalog#github",
        "--write",
    )
    assert code == 0
    doc = _protected("duration_catalog#github")
    assert doc.version == 1
    # Stored as Decimal by DynamoDB; the LOADER denormalises (tests/github_jit/test_protected_inputs.py).
    assert isinstance(doc.value["admin"]["maximum_hours"], Decimal)
    from src.security.policy_authority import PolicyAuthorityStore

    provenance = PolicyAuthorityStore(table_name=AUTHORITY_TABLE, region_name="us-east-1").read_provenance(
        "duration_catalog#github"
    )
    assert provenance["source"] == "operator_file"
    assert provenance["reviewed_by"] == "d@o.s"


def test_a_second_identical_run_is_a_noop(seeded_world, catalog_file):
    argv = ("--reviewed-by", "d@o.s", "--duration-catalog", f"github={catalog_file(GITHUB_CATALOG)}", "--write")
    _run(*argv)
    code, payload = _run(*argv)
    assert code == 0
    entry = next(e for e in payload["results"] if e["key"] == "duration_catalog#github")
    assert entry["result"] == "skipped"
    assert entry["action"] == "already_seeded"
    assert _protected("duration_catalog#github").version == 1


def test_a_changed_file_against_a_seeded_catalog_reports_drift_and_does_not_overwrite(seeded_world, catalog_file):
    _run("--reviewed-by", "d@o.s", "--duration-catalog", f"github={catalog_file(GITHUB_CATALOG)}", "--write")
    changed = {**GITHUB_CATALOG, "admin": {"maximum_hours": 720, "default_hours": 1}}
    code, payload = _run(
        "--reviewed-by", "d@o.s", "--duration-catalog", f"github={catalog_file(changed, 'v2.json')}", "--write"
    )
    assert code == 0
    entry = next(e for e in payload["results"] if e["key"] == "duration_catalog#github")
    assert entry["result"] == "skipped"
    assert entry["action"] == "already_seeded"
    assert "warning" in entry and "DIFFERS" in entry["warning"]
    assert _protected("duration_catalog#github").value["admin"]["maximum_hours"] == 4


def test_only_duration_catalog_without_the_flag_is_refused(seeded_world):
    code, err, _ = _run_capture("--reviewed-by", "d@o.s", "--only", "duration_catalog#github")
    assert code == 2
    assert "--duration-catalog" in err


def _boom_if_any_table_is_read(*args, **kwargs):
    raise AssertionError("a table was read before the catalog file was validated")


@pytest.mark.parametrize(
    ("payload", "needle"),
    [
        ("{not json", "not valid JSON"),
        (["read"], "not_an_object"),
        ({k: v for k, v in GITHUB_CATALOG.items() if k != "maintain"}, "missing_role"),
        ({**GITHUB_CATALOG, "owner": {"maximum_hours": 1, "default_hours": 1}}, "unknown_role"),
        ({**GITHUB_CATALOG, "read": {"maximum_hours": 12, "default_hours": 8, "extra": 1}}, "unexpected_field"),
        ({**GITHUB_CATALOG, "read": {"maximum_hours": 0, "default_hours": 1}}, "bad_hours"),
        ({**GITHUB_CATALOG, "read": {"maximum_hours": 4, "default_hours": 5}}, "default_above_ceiling"),
        (
            '{"read": {"maximum_hours": 1, "default_hours": 1}, "read": {"maximum_hours": 2, "default_hours": 1}}',
            "duplicate",
        ),
        (
            '{"read": {"maximum_hours": 1, "maximum_hours": 2, "default_hours": 1}, '
            '"triage": {"maximum_hours": 12, "default_hours": 8}, '
            '"write": {"maximum_hours": 12, "default_hours": 4}, '
            '"maintain": {"maximum_hours": 8, "default_hours": 2}, '
            '"admin": {"maximum_hours": 4, "default_hours": 1}}',
            "duplicate",
        ),
    ],
)
def test_an_invalid_catalog_file_is_refused_before_any_table_read(
    seeded_world, catalog_file, payload, needle, monkeypatch
):
    # Pinned at the seam the SCRIPT itself owns: ``read_sources`` is the one
    # function in ``seed_protected_policy`` that performs every table read,
    # and neither ``_run`` nor ``_run_capture`` patches it back (unlike
    # ``dynamo.get_role_policy_item``, which ``_run_capture`` deliberately
    # restores to the real reader on every call -- patching that module
    # attribute here would be silently overwritten before ``main()`` runs,
    # so the sentinel would never fire and this test would pass regardless
    # of whether validation actually ran before any read).
    from scripts import seed_protected_policy

    monkeypatch.setattr(seed_protected_policy, "read_sources", _boom_if_any_table_is_read)
    code, err, _ = _run_capture("--reviewed-by", "d@o.s", "--duration-catalog", f"github={catalog_file(payload)}")
    assert code == 2
    assert needle in err
    assert _protected("duration_catalog#github") is None


def test_an_unknown_provider_is_refused(seeded_world, catalog_file, monkeypatch):
    from scripts import seed_protected_policy

    monkeypatch.setattr(seed_protected_policy, "read_sources", _boom_if_any_table_is_read)
    code, err, _ = _run_capture(
        "--reviewed-by", "d@o.s", "--duration-catalog", f"bitbucket={catalog_file(GITHUB_CATALOG)}"
    )
    assert code == 2
    assert "unknown_provider" in err


def test_a_malformed_provider_path_pair_is_refused(seeded_world, catalog_file, monkeypatch):
    from scripts import seed_protected_policy

    monkeypatch.setattr(seed_protected_policy, "read_sources", _boom_if_any_table_is_read)
    code, err, _ = _run_capture("--reviewed-by", "d@o.s", "--duration-catalog", catalog_file(GITHUB_CATALOG))
    assert code == 2
    assert "PROVIDER=PATH" in err


def test_a_missing_file_is_refused(seeded_world):
    code, err, _ = _run_capture("--reviewed-by", "d@o.s", "--duration-catalog", "github=/nonexistent.json")
    assert code == 2
    assert "does not exist" in err


# ---------------------------------------------------------------------------
# --replace: the ONE sanctioned way to change a catalog after the first seed.
# ---------------------------------------------------------------------------


def _seed_github_catalog(catalog_file):
    _run(
        "--reviewed-by",
        "d@o.s",
        "--duration-catalog",
        f"github={catalog_file(GITHUB_CATALOG)}",
        "--only",
        "duration_catalog#github",
        "--write",
    )


def test_replace_dry_run_shows_the_per_role_diff_and_writes_nothing(seeded_world, catalog_file):
    _seed_github_catalog(catalog_file)
    tighter = {**GITHUB_CATALOG, "admin": {"maximum_hours": 2, "default_hours": 1}}
    code, payload = _run(
        "--reviewed-by",
        "d@o.s",
        "--duration-catalog",
        f"github={catalog_file(tighter, 'v2.json')}",
        "--replace",
        "duration_catalog#github",
        "--expected-version",
        "1",
    )
    assert code == 0
    assert payload["mode"] == "dry-run"
    plan = payload["plan"]
    assert plan["action"] == "replace" and plan["current_version"] == 1
    assert plan["diff"] == {"admin": {"maximum_hours": [4, 2]}}
    assert plan["current_digest"] != plan["new_digest"]
    assert _protected("duration_catalog#github").version == 1


def test_replace_write_moves_the_version_and_records_provenance(seeded_world, catalog_file):
    _seed_github_catalog(catalog_file)
    tighter = {**GITHUB_CATALOG, "admin": {"maximum_hours": 2, "default_hours": 1}}
    code, payload = _run(
        "--reviewed-by",
        "e@o.s",
        "--duration-catalog",
        f"github={catalog_file(tighter, 'v2.json')}",
        "--replace",
        "duration_catalog#github",
        "--expected-version",
        "1",
        "--write",
    )
    assert code == 0
    assert payload["result"]["version"] == 2
    doc = _protected("duration_catalog#github")
    assert doc.version == 2 and int(doc.value["admin"]["maximum_hours"]) == 2
    from datetime import datetime

    from src.security.policy_authority import PolicyAuthorityStore, document_digest

    provenance = PolicyAuthorityStore(table_name=AUTHORITY_TABLE, region_name="us-east-1").read_provenance(
        "duration_catalog#github"
    )
    assert set(provenance) == {"source", "reviewed_by", "content_sha256", "seeded_at", "previous_version"}
    assert provenance["source"] == "operator_file_replace"
    assert provenance["previous_version"] == 1
    assert provenance["reviewed_by"] == "e@o.s"
    assert provenance["content_sha256"] == document_digest(tighter)
    datetime.fromisoformat(provenance["seeded_at"])


def test_replace_with_a_stale_expected_version_is_refused_and_changes_nothing(seeded_world, catalog_file):
    _seed_github_catalog(catalog_file)
    tighter = {**GITHUB_CATALOG, "admin": {"maximum_hours": 2, "default_hours": 1}}
    _run(
        "--reviewed-by",
        "d@o.s",
        "--duration-catalog",
        f"github={catalog_file(tighter, 'v2.json')}",
        "--replace",
        "duration_catalog#github",
        "--expected-version",
        "1",
        "--write",
    )
    looser = {**GITHUB_CATALOG, "admin": {"maximum_hours": 12, "default_hours": 1}}
    code, err, _ = _run_capture(
        "--reviewed-by",
        "d@o.s",
        "--duration-catalog",
        f"github={catalog_file(looser, 'v3.json')}",
        "--replace",
        "duration_catalog#github",
        "--expected-version",
        "1",
        "--write",
    )
    assert code == 2
    assert "version" in err
    doc = _protected("duration_catalog#github")
    assert doc.version == 2 and int(doc.value["admin"]["maximum_hours"]) == 2


def test_replace_of_an_unseeded_catalog_is_refused(seeded_world, catalog_file):
    code, err, _ = _run_capture(
        "--reviewed-by",
        "d@o.s",
        "--duration-catalog",
        f"github={catalog_file(GITHUB_CATALOG)}",
        "--replace",
        "duration_catalog#github",
        "--expected-version",
        "1",
        "--write",
    )
    assert code == 2
    assert "does not exist" in err or "never seeded" in err
    assert _protected("duration_catalog#github") is None


def test_replace_is_refused_for_every_non_catalog_key(seeded_world, catalog_file):
    for key in (
        "ruleset",
        "auto_approve",
        "workflows",
        "github_installation",
        "github_installation#10000001",
        "admin_emails",
    ):
        code, err, _ = _run_capture(
            "--reviewed-by",
            "d@o.s",
            "--duration-catalog",
            f"github={catalog_file(GITHUB_CATALOG)}",
            "--replace",
            key,
            "--expected-version",
            "1",
        )
        assert code == 2, key
        assert "duration_catalog#" in err, key


def test_replace_requires_expected_version_and_a_matching_catalog_flag(seeded_world, catalog_file):
    code, err, _ = _run_capture(
        "--reviewed-by",
        "d@o.s",
        "--duration-catalog",
        f"github={catalog_file(GITHUB_CATALOG)}",
        "--replace",
        "duration_catalog#github",
    )
    assert code == 2 and "--expected-version" in err
    code, err, _ = _run_capture(
        "--reviewed-by", "d@o.s", "--replace", "duration_catalog#github", "--expected-version", "1"
    )
    assert code == 2 and "--duration-catalog" in err


def test_replace_combined_with_reproject_is_refused(seeded_world, catalog_file):
    """THE REVIEW FINDING. ``if args.reproject: ... return 0`` used to run
    BEFORE the ``--replace`` incompatibility check, so this exact argv exited 0
    with a reproject dry-run and silently ignored ``--replace`` entirely --
    the ``or args.reproject`` clause in the incompatibility check was dead
    code no argv could ever reach."""
    code, err, _ = _run_capture(
        "--reviewed-by",
        "d@o.s",
        "--duration-catalog",
        f"github={catalog_file(GITHUB_CATALOG)}",
        "--replace",
        "duration_catalog#github",
        "--expected-version",
        "1",
        "--reproject",
    )
    assert code == 2
    assert "--reproject" in err


def test_replace_combined_with_only_is_refused(seeded_world, catalog_file):
    code, err, _ = _run_capture(
        "--reviewed-by",
        "d@o.s",
        "--duration-catalog",
        f"github={catalog_file(GITHUB_CATALOG)}",
        "--replace",
        "duration_catalog#github",
        "--expected-version",
        "1",
        "--only",
        "duration_catalog#github",
    )
    assert code == 2
    assert "--only" in err


def test_apply_replace_refuses_when_the_document_is_deleted_between_plan_and_write(seeded_world, catalog_file):
    """The narrow race ``apply_replace`` alone can't see: ``plan_replace`` reads
    the document, then something removes it before ``store.replace_baseline``'s
    own internal ``read`` runs. ``replace_baseline`` propagates ``BaselineMissing``
    in that case (it never creates), and ``apply_replace`` must turn that into a
    named ``SeedRefused`` rather than an uncaught exception reaching the CLI."""
    from src.security.policy_authority import PolicyAuthorityStore

    _seed_github_catalog(catalog_file)
    store = PolicyAuthorityStore(table_name=AUTHORITY_TABLE, region_name="us-east-1")

    from scripts.seed_protected_policy import SeedRefused, apply_replace

    seeded = store.read("duration_catalog#github")
    store.delete("duration_catalog#github", expected_version=seeded.version, updated_by="test")

    with pytest.raises(SeedRefused, match="deleted"):
        apply_replace(
            store,
            "duration_catalog#github",
            GITHUB_CATALOG,
            expected_version=seeded.version,
            reviewed_by="d@o.s",
        )


def test_there_is_no_delete_path(seeded_world):
    """``--delete`` is not a registered option at all, so argparse itself
    rejects it with ``SystemExit(2)`` before ``main`` ever runs -- the same
    pattern ``test_the_tool_never_plans_the_retired_keys`` uses for
    ``--account``. The load-bearing half is that argparse exit; the docstring
    is checked too, since a real ``--delete`` implementation would also need
    to update this docstring's claim that no delete path exists.
    """
    from scripts import seed_protected_policy as tool

    assert "no delete path" in (tool.__doc__ or "").lower()
    with pytest.raises(SystemExit) as excinfo, patch("sys.stderr", StringIO()):
        tool.main(
            [
                "--table",
                AUTHORITY_TABLE,
                "--region",
                "us-east-1",
                "--reviewed-by",
                "d@o.s",
                "--delete",
                "duration_catalog#github",
            ]
        )
    assert excinfo.value.code == 2


def test_the_tool_never_plans_the_retired_keys(seeded_world):
    """The AWS-reference model is gone: no flag, no candidate key, no plan entry."""
    from scripts import seed_protected_policy as tool

    assert not hasattr(tool, "ROLE_MAPPING_KEY")
    code, err, _ = _run_capture("--reviewed-by", "d@o.s", "--only", "github_role_mapping")
    assert code == 2 and "cannot plan" in err
    code, err, _ = _run_capture("--reviewed-by", "d@o.s", "--only", "aws_account#900000001002")
    assert code == 2 and "cannot plan" in err

    # ``--account`` no longer exists as a parser option at all, so argparse
    # itself rejects it with SystemExit(2) -- ``_run_capture`` never gets a
    # chance to return, unlike every other refusal in this file, which is
    # this tool's own ``SeedRefused`` caught and turned into a return code.
    with pytest.raises(SystemExit) as excinfo, patch("sys.stderr", StringIO()):
        from scripts import seed_protected_policy

        seed_protected_policy.main(
            ["--table", AUTHORITY_TABLE, "--region", "us-east-1", "--reviewed-by", "d@o.s", "--account", "900000001002"]
        )
    assert excinfo.value.code == 2


def test_block_comments_cannot_add_a_list_or_an_organization():
    from scripts.seed_protected_policy import _organization_ids

    assert _organization_ids(
        '/*\ngithub_organizations = [{organization_id = "81000001"}]\n*/\n'
        'github_organizations = [\n'
        '  /* ] {organization_id = "81000002"}, */\n'
        '  {login = "label /* # // ]", organization_id = "81000003"},\n'
        '  /*\n{organization_id = "81000004"},\n*/\n'
        ']\n'
    ) == ("81000003",)


@pytest.mark.parametrize(
    "text",
    [
        '/*\ngithub_organizations = [{organization_id = "81000001"}]\n*/',
        '# github_organizations = [{organization_id = "81000001"}]',
        'github_organizations = [/* {organization_id = "81000001"} */]',
        'github_organizations = [{organization_id = "81000001"}] /*',
        'github_organizations = [{organization_id = "81000001"}] == [] ? [] : []',
        'github_organizations = [{organization_id = "81000001"}]\ngithub_organizations = []',
        'settings = {\ngithub_organizations = [{organization_id = "81000001"}]\n}',
        'value = <<END\ngithub_organizations = [{organization_id = "81000001"}]\nEND',
        'github_organizations = [{organization_id = "81000001", organization_id = "81000002"}]',
        'github_organizations = [{organization_id = "８１０００００１"}]',
    ],
)
def test_ambiguous_or_inactive_organization_list_is_refused(text):
    from scripts.seed_protected_policy import SeedRefused, _organization_ids

    with pytest.raises(SeedRefused):
        _organization_ids(text)
