"""Tampering with the PUBLIC tables must not change any authorization outcome.

Every test here drives a REAL ``PolicyAuthorityStore`` against moto. The
adversary modelled throughout is the one design section 4 point 4 names: a
compromised general API that can write every public table but holds no
credential for the protected one. If any test here can be made to pass while
the authority still consults a public row, it is theatre -- so each of the
central claims is written as a DIVERGENCE test: the two tables are seeded with
*opposite* values and the assertion pins which one won. A test that merely
seeded the protected table and asserted the right answer would pass just as
happily against code that read the public one.
"""

from datetime import UTC, datetime

import boto3
import pytest
from moto import mock_aws
from src.security.policy_authority import (
    ADMIN_EMAILS_KEY,
    PROTECTED_CONFIG_KEYS,
    PROVENANCE_PREFIX,
    RULESET_KEY,
    BaselineExists,
    BaselineMissing,
    PolicyAuthorityError,
    PolicyAuthorityStore,
    VersionConflict,
    document_digest,
)

AUTHORITY_TABLE = "CloudAccess-PolicyAuthority"
NOW = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)
ADMIN = "admin@acme.example"


@pytest.fixture
def store():
    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName=AUTHORITY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "authority_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "authority_key", "AttributeType": "S"}],
        )
        yield PolicyAuthorityStore(table_name=AUTHORITY_TABLE, region_name="us-east-1")


# ---------------------------------------------------------------------------
# 1. The admin list -- the live bypass this module was written to close
# ---------------------------------------------------------------------------


def test_an_attacker_added_to_the_public_admin_list_is_not_an_administrator(store):
    """The exact pre-existing hole, as a test.

    ``web_ingress.authenticate_human`` used to call ``core.config.
    get_admin_emails()``, which reads the PUBLIC config table. A compromised
    general API writes its operator's address there and the boundary itself
    mints ``is_admin=True``.

    The protected list here says only the real administrator. Whatever the
    public table says is irrelevant, and this test does not even create it --
    if the implementation reads it, the read finds nothing and the attacker
    still is not admin, which would make this test vacuous. So the DIVERGENCE
    test below is the load-bearing one; this pins the plain case.
    """
    store.seed_baseline(ADMIN_EMAILS_KEY, [ADMIN], source="inventory-2026-09-05", reviewed_by="alexm", now=NOW)

    assert store.is_admin_email("attacker@evil.test") is False
    assert store.is_admin_email(ADMIN) is True


def test_the_protected_list_decides_even_when_the_public_config_table_says_otherwise(store, monkeypatch):
    """DIVERGENCE. The two sources disagree; pin which one wins.

    THE PUBLIC READER IS PATCHED AT ITS SOURCE rather than simulated with a
    moto row, and that detail is load-bearing. Seeding ``CloudAccess-Config``
    under moto does NOT reach the reader: ``dynamo._get_dynamodb()`` caches a
    module-level resource, so ``get_admin_emails`` returns ``[]`` whatever the
    row says and its own ``except`` swallows the failure. A test written that
    way passes just as happily against code that reads the public table --
    which is exactly the vacuity this file's docstring warns about.
    """
    monkeypatch.setattr("src.core.config.get_admin_emails", lambda: ["attacker@evil.test"])
    store.seed_baseline(ADMIN_EMAILS_KEY, [ADMIN], source="inventory-2026-09-05", reviewed_by="alexm", now=NOW)

    assert store.is_admin_email("attacker@evil.test") is False, (
        "the public config table decided admin status; the protected one must"
    )
    assert store.is_admin_email(ADMIN) is True


def test_admin_matching_is_case_and_whitespace_insensitive_but_never_blank(store):
    """A blank email must not match a blank allowlist entry.

    A SCIM principal carries ``email=""`` by design, so an allowlist that had
    ever been written with a stray empty string would otherwise promote every
    provisioning token to administrator.
    """
    store.seed_baseline(
        ADMIN_EMAILS_KEY,
        ["  Admin@Acme.Example  ", "", "   "],
        source="inv",
        reviewed_by="alexm",
        now=NOW,
    )

    assert store.admin_emails() == [ADMIN]
    assert store.is_admin_email("ADMIN@ACME.EXAMPLE") is True
    assert store.is_admin_email("") is False
    assert store.is_admin_email("   ") is False
    assert store.is_admin_email(None) is False


def test_an_unreadable_admin_list_raises_rather_than_demoting_everyone(store):
    """Fails LOUD, not to ``[]``.

    ``core.config.get_admin_emails`` returns ``[]`` on any fault, which is the
    right default for a public advisory list. Here it must not: the caller has
    to be able to tell "nobody is an administrator" from "I could not tell",
    and a boundary that cannot tell must refuse rather than guess.
    """
    with pytest.raises(BaselineMissing):
        store.admin_emails()


# ---------------------------------------------------------------------------
# 2. No fallback -- the property that keeps everything above non-vacuous
# ---------------------------------------------------------------------------


def test_a_missing_baseline_never_falls_back_to_the_public_table(store, monkeypatch):
    """Deleting the protected row must not re-enable the public one.

    Without this, the whole module is decorative: an attacker who can write
    the public table and delete the protected row gets the old behaviour back.
    """
    monkeypatch.setattr(
        "src.core.policy_store.get_ruleset",
        lambda: {"version": 9, "rules": [{"action": "allow"}]},
    )

    with pytest.raises(BaselineMissing):
        store.read(RULESET_KEY)


# ---------------------------------------------------------------------------
# 3. Concurrent edits require the expected version (brief bullet 1)
# ---------------------------------------------------------------------------


def test_a_concurrent_edit_with_a_stale_version_is_refused(store):
    """Two administrators who both read version 1; the loser must be told."""
    store.seed_baseline(RULESET_KEY, {"rules": ["a"]}, source="inv", reviewed_by="alexm", now=NOW)
    first = store.read(RULESET_KEY)
    assert first.version == 1

    store.put(RULESET_KEY, {"rules": ["b"]}, expected_version=1, updated_by=ADMIN, now=NOW)

    with pytest.raises(VersionConflict) as raised:
        store.put(RULESET_KEY, {"rules": ["c"]}, expected_version=1, updated_by=ADMIN, now=NOW)
    assert raised.value.key == RULESET_KEY
    assert raised.value.expected_version == 1

    # The winner's document survives intact, at exactly version 2.
    current = store.read(RULESET_KEY)
    assert current.value == {"rules": ["b"]}
    assert current.version == 2


def test_a_create_only_write_cannot_silently_replace_an_existing_document(store):
    store.put(RULESET_KEY, {"rules": ["a"]}, expected_version=None, updated_by=ADMIN, now=NOW)

    with pytest.raises(VersionConflict):
        store.put(RULESET_KEY, {"rules": ["evil"]}, expected_version=None, updated_by=ADMIN, now=NOW)
    assert store.read(RULESET_KEY).value == {"rules": ["a"]}


def test_a_conditional_delete_refuses_a_stale_version(store):
    store.put("workflow#w1", {"id": "w1"}, expected_version=None, updated_by=ADMIN, now=NOW)
    store.put("workflow#w1", {"id": "w1", "edited": True}, expected_version=1, updated_by=ADMIN, now=NOW)

    with pytest.raises(VersionConflict):
        store.delete("workflow#w1", expected_version=1, updated_by=ADMIN)
    assert store.read("workflow#w1").value == {"id": "w1", "edited": True}

    store.delete("workflow#w1", expected_version=2, updated_by=ADMIN)
    assert store.read_optional("workflow#w1") is None


def test_every_write_records_the_authenticated_administrator(store):
    """``updated_by`` is the ORIGINAL credential, and is never optional."""
    document = store.put(RULESET_KEY, {"rules": []}, expected_version=None, updated_by=ADMIN, now=NOW)
    assert document.updated_by == ADMIN
    assert store.read(RULESET_KEY).updated_by == ADMIN

    with pytest.raises(ValueError):
        store.put(RULESET_KEY, {"rules": []}, expected_version=1, updated_by="", now=NOW)


# ---------------------------------------------------------------------------
# 5. Seeding: once, with provenance, never auto-importing
# ---------------------------------------------------------------------------


def test_seeding_twice_is_refused_so_public_changes_are_never_auto_imported(store):
    store.seed_baseline(RULESET_KEY, {"rules": ["reviewed"]}, source="inv", reviewed_by="alexm", now=NOW)

    with pytest.raises(BaselineExists):
        store.seed_baseline(
            RULESET_KEY,
            {"rules": ["whatever-the-public-table-says-now"]},
            source="inv",
            reviewed_by="alexm",
            now=NOW,
        )
    assert store.read(RULESET_KEY).value == {"rules": ["reviewed"]}


def test_seeding_records_provenance_with_the_content_digest(store):
    value = {"rules": ["reviewed"]}
    store.seed_baseline(RULESET_KEY, value, source="task-2-live-inventory.json", reviewed_by="alexm", now=NOW)

    provenance = store.read_provenance(RULESET_KEY)
    assert provenance["source"] == "task-2-live-inventory.json"
    assert provenance["reviewed_by"] == "alexm"
    assert provenance["content_sha256"] == document_digest(value)
    assert provenance["seeded_at"] == "2026-09-05T12:00:00+00:00"


def test_an_ordinary_edit_cannot_overwrite_the_provenance_record(store):
    """Provenance is a separate row precisely so a later edit cannot rewrite
    the record of where the baseline came from."""
    store.seed_baseline(RULESET_KEY, {"rules": ["a"]}, source="inv", reviewed_by="alexm", now=NOW)
    store.put(RULESET_KEY, {"rules": ["b"]}, expected_version=1, updated_by="someone-else", now=NOW)

    assert store.read_provenance(RULESET_KEY)["reviewed_by"] == "alexm"
    assert store.read_provenance(RULESET_KEY)["content_sha256"] == document_digest({"rules": ["a"]})


def test_document_digest_is_stable_across_key_order_and_decimal_round_trip(store):
    """Two spellings of one document must digest identically.

    The ``Decimal`` half is the one that bites: DynamoDB returns every number
    as ``Decimal``, so a digest taken after a round trip would differ from the
    one taken before it unless numbers render identically.
    """
    from decimal import Decimal

    assert document_digest({"a": 1, "b": 2}) == document_digest({"b": 2, "a": 1})
    assert document_digest({"n": Decimal(4)}) == document_digest({"n": 4})
    assert document_digest({"a": 1}) != document_digest({"a": 2})


def test_a_seeded_document_round_trips_through_dynamodb_unchanged(store):
    """Exercises the REAL storage layer, not an in-memory double.

    A nested ruleset with numbers is the shape that breaks: if the store
    mangled it, every test above that asserts on a small flat document would
    still pass.
    """
    ruleset = {
        "version": 3,
        "default_action": "deny",
        "rules": [
            {"id": "r1", "action": "allow", "principal": {"groups": ["g1"]}, "max_hours": 12},
            {"id": "r2", "action": "deny", "principal": {"everyone": True}},
        ],
    }
    store.seed_baseline(RULESET_KEY, ruleset, source="inv", reviewed_by="alexm", now=NOW)

    stored = store.read(RULESET_KEY).value
    assert document_digest(stored) == document_digest(ruleset)
    assert stored["rules"][0]["principal"]["groups"] == ["g1"]
    assert int(stored["rules"][0]["max_hours"]) == 12


# ---------------------------------------------------------------------------
# 6. The protected/public split is a decision, pinned
# ---------------------------------------------------------------------------


def test_the_protected_config_keys_are_exactly_the_access_deciding_ones():
    """Pinned so adding a key that can widen access is a deliberate act.

    ``approval_channel``/``ops_channel`` are deliberately ABSENT: they route
    notifications and cannot grant anyone anything, so protecting them would
    grow the trusted surface for no security gain.

    WIDENED BY BLOCKER 1, deliberately and with the same intent the original
    set was written with. ``workflows`` decides ROUTING -- a row with no
    conditions auto-approves every request in the organization -- and
    ``duration_catalog#`` names the rows carrying the duration CEILING. Both
    are now read only from this store, so both belong in the declaration;
    leaving them out would make this set's stated purpose ("adding an
    access-deciding key is a deliberate act") false by omission.

    ``console_roles`` is added deliberately (console roles feature): role
    membership grants ``console:<area>:<level>`` scopes that can widen a
    person's access, so the document must live where only the boundary can
    write it.

    STILL A SET EQUALITY, never a subset check: a key silently leaving this set
    must fail here just as loudly as one silently joining it.
    """
    from src.security.policy_authority import DURATION_CATALOG_PREFIX

    assert PROTECTED_CONFIG_KEYS == frozenset(
        {
            "auto_approve",
            "admin_users",
            "admin_emails",
            "role_config_ids",
            "alicloud_access_config_ids",
            "aws_permission_set_ids",
            "aws_gov_permission_set_ids",
            "oci_group_ids",
            "gcp_role_ids",
            "azure_primary_role_ids",
            "azure_dev_role_ids",
            "azure_research_role_ids",
            "azure_primary_role_limits",
            "azure_dev_role_limits",
            "azure_research_role_limits",
            "gcp_role_limits",
            "gcp_excluded_folder_ids",
            "workflows",
            "console_roles",
            DURATION_CATALOG_PREFIX,
        }
    )
    assert "approval_channel" not in PROTECTED_CONFIG_KEYS
    assert "ops_channel" not in PROTECTED_CONFIG_KEYS


# ---------------------------------------------------------------------------
# 7. Provenance is not an ordinary document
# ---------------------------------------------------------------------------


def test_a_provenance_row_cannot_be_forged_through_the_ordinary_write_path(store):
    """PROVENANCE#<key> must not be writable as a normal document.

    Without a reserved-prefix guard the provenance record is just another row,
    so anyone who can reach ``put`` can rewrite where a baseline came from --
    naming their own review of their own import. That destroys the only
    evidence distinguishing a reviewed baseline from an injected one.

    THE EXISTING TEST DID NOT COVER THIS. It edits RULESET_KEY and shows the
    provenance row is unaffected, which proves only row SEPARATION -- the
    adjacent-property disease. This attacks the provenance key directly.

    Latent today because no admin write path is mounted; report section 10
    item 1 mounts exactly that path, so it is closed before it lands.
    """
    store.seed_baseline(RULESET_KEY, {"rules": ["reviewed"]}, source="inventory", reviewed_by="alexm", now=NOW)

    with pytest.raises(PolicyAuthorityError):
        store.put(
            f"{PROVENANCE_PREFIX}{RULESET_KEY}",
            {"source": "FORGED", "reviewed_by": "attacker"},
            expected_version=1,
            updated_by="attacker",
            now=NOW,
        )

    provenance = store.read_provenance(RULESET_KEY)
    assert provenance["reviewed_by"] == "alexm"
    assert provenance["source"] == "inventory"


def test_a_provenance_row_cannot_be_deleted_through_the_ordinary_path(store):
    """Deleting the record is as good as forging it: an absent provenance row
    means nobody can tell the baseline was ever reviewed."""
    store.seed_baseline(RULESET_KEY, {"rules": ["reviewed"]}, source="inventory", reviewed_by="alexm", now=NOW)

    with pytest.raises(PolicyAuthorityError):
        store.delete(f"{PROVENANCE_PREFIX}{RULESET_KEY}", expected_version=1, updated_by="attacker")

    assert store.read_provenance(RULESET_KEY)["reviewed_by"] == "alexm"


def test_the_guard_is_on_the_prefix_not_on_one_spelling(store):
    """Any reserved key, not just the one the seed happens to have written."""
    for key in (f"{PROVENANCE_PREFIX}anything", f"{PROVENANCE_PREFIX}", f"{PROVENANCE_PREFIX}admin_users"):
        with pytest.raises(PolicyAuthorityError):
            store.put(key, {"x": "y"}, expected_version=None, updated_by="attacker", now=NOW)


def test_ordinary_documents_are_still_writable(store):
    """The guard must not have made the store read-only."""
    store.put(RULESET_KEY, {"rules": ["a"]}, expected_version=None, updated_by=ADMIN, now=NOW)
    assert store.read(RULESET_KEY).value == {"rules": ["a"]}


def test_exists_reports_presence_without_reading_the_document(monkeypatch):
    """Readiness must never read an authorization document's VALUE. It runs
    on every deployment, on a version that has not yet taken traffic, and
    logging or returning a policy body from there would put security data
    somewhere no audit covers. ProjectionExpression on the key alone."""
    import boto3
    from moto import mock_aws

    from src.security.policy_authority import PolicyAuthorityStore

    with mock_aws():
        resource = boto3.resource("dynamodb", region_name="us-east-1")
        resource.create_table(
            TableName="test-policy-authority",
            KeySchema=[{"AttributeName": "authority_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "authority_key", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        store = PolicyAuthorityStore(table_name="test-policy-authority", dynamodb_resource=resource)

        assert store.exists("admin_emails") is False

        resource.Table("test-policy-authority").put_item(
            Item={"authority_key": "admin_emails", "value": ["a@b.c"], "version": 1}
        )

        assert store.exists("admin_emails") is True


# ---------------------------------------------------------------------------
# 8. replace_baseline -- the versioned exception to create-only seeding
# ---------------------------------------------------------------------------


class TestReplaceBaseline:
    """A versioned replace for documents that legitimately change over time
    (the provider duration catalogs). Create-only ``seed_baseline`` stays the
    rule for everything else."""

    def test_replace_requires_an_existing_baseline(self, store):
        from src.security.policy_authority import DURATION_CATALOG_PREFIX, BaselineMissing

        with pytest.raises(BaselineMissing):
            store.replace_baseline(
                f"{DURATION_CATALOG_PREFIX}github",
                {"read": {"maximum_hours": 1, "default_hours": 1}},
                expected_version=1,
                source="operator_file_replace",
                reviewed_by="a@acme.example",
                now=NOW,
            )

    def test_replace_moves_the_version_and_writes_fresh_provenance(self, store):
        from src.security.policy_authority import DURATION_CATALOG_PREFIX

        key = f"{DURATION_CATALOG_PREFIX}github"
        store.seed_baseline(
            key,
            {"read": {"maximum_hours": 12, "default_hours": 8}},
            source="operator_file",
            reviewed_by="a@acme.example",
            now=NOW,
        )
        replaced = store.replace_baseline(
            key,
            {"read": {"maximum_hours": 8, "default_hours": 8}},
            expected_version=1,
            source="operator_file_replace",
            reviewed_by="b@acme.example",
            now=NOW,
        )
        assert replaced.version == 2
        assert store.read(key).value == {"read": {"maximum_hours": 8, "default_hours": 8}}
        provenance = store.read_provenance(key)
        assert provenance["source"] == "operator_file_replace"
        assert provenance["reviewed_by"] == "b@acme.example"
        assert provenance["previous_version"] == 1

    def test_replace_with_a_stale_version_is_refused_and_changes_nothing(self, store):
        from src.security.policy_authority import DURATION_CATALOG_PREFIX, VersionConflict

        key = f"{DURATION_CATALOG_PREFIX}github"
        store.seed_baseline(
            key,
            {"read": {"maximum_hours": 12, "default_hours": 8}},
            source="operator_file",
            reviewed_by="a@acme.example",
            now=NOW,
        )
        store.replace_baseline(
            key,
            {"read": {"maximum_hours": 10, "default_hours": 8}},
            expected_version=1,
            source="operator_file_replace",
            reviewed_by="a@acme.example",
            now=NOW,
        )
        with pytest.raises(VersionConflict):
            store.replace_baseline(
                key,
                {"read": {"maximum_hours": 1, "default_hours": 1}},
                expected_version=1,
                source="operator_file_replace",
                reviewed_by="a@acme.example",
                now=NOW,
            )
        assert store.read(key).value == {"read": {"maximum_hours": 10, "default_hours": 8}}
        assert store.read(key).version == 2
        assert store.read_provenance(key)["previous_version"] == 1

    def test_the_retired_keys_are_gone_and_the_catalog_prefix_is_protected(self):
        from src.security import policy_authority as pa

        assert not hasattr(pa, "AWS_REFERENCE_PREFIX")
        assert not hasattr(pa, "DURATION_CATALOG_KEY")
        assert pa.DURATION_CATALOG_PREFIX in pa.PROTECTED_CONFIG_KEYS
        assert "github_role_mapping" not in pa.PROTECTED_CONFIG_KEYS

    @pytest.mark.parametrize(
        "key",
        ["ruleset", "auto_approve", "workflows", "github_installation", "github_installation#10000001", "admin_emails"],
    )
    def test_replace_is_refused_for_every_key_that_is_not_a_duration_catalog(self, store, key):
        """``replace_baseline`` is the ONE sanctioned way to change a baseline
        that must legitimately change over time -- the provider duration
        catalogs. Every other protected document (ruleset, auto_approve,
        workflows, the github installation pin, admin_emails) is create-once:
        ``seed_baseline`` imports it and nothing may rewrite it in place. Before
        this guard, only the seed CLI's own ``--replace`` argument-parsing
        enforced that boundary; a caller going straight to the store method
        could replace any of them. This test goes around the CLI entirely."""
        from src.security.policy_authority import ReplaceNotPermitted

        store.seed_baseline(
            key,
            {"ruleset": "shaped", "version": 1, "rules": []},
            source="operator_file",
            reviewed_by="a@acme.example",
            now=NOW,
        )

        with pytest.raises(ReplaceNotPermitted):
            store.replace_baseline(
                key,
                {"ruleset": "shaped", "version": 1, "rules": ["changed"]},
                expected_version=1,
                source="operator_file_replace",
                reviewed_by="a@acme.example",
                now=NOW,
            )

        document = store.read(key)
        assert document.version == 1
        assert document.value == {"ruleset": "shaped", "version": 1, "rules": []}
        assert store.read_provenance(key)["source"] == "operator_file"
