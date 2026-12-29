"""Repositories -> account rows, the read model the request UI consumes.

Two layers are tested here. The PURE projection (``github_accounts_projection``)
takes repositories and a resolved durations dict and returns rows -- no I/O, so
every property test below is a plain function call. The WIRING
(``src/app_github_sync.py``'s post-publish block) is exercised through the
handler's existing moto/monkeypatch harness (see ``test_app_github_sync.py``),
because that is where the published snapshot is actually read back and
``replace_provider_accounts`` is actually called.

NOTE on the table name trap (CLAUDE.md's recorded incident): the wiring test's
own accounts table is created via ``get_table_name("accounts")``, never the
literal ``"CloudAccess-Accounts"`` -- see ``tests/services/test_dynamo_projection.py``.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime

import boto3
import pytest
from moto import mock_aws

from src.github_jit.catalog import RepositoryRecord, SnapshotLayout

DURATIONS = {
    "read": {"maximum_hours": 12, "default_hours": 9},
    "write": {"maximum_hours": 12, "default_hours": 9},
}


def _repo(repository_id="8400000003", name="jcgroupsyncts", writable=True, archived=False):
    return RepositoryRecord(
        repository_id=repository_id,
        node_id="n",
        name=name,
        organization_id="81000001",
        organization_login="exampleorg",
        private=True,
        archived=archived,
        writable=writable,
    )


# ---------------------------------------------------------------------------
# The pure projection
# ---------------------------------------------------------------------------


def test_a_writable_repository_becomes_an_account_row_named_org_slash_repo():
    from src.github_jit.catalog import github_accounts_projection

    (row,) = github_accounts_projection([_repo()], durations=DURATIONS)
    assert row["account_id"] == "8400000003", "the ruleset matches on the numeric id"
    assert row["account_name"] == "exampleorg/jcgroupsyncts", "the label a human recognises"
    assert row["cloud_provider"] == "github"


def test_roles_carry_the_seeded_durations():
    from src.github_jit.catalog import github_accounts_projection

    (row,) = github_accounts_projection([_repo()], durations=DURATIONS)
    by_name = {r["name"]: r for r in row["available_roles"]}
    assert by_name["write"]["duration_hours"] == 9
    assert by_name["write"]["time_limited"] is True


def test_an_unwritable_or_archived_repository_is_not_published():
    from src.github_jit.catalog import github_accounts_projection

    assert github_accounts_projection([_repo(writable=False)], durations=DURATIONS) == []
    assert github_accounts_projection([_repo(archived=True, writable=False)], durations=DURATIONS) == []


def test_a_role_with_no_seeded_duration_is_omitted_rather_than_guessed():
    """Review Focus 3. Inventing a duration would grant access for a length
    nobody reviewed."""
    from src.github_jit.catalog import github_accounts_projection

    (row,) = github_accounts_projection([_repo()], durations={"read": {"maximum_hours": 12, "default_hours": 9}})
    assert [r["name"] for r in row["available_roles"]] == ["read"]


def test_a_repository_with_no_usable_role_is_not_published():
    from src.github_jit.catalog import github_accounts_projection

    assert github_accounts_projection([_repo()], durations={}) == []


# ---------------------------------------------------------------------------
# The wiring: sync handler -> published snapshot -> accounts projection
# ---------------------------------------------------------------------------

POLICY_TABLE = "test-gh-sync-projection-policy"
CATALOG_TABLE = "test-gh-sync-projection-catalog"
ACCOUNTS_TABLE = None  # set below, after src.config is importable
BROKER_FUNCTION = "cloud-access-bot-github-broker-sync"

ORG_ID = "1234567"
ORG_LOGIN = "acme-test"
INSTALLATION_ID = "82000002"
TOKEN = "ghs_liveSyncTokenMustNeverBeLogged0002"  # noqa: S105 -- test fixture, never a real credential

NOW = datetime(2026, 9, 22, 12, 0, tzinfo=UTC)


def _top(result: dict) -> dict:
    """The primary-mirroring top-level keys, without the per-org map."""
    return {key: value for key, value in result.items() if key != "organizations"}


class _Context:
    aws_request_id = "sched-projection-1"


def _make_accounts_table(client, table_name):
    client.create_table(
        TableName=table_name,
        BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "account_id", "KeyType": "HASH"}],
        AttributeDefinitions=[
            {"AttributeName": "account_id", "AttributeType": "S"},
            {"AttributeName": "cloud_provider", "AttributeType": "S"},
        ],
        GlobalSecondaryIndexes=[
            {
                "IndexName": "cloud_provider-index",
                "KeySchema": [{"AttributeName": "cloud_provider", "KeyType": "HASH"}],
                "Projection": {"ProjectionType": "ALL"},
            }
        ],
    )


@pytest.fixture(autouse=True)
def _reset_dynamodb_cache():
    """``src.services.dynamo`` caches a module-level ``boto3.resource`` handle;
    without resetting it here, a handle created outside this file's
    ``mock_aws()`` context by an earlier test would leak into these calls."""
    from src.services.dynamo import reset_dynamodb

    reset_dynamodb()
    yield
    reset_dynamodb()


@pytest.fixture
def env(monkeypatch):
    from src.config import get_table_name

    accounts_table = get_table_name("accounts")

    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=POLICY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "authority_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "authority_key", "AttributeType": "S"}],
        )
        client.create_table(
            TableName=CATALOG_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "sk", "KeyType": "RANGE"},
            ],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
            ],
        )
        _make_accounts_table(client, accounts_table)

        monkeypatch.setenv("POLICY_AUTHORITY_TABLE", POLICY_TABLE)
        monkeypatch.setenv("GITHUB_CATALOG_TABLE", CATALOG_TABLE)
        monkeypatch.setenv("GITHUB_ORGANIZATIONS", f"{ORG_ID}:{ORG_LOGIN}")
        monkeypatch.setenv("GITHUB_SYNC_BROKER_FUNCTION_NAME", BROKER_FUNCTION)
        monkeypatch.setenv("AWS_REGION", "us-east-1")

        from src.security.policy_authority import PolicyAuthorityStore

        policy_store = PolicyAuthorityStore(table_name=POLICY_TABLE, region_name="us-east-1")
        policy_store.put(
            f"github_installation#{ORG_ID}",
            {"organization_id": ORG_ID, "installation_id": INSTALLATION_ID},
            expected_version=None,
            updated_by="admin",
            now=NOW,
        )
        yield policy_store, monkeypatch, accounts_table


def _seed_duration_catalog(policy_store):
    """All five github roles, all-or-nothing per ``validate_document``: a
    document missing any role fails resolution for every role, not just the
    missing one, so the wiring test seeds the complete document."""
    policy_store.put(
        "duration_catalog#github",
        {
            "read": {"maximum_hours": 12, "default_hours": 9},
            "triage": {"maximum_hours": 12, "default_hours": 9},
            "write": {"maximum_hours": 12, "default_hours": 9},
            "maintain": {"maximum_hours": 12, "default_hours": 9},
            "admin": {"maximum_hours": 4, "default_hours": 2},
        },
        expected_version=None,
        updated_by="admin",
        now=NOW,
    )


def _publish_one_writable_repository(catalog_table):
    """Stage + flip a real catalog pointer directly through ``CatalogStore``,
    bypassing the sync handler's own enumeration entirely -- this test is
    about what happens AFTER a catalog is published, not about enumeration."""
    from src.github_jit.catalog import CatalogStore, RepositoryRecord, SnapshotLayout

    store = CatalogStore(table_name=catalog_table, region_name="us-east-1")
    record = RepositoryRecord(
        repository_id="8400000003",
        node_id="n",
        name="jcgroupsyncts",
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        private=True,
        archived=False,
        writable=True,
    )
    layout = SnapshotLayout(ORG_ID)
    store.stage_repositories(layout=layout, generation=1, records=[record])
    store.publish_pointer(
        layout=layout,
        kind="CATALOG",
        generation=1,
        item_count=1,
        published_at=NOW,
    )


class _FakeLambdaClient:
    def __init__(self, envelope, *, status=200):
        self.envelope = envelope
        self.status = status
        self.calls: list[dict] = []

    def invoke(self, *, FunctionName, **kwargs):
        self.calls.append({"FunctionName": FunctionName, **kwargs})
        return {"StatusCode": self.status, "Payload": _Body(json.dumps(self.envelope).encode())}


class _Body:
    def __init__(self, raw):
        self._raw = raw

    def read(self):
        return self._raw


def _issued(*, permissions=None, installation_permissions=None):
    """The sync lane's minted envelope. ``permissions`` is the lane's OWN
    minted scope (always ``administration: read`` in production);
    ``installation_permissions`` is the INSTALLATION's actual grant, reported
    by the broker's capability lookup (Task 2/3) -- ``None`` unless a caller
    passes one, matching production's "unknown/other lanes" default.

    ``permissions is not None``, not ``permissions or {...}``: the latter
    would silently replace an explicit ``{}`` with the default too."""
    return {
        "outcome": "issued",
        "token": TOKEN,
        "expires_at": "2026-09-22T13:00:00+00:00",
        "installation_id": INSTALLATION_ID,
        "repository_ids": None,
        "permissions": (
            permissions
            if permissions is not None
            else {"metadata": "read", "administration": "read", "members": "read"}
        ),
        "installation_permissions": installation_permissions,
    }


def _install_handler_seams(monkeypatch, fake_lambda, *, catalog_outcome, real_catalog=False, opener=None):
    """Wire the broker invoke and the identity lane; leave ``sync_catalog``
    itself REAL for the wiring tests below (unlike test_app_github_sync.py,
    which stubs it) -- the catalog table was already published directly by
    ``_publish_one_writable_repository``, so a real ``sync_catalog`` call
    here would try to enumerate over an unstubbed HTTP client. Both wiring
    tests instead stub ``sync_catalog`` itself but return the PUBLISHED
    outcome, and read the snapshot the fixture published directly -- proving
    the handler reads the snapshot back rather than reusing an enumeration.

    ``real_catalog=True`` (Review Focus 3) leaves ``sync_catalog`` UNPATCHED
    so the real envelope -> ``token_can_administer`` -> ``_is_writable`` path
    actually runs, and requires ``opener`` (a script for the ``GitHubApiClient``
    the handler constructs -- itself patched here via
    ``src.github_jit.client.GitHubApiClient``, since the handler imports that
    name locally inside ``lambda_handler`` and rebinds it fresh on every call)."""
    import src.app_github_sync as handler

    monkeypatch.setattr(handler.boto3, "client", lambda *a, **k: fake_lambda)

    def fake_sync_identities(**kwargs):
        from src.github_jit.identity import IdentitySyncOutcome, IdentitySyncResult

        return IdentitySyncResult(IdentitySyncOutcome.PUBLISHED, generation=1, item_count=0)

    monkeypatch.setattr("src.github_jit.identity.sync_identities", fake_sync_identities)

    if real_catalog:
        if opener is None:
            raise ValueError("real_catalog=True requires an opener script for the real GitHubApiClient")
        from src.github_jit.client import GitHubApiClient

        def _client_with_fake_opener(*, config, token, **kwargs):
            return GitHubApiClient(config=config, token=token, opener=opener, sleep=lambda _seconds: None, **kwargs)

        monkeypatch.setattr("src.github_jit.client.GitHubApiClient", _client_with_fake_opener)
        return

    def fake_sync_catalog(**kwargs):
        from src.github_jit.catalog import SyncResult

        return SyncResult(catalog_outcome, generation=1, item_count=1)

    monkeypatch.setattr("src.github_jit.catalog.sync_catalog", fake_sync_catalog)


def test_a_successful_sync_projects_the_published_snapshot_into_account_rows(env):
    """The positive wire test: an UNPATCHED ``replace_provider_accounts``
    writes through to a real (moto) accounts table with the
    ``cloud_provider-index`` GSI, proving the row the request UI's picker
    reads actually lands."""
    from src.github_jit.catalog import CatalogSyncOutcome

    policy_store, monkeypatch, accounts_table = env
    _seed_duration_catalog(policy_store)
    _publish_one_writable_repository(CATALOG_TABLE)
    fake = _FakeLambdaClient(_issued())
    _install_handler_seams(monkeypatch, fake, catalog_outcome=CatalogSyncOutcome.PUBLISHED)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert _top(result) == {"outcome": "completed", "catalog": "published", "identity": "published"}

    # NOT boto3.client: _install_handler_seams patches the shared boto3
    # module's .client attribute (it is the same module object everywhere),
    # so a plain boto3.client() call here would hit the fake Lambda client
    # too. boto3.resource is untouched.
    table = boto3.resource("dynamodb", region_name="us-east-1").Table(accounts_table)
    item = table.get_item(Key={"account_id": "8400000003"}).get("Item")
    assert item is not None, "the published repository never reached the accounts table"
    assert item["account_name"] == f"{ORG_LOGIN}/jcgroupsyncts"
    assert item["cloud_provider"] == "github"


def test_a_projection_failure_does_not_fail_the_sync(env, caplog):
    """Review Focus 5. Catalog and identity feed the authority lane; the
    projection only feeds the request UI's read model, so a failure writing
    it must not fail the sync or strand the lane that actually authorizes
    grants.

    ``replace_provider_accounts`` is patched to RAISE with AWS-composed text
    embedded in the message, so this test also pins that only the exception
    CLASS is logged -- never the body, which can carry account/table detail.
    """
    from src.github_jit.catalog import CatalogSyncOutcome

    policy_store, monkeypatch, _accounts_table = env
    _seed_duration_catalog(policy_store)
    _publish_one_writable_repository(CATALOG_TABLE)
    fake = _FakeLambdaClient(_issued())
    _install_handler_seams(monkeypatch, fake, catalog_outcome=CatalogSyncOutcome.PUBLISHED)

    secret_text = "AccessDenied for arn:aws:dynamodb:us-east-1:900000001001:table/CloudAccess-Accounts"
    calls: list[tuple] = []

    def _raising_replace(cloud_provider, rows):
        calls.append((cloud_provider, rows))
        raise RuntimeError(secret_text)

    monkeypatch.setattr("src.services.dynamo.replace_provider_accounts", _raising_replace)
    caplog.set_level(logging.INFO)

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())

    assert _top(result) == {"outcome": "completed", "catalog": "published", "identity": "published"}, (
        "a projection failure must not fail the sync"
    )
    assert len(calls) == 1, "the writer must actually have been reached with the published repository"
    assert calls[0][0] == "github"
    assert len(calls[0][1]) == 1

    failure_records = [r for r in caplog.records if "accounts_projection_failed" in r.getMessage()]
    assert failure_records, "the projection failure was never logged"
    for record in failure_records:
        message = record.getMessage()
        assert "exception_class=RuntimeError" in message
        assert secret_text not in message, "AWS-composed exception text must never be logged"




def _run_projection(env, *, installation_permissions, permissions=None):
    """Runs the REAL ``sync_catalog`` -> ``_is_writable`` -> accounts
    projection path for two non-archived, otherwise-ordinary repositories,
    fed the given envelope. Returns the published ``cloud_provider="github"``
    rows (``[]`` if none). Shared by every test in this section so each one
    only has to state the envelope it is pinning.

    Also pins the CATALOG layer's own ``writable_count``/``item_count``
    (the enumeration's own aggregate of ``_is_writable``, a distinct fact
    from the accounts projection) so this refactor does not silently drop
    the coverage the single-scenario test it replaced used to carry."""
    from src.github_jit.catalog import CatalogStore, CatalogSyncOutcome

    from tests.github_jit.test_catalog import ORG_ID as CATALOG_ORG_ID
    from tests.github_jit.test_catalog import ORG_LOGIN as CATALOG_ORG_LOGIN
    from tests.github_jit.test_catalog import repo_payload
    from tests.github_jit.test_client import FakeOpener, json_response

    assert CATALOG_ORG_ID == ORG_ID, "the enumeration fixture's owner id must match this file's configured org"
    assert CATALOG_ORG_LOGIN == ORG_LOGIN, "the enumeration fixture's owner login must match this file's configured org"

    issued_envelope = _issued(permissions=permissions, installation_permissions=installation_permissions)

    policy_store, monkeypatch, accounts_table = env
    _seed_duration_catalog(policy_store)

    repos = [
        repo_payload(1, "alpha"),
        repo_payload(2, "beta"),
    ]
    opener = FakeOpener(json_response(200, repos))
    fake_lambda = _FakeLambdaClient(issued_envelope)
    _install_handler_seams(
        monkeypatch,
        fake_lambda,
        catalog_outcome=CatalogSyncOutcome.PUBLISHED,
        real_catalog=True,
        opener=opener,
    )

    from src.app_github_sync import lambda_handler

    result = lambda_handler({}, _Context())
    assert _top(result) == {"outcome": "completed", "catalog": "published", "identity": "published"}

    store = CatalogStore(table_name=CATALOG_TABLE, region_name="us-east-1")
    catalog_status = store.read_status("CATALOG", layout=SnapshotLayout(ORG_ID))
    assert catalog_status.get("item_count") is not None and int(catalog_status["item_count"]) == 2, (
        "the enumeration itself must be complete: 2 repositories, correctly parsed"
    )

    accounts = boto3.resource("dynamodb", region_name="us-east-1").Table(accounts_table)
    rows = accounts.query(
        IndexName="cloud_provider-index",
        KeyConditionExpression=boto3.dynamodb.conditions.Key("cloud_provider").eq("github"),
    )["Items"]

    assert catalog_status.get("writable_count") is not None and int(catalog_status["writable_count"]) == len(rows), (
        "the catalog's own writable_count aggregate must agree with what actually got published"
    )
    return rows


def test_a_write_capability_publishes_rows(env):
    """The whole point: with the installation's real grant reported, a
    non-archived repository becomes writable and reaches the picker."""
    rows = _run_projection(env, installation_permissions={"administration": "write"})
    assert len(rows) == 2, "both enumerated, non-archived repositories must publish"
    assert rows[0]["cloud_provider"] == "github"


def test_a_read_only_capability_publishes_nothing(env):
    """THE ORIGINAL DEFECT, now pinned against the INSTALLATION's capability
    rather than the lane's minted scope: ``read`` cannot add a collaborator,
    so offering the repository would produce a grant that dies at the
    provider."""
    assert _run_projection(env, installation_permissions={"administration": "read"}) == []


@pytest.mark.parametrize(
    "capability",
    [None, {}, {"administration": "none"}, {"members": "read"}, "not-a-dict", 42],
)
def test_every_unknown_or_insufficient_capability_publishes_nothing(env, capability):
    """Fail closed on ALL of them. A field that silently defaults to
    permissive is how this class of bug returns."""
    assert _run_projection(env, installation_permissions=capability) == []


def test_the_sync_derivation_reads_installation_permissions_not_the_lane_scope(env):
    """The two derivations are deliberately different: sync asks what the
    INSTALLATION can do; grant asks what ITS OWN TOKEN can do. A read-only
    LANE scope alongside a write INSTALLATION capability must still publish
    -- proving the predicate no longer reads ``permissions`` at all."""
    rows = _run_projection(
        env,
        permissions={"administration": "read"},
        installation_permissions={"administration": "write"},
    )
    assert rows, "sync used the installation's grant, not its own read-only scope"


def test_a_write_lane_scope_with_a_read_only_capability_publishes_nothing(env):
    """The mirror image of the test above, and load-bearing on its own: a
    mutant reading ``permissions.administration == "write" or
    installation_permissions.administration == "write"`` would still publish
    here (the lane scope says write) even though ``test_a_read_only_
    capability_publishes_nothing`` never sets a conflicting lane scope to
    catch it. The lane's own minted scope must be IGNORED entirely -- only
    the installation's real, reported capability governs."""
    rows = _run_projection(
        env,
        permissions={"administration": "write"},
        installation_permissions={"administration": "read"},
    )
    assert rows == [], "a write lane scope must not override a read-only installation capability"


# ---------------------------------------------------------------------------
# Task 6: the projection is the union of every configured org's snapshot
# ---------------------------------------------------------------------------

PG_ID = "100000002"
PG_LOGIN = "acme-playground"


@pytest.fixture
def two_org_env(env):
    policy_store, monkeypatch, accounts_table = env
    monkeypatch.setenv("GITHUB_ORGANIZATIONS", f"{ORG_ID}:{ORG_LOGIN},{PG_ID}:{PG_LOGIN}")
    policy_store.put(
        f"github_installation#{PG_ID}",
        {"organization_id": PG_ID, "installation_id": "99100200"},
        expected_version=None,
        updated_by="admin",
        now=NOW,
    )
    _seed_duration_catalog(policy_store)
    return policy_store, monkeypatch, accounts_table


def _publish_repo(organization_id, login, repository_id, *, layout=None, item_count=1):
    from src.github_jit.catalog import CatalogStore, RepositoryRecord

    store = CatalogStore(table_name=CATALOG_TABLE, region_name="us-east-1")
    layout = layout or SnapshotLayout(organization_id)
    record = RepositoryRecord(
        repository_id=repository_id,
        node_id="n",
        name=f"repo-{repository_id}",
        organization_id=organization_id,
        organization_login=login,
        private=True,
        archived=False,
        writable=True,
    )
    store.stage_repositories(layout=layout, generation=1, records=[record])
    store.publish_pointer(layout=layout, kind="CATALOG", generation=1, item_count=item_count, published_at=NOW)


def _run(monkeypatch):
    from src.github_jit.catalog import CatalogSyncOutcome

    _install_handler_seams(monkeypatch, _FakeLambdaClient(_issued()), catalog_outcome=CatalogSyncOutcome.PUBLISHED)
    from src.app_github_sync import lambda_handler

    return lambda_handler({}, _Context())


def _github_rows(accounts_table):
    accounts = boto3.resource("dynamodb", region_name="us-east-1").Table(accounts_table)
    return accounts.query(
        IndexName="cloud_provider-index",
        KeyConditionExpression=boto3.dynamodb.conditions.Key("cloud_provider").eq("github"),
    )["Items"]


def test_the_projection_is_the_union_of_every_published_org(two_org_env):
    _policy_store, monkeypatch, accounts_table = two_org_env
    _publish_repo(ORG_ID, ORG_LOGIN, "1000000001")
    _publish_repo(PG_ID, PG_LOGIN, "2000000002")

    result = _run(monkeypatch)

    assert result["outcome"] == "completed"
    names = sorted(row["account_name"] for row in _github_rows(accounts_table))
    assert names == sorted([f"{ORG_LOGIN}/repo-1000000001", f"{PG_LOGIN}/repo-2000000002"])


def test_a_never_published_org_contributes_nothing_and_does_not_block(two_org_env):
    """The primary is published, the second org has nothing yet. The replace
    still runs, with the primary's rows."""
    _policy_store, monkeypatch, accounts_table = two_org_env
    _publish_repo(ORG_ID, ORG_LOGIN, "1000000001")

    _run(monkeypatch)

    names = [row["account_name"] for row in _github_rows(accounts_table)]
    assert names == [f"{ORG_LOGIN}/repo-1000000001"]


def test_a_legacy_only_org_contributes_nothing(two_org_env):
    """Contract release 1: the retired single-org pointer is not a published
    snapshot, so an org that has only it contributes no rows."""
    _policy_store, monkeypatch, accounts_table = two_org_env
    _publish_repo(ORG_ID, ORG_LOGIN, "1000000001", layout=SnapshotLayout(ORG_ID, legacy=True))
    _publish_repo(PG_ID, PG_LOGIN, "2000000002")

    _run(monkeypatch)

    names = [row["account_name"] for row in _github_rows(accounts_table)]
    assert names == [f"{PG_LOGIN}/repo-2000000002"]


def test_an_unreadable_published_org_skips_the_projection_replace(two_org_env, caplog):
    """The playground pointer claims 3 rows and the generation holds 1: the
    replace must NOT run, or the playground's rows would be wiped."""
    _policy_store, monkeypatch, accounts_table = two_org_env
    _publish_repo(ORG_ID, ORG_LOGIN, "1000000001")
    _publish_repo(PG_ID, PG_LOGIN, "2000000002", item_count=3)
    calls: list = []
    monkeypatch.setattr("src.services.dynamo.replace_provider_accounts", lambda *a, **k: calls.append(a))
    caplog.set_level(logging.INFO)

    result = _run(monkeypatch)

    assert result["outcome"] == "completed", "a skipped projection never fails the sync"
    assert calls == []
    messages = [record.getMessage() for record in caplog.records]
    assert any(
        message.startswith(f"github_jit.sync.accounts_projection_skipped organization={PG_ID} ")
        and "exception_class=SnapshotIncomplete" in message
        for message in messages
    ), messages
