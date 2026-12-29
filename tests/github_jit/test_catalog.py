"""Task 14: the repository catalog sync.

Testing discipline for this file (this feature has produced ~a dozen tests
that could not fail, via eight mechanisms):

* The transport fake is Task 12's own ``FakeOpener`` -- urllib's real
  ``(request, timeout)`` signature, recording the actual
  ``urllib.request.Request`` objects. Assertions are on what the code ASKED
  for (method, URL, path) as well as on what it did with the answer.
* The store is real DynamoDB semantics through moto, never an in-memory
  double: the conditional pointer flip is rejected by DynamoDB, not by our
  own comparison agreeing with itself. The failure path of the condition is
  exercised, not merely the happy path.
* **The fixtures use the REAL response shape.** ``GET /orgs/{org}/repos``
  returns a bare JSON array, and that is what is scripted. A test that
  scripted an object body for a path Task 12's ``list_paginated`` requires to
  be a list would be a forgiving fixture: the code cannot correctly interpret
  it in production, and the test's subject would be something else.
* Nothing here patches the function under test, and nothing injects a field
  production omits.

No test in this file opens a socket, and no test performs a mutation with the
read-only sync token.
"""

from __future__ import annotations

import ast
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import boto3
import pytest
from moto import mock_aws
from src.github_jit.catalog import (
    CATALOG_POINTER_PK,
    CATALOG_POINTER_SK,
    CatalogStore,
    CatalogSyncOutcome,
    RepositoryRecord,
    SnapshotLayout,
    SnapshotNotPublished,
    SnapshotOrganizationMismatch,
    _record_from_payload,
    check_repository_fresh,
    enumerate_repositories,
    existing_snapshot_pointer,
    layouts_for,
    read_catalog_snapshot,
    read_current_pointer,
    read_repository_name,
    sync_catalog,
)
from src.github_jit.client import GitHubApiClient
from src.github_jit.config import GitHubJitConfig

from tests.github_jit.test_client import FakeOpener, http_error, json_response

TABLE_NAME = "CloudAccess-GitHubCatalog"
ORG_ID = "1234567"
ORG_LOGIN = "acme-test"
NOW = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)
PER_ORG = SnapshotLayout(ORG_ID)
LAYOUTS = layouts_for(ORG_ID)


@pytest.fixture
def config() -> GitHubJitConfig:
    return GitHubJitConfig(clock_allowance_seconds=30, ambiguous_call_quarantine_seconds=200)


def repo_payload(repo_id: int, name: str, *, archived: bool = False, disabled: bool = False, permissions=None):
    """The REAL shape of one element of ``GET /orgs/{org}/repos``'s array."""
    return {
        "id": repo_id,
        "node_id": f"R_node{repo_id}",
        "name": name,
        "full_name": f"{ORG_LOGIN}/{name}",
        "private": True,
        "archived": archived,
        "disabled": disabled,
        "owner": {"id": int(ORG_ID), "login": ORG_LOGIN, "type": "Organization"},
        "permissions": permissions if permissions is not None else {"admin": True, "push": True, "pull": True},
    }


def client_for(config, *script) -> tuple[GitHubApiClient, FakeOpener]:
    opener = FakeOpener(*script)
    return (
        GitHubApiClient(config=config, token="ghs_readonly_sync_token", opener=opener, sleep=lambda _s: None),
        opener,
    )


@pytest.fixture
def table():
    with mock_aws():
        dynamodb = boto3.resource("dynamodb", region_name="us-east-1")
        dynamodb.create_table(
            TableName=TABLE_NAME,
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        yield dynamodb.Table(TABLE_NAME)


@pytest.fixture
def store(table) -> CatalogStore:
    return CatalogStore(table_name=TABLE_NAME, region_name="us-east-1")


# ---------------------------------------------------------------------------
# Enumeration: all pages, new repositories, the real response shape
# ---------------------------------------------------------------------------


def test_enumeration_walks_every_page_and_asks_the_organization_repos_path(config):
    """ALL PAGES. Two pages linked by a real ``Link`` header, and the second
    page's repository must appear -- a walk that stopped at page 1 would
    publish a catalog missing every repository after the first hundred."""
    page1 = json_response(
        200,
        [repo_payload(1, "alpha")],
        {"Link": '<https://api.github.com/orgs/acme-test/repos?page=2>; rel="next"'},
    )
    page2 = json_response(200, [repo_payload(2, "beta")])
    client, opener = client_for(config, page1, page2)

    result = enumerate_repositories(
        token_can_administer=True, client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID
    )

    assert result.complete is True
    assert [record.repository_id for record in result.repositories] == ["1", "2"]
    # Asked for the ORGANIZATION's repositories, on the array-shaped path.
    assert len(opener.requests) == 2
    assert opener.requests[0].get_method() == "GET"
    assert "/orgs/acme-test/repos" in opener.requests[0].full_url


def test_enumeration_never_uses_the_object_shaped_installation_repositories_path(config):
    """``GET /installation/repositories`` returns an OBJECT, which Task 12's
    ``list_paginated`` classifies ``malformed_response``. Using it would fail
    in production while a bare-list fixture passed here. Pinned so a later
    "optimisation" to that path fails in this suite instead."""
    client, opener = client_for(config, json_response(200, [repo_payload(1, "alpha")]))

    enumerate_repositories(
        token_can_administer=True, client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID
    )

    for request in opener.requests:
        assert "/installation/repositories" not in request.full_url


def test_a_five_minute_refresh_includes_a_brand_new_repository(config, store):
    """A repository created between runs must appear in the next snapshot --
    generation 2 contains it and the pointer moves to it."""
    client, _ = client_for(config, json_response(200, [repo_payload(1, "alpha")]))
    first = sync_catalog(
        token_can_administer=True,
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )
    assert first.outcome is CatalogSyncOutcome.PUBLISHED

    later = NOW + timedelta(seconds=config.catalog_sync_interval_seconds)
    client2, _ = client_for(config, json_response(200, [repo_payload(1, "alpha"), repo_payload(9, "brand-new")]))
    second = sync_catalog(
        token_can_administer=True,
        client=client2,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=later,
        layouts=LAYOUTS,
    )

    assert second.outcome is CatalogSyncOutcome.PUBLISHED
    assert second.generation > first.generation
    snapshot = read_catalog_snapshot(store, organization_id=ORG_ID)
    assert {record.repository_id for record in snapshot.repositories} == {"1", "9"}


def test_archived_and_unwritable_repositories_are_marked_explicitly(config, store):
    """Marked, not silently dropped and not silently requestable.

    MODIFIED for Task 1: the old repo 3 ("readonly", a collaborator
    ``permissions`` block with no ``admin``/``maintain``) pinned the
    collaborator-block predicate this task deletes -- with capability now
    coming from the installation rather than the payload, a single sync's
    rows can only diverge on ``archived``/``disabled``, so that row is
    removed rather than converted.
    """
    client, _ = client_for(
        config,
        json_response(
            200,
            [
                repo_payload(1, "alpha"),
                repo_payload(2, "frozen", archived=True),
                repo_payload(4, "off", disabled=True),
            ],
        ),
    )
    sync_catalog(
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        token_can_administer=True,
        layouts=LAYOUTS,
    )

    by_id = {
        record.repository_id: record for record in read_catalog_snapshot(store, organization_id=ORG_ID).repositories
    }
    assert by_id["1"].archived is False
    assert by_id["1"].writable is True
    assert by_id["2"].archived is True
    assert by_id["2"].writable is False, "an archived repository cannot receive a collaborator permission"
    assert by_id["4"].writable is False


def test_names_are_stored_alongside_ids_and_a_rename_keeps_the_same_id(config, store):
    """Task 9's rule: a rename must not create a new catalog identity, because
    every authorization decision keys on the immutable ID and a name-based
    rule would let repo-admin rename its way past a DENY."""
    client, _ = client_for(config, json_response(200, [repo_payload(1, "alpha")]))
    sync_catalog(
        token_can_administer=True,
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )
    client2, _ = client_for(config, json_response(200, [repo_payload(1, "alpha-renamed")]))
    sync_catalog(
        token_can_administer=True,
        client=client2,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW + timedelta(seconds=300),
        layouts=LAYOUTS,
    )

    records = read_catalog_snapshot(store, organization_id=ORG_ID).repositories
    assert [record.repository_id for record in records] == ["1"], "the rename must not fork into a second identity"
    assert records[0].name == "alpha-renamed"


def test_a_repository_owned_by_another_organization_is_refused(config):
    """No caller-supplied organization hopping, and no provider-supplied one
    either: a row whose owner is not the CONFIGURED organization is dropped."""
    foreign = repo_payload(7, "not-ours")
    foreign["owner"] = {"id": 999, "login": "someone-else", "type": "Organization"}
    client, _ = client_for(config, json_response(200, [repo_payload(1, "alpha"), foreign]))

    result = enumerate_repositories(
        token_can_administer=True, client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID
    )

    assert [record.repository_id for record in result.repositories] == ["1"]


# ---------------------------------------------------------------------------
# Incomplete enumeration: the defect this task most plausibly ships
# ---------------------------------------------------------------------------


def test_an_interrupted_walk_publishes_nothing_and_keeps_the_last_good_snapshot(config, store):
    """THE central requirement, twice-stated in the brief: "publish only
    complete paginated snapshots" and "failed sync alerts without deleting the
    last good snapshot"."""
    good, _ = client_for(config, json_response(200, [repo_payload(1, "alpha"), repo_payload(2, "beta")]))
    first = sync_catalog(
        token_can_administer=True,
        client=good,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )
    assert first.outcome is CatalogSyncOutcome.PUBLISHED

    # Page 1 succeeds and advertises a page 2 that then fails: a TRUNCATED
    # walk holding real items, which is exactly what must not be published.
    interrupted, _ = client_for(
        config,
        json_response(
            200,
            [repo_payload(1, "alpha")],
            {"Link": '<https://api.github.com/orgs/acme-test/repos?page=2>; rel="next"'},
        ),
        http_error(500),
    )
    second = sync_catalog(
        token_can_administer=True,
        client=interrupted,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW + timedelta(seconds=300),
        layouts=LAYOUTS,
    )

    assert second.outcome is CatalogSyncOutcome.FAILED_INCOMPLETE
    assert second.generation is None
    snapshot = read_catalog_snapshot(store, organization_id=ORG_ID)
    assert snapshot.generation == first.generation, "the pointer must still name the last GOOD generation"
    assert {record.repository_id for record in snapshot.repositories} == {"1", "2"}, (
        "the last good snapshot must be intact, not replaced by the truncated one"
    )


def test_a_rate_limited_walk_is_incomplete_not_an_empty_catalog(config, store):
    client, _ = client_for(config, http_error(403, {"message": "rate limit"}, {"Retry-After": "60"}))

    result = sync_catalog(
        token_can_administer=True,
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )

    assert result.outcome is CatalogSyncOutcome.FAILED_INCOMPLETE
    with pytest.raises(LookupError):
        read_catalog_snapshot(store, organization_id=ORG_ID)


def test_the_first_ever_sync_failing_publishes_no_pointer_at_all(config, store):
    """An unavailable catalog must never become an empty successful sync."""
    client, _ = client_for(config, http_error(500))

    result = sync_catalog(
        token_can_administer=True,
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )

    assert result.outcome is CatalogSyncOutcome.FAILED_INCOMPLETE
    assert store.table.get_item(Key={"pk": CATALOG_POINTER_PK, "sk": CATALOG_POINTER_SK}).get("Item") is None


def test_a_failed_sync_records_an_alertable_status_without_touching_the_pointer(config, store):
    good, _ = client_for(config, json_response(200, [repo_payload(1, "alpha")]))
    sync_catalog(
        token_can_administer=True,
        client=good,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )
    bad, _ = client_for(config, http_error(500))
    sync_catalog(
        token_can_administer=True,
        client=bad,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW + timedelta(seconds=300),
        layouts=LAYOUTS,
    )

    status = store.read_status("CATALOG", layout=PER_ORG)
    assert status is not None
    assert status["last_failure_reason"]
    assert status["last_success_generation"] == read_catalog_snapshot(store, organization_id=ORG_ID).generation


# ---------------------------------------------------------------------------
# Generation-based publication
# ---------------------------------------------------------------------------


def test_the_pointer_never_moves_backwards(config, store):
    """A slow predecessor must not overwrite a successor's snapshot. The
    conditional write is rejected by DYNAMODB, not by a local comparison."""
    client, _ = client_for(config, json_response(200, [repo_payload(1, "alpha")]))
    newer = sync_catalog(
        token_can_administer=True,
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW + timedelta(seconds=600),
        layouts=LAYOUTS,
    )
    assert newer.outcome is CatalogSyncOutcome.PUBLISHED

    published = store.publish_pointer(
        layout=PER_ORG,
        kind="CATALOG",
        generation=newer.generation - 1,
        item_count=1,
        published_at=NOW,
    )

    assert published is False
    assert read_catalog_snapshot(store, organization_id=ORG_ID).generation == newer.generation


def test_a_reader_can_prove_completeness_from_the_pointers_item_count(config, store):
    """The pointer carries ``item_count`` so a reader verifies the row count it
    actually queried, rather than trusting that the write finished."""
    client, _ = client_for(config, json_response(200, [repo_payload(1, "a"), repo_payload(2, "b")]))
    sync_catalog(
        token_can_administer=True,
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )

    snapshot = read_catalog_snapshot(store, organization_id=ORG_ID)
    assert snapshot.item_count == 2
    assert len(snapshot.repositories) == snapshot.item_count
    assert snapshot.organization_id == ORG_ID


def test_a_pointer_whose_rows_are_short_is_refused_not_returned_truncated(config, store):
    """If the staged rows do not match ``item_count``, the reader must refuse.
    A short snapshot is an incomplete catalog, not a small one."""
    generation = store.next_generation(now=NOW)
    store.stage_repositories(
        layout=PER_ORG,
        generation=generation,
        records=[
            RepositoryRecord(
                repository_id="1",
                node_id="R_node1",
                name="alpha",
                organization_id=ORG_ID,
                organization_login=ORG_LOGIN,
                private=True,
                archived=False,
                writable=True,
            )
        ],
    )
    store.publish_pointer(layout=PER_ORG, kind="CATALOG", generation=generation, item_count=5, published_at=NOW)

    with pytest.raises(LookupError):
        read_catalog_snapshot(store, organization_id=ORG_ID)


# ---------------------------------------------------------------------------
# Stale picker data vs fresh authorization evidence
# ---------------------------------------------------------------------------


def test_a_snapshot_older_than_the_picker_max_age_reads_as_stale(config, store):
    client, _ = client_for(config, json_response(200, [repo_payload(1, "alpha")]))
    sync_catalog(
        token_can_administer=True,
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )
    snapshot = read_catalog_snapshot(store, organization_id=ORG_ID)

    fresh_enough = NOW + timedelta(seconds=config.picker_cache_max_age_seconds - 1)
    too_old = NOW + timedelta(seconds=config.picker_cache_max_age_seconds + 1)
    assert snapshot.is_stale(now=fresh_enough, config=config) is False
    assert snapshot.is_stale(now=too_old, config=config) is True


def test_the_fresh_repository_check_is_a_different_type_from_a_snapshot_row(config, store):
    """Create-time evidence cannot be a picker row, structurally: the fresh
    check returns its own class carrying no ``published_at``, so a snapshot
    row cannot be passed where fresh evidence is required."""
    client, _ = client_for(config, json_response(200, repo_payload(1, "alpha")))
    fresh = check_repository_fresh(
        token_can_administer=True, client=client, organization_id=ORG_ID, owner=ORG_LOGIN, repo="alpha"
    )

    assert fresh.blocked_reason is None
    assert fresh.repository_id == "1"
    assert not hasattr(fresh, "published_at")
    assert not isinstance(fresh, RepositoryRecord)


# ---------------------------------------------------------------------------
# The 301 trap: renamed / transferred repositories
# ---------------------------------------------------------------------------


def test_a_moved_repository_blocks_with_repository_moved_never_removed(config):
    """A renamed or transferred repository yields GitHub 301 -> Task 12's
    ``UNKNOWN``/``unexpected_redirect`` on every per-repository call, because
    redirects are never followed. That is STUCK, not REMOVED -- reading it as
    a removal is how a permanent role gets deleted."""
    client, _ = client_for(config, http_error(301, {"message": "moved"}))

    fresh = check_repository_fresh(
        token_can_administer=True, client=client, organization_id=ORG_ID, owner=ORG_LOGIN, repo="alpha"
    )

    assert fresh.blocked_reason == "repository_moved"
    assert fresh.exists is None, "existence is UNKNOWN, not False"


def test_a_404_on_the_fresh_check_is_unverifiable_never_absent(config):
    client, _ = client_for(config, http_error(404))

    fresh = check_repository_fresh(
        token_can_administer=True, client=client, organization_id=ORG_ID, owner=ORG_LOGIN, repo="alpha"
    )

    assert fresh.blocked_reason == "repository_unverifiable"
    assert fresh.exists is None


def test_the_fresh_check_refuses_a_repository_outside_the_configured_organization(config):
    """Ownership is verified against the CONFIGURED organization id, not the
    owner login in the response, and not anything a caller supplied."""
    payload = repo_payload(1, "alpha")
    payload["owner"] = {"id": 999, "login": "someone-else", "type": "Organization"}
    client, _ = client_for(config, json_response(200, payload))

    fresh = check_repository_fresh(
        token_can_administer=True, client=client, organization_id=ORG_ID, owner="someone-else", repo="alpha"
    )

    assert fresh.blocked_reason == "repository_organization_mismatch"


def test_the_fresh_check_blocks_an_archived_repository(config):
    client, _ = client_for(config, json_response(200, repo_payload(1, "frozen", archived=True)))

    fresh = check_repository_fresh(
        token_can_administer=True, client=client, organization_id=ORG_ID, owner=ORG_LOGIN, repo="frozen"
    )

    assert fresh.blocked_reason == "repository_not_writable"


def test_enumeration_issues_no_per_repository_get(config):
    """The rename/transfer 301 must not be able to stick the whole catalog. It
    cannot, because enumeration never issues a per-repository GET."""
    client, opener = client_for(config, json_response(200, [repo_payload(1, "alpha"), repo_payload(2, "beta")]))

    enumerate_repositories(
        token_can_administer=True, client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID
    )

    for request in opener.requests:
        assert "/repos/acme-test/alpha" not in request.full_url
        assert "/repos/acme-test/beta" not in request.full_url


def test_a_malformed_repository_row_makes_the_walk_incomplete(config, store):
    """A row with no numeric id cannot be keyed on an immutable ID, so the
    enumeration is not a complete catalog -- it must not publish."""
    client, _ = client_for(config, json_response(200, [repo_payload(1, "alpha"), {"name": "no-id"}]))

    result = sync_catalog(
        token_can_administer=True,
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )

    assert result.outcome is CatalogSyncOutcome.FAILED_INCOMPLETE


# ---------------------------------------------------------------------------
# Audit D2: EVERY unparseable row makes the walk incomplete, not just a
# missing id
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mutate", "label"),
    [
        (lambda row: row.pop("owner"), "owner key absent"),
        (lambda row: row.__setitem__("owner", {"login": "acme-test"}), "owner carries no id"),
        (lambda row: row.__setitem__("owner", "acme-test"), "owner is not a dict"),
        (lambda row: row.pop("name"), "name key absent"),
        (lambda row: row.__setitem__("name", ""), "name is empty"),
    ],
)
def test_any_unparseable_row_makes_the_walk_incomplete_not_quietly_short(config, mutate, label):
    """The module's central invariant, stated in its own header: a row that
    cannot be interpreted "makes the whole enumeration incomplete rather than
    being dropped quietly".

    Before the fix only ``id is None`` did that. A row with a present ``id``
    but a missing/malformed ``owner`` or ``name`` hit a bare ``continue``: it
    vanished with no log line and no effect on completeness, so a short
    catalog published as COMPLETE -- exactly the failure this module exists to
    prevent. Empirically reproduced by the audit as ``(complete=True,
    1 record)`` with a row gone.
    """
    broken = repo_payload(7, "broken")
    mutate(broken)
    client, _ = client_for(config, json_response(200, [repo_payload(1, "alpha"), broken]))

    result = enumerate_repositories(
        token_can_administer=True, client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID
    )

    assert result.complete is False, f"{label}: the row vanished and the walk still reported complete"
    assert result.reason == "unkeyable_repository_row"
    assert result.repositories == ()


def test_a_non_dict_array_element_makes_the_walk_incomplete(config):
    """Audit D3/§5.3. A bare string where an object belongs is a response shape
    we cannot interpret; it took the same silent ``continue``."""
    client, _ = client_for(config, json_response(200, [repo_payload(1, "alpha"), "not-an-object"]))

    result = enumerate_repositories(
        token_can_administer=True, client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID
    )

    assert result.complete is False
    assert result.reason == "unkeyable_repository_row"


def test_a_foreign_owner_row_is_still_a_DROP_and_not_an_incompleteness(config):
    """The other direction, so the D2 fix cannot over-correct.

    A row owned by another organization is a row we deliberately refuse, not a
    row we failed to parse. It must stay a filtered drop on a COMPLETE walk --
    otherwise one foreign repository appearing in the response would stop the
    catalog publishing at all, which is a self-inflicted outage.
    """
    foreign = repo_payload(7, "not-ours")
    foreign["owner"] = {"id": 999, "login": "someone-else", "type": "Organization"}
    client, _ = client_for(config, json_response(200, [repo_payload(1, "alpha"), foreign]))

    result = enumerate_repositories(
        token_can_administer=True, client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID
    )

    assert result.complete is True, "a foreign row must not make the walk incomplete"
    assert result.reason is None
    # Asserted as a COUNT and on the sentinels' absence before touching any
    # attribute: a leaked sentinel must fail on an assertion about the
    # retained set, not on an AttributeError raised while formatting it.
    assert len(result.repositories) == 1
    assert all(isinstance(record, RepositoryRecord) for record in result.repositories), (
        f"a non-record leaked into the retained set: {result.repositories}"
    )
    assert [record.repository_id for record in result.repositories] == ["1"]


# ---------------------------------------------------------------------------
# Audit 20: a staging failure must never reach a pointer flip
# ---------------------------------------------------------------------------


def _always_unprocessed(store, table_name):
    """A ``batch_write_item`` that always reports every item unprocessed.

    This is the shape DynamoDB uses to signal partial acceptance under
    throttling -- the real mechanism by which a generation ends up short.
    Returns the call counter so the retry budget can be asserted.
    """
    calls = []

    def fake_batch_write_item(*, RequestItems):
        calls.append(RequestItems)
        return {"UnprocessedItems": dict(RequestItems)}

    store._dynamodb.meta.client.batch_write_item = fake_batch_write_item
    return calls


def test_a_staging_failure_does_not_flip_the_pointer_or_disturb_the_last_snapshot(config, store):
    """One of the three independent completeness proofs the module docstring
    claims: "a partially staged generation is simply never named".

    The audit found this gate had NO test at all -- removing the
    ``if requests: return False`` guard, so an unfinished BatchWriteItem
    reports success and the pointer flips over a short generation, passed all
    42 tests. That is the live path to publishing a short catalog.

    A good snapshot is published FIRST so the assertion is about RETENTION of
    real rows, not about a ``LookupError`` from an absent pointer -- the
    weaker, mode-B shape the audit called out elsewhere in this suite.
    """
    good_client, _ = client_for(config, json_response(200, [repo_payload(1, "alpha"), repo_payload(2, "beta")]))
    first = sync_catalog(
        token_can_administer=True,
        client=good_client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )
    assert first.outcome is CatalogSyncOutcome.PUBLISHED
    good_generation = store.read_pointer(CATALOG_POINTER_SK, layout=PER_ORG)["generation"]

    calls = _always_unprocessed(store, TABLE_NAME)
    later = NOW + timedelta(minutes=5)
    client, _ = client_for(config, json_response(200, [repo_payload(1, "alpha"), repo_payload(3, "gamma")]))

    result = sync_catalog(
        token_can_administer=True,
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=later,
        layouts=LAYOUTS,
    )

    assert result.outcome is CatalogSyncOutcome.FAILED_PUBLICATION
    assert result.reason == "staging_incomplete"
    # Each layout (per-org, then legacy) spends its own retry budget.
    assert len(calls) == 5 * len(LAYOUTS), "the retry budget (_MAX_BATCH_RETRIES) was not spent before abandoning"
    # The pointer -- and therefore what every reader serves -- is untouched.
    assert store.read_pointer(CATALOG_POINTER_SK, layout=PER_ORG)["generation"] == good_generation
    snapshot = read_catalog_snapshot(store, organization_id=ORG_ID)
    assert sorted(record.repository_id for record in snapshot.repositories) == ["1", "2"]


# ---------------------------------------------------------------------------
# Audit 4.3: the staged-rows test, rewritten to test its own claim
# ---------------------------------------------------------------------------


def test_staged_rows_are_invisible_until_the_pointer_flips(config, store):
    """Phase 1 stages under ``SNAPSHOT#<gen>``; nothing reads that generation
    until phase 2. A crash between the two leaves the previous snapshot
    serving.

    REWRITTEN. The previous version staged one generation with no pointer at
    all and asserted ``pytest.raises(LookupError)`` -- which fired because no
    pointer existed, not because staged rows were invisible. The audit proved
    it vacuous: making ``stage_repositories`` a complete no-op failed 7 tests
    but not that one. It would have passed identically if staging wrote
    nothing, wrote to the wrong generation, or if the reader ignored
    generations entirely. (It also carried a dead ``client`` fixture,
    constructed and ``del``-ed unused -- the tell that it had been reshaped
    away from its subject.)

    Now: publish generation A, stage generation B WITHOUT flipping, and assert
    the reader still serves A and none of B. That is the two-phase invariant
    the docstring actually claims.
    """
    client, _ = client_for(config, json_response(200, [repo_payload(1, "alpha")]))
    published = sync_catalog(
        token_can_administer=True,
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )
    assert published.outcome is CatalogSyncOutcome.PUBLISHED

    later = NOW + timedelta(minutes=5)
    staged_generation = store.next_generation(now=later)
    store.stage_repositories(
        layout=PER_ORG,
        generation=staged_generation,
        records=[
            RepositoryRecord(
                repository_id="99",
                node_id="R_node99",
                name="staged-but-unpublished",
                organization_id=ORG_ID,
                organization_login=ORG_LOGIN,
                private=True,
                archived=False,
                writable=True,
            )
        ],
    )

    snapshot = read_catalog_snapshot(store, organization_id=ORG_ID)

    served = {record.repository_id for record in snapshot.repositories}
    assert served == {"1"}, "the reader served rows from a generation the pointer never named"
    assert "99" not in served
    assert snapshot.generation == published.generation
    assert staged_generation > published.generation, "the staged generation was not actually newer"


# ---------------------------------------------------------------------------
# Audit D3: a complete-but-EMPTY enumeration must not overwrite a good
# snapshot
# ---------------------------------------------------------------------------


def test_an_empty_enumeration_does_not_overwrite_a_good_snapshot(config, store):
    """Spec section 5: "failed sync alerts without deleting the last good
    snapshot" -- and an empty publication deletes it in effect.

    The audit's §5.6 is the sharp edge: if the handler is ever given a login
    and an organization_id that do not refer to the same organization, every
    row is dropped as a foreign owner and the walk returns
    ``complete=True, repositories=()``. Publishing that records SUCCESS while
    wiping the requestable set, and is indistinguishable from an organization
    that genuinely has no repositories.

    So an empty enumeration is refused only when there is something to
    protect: a pointer already exists. The first-ever sync of a genuinely
    empty organization may still publish (see the companion test).
    """
    good_client, _ = client_for(config, json_response(200, [repo_payload(1, "alpha"), repo_payload(2, "beta")]))
    first = sync_catalog(
        token_can_administer=True,
        client=good_client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )
    assert first.outcome is CatalogSyncOutcome.PUBLISHED
    good_generation = store.read_pointer(CATALOG_POINTER_SK, layout=PER_ORG)["generation"]

    empty_client, _ = client_for(config, json_response(200, []))
    result = sync_catalog(
        token_can_administer=True,
        client=empty_client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW + timedelta(minutes=5),
        layouts=LAYOUTS,
    )

    assert result.outcome is CatalogSyncOutcome.FAILED_PUBLICATION
    assert result.reason == "empty_enumeration_would_overwrite"
    assert store.read_pointer(CATALOG_POINTER_SK, layout=PER_ORG)["generation"] == good_generation
    snapshot = read_catalog_snapshot(store, organization_id=ORG_ID)
    assert sorted(record.repository_id for record in snapshot.repositories) == ["1", "2"], (
        "the last good snapshot was overwritten by an empty enumeration"
    )
    status = store.read_status("CATALOG", layout=PER_ORG)
    assert status["last_failure_reason"] == "empty_enumeration_would_overwrite"


def test_the_first_ever_sync_of_an_empty_organization_may_publish(config, store):
    """The other direction, so the guard cannot become "an empty catalog is
    always an error".

    With no pointer there is no last-good snapshot to protect, and an
    organization with no repositories is a legitimate state the picker has to
    be able to represent. Refusing here would make a genuinely empty
    organization look like a permanently broken sync.
    """
    client, _ = client_for(config, json_response(200, []))

    result = sync_catalog(
        token_can_administer=True,
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )

    assert result.outcome is CatalogSyncOutcome.PUBLISHED
    assert result.item_count == 0
    assert read_catalog_snapshot(store, organization_id=ORG_ID).repositories == ()


# ---------------------------------------------------------------------------
# Gate (c): zero writable rows must be OBSERVABLE
#
# The two tests formerly here (`test_a_row_with_no_permissions_object_is_
# logged_as_a_warning`, `test_a_row_that_HAS_permissions_produces_no_
# absence_warning`) pinned the `github_jit.catalog.permissions_absent`
# warning. Task 1 deletes that warning along with the collaborator-block
# read it was observing: the payload's `permissions` block is no longer read
# at all, so its absence is no longer a distinguishable, warnable case. The
# `no_writable_rows` warning below remains and is NOT affected.
# ---------------------------------------------------------------------------


def test_the_status_row_carries_how_many_rows_were_writable(config, store):
    """ "Complete catalog, zero writable rows" must be observable.

    A complete enumeration that yields nothing requestable is a real outage
    -- the picker is empty -- but it publishes and records SUCCESS, because
    the catalog genuinely is complete. Carrying the count in the STATUS row is
    what lets an operator (or an alarm) see ``item_count=3, writable_count=0``
    instead of inferring an empty picker from user reports.

    MODIFIED for Task 1: zero writable rows is now driven by
    ``token_can_administer=False`` (this is exactly the sync lane's
    real, expected state -- its token is ``administration: read`` -- not by a
    missing ``permissions`` block, which no longer decides anything.
    """
    repos = [repo_payload(index, f"repo{index}") for index in (1, 2, 3)]

    client, _ = client_for(config, json_response(200, repos))
    result = sync_catalog(
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        token_can_administer=False,
        layouts=LAYOUTS,
    )

    assert result.outcome is CatalogSyncOutcome.PUBLISHED
    status = store.read_status("CATALOG", layout=PER_ORG)
    # ``.get()``, not a subscript: an absent key must fail this test on the
    # VALUE ("None != 0") rather than on a KeyError, so a mutation that drops
    # the write is caught by a real assertion about the observable rather than
    # by an incidental crash.
    assert status.get("item_count") is not None and int(status["item_count"]) == 3
    writable = status.get("writable_count")
    assert writable is not None and int(writable) == 0, (
        f"a complete catalog with nothing requestable is indistinguishable from a healthy one: {writable!r}"
    )


def test_the_writable_count_reflects_the_rows_that_actually_are_writable(config, store):
    """A count that were always zero, or always item_count, would be a
    constant rather than a measurement.

    MODIFIED for Task 1: with ``token_can_administer=True``, only
    ``archived``/``disabled`` still differentiate a row's writability within
    one sync -- the old per-row ``permissions`` distinction (readonly vs.
    admin) no longer exists.
    """
    client, _ = client_for(
        config,
        json_response(
            200,
            [
                repo_payload(1, "writable"),
                repo_payload(2, "frozen", archived=True),
                repo_payload(3, "alsowritable"),
            ],
        ),
    )
    sync_catalog(
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        token_can_administer=True,
        layouts=LAYOUTS,
    )

    status = store.read_status("CATALOG", layout=PER_ORG)
    items, writable = status.get("item_count"), status.get("writable_count")
    assert items is not None and int(items) == 3, f"item_count is {items!r}"
    assert writable is not None and int(writable) == 2, f"writable_count is {writable!r}"


def test_a_FAILED_catalog_sync_records_no_writable_count(config, store):
    """The count describes a published catalog. Writing one on a failure path
    would attach a number to rows that were never published, and stale numbers
    are worse than absent ones."""
    client, _ = client_for(config, http_error(500))
    result = sync_catalog(
        token_can_administer=True,
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )

    assert result.outcome is CatalogSyncOutcome.FAILED_INCOMPLETE
    status = store.read_status("CATALOG", layout=PER_ORG)
    assert status.get("writable_count") is None, "a failed sync attached a writable count"


# ---------------------------------------------------------------------------
# A WHOLLY-FOREIGN WALK IS A MISCONFIGURATION, NOT AN EMPTY ORGANIZATION
# ---------------------------------------------------------------------------


def _foreign(number: int, name: str, owner_id: int = 999):
    payload = repo_payload(number, name)
    payload["owner"] = {"id": owner_id, "login": "someone-else", "type": "Organization"}
    return payload


def test_a_walk_whose_EVERY_row_is_foreign_is_INCOMPLETE(config, caplog):
    """THE SILENT-EMPTY DEFECT. ``_record_from_payload`` compares
    ``str(owner_id) != str(organization_id)`` and drops non-matching rows with
    a per-row ``logger.warning`` -- with no aggregate check anywhere.

    So a misconfigured ``organization_id`` in ``github_organizations`` drops EVERY repository and
    the sync returns complete-and-empty: a green deploy with an empty picker.
    And the wrong FORMAT is easy to supply -- GitHub publishes a NUMERIC owner
    id and an ``O_``-prefixed GraphQL node id for the same organization, and
    only the numeric one matches here.

    NOT ALREADY COVERED by ``sync_catalog``'s ``empty_enumeration_would_overwrite``
    guard: that one is conditioned on an existing pointer, so on the FIRST sync
    -- precisely when a wrong id would be supplied -- it does not fire.
    """
    client, _ = client_for(config, json_response(200, [_foreign(7, "theirs"), _foreign(8, "also-theirs")]))

    with caplog.at_level("ERROR"):
        result = enumerate_repositories(
            token_can_administer=True, client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID
        )

    assert result.complete is False, "every row was dropped as foreign and the walk still reported success"
    assert result.reason == "every_row_foreign"
    assert result.repositories == ()
    # THE ALERT, not merely the refusal. Silent-empty is the shape that hides
    # in a green deploy, so the aggregate must be visible at ERROR and must
    # name the suspicion an operator can act on.
    assert any("every_row_foreign" in record.getMessage() for record in caplog.records)
    assert any("node id" in record.getMessage() for record in caplog.records), (
        "the alert does not name the id-format cause, which is the whole point of aggregating"
    )


def test_a_GENUINELY_empty_organization_is_still_COMPLETE(config):
    """THE CONTROL, and it is load-bearing in two directions.

    An organization with no repositories at all is a legitimate state and must
    stay representable -- a guard keyed on emptiness ALONE would turn it into
    a permanent sync failure. The guard is keyed on ``foreign and not records``
    for exactly this reason, and without this test that conjunct could be
    dropped with no test going red.
    """
    client, _ = client_for(config, json_response(200, []))

    result = enumerate_repositories(
        token_can_administer=True, client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID
    )

    assert result.complete is True
    assert result.reason is None
    assert result.repositories == ()


def test_ONE_foreign_row_among_ours_is_still_a_complete_walk(config):
    """The over-correction control. The pre-existing drop behaviour must
    survive: a single foreign repository in the response must not stop the
    catalog publishing. Only a walk that kept NOTHING is a misconfiguration.
    """
    client, _ = client_for(config, json_response(200, [repo_payload(1, "alpha"), _foreign(7, "theirs")]))

    result = enumerate_repositories(
        token_can_administer=True, client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID
    )

    assert result.complete is True
    assert len(result.repositories) == 1




def _all_snapshot_partitions(table) -> set[str]:
    """Every distinct SNAPSHOT# partition key still present, via a table
    Scan -- fine in a test (moto, small fixture), NOT how production code may
    ever discover generations (the sync role holds no dynamodb:Scan on this
    table; see the terraform test asserting exactly that write/read set)."""
    items = table.scan()["Items"]
    return {item["pk"] for item in items if str(item["pk"]).startswith("SNAPSHOT#")}


def _sync_n_times(config, store, n: int, *, start=NOW):
    """``n`` successive successful syncs, five minutes apart, each with a
    distinct single repository so every generation is individually
    identifiable and non-empty (an empty enumeration on generation 2+ would
    hit the empty_enumeration_would_overwrite guard, not the path under
    test)."""
    results = []
    for i in range(n):
        client, _ = client_for(config, json_response(200, [repo_payload(i + 1, f"repo{i + 1}")]))
        result = sync_catalog(
            token_can_administer=True,
            client=client,
            store=store,
            organization_id=ORG_ID,
            organization_login=ORG_LOGIN,
            config=config,
            now=start + timedelta(minutes=5 * i),
            layouts=LAYOUTS,
        )
        assert result.outcome is CatalogSyncOutcome.PUBLISHED, result
        results.append(result)
    return results


def test_old_generations_are_pruned_after_a_new_snapshot_publishes(config, store, table):
    """The core retention claim: with the default retained_generations=3
    (CURRENT + 2 superseded), a 4th publish must prune generation 1's rows
    entirely. Asserted directly on the moto table -- not through the reader
    -- because the reader is only required to see the CURRENT generation;
    this proves the OLD one is actually gone, which is the growth-bounding
    claim itself."""
    results = _sync_n_times(config, store, 4)

    partitions = _all_snapshot_partitions(table)
    oldest_partition = f"SNAPSHOT#{ORG_ID}#{results[0].generation}"
    assert oldest_partition not in partitions, (
        f"generation 1 ({results[0].generation}) was not pruned after 3 later publishes: {partitions}"
    )
    # The two generations immediately prior to CURRENT must still be there --
    # retained_generations=3 means CURRENT plus TWO superseded survive.
    for kept in results[1:]:
        assert f"SNAPSHOT#{ORG_ID}#{kept.generation}" in partitions, (
            f"generation {kept.generation} was pruned too early: {partitions}"
        )


def test_the_current_snapshot_and_its_pointer_are_never_pruned(config, store, table):
    """However many syncs run, the CURRENT generation's rows and the CURRENT
    pointer item itself must never be touched by pruning.

    Also asserts pruning ACTUALLY HAPPENED (generation 1 is gone): without
    that half, this test is a pure regression guard that passes identically
    on unmodified code with no prune path at all -- which is exactly the
    "green for the wrong reason" shape this repo has been burned by before.
    """
    results = _sync_n_times(config, store, 6)
    current_generation = results[-1].generation

    partitions = _all_snapshot_partitions(table)
    assert f"SNAPSHOT#{ORG_ID}#{current_generation}" in partitions
    assert f"SNAPSHOT#{ORG_ID}#{results[0].generation}" not in partitions, (
        "generation 1 was never pruned -- this test would pass identically with no prune path at all"
    )

    pointer = store.read_pointer(CATALOG_POINTER_SK, layout=PER_ORG)
    assert pointer is not None, "the CURRENT pointer itself was removed"
    assert int(pointer["generation"]) == current_generation

    snapshot = read_catalog_snapshot(store, organization_id=ORG_ID)
    assert snapshot.generation == current_generation
    assert [r.repository_id for r in snapshot.repositories] == ["6"]


def test_a_reader_sees_a_complete_catalog_immediately_after_publish_and_prune(config, store, table):
    """The failure mode this whole task exists to prevent: the reader must
    never observe a half-deleted or missing CURRENT snapshot. Read
    immediately after a publish that also pruned -- not after a delay -- so a
    prune that raced or clobbered the new generation's own rows would surface
    here as a short/absent snapshot.

    Also asserts the oldest generation was actually pruned by this point, so
    this test proves "prune happened AND current survives intact" rather than
    passing vacuously on code that never prunes anything.
    """
    results = _sync_n_times(config, store, 5)

    snapshot = read_catalog_snapshot(store, organization_id=ORG_ID)

    assert snapshot.generation == results[-1].generation
    assert snapshot.item_count == 1
    assert [r.repository_id for r in snapshot.repositories] == ["5"]
    assert f"SNAPSHOT#{ORG_ID}#{results[0].generation}" not in _all_snapshot_partitions(table), (
        "generation 1 was never pruned -- this test would pass identically with no prune path at all"
    )


def test_status_and_identity_rows_sharing_a_generation_number_survive_a_catalog_prune(config, store, table):
    """THE SHARED-PARTITION HAZARD. ``src/app_github_sync.py`` calls
    ``sync_catalog`` and ``sync_identities`` with the SAME ``now``, so
    ``store.next_generation(now=now)`` returns the identical microsecond
    generation for both -- meaning a catalog generation and an identity
    generation can be the exact same ``SNAPSHOT#<gen>`` partition, holding
    both ``REPO#`` and ``IDENTITY#`` sort keys side by side.

    Pruning must delete ONLY the ``REPO#`` keys of a superseded generation,
    never the partition wholesale -- or a catalog prune would silently
    destroy the identity sync's published rows too.
    """
    # Simulate the shared-partition scenario directly: stage an IDENTITY# row
    # into generation 1's own partition, exactly as sync_identities would if
    # invoked with the same `now` as this run's first sync.
    first_client, _ = client_for(config, json_response(200, [repo_payload(1, "repo1")]))
    first = sync_catalog(
        token_can_administer=True,
        client=first_client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )
    assert first.outcome is CatalogSyncOutcome.PUBLISHED
    shared_generation = first.generation
    table.put_item(
        Item={"pk": f"SNAPSHOT#{ORG_ID}#{shared_generation}", "sk": "IDENTITY#some-guid", "name_id": "someone"}
    )

    # Three more publishes push generation 1 out of the retention window.
    _sync_n_times(config, store, 3, start=NOW + timedelta(minutes=5))

    # The REPO# row is gone (pruned)...
    partitions_with_repo_rows = {
        item["pk"]
        for item in table.scan()["Items"]
        if str(item["sk"]).startswith("REPO#") and item["pk"] == f"SNAPSHOT#{ORG_ID}#{shared_generation}"
    }
    assert not partitions_with_repo_rows, "the superseded generation's REPO# rows were not pruned"
    # ...but the IDENTITY# row planted in the SAME partition must survive.
    surviving_identity_rows = [
        item
        for item in table.scan()["Items"]
        if item["pk"] == f"SNAPSHOT#{ORG_ID}#{shared_generation}" and str(item["sk"]).startswith("IDENTITY#")
    ]
    assert len(surviving_identity_rows) == 1, (
        "a catalog prune deleted a sibling IDENTITY# row sharing its generation's partition -- "
        "this must never happen: pruning must delete exact REPO# keys, never the partition"
    )


def test_a_prune_failure_does_not_fail_the_sync(config, store):
    """Constraint from the task: a prune failure must NOT fail the sync -- the
    catalog being current matters more than the catalog being small. Log and
    continue.

    The fake wraps the REAL batch_write_item (unlike ``_always_unprocessed``,
    which would also break staging) and fails ONLY requests that contain a
    DeleteRequest, recording that a delete was attempted. This is the seam
    that proves the assertion is real: on unmodified code (no prune path at
    all) no DeleteRequest is ever attempted, so a naive version of this test
    would stay green for the wrong reason.
    """
    delete_attempts = []
    real_batch_write_item = store._dynamodb.meta.client.batch_write_item

    def failing_on_delete(*, RequestItems):
        requests = RequestItems.get(TABLE_NAME, [])
        if any("DeleteRequest" in request for request in requests):
            delete_attempts.append(requests)
            return {"UnprocessedItems": {TABLE_NAME: requests}}
        return real_batch_write_item(RequestItems=RequestItems)

    store._dynamodb.meta.client.batch_write_item = failing_on_delete

    results = _sync_n_times(config, store, 4)

    assert delete_attempts, "no prune was ever attempted -- this test would pass on unmodified code with no prune path"
    assert results[-1].outcome is CatalogSyncOutcome.PUBLISHED, "a prune failure must not fail the sync"

    # The sync itself must still be fully healthy: current generation intact
    # and fully readable despite the prune failure.
    snapshot = read_catalog_snapshot(store, organization_id=ORG_ID)
    assert snapshot.generation == results[-1].generation
    assert [r.repository_id for r in snapshot.repositories] == ["4"]


def test_a_prune_client_error_does_not_fail_the_sync_either(config, store):
    """The OTHER prune-failure shape: ``UnprocessedItems`` (throttling) is
    covered above, but a delete can also raise a ``ClientError`` outright
    (e.g. ``AccessDeniedException``, ``InternalServerError``) rather than
    returning it as unprocessed. ``sync_catalog`` wraps the prune call in
    ``try/except Exception`` specifically for this shape -- a test that only
    ever exercises the ``UnprocessedItems`` return path would leave that
    ``except`` branch completely unverified.
    """
    from botocore.exceptions import ClientError

    delete_attempts = []
    real_batch_write_item = store._dynamodb.meta.client.batch_write_item

    def raising_on_delete(*, RequestItems):
        requests = RequestItems.get(TABLE_NAME, [])
        if any("DeleteRequest" in request for request in requests):
            delete_attempts.append(requests)
            raise ClientError({"Error": {"Code": "InternalServerError", "Message": "boom"}}, "BatchWriteItem")
        return real_batch_write_item(RequestItems=RequestItems)

    store._dynamodb.meta.client.batch_write_item = raising_on_delete

    results = _sync_n_times(config, store, 4)

    assert delete_attempts, "no prune was ever attempted -- this test would pass on unmodified code with no prune path"
    assert results[-1].outcome is CatalogSyncOutcome.PUBLISHED, "a prune ClientError must not fail the sync"

    snapshot = read_catalog_snapshot(store, organization_id=ORG_ID)
    assert snapshot.generation == results[-1].generation
    assert [r.repository_id for r in snapshot.repositories] == ["4"]


def test_retained_generations_is_configurable(config, store):
    """N is configurable, per the task: a smaller window prunes sooner."""
    tight_config = GitHubJitConfig(
        clock_allowance_seconds=config.clock_allowance_seconds,
        ambiguous_call_quarantine_seconds=config.ambiguous_call_quarantine_seconds,
        catalog_retained_generations=2,
    )
    results = _sync_n_times(tight_config, store, 3)

    dynamodb = boto3.resource("dynamodb", region_name="us-east-1")
    partitions = _all_snapshot_partitions(dynamodb.Table(TABLE_NAME))
    # retained_generations=2 means CURRENT + 1 superseded: generation 1 must
    # already be gone after the 3rd publish.
    assert f"SNAPSHOT#{ORG_ID}#{results[0].generation}" not in partitions
    assert f"SNAPSHOT#{ORG_ID}#{results[1].generation}" in partitions
    assert f"SNAPSHOT#{ORG_ID}#{results[2].generation}" in partitions


# ---------------------------------------------------------------------------
# Task 1: writability comes from the installation's capability, not the
# collaborator block a GitHub App installation token can never satisfy.
# ---------------------------------------------------------------------------


class TestWritabilityComesFromTheInstallationNotTheCollaboratorBlock:
    'Testwritabilitycomesfromtheinstallationnotthecollaboratorblock.'

    ALL_FALSE = {"admin": False, "maintain": False, "push": False, "triage": False, "pull": False}

    def test_an_active_repository_is_writable_when_the_token_can_administer(self):
        from src.github_jit.catalog import _is_writable

        payload = {"archived": False, "disabled": False, "permissions": self.ALL_FALSE}
        assert _is_writable(payload, token_can_administer=True) is True

    def test_the_collaborator_block_being_all_false_no_longer_blocks(self):
        """THE REGRESSION THIS FIXES. All 514 production repositories look
        exactly like this."""
        from src.github_jit.catalog import _is_writable

        payload = {"permissions": self.ALL_FALSE}
        assert _is_writable(payload, token_can_administer=True) is True

    def test_an_unknown_installation_capability_is_not_writable(self):
        """FAIL CLOSED. Offering an ungrantable repository produces a grant
        that dies at the provider -- the outcome this flag exists to prevent."""
        from src.github_jit.catalog import _is_writable

        payload = {"archived": False, "permissions": self.ALL_FALSE}
        assert _is_writable(payload, token_can_administer=False) is False

    def test_archived_is_still_not_writable_even_with_full_capability(self):
        from src.github_jit.catalog import _is_writable

        assert _is_writable({"archived": True}, token_can_administer=True) is False

    def test_disabled_is_still_not_writable_even_with_full_capability(self):
        from src.github_jit.catalog import _is_writable

        assert _is_writable({"disabled": True}, token_can_administer=True) is False

    def test_an_absent_permissions_block_no_longer_decides_writability(self):
        """Review Focus 1. The block is not read any more, so its absence is
        not a blocker -- but the repository must still be judged on the
        signals that DO decide: archived/disabled and capability."""
        from src.github_jit.catalog import _is_writable

        assert _is_writable({}, token_can_administer=True) is True
        assert _is_writable({}, token_can_administer=False) is False

    @pytest.mark.parametrize("token_can_administer", [True, False])
    @pytest.mark.parametrize("archived", [False, True])
    def test_both_call_sites_agree_for_the_same_payload(self, config, token_can_administer, archived):
        """The two REAL call sites -- the sync path's ``_record_from_payload``
        and the create-time path's ``check_repository_fresh`` -- must derive
        the SAME writability verdict from the same payload and capability.

        Calling ``_is_writable`` twice with identical arguments (the previous
        version of this test) cannot fail: it is not a comparison of the two
        call sites at all, just the predicate agreeing with itself. This
        drives the payload through both real entry points instead, so a
        divergence between them -- the picker offering what the create-time
        gate then refuses, or the reverse -- is what actually turns this red.
        """
        payload = repo_payload(1, "alpha", archived=archived, permissions=self.ALL_FALSE)

        record = _record_from_payload(payload, organization_id=ORG_ID, token_can_administer=token_can_administer)
        assert isinstance(record, RepositoryRecord), f"payload was not accepted as a record: {record!r}"

        client, _ = client_for(config, json_response(200, payload))
        fresh = check_repository_fresh(
            token_can_administer=token_can_administer,
            client=client,
            organization_id=ORG_ID,
            owner=ORG_LOGIN,
            repo="alpha",
        )

        assert record.writable == fresh.writable
        assert fresh.blocked_reason == (None if record.writable else "repository_not_writable")


@pytest.mark.parametrize(
    "qualified_name",
    [
        "src.github_jit.catalog._is_writable",
        "src.github_jit.catalog.sync_catalog",
        "src.github_jit.catalog.enumerate_repositories",
        "src.github_jit.catalog.check_repository_fresh",
    ],
)
def test_token_can_administer_is_required_keyword_only_on_every_writability_path(qualified_name):
    """Asserted at the SIGNATURE, so it cannot be dropped to a local default:
    ``token_can_administer`` is a REQUIRED keyword-only parameter on
    every function in the writability call chain, which is what stops a
    caller silently substituting ``True`` (or any other default) and fail-
    OPENING a security predicate that decides what the picker offers as
    requestable.

    An App installation token is not a collaborator, so this capability
    cannot be read off any repository payload -- it must be INJECTED by the
    caller from the relevant broker envelope. A default here would let a
    caller who forgets the keyword succeed anyway, silently advertising
    repositories whose grant then dies at the provider. Every test call site
    in this suite passes the keyword explicitly, so nothing else in this
    file would ever exercise a default that got added -- this pin is the only
    thing that would catch it.
    """
    import importlib
    import inspect

    module_path, _, function_name = qualified_name.rpartition(".")
    module = importlib.import_module(module_path)
    function = getattr(module, function_name)

    parameter = inspect.signature(function).parameters["token_can_administer"]
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is inspect.Parameter.empty, (
        f"{qualified_name}'s token_can_administer must have no default -- a defaulted capability "
        "is a guess about what the installation may do, and this is exactly the predicate that decides "
        "what the picker offers as requestable"
    )


# ---------------------------------------------------------------------------
# Task 4 fix round 1: the point-read seam for one repository's display name
# ---------------------------------------------------------------------------


def _published_snapshot_with(store, *records: RepositoryRecord, now=NOW) -> int:
    """Stage and publish one generation carrying exactly ``records``, through
    the real two-phase ``CatalogStore`` API (not a hand-built item) -- the
    same real DynamoDB semantics every other test in this file exercises,
    so a point-read test proves it reads what the write path actually wrote,
    not a fixture shaped to make the read pass."""
    generation = store.next_generation(now=now)
    assert store.stage_repositories(layout=PER_ORG, generation=generation, records=list(records))
    assert store.publish_pointer(
        layout=PER_ORG,
        kind=CATALOG_POINTER_SK,
        generation=generation,
        item_count=len(records),
        published_at=now,
    )
    return generation


def _repo(repository_id: str, name: str) -> RepositoryRecord:
    return RepositoryRecord(
        repository_id=repository_id,
        node_id=f"R_node{repository_id}",
        name=name,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        private=True,
        archived=False,
        writable=True,
    )


class TestReadRepositoryNamePointRead:
    """``read_repository_name`` (and the ``CatalogStore.read_repository_item``
    point ``GetItem`` underneath it) exists so a single confirm DM's display
    name does not cost a whole-generation scan (``read_catalog_snapshot``,
    ~500 rows live). Round-tripped through moto's real DynamoDB semantics,
    not an in-memory double -- the exact key shape (``pk=SNAPSHOT#<gen>``,
    ``sk=REPO#<id>``) the write path (``RepositoryRecord.to_item``) and the
    read path (``CatalogStore.read_repository_item``) must independently
    agree on is exactly what a point read can silently get wrong."""

    def test_a_published_repositorys_name_is_returned(self, store):
        _published_snapshot_with(store, _repo("1", "alpha"))

        assert read_repository_name(store, organization_id=ORG_ID, repository_id="1") == "alpha"

    def test_an_unknown_repository_id_returns_none(self, store):
        """The generation is real and published; the id simply is not a row
        in it -- a different case from no catalog existing at all."""
        _published_snapshot_with(store, _repo("1", "alpha"))

        assert read_repository_name(store, organization_id=ORG_ID, repository_id="999") is None

    def test_no_catalog_published_yet_returns_none(self, store):
        """No pointer at all -- distinct from a published-but-empty catalog,
        the same distinction ``read_catalog_snapshot`` draws with its own
        ``LookupError``, except this seam degrades instead of raising (see
        its own docstring: the caller treats every absence alike)."""
        assert read_repository_name(store, organization_id=ORG_ID, repository_id="1") is None

    def test_a_row_with_an_empty_name_returns_none(self, store):
        """An empty ``name`` is treated as no display name available, not as
        the empty string -- a caller rendering ``` `` ``` for a repository
        name would be a worse failure mode than falling back to the
        catalog-name-unknown branch."""
        _published_snapshot_with(store, _repo("1", ""))

        assert read_repository_name(store, organization_id=ORG_ID, repository_id="1") is None

    def test_the_point_read_uses_the_same_key_shape_the_write_path_writes(self, store):
        """MUTATION-PROVING the round trip actually depends on the real key
        shape, not on a fixture that happens to agree with itself: staging
        under the WRONG sort-key prefix (``REPOX#`` instead of ``REPO#``) --
        a plausible typo in either ``to_item`` or ``read_repository_item`` --
        must make this test fail. Exercised directly against
        ``CatalogStore.read_repository_item`` (one level below
        ``read_repository_name``) so the assertion is precisely about the key
        shape agreement."""
        generation = store.next_generation(now=NOW)
        item = _repo("1", "alpha").to_item(layout=PER_ORG, generation=generation)
        assert item["sk"] == "REPO#1"
        assert store.stage_repositories(layout=PER_ORG, generation=generation, records=[_repo("1", "alpha")])
        assert store.publish_pointer(
            layout=PER_ORG, kind=CATALOG_POINTER_SK, generation=generation, item_count=1, published_at=NOW
        )

        found = store.read_repository_item(layout=PER_ORG, generation=generation, repository_id="1")

        assert found is not None
        assert found["name"] == "alpha"


def test_catalog_store_accepts_an_injected_resource(monkeypatch):
    from unittest.mock import MagicMock

    def _refuse(*args, **kwargs):
        raise AssertionError("an injected resource must replace boto3.resource, not sit beside it")

    monkeypatch.setattr(boto3, "resource", _refuse)
    resource = MagicMock()

    injected = CatalogStore(table_name=TABLE_NAME, dynamodb_resource=resource)

    resource.Table.assert_called_once_with(TABLE_NAME)
    assert injected.table is resource.Table.return_value


# ---------------------------------------------------------------------------
# The walk reports its headroom
# ---------------------------------------------------------------------------


def _walk_client(config, clock, tick, *script):
    from tests.github_jit.test_client import FakeOpener as _Opener

    opener = _Opener(*script)

    def ticking(request, timeout):
        clock["now"] += tick
        return opener(request, timeout)

    return GitHubApiClient(
        config=config,
        token="ghs_readonly_sync_token",
        opener=ticking,
        monotonic=lambda: clock["now"],
        sleep=lambda _s: None,
    )


def _walk_logs(caplog):
    return [r.getMessage() for r in caplog.records if r.getMessage().startswith("github_jit.catalog.walk")]


def _enumerate(client):
    return enumerate_repositories(
        token_can_administer=True, client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID
    )


def test_a_normal_walk_logs_no_headroom_warning(config, caplog):
    caplog.set_level("INFO", logger="src.github_jit.catalog")
    client = _walk_client(config, {"now": 0.0}, 1.0, json_response(200, [repo_payload(1, "alpha")]))

    result = _enumerate(client)

    assert result.complete is True
    lines = _walk_logs(caplog)
    assert len(lines) == 1
    assert lines[0].startswith("github_jit.catalog.walk pages=1 max_page_bytes=")
    assert "seconds=1.0 complete=True" in lines[0]
    assert not any("walk_headroom_low" in line for line in lines)


def test_a_page_over_70_percent_of_the_cap_logs_headroom_low(config, caplog):
    from src.github_jit import catalog as catalog_module
    from src.github_jit.client import MAX_RESPONSE_BYTES

    caplog.set_level("INFO", logger="src.github_jit.catalog")
    assert catalog_module.WALK_HEADROOM_FRACTION == 0.7
    big = repo_payload(1, "alpha")
    big["description"] = "x" * int(0.7 * MAX_RESPONSE_BYTES)
    client = _walk_client(config, {"now": 0.0}, 1.0, json_response(200, [big]))

    _enumerate(client)

    low = [line for line in _walk_logs(caplog) if line.startswith("github_jit.catalog.walk_headroom_low")]
    assert len(low) == 1
    assert "pages=1" in low[0] and "seconds=1.0" in low[0]
    assert any(r.levelname == "WARNING" and "walk_headroom_low" in r.getMessage() for r in caplog.records)


def test_a_walk_over_70_percent_of_the_budget_logs_headroom_low(config, caplog):
    caplog.set_level("INFO", logger="src.github_jit.catalog")
    tick = 0.7 * config.worker_timeout_seconds
    client = _walk_client(config, {"now": 0.0}, tick, json_response(200, [repo_payload(1, "alpha")]))

    _enumerate(client)

    assert any(line.startswith("github_jit.catalog.walk_headroom_low") for line in _walk_logs(caplog))


def test_split_retained_generations_keeps_the_newest_and_prunes_the_rest():
    from src.github_jit.catalog import split_retained_generations

    assert split_retained_generations(None, retained=3) == ([], [])
    # Pre-change pointer: no previous_generations -> nothing to prune.
    assert split_retained_generations({"generation": 5}, retained=3) == ([5], [])
    pointer = {"generation": 5, "previous_generations": [3, 4, 1]}
    assert split_retained_generations(pointer, retained=3) == ([5, 4], [3, 1])
    assert split_retained_generations(pointer, retained=2) == ([5], [4, 3, 1])
    # The window never drops below one superseded-or-current generation.
    assert split_retained_generations(pointer, retained=1) == ([5], [4, 3, 1])


# ---------------------------------------------------------------------------
# Per-organization keys (second-org task 3)
# ---------------------------------------------------------------------------

PLAYGROUND_ID = "100000002"
PLAYGROUND_LOGIN = "acme-playground"


def _org_payload(repo_id: int, name: str, *, org_id: str, org_login: str) -> dict:
    payload = repo_payload(repo_id, name)
    payload["owner"] = {"id": int(org_id), "login": org_login, "type": "Organization"}
    return payload


def _sync_org(config, store, *, org_id, org_login, repos, now=NOW):
    client, _ = client_for(
        config, json_response(200, [_org_payload(i, n, org_id=org_id, org_login=org_login) for i, n in repos])
    )
    return sync_catalog(
        token_can_administer=True,
        client=client,
        store=store,
        organization_id=org_id,
        organization_login=org_login,
        config=config,
        now=now,
        layouts=layouts_for(org_id),
    )


def _items(table, pk: str) -> list[dict]:
    from boto3.dynamodb.conditions import Key

    return table.query(KeyConditionExpression=Key("pk").eq(pk), ConsistentRead=True)["Items"]


def _put_legacy_pointer(store, *, org_id: str, generation: int, item_count: int, kind="CATALOG"):
    store.publish_pointer(
        layout=SnapshotLayout(org_id, legacy=True),
        kind=kind,
        generation=generation,
        item_count=item_count,
        published_at=NOW,
    )


def test_a_sync_publishes_the_per_org_key_shape(config, store, table):
    result = _sync_org(config, store, org_id=ORG_ID, org_login=ORG_LOGIN, repos=[(1, "a"), (2, "b")])
    assert result.outcome is CatalogSyncOutcome.PUBLISHED
    gen = result.generation

    per_org = table.get_item(Key={"pk": "CURRENT", "sk": f"CATALOG#{ORG_ID}"})["Item"]
    assert per_org["organization_id"] == ORG_ID
    assert int(per_org["generation"]) == gen
    assert len(_items(table, f"SNAPSHOT#{ORG_ID}#{gen}")) == 2
    assert table.get_item(Key={"pk": "STATUS", "sk": f"CATALOG#{ORG_ID}"}).get("Item")


def test_a_non_primary_sync_writes_no_legacy_key(config, store, table):
    result = _sync_org(config, store, org_id=PLAYGROUND_ID, org_login=PLAYGROUND_LOGIN, repos=[(9, "p")])
    assert result.outcome is CatalogSyncOutcome.PUBLISHED

    assert table.get_item(Key={"pk": "CURRENT", "sk": "CATALOG"}).get("Item") is None
    assert table.get_item(Key={"pk": "STATUS", "sk": "CATALOG"}).get("Item") is None
    assert _items(table, f"SNAPSHOT#{result.generation}") == [], "no legacy-shaped partition"
    assert table.get_item(Key={"pk": "CURRENT", "sk": f"CATALOG#{PLAYGROUND_ID}"}).get("Item")


def test_two_orgs_published_with_the_same_now_do_not_share_a_partition(config, store, table):
    first = _sync_org(config, store, org_id=ORG_ID, org_login=ORG_LOGIN, repos=[(1, "a"), (2, "b")])
    second = _sync_org(
        config,
        store,
        org_id=PLAYGROUND_ID,
        org_login=PLAYGROUND_LOGIN,
        repos=[(7, "x"), (8, "y"), (9, "z")],
    )
    assert first.generation == second.generation

    assert read_catalog_snapshot(store, organization_id=ORG_ID).item_count == 2
    assert read_catalog_snapshot(store, organization_id=PLAYGROUND_ID).item_count == 3

    # Prune the primary's older generations: enough later runs for the
    # retention window to drop the first one. The playground rows stay.
    for step in range(1, 4):
        _sync_org(
            config,
            store,
            org_id=ORG_ID,
            org_login=ORG_LOGIN,
            repos=[(1, "a"), (2, "b")],
            now=NOW + timedelta(minutes=5 * step),
        )
    assert _items(table, f"SNAPSHOT#{ORG_ID}#{first.generation}") == [], "the primary's old rows were not pruned"
    assert len(_items(table, f"SNAPSHOT#{PLAYGROUND_ID}#{second.generation}")) == 3
    assert read_catalog_snapshot(store, organization_id=PLAYGROUND_ID).item_count == 3


def _legacy_only_catalog(store, *, org_id=ORG_ID) -> int:
    layout = SnapshotLayout(org_id, legacy=True)
    generation = store.next_generation(now=NOW)
    assert store.stage_repositories(layout=layout, generation=generation, records=[_repo("1", "alpha")])
    _put_legacy_pointer(store, org_id=org_id, generation=generation, item_count=1)
    return generation


def test_the_reader_refuses_a_legacy_pointer_for_another_org(store):
    _legacy_only_catalog(store)

    with pytest.raises(SnapshotNotPublished):
        read_catalog_snapshot(store, organization_id=PLAYGROUND_ID)
    assert read_repository_name(store, organization_id=PLAYGROUND_ID, repository_id="1") is None


def test_the_per_org_pointer_wins_over_legacy(config, store):
    _legacy_only_catalog(store)
    later = NOW + timedelta(minutes=5)
    _sync_org(config, store, org_id=ORG_ID, org_login=ORG_LOGIN, repos=[(5, "new")], now=later)

    snapshot = read_catalog_snapshot(store, organization_id=ORG_ID)

    assert [r.repository_id for r in snapshot.repositories] == ["5"]


def test_no_pointer_at_all_raises_catalog_not_published(store):
    with pytest.raises(SnapshotNotPublished):
        read_catalog_snapshot(store, organization_id=ORG_ID)


def test_a_short_per_org_generation_raises_and_does_not_fall_back(store):
    # A usable legacy snapshot exists for the same org, and must NOT rescue it.
    _legacy_only_catalog(store)
    layout = SnapshotLayout(ORG_ID)
    generation = store.next_generation(now=NOW + timedelta(minutes=5))
    assert store.stage_repositories(layout=layout, generation=generation, records=[_repo("2", "beta")])
    assert store.publish_pointer(layout=layout, kind="CATALOG", generation=generation, item_count=5, published_at=NOW)

    with pytest.raises(LookupError) as raised:
        read_catalog_snapshot(store, organization_id=ORG_ID)

    assert not isinstance(raised.value, SnapshotNotPublished), (
        "a short generation must stay distinguishable from 'org not yet published'"
    )
    assert not isinstance(raised.value, SnapshotOrganizationMismatch)


def test_a_per_org_pointer_naming_another_org_raises_mismatch(store):
    layout = SnapshotLayout(ORG_ID)
    generation = store.next_generation(now=NOW)
    assert store.stage_repositories(layout=layout, generation=generation, records=[_repo("1", "alpha")])
    # Corrupt: the per-org key carries a pointer written for another org.
    store.table.put_item(
        Item={
            "pk": CATALOG_POINTER_PK,
            "sk": f"CATALOG#{ORG_ID}",
            "generation": generation,
            "item_count": 1,
            "organization_id": PLAYGROUND_ID,
            "published_at": NOW.isoformat(),
        }
    )

    with pytest.raises(SnapshotOrganizationMismatch):
        read_catalog_snapshot(store, organization_id=ORG_ID)


def test_read_repository_name_is_per_org(config, store):
    _sync_org(config, store, org_id=ORG_ID, org_login=ORG_LOGIN, repos=[(1, "alpha")])
    _sync_org(config, store, org_id=PLAYGROUND_ID, org_login=PLAYGROUND_LOGIN, repos=[(1, "other")])

    assert read_repository_name(store, organization_id=ORG_ID, repository_id="1") == "alpha"
    assert read_repository_name(store, organization_id=PLAYGROUND_ID, repository_id="1") == "other"


def test_snapshot_layout_key_shapes():
    per_org = SnapshotLayout("10000001")
    legacy = SnapshotLayout("10000001", legacy=True)
    assert (per_org.pointer_sk("CATALOG"), per_org.status_sk("IDENTITY")) == ("CATALOG#10000001", "IDENTITY#10000001")
    assert (legacy.pointer_sk("CATALOG"), legacy.status_sk("IDENTITY")) == ("CATALOG", "IDENTITY")
    assert per_org.snapshot_pk(7) == "SNAPSHOT#10000001#7"
    assert legacy.snapshot_pk(7) == "SNAPSHOT#7"
    assert layouts_for("1") == (SnapshotLayout("1"),)


def test_a_layout_for_another_org_is_refused_by_the_sync(config, store):
    client, _ = client_for(config, json_response(200, [repo_payload(1, "a")]))
    with pytest.raises(AssertionError):
        sync_catalog(
            token_can_administer=True,
            client=client,
            store=store,
            organization_id=ORG_ID,
            organization_login=ORG_LOGIN,
            config=config,
            now=NOW,
            layouts=layouts_for(PLAYGROUND_ID),
        )


def _empty_sync(config, store, org_id=ORG_ID, org_login=ORG_LOGIN):
    client, _ = client_for(config, json_response(200, []))
    return sync_catalog(
        token_can_administer=True,
        client=client,
        store=store,
        organization_id=org_id,
        organization_login=org_login,
        config=config,
        now=NOW + timedelta(minutes=5),
        layouts=layouts_for(org_id),
    )


def test_a_legacy_pointer_naming_another_org_does_not_guard_an_empty_sync(config, store):
    _legacy_only_catalog(store, org_id=PLAYGROUND_ID)

    result = _empty_sync(config, store)

    assert result.outcome is CatalogSyncOutcome.PUBLISHED
    assert read_catalog_snapshot(store, organization_id=ORG_ID).item_count == 0


class TestTheSubmitPathsRepositoryMembershipReader:
    """``handlers.github_jit._catalog_membership_reader`` bound to a REAL store: the
    cross-tenant check of the Slack submit. Same moto DynamoDB as every test here."""

    @staticmethod
    def _reader(store):
        from src.handlers import github_jit

        return github_jit._catalog_membership_reader(store)

    def _two_orgs(self, config, store):
        _sync_org(config, store, org_id=ORG_ID, org_login=ORG_LOGIN, repos=[(1, "a"), (2, "b")])
        _sync_org(config, store, org_id=PLAYGROUND_ID, org_login=PLAYGROUND_LOGIN, repos=[(7, "x"), (8, "y")])

    def test_a_repository_is_a_member_of_its_own_orgs_catalog_only(self, config, store):
        self._two_orgs(config, store)
        member = self._reader(store)

        assert member(organization_id=ORG_ID, repository_id="1") is True
        assert member(organization_id=PLAYGROUND_ID, repository_id="7") is True
        assert member(organization_id=ORG_ID, repository_id="7") is False, "org B's repo under org A's MAC"
        assert member(organization_id=PLAYGROUND_ID, repository_id="1") is False

    def test_an_unpublished_org_is_never_a_member(self, config, store):
        _sync_org(config, store, org_id=ORG_ID, org_login=ORG_LOGIN, repos=[(1, "a")])

        assert self._reader(store)(organization_id=PLAYGROUND_ID, repository_id="1") is False

    def test_a_legacy_only_catalog_no_longer_answers_for_the_primary(self, config, store, table):
        _sync_org(config, store, org_id=ORG_ID, org_login=ORG_LOGIN, repos=[(1, "a")])
        table.delete_item(Key={"pk": "CURRENT", "sk": f"CATALOG#{ORG_ID}"})
        _legacy_only_catalog(store)
        member = self._reader(store)

        assert member(organization_id=ORG_ID, repository_id="1") is False
        assert member(organization_id=PLAYGROUND_ID, repository_id="1") is False

    def test_membership_is_about_the_catalog_not_writability(self, store):
        unwritable = _repo("5", "frozen")
        unwritable = RepositoryRecord(**{**unwritable.__dict__, "writable": False})
        _published_snapshot_with(store, _repo("1", "alpha"), unwritable)
        member = self._reader(store)

        assert member(organization_id=ORG_ID, repository_id="1") is True
        assert member(organization_id=ORG_ID, repository_id="5") is True, "the web surface lists unwritable rows too"
        assert member(organization_id=ORG_ID, repository_id="6") is False

    def test_a_malformed_pointer_raises_and_writes_nothing(self, config, store, table):
        _sync_org(config, store, org_id=ORG_ID, org_login=ORG_LOGIN, repos=[(1, "a")])
        pointer_key = {"pk": "CURRENT", "sk": f"CATALOG#{ORG_ID}"}
        corrupt = {k: v for k, v in table.get_item(Key=pointer_key)["Item"].items() if k != "generation"}
        table.put_item(Item=corrupt)
        before = table.scan()["Items"]

        with pytest.raises(KeyError):
            self._reader(store)(organization_id=ORG_ID, repository_id="1")

        assert table.scan()["Items"] == before


# ---------------------------------------------------------------------------
# Contract release 1: the single-org layout is frozen, never written or read
# ---------------------------------------------------------------------------


def test_a_primary_sync_writes_no_legacy_key(config, store, table):
    result = _sync_org(config, store, org_id=ORG_ID, org_login=ORG_LOGIN, repos=[(1, "a"), (2, "b")])
    assert result.outcome is CatalogSyncOutcome.PUBLISHED

    items = table.scan(ConsistentRead=True)["Items"]
    assert [i for i in items if i["pk"] == "CURRENT" and i["sk"] == "CATALOG"] == []
    assert [i["pk"] for i in items if re.fullmatch(r"SNAPSHOT#\d+", i["pk"])] == []
    assert [i for i in items if i["pk"] == "STATUS" and i["sk"] == "CATALOG"] == []
    assert table.get_item(Key={"pk": "CURRENT", "sk": f"CATALOG#{ORG_ID}"}).get("Item")


def test_a_seeded_legacy_pointer_and_generation_are_untouched_by_a_primary_sync(config, store, table):
    layout = SnapshotLayout(ORG_ID, legacy=True)
    seeded = [store.next_generation(now=NOW - timedelta(minutes=m)) for m in (30, 20, 10)]
    for generation in seeded:
        assert store.stage_repositories(layout=layout, generation=generation, records=[_repo("1", "alpha")])
    assert store.publish_pointer(
        layout=layout,
        kind="CATALOG",
        generation=seeded[-1],
        item_count=1,
        published_at=NOW,
        previous_generations=seeded[:-1],
    )
    before = sorted(
        (
            i
            for i in table.scan(ConsistentRead=True)["Items"]
            if i["pk"] == "CURRENT" or i["pk"].startswith("SNAPSHOT#")
        ),
        key=lambda i: (i["pk"], i["sk"]),
    )
    assert len(before) == 4

    for step in range(1, 5):
        _sync_org(
            config,
            store,
            org_id=ORG_ID,
            org_login=ORG_LOGIN,
            repos=[(1, "a"), (2, "b")],
            now=NOW + timedelta(minutes=5 * step),
        )

    after = sorted(
        (
            i
            for i in table.scan(ConsistentRead=True)["Items"]
            if i["pk"] == "CURRENT" and i["sk"] == "CATALOG" or re.fullmatch(r"SNAPSHOT#\d+", i["pk"])
        ),
        key=lambda i: (i["pk"], i["sk"]),
    )
    assert after == before


def test_a_legacy_only_pointer_is_not_served_to_any_reader(store):
    _legacy_only_catalog(store)

    with pytest.raises(SnapshotNotPublished):
        read_current_pointer(store, CATALOG_POINTER_SK, organization_id=ORG_ID)
    with pytest.raises(SnapshotNotPublished):
        read_catalog_snapshot(store, organization_id=ORG_ID)
    assert read_repository_name(store, organization_id=ORG_ID, repository_id="1") is None


def test_a_first_empty_sync_publishes_over_a_same_org_legacy_only_pointer(config, store, table):
    _legacy_only_catalog(store)
    assert existing_snapshot_pointer(store, "CATALOG", layout=PER_ORG) is None

    result = _empty_sync(config, store)

    assert result.outcome is CatalogSyncOutcome.PUBLISHED
    assert read_catalog_snapshot(store, organization_id=ORG_ID).item_count == 0


def test_the_empty_guard_still_refuses_over_an_existing_per_org_pointer(config, store):
    _sync_org(config, store, org_id=ORG_ID, org_login=ORG_LOGIN, repos=[(1, "a")])

    result = _empty_sync(config, store)

    assert result.outcome is CatalogSyncOutcome.FAILED_PUBLICATION
    assert result.reason == "empty_enumeration_would_overwrite"


def test_layouts_for_returns_only_the_per_org_layout():
    layouts = layouts_for(ORG_ID)

    assert layouts == (SnapshotLayout(ORG_ID),)
    assert not layouts[0].legacy


def test_no_production_module_constructs_the_legacy_layout():
    offenders = []
    for path in sorted(Path("src").rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text())):
            if (
                isinstance(node, ast.Call)
                and getattr(node.func, "id", getattr(node.func, "attr", None)) == "SnapshotLayout"
                and any(
                    kw.arg == "legacy" and not (isinstance(kw.value, ast.Constant) and not kw.value.value)
                    for kw in node.keywords
                )
            ):
                offenders.append(f"{path}:{node.lineno}")
    assert offenders == []
