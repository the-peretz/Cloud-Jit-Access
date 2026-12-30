"""The published team list: who is in each team and whether it may be requested.

GitHub is faked at the transport, under the real client and the real read
helpers; DynamoDB is moto. ``team_catalog`` is imported inside the tests so a
missing module fails each test by name.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from boto3.dynamodb.conditions import Key
from moto import mock_aws
from src.github_jit.catalog import (
    CatalogStore,
    CatalogSyncOutcome,
    SnapshotIncomplete,
    SnapshotLayout,
    SnapshotNotPublished,
    SnapshotOrganizationMismatch,
    prune_generations,
    read_catalog_snapshot,
)
from src.github_jit.client import GITHUB_GRAPHQL_URL
from src.github_jit.config import GitHubJitConfig
from src.github_jit.team_policy import PINNED_TEAM_IDS, TEAM_ORGANIZATION_ID

from tests.github_jit.test_client import json_response, make_client

TABLE = "test-team-catalog"
LOGIN = "acmesecurity"
NOW = datetime(2026, 12, 23, 12, 0, tzinfo=UTC)
CONFIG = GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180)
LAYOUT = SnapshotLayout(TEAM_ORGANIZATION_ID)

OPEN_TEAM = 7
OTHER_TEAM = 8
GH_ADMINS = 80000035


def team_row(team_id, name=None, *, privacy="closed", team_type="organization", parent=None, slug=None):
    name = name if name is not None else PINNED_TEAM_IDS.get(team_id, f"team{team_id}")
    return {
        "id": team_id,
        "name": name,
        "slug": slug or name.lower().replace(" ", "-"),
        "privacy": privacy,
        "type": team_type,
        "parent": None if parent is None else {"id": parent},
    }


def standard_teams(*extra):
    """Two requestable teams and every pinned team under its pinned name."""
    return [team_row(OPEN_TEAM), team_row(OTHER_TEAM), *[team_row(i) for i in PINNED_TEAM_IDS], *extra]


def standard_members(teams):
    return {row["id"]: [1000 + row["id"] % 1000] for row in teams}


class FakeGitHub:
    """Answers the team list and the all-members query. ``members`` maps a team
    id to its ids; a team absent from it is left out of the GraphQL answer."""

    def __init__(self, teams=None, members=None):
        self.teams = standard_teams() if teams is None else teams
        self.members = standard_members(self.teams) if members is None else members
        self.more: set[int] = set()
        self.rest_status = 200
        self.graphql_status = 200
        self.requests = []

    def __call__(self, request, timeout):
        self.requests.append(request)
        if request.full_url != GITHUB_GRAPHQL_URL:
            return json_response(self.rest_status, self.teams)
        nodes = [
            {
                "databaseId": team_id,
                "members": {
                    "totalCount": len(ids) + (1 if team_id in self.more else 0),
                    "nodes": [{"databaseId": i} for i in ids],
                    "pageInfo": {"hasNextPage": team_id in self.more},
                },
            }
            for team_id, ids in self.members.items()
        ]
        page = {"nodes": nodes, "pageInfo": {"hasNextPage": False, "endCursor": None}}
        return json_response(self.graphql_status, {"data": {"organization": {"teams": page}}})


@pytest.fixture
def store():
    with mock_aws():
        boto3.client("dynamodb", region_name="us-east-1").create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
            ],
        )
        yield CatalogStore(table_name=TABLE, region_name="us-east-1")


def run(store, github=None, *, now=NOW, members_write=True):
    from src.github_jit.team_catalog import sync_teams

    return sync_teams(
        client=make_client(CONFIG, github or FakeGitHub()),
        store=store,
        organization_login=LOGIN,
        config=CONFIG,
        now=now,
        members_write=members_write,
    )


def read(store):
    from src.github_jit.team_catalog import read_team_snapshot

    return read_team_snapshot(store)


def refusal(snapshot, team_id, *, user="5", now=NOW):
    return snapshot.refusal(team_id, github_user_id=user, now=now, config=CONFIG)


def row_of(store, snapshot_generation, sk):
    return store.table.get_item(Key={"pk": LAYOUT.snapshot_pk(snapshot_generation), "sk": sk}).get("Item")


def pointer(store):
    return store.read_pointer("TEAMS", layout=LAYOUT)


def status(store):
    return store.read_status("TEAMS", layout=LAYOUT)


# ---------------------------------------------------------------------------
# What is published
# ---------------------------------------------------------------------------


def test_a_published_list_is_read_back(store):
    from src.github_jit.team_catalog import TEAMS_POINTER_SK

    teams = standard_teams(team_row(9, parent=OPEN_TEAM))
    result = run(store, FakeGitHub(teams))

    assert TEAMS_POINTER_SK == "TEAMS"
    assert result.outcome is CatalogSyncOutcome.PUBLISHED
    snapshot = read(store)
    assert set(snapshot.teams) == {row["id"] for row in teams}
    assert snapshot.members_write is True
    assert snapshot.published_at == NOW
    child = snapshot.teams[9]
    assert child.facts.parent_id == OPEN_TEAM and child.facts.name == "team9"
    assert child.block_reason is None and child.member_ids == frozenset({"1009"})
    assert refusal(snapshot, 9) is None
    stored = row_of(store, result.generation, "TEAM#9")
    assert {key for key in stored if key not in ("pk", "sk")} == {
        "team_id",
        "name",
        "slug",
        "privacy",
        "team_type",
        "parent_id",
        "block_reason",
        "member_ids",
    }
    assert row_of(store, result.generation, "TEAMMETA")["members_write"] is True
    assert status(store)["last_success_generation"] == result.generation


def test_each_blocked_team_is_logged_with_its_reason(store, caplog):
    caplog.set_level("INFO")
    run(store)

    assert f"github_jit.sync.team_blocked team_id={GH_ADMINS} block_reason=pinned_team" in caplog.text


def test_blocked_teams_are_stored_but_refused(store):
    result = run(store)

    assert row_of(store, result.generation, f"TEAM#{GH_ADMINS}")["block_reason"] == "pinned_team"
    assert refusal(read(store), GH_ADMINS) == "team_blocked"


def test_a_team_missing_from_graphql_has_unknown_members(store, caplog):
    teams = standard_teams(team_row(20), team_row(21), team_row(22))
    github = FakeGitHub(teams)
    del github.members[20]
    github.members[21] = []
    github.more.add(22)
    caplog.set_level("INFO")

    result = run(store, github)

    snapshot = read(store)
    for unknown in (20, 22):
        assert "member_ids" not in row_of(store, result.generation, f"TEAM#{unknown}")
        assert snapshot.teams[unknown].member_ids is None
        # Still requestable: the broker checks membership live.
        assert refusal(snapshot, unknown) is None
        assert f"github_jit.sync.team_members_unlisted team_id={unknown}" in caplog.text
    assert row_of(store, result.generation, "TEAM#21")["member_ids"] == []
    assert snapshot.teams[21].member_ids == frozenset()
    assert refusal(snapshot, 21) is None


def test_refusal_reasons(store):
    run(store, FakeGitHub(members={**standard_members(standard_teams()), OPEN_TEAM: [5]}))
    snapshot = read(store)

    assert refusal(snapshot, OPEN_TEAM, user="5") == "already_member"
    assert refusal(snapshot, OPEN_TEAM, user="6") is None
    assert refusal(snapshot, OPEN_TEAM, user=None) is None
    assert refusal(snapshot, 999) == "team_unavailable"
    limit = NOW + timedelta(seconds=CONFIG.picker_cache_max_age_seconds)
    assert refusal(snapshot, OPEN_TEAM, user="6", now=limit) is None
    assert refusal(snapshot, OPEN_TEAM, user="6", now=limit + timedelta(seconds=1)) == "team_unavailable"
    assert refusal(snapshot, GH_ADMINS, now=limit + timedelta(seconds=1)) == "team_unavailable"


def test_visible_leaves_out_secret_teams(store):
    teams = standard_teams(team_row(40, privacy="secret"), team_row(41, parent=40))
    run(store, FakeGitHub(teams), members_write=False)
    snapshot = read(store)

    visible = snapshot.visible()

    assert set(visible.teams) == set(snapshot.teams) - {40}
    assert all(visible.teams[team_id] == snapshot.teams[team_id] for team_id in visible.teams)
    assert (visible.published_at, visible.members_write) == (NOW, False)
    assert 40 in snapshot.teams


def test_a_visible_child_of_a_secret_parent_stays_blocked(store):
    run(store, FakeGitHub(standard_teams(team_row(40, privacy="secret"), team_row(41, parent=40))))

    visible = read(store).visible()

    assert refusal(visible, 41) == "team_blocked"
    assert refusal(visible, 40) == refusal(visible, 999) == "team_unavailable"


def test_without_members_write_nothing_is_requestable(store):
    run(store, members_write=False)

    snapshot = read(store)
    assert snapshot.members_write is False
    assert {refusal(snapshot, team_id) for team_id in snapshot.teams} == {"team_unavailable"}


def test_a_wrong_stored_reason_is_ignored(store):
    result = run(store, FakeGitHub(standard_teams(team_row(30, parent=GH_ADMINS))))
    for team_id in (GH_ADMINS, 30):
        store.table.update_item(
            Key={"pk": LAYOUT.snapshot_pk(result.generation), "sk": f"TEAM#{team_id}"},
            UpdateExpression="SET block_reason = :none",
            ExpressionAttributeValues={":none": None},
        )

    snapshot = read(store)

    assert refusal(snapshot, GH_ADMINS) == "team_blocked"
    assert snapshot.teams[GH_ADMINS].block_reason == "pinned_team"
    assert refusal(snapshot, 30) == "team_blocked"


def test_refusal_recomputes_the_block_itself(store):
    from src.github_jit.team_catalog import CatalogTeam, TeamSnapshot

    run(store, FakeGitHub(standard_teams(team_row(30, parent=GH_ADMINS))))
    teams = {team_id: CatalogTeam(team.facts, None, team.member_ids) for team_id, team in read(store).teams.items()}
    snapshot = TeamSnapshot(teams, True, NOW)

    assert refusal(snapshot, GH_ADMINS) == "team_blocked"
    assert refusal(snapshot, 30) == "team_blocked"
    assert refusal(snapshot, OPEN_TEAM) is None


def test_pinned_teams_missing_or_renamed_are_logged(store, caplog):
    teams = [row for row in standard_teams() if row["id"] != GH_ADMINS and row["id"] != 80000004]
    teams.append(team_row(80000004, "Renamed Away"))

    with caplog.at_level(logging.INFO):
        result = run(store, FakeGitHub(teams))

    lines = [r.getMessage() for r in caplog.records if "pinned_team_changed" in r.getMessage()]
    assert sorted(lines) == [
        "github_jit.sync.pinned_team_changed team_id=80000004",
        f"github_jit.sync.pinned_team_changed team_id={GH_ADMINS}",
    ]
    assert result.outcome is CatalogSyncOutcome.PUBLISHED
    assert "Renamed" not in caplog.text


# ---------------------------------------------------------------------------
# What is never published
# ---------------------------------------------------------------------------


def _publish_over_a_full_list(store, break_it, reason):
    first = run(store)
    before = pointer(store)
    github = FakeGitHub()
    break_it(github)

    result = run(store, github, now=NOW + timedelta(minutes=5))

    assert result.outcome is not CatalogSyncOutcome.PUBLISHED and result.reason == reason
    assert pointer(store) == before
    assert status(store)["last_failure_reason"] == reason
    assert status(store)["last_success_generation"] == first.generation
    assert read(store).published_at == NOW


def _broken_list(github):
    github.rest_status = 500


def _missing_parent(github):
    github.teams = [*github.teams, team_row(40, parent=41)]


def _broken_members(github):
    github.graphql_status = 500


@pytest.mark.parametrize(
    ("break_it", "reason"),
    [
        (_broken_list, "incomplete_team_list"),
        (_missing_parent, "incomplete_team_list"),
        (_broken_members, "incomplete_member_walk"),
    ],
)
def test_an_incomplete_list_publishes_nothing(store, break_it, reason):
    _publish_over_a_full_list(store, break_it, reason)


@pytest.mark.parametrize("members", ["empty", "absent"])
def test_no_members_anywhere_publishes_nothing(store, members):
    def nobody(github):
        github.members = {team_id: [] for team_id in github.members} if members == "empty" else {}

    _publish_over_a_full_list(store, nobody, "no_members")


def test_an_empty_list_never_replaces_a_full_one(store):
    def empty(github):
        github.teams = []

    _publish_over_a_full_list(store, empty, "incomplete_team_list")


def test_an_incomplete_staging_publishes_nothing(store, monkeypatch):
    run(store)
    before = pointer(store)
    monkeypatch.setattr(store, "stage_items", lambda **_: False)

    result = run(store, now=NOW + timedelta(minutes=5))

    assert result.reason == "staging_incomplete" and pointer(store) == before
    assert status(store)["last_failure_reason"] == "staging_incomplete"


def test_the_pointer_never_moves_back(store):
    run(store)
    before = pointer(store)

    result = run(store, now=NOW - timedelta(minutes=5))

    assert result.reason == "pointer_not_advanced" and pointer(store) == before
    assert status(store)["last_failure_reason"] == "pointer_not_advanced"


# ---------------------------------------------------------------------------
# A damaged list is never read
# ---------------------------------------------------------------------------


def test_a_missing_pointer_is_not_published(store):
    with pytest.raises(SnapshotNotPublished):
        read(store)


def test_a_pointer_naming_another_organization_is_refused(store):
    store.table.put_item(Item={"pk": "CURRENT", "sk": LAYOUT.pointer_sk("TEAMS"), "organization_id": "1"})
    with pytest.raises(SnapshotOrganizationMismatch):
        read(store)


@pytest.mark.parametrize("sk", ["TEAM#7", "TEAMMETA"])
def test_a_missing_row_is_an_incomplete_generation(store, sk):
    result = run(store)
    store.table.delete_item(Key={"pk": LAYOUT.snapshot_pk(result.generation), "sk": sk})

    with pytest.raises(SnapshotIncomplete):
        read(store)


def test_a_missing_generation_is_incomplete(store):
    result = run(store)
    assert store.delete_generation_rows(layout=LAYOUT, generation=result.generation, sk_prefix="TEAM")

    with pytest.raises(SnapshotIncomplete):
        read(store)


_BAD_VALUES = [
    (f"TEAM#{GH_ADMINS}", "name", ""),
    (f"TEAM#{GH_ADMINS}", "name", 3),
    (f"TEAM#{GH_ADMINS}", "slug", None),
    (f"TEAM#{GH_ADMINS}", "privacy", ""),
    (f"TEAM#{GH_ADMINS}", "team_type", None),
    ("TEAM#7", "team_id", "7"),
    ("TEAM#7", "team_id", 8),
    ("TEAM#7", "parent_id", "80000035"),
    ("TEAM#7", "parent_id", True),
    ("TEAM#7", "member_ids", "123"),
    ("TEAM#7", "member_ids", None),
    ("TEAM#7", "member_ids", [5]),
    ("TEAMMETA", "members_write", "false"),
    ("TEAMMETA", "members_write", None),
]


@pytest.mark.parametrize(("sk", "field", "value"), _BAD_VALUES)
def test_one_malformed_row_fails_the_whole_list(store, sk, field, value):
    result = run(store)
    store.table.update_item(
        Key={"pk": LAYOUT.snapshot_pk(result.generation), "sk": sk},
        UpdateExpression="SET #f = :v",
        ExpressionAttributeNames={"#f": field},
        ExpressionAttributeValues={":v": value},
    )

    with pytest.raises(LookupError):
        read(store)


@pytest.mark.parametrize(
    "field", ["team_id", "name", "slug", "privacy", "team_type", "parent_id", "members_write", "published_at"]
)
def test_a_missing_field_fails_the_whole_list(store, field):
    result = run(store)
    keys = {"members_write": (LAYOUT.snapshot_pk(result.generation), "TEAMMETA")}
    keys["published_at"] = ("CURRENT", LAYOUT.pointer_sk("TEAMS"))
    pk, sk = keys.get(field, (LAYOUT.snapshot_pk(result.generation), "TEAM#7"))
    store.table.update_item(
        Key={"pk": pk, "sk": sk}, UpdateExpression="REMOVE #f", ExpressionAttributeNames={"#f": field}
    )

    with pytest.raises(LookupError):
        read(store)


# ---------------------------------------------------------------------------
# Size and retention
# ---------------------------------------------------------------------------


def test_a_full_organization_fits_in_one_generation(store):
    """146 teams, each with the most members one walk can return."""
    extra = [team_row(100 + i) for i in range(146 - len(standard_teams()))]
    teams = standard_teams(*extra)
    members = {row["id"]: list(range(900_000_000, 900_000_100)) for row in teams}

    result = run(store, FakeGitHub(teams, members))

    assert result.item_count == 147
    assert len(read(store).teams) == 146
    stored = row_of(store, result.generation, "TEAM#7")
    assert len(json.dumps(stored, default=str)) < 4096  # the item limit is 400 KB


def test_old_generations_are_pruned_like_repositories(store):
    generations = [run(store, now=NOW + timedelta(minutes=5 * i)).generation for i in range(5)]

    kept = [g for g in generations if store.query_generation(layout=LAYOUT, generation=g, sk_prefix="TEAM")]

    assert kept == generations[-CONFIG.catalog_retained_generations :]


def test_team_and_repository_pruning_cannot_touch_each_other(store):
    """One ``now`` gives the team, repository and identity rows of this
    organization the same partition."""
    generation = run(store).generation
    pk = LAYOUT.snapshot_pk(generation)
    repository = {"pk": pk, "sk": "REPO#1", "repository_id": "1", "organization_id": TEAM_ORGANIZATION_ID}
    store.table.put_item(Item=repository)
    store.table.put_item(Item={"pk": pk, "sk": "IDENTITY#1"})
    store.publish_pointer(layout=LAYOUT, kind="CATALOG", generation=generation, item_count=1, published_at=NOW)

    def keys():
        return sorted(item["sk"] for item in store.table.query(KeyConditionExpression=Key("pk").eq(pk))["Items"])

    team_keys = [sk for sk in keys() if sk.startswith("TEAM")]
    assert len(read(store).teams) == len(team_keys) - 1
    assert len(read_catalog_snapshot(store, organization_id=TEAM_ORGANIZATION_ID).repositories) == 1

    prune_generations(store, [generation], layout=LAYOUT, sk_prefix="TEAM", kind="teams")
    assert keys() == ["IDENTITY#1", "REPO#1"]

    run(store)  # the same ``now``: the same partition again
    store.table.put_item(Item=repository)
    store.table.put_item(Item={"pk": pk, "sk": "IDENTITY#1"})
    prune_generations(store, [generation], layout=LAYOUT, sk_prefix="REPO#", kind="catalog")
    prune_generations(store, [generation], layout=LAYOUT, sk_prefix="IDENTITY#", kind="identity")
    assert keys() == sorted(team_keys)


# -- why a list cannot be used -------------------------------------------------


def test_the_cause_of_each_failure(store):
    from src.github_jit.catalog import SnapshotIncomplete, SnapshotOrganizationMismatch
    from src.github_jit.team_catalog import TeamListUnavailable, list_failure_cause

    assert list_failure_cause(KeyError("GITHUB_CATALOG_TABLE")) == "configuration"
    assert list_failure_cause(SnapshotNotPublished("x")) == "not_published"
    assert list_failure_cause(SnapshotIncomplete("x")) == "damaged"
    assert list_failure_cause(SnapshotOrganizationMismatch("x")) == "damaged"
    assert list_failure_cause(LookupError("x")) == "unreadable"
    assert list_failure_cause(IndexError("x")) == "unreadable"
    assert TeamListUnavailable("stale").cause == "stale"

    run(store)
    snapshot = read(store)
    late = NOW + timedelta(seconds=CONFIG.picker_cache_max_age_seconds + 1)
    assert snapshot.unusable_cause(now=NOW, config=CONFIG) is None
    assert snapshot.unusable_cause(now=late, config=CONFIG) == "stale"
    assert not snapshot.usable(now=late, config=CONFIG)

    run(store, now=NOW + timedelta(seconds=1), members_write=False)
    assert read(store).unusable_cause(now=NOW, config=CONFIG) == "members_write_missing"
