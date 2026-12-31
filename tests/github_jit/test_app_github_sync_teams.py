"""The team step of the sync Lambda.

It runs in production with the repository and identity sync, so what these
tests mostly prove is that the rest of the run cannot tell it is there.
"""

from __future__ import annotations

import json
import logging
import re
from datetime import timedelta
from pathlib import Path

import pytest
from src.github_jit import client as client_module
from src.github_jit.catalog import CatalogStore, CatalogSyncOutcome, SnapshotLayout, SyncResult
from src.github_jit.client import GITHUB_GRAPHQL_URL
from src.github_jit.identity import IdentitySyncOutcome, IdentitySyncResult
from src.github_jit.team_policy import TEAM_ORGANIZATION_ID

from tests.github_jit.test_app_github_sync import (
    CATALOG_TABLE,
    NOW,
    _issued,
    _PerOrgLambdaClient,
    env,  # noqa: F401 -- pytest fixture
)
from tests.github_jit.test_client import FakeClock
from tests.github_jit.test_team_catalog import FakeGitHub

OTHER_ID = "7654321"
TEAM_LOGIN = "acmesecurity"
TEAM_TOKEN = "sentinel-team-organization-token"
OTHER_TOKEN = "sentinel-other-organization-token"
TEAMS_LAYOUT = SnapshotLayout(TEAM_ORGANIZATION_ID)


@pytest.fixture
def world(env):  # noqa: F811 -- pytest fixture
    """Another organization first, then the team organization. The catalog and
    identity doubles write a pointer and a status row each, so there is
    something for the team step to disturb."""
    policy_store, monkeypatch = env
    monkeypatch.setenv("GITHUB_ORGANIZATIONS", f"{OTHER_ID}:other,{TEAM_ORGANIZATION_ID}:{TEAM_LOGIN}")
    for organization_id in (OTHER_ID, TEAM_ORGANIZATION_ID):
        policy_store.put(
            f"github_installation#{organization_id}",
            {"organization_id": organization_id, "installation_id": "99100200"},
            expected_version=None,
            updated_by="admin",
            now=NOW,
        )
    return World(monkeypatch)


class World:
    def __init__(self, monkeypatch):
        import src.app_github_sync as handler

        self.monkeypatch = monkeypatch
        self.handler = handler
        self.github = FakeGitHub()
        self.order: list[str] = []
        self.clients: list[tuple[str, int, int]] = []  # token, budget, per call
        self.envelopes = {
            OTHER_ID: _issued(token=OTHER_TOKEN),
            TEAM_ORGANIZATION_ID: _issued(
                token=TEAM_TOKEN, installation_permissions={"administration": "write", "members": "write"}
            ),
        }
        monkeypatch.setattr(handler.boto3, "client", lambda *a, **k: _PerOrgLambdaClient(self.envelopes))
        monkeypatch.setattr(handler, "_now", lambda: NOW)
        monkeypatch.setattr("src.github_jit.catalog.sync_catalog", self._sync_catalog)
        monkeypatch.setattr("src.github_jit.identity.sync_identities", self._sync_identities)
        monkeypatch.setattr(handler, "_project_github_accounts", lambda **_: self.order.append("projection"))

        real = client_module.GitHubApiClient

        def build(*, config, token):
            self.clients.append((token, config.worker_timeout_seconds, config.github_http_timeout_seconds))
            clock = FakeClock()
            return real(config=config, token=token, opener=self.call, monotonic=clock.monotonic, sleep=clock.sleep)

        monkeypatch.setattr(client_module, "GitHubApiClient", build)

    def call(self, request, timeout):
        self.order.append("teams")
        return self.github(request, timeout)

    def _record(self, kind, kwargs):
        organization_id = kwargs["organization_id"]
        self.order.append(f"{kind.lower()} {organization_id}")
        for layout in kwargs["layouts"]:
            kwargs["store"].publish_pointer(layout=layout, kind=kind, generation=1, item_count=0, published_at=NOW)
            kwargs["store"].record_status(layout=layout, kind=kind, now=NOW, success_generation=1, failure_reason=None)

    def _sync_catalog(self, **kwargs):
        self._record("CATALOG", kwargs)
        return SyncResult(CatalogSyncOutcome.PUBLISHED, generation=1)

    def _sync_identities(self, **kwargs):
        self._record("IDENTITY", kwargs)
        return IdentitySyncResult(IdentitySyncOutcome.PUBLISHED, generation=1)

    def run(self, context=None):
        return self.handler.lambda_handler({}, context)


class _Remaining:
    """Time left at each look, in seconds; the last value repeats."""

    def __init__(self, *seconds):
        self.seconds = list(seconds)

    def get_remaining_time_in_millis(self):
        return (self.seconds.pop(0) if len(self.seconds) > 1 else self.seconds[0]) * 1000


def _store():
    return CatalogStore(table_name=CATALOG_TABLE, region_name="us-east-1")


def _rows(*, teams: bool):
    """Every stored row that is, or is not, the team step's."""
    table = _store().table
    items = table.scan()["Items"]
    return sorted(
        (
            {k: v for k, v in item.items() if k not in ("last_attempt_at",)}
            for item in items
            if item["sk"].startswith("TEAM") is teams
        ),
        key=lambda item: (item["pk"], item["sk"]),
    )


def _lines(caplog, fragment):
    return [r.getMessage() for r in caplog.records if fragment in r.getMessage()]


def _other_lines(caplog):
    mine = ("teams_", "pinned_team_changed", "sync.team_blocked", "sync.team_members_unlisted")
    return [r.getMessage() for r in caplog.records if not any(m in r.getMessage() for m in mine)]


def _published():
    return _store().read_pointer("TEAMS", layout=TEAMS_LAYOUT)


def test_teams_run_last_and_only_for_one_organization(world):
    result = world.run(_Remaining(200))

    assert world.order[:5] == [
        f"catalog {OTHER_ID}",
        f"identity {OTHER_ID}",
        f"catalog {TEAM_ORGANIZATION_ID}",
        f"identity {TEAM_ORGANIZATION_ID}",
        "projection",
    ]
    assert set(world.order[5:]) == {"teams"}
    # Two clients per organization keep their timeouts; the team client is the fifth.
    assert world.clients == [
        (OTHER_TOKEN, 60, 5),
        (OTHER_TOKEN, 60, 5),
        (TEAM_TOKEN, 60, 5),
        (TEAM_TOKEN, 60, 5),
        (TEAM_TOKEN, 30, 10),
    ]
    assert {r.headers["Authorization"].split()[-1] for r in world.github.requests} == {TEAM_TOKEN}
    assert result["outcome"] == "completed" and "teams" not in json.dumps(result)
    assert _published()["organization_id"] == TEAM_ORGANIZATION_ID


@pytest.mark.parametrize(("left", "runs"), [(39, False), (40, True)])
def test_the_step_needs_40_seconds(world, caplog, left, runs):
    with caplog.at_level(logging.INFO):
        world.run(_Remaining(200, 200, left))

    assert ("teams" in world.order) is runs
    assert bool(_published()) is runs
    assert _lines(caplog, "teams_skipped") == ([] if runs else ["github_jit.sync.teams_skipped reason=budget"])
    assert not _lines(caplog, "teams_failed")


def test_unknown_time_left_runs_the_step(world):
    world.run(None)

    assert _published()


def test_a_refused_organization_leaves_no_holder(world, caplog):
    world.envelopes[TEAM_ORGANIZATION_ID] = {"outcome": "refused", "reason": "app_key_unreadable"}

    with caplog.at_level(logging.INFO):
        world.run()

    assert _lines(caplog, "teams_") == ["github_jit.sync.teams_skipped reason=no_holder"]
    assert world.clients == [(OTHER_TOKEN, 60, 5), (OTHER_TOKEN, 60, 5)]


def test_without_the_team_organization_nothing_is_said(world, caplog):
    world.monkeypatch.setenv("GITHUB_ORGANIZATIONS", f"{OTHER_ID}:other")

    with caplog.at_level(logging.INFO):
        world.run()

    assert not _lines(caplog, "teams_")
    assert not _published()


@pytest.mark.parametrize(
    ("permissions", "expected"),
    [({"members": "write"}, True), ({"members": "read"}, False), (None, False), ("write", False)],
)
def test_members_write_comes_from_the_installation(world, permissions, expected):
    from src.github_jit.team_catalog import read_team_snapshot

    world.envelopes[TEAM_ORGANIZATION_ID]["installation_permissions"] = permissions

    world.run()

    assert read_team_snapshot(_store()).members_write is expected


def _explode(*_args, **_kwargs):
    raise RuntimeError(f"boom {TEAM_TOKEN} team7 secret-name")


def _fail_list(world):
    world.monkeypatch.setattr("src.github_jit.team_catalog.list_teams", _explode)


def _fail_members(world):
    world.monkeypatch.setattr("src.github_jit.team_catalog.all_direct_members", _explode)


def _fail_stage(world):
    world.monkeypatch.setattr(CatalogStore, "stage_items", _explode)


def _fail_publish(world):
    real = CatalogStore.publish_pointer

    def publish(store, **kwargs):
        return _explode() if kwargs["kind"] == "TEAMS" else real(store, **kwargs)

    world.monkeypatch.setattr(CatalogStore, "publish_pointer", publish)


def _fail_import(world):
    world.monkeypatch.setitem(__import__("sys").modules, "src.github_jit.team_catalog", None)


def _fail_status_too(world):
    _fail_list(world)
    real = CatalogStore.record_status

    def record(store, **kwargs):
        return _explode() if kwargs["kind"] == "TEAMS" else real(store, **kwargs)

    world.monkeypatch.setattr(CatalogStore, "record_status", record)


@pytest.mark.parametrize(
    ("break_it", "reason"),
    [
        (_fail_list, "RuntimeError"),
        (_fail_members, "RuntimeError"),
        (_fail_stage, "RuntimeError"),
        (_fail_publish, "RuntimeError"),
        (_fail_import, "ModuleNotFoundError"),
        (_fail_status_too, "RuntimeError"),
    ],
)
def test_team_failure_changes_nothing_else(world, caplog, break_it, reason):
    real_step = world.handler._sync_team_list
    world.monkeypatch.setattr(world.handler, "_sync_team_list", lambda **_: None)
    with caplog.at_level(logging.INFO):
        baseline_result = world.run()
    baseline_rows = _rows(teams=False)
    baseline_lines = _other_lines(caplog)
    assert len(baseline_rows) == 8  # a pointer and a status row per kind and organization
    caplog.clear()
    for item in _store().table.scan()["Items"]:  # the second run starts from the same nothing
        _store().table.delete_item(Key={"pk": item["pk"], "sk": item["sk"]})
    world.monkeypatch.setattr(world.handler, "_sync_team_list", real_step)
    break_it(world)

    with caplog.at_level(logging.INFO):
        result = world.run()

    assert result == baseline_result
    assert _rows(teams=False) == baseline_rows
    assert _other_lines(caplog) == baseline_lines
    assert _lines(caplog, "teams_failed") == [f"github_jit.sync.teams_failed reason={reason}"]
    assert not _published()
    assert TEAM_TOKEN not in caplog.text and "secret-name" not in caplog.text
    assert not any(r.exc_info for r in caplog.records)
    if break_it is not _fail_status_too:
        row = _store().read_status("TEAMS", layout=TEAMS_LAYOUT)
        assert row["last_failure_reason"] == f"unexpected_{reason}"


def _list_refused(world):
    world.github.rest_status = 500


def _walk_refused(world):
    world.github.graphql_status = 500


def _nobody(world):
    world.github.members = {}


def _nothing_listed(world):
    world.github.teams = []


def _not_staged(world):
    world.monkeypatch.setattr(CatalogStore, "stage_items", lambda *a, **k: False)


def _not_advanced(world):
    real = CatalogStore.publish_pointer

    def publish(store, **kwargs):
        return False if kwargs["kind"] == "TEAMS" else real(store, **kwargs)

    world.monkeypatch.setattr(CatalogStore, "publish_pointer", publish)


@pytest.mark.parametrize(
    ("break_it", "reason"),
    [
        (_list_refused, "incomplete_team_list"),
        (_nothing_listed, "incomplete_team_list"),
        (_walk_refused, "incomplete_member_walk"),
        (_nobody, "no_members"),
        (_not_staged, "staging_incomplete"),
        (_not_advanced, "pointer_not_advanced"),
    ],
)
def test_every_run_that_publishes_nothing_says_so_once(world, caplog, break_it, reason):
    break_it(world)

    with caplog.at_level(logging.INFO):
        result = world.run()

    assert result["outcome"] == "completed"
    assert _lines(caplog, "teams_") == [f"github_jit.sync.teams_failed reason={reason}"]
    assert _store().read_status("TEAMS", layout=TEAMS_LAYOUT)["last_failure_reason"] == reason


def _member_pages_time_out(world, times):
    """The first ``times`` requests for the member page never answer."""
    asked = []

    def github(request, timeout):
        if request.full_url == GITHUB_GRAPHQL_URL:
            asked.append(timeout)
            if len(asked) <= times:
                raise TimeoutError("timed out")
        return FakeGitHub()(request, timeout)

    world.github = github
    return asked


def test_one_timeout_on_a_member_page_still_publishes(world, caplog):
    asked = _member_pages_time_out(world, 1)

    with caplog.at_level(logging.INFO):
        world.run()

    assert len(asked) == 2
    assert _published()
    assert not _lines(caplog, "teams_")


def test_two_timeouts_on_a_member_page_publish_nothing(world, caplog):
    world.run()
    before = _published()
    world.monkeypatch.setattr(world.handler, "_now", lambda: NOW + timedelta(minutes=5))
    asked = _member_pages_time_out(world, 2)
    caplog.clear()

    with caplog.at_level(logging.INFO):
        world.run()

    assert len(asked) == 2
    assert _published() == before
    assert _lines(caplog, "teams_") == ["github_jit.sync.teams_failed reason=incomplete_member_walk"]


def test_a_member_page_that_takes_eight_seconds_publishes(world):
    def github(request, timeout):
        if request.full_url == GITHUB_GRAPHQL_URL and timeout < 8:
            raise TimeoutError("timed out")
        return FakeGitHub()(request, timeout)

    world.github = github

    world.run()

    assert _published()


def test_a_published_list_says_nothing_about_failure(world, caplog):
    with caplog.at_level(logging.INFO):
        world.run()

    assert not _lines(caplog, "teams_")
    assert not _lines(caplog, "pinned_team_changed")


def test_the_alarm_strings_are_fixed_and_match_only_their_own_filter(world, caplog):
    """``github_sync_teams_failed`` matches these strings and no other filter does."""
    _list_refused(world)
    with caplog.at_level(logging.INFO):
        world.run()
    world.github = FakeGitHub([row for row in FakeGitHub().teams if row["id"] != 80000035])
    with caplog.at_level(logging.INFO):
        world.run()
        world.run(_Remaining(200, 200, 1))

    mine = [*_lines(caplog, "github_jit.sync.teams_"), *_lines(caplog, "pinned_team_changed")]
    assert "github_jit.sync.teams_failed reason=incomplete_team_list" in mine
    assert "github_jit.sync.pinned_team_changed team_id=80000035" in mine
    assert "github_jit.sync.teams_skipped reason=budget" in mine
    terraform = (Path(__file__).resolve().parents[2] / "infrastructure/terraform/github_jit.tf").read_text()
    patterns = re.findall(r'^\s*pattern\s*=\s*"(.*)"\s*$', terraform, re.M)
    [own] = [p for p in patterns if "github_jit.sync.teams_failed" in p]
    own_terms = re.findall(r'"([^"]+)"', own.replace('\\"', '"'))
    terms = [t for p in patterns if p != own for t in re.findall(r'"([^"]+)"', p.replace('\\"', '"')) or [p]]
    assert "github_jit.sync.refused" in terms
    for line in mine:
        assert [term for term in own_terms if term in line], line
        assert not [term for term in terms if term in line], line


def test_the_sync_token_stays_inside(world, caplog):
    holders = []
    real_step = world.handler._sync_team_list

    def spy(**kwargs):
        holders.append(kwargs["holder"])
        real_step(**kwargs)

    world.monkeypatch.setattr(world.handler, "_sync_team_list", spy)
    with caplog.at_level(logging.DEBUG, logger="src"), caplog.at_level(logging.INFO):
        published = world.run()
        _fail_members(world)
        failed = world.run()

    assert [holder.token for holder in holders] == [TEAM_TOKEN, TEAM_TOKEN]
    assert caplog.records
    for text in (caplog.text, json.dumps(published), json.dumps(failed), repr(holders), str(holders[0])):
        assert TEAM_TOKEN not in text
    assert not any(TEAM_TOKEN in str(value) for value in vars(world.handler).values())
    stored = json.dumps(_store().table.scan()["Items"], default=str)
    assert TEAM_TOKEN not in stored
