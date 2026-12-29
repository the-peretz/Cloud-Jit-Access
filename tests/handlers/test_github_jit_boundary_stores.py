"""The boundary's GitHub stores are built once per environment; the bundle is not.

``Deps.now`` is captured when the bundle is built, and ``preflight`` reads it,
so caching the bundle would freeze the clock for every later request. Only the
stateless stores underneath are cached, keyed on the env values they were built
from.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from src.handlers import github_jit

_ENV = {
    "AWS_REGION": "us-east-1",
    "GITHUB_ORGANIZATIONS": "4242:acmesecurity",
    "GITHUB_CATALOG_TABLE": "gh-catalog",
    "GITHUB_AUTHORITY_TABLE": "gh-authority",
    "GITHUB_AUTHORITY_AUDIT_TABLE": "gh-authority-audit",
    "EVIDENCE_REPLAY_TABLE": "gh-replay",
    "GITHUB_ENTITLEMENTS_TABLE": "gh-entitlements",
}


@pytest.fixture
def boundary_env(monkeypatch):
    for name, value in _ENV.items():
        monkeypatch.setenv(name, value)


def _count_aws_construction(monkeypatch) -> dict:
    import boto3

    counts = {"client": 0, "resource": 0}
    real_client, real_resource = boto3.client, boto3.resource

    def client(*args, **kwargs):
        counts["client"] += 1
        return real_client(*args, **kwargs)

    def resource(*args, **kwargs):
        counts["resource"] += 1
        return real_resource(*args, **kwargs)

    monkeypatch.setattr(boto3, "client", client)
    monkeypatch.setattr(boto3, "resource", resource)
    return counts


def test_a_second_bundle_in_the_same_environment_builds_no_aws_clients(boundary_env, monkeypatch):
    # Both bundles warmed first: the email-surface pair behind web_boundary_deps is built on its first
    # use, and only leaked across tests (a pre-existing order dependence) when it was not warmed here.
    github_jit.boundary_deps()
    github_jit.web_boundary_deps()
    counts = _count_aws_construction(monkeypatch)

    github_jit.boundary_deps()
    github_jit.web_boundary_deps()

    assert counts == {"client": 0, "resource": 0}, (
        "boundary_deps()/web_boundary_deps() rebuilt boto3 objects per request -- "
        "3 resources + 2 clients on the Slack ack path every time"
    )


def test_each_bundle_carries_its_own_clock(boundary_env, monkeypatch):
    ticks = iter([datetime(2026, 9, 23, 12, 0, tzinfo=UTC), datetime(2026, 9, 23, 12, 5, tzinfo=UTC)])

    class _Clock:
        @staticmethod
        def now(tz=None):
            return next(ticks)

    monkeypatch.setattr(github_jit, "datetime", _Clock)

    first = github_jit.boundary_deps()
    second = github_jit.boundary_deps()

    assert first is not second
    assert first.now != second.now, "a cached bundle freezes preflight's clock"


def test_the_store_cache_is_keyed_on_the_environment(boundary_env, monkeypatch):
    github_jit.boundary_deps()
    counts = _count_aws_construction(monkeypatch)

    monkeypatch.setenv("GITHUB_AUTHORITY_TABLE", "another-authority-table")
    github_jit.boundary_deps()

    assert counts["resource"] >= 1, "a different table name must get its own store, never a stale one"


def test_the_entitlement_reader_builds_its_store_once(boundary_env, monkeypatch):
    from src.github_jit import entitlement_store

    built = []

    class _Store:
        def __init__(self, **kwargs):
            built.append(kwargs)

        def read_baseline_for_action(self, key):
            return None

    monkeypatch.setattr(entitlement_store, "EntitlementStore", _Store)
    read = github_jit._production_entitlement_reader("us-east-1")

    read(organization_id="4242", repository_id="1", github_user_id="7")
    read(organization_id="4242", repository_id="1", github_user_id="8")

    assert built == [{"table_name": "gh-entitlements", "region_name": "us-east-1"}]
