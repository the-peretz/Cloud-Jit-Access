import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock

import pytest

from scripts import operations as ops
from src.core.provider_catalog import registered_ids

NOW = datetime(2026, 1, 2, tzinfo=UTC)
FLAG = "platform.kill_switch_selftest"


def test_health_is_fresh_scoped_and_redacted(monkeypatch):
    monkeypatch.setenv("GITHUB_ORGANIZATIONS", "1:example")
    rows = [
        dict(provider="aws", at=NOW.isoformat(), status="completed", details={"token": "private"}),
        dict(provider="oci", at=NOW.isoformat(), status="failed"),
        dict(provider="gcp", at=(NOW - timedelta(hours=8)).isoformat(), status="completed"),
        dict(provider="aws-gov", at="private", status="completed"),
    ]
    monkeypatch.setattr(ops, "account_sync_status", lambda: {"providers": rows})
    client = Mock()
    client.get_item.return_value = {"Item": {"organization_id": {"S": "1"}, "published_at": {"S": NOW.isoformat()}}}
    read = Mock(
        side_effect=[
            {"ok": True, "kill_switch_selftest": False, "extra": "private"},
            {"ok": False},
            RuntimeError("private"),
            {},
            {"ok": "true"},
            {},
        ]
    )
    monkeypatch.setattr(ops.observe, "readiness_of", read)
    result = ops.health(client, Mock(), NOW)
    assert set(result["sync"]) == set(registered_ids())
    assert {key: v["status"] for key, v in result["sync"].items()} == {
        "aws": "healthy",
        "oci": "failed",
        "gcp": "stale",
        "aws-gov": "unknown",
        "tencent": "unknown",
        "alicloud": "unknown",
        "azure-primary": "unknown",
        "azure-dev": "unknown",
        "azure-research": "unknown",
    }
    assert result["github_catalog"]["status"] == "healthy"
    first, second, *others = result["readiness"].values()
    assert first == {"status": "healthy", "selftest": False}
    assert second["status"] == "failed"
    assert all(row["status"] == "unknown" for row in others)
    assert "private" not in json.dumps(result)


def test_unavailable(monkeypatch):
    monkeypatch.setattr(ops, "account_sync_status", Mock(side_effect=RuntimeError("private")))
    client = Mock()
    client.get_item.side_effect = RuntimeError("private")
    result = ops.health(client, client, NOW)
    assert all(row["status"] == "unknown" for row in result["sync"].values())
    assert result["github_catalog"]["status"] == "unknown"
    assert "private" not in json.dumps(result)


@pytest.mark.parametrize("action", ["kill", "unkill"])
def test_change_requires_matching_confirmation(action, monkeypatch, capsys):
    write = Mock(return_value={"by": "private"})
    announce = Mock(return_value=False)
    monkeypatch.setattr(ops.switch, action, write)
    monkeypatch.setattr(ops.switch, "announce", announce)
    args = [action, FLAG, "--reason", "incident"] if action == "kill" else [action, FLAG]
    sts = Mock()
    sts.get_caller_identity.return_value = {"Account": "0" * 12}
    db = Mock()
    db.meta.region_name = "us-east-1"
    monkeypatch.setattr(ops, "_client", lambda name: sts if name == "sts" else db)
    confirmed = ["--confirm", action + ":" + FLAG]
    for account, region in [("1" * 12, "us-east-1"), ("0" * 12, "us-west-2")]:
        assert ops.main(args + confirmed + ["--account", account, "--region", region]) != 0
    args += ["--account", "0" * 12, "--region", "us-east-1"]
    for confirmation in [[], ["--confirm", "kill:provider.oci"]]:
        assert ops.main(args + confirmation) != 0
    with monkeypatch.context() as overrides:
        overrides.setenv("KILL_SWITCHES_TABLE", "arn:aws:dynamodb:us-west-2:" + "1" * 12 + ":table/private")
        assert ops.main(args + confirmed) != 0
    announce.assert_not_called()
    write.assert_not_called()
    assert ops.main(args + ["--confirm", action + ":" + FLAG]) == 0
    write.assert_called_once()
    announce.assert_called_once_with(write.return_value)
    output = capsys.readouterr()
    assert "private" not in output.out + output.err
    assert "NOT ANNOUNCED" in output.err


def test_terraform_backup_coverage(monkeypatch):
    monkeypatch.setenv(
        "TF_VAR_access_reviews", '{"reviewers":{"Reviewer":{"email":"r@example.org","slack_id":"UABC"}}}'
    )
    monkeypatch.delenv("ACCESS_REVIEWS_TABLE", raising=False)
    tables = set()
    for file in Path("infrastructure/terraform").glob("*.tf"):
        for name, block in re.findall(r'resource "aws_dynamodb_table" "(\w+)" \{(.*?)\n\}', file.read_text(), re.S):
            tables.add(name)
            assert re.search(r"point_in_time_recovery\s*\{\s*enabled\s*=\s*true", block), name
    assert tables == set(ops.tables())


@pytest.mark.parametrize("setting", [None, "", " null "])
def test_reviews_disabled_excludes_backup_and_restore(setting, monkeypatch):
    monkeypatch.delenv("ACCESS_REVIEWS_TABLE", raising=False)
    monkeypatch.delenv("TF_VAR_access_reviews", raising=False)
    if setting is not None:
        monkeypatch.setenv("TF_VAR_access_reviews", setting)
    assert "access_reviews" not in ops.tables()
    with pytest.raises(SystemExit) as error:
        ops.main(
            [
                "restore-plan",
                "access_reviews",
                "recovery-test",
                NOW.isoformat(),
                "--account",
                "1" * 12,
                "--region",
                "us-east-1",
            ]
        )
    assert error.value.code == 2


def test_review_backup_and_restore_use_terraform_name(monkeypatch, capsys):
    monkeypatch.delenv("ACCESS_REVIEWS_TABLE", raising=False)
    monkeypatch.setenv("TF_VAR_project_name", "fixture")
    monkeypatch.delenv("JIT_RELEASE_PROJECT", raising=False)
    monkeypatch.setenv(
        "TF_VAR_access_reviews", '{"reviewers":{"Reviewer":{"email":"r@example.org","slack_id":"UABC"}}}'
    )
    assert ops.tables()["access_reviews"] == "fixture-access-reviews"
    report = {"access_reviews": {"status": "ENABLED", "earliest": NOW.isoformat(), "latest": NOW.isoformat()}}
    assert "--source-table-name fixture-access-reviews" in ops.restore_plan(
        "access_reviews", "recovery-test", NOW, report
    )
    client = Mock()
    monkeypatch.setattr(ops, "_client", lambda service: client)
    assert ops.main(["backups"]) == 0
    assert "access_reviews" in json.loads(capsys.readouterr().out)
    client.describe_continuous_backups.assert_any_call(TableName="fixture-access-reviews")
    monkeypatch.delenv("TF_VAR_access_reviews")
    monkeypatch.setenv("ACCESS_REVIEWS_TABLE", "custom-access-reviews")
    assert ops.tables()["access_reviews"] == "custom-access-reviews"
    monkeypatch.setenv("ACCESS_REVIEWS_TABLE", "arn:aws:dynamodb:us-east-1:" + "1" * 12 + ":table/private")
    client.reset_mock()
    assert ops.main(["backups"]) == 1
    client.describe_continuous_backups.assert_not_called()
    with pytest.raises(ValueError):
        ops.restore_plan("access_reviews", "recovery-test", NOW, report)


def test_inventory_and_restore_only_to_new_isolated_table():
    client = Mock()
    client.describe_continuous_backups.side_effect = [
        RuntimeError("private"),
        {
            "ContinuousBackupsDescription": {
                "PointInTimeRecoveryDescription": {
                    "PointInTimeRecoveryStatus": "ENABLED",
                    "EarliestRestorableDateTime": NOW - timedelta(days=1),
                    "LatestRestorableDateTime": NOW,
                }
            }
        },
    ]
    inventory = ops.inventory(client, {"accounts": "a", "config": "b"})
    assert inventory["accounts"]["status"] == "unknown"
    assert inventory["config"]["status"] == "ENABLED"
    assert "private" not in json.dumps(inventory)
    for target in ["CloudAccess-Config", "recovery-test;bad", "active"]:
        with pytest.raises(ValueError):
            ops.restore_plan("config", target, NOW, inventory)
    for when in [NOW + timedelta(seconds=1), NOW - timedelta(days=2)]:
        with pytest.raises(ValueError):
            ops.restore_plan("config", "recovery-test", when, inventory)
    with pytest.raises(ValueError):
        ops.restore_plan("accounts", "recovery-test", NOW, inventory)
    command = ops.restore_plan("config", "recovery-test", NOW, inventory)
    assert "--target-table-name recovery-test" in command
    assert "restore-table-to-point-in-time" in command
    client.restore_table_to_point_in_time.assert_not_called()


@pytest.mark.parametrize("provider", registered_ids())
@pytest.mark.parametrize("scenario", ["valid", "throttle", "partial"])
def test_provider_sync_drill(provider, scenario, monkeypatch):
    """Use real orchestration, stage ordering, publication gate and failure classification."""
    from src.services import sync
    from src.services.providers.errors import ProviderOperationFailed

    clients = {key: Mock() for key in registered_ids()}
    for key, client in clients.items():
        client.list_accounts.return_value = [{"account_id": "fixture-" + key}]
        client.list_users.return_value = []
    if scenario == "throttle":
        clients[provider].list_accounts.side_effect = ProviderOperationFailed(
            provider, "list_accounts", "RateLimit", "429"
        )

    def persist(key, accounts):
        if key == provider and scenario == "partial":
            raise TimeoutError
        return {"added": len(accounts), "updated": 0, "deleted": 0}

    def stub(name, **kwargs):
        mock = Mock(**kwargs)
        monkeypatch.setattr(sync, name, mock)
        return mock

    stub("is_enabled_entry", return_value=True)
    stub("is_enabled", side_effect=lambda key: key == sync.PROJECTION_FLAG)
    stub("get_provider", side_effect=clients.__getitem__)
    stub("sync_users", return_value={"upserted": 0, "deleted": 0})
    stub("_sync_sandbox_pool", return_value=(frozenset(), []))
    stub("sync_aws_permission_sets", return_value={})
    stub("get_config_value", return_value={})
    monkeypatch.setattr(sync, "LANE_ROLE_CATALOG_APPLIERS", {key: Mock() for key in sync.LANE_ROLE_CATALOG_APPLIERS})
    writes = stub("sync_accounts", side_effect=persist)
    published = stub("publish_picker_projection")
    skipped = stub("note_publication_skipped")
    emitted = stub("_emit_sync_audit")
    sync.sync_accounts_for_all_providers()

    events = {key: (action, details) for action, key, details in (c.args for c in emitted.call_args_list)}
    assert set(events) == set(clients)
    expected = set(clients)
    if scenario != "valid":
        expected.remove(provider)
        action, details = events[provider]
        assert action == "sync.failed" and details["stage"] == "accounts"
        skipped.assert_called_once_with(provider, "stage_failed")
        if scenario == "throttle":
            assert details["error_code"] == "429"
            assert provider not in {c.args[0] for c in writes.call_args_list}
    assert all(events[key][0] == "sync.completed" for key in expected)
    assert {c.args[0] for c in published.call_args_list} == expected
    clients[provider].list_accounts.assert_called_once()


def test_switch_snapshot_refuses_partial_results():
    db = Mock()
    db.scan.return_value = {"Items": [{"flag_name": {"S": FLAG}, "killed": {"BOOL": True}, "reason": {"S": "private"}}]}
    assert ops.switch_snapshot(db) == {"status": "observed", "killed": [FLAG]}
    db.scan.return_value["LastEvaluatedKey"] = {"flag_name": {"S": "private"}}
    assert ops.switch_snapshot(db) == {"status": "unknown"}


def test_active_recovery_name_is_refused(monkeypatch):
    monkeypatch.setenv("ACCOUNTS_TABLE", "recovery-test")
    report = {"config": {"status": "ENABLED", "earliest": NOW.isoformat(), "latest": NOW.isoformat()}}
    with pytest.raises(ValueError):
        ops.restore_plan("config", "recovery-test", NOW, report)


@pytest.mark.parametrize(
    "project,main",
    [("JIT_RELEASE_PROJECT", "JIT_RELEASE_MAIN"), ("TF_VAR_project_name", "TF_VAR_main_lambda_function_name")],
)
def test_custom_deployment_readiness(project, main, monkeypatch):
    monkeypatch.setenv(project, "fixture")
    monkeypatch.setenv(main, "entrypoint")
    monkeypatch.setattr(ops, "account_sync_status", lambda: {"providers": []})
    read = Mock(return_value={"ok": True, "kill_switch_selftest": True})
    monkeypatch.setattr(ops.observe, "readiness_of", read)
    expected = (
        "entrypoint",
        "fixture-revoke",
        "fixture-api",
        "fixture-agent-vend",
        "fixture-grant-worker",
        "fixture-slack-boundary",
    )
    result = ops.health(Mock(), Mock(), NOW)
    assert tuple(result["readiness"]) == expected
    assert ops.tables()["boundary_api_keys"] == "fixture-boundary-api-keys"
    read.reset_mock()
    assert ops.observe.main(["--expect", "true"], client=Mock()) == 0
    assert tuple(call.args[1] for call in read.call_args_list) == tuple(sorted(expected))


def test_restore_refuses_arn_source_and_active_alias(monkeypatch):
    monkeypatch.setenv("CONFIG_TABLE", "arn:aws:dynamodb:us-west-2:" + "1" * 12 + ":table/recovery-test")
    report = {
        key: {"status": "ENABLED", "earliest": NOW.isoformat(), "latest": NOW.isoformat()}
        for key in ("accounts", "config")
    }
    for key in report:
        with pytest.raises(ValueError):
            ops.restore_plan(key, "recovery-test", NOW, report)


def test_github_publications_check_each_org_and_team(monkeypatch):
    monkeypatch.setenv("GITHUB_ORGANIZATIONS", "1:example,2:secondary")
    monkeypatch.setenv("GITHUB_TEAM_ORGANIZATION_ID", "2")
    seen = []

    def read(**kwargs):
        key = kwargs["Key"]["sk"]["S"]
        seen.append(key)
        kind, org = key.split("#")
        at = NOW - timedelta(minutes=16 if key == "CATALOG#2" else 0)
        return {
            "Item": {"organization_id": {"S": "1" if kind == "TEAMS" else org}, "published_at": {"S": at.isoformat()}}
        }

    db = Mock()
    db.get_item.side_effect = read
    result = ops.integration_health(db, NOW, providers=[], github=True)
    assert seen == ["CATALOG#1", "CATALOG#2", "IDENTITY#1", "IDENTITY#2", "TEAMS#2"]
    assert result["github_catalog"]["status"] == "stale"
    assert result["github_identity"]["status"] == "healthy"
    assert result["github_teams"]["status"] == "unknown"
