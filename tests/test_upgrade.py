import io
import json
import socket
import subprocess
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest

from scripts import upgrade as up


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(socket.socket, "connect", lambda *args: pytest.fail("network"))
    monkeypatch.setattr(up.ops, "_client", lambda *args: pytest.fail("unexpected SDK read"))


def test_notes(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)

    def git(*args):
        subprocess.run(
            [
                "git",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                *args,
            ],
            check=True,
            timeout=10,
            capture_output=True,
        )

    git("init")
    git("commit", "--allow-empty", "-m", "baseline")
    git("tag", "v1.2.3")
    git("commit", "--allow-empty", "-m", "another change")
    git("commit", "--allow-empty", "-m", "<script>@all [x](javascript:alert) \x1b[31m")
    path = tmp_path / "CHANGELOG.md"
    path.write_text("# Changelog\n\n## Unreleased\n\n- old\n")
    assert up.main(["notes"]) == 0
    notes = capsys.readouterr().out
    assert "another change" in notes
    assert "v1.2.4" in notes
    assert "v1.2.3" in notes
    assert not set("<@[\x1b") & set(notes)
    assert "v1" not in path.read_text()
    assert up.main(["notes", "--write"]) == 0
    assert notes.strip() in path.read_text()
    assert up.main(["notes", "--write"]) != 0
    for version in ["v1.2.3", "v1.1.9", "v1.02.4", "v1.2.4-rc", "--all"]:
        assert up.main(["notes", "--version=" + version]) != 0
    git("tag", "v1.2.4")
    assert up.main(["notes", "--version=v1.2.4"]) != 0


SHA = "a" * 40
DIGEST = "sha256:" + "b" * 64
ACCOUNT = "0" * 12
REGION = "us-east-1"
TARGET = ["--account", ACCOUNT, "--region", REGION]


@pytest.fixture
def review():
    return dict(
        commit=SHA,
        digest=DIGEST,
        state_backup="revision-1",
        capacity_ok=True,
        capacity={"main": [50, 2, 2], "api": [35, 5, 5], "unreserved_after": 150},
        reviewed=True,
        providers=[*up.ops.registered_ids(), "github"],
        lanes=["oci", "gcp", "azure"],
    )


def run(tmp_path, action, review, observed=None):
    path = tmp_path / "review.json"
    path.write_text(json.dumps(review))
    args = [action, str(path)]
    if observed is not None:
        fixture = tmp_path / "fixture.json"
        fixture.write_text(json.dumps(observed))
        args += ["--fixture", str(fixture)]
    return up.main(args)


def test_preflight(review, tmp_path, monkeypatch):
    monkeypatch.setattr(up, "git", lambda *args: SHA)
    assert run(tmp_path, "preflight", review) == 0
    assert run(tmp_path, "preflight", dict(review, providers=[])) == 0
    assert run(tmp_path, "preflight", {k: v for k, v in review.items() if k != "providers"}) != 0
    for field, value in dict(
        commit="d" * 40,
        digest="latest",
        state_backup="",
        reviewed=1,
        capacity_ok=False,
        capacity={"main": [50, 48, 2], "api": [35, 5, 5], "unreserved_after": 150},
        providers=None,
        lanes=[],
    ).items():
        assert run(tmp_path, "preflight", dict(review, **{field: value})) != 0


def test_smoke(review, tmp_path):
    functions = up.release.ALL_FUNCTIONS
    review["versions"] = dict.fromkeys(functions, "4")
    observed = dict(
        providers=review["providers"],
        functions={f: dict(version="4", weights={}, digest=DIGEST, ready_sha=SHA) for f in functions},
        integrations=dict.fromkeys([*up.ops.registered_ids(), "github_identity", "github_catalog"], "healthy"),
    )
    assert run(tmp_path, "smoke", review, observed) == 0
    for key, value in dict(version="3", weights={"3": 0.01}, digest="latest", ready_sha=None).items():
        row = observed["functions"][functions[0]]
        old, row[key] = row[key], value
        assert run(tmp_path, "smoke", review, observed) != 0
        row[key] = old
    observed["integrations"].pop("github_identity")
    assert run(tmp_path, "smoke", review, observed) != 0
    observed["integrations"]["github_identity"] = "unknown"
    assert run(tmp_path, "smoke", review, observed) != 0
    review["versions"].pop(functions[0])
    observed["functions"].pop(functions[0])
    observed["integrations"]["github_identity"] = "healthy"
    assert run(tmp_path, "smoke", review, observed) != 0
    with pytest.raises(SystemExit, match="2"):
        run(tmp_path, "smoke", review)


@pytest.fixture
def clients(monkeypatch):
    clients = {service: Mock() for service in ["lambda", "dynamodb", "sts"]}
    for client in clients.values():
        client.meta.region_name = REGION
    clients["sts"].get_caller_identity.return_value = {"Account": ACCOUNT}
    monkeypatch.setattr(up.ops, "_client", clients.__getitem__)
    return clients


@pytest.fixture
def live(tmp_path, review, clients, monkeypatch):
    # Collection can precede this fixture by more than GitHub's freshness window.
    published_at = datetime.now(UTC).isoformat()
    review["versions"] = dict.fromkeys(up.release.ALL_FUNCTIONS, "4")
    path = tmp_path / "review.json"
    path.write_text(json.dumps(review))
    client = clients["lambda"]
    client.get_alias.return_value = {"FunctionVersion": "4"}

    def get_function(FunctionName, Qualifier):
        assert Qualifier == "4"
        env = dict(
            JIT_PROVIDERS="alicloud,aws,tencent",
            FLAG_PROVIDER_AWS_GOV="true",
            FLAG_PROVIDER_GCP="true",
            FLAG_PROVIDER_OCI="true",
            FLAG_PROVIDER_AZURE_PRIMARY="true",
            FLAG_PROVIDER_AZURE_DEV="true",
            FLAG_PROVIDER_AZURE_RESEARCH="true",
            FLAG_GITHUB_JIT_ACCEPT_REQUESTS="false",
            FLAG_GITHUB_JIT_TEAM_REQUESTS="false",
            GITHUB_ORGANIZATIONS="1:example",
            GITHUB_TEAM_ORGANIZATION_ID="",
            AUDIT_LOG_TABLE=up.ops.tables()["audit_log"],
            GITHUB_CATALOG_TABLE=up.ops.tables()["github_catalog"],
            PRIVATE="private",
        )
        for lane in ("gcp", "oci", "azure"):
            env[lane.upper() + "_LANE_FUNCTION_NAME"] = (
                f"arn:aws:lambda:{REGION}:{ACCOUNT}:function:{up.release.PROJECT}-{lane}-lane:live"
            )
        return {
            "Code": {"ResolvedImageUri": "repo@" + DIGEST},
            "Configuration": {"Environment": {"Variables": env}},
        }

    client.get_function.side_effect = get_function
    client.get_function_configuration.return_value = {
        "Environment": {
            "Variables": {
                "FLAG_GITHUB_JIT_WORKERS_ENABLED": "true",
                "FLAG_GITHUB_JIT_TEAM_REQUESTS": "false",
                "GITHUB_ORGANIZATIONS": "1:example",
                "GITHUB_TEAM_ORGANIZATION_ID": "",
            }
        }
    }
    client.invoke.side_effect = lambda **kwargs: {
        "Payload": io.BytesIO(json.dumps(dict(ok=True, git_sha=SHA)).encode())
    }
    monkeypatch.setattr(
        up.ops,
        "account_sync_status",
        lambda: {
            "providers": [
                {"provider": provider, "at": published_at, "status": "completed"}
                for provider in up.ops.registered_ids()
            ]
        },
    )
    db = clients["dynamodb"]
    db.get_item.return_value = {"Item": {"organization_id": {"S": "1"}, "published_at": {"S": published_at}}}
    args = ["smoke", str(path), "--live", *TARGET]

    class Absent(Exception):
        pass

    client.exceptions.ResourceNotFoundException = Absent
    return args, path, client, db, get_function


@pytest.mark.parametrize("field", ["AUDIT_LOG_TABLE", "GITHUB_CATALOG_TABLE"])
def test_wrong_health_table(live, monkeypatch, field):
    args, _, client, db, get_function = live

    def mismatch(**kwargs):
        result = get_function(**kwargs)
        if kwargs["FunctionName"] == f"{up.release.PROJECT}-revoke":
            result["Configuration"]["Environment"]["Variables"][field] = "wrong-table"
        return result

    client.get_function.side_effect = mismatch
    read = Mock(wraps=up.ops.integration_health)
    monkeypatch.setattr(up.ops, "integration_health", read)
    assert up.main(args) != 0
    read.assert_not_called()
    db.get_item.assert_not_called()


def test_idle_lanes(live, review):
    args, path, client, db, get_function = live
    path.write_text(json.dumps(dict(review, providers=[])))
    client.get_function_configuration.side_effect = client.exceptions.ResourceNotFoundException()
    assert up.main(args) != 0

    def idle(**kwargs):
        result = get_function(**kwargs)
        result["Configuration"]["Environment"]["Variables"].update(
            JIT_PROVIDERS="",
            FLAG_PROVIDER_AWS_GOV="false",
            FLAG_PROVIDER_OCI="false",
            FLAG_PROVIDER_GCP="false",
            FLAG_PROVIDER_AZURE_PRIMARY="false",
            FLAG_PROVIDER_AZURE_DEV="false",
            FLAG_PROVIDER_AZURE_RESEARCH="false",
        )
        return result

    client.get_function.side_effect = idle
    assert up.main(args) == 0
    db.get_item.assert_not_called()


def test_github_freshness_window(live, monkeypatch):
    args, _, _, db, _ = live
    published = datetime.fromisoformat(db.get_item.return_value["Item"]["published_at"]["S"])
    clock = Mock()
    monkeypatch.setattr(up, "datetime", clock)
    clock.now.return_value = published + timedelta(minutes=15)
    assert up.main(args) == 0
    clock.now.return_value += timedelta(seconds=1)
    assert up.main(args) != 0


def test_live(live, review, capsys):
    args, path, client, db, get_function = live
    assert up.main(args) == 0
    assert all(json.loads(c.kwargs["Payload"]) == {"action": "readiness"} for c in client.invoke.call_args_list)
    db.scan.assert_not_called()
    assert client.invoke.call_count == len(review["versions"])
    for omitted in ["tencent", "github", "aws-gov", "azure-primary", "azure-dev", "azure-research"]:
        path.write_text(json.dumps(dict(review, providers=[p for p in review["providers"] if p != omitted])))
        assert up.main(args) != 0
    path.write_text(json.dumps(review))

    def drift(**kwargs):
        function = get_function(**kwargs)
        if kwargs["FunctionName"] == up.release.API:
            function["Configuration"]["Environment"]["Variables"]["JIT_PROVIDERS"] = "alicloud,aws"
        return function

    client.get_function.side_effect = drift
    assert up.main(args) != 0
    client.get_function.side_effect = get_function

    client.get_function_configuration.side_effect = client.exceptions.ResourceNotFoundException()
    assert up.main(args) != 0
    path.write_text(json.dumps(dict(review, providers=[p for p in review["providers"] if p != "github"])))
    assert up.main(args) == 0
    client.get_function_configuration.side_effect = RuntimeError("private")
    assert up.main(args) != 0
    client.get_function_configuration.side_effect = None
    path.write_text(json.dumps(review))
    db.get_item.return_value = {}
    assert up.main(args) != 0
    client.invoke.side_effect = RuntimeError("private")
    assert up.main(args) != 0
    output = capsys.readouterr()
    assert "private" not in output.out + output.err


def test_restore(tmp_path, clients):
    restored_at = datetime(2026, 1, 1, tzinfo=UTC)
    db = clients["dynamodb"]
    name = up.ops.tables()["access_requests"]
    prefix = f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/"
    source = dict(
        TableArn=prefix + name,
        KeySchema=[dict(AttributeName="id", KeyType="HASH")],
        AttributeDefinitions=[dict(AttributeName="id", AttributeType="S")],
    )
    summary = dict(SourceTableArn=source["TableArn"], RestoreInProgress=False, RestoreDateTime=restored_at)
    target = dict(source, TableStatus="ACTIVE", TableArn=prefix + "recovery-test", RestoreSummary=summary)
    db.describe_table.side_effect = lambda TableName: {"Table": source if TableName == name else target}
    key = {"id": {"S": "synthetic"}}
    db.get_item.return_value = {"Item": key}
    path = tmp_path / "key.json"
    path.write_text(json.dumps(key))
    args = ["restore", "access_requests", "recovery-test", restored_at.isoformat(), str(path), "--live", *TARGET]
    for index, value in [(2, name), (2, "recovery-other"), (-1, "us-west-2"), (-3, "1" * 12)]:
        bad = args.copy()
        bad[index] = value
        assert up.main(bad) != 0
    db.get_item.assert_not_called()
    assert up.main(args) == 0
    assert db.get_item.call_args.kwargs["TableName"] == "recovery-test"
    for row, field, value in [
        (summary, "RestoreInProgress", True),
        (summary, "SourceTableArn", prefix + "other"),
        (summary, "RestoreDateTime", None),
        (target, "KeySchema", []),
        (target, "TableStatus", "CREATING"),
    ]:
        old, row[field] = row[field], value
        assert up.main(args) != 0
        row[field] = old
    db.get_item.return_value = {}
    assert up.main(args) != 0


@pytest.mark.parametrize(
    "flag", ["FLAG_PROVIDER_AZURE_PRIMARY", "FLAG_PROVIDER_AZURE_DEV", "FLAG_PROVIDER_AZURE_RESEARCH"]
)
def test_azure_lane_flags_match_shared(live, flag):
    args, _, client, _, get_function = live

    def drift(**kwargs):
        result = get_function(**kwargs)
        if kwargs["FunctionName"].endswith("-azure-lane"):
            result["Configuration"]["Environment"]["Variables"][flag] = "false"
        return result

    client.get_function.side_effect = drift
    assert up.main(args) != 0


def test_team_publication_required(live):
    args, _, client, db, get_function = live
    team = dict(FLAG_GITHUB_JIT_TEAM_REQUESTS="true", GITHUB_TEAM_ORGANIZATION_ID="1")
    client.get_function_configuration.return_value["Environment"]["Variables"].update(team)

    def enabled(**kwargs):
        result = get_function(**kwargs)
        result["Configuration"]["Environment"]["Variables"].update(team)
        return result

    client.get_function.side_effect = enabled
    assert up.main(args) == 0
    db.get_item.side_effect = lambda **kw: {} if kw["Key"]["sk"]["S"] == "TEAMS#1" else db.get_item.return_value
    assert up.main(args) != 0
