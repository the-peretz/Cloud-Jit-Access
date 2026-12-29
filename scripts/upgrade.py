"""Prepare release notes and verify platform promotion or isolated recovery. No deployment or cloud writes."""

import json
import os
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from scripts import operations as ops
from scripts import release, validation
from scripts.version import semver
from src.core.provider_catalog import all_providers

LANE_PROVIDERS = {entry.id: entry.lane for entry in all_providers() if entry.lane}


def require(ok):
    if not ok:
        raise ValueError("Missing or inconsistent evidence")


def git(*args):
    return (
        subprocess.run(
            ["git", "--no-replace-objects", *args],
            check=True,
            capture_output=True,
            timeout=30,
            env={**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"},
        )
        .stdout.decode(errors="replace")
        .rstrip("\n")
    )


def notes(args):
    require(git("rev-parse", "--is-shallow-repository") == "false")
    tags = git("tag", "--list", "v*").splitlines()
    base = max(tags, key=semver, default=None)
    previous = semver(base) if base else (0, 0, 0)
    major, minor, patch = previous
    version = args.version if args.version is not None else f"v{major}.{minor}.{patch + 1}"
    require(semver(version) > previous)
    head = git("rev-parse", "HEAD")
    if base:
        git("merge-base", "--is-ancestor", "refs/tags/" + base, head)
    history = git(
        "log", "--no-show-signature", "--format=%H%x00%s", "-z", f"refs/tags/{base}..{head}" if base else head
    )
    require(history)
    fields = history.removesuffix("\0").split("\0")
    lines = [f"## {version}", "", f"Since {base or 'initial import'} through {head}", ""]
    for sha, subject in zip(fields[::2], fields[1::2], strict=True):
        require(re.fullmatch("[0-9a-f]{40}", sha))
        clean = re.sub(r"[^a-zA-Z0-9 ,+-]+", " ", subject).strip()[:120]
        lines.append(f"- {clean or 'Change'} (`{sha[:12]}`)")
    record = "\n".join(lines)
    path = Path("CHANGELOG.md")
    require(not path.is_symlink())
    original = path.read_text()
    for tag in re.findall(r"^## (v\S+)", original, re.M):
        require(semver(tag) < semver(version))
    if args.write:
        marker = "## Unreleased\n"
        require(original.count(marker) == 1)
        updated = original.replace(marker, marker + "\n" + record + "\n")
        path.write_text(updated)
    print(record)


def load(path):
    def unique(pairs):
        data = dict(pairs)
        require(len(data) == len(pairs))
        return data

    return json.loads(Path(path).read_text(), object_pairs_hook=unique)


def review(record):
    require(re.fullmatch("[a-f0-9]{40}", record["commit"]))
    require(re.fullmatch("sha256:[a-f0-9]{64}", record["digest"]))
    require(record["reviewed"] is True and record["capacity_ok"] is True)
    require(re.fullmatch("[A-Za-z0-9_.-]{1,1024}", record["state_backup"]))
    capacity = record["capacity"]
    for name in ("main", "api"):
        values = capacity[name]
        require(isinstance(values, list) and all(type(n) is int for n in values) and validation.fits(*values))
    require(type(capacity["unreserved_after"]) is int and capacity["unreserved_after"] > 100)
    providers = record["providers"]
    lanes = record["lanes"]
    require(isinstance(providers, list) and len(set(providers)) == len(providers))
    require(set(providers) <= set(ops.registered_ids()) | {"github"})
    require(isinstance(lanes, list) and len(set(lanes)) == len(lanes))
    required = {LANE_PROVIDERS[key] for key in providers if key in LANE_PROVIDERS}
    require(required <= set(lanes) <= set(LANE_PROVIDERS.values()))
    functions = set(ops.observe.configured_functions())
    functions.update(f"{release.PROJECT}-{lane}-lane" for lane in lanes)
    require(len(functions) == 6 + len(lanes) and functions <= set(release.ALL_FUNCTIONS))
    integrations = set(providers) - {"github"}
    if "github" in providers:
        integrations.update(["github_catalog", "github_identity"])
    return functions, integrations


def enabled(env, flag):
    require(env[flag] in ("true", "false"))
    return env[flag] == "true"


def deployed_providers(client, settings, args, versions):
    """Match Terraform's six shared environments and separately gated GitHub authority."""
    active = None
    for name in ops.observe.configured_functions():
        env = settings[name]
        base = env["JIT_PROVIDERS"]
        providers = set(base.split(",")) if base else set()
        require(providers <= {"aws", "tencent", "alicloud"} and base == ",".join(sorted(providers)))
        for key in ("aws-gov", *LANE_PROVIDERS):
            if enabled(env, "FLAG_PROVIDER_" + key.upper().replace("-", "_")):
                providers.add(key)
        require(active is None or providers == active)
        active = providers
    for lane in set(LANE_PROVIDERS.values()):
        function = f"{release.PROJECT}-{lane}-lane"
        arn = f"arn:aws:lambda:{args.region}:{args.account}:function:{function}:live" if function in versions else ""
        for role in ("grant-worker", "revoke"):
            require(settings[f"{release.PROJECT}-{role}"][lane.upper() + "_LANE_FUNCTION_NAME"] == arn)
        if function in versions:
            for key, target in LANE_PROVIDERS.items():
                if target == lane:
                    flag = "FLAG_PROVIDER_" + key.upper().replace("-", "_")
                    require(enabled(settings[function], flag) == (key in active))

    # Terraform creates this unqualified worker only when enabled, even with intake closed.
    accepting = enabled(settings[release.BOUNDARY], "FLAG_GITHUB_JIT_ACCEPT_REQUESTS")
    boundary = settings[release.BOUNDARY]
    teams = enabled(boundary, "FLAG_GITHUB_JIT_TEAM_REQUESTS")
    try:
        authority = client.get_function_configuration(FunctionName=f"{release.PROJECT}-github-authority")
    except client.exceptions.ResourceNotFoundException:
        require(not accepting and not teams)
    else:
        env = authority["Environment"]["Variables"]
        require(enabled(env, "FLAG_GITHUB_JIT_WORKERS_ENABLED"))
        require(enabled(env, "FLAG_GITHUB_JIT_TEAM_REQUESTS") == teams)
        for key in ("GITHUB_ORGANIZATIONS", "GITHUB_TEAM_ORGANIZATION_ID"):
            require(env[key] == boundary[key])
        require(not teams or bool(env["GITHUB_TEAM_ORGANIZATION_ID"]))
        active.add("github")
    return sorted(active)


def observe(args, versions, integrations, expected_providers):
    tables = ops.tables()
    ops._require_local_tables(tables.values())
    ops._verify_target(args)
    client = ops._client("lambda")
    require(client.meta.region_name == args.region)
    evidence = {}
    settings = {}
    for name in sorted(versions):
        alias = client.get_alias(FunctionName=name, Name=release.ALIAS)
        version = release.lambda_version(alias["FunctionVersion"])
        require(version == versions[name] and alias.get("RoutingConfig", {}).get("AdditionalVersionWeights", {}) == {})
        function = client.get_function(FunctionName=name, Qualifier=version)
        variables = function["Configuration"]["Environment"]["Variables"]
        if name in (release.BOUNDARY, f"{release.PROJECT}-revoke"):
            require(variables["AUDIT_LOG_TABLE"] == tables["audit_log"])
            require(variables["GITHUB_CATALOG_TABLE"] == tables["github_catalog"])
        settings[name] = {
            key: variables[key]
            for key in (
                "JIT_PROVIDERS",
                "FLAG_PROVIDER_AWS_GOV",
                *("FLAG_PROVIDER_" + provider.upper().replace("-", "_") for provider in LANE_PROVIDERS),
                "FLAG_GITHUB_JIT_ACCEPT_REQUESTS",
                "FLAG_GITHUB_JIT_TEAM_REQUESTS",
                "GITHUB_ORGANIZATIONS",
                "GITHUB_TEAM_ORGANIZATION_ID",
                *(lane.upper() + "_LANE_FUNCTION_NAME" for lane in set(LANE_PROVIDERS.values())),
            )
            if key in variables
        }
        image = function["Code"]["ResolvedImageUri"]
        require("@" in image)
        evidence[name] = dict(
            version=version,
            weights=alias.get("RoutingConfig", {}).get("AdditionalVersionWeights", {}),
            digest=image.rsplit("@", 1)[1],
            ready_sha=release.readiness_sha(client, function=name, qualifier=release.ALIAS, require_ok=True),
        )
    providers = deployed_providers(client, settings, args, versions)
    require(providers == sorted(expected_providers))
    health = ops.integration_health(
        ops._client("dynamodb"),
        datetime.now(UTC),
        providers=integrations.intersection(ops.registered_ids()),
        github="github_identity" in integrations,
        github_settings=settings[release.BOUNDARY],
    )
    if "github_teams" in health:
        require(health["github_teams"]["status"] == "healthy")
    statuses = {key: (health if key.startswith("github_") else health["sync"])[key]["status"] for key in integrations}
    return dict(functions=evidence, integrations=statuses, providers=providers)


def smoke(args, record, functions, integrations):
    versions = record["versions"]
    require(set(versions) == functions)
    for version in versions.values():
        require(release.lambda_version(version) == version)
    if args.live:
        observed = observe(args, versions, integrations, record["providers"])
    else:
        observed = load(args.fixture)
        require(sorted(observed["providers"]) == sorted(record["providers"]))
    require(set(observed["functions"]) == functions)
    for name, version in versions.items():
        row = observed["functions"][name]
        require(row["version"] == version and row["weights"] == {})
        require(row["digest"] == record["digest"] and row["ready_sha"] == record["commit"])
    require(all(observed["integrations"][key] == "healthy" for key in integrations))
    print("Live smoke passed. Review alarms before reopening." if args.live else "Offline fixture passed only.")


def schema(table):
    keys = {item["KeyType"]: item["AttributeName"] for item in table["KeySchema"]}
    attrs = {a["AttributeName"]: a["AttributeType"] for a in table["AttributeDefinitions"]}
    require("HASH" in keys and set(keys.values()) <= attrs.keys())
    indexes = {}
    for kind in ("GlobalSecondaryIndexes", "LocalSecondaryIndexes"):
        for index in table.get(kind, []):
            if kind == "GlobalSecondaryIndexes":
                require(index["IndexStatus"] == "ACTIVE")
            indexes[kind, index["IndexName"]] = (index["KeySchema"], index["Projection"])
    return keys, attrs, indexes


def restore(args):
    names = ops.tables()
    ops._require_local_tables(names.values())
    require(re.fullmatch("recovery-[a-z0-9-]{3,80}", args.target) and args.target not in names.values())
    require(args.at.tzinfo)
    ops._verify_target(args)
    db = ops._client("dynamodb")
    prefix = f"arn:aws:dynamodb:{args.region}:{args.account}:table/"
    source = db.describe_table(TableName=names[args.table])["Table"]
    copy = db.describe_table(TableName=args.target)["Table"]
    require(source["TableArn"] == prefix + names[args.table] and copy["TableArn"] == prefix + args.target)
    provenance = copy["RestoreSummary"]
    require(provenance["SourceTableArn"] == source["TableArn"] and provenance["RestoreDateTime"] == args.at)
    require(copy["TableStatus"] == "ACTIVE" and provenance["RestoreInProgress"] is False)
    expected = schema(source)
    require(expected == schema(copy))
    key = load(args.key)
    require(set(key) == set(expected[0].values()))
    projection = {f"#k{i}": field for i, field in enumerate(key)}
    result = db.get_item(
        TableName=args.target,
        Key=key,
        ConsistentRead=True,
        ProjectionExpression=", ".join(projection),
        ExpressionAttributeNames=projection,
    )
    require(result["Item"] == key)
    print("Isolated restore and sample verified.")


def main(argv=None):
    parser = ops.OperatorParser(description=__doc__, allow_abbrev=False)
    subs = parser.add_subparsers(required=True, dest="action")
    cmd = subs.add_parser("notes", allow_abbrev=False, help="preview next patch from local release tags")
    cmd.add_argument("--version", help="override with a higher vMAJOR.MINOR.PATCH")
    cmd.add_argument("--write", action="store_true", help="insert into local CHANGELOG.md")
    subs.add_parser("preflight", help="verify reviewed record against HEAD").add_argument("record")
    cmd = subs.add_parser("smoke", allow_abbrev=False, help="compare approved versions with fixture or live reads")
    cmd.add_argument("record")
    mode = cmd.add_mutually_exclusive_group(required=True)
    mode.add_argument("--fixture")
    mode.add_argument("--live", action="store_true")
    cmd.add_argument("--account")
    cmd.add_argument("--region")
    cmd = subs.add_parser("restore", allow_abbrev=False, help="verify PITR and one known key")
    cmd.add_argument("table", choices=sorted(ops.tables()))
    cmd.add_argument("target")
    cmd.add_argument("at", type=datetime.fromisoformat)
    cmd.add_argument("key", help="private JSON file containing a DynamoDB key")
    cmd.add_argument("--live", required=True, action="store_true")
    ops._target_arguments(cmd)
    args = parser.parse_args(argv)
    try:
        if args.action == "notes":
            notes(args)
        elif args.action == "restore":
            restore(args)
        else:
            record = load(args.record)
            functions, integrations = review(record)
            if args.action == "preflight":
                require(record["commit"] == git("rev-parse", "HEAD"))
                print("Record matches HEAD. Continue with independent Terraform release approval.")
            else:
                smoke(args, record, functions, integrations)
        return 0
    except Exception:
        print(
            "Verification failed. Stop and assess rollback."
            if args.action == "smoke"
            else "Stopped. Check inputs, history and evidence.",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
