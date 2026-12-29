"""Operator dashboard and emergency controls. Run with python -m scripts.operations."""

import argparse
import json
import os
import re
import shlex
import sys
from datetime import UTC, datetime, timedelta

import boto3
from botocore.config import Config

from scripts import kill_switch as switch
from scripts import observe_kill_switch as observe
from src.config import TABLE_MAP, get_table_name
from src.core.account_sync import account_sync_status
from src.core.provider_catalog import registered_ids

UNKNOWN = {"status": "unknown"}


def tables():
    names = {
        **{key: get_table_name(key) for key in TABLE_MAP},
        "image_reservations": "CloudAccess-ImageReservations",
        "boundary_api_keys": os.getenv("BOUNDARY_API_KEYS_TABLE", f"{observe.project_name()}-boundary-api-keys"),
        "evidence_replay": os.getenv("EVIDENCE_REPLAY_TABLE", "CloudAccess-EvidenceReplay"),
        "policy_authority": os.getenv("POLICY_AUTHORITY_TABLE", "CloudAccess-PolicyAuthority"),
        "protected_messages": os.getenv("PROTECTED_MESSAGES_TABLE", "CloudAccess-ProtectedMessages"),
    }
    # Terraform creates this table only for a non-null access_reviews object.
    # Operators deploying via tfvars can supply just the physical table name.
    reviews = os.getenv("ACCESS_REVIEWS_TABLE")
    if reviews or os.getenv("TF_VAR_access_reviews", "").strip() not in ("", "null"):
        names["access_reviews"] = reviews or f"{observe.project_name()}-access-reviews"
    return names


def _freshness(at, now, limit, outcome="completed"):
    try:
        stamp = datetime.fromisoformat(at)
        if stamp.tzinfo is None:
            return UNKNOWN
        stamp = stamp.astimezone(UTC)
    except (TypeError, ValueError, OverflowError):
        return UNKNOWN
    if stamp > now or outcome not in ("completed", "failed"):
        return UNKNOWN
    status = "failed" if outcome == "failed" else "healthy"
    if now - stamp > limit:
        status = "stale"
    return {"status": status, "at": stamp.isoformat(), "outcome": outcome}


def switch_snapshot(db):
    """A small registry should fit in one page. Never infer safety from a partial scan."""
    try:
        page = db.scan(
            TableName=get_table_name("kill_switches"), ConsistentRead=True, ProjectionExpression="flag_name, killed"
        )
        if page.get("LastEvaluatedKey"):
            return UNKNOWN
        killed = []
        for row in page["Items"]:
            flag = row["flag_name"]["S"]
            value = row["killed"]["BOOL"]
            if flag not in switch.FLAGS or type(value) is not bool:
                return UNKNOWN
            if value:
                killed.append(flag)
        return {"status": "observed", "killed": sorted(killed)}
    except Exception:
        return UNKNOWN


def _publication_health(db, now, kind, organizations):
    """Report the oldest publication. Missing or mismatched pointers fail closed."""
    rows = []
    for organization in organizations:
        try:
            item = db.get_item(
                TableName=get_table_name("github_catalog"),
                Key={"pk": {"S": "CURRENT"}, "sk": {"S": f"{kind}#{organization}"}},
                ProjectionExpression="published_at, organization_id",
                ConsistentRead=True,
            )["Item"]
            if item["organization_id"]["S"] != organization:
                return UNKNOWN
            row = _freshness(item["published_at"]["S"], now, timedelta(minutes=15))
            if row["status"] == "unknown":
                return UNKNOWN
            rows.append(row)
        except Exception:
            return UNKNOWN
    return min(rows, key=lambda row: row["at"], default=UNKNOWN)


def integration_health(db, now, *, providers, github, github_settings=None):
    sync = {key: UNKNOWN for key in providers}
    try:
        for row in account_sync_status()["providers"] if sync else ():
            if row["provider"] in sync:
                sync[row["provider"]] = _freshness(row.get("at"), now, timedelta(hours=7), row.get("status"))
    except Exception:
        pass
    result = {"sync": sync}
    if not github:
        return result
    from src.github_jit.org_config import parse_organizations

    settings = os.environ if github_settings is None else github_settings
    try:
        organizations = parse_organizations(settings.get("GITHUB_ORGANIZATIONS", "")).ids
    except ValueError:
        organizations = ()
    for kind in ("CATALOG", "IDENTITY"):
        result["github_" + kind.lower()] = _publication_health(db, now, kind, organizations)
    team = settings.get("GITHUB_TEAM_ORGANIZATION_ID")
    if team:
        result["github_teams"] = _publication_health(db, now, "TEAMS", [team]) if team in organizations else UNKNOWN
    return result


def health(db, functions, now):
    result = integration_health(db, now, providers=registered_ids(), github=True)
    result.update(checked_at=now.isoformat(), readiness={}, switches=switch_snapshot(db))
    for function in observe.configured_functions():
        try:
            answer = observe.readiness_of(functions, function)
            ok = answer["ok"]
            probe = answer.get(observe.SELFTEST_FIELD)
            if type(ok) is not bool:
                raise ValueError
            result["readiness"][function] = {
                "status": "healthy" if ok else "failed",
                "selftest": probe if type(probe) is bool else "unknown",
            }
        except Exception:
            result["readiness"][function] = UNKNOWN
    result["storage"] = {}
    for key in ("slack_users", "scim_users", "sandbox_leases", "kill_switches", "access_requests"):
        try:
            state = db.describe_table(TableName=get_table_name(key))["Table"]["TableStatus"]
            result["storage"][key] = "active" if state == "ACTIVE" else "inactive"
        except Exception:
            result["storage"][key] = "unknown"
    return result


def inventory(db, names):
    report = {}
    for key, name in names.items():
        try:
            info = db.describe_continuous_backups(TableName=name)["ContinuousBackupsDescription"][
                "PointInTimeRecoveryDescription"
            ]
            state = info["PointInTimeRecoveryStatus"]
            if state == "ENABLED":
                report[key] = {
                    "status": state,
                    "earliest": info["EarliestRestorableDateTime"].astimezone(UTC).isoformat(),
                    "latest": info["LatestRestorableDateTime"].astimezone(UTC).isoformat(),
                }
            elif state == "DISABLED":
                report[key] = {"status": state}
            else:
                report[key] = UNKNOWN
        except Exception:
            report[key] = UNKNOWN
    return report


def _require_local_tables(names):
    # A DynamoDB table ARN can address another account despite a matching STS caller.
    if any(not re.fullmatch(r"[a-zA-Z0-9_.-]{3,255}", name) for name in names):
        raise ValueError("Use local DynamoDB table names only")


def restore_plan(key, target, when, report):
    """Generate only. DynamoDB PITR itself rejects any existing target."""
    active = tables()
    _require_local_tables(active.values())
    if not re.fullmatch(r"recovery-[a-z0-9-]{3,80}", target) or target in active.values():
        raise ValueError("Use a new recovery- name")
    window = report[key]
    if (
        window["status"] != "ENABLED"
        or not when.tzinfo
        or not (datetime.fromisoformat(window["earliest"]) <= when <= datetime.fromisoformat(window["latest"]))
    ):
        raise ValueError("Choose a time in the verified recovery window")
    return shlex.join(
        [
            "aws",
            "dynamodb",
            "restore-table-to-point-in-time",
            "--source-table-name",
            active[key],
            "--target-table-name",
            target,
            "--restore-date-time",
            when.astimezone(UTC).isoformat(),
        ]
    )


def _client(service):
    return boto3.client(service, config=Config(connect_timeout=3, read_timeout=6, retries={"total_max_attempts": 2}))


def _target_arguments(parser):
    parser.add_argument("--account", required=True, help="expected AWS account")
    parser.add_argument("--region", required=True, help="expected AWS region")


def _verify_target(args):
    if not re.fullmatch(r"[0-9]{12}", args.account) or _client("dynamodb").meta.region_name != args.region:
        raise ValueError
    if _client("sts").get_caller_identity()["Account"] != args.account:
        raise ValueError


class OperatorParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse may echo untrusted input, including a pasted credential.
        self.print_usage(sys.stderr)
        self.exit(2, "Invalid arguments. See --help.\n")


def main(argv=None):
    parser = OperatorParser(description=__doc__)
    commands = parser.add_subparsers(dest="action")
    commands.add_parser("health")
    commands.add_parser("backups")
    plan = commands.add_parser("restore-plan", help="print an isolated restore command without running it")
    _target_arguments(plan)
    plan.add_argument("table", choices=sorted(tables()))
    plan.add_argument("target")
    plan.add_argument("at", type=datetime.fromisoformat)
    for action in ("kill", "unkill"):
        change = commands.add_parser(action)
        _target_arguments(change)
        change.add_argument("flag", choices=sorted(switch.FLAGS))
        change.add_argument("--confirm", help="repeat ACTION:FLAG")
        if action == "kill":
            change.add_argument("--reason", required=True)
    args = parser.parse_args(argv)
    try:
        if args.action in ("kill", "unkill"):
            if args.confirm != f"{args.action}:{args.flag}":
                print("Refused. Repeat the exact action and flag with --confirm ACTION:FLAG.", file=sys.stderr)
                return 2
            _require_local_tables([get_table_name("kill_switches"), get_table_name("config")])
            _verify_target(args)
            item = switch.kill(args.flag, args.reason) if args.action == "kill" else switch.unkill(args.flag)
            if not switch.announce(item):
                print("Written but NOT ANNOUNCED. Notify operations manually.", file=sys.stderr)
            result = {"written": args.action, "flag": args.flag}
        elif args.action == "backups":
            names = tables()
            _require_local_tables(names.values())
            result = inventory(_client("dynamodb"), names)
        elif args.action == "restore-plan":
            _require_local_tables(tables().values())
            _verify_target(args)
            report = inventory(_client("dynamodb"), {args.table: tables()[args.table]})
            print(restore_plan(args.table, args.target, args.at, report), "--region", shlex.quote(args.region))
            return 0
        else:
            result = health(_client("dynamodb"), _client("lambda"), datetime.now(UTC))
        print(json.dumps(result, indent=2))
        return 0
    except Exception:
        print(
            "Operation failed. Check credentials, region, arguments and observed state before retrying.",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
