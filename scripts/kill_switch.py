"""Write a kill-switch row. Kill and unkill.

    python -m scripts.kill_switch kill --flag github_jit.accept_requests --reason "intake storm, INC-412"
    python -m scripts.kill_switch unkill --flag github_jit.accept_requests

RUNS UNDER THE OPERATOR'S OWN CREDENTIALS, deliberately. Spec 4.4: "Writes go
through these two commands, which use the operator's credentials, record
`by` and `at`, and post to the ops channel. No API route, no console UI in
this phase." No Lambda holds a write grant on this table -- a subtract-only
operational store that a compromised function could write is not subtract-only.

WHY A ROW AND NOT A DELETE FOR AN UNKILL, AND WHY AN UPDATE AND NOT A PUT.
`killed=false` keeps the reason, the operator and the timestamp of both the
kill and the unkill that followed. A delete would leave the incident with no
record that the lane was ever off -- and so would a put_item, which is why the
unkill path is an `update_item` SET that REMOVES NOTHING: it flips `killed`
and adds `unkilled_by`/`unkilled_at` beside the kill's `reason`/`by`/`at`
rather than over them. A kill is still a put_item, and that full replace is
what clears a previous unkill's two fields. Unkilling a flag with no row is an
upsert that succeeds: the lane is already at its rollout value.

THE ROW SHAPE IS THE READER'S, NOT THIS SCRIPT'S. src/core/kill_switches.py
keys on `flag_name` and treats a row as killed iff `item.get("killed") is True`
-- a DynamoDB BOOL, which is what boto3's resource layer writes for a Python
bool. A string "true" here would Scan cleanly and kill nothing.

THE SLACK ANNOUNCEMENT IS BEST-EFFORT AND THAT IS NOT AN OVERSIGHT. It reads
the ops bot token from SSM (/cloud-access-bot/ops-bot-token, a SecureString)
with the operator's credentials, and posts to the ops_channel from
CloudAccess-Config. An operator whose profile cannot decrypt that parameter,
or who is on a plane, still gets the DynamoDB write -- the script prints NOT
ANNOUNCED loudly on stderr and exits 0. An incident-time kill must never be
blocked on being able to talk about it. The honest consequence: if you see NOT
ANNOUNCED, tell the channel yourself.

STDOUT IS THE WRITTEN ROW AS JSON AND NOTHING ELSE. Every human line goes to
stderr so that a caller can pipe this into jq.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone

import boto3

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from src.config import get_table_name  # noqa: E402
from src.core.flags import FLAGS  # noqa: E402

OPS_BOT_TOKEN_PARAMETER = "/cloud-access-bot/ops-bot-token"


class UnregisteredFlag(SystemExit):
    """A name that is not a key of src.core.flags.FLAGS.

    HARD REFUSAL, not a warning. A typo writes a row nothing ever reads, and
    the operator walks away believing a lane is off. Refusing is the only
    outcome that cannot end in a false sense of safety. Raised before any
    boto3 client is constructed, so a refusal makes no AWS call at all.
    """


def _caller_arn(sts=None) -> str:
    client = sts if sts is not None else boto3.client("sts")
    return client.get_caller_identity()["Arn"]


def _validate(name: str) -> None:
    if name in FLAGS:
        return
    known = "\n  ".join(sorted(FLAGS))
    raise UnregisteredFlag(
        f"'{name}' is not a registered flag. src/core/flags.py knows:\n  {known}\n"
        "Nothing was written. Register the flag first, or fix the spelling."
    )


def _table(dynamodb=None):
    resource = dynamodb if dynamodb is not None else boto3.resource("dynamodb")
    return resource.Table(get_table_name("kill_switches"))


def _write_kill(name: str, reason: str, *, dynamodb=None, sts=None, now=None) -> dict:
    """Replace the row wholesale with this kill's reason/by/at.

    put_item IS the clearing step: a re-kill after an unkill must not leave
    the previous `unkilled_by`/`unkilled_at` behind, or the row would read as
    though the lane were still restored. A full replace drops them for free.
    """
    stamp = (now or datetime.now(timezone.utc)).isoformat()
    item = {
        "flag_name": name,
        # A real bool: the reader's `is True` test is a BOOL test.
        "killed": True,
        "reason": reason,
        "by": _caller_arn(sts),
        "at": stamp,
    }
    _table(dynamodb).put_item(Item=item)
    return item


def _write_unkill(name: str, *, dynamodb=None, sts=None, now=None) -> dict:
    """Flip `killed` to false and stamp the unkill, REMOVING NOTHING.

    An update_item SET, never a put_item: the kill's `reason`, `by` and `at`
    are the only record of why the lane went off and who took it off, and an
    unkill that replaced the row would destroy exactly that at the moment the
    incident was being written up. The unkill records itself in its own two
    fields instead.

    Upsert, deliberately: unkilling a flag that has no row at all writes
    `killed=false` and succeeds. There is nothing to refuse -- the lane is
    already at its rollout value, and erroring would only send an operator
    hunting for a problem that does not exist.
    """
    stamp = (now or datetime.now(timezone.utc)).isoformat()
    response = _table(dynamodb).update_item(
        Key={"flag_name": name},
        UpdateExpression="SET killed = :killed, unkilled_by = :by, unkilled_at = :at",
        ExpressionAttributeValues={
            ":killed": False,
            ":by": _caller_arn(sts),
            ":at": stamp,
        },
        ReturnValues="ALL_NEW",
    )
    return response["Attributes"]


def kill(name: str, reason: str, *, dynamodb=None, sts=None, ssm=None, now=None) -> dict:
    """Subtract `name` everywhere within REFRESH_SECONDS. Returns the written row.

    `ssm` is accepted and unused: the announcement is main()'s step, not the
    write's, and a failure to announce must never abort a kill.
    """
    _validate(name)
    if not reason.strip():
        raise SystemExit("REASON is required for a kill: it is the only record of why.")
    return _write_kill(name, reason.strip(), dynamodb=dynamodb, sts=sts, now=now)


def unkill(name: str, *, dynamodb=None, sts=None, ssm=None, now=None) -> dict:
    """Restore `name` to its rollout value by writing killed=false.

    NOT a delete and NOT a replace: see the module docstring. The returned row
    still carries the last kill's `reason`/`by`/`at` when there was one, plus
    this unkill's `unkilled_by`/`unkilled_at`.
    """
    _validate(name)
    return _write_unkill(name, dynamodb=dynamodb, sts=sts, now=now)


def _ops_channel() -> str | None:
    """The ops channel from CloudAccess-Config, via the real accessor.

    Imported at call time so that `import scripts.kill_switch` -- and the
    unregistered-flag refusal -- pulls in no DynamoDB module at all.
    get_config_value may return a parsed JSON value of any type; only a
    non-empty string is a channel.
    """
    from src.services.dynamo import get_config_value

    value = get_config_value("ops_channel")
    return value.strip() if isinstance(value, str) and value.strip() else None


def announce(
    item: dict,
    *,
    ssm=None,
    slack_client=None,
    token_parameter: str = OPS_BOT_TOKEN_PARAMETER,
) -> bool:
    """Post the change to the ops channel. Never raises; returns success.

    Prints its own NOT ANNOUNCED line on failure rather than logging it: under
    a Lambda-shaped logging config, and under pytest, the root logger does not
    reach stderr, and the one thing an operator must not miss is precisely
    this.
    """
    try:
        # Inside the try with everything else: a caller-supplied item missing a
        # key must return False like any other failure, not raise out of a
        # function whose contract is that it never does.
        propagation = "Every function picks this up within 30 seconds (src/core/kill_switches.py REFRESH_SECONDS)."
        if item["killed"]:
            text = (
                f":rotating_light: Flag *KILLED*: `{item['flag_name']}`\n"
                f"> reason: {item['reason']}\n"
                f"> by: `{item['by']}`\n"
                f"> at: {item['at']}\n" + propagation
            )
        else:
            # The unkill's OWN operator and timestamp. The row also carries the
            # last kill's reason/by/at now that an unkill removes nothing --
            # attributing those to the unkiller would name the wrong person in
            # an incident channel. They are quoted separately, and only when
            # present: unkilling a flag that never had a row is legal.
            text = (
                f":rotating_light: Flag *UNKILLED*: `{item['flag_name']}`\n"
                f"> by: `{item['unkilled_by']}`\n"
                f"> at: {item['unkilled_at']}\n"
            )
            if item.get("reason"):
                text += f"> restores the kill of {item.get('at')} by `{item.get('by')}` (reason: {item['reason']})\n"
            text += propagation
        channel = _ops_channel()
        if not channel:
            print(
                "NOT ANNOUNCED reason=no_ops_channel (CloudAccess-Config has no ops_channel)",
                file=sys.stderr,
            )
            return False
        client = slack_client
        if client is None:
            import slack_sdk

            ssm_client = ssm if ssm is not None else boto3.client("ssm")
            token = ssm_client.get_parameter(Name=token_parameter, WithDecryption=True)["Parameter"]["Value"]
            client = slack_sdk.WebClient(token=token)
        client.chat_postMessage(channel=channel, text=text)
        return True
    except Exception as error:
        # Class only: a boto3 or Slack error string can carry composed text.
        print(f"NOT ANNOUNCED exception_class={type(error).__name__}", file=sys.stderr)
        return False


def main(argv: list[str] | None = None) -> int:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--flag", required=True)
    common.add_argument(
        "--slack-token-param",
        default=OPS_BOT_TOKEN_PARAMETER,
        help="SSM parameter holding the ops bot token (SecureString).",
    )

    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    kill_parser = sub.add_parser("kill", parents=[common], help="subtract a flag now")
    kill_parser.add_argument("--reason", required=True)

    sub.add_parser("unkill", parents=[common], help="restore a flag's rollout value")

    args = parser.parse_args(argv)

    if args.command == "kill":
        item = kill(args.flag, args.reason)
    else:
        item = unkill(args.flag)

    # stdout is the row and only the row.
    print(json.dumps(item, indent=2))

    if announce(item, token_parameter=args.slack_token_param):
        print("Announced to the ops channel. Effective everywhere within 30s.", file=sys.stderr)
    else:
        # LOUD, and still exit 0. See the module docstring: a kill must never
        # be blocked on being able to talk about it.
        print(
            "\n*** NOT ANNOUNCED ***\n"
            "The row IS written and IS in effect within 30 seconds. The Slack\n"
            "post failed (no ops_channel configured, or this profile cannot\n"
            f"decrypt {args.slack_token_param}). TELL THE CHANNEL YOURSELF.\n",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
