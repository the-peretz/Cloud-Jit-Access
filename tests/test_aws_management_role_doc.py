"""The documented management account role allows every call the AWS provider makes."""

import json
import re
from pathlib import Path

ROOT = Path(__file__).parents[1]
#: boto3 client method prefix to IAM service prefix, by the getter that builds the client.
SERVICES = {"org": "organizations", "sso_admin": "sso", "identitystore": "identitystore"}


def _documented() -> set[str]:
    text = (ROOT / "docs" / "aws-management-account-role.md").read_text()
    actions = set()
    for block in re.findall(r"```json\n(.*?)```", text, re.DOTALL):
        document = json.loads(block)
        for statement in document.get("Statement", [document]):
            listed = statement["Action"]
            actions.update([listed] if isinstance(listed, str) else listed)
    return actions - {"sts:AssumeRole"}


def _called() -> set[str]:
    source = (ROOT / "src" / "services" / "providers" / "aws.py").read_text()
    calls = set(re.findall(r"client(?:\(\))?\.([a-z]+(?:_[a-z]+)+)\b", source))
    actions = set()
    for call in calls:
        name = "".join(part.title() for part in call.split("_"))
        if call in {"list_accounts", "list_accounts_for_parent", "list_children", "list_tags_for_resource"}:
            service = SERVICES["org"]
        elif call in {"tag_resource", "untag_resource"}:
            service = SERVICES["org"]
        elif call == "list_users":
            service = SERVICES["identitystore"]
        else:
            service = SERVICES["sso_admin"]
        actions.add(f"{service}:{name}")
    return actions


def test_the_documented_actions_are_the_ones_the_provider_calls():
    assert _documented() == _called()
