"""Offline manifest checks and Slack CLI get-manifest hook. Never contacts Slack."""

import json
import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "slack-app-manifest.json"
BOOTSTRAP = ROOT / "slack-app-bootstrap.json"
TEMPLATE_URL = "https://slack.example.invalid/Prod/slack/events"
GATEWAY = re.compile(r"https://[a-z0-9]{10}\.execute-api\.us-east-1\.amazonaws\.com/Prod/slack/events")


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def checked_manifest(path: Path) -> dict:
    """Allow the bundled bootstrap or an exact Terraform rendering of the full app."""
    raw = path.read_text(encoding="utf-8")
    actual = json.loads(raw, object_pairs_hook=_unique)
    template = TEMPLATE.read_text(encoding="utf-8")
    if path.resolve() == BOOTSTRAP:
        expected = json.loads(template, object_pairs_hook=_unique)
        del expected["features"]["slash_commands"]
        del expected["settings"]["event_subscriptions"]
        del expected["settings"]["interactivity"]
    else:
        try:
            url = actual["settings"]["event_subscriptions"]["request_url"]
        except (KeyError, TypeError) as exc:
            raise ValueError("missing event subscription") from exc
        if not isinstance(url, str) or not GATEWAY.fullmatch(url):
            raise ValueError("missing or incorrect API Gateway endpoint")
        expected = json.loads(template.replace(TEMPLATE_URL, url), object_pairs_hook=_unique)
    if json.dumps(expected, sort_keys=True) != json.dumps(actual, sort_keys=True):
        raise ValueError("manifest drift")
    return actual


def main():
    # Slack CLI appends hook flags. Never interpret these as file paths or shell input.
    try:
        manifest = checked_manifest(Path(os.environ["SLACK_MANIFEST_FILE"]))
    except (OSError, ValueError, KeyError, TypeError):
        sys.exit("Set SLACK_MANIFEST_FILE to slack-app-bootstrap.json or the unmodified Terraform output.")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
