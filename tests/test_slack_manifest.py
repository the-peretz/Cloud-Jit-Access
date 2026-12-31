"""Offline checks for the two Slack installation stages."""

import json
import re

import pytest

from scripts.slack_manifest import ROOT, TEMPLATE_URL, checked_manifest

URL = "https://abcdefghij.execute-api.us-east-1.amazonaws.com/Prod/slack/events"


def test_bootstrap_is_installable_before_the_gateway_exists():
    initial = checked_manifest(ROOT / "slack-app-bootstrap.json")
    assert "https://" not in json.dumps(initial)
    assert "slash_commands" not in initial["features"]
    assert "event_subscriptions" not in initial["settings"]
    assert "interactivity" not in initial["settings"]
    assert initial["oauth_config"]["scopes"]["bot"] == [
        "commands",
        "chat:write",
        "users:read",
        "users:read.email",
        "im:history",
        "groups:history",
    ]


# The bot scopes each Slack method the gateway calls needs, for a private
# approval channel. An empty set means the method needs none.
_GATEWAY_METHOD_SCOPES = {
    "auth.test": set(),
    "bots.info": {"users:read"},
    "chat.postEphemeral": {"chat:write"},
    "chat.postMessage": {"chat:write"},
    "chat.update": {"chat:write"},
    "conversations.history": {"groups:history"},
    "users.info": {"users:read"},
    "users.lookupByEmail": {"users:read.email"},
}


@pytest.mark.parametrize("name", ["slack-app-manifest.json", "slack-app-bootstrap.json"])
def test_the_manifest_covers_every_method_the_gateway_calls(name):
    gateway = (ROOT / "src/security/slack_gateway.py").read_text()
    called = set(re.findall(r'_invoke\(\s*"([A-Za-z0-9_.]+)"', gateway))
    assert called <= set(_GATEWAY_METHOD_SCOPES), "add the new method and the scope it needs"
    granted = set(json.loads((ROOT / name).read_text())["oauth_config"]["scopes"]["bot"])
    missing = {method: _GATEWAY_METHOD_SCOPES[method] - granted for method in called}
    assert not {method: scopes for method, scopes in missing.items() if scopes}


def test_rendered_manifest_has_matching_callbacks_and_handlers(tmp_path):
    template = (ROOT / "slack-app-manifest.json").read_text()
    path = tmp_path / "app.json"
    path.write_text(template.replace(TEMPLATE_URL, URL))
    app = checked_manifest(path)
    (command,) = app["features"]["slash_commands"]
    assert (command["command"], command["url"]) == ("/cloudaccess", URL)
    events = app["settings"]["event_subscriptions"]
    assert events["request_url"] == URL
    assert set(events["bot_events"]) == {"app_home_opened", "message.im"}
    interactive = app["settings"]["interactivity"]
    assert interactive["is_enabled"]
    assert interactive["request_url"] == interactive["message_menu_options_url"] == URL
    assert app["features"]["app_home"]["home_tab_enabled"]
    assert app["settings"]["socket_mode_enabled"] is False


@pytest.mark.parametrize("change", ["placeholder", "other-domain", "mixed", "scope", "bootstrap-copy", "duplicate"])
def test_reject_unsafe_or_wrong_manifest(tmp_path, change):
    template = (ROOT / "slack-app-manifest.json").read_text()
    rendered = template.replace(TEMPLATE_URL, URL)
    path = tmp_path / "app.json"
    path.write_text(
        {
            "placeholder": template,
            "other-domain": rendered.replace(URL, "https://example.com/Prod/slack/events"),
            "mixed": rendered.replace("abcdefghij", "1234567890", 1),
            "scope": rendered.replace('"commands"', '"commands", "admin"'),
            "bootstrap-copy": (ROOT / "slack-app-bootstrap.json").read_text(),
            "duplicate": rendered.replace(
                '"org_deploy_enabled": false', '"org_deploy_enabled": true, "org_deploy_enabled": false'
            ),
        }[change]
    )
    with pytest.raises(ValueError):
        checked_manifest(path)


def test_terraform_manifest_output_matches_the_cli_hook(tmp_path):
    """Evaluate the real rendering expression in a provider-free Terraform root."""
    import base64
    import os
    import shutil
    import subprocess
    import sys

    if not shutil.which("terraform"):
        pytest.skip("Terraform is required to evaluate the rendering expression")
    root = tmp_path / "infrastructure" / "terraform"
    root.mkdir(parents=True)
    shutil.copy(ROOT / "slack-app-manifest.json", tmp_path)
    source = (ROOT / "infrastructure/terraform/publishing.tf").read_text()
    block = source.split('output "slack_app_manifest" {', 1)[1].split("\n}", 1)[0]
    expression = next(line.split("=", 1)[1] for line in block.splitlines() if line.strip().startswith("value "))
    (root / "main.tf").write_text(f'locals {{ slack_events_url = "{URL}" }}\n')
    result = subprocess.run(
        ["terraform", "console", "-no-color"],
        input=f"base64encode({expression})\n",
        cwd=root,
        text=True,
        capture_output=True,
        check=True,
        timeout=20,
        env={**os.environ, "CHECKPOINT_DISABLE": "1", "TF_DATA_DIR": str(tmp_path / "data")},
    )

    output = tmp_path / "rendered.json"
    output.write_bytes(base64.b64decode(json.loads(result.stdout)))
    command = json.loads((ROOT / ".slack/hooks.json").read_text())["hooks"]["get-manifest"]
    assert command == "python3 scripts/slack_manifest.py"
    for source_file in (ROOT / "slack-app-bootstrap.json", output):
        hook = subprocess.run(
            [sys.executable, "scripts/slack_manifest.py", f"--source={ROOT}"],
            cwd=ROOT,
            env={**os.environ, "SLACK_MANIFEST_FILE": str(source_file)},
            capture_output=True,
            check=True,
            text=True,
            timeout=10,
        )
        assert json.loads(hook.stdout) == checked_manifest(source_file)
