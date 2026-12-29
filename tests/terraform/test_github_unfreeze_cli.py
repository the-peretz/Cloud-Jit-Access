"""Public unfreeze uses argparse directly, without a shell wrapper."""

from unittest.mock import patch

import pytest

from scripts import github_jit_unfreeze as cli
from tests.terraform._hcl import REPO_ROOT


def test_runbook_documents_confirmation_and_refusals():
    text = (REPO_ROOT / "docs/runbooks/github-jit-unfreeze.md").read_text()
    for token in (
        "github_jit_unfreeze",
        "--key",
        "--reason",
        "--confirm",
        "--accept-role-change",
        *cli.REFUSAL_REASONS,
    ):
        assert token in text


@pytest.mark.parametrize("option", ["--key", "--reason", "--confirm"])
@pytest.mark.parametrize("value", ["$(exit 9)", "literal $PATH", "`false`", "one ' two", 'one " two', "a\nb"])
def test_operator_text_is_preserved_and_confirmation_is_explicit(option, value, monkeypatch):
    args = {"--key": "1/2/3", "--reason": "reviewed"}
    args[option] = value
    monkeypatch.setenv("ACCEPT_ROLE_CHANGE", "1")
    monkeypatch.setenv("CONFIRM", "untrusted")
    with patch.object(cli, "_run", return_value={}) as run:
        assert cli.main([part for pair in args.items() for part in pair]) == 0
        parsed = run.call_args.args[0]
        assert parsed.key == args["--key"]
        assert parsed.reason == args["--reason"]
        assert parsed.confirm == args.get("--confirm")
        assert not parsed.accept_role_change


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["--key", "1/2/3"],
        ["--reason", "reviewed"],
        ["--key", "1/2/3", "--reason", "reviewed", "--accept-role"],
        ["--key", "1/2/3", "--reason", "reviewed", "--accept-role-change=1"],
    ],
)
def test_missing_inputs_and_abbreviated_confirmation_are_refused(args):
    with patch.object(cli, "_run") as run, pytest.raises(SystemExit) as exc:
        cli.main(args)
    assert exc.value.code == 2
    run.assert_not_called()
