"""Every ``docs/`` file named in ``src`` exists: alerts and comments send readers there."""

import re
from pathlib import Path

ROOT = Path(__file__).parents[1]

#: This runbook is added separately from the code that names it.
EXEMPT = {"docs/runbooks/github-jit-approval-post.md"}


def test_every_docs_path_named_in_src_exists():
    named = set()
    for path in (ROOT / "src").rglob("*.py"):
        # A long path may wrap after a hyphen inside a docstring or comment.
        text = re.sub(r"-\n[ \t]*(?:#:? ?)?", "-", path.read_text())
        named |= set(re.findall(r"\bdocs/[\w./-]*\w", text))

    assert "docs/aws-management-account-role.md" in named
    assert {doc for doc in named - EXEMPT if not (ROOT / doc).is_file()} == set()
