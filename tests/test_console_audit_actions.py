"""The console keeps its own copies of the audit action vocabulary; both must match the writer's."""

import re
from pathlib import Path

import pytest

from src.core import audit

WEB_SRC = Path(__file__).resolve().parents[1] / "web" / "src"


@pytest.mark.parametrize(
    "path, opening, closing",
    [
        ("lib/searchParams.ts", "const AUDIT_ACTIONS: readonly string[] = [", "];"),
        ("components/AuditTimeline.tsx", "const KNOWN_ACTIONS: ReadonlySet<string> = new Set([", "]);"),
    ],
)
def test_console_lists_every_audit_action(path, opening, closing):
    block = (WEB_SRC / path).read_text().split(opening, 1)[1].split(closing, 1)[0]
    listed = re.findall(r'"([^"]+)"', block)

    assert len(listed) == len(set(listed))
    assert set(listed) == audit.ACTIONS
