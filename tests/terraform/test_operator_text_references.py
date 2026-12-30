"""Files, make targets and script modules named in Terraform texts exist.

Alarm descriptions, variable and output descriptions and comments send operators
to them.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCES = sorted(path for path in (ROOT / "infrastructure").rglob("*.tf") if ".terraform" not in path.parts)

DOC_PATH = re.compile(r"\bdocs/[\w./-]*\w")
#: A make command, told apart from the English verb by its backtick, hyphen or VAR= argument.
MAKE_TARGET = re.compile(r"(?:`make |\bmake (?=[a-z]+-[a-z]|[a-z]+ [A-Z_]+=|(?:kill|unkill|deploy)\b))([a-z][\w-]*)")
MODULE = re.compile(r"\bpython -m (scripts(?:\.\w+)+)")


def _named(pattern: re.Pattern) -> set[tuple[str, str]]:
    return {(path.name, name) for path in SOURCES for name in pattern.findall(path.read_text())}


def test_every_named_docs_file_exists():
    named = _named(DOC_PATH)
    assert named
    assert {(source, path) for source, path in named if not (ROOT / path).is_file()} == set()


def test_every_named_make_target_exists():
    targets = set(re.findall(r"^([a-z][\w-]*):", (ROOT / "Makefile").read_text(), re.MULTILINE))
    assert {"doctor", "check"} <= targets
    assert {(source, name) for source, name in _named(MAKE_TARGET) if name not in targets} == set()


def test_every_named_script_module_exists():
    named = _named(MODULE)
    assert named
    assert {
        (source, module) for source, module in named if not (ROOT / (module.replace(".", "/") + ".py")).is_file()
    } == set()
