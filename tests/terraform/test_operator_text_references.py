"""Files, make targets and script modules named in operator texts exist.

Terraform descriptions and comments, the vendor templates and the operator
scripts send people to them.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCES = sorted(
    path
    for pattern in ("infrastructure/**/*.tf", "infrastructure/**/templates/*", "scripts/**/*.py", "scripts/**/*.sh")
    for path in ROOT.glob(pattern)
    if ".terraform" not in path.parts and path.is_file()
)
#: Application sources name make targets too; their docs paths have their own test.
APPLICATION_SOURCES = sorted((ROOT / "src").rglob("*.py"))

DOC_PATH = re.compile(r"\bdocs/[\w./-]*\w")
#: A make command, told apart from the English verb by its backtick, hyphen or VAR= argument.
MAKE_TARGET = re.compile(r"(?:`make |\bmake (?=[a-z]+-[a-z]|[a-z]+ [A-Z_]+=|(?:kill|unkill|deploy)\b))([a-z][\w-]*)")
WORKFLOW = re.compile(r"\b[a-z][a-z-]*\.yml\b")
MODULE = re.compile(r"\bpython -m (scripts(?:\.\w+)+)")


def _named(pattern: re.Pattern, sources: list[Path] = SOURCES) -> set[tuple[str, str]]:
    return {(path.name, name) for path in sources for name in pattern.findall(path.read_text())}


def test_every_named_docs_file_exists():
    named = _named(DOC_PATH)
    assert named
    assert {(source, path) for source, path in named if not (ROOT / path).is_file()} == set()


def test_every_named_make_target_exists():
    targets = set(re.findall(r"^([a-z][\w-]*):", (ROOT / "Makefile").read_text(), re.MULTILINE))
    assert {"doctor", "check"} <= targets
    assert {(source, name) for source, name in _named(MAKE_TARGET, SOURCES + APPLICATION_SOURCES) if name not in targets} == set()


def test_every_named_workflow_file_exists():
    named = _named(WORKFLOW)
    assert named
    assert {(source, name) for source, name in named if not (ROOT / ".github/workflows" / name).is_file()} == set()


def test_every_named_script_module_exists():
    named = _named(MODULE)
    assert named
    assert {
        (source, module) for source, module in named if not (ROOT / (module.replace(".", "/") + ".py")).is_file()
    } == set()
