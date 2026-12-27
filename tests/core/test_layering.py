import pathlib
import re

CORE_DIR = pathlib.Path(__file__).resolve().parents[2] / "src" / "core"
FORBIDDEN = re.compile(r"^\s*(from|import)\s+src\.handlers", re.MULTILINE)
FORBIDDEN_API = re.compile(r"^\s*(from|import)\s+src\.api", re.MULTILINE)
FORBIDDEN_GITHUB_JIT = re.compile(r"^\s*(from|import)\s+src\.github_jit", re.MULTILINE)


def test_core_never_imports_handlers():
    offenders = [str(path) for path in CORE_DIR.rglob("*.py") if FORBIDDEN.search(path.read_text())]
    assert offenders == []


def test_core_never_imports_api():
    offenders = [str(path) for path in CORE_DIR.rglob("*.py") if FORBIDDEN_API.search(path.read_text())]
    assert offenders == []


def test_core_never_imports_github_jit():
    offenders = [str(path) for path in CORE_DIR.rglob("*.py") if FORBIDDEN_GITHUB_JIT.search(path.read_text())]
    assert offenders == []
