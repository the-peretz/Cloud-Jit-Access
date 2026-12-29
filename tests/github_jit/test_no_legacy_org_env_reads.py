"""No code reads the single-org env vars, and (contract release 1) no terraform sets them."""

import ast
import pathlib
import re

SRC = pathlib.Path(__file__).resolve().parents[2] / "src"
TF = pathlib.Path(__file__).resolve().parents[2] / "infrastructure" / "terraform"
LEGACY = {
    "GITHUB_ORGANIZATION_ID",
    "GITHUB_ORGANIZATION_LOGIN",
    "GITHUB_APP_ID",
    "GITHUB_APP_PRIVATE_KEY_SECRET_ARN",
}


def _legacy_constants(tree: ast.AST) -> list[tuple[int, str]]:
    """Any string constant that IS a legacy name, whatever reads it (subscript,
    .get, a _required_env helper, a tuple of required names)."""
    return [
        (node.lineno, node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in LEGACY
    ]


def test_no_src_module_reads_a_legacy_org_or_app_env_var():
    offenders = []
    for path in sorted(SRC.rglob("*.py")):
        for lineno, name in _legacy_constants(ast.parse(path.read_text())):
            offenders.append(f"{path.relative_to(SRC)}:{lineno} {name}")
    assert not offenders, offenders


def test_the_scanner_flags_helper_and_tuple_shapes():
    helper = ast.parse('x = _required_env("GITHUB_ORGANIZATION_ID")')
    tuple_entry = ast.parse('REQUIRED = ("SLACK_X", "GITHUB_APP_ID")')
    clean = ast.parse('"""mentions GITHUB_APP_ID in prose"""\nx = os.environ["GITHUB_ORGANIZATIONS"]')
    assert _legacy_constants(helper) == [(1, "GITHUB_ORGANIZATION_ID")]
    assert _legacy_constants(tuple_entry) == [(1, "GITHUB_APP_ID")]
    assert not _legacy_constants(clean)


def _assignments(text: str) -> list[tuple[str, str]]:
    out = []
    for line in text.splitlines():
        match = re.match(r"\s*(GITHUB_[A-Z_]+)\s*=\s*(.+?)\s*$", line)
        if match and match.group(1) in LEGACY:
            out.append((match.group(1), match.group(2)))
    return out


def test_the_legacy_env_lines_are_gone_from_every_github_jit_function():
    assert _assignments((TF / "github_jit.tf").read_text()) == []
    offenders = {
        path.name: _assignments(path.read_text()) for path in sorted(TF.glob("*.tf")) if _assignments(path.read_text())
    }
    assert offenders == {}


def test_the_boundary_no_longer_receives_the_legacy_org_id():
    assert not _assignments((TF / "trusted_authority.tf").read_text())
