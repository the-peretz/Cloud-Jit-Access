import ast
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
GITHUB_ENTRYPOINTS = (
    "app_github_authority.py",
    "app_github_broker.py",
    "app_github_grant.py",
    "app_github_reconcile.py",
    "app_github_revoke.py",
    "app_github_sync.py",
    "app_github_team_broker.py",
    "app_github_team_grant.py",
    "app_github_team_revoke.py",
)


def _imports(path: Path) -> set[Path]:
    tree = ast.parse(path.read_text(), filename=str(path))
    paths = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("src."):
                    paths.add(SRC.joinpath(*alias.name.split(".")[1:]).with_suffix(".py"))
        elif isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("src."):
            base = SRC.joinpath(*node.module.split(".")[1:])
            paths.add(base.with_suffix(".py"))
            for alias in node.names:
                paths.add(base / f"{alias.name}.py")
    return {path for path in paths if path.is_file()}


def _closure(entrypoint: str) -> set[Path]:
    found = set()
    pending = [SRC / entrypoint]
    while pending:
        current = pending.pop()
        if current in found:
            continue
        found.add(current)
        pending.extend(_imports(current) - found)
    return found


def test_github_worker_import_closures_are_independent_of_registry_and_gate():
    forbidden = {SRC / "core" / "provider_registry.py", SRC / "core" / "provider_gate.py"}
    for entrypoint in GITHUB_ENTRYPOINTS:
        closure = _closure(entrypoint)
        assert forbidden.isdisjoint(closure), f"{entrypoint}: {forbidden & closure}"
