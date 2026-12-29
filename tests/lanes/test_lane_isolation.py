import ast
from pathlib import Path

import pytest

from src.core.manifest import ENTRYPOINT_MODULES
from tests.lanes.walker import SRC_DIR, lane_import_closure
from tests.terraform import _env_closure

LANE_ENTRYPOINTS = {"src.app_lane_oci", "src.app_lane_gcp", "src.app_lane_azure"}
FIXTURES = Path(__file__).parent / "fixtures"


def test_walker_follows_package_init_factory(monkeypatch):
    closure = lane_import_closure("walker_pkg/entry.py", root=FIXTURES)
    assert "walker_pkg/forbidden.py" in closure
    assert "walker_pkg/factory/__init__.py" in closure

    monkeypatch.setattr(_env_closure, "SRC_DIR", FIXTURES)
    old, _ = _env_closure.import_closure("walker_pkg/entry.py", ())
    assert "walker_pkg/forbidden.py" not in old  # the existing walker misses the package-init factory


def test_shared_entrypoints_never_reach_lanes():
    for dotted in set(ENTRYPOINT_MODULES) - LANE_ENTRYPOINTS:
        rel = dotted.removeprefix("src.").replace(".", "/") + ".py"
        reached = [p for p in lane_import_closure(rel) if p.startswith("lanes/")]
        assert reached == [], f"{dotted} reaches {reached}"


def test_walker_is_not_vacuous():
    closure = lane_import_closure("app_revoke.py")
    assert "services/providers/__init__.py" in closure
    assert "services/providers/tencent.py" in closure


def test_lane_entrypoint_reaches_lane_code():
    closure = lane_import_closure("app_lane_oci.py")
    assert "lanes/oci/actions.py" in closure
    assert "lanes/oci/client.py" in closure


def test_gcp_lane_entrypoint_reaches_no_other_lane():
    closure = lane_import_closure("app_lane_gcp.py")
    # not vacuous: the walker really followed the handler's imports into the lane's own code
    assert "core/lane_contract.py" in closure and "core/readiness.py" in closure
    assert "lanes/gcp/actions.py" in closure and "lanes/gcp/policy.py" in closure
    others = [p for p in closure if p.startswith("lanes/") and not p.startswith("lanes/gcp/")]
    assert others == ["lanes/__init__.py"]  # the shared package marker only


def test_azure_lane_entrypoint_reaches_no_other_lane():
    closure = lane_import_closure("app_lane_azure.py")
    assert "core/lane_contract.py" in closure and "core/readiness.py" in closure
    others = [p for p in closure if p.startswith("lanes/") and not p.startswith("lanes/azure/")]
    assert set(others) <= {"lanes/__init__.py"}


def _imported_names(path: Path) -> list[str]:
    names = []
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.ImportFrom) and node.module:
            names += [node.module, *(f"{node.module}.{a.name}" for a in node.names)]
        elif isinstance(node, ast.Import):
            names += [a.name for a in node.names]
    return names


@pytest.mark.parametrize("lane", ["oci", "gcp", "azure"])
def test_only_the_lane_entrypoint_imports_its_lane_package(lane):
    offenders = []
    for path in SRC_DIR.rglob("*.py"):
        rel = path.relative_to(SRC_DIR).as_posix()
        if rel == f"app_lane_{lane}.py" or rel.startswith("lanes/"):
            continue
        if any(n == f"src.lanes.{lane}" or n.startswith(f"src.lanes.{lane}.") for n in _imported_names(path)):
            offenders.append(rel)
    assert offenders == []


def test_no_shared_code_imports_any_lane_but_its_own_entrypoint():
    offenders = []
    for path in SRC_DIR.rglob("*.py"):
        rel = path.relative_to(SRC_DIR).as_posix()
        # a registered lane entrypoint and the lane packages themselves are the only importers
        entrypoints = {d.removeprefix("src.").replace(".", "/") + ".py" for d in LANE_ENTRYPOINTS}
        if rel in entrypoints or rel.startswith("lanes/"):
            continue
        if any(n == "src.lanes" or n.startswith("src.lanes.") for n in _imported_names(path)):
            offenders.append(rel)
    assert offenders == []


def test_no_lane_imports_another_lane():
    lanes = sorted(p.name for p in (SRC_DIR / "lanes").iterdir() if p.is_dir() and not p.name.startswith("__"))
    assert {"oci", "gcp", "azure"} <= set(lanes)
    offenders = []
    for lane in lanes:
        for path in (SRC_DIR / "lanes" / lane).rglob("*.py"):
            for name in _imported_names(path):
                for other in lanes:
                    if other != lane and (name == f"src.lanes.{other}" or name.startswith(f"src.lanes.{other}.")):
                        offenders.append((path.relative_to(SRC_DIR).as_posix(), other))
    assert offenders == []


def test_factory_imports_proxy_never_lane():
    closure = lane_import_closure("services/providers/__init__.py")
    assert "services/providers/lane_proxy.py" in closure
    assert [p for p in closure if p.startswith("lanes/")] == []


def test_github_closure_excludes_proxy_and_oci_modules():
    entrypoints = sorted(SRC_DIR.glob("app_github_*.py"))
    assert entrypoints
    for path in entrypoints:
        closure = lane_import_closure(path.name)
        bad = [
            p
            for p in closure
            if p.endswith(
                (
                    "services/providers/lane_proxy.py",
                    "services/providers/oci_identity.py",
                    "services/providers/gcp_identity.py",
                    "services/providers/azure_identity.py",
                )
            )
            or (p.startswith(("services/oci_", "services/gcp_", "services/azure_")) and p.endswith(".py"))
        ]
        assert bad == [], f"{path.name} reaches {bad}"


def test_only_factory_imports_proxy_and_only_proxy_imports_identity():
    allowed = {
        "lane_proxy": {"services/providers/__init__.py"},
        "oci_identity": {"services/providers/lane_proxy.py"},
        "gcp_identity": {"services/providers/lane_proxy.py"},
        "azure_identity": {"services/providers/lane_proxy.py"},
    }
    offenders = []
    for path in SRC_DIR.rglob("*.py"):
        rel = path.relative_to(SRC_DIR).as_posix()
        for node in ast.walk(ast.parse(path.read_text())):
            names = []
            if isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module, *(f"{node.module}.{a.name}" for a in node.names)]
            elif isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            for leaf, owners in allowed.items():
                if any(n.endswith(f"providers.{leaf}") for n in names) and rel not in owners:
                    offenders.append((rel, leaf))
    assert offenders == []
