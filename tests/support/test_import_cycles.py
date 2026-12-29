"""Import-graph helper tests (fixture package) and the src/ cycle regression test."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.support.import_graph import Edge, build_graph, cyclic_components

FIXTURES = Path(__file__).parent / "fixtures"


def _fx():
    return build_graph(FIXTURES, "cycle_pkg")


def test_function_local_import_closes_a_cycle():
    assert frozenset({"cycle_pkg.a", "cycle_pkg.b"}) in cyclic_components(_fx())


def test_string_import_module_is_an_edge():
    assert "cycle_pkg.a" in _fx()["cycle_pkg.c"]


def test_from_package_import_submodule_resolves_to_submodule():
    edges = _fx()["cycle_pkg.a"]["cycle_pkg.b"]
    assert any(e.names == ("*module*",) for e in edges)
    assert "cycle_pkg" not in _fx()["cycle_pkg.a"]


def test_no_implicit_parent_package_edge():
    assert "cycle_pkg" not in _fx()["cycle_pkg.d"]
    assert "cycle_pkg.a" in _fx()["cycle_pkg.d"]


def test_relative_import_is_refused():
    with pytest.raises(ValueError, match=r"x\.py.*:2"):
        build_graph(FIXTURES, "rel_pkg")


def test_edge_records_line_lazy_and_names():
    graph = _fx()
    (lazy,) = graph["cycle_pkg.b"]["cycle_pkg.a"]
    assert lazy == Edge(line=2, lazy=True, names=("use",))
    top = graph["cycle_pkg.a"]["cycle_pkg.b"]
    assert Edge(line=1, lazy=False, names=("*module*",)) in top
    assert Edge(line=2, lazy=False, names=("helper",)) in top


# --- the src/ regression test -------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parents[2]


def _fs(*names: str) -> frozenset[str]:
    return frozenset(names)


#: (src_module, dst_module) -> (names imported across the edge, reason).
#: Each later PR deletes its own entries; the stale checks below force that.
ALLOWED_CYCLE_EDGES: dict[tuple[str, str], tuple[frozenset[str], str]] = {
    ("src.api.oauth.config", "src.security.identity_console"): (
        _fs("active_broker"),
        "Only the OAuth configuration reader may load the console broker. "
        "The console calls back into that configuration to validate setup.",
    ),
    ("src.services.grant_reconciliation", "src.core.approvals"): (
        _fs("finalize_approval"),
        "permanent: 39 do-not-hoist patches, spec §3(d)",
    ),
    ("src.services.submission_delivery", "src.core.requests"): (
        _fs("pending_request_for_account", "parse_created_at", "recent_identical_request"),
        "permanent: see spec §2d / §3(d)",
    ),
}


@pytest.fixture(scope="module")
def src_graph():
    return build_graph(REPO_ROOT, "src")


def _pruned(graph, allowed):
    return {
        src: {dst: edges for dst, edges in dsts.items() if (src, dst) not in allowed} for src, dsts in graph.items()
    }


def _module_file(module: str) -> str:
    """Repo-relative path of a src module (package -> __init__.py)."""
    rel = module.replace(".", "/")
    return f"{rel}/__init__.py" if (REPO_ROOT / rel).is_dir() else f"{rel}.py"


def _stale_entries(graph, allowed):
    """Allowlisted edges that no longer exist in the graph, as assertion lines."""
    return [
        f"stale allowlist entry: {src!r} -> {dst!r} no longer exists in the import graph; delete the entry"
        for src, dst in allowed
        if not graph.get(src, {}).get(dst)
    ]


def test_stale_helper_reports_a_vanished_edge_by_pair():
    graph = _fx()
    gone = ("cycle_pkg.a", "cycle_pkg.d")
    assert _stale_entries(graph, {("cycle_pkg.a", "cycle_pkg.b"): None}) == []
    (msg,) = _stale_entries(graph, {gone: None})
    assert "cycle_pkg.a" in msg and "cycle_pkg.d" in msg and "delete the entry" in msg


def test_cycle_failure_lines_use_repo_relative_file_paths():
    assert _module_file("src.services.providers.aws") == "src/services/providers/aws.py"
    assert _module_file("src.services.providers") == "src/services/providers/__init__.py"


def test_src_has_no_import_cycles_beyond_the_allowlist(src_graph):
    pruned = _pruned(src_graph, ALLOWED_CYCLE_EDGES)
    comps = cyclic_components(pruned)
    lines = []
    for comp in comps:
        lines.append(f"cycle among {len(comp)} modules: {sorted(comp)}")
        for src in sorted(comp):
            for dst, edges in sorted(pruned[src].items()):
                if dst in comp:
                    for e in edges:
                        where = "lazy" if e.lazy else "top-level"
                        lines.append(f"  {_module_file(src)}:{e.line} -> {dst} {list(e.names)} ({where})")
    assert comps == [], "new import cycle(s) in src/ (fix the import, or allowlist with a reason):\n" + "\n".join(lines)


def test_allowlisted_edges_match_the_code_exactly(src_graph):
    problems = _stale_entries(src_graph, ALLOWED_CYCLE_EDGES)
    for (src, dst), (names, _reason) in ALLOWED_CYCLE_EDGES.items():
        edges = src_graph.get(src, {}).get(dst)
        if not edges:
            continue
        actual = frozenset(n for e in edges for n in e.names)
        if actual != names:
            problems.append(f"{src} -> {dst}: allowlist {sorted(names)} != code {sorted(actual)}")
    assert not problems, "\n".join(problems)


def test_every_allowlisted_edge_still_closes_a_cycle(src_graph):
    stale_edges = _stale_entries(src_graph, ALLOWED_CYCLE_EDGES)
    assert not stale_edges, "\n".join(stale_edges)
    base = _pruned(src_graph, ALLOWED_CYCLE_EDGES)
    stale = []
    for src, dst in ALLOWED_CYCLE_EDGES:
        graph = {s: dict(d) for s, d in base.items()}
        graph[src][dst] = src_graph[src][dst]
        if not any(src in c and dst in c for c in cyclic_components(graph)):
            stale.append(f"{src} -> {dst}")
    assert not stale, f"allowlist entries that no longer close a cycle (delete): {stale}"


# --- allowlist integrity: SCC shape and laziness (helper-level tests) ----------


def _g(*edges):
    """In-memory graph from (src, dst, line, lazy) tuples."""
    graph: dict = {}
    for src, dst, line, lazy in edges:
        graph.setdefault(src, {}).setdefault(dst, []).append(Edge(line, lazy, ("x",)))
        graph.setdefault(dst, {})
    return graph


def _file(module: str) -> str:
    return module.replace(".", "/") + ".py"


_PAIR = {("p.a", "p.b"): (frozenset({"x"}), "test")}


def test_scc_check_accepts_an_exact_two_module_cycle():
    graph = _g(("p.a", "p.b", 3, True), ("p.b", "p.a", 4, False))
    assert _allowlist_scc_problems(graph, _PAIR, _file) == []


def test_scc_check_fails_a_third_module_in_the_cycle():
    graph = _g(("p.a", "p.b", 3, True), ("p.b", "p.z", 4, False), ("p.z", "p.a", 5, False))
    (msg,) = _allowlist_scc_problems(graph, _PAIR, _file)
    assert "p.z" in msg and "p/b.py:4" in msg and "p/z.py:5" in msg


def test_scc_check_fails_a_new_back_edge_closing_a_second_cycle():
    graph = _g(("p.a", "p.b", 3, True), ("p.b", "p.a", 4, False), ("p.b", "p.c", 6, False), ("p.c", "p.a", 7, True))
    (msg,) = _allowlist_scc_problems(graph, _PAIR, _file)
    assert "p.c" in msg


def test_hoisted_check_fails_a_module_level_allowlisted_import():
    graph = _g(("p.a", "p.b", 3, True), ("p.a", "p.b", 9, False), ("p.b", "p.a", 4, False))
    (msg,) = _hoisted_problems(graph, _PAIR, _file)
    assert "p/a.py:9" in msg and "p/a.py:3" not in msg


def test_hoisted_check_accepts_all_lazy_edges():
    graph = _g(("p.a", "p.b", 3, True), ("p.b", "p.a", 4, False))
    assert _hoisted_problems(graph, _PAIR, _file) == []


def _allowlist_scc_problems(graph, allowed, file_of):
    """Allowlisted edges whose strongly connected component is not exactly {src, dst}.

    Runs on the UNPRUNED graph, so a new path through an allowlisted edge (a third
    module in the cycle, or a new back-edge into either end) is reported with the
    extra modules and every edge inside the component as file:line.
    """
    comps = cyclic_components(graph)
    problems = []
    for src, dst in allowed:
        comp = next((c for c in comps if src in c and dst in c), None)
        if comp is None or comp == frozenset({src, dst}):
            continue  # a vanished edge is reported by the stale checks
        lines = [
            f"allowlisted edge {src} -> {dst} sits in a cycle of {len(comp)} modules; "
            f"extra modules: {sorted(comp - {src, dst})}"
        ]
        for a in sorted(comp):
            for b, edges in sorted(graph[a].items()):
                if b in comp:
                    for e in edges:
                        where = "lazy" if e.lazy else "top-level"
                        lines.append(f"  {file_of(a)}:{e.line} -> {b} {list(e.names)} ({where})")
        problems.append("\n".join(lines))
    return problems


def _hoisted_problems(graph, allowed, file_of):
    """Allowlisted edges with any module-level import (they must stay function-local)."""
    return [
        f"allowlisted edge {src} -> {dst} is imported at module level at {file_of(src)}:{e.line}; "
        "it must stay function-local"
        for src, dst in allowed
        for e in graph.get(src, {}).get(dst, [])
        if not e.lazy
    ]


def test_allowlisted_edges_are_isolated_two_module_cycles(src_graph):
    problems = _allowlist_scc_problems(src_graph, ALLOWED_CYCLE_EDGES, _module_file)
    assert not problems, "a new cycle runs through an allowlisted edge:\n" + "\n".join(problems)


def test_allowlisted_edges_stay_function_local(src_graph):
    problems = _hoisted_problems(src_graph, ALLOWED_CYCLE_EDGES, _module_file)
    assert not problems, "\n".join(problems)
