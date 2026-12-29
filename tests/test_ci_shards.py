"""File allocation and real pytest invocation for the PR matrix."""

import subprocess
import sys
from pathlib import Path

import pytest


def test_balance_whole_files_with_stable_ties():
    from scripts.ci_shards import allocate

    counts = {"b": 4, "a": 4, "d": 1, "c": 3, "e": 1, "z": 8}
    expected = {"z": 0, "a": 1, "b": 2, "c": 3, "d": 3, "e": 1}
    assert allocate(counts, 4) == expected
    assert allocate(dict(reversed(counts.items())), 4) == expected
    assert allocate({}, 4) == {}
    assert allocate(counts, 1) == dict.fromkeys(counts, 0)


@pytest.mark.parametrize("total", [-1, 0])
def test_invalid_total(total):
    from scripts.ci_shards import allocate

    with pytest.raises(ValueError):
        allocate({}, total)


@pytest.mark.parametrize("shard", [None, "0", "-1", "4", "oops"])
def test_plugin_runs_selected_files_in_collection_order(tmp_path, shard):
    files = []
    for letter in "edcba":
        path = tmp_path / f"test_{letter}.py"
        path.write_text("def test_case(): pass\n")
        files.append(str(path))
    args = [sys.executable, "-m", "pytest", "-p", "scripts.ci_shards", "-p", "no:cacheprovider", "-v"]
    if shard is not None:
        args.append(f"--shard={shard}")
    result = subprocess.run(args + files, cwd=Path(__file__).parents[1], capture_output=True, text=True, timeout=30)
    if shard not in (None, "0"):
        assert result.returncode == pytest.ExitCode.USAGE_ERROR
        assert "--shard" in result.stderr
        return
    assert result.returncode == 0, result.stderr
    passed = [line.split("::")[0] for line in result.stdout.splitlines() if "::test_case PASSED" in line]
    assert [Path(name).name for name in passed] == [f"test_{s}.py" for s in ("edcba" if shard is None else "ea")]
