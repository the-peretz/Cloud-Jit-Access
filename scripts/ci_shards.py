"""Opt in with -p scripts.ci_shards --shard=N to run one PR matrix partition."""

from collections import Counter
from collections.abc import Mapping

import pytest

SHARDS = 4


def allocate(counts: Mapping[str, int], total: int) -> dict[str, int]:
    """Assign the largest files first, breaking ties by path then shard index."""
    if total < 1:
        raise ValueError(total)
    loads = [0] * total
    assignment = {}
    for path in sorted(counts, key=lambda key: (-counts[key], key)):
        index = min(range(total), key=loads.__getitem__)
        assignment[path] = index
        loads[index] += counts[path]
    return assignment


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption("--shard", type=int, choices=range(SHARDS), help="Zero-based PR test shard")


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    shard = config.getoption("shard")
    if shard is None:
        return
    assignment = allocate(Counter(item.path.as_posix() for item in items), SHARDS)
    selected, deselected = [], []
    for item in items:
        if assignment[item.path.as_posix()] == shard:
            selected.append(item)
        else:
            deselected.append(item)
    config.hook.pytest_deselected(items=deselected)
    items[:] = selected
