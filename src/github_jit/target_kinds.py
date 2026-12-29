"""What a stored GitHub JIT request asks for.

Rows written before kinds existed carry no ``target_kind`` and are repository
requests. Any other absence of meaning is not: a present but unreadable value
must never fall back to repository.
"""

from collections.abc import Mapping

TARGET_KIND = "target_kind"
REPOSITORY = "repository"
TEAM = "team"
INVALID = "invalid"


def target_kind_of(item: Mapping) -> str:
    if TARGET_KIND not in item:
        return REPOSITORY
    kind = item[TARGET_KIND]
    return kind if isinstance(kind, str) and kind else INVALID
