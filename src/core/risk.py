"""Deployment policy can remove automatic approval, never authorize access."""

import json
import logging
import os
import re
from fnmatch import fnmatchcase

logger = logging.getLogger(__name__)


def _unique_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _parse(raw: str) -> dict:
    if len(raw) > 384:
        raise ValueError("oversized policy")
    rules = json.loads(raw, object_pairs_hook=_unique_keys)
    if not isinstance(rules, dict) or not rules or rules.keys() - {"permissions", "accounts", "max_hours"}:
        raise ValueError("invalid policy keys")
    for key, pattern in (("accounts", r"[a-zA-Z0-9._:/@+=,-]+"), ("permissions", r"[a-zA-Z0-9._:/@+=,*?-]+")):
        if key in rules:
            values = rules[key]
            if (
                not isinstance(values, list)
                or not values
                or any(not isinstance(value, str) or not re.fullmatch(pattern, value) for value in values)
            ):
                raise ValueError("invalid policy list")
    if "max_hours" in rules and (type(rules["max_hours"]) is not int or rules["max_hours"] < 1):
        raise ValueError("invalid duration")
    return rules


def requires_manual_review(permission: str, account_id: str, requested_hours: int | None) -> bool:
    """Check the original request, before any automatic duration reduction."""
    raw = os.getenv("RISK_APPROVALS")
    if raw is None:
        return False
    try:
        rules = _parse(raw)
    except ValueError:
        logger.error("Invalid RISK_APPROVALS configuration, requiring manual review")
        return True

    if "max_hours" in rules and (type(requested_hours) is not int or not 1 <= requested_hours <= rules["max_hours"]):
        return True
    if "accounts" in rules and (not account_id or account_id in rules["accounts"]):
        return True
    return "permissions" in rules and (
        not permission or any(fnmatchcase(permission.casefold(), p.casefold()) for p in rules["permissions"])
    )
