"""Pure access-list logic for the GCP lane: no I/O, no Google call.

A project's IAM policy is replaced whole, so every write is checked here first: it may add or remove exactly one
whole binding, and only the bot's own (tagged by exact title). Functions return new objects and never mutate
their argument. Members are never logged.
"""

from __future__ import annotations

import copy
import re
from datetime import datetime, timezone

from src.core.gcp import BINDING_TITLE_PREFIX, binding_title, expiry_expression, is_request_id

REQUIRED_VERSION = 3


class GuardRefused(Exception):
    """A write would change more than the one tagged binding; nothing was sent."""


def _expression(binding: dict) -> str:
    return (binding.get("condition") or {}).get("expression", "")


def _title(binding: dict) -> str:
    title = (binding.get("condition") or {}).get("title")
    return title if isinstance(title, str) else ""


def entries(policy: dict) -> list[dict]:
    return [
        {"role": b.get("role", ""), "member": m, "title": _title(b), "expression": _expression(b)}
        for b in policy.get("bindings", [])
        for m in b.get("members", [])
    ]


def tagged_indexes(policy: dict, request_id: str) -> list[int]:
    title = binding_title(request_id)
    return [i for i, b in enumerate(policy.get("bindings", [])) if _title(b) == title]


def matches(binding: dict, *, role: str, expires_epoch: int) -> bool:
    return (
        binding.get("role") == role
        and _expression(binding) == expiry_expression(expires_epoch)
        and len(binding.get("members", [])) == 1
    )


def with_binding(policy: dict, *, role: str, member: str, request_id: str, expires_epoch: int) -> dict:
    out = copy.deepcopy(policy)
    out.setdefault("bindings", []).append(
        {
            "role": role,
            "members": [member],
            "condition": {"title": binding_title(request_id), "expression": expiry_expression(expires_epoch)},
        }
    )
    out["version"] = REQUIRED_VERSION
    return out


def without_binding(policy: dict, index: int) -> dict:
    bindings = policy.get("bindings", [])
    if not 0 <= index < len(bindings):
        raise GuardRefused("binding index out of range")
    out = copy.deepcopy(policy)
    del out["bindings"][index]
    return out


def held(binding: dict) -> dict:
    return {
        "role": binding.get("role", ""),
        "members": list(binding.get("members", [])),
        "expression": _expression(binding),
    }


def check_one_binding_change(before: dict, after: dict, *, request_id: str) -> None:
    if after.get("version") != REQUIRED_VERSION:
        raise GuardRefused("policy version must be 3")
    rest_before = {k: v for k, v in before.items() if k not in ("bindings", "version")}
    rest_after = {k: v for k, v in after.items() if k not in ("bindings", "version")}
    if rest_before != rest_after:
        raise GuardRefused("write changes something outside bindings")

    old = before.get("bindings", [])
    new = after.get("bindings", [])
    if old == new:
        return
    title = binding_title(request_id)
    if len(new) == len(old) + 1:
        longer, shorter = new, old
    elif len(new) == len(old) - 1:
        longer, shorter = old, new
    else:
        raise GuardRefused("write changes more than one binding")
    for i, candidate in enumerate(longer):
        if longer[:i] + longer[i + 1 :] == shorter:
            if _title(candidate) == title:
                return
            raise GuardRefused("the changed binding is not the tagged one")
    raise GuardRefused("write changes more than one binding")


_EXPIRY_RE = re.compile(r'request\.time < timestamp\("(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)"\)')


def expiry_epoch(expression: object) -> int | None:
    """The epoch inside exactly the ``expiry_expression`` format, else None (never guessed from other text)."""
    if not isinstance(expression, str):
        return None
    found = _EXPIRY_RE.fullmatch(expression)
    if found is None:
        return None
    try:
        epoch = int(datetime.strptime(found.group(1), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    except ValueError:
        return None
    return epoch if expiry_expression(epoch) == expression else None


def _is_expired_leftover(binding: dict, *, role: str, member: str, now_epoch: int, min_age_seconds: int) -> bool:
    title = _title(binding)
    if not title.startswith(BINDING_TITLE_PREFIX) or not is_request_id(title[len(BINDING_TITLE_PREFIX) :]):
        return False
    members = binding.get("members")
    if binding.get("role") != role or not isinstance(members, list) or len(members) != 1:
        return False
    if not isinstance(members[0], str) or members[0].lower() != member.lower():
        return False
    epoch = expiry_epoch(_expression(binding))
    return epoch is not None and epoch <= now_epoch - min_age_seconds


def expired_leftover_indexes(
    policy: dict, *, role: str, member: str, now_epoch: int, min_age_seconds: int
) -> list[int]:
    """Bindings the bot itself wrote (exact title), for this role and sole member, expired at least ``min_age_seconds`` ago."""
    return [
        i
        for i, b in enumerate(policy.get("bindings", []))
        if _is_expired_leftover(b, role=role, member=member, now_epoch=now_epoch, min_age_seconds=min_age_seconds)
    ]


def check_prune_one_leftover(
    before: dict, after: dict, *, role: str, member: str, now_epoch: int, min_age_seconds: int
) -> None:
    """The prune write may only delete one expired bot leftover for this role and member; everything else is equal."""
    if after.get("version") != REQUIRED_VERSION:
        raise GuardRefused("policy version must be 3")
    if {k: v for k, v in before.items() if k not in ("bindings", "version")} != {
        k: v for k, v in after.items() if k not in ("bindings", "version")
    }:
        raise GuardRefused("write changes something outside bindings")
    old = before.get("bindings", [])
    new = after.get("bindings", [])
    if len(new) != len(old) - 1:
        raise GuardRefused("prune must remove exactly one binding")
    leftovers = set(
        expired_leftover_indexes(before, role=role, member=member, now_epoch=now_epoch, min_age_seconds=min_age_seconds)
    )
    for i in range(len(old)):
        if old[:i] + old[i + 1 :] == new:
            if i in leftovers:
                return
            # An identical twin elsewhere is the same binding; any matching index that is a leftover is enough.
            continue
    raise GuardRefused("the removed binding is not an expired leftover")
