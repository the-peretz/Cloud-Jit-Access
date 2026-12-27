"""Pure access-list logic for the GCP lane: no I/O, no Google call.

A project's IAM policy is replaced whole, so every write is checked here first: it may add or remove exactly one
whole binding, and only the bot's own (tagged by exact title). Functions return new objects and never mutate
their argument. Members are never logged.
"""

from __future__ import annotations

import copy

from src.core.gcp import binding_title, expiry_expression

REQUIRED_VERSION = 3


class GuardRefused(Exception):
    """A write would change more than the one tagged binding; nothing was sent."""


def _expression(binding: dict) -> str:
    return (binding.get("condition") or {}).get("expression", "")


def _title(binding: dict) -> str:
    return (binding.get("condition") or {}).get("title", "")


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
