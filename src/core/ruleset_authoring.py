"""The console's ruleset body, normalised into what core stores.

BLOCKER 1 (WRITE SIDE) EXTRACTED THIS, and the reason is a defect it already
prevents rather than tidiness. Authoring moved to the trusted boundary while
the console's request shape stayed where it was, in ``src/api/routers/rules.py``.
The boundary's first implementation passed the request's ``rules`` list
STRAIGHT to ``build_ruleset_document`` -- skipping this normalisation -- and the
consequence is not cosmetic:

  * ``agent_initiated: null`` is what the console sends for a rule that never
    named it. ``validate_ruleset`` REJECTS a non-boolean, so the first real
    console save of such a rule would have been a hard 400. Verified against
    the real validator, not reasoned about.
  * ``everyone: false`` alongside ``groups`` validates, so this one is silent:
    the stored document grows an explicit key the tri-state readers do not
    expect.
  * ``users`` would keep whatever case the operator typed, and
    ``_principal_matches`` compares lowercased emails -- a rule that
    quietly matches nobody.

So the normalisation is a CONTRACT, not presentation, and two writers must not
each own a copy of it. ``rules.py`` and ``security/admin_authoring.py`` both
call this.

DELIBERATELY PURE, AND FREE OF THE API'S TYPES. It takes plain dicts rather
than the router's pydantic models, because the boundary parses raw JSON and has
no pydantic layer -- and because ``tests/api/test_api_layering.py`` forbids core
from importing api symbols. The router still owns request VALIDATION (pydantic)
and response SHAPING; this owns only the translation between a validated
console body and the arguments core accepts.
"""

from __future__ import annotations

from typing import Any

from src.core.policies import normalise_group_id

#: The keys dropped when they carry "absent" rather than a value. Each is a
#: tri-state or optional field where a present-but-null key changes meaning:
#: see the module docstring for what each one breaks.
_DROPPED_WHEN_NULL = ("description", "agent_initiated", "azure_max_hours")


def normalise_console_rules(rules: Any) -> list[dict]:
    """Translate the console's rule list into the shape core validates.

    Mirrors ``src/api/routers/rules.py``'s original inline normalisation
    exactly:

      * ``principal.everyone`` is dropped unless it is literally ``True``
        (core validates one-of principal shapes).
      * an empty/absent ``rule_id`` is dropped so ``build_ruleset_document``
        assigns one.
      * ``description``/``agent_initiated`` are dropped when ``None``.
        ``is None``, never a truthiness test: an explicit ``agent_initiated:
        False`` is a real value and must survive.
      * ``principal.users`` are stripped and lowercased, because that is what
        the matcher compares against.

    Unknown keys are PASSED THROUGH rather than filtered: ``validate_ruleset``
    is the authority on what a rule may contain, and silently dropping a field
    here would hide a rejection the writer should see.
    """
    if not isinstance(rules, list):
        return []

    normalised: list[dict] = []
    for rule in rules:
        if not isinstance(rule, dict):
            # Left for validate_ruleset to reject with its own message, rather
            # than skipped -- a dropped malformed rule would be a silent
            # partial save.
            normalised.append(rule)
            continue

        entry = dict(rule)
        principal = dict(entry.get("principal") or {})

        if principal.get("everyone") is not True:
            principal.pop("everyone", None)
        users = principal.get("users")
        if isinstance(users, list):
            principal["users"] = [u.strip().lower() for u in users if isinstance(u, str)]
        groups = principal.get("groups")
        if isinstance(groups, list):
            # Non-strings are kept so validate_ruleset rejects them; padded ids are stored stripped.
            principal["groups"] = [normalise_group_id(g) or g if isinstance(g, str) else g for g in groups]
        entry["principal"] = principal

        if not entry.get("rule_id"):
            entry.pop("rule_id", None)
        for key in _DROPPED_WHEN_NULL:
            if key in entry and entry[key] is None:
                entry.pop(key)

        normalised.append(entry)
    return normalised


__all__ = ["normalise_console_rules"]
