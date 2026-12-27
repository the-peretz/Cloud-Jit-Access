"""Persistence for the ordered-ruleset document, plus the two SCIM reads
eligibility needs.

**Why the SCIM reads live here and not in the api layer's store.**
``src/core/`` may never import ``src/api/`` (``tests/core/test_layering.py``
enforces it), and the SCIM *write*-side store -- with all its RFC resource
semantics and its fail-closed write ordering -- lives at
``src/api/scim/store.py``. So eligibility cannot ask that module for anything.
It does not need to: ``src/core/scim_store.py`` already owns the read path
against the same two tables (``get_user_record_by_email`` is a Query on the
``email-index`` GSI, never a Scan; ``list_group_records`` is the group scan), so
this module delegates to it rather than adding a third reader. There are
deliberately two *modules* over these tables -- api owns SCIM writes, core owns
policy-facing reads -- and the alternative (core importing api, or moving the
SCIM store into ``src/services/``, which knows nothing about SCIM) is worse.

**Normalization is NOT done here.** ``get_scim_user_by_email`` passes the email
through verbatim, exactly as ``scim_store.get_user_record_by_email`` does. The
``email-index`` hash key is the lowercased email, so *someone* must lowercase --
and that someone is ``src/core/policies.py``, which is the only caller and the
only place that knows a mixed-case Slack profile email is an ordinary input
rather than a bug. Keeping normalization in one place means one test pins it;
normalizing in both would make the guard in ``policies`` untestable.

Raw DynamoDB operations belong in ``src/services/dynamo.py``; every function
below delegates to one by name, the same shape ``src/core/scim_store.py`` and
``src/core/api_keys.py`` use.
"""

from __future__ import annotations

from src.core import scim_store
from src.services import dynamo


# --- role policies (the single ordered-ruleset document) --------------------


RULESET_KEY = "ruleset"


def get_ruleset() -> dict | None:
    """The ordered-ruleset document, or None before the migration has run.

    ``version`` is coerced to int: DynamoDB numbers deserialize as Decimal,
    and the optimistic-lock comparison must be int == int everywhere.
    """
    item = dynamo.get_role_policy_item(RULESET_KEY)
    if isinstance(item, dict) and "version" in item:
        item["version"] = int(item["version"])
    return item


def put_ruleset_record(item: dict, *, expected_version: int | None) -> None:
    """Persist an already-validated ruleset document, conditionally.

    Validation (shape, actions, principals, scim_id patterns) lives in
    ``src.core.policies.save_ruleset`` -- calling this directly bypasses it.
    """
    dynamo.put_ruleset_item(item, expected_version=expected_version)


# --- SCIM reads (see the module docstring for why they are here) -------------


def get_scim_user_by_email(email: str) -> dict | None:
    """One ScimUser row via the ``email-index`` GSI. Email passed VERBATIM."""
    return scim_store.get_user_record_by_email(email)


def get_scim_group_ids() -> set[str]:
    """The set of scim_ids of groups that still EXIST.

    Used only to intersect a rule's ``principal.groups`` against reality, so a
    deleted group can never grant eligibility. The full row is fetched (the
    shipped ``scan_scim_group_items`` is unprojected) and only ``scim_id`` is
    kept; the directory is tens of groups, so this stays cheap.
    """
    return {
        record["scim_id"]
        for record in scim_store.list_group_records()
        if isinstance(record, dict) and record.get("scim_id")
    }
