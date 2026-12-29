"""One-shot migration: CloudAccess-RolePolicies rows -> the ordered ruleset.

The old per-row engine was deleted from src/ in Task 7. legacy_decide below
is a FROZEN, standalone copy of its semantics -- it imports nothing from
src.core (there is nothing left there to import) -- kept ONLY so this
script's differential replay can compare "what the old engine would have
answered" against "what the new ordered-ruleset engine answers" for the same
(subject, request) domain, before the new document is ever written for real.
Duplication here is deliberate (spec Sec.7): this script is the one place old
semantics may still exist in the codebase.

Run BEFORE deploying the ruleset engine (live code ignores the new item):
    AWS_PROFILE=jit-operator AWS_DEFAULT_REGION=us-east-1 \\
        .venv/bin/python scripts/migrate_policies_to_ruleset.py            # dry-run
        ... --write                                                        # create the document
        ... --cleanup                                                      # AFTER deploy + verify: delete legacy rows
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone

from src.core import policy_store
from src.core.errors import RulesetVersionConflict
from src.core.policies import RULESET_KEY, evaluate_ruleset, named_group_ids, validate_ruleset
from src.services import dynamo

BLOCK_SEGMENT = "*"
_RULED_DIVERGENCE_REASON = (
    "ruled divergence (spec Sec.4 step 1): an unpolicied triple requested by an "
    "unresolvable (group_ids is None) subject under 'open' posture -- the old "
    "engine fell through to allow, the new engine's pre-walk gate always denies "
    "an unresolvable requester. Accepted semantic change, not a migration bug."
)
_MAX_PRINTED_SAMPLE = 25


def _is_block(row: dict) -> bool:
    return row.get("permission") == BLOCK_SEGMENT


def _account_scope(row: dict) -> list[str]:
    account = (row.get("account_id") or "").strip()
    return [account] if account else ["*"]


def _clean_groups(row: dict) -> list[str]:
    return [g.strip() for g in (row.get("allowed_groups") or []) if isinstance(g, str) and g.strip()]


def _principal_for(row: dict) -> dict:
    """The old engine's `everyone is True` check is the ONLY truthy test that
    counts -- an `everyone: "yes"` or `everyone: 1` row was never special to
    it, and this must not become special here either.

    A row with no usable groups (empty `allowed_groups`, or every entry
    blank/non-str) and `everyone` not True admitted NOBODY under the old
    engine: `group_ids & (allowed & live)` is always false against an empty
    `allowed`, and a `group_ids is None` requester was already denied before
    that intersection ran. `validate_ruleset` would reject a principal with
    no everyone/groups/users at all, so such a row is translated as an
    everyone-DENY over its own scope -- NOT dropped. Dropping it would let a
    later, broader rule (e.g. a global allow with the same provider+
    permission) admit a subject the old engine denied outright, which is
    exactly the kind of silent widening this migration must not introduce.
    """
    if row.get("everyone") is True:
        return {"everyone": True}
    groups = _clean_groups(row)
    if not groups:
        return {"everyone": True, "_deny_only": True}
    return {"groups": groups, "users": []}


def convert(rows: list[dict], posture: str) -> dict:
    """Blocks first (everyone-denies), then per-account allows, then global
    allows -- each allow followed by its shadow everyone-deny where the old
    resolve-then-judge semantics require one (open posture: always; deny
    posture: only when a LATER rule could match the same
    (provider, permission, account) triple -- i.e. a per-account row whose
    provider+permission also has a global row).

    Ordering (blocks, then per-account, then global; each list sorted by
    policy_id) is a shape guarantee this function's own tests and the
    replay depend on -- it is not just cosmetic: the old engine's own
    resolution order was block -> per-account -> global -> posture, and the
    ruleset's first-match-wins walk must reproduce that same precedence.
    """
    for row in rows:
        if "auto_approve" in row and not _is_block(row):
            sys.exit(
                f"row {row.get('policy_id')} sets auto_approve — the spec dropped "
                "this field; revisit the design before migrating"
            )
    now = datetime.now(timezone.utc).isoformat()
    rules: list[dict] = []
    counter = 0

    def add(action: str, row: dict, *, permissions: list[str], principal: dict, note: str) -> None:
        nonlocal counter
        counter += 1
        principal = dict(principal)
        principal.pop("_deny_only", None)
        rules.append(
            {
                "rule_id": f"r_mig{counter:03d}",
                "description": note,
                "providers": [row["provider"]],
                "accounts": _account_scope(row),
                "permissions": permissions,
                "principal": principal,
                "action": action,
                "enabled": True,
                "created_at": row.get("created_at") or now,
                "updated_at": now,
                "updated_by": "migration",
            }
        )

    blocks = [r for r in rows if _is_block(r)]
    per_account = [r for r in rows if not _is_block(r) and (r.get("account_id") or "").strip()]
    global_rows = [r for r in rows if not _is_block(r) and not (r.get("account_id") or "").strip()]

    for row in sorted(blocks, key=lambda r: r["policy_id"]):
        add(
            "deny",
            row,
            permissions=["*"],
            principal={"everyone": True},
            note=f"migrated account block {row['policy_id']}",
        )

    global_keys = {(r["provider"], r["permission"]) for r in global_rows}
    for row in sorted(per_account, key=lambda r: r["policy_id"]):
        principal = _principal_for(row)
        deny_only = principal.pop("_deny_only", False)
        if deny_only:
            add(
                "deny",
                row,
                permissions=[row["permission"]],
                principal={"everyone": True},
                note=f"migrated policy {row['policy_id']} (no resolvable groups — admits nobody)",
            )
            continue
        add(
            "allow",
            row,
            permissions=[row["permission"]],
            principal=principal,
            note=f"migrated policy {row['policy_id']}",
        )
        if posture == "open" or (row["provider"], row["permission"]) in global_keys:
            add(
                "deny",
                row,
                permissions=[row["permission"]],
                principal={"everyone": True},
                note=f"shadow of {row['policy_id']} (old per-account row shadowed everything below)",
            )
    for row in sorted(global_rows, key=lambda r: r["policy_id"]):
        principal = _principal_for(row)
        deny_only = principal.pop("_deny_only", False)
        if deny_only:
            add(
                "deny",
                row,
                permissions=[row["permission"]],
                principal={"everyone": True},
                note=f"migrated policy {row['policy_id']} (no resolvable groups — admits nobody)",
            )
            continue
        add(
            "allow",
            row,
            permissions=[row["permission"]],
            principal=principal,
            note=f"migrated policy {row['policy_id']}",
        )
        if posture == "open":
            add(
                "deny",
                row,
                permissions=[row["permission"]],
                principal={"everyone": True},
                note=f"shadow of {row['policy_id']} (open posture: resolved-but-unmatched denied)",
            )

    ruleset = {
        "policy_id": RULESET_KEY,
        "version": 1,
        "default_action": "deny" if posture == "deny" else "allow",
        "rules": rules,
        "updated_at": now,
        "updated_by": "migration",
    }
    try:
        validate_ruleset(ruleset["default_action"], rules)  # shape-only; stale groups legal
    except ValueError as error:
        sys.exit(f"migration produced an invalid ruleset document: {error}")
    return ruleset


def legacy_decide(
    rows: list[dict],
    posture: str,
    *,
    email,
    group_ids,
    live_group_ids,
    provider: str,
    account_id,
    permission: str,
) -> bool:
    """The pre-2026-08-21 engine, frozen for the differential replay only.

    Mirrors: account_blocked -> resolve per-account -> resolve global ->
    posture; then _is_eligible_under (None denies; everyone is True allows;
    group ∩ allowed ∩ live). `email` is accepted for interface parity with
    the old signature but unused -- the old engine never consulted the
    requester's address, only their resolved group_ids.
    """
    del email
    by_id = {r["policy_id"]: r for r in rows}
    account = (account_id or "").strip() if isinstance(account_id, str) else ""
    if account and account != "*" and f"{provider}#*#{account}" in by_id:
        return False
    policy = None
    if account:
        policy = by_id.get(f"{provider}#{permission}#{account}")
    if policy is None:
        policy = by_id.get(f"{provider}#{permission}#*")
    if policy is None:
        return posture != "deny"
    if group_ids is None:
        return False
    if policy.get("everyone") is True:
        return True
    allowed = {g.strip() for g in (policy.get("allowed_groups") or []) if isinstance(g, str) and g.strip()}
    return bool(group_ids & (allowed & set(live_group_ids)))


def _new_engine_decision(ruleset: dict, *, email, group_ids, live_group_ids, provider, account_id, permission) -> bool:
    """The OUTCOME BOUNDARY the replay actually compares against: production's
    evaluate_request, not the pure evaluate_ruleset in isolation.

    evaluate_request pre-walk-denies any requester whose group_ids is None
    BEFORE the ruleset is ever consulted (src/core/policies.py, case 3) --
    an unresolvable requester can never fall through to default_action, even
    an "allow" one, and even when no everyone-deny rule exists to catch them.
    evaluate_ruleset alone is looser here (it would fall through to
    default_action), so this wrapper reproduces the live gate rather than
    calling evaluate_ruleset directly for a None subject. See the module
    docstring and tests/scripts/test_migrate_policies_to_ruleset.py::
    TestGroupIdsNoneMirrorsTheProductionPreWalkGate for why this must not be
    "simplified" back to a bare evaluate_ruleset call.
    """
    if group_ids is None:
        return False
    return (
        evaluate_ruleset(
            ruleset,
            email=email,
            group_ids=group_ids,
            live_group_ids=set(live_group_ids),
            provider=provider,
            account_id=account_id,
            permission=permission,
        ).action
        != "deny"
    )


def replay(
    rows: list[dict],
    posture: str,
    ruleset: dict,
    subjects,
    live_group_ids,
    triples,
    *,
    with_ruled_divergences: bool = False,
):
    """Compare legacy_decide against the new-engine outcome boundary over the
    full (subject x triple) domain.

    Returns a flat list of REAL mismatches (empty == identical) by default,
    matching the brief's `replay(...) == []` call shape. Pass
    `with_ruled_divergences=True` to additionally get back the RULED,
    accepted divergences (spec Sec.4 step 1) as a second list -- callers that
    want to report-but-not-fail on those opt in explicitly; existing callers
    of the plain signature keep seeing only genuine mismatches.

    A ruled divergence is exactly: group_ids is None, legacy_decide says True
    (which only happens for an UNPOLICIED triple under "open" posture --
    under "deny" the fall-through is always False), and the new engine says
    False. That is the one accepted behavior change; anything else that
    disagrees is a real mismatch.
    """
    mismatches = []
    ruled = []
    for email, group_ids in subjects:
        for provider, account_id, permission in triples:
            old = legacy_decide(
                rows,
                posture,
                email=email,
                group_ids=group_ids,
                live_group_ids=live_group_ids,
                provider=provider,
                account_id=account_id,
                permission=permission,
            )
            new = _new_engine_decision(
                ruleset,
                email=email,
                group_ids=group_ids,
                live_group_ids=live_group_ids,
                provider=provider,
                account_id=account_id,
                permission=permission,
            )
            if old == new:
                continue
            entry = {
                "email": email,
                "provider": provider,
                "account_id": account_id,
                "permission": permission,
                "old": old,
                "new": new,
            }
            if group_ids is None and old is True and new is False:
                entry["reason"] = _RULED_DIVERGENCE_REASON
                ruled.append(entry)
            else:
                mismatches.append(entry)
    if with_ruled_divergences:
        return mismatches, ruled
    return mismatches


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def _read_posture() -> str:
    """Anything but exactly "deny" (case/space-insensitive) is "open",
    replicating the deleted reader's bias (spec: fail-open on garbage)."""
    raw = dynamo.get_config_value("policy_default")
    if isinstance(raw, str) and raw.strip().lower() == "deny":
        return "deny"
    return "open"


def _read_rows() -> list[dict]:
    rows = dynamo.scan_role_policy_items(consistent=True)
    return [r for r in rows if r.get("policy_id") != RULESET_KEY]


def _principal_summary(principal: dict) -> str:
    if principal.get("everyone") is True:
        return "everyone"
    groups = principal.get("groups") or []
    users = principal.get("users") or []
    parts = []
    if groups:
        parts.append(f"groups={len(groups)}")
    if users:
        parts.append(f"users={len(users)}")
    return ", ".join(parts) or "nobody"


def _print_rule_table(ruleset: dict) -> None:
    print(f"default_action={ruleset['default_action']}  rules={len(ruleset['rules'])}")
    for index, rule in enumerate(ruleset["rules"]):
        print(
            f"  [{index:>3}] {rule['action']:5} "
            f"provider={','.join(rule['providers']):10} "
            f"accounts={','.join(rule['accounts']):20} "
            f"permissions={','.join(rule['permissions']):24} "
            f"principal=({_principal_summary(rule['principal'])})  {rule['description']}"
        )


def _scim_subjects(named) -> tuple[list, set]:
    """Every ScimUsers row as (email, group_ids) -- `active is not True` (or
    a missing/blank email) resolves to group_ids=None, mirroring
    _user_group_ids_strict -- plus one synthetic unresolvable subject. Live
    group ids come from policy_store.get_scim_group_ids(named) -- a keyed
    read of the groups the rows and the new rules name (the same read the new
    engine's principal-matching intersects against).

    Uses dynamo.scan_scim_user_items() directly (not scim_store) -- this
    script is not layer-bound, and the brief names this function explicitly.
    """
    subjects = []
    for user in dynamo.scan_scim_user_items():
        email = user.get("email")
        if not isinstance(email, str) or not email.strip():
            continue
        if user.get("active") is not True:
            subjects.append((email.strip(), None))
            continue
        group_ids = {g for g in (user.get("group_ids") or []) if isinstance(g, str) and g}
        subjects.append((email.strip(), group_ids))
    subjects.append(("unknown@nowhere.example", None))
    live_group_ids = policy_store.get_scim_group_ids(named)
    return subjects, live_group_ids


_KNOWN_PROVIDERS = ("aws", "tencent", "alicloud")


def _replay_triples(rows: list[dict]) -> list[tuple]:
    """The (provider, account_id, permission) triples this replay checks: for
    each known provider (plus any provider named only by a row), every
    account CloudAccess-Accounts knows for that provider PLUS every account
    any row for that provider names (a block row's account_id need not exist
    in CloudAccess-Accounts, and the replay must still exercise it), plus
    None and one unknown account id -- crossed with the permissions named by
    any row PLUS one synthetic unknown permission. This is not every
    permission worth checking in the abstract (Minor 3, 2026-08-21 review):
    it is the permission domain any policy row actually mentions, plus that
    one synthetic unknown standing in for the whole unpolicied space -- an
    aggregate check, not per-permission coverage of everything the platform
    could ever grant. There is no provider-agnostic
    account scan (dynamo.get_accounts_by_provider requires a provider), so
    this loops the known/observed provider set explicitly."""
    providers = set(_KNOWN_PROVIDERS) | {r.get("provider") for r in rows if r.get("provider")}
    permissions = {r.get("permission") for r in rows if r.get("permission") and r.get("permission") != BLOCK_SEGMENT}
    permissions.add("unknown-permission")

    triples = []
    for provider in sorted(providers):
        accounts = [a.get("account_id") for a in dynamo.get_accounts_by_provider(provider) if a.get("account_id")]
        row_accounts = [
            r.get("account_id") for r in rows if r.get("provider") == provider and (r.get("account_id") or "").strip()
        ]
        account_ids = list(dict.fromkeys([*accounts, *row_accounts])) + [None, "unknown-account-id"]
        for account_id in account_ids:
            for permission in sorted(permissions):
                triples.append((provider, account_id, permission))
    return triples


def _print_sample(label: str, entries: list[dict]) -> None:
    print(f"{label}: {len(entries)}")
    for entry in entries[:_MAX_PRINTED_SAMPLE]:
        print(f"  {entry}")
    if len(entries) > _MAX_PRINTED_SAMPLE:
        print(f"  ... and {len(entries) - _MAX_PRINTED_SAMPLE} more")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="print the rule table and replay verdict; write nothing (the default with no flags)",
    )
    mode.add_argument("--write", action="store_true", help="create the ruleset document (refuses if one exists)")
    mode.add_argument("--cleanup", action="store_true", help="delete every legacy row (requires the document to exist)")
    args = parser.parse_args(argv)

    rows = _read_rows()
    posture = _read_posture()

    if args.cleanup:
        existing = policy_store.get_ruleset()
        if existing is None:
            print("refusing --cleanup: no ruleset document exists yet — run --write first", file=sys.stderr)
            return 1
        for row in rows:
            dynamo.delete_role_policy_item(row["policy_id"])
            print(f"deleted {row['policy_id']}")
        print(f"cleanup complete: {len(rows)} legacy row(s) deleted")
        return 0

    ruleset = convert(rows, posture)
    _print_rule_table(ruleset)

    # Both engines intersect with the live set, so it must cover every group either one names.
    named = named_group_ids(ruleset["rules"]) | {g for row in rows for g in _clean_groups(row)}
    subjects, live_group_ids = _scim_subjects(named)
    triples = _replay_triples(rows)
    mismatches, ruled = replay(rows, posture, ruleset, subjects, live_group_ids, triples, with_ruled_divergences=True)
    print(f"REPLAY: {len(subjects) * len(triples)} combinations, {len(mismatches)} mismatches")
    if ruled:
        _print_sample("ruled divergences (spec Sec.4 step 1 — tolerated, not failures)", ruled)
    if mismatches:
        _print_sample("MISMATCHES", mismatches)
        print("replay found real mismatches — refusing to write anything", file=sys.stderr)
        return 1

    if args.write:
        try:
            policy_store.put_ruleset_record(ruleset, expected_version=None)
        except RulesetVersionConflict:
            print(
                "refusing --write: a ruleset document already exists — delete the "
                "item first (or use the admin console) before re-running",
                file=sys.stderr,
            )
            return 1
        print("ruleset document written (version=1)")
        return 0

    print("dry-run: nothing written (pass --write to create the document)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
