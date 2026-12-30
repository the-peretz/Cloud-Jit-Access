"""Clear a frozen GitHub repository entitlement and re-record the direct role.

    python scripts/github_jit_unfreeze.py --key <org>/<repo>/<user> --reason "<why>"
    python scripts/github_jit_unfreeze.py ... --confirm <fingerprint> [--accept-role-change]

RUNS UNDER THE OPERATOR'S OWN CREDENTIALS. No Lambda calls
``EntitlementStore.unfreeze_entitlement``, and nothing here writes to GitHub:
the only token requested is the sync broker's, and it is refused unless every
permission on it is ``read``.

A DRY RUN IS THE DEFAULT. An apply reads everything again and writes only if
the fingerprint of what it read is the one the operator confirmed.

STDOUT IS ONE JSON OBJECT AND NOTHING ELSE; every human line goes to stderr.
Exit 0 for a dry run or an apply, 2 for a named refusal, 1 for anything else.
Exception text is never printed, because it can carry the token.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import re
import sys
import uuid
from datetime import datetime, timedelta, timezone

import boto3
from botocore.config import Config as BotoConfig

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from scripts.observe_kill_switch import project_name  # noqa: E402
from src.config import get_table_name  # noqa: E402
from src.github_jit.baseline import observe_direct_baseline  # noqa: E402
from src.github_jit.broker import BASELINE_READ_PERMISSIONS  # noqa: E402
from src.github_jit.client import CallOutcome, GitHubApiClient  # noqa: E402
from src.github_jit.config import GitHubJitConfig  # noqa: E402
from src.github_jit.entitlement_store import (  # noqa: E402
    BaselineConflict,
    CorruptBaselineItem,
    EntitlementStore,
    GrantStillInForce,
    StaleGeneration,
    StaleObservation,
    StoredOperation,
)
from src.github_jit.models import ROLE_ORDER, TERMINAL_STATES, DirectBaseline  # noqa: E402


#: GitHub can apply a timed-out call after its operation finished, and
#: ``updated_at`` is when the worker's run STARTED, so the 180-second
#: quarantine alone is too short.
SETTLE_TIME = timedelta(minutes=15)

_CLEARABLE_FREEZE = "pre_write_state_drifted"
_ENTITLEMENT_KEY = re.compile(r"[1-9][0-9]*/[1-9][0-9]*/[1-9][0-9]*")


#: Every refusal the command can name. The runbook lists each one.
REFUSAL_REASONS = (
    "reason_required",
    "team_key_has_no_freeze",
    "invalid_entitlement_key",
    "entitlement_not_found",
    "not_frozen",
    "unsupported_freeze_reason",
    "operation_active",
    "grant_active",
    "recently_changed",
    "baseline_missing",
    "baseline_unresolved",
    "token_unavailable",
    "token_not_read_only",
    "repository_unresolved",
    "user_unresolved",
    "live_role_unresolved",
    "plan_changed",
    "role_change_not_accepted",
    "actor_and_reason_required",
)


class UnfreezeRefused(Exception):
    """A named refusal. ``detail`` must never carry a token or exception text."""

    def __init__(self, reason: str, detail: str = "") -> None:
        if reason not in REFUSAL_REASONS:
            raise ValueError("unknown refusal reason")
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


@dataclasses.dataclass(frozen=True)
class UnfreezePlan:
    operation: StoredOperation
    stored: DirectBaseline
    observed: DirectBaseline
    role_changes: bool
    possible_leftover_grant: bool
    fingerprint: str


def mint_read_only_token(lambda_client, organization_id: str) -> str:
    """The sync broker's token. The only code here that obtains a credential."""
    try:
        response = lambda_client.invoke(
            FunctionName=f"{project_name()}-github-broker-sync",
            InvocationType="RequestResponse",
            Payload=json.dumps({"organization_id": organization_id}).encode(),
        )
        if response.get("StatusCode") != 200 or response.get("FunctionError"):
            raise UnfreezeRefused("token_unavailable", "the broker invocation failed")
        envelope = json.loads(response["Payload"].read())
    except UnfreezeRefused:
        raise
    except Exception as error:  # noqa: BLE001 -- only the class name may be shown
        raise UnfreezeRefused("token_unavailable", type(error).__name__) from None

    if not isinstance(envelope, dict) or envelope.get("outcome") != "issued":
        raise UnfreezeRefused("token_unavailable", "the broker issued no token; retry")
    token = envelope.get("token")
    if not isinstance(token, str) or not token:
        raise UnfreezeRefused("token_unavailable", "the broker issued no token; retry")
    granted = envelope.get("permissions")
    if (
        not isinstance(granted, dict)
        or any(value != "read" for value in granted.values())
        or not BASELINE_READ_PERMISSIONS.items() <= granted.items()
    ):
        raise UnfreezeRefused("token_not_read_only")
    return token


def build_plan(
    *,
    store,
    lambda_client,
    entitlement_key: str,
    now: datetime,
    opener=None,
) -> UnfreezePlan:
    """Every refusal that does not depend on the operator's confirmation.

    The operation is read FIRST, so the generation the store later checks
    covers everything read after it.
    """
    if entitlement_key.startswith("team/"):
        raise UnfreezeRefused("team_key_has_no_freeze")
    if not _ENTITLEMENT_KEY.fullmatch(entitlement_key):
        raise UnfreezeRefused("invalid_entitlement_key", "expected <organization id>/<repository id>/<user id>")

    operation = store.read_operation_for_action(entitlement_key)
    if operation is None:
        raise UnfreezeRefused("entitlement_not_found")
    if not operation.frozen:
        raise UnfreezeRefused("not_frozen")
    if operation.frozen_reason != _CLEARABLE_FREEZE:
        raise UnfreezeRefused("unsupported_freeze_reason")
    if operation.state not in TERMINAL_STATES:
        raise UnfreezeRefused("operation_active", operation.state.value)
    try:
        store.refuse_unrevoked_grants(entitlement_key)
    except GrantStillInForce:
        raise UnfreezeRefused("grant_active") from None
    try:
        grants = store.read_active_grants_for_action(entitlement_key)
    except (KeyError, TypeError, ValueError):
        raise UnfreezeRefused("grant_active", "a grant row cannot be read") from None
    if now - operation.updated_at < SETTLE_TIME:
        raise UnfreezeRefused("recently_changed", f"last change {operation.updated_at.isoformat()}; wait 15 minutes")
    try:
        stored = store.read_baseline_for_action(entitlement_key)
    except (CorruptBaselineItem, KeyError, TypeError, ValueError):
        raise UnfreezeRefused("baseline_unresolved", "the saved baseline cannot be read") from None
    if stored is None:
        raise UnfreezeRefused("baseline_missing")
    if not stored.known:
        raise UnfreezeRefused("baseline_unresolved")

    observed = _observe(lambda_client, entitlement_key, now=now, opener=opener)

    return UnfreezePlan(
        operation=operation,
        stored=stored,
        observed=observed,
        role_changes=(stored.state, stored.direct_role) != (observed.state, observed.direct_role),
        possible_leftover_grant=bool(grants)
        and _rank(observed.direct_role) > _rank(stored.direct_role)
        and _rank(observed.direct_role) >= min(_rank(grant.role) for grant in grants),
        fingerprint=_fingerprint(entitlement_key, operation, stored, observed),
    )


def _observe(lambda_client, entitlement_key: str, *, now: datetime, opener) -> DirectBaseline:
    organization_id, repository_id, user_id = entitlement_key.split("/")
    client = GitHubApiClient(
        config=GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
        token=mint_read_only_token(lambda_client, organization_id),
        opener=opener,
    )

    found = client.get_repository_by_id(repository_id=repository_id)
    repository = found.data if found.outcome is CallOutcome.SUCCESS and isinstance(found.data, dict) else {}
    owner = repository.get("owner")
    node_id = repository.get("node_id")
    if (
        str(repository.get("id")) != repository_id
        or not isinstance(owner, dict)
        or str(owner.get("id")) != organization_id
        or not isinstance(node_id, str)
        or not node_id
    ):
        raise UnfreezeRefused("repository_unresolved", found.reason or "")

    found = client.get_user_by_id(user_id=user_id)
    user = found.data if found.outcome is CallOutcome.SUCCESS and isinstance(found.data, dict) else {}
    login = user.get("login")
    if str(user.get("id")) != user_id or not isinstance(login, str) or not login:
        raise UnfreezeRefused("user_unresolved", found.reason or "")

    observed = observe_direct_baseline(
        client=client,
        repository_node_id=node_id,
        github_user_id=user_id,
        github_login=login,
        now=now,
    )
    if not observed.known:
        raise UnfreezeRefused("live_role_unresolved", observed.reason or "")
    return observed


def _rank(role: str | None) -> int:
    return -1 if role is None else ROLE_ORDER.index(role)


def _fingerprint(
    entitlement_key: str, operation: StoredOperation, stored: DirectBaseline, observed: DirectBaseline
) -> str:
    # The live observation time is left out, or no apply could ever match.
    seen = {
        "key": entitlement_key,
        "generation": operation.generation,
        "frozen_at": _iso(operation.frozen_at),
        "stored_state": stored.state.value,
        "stored_role": stored.direct_role,
        "stored_observed_at": _iso(stored.observed_at),
        "live_state": observed.state.value,
        "live_role": observed.direct_role,
    }
    return hashlib.sha256(json.dumps(seen, sort_keys=True).encode()).hexdigest()[:16]


def _iso(value: datetime | None) -> str | None:
    return None if value is None else value.isoformat()


def _caller_arn(sts_client) -> str:
    try:
        arn = (sts_client or boto3.client("sts")).get_caller_identity()["Arn"]
    except Exception as error:  # noqa: BLE001 -- only the class name may be shown
        raise UnfreezeRefused("actor_and_reason_required", type(error).__name__) from None
    if not isinstance(arn, str) or not arn.strip():
        raise UnfreezeRefused("actor_and_reason_required", "the caller ARN is unknown")
    return arn


def _apply(store, plan: UnfreezePlan, *, entitlement_key: str, actor: str, reason: str, now: datetime) -> str:
    unfreeze_id = uuid.uuid4().hex
    try:
        store.unfreeze_entitlement(
            entitlement_key,
            operation=plan.operation,
            stored_baseline=plan.stored,
            observed_baseline=plan.observed,
            unfreeze_id=unfreeze_id,
            actor=actor,
            reason=reason,
            now=now,
        )
    except GrantStillInForce:
        raise UnfreezeRefused("grant_active") from None
    except StaleObservation:
        raise UnfreezeRefused("recently_changed") from None
    except (StaleGeneration, BaselineConflict):
        raise UnfreezeRefused("plan_changed", "run the dry run again") from None
    except ValueError as error:
        if str(error) not in ("actor_and_reason_required", "baseline_unresolved"):
            raise
        raise UnfreezeRefused(str(error)) from None
    return unfreeze_id


def _explain(plan: UnfreezePlan) -> None:
    flags = "--confirm <fingerprint>"
    if plan.role_changes:
        flags += " --accept-role-change"
        print(
            f"ROLE CHANGE: saved role: {plan.stored.direct_role or 'none'}, "
            f"live role: {plan.observed.direct_role or 'none'}.",
            file=sys.stderr,
        )
    if plan.possible_leftover_grant:
        print("WARNING: the live role may be left over from a grant. Check before accepting it.", file=sys.stderr)
    print(f"DRY RUN: nothing was written. Apply with {flags}.", file=sys.stderr)


def _run(args, *, store, lambda_client, sts_client, opener, now: datetime) -> dict:
    reason = args.reason.strip()
    if not reason:
        raise UnfreezeRefused("reason_required")
    if store is None:
        store = EntitlementStore(table_name=get_table_name("github_entitlements"))
    if lambda_client is None:
        lambda_client = boto3.client("lambda", config=BotoConfig(read_timeout=35, retries={"max_attempts": 0}))

    plan = build_plan(store=store, lambda_client=lambda_client, entitlement_key=args.key, now=now, opener=opener)
    result = {
        "applied": False,
        "entitlement_key": args.key,
        "generation": plan.operation.generation,
        "frozen_reason": plan.operation.frozen_reason,
        "frozen_at": _iso(plan.operation.frozen_at),
        "saved_role": plan.stored.direct_role,
        "live_role": plan.observed.direct_role,
        "role_changes": plan.role_changes,
        "possible_leftover_grant": plan.possible_leftover_grant,
        "fingerprint": plan.fingerprint,
    }
    if not args.confirm:
        _explain(plan)
        return result

    if args.confirm != plan.fingerprint:
        raise UnfreezeRefused("plan_changed", "run the dry run again")
    if plan.role_changes and not args.accept_role_change:
        raise UnfreezeRefused("role_change_not_accepted", "pass --accept-role-change to save the live role")
    actor = _caller_arn(sts_client)
    unfreeze_id = _apply(store, plan, entitlement_key=args.key, actor=actor, reason=reason, now=now)
    print("UNFROZEN.", file=sys.stderr)
    return {**result, "applied": True, "unfreeze_id": unfreeze_id}


def main(
    argv: list[str] | None = None,
    *,
    store=None,
    lambda_client=None,
    sts_client=None,
    opener=None,
    now: datetime | None = None,
) -> int:
    # No abbreviations: --accept-role-change is a deliberate second confirmation.
    parser = argparse.ArgumentParser(description="Clear a frozen GitHub repository entitlement.", allow_abbrev=False)
    parser.add_argument("--key", required=True, help="<organization id>/<repository id>/<user id>")
    parser.add_argument("--reason", required=True, help="why; recorded in the audit row")
    parser.add_argument("--confirm", metavar="FINGERPRINT", help="apply the plan a dry run showed")
    parser.add_argument("--accept-role-change", action="store_true", help="also save the live role as the baseline")
    args = parser.parse_args(argv)

    try:
        result = _run(
            args,
            store=store,
            lambda_client=lambda_client,
            sts_client=sts_client,
            opener=opener,
            now=now or datetime.now(timezone.utc),
        )
    except UnfreezeRefused as refused:
        detail = f" ({refused.detail})" if refused.detail else ""
        print(f"refused: {refused.reason}{detail}", file=sys.stderr)
        return 2
    except Exception as error:  # noqa: BLE001 -- only the class name may be shown
        print(
            f"error: {type(error).__name__}. If this was an apply, it may or may not have been written: "
            "run a dry run to check.",
            file=sys.stderr,
        )
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
