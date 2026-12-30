"""Close a GitHub repository grant whose access was already removed.

    python scripts/github_jit_resolve.py --key <org>/<repo>/<user> --reason "<why>"
    python scripts/github_jit_resolve.py ... --confirm <fingerprint>

For a removal that cannot finish on its own: direct access removed by hand
while a grant sat on top of a standing role, or a repository that no longer
exists in the organization (``--repository-gone``).

RUNS UNDER THE OPERATOR'S OWN CREDENTIALS. It records a ``verify`` resolution,
which the next reconcile sweep applies; nothing here writes to GitHub. The
stored resolution, with the operator's ARN and reason, is the audit entry.

A DRY RUN IS THE DEFAULT. An apply reads everything again and writes only if
the fingerprint of what it read is the one the operator confirmed.

STDOUT IS ONE JSON OBJECT AND NOTHING ELSE; every human line goes to stderr.
Exit 0 for a dry run or an apply, 2 for a named refusal, 1 for anything else.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

import boto3
from botocore.config import Config as BotoConfig

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from scripts import github_jit_unfreeze as unfreeze  # noqa: E402
from src.config import get_table_name  # noqa: E402
from src.github_jit.audit import VERIFY, ResolveReviewRefused, resolve_review  # noqa: E402
from src.github_jit.client import GitHubApiClient  # noqa: E402
from src.github_jit.config import GitHubJitConfig  # noqa: E402
from src.github_jit.entitlement_store import EntitlementStore, StoredOperation  # noqa: E402
from src.github_jit.models import DirectBaseline, ManagedGrant, OperationLifecycleState  # noqa: E402

#: Every refusal the command can name. The runbook lists each one.
REFUSAL_REASONS = (
    "reason_required",
    "invalid_entitlement_key",
    "entitlement_not_found",
    "no_pending_removal",
    "operation_active",
    "resolution_pending",
    "grant_active",
    "token_unavailable",
    "token_not_read_only",
    "repository_unresolved",
    "repository_still_present",
    "user_unresolved",
    "live_role_unresolved",
    "access_still_present",
    "plan_changed",
    "actor_and_reason_required",
    "resolution_refused",
)


class ResolveRefused(Exception):
    """A named refusal. ``detail`` must never carry a token or exception text."""

    def __init__(self, reason: str, detail: str = "") -> None:
        if reason not in REFUSAL_REASONS:
            raise ValueError("unknown refusal reason")
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


@dataclasses.dataclass(frozen=True)
class ResolvePlan:
    operation: StoredOperation
    grants: tuple[ManagedGrant, ...]
    observed: DirectBaseline
    repository_gone: bool
    fingerprint: str


def build_plan(
    *,
    store,
    lambda_client,
    entitlement_key: str,
    repository_gone: bool,
    now: datetime,
    opener=None,
) -> ResolvePlan:
    if not unfreeze._ENTITLEMENT_KEY.fullmatch(entitlement_key):
        raise ResolveRefused("invalid_entitlement_key", "expected <organization id>/<repository id>/<user id>")
    operation = store.read_operation_for_action(entitlement_key)
    if operation is None:
        raise ResolveRefused("entitlement_not_found")
    if operation.state is not OperationLifecycleState.REVOCATION_PENDING:
        raise ResolveRefused("no_pending_removal", operation.state.value)
    if operation.lease_expires_at is not None and operation.lease_expires_at > now:
        raise ResolveRefused("operation_active", "a removal attempt is running; retry in a few minutes")
    if store.read_resolutions(entitlement_key):
        raise ResolveRefused("resolution_pending", "wait for the next sweep")
    # The resolution ends every grant here, so none may still be running.
    grants = tuple(grant for grant in store.read_active_grants_for_action(entitlement_key) if not grant.revoked)
    if any(grant.expires_at > now for grant in grants):
        raise ResolveRefused("grant_active", "another grant on this entitlement has not expired")

    if repository_gone:
        observed = _attest_repository_gone(lambda_client, entitlement_key, now=now, opener=opener)
    else:
        observed = _observe(store, lambda_client, entitlement_key, now=now, opener=opener)

    seen = {
        "key": entitlement_key,
        "grants": sorted([grant.grant_id, grant.role] for grant in grants),
        "live_state": observed.state.value,
        "live_role": observed.direct_role,
        "evidence": observed.evidence_ref,
    }
    return ResolvePlan(
        operation=operation,
        grants=grants,
        observed=observed,
        repository_gone=repository_gone,
        fingerprint=hashlib.sha256(json.dumps(seen, sort_keys=True).encode()).hexdigest()[:16],
    )


def _observe(store, lambda_client, entitlement_key: str, *, now: datetime, opener) -> DirectBaseline:
    """The live direct role, refused unless nothing above the saved role is left."""
    try:
        observed = unfreeze._observe(lambda_client, entitlement_key, now=now, opener=opener)
    except unfreeze.UnfreezeRefused as refused:
        raise ResolveRefused(refused.reason, refused.detail) from None
    baseline = store.read_baseline_for_action(entitlement_key)
    saved = baseline.direct_role if baseline is not None and baseline.known else None
    if unfreeze._rank(observed.direct_role) > unfreeze._rank(saved):
        raise ResolveRefused(
            "access_still_present",
            f"live direct role: {observed.direct_role}, saved role: {saved or 'none'}",
        )
    return observed


def _attest_repository_gone(lambda_client, entitlement_key: str, *, now: datetime, opener) -> DirectBaseline:
    """The operator's statement that the repository is gone, refused while GitHub
    still shows it in the organization. GitHub answers 404 for a repository the
    App merely cannot see, so this cannot be established from here."""
    organization_id, repository_id, _user_id = entitlement_key.split("/")
    try:
        token = unfreeze.mint_read_only_token(lambda_client, organization_id)
    except unfreeze.UnfreezeRefused as refused:
        raise ResolveRefused(refused.reason, refused.detail) from None
    client = GitHubApiClient(
        config=GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
        token=token,
        opener=opener,
    )
    found = client.get_repository_by_id(repository_id=repository_id)
    if found.status != 404:
        owner = found.data.get("owner") if isinstance(found.data, dict) else None
        if not isinstance(owner, dict) or "id" not in owner:
            raise ResolveRefused("repository_unresolved", found.reason or "")
        if str(owner["id"]) == organization_id:
            raise ResolveRefused("repository_still_present")
    return DirectBaseline(
        state=DirectBaseline.State.ABSENT,
        direct_role=None,
        source=DirectBaseline.Source.PERMISSION_SOURCES,
        observed_at=now,
        evidence_ref=f"operator-attested://repository-gone/{repository_id}",
        reason=None,
    )


def _run(args, *, store, lambda_client, sts_client, opener, now: datetime) -> dict:
    reason = args.reason.strip()
    if not reason:
        raise ResolveRefused("reason_required")
    if store is None:
        store = EntitlementStore(table_name=get_table_name("github_entitlements"))
    if lambda_client is None:
        lambda_client = boto3.client("lambda", config=BotoConfig(read_timeout=35, retries={"max_attempts": 0}))

    plan = build_plan(
        store=store,
        lambda_client=lambda_client,
        entitlement_key=args.key,
        repository_gone=args.repository_gone,
        now=now,
        opener=opener,
    )
    result = {
        "applied": False,
        "entitlement_key": args.key,
        "generation": plan.operation.generation,
        "grants": [{"grant_id": grant.grant_id, "role": grant.role} for grant in plan.grants],
        "live_role": plan.observed.direct_role,
        "repository_gone": plan.repository_gone,
        "fingerprint": plan.fingerprint,
    }
    if not args.confirm:
        if plan.repository_gone:
            print(
                "CHECK IN GITHUB FIRST: the repository is deleted, or nobody added by this grant can still reach it.",
                file=sys.stderr,
            )
        print("DRY RUN: nothing was written. Apply with --confirm <fingerprint>.", file=sys.stderr)
        return result
    if args.confirm != plan.fingerprint:
        raise ResolveRefused("plan_changed", "run the dry run again")
    try:
        actor = unfreeze._caller_arn(sts_client)
    except unfreeze.UnfreezeRefused as refused:
        raise ResolveRefused(refused.reason, refused.detail) from None
    try:
        resolve_review(
            entitlement_store=store,
            entitlement_key=args.key,
            action=VERIFY,
            evidence=plan.observed,
            reason=reason,
            expected_generation=plan.operation.generation,
            approver=actor,
            now=now,
        )
    except ResolveReviewRefused as refused:
        raise ResolveRefused("resolution_refused", refused.reason) from None
    print("RECORDED. The next reconcile sweep closes the grant.", file=sys.stderr)
    return {**result, "applied": True}


def main(
    argv: list[str] | None = None,
    *,
    store=None,
    lambda_client=None,
    sts_client=None,
    opener=None,
    now: datetime | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Close a GitHub repository grant whose access was already removed.", allow_abbrev=False
    )
    parser.add_argument("--key", required=True, help="<organization id>/<repository id>/<user id>")
    parser.add_argument("--reason", required=True, help="why; recorded with the resolution")
    parser.add_argument("--confirm", metavar="FINGERPRINT", help="apply the plan a dry run showed")
    parser.add_argument("--repository-gone", action="store_true", help="state that the repository no longer exists")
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
    except ResolveRefused as refused:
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
