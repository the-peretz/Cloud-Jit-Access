"""Provision the ``cab-agent-vendor`` RAM role + its ceiling managed policy
in a target Alicloud member account (design spec 2026-08-25 section 3.7,
task-23-brief). Same shape as
``scripts/provision_tencent_agent_role.py`` (see that module's docstring for
the full "why check-first idempotency, why dry-run by default, why this
isn't a StackSet" discussion, which applies verbatim here) -- one target
account per invocation, run by a human, ceiling derived from the catalog
via ``scripts.emit_ceiling_actions.derive_ceiling_actions(provider=
"alicloud")``, never hand-typed.

**Client + idempotency conventions mirror
``src.services.providers.alicloud.AlicloudProvider``** (the existing
production Alicloud caller in this codebase): same
``alibabacloud_tea_openapi.models.Config`` + ``_get_ssm_secret`` client
construction pattern as that module's ``_get_rm_client``, and the same
CHECK-BEFORE-CREATE idempotency shape used by ``provision_tencent_agent_
role.py`` -- GET first (``GetRoleRequest``/``GetPolicyRequest``, both of
which RAM supports directly by name, unlike CAM's role-scoped
``ListAttachedRolePolicies``), CREATE only if absent. Chosen over the
existing provider's blind try/substring-match error handling
(``AlicloudProvider.revoke_role``'s ``"EntityNotExists" in error_msg``
style) for the same reason as the Tencent script: this script has never
been run against Alicloud, so a confirmed-safe check-first primitive beats
guessing at RAM's exact "already exists" error vocabulary (the CLAUDE.md
gotcha this whole idempotency shape exists to avoid).

**Dry-run by default; ``--apply`` required to make any live RAM call.**
Nothing in this script has been run against Alicloud -- see
``docs/runbooks/agent-access-live-matrix.md``'s new Phase 3 section for
when/how a human actually runs this with ``--apply``.

Usage:
    # Dry run (default) -- prints what WOULD be created/attached, makes no
    # RAM calls at all. --trusted-ram-user is strongly recommended: without
    # it the trust policy falls back to the whole account's root principal
    # (see _build_trust_policy's own docstring for why that's wider than
    # AWS's/a correctly-run Tencent's equivalent):
    .venv/bin/python -m scripts.provision_alicloud_agent_role \\
        --account-id 9000000010057081 --trusted-account-id 1234567890123456 \\
        --trusted-ram-user cab-vending-bot

    # Actually provision (requires ALICLOUD_ACCESS_KEY_ID/_SECRET or their
    # SSM_* equivalents to be configured):
    .venv/bin/python -m scripts.provision_alicloud_agent_role \\
        --account-id 9000000010057081 --trusted-account-id 1234567890123456 \\
        --trusted-ram-user cab-vending-bot --apply
"""

from __future__ import annotations

import argparse
import json
import sys

from scripts.emit_ceiling_actions import derive_ceiling_actions

_ROLE_NAME = "cab-agent-vendor"
_POLICY_NAME = "cab-agent-ceiling-v1"
#: RAM structural-maximum equivalent of the AWS/Tencent ceilings' explicit
#: deny of identity/role-mutating actions.
_DENIED_ACTION_PREFIXES = ("ram:*",)
_RAM_ENDPOINT = "ram.aliyuncs.com"


def _build_trust_policy(trusted_account_id: str, trusted_ram_user: str | None = None) -> dict:
    """RAM assume-role policy document. Trusts ``trusted_ram_user`` when
    given (``acs:ram::<trusted_account_id>:user/<trusted_ram_user>`` -- the
    SPECIFIC RAM user ``vend_alicloud``'s ``ALICLOUD_ACCESS_KEY_ID``/
    ``_SECRET`` belongs to), else falls back to the whole account's root
    principal (``acs:ram::<trusted_account_id>:root``).

    UNLIKE the AWS template (which trusts a specific ROLE ARN --
    ``AgentVendExecRoleArn``, never the whole bot AWS account) and unlike
    a correctly-scoped Tencent run (a specific sub-account uin, never the
    org root -- see ``provision_tencent_agent_role._build_trust_policy``'s
    docstring), the ``:root`` fallback here trusts EVERY principal in
    ``trusted_account_id``, not just the one credential pair this bot
    actually authenticates as -- a real widening versus AWS/Tencent's
    posture, not just a naming difference. It exists only because RAM's
    ``vend_alicloud`` caller uses a plain Access Key pair (see
    ``AlicloudProvider._get_client``/``_get_rm_client``'s identical
    pattern) rather than an assumable role the way AWS's vending worker
    does, so there is no role ARN to trust the way AWS does -- but the
    Access Key DOES belong to a specific, nameable RAM user, and
    ``--trusted-ram-user`` should always be passed in practice. ``:root``
    is reachable for a DRY RUN preview without any extra flag (so an
    operator can see it before deciding), but ``provision``'s own
    ``--apply`` gate (``AccountRootTrustNotAllowed``) refuses to make it
    the LIVE trust policy unless ``--allow-account-root`` explicitly
    confirms that -- it is not a silent steady-state fallback."""
    if trusted_ram_user:
        principal = f"acs:ram::{trusted_account_id}:user/{trusted_ram_user}"
    else:
        principal = f"acs:ram::{trusted_account_id}:root"
    return {
        "Statement": [
            {
                "Action": "sts:AssumeRole",
                "Effect": "Allow",
                "Principal": {"RAM": [principal]},
            }
        ],
        "Version": "1",
    }


def _build_ceiling_policy(actions: list[str]) -> dict:
    """RAM ceiling policy: Allow the derived union, explicit Deny of
    RAM-mutating actions, mirroring the AWS/Tencent ceilings' statement
    groups."""
    return {
        "Statement": [
            {"Action": actions, "Effect": "Allow", "Resource": "*"},
            {"Action": list(_DENIED_ACTION_PREFIXES), "Effect": "Deny", "Resource": "*"},
        ],
        "Version": "1",
    }


def _get_ram_client():
    """Deferred import so ``--help``/dry-run work without SSM/env
    credentials being configured at all (mirrors the Tencent script's own
    no-network default path)."""
    from alibabacloud_ram20150501.client import Client as RamClient
    from alibabacloud_tea_openapi.models import Config

    from src.config import _get_ssm_secret

    access_key_id = _get_ssm_secret("SSM_ALICLOUD_ACCESS_KEY_ID", "ALICLOUD_ACCESS_KEY_ID")
    access_key_secret = _get_ssm_secret("SSM_ALICLOUD_ACCESS_KEY_SECRET", "ALICLOUD_ACCESS_KEY_SECRET")
    config = Config(access_key_id=access_key_id, access_key_secret=access_key_secret, endpoint=_RAM_ENDPOINT)
    return RamClient(config)


def _role_exists(client, role_name: str) -> bool:
    from alibabacloud_ram20150501 import models
    from Tea.exceptions import TeaException

    try:
        client.get_role(models.GetRoleRequest(role_name=role_name))
        return True
    except TeaException as exc:
        if (exc.code or "").lower() in ("entitynotexist.role", "entitynotexist"):
            return False
        raise


def _policy_exists(client, policy_name: str) -> bool:
    from alibabacloud_ram20150501 import models
    from Tea.exceptions import TeaException

    try:
        client.get_policy(models.GetPolicyRequest(policy_name=policy_name, policy_type="Custom"))
        return True
    except TeaException as exc:
        if (exc.code or "").lower() in ("entitynotexist.policy", "entitynotexist"):
            return False
        raise


class AccountRootTrustNotAllowed(Exception):
    """Raised when ``--apply`` is requested with no ``--trusted-ram-user``
    and no ``--allow-account-root`` override. This is a FAIL-CLOSED gate,
    not just a warning: without it, an operator who simply forgets
    ``--trusted-ram-user`` silently provisions the WIDE
    ``acs:ram::<account>:root`` trust (see ``_build_trust_policy``'s own
    docstring for why that's a real widening versus AWS's/a correctly-run
    Tencent's per-identity trust) with no confirmation step at all -- the
    printed "WIDE" preview line is easy to miss when scripted/piped, and a
    silent print is not a gate. Dry-run (``apply=False``) is NEVER blocked
    by this -- an operator must always be able to preview what a run WOULD
    do, root-trust included, without any flag beyond the defaults."""


def provision(
    *,
    account_id: str,
    trusted_account_id: str,
    trusted_ram_user: str | None,
    apply: bool,
    allow_account_root: bool = False,
) -> None:
    if apply and not trusted_ram_user and not allow_account_root:
        raise AccountRootTrustNotAllowed(
            "--apply with no --trusted-ram-user would provision a trust policy scoped to "
            f"acs:ram::{trusted_account_id}:root -- every principal in that account, not just "
            "this bot's own credential. Pass --trusted-ram-user to scope the trust to one RAM "
            "user, or pass --allow-account-root to confirm the wider trust is intentional."
        )

    actions = derive_ceiling_actions(provider="alicloud")
    trust_policy = _build_trust_policy(trusted_account_id, trusted_ram_user)
    ceiling_policy = _build_ceiling_policy(actions)

    print(f"Target Alicloud account: {account_id}")
    if trusted_ram_user:
        print(f"Trusted principal: user/{trusted_ram_user} in account {trusted_account_id}")
    else:
        print(
            f"Trusted principal: root of account {trusted_account_id} "
            "(WIDE -- pass --trusted-ram-user to scope this to one RAM user instead)"
        )
    print(f"Role name: {_ROLE_NAME}")
    print(f"Ceiling policy name: {_POLICY_NAME}")
    print(f"Ceiling action count: {len(actions)}")
    print(f"Trust policy:\n{json.dumps(trust_policy, indent=2)}")
    print(f"Ceiling policy:\n{json.dumps(ceiling_policy, indent=2)}")

    if not apply:
        print("\nDRY RUN -- no RAM calls made. Pass --apply to actually provision.")
        return

    from alibabacloud_ram20150501 import models

    client = _get_ram_client()

    if _role_exists(client, _ROLE_NAME):
        print(f"Role {_ROLE_NAME} already exists in account {account_id} -- skipping create.")
    else:
        client.create_role(
            models.CreateRoleRequest(
                role_name=_ROLE_NAME,
                assume_role_policy_document=json.dumps(trust_policy),
                description="cab-agent-vendor: agent-session credential vending (spec 3.7)",
                max_session_duration=3600,
            )
        )
        print(f"Created role {_ROLE_NAME}.")

    if _policy_exists(client, _POLICY_NAME):
        print(f"Policy {_POLICY_NAME} already exists -- skipping create+attach.")
        return

    client.create_policy(
        models.CreatePolicyRequest(
            policy_name=_POLICY_NAME,
            policy_document=json.dumps(ceiling_policy),
            description="cab-agent-ceiling-v1: structural maximum for cab-agent-vendor (spec 3.7)",
        )
    )
    print(f"Created policy {_POLICY_NAME}.")

    client.attach_policy_to_role(
        models.AttachPolicyToRoleRequest(policy_name=_POLICY_NAME, policy_type="Custom", role_name=_ROLE_NAME)
    )
    print(f"Attached policy {_POLICY_NAME} to role {_ROLE_NAME}.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--account-id", required=True, help="Target Alicloud account id.")
    parser.add_argument(
        "--trusted-account-id",
        required=True,
        help="This bot's own Alicloud account id -- the account the trusted principal belongs to.",
    )
    parser.add_argument(
        "--trusted-ram-user",
        default=None,
        help=(
            "The SPECIFIC RAM user name that ALICLOUD_ACCESS_KEY_ID/_SECRET belongs to. Required for "
            "--apply unless --allow-account-root is also passed: without it, the trust policy falls "
            "back to --trusted-account-id's account ROOT, which trusts every principal in that "
            "account, not just this bot's own credential."
        ),
    )
    parser.add_argument(
        "--allow-account-root",
        action="store_true",
        help=(
            "Explicitly confirm provisioning the WIDE acs:ram::<account>:root trust when "
            "--trusted-ram-user is not given. Required alongside --apply in that case; has no "
            "effect on a dry run, which always previews what the run would do."
        ),
    )
    parser.add_argument("--apply", action="store_true", help="Actually make RAM calls. Default is dry-run.")
    args = parser.parse_args(argv)

    try:
        provision(
            account_id=args.account_id,
            trusted_account_id=args.trusted_account_id,
            trusted_ram_user=args.trusted_ram_user,
            apply=args.apply,
            allow_account_root=args.allow_account_root,
        )
    except AccountRootTrustNotAllowed as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
