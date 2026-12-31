"""Provision the ``cab-agent-vendor`` CAM role + its ceiling managed policy
in a target Tencent Cloud member account (design spec 2026-08-25 section
3.7, task-22-brief). Mirrors AWS's own provisioning shape
(``infrastructure/terraform/templates/cab-agent-vendor.yaml`` +
``scripts/emit_ceiling_actions.py``) but via the Tencent CAM SDK directly --
Tencent has no StackSet-equivalent bulk-provisioning primitive this
codebase already drives, so this script is the CAM analogue: one target
account per invocation, run by a human, same "derive the ceiling from the
catalog, never hand-type it" discipline
(``scripts.emit_ceiling_actions.derive_ceiling_actions(provider="tencent")``).

**Client + idempotency conventions mirror
``src.services.providers.tencent.TencentProvider``** (the existing
production Tencent CAM caller in this codebase): same
``credential.Credential`` + ``organization_client``-sibling
``cam_client.CamClient`` construction via ``_get_ssm_secret``, and the same
CHECK-BEFORE-CREATE idempotency shape that module's ``assign_role`` uses
for ``CreateUserSyncProvisioning``/``CreateRoleAssignment`` (there:
try-create, catch a specific already-exists error CODE and treat it as
success; here: GET first, CREATE only if absent) -- chosen over a blind
try/allow-list-errors approach because CAM's ``CreateRole``/``CreatePolicy``
error-code vocabulary for "already exists" is not independently confirmed
against this account (this script has never been run against Tencent Cloud
-- see the module-level HUMAN warning below), whereas ``GetRole``/
``GetPolicy`` returning a definitive found/not-found result is a strictly
safer idempotency primitive to build on without that confirmation. The
CLAUDE.md gotcha ("Tencent/Alicloud SDKs return multiple distinct
'already exists' error codes for the same idempotent condition -- allow-list
every known variant") is exactly the risk this check-first shape sidesteps.

Usage:
    # Dry run (default) -- prints what WOULD be created/attached, makes no
    # CAM calls at all:
    .venv/bin/python -m scripts.provision_tencent_agent_role \\
        --account-id 900000001004 \\
        --trusted-owner-uin 100000000001 --trusted-uin 100000000011

    # Actually provision (requires TENCENTCLOUD_SECRET_ID/_SECRET_KEY or
    # their SSM_* equivalents to be configured):
    .venv/bin/python -m scripts.provision_tencent_agent_role \\
        --account-id 900000001004 \\
        --trusted-owner-uin 100000000001 --trusted-uin 100000000011 --apply
"""

from __future__ import annotations

import argparse
import json

from scripts.emit_ceiling_actions import derive_ceiling_actions

_ROLE_NAME = "cab-agent-vendor"
_POLICY_NAME = "cab-agent-ceiling-v1"
#: Same denied prefixes as the AWS ceiling (scripts/emit_ceiling_actions.py)
#: -- belt-and-braces on top of the derived Allow list never including
#: these in the first place. CAM's structural-maximum equivalent of AWS's
#: Deny+NotAction statement.
_DENIED_ACTION_PREFIXES = ("cam:*", "organization:*")
#: The ROLE's own MaxSessionDuration (CAM's ceiling on what any individual
#: AssumeRole call against this role may request), NOT the same thing as
#: CAM AssumeRole's own protocol-level maximum (43200s --
#: ``tencent_agent_vend._CAM_MAX_DURATION_SECONDS``, which clamps a single
#: call's requested DurationSeconds). Pinned to 3600 to match the AWS
#: template's ``MaxSessionDuration: 3600``
#: (``infrastructure/terraform/templates/cab-agent-vendor.yaml``) and the
#: Alicloud script's own ``max_session_duration=3600`` -- nothing in this
#: platform's vending path (the shared 3600/1800 read/write TTL caps in
#: ``src.core.vending``) ever asks for more than 3600s, so provisioning the
#: role itself to allow up to 43200s would be a real widening with no
#: corresponding caller that uses it.
_ROLE_MAX_SESSION_DURATION = 3600


def _build_trust_policy(trusted_owner_uin: str, trusted_uin: str) -> dict:
    """CAM 2.0 trust (assume-role) policy: only sub-account ``trusted_uin`` of
    main account ``trusted_owner_uin`` may assume this role. Mirrors the AWS template's ``CabAgentVendorTrust`` statement
    -- a single principal, no external-id condition (Tencent CAM AssumeRole
    supports one, but this deployment's trust posture doesn't condition on
    it; see ``tencent_agent_vend.py``'s module docstring).

    UNLIKE the AWS template (which trusts a specific ROLE ARN --
    ``AgentVendExecRoleArn``, the vending worker's own execution role, never
    the whole bot AWS account), this principal shape trusts one UIN
    directly -- Tencent CAM has no role-per-Lambda-execution-context
    concept this codebase's bot identity maps onto the way AWS's does, and
    ``vend_tencent`` authenticates with a static
    ``TENCENTCLOUD_SECRET_ID``/``_SECRET_KEY`` pair, not an assumed role. As
    long as ``--trusted-uin`` is that credential pair's OWN specific
    sub-account uin (never the Tencent Cloud ORGANIZATION's main/root uin,
    which would let every other identity provisioned under that main
    account assume this role too), this is the equivalent scoping -- the
    operator running ``--apply`` is responsible for passing the narrow uin,
    not the org root; there is no SDK-level way for this script to verify
    which one it was handed."""
    return {
        "version": "2.0",
        "statement": [
            {
                "effect": "allow",
                "principal": {"qcs": [f"qcs::cam::uin/{trusted_owner_uin}:uin/{trusted_uin}"]},
                "action": "name/sts:AssumeRole",
            }
        ],
    }


def _build_ceiling_policy(actions: list[str]) -> dict:
    """CAM 2.0 ceiling policy: Allow the derived union, explicit Deny of
    CAM/organization-mutating actions, mirroring the AWS ceiling's three
    statement groups (scripts/emit_ceiling_actions.py's render_template)."""
    return {
        "version": "2.0",
        "statement": [
            {"effect": "allow", "action": actions, "resource": "*"},
            {"effect": "deny", "action": list(_DENIED_ACTION_PREFIXES), "resource": "*"},
        ],
    }


def _get_cam_client():
    """Deferred import so ``--help``/dry-run work without the SDK's
    credential env vars being configured at all (mirrors the AWS ceiling
    script's own no-network default path)."""
    from tencentcloud.cam.v20190116 import cam_client
    from tencentcloud.common import credential

    from src.config import _get_ssm_secret

    secret_id = _get_ssm_secret("SSM_TENCENT_SECRET_ID", "TENCENTCLOUD_SECRET_ID")
    secret_key = _get_ssm_secret("SSM_TENCENT_SECRET_KEY", "TENCENTCLOUD_SECRET_KEY")
    return cam_client.CamClient(credential.Credential(secret_id, secret_key), "")


def _role_exists(client, role_name: str) -> bool:
    from tencentcloud.cam.v20190116 import models
    from tencentcloud.common.exception.tencent_cloud_sdk_exception import TencentCloudSDKException

    request = models.GetRoleRequest()
    request.RoleName = role_name
    try:
        client.GetRole(request)
        return True
    except TencentCloudSDKException as exc:
        if (exc.get_code() or "").lower().startswith("resourcenotfound"):
            return False
        raise


def _policy_exists(client, policy_name: str) -> str | None:
    """Returns the existing policy's PolicyId if a policy with this name is
    already attached to the role, else None. CAM has no GetPolicyByName --
    listing the role's attached policies and matching by name is this SDK's
    own idempotency primitive for this check."""
    from tencentcloud.cam.v20190116 import models

    request = models.ListAttachedRolePoliciesRequest()
    request.RoleName = _ROLE_NAME
    request.Rp = 200
    request.Page = 1
    response = client.ListAttachedRolePolicies(request)
    for attached in response.List or []:
        if attached.PolicyName == policy_name:
            return str(attached.PolicyId)
    return None


def provision(*, account_id: str, trusted_owner_uin: str, trusted_uin: str, apply: bool) -> None:
    actions = derive_ceiling_actions(provider="tencent")
    trust_policy = _build_trust_policy(trusted_owner_uin, trusted_uin)
    ceiling_policy = _build_ceiling_policy(actions)

    print("Trusted principal: one Tencent account")
    print(f"Role name: {_ROLE_NAME}")
    print(f"Ceiling policy name: {_POLICY_NAME}")
    print(f"Ceiling action count: {len(actions)}")
    print(f"Ceiling policy:\n{json.dumps(ceiling_policy, indent=2)}")

    if not apply:
        print("\nDRY RUN -- no CAM calls made. Pass --apply to actually provision.")
        return

    from tencentcloud.cam.v20190116 import models

    client = _get_cam_client()

    if _role_exists(client, _ROLE_NAME):
        print(f"Role {_ROLE_NAME} already exists -- skipping create. Its trust policy is left unchanged; check it.")
    else:
        create_role_request = models.CreateRoleRequest()
        create_role_request.RoleName = _ROLE_NAME
        create_role_request.PolicyDocument = json.dumps(trust_policy)
        create_role_request.Description = "cab-agent-vendor: agent-session credential vending (spec 3.7)"
        create_role_request.SessionDuration = _ROLE_MAX_SESSION_DURATION
        client.CreateRole(create_role_request)
        print(f"Created role {_ROLE_NAME}.")

    existing_policy_id = _policy_exists(client, _POLICY_NAME)
    if existing_policy_id is not None:
        print(f"Policy {_POLICY_NAME} already attached (PolicyId={existing_policy_id}) -- skipping create+attach.")
        return

    create_policy_request = models.CreatePolicyRequest()
    create_policy_request.PolicyName = _POLICY_NAME
    create_policy_request.PolicyDocument = json.dumps(ceiling_policy)
    create_policy_request.Description = "cab-agent-ceiling-v1: structural maximum for cab-agent-vendor (spec 3.7)"
    create_policy_response = client.CreatePolicy(create_policy_request)
    print(f"Created policy {_POLICY_NAME} (PolicyId={create_policy_response.PolicyId}).")

    attach_request = models.AttachRolePolicyRequest()
    attach_request.AttachRoleName = _ROLE_NAME
    attach_request.PolicyId = create_policy_response.PolicyId
    client.AttachRolePolicy(attach_request)
    print(f"Attached policy {_POLICY_NAME} to role {_ROLE_NAME}.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--account-id", required=True, help="Target Tencent Cloud account uin.")
    parser.add_argument(
        "--trusted-owner-uin",
        required=True,
        help="The uin of the main account that owns the --trusted-uin sub-account.",
    )
    parser.add_argument(
        "--trusted-uin",
        required=True,
        help=(
            "The SPECIFIC Tencent Cloud uin that TENCENTCLOUD_SECRET_ID/_SECRET_KEY belongs to -- "
            "the only principal trusted to assume cab-agent-vendor. Must be the bot's own narrow "
            "sub-account uin, NEVER the Tencent Cloud organization's main/root uin (which would let "
            "every other identity under that main account assume this role too)."
        ),
    )
    parser.add_argument("--apply", action="store_true", help="Actually make CAM calls. Default is dry-run.")
    args = parser.parse_args(argv)

    provision(
        account_id=args.account_id,
        trusted_owner_uin=args.trusted_owner_uin,
        trusted_uin=args.trusted_uin,
        apply=args.apply,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
