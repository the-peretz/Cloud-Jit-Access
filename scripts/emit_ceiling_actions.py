"""Derive the cab-agent-ceiling-v1 Allow action list from the agent scope
catalog, and (optionally) emit the full per-account CloudFormation template
that embeds it.

The ceiling's Allow list is the sorted union of every AWS-provider
ScopeDefinition's `actions` in `src.core.agent_scope_catalog.SCOPES` -- spec
3.7/task-15-brief: "the ceiling Allow list is DERIVED, never hand-typed".
AWS-only (Task 21): `cab-agent-ceiling-v1` is an AWS::IAM::ManagedPolicy,
deployed via CloudFormation StackSet into AWS member accounts, bounding what
an STS-vended `cab-agent-vendor` session can ever do -- Tencent/Alicloud
action strings (`cos:*`, `cvm:*`, `oss:*`, `ecs:*`) have no meaning in an AWS
IAM policy document and no vending path exists for those providers yet (only
AWS session credentials are ever minted via STS AssumeRole). A non-AWS
provider ceiling equivalent, if ever needed, is a separate artifact with its
own mechanism -- not an extension of this one. This script is the single
source of truth for the AWS-only union; both the committed CloudFormation
template (`infrastructure/terraform/templates/cab-agent-vendor.yaml`) and its
own drift test are generated from/checked against this script's output, never
hand-edited independently.

Usage (run as a module -- `from src...` imports require it, like every other
script in this directory that imports src.core):
    # Print the sorted JSON array of actions (the derived union itself):
    .venv/bin/python -m scripts.emit_ceiling_actions

    # Regenerate the committed CloudFormation template from the current
    # catalog and print it to stdout:
    .venv/bin/python -m scripts.emit_ceiling_actions emit-template

    # Regenerate it in place (what the drift test checks against):
    .venv/bin/python -m scripts.emit_ceiling_actions emit-template \\
        --out infrastructure/terraform/templates/cab-agent-vendor.yaml
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from src.core.agent_scope_catalog import SCOPES

# Denied outright regardless of what the catalog ever grants (spec 3.7): a
# compromised or over-widened catalog must never be able to touch identity,
# organization membership, account-level settings, or mint further STS
# credentials. Kept as a literal constant (not derived) because these are a
# structural invariant of the ceiling itself, not a function of the scope
# catalog's contents.
DENIED_ACTION_PREFIXES = ("iam:*", "organizations:*", "account:*", "sts:*")

MANAGED_POLICY_NAME = "cab-agent-ceiling-v1"
ROLE_NAME = "cab-agent-vendor"
MAX_SESSION_DURATION = 3600

DEFAULT_TEMPLATE_PATH = (
    Path(__file__).resolve().parents[1] / "infrastructure" / "terraform" / "templates" / "cab-agent-vendor.yaml"
)


def derive_ceiling_actions(provider: str = "aws") -> list[str]:
    """The sorted union of every ``provider``-tagged catalog scope's actions.
    Deterministic: scope iteration order in the SCOPES dict doesn't matter
    because the result is a sorted list of a set -- same catalog contents
    always produce the same output regardless of dict insertion order.

    Defaults to ``provider="aws"`` (Task 21) so every existing caller here
    (``render_template``, this script's CLI, the committed template's own
    drift test) is completely unaffected by this parameter's addition --
    this ceiling is an AWS IAM managed policy bounding an AWS STS-vended
    session, so a Tencent/Alicloud scope's actions (`cos:*`, `cvm:*`,
    `oss:*`, `ecs:*`) must never appear in it by default. Tasks 22/23's
    provisioning scripts (`scripts/provision_tencent_agent_role.py` /
    `provision_alicloud_agent_role.py`) pass `provider="tencent"`/
    `"alicloud"` explicitly to derive THEIR OWN ceiling union -- this is the
    ONLY extension those scripts make to this function; `render_template`
    and the CloudFormation-specific CLI subcommands below remain AWS-only
    per this module's own docstring ("a separate artifact with its own
    mechanism -- not an extension of this one").
    """
    actions: set[str] = set()
    for definition in SCOPES.values():
        if definition.provider != provider:
            continue
        actions.update(definition.actions)
    return sorted(actions)


def _yaml_string_list(items: list[str], indent: int) -> str:
    """Render a YAML block-style string list at the given indent (spaces),
    one item per line, each individually double-quoted. Hand-rolled rather
    than via PyYAML's dumper so the generated file's formatting is stable and
    reviewable as a plain diff -- this is intentionally the ONLY place in the
    repo that free-hand-formats CloudFormation YAML, precisely so the byte-
    identity drift test has something meaningful to check.
    """
    pad = " " * indent
    return "\n".join(f'{pad}- "{item}"' for item in items)


def render_template(actions: list[str]) -> str:
    """Render the full cab-agent-vendor.yaml CloudFormation template as text.

    Three ceiling statement groups (spec 3.7 / task-15-brief §3.7), in this
    exact order:
      1. Allow the derived action union on Resource "*".
      2. Explicit Deny of iam:*/organizations:*/account:*/sts:* on "*" --
         belt-and-braces on top of (1) never granting any of these prefixes
         in the first place, since the catalog could in principle grow to
         include one.
      3. The structural maximum: Deny + NotAction[<same derived union>] on
         "*" -- holds even against a resource policy that later tries to
         grant this role something outside the catalog's own action set.
    """
    allow_actions_yaml = _yaml_string_list(actions, 16)
    not_action_yaml = _yaml_string_list(actions, 16)

    return f"""AWSTemplateFormatVersion: "2010-09-09"
Description: >
  cab-agent-vendor role + cab-agent-ceiling-v1 managed policy (agent-access
  spec 3.7). GENERATED FILE -- do not hand-edit. Regenerate with
  `scripts/emit_ceiling_actions.py emit-template --out
  infrastructure/terraform/templates/cab-agent-vendor.yaml` whenever
  src/core/agent_scope_catalog.py's SCOPES changes; a committed drift between
  this file and a fresh emit fails
  tests/scripts/test_emit_ceiling_actions.py.

Parameters:
  AgentVendExecRoleArn:
    Type: String
    Description: >
      ARN of the agent_vend_exec IAM role (the private vending worker's own
      execution role, infrastructure/terraform/agent_vending.tf) -- the sole
      principal trusted to assume this account's cab-agent-vendor role.
  ExternalId:
    Type: String
    NoEcho: true
    Description: >
      STS ExternalId the vending worker passes on AssumeRole (spec 3.7). Must
      match the value stored at
      /cloud-access-bot/agent-vendor-external-id (SSM SecureString) --
      see docs/runbooks/agent-scp.md.

Resources:
  CabAgentCeilingPolicy:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      ManagedPolicyName: {MANAGED_POLICY_NAME}
      Description: >
        Structural maximum for every cab-agent-vendor session in this
        account (spec 3.7). The Allow list below is the sorted union of
        every scope in src.core.agent_scope_catalog.SCOPES, derived by
        scripts/emit_ceiling_actions.py -- never hand-typed.
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Sid: CabAgentCeilingAllow
            Effect: Allow
            Action:
{allow_actions_yaml}
            Resource: "*"
          - Sid: CabAgentCeilingDenySensitive
            Effect: Deny
            Action:
              - "iam:*"
              - "organizations:*"
              - "account:*"
              - "sts:*"
            Resource: "*"
          - Sid: CabAgentCeilingStructuralMaximum
            Effect: Deny
            NotAction:
{not_action_yaml}
            Resource: "*"

  CabAgentVendorRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: {ROLE_NAME}
      MaxSessionDuration: {MAX_SESSION_DURATION}
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Sid: CabAgentVendorTrust
            Effect: Allow
            Principal:
              AWS: !Ref AgentVendExecRoleArn
            Action:
              - "sts:AssumeRole"
              - "sts:TagSession"
              - "sts:SetSourceIdentity"
            Condition:
              StringEquals:
                "sts:ExternalId": !Ref ExternalId
      ManagedPolicyArns:
        - !Ref CabAgentCeilingPolicy

Outputs:
  CabAgentVendorRoleArn:
    Description: ARN of the per-account cab-agent-vendor role
    Value: !GetAtt CabAgentVendorRole.Arn
  CabAgentCeilingPolicyArn:
    Description: ARN of the cab-agent-ceiling-v1 managed policy
    Value: !Ref CabAgentCeilingPolicy
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser(
        "emit-actions",
        help="Print the sorted JSON array of derived ceiling actions (default if no subcommand given).",
    )

    emit_template_parser = subparsers.add_parser(
        "emit-template",
        help="Print (or write) the full cab-agent-vendor.yaml CloudFormation template.",
    )
    emit_template_parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Write the rendered template to this path instead of stdout.",
    )

    args = parser.parse_args(argv)
    actions = derive_ceiling_actions()

    if args.command == "emit-template":
        rendered = render_template(actions)
        if args.out is not None:
            args.out.write_text(rendered)
        else:
            sys.stdout.write(rendered)
        return 0

    # Default / "emit-actions": the derived union itself, as a JSON array.
    print(json.dumps(actions, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
