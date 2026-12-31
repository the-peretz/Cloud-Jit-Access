"""GitHub policy parity -- the EXISTING AWS semantics, applied to repositories.

**There is no second policy engine here.** Eligibility is
``src.core.policies.evaluate_ruleset``; approval routing is
``src.core.workflows.evaluate``. Both are imported and CALLED, not
reimplemented, and both were already pure functions taking an explicit
document -- which is why this module needed no change to either of them. The
tests pin that identity directly (``gh_policy.evaluate_ruleset is
core.policies.evaluate_ruleset``), so a future "small local copy" of the walk
fails the suite rather than quietly diverging.

THE REPOSITORY -> ACCOUNT DIMENSION
-----------------------------------
The ruleset selects on four dimensions: providers, accounts, permissions,
principal. GitHub maps onto them as:

    provider    = "github"
    account_id  = the repository's IMMUTABLE numeric id (e.g. "123456789")
    permission  = one of the five built-in roles (read/triage/write/
                  maintain/admin)
    principal   = unchanged; the same SCIM groups/users/everyone semantics

WHY THE ACCOUNT DIMENSION AND NOT A NEW ONE. The account dimension is already
"the target container within a provider" -- an AWS account, a Tencent
account, an Alicloud account. A repository is exactly that for GitHub: the
thing a permission is held ON. Adding a fifth dimension would mean forking
``evaluate_ruleset``, which is the one outcome the parity requirement
forbids; it would also make every existing wildcard rule ambiguous for
GitHub. Design section 2's prohibition is on pretending repositories are AWS
accounts in USER-FACING LABELS -- presentation -- and in the same paragraph
it requires "explicit GitHub selectors with equivalent approved semantics",
which is precisely a ``providers: ["github"]`` rule selecting repositories in
the accounts dimension.

WHY THE IMMUTABLE ID AND NEVER THE NAME. GitHub repositories can be renamed
and the design requires renames to retain identity. A rule written against
``acme/infra`` would silently stop matching the moment someone renames the
repository -- and if that rule was a DENY, the rename becomes a privilege
escalation performed by anyone with repository admin. Node IDs are stable
across renames.

CONSEQUENCE FOR THE LIVE RULESET, and it is the safe one. Task 2's inventory
of live ruleset v8 found ``rules_reaching_github: []``: no rule names
``github`` in its providers, so every GitHub role falls through all nine
rules to ``default_action: deny`` with ``rule_id: null``. GitHub is therefore
CLOSED by default today and stays closed until an administrator authors an
explicit GitHub rule. ``tests/github_jit/test_policy.py`` reproduces that
against the real exported document rather than asserting it from prose.

THE DURATION CEILING COMES FROM THE PROTECTED PROVIDER CATALOG
----------------------------------------------------------------
Each GitHub role's duration ceiling is read from the protected
``duration_catalog#github`` row via :func:`src.core.duration_catalog.resolve`.
That module owns the schema, the validation, and the resolution; this module
performs no I/O and invents no number of its own. An absent catalog, an
unknown role, or an invalid stored document all BLOCK -- there is no
"sensible default" branch here, matching the core module's own refusal to
degrade to a guessed ceiling.
"""

from __future__ import annotations

import dataclasses
import logging

from src.core.duration_catalog import DurationCatalogError, DurationPolicy
from src.core.duration_catalog import resolve as resolve_catalog_duration
from src.core.policies import RuleDecision, evaluate_ruleset
from src.core.workflows import EvaluationContext, WorkflowDecision
from src.core.workflows import evaluate as evaluate_workflows

logger = logging.getLogger(__name__)

#: The provider name GitHub requests evaluate under, everywhere.
GITHUB_PROVIDER = "github"

#: The one permission a team request asks for, under ``GITHUB_TEAM_RULE_PROVIDER``.
TEAM_ROLE = "member"


class PolicyBlocked(Exception):
    """A GitHub request cannot proceed, with a STABLE machine reason.

    ``reason`` is never interpolated user content, matching the contract
    ``DecisionRefused`` and ``EvidenceRejected`` already use on this feature:
    a caller maps it to a response and an alert without parsing prose.
    """

    def __init__(self, reason: str, message: str, *, maximum_hours: int | None = None) -> None:
        super().__init__(message)
        self.reason = reason
        self.message = message
        #: The limit a ``duration_above_maximum`` refusal is about.
        self.maximum_hours = maximum_hours


@dataclasses.dataclass(frozen=True)
class ApprovalMode:
    """The routing outcome, in the AWS ladder's own vocabulary.

    ``approval_mode`` uses the exact strings the AWS path persists
    (``"manual"``, ``"global"``, ``"workflow:<id>"``) so the audit and
    presentation layers do not need a GitHub-specific dialect.
    """

    approval_mode: str
    requires_human: bool
    workflow_id: str | None = None
    workflow_duration_hours: int | None = None


def _positive_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def resolve_duration_policy(*, role: str, catalog_document, provider: str = GITHUB_PROVIDER) -> DurationPolicy:
    """One GitHub role's duration authority from the protected catalog, or BLOCK.

    Thin wrapper over ``core.duration_catalog.resolve`` so that every refusal
    reaches callers as :class:`PolicyBlocked` with the core's stable reason.
    ``catalog_document`` is the ``ProtectedDocument`` for
    ``duration_catalog#<provider>`` or ``None`` (the un-seeded rollout gate).
    """
    try:
        return resolve_catalog_duration(provider, role, catalog_document)
    except DurationCatalogError as error:
        raise PolicyBlocked(error.reason, error.message) from error


def validate_requested_duration(requested, policy: DurationPolicy) -> int:
    """REJECT a request above the ceiling; resolve an absent one to the default.

    Mirrors ``services/revocation.effective_duration_hours`` deliberately,
    including its choice to REJECT rather than clamp: silently handing a
    requester 12 hours when they asked for 24 tells them they got something
    they did not get. The clamp happens later, at approval
    (:func:`approved_duration_hours`), exactly as it does for AWS.
    """
    if requested is None:
        return policy.default_hours
    if not _positive_int(requested):
        raise PolicyBlocked(
            "invalid_duration",
            "requested duration must be a whole number of hours, at least 1",
        )
    if requested > policy.maximum_hours:
        raise PolicyBlocked(
            "duration_above_maximum",
            f"requested duration exceeds this role's maximum of {policy.maximum_hours} hours",
            maximum_hours=policy.maximum_hours,
        )
    return requested


def approved_duration_hours(*, requested, workflow_hours, policy: DurationPolicy) -> int:
    """The smallest of every present ceiling -- the AWS ladder's ``min()``.

    Every candidate is a CEILING, so the answer is the minimum of the present
    ones: a requester who asked for 2 hours must not be handed 4 because a
    workflow mentions 4, and a workflow naming 48 on a role capped at 12
    grants 12. ``max()`` here would be an escalation; the tests mutate this
    to prove it.
    """
    candidates = [policy.maximum_hours]
    if _positive_int(requested):
        candidates.append(requested)
    if _positive_int(workflow_hours):
        candidates.append(workflow_hours)
    if len(candidates) == 1:
        # Neither a request nor an override: the role's default, itself
        # already clamped to the ceiling in resolve_duration_policy.
        return policy.default_hours
    return min(candidates)


def evaluate_github_eligibility(
    *,
    ruleset: dict,
    email,
    group_ids: set[str] | None,
    live_group_ids: set[str],
    repository_id: str,
    role: str,
    provider: str = GITHUB_PROVIDER,
) -> RuleDecision:
    """The ordered ruleset walk, on a GitHub-shaped request.

    A thin, honest adapter over ``core.policies.evaluate_ruleset``: the provider
    is ``"github"`` (a team request passes its own, with the team id and
    :data:`TEAM_ROLE`). It puts the repository ID in the account
    dimension and the role in the permission dimension, and passes everything
    else through untouched. ``agent_initiated`` is pinned ``False`` -- the
    design excludes agent credentials from GitHub entirely, so no GitHub
    request may ever present as agent-initiated, and pinning it here means a
    rule scoped ``agent_initiated: true`` can neither allow nor be relied on
    to deny one.

    **THE ACTIVE-IDENTITY GATE PRECEDES THE WALK**, mirroring
    ``core.policies.evaluate_request`` line-for-line: a ``group_ids`` of
    ``None`` from the STRICT resolver means "resolved cleanly, no active SCIM
    row" -- spec Sec.4 step 1's DENY, a terminal outcome the rule walk must
    never see. It is returned HERE rather than expressed as a rule so that no
    ``default_action`` can override it: letting the ``None`` reach
    ``evaluate_ruleset`` is precisely the offboarding hole this closes, where
    a ``default_action: "allow"`` document granted a departed person GitHub
    access that AWS refused in the identical situation.

    A read FAILURE never arrives here at all -- the strict resolver raises,
    and ``inputs.load_policy_inputs`` lets it propagate, so a transient
    directory fault stalls rather than degrading into either an allow or a
    false deny.
    """
    if group_ids is None:
        return RuleDecision(action="deny", rule_id=None)
    return evaluate_ruleset(
        ruleset,
        email=email,
        group_ids=group_ids,
        live_group_ids=live_group_ids,
        provider=provider,
        account_id=repository_id,
        permission=role,
        agent_initiated=False,
    )


def github_workflow_decision(
    *,
    workflows: list[dict],
    requester_email: str,
    group_ids: set[str] | None,
    repository_id: str,
    role: str,
    requested_duration_hours: int | None,
    provider: str = GITHUB_PROVIDER,
) -> WorkflowDecision | None:
    """The first matching workflow, through ``core.workflows.evaluate``.

    Same adapter shape as the eligibility wrapper, over the same account
    dimension, so a workflow condition ``account_ids_in: ["123456789"]`` selects
    a repository exactly as it selects an AWS account.
    """
    return evaluate_workflows(
        workflows,
        EvaluationContext(
            requester_email=requester_email,
            group_ids=group_ids,
            provider=provider,
            account_id=repository_id,
            permission=role,
            requested_duration_hours=requested_duration_hours,
        ),
    )


def resolve_approval_mode(
    *,
    rule_action: str,
    workflow_decision: WorkflowDecision | None,
    auto_approve_enabled: bool,
    manual_floor: bool,
) -> ApprovalMode:
    """The AWS approval ladder's precedence, plus the surface floor.

        deployment risk guardrail           -> manual
        the RULE FLOOR (action != "allow")  -> manual, whatever else says
        the MANUAL FLOOR (mcp requester)    -> manual, above workflow/auto
        a matching workflow                 -> workflow:<id>
        the global auto_approve toggle      -> global / manual
        nothing                             -> manual

    THE RULE FLOOR IS TESTED AS ``!= "allow"``, NOT ``== "require_approval"``,
    for the same reason ``submission_delivery`` does: a DENY that raced in
    after the eligibility check must not be auto-approved either. Anything
    that is not an explicit allow gets a human.

    This is a pure truth table with no I/O, so the toggle is passed in rather
    than read: the caller (the authority) reads it once, from the store it
    trusts, and stamps the value it used onto the immutable snapshot.
    """
    if rule_action != "allow" or manual_floor:
        return ApprovalMode(approval_mode="manual", requires_human=True)
    if workflow_decision is not None:
        return ApprovalMode(
            approval_mode=f"workflow:{workflow_decision.workflow_id}",
            requires_human=False,
            workflow_id=workflow_decision.workflow_id,
            workflow_duration_hours=workflow_decision.duration_hours,
        )
    if auto_approve_enabled:
        return ApprovalMode(approval_mode="global", requires_human=False)
    return ApprovalMode(approval_mode="manual", requires_human=True)
