"""The policy inputs one GitHub evaluation consumes, read from their sources.

Split out of the authority itself, and out of either Lambda, because BOTH
processes need it: the trusted boundary evaluates a request at creation and
re-checks it at approval, while the private authority Lambda re-evaluates it
before execution. A loader living in either handler would be unreachable from
the other.

WHY THE AUTHORITY TAKES A BUNDLE RATHER THAN READING STORAGE ITSELF. An
authorization decision that reads storage inside itself cannot be REPLAYED,
and re-evaluation is precisely a replay of the original decision against fresh
inputs. Assembling the inputs here keeps every evaluation a pure function of a
snapshot somebody named.
"""

from __future__ import annotations

import dataclasses
import logging
import os

from src.github_jit.policy import GITHUB_PROVIDER

logger = logging.getLogger(__name__)


def _policy_authority_store():
    from src.security.policy_authority import PolicyAuthorityStore

    return PolicyAuthorityStore(
        table_name=os.environ["POLICY_AUTHORITY_TABLE"],
        region_name=os.environ.get("AWS_REGION"),
    )


def read_duration_policy(*, role: str, provider: str, store):
    """One role's duration policy, without the rest of a policy load. For forms."""
    from src.github_jit.policy import resolve_duration_policy
    from src.security.policy_authority import DURATION_CATALOG_PREFIX

    document = store.read_optional(f"{DURATION_CATALOG_PREFIX}{provider}")
    return resolve_duration_policy(role=role, catalog_document=document, provider=provider)


class PolicyInputs:
    """Every policy input one evaluation consumes, read ONCE.

    Read once and passed by value so that creation, the approval re-check and
    the execution re-evaluation each evaluate against a SNAPSHOT rather than
    re-reading storage mid-decision -- a decision whose inputs can change
    between two of its own reads is not a decision.

    ``group_ids`` must be resolved for the STORED REQUESTER, never for the
    approver: at approval and execution time the acting principal is somebody
    else entirely, and resolving their groups would evaluate the wrong
    person's eligibility.
    """

    def __init__(
        self,
        *,
        ruleset: dict,
        workflows: list[dict],
        auto_approve_enabled: bool,
        duration_catalog,
        group_ids: set[str] | None,
        live_group_ids: set[str],
        approver_slack_ids: frozenset[str] = frozenset(),
    ) -> None:
        self.ruleset = ruleset
        self.workflows = workflows
        self.auto_approve_enabled = auto_approve_enabled
        self.duration_catalog = duration_catalog
        self.group_ids = group_ids
        self.live_group_ids = live_group_ids
        # Slack ids in the protected admin_users document; empty = nobody is
        # exempt from the MCP floor (fail closed).
        self.approver_slack_ids = approver_slack_ids


def _denormalise(node):
    """``Decimal`` -> ``int``/``float`` throughout a document read from DynamoDB.

    Every number DynamoDB returns is a ``Decimal``, and the evaluators these
    documents feed test concrete types: ``core.workflows._sort_key`` and
    ``core.workflows.evaluate`` both use ``isinstance(..., int)``, which a
    ``Decimal`` fails. An un-normalised document therefore does not raise -- it
    quietly evaluates as though every numeric field were absent.

    Integral values become ``int`` rather than ``float`` so that an
    ``isinstance(x, int)`` check passes; the same normalisation
    ``security.policy_authority.document_digest`` applies for its own reasons.
    """
    from decimal import Decimal

    if isinstance(node, Decimal):
        return int(node) if node == node.to_integral_value() else float(node)
    if isinstance(node, dict):
        return {key: _denormalise(value) for key, value in node.items()}
    if isinstance(node, (list, tuple)):
        return [_denormalise(item) for item in node]
    return node


def load_policy_inputs(*, role: str, requester_email: str, store=None, provider: str = GITHUB_PROVIDER) -> PolicyInputs:
    """Assemble the inputs for ONE evaluation, ALL from PROTECTED storage.

    BLOCKER 1. Until this function was rewritten, only the GitHub role mapping
    came from ``PolicyAuthorityStore``; the ordered ruleset, the workflow rows,
    the ``auto_approve`` toggle and the AWS reference account were read from
    the PUBLIC ``role_policies``/``workflows``/``config``/``accounts`` tables
    that the general, internet-facing API role holds ``PutItem`` and
    ``DeleteItem`` on. So GitHub's authorization DECISION consumed inputs a
    public handler could rewrite: the request path's boundary held, and the
    INPUTS' boundary did not. Spec section 3 -- "Public handlers cannot write
    authorization, baseline, expiry, lease, revocation, or identity-mapping
    state" -- is about the decision, not only about who calls it.

    THERE IS NO FALLBACK, AND THAT IS A REQUIREMENT RATHER THAN AN OVERSIGHT.
    A protected-first-with-public-fallback read is defeated by DELETING the
    protected row: the attacker who can write the public table can usually
    also make the protected read miss, and the fallback then re-honours the
    writable copy. So an absent ruleset or ``auto_approve`` document RAISES
    ``BaselineMissing`` and every GitHub request blocks until an operator
    seeds it. ``src.security.policy_authority``'s own header states the same
    rule for the admin list; this is that rule applied to the rest.

    THE ``read_optional`` READS, AND WHY THEY ARE NOT A FALLBACK IN DISGUISE:

    * ``workflows`` -- "no workflows configured" is a legitimate live state
      and reads as the empty list, exactly as the public reader's empty Scan
      did. Absence resolves to NOTHING, never to the public rows.
    * the duration catalog -- its absence is a rollout gate, not an error in
      the store, and resolves at duration-resolution time to
      ``duration_catalog_unconfigured`` rather than to any public row.

    ``src/core/`` IS UNTOUCHED. The evaluation logic still has exactly one
    implementation, still the one in ``core.policies``/``core.workflows``:
    ``RulesetSnapshot`` is constructed directly here over the protected
    document, and the workflow rows are sorted by ``core.workflows``' own
    ordering. Only the SOURCE of each document moved. That is what keeps the
    AWS/Tencent/Alicloud paths -- which still read the public tables through
    those same functions -- behaving exactly as they did.

    ROLLOUT GATE. Three documents must be seeded before the feature is
    enabled: ``ruleset``, ``auto_approve``, and ``duration_catalog#github``.
    Team requests read ``duration_catalog#github-team`` instead, chosen by
    ``provider``, with no fallback between the two.

    ``workflows`` IS OPTIONAL *TO THIS FUNCTION* AND REQUIRED TO AUTHORING,
    and the split is worth stating precisely because it is easy to misread as
    a contradiction. Here, absence is a legitimate live state and resolves to
    the empty list -- so evaluation never blocks on it. But
    ``security.admin_workflows`` reads the same key with ``store.read`` and
    refuses to CREATE it on a first POST, because creating it there would
    leave the protected document holding only the newly-authored rule while
    the public table still held the older ones. So it must be seeded before an
    administrator can author the first workflow, even though nothing here
    needs it.
    """
    from src.core.duration_catalog import DurationCatalogInvalid, validate_document
    from src.core.policies import RulesetSnapshot
    from src.core.workflows import sort_workflow_records
    from src.github_jit.policy import PolicyBlocked
    from src.security.policy_authority import (
        ADMIN_USERS_KEY,
        AUTO_APPROVE_KEY,
        DURATION_CATALOG_PREFIX,
        RULESET_KEY,
        WORKFLOWS_KEY,
    )

    # ``store`` is injected by the time-boxed submit path so every protected read
    # runs on the bounded client; the SCIM group lookups below stay on the
    # default one (``core.policies`` is deliberately untouched).
    if store is None:
        store = _policy_authority_store()

    # The provider duration catalog: ``read_optional`` deliberately. Absence is
    # a rollout gate that resolves to ``duration_catalog_unconfigured`` in
    # core, not a store error. Denormalised (DynamoDB returns Decimal) and
    # VALIDATED at load, so an invalid stored row blocks here rather than
    # being interpreted differently by two consumers. ``dataclasses.replace``
    # keeps ``version``, which the audit record reports.
    duration_catalog = store.read_optional(f"{DURATION_CATALOG_PREFIX}{provider}")
    if duration_catalog is not None:
        try:
            validated = validate_document(provider, _denormalise(duration_catalog.value))
        except DurationCatalogInvalid as error:
            raise PolicyBlocked("duration_catalog_invalid", str(error)) from error
        duration_catalog = dataclasses.replace(duration_catalog, value=validated)

    # RulesetSnapshot rather than a bare document, because the LIVE GROUP SET
    # is load-bearing and easy to get silently wrong.
    #
    # _principal_matches intersects a rule's groups with live_group_ids, so
    # passing an empty set makes EVERY group-scoped rule inert -- fail-closed,
    # but the live ruleset is overwhelmingly group-scoped and GitHub rules will
    # be too, so it would present as "my rule does nothing" rather than as an
    # error. The snapshot reads the live set LAZILY, only when the document
    # actually contains a group-scoped rule, which is the same cost profile the
    # AWS path pays via evaluate_request.
    #
    # ``read``, NOT ``read_optional``: an absent ruleset is not "no rules, deny
    # everything" -- it is a document that should exist and does not, and the
    # store's contract is that such a state is an error rather than a silent
    # downgrade.
    #
    # ``_denormalise`` for the same reason the workflow rows get it, and it is
    # not merely cosmetic here: ``authority._versions`` reads
    # ``ruleset["version"]`` into the stored policy_version, and a ``Decimal``
    # there is a different value from the ``int`` the public path records --
    # so a re-evaluation could see two versions differ that never changed.
    # ``core.policy_store.get_ruleset`` coerces the same field for the public
    # copy; this keeps the two paths recording the same thing.
    snapshot = RulesetSnapshot(_denormalise(store.read(RULESET_KEY).value))
    live_group_ids = snapshot.live_group_ids() if snapshot.has_group_scoped_rules() else set()

    # Sorted by the SAME key ``core.workflows.list_workflows`` applies to the
    # public rows (priority, then created_at). The protected document stores an
    # ordered list, but the ordering is re-derived rather than trusted: a
    # document written in the wrong order must not silently change which rule
    # wins.
    #
    # DENORMALISED FIRST, AND THE ORDER OF THESE TWO STEPS IS THE POINT.
    # DynamoDB returns every number as a ``Decimal``, and
    # ``core.workflows._sort_key`` tests ``isinstance(priority, int)`` -- a
    # ``Decimal`` is not one, so it falls to the missing-priority sentinel
    # (``inf``) and sorts LAST. Sorting a freshly-read document without this
    # would put EVERY row at priority-missing and collapse the order to the
    # ``workflow_id`` tie-break: not an error, just the wrong rule winning,
    # which is the "my rule does nothing" shape this module keeps guarding
    # against. ``core.policy_store.get_ruleset`` coerces its ``version`` for
    # exactly the same reason; this is that discipline applied to priorities.
    workflows_document = store.read_optional(WORKFLOWS_KEY)
    workflow_rows = workflows_document.value if workflows_document is not None else []
    workflows = sort_workflow_records(_denormalise(workflow_rows) if isinstance(workflow_rows, list) else [])

    # ``read``, not ``read_optional``: ``auto_approve`` removes the human
    # approval rung entirely, so "I could not read it" must never resolve to a
    # value at all -- in either direction. Defaulting it to False would be
    # fail-closed but would also mean a DynamoDB fault silently changes the
    # approval posture, which is the distinction this store exists to keep.
    auto_approve = bool(store.read(AUTO_APPROVE_KEY).value)

    # The same protected document ApproverPolicy.authorize reads. Absent or
    # not a list -> empty set -> the MCP floor applies to everyone.
    admin_document = store.read_optional(ADMIN_USERS_KEY)
    admin_value = admin_document.value if admin_document is not None else None
    approver_slack_ids = (
        frozenset(item.strip() for item in admin_value if isinstance(item, str) and item.strip())
        if isinstance(admin_value, list)
        else frozenset()
    )

    return PolicyInputs(
        ruleset=snapshot.ruleset,
        workflows=workflows,
        auto_approve_enabled=auto_approve,
        duration_catalog=duration_catalog,
        # The STORED requester's groups, never the approver's: at approval and
        # execution time the acting principal is somebody else entirely.
        #
        # THROUGH THE SNAPSHOT, WHICH IS THE STRICT RESOLVER. This used to
        # call ``core.policies.user_group_ids``, and that was the offboarding
        # hole: the public helper deliberately FOLDS "no such user",
        # "inactive" and "the read FAILED" into one ``None`` for
        # ``core.workflows``/``core.scim_deprovision``, so GitHub could not
        # tell a departed person from a DynamoDB blip -- and, with neither
        # distinguished, an active-identity check was impossible to write
        # correctly here. ``RulesetSnapshot.group_ids_for`` goes through
        # ``_user_group_ids_strict``, where ``None`` means EXACTLY "resolved
        # cleanly, no active identity" and a read failure RAISES. That is the
        # same resolver ``evaluate_request`` uses, which is why the two paths
        # can now refuse the same offboarded requester (spec Sec.4 step 1).
        #
        # THE ONE INPUT STILL READ FROM A PUBLIC TABLE, and deliberately so:
        # SCIM users/groups are the IDENTITY store, not the policy store, and
        # moving the directory is a provisioning change rather than a policy
        # one. It is scoped out of this fix and pinned as the remaining
        # exposure in tests/terraform/test_github_jit_deploy.py.
        group_ids=snapshot.group_ids_for(requester_email),
        live_group_ids=live_group_ids,
        approver_slack_ids=approver_slack_ids,
    )
