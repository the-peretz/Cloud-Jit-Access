"""The Slack self-service GitHub repository JIT flow (Task 22).

**WHY THIS IS A SEPARATE MODULE AND NOT A BRANCH INSIDE ``modals``.** Task 21
established the boundary this feature rests on: a github row must never reach
the general request table, and ``core.requests.create_request`` refuses one as
its first act. GitHub access is owned end to end by the authority
(``src/github_jit/authority.py``), which creates its own immutable snapshot
from authenticated submission evidence, binds approval to that snapshot's
digest, and issues KMS-signed execution authorizations its own workers
consume.

The Slack picker must therefore offer GitHub *without* letting the existing
submit path carry the selection into ``build_provisional``. The seven handler
files the brief names keep a single additive branch each -- "is this github?
then call into this module" -- and everything github-specific lives here. A
reader of ``modals.py`` sees one branch and one import; a reader looking for
GitHub behaviour finds all of it in one file.

**THE PREDICATE IS BORROWED, NEVER RE-DERIVED.** Every branch tests
``src.core.github_requests.is_github_provider``, which normalises with
``.strip().casefold()``. A router comparing ``provider == "github"`` exactly
would send ``"GitHub"`` down the general path and onto the refusal -- a 500
where a flow was intended. That module is the single shared predicate for
exactly this reason, and this module adds a door to it rather than a second
spelling of it.

**COLLABORATORS ARE INJECTED, NOT IMPORTED AT CALL TIME.** ``_Deps`` is
resolved once at the module boundary (``default_deps``) and passed down. That
keeps every I/O seam in one visible place, and lets a test drive the REAL
handler code with doubles rather than constructing the payload the handler
would have built -- the vacuity mechanism this build has paid for four times.

**WHAT THIS MODULE DELIBERATELY DOES NOT DO.** It never posts a
``github_jit_*`` button itself. The bot token lives behind
``src.security.slack_gateway``, whose rule 2 refuses any ordinary call that
emits an authority action id, precisely so a handler cannot render a lookalike
approval prompt for an intent the authority never created. Confirmation
rendering goes through ``gateway.post_github_confirmation``, which builds the
blocks from the stored snapshot.
"""

from __future__ import annotations

import dataclasses
import functools
import json
import logging
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Literal

from src.core.github_requests import is_github_provider
from src.github_jit.models import ROLE_ORDER, OperationLifecycleState
from src.github_jit.org_config import OrganizationConfig, parse_organizations
from src.github_jit.policy import PolicyBlocked
from src.github_jit.policy_messages import KEEP_WORK_WARNING, policy_blocked_message
from src.github_jit.requester_ids import mcp_actor_id, web_actor_id
from src.handlers import boundary_runtime
from src.security.slack_rendering import RenderContext

logger = logging.getLogger(__name__)

#: Slack rejects an ``options`` array longer than this.
SLACK_OPTION_LIMIT = 100

#: Slack rejects an option ``text``/``value`` longer than this.
SLACK_OPTION_FIELD_MAX_LENGTH = 75

#: WHETHER THE WHOLE SLACK GITHUB FLOW IS REACHABLE. **True as of TASK 28,
#: and what changed was the CODE'S LOCATION, not this line.**
#:
#: THE HISTORY MATTERS, because this constant was wrong in both directions
#: before it was right. It was True for one commit while the picker could not
#: render at all; it was then honestly False while every ingress that needs
#: the catalog still ran on the general Slack Lambda. Neither state was a
#: configuration problem -- both described a real contradiction:
#:
#:   * ``commands._github_enabled()`` is a conjunction of this constant AND
#:     ``os.environ.get("GITHUB_CATALOG_TABLE")``.
#:   * ``lambda.tf`` deliberately sets NO ``GITHUB_*`` variable on
#:     ``aws_lambda_function.main``, because design section 3 keeps the
#:     protected tables away from the public handler role.
#:
#: So the second conjunct was unsatisfiable IN THE PROCESS THAT EVALUATED IT.
#: The fix was never to re-add the variable -- that breaches the invariant and
#: earns AccessDenied on first use. It was to move the evaluation.
#:
#: WHAT TASK 28 MOVED. Four ingress shapes, all now classified and served in
#: ``app_identity_boundary``, which holds both the catalog grant and
#: ``GITHUB_CATALOG_TABLE``:
#:
#:   * ``/cloudaccess`` (``_is_request_access_command``)
#:   * the App Home button (``_is_home_request_access_click``)
#:   * the provider screen with GitHub selected
#:     (``_is_github_provider_selection``) -- the one the task map missed, and
#:     without it the other three still dead-ended on a catalog read in
#:     ``_ack_github_details_modal``
#:   * the repository ``block_suggestion``
#:     (``_is_github_repository_suggestion``)
#:
#: ``aws_lambda_function.main`` still carries no ``GITHUB_*`` variable and
#: still holds no grant, so ``_github_enabled()`` continues to answer False
#: THERE -- correctly, because nothing on that process opens the picker any
#: more. Both terraform pins still hold; they were satisfied by moving the
#: code, which is what they said the only way through was.
#:
#: A constant rather than a runtime probe because ``commands._github_enabled``
#: reads it on every modal open, inside the three-second ack budget, and
#: building DynamoDB clients to answer a fixed question is not free.
SUBMIT_SEAM_BOUND = True

#: The block the requester's in-modal errors are attached to. One block for
#: every pre-submission refusal, because Slack renders a field error under the
#: block it names and the repository is the field all three states are about.
ERROR_BLOCK_ID = "repository_block"

#: The organization step, shown only when the multi-org flag is on and two or
#: more organizations are configured. The boundary routes on the callback id.
GITHUB_ORG_SELECT_CALLBACK_ID = "github_org_select_modal"
GITHUB_ORG_BLOCK_ID = "github_org_block"
GITHUB_ORG_ACTION_ID = "github_org_select"


#: Moved to ``src.github_jit.policy_messages`` (Task 13, imported at module
#: top): a security-core module (``submission_dispatch.py``) needs this exact
#: per-reason text for a SUBMIT refusal and must not import this Slack Bolt
#: adapter module to get it. ``policy_blocked_message`` is re-imported above
#: under its original name, so every existing caller of
#: ``src.handlers.github_jit.policy_blocked_message`` keeps working
#: unchanged; the two dicts themselves had no external callers (grepped) and
#: are not re-exported here.


class IdentityUnresolved(Exception):
    """The verified corporate -> GitHub identity mapping could not be resolved.

    A DISTINCT exception rather than a ``None`` return: design section 5
    requires that "missing, duplicate, stale, inactive, or conflicting mapping
    blocks grants with an actionable identity-resolution error", and a ``None``
    that a caller forgot to check would present as an anonymous request rather
    than as a refusal. ``reason`` is the stable machine code from
    ``src.github_jit.identity``.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class PreflightRefused(Exception):
    """One of the three pre-submission states, raised for the boundary.

    Carries the whole :class:`PreflightRefusal` rather than just its message,
    so a caller can log the machine ``reason`` and show the human ``message``
    without re-deriving either. The Slack modal path does not raise this -- it
    renders an in-modal field error instead, because there the modal is still
    open -- so the two surfaces share the decision and differ only in how they
    report it.
    """

    def __init__(self, refusal: PreflightRefusal) -> None:
        super().__init__(refusal.reason)
        self.refusal = refusal


# ---------------------------------------------------------------------------
# The three pre-submission states (property 5)
# ---------------------------------------------------------------------------
#
# THREE STATES, THREE MESSAGES -- and the distinctness is the property, not
# the individual strings. A single generic "cannot request this right now"
# would satisfy "each state produces a message" while telling the requester
# nothing about which one they hit or what to do next. The three remedies are
# genuinely different: already-has-access needs no action at all,
# baseline-unresolved needs an operator to establish the baseline, and
# revocation-pending needs the requester to wait.

ALREADY_HAS_ACCESS = (
    "You already have *{role}* on this repository, which satisfies the *{requested}* you asked for. "
    "No temporary grant was created."
)

#: NEVER the words "no access". UNKNOWN is the unresolved arm of the
#: ``DirectBaseline`` tri-state, and rendering it as a known absence is the
#: exact collapse that model exists to prevent -- ``.direct_role`` RAISES
#: ``ValueError("baseline_unresolved")`` rather than returning ``None`` for
#: this reason. The message says what is true: the current direct role could
#: not be established, so nothing can be safely changed.
BASELINE_UNRESOLVED = (
    "Your current direct access on this repository could not be established, so a temporary grant "
    "cannot be issued safely. This is not a statement that you have none -- an operator needs to "
    "resolve the baseline first."
)

REVOCATION_PENDING = (
    "A previous grant on this repository is still being removed. Please try again once that revocation has finished."
)


@dataclasses.dataclass(frozen=True)
class PreflightRefusal:
    """One refusal, with the machine reason and the requester-facing message.

    Both, not either: the reason is what a log and a test match on, the
    message is what a human reads, and keeping them in one object is what
    stops a later edit changing one without the other.
    """

    reason: str
    message: str


def preflight(entitlement, *, requested_role: str, now: datetime) -> PreflightRefusal | None:
    """The three distinct pre-submission states, or ``None`` to proceed.

    Order matters and is not arbitrary. ``baseline`` is checked for
    UNKNOWN *first*, because every other question below is a question about
    a baseline we would then be assuming we knew -- and ``desired_direct_role``
    raises ``baseline_unresolved`` rather than answering it. Only then is the
    in-flight revocation checked, and only then the already-satisfied case,
    which needs a role comparison the unknown arm cannot supply.

    ``entitlement is None`` means no record exists for this (repo, user) --
    a first request, which proceeds. That is deliberately NOT the same as an
    ABSENT baseline: one is "we have never looked", the other is "we looked
    and there is nothing". Both proceed today, but conflating them here would
    hide the difference from any later rule that needs it.
    """
    if entitlement is None:
        return None

    baseline = getattr(entitlement, "baseline", None)
    if baseline is not None and not baseline.known:
        return PreflightRefusal("baseline_unresolved", BASELINE_UNRESOLVED)

    if getattr(entitlement, "state", None) is OperationLifecycleState.REVOCATION_PENDING:
        return PreflightRefusal("revocation_pending", REVOCATION_PENDING)

    effective = _effective_role(entitlement, now=now)
    if effective is not None and ROLE_ORDER.index(effective) >= ROLE_ORDER.index(requested_role):
        return PreflightRefusal(
            "already_has_access",
            ALREADY_HAS_ACCESS.format(role=effective, requested=requested_role),
        )

    return None


def _effective_role(entitlement, *, now: datetime) -> str | None:
    """The highest of the verified direct baseline and any unexpired grant.

    Mirrors ``models.desired_direct_role`` rather than reimplementing the
    ladder, and swallows its ``baseline_unresolved`` raise: ``preflight``
    already returned for the UNKNOWN arm before reaching here, so a raise at
    this point would mean the two disagreed -- which must not become a 500 in
    a modal handler. Returning ``None`` here cannot grant anything; it only
    declines to claim the request is already satisfied.
    """
    from src.github_jit.models import desired_direct_role

    baseline = getattr(entitlement, "baseline", None)
    if baseline is None:
        return None
    grants = getattr(entitlement, "grants", ()) or ()
    try:
        return desired_direct_role(baseline, grants, now)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Status text (pending / expired)
# ---------------------------------------------------------------------------

#: Status string -> the sentence a requester reads. Exhaustive over
#: ``projection._PUBLIC_STATUS``'s value set, and read with a no-default
#: lookup so a status added by a later task fails LOUDLY here rather than
#: rendering as whatever a ``.get()`` default happened to be.
#:
#: ``grant_pending`` and ``revoking`` are the two the module exists for: the
#: provider call is or was in flight, and the public vocabulary has no word
#: for "we asked GitHub and do not yet know". Neither may read as a settled
#: outcome.
_STATUS_TEXT: dict[str, str] = {
    "pending": "Pending approval",
    "approved": "Approved — not yet applied on GitHub",
    "grant_pending": "Being applied on GitHub — not yet confirmed",
    "granted": "Active",
    "revoking": "Being removed from GitHub — not yet confirmed",
    "expired": "Expired",
    "revoked": "Revoked",
    "denied": "Denied",
    "failed": "Failed",
}


def status_text(projection) -> str:
    """The sentence for one projection, with ``manual_review`` called out.

    ``manual_review`` is appended rather than replacing the status because it
    is a FLAG ON a state, not a state of its own -- spec section 6 calls it
    "a flagged unresolved condition, never successful expiry", and collapsing
    it into the status would lose which underlying state it flags.
    """
    text = _STATUS_TEXT[projection.status]
    if getattr(projection, "manual_review", False):
        text = f"{text} — flagged for manual review"
    return text


# ---------------------------------------------------------------------------
# Modal rendering
# ---------------------------------------------------------------------------


def build_details_blocks(*, identity, duration_options: list) -> list:
    """The GitHub details modal's blocks.

    ``duration_options`` is passed IN from ``modals._DURATION_OPTIONS`` rather
    than redefined here. Default/max parity with the AWS modal is a
    requirement, and a second ladder defined in this file would drift from the
    first the moment either changed. The authority's ``DurationPolicy`` is
    what actually validates the choice; this list is only what is offered.

    THE PRINCIPAL IS A ``section``, NEVER AN ``input``. It renders the
    identity this handler RESOLVED, and a requester must not be able to type
    into it -- this repo has shipped the alice/malice substitution bug before,
    and a free-text principal field is exactly how it returns. The submit
    handler re-resolves regardless and never reads a principal from the
    payload, so this is defence in depth on top of a boundary rather than the
    boundary itself.
    """
    return [
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": "*System:* GitHub"},
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": (f"*Requesting for:* `{identity.github_login}` (GitHub id `{identity.github_user_id}`)"),
            },
        },
        {
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": (
                        "This is your verified SAML-linked GitHub identity. Access can only be requested for yourself."
                    ),
                }
            ],
        },
        {
            "type": "input",
            "block_id": "repository_block",
            "label": {"type": "plain_text", "text": "Repository"},
            "element": {
                "type": "external_select",
                "action_id": "repository_select",
                "placeholder": {"type": "plain_text", "text": "Search repositories..."},
                "min_query_length": 0,
            },
        },
        {
            "type": "input",
            "block_id": "role_block",
            "label": {"type": "plain_text", "text": "Role"},
            "element": {
                "type": "static_select",
                "action_id": "role_select",
                "options": [{"text": {"type": "plain_text", "text": role}, "value": role} for role in ROLE_ORDER],
            },
        },
        {
            # Optional, initial "Role default", same ladder as every other
            # provider -- see build_details_blocks' docstring on parity.
            "type": "input",
            "block_id": "duration_block",
            "optional": True,
            "label": {"type": "plain_text", "text": "Duration"},
            "element": {
                "type": "static_select",
                "action_id": "duration_select",
                "initial_option": duration_options[0],
                "options": duration_options,
            },
        },
        {
            "type": "input",
            "block_id": "justification_block",
            "label": {"type": "plain_text", "text": "Justification"},
            "element": {
                "type": "plain_text_input",
                "action_id": "justification_input",
                "multiline": True,
                "placeholder": {"type": "plain_text", "text": "Why do you need this access?"},
            },
        },
        {
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": (
                        "Expiry removes the managed role assignment, not every possible source of "
                        "effective access. Admin access may create persistent changes or alternate "
                        f"access paths that revoking the role does not undo. {KEEP_WORK_WARNING}"
                    ),
                }
            ],
        },
    ]


# ---------------------------------------------------------------------------
# The repository picker
# ---------------------------------------------------------------------------


def _repository_option(repo) -> dict | None:
    """One option, or ``None`` when it cannot be rendered inside Slack's
    limits. Dropped rather than truncated: a truncated repository name is a
    name that no longer identifies the repository being requested."""
    label = repo.name
    if not isinstance(label, str) or not label.strip():
        return None
    if len(label) > SLACK_OPTION_FIELD_MAX_LENGTH:
        return None
    if len(repo.repository_id) > SLACK_OPTION_FIELD_MAX_LENGTH:
        return None
    return {"text": {"type": "plain_text", "text": label}, "value": repo.repository_id}


def build_org_select_view(organizations: OrganizationConfig) -> dict:
    """The organization step. Option values are organization ids, in list order, with
    no ``initial_option``: the requester chooses, the form never guesses."""
    return {
        "type": "modal",
        "callback_id": GITHUB_ORG_SELECT_CALLBACK_ID,
        "title": {"type": "plain_text", "text": "GitHub Access Request"},
        "submit": {"type": "plain_text", "text": "Next"},
        "close": {"type": "plain_text", "text": "Cancel"},
        "blocks": [
            {
                "type": "input",
                "block_id": GITHUB_ORG_BLOCK_ID,
                "label": {"type": "plain_text", "text": "Organization"},
                "element": {
                    "type": "static_select",
                    "action_id": GITHUB_ORG_ACTION_ID,
                    "placeholder": {"type": "plain_text", "text": "Choose an organization"},
                    "options": [
                        {"text": {"type": "plain_text", "text": org.login}, "value": org.organization_id}
                        for org in organizations.organizations
                    ],
                },
            }
        ],
    }


def _picker_organization(body, deps, *, allow_non_primary: bool) -> str | None:
    """The organization whose catalog this picker request may read, or ``None``.

    EVERY failure is ``None`` and the caller answers an empty list: an unbound
    verifier, unparseable metadata, a MAC that does not verify for this actor and
    this view, an organization outside the configured list, or a non-primary
    organization while ``allow_non_primary`` is false. The organization is taken
    from the VERIFIED blob only, never from the request. Nothing here logs the
    metadata or the MAC.
    """
    from src.security.modal_metadata import MetadataRejected

    verify = getattr(deps, "verify_modal_metadata", None)
    if verify is None:
        logger.warning("github_jit.picker.verifier_unbound")
        return None
    view = body.get("view") if isinstance(body.get("view"), dict) else {}
    user = body.get("user") if isinstance(body.get("user"), dict) else {}
    view_id, actor_id = view.get("id"), user.get("id")
    if not isinstance(view_id, str) or not view_id or not isinstance(actor_id, str) or not actor_id:
        logger.warning("github_jit.picker.unbound_request")
        return None
    try:
        metadata = json.loads(view.get("private_metadata", ""))
    except (TypeError, ValueError, RecursionError):
        logger.warning("github_jit.picker.metadata_unreadable")
        return None
    try:
        verified = verify(metadata, actor_id=actor_id, view_id=view_id)
    except MetadataRejected as rejected:
        logger.warning("github_jit.picker.metadata_rejected reason=%s", rejected.reason)
        return None
    organization_id = verified.organization_id
    if organization_id not in deps.organizations:
        logger.warning("github_jit.picker.organization_not_configured")
        return None
    if organization_id != deps.organizations.primary.organization_id and not allow_non_primary:
        logger.warning("github_jit.picker.non_primary_paused")
        return None
    return organization_id


def handle_repository_options(ack, body, **kwargs):
    """The repository external_select. PICKER DATA, and only picker data.

    Serves the catalog of the organization the form's MAC names -- verified for this
    actor and this view -- and nothing else. ``allow_non_primary`` is the boundary's
    answer to "may a non-primary organization be served right now" (it owns the
    flag read); absent means no.

    Reads the published catalog snapshot -- never a live provider call: this
    runs inside Slack's option-load budget on every keystroke. The snapshot is
    explicitly the 600-second picker cache, and create time re-checks the
    repository with fresh evidence (``catalog.check_repository_fresh``), so a
    stale option here cannot become a stale grant.

    An UNPUBLISHED catalog acks an empty list rather than raising.
    ``read_catalog_snapshot`` raises ``LookupError`` to keep "never published"
    distinct from "published and empty" -- a distinction that matters to a
    rollout gate and not at all to a picker, which can only show results or no
    results. A raise here would leave the picker spinning forever.
    """
    deps = kwargs.get("_deps") or default_deps()
    allow_non_primary = kwargs.get("allow_non_primary", False) is True
    raw_query = body.get("value", "")
    query = raw_query.strip().casefold() if isinstance(raw_query, str) else ""

    organization_id = _picker_organization(body, deps, allow_non_primary=allow_non_primary)
    if organization_id is None:
        ack(options=[])
        return

    try:
        snapshot = deps.read_catalog(organization_id=organization_id)
    except LookupError:
        logger.warning("github_jit.picker.no_catalog -- the repository catalog has not been published")
        ack(options=[])
        return

    options = []
    for repo in snapshot.repositories:
        # Archived/unwritable repositories are excluded, not greyed out: a
        # collaborator permission cannot be applied to one, so offering it
        # produces a grant that fails at the provider after the requester has
        # already been told it was submitted.
        if not repo.writable:
            continue
        if query and query not in repo.name.casefold():
            continue
        option = _repository_option(repo)
        if option is not None:
            options.append(option)
        if len(options) >= SLACK_OPTION_LIMIT:
            break

    ack(options=options)


# ---------------------------------------------------------------------------
# Submission
# ---------------------------------------------------------------------------


def parse_submission(body: dict) -> dict:
    """Parse only the signed modal fields. NO external I/O, and NO principal.

    A principal is conspicuously absent from what is parsed. The modal renders
    the resolved identity as static text, but a hand-crafted ``view_submission``
    can carry any block it likes -- so the submit path never binds a principal
    from the payload, and re-resolves instead.

    ``private_metadata`` now carries the shown subject, but as a CHECK, never a
    source: it is returned raw as ``fields["metadata"]`` so the caller can
    verify its boundary-issued MAC and refuse a mismatch with the re-resolved
    identity. Nothing here reads a principal out of it.
    """
    if not isinstance(body.get("view"), dict):
        raise ValueError("Slack modal view is missing")  # noqa: TRY004 -- see the field loop below
    view = body["view"]
    try:
        metadata = json.loads(view.get("private_metadata", ""))
    except RecursionError as error:
        # Deep nesting is not a ValueError; the boundary caller refuses ValueError cleanly.
        raise ValueError("Slack modal metadata is nested too deeply") from error
    if not isinstance(metadata, dict):
        raise ValueError("Slack modal metadata is invalid")  # noqa: TRY004 -- see the field loop below
    values = view.get("state", {}).get("values")
    if not isinstance(values, dict):
        raise ValueError("Slack modal values are missing")  # noqa: TRY004 -- see the field loop below

    try:
        fields = {
            "slack_user_id": body["user"]["id"],
            "organization_id": metadata["organization_id"],
            "repository_id": values["repository_block"]["repository_select"]["selected_option"]["value"],
            "role": values["role_block"]["role_select"]["selected_option"]["value"],
            "justification": values["justification_block"]["justification_input"]["value"],
        }
    except (KeyError, TypeError) as error:
        raise ValueError("Slack modal values are invalid") from error

    for name, value in fields.items():
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"Slack modal {name} is invalid")
        fields[name] = value.strip()

    fields["requested_duration_hours"] = _parse_duration(values)
    # After the str-validation loop above, which rejects non-str values. Raw and
    # unvalidated on purpose: MAC verification is the caller's job, and a modal
    # opened by older code carries none of the MAC keys.
    fields["metadata"] = metadata
    return fields


def _parse_duration(values: dict) -> int | None:
    """The chosen hours, or ``None`` for "Role default"/absent/unrecognised.

    Tolerant in exactly the way ``modals._parse_duration_selection`` is, and
    for the same reason: rejecting a whole submission over an optional field
    the requester may never have touched is worse than falling back to the
    role default, and the authority's ``validate_requested_duration`` is the
    real ceiling either way.
    """
    try:
        selected = values["duration_block"]["duration_select"]["selected_option"]["value"]
    except (KeyError, TypeError):
        return None
    if not isinstance(selected, str) or selected == "default":
        return None
    try:
        hours = int(selected)
    except ValueError:
        return None
    return hours if hours >= 1 else None


def submit(ack, body: dict, client=None, _deps=None) -> None:
    """Create the authority snapshot and post the confirm step.

    ``ack`` is called FIRST on every path that is not an in-modal field error.
    Slack's three-second budget does not accommodate an identity resolution, a
    catalog read, a policy load and an authority write, and Bolt's lazy
    listener is what production runs the rest under.

    The in-modal errors are the exception, and deliberately so: a field error
    IS an ack (``response_action="errors"``), the modal is still open, and the
    requester can fix the field in place. A DM would arrive after the modal
    closed.
    """
    fields = parse_submission(body)
    deps = _deps or default_deps()
    if deps.create_request is None:
        # THE GENERAL LAMBDA CANNOT CREATE ONE, and in production never gets
        # the chance: ``slack_ingress`` classifies a github view_submission as
        # authority-owned, so the boundary handles it and never forwards here.
        # Reaching this branch means that routing was bypassed, so it REFUSES
        # rather than falling back -- a fallback would be the design-section-3
        # violation the routing exists to prevent, arrived at by a different
        # door. Kept as a live guard rather than an assert because the cost of
        # being wrong is an unauthorized write, not a crash.
        logger.error("github_jit.submit.unrouted -- a github submission reached the general handler")
        ack(
            response_action="errors",
            errors={ERROR_BLOCK_ID: "GitHub requests cannot be submitted from here. Please try again."},
        )
        return

    try:
        resolution = deps.resolve_identity(slack_user_id=fields["slack_user_id"], organization_id=deps.organization_id)
    except IdentityUnresolved as unresolved:
        logger.warning("github_jit.submit.identity_unresolved reason=%s", unresolved.reason)
        ack(
            response_action="errors",
            errors={
                ERROR_BLOCK_ID: (
                    "Your GitHub identity could not be resolved from your corporate account "
                    f"({unresolved.reason}). An operator needs to fix the SAML link before you "
                    "can request repository access."
                )
            },
        )
        return
    identity = resolution.identity

    entitlement = deps.read_entitlement(
        organization_id=fields["organization_id"],
        repository_id=fields["repository_id"],
        github_user_id=identity.github_user_id,
    )
    refusal = preflight(entitlement, requested_role=fields["role"], now=deps.now)
    if refusal is not None:
        logger.info("github_jit.submit.refused reason=%s", refusal.reason)
        ack(response_action="errors", errors={ERROR_BLOCK_ID: refusal.message})
        return

    ack()
    _create_and_confirm(fields, identity=identity, requester_email=resolution.corporate_email, deps=deps, client=client)


def submit_lazy(body: dict, client=None, _deps=None) -> None:
    """The lazy half. Independently re-runs the pre-ack checks.

    Bolt dispatches this regardless of what the pre-ack handler returned, so
    it must recognise a pre-ack refusal on its own -- otherwise a refused
    submission would still create an authority snapshot from the lazy
    listener, which is the opposite of what the requester was told. The checks
    are re-run rather than passed along because there is no channel between
    the two handlers; this mirrors ``modals.handle_details_submission_lazy``'s
    own re-run of ``_over_ask_error`` for the same reason.
    """
    fields = parse_submission(body)
    deps = _deps or default_deps()
    if deps.create_request is None:
        # See ``submit``. The lazy half returns quietly: the pre-ack half has
        # already told the requester, and raising here would only trigger a
        # Lambda retry against a condition that cannot change.
        return

    try:
        resolution = deps.resolve_identity(slack_user_id=fields["slack_user_id"], organization_id=deps.organization_id)
    except IdentityUnresolved:
        return
    identity = resolution.identity

    entitlement = deps.read_entitlement(
        organization_id=fields["organization_id"],
        repository_id=fields["repository_id"],
        github_user_id=identity.github_user_id,
    )
    if preflight(entitlement, requested_role=fields["role"], now=deps.now) is not None:
        return

    # THE MODAL IS ALREADY CLOSED HERE -- the pre-ack half acked -- so a policy
    # refusal has to reach the requester as a DM. Without this catch it is an
    # unhandled exception: Bolt logs a traceback, the requester is told
    # nothing, and Lambda retries a decision that cannot change. See
    # ``policy_blocked_message`` for why the text is per-reason.
    try:
        _create_and_confirm(
            fields, identity=identity, requester_email=resolution.corporate_email, deps=deps, client=client
        )
    except PolicyBlocked as blocked:
        logger.info("github_jit.submit.policy_blocked reason=%s", blocked.reason)
        _dm(client, fields["slack_user_id"], policy_blocked_message(blocked.reason, maximum_hours=blocked.maximum_hours))


def _create_record(fields: dict, *, identity, requester_email: str, deps, now: datetime):
    """Load the policy inputs and create the authority snapshot; posts nothing.

    ``verified_actor_id`` is the Slack user id from the SIGNED body, never a
    claim from the view state. ``identity`` is what this handler resolved. The
    authority accepts ``claimed_actor_id``/``claimed_approval_mode`` for
    logging only and this caller passes neither -- there is nothing to
    forward, because nothing about the actor was taken from the payload.

    ``requester_email`` IS THE PLAIN CORPORATE EMAIL the Slack resolver
    already looked up (:class:`SlackRequesterResolution`.corporate_email),
    NEVER ``identity.evidence_ref``. ``evidence_ref`` is ``f"saml:{email}"``
    (persisted provenance with no guaranteed format -- see
    ``grant.py``'s docstring on why parsing it back apart would be a guess),
    and passing it to policy evaluation was the live 2026-09-27 production
    bug: the SCIM lookup underneath ``load_inputs`` received a string that
    matches no directory row, and every request was refused
    ``requester_inactive`` -- including for a genuinely active requester.
    """
    inputs = deps.load_inputs(role=fields["role"], requester_email=requester_email)
    return deps.create_request(
        verified_actor_id=fields["slack_user_id"],
        identity=identity,
        organization_id=fields["organization_id"],
        repository_id=fields["repository_id"],
        role=fields["role"],
        requested_duration_hours=fields["requested_duration_hours"],
        justification=fields["justification"],
        inputs=inputs,
        now=now,
        requester_email=requester_email,
        requester_slack_user_id=fields["slack_user_id"],
    )


def _create_and_confirm(fields: dict, *, identity, requester_email: str, deps, client) -> None:
    """The general Lambda's authority call and confirm render, shared by
    ``submit`` and ``submit_lazy``. The trusted boundary does not come through
    here: :func:`create_from_boundary` returns the record and the boundary
    commits the submission itself.
    """
    record = _create_record(fields, identity=identity, requester_email=requester_email, deps=deps, now=deps.now)
    # The CONFIRM step is rendered by the gateway from the snapshot the
    # authority just created -- never composed here. See the module docstring:
    # ordinary code may not emit a github_jit_* action id, and the gateway
    # enforces that at runtime.
    deps.post_confirmation(channel=fields["slack_user_id"], intent=record.intent, context=display_context(record, deps))


@dataclasses.dataclass(frozen=True)
class ReceiptResult:
    """What posting the receipt came to. ``channel`` is Slack's own DM channel
    (``response.get("channel", user_id)``), the one ``chat.update`` needs; it
    is set for ``posted`` and ``unrecorded`` only."""

    outcome: Literal["posted", "not_posted", "unrecorded"]
    channel: str | None
    ts: str | None


def log_receipt_failure(intent_id: str, error: BaseException) -> None:
    """Log WHY a receipt was not posted, at a level that says whether to care.

    A Slack error, a transport fault or the gateway's own "no ts" answer is an
    expected outage: WARNING with the error code. Anything else (a
    ``GatewayDenied``, a ``TypeError``) is a bug that would otherwise silently
    degrade every receipt, so it is ERROR with the traceback. Never logs a
    message body, token or address.
    """
    from botocore.exceptions import BotoCoreError, ClientError
    from slack_sdk.errors import SlackApiError

    from src.security.slack_gateway import GatewayDenied, GatewayError

    expected = isinstance(error, (SlackApiError, BotoCoreError, ClientError, OSError)) or (
        isinstance(error, GatewayError) and not isinstance(error, GatewayDenied)
    )
    if not expected:
        logger.error(
            "github_jit.submission.receipt_not_posted intent_id=%s exception_class=%s",
            intent_id,
            type(error).__name__,
            exc_info=error,
        )
        return
    response = getattr(error, "response", None)
    if isinstance(error, SlackApiError) and hasattr(response, "get"):
        code = response.get("error")
    elif isinstance(error, ClientError):
        code = error.response.get("Error", {}).get("Code")
    elif isinstance(error, GatewayError):
        code = str(error)
    else:
        code = None
    logger.warning(
        "github_jit.submission.receipt_not_posted intent_id=%s exception_class=%s slack_error=%s",
        intent_id,
        type(error).__name__,
        code,
    )


def post_receipt(
    *,
    gateway,
    authority_store,
    record,
    deps,
    status: str,
    now: datetime,
    context: RenderContext | None = None,
) -> ReceiptResult:
    """Post the buttonless receipt for a COMMITTED submission. NEVER RAISES.

    The request is already live, so nothing here may undo or 500 it: a post
    that fails for any reason is ``not_posted`` (cause logged by ``log_receipt_failure``), and a
    post whose protected coordinate failed to record is ``unrecorded`` (the
    gateway already logged it at ERROR) so the caller can neutralise the
    orphaned message. ``context`` lets a caller that must spend budget on the
    display reads BEFORE fixing the post's timeout pass the finished context.
    """
    intent = record.intent
    channel = intent.actor_id
    try:
        if context is None:
            context = display_context(record, deps)
        response = gateway.post_github_receipt(channel=channel, intent=intent, context=context, status=status)
        ts = response.get("ts")
        if not ts:
            from src.security.slack_gateway import GatewayError

            raise GatewayError("receipt_not_posted")
    except Exception as error:  # noqa: BLE001 -- a failed receipt must never unwind a committed request
        log_receipt_failure(intent.intent_id, error)
        return ReceiptResult(outcome="not_posted", channel=None, ts=None)

    # The SAME fallback the gateway recorded the coordinate under and F re-renders
    # against; a divergent one would point F at a channel with no coordinate.
    posted_channel = response.get("channel", channel)
    if response.get("recorded") is not True:
        return ReceiptResult(outcome="unrecorded", channel=posted_channel, ts=ts)
    try:
        authority_store.save_evidence(
            intent.intent_id,
            evidence_id="slack_confirmation",
            payload={"channel": posted_channel, "ts": ts},
            now=now,
        )
    except Exception:  # noqa: BLE001 -- the post and its coordinate are real; only the audit row is missing
        # An operator can backfill the row from the coordinate. Reporting a
        # failed post here would be false: the message was delivered.
        logger.error(
            "github_jit.submission.confirm_evidence_write_failed intent_id=%s channel=%s ts=%s",
            intent.intent_id,
            posted_channel,
            ts,
            exc_info=True,
        )
    return ReceiptResult(outcome="posted", channel=posted_channel, ts=ts)


class RepositoryNotInOrganization(Exception):
    """The submitted repository is not in the published catalog of the organization the
    form's MAC names. Raised before identity resolution and before any authority
    write: the repository id comes from a field the requester can edit, so the
    organization it belongs to is checked here, never assumed from the picker."""


class SubjectMismatch(Exception):
    """The GitHub identity the requester was shown differs, by id, from the one
    their corporate account resolves to now. Carries the four values the
    refusal message names; raised before any authority write."""

    def __init__(self, *, shown_id: str, shown_login: str, bound_id: str, bound_login: str) -> None:
        super().__init__("subject_mismatch")
        self.shown_id = shown_id
        self.shown_login = shown_login
        self.bound_id = bound_id
        self.bound_login = bound_login


def create_from_boundary(
    *,
    fields: dict,
    verified_actor_id: str,
    deps,
    shown_subject: Mapping[str, str],
    now: datetime,
    deadline: "Deadline | None" = None,  # noqa: F821 -- named for readers; imported lazily where used
) -> "RequestRecord":  # noqa: F821 -- src.github_jit.authority is not imported at module level
    """Create the authority snapshot from the TRUSTED BOUNDARY, and return it.

    Resolve identity, compare it to the subject the requester was shown,
    preflight, then create -- run in the one process permitted to write the
    authority table (design section 3; ``github_jit.tf`` pins the writers).
    The Slack modal handler in ``modals`` never reaches these; it renders the
    form and the boundary receives the submission.

    POSTS NOTHING. The boundary commits the submission first and only then
    posts the receipt, so a Slack outage can neither block a request nor leave
    a message for one that failed to commit.

    ``verified_actor_id`` is the assertion's actor -- recovered from bytes a
    Slack HMAC covered -- and it OVERRIDES whatever ``fields`` carries.
    ``parse_submission`` reads ``slack_user_id`` from the payload body for the
    modal path's convenience, and a hand-crafted submission can set it to
    anything; here the proven identity wins. The override is unconditional
    rather than a mismatch check, because there is no case in which the
    payload's claim should be preferred.

    ``shown_subject`` is a CHECK, never a source: the bound subject is always
    the fresh re-resolution of the actor. Only a differing GitHub user id
    refuses (a rename keeps identity, and the id is what receives access).

    Steps one to four run before any authority write. Refusals RAISE rather
    than return: a ``None`` return that a caller forgot to check would present
    a refused request as a created one.
    """
    fields = {**fields, "slack_user_id": verified_actor_id}

    # THE CROSS-TENANT CHECK. ``fields["organization_id"]`` is the MAC'd one (the
    # boundary overwrites it before this call). An unbound seam REFUSES: a skipped
    # check would let a hand-built bundle serve any repository id.
    if deps.repository_in_catalog is None or not deps.repository_in_catalog(
        organization_id=fields["organization_id"], repository_id=fields["repository_id"]
    ):
        logger.warning("github_jit.submission.repository_not_in_organization")
        raise RepositoryNotInOrganization

    resolution = deps.resolve_identity(slack_user_id=verified_actor_id, organization_id=fields["organization_id"])
    identity = resolution.identity

    check_shown_subject(shown_subject, identity)

    entitlement = deps.read_entitlement(
        organization_id=fields["organization_id"],
        repository_id=fields["repository_id"],
        github_user_id=identity.github_user_id,
    )
    refusal = preflight(entitlement, requested_role=fields["role"], now=now)
    if refusal is not None:
        raise PreflightRefused(refusal)

    if deadline is not None:
        from src.security.deadline import POLICY_FLOOR_SECONDS

        if not deadline.allows(POLICY_FLOOR_SECONDS):
            raise SubmitBusy("policy_floor")

    return _create_record(fields, identity=identity, requester_email=resolution.corporate_email, deps=deps, now=now)


def check_shown_subject(shown_subject: Mapping[str, str], identity) -> None:
    """Refuse when the form showed another GitHub user id than the one bound now."""
    if str(shown_subject["github_user_id"]) != str(identity.github_user_id):
        logger.warning(
            "github_jit.submission.subject_mismatch shown_id=%s bound_id=%s",
            shown_subject["github_user_id"],
            identity.github_user_id,
        )
        raise SubjectMismatch(
            shown_id=str(shown_subject["github_user_id"]),
            shown_login=str(shown_subject["github_login"]),
            bound_id=str(identity.github_user_id),
            bound_login=str(identity.github_login),
        )
    if str(shown_subject["github_login"]) != str(identity.github_login):
        logger.info("github_jit.submission.subject_login_changed github_user_id=%s", identity.github_user_id)


class RepositoryNotRequestable(Exception):
    """The repository is in the organization's published catalog but is archived
    or not writable, so a collaborator permission cannot be applied to it. Raised
    before identity resolution and before any authority write."""


def create_from_email_boundary(
    *,
    fields: dict,
    verified_email: str,
    surface: Literal["web", "mcp"],
    shown_subject: Mapping[str, str] | None,
    requester_slack_user_id: str | None,
    deps,
    now: datetime,
    deadline: "Deadline | None" = None,  # noqa: F821 -- imported lazily where used
) -> "RequestRecord":  # noqa: F821 -- src.github_jit.authority is not imported at module level
    """Create the authority snapshot from an EMAIL-KEYED surface (web or MCP).

    The email sibling of :func:`create_from_boundary`, same order: discard the
    body's principal claims, check the catalog and requestability, resolve the
    identity in the REQUESTED organization, compare the shown subject, run the
    preflight, check the deadline floor, then create. Everything before the
    create can refuse, and refusals RAISE.

    ``verified_email`` is the ONLY principal. It comes from an authenticated
    assertion (web) or a verified OAuth identity (MCP); ``fields`` may carry
    principal-shaped keys and they are discarded, never compared. A blank email
    is a request with no requester and raises ``IdentityUnresolved``.

    ``shown_subject`` is a CHECK, never a source, and only the web console has
    one to give (it showed the requester their GitHub account); MCP passes
    ``None`` and no comparison happens. Only a differing GitHub user id refuses.

    ``requester_slack_user_id`` is the requester's Slack id when the caller could
    resolve one (the approver exemption from the MCP manual floor); it is handed
    to ``create_request`` untouched.

    Returns the record and posts nothing: the caller commits the submission and
    answers on its own surface.
    """
    if surface not in ("web", "mcp"):
        raise ValueError("surface must be 'web' or 'mcp'")
    if not isinstance(verified_email, str) or not verified_email.strip():
        raise IdentityUnresolved("corporate_identity_unavailable")
    email = verified_email.strip()

    # DISCARDED rather than compared: there is no case in which a body-supplied
    # principal should be preferred, so there is no comparison to get wrong.
    fields = {key: value for key, value in fields.items() if key not in _PRINCIPAL_CLAIM_KEYS}
    organization_id = fields["organization_id"]
    repository_id = fields["repository_id"]

    # THE CROSS-TENANT CHECK. An unbound seam REFUSES.
    repository = (
        None
        if deps.repository_record is None
        else deps.repository_record(organization_id=organization_id, repository_id=repository_id)
    )
    if repository is None:
        logger.warning("github_jit.email_submission.repository_not_in_organization surface=%s", surface)
        raise RepositoryNotInOrganization
    if repository.archived or not repository.writable:
        logger.info("github_jit.email_submission.repository_not_requestable surface=%s", surface)
        raise RepositoryNotRequestable

    identity = deps.resolve_identity(corporate_identity=email, organization_id=organization_id, surface=surface)

    if shown_subject is not None:
        if str(shown_subject["github_user_id"]) != str(identity.github_user_id):
            logger.warning(
                "github_jit.email_submission.subject_mismatch shown_id=%s bound_id=%s",
                shown_subject["github_user_id"],
                identity.github_user_id,
            )
            raise SubjectMismatch(
                shown_id=str(shown_subject["github_user_id"]),
                shown_login=str(shown_subject["github_login"]),
                bound_id=str(identity.github_user_id),
                bound_login=str(identity.github_login),
            )
        if str(shown_subject["github_login"]) != str(identity.github_login):
            logger.info("github_jit.email_submission.subject_login_changed github_user_id=%s", identity.github_user_id)

    entitlement = deps.read_entitlement(
        organization_id=organization_id, repository_id=repository_id, github_user_id=identity.github_user_id
    )
    refusal = preflight(entitlement, requested_role=fields["role"], now=now)
    if refusal is not None:
        raise PreflightRefused(refusal)

    deadline = deadline if deadline is not None else deps.deadline
    if deadline is not None:
        from src.security.deadline import POLICY_FLOOR_SECONDS

        if not deadline.allows(POLICY_FLOOR_SECONDS):
            raise SubmitBusy("policy_floor")

    # The VERIFIED email itself, never ``identity.evidence_ref`` (see
    # ``_create_record``: passing the saml: string to policy was the live
    # 2026-09-27 bug). Every argument is named; ``fields`` is never splatted.
    inputs = deps.load_inputs(role=fields["role"], requester_email=email)
    record = deps.create_request(
        verified_actor_id=identity.actor_id,
        identity=identity,
        organization_id=organization_id,
        repository_id=repository_id,
        role=fields["role"],
        requested_duration_hours=fields.get("requested_duration_hours"),
        justification=fields["justification"],
        inputs=inputs,
        now=now,
        requester_email=email,
        requester_slack_user_id=requester_slack_user_id,
    )
    logger.info(
        "github_jit.email_submission.created surface=%s intent=%s",
        surface,
        getattr(getattr(record, "intent", None), "intent_id", "unknown"),
    )
    return record


#: The principal-shaped keys a web submission body might carry, all discarded.
#: Named as a set so the discard is one expression rather than one ``pop`` per
#: spelling -- a ``pop`` list is where the next spelling gets forgotten.
#:
#: HONEST NOTE ON WHAT THIS FILTER BUYS: it is one of TWO REDUNDANT GUARDS, and
#: deleting it alone kills no test. That is a property of the code rather than a
#: hole in the suite -- the other guard is that ``create_from_email_boundary``
#: names every argument to ``deps.create_request`` EXPLICITLY and never splats
#: ``fields``, so with that intact an unfiltered key has no path to the write
#: anyway. Removing BOTH does fail
#: ``test_the_web_seam_discards_every_principal_shaped_body_key`` (verified by
#: mutation). The redundancy is deliberate: it means a future edit that starts
#: reading ``fields["requester_email"]`` has to delete this line to work, which
#: is a visible act in review rather than a quiet one.
_PRINCIPAL_CLAIM_KEYS = frozenset(
    {"slack_user_id", "requester_email", "email", "actor_id", "on_behalf_of", "github_user_id"}
)


def _validated_approval_channel(read_raw) -> str | None:
    """Read the configured approval channel and validate its shape, logging a
    WARNING when configuration held something that failed validation --
    distinct from "nothing configured", which is an ordinary, silent state
    (a deployment that has not set ``approval_channel`` yet).

    Kept as its own module-level function, separate from ``boundary_deps``'s
    lambda, for two reasons: it is unit-testable without an environment
    (``boundary_deps`` needs ``GITHUB_ORGANIZATIONS`` etc. just to
    construct), and ``display_context`` cannot itself tell "unconfigured"
    apart from "misconfigured" -- by the time it sees ``None`` back from
    ``deps.read_approval_channel``, both look identical. This is the one
    place able to tell them apart, because it still holds the raw value.
    """
    from src.security.slack_channels import valid_approval_channel

    raw = read_raw()
    validated = valid_approval_channel(raw)
    if raw and validated is None:
        logger.warning("github_jit.display_context.approval_channel_invalid raw=%r", raw)
    return validated


class SubmitBusy(Exception):
    """The time-boxed submit path could not finish inside its budget, or hit a
    transient dependency failure. Answered as a retryable "busy" on the open
    form, never as a refusal: ``reason`` is for the log line only."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def boundary_deps(*, deadline=None) -> Deps:
    """The bundle for the TRUSTED BOUNDARY process, where the seams ARE bound.

    The counterpart to :func:`default_deps`, and the difference between them
    is the whole of design section 3: this process holds
    ``aws_iam_role_policy.slack_boundary_authority``
    (``dynamodb:GetItem``/``PutItem`` on the authority table), so it can
    create an intent; the general Slack Lambda cannot and does not.

    Two bundles rather than one function branching on where it runs: a
    single bundle that decided at runtime would put the authority-writing code
    on the general Lambda's import path, and "which process am I?" is exactly
    the question you do not want a security boundary answering with a
    conditional.

    ``deadline=None`` (the picker, the provider selection, the repository-name
    reader) builds the unbounded bundle exactly as before. ``deadline=d`` is
    the modal-submit path: every store sits on the bounded ``ack_client_config``
    DynamoDB pair, and the requester's ``users.info`` lookup is a single
    attempt timed from ``d``.
    """
    import os

    from botocore.exceptions import ClientError

    from src.github_jit.authority import create_request as authority_create_request
    from src.github_jit.catalog import read_catalog_snapshot, read_repository_name
    from src.github_jit.inputs import load_policy_inputs
    from src.security.slack_gateway import GatewayError
    from src.services.dynamo import get_config_value

    region = os.environ.get("AWS_REGION", "us-east-1")
    organizations = parse_organizations(os.environ["GITHUB_ORGANIZATIONS"])
    organization_id = organizations.primary.organization_id
    if deadline is None:
        catalog_store, authority_store, replay_store = _boundary_stores(
            region,
            os.environ["GITHUB_CATALOG_TABLE"],
            os.environ["GITHUB_AUTHORITY_TABLE"],
            os.environ["GITHUB_AUTHORITY_AUDIT_TABLE"],
            os.environ["EVIDENCE_REPLAY_TABLE"],
        )
        load_inputs = load_policy_inputs
        read_config = get_config_value
        read_entitlement = _production_entitlement_reader(region)
        resolve_identity = _production_identity_resolver(catalog_store, slack_client_factory=_get_boundary_slack_client)
    else:
        from src.security.policy_authority import PolicyAuthorityStore

        runtime = boundary_runtime.current()
        bounded_resource, _bounded_client = runtime.bounded_dynamodb()
        # The SAME objects the handler later reads back from: the claim,
        # the intent and the replay row must live in one store each.
        decision_stores = runtime.decision_stores(bounded=True)
        authority_store = decision_stores["authority_store"]
        replay_store = decision_stores["replay_store"]
        catalog_store = _bounded_catalog_store(os.environ["GITHUB_CATALOG_TABLE"], region)
        load_inputs = functools.partial(
            load_policy_inputs,
            store=PolicyAuthorityStore(
                table_name=os.environ["POLICY_AUTHORITY_TABLE"], dynamodb_resource=bounded_resource
            ),
        )
        read_config = functools.partial(get_config_value, dynamodb_resource=bounded_resource)
        read_entitlement = _production_entitlement_reader(region, bounded=True)
        resolve_identity = _production_identity_resolver(catalog_store, deadline=deadline)
    # ONE `now` for the whole bundle: `Deps.now` and the confirm-evidence
    # timestamp below must agree, or a test (and an auditor) would see two
    # different "when" values for the same submission.
    now = datetime.now(UTC)

    def _create(**kwargs):
        return authority_create_request(store=authority_store, replay_store=replay_store, **kwargs)

    def _post_confirmation(*, channel: str, intent, context):
        # Through the GATEWAY, which renders the confirm button from the
        # stored snapshot. This process holds the bot token, but rule 2 still
        # applies: only the authority's own rendering path may emit a
        # github_jit_* action id.
        #
        # SPEC 3.1 STEP 1.5 / M8: the gateway's own post can raise
        # SlackApiError (an ordinary Slack outage or a bad channel) straight
        # through -- it has no try/except of its own here, unlike the
        # approval poster's ApprovalPostFailed wrapping. That is deliberate:
        # the caller (create_from_boundary -> handle_github_jit_submission)
        # is the one process that can still refuse the requester with a
        # modal, so nothing here should swallow the error into an inert
        # "success" that leaves them staring at a request with no confirm
        # DM. See M8: the intent this creates is still inert (unsubmitted,
        # expires at 24h) either way -- catching would not make it usable.
        response = _get_gateway().post_github_confirmation(channel=channel, intent=intent, context=context)
        ts = response.get("ts")
        if not ts:
            # A 200 with no `ts` is not a transport failure Slack itself
            # would raise for us (post_github_confirmation only raises on a
            # genuine SlackApiError/transport error) -- it is an ok:true
            # response missing the one field the confirm evidence and every
            # later re-render key off. Recording nothing here and raising is
            # what keeps the coordinate/evidence pair from going out of sync.
            raise GatewayError("confirmation_not_posted")
        # THE EVIDENCE MIRRORS THE GATEWAY'S OWN FALLBACK. `post_github_
        # confirmation` records the protected coordinate as
        # `response.get("channel", channel)` -- not bare `response["channel"]`
        # -- because Slack does not always echo `channel` back on
        # `chat.postMessage`. F's `render_github_status` later reads this
        # evidence's `channel`/`ts` to re-render the SAME message, so a
        # divergent fallback here would point F at a channel the protected
        # store never recorded, and every re-render after that would refuse
        # `GatewayDenied` for good.
        #
        # FIX ROUND 1, REVIEW ITEM 1. `post_github_confirmation` has ALREADY
        # recorded the protected coordinate by this point (it does that
        # itself, unconditionally, whenever the response carries a `ts` --
        # see `slack_gateway.py`'s `post_github_confirmation`), so the
        # confirm DM is real, clicked, and SUBMIT-capable regardless of what
        # happens next. A non-conditional `ClientError` from `save_evidence`
        # here (throttling, a transient DynamoDB fault -- anything that is
        # not the conditional-check failure `save_evidence` already turns
        # into `IntentConflict`) must NOT be allowed to make this function
        # look like a failed post to its caller: `handle_github_jit_
        # submission`'s except arm exists to tell the requester "your
        # request could not be delivered", and that would be a LIE here --
        # it was delivered. So this is caught narrowly, logged loudly (an
        # operator needs to know evidence is missing for an otherwise-live
        # request), and swallowed: the caller proceeds to its ordinary
        # empty-200 success close, exactly as if the write had succeeded.
        #
        # THE GAP THIS ACCEPTS. The request is submittable (the coordinate
        # says so) but carries no `slack_confirmation` evidence row, so F's
        # `read_snapshot` will never find one to re-render the confirm
        # surface against later (see the module docstring / M8 comment on
        # the except arm in `app_identity_boundary.py` for the full
        # consequence). That is a narrower, rarer gap than "the whole
        # request is unusable", and recoverable by hand (an operator can
        # backfill the evidence row from the coordinate this already
        # recorded) in a way a mid-flight 500 to the requester is not.
        try:
            authority_store.save_evidence(
                intent.intent_id,
                evidence_id="slack_confirmation",
                payload={"channel": response.get("channel", channel), "ts": ts},
                now=now,
            )
        except ClientError:
            logger.error(
                "github_jit.submission.confirm_evidence_write_failed intent_id=%s channel=%s ts=%s",
                intent.intent_id,
                response.get("channel", channel),
                ts,
                exc_info=True,
            )
        return response

    def _mint_modal_metadata(**kwargs):
        # Resolved and called at MINT time: the key reads the signing secret
        # from SSM, which must not happen when the bundle is merely built.
        from src.security.modal_metadata import mint_metadata

        return mint_metadata(key=boundary_runtime.current().modal_metadata_key(), **kwargs)

    def _verify_modal_metadata(metadata, *, actor_id, view_id):
        # The same key and the same bundle clock the submit path verifies with.
        from src.security.modal_metadata import verify_metadata

        return verify_metadata(
            metadata,
            key=boundary_runtime.current().modal_metadata_key(),
            actor_id=actor_id,
            view_id=view_id,
            now_epoch=int(now.timestamp()),
        )

    return Deps(
        resolve_identity=resolve_identity,
        read_catalog=lambda *, organization_id: read_catalog_snapshot(catalog_store, organization_id=organization_id),
        load_inputs=load_inputs,
        create_request=_create,
        post_confirmation=_post_confirmation,
        read_entitlement=read_entitlement,
        read_prior=lambda *, intent_id: authority_store.read_intent_for_action(intent_id),
        organization_id=organization_id,
        organizations=organizations,
        now=now,
        read_approval_channel=functools.partial(_validated_approval_channel, lambda: read_config("approval_channel")),
        read_repository_name=lambda repository_id, *, organization_id: read_repository_name(
            catalog_store, organization_id=organization_id, repository_id=repository_id
        ),
        mint_modal_metadata=_mint_modal_metadata,
        verify_modal_metadata=_verify_modal_metadata,
        repository_in_catalog=_catalog_membership_reader(catalog_store),
    )


def _catalog_membership_reader(catalog_store):
    """``Deps.repository_in_catalog``: is this repository a row of THIS organization's
    published catalog?

    Membership only, not writability: this answers "which organization does this id belong
    to", and the authority re-checks the repository with fresh evidence at grant time.
    A pointer GetItem plus one row GetItem, never the whole generation. "Not published",
    a pointer naming another organization and an absent row are ``False``. A pointer that is
    malformed (e.g. no ``generation``) RAISES, as does a transport error, so the caller answers
    busy, not "wrong organization" (fails closed; nothing is written)."""

    def in_catalog(*, organization_id: str, repository_id: str) -> bool:
        return bool(_read_catalog_repository_item(catalog_store, organization_id, repository_id))

    return in_catalog


def _read_catalog_repository_item(
    catalog_store, organization_id: str, repository_id: str, *, raise_if_not_published: bool = False
) -> dict | None:
    """One repository row of the organization's published catalog, or ``None``
    ("not published", a pointer naming another organization, an absent row).

    ``raise_if_not_published`` lets ``SnapshotNotPublished`` propagate instead, for the
    caller that must tell "the catalog is not published yet" (a rollout gate, 503) from
    "this repository is not in it" (400)."""
    from src.github_jit.catalog import (
        CATALOG_POINTER_SK,
        SnapshotNotPublished,
        SnapshotOrganizationMismatch,
        read_current_pointer,
    )

    try:
        pointer, layout = read_current_pointer(catalog_store, CATALOG_POINTER_SK, organization_id=organization_id)
    except SnapshotNotPublished:
        if raise_if_not_published:
            raise
        return None
    except SnapshotOrganizationMismatch:
        return None
    return catalog_store.read_repository_item(
        layout=layout, generation=int(pointer["generation"]), repository_id=repository_id
    )


def _catalog_record_reader(catalog_store):
    """``Deps.repository_record``: the published row for one repository, as a
    ``RepositoryRecord``, or ``None`` when this organization's catalog has no such row.
    Same point read as :func:`_catalog_membership_reader`, except that a catalog that is not
    published yet RAISES ``SnapshotNotPublished`` (see ``is_catalog_not_published``): the
    email surfaces answer that 503 ``github_catalog_unavailable``, not 400."""

    def record(*, organization_id: str, repository_id: str):
        from src.github_jit.catalog import RepositoryRecord

        item = _read_catalog_repository_item(catalog_store, organization_id, repository_id, raise_if_not_published=True)
        return RepositoryRecord.from_item(item) if item else None

    return record


def is_catalog_not_published(error: BaseException) -> bool:
    """Is this the "organization not published yet" state, as opposed to a damaged catalog?

    Lives here so the boundary asks without importing ``catalog`` itself."""
    from src.github_jit.catalog import SnapshotNotPublished

    return isinstance(error, SnapshotNotPublished)


def web_boundary_deps(*, deadline: "Deadline | None" = None) -> Deps:  # noqa: F821 -- lazy import
    """The bundle for an EMAIL-KEYED request (web console, MCP) in the TRUSTED BOUNDARY.

    The same process and the same grants as :func:`boundary_deps`, differing in
    the seams the surface changes:

    ``resolve_identity`` IS EMAIL-KEYED and ORG-AWARE: a verified email arrives
    directly, so there is no Slack profile to read, and the organization is the
    one the request names rather than the primary.

    ``post_confirmation`` IS UNBOUND, deliberately: a browser (or an MCP client)
    has no DM channel, and a stub that silently no-oped would let a later edit
    believe a confirmation had been delivered.

    EVERY STORE IS BUILT ON ``email_surface_client_config()``, never the Slack
    ack-path clients: these paths run on a 12 s budget and want botocore's retries
    (the ack path's one attempt / 1 s read would fail a slow-but-working call).

    ``deadline`` is carried on the bundle so :func:`create_from_email_boundary`
    enforces the policy floor against the request's own budget.

    A SEPARATE FUNCTION rather than a parameter on ``boundary_deps``: "which
    surface am I serving?" answered by a conditional inside one bundle is the
    shape ``boundary_deps``' own docstring rejects.
    """
    import os

    from src.github_jit.authority import create_request as authority_create_request
    from src.github_jit.catalog import read_catalog_snapshot
    from src.github_jit.inputs import load_policy_inputs

    region = os.environ.get("AWS_REGION", "us-east-1")
    organizations = parse_organizations(os.environ["GITHUB_ORGANIZATIONS"])
    organization_id = organizations.primary.organization_id
    catalog_store, authority_store, replay_store = _email_surface_stores(
        region,
        os.environ["GITHUB_CATALOG_TABLE"],
        os.environ["GITHUB_AUTHORITY_TABLE"],
        os.environ["GITHUB_AUTHORITY_AUDIT_TABLE"],
        os.environ["EVIDENCE_REPLAY_TABLE"],
    )

    def _create(**kwargs):
        return authority_create_request(store=authority_store, replay_store=replay_store, **kwargs)

    return Deps(
        resolve_identity=_web_identity_resolver(catalog_store),
        read_catalog=lambda *, organization_id: read_catalog_snapshot(catalog_store, organization_id=organization_id),
        load_inputs=load_policy_inputs,
        create_request=_create,
        post_confirmation=None,
        read_entitlement=_production_entitlement_reader(region, email_surface=True),
        read_prior=lambda *, intent_id: authority_store.read_intent_for_action(intent_id),
        organization_id=organization_id,
        organizations=organizations,
        now=datetime.now(UTC),
        repository_in_catalog=_catalog_membership_reader(catalog_store),
        repository_record=_catalog_record_reader(catalog_store),
        deadline=deadline,
    )


def _web_identity_resolver(catalog_store):
    """Resolve a VERIFIED EMAIL to a GitHub identity. The web-surface resolver.

    THE SIGNATURE IS THE POINT. It accepts ``corporate_identity`` and nothing
    else -- no ``slack_user_id`` -- so a caller that tried to hand this the
    Slack path's argument raises ``TypeError`` rather than quietly resolving
    something. The two resolvers are not interchangeable and their signatures
    say so, the same way ``resolve_identity_from_snapshot`` and
    ``resolve_identity_fresh`` return different types so the picker's answer
    cannot be substituted for the create-time one.

    THE EMAIL IS ALREADY PROVEN when it arrives here. On the Slack surface
    ``_production_identity_resolver`` must go and fetch it from the user's Slack
    profile, because a Slack user id is all the assertion carries. A web
    assertion carries the email itself, authenticated against the protected
    token store, so there is nothing to look up and no Slack client to do it
    with. Everything below -- snapshot read, staleness self-block, and the
    duplicate/inactive/conflicting-mapping refusals -- is the SAME shared code
    the Slack resolver calls.

    WHAT THIS RESOLUTION CLAIMS, restated because it is easy to over-read: it is
    PRESENTATION AND ROUTING, not authorization. It decides which GitHub subject
    the intent names. The authority re-validates membership and the subject
    mapping with fresh provider evidence before any mutation (design section 5),
    so a snapshot that went stale between here and the grant becomes a refusal
    at the authority rather than a grant to the wrong subject.
    """

    def resolve(*, corporate_identity: str, organization_id: str, surface: str):
        from datetime import UTC as _UTC
        from datetime import datetime as _datetime

        from src.github_jit.config import GitHubJitConfig
        from src.github_jit.identity import read_identity_snapshot, resolve_identity_from_snapshot
        from src.github_jit.models import VerifiedGitHubIdentity

        email = (corporate_identity or "").strip()
        if not email:
            raise IdentityUnresolved("corporate_identity_unavailable")
        if surface not in ("web", "mcp"):
            raise ValueError("surface must be 'web' or 'mcp'")

        try:
            snapshot = read_identity_snapshot(catalog_store, organization_id=organization_id)
        except LookupError:
            raise IdentityUnresolved("identity_snapshot_unavailable") from None

        resolution = resolve_identity_from_snapshot(
            snapshot,
            corporate_identity=email,
            now=_datetime.now(_UTC),
            config=GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
        )
        if resolution.blocked_reason:
            raise IdentityUnresolved(resolution.blocked_reason)
        if not resolution.github_user_id or not resolution.github_login:
            # A resolution with no reason AND no id would otherwise construct a
            # VerifiedGitHubIdentity that fails its own __post_init__ with a
            # message about an empty field, telling an operator nothing.
            raise IdentityUnresolved("identity_incomplete")
        return VerifiedGitHubIdentity(
            # The actor id records the SURFACE that proved this email; see
            # requester_ids. GrantIntent requires actor_id == identity.actor_id
            # (self-only), so the two are derived from one expression.
            actor_id=(web_actor_id if surface == "web" else mcp_actor_id)(email),
            github_user_id=resolution.github_user_id,
            github_login=resolution.github_login,
            evidence_ref=f"saml:{email}",
        )

    return resolve


def _get_boundary_slack_client():
    """The boundary's OWN ``WebClient``, resolved lazily.

    Read through :mod:`src.handlers.boundary_runtime` at call time, exactly
    like :func:`_get_gateway` below: this module never imports
    ``app_identity_boundary``, because the GENERAL Slack Lambda imports this
    module and must not carry the boundary on its import path.

    A read (``users.info``), not a protected-message mutation, so it does not
    go through the gateway: the gateway's job is to keep ordinary code from
    editing protected messages without a token, and this process is the one
    that legitimately holds the token.
    """
    return boundary_runtime.current().slack_client()


def _get_gateway():
    return boundary_runtime.current().gateway()


def _dm(client, user_id: str, text: str) -> None:
    if client is None:
        return
    client.chat_postMessage(channel=user_id, text=text)


def display_context(record, deps) -> RenderContext:
    """Build the confirm render's :class:`RenderContext` from a just-created
    (or re-requested) authority record.

    ``approved_duration_hours``/``requires_human`` come from the record's OWN
    evaluation -- the authority's answer for THIS intent -- never recomputed
    here. The catalog name is looked up with a POINT read
    (``read_repository_name``, Task 4 fix round 1) rather than the full
    picker snapshot -- display-only; the digest binds the numeric id, never
    the name -- and is ``None`` rather than fatal if the catalog has nothing
    published for this repository, because a missing display name must not
    block a confirm DM the requester is waiting on.
    """
    evaluation = record.evaluation or {}
    repository_name = None
    if deps.read_repository_name is not None:
        try:
            repository_name = deps.read_repository_name(
                record.intent.repository_id, organization_id=record.intent.organization_id
            )
        except Exception:  # noqa: BLE001 -- a catalog read must never block a confirm DM
            logger.warning("github_jit.display_context.catalog_read_failed", exc_info=True)
            repository_name = None
    approval_channel = None
    if deps.read_approval_channel is not None:
        try:
            approval_channel = deps.read_approval_channel()
        except Exception:  # noqa: BLE001 -- a config read must never block a confirm DM
            logger.warning("github_jit.display_context.approval_channel_read_failed", exc_info=True)
            approval_channel = None
    # The login is added only once more than one organization is configured: with one,
    # the approver's line stays exactly what it was before the second organization.
    organization_login = None
    if len(deps.organizations) > 1:
        organization_login = deps.organizations.login_for(record.intent.organization_id)
    return RenderContext(
        repository_name=repository_name,
        approved_duration_hours=evaluation.get("approved_duration_hours"),
        approval_channel=approval_channel,
        requires_human=evaluation.get("requires_human"),
        organization_login=organization_login,
    )


# ---------------------------------------------------------------------------
# The collaborator bundle
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class Deps:
    """Every I/O seam this module has, in one place.

    Resolved once per invocation rather than imported at each call site so a
    reader can enumerate what this flow touches, and so a test can drive the
    real handler with doubles instead of building the payload the handler
    would have produced. The bundle itself is built fresh on every call
    because ``now`` is captured at construction; the stateless stores
    underneath it are cached per environment in :func:`_boundary_stores` /
    :func:`_entitlement_store`.
    """

    resolve_identity: object
    read_catalog: object
    load_inputs: object
    create_request: object
    post_confirmation: object
    read_entitlement: object
    read_prior: object
    organization_id: str
    #: The configured organizations, first = primary. ``organization_id`` stays and
    #: equals ``organizations.primary.organization_id``.
    organizations: OrganizationConfig
    now: datetime
    #: Optional: returns the configured approval channel id (validated,
    #: e.g. via ``slack_channels.valid_approval_channel``) or ``None``.
    #: Defaulted last so ``default_deps``/``web_boundary_deps`` -- neither of
    #: which ever renders a confirm DM -- need no change.
    read_approval_channel: object = None
    #: Optional: a POINT read of one repository's catalog display name (Task
    #: 4 fix round 1). Deliberately NOT ``read_catalog`` -- that seam pulls the
    #: whole published generation (~500 rows) for the picker's own listing,
    #: and ``display_context`` needs exactly one row's ``name`` for a single
    #: confirm DM. Defaulted last for the same reason as
    #: ``read_approval_channel``.
    read_repository_name: object = None
    #: Optional: ``callable(*, organization_id, shown_subject, actor_id,
    #: view_id, issued_at) -> dict`` minting the details modal's
    #: ``private_metadata``. Bound ONLY by :func:`boundary_deps`: the signing
    #: secret lives in the boundary, so a bundle without it renders no form.
    mint_modal_metadata: object = None
    #: Optional: ``callable(metadata, *, actor_id, view_id) -> VerifiedMetadata`` that
    #: raises ``MetadataRejected``. Bound ONLY by :func:`boundary_deps`, like the minter;
    #: unbound, the picker answers an empty list.
    verify_modal_metadata: object = None
    #: Optional: ``callable(*, organization_id, repository_id) -> bool``, a pointer plus
    #: a point read on the bundle's catalog store. Unbound REFUSES at create time.
    repository_in_catalog: object = None
    #: Optional: ``callable(*, organization_id, repository_id) -> RepositoryRecord | None``,
    #: the published snapshot's row for one repository (same point read as
    #: ``repository_in_catalog``, but returning the row so requestability can be
    #: checked). Unbound REFUSES in :func:`create_from_email_boundary`.
    repository_record: object = None
    #: Optional: the request's ``Deadline``, bound by :func:`web_boundary_deps`.
    deadline: object = None


def default_deps() -> Deps:
    """The production bundle. Imports are LOCAL, deliberately.

    ``src.handlers.modals`` imports this module at module scope, and this
    module's collaborators reach boto3 resources, the authority store and the
    gateway. Importing them at module scope would put all of that on the
    import path of every Slack invocation, including the ones that never touch
    GitHub -- a cold-start cost paid inside the three-second ack budget by
    requests that get nothing for it.
    """
    import os

    from src.github_jit.catalog import CatalogStore, read_catalog_snapshot
    from src.github_jit.inputs import load_policy_inputs

    region = os.environ.get("AWS_REGION", "us-east-1")
    # STRICT, not ``.get(..., "")``. An empty organization id is not a degraded
    # mode: it scopes the picker's metadata and every intent built from it.
    # ``GrantIntent.__post_init__`` does reject an empty one, but that fires
    # deep inside the authority with a message about a model field, after the
    # requester has filled in the whole form. Reading it strictly here also
    # puts it in the set the terraform pin derives, so a deployment missing it
    # fails a test rather than a submission.
    organizations = parse_organizations(os.environ["GITHUB_ORGANIZATIONS"])
    organization_id = organizations.primary.organization_id
    catalog_store = CatalogStore(table_name=os.environ["GITHUB_CATALOG_TABLE"], region_name=region)

    return Deps(
        resolve_identity=_production_identity_resolver(catalog_store),
        read_catalog=lambda *, organization_id: read_catalog_snapshot(catalog_store, organization_id=organization_id),
        load_inputs=load_policy_inputs,
        # THE THREE AUTHORITY SEAMS ARE UNBOUND, AND THAT IS THE FINDING.
        #
        # This function runs as ``lambda_exec``, the internet-facing public
        # handler role. Design section 3 requires that "public handlers cannot
        # write authorization, baseline, expiry, lease, revocation, or
        # identity-mapping state", and github_jit.tf pins the authority
        # table's writers to exactly two private roles -- neither is this one.
        # An earlier revision of this function built an ``AuthorityStore`` and
        # called ``authority.create_request`` from here; that is a boundary
        # violation, and wiring it would have needed an IAM grant that
        # test_only_the_authority_roles_may_write_the_authority_table exists
        # to fail.
        #
        # Creating the immutable snapshot belongs to the TRUSTED BOUNDARY
        # (``slack_boundary``), which already holds the authority write grant
        # and already owns every other github_jit_* interaction. Routing the
        # submission there is a real piece of work with a real design
        # question attached -- a view_submission carries no authority-owned
        # snapshot, which is precisely why ``slack_rendering`` makes submit a
        # confirm BUTTON -- so it is reported rather than guessed at.
        #
        # Left as ``None`` deliberately: a placeholder that raised a friendly
        # message would present an unbuilt path as a runtime hiccup, and one
        # that silently no-oped would tell a requester their request was
        # submitted.
        #
        # AND AS OF TASK 28 NOTHING ON THIS PROCESS REACHES THESE SEAMS AT
        # ALL. The picker is no longer merely dark here -- the four ingress
        # shapes that open it or read the catalog (/cloudaccess, the App Home
        # button, the github provider selection and the repository
        # block_suggestion) are all classified and served in
        # ``app_identity_boundary``. So these ``None``s are not a gap waiting
        # to be filled: they are the correct permanent value for a bundle
        # whose process must never create authority state. See
        # SUBMIT_SEAM_BOUND's comment.
        create_request=None,
        post_confirmation=None,
        read_entitlement=_production_entitlement_reader(region),
        read_prior=None,
        organization_id=organization_id,
        organizations=organizations,
        now=datetime.now(UTC),
    )


@dataclasses.dataclass(frozen=True)
class SlackRequesterResolution:
    """The Slack resolver's result: the verified identity AND the corporate
    email that lookup already produced, travelling together.

    A NAMED TYPE rather than a bare tuple, matching :class:`EntitlementView`'s
    own reasoning above -- attribute access has something to be checked
    against. Introduced for a 2026-09-27 production bug: ``_create_and_
    confirm``/``create_from_boundary`` called ``deps.load_inputs``/``deps.
    create_request`` with ``identity.evidence_ref`` (``"saml:<email>"``,
    persisted provenance with no guaranteed format -- see ``grant.py``'s own
    docstring on why parsing it back out is a guess) instead of the plain
    email the resolver had ALREADY looked up one line earlier. The fix is to
    have that one lookup's result travel to both call sites rather than be
    re-derived or re-fetched: ``corporate_email`` is exactly the value
    ``_resolve_requester_email`` returned, before it was wrapped into
    ``evidence_ref``.

    ONLY THE SLACK RESOLVER RETURNS THIS. The web resolver
    (:func:`_web_identity_resolver`) does not: ``create_from_email_boundary``
    already holds the verified email as a local variable from the caller's
    own KMS-signed assertion, so there is nothing for it to look up or hand
    back -- see that function's own docstring on why the two resolvers are
    "not interchangeable". Every OTHER reader of ``deps.resolve_identity``
    (``modals._ack_github_details_modal``, ``app_identity_boundary._web_
    github_access``) only ever needs the identity, so widening this to every
    caller would touch call sites that have no use for the email at all.
    """

    identity: object
    corporate_email: str


def _production_identity_resolver(catalog_store, *, slack_client_factory=None, deadline=None):
    """Resolve the Slack user's verified GitHub identity, or refuse.

    Uses the FRESH resolver, not the picker snapshot: design section 5
    requires the subject mapping to be refreshed and validated on grant, and
    the two resolvers return different types precisely so the snapshot cannot
    be substituted here by mistake.

    Returns a :class:`SlackRequesterResolution`, not a bare
    ``VerifiedGitHubIdentity`` -- see that class's docstring for why.

    ``organization_id`` is a per-call argument: it selects which organization's
    identity snapshot is read, and snapshots are never unioned across organizations.

    With ``deadline`` (the modal-submit path) the lookup is ONE ``users.info``
    attempt on a client timed from the deadline, and a transport failure or an
    exhausted budget raises :class:`SubmitBusy`. It must NOT fold into
    ``IdentityUnresolved``: that reads to the requester as "an operator needs
    to fix the SAML link", which a Slack blip is not. A profile that answers
    but carries no email is still ``IdentityUnresolved``.
    """

    def resolve(*, slack_user_id: str, organization_id: str):
        from datetime import UTC as _UTC
        from datetime import datetime as _datetime

        from src.github_jit.config import GitHubJitConfig
        from src.github_jit.identity import read_identity_snapshot, resolve_identity_from_snapshot
        from src.github_jit.models import VerifiedGitHubIdentity
        from src.services.slack_client import get_slack_client
        from src.services.slack_profile_email import _resolve_requester_email

        # WHICH CLIENT, AND WHY THE CALLER CHOOSES IT.
        #
        # ``get_slack_client`` returns the GATEWAY ADAPTER in the Lambda
        # runtime, keyed on ``SLACK_GATEWAY_FUNCTION_NAME``. That is right on
        # the general Slack Lambda, which holds no bot token and must reach
        # Slack only through the boundary. It is WRONG in the boundary itself:
        # ``trusted_authority.tf`` omits that variable deliberately so the
        # boundary cannot invoke itself forever, and the factory reads it with
        # ``os.environ[...]`` -- so calling it there raises ``KeyError`` before
        # any lookup happens, and ``create_from_boundary`` reaches this
        # resolver on every Slack GitHub submission.
        #
        # So the BUNDLE names the client, because the bundle is already the
        # thing that knows which process it is for. ``boundary_deps`` passes
        # its own ``WebClient``; ``default_deps`` passes nothing and keeps the
        # factory. A runtime "am I the boundary?" test here would put that
        # question back in the code, which is what the two bundles exist to
        # avoid.
        if deadline is not None:
            import slack_sdk

            timeout = deadline.slack_timeout()
            if timeout is None:
                raise SubmitBusy("no_budget")
            # retry_handlers=[]: the SDK's default connection-error retry sleeps
            # past this budget (same construction as _approver_email_resolver).
            bounded_client = slack_sdk.WebClient(
                token=boundary_runtime.current().config()["SLACK_BOT_TOKEN"], timeout=timeout, retry_handlers=[]
            )
            try:
                email = _resolve_requester_email(bounded_client, slack_user_id, attempts=1, reraise=True)
            except Exception as error:
                raise SubmitBusy("users_info_failed") from error
        else:
            client = slack_client_factory() if slack_client_factory is not None else get_slack_client()
            email = _resolve_requester_email(client, slack_user_id)
        if not email:
            raise IdentityUnresolved("corporate_identity_unavailable")

        # THE SNAPSHOT, NOT THE FRESH RESOLVER, AND THIS IS A DELIBERATE
        # NARROWING OF WHAT THIS STEP CLAIMS.
        #
        # ``resolve_identity_fresh`` is the create-time path and needs a
        # ``GitHubApiClient``, which needs a broker-issued installation token
        # -- a credential round-trip that does not fit Slack's three-second
        # budget, and one this handler has no business initiating. So the
        # picker resolves from the published identity snapshot, which is
        # exactly what that function is for, and which self-blocks with
        # ``identity_snapshot_stale`` rather than answering from cache past
        # its bound.
        #
        # WHAT THIS MEANS FOR THE SECURITY PROPERTY: this resolution is
        # PRESENTATION AND ROUTING, not authorization. It decides what the
        # modal shows and which subject the intent names. The authority
        # re-validates membership and the subject mapping with fresh provider
        # evidence before any mutation (design section 5), so a snapshot that
        # went stale between the picker and the grant cannot become a grant to
        # the wrong subject -- it becomes a refusal at the authority.
        #
        # It is still self-only: the corporate identity comes from the SIGNED
        # Slack user id's own profile, never from the payload.
        store = catalog_store
        try:
            snapshot = read_identity_snapshot(store, organization_id=organization_id)
        except LookupError:
            raise IdentityUnresolved("identity_snapshot_unavailable") from None

        resolution = resolve_identity_from_snapshot(
            snapshot,
            corporate_identity=email,
            now=_datetime.now(_UTC),
            config=GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
        )
        if resolution.blocked_reason:
            raise IdentityUnresolved(resolution.blocked_reason)
        if not resolution.github_user_id or not resolution.github_login:
            # A resolution with no reason AND no id would otherwise construct
            # a VerifiedGitHubIdentity that fails its own __post_init__ with a
            # message about an empty field, which tells an operator nothing.
            raise IdentityUnresolved("identity_incomplete")
        return SlackRequesterResolution(
            identity=VerifiedGitHubIdentity(
                actor_id=slack_user_id,
                github_user_id=resolution.github_user_id,
                github_login=resolution.github_login,
                evidence_ref=f"saml:{email}",
            ),
            corporate_email=email,
        )

    return resolve


@dataclasses.dataclass(frozen=True)
class EntitlementView:
    """What ``preflight`` needs, composed from the store's THREE real reads.

    The entitlement store has no single "read the entitlement" method, and
    deliberately so -- the baseline, the active grants and the current
    operation are three separately-conditioned rows with different fencing
    concerns. This view is the read-only composition of them for a picker
    decision, and it exists as a named type rather than a tuple so that
    ``preflight``'s attribute access has something to be checked against.

    It is NOT a source of truth for any mutation: every field here is a
    snapshot read without a lease, and the authority re-reads all three under
    a lease before touching GitHub.
    """

    baseline: object | None
    grants: tuple
    state: OperationLifecycleState | None


@functools.lru_cache(maxsize=8)
def _boundary_stores(region, catalog_table, authority_table, audit_table, replay_table):
    """The boundary bundles' stores, built once per environment.

    Keyed on the env VALUES rather than held in a bare global, so a caller
    whose environment names different tables can never be handed a store
    built for other ones. The stores hold only boto3 handles and config;
    ``Deps`` itself is NOT cached -- its ``now`` must be per request.
    """
    from src.github_jit.authority_store import AuthorityStore
    from src.github_jit.catalog import CatalogStore
    from src.security.store import EvidenceReplayStore

    return (
        CatalogStore(table_name=catalog_table, region_name=region),
        AuthorityStore(table_name=authority_table, audit_table_name=audit_table, region_name=region),
        EvidenceReplayStore(table_name=replay_table, region_name=region),
    )


@functools.lru_cache(maxsize=8)
def _email_surface_dynamodb(region):
    """The ``(resource, client)`` pair for the web/MCP email surfaces, on
    ``email_surface_client_config()``. Never the ack-path pair."""
    import boto3

    from src.security.deadline import email_surface_client_config

    config = email_surface_client_config()
    return (
        boto3.resource("dynamodb", region_name=region, config=config),
        boto3.client("dynamodb", region_name=region, config=config),
    )


@functools.lru_cache(maxsize=8)
def _email_surface_stores(region, catalog_table, authority_table, audit_table, replay_table):
    """:func:`_boundary_stores`' counterpart on the email-surface clients."""
    from src.github_jit.authority_store import AuthorityStore
    from src.github_jit.catalog import CatalogStore
    from src.security.store import EvidenceReplayStore

    resource, client = _email_surface_dynamodb(region)
    return (
        CatalogStore(table_name=catalog_table, region_name=region, dynamodb_resource=resource),
        AuthorityStore(
            table_name=authority_table,
            audit_table_name=audit_table,
            region_name=region,
            dynamodb_resource=resource,
            dynamodb_client=client,
            # Web and MCP take team requests; a reader that needs a repository checks the kind.
            accept_teams=True,
        ),
        EvidenceReplayStore(
            table_name=replay_table, region_name=region, dynamodb_resource=resource, dynamodb_client=client
        ),
    )


@functools.lru_cache(maxsize=8)
def _email_surface_entitlement_store(table_name, region):
    from src.github_jit.entitlement_store import EntitlementStore

    resource, client = _email_surface_dynamodb(region)
    return EntitlementStore(
        table_name=table_name, region_name=region, dynamodb_resource=resource, dynamodb_client=client
    )


@functools.lru_cache(maxsize=8)
def _email_surface_team_entitlement_store(table_name, region):
    from src.github_jit.team_entitlement_store import TeamEntitlementStore

    _resource, client = _email_surface_dynamodb(region)
    return TeamEntitlementStore(table_name=table_name, region_name=region, dynamodb_client=client)


@functools.lru_cache(maxsize=8)
def _entitlement_store(table_name, region):
    from src.github_jit.entitlement_store import EntitlementStore

    return EntitlementStore(table_name=table_name, region_name=region)


@functools.lru_cache(maxsize=8)
def _team_entitlement_store(table_name, region):
    from src.github_jit.team_entitlement_store import TeamEntitlementStore

    return TeamEntitlementStore(table_name=table_name, region_name=region)


@functools.lru_cache(maxsize=8)
def _bounded_team_entitlement_store(table_name, region):
    from src.github_jit.team_entitlement_store import TeamEntitlementStore

    _resource, client = boundary_runtime.current().bounded_dynamodb()
    return TeamEntitlementStore(table_name=table_name, region_name=region, dynamodb_client=client)


@functools.lru_cache(maxsize=8)
def _bounded_catalog_store(table_name, region):
    """The submit path's catalog store, on the bounded DynamoDB resource.

    Keyed on table/region like :func:`_boundary_stores`; the resource itself
    comes from the boundary's own process-wide bounded pair (boto3 resources
    of one service compare equal, so they cannot be part of the key).
    """
    from src.github_jit.catalog import CatalogStore

    resource, _client = boundary_runtime.current().bounded_dynamodb()
    return CatalogStore(table_name=table_name, region_name=region, dynamodb_resource=resource)


@functools.lru_cache(maxsize=8)
def _bounded_entitlement_store(table_name, region):
    from src.github_jit.entitlement_store import EntitlementStore

    resource, client = boundary_runtime.current().bounded_dynamodb()
    return EntitlementStore(
        table_name=table_name, region_name=region, dynamodb_resource=resource, dynamodb_client=client
    )


def _production_entitlement_reader(region: str, *, bounded: bool = False, email_surface: bool = False):
    def read(*, organization_id: str, repository_id: str, github_user_id: str):
        import os

        make_store = (
            _email_surface_entitlement_store
            if email_surface
            else _bounded_entitlement_store
            if bounded
            else _entitlement_store
        )
        store = make_store(os.environ["GITHUB_ENTITLEMENTS_TABLE"], region)
        key = f"{organization_id}/{repository_id}/{github_user_id}"
        baseline = store.read_baseline_for_action(key)
        if baseline is None:
            # No baseline row at all means this (repo, user) has never been
            # touched by the feature -- a first request. Returning None (rather
            # than a view with an absent baseline) keeps "we have never looked"
            # distinct from "we looked and there is nothing"; ``preflight``
            # proceeds on both today, but conflating them here would hide the
            # difference from any later rule that needs it.
            return None
        operation = store.read_operation_for_action(key)
        return EntitlementView(
            baseline=baseline,
            grants=tuple(store.read_active_grants_for_action(key)),
            state=operation.state if operation is not None else None,
        )

    return read


def routes_to_authority(cloud_provider) -> bool:
    """The single question every handler branch asks.

    A thin alias over ``core.github_requests.is_github_provider`` so that a
    reader of a branch in ``modals``/``options`` sees WHY the branch exists,
    while the predicate itself stays the one shared, normalising
    implementation -- see the module docstring. ``re_request`` routes on its
    OWN intent-id prefix (``GITHUB_INTENT_PREFIX``) rather than this
    predicate, and does not import this module at all: the general Lambda's
    re-request door refuses a GitHub click unconditionally, before any
    authority question could be asked.
    """
    return is_github_provider(cloud_provider)
