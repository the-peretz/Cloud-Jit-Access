"""The Slack form for GitHub team membership (its views, its words and its picker),
and the creation of a team request for each surface.

Only the boundary and the web and MCP submit core import this. The boundary owns
the routes, the flag reads and the claim and commit of a submission. A team's name comes from GitHub, so it is
only ever put in ``plain_text`` here.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Collection, Mapping
from datetime import datetime

from src.core.provider_catalog import GITHUB_TEAM_RULE_PROVIDER
from src.github_jit.config import GitHubJitConfig
from src.core.duration_catalog import DurationPolicy
from src.github_jit.policy import TEAM_ROLE, evaluate_github_eligibility
from src.github_jit.policy_messages import (
    KEEP_WORK_WARNING,
    TEAM_POLICY_BLOCKED_FALLBACK,
    policy_blocked_message,
)
from src.github_jit.target_kinds import TEAM
from src.github_jit.team_authority import TeamRefused, create_team_request
from src.github_jit.team_catalog import CatalogTeam, TeamListUnavailable, TeamSnapshot, list_failure_cause
from src.github_jit.team_models import PERMANENT, TEMPORARY, TeamIntent
from src.github_jit.team_policy import TEAM_ORGANIZATION_ID
from src.handlers import github_jit
from src.security.slack_rendering import RenderContext
from src.security.team_rendering import team_policy_hours

logger = logging.getLogger(__name__)

KIND_CALLBACK_ID = "github_kind_select_modal"
KIND_BLOCK_ID = "github_kind_block"
KIND_ACTION_ID = "github_kind_select"
KIND_REPOSITORY = "repository"
KIND_TEAM = "team"

TEAM_CALLBACK_ID = "github_team_details_modal"
TEAM_BLOCK_ID = "team_block"
TEAM_ACTION_ID = "github_team_select"
TEAM_DURATION_BLOCK_ID = "team_duration_block"
TEAM_DURATION_ACTION_ID = "team_duration_select"
TEAM_ERROR_BLOCK_ID = TEAM_BLOCK_ID

#: The temporary choices offered, in hours; those above the policy's limit are left out.
_HOURS_LADDER = (1, 2, 4, 8, 12, 24, 48, 72, 168)
#: The longest membership any of the three surfaces accepts.
_LONGEST_HOURS = 168
#: Sends no duration, so the policy's default applies.
_ROLE_DEFAULT = "policy"
_PERMANENT_CHOICE = (PERMANENT, "Permanent (always needs approval)")

IDENTITY_UNRESOLVED_MESSAGE = (
    "Your GitHub account could not be matched to your company login. Sign in to GitHub through "
    "the company single sign-on and ask again, or contact IT."
)
IDENTITY_UNAVAILABLE_MESSAGE = "Your GitHub account can't be checked right now. Please try again in a few minutes."
#: ``IdentityUnresolved`` reasons that say nothing about the person's account.
_IDENTITY_UNAVAILABLE_REASONS = frozenset(
    {"identity_snapshot_stale", "identity_snapshot_unavailable", "corporate_identity_unavailable"}
)
STILL_REMOVING_MESSAGE = "Your earlier access to this team is still being removed. Please try again in a few minutes."
REFUSED_MESSAGE = TEAM_POLICY_BLOCKED_FALLBACK


def policy_message(reason: str, *, maximum_hours: int | None = None) -> str:
    return policy_blocked_message(reason, target_kind=TEAM, maximum_hours=maximum_hours)


def identity_message(reason: str) -> str:
    return IDENTITY_UNAVAILABLE_MESSAGE if reason in _IDENTITY_UNAVAILABLE_REASONS else IDENTITY_UNRESOLVED_MESSAGE


def jit_config() -> GitHubJitConfig:
    """The values the approval check uses, so the list ages the same everywhere."""
    return GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180)


# -- durations ---------------------------------------------------------------


def _duration_label(hours: int) -> str:
    if hours % 24 == 0:
        return f"{hours // 24} day{'' if hours == 24 else 's'}"
    return f"{hours} hour{'' if hours == 1 else 's'}"


def duration_choices(policy: DurationPolicy | None) -> tuple[list[tuple[str, str]], str]:
    """The ``(value, label)`` choices for a team, and the one to preselect.
    Without a readable policy only "Role default" and permanent are offered.
    """
    if policy is None:
        return [(_ROLE_DEFAULT, "Role default"), _PERMANENT_CHOICE], _ROLE_DEFAULT
    limit = min(policy.maximum_hours, _LONGEST_HOURS)
    default = policy.default_hours
    hours = sorted({value for value in (*_HOURS_LADDER, default, limit) if value <= limit})
    choices = [(str(value), _duration_label(value) + (" (default)" if value == default else "")) for value in hours]
    initial = str(default)
    if default > limit:
        choices.insert(0, (_ROLE_DEFAULT, "Role default"))
        initial = _ROLE_DEFAULT
    return [*choices, _PERMANENT_CHOICE], initial


def _is_duration_value(value) -> bool:
    if value in (_ROLE_DEFAULT, PERMANENT):
        return True
    return isinstance(value, str) and value in {str(hours) for hours in range(1, _LONGEST_HOURS + 1)}


# -- views -------------------------------------------------------------------


def _plain(text: str) -> dict:
    return {"type": "plain_text", "text": text}


def _modal(callback_id: str, *, submit: str, private_metadata: str, blocks: list) -> dict:
    return {
        "type": "modal",
        "callback_id": callback_id,
        "title": _plain("GitHub Access Request"),
        "submit": _plain(submit),
        "close": _plain("Cancel"),
        "private_metadata": private_metadata,
        "blocks": blocks,
    }


def build_kind_view(private_metadata: str) -> dict:
    options = [
        {"text": _plain("Repository"), "value": KIND_REPOSITORY},
        {"text": _plain("Team"), "value": KIND_TEAM},
    ]
    return _modal(
        KIND_CALLBACK_ID,
        submit="Next",
        private_metadata=private_metadata,
        blocks=[
            {
                "type": "input",
                "block_id": KIND_BLOCK_ID,
                "label": _plain("What do you need?"),
                "element": {
                    "type": "radio_buttons",
                    "action_id": KIND_ACTION_ID,
                    "options": options,
                    "initial_option": options[0],
                },
            }
        ],
    )


def build_team_view(*, identity, private_metadata: str, policy: DurationPolicy | None) -> dict:
    choices, initial = duration_choices(policy)
    durations = [{"text": _plain(label), "value": value} for value, label in choices]
    initial_option = next(option for option in durations if option["value"] == initial)
    return _modal(
        TEAM_CALLBACK_ID,
        submit="Submit",
        private_metadata=private_metadata,
        blocks=[
            {"type": "section", "text": {"type": "mrkdwn", "text": "*System:* GitHub"}},
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*Requesting for:* `{identity.github_login}` (GitHub id `{identity.github_user_id}`)",
                },
            },
            {
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": (
                            "This is your verified SAML-linked GitHub identity. "
                            "Access can only be requested for yourself."
                        ),
                    }
                ],
            },
            {
                "type": "input",
                "block_id": TEAM_BLOCK_ID,
                "label": _plain("Team"),
                "element": {
                    "type": "external_select",
                    "action_id": TEAM_ACTION_ID,
                    "placeholder": _plain("Search teams..."),
                    "min_query_length": 0,
                },
            },
            {
                "type": "input",
                "block_id": TEAM_DURATION_BLOCK_ID,
                "label": _plain("How long"),
                "element": {
                    "type": "static_select",
                    "action_id": TEAM_DURATION_ACTION_ID,
                    "initial_option": initial_option,
                    "options": durations,
                },
            },
            {"type": "context", "elements": [{"type": "mrkdwn", "text": KEEP_WORK_WARNING}]},
            {
                "type": "input",
                "block_id": "justification_block",
                "label": _plain("Why"),
                "element": {
                    "type": "plain_text_input",
                    "action_id": "justification_input",
                    "multiline": True,
                    "placeholder": _plain("Why do you need this access?"),
                },
            },
        ],
    )


# -- the list ----------------------------------------------------------------


def read_usable_teams(read_teams: Callable[[], TeamSnapshot], *, now: datetime) -> TeamSnapshot:
    """The published list if it can answer, else ``TeamListUnavailable``. Any
    other failure passes through to the caller's own handling.
    """
    try:
        snapshot = read_teams()
    except LookupError as error:
        raise TeamListUnavailable(list_failure_cause(error)) from error
    if cause := snapshot.unusable_cause(now=now, config=jit_config()):
        raise TeamListUnavailable(cause)
    return snapshot


# -- what is offered ---------------------------------------------------------


def opened_by_rules(inputs, *, email: str) -> Callable[[str], bool]:
    """Whether an access rule could open a team (by id) for this person. A team
    that needs approval counts as open. Picker data: the submit decides.
    """

    def opened(team_id: str) -> bool:
        decision = evaluate_github_eligibility(
            ruleset=inputs.ruleset,
            email=email,
            group_ids=inputs.group_ids,
            live_group_ids=inputs.live_group_ids,
            repository_id=team_id,
            role=TEAM_ROLE,
            provider=GITHUB_TEAM_RULE_PROVIDER,
        )
        return decision.action != "deny"

    return opened


def offered_teams(
    snapshot,
    *,
    github_user_id: str,
    held: Collection[str],
    opened: Callable[[str], bool],
    now: datetime,
    config: GitHubJitConfig,
) -> list[CatalogTeam]:
    """The teams the three lists offer this person. ``held`` are the ids of the
    teams they are in through the bot's temporary membership, which they may ask
    to keep for good.
    """
    offered = []
    for team_id, team in snapshot.teams.items():
        refusal = snapshot.refusal(team_id, github_user_id=github_user_id, now=now, config=config)
        if not (refusal is None or (refusal == "already_member" and str(team_id) in held)):
            continue
        if opened(str(team_id)):
            offered.append(team)
    return offered


# -- the picker --------------------------------------------------------------


def team_options(
    snapshot,
    *,
    github_user_id: str,
    held_team_ids: set[str],
    opened: Callable[[str], bool],
    query: str,
    now: datetime,
    config: GitHubJitConfig,
) -> list[dict]:
    """:func:`offered_teams` as Slack options, by name, matching ``query``."""
    wanted = query.strip().casefold()
    found = []
    too_long = []
    offered = offered_teams(
        snapshot, github_user_id=github_user_id, held=held_team_ids, opened=opened, now=now, config=config
    )
    for team in offered:
        team_id, name = team.facts.team_id, team.facts.name
        # Dropped, not cut, as repositories are: a cut name may name another team.
        if len(name) > github_jit.SLACK_OPTION_FIELD_MAX_LENGTH:
            too_long.append(team_id)
        elif name.strip() and wanted in name.casefold():
            found.append((name.casefold(), str(team_id), name))
    if too_long:
        logger.warning("github_jit.team_picker.names_too_long team_ids=%s", ",".join(map(str, sorted(too_long))))
    found.sort()
    return [{"text": _plain(name), "value": value} for _key, value, name in found[: github_jit.SLACK_OPTION_LIMIT]]


# -- submission --------------------------------------------------------------


def parse_team_submission(document: dict) -> dict:
    """The fields of the signed team form. No principal is read from it, and the
    metadata is returned as sent for the caller to verify.
    """
    try:
        view = document["view"]
        metadata = json.loads(view["private_metadata"])
        values = view["state"]["values"]
        team_id = values[TEAM_BLOCK_ID][TEAM_ACTION_ID]["selected_option"]["value"]
        duration = values[TEAM_DURATION_BLOCK_ID][TEAM_DURATION_ACTION_ID]["selected_option"]["value"]
        justification = values["justification_block"]["justification_input"]["value"]
    except (KeyError, TypeError, RecursionError) as error:
        raise ValueError("Slack modal values are invalid") from error
    if not isinstance(metadata, dict):
        raise ValueError("Slack modal metadata is invalid")  # noqa: TRY004 -- one type for the caller
    for name, value in (("team", team_id), ("justification", justification)):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"Slack modal {name} is invalid")
    if not _is_duration_value(duration):
        raise ValueError("Slack modal duration is invalid")
    permanent = duration == PERMANENT
    return {
        "team_id": team_id,
        "grant_mode": PERMANENT if permanent else TEMPORARY,
        "requested_duration_hours": None if duration in (PERMANENT, _ROLE_DEFAULT) else int(duration),
        "justification": justification.strip(),
        "metadata": metadata,
    }


def create_from_team_boundary(
    *,
    fields: dict,
    verified_actor_id: str,
    deps,
    shown_subject: Mapping[str, str],
    snapshot,
    authority_store,
    team_store,
    replay_store,
    now: datetime,
    deadline,
):
    """``github_jit.create_from_boundary`` for a team, with the same checks in
    the same order. A refusal writes nothing.
    """
    resolution = deps.resolve_identity(slack_user_id=verified_actor_id, organization_id=TEAM_ORGANIZATION_ID)
    identity = resolution.identity
    github_jit.check_shown_subject(shown_subject, identity)

    from src.security.deadline import POLICY_FLOOR_SECONDS

    if not deadline.allows(POLICY_FLOOR_SECONDS):
        raise github_jit.SubmitBusy("policy_floor")
    inputs = deps.load_inputs(
        role=TEAM_ROLE, requester_email=resolution.corporate_email, provider=GITHUB_TEAM_RULE_PROVIDER
    )
    return create_team_request(
        store=authority_store,
        team_store=team_store,
        snapshot=snapshot,
        config=jit_config(),
        verified_actor_id=verified_actor_id,
        identity=identity,
        team_id=fields["team_id"],
        grant_mode=fields["grant_mode"],
        requested_duration_hours=fields["requested_duration_hours"],
        justification=fields["justification"],
        inputs=inputs,
        now=now,
        requester_email=resolution.corporate_email,
        requester_slack_user_id=verified_actor_id,
        replay_store=replay_store,
    )


def create_team_from_email_boundary(
    *,
    fields: dict,
    verified_email: str,
    surface: str,
    shown_subject: Mapping[str, str] | None,
    requester_slack_user_id: str | None,
    deps,
    now: datetime,
    deadline=None,
    read_teams: Callable,
    authority_store,
    team_store,
    replay_store,
):
    """``github_jit.create_from_email_boundary`` for a team. ``verified_email`` is
    the only principal, and ``fields`` is read by name. The list is checked before
    anything about the team or the person. A refusal writes nothing.
    """
    if surface not in ("web", "mcp"):
        raise ValueError("surface must be 'web' or 'mcp'")
    if not isinstance(verified_email, str) or not verified_email.strip():
        raise github_jit.IdentityUnresolved("corporate_identity_unavailable")
    email = verified_email.strip()
    if fields["organization_id"] != TEAM_ORGANIZATION_ID:
        raise TeamRefused("team_unavailable")
    # Web and MCP take any id from the caller, so a secret one must not stand out.
    snapshot = read_usable_teams(read_teams, now=now).visible()

    identity = deps.resolve_identity(corporate_identity=email, organization_id=TEAM_ORGANIZATION_ID, surface=surface)
    if shown_subject is not None:
        github_jit.check_shown_subject(shown_subject, identity)
    deadline = deadline if deadline is not None else deps.deadline
    if deadline is not None:
        from src.security.deadline import POLICY_FLOOR_SECONDS

        if not deadline.allows(POLICY_FLOOR_SECONDS):
            raise github_jit.SubmitBusy("policy_floor")
    record = create_team_request(
        store=authority_store,
        team_store=team_store,
        snapshot=snapshot,
        config=jit_config(),
        verified_actor_id=identity.actor_id,
        identity=identity,
        team_id=fields["team_id"],
        grant_mode=fields["grant_mode"],
        requested_duration_hours=fields.get("requested_duration_hours"),
        justification=fields["justification"],
        inputs=deps.load_inputs(role=TEAM_ROLE, requester_email=email, provider=GITHUB_TEAM_RULE_PROVIDER),
        now=now,
        requester_email=email,
        requester_slack_user_id=requester_slack_user_id,
        replay_store=replay_store,
    )
    logger.info("github_jit.email_submission.created surface=%s intent=%s", surface, record.intent.intent_id)
    return record


def receipt_context(record, deps, snapshot) -> RenderContext:
    """``github_jit.display_context`` for a team: the same lines as the approval
    card, with the name from the list this submission was checked against.
    """
    intent: TeamIntent = record.intent
    evaluation = record.evaluation or {}
    team = snapshot.teams.get(int(intent.team_id))
    approval_channel = None
    if deps.read_approval_channel is not None:
        try:
            approval_channel = deps.read_approval_channel()
        except Exception:  # noqa: BLE001 -- a config read must never block a receipt
            github_jit.logger.warning("github_jit.display_context.approval_channel_read_failed", exc_info=True)
    organization_login = None
    if len(deps.organizations) > 1:
        organization_login = deps.organizations.login_for(intent.organization_id)
    return RenderContext(
        repository_name=None,
        approved_duration_hours=team_policy_hours(intent.requested_duration_hours, evaluation),
        approval_channel=approval_channel,
        requires_human=evaluation.get("requires_human"),
        organization_login=organization_login,
        team_name=None if team is None else team.facts.name,
    )
