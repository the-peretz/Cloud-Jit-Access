"""Slack cards and messages for team requests."""

import dataclasses
import json
import logging
from datetime import UTC, datetime, timedelta

import pytest
from src.github_jit.models import VerifiedGitHubIdentity
from src.github_jit.policy_messages import KEEP_WORK_WARNING
from src.github_jit.team_models import PERMANENT, TEMPORARY, TeamIntent, format_access_end
from src.security import slack_rendering as r
from src.security import team_rendering
from src.security.evidence import intent_digest

AT = datetime(2026, 12, 15, 14, 5, tzinfo=UTC)
END = datetime(2026, 12, 22, 14, 5, tzinfo=UTC)
PERMANENT_INTENT = TeamIntent(
    intent_id="gh_team",
    identity=VerifiedGitHubIdentity(actor_id="U1", github_user_id="42", github_login="octo", evidence_ref="saml:one"),
    actor_id="U1",
    organization_id="10000001",
    team_id="123",
    grant_mode=PERMANENT,
    requested_duration_hours=None,
    justification="need it",
    requested_at=AT,
)
TEMPORARY_INTENT = dataclasses.replace(PERMANENT_INTENT, grant_mode=TEMPORARY, requested_duration_hours=9)
PERMANENT_CONTEXT = r.RenderContext(
    repository_name=None, approved_duration_hours=None, requires_human=True, team_name="DevOps"
)
CONTEXT = dataclasses.replace(PERMANENT_CONTEXT, approved_duration_hours=168)


def text_of(message) -> str:
    return json.dumps(message, ensure_ascii=False)


def status(intent, context, name, *, reason=None, until=None, actor_id="U2"):
    return r.render_github_status(intent, context, status=name, reason=reason, actor_id=actor_id, until=until)


def every_card(intent, context) -> dict:
    return {
        "approval": r.render_github_approval(intent, context),
        "receipt": r.render_github_receipt(intent, context, status="submitted_approval"),
        "granted": status(intent, context, "granted", until=None if intent.grant_mode == PERMANENT else END),
        "decision": r.render_github_decision(intent, context, decision="approve", actor_id="U2"),
        "audit": r.render_github_audit_notice(intent, context),
    }


def dm(intent, name, *, reason=None, team_name="DevOps", expires_at=None):
    return team_rendering.dm_text(r, intent, status=name, reason=reason, team_name=team_name, expires_at=expires_at)


def test_the_approval_card_of_a_temporary_request():
    text, blocks = r.render_github_approval(TEMPORARY_INTENT, CONTEXT)

    body = text_of(blocks)
    assert text == "GitHub team membership request for `DevOps`"
    assert blocks[0]["text"]["text"] == "GitHub team membership request"
    assert blocks[1]["text"]["text"].splitlines() == [
        "*Team:* `DevOps` (id `123`)",
        "*Organization:* `10000001`",
        "*Duration:* 9 h requested · up to 168 h by policy",
        "*Subject:* `octo` (GitHub id `42`)",
        "*Requested by:* <@U1>",
        "*Requested at:* 2026-12-15T14:05:00+00:00",
    ]
    assert "Membership ends automatically. Anyone who is added by hand while it is active is removed too." in body
    assert "keep a local clone, because GitHub can delete forks of private repositories." in body
    assert "repository" not in (text + body.replace(KEEP_WORK_WARNING, "")).lower()


def test_the_organization_login_is_shown_beside_the_id():
    context = dataclasses.replace(CONTEXT, organization_login="acmesecurity")

    body = text_of(r.render_github_approval(TEMPORARY_INTENT, context))

    assert "*Organization:* `acmesecurity` (id `10000001`)" in body


def test_permanent_is_prominent_and_has_no_date():
    messages = {name: text_of(card) for name, card in every_card(PERMANENT_INTENT, PERMANENT_CONTEXT).items()}
    messages["dm"] = dm(PERMANENT_INTENT, "granted")
    messages["reply"] = team_rendering.status_line(r, PERMANENT_INTENT, status="granted", reason=None, until=None)

    for name, text in messages.items():
        for forbidden in ("until", "None", "0 h"):
            assert forbidden not in text, (name, forbidden)
    assert "*Membership: Permanent*" in messages["approval"]
    assert "*Membership: Permanent*" in messages["receipt"]
    assert "The bot never removes a permanent membership." in messages["approval"]
    assert "Granted: permanent membership" in messages["granted"]
    assert messages["dm"] == "You're now a permanent member of `DevOps`."


def test_the_date_of_a_temporary_membership_includes_the_day():
    assert format_access_end(END) == "22 Dec 2026, 14:05 UTC"
    assert format_access_end(END + timedelta(days=-20)) == "2 Dec 2026, 14:05 UTC"
    assert "Granted until 22 Dec 2026, 14:05 UTC" in status(TEMPORARY_INTENT, CONTEXT, "granted", until=END)[0]
    assert dm(TEMPORARY_INTENT, "granted", expires_at=END) == (
        "You're now a member of `DevOps` until 22 Dec 2026, 14:05 UTC; removed automatically."
    )


def test_a_temporary_grant_without_a_known_end_never_says_none():
    assert dm(TEMPORARY_INTENT, "granted") == "You're now a member of `DevOps`; removed automatically."
    assert status(TEMPORARY_INTENT, CONTEXT, "granted", actor_id=None)[0] == "Granted"


def test_names_are_escaped():
    context = dataclasses.replace(CONTEXT, team_name="<!channel> & `x`\n*Role:* admin")

    escaped = "&lt;!channel&gt; &amp; 'x'*Role:* admin"
    cards = every_card(TEMPORARY_INTENT, context)
    messages = {name: text_of(card) for name, card in cards.items()}
    for name in ("granted", "not_granted", "denied", "expired", "access_ended", "unconfirmed", "approved_dispatching"):
        messages[f"dm {name}"] = dm(TEMPORARY_INTENT, name, team_name=context.team_name, expires_at=END)

    for name, text in messages.items():
        assert "<!channel>" not in text, name
        assert escaped in text, name
    card = r.render_github_approval(TEMPORARY_INTENT, context)[1][1]["text"]["text"]
    assert card.splitlines()[0] == "*Team:* `&lt;!channel&gt; &amp; 'x'*Role:* admin` (id `123`)"


def test_a_team_without_a_known_name_is_named_by_its_id():
    context = dataclasses.replace(CONTEXT, team_name=None)

    assert "*Team:* `unknown name` (id `123`)" in text_of(r.render_github_approval(TEMPORARY_INTENT, context))
    assert dm(TEMPORARY_INTENT, "access_ended", team_name=None) == "Your membership in `123` has ended."


@pytest.mark.parametrize("intent", [PERMANENT_INTENT, TEMPORARY_INTENT], ids=["permanent", "temporary"])
def test_the_buttons_carry_the_team_digest(intent):
    _, blocks = r.render_github_approval(intent, PERMANENT_CONTEXT)

    buttons = blocks[-1]["elements"]
    assert [button["action_id"] for button in buttons] == ["github_jit_approve", "github_jit_deny"]
    for button in buttons:
        assert json.loads(button["value"])["intent_digest"] == intent_digest(intent)


def test_the_justification_stays_quarantined():
    intent = dataclasses.replace(TEMPORARY_INTENT, justification="<!channel>")

    _, blocks = r.render_github_approval(intent, CONTEXT)

    assert [b["text"]["type"] for b in blocks if b.get("text", {}).get("text") == "<!channel>"] == ["plain_text"]


def test_a_team_request_has_no_confirm_step():
    with pytest.raises(ValueError):
        r.render_github_confirmation(TEMPORARY_INTENT, CONTEXT)


def test_the_boundary_acknowledgement_renders_without_a_name():
    context = r.RenderContext(repository_name=None, approved_duration_hours=None)

    text, blocks = status(PERMANENT_INTENT, context, "approved_by")

    assert text == "Approved by <@U2>: applying on GitHub…"
    assert "None" not in text_of(blocks)


UNCHECKED = "GitHub could not be checked, so nothing was changed. Please ask again"
REASONS = {
    "temporary_active": "You already had temporary access to this team when this request was approved",
    "team_blocked": "This team can't be requested through the bot",
    "already_direct_member": "You're already in this team",
    "not_org_member": "You need to be a member of the GitHub organization first",
    "invitation_pending": "GitHub offered an organization invitation instead of adding you",
    "worker_lost": "The bot stopped before anything was changed. Please ask again",
    "rejected_by_github": "GitHub refused the change. The team may be managed by the company directory",
    "approval_shortened": "The approved time was shorter than the prepared access, so nothing was changed. "
    "Please ask again",
    **dict.fromkeys(
        (
            "github_unavailable",
            "internal_error",
            "broker_unreachable",
            "broker_invoke_refused",
            "broker_no_answer",
        ),
        UNCHECKED,
    ),
    **dict.fromkeys(
        (
            "identity_not_linked",
            "identity_inactive",
            "identity_changed",
            "duplicate_name_id",
            "duplicate_user_identity",
        ),
        "Your GitHub account could not be matched to your company login. "
        "Sign in to GitHub through the company single sign-on and ask again, or contact IT",
    ),
    "schedule_failed": "Nothing was changed. Please ask again",
    "removed": "The change could not be confirmed, so it was undone. Please ask again",
    "grant_deadline_passed": "The approval was not applied in time, so nothing was changed. Please ask again",
    "intent_cancelled": "The request was cancelled, so nothing was changed",
    "grant_failed": "GitHub did not grant it",
    "ineligible_request": "not eligible under the access rules",
}


@pytest.mark.parametrize(("reason", "expected"), REASONS.items())
def test_broker_reasons_have_a_text(reason, expected, caplog):
    text = status(TEMPORARY_INTENT, CONTEXT, "not_granted", reason=reason, actor_id=None)[0]

    assert text == f"Not granted ({expected})"
    assert dm(TEMPORARY_INTENT, "not_granted", reason=reason) == (
        f"Your request to join `DevOps` was not granted: {expected}."
    )
    assert not caplog.records


@pytest.mark.parametrize("reason", ["absent", "<!here> injected", None])
def test_an_unknown_reason_gets_the_generic_text_and_is_logged(reason, caplog):
    with caplog.at_level(logging.WARNING, logger="src.security.team_rendering"):
        text = status(TEMPORARY_INTENT, CONTEXT, "not_granted", reason=reason, actor_id=None)[0]

    assert text == "Not granted (The request could not be completed)"
    assert repr(reason) in caplog.text
    assert "intent_id=gh_team" in caplog.text


def test_a_superseded_request_says_it_was_replaced():
    text = status(TEMPORARY_INTENT, CONTEXT, "access_ended", reason="superseded", actor_id=None)[0]

    assert text == "Replaced by a permanent membership"


@pytest.mark.parametrize("intent", [PERMANENT_INTENT, TEMPORARY_INTENT], ids=["permanent", "temporary"])
def test_an_unclear_grant_says_an_operator_will_check_it(intent):
    context = PERMANENT_CONTEXT

    assert status(intent, context, "unconfirmed", reason="unclear", actor_id=None)[0] == (
        "Could not be confirmed; an operator has been alerted and will check it by hand"
    )
    assert dm(intent, "unconfirmed", reason="unclear") == (
        "Your request to join `DevOps` could not be confirmed. An operator has been alerted and will check it by hand."
    )
    assert status(intent, context, "unconfirmed", actor_id=None)[0] == "Applying: confirmation delayed"


@pytest.mark.parametrize("reason", ["identity_not_linked", "intent_cancelled", "grant_deadline_passed", "removed"])
def test_team_only_texts_do_not_reach_repository_messages(reason):
    assert r.render_github_outcome_reply("not_granted", reason) == "Not granted"
