"""C1: what an approver READS must match what the digest SIGNS, and free text
must never be able to forge a bound line or ping a channel."""

from __future__ import annotations

import dataclasses
import json
from datetime import UTC, datetime

import pytest
from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity
from src.security import slack_rendering
from src.security.slack_rendering import RenderContext

HOSTILE = "<!channel> <https://evil.example|click here>\n*Role:* `admin`\n*Repository:* `other`"


def _intent(justification: str = "ship the fix") -> GrantIntent:
    return GrantIntent(
        intent_id="INT-1",
        identity=VerifiedGitHubIdentity(
            actor_id="U_REQUESTER", github_user_id="999", github_login="alexm<b>", evidence_ref="SAML#1"
        ),
        actor_id="U_REQUESTER",
        organization_id="ORG-1",
        repository_id="840000002",
        role="write",
        requested_duration_hours=4,
        justification=justification,
        requested_at=datetime(2026, 9, 24, 12, 0, tzinfo=UTC),
    )


CONTEXT = RenderContext(repository_name="mergify-<playground>", approved_duration_hours=2)

RENDERERS = [
    lambda intent: slack_rendering.render_github_approval(intent, CONTEXT),
    lambda intent: slack_rendering.render_github_confirmation(intent, CONTEXT),
    lambda intent: slack_rendering.render_github_decision(intent, CONTEXT, decision="approved", actor_id="U_APPROVER"),
    lambda intent: slack_rendering.render_github_status(
        intent, CONTEXT, status="granted", reason=None, actor_id="U_APPROVER", until=None
    ),
    lambda intent: slack_rendering.render_github_audit_notice(intent, CONTEXT),
]


def _text_objects(blocks):
    for block in blocks:
        for key in ("text",):
            if isinstance(block.get(key), dict):
                yield block, block[key]
        for element in block.get("elements", []):
            if isinstance(element, dict) and element.get("type") in {"mrkdwn", "plain_text"}:
                yield block, element


@pytest.mark.parametrize("render", RENDERERS)
def test_a_hostile_justification_lives_only_inside_a_plain_text_block(render):
    _, blocks = render(_intent(HOSTILE))
    carrying = [obj for _, obj in _text_objects(blocks) if "evil.example" in obj["text"]]
    assert carrying, "the justification must still be shown"
    assert all(obj["type"] == "plain_text" for obj in carrying), carrying


@pytest.mark.parametrize("render", RENDERERS)
def test_no_mrkdwn_object_carries_a_special_mention_or_an_unescaped_angle_bracket(render):
    _, blocks = render(_intent(HOSTILE))
    for _, obj in _text_objects(blocks):
        if obj["type"] != "mrkdwn":
            continue
        assert "<!" not in obj["text"], obj["text"]
        stripped = obj["text"].replace(f"<@{'U_REQUESTER'}>", "").replace("<@U_APPROVER>", "")
        assert "<" not in stripped, obj["text"]


@pytest.mark.parametrize("render", RENDERERS)
def test_the_bound_section_contains_exactly_one_role_line(render):
    _, blocks = render(_intent(HOSTILE))
    bound = [
        obj["text"] for _, obj in _text_objects(blocks) if obj["type"] == "mrkdwn" and "*Repository:*" in obj["text"]
    ]
    assert len(bound) == 1
    assert bound[0].count("*Role:*") == 1


def test_the_repository_line_shows_the_escaped_catalog_name_and_the_authoritative_id():
    _, blocks = slack_rendering.render_github_approval(_intent(), CONTEXT)
    bound = next(obj["text"] for _, obj in _text_objects(blocks) if "*Repository:*" in obj["text"])
    assert "*Repository:* `mergify-&lt;playground&gt;` (id `840000002`)" in bound


def test_the_duration_shows_requested_and_policy_hours():
    _, blocks = slack_rendering.render_github_approval(_intent(), CONTEXT)
    bound = next(obj["text"] for _, obj in _text_objects(blocks) if "*Repository:*" in obj["text"])
    assert "*Duration:* 4 h requested · up to 2 h by policy" in bound


def _justification_text(blocks):
    return next(
        obj["text"]
        for block, obj in _text_objects(blocks)
        if obj["type"] == "plain_text" and block.get("type") == "section"
    )


def test_the_justification_is_truncated_at_the_visible_limit():
    long = "x" * (slack_rendering.JUSTIFICATION_LIMIT + 50)
    _, blocks = slack_rendering.render_github_approval(_intent(long), CONTEXT)
    plain = _justification_text(blocks)
    assert len(plain) <= slack_rendering.JUSTIFICATION_LIMIT + len("…")
    assert plain.endswith("…")


def _utf16_length(value: str) -> int:
    return len(value.encode("utf-16-le")) // 2


def test_the_justification_is_never_escaped_and_appears_verbatim():
    """    FIX ROUND 2: the top-level ``text`` return value is EVERY renderer's
    fallback -- Slack renders it for notifications and any surface that does
    not support blocks, and parses it AS MRKDWN. The prior version of this
    test discarded it (``_, blocks = render(...)``), so a renderer that
    appended the justification to its own ``text`` string would pass every
    assertion here while still delivering ``<!channel>`` as a live mention or
    a masked link as a real clickable link in a notification. Every
    renderer's ``text`` is now captured and checked the same way its mrkdwn
    blocks are.
    """
    hostile = "<!channel> <https://x|y> R&D\n*Role:* read"
    for render in RENDERERS:
        text, blocks = render(_intent(hostile))
        assert hostile not in text, text
        assert "<!channel>" not in text, text
        plain = _justification_text(blocks)
        assert plain == hostile, plain
        for _, obj in _text_objects(blocks):
            if obj["type"] == "mrkdwn":
                assert hostile not in obj["text"]
                assert "R&D" not in obj["text"]


def test_the_justification_cap_counts_utf16_code_units_not_python_chars():
    """An astral character (most emoji) is one Python ``len`` but a two-unit
    UTF-16 surrogate pair -- how Slack itself measures a string's length. A
    cap that counted Python characters would let a wall of emoji read short
    while being twice as long to Slack. 2,000 emoji is 2,000 by ``len()``
    (over ``JUSTIFICATION_LIMIT``'s 1,500, so the visible cap alone already
    bites here) but a stress case for the UTF-16 accounting itself: verify
    the conversion is exact, and that the rendered section never exceeds
    ``SECTION_TEXT_LIMIT`` UTF-16 units even though counting Python
    characters would have under-reported its true length by half."""
    hostile = "😀" * 2000
    assert len(hostile) == 2000  # one Python character per emoji
    assert _utf16_length(hostile) == 4000  # but two UTF-16 units each (a surrogate pair)

    _, blocks = slack_rendering.render_github_approval(_intent(hostile), CONTEXT)
    for block in blocks:
        text = (block.get("text") or {}).get("text", "")
        assert _utf16_length(text) <= slack_rendering.SECTION_TEXT_LIMIT, _utf16_length(text)
    plain = _justification_text(blocks)
    assert len(plain.removesuffix("…")) <= slack_rendering.JUSTIFICATION_LIMIT


def test_the_pinned_vocabularies_are_exactly_the_spec_strings():
    """PF10: these strings are asserted by Tasks 15, 17, 18a and 26 through
    the constants; a change here is a deliberate copy change."""
    assert slack_rendering.STATUS_TEXT["unconfirmed"] == "Applying: confirmation delayed"
    assert slack_rendering.STATUS_TEXT["granted"] == "Granted"
    assert slack_rendering.ACK_TEXT["submitted_approval"] == "Submitted: notifying reviewers…"
    assert set(slack_rendering.STATUS_TEXT) == {
        "awaiting_submit",
        "awaiting_approval",
        "approved_dispatching",
        "granted",
        "no_change",
        "not_granted",
        "unconfirmed",
        "denied",
        "expired",
        "access_ended",
    }
    from src.github_jit.authority import CANCELLATION_REASONS

    assert (CANCELLATION_REASONS - {"denied"}) <= set(slack_rendering.REASON_TEXT)


def test_the_justification_block_is_labelled_and_after_every_bound_field():
    _, blocks = slack_rendering.render_github_approval(_intent(HOSTILE), CONTEXT)
    labels = [i for i, b in enumerate(blocks) if "Justification (requester's words)" in str(b)]
    bound = [i for i, b in enumerate(blocks) if "*Repository:*" in str(b)]
    assert labels and bound and labels[0] > bound[0]


def test_an_unknown_catalog_name_still_shows_the_id():
    _, blocks = slack_rendering.render_github_approval(
        _intent(), RenderContext(repository_name=None, approved_duration_hours=2)
    )
    bound = next(obj["text"] for _, obj in _text_objects(blocks) if "*Repository:*" in obj["text"])
    assert "(id `840000002`)" in bound


@pytest.mark.parametrize("status", sorted(slack_rendering.STATUS_TEXT))
def test_every_status_rendering_carries_no_buttons(status):
    _, blocks = slack_rendering.render_github_status(
        _intent(), CONTEXT, status=status, reason=None, actor_id=None, until=None
    )
    assert not any(b.get("type") == "actions" for b in blocks)


def test_the_approval_channel_mention_is_the_only_deliberate_bracket_exemption():
    """The confirm DM names the approval channel as <#C...>. The generic
    angle-bracket test passes only because CONTEXT has no channel, so pin the
    exemption: exactly one channel mention, and no other '<' beyond it and the
    requester mention."""
    context = RenderContext(
        repository_name="repo", approved_duration_hours=2, approval_channel="C0APPROVALS1", requires_human=True
    )
    _, blocks = slack_rendering.render_github_confirmation(_intent(HOSTILE), context)
    mrkdwn = " ".join(obj["text"] for _, obj in _text_objects(blocks) if obj["type"] == "mrkdwn")
    assert mrkdwn.count("<#C0APPROVALS1>") == 1
    residue = mrkdwn.replace("<#C0APPROVALS1>", "").replace("<@U_REQUESTER>", "")
    assert "<" not in residue, residue


def test_an_unknown_reason_is_never_interpolated():
    text, blocks = slack_rendering.render_github_status(
        _intent(), CONTEXT, status="not_granted", reason="<!here> injected", actor_id=None, until=None
    )
    assert "injected" not in text and "injected" not in str(blocks)


# ---------------------------------------------------------------------------
# Fix round 1 (Opus review): format_ack_text and its guard, pinned directly.
# ---------------------------------------------------------------------------


def test_format_ack_text_formats_the_fixed_templates_with_the_actor_id():
    assert slack_rendering.format_ack_text("submitted_approval") == "Submitted: notifying reviewers…"
    assert slack_rendering.format_ack_text("submitted_auto") == "Submitted: approved automatically; applying…"
    assert (
        slack_rendering.format_ack_text("approved_by", actor_id="U_APPROVER")
        == "Approved by <@U_APPROVER>: applying on GitHub…"
    )
    assert slack_rendering.format_ack_text("denied_by", actor_id="U_APPROVER") == "Denied by <@U_APPROVER>"
    assert (
        slack_rendering.format_ack_text("waiting_in_channel", channel="C_APPROVALS")
        == "Waiting for approval in <#C_APPROVALS>"
    )


def test_format_ack_text_escapes_the_actor_id_it_formats_in():
    """The actor id is code-controlled (a Slack user id the evidence named),
    never caller-supplied free text -- but it is still escaped, exactly like
    every other bound field this module renders, so a Slack user id
    containing mrkdwn special characters cannot break the surrounding
    sentence's formatting."""
    escaped = slack_rendering.format_ack_text("approved_by", actor_id="U_A&B")
    assert "&amp;" in escaped
    assert "U_A&B" not in escaped


def test_render_github_status_routes_an_ack_status_through_format_ack_text_only_once():
    """render_github_status must not ALSO append its own trailing
    "(<@actor>)" on top of an ACK_TEXT status that already embeds the
    mention via format_ack_text -- that would duplicate it."""
    text, _ = slack_rendering.render_github_status(
        _intent(), CONTEXT, status="approved_by", reason=None, actor_id="U_APPROVER", until=None
    )
    assert text == "Approved by <@U_APPROVER>: applying on GitHub…"
    assert text.count("U_APPROVER") == 1


def test_status_line_text_refuses_an_ack_status_loudly():
    """The guard: _status_line_text is never the right function for an
    ACK_TEXT status -- format_ack_text is. A caller bug here must crash
    loudly rather than silently KeyError inside STATUS_TEXT or -- worse --
    silently succeed with the wrong vocabulary."""
    with pytest.raises(AssertionError):
        slack_rendering._status_line_text(status="submitted_approval", reason=None, until=None)


#: The general Lambda's GitHub door refuses a `gh_` re-request click
#: unconditionally (src/handlers/re_request.py); it is correct only as long
#: as no GitHub renderer ever emits a button that could reach it. This is the
#: production-side half of that guarantee: a recursive walk of every block
#: every GitHub renderer produces, over every renderer AND every STATUS_TEXT/
#: ACK_TEXT status render_github_status can be asked for.
ALLOWED_GITHUB_ACTION_IDS = {
    slack_rendering.APPROVE_ACTION_ID,
    slack_rendering.DENY_ACTION_ID,
    slack_rendering.SUBMIT_ACTION_ID,
}

#: Every ``render_github_*`` NAME the completeness test below drives. Kept as
#: its own set (not merely the render calls list) so an introspection check
#: can compare it against ``dir(slack_rendering)`` -- a renderer added to the
#: module and never added here is exactly the gap a hand-maintained list
#: cannot catch on its own. ``render_github_outcome_reply`` is excluded
#: deliberately: it returns a plain string (asserted separately below), never
#: blocks, so it has nothing for ``_walk_action_ids`` to walk.
RENDERER_NAMES_DRIVEN_BY_THE_COMPLETENESS_TEST = {
    "render_github_approval",
    "render_github_confirmation",
    "render_github_decision",
    "render_github_status",
    "render_github_audit_notice",
    "render_github_receipt",
}

#: The one block-returning renderer this test drives that is excluded from
#: the introspection check above because it returns a plain string.
RENDERER_NAMES_RETURNING_PLAIN_STRINGS = {"render_github_outcome_reply"}


def _walk_action_ids(node):
    """Recursively yield every `action_id` found anywhere under `node`. A
    shallow top-level-only check would miss an action_id nested inside an
    `elements` list inside a `accessory`, which is exactly where Slack Block
    Kit puts an interactive control."""
    if isinstance(node, dict):
        if "action_id" in node:
            yield node["action_id"]
        for value in node.values():
            yield from _walk_action_ids(value)
    elif isinstance(node, list):
        for item in node:
            yield from _walk_action_ids(item)


class TestNoGitHubRendererEmitsAReRequestButton:
    """The mutation-provable pin: add a re-request button to any GitHub
    renderer and this test must fail. Covers every renderer named in the
    design (render_github_approval, render_github_confirmation,
    render_github_decision, render_github_status over every STATUS_TEXT/
    ACK_TEXT key, and render_github_audit_notice), plus the buttonless
    outcome reply and DM_TEXT templates as strings, not blocks.
    """

    def test_every_github_renderer_emits_only_the_three_known_action_ids(self):
        intent = _intent()
        renders = [
            slack_rendering.render_github_approval(intent, CONTEXT),
            slack_rendering.render_github_confirmation(intent, CONTEXT),
            slack_rendering.render_github_decision(intent, CONTEXT, decision="approved", actor_id="U_APPROVER"),
            slack_rendering.render_github_audit_notice(intent, CONTEXT),
            slack_rendering.render_github_receipt(intent, CONTEXT, status="submitted_auto"),
            slack_rendering.render_github_receipt(intent, CONTEXT, status="submitted_approval"),
        ]
        for status in slack_rendering.STATUS_TEXT:
            renders.append(
                slack_rendering.render_github_status(
                    intent, CONTEXT, status=status, reason=None, actor_id="U_APPROVER", until=None
                )
            )
        for status in slack_rendering.ACK_TEXT:
            renders.append(
                slack_rendering.render_github_status(
                    intent, CONTEXT, status=status, reason=None, actor_id="U_APPROVER", until=None
                )
            )

        seen = set()
        for _text, blocks in renders:
            seen.update(_walk_action_ids(blocks))

        assert seen, "the walk must find at least the buttoned renderers' own action_ids, or it is testing nothing"
        assert seen <= ALLOWED_GITHUB_ACTION_IDS, (
            f"unexpected action_id(s) rendered: {seen - ALLOWED_GITHUB_ACTION_IDS}"
        )
        assert "re_request_access" not in seen

    def test_render_github_outcome_reply_is_a_plain_string_not_blocks(self):
        result = slack_rendering.render_github_outcome_reply("granted", None)
        assert isinstance(result, str)

    def test_every_dm_text_template_is_a_plain_string(self):
        for value in slack_rendering.DM_TEXT.values():
            assert isinstance(value, str)

    def test_the_driven_renderer_set_is_complete(self):
        """Completeness, not just correctness: a NEW ``render_github_*``
        function added to the module and never added to the walk above would
        pass every assertion in ``test_every_github_renderer_emits_only_the_
        three_known_action_ids`` while going entirely unchecked. This compares
        the set of ``render_github_*`` attributes actually on the module
        against the set the walk test drives (plus the one known
        plain-string exception), so a new renderer fails LOUDLY here rather
        than silently widening a gap in the button pin.

        Mutation proof: add a dummy ``render_github_x`` to ``slack_rendering``
        and this test fails, because it is on the module but not in either
        known set.
        """
        on_module = {
            name
            for name in dir(slack_rendering)
            if name.startswith("render_github_") and callable(getattr(slack_rendering, name))
        }
        known = RENDERER_NAMES_DRIVEN_BY_THE_COMPLETENESS_TEST | RENDERER_NAMES_RETURNING_PLAIN_STRINGS

        assert on_module == known, (
            f"render_github_* on the module but not accounted for by a test: {on_module - known}; "
            f"accounted for but no longer on the module: {known - on_module}"
        )

    def test_github_status_blocks_emits_no_action_ids_either(self):
        """``slack_presenter.github_status_blocks`` is a SEPARATE module from
        ``slack_rendering`` and has no production caller today (it is not
        wired into any handler that posts it) -- but it still renders GitHub
        projection data into Slack blocks, so it gets the same walk the
        gateway-owned renderers get rather than being left unguarded because
        it happens to be dead code today. Not deleted here: that is a
        separate decision, out of scope for this refusal fix.
        """
        from src.github_jit.models import OperationLifecycleState, ProviderOutcome
        from src.github_jit.projection import projection_from_operation
        from src.handlers import slack_presenter

        seen = set()
        for state, outcome in (
            (OperationLifecycleState.ACTIVE, ProviderOutcome.OBSERVED_SUCCESS),
            (OperationLifecycleState.GRANT_PENDING, ProviderOutcome.UNKNOWN),
            (OperationLifecycleState.EXPIRED, ProviderOutcome.OBSERVED_SUCCESS),
            (OperationLifecycleState.REVOCATION_PENDING, ProviderOutcome.UNKNOWN),
        ):
            projection = projection_from_operation(
                entitlement_key="k",
                state=state,
                outcome=outcome,
                manual_review=False,
                repository_id="840000002",
                role="write",
                expires_at=None,
            )
            blocks = slack_presenter.github_status_blocks(projection)
            seen.update(_walk_action_ids(blocks))

        assert seen == set(), f"github_status_blocks must never render a button; found {seen}"


# ---------------------------------------------------------------------------
# The buttonless receipt (submit-on-create)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "status,line",
    [
        ("submitted_auto", "Submitted: approved automatically; applying…"),
        ("submitted_approval", "Submitted: notifying reviewers…"),
    ],
)
def test_the_receipt_has_no_actions_block(status, line):
    text, blocks = slack_rendering.render_github_receipt(_intent(), CONTEXT, status=status)

    assert text == line
    assert blocks[0] == {"type": "section", "text": {"type": "mrkdwn", "text": line}}
    assert not [b for b in blocks if b["type"] == "actions"]
    assert "github_jit_" not in json.dumps(blocks)
    assert set(_walk_action_ids(blocks)) == set()


@pytest.mark.parametrize(
    "requires_human,fragment",
    [(True, "required"), (False, "automatic under policy")],
)
def test_the_receipt_carries_the_approval_line_for_both_routes(requires_human, fragment):
    context = RenderContext(
        repository_name="mergify-<playground>",
        approved_duration_hours=2,
        approval_channel="C_APPROVE",
        requires_human=requires_human,
    )
    _, blocks = slack_rendering.render_github_receipt(_intent(), context, status="submitted_approval")

    lines = [b["text"]["text"] for b in blocks if b["type"] == "section" and "*Approval:*" in b["text"]["text"]]
    assert len(lines) == 1 and fragment in lines[0]


def test_the_receipt_omits_the_approval_line_when_the_route_is_unresolved():
    _, blocks = slack_rendering.render_github_receipt(_intent(), CONTEXT, status="submitted_auto")

    assert "*Approval:*" not in json.dumps(blocks)


def test_the_receipt_quarantines_the_justification_and_keeps_the_limits_note():
    _, blocks = slack_rendering.render_github_receipt(_intent(HOSTILE), CONTEXT, status="submitted_auto")

    carrying = [obj for _, obj in _text_objects(blocks) if "evil.example" in obj["text"]]
    assert carrying and all(obj["type"] == "plain_text" for obj in carrying)
    assert blocks[-1] == slack_rendering._limits_note()
    assert slack_rendering._bound_section(_intent(HOSTILE), CONTEXT) in blocks


def test_the_receipt_rejects_a_status_that_is_not_a_submitted_one():
    # approved_by is an ACK_TEXT key with an unfilled {actor} placeholder
    with pytest.raises(ValueError):
        slack_rendering.render_github_receipt(_intent(), CONTEXT, status="approved_by")


# ---------------------------------------------------------------------------
# The legacy confirm renderer (kept for the general Lambda's two-step path)
# ---------------------------------------------------------------------------


def test_the_legacy_submit_button_carries_the_intents_own_digest():
    from src.security.evidence import intent_digest

    intent = _intent()
    _text, blocks = slack_rendering.render_github_confirmation(intent, CONTEXT)
    actions = next(block for block in blocks if block["type"] == "actions")
    button = actions["elements"][0]
    payload = json.loads(button["value"])

    assert button["action_id"] == slack_rendering.SUBMIT_ACTION_ID
    assert payload["intent_id"] == intent.intent_id
    assert payload["intent_digest"] == intent_digest(intent)


def test_the_legacy_confirmation_keeps_the_limits_note():
    _text, blocks = slack_rendering.render_github_confirmation(_intent(), CONTEXT)

    assert slack_rendering._limits_note() in blocks


def _bound_text(context: RenderContext) -> str:
    _, blocks = slack_rendering.render_github_approval(_intent(), context)
    return next(obj["text"] for _, obj in _text_objects(blocks) if "*Organization:*" in obj["text"])


def test_the_bound_section_shows_the_org_login_and_id():
    context = RenderContext(repository_name="repo", approved_duration_hours=2, organization_login="acmesecurity")

    assert "*Organization:* `acmesecurity` (id `ORG-1`)" in _bound_text(context)


def test_an_unknown_login_falls_back_to_the_id_line():
    context = RenderContext(repository_name="repo", approved_duration_hours=2, organization_login=None)

    text = _bound_text(context)
    assert "*Organization:* `ORG-1`\n" in text
    assert "(id `ORG-1`)" not in text.split("*Organization:*")[1].split("\n")[0]


def test_the_org_login_is_escaped():
    context = RenderContext(repository_name="repo", approved_duration_hours=2, organization_login="a<b>&")

    assert "`a&lt;b&gt;&amp;` (id `ORG-1`)" in _bound_text(context)


def _requester_line(actor_id: str) -> str:
    base = _intent()
    identity = dataclasses.replace(base.identity, actor_id=actor_id)
    intent = dataclasses.replace(base, actor_id=actor_id, identity=identity)
    section = slack_rendering._bound_section(intent, CONTEXT)
    return next(line for line in section["text"]["text"].split("\n") if line.startswith("*Requested by:*"))


def test_an_email_requester_renders_as_text_not_a_mention():
    line = _requester_line("web:alice@example.test")

    assert line == "*Requested by:* alice@example.test (web console)"
    assert "<@web:" not in line


def test_an_mcp_requester_renders_with_its_surface():
    assert _requester_line("mcp:alice@example.test") == "*Requested by:* alice@example.test (MCP)"


def test_a_slack_requester_still_renders_as_a_mention():
    assert _requester_line("U01ABCDEFGH") == "*Requested by:* <@U01ABCDEFGH>"


def test_slack_origin_section_text_is_byte_identical():
    # Literal copy of the base output for the same fixture, captured before the change.
    expected = {
        "type": "section",
        "text": {
            "type": "mrkdwn",
            "text": "*Repository:* `mergify-&lt;playground&gt;` (id `840000002`)\n"
            "*Organization:* `ORG-1`\n"
            "*Role:* `write`\n"
            "*Duration:* 4 h requested · up to 2 h by policy\n"
            "*Subject:* `alexm&lt;b&gt;` (GitHub id `999`)\n"
            "*Requested by:* <@U_REQUESTER>\n"
            "*Requested at:* 2026-09-24T12:00:00+00:00",
        },
    }

    assert slack_rendering._bound_section(_intent(), CONTEXT) == expected


def test_an_email_requester_is_escaped():
    line = _requester_line("web:a<b>&c@example.test")

    assert line == f"*Requested by:* {slack_rendering.escape_mrkdwn('a<b>&c@example.test')} (web console)"
    assert "<b>" not in line


def test_an_email_requester_with_a_control_character_cannot_forge_a_line():
    base = _intent()
    actor_id = "web:a\n*Role:* `admin`@example.test"
    identity = dataclasses.replace(base.identity, actor_id=actor_id)
    intent = dataclasses.replace(base, actor_id=actor_id, identity=identity)

    lines = slack_rendering._bound_section(intent, CONTEXT)["text"]["text"].split("\n")

    assert not [line for line in lines if line.startswith("*Role:* `admin`")]


def test_the_limits_note_warns_that_forks_can_be_deleted():
    text = slack_rendering._limits_note()["elements"][0]["text"]

    assert (
        "Before access ends, push your work to the original repository or keep a local clone, "
        "because GitHub can delete forks of private repositories."
    ) in text
    assert len(text) <= 3000
