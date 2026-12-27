"""The two duration-bearing Slack messages.

Their ORDER relative to the grant is what decides what each can say. The
auto-approved channel notice is posted BEFORE the grant executes, so no
expires_at exists yet and it must render the DECIDED DURATION. The requester's
result DM is sent AFTER scheduling, so it has the exact expiry and renders that.
"""

from __future__ import annotations

from unittest.mock import Mock

from src.models.request import AccessRequest
from src.services.notifications import (
    build_auto_approved_blocks,
    build_request_result_blocks,
)


def _request(*, requested=None, approved=None) -> AccessRequest:
    request = AccessRequest.create(
        user_email="dana@acme.example",
        slack_user_id="U01ABCDEFGH",
        account_id="123456789012",
        cloud_provider="aws",
        permission="ReadOnly",
        justification="investigating alert 4821",
        requested_duration_hours=requested,
    )
    request.approved_duration_hours = approved
    return request


def _text(blocks) -> str:
    """Every rendered string in a block list, flattened."""
    found = []

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "text" and isinstance(value, str):
                    found.append(value)
                else:
                    walk(value)
        elif isinstance(node, list):
            for entry in node:
                walk(entry)

    walk(blocks)
    return "\n".join(found)


class TestAutoApprovedChannelNotice:
    def test_a_decided_duration_is_rendered(self):
        blocks = build_auto_approved_blocks(_request(approved=4), "prod-workloads", "123456789012")

        assert "4 hours" in _text(blocks)

    def test_one_hour_is_singular(self):
        blocks = build_auto_approved_blocks(_request(approved=1), "prod-workloads", "123456789012")

        text = _text(blocks)
        assert "1 hour" in text
        assert "1 hours" not in text

    def test_a_capped_request_shows_both_numbers(self):
        """The requester asked 12 and got 4. An approver reading the channel
        must be able to see that the platform SHORTENED the grant -- a notice
        showing only "4 hours" hides the decision that was actually made.

        Pinned as the exact full line (not "4 hours" and "12" asserted
        separately) so a transposed rendering like "12 hours (requested 4)"
        cannot pass."""
        blocks = build_auto_approved_blocks(_request(requested=12, approved=4), "prod-workloads", "123456789012")

        text = _text(blocks)
        assert "✅ Auto-approved automatically — granted for 4 hours (requested 12)." in text

    def test_an_uncapped_request_does_not_claim_a_cap(self):
        blocks = build_auto_approved_blocks(_request(requested=4, approved=4), "prod-workloads", "123456789012")

        text = _text(blocks)
        assert "4 hours" in text
        assert "requested 4" not in text

    def test_no_duration_renders_todays_copy_unchanged(self):
        """The legacy path. A request with neither field set must produce the
        exact notice it produces today -- this is what makes the change
        invisible until a duration is actually in play."""
        blocks = build_auto_approved_blocks(_request(), "prod-workloads", "123456789012")

        text = _text(blocks)
        assert "Auto-approved automatically. Access has been granted." in text
        assert "hour" not in text

    def test_the_blocks_stay_buttonless(self):
        """The whole point of this message is that it is an audit notice, not
        an actionable prompt. A duration line must not smuggle in an action
        block."""
        blocks = build_auto_approved_blocks(_request(approved=4), "prod-workloads", "123456789012")

        assert all(block.get("type") != "actions" for block in blocks)


class TestRequesterResultDm:
    def test_a_valid_expiry_renders_a_slack_date_token_with_the_correct_epoch(self):
        """2026-08-16T14:00:00+00:00 is 1786888800 Unix seconds (computed
        independently via datetime.fromisoformat(...).timestamp(), not
        eyeballed) -- pin the exact integer, not just a substring of the ISO
        string, so a wrong-epoch regression can't hide behind a loose match."""
        blocks = build_request_result_blocks(
            status="approved",
            account_name="prod-workloads",
            permission="ReadOnly",
            cloud_provider="aws",
            account_id="123456789012",
            expires_at="2026-08-16T14:00:00+00:00",
        )

        text = _text(blocks)
        # Full token pinned end-to-end (epoch AND fallback content, closing
        # '>' included) -- an epoch-only assertion would let a garbage or
        # empty fallback slip through unnoticed.
        assert "<!date^1786888800^{date_short_pretty} at {time}|2026-08-16T14:00:00+00:00>" in text

    def test_the_date_token_is_not_mrkdwn_escaped(self):
        """The whole value flows through escape_mrkdwn_text today. If the
        token were assembled INSIDE that escape, Slack would never expand it
        -- the requester would see a literal '&lt;!date^...&gt;' in their DM.
        Assert the literal angle brackets survive, not an escaped form."""
        blocks = build_request_result_blocks(
            status="approved",
            account_name="prod-workloads",
            permission="ReadOnly",
            cloud_provider="aws",
            account_id="123456789012",
            expires_at="2026-08-16T14:00:00+00:00",
        )

        text = _text(blocks)
        assert "<!date^" in text
        assert "&lt;!date" not in text
        assert "&amp;" not in text

    def test_an_unparseable_expiry_falls_back_to_the_raw_string(self):
        """Never emit a broken <!date^None^...> token -- an expires_at that
        doesn't parse must render exactly as it did before this change."""
        blocks = build_request_result_blocks(
            status="approved",
            account_name="prod-workloads",
            permission="ReadOnly",
            cloud_provider="aws",
            account_id="123456789012",
            expires_at="not-a-real-timestamp",
        )

        text = _text(blocks)
        assert "*Expires:* not-a-real-timestamp" in text
        assert "<!date^" not in text

    def test_an_unparseable_expiry_is_still_mrkdwn_escaped(self):
        """expires_at is caller-controlled data, exactly like denial_reason on
        the branch below -- the unparseable-fallback path must not become a
        second, unescaped injection surface into a section rendered with
        verbatim: true (which still expands manual parsing strings like
        <@U999>, so an unescaped mention here would render as a real one)."""
        blocks = build_request_result_blocks(
            status="approved",
            account_name="prod-workloads",
            permission="ReadOnly",
            cloud_provider="aws",
            account_id="123456789012",
            expires_at="<@U999> & <https://evil.example|open> not-a-timestamp",
        )

        text = _text(blocks)
        assert "&lt;@U999&gt; &amp; &lt;https://evil.example|open&gt;" in text
        assert "<@U999>" not in text
        assert "<https://evil.example|open>" not in text

    def test_an_absent_expiry_renders_todays_copy_unchanged(self):
        blocks = build_request_result_blocks(
            status="approved",
            account_name="prod-workloads",
            permission="ReadOnly",
            cloud_provider="aws",
            account_id="123456789012",
        )

        text = _text(blocks)
        assert "has been *approved* and access has been granted." in text
        assert "Expires" not in text

    def test_a_denial_never_renders_an_expiry(self):
        """A denied request has no grant to expire. Passing expires_at here
        would be a caller bug, but rendering it would be a user-visible lie."""
        blocks = build_request_result_blocks(
            status="denied",
            account_name="prod-workloads",
            permission="ReadOnly",
            cloud_provider="aws",
            account_id="123456789012",
            expires_at="2026-08-16T14:00:00+00:00",
            denial_reason="not this quarter",
        )

        text = _text(blocks)
        assert "<!date^" not in text
        assert "2026-08-16T14:00:00+00:00" not in text
        assert "not this quarter" in text

    def test_a_denial_never_renders_an_expiry_even_when_unparseable(self):
        """The denial branch must not leak expires_at in any form -- parsed,
        raw, or fallback."""
        blocks = build_request_result_blocks(
            status="denied",
            account_name="prod-workloads",
            permission="ReadOnly",
            cloud_provider="aws",
            account_id="123456789012",
            expires_at="not-a-real-timestamp",
            denial_reason="not this quarter",
        )

        text = _text(blocks)
        assert "not-a-real-timestamp" not in text
        assert "not this quarter" in text


class TestDuplicateRequestRejectionCopy:
    """Task 8: the duplicate refusal gets its OWN copy.

    It must NOT fall through to _DEFAULT_REJECTION_COPY. Three shipped reason
    codes already render that generic policy-flavoured text, which is why it
    routinely did not mean what it said -- a documented past incident in this
    repo. A fourth code joining them would repeat it.
    """

    def _send(self, **kwargs):
        from src.services.notifications import send_submission_rejection

        client = Mock()
        send_submission_rejection(
            client,
            slack_user_id="U12345678",
            client_msg_id="00000000-0000-5000-8000-000000000009",
            **kwargs,
        )
        return client.chat_postMessage.call_args

    def test_it_gets_its_own_copy_not_the_generic_policy_text(self):
        from src.services.notifications import _DEFAULT_REJECTION_COPY

        text = self._send(reason_code="duplicate_request").kwargs["text"]
        assert text != _DEFAULT_REJECTION_COPY
        assert "account access policy is unavailable" not in text

    def test_the_copy_explains_the_open_request_and_what_to_do(self):
        text = self._send(reason_code="duplicate_request").kwargs["text"].lower()
        assert "open request" in text
        assert "approved" in text and "denied" in text

    def test_the_reason_code_never_reaches_the_slack_call(self):
        call = self._send(reason_code="duplicate_request")
        assert set(call.kwargs) == {
            "channel",
            "text",
            "client_msg_id",
            "mrkdwn",
            "unfurl_links",
            "unfurl_media",
        }
