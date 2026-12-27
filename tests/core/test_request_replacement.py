"""core.request_replacement: who may replace what, and what happens once.

Ports c28b0d6's direction matrix (threat-model cases 1-9), status gate (10-12),
race handling (22-25, CORRECTED for the widened guard: admin wins), audit (31-34)
and notifications (35-37) onto the replace vocabulary.
"""

import ast
import pathlib
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from src.core import audit
from src.core import request_replacement as rr
from src.models.request import AccessRequest


def _row(*, request_id="req-old", status="pending", source="mcp", permission="AdministratorAccess", **fields):
    record = AccessRequest.create(
        user_email="dana@acme.example",
        slack_user_id="U01ABCDEFGH",
        account_id="900000001002",
        cloud_provider="aws",
        permission=permission,
        justification="j",
        request_id=request_id,
        source=source,
    )
    record.status = status
    for name, value in fields.items():
        setattr(record, name, value)
    return record


def _new(*, source="web", permission="ReadOnly"):
    return _row(request_id="req-new", source=source, permission=permission)


@pytest.mark.parametrize("replace_flag_state", ["on"], indirect=True)
class TestDirectionMatrix:
    @pytest.mark.parametrize(
        "blocking_source, new_source, self_submitted, expected",
        [
            ("mcp", "web", True, True),  # case 1
            ("api", "slack", None, True),  # case 2 (slack is self by construction)
            ("mcp", "slack", None, True),
            ("web", "web", True, False),  # case 3
            ("web", "mcp", None, False),  # case 4: the reverse direction
            ("slack", "web", True, False),  # case 5
            (None, "web", True, False),  # case 6: legacy-absent fails closed
            ("", "web", True, False),  # case 7
            ("scim", "web", True, False),  # case 8
            ("mcp", "scim", True, False),  # case 9
            ("mcp", "mcp", True, False),  # an agent/mcp request never replaces
            ("mcp", "api", True, False),
            ("mcp", None, True, False),
        ],
    )
    def test_direction(self, replace_flag_state, blocking_source, new_source, self_submitted, expected):
        assert (
            rr.replacement_permitted(
                _row(source=blocking_source), new_source=new_source, new_self_submitted=self_submitted
            )
            is expected
        )

    @pytest.mark.parametrize("stamp", [None, False, "true", 1])
    def test_web_needs_a_real_true_self_stamp(self, replace_flag_state, stamp):
        """M4: an on-behalf or unproven web request fails closed."""
        assert rr.replacement_permitted(_row(), new_source="web", new_self_submitted=stamp) is False

    @pytest.mark.parametrize("status", ["processing", "grant_pending", "failed", "approved", "denied"])
    def test_only_a_pending_blocker_is_replaceable(self, replace_flag_state, status):
        """M2 + the widened guard: an in-flight row is an admin's decision."""
        assert rr.replacement_permitted(_row(status=status), new_source="web", new_self_submitted=True) is False

    def test_an_agent_session_row_is_never_replaceable(self, replace_flag_state):
        assert (
            rr.replacement_permitted(_row(grant_kind="agent_session"), new_source="web", new_self_submitted=True)
            is False
        )

    def test_no_blocker_is_not_replaceable(self, replace_flag_state):
        assert rr.replacement_permitted(None, new_source="web", new_self_submitted=True) is False

    def test_origin_source_is_never_consulted(self, replace_flag_state):
        """Ancestry is audit-only (2026-09-22). A slack re-request of an mcp
        thread replaces exactly like any other slack request."""
        blocker = _row(origin_source="web")
        assert rr.replacement_permitted(blocker, new_source="slack", new_self_submitted=None) is True


@pytest.mark.parametrize("replace_flag_state", ["never_enabled", "killed"], indirect=True)
def test_the_flag_off_or_killed_permits_nothing(replace_flag_state):
    assert rr.replacement_permitted(_row(), new_source="web", new_self_submitted=True) is False


def test_no_decision_reads_origin_source():
    source = pathlib.Path(rr.__file__).read_text()
    names = {n.attr for n in ast.walk(ast.parse(source)) if isinstance(n, ast.Attribute)}
    assert "origin_source" not in names


def test_request_replaced_is_registered_in_the_closed_allowlist():
    """Case 31: a plain membership test, NOT a mocked emit."""
    assert "request.replaced" in audit.ACTIONS
    assert "request.superseded" not in audit.ACTIONS


def _resolve(write_result, *, presenter=None):
    client = MagicMock()
    presenter = presenter or MagicMock()
    with (
        patch("src.core.request_replacement.replace_pending_request_row", return_value=write_result) as write,
        patch("src.core.request_replacement.audit.emit") as emit,
        patch("src.core.request_replacement.send_request_replaced") as dm,
    ):
        outcome = rr.replace_pending_request(
            blocking=_row(), new_request=_new(), actor="dana@acme.example", client=client, presenter=presenter
        )
    return outcome, write, emit, dm, presenter


class TestReplacePendingRequest:
    def test_a_won_write_audits_a_cross_linked_pair_dms_once_and_redraws(self):
        after = _row(status="denied", replaced_by_request_id="req-new")
        outcome, write, emit, dm, presenter = _resolve((True, after))
        assert outcome.replaced is True and outcome.still_blocking is None
        write.assert_called_once_with("req-old", replaced_by_request_id="req-new")
        pair = [c for c in emit.call_args_list if c.args[0] == "request.replaced"]
        assert len(pair) == 2
        old_side = next(c for c in pair if c.kwargs["request_id"] == "req-old")
        new_side = next(c for c in pair if c.kwargs["request_id"] == "req-new")
        assert old_side.kwargs["details"]["replaced_by"] == "req-new"
        assert old_side.kwargs["details"]["source"] == "mcp"
        assert new_side.kwargs["details"]["replaces"] == "req-old"
        for call in pair:  # case 34
            assert call.args[1] == "dana@acme.example" and call.args[2] == "user"
        dm.assert_called_once()
        assert dm.call_args.kwargs["old_role"] == "AdministratorAccess"  # case 37
        assert dm.call_args.kwargs["new_role"] == "ReadOnly"
        presenter.sync_copies.assert_called_once_with(after)  # case 36, from the ALL_NEW row

    def test_an_admin_who_won_the_race_keeps_the_row_blocking(self):
        """Corrected M8: a live processing claim still blocks -> the caller
        must refuse the new request. No side effects at all."""
        winner = _row(status="processing", processing_started_at=datetime.now(timezone.utc).isoformat())
        outcome, _, emit, dm, presenter = _resolve((False, winner))
        assert outcome.replaced is False and outcome.still_blocking is winner
        emit.assert_not_called()
        dm.assert_not_called()
        presenter.sync_copies.assert_not_called()

    @pytest.mark.parametrize("status", ["approved", "denied", "failed"])
    def test_a_settled_winner_no_longer_blocks(self, status):
        outcome, _, emit, dm, _ = _resolve((False, _row(status=status)))
        assert outcome.replaced is False and outcome.still_blocking is None
        emit.assert_not_called()
        dm.assert_not_called()

    def test_this_request_already_replaced_it_is_a_silent_no_op(self):
        """A concurrent processor of the SAME new request won: exactly one audit pair overall (case 26)."""
        outcome, _, emit, dm, _ = _resolve((False, _row(status="denied", replaced_by_request_id="req-new")))
        assert outcome == rr.ReplaceOutcome(replaced=False)
        emit.assert_not_called()
        dm.assert_not_called()

    def test_a_vanished_row_does_not_block(self):
        outcome, *_ = _resolve((False, None))
        assert outcome.still_blocking is None

    def test_a_still_pending_winner_blocks(self):
        """Lost for a non-status reason (source/grant_kind/schedule fence):
        fail closed -- the new request is refused, never let through."""
        outcome, *_ = _resolve((False, _row(status="pending")))
        assert outcome.still_blocking is not None

    def test_side_effect_failures_never_undo_the_replacement(self):
        presenter = MagicMock()
        presenter.sync_copies.side_effect = RuntimeError("slack down")
        after = _row(status="denied", replaced_by_request_id="req-new")
        with (
            patch("src.core.request_replacement.replace_pending_request_row", return_value=(True, after)),
            patch("src.core.request_replacement.audit.emit"),
            patch("src.core.request_replacement.send_request_replaced", side_effect=RuntimeError("dm")),
        ):
            outcome = rr.replace_pending_request(
                blocking=_row(),
                new_request=_new(),
                actor="dana@acme.example",
                client=MagicMock(),
                presenter=presenter,
            )
        assert outcome.replaced is True

    def test_never_sends_a_denied_result(self):
        """Case 35."""
        after = _row(status="denied", replaced_by_request_id="req-new")
        with (
            patch("src.core.request_replacement.replace_pending_request_row", return_value=(True, after)),
            patch("src.core.request_replacement.audit.emit"),
            patch("src.core.request_replacement.send_request_replaced"),
            patch("src.services.notifications.send_request_result") as result,
        ):
            rr.replace_pending_request(
                blocking=_row(), new_request=_new(), actor="dana@acme.example", client=MagicMock()
            )
        result.assert_not_called()
