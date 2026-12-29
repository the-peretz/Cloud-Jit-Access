"""The re-drive needs BOTH revoke.expiry_sweep and revoke.expiry_sweep_auto_revoke, through the real readers."""

from unittest.mock import MagicMock, patch

import pytest

from src.app_revoke import lambda_handler
from src.services.grant_invariants import LoadedRows
from tests.support.grant_invariant_rows import CASEY

EVENT = {"action": "sweep_grant_invariants"}


def _ctx():
    ctx = MagicMock()
    ctx.get_remaining_time_in_millis.return_value = 900_000
    return ctx


@pytest.mark.parametrize(
    ("expiry_sweep_auto_flag_state", "acts"),
    [
        (("on", "never_enabled"), False),
        (("on", "killed"), False),
        (("never_enabled", "on"), False),
        (("killed", "on"), False),
        (("on", "on"), True),
    ],
    indirect=["expiry_sweep_auto_flag_state"],
)
def test_auto_requires_both_flags(expiry_sweep_auto_flag_state, acts):
    run_expiry = MagicMock(return_value={"statusCode": 200, "body": "ok"})
    claim = MagicMock(return_value=True)
    with (
        patch("src.app_revoke.load_rows", return_value=LoadedRows([CASEY], [], [], False)),
        patch("src.app_revoke.revocation_schedule_exists", return_value=True),
        patch("src.app_revoke.mark_invariant_alerted", return_value=True),
        patch("src.app_revoke.notify_reconciliation_operators", MagicMock(return_value=True)),
        patch("src.app_revoke._get_slack_client", return_value=MagicMock()),
        patch("src.app_revoke._verify_for_sweep", return_value=True),
        patch("src.app_revoke.classify_coverage", return_value=MagicMock(kind="uncovered", covering=None)),
        patch("src.app_revoke.transient_identical_sibling", return_value=None),
        patch("src.app_revoke.claim_sweep_redrive", claim),
        patch("src.app_revoke.run_scheduled_expiry", run_expiry),
    ):
        result = lambda_handler(dict(EVENT), _ctx())

    sweep_on = expiry_sweep_auto_flag_state[0] == "on"
    if not sweep_on:
        assert result == {"statusCode": 200, "body": "disabled"}
    else:
        assert result["body"] == "ok"
    assert run_expiry.called is acts
    assert claim.called is acts
    if acts:
        (event, _context), kwargs = run_expiry.call_args
        assert kwargs == {"origin": "sweep"} and "attempt" not in event


@pytest.mark.parametrize("expiry_sweep_auto_flag_state", [("never_enabled", "on")], indirect=True)
def test_auto_flag_is_read_even_when_the_sweep_flag_is_off(expiry_sweep_auto_flag_state, monkeypatch):
    """No short-circuit: with the sweep off the handler still reads (warms the kill cache for) the auto flag.

    The real readers run (env vars via the fixture); only the kill-table lookup is wrapped to record which
    flags were read, so a handler that skipped the second read when the first was off fails here.
    """
    from src.core import flags

    seen = []
    inner = flags._killed

    def record(name):
        seen.append(name)
        return inner(name)

    monkeypatch.setattr(flags, "_killed", record)
    with patch("src.app_revoke.load_rows", return_value=LoadedRows([], [], [], False)):
        result = lambda_handler(dict(EVENT), _ctx())
    assert result == {"statusCode": 200, "body": "disabled"}
    assert "revoke.expiry_sweep" in seen and "revoke.expiry_sweep_auto_revoke" in seen
