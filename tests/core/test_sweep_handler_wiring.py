import json

import pytest
from botocore.exceptions import ClientError
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

from src.app_revoke import _coverage_guarded, _sweep_deps, _verify_for_sweep, _verify_guarded, lambda_handler
from src.core.grant_coverage import Coverage
from src.services.grant_invariants import LoadedRows
from src.services.ops_notify import OPERATOR_MESSAGES
from tests.support.grant_invariant_rows import CASEY, NOW_COVERED, ROBIN

EVENT = {"action": "sweep_grant_invariants"}


def _expired(request_id, base):
    return replace(
        base,
        request_id=request_id,
        status="expired",
        # The handler reads the real clock, so D5's window is anchored to now, not to a fixed date.
        resolved_at=(datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat(),
    )


def _run(expiry_sweep_flag_state, rows, *, verify_side_effect=None, classify_side_effect=None):
    notify = MagicMock(return_value=True)
    with (
        patch("src.app_revoke.load_rows", return_value=rows),
        patch("src.app_revoke.revocation_schedule_exists", return_value=True),
        patch("src.app_revoke.mark_invariant_alerted", return_value=True) as mark,
        patch("src.app_revoke.notify_reconciliation_operators", notify),
        patch("src.app_revoke._get_slack_client", return_value=MagicMock()),
        patch("src.app_revoke._verify_for_sweep", side_effect=verify_side_effect, return_value=True),
        patch(
            "src.app_revoke.classify_coverage",
            side_effect=classify_side_effect,
            return_value=Coverage("uncovered", None),
        ),
    ):
        result = lambda_handler(dict(EVENT), MagicMock())
    return result, notify, mark


@pytest.mark.parametrize("expiry_sweep_flag_state", ["on"], indirect=True)
def test_the_handler_result_is_json_serialisable(expiry_sweep_flag_state):
    rows = LoadedRows([ROBIN], [], [], False)

    result, notify, _ = _run(expiry_sweep_flag_state, rows)

    assert result == {"statusCode": 200, "body": "ok", "findings": 1, "alerted": 1, "truncated": False}
    assert json.loads(json.dumps(result)) == result
    notify.assert_called_once()


RAISED = [
    pytest.param(RuntimeError("sso unavailable"), id="runtime"),
    pytest.param(
        ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow down"}}, "ListAccountAssignments"),
        id="client_error",
    ),
]


@pytest.mark.parametrize("expiry_sweep_flag_state", ["on"], indirect=True)
@pytest.mark.parametrize("raised", RAISED)
def test_a_raising_verify_skips_only_that_row(expiry_sweep_flag_state, raised):
    bad = _expired("bad00001", CASEY)
    good = _expired("good0001", CASEY)

    def verify(row):
        if row.request_id == "bad00001":
            raise raised
        return True

    result, notify, _ = _run(
        expiry_sweep_flag_state,
        LoadedRows([], [], [bad, good], False),
        verify_side_effect=verify,
    )

    assert result["findings"] == 1
    assert result["alerted"] == 1
    detail = notify.call_args.kwargs["detail"]
    assert "request=good0001" in detail and "request=bad00001" not in detail


@pytest.mark.parametrize("expiry_sweep_flag_state", ["on"], indirect=True)
@pytest.mark.parametrize("raised", RAISED)
def test_a_raising_coverage_is_reported_as_unknown_not_uncovered(expiry_sweep_flag_state, raised):
    row = _expired("cov00001", CASEY)

    result, notify, _ = _run(
        expiry_sweep_flag_state,
        LoadedRows([], [], [row], False),
        classify_side_effect=raised,
    )

    assert result["findings"] == 1
    assert "coverage=coverage_unknown" in notify.call_args.kwargs["detail"]


def _aws_row(provider="aws"):
    return replace(CASEY, cloud_provider=provider)


@pytest.mark.parametrize(
    ("row", "enabled", "verdict", "expected"),
    [
        (_aws_row("aws"), True, {"verified": True}, True),
        (_aws_row("aws-gov"), True, {"verified": False}, False),
        (_aws_row("aws"), True, {"verified": None}, None),
        (_aws_row("aws"), True, {"verified": 1}, None),
        (_aws_row("aws"), False, {"verified": True}, None),
        (_aws_row("tencent"), True, {"verified": True}, None),
        (replace(_aws_row("aws"), provider_permission_id=None), True, {"verified": True}, None),
    ],
    ids=[
        "aws_true",
        "aws_gov_false",
        "unknown_is_none",
        "truthy_non_bool",
        "verification_off",
        "non_aws",
        "no_snapshot",
    ],
)
def test_verify_for_sweep_maps_only_a_boolean_on_the_aws_family(row, enabled, verdict, expected):
    provider = MagicMock()
    provider.verify_role_assignment.return_value = verdict
    with (
        patch("src.app_revoke.verification_enabled", return_value=enabled),
        patch("src.app_revoke.get_provider", return_value=provider),
    ):
        assert _verify_for_sweep(row) is expected


def test_verify_for_sweep_turns_a_raising_provider_into_none():
    provider = MagicMock()
    provider.verify_role_assignment.side_effect = RuntimeError("iam denied")
    with (
        patch("src.app_revoke.verification_enabled", return_value=True),
        patch("src.app_revoke.get_provider", return_value=provider),
    ):
        assert _verify_for_sweep(_aws_row("aws")) is None


def test_sweep_deps_are_wired_to_the_intended_callables():
    """Handler-level tests replace every dep wholesale, so a swapped dep (e.g. sibling=lambda r: None) passes them all."""
    import dataclasses

    from src.core.grant_coverage import transient_identical_sibling
    from src.services.dynamo import mark_invariant_alerted
    from src.services.grant_invariants import SweepDeps, load_rows
    from src.services.scheduler import revocation_schedule_exists

    ctx = MagicMock()
    deps = _sweep_deps(NOW_COVERED, ctx)
    assert deps.now == NOW_COVERED
    assert deps.load is load_rows
    assert deps.schedule_exists is revocation_schedule_exists
    assert deps.verify is _verify_guarded
    assert deps.coverage is _coverage_guarded
    assert deps.sibling is transient_identical_sibling
    assert deps.mark_alerted is mark_invariant_alerted
    assert deps.act is {f.name: f.default for f in dataclasses.fields(SweepDeps)}["act"]
    assert deps.auto_enabled is False
    from src.services.dynamo import claim_sweep_redrive

    assert deps.claim_redrive is claim_sweep_redrive
    assert deps.remaining_ms == ctx.get_remaining_time_in_millis


def test_sweep_deps_run_expiry_is_the_sweep_origin_of_the_scheduled_path():
    ctx = MagicMock()
    with patch("src.app_revoke.run_scheduled_expiry", return_value={"statusCode": 200}) as run:
        _sweep_deps(NOW_COVERED, ctx).run_expiry({"request_id": "r"})
    run.assert_called_once_with({"request_id": "r"}, ctx, origin="sweep")


def test_sweep_deps_bind_auto_expire_only_when_auto_is_on():
    from src.services.grant_invariants import _no_action

    ctx = MagicMock()
    assert _sweep_deps(NOW_COVERED, ctx, auto=False).act is _no_action
    on = _sweep_deps(NOW_COVERED, ctx, auto=True)
    assert on.auto_enabled is True and on.act is not _no_action


def test_sweep_notify_dep_sends_the_grant_invariant_message_through_the_real_sender():
    """The reason is what selects the channel text; a swapped reason sends another alarm's message."""
    client = MagicMock()
    with (
        patch("src.app_revoke._get_slack_client", return_value=client),
        patch("src.services.ops_notify._notify_ops", return_value=True) as sender,
    ):
        assert _sweep_deps(NOW_COVERED, MagicMock()).notify("row a0000001 detail") is True
    sender.assert_called_once_with(
        client,
        OPERATOR_MESSAGES["grant_invariant_violation"],
        admin_text="row a0000001 detail",
    )
