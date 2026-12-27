"""The offboarding second pass is lane-generic: it revokes each live Google Cloud row by its own request id."""

import contextlib
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

from src.core import grants
from src.models.request import AccessRequest
from src.services import lane_deprovision
from tests.services.test_lane_deprovision import EMAIL, LIVE_ARN, _item, _read, world  # noqa: F401


def test_offboarding_second_pass_revokes_each_gcp_row_by_its_own_request_id(world):  # noqa: F811
    for request_id in ("r1", "r2"):
        world.put_item(
            Item=_item(
                request_id=request_id,
                cloud_provider="gcp",
                account_id="proj-a",
                permission="Writer",
                provider_permission_id="roles/writer",
                provider_principal_id="user:alice@example.com",
            )
        )
    rows = [AccessRequest.from_item(_read(world, rid)) for rid in ("r1", "r2")]
    event = {
        "action": lane_deprovision.SECOND_PASS_ACTION,
        "provider": "gcp",
        "email": EMAIL,
        "deprovisioned_at": datetime.now(timezone.utc).isoformat(),
    }
    with contextlib.ExitStack() as stack:
        stack.enter_context(patch.object(grants, "cancel_revocation_schedule"))
        stack.enter_context(patch.object(grants, "emit_access_ended"))
        stack.enter_context(patch.object(grants, "notify_reconciliation_operators", return_value=True))
        stack.enter_context(patch.object(grants.audit, "emit"))
        stack.enter_context(patch.object(grants.lane_cleanup, "schedule_followup_remove"))
        stack.enter_context(patch.object(grants, "get_provider"))
        execute = stack.enter_context(patch.object(grants, "execute_revoke_role", return_value={"success": True}))
        stack.enter_context(
            patch.object(lane_deprovision.lane_cleanup, "iter_lane_live_rows", return_value=(rows, True))
        )
        result = lane_deprovision.process_lane_deprovision_second_pass(
            event, client=MagicMock(), followup_target_arn=LIVE_ARN
        )

    assert result == {"revoked": 2, "skipped": 0, "failed": 0, "truncated": False}
    assert sorted(call.args[1].request_id for call in execute.call_args_list) == ["r1", "r2"]
