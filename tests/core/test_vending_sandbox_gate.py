# ruff: noqa: F811  -- fixtures imported from the vend suite are re-bound as test arguments
"""Task 5: agent-session vending refuses a sandbox pool account.

``_vend_aws`` is the dispatch target for ``aws`` (and, bound to its own entry,
``aws-gov``, which the gate ignores). The gate runs before anything is minted:
no STS client is built, no credential is returned. ``app_vend`` already maps any
exception out of ``vend`` to ``internal_error``, so re-raising fails closed.
"""

from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest

from src.core import vending
from src.core.errors import PolicyViolation, Transient
from src.core.vending import VendRefused, vend
from tests.core.test_vending import (  # noqa: F401 -- fixtures + helpers shared with the vend suite
    ACCOUNT_ID,
    OWNER_EMAIL,
    REQUEST_ID,
    VALID_POLICY,
    VALID_POLICY_SHA256,
    _reset_module_state,
    _valid_row,
    stub_external_id,
    stub_row,
    stub_sts_success,
    stub_tombstone,
)

POOL_ROW = {"account_id": ACCOUNT_ID, "cloud_provider": "aws", "sandbox_pool": True}


@pytest.fixture(autouse=True)
def _stub_sandbox_pool_read():
    """Override the suite-wide stub (tests/conftest.py): the real gate runs here.

    A pool account has no lease here, so it stays refused as "not leased"."""
    with patch("src.services.sandbox_lease_store.current_lease_for_account", return_value=None):
        yield


def _vend_aws_kwargs():
    return dict(
        account_id=ACCOUNT_ID,
        policy_json=VALID_POLICY,
        policy_sha256=VALID_POLICY_SHA256,
        duration_seconds=900,
        request_id=REQUEST_ID,
        requester_ref="ref",
        external_id="ext",
    )


def test_vend_aws_refuses_pool_account(stub_sts_success):
    fake_boto3, fake_sts = stub_sts_success
    with patch("src.services.dynamo.get_account", return_value=POOL_ROW):
        with pytest.raises(PolicyViolation, match="sandbox_not_leased"):
            vending._vend_aws(**_vend_aws_kwargs())

    fake_boto3.client.assert_not_called()
    fake_sts.assume_role.assert_not_called()


def test_vend_aws_refuses_with_transient_when_the_row_cannot_be_read(stub_sts_success):
    fake_boto3, fake_sts = stub_sts_success
    with patch("src.services.dynamo.get_account", side_effect=RuntimeError("throttled")):
        with pytest.raises(Transient):
            vending._vend_aws(**_vend_aws_kwargs())

    fake_boto3.client.assert_not_called()


def test_vend_refuses_a_pool_account_through_the_dispatch_and_mints_nothing(
    stub_row, stub_tombstone, stub_external_id, stub_sts_success
):
    fake_boto3, fake_sts = stub_sts_success
    stub_row.return_value = _valid_row()
    with patch("src.services.dynamo.get_account", return_value=POOL_ROW):
        with pytest.raises(PolicyViolation):
            vend(REQUEST_ID, OWNER_EMAIL)

    fake_sts.assume_role.assert_not_called()


def test_vend_still_mints_for_a_normal_aws_account(stub_row, stub_tombstone, stub_external_id, stub_sts_success):
    stub_row.return_value = _valid_row()
    with patch("src.services.dynamo.get_account", return_value={"account_id": ACCOUNT_ID, "cloud_provider": "aws"}):
        result = vend(REQUEST_ID, OWNER_EMAIL)

    assert result["access_key_id"] == "AKIAFAKEACCESSKEY01"


def test_aws_gov_is_never_gated_by_the_vend_dispatch():
    entry = vending.get("aws-gov")
    with (
        patch("src.services.dynamo.get_account") as read,
        patch.object(vending, "_assume_with_policy", side_effect=RuntimeError("stop")),
    ):
        with pytest.raises(RuntimeError, match="stop"):
            vending._vend_aws(entry=entry, **_vend_aws_kwargs())

    read.assert_not_called()


# --- Plan 2 Task 2: credentials end no later than the lease ------------------------------------


def _lease(lease_id="L1", *, ends_in=timedelta(hours=2), status="active"):
    return {
        "lease_id": lease_id,
        "account_id": ACCOUNT_ID,
        "status": status,
        "expires_at": (datetime.now(UTC) + ends_in).isoformat(timespec="microseconds"),
    }


def _leased(lease):
    return (
        patch("src.services.dynamo.get_account", return_value=POOL_ROW),
        patch("src.services.sandbox_lease_store.current_lease_for_account", return_value=lease),
    )


def test_vend_aws_clamps_the_sts_session_to_the_lease_end(stub_sts_success):
    fake_boto3, fake_sts = stub_sts_success
    account, lease = _leased(_lease(ends_in=timedelta(hours=2)))
    with account, lease:
        result = vending._vend_aws(**{**_vend_aws_kwargs(), "duration_seconds": 4 * 3600, "bound_lease_id": "L1"})

    duration = fake_sts.assume_role.call_args.kwargs["DurationSeconds"]
    assert 7000 <= duration <= 7200
    assert result["access_key_id"] == "AKIAFAKEACCESSKEY01"


def test_vend_aws_keeps_a_shorter_requested_duration(stub_sts_success):
    fake_boto3, fake_sts = stub_sts_success
    account, lease = _leased(_lease(ends_in=timedelta(hours=2)))
    with account, lease:
        vending._vend_aws(**{**_vend_aws_kwargs(), "duration_seconds": 1800, "bound_lease_id": "L1"})

    assert fake_sts.assume_role.call_args.kwargs["DurationSeconds"] == 1800


def test_vend_aws_refuses_when_too_little_lease_is_left_for_an_sts_session(stub_sts_success):
    """STS refuses sessions under 900 s; clamping below that is impossible, so it refuses."""
    fake_boto3, fake_sts = stub_sts_success
    account, lease = _leased(_lease(ends_in=timedelta(seconds=300)))
    with account, lease:
        with pytest.raises(VendRefused) as exc:
            vending._vend_aws(**{**_vend_aws_kwargs(), "bound_lease_id": "L1"})

    assert exc.value.code == "grant_nearly_expired"
    fake_sts.assume_role.assert_not_called()


def test_vend_aws_refuses_a_lease_swap_after_the_row_was_bound(stub_sts_success):
    fake_boto3, fake_sts = stub_sts_success
    account, lease = _leased(_lease("L2"))
    with account, lease:
        with pytest.raises(PolicyViolation, match="sandbox_not_leased"):
            vending._vend_aws(**{**_vend_aws_kwargs(), "bound_lease_id": "L1"})

    fake_sts.assume_role.assert_not_called()


def test_vend_aws_allows_the_lease_the_row_is_bound_to(stub_sts_success):
    fake_boto3, fake_sts = stub_sts_success
    account, lease = _leased(_lease("L1"))
    with account, lease:
        vending._vend_aws(**{**_vend_aws_kwargs(), "bound_lease_id": "L1"})

    fake_sts.assume_role.assert_called_once()


def test_vend_aws_clamp_read_error_never_falls_back_to_the_uncapped_duration(stub_sts_success):
    """The gate's read succeeds, the clamp's read fails: the credential is refused, not minted uncapped."""
    fake_boto3, fake_sts = stub_sts_success
    reads = iter([_lease(), RuntimeError("throttled")])

    def read(*_a, **_k):
        value = next(reads)
        if isinstance(value, Exception):
            raise value
        return value

    with (
        patch("src.services.dynamo.get_account", return_value=POOL_ROW),
        patch("src.services.sandbox_lease_store.current_lease_for_account", side_effect=read),
    ):
        with pytest.raises(Transient):
            vending._vend_aws(**{**_vend_aws_kwargs(), "bound_lease_id": "L1"})

    fake_sts.assume_role.assert_not_called()


def test_vend_passes_the_rows_lease_binding_to_the_aws_target(
    stub_row, stub_tombstone, stub_external_id, stub_sts_success
):
    row = _valid_row()
    row.sandbox_lease_id = "L1"
    stub_row.return_value = row
    account, lease = _leased(_lease("L2"))
    with account, lease:
        with pytest.raises(PolicyViolation):
            vend(REQUEST_ID, OWNER_EMAIL)


# --- the vend path mirrors the grant worker: the current lease id must EQUAL the row's stamp ------


def test_vend_aws_refuses_an_unstamped_row_on_a_leased_account(stub_sts_success):
    fake_boto3, fake_sts = stub_sts_success
    account, lease = _leased(_lease("L1"))
    with account, lease:
        with pytest.raises(PolicyViolation, match="^sandbox_not_leased: "):
            vending._vend_aws(**_vend_aws_kwargs())  # bound_lease_id defaults to None

    fake_sts.assume_role.assert_not_called()


def test_vend_aws_refuses_a_stamped_row_once_the_account_is_not_leased(stub_sts_success):
    """Both the pool account with no open lease (gate refuses) and a row stamped for an account that left the pool."""
    fake_boto3, fake_sts = stub_sts_success
    with patch("src.services.dynamo.get_account", return_value=POOL_ROW):
        with patch("src.services.sandbox_lease_store.current_lease_for_account", return_value=None):
            with pytest.raises(PolicyViolation, match="^sandbox_not_leased: "):
                vending._vend_aws(**{**_vend_aws_kwargs(), "bound_lease_id": "L1"})
    with patch("src.services.dynamo.get_account", return_value={"account_id": ACCOUNT_ID, "cloud_provider": "aws"}):
        with pytest.raises(PolicyViolation, match="^sandbox_not_leased: "):
            vending._vend_aws(**{**_vend_aws_kwargs(), "bound_lease_id": "L1"})

    fake_sts.assume_role.assert_not_called()


def test_vend_aws_non_pool_account_is_unchanged_and_reads_no_lease(stub_sts_success):
    fake_boto3, fake_sts = stub_sts_success
    with (
        patch("src.services.dynamo.get_account", return_value={"account_id": ACCOUNT_ID, "cloud_provider": "aws"}),
        patch("src.services.sandbox_lease_store.current_lease_for_account") as lease_read,
    ):
        vending._vend_aws(**{**_vend_aws_kwargs(), "duration_seconds": 3600})

    lease_read.assert_not_called()
    assert fake_sts.assume_role.call_args.kwargs["DurationSeconds"] == 3600


def test_vend_with_a_matching_stamp_mints_with_the_session_clamped_to_the_lease_end(
    stub_row, stub_tombstone, stub_external_id, stub_sts_success
):
    fake_boto3, fake_sts = stub_sts_success
    row = _valid_row()
    row.sandbox_lease_id = "L1"
    stub_row.return_value = row
    account, lease = _leased(_lease("L1", ends_in=timedelta(minutes=20)))
    with account, lease:
        result = vend(REQUEST_ID, OWNER_EMAIL)

    assert result["access_key_id"] == "AKIAFAKEACCESSKEY01"
    assert 900 <= fake_sts.assume_role.call_args.kwargs["DurationSeconds"] <= 1200


def test_vend_refuses_an_unstamped_agent_row_on_a_leased_account(
    stub_row, stub_tombstone, stub_external_id, stub_sts_success
):
    fake_boto3, fake_sts = stub_sts_success
    stub_row.return_value = _valid_row()  # no stamp
    account, lease = _leased(_lease("L1"))
    with account, lease:
        with pytest.raises(PolicyViolation):
            vend(REQUEST_ID, OWNER_EMAIL)

    fake_sts.assume_role.assert_not_called()
