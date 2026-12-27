"""The approve path routes its provider CREATE and VERIFY calls through
src.services.grant_execution (2026-09-01 minimal public-exposure reduction,
spec step 3).

These tests pin the SEAM, not the approval engine -- tests/test_actions.py and
tests/core/ already cover the engine, and their continuing to pass with the
flag off is the real regression gate for "response shapes unchanged".
"""

from types import SimpleNamespace
from unittest.mock import patch

from src.core import approvals
from src.services import grant_reconciliation


def test_the_create_path_calls_the_seam_not_the_provider_directly():
    """approvals must not reference provider.assign_role any more -- the seam
    decides direct-vs-worker, so a direct call here would bypass the flag."""
    source = (approvals.__file__,)
    text = open(source[0]).read()

    assert "execute_assign_role" in text
    assert "provider.assign_role(" not in text


def test_verify_provider_assignment_calls_the_seam_not_the_provider_directly():
    text = open(grant_reconciliation.__file__).read()

    assert "execute_verify_role_assignment" in text
    # The direct getattr(provider, "verify_role_assignment") probe now lives in
    # the seam, so grant_reconciliation must no longer do it itself.
    assert 'getattr(provider, "verify_role_assignment"' not in text


def test_verify_maps_a_seam_none_to_not_checked():
    request = SimpleNamespace(
        request_id="req-1",
        cloud_provider="aws",
        account_id="900000001004",
        provider_principal_id="pid-1",
        provider_permission_id="perm-1",
    )
    with (
        patch("src.services.grant_reconciliation.verification_enabled", return_value=True),
        patch(
            "src.services.grant_reconciliation.execute_verify_role_assignment",
            return_value=None,
        ),
    ):
        assert grant_reconciliation.verify_provider_assignment(request, SimpleNamespace()) is None


def test_verify_maps_a_seam_exception_to_not_checked():
    """A worker outage must never demote a healthy grant: the pre-seam code
    returned None on any verify exception, and that must not change."""
    request = SimpleNamespace(
        request_id="req-1",
        cloud_provider="aws",
        account_id="900000001004",
        provider_principal_id="pid-1",
        provider_permission_id="perm-1",
    )
    with (
        patch("src.services.grant_reconciliation.verification_enabled", return_value=True),
        patch(
            "src.services.grant_reconciliation.execute_verify_role_assignment",
            side_effect=RuntimeError("worker down"),
        ),
    ):
        assert grant_reconciliation.verify_provider_assignment(request, SimpleNamespace()) is None


def test_verify_still_returns_false_when_the_provider_says_not_listed():
    request = SimpleNamespace(
        request_id="req-1",
        cloud_provider="aws",
        account_id="900000001004",
        provider_principal_id="pid-1",
        provider_permission_id="perm-1",
    )
    with (
        patch("src.services.grant_reconciliation.verification_enabled", return_value=True),
        patch(
            "src.services.grant_reconciliation.execute_verify_role_assignment",
            return_value={"verified": False},
        ),
    ):
        assert grant_reconciliation.verify_provider_assignment(request, SimpleNamespace()) is False
