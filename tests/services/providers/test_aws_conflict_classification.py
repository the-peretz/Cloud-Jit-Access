"""create_account_assignment ConflictException is TAGGED, never reclassified.

The adapter does not decide what the conflict means -- it cannot: AWS documents
ConflictException generically ("a conflict with a previous successful write").
core.approvals decides, from our own state (Task 4). The result stays
`pending` with no operation id, exactly as before, so every consumer that
does not read `error_code` is byte-identical."""

from unittest.mock import MagicMock

import pytest
from botocore.exceptions import ClientError

from src.core.provider_registry import get
from src.services.providers.aws import AWSProvider


def _client_error(code):
    return ClientError(
        {"Error": {"Code": code, "Message": "There is a conflicting operation in process."}}, "CreateAccountAssignment"
    )


def _assign(provider_id, monkeypatch, error):
    provider = AWSProvider(get(provider_id))
    sso = MagicMock()
    sso.create_account_assignment.side_effect = error
    monkeypatch.setattr(provider, "_get_instance_arn", lambda: "arn:aws:sso:::instance/ssoins-1")
    monkeypatch.setattr(provider, "_get_sso_admin_client", lambda: sso)
    return provider.assign_role(
        "joel@acme.example",
        "900000001003",
        "DevAdministratorAccess",
        provider_principal_id="user-1",
        provider_permission_id="arn:ps",
    )


@pytest.mark.parametrize("provider_id", ["aws", "aws-gov"])
def test_conflict_is_pending_and_tagged(provider_id, monkeypatch):
    result = _assign(provider_id, monkeypatch, _client_error("ConflictException"))
    assert result == {"status": "pending", "success": False, "error": None, "error_code": "ConflictException"}


@pytest.mark.parametrize("code", ["ThrottlingException", "InternalServerException"])
def test_other_ambiguous_codes_are_unchanged(code, monkeypatch):
    result = _assign("aws", monkeypatch, _client_error(code))
    assert result == {"status": "pending", "success": False, "error": None}


def test_the_tag_survives_the_grant_worker_envelope(monkeypatch):
    """The worker returns provider results verbatim; no worker change needed."""
    import src.app_grant_worker as worker

    request = MagicMock(
        status="processing",
        processing_attempt_id="a1",
        grant_expiry_due_at=None,
        cloud_provider="aws",
        sandbox_lease_id=None,
    )
    provider = MagicMock()
    provider.assign_role.return_value = {
        "status": "pending",
        "success": False,
        "error": None,
        "error_code": "ConflictException",
    }
    monkeypatch.setattr(worker, "_load_request", lambda _rid: request)
    monkeypatch.setattr(worker, "is_grant_tombstoned", lambda _rid: False)
    monkeypatch.setattr(worker, "require_provider_enabled", lambda *_a: None)
    monkeypatch.setattr(worker, "get_provider", lambda _p: provider)
    monkeypatch.setattr(worker, "_snapshot_kwargs", lambda _r: {})
    envelope = worker._handle_create("req-b", "a1")
    assert envelope["result"]["error_code"] == "ConflictException"
