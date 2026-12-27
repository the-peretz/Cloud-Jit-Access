import pytest
from botocore.exceptions import ClientError

from src.core.provider_registry import get
from src.services.providers.aws import AWSProvider


@pytest.mark.parametrize("provider_id", ["aws", "aws-gov"])
@pytest.mark.parametrize(
    "code,expected",
    [("ConflictException", False), ("ResourceNotFoundException", True)],
    ids=["conflict", "not-found"],
)
def test_conflict_on_delete_is_a_failure_while_not_found_is_success(provider_id, code, expected, monkeypatch):
    provider = AWSProvider(get(provider_id))
    monkeypatch.setattr(provider, "_get_instance_arn", lambda: "instance")
    client = type("Client", (), {})()

    def delete(**_kwargs):
        raise ClientError({"Error": {"Code": code, "Message": "synthetic"}}, "DeleteAccountAssignment")

    client.delete_account_assignment = delete
    monkeypatch.setattr(provider, "_get_sso_admin_client", lambda: client)
    result = provider.revoke_role(
        "person@example.com", "123", "ReadOnly", provider_principal_id="u", provider_permission_id="p"
    )
    assert result["success"] is expected
    if not expected:
        assert result["error_code"] == "ConflictException"
