from unittest.mock import patch

import boto3
import pytest
from moto import mock_aws

from src.api import keys
from src.api.scim import tokens


@pytest.fixture
def scim_tokens_table(monkeypatch):
    monkeypatch.setenv("SCIM_TOKENS_TABLE", "CloudAccess-ScimTokens")
    with mock_aws():
        boto3.resource("dynamodb", region_name="us-east-1").create_table(
            TableName="CloudAccess-ScimTokens",
            KeySchema=[{"AttributeName": "token_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "token_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        from src.services import dynamo

        dynamo.reset_dynamodb()
        yield
        dynamo.reset_dynamodb()


@pytest.fixture(autouse=True)
def stub_audit():
    with patch("src.api.scim.tokens.emit") as mock:
        yield mock


class TestParsePrefixedKey:
    """The Phase 5 delta: one parameterized parse, two prefixes, same rules."""

    def test_parses_a_scim_token(self):
        assert keys.parse_prefixed_key("scim_0000111122223333_the-secret", "scim") == ("0000111122223333", "the-secret")

    def test_secret_containing_underscores_stays_whole(self):
        assert keys.parse_prefixed_key("scim_0000111122223333_aa_bb", "scim") == ("0000111122223333", "aa_bb")

    def test_wrong_prefix_is_denied(self):
        assert keys.parse_prefixed_key("cab_0000111122223333_s", "scim") is None
        assert keys.parse_prefixed_key("scim_0000111122223333_s", "cab") is None

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "scim_",
            "scim_short_s",
            "scim_0123456789abcdeZ_s",
            "scim_0000111122223333_",
            "Bearer scim_0000111122223333_s",
            "0000111122223333_s",
            None,
            42,
        ],
    )
    def test_malformed_is_denied(self, bad):
        assert keys.parse_prefixed_key(bad, "scim") is None

    def test_original_parse_key_is_unchanged(self):
        """Regression fence: Phase 5's parse_key must keep its exact contract."""
        assert keys.parse_key("cab_0000111122223333_s") == ("0000111122223333", "s")
        assert keys.parse_key("scim_0000111122223333_s") is None


class TestGenerateScimToken:
    def test_format_is_scim_id_secret(self):
        generated = tokens.generate_scim_token()
        assert generated.full_token == f"scim_{generated.token_id}_{generated.secret}"

    def test_token_id_is_16_lowercase_hex(self):
        generated = tokens.generate_scim_token()
        assert len(generated.token_id) == 16
        assert all(c in "0123456789abcdef" for c in generated.token_id)

    def test_digest_matches_phase5_hashing_unchanged(self):
        generated = tokens.generate_scim_token()
        assert generated.hashed_secret == keys.hash_secret(generated.secret, generated.salt)

    def test_secret_is_never_inside_the_digest(self):
        generated = tokens.generate_scim_token()
        assert generated.secret not in generated.hashed_secret

    def test_tokens_are_unique(self):
        assert len({tokens.generate_scim_token().full_token for _ in range(50)}) == 50


class TestCreateAndAuthenticate:
    def test_create_returns_full_token_once_and_a_record_without_secrets(self, scim_tokens_table):
        record, full_token = tokens.create_scim_token(created_by="admin@acme.example")
        assert full_token.startswith("scim_")
        assert "hashed_secret" not in record
        assert "salt" not in record
        assert record["revoked"] is False
        assert record["token_id"] in full_token

    def test_authenticate_accepts_a_valid_token(self, scim_tokens_table):
        _, full_token = tokens.create_scim_token(created_by="admin@acme.example")
        record = tokens.authenticate_scim_token(full_token)
        assert record is not None
        assert record["token_id"]
        assert "hashed_secret" not in record

    def test_authenticate_rejects_a_tampered_secret(self, scim_tokens_table):
        record, _ = tokens.create_scim_token(created_by="admin@acme.example")
        assert tokens.authenticate_scim_token(f"scim_{record['token_id']}_wrong") is None

    def test_authenticate_rejects_a_v1_api_key(self, scim_tokens_table):
        """A /v1 `cab_` key must be unusable as a SCIM credential."""
        assert tokens.authenticate_scim_token("cab_0000111122223333_secret") is None

    def test_authenticate_rejects_a_revoked_token(self, scim_tokens_table):
        record, full_token = tokens.create_scim_token(created_by="admin@acme.example")
        assert tokens.revoke_scim_token(record["token_id"], revoked_by="admin@acme.example") is True
        assert tokens.authenticate_scim_token(full_token) is None

    def test_malformed_token_is_denied_without_a_dynamo_call(self, scim_tokens_table):
        with patch("src.api.scim.tokens._get_token") as mock_get:
            assert tokens.authenticate_scim_token("garbage") is None
            mock_get.assert_not_called()

    def test_creation_is_audited_without_the_secret(self, scim_tokens_table, stub_audit):
        _, full_token = tokens.create_scim_token(created_by="admin@acme.example")
        stub_audit.assert_called_once()
        args, kwargs = stub_audit.call_args
        assert args[0] == "scim.token_created"
        assert args[1] == "admin@acme.example"
        assert args[2] == "user"
        assert full_token not in str(kwargs)

    def test_revoke_is_idempotent_and_audited(self, scim_tokens_table, stub_audit):
        record, _ = tokens.create_scim_token(created_by="admin@acme.example")
        stub_audit.reset_mock()
        assert tokens.revoke_scim_token(record["token_id"], revoked_by="admin@acme.example") is True
        assert tokens.revoke_scim_token(record["token_id"], revoked_by="admin@acme.example") is False
        assert stub_audit.call_args_list[0].args[0] == "scim.token_revoked"

    def test_list_never_leaks_hash_or_salt(self, scim_tokens_table):
        tokens.create_scim_token(created_by="admin@acme.example")
        tokens.create_scim_token(created_by="admin@acme.example")
        listed = tokens.list_scim_tokens()
        assert len(listed) == 2
        for record in listed:
            assert "hashed_secret" not in record
            assert "salt" not in record
            assert {"token_id", "created_at", "created_by", "revoked"} <= set(record)
