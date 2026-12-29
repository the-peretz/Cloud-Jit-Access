import pytest

from src.api.principal import (
    ApiPrincipal,
    current_principal,
    get_principal,
    principal_from_key_record,
    require_principal,
    set_principal,
)
from src.core.errors import NotAuthorized


class TestApiPrincipal:
    def test_key_principal_has_only_its_granted_scopes(self):
        principal = principal_from_key_record(
            {"key_id": "abc123", "owner_email": "agent@acme.example", "scopes": ["requests:create"]}
        )
        assert principal.actor == "abc123"
        assert principal.actor_type == "api_key"
        assert principal.email == "agent@acme.example"
        assert principal.has_scope("requests:create") is True
        assert principal.has_scope("approvals:write") is False
        assert principal.is_admin is False

    def test_admin_scoped_key_is_admin(self):
        principal = principal_from_key_record(
            {"key_id": "k", "owner_email": "a@acme.example", "scopes": ["approvals:write"]}
        )
        assert principal.is_admin is True

    def test_human_admin_holds_every_scope(self):
        principal = ApiPrincipal(
            actor="admin@acme.example",
            actor_type="user",
            email="admin@acme.example",
            scopes=frozenset(),
            is_admin=True,
        )
        assert principal.has_scope("audit:read") is True
        assert principal.has_scope("anything") is True

    def test_non_admin_user_without_scopes_denies(self):
        principal = ApiPrincipal(
            actor="u@acme.example",
            actor_type="user",
            email="u@acme.example",
            scopes=frozenset(),
            is_admin=False,
        )
        assert principal.has_scope("requests:read") is False


class TestContextVar:
    def test_default_is_none(self):
        assert get_principal() is None

    def test_set_and_reset(self):
        principal = ApiPrincipal("k", "api_key", "a@acme.example", frozenset({"requests:read"}), False)
        token = set_principal(principal)
        try:
            assert get_principal() is principal
            assert require_principal() is principal
        finally:
            current_principal.reset(token)
        assert get_principal() is None

    def test_require_principal_raises_when_unset(self):
        with pytest.raises(NotAuthorized):
            require_principal()


def test_a_key_record_can_never_carry_a_console_scope():
    p = principal_from_key_record(
        {"key_id": "a" * 16, "owner_email": "k@example.com", "scopes": ["requests:read", "console:rules:edit"]}
    )
    assert p.scopes == frozenset({"requests:read"})


def test_an_oauth_principal_never_reads_console_scopes_from_the_token_record():
    from src.api.principal import principal_from_oauth_token_record

    p = principal_from_oauth_token_record(
        {"email": "d@example.com", "first_party": True, "scopes": ["console:rules:edit"]}, admin_emails=[]
    )
    assert not any(s.startswith("console:") for s in p.scopes)


def test_the_api_principal_keeps_the_signed_scopes():
    from src.api import auth

    token = current_principal.set(
        ApiPrincipal(
            actor="d@example.com",
            actor_type="oauth_user",
            email="d@example.com",
            scopes=frozenset({"requests:read", "console:rules:read"}),
            is_admin=False,
            first_party=True,
        )
    )
    try:
        assert auth._principal_from_api_key_context().scopes == {"requests:read", "console:rules:read"}
    finally:
        current_principal.reset(token)


class TestOauthPrincipalClientId:
    def test_oauth_principal_carries_the_tokens_client_id(self):
        from src.api.principal import principal_from_oauth_token_record
        from src.security.web_ingress import WebIdentity

        record = {"email": "person@example.test", "client_id": "mcpc_abc", "session_id": "s1"}
        principal = principal_from_oauth_token_record(record, admin_emails=[])
        assert principal.client_id == "mcpc_abc"
        assert WebIdentity.from_principal(principal).client_id == "mcpc_abc"

    def test_a_key_principal_has_no_client_id(self):
        principal = principal_from_key_record({"key_id": "k", "owner_email": "a@example.test", "scopes": []})
        assert principal.client_id == ""
