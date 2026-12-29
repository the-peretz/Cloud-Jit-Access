"""Request model for creating an API key (pydantic only, no first-party imports)."""

from __future__ import annotations

from pydantic import BaseModel, field_validator


class ApiKeyCreateRequest(BaseModel):
    owner_email: str
    scopes: list[str]

    @field_validator("owner_email")
    @classmethod
    def _looks_like_an_email(cls, value: str) -> str:
        # email_validator (pydantic.EmailStr's backing library) is not a
        # project dependency; key_store.create_api_key already enforces
        # "@" in owner_email server-side, so this is a cheap early check,
        # not the authoritative one.
        candidate = value.strip() if isinstance(value, str) else ""
        if not candidate or "@" not in candidate:
            raise ValueError("owner_email must be an email address")
        return candidate
