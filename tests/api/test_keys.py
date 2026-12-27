import pytest

from src.api import keys


class TestGenerateKey:
    def test_full_key_format_is_cab_keyid_secret(self):
        generated = keys.generate_key()
        assert generated.full_key == f"cab_{generated.key_id}_{generated.secret}"
        assert generated.full_key.startswith("cab_")

    def test_key_id_is_16_lowercase_hex_chars(self):
        generated = keys.generate_key()
        assert len(generated.key_id) == 16
        assert all(c in "0123456789abcdef" for c in generated.key_id)

    def test_secret_is_high_entropy(self):
        generated = keys.generate_key()
        # token_urlsafe(32) -> 43 chars of base64url, ~256 bits
        assert len(generated.secret) >= 40

    def test_keys_are_unique(self):
        assert len({keys.generate_key().full_key for _ in range(50)}) == 50

    def test_salt_is_32_hex_chars_and_unique_per_key(self):
        first, second = keys.generate_key(), keys.generate_key()
        assert len(first.salt) == 32
        assert first.salt != second.salt

    def test_hashed_secret_matches_hash_of_secret_and_salt(self):
        generated = keys.generate_key()
        assert generated.hashed_secret == keys.hash_secret(generated.secret, generated.salt)

    def test_hashed_secret_never_contains_the_secret(self):
        generated = keys.generate_key()
        assert generated.secret not in generated.hashed_secret


class TestHashRoundtrip:
    def test_verify_accepts_the_correct_secret(self):
        generated = keys.generate_key()
        assert keys.verify_secret(generated.secret, generated.salt, generated.hashed_secret) is True

    def test_verify_rejects_a_wrong_secret(self):
        generated = keys.generate_key()
        assert keys.verify_secret("wrong-secret", generated.salt, generated.hashed_secret) is False

    def test_same_secret_different_salt_yields_different_digest(self):
        first, second = keys.generate_key(), keys.generate_key()
        assert keys.hash_secret("same", first.salt) != keys.hash_secret("same", second.salt)

    def test_digest_is_64_hex_chars_sha256(self):
        digest = keys.hash_secret("abc", "00" * 16)
        assert len(digest) == 64
        assert all(c in "0123456789abcdef" for c in digest)

    def test_verify_is_false_on_empty_or_none_inputs(self):
        generated = keys.generate_key()
        assert keys.verify_secret("", generated.salt, generated.hashed_secret) is False
        assert keys.verify_secret(generated.secret, "", generated.hashed_secret) is False
        assert keys.verify_secret(generated.secret, generated.salt, "") is False


class TestParseKey:
    def test_parses_a_generated_key(self):
        generated = keys.generate_key()
        assert keys.parse_key(generated.full_key) == (generated.key_id, generated.secret)

    def test_secret_containing_underscore_is_preserved(self):
        # token_urlsafe may emit '_'; split must be bounded so the secret stays whole.
        assert keys.parse_key("cab_0123456789abcdef_aa_bb_cc") == ("0123456789abcdef", "aa_bb_cc")

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "cab_",
            "cab_onlyid",
            "nope_0123456789abcdef_secret",
            "cab_SHORT_secret",
            "cab_0123456789abcdeZ_secret",
            "cab_0123456789abcdef_",
            "0123456789abcdef_secret",
            "Bearer cab_0123456789abcdef_secret",
        ],
    )
    def test_malformed_keys_return_none(self, bad):
        assert keys.parse_key(bad) is None

    def test_non_string_returns_none(self):
        assert keys.parse_key(None) is None


class TestValidateScopes:
    def test_accepts_known_scopes_sorted_and_deduped(self):
        assert keys.validate_scopes(["requests:read", "requests:create", "requests:read"]) == [
            "requests:create",
            "requests:read",
        ]

    def test_rejects_unknown_scope(self):
        with pytest.raises(ValueError, match="unknown scope"):
            keys.validate_scopes(["requests:read", "database:drop"])

    def test_rejects_empty(self):
        with pytest.raises(ValueError, match="at least one scope"):
            keys.validate_scopes([])

    def test_scope_set_is_exactly_the_five_documented_scopes(self):
        """A SET-EQUALITY PIN, so adding a scope is a deliberate act.

        ``config:write`` joined the four in the api-key authoring slice: it
        authorizes AUTHORING platform configuration (the ruleset, the
        auto-approve workflows, the global toggle) and is deliberately distinct
        from ``approvals:write``, which authorizes APPROVING requests. A key
        holding only the latter cannot rewrite the policy its approvals are
        judged against -- see ``src/security/admin_gate.py::require_admin``.
        """
        assert keys.SCOPES == frozenset(
            {"requests:create", "requests:read", "approvals:write", "audit:read", "config:write"}
        )
