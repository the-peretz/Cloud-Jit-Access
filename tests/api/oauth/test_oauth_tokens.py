import base64
import hashlib

import pytest

from src.api import keys
from src.api.oauth import tokens


class TestGenerateCredential:
    def test_full_value_format_is_prefix_id_secret(self):
        generated = tokens.generate_credential(tokens.ACCESS_PREFIX)
        assert generated.full_value == (f"mat_{generated.credential_id}_{generated.secret}")

    def test_credential_id_is_16_lowercase_hex_chars(self):
        generated = tokens.generate_credential(tokens.REFRESH_PREFIX)
        assert len(generated.credential_id) == 16
        assert all(c in "0123456789abcdef" for c in generated.credential_id)

    def test_secret_is_high_entropy(self):
        generated = tokens.generate_credential(tokens.ACCESS_PREFIX)
        assert len(generated.secret) >= 40

    def test_hash_reuses_the_phase5_helper_exactly(self):
        generated = tokens.generate_credential(tokens.ACCESS_PREFIX)
        assert generated.hashed_secret == keys.hash_secret(generated.secret, generated.salt)

    def test_salt_is_32_hex_chars_and_unique(self):
        first = tokens.generate_credential(tokens.ACCESS_PREFIX)
        second = tokens.generate_credential(tokens.ACCESS_PREFIX)
        assert len(first.salt) == 32
        assert first.salt != second.salt

    def test_credentials_are_unique(self):
        made = {tokens.generate_credential(tokens.ACCESS_PREFIX).full_value for _ in range(50)}
        assert len(made) == 50

    def test_hashed_secret_never_contains_the_secret(self):
        generated = tokens.generate_credential(tokens.REFRESH_PREFIX)
        assert generated.secret not in generated.hashed_secret


class TestParseCredential:
    def test_parses_its_own_output(self):
        generated = tokens.generate_credential(tokens.ACCESS_PREFIX)
        assert tokens.parse_credential(generated.full_value, tokens.ACCESS_PREFIX) == (
            generated.credential_id,
            generated.secret,
        )

    def test_access_prefix_does_not_parse_as_refresh(self):
        """An mrt_ presented as an access token must not resolve. This is the
        structural half of the 'mrt_ as access token is rejected' guarantee."""
        refresh = tokens.generate_credential(tokens.REFRESH_PREFIX)
        assert tokens.parse_credential(refresh.full_value, tokens.ACCESS_PREFIX) is None

    def test_cab_key_does_not_parse_as_an_access_token(self):
        cab = keys.generate_key()
        assert tokens.parse_credential(cab.full_key, tokens.ACCESS_PREFIX) is None

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "mat_",
            "mat_onlyid",
            "mat_SHORT_secret",
            "mat_0123456789abcdeZ_secret",
            "mat_0123456789abcdef_",
            "0123456789abcdef_secret",
            "Bearer mat_0123456789abcdef_secret",
        ],
    )
    def test_malformed_returns_none(self, bad):
        assert tokens.parse_credential(bad, tokens.ACCESS_PREFIX) is None

    def test_non_string_returns_none(self):
        assert tokens.parse_credential(None, tokens.ACCESS_PREFIX) is None

    def test_secret_containing_underscore_survives(self):
        assert tokens.parse_credential("mat_0123456789abcdef_aa_bb_cc", tokens.ACCESS_PREFIX) == (
            "0123456789abcdef",
            "aa_bb_cc",
        )


class TestClientId:
    def test_client_id_format(self):
        client_id = tokens.generate_client_id()
        assert client_id.startswith("mcpc_")
        body = client_id[len("mcpc_") :]
        assert len(body) == 32
        assert all(c in "0123456789abcdef" for c in body)

    def test_client_ids_are_unique(self):
        assert len({tokens.generate_client_id() for _ in range(50)}) == 50


class TestAuthorizationCode:
    def test_returns_code_hash_and_salt_with_matching_digest(self):
        code, hashed, salt = tokens.generate_authorization_code()
        assert len(code) >= 40
        assert hashed == keys.hash_secret(code, salt)
        assert code not in hashed

    def test_codes_are_unique(self):
        assert len({tokens.generate_authorization_code()[0] for _ in range(50)}) == 50


class TestPkceS256:
    @staticmethod
    def _challenge_for(verifier: str) -> str:
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

    def test_matching_verifier_passes(self):
        verifier = "a" * 64
        assert tokens.verify_pkce_s256(verifier, self._challenge_for(verifier)) is True

    def test_wrong_verifier_fails(self):
        assert tokens.verify_pkce_s256("b" * 64, self._challenge_for("a" * 64)) is False

    def test_plain_style_challenge_equal_to_the_verifier_fails(self):
        """The `plain` method is rejected structurally: a challenge that IS the
        verifier can never equal its own S256 digest."""
        verifier = "c" * 64
        assert tokens.verify_pkce_s256(verifier, verifier) is False

    @pytest.mark.parametrize(
        "verifier,challenge",
        [
            ("", "abc"),
            ("abc", ""),
            (None, "abc"),
            ("abc", None),
        ],
    )
    def test_empty_or_none_inputs_are_denied_not_errors(self, verifier, challenge):
        assert tokens.verify_pkce_s256(verifier, challenge) is False

    def test_padded_challenge_is_rejected(self):
        """RFC 7636 base64url is UNPADDED. Accepting a padded variant would mean
        two spellings of one challenge, so a stored challenge could be matched
        by a differently-spelled one."""
        verifier = "d" * 64
        digest = hashlib.sha256(verifier.encode("ascii")).digest()
        padded = base64.urlsafe_b64encode(digest).decode("ascii")
        assert padded.endswith("=")
        assert tokens.verify_pkce_s256(verifier, padded) is False
