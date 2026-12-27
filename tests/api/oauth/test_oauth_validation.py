import pytest

from src.api.oauth import validation


class TestIsValidRedirectUri:
    @pytest.mark.parametrize(
        "uri",
        [
            "https://claude.ai/api/mcp/auth_callback",
            "https://claude.com/api/mcp/auth_callback",
            "http://127.0.0.1:54321/callback",
            "http://localhost:8080/oauth/callback",
            "http://[::1]:9000/cb",
        ],
    )
    def test_accepts_https_and_loopback(self, uri):
        assert validation.is_valid_redirect_uri(uri) is True

    @pytest.mark.parametrize(
        "uri",
        [
            "http://evil.test/cb",  # plain http, non-loopback
            "http://127.0.0.1.evil.test/cb",  # loopback-looking hostname
            "http://localhost.evil.test/cb",
            "javascript:alert(1)",
            "data:text/html,<script>",
            "file:///etc/passwd",
            "ftp://x.test/cb",
            "https://claude.ai/cb#fragment",  # RFC 6749: no fragment, ever
            "",
            "not a uri",
            "//claude.ai/cb",  # scheme-relative
            "https://",  # no host
        ],
    )
    def test_rejects_everything_else(self, uri):
        assert validation.is_valid_redirect_uri(uri) is False

    def test_non_string_is_rejected(self):
        assert validation.is_valid_redirect_uri(None) is False
        assert validation.is_valid_redirect_uri(123) is False


class TestValidateRedirectUris:
    def test_returns_the_list_unchanged_when_all_valid(self):
        uris = ["https://claude.ai/cb", "http://127.0.0.1:1/cb"]
        assert validation.validate_redirect_uris(uris) == uris

    def test_rejects_an_empty_list(self):
        with pytest.raises(ValueError, match="at least one"):
            validation.validate_redirect_uris([])

    def test_rejects_more_than_the_cap(self):
        with pytest.raises(ValueError, match="at most"):
            validation.validate_redirect_uris([f"https://x.test/{n}" for n in range(validation.MAX_REDIRECT_URIS + 1)])

    def test_one_bad_uri_rejects_the_whole_registration(self):
        with pytest.raises(ValueError, match="redirect_uri"):
            validation.validate_redirect_uris(["https://claude.ai/cb", "http://evil.test/cb"])

    def test_rejects_a_non_list(self):
        with pytest.raises(ValueError):
            validation.validate_redirect_uris("https://claude.ai/cb")


class TestRedirectUriMatches:
    def test_exact_match_passes(self):
        assert validation.redirect_uri_matches("https://claude.ai/cb", "https://claude.ai/cb") is True

    @pytest.mark.parametrize(
        "presented",
        [
            "https://claude.ai/cb/",  # trailing slash is a different URI
            "https://claude.ai/CB",  # path is case sensitive
            "https://claude.ai/cb?x=1",  # added query
            "https://claude.ai.evil.test/cb",  # suffix attack
            "https://evil.test/cb",
            "http://claude.ai/cb",  # downgraded scheme
        ],
    )
    def test_any_mutation_fails(self, presented):
        assert validation.redirect_uri_matches("https://claude.ai/cb", presented) is False

    def test_loopback_port_may_differ(self):
        """RFC 8252 section 7.3: a native client cannot know its ephemeral port
        at registration time, so the port -- and ONLY the port -- is exempt."""
        assert validation.redirect_uri_matches("http://127.0.0.1:1234/cb", "http://127.0.0.1:59999/cb") is True

    def test_loopback_exemption_covers_only_the_port(self):
        assert validation.redirect_uri_matches("http://127.0.0.1:1234/cb", "http://127.0.0.1:59999/other") is False
        assert validation.redirect_uri_matches("http://127.0.0.1:1234/cb", "http://localhost:59999/cb") is False, (
            "127.0.0.1 and localhost are different hosts, not aliases"
        )

    def test_non_loopback_port_must_match_exactly(self):
        assert validation.redirect_uri_matches("https://claude.ai:443/cb", "https://claude.ai:8443/cb") is False

    def test_blank_inputs_deny(self):
        assert validation.redirect_uri_matches("", "") is False
        assert validation.redirect_uri_matches("https://x.test/cb", None) is False
