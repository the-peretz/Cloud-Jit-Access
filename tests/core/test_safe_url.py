"""``src.core.safe_url.require_https``: the scheme guard in front of urllib."""

import ast
import email
import io
import urllib.request
import urllib.response
from pathlib import Path

import pytest

from src.core import safe_url
from src.core.safe_url import require_https


def test_https_url_is_returned_unchanged():
    url = "https://oauth.id.jumpcloud.com/.well-known/jwks.json?x=1"
    assert require_https(url) == url


def test_uppercase_scheme_is_accepted():
    assert require_https("HTTPS://example.com/a") == "HTTPS://example.com/a"


@pytest.mark.parametrize(
    ("url", "scheme"),
    [
        ("http://example.com/jwks", "http"),
        ("file:///etc/passwd", "file"),
        ("ftp://example.com/jwks", "ftp"),
        ("gopher://example.com/", "gopher"),
        ("//example.com/jwks", ""),
        ("example.com/jwks", ""),
    ],
)
def test_non_https_scheme_is_refused_and_named(url, scheme):
    with pytest.raises(ValueError) as excinfo:
        require_https(url)
    assert repr(scheme) in str(excinfo.value)


@pytest.mark.parametrize("url", ["https://", "https:///path", "https://:443/path"])
def test_empty_host_is_refused(url):
    with pytest.raises(ValueError, match="host"):
        require_https(url)


@pytest.mark.parametrize("url", ["", None, 123, b"https://example.com/"])
def test_non_string_or_empty_input_is_refused(url):
    with pytest.raises(ValueError):
        require_https(url)


def test_error_never_echoes_query_string_or_credentials():
    secret_url = "http://user:hunter2@example.com/cb?code=SECRETCODE&token=SECRETTOKEN"
    with pytest.raises(ValueError) as excinfo:
        require_https(secret_url)
    message = str(excinfo.value)
    for leaked in ("SECRETCODE", "SECRETTOKEN", "hunter2", "example.com"):
        assert leaked not in message


def test_empty_host_error_never_echoes_query_string():
    with pytest.raises(ValueError) as excinfo:
        require_https("https:///p?code=SECRETCODE")
    assert "SECRETCODE" not in str(excinfo.value)


def test_module_has_no_first_party_imports():
    """Lean on purpose: importing it must not widen any Lambda's import
    closure (tests/terraform transitive env pins walk first-party imports)."""
    tree = ast.parse(Path(safe_url.__file__).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not any(alias.name.split(".")[0] in {"src", "scripts"} for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            assert (node.module or "").split(".")[0] not in {"src", "scripts"}


@pytest.mark.parametrize(
    "url",
    [
        "ht\ntps://example.com/a",
        "https\n://example.com/a",
        "\x01https://example.com/a",
        " https://example.com/a",
        "\thttps://example.com/a",
        "https://example.com/a ",
        "https://example.com/a\n",
        "https://exam ple.com/a",
        "https://example.com/a\r\nHost: evil",
        "https://example.com/a\x7f",
        "https://example.com/a\u2028b",
    ],
)
def test_control_characters_and_whitespace_anywhere_are_refused(url):
    with pytest.raises(ValueError, match="control or whitespace"):
        require_https(url)


# -- redirects: https -> https is followed, anything else is refused ----------


class _ScriptedHTTPSHandler(urllib.request.BaseHandler):
    """Stands in for the real HTTPSHandler: answers from a script, no socket."""

    handler_order = 100  # ahead of the real HTTPSHandler (500)

    def __init__(self, script):
        self.script = list(script)
        self.seen = []

    def https_open(self, req):
        self.seen.append((req.full_url, dict(req.header_items())))
        status, location = self.script.pop(0)
        headers = email.message_from_string(f"Location: {location}\n\n" if location else "\n")
        response = urllib.response.addinfourl(io.BytesIO(b'{"ok": true}'), headers, req.full_url, status)
        response.msg = "scripted"
        return response


def _opener_with(script):
    opener = safe_url.https_only_opener()
    scripted = _ScriptedHTTPSHandler(script)
    opener.add_handler(scripted)
    return opener, scripted


def _request(url="https://idp.example.com/jwks"):
    return urllib.request.Request(url, headers={"Authorization": "Bearer SECRET"})


@pytest.mark.parametrize("target", ["http://evil.example.com/jwks", "ftp://evil.example.com/jwks"])
def test_redirect_to_a_non_https_target_is_refused_and_never_requested(target):
    opener, scripted = _opener_with([(302, target)])
    with pytest.raises(ValueError):
        opener.open(_request(), timeout=1)
    # Only the first hop was ever issued: the Authorization header never reached the target.
    assert [url for url, _ in scripted.seen] == ["https://idp.example.com/jwks"]


def test_relative_redirect_stays_https_and_is_followed():
    opener, scripted = _opener_with([(301, "/moved/jwks"), (200, None)])
    with opener.open(_request(), timeout=1) as response:
        assert response.read() == b'{"ok": true}'
    assert [url for url, _ in scripted.seen] == [
        "https://idp.example.com/jwks",
        "https://idp.example.com/moved/jwks",
    ]


def test_https_to_https_redirect_is_followed_across_hosts():
    opener, scripted = _opener_with([(307, "https://keys.example.net/jwks"), (200, None)])
    opener.open(_request(), timeout=1).close()
    assert scripted.seen[-1][0] == "https://keys.example.net/jwks"


def test_refused_redirect_error_never_echoes_the_target_query():
    opener, _ = _opener_with([(302, "http://evil.example.com/x?code=SECRETCODE")])
    with pytest.raises(ValueError) as excinfo:
        opener.open(_request(), timeout=1)
    assert "SECRETCODE" not in str(excinfo.value)


def test_refused_redirect_says_it_was_a_redirect_with_scheme_and_host_only():
    opener, _ = _opener_with([(302, "http://evil.example.com/x?code=SECRETCODE#frag")])
    with pytest.raises(ValueError) as excinfo:
        opener.open(_request(), timeout=1)
    message = str(excinfo.value)
    assert "redirect" in message
    assert "scheme='http'" in message
    assert "host='evil.example.com'" in message
    for leaked in ("SECRETCODE", "/x", "frag", "SECRET"):
        assert leaked not in message


def test_refused_redirect_to_an_unparseable_target_does_not_crash_the_message():
    handler = safe_url.HttpsOnlyRedirectHandler()
    req = _request()
    with pytest.raises(ValueError, match="redirect"):
        handler.redirect_request(req, None, 302, "Found", {}, "http://[::1\n/x")


def test_scheme_and_host_is_failsafe():
    assert safe_url.scheme_and_host("https://idp.example.com/t?q=1") == ("https", "idp.example.com")
    assert safe_url.scheme_and_host("https://[::1\n/token") == ("unparseable", "unparseable")
    assert safe_url.scheme_and_host(None) == ("unparseable", "unparseable")
