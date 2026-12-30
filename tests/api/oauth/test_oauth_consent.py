"""Sign-in for a registered client: a confirmation page, then a callback that
only the confirming browser can complete.

Driven through the web ingress with HTTP API events, so the cookie translation
in both directions is part of what is tested.
"""

import base64
from datetime import datetime, timedelta, timezone
from http.cookies import SimpleCookie
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
from src import app_identity_boundary as boundary

from src.api.oauth import store
from src.api.oauth.validation import is_valid_redirect_uri

BASE = "https://api.test"
REDIRECT = "https://client.example.com/cb"
CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
BROKER = {
    "client_id": "broker-client-id",
    "client_secret": "broker-secret",
    "authorization_endpoint": "https://idp.example.com/oauth2/auth",
}


@pytest.fixture
def app(oauth_tables, monkeypatch):
    monkeypatch.setattr("src.api.routers.oauth.get_broker_public_config", lambda: dict(BROKER))
    monkeypatch.setattr("src.api.routers.oauth.get_broker_config", lambda: dict(BROKER))
    monkeypatch.setattr("src.api.routers.oauth.get_api_base_url", lambda: BASE)
    monkeypatch.setattr("src.api.oauth.config.get_api_base_url", lambda: BASE)
    monkeypatch.setattr(boundary, "_oauth_handler", None)
    with (
        patch("src.api.routers.oauth.consume_oauth_token", return_value=True),
        patch("src.api.routers.oauth.exchange_code", return_value={"id_token": "t"}) as exchange,
        patch("src.api.routers.oauth.verify_id_token", return_value="alice@acme.example"),
        patch("src.api.routers.oauth.attach_identity_to_flow", wraps=store.attach_identity_to_flow) as attach,
    ):
        yield {"exchange": exchange, "attach": attach}


def _register(name="Example app", redirect=REDIRECT):
    return store.save_client(redirect_uris=[redirect], client_name=name)["client_id"]


def _send(method, path, *, query=None, form=None, cookies=None, headers=None):
    event = {
        "version": "2.0",
        "rawPath": path,
        "rawQueryString": urlencode(query or {}),
        "headers": {"host": "api.test", **(headers or {})},
        "requestContext": {"http": {"method": method, "path": path, "sourceIp": "192.0.2.1"}},
    }
    if cookies:
        event["cookies"] = [f"{name}={value}" for name, value in cookies.items()]
    if form is not None:
        event["headers"]["content-type"] = "application/x-www-form-urlencoded"
        event["body"] = base64.b64encode(urlencode(form).encode()).decode()
        event["isBase64Encoded"] = True
    return boundary.handle_web_request(event)


def _cookies(response):
    """``{name: morsel}`` for the cookies a response sets or clears."""
    found = {}
    for header in response.get("cookies", []):
        jar = SimpleCookie()
        jar.load(header)
        found.update(jar)
    return found


def _authorize(client_id, redirect=REDIRECT):
    return _send(
        "GET",
        "/oauth/authorize",
        query={
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect,
            "code_challenge": CHALLENGE,
            "code_challenge_method": "S256",
            "state": "client-state",
        },
    )


def _page(client_id):
    """Serve the page; return ``(confirmation id, cookies the browser now holds)``."""
    response = _authorize(client_id)
    assert response["statusCode"] == 200, response["body"]
    confirmation_id = response["body"].split('name="request" value="')[1].split('"')[0]
    return confirmation_id, {name: morsel.value for name, morsel in _cookies(response).items()}


def _answer(confirmation_id, cookies, decision="continue", headers=None):
    # What a browser sends for a same-origin form POST from a no-referrer page.
    sent = {"origin": "null", "sec-fetch-site": "same-origin"} if headers is None else headers
    return _send(
        "POST",
        "/oauth/authorize",
        form={"request": confirmation_id, "decision": decision},
        cookies=cookies,
        headers=sent,
    )


def _continue(client_id):
    confirmation_id, cookies = _page(client_id)
    response = _answer(confirmation_id, cookies)
    assert response["statusCode"] == 303, response["body"]
    state = parse_qs(urlsplit(response["headers"]["location"]).query)["state"][0]
    held = {name: morsel.value for name, morsel in _cookies(response).items() if morsel.value}
    return state, held, response


def _callback(state, cookies=None):
    return _send("GET", "/oauth/callback", query={"code": "idp-code", "state": state}, cookies=cookies)


class TestConfirmationPage:
    def test_a_registered_client_gets_the_page_and_no_redirect(self, app):
        response = _authorize(_register())
        headers = response["headers"]
        assert response["statusCode"] == 200
        assert "location" not in headers
        assert "Example app" in response["body"]
        assert "client.example.com" in response["body"]
        assert "idp.example.com" not in response["body"]
        assert headers["cache-control"] == "no-store"
        assert headers["x-frame-options"] == "DENY"
        assert headers["referrer-policy"] == "no-referrer"
        policy = headers["content-security-policy"]
        assert "default-src 'none'" in policy and "frame-ancestors 'none'" in policy
        assert "script-src" not in policy and "<script" not in response["body"]
        (cookie,) = _cookies(response).items()
        assert cookie[0].startswith("__Host-")

    def test_what_the_client_supplied_is_escaped(self, app):
        body = _authorize(_register('<img src=x onerror=a>"\u202e'))["body"]
        assert "<img" not in body
        assert "&lt;img src=x onerror=a&gt;&quot;" in body
        assert "\u202e" not in body

    @pytest.mark.parametrize("name", ["", "   ", "\u200b\u202e\u2066", " \u200b "])
    def test_a_name_with_nothing_readable_is_shown_as_the_default(self, app, name):
        assert '<p class="value">MCP client</p>' in _authorize(_register(name))["body"]

    def test_serving_the_page_keeps_the_client_registration_alive(self, app):
        client_id = _register()
        store.touch_client(client_id, now=datetime.now(timezone.utc) - timedelta(days=30))
        before = store.get_client(client_id)["ttl"]

        _page(client_id)

        assert store.get_client(client_id)["ttl"] - before >= timedelta(days=29).total_seconds()

    def test_a_rate_limited_answer_is_refused_without_using_up_the_request(self, app):
        confirmation_id, cookies = _page(_register())

        with patch("src.api.routers.oauth.consume_oauth_token", return_value=False):
            refused = _answer(confirmation_id, cookies)

        assert refused["statusCode"] == 429
        assert not _cookies(refused)
        assert _answer(confirmation_id, cookies)["statusCode"] == 303

    def test_a_loopback_client_is_described_as_local(self, app):
        redirect = "http://127.0.0.1:5123/cb"
        body = _authorize(_register(redirect=redirect), redirect)["body"]
        assert "127.0.0.1:5123" in body and "on this computer" in body

    @pytest.mark.parametrize(
        "redirect",
        [
            "https://client.example.com@other.example.net/cb",
            "https://other.example.net\\@client.example.com/cb",
            "https://cli%65nt.example.com/cb",
            "https://cli\u0435nt.example.com/cb",
        ],
    )
    def test_a_stored_address_whose_host_is_not_plain_is_refused(self, app, redirect):
        response = _authorize(_register(redirect=redirect), redirect)
        assert response["statusCode"] == 400
        assert not _cookies(response)

    def test_the_pending_request_cannot_be_used_at_the_callback(self, app):
        confirmation_id, cookies = _page(_register())
        assert _callback(confirmation_id, cookies)["statusCode"] == 400
        app["exchange"].assert_not_called()


class TestAnswer:
    def test_continue_goes_to_the_provider_and_binds_the_browser(self, app):
        state, _held, response = _continue(_register())
        assert response["headers"]["location"].startswith(BROKER["authorization_endpoint"])
        cookies = _cookies(response)
        binding = next(m for m in cookies.values() if m.value)
        assert binding.key.startswith("__Host-")
        assert binding["secure"] and binding["httponly"]
        assert binding["samesite"].lower() == "lax" and binding["path"] == "/"
        assert 0 < int(binding["max-age"]) <= 600
        assert not binding["domain"]
        stored = store.get_flow(state)
        assert binding.value not in str(stored)

    def test_the_request_is_single_use(self, app):
        confirmation_id, cookies = _page(_register())
        assert _answer(confirmation_id, cookies)["statusCode"] == 303
        assert _answer(confirmation_id, cookies)["statusCode"] == 400

    @pytest.mark.parametrize("cookies", [None, "wrong"])
    def test_without_the_page_cookie_nothing_happens(self, app, cookies):
        confirmation_id, held = _page(_register())
        sent = None if cookies is None else {name: cookies for name in held}
        response = _answer(confirmation_id, sent)
        assert response["statusCode"] == 400 and "location" not in response["headers"]
        # The pending request is still there for the browser that holds the cookie.
        assert _answer(confirmation_id, held)["statusCode"] == 303

    @pytest.mark.parametrize(
        "headers",
        [
            {"sec-fetch-site": "cross-site", "origin": "null"},
            {"sec-fetch-site": "same-site"},
            {"origin": "https://other.example.net"},
        ],
    )
    def test_a_cross_site_post_is_refused(self, app, headers):
        confirmation_id, cookies = _page(_register())
        response = _answer(confirmation_id, cookies, headers=headers)
        assert response["statusCode"] == 403 and "location" not in response["headers"]

    def test_our_own_origin_is_accepted(self, app):
        confirmation_id, cookies = _page(_register())
        assert _answer(confirmation_id, cookies, headers={"origin": BASE})["statusCode"] == 303

    def test_cancel_sends_nothing_anywhere_and_uses_up_the_request(self, app):
        confirmation_id, cookies = _page(_register())
        response = _answer(confirmation_id, cookies, decision="cancel")
        assert response["statusCode"] == 200 and "location" not in response["headers"]
        assert _answer(confirmation_id, cookies)["statusCode"] == 400

    def test_an_expired_request_is_refused(self, app, monkeypatch):
        confirmation_id, cookies = _page(_register())
        later = datetime.now(timezone.utc) + timedelta(seconds=601)
        monkeypatch.setattr(store, "_utc_now", lambda: later)
        assert _answer(confirmation_id, cookies)["statusCode"] == 400


class TestCallbackBinding:
    def test_the_confirming_browser_completes_the_sign_in(self, app):
        state, held, _ = _continue(_register())
        response = _callback(state, held)
        assert response["statusCode"] == 302, response["body"]
        assert response["headers"]["location"].startswith(REDIRECT + "?code=")
        assert all(morsel.value == "" for morsel in _cookies(response).values())

    @pytest.mark.parametrize("sent", ["absent", "different"])
    def test_another_browser_gets_no_code(self, app, sent):
        state, held, _ = _continue(_register())
        cookies = None if sent == "absent" else {name: "something-else" for name in held}
        response = _callback(state, cookies)
        assert response["statusCode"] == 400 and "location" not in response["headers"]
        app["exchange"].assert_not_called()
        app["attach"].assert_not_called()

    def test_a_flow_stored_without_a_binding_is_refused(self, app):
        client_id = _register()
        store.create_flow(
            flow_id="older-state",
            client_id=client_id,
            redirect_uri=REDIRECT,
            code_challenge=CHALLENGE,
            client_state=None,
            jumpcloud_state="older-state",
            jumpcloud_nonce="n",
        )
        assert _callback("older-state")["statusCode"] == 400
        app["exchange"].assert_not_called()


def test_the_first_party_console_sign_in_is_unchanged(app):
    client_id = _register()
    first_party = {**store.get_client(client_id), "first_party": True}
    with patch("src.api.routers.oauth.get_client", return_value=first_party):
        started = _authorize(client_id)
        assert started["statusCode"] == 302 and "cookies" not in started
        assert started["headers"]["location"].startswith(BROKER["authorization_endpoint"])
        state = parse_qs(urlsplit(started["headers"]["location"]).query)["state"][0]
        finished = _callback(state)
    assert finished["statusCode"] == 302 and "cookies" not in finished
    assert finished["headers"]["location"].startswith(REDIRECT + "?code=")


@pytest.mark.parametrize(
    "redirect",
    [
        "https://client.example.com@other.example.net/cb",
        "https://other.example.net\\@client.example.com/cb",
        "https://cli\u0435nt.example.com/cb",
    ],
)
def test_registration_refuses_an_address_whose_host_is_not_plain(redirect):
    assert not is_valid_redirect_uri(redirect)
