"""POST /oauth/revoke -- RFC 7009, family semantics.

The endpoint answers 200 for an unknown or already-revoked token on purpose
(RFC 7009 section 2.2): distinguishing "that token was not real" from "that
token is now revoked" hands an unauthenticated caller a token oracle.
"""

from __future__ import annotations

import pytest

from src.api.oauth import store


@pytest.fixture()
def client_row(oauth_tables):
    return store.save_client(redirect_uris=["https://app.test/auth/callback"], client_name="SPA")


def _issue_pair(client_id: str, email: str = "user@acme.example") -> dict:
    session_id = store.new_session_id()
    return store.issue_token_pair(
        email=email,
        client_id=client_id,
        session_id=session_id,
        family_expires_at=store.family_ceiling(),
    )


class TestRevokeEndpoint:
    def test_revoking_a_refresh_token_kills_the_whole_family(self, client_row, make_client):
        pair = _issue_pair(client_row["client_id"])
        app_client = make_client()

        response = app_client.post(
            "/oauth/revoke",
            data={"token": pair["refresh_token"], "client_id": client_row["client_id"]},
        )

        assert response.status_code == 200
        # The ACCESS token from the same family is dead too -- that is the
        # whole point of logout, and the property RFC 7009's minimum does not
        # by itself guarantee.
        assert store.authenticate_access_token(pair["access_token"]) is None
        assert store.authenticate_refresh_token(pair["refresh_token"]) is None

    def test_an_unknown_token_still_answers_200(self, client_row, make_client):
        app_client = make_client()

        response = app_client.post(
            "/oauth/revoke",
            data={"token": "mrt_deadbeefdeadbeef_notarealsecretatall", "client_id": client_row["client_id"]},
        )

        assert response.status_code == 200

    def test_a_garbage_token_answers_200_and_revokes_nothing(self, client_row, make_client):
        pair = _issue_pair(client_row["client_id"])
        app_client = make_client()

        response = app_client.post(
            "/oauth/revoke",
            data={"token": "not-a-token-at-all", "client_id": client_row["client_id"]},
        )

        assert response.status_code == 200
        # The unrelated live family is untouched.
        assert store.authenticate_access_token(pair["access_token"]) is not None

    def test_revoking_twice_is_idempotent(self, client_row, make_client):
        pair = _issue_pair(client_row["client_id"])
        app_client = make_client()
        body = {"token": pair["refresh_token"], "client_id": client_row["client_id"]}

        assert app_client.post("/oauth/revoke", data=body).status_code == 200
        assert app_client.post("/oauth/revoke", data=body).status_code == 200
        assert store.authenticate_access_token(pair["access_token"]) is None

    def test_a_token_from_another_client_is_not_revoked(self, client_row, make_client):
        """A stolen refresh token must not be revocable by naming a different
        registered client -- that would be a logged-in user's session killable
        by anyone who registers a client and guesses nothing at all."""
        other = store.save_client(redirect_uris=["https://other.test/cb"], client_name="Other")
        pair = _issue_pair(client_row["client_id"])
        app_client = make_client()

        response = app_client.post(
            "/oauth/revoke",
            data={"token": pair["refresh_token"], "client_id": other["client_id"]},
        )

        assert response.status_code == 200  # still no oracle
        assert store.authenticate_access_token(pair["access_token"]) is not None

    def test_an_unknown_client_id_is_rejected_before_any_bucket_write(self, client_row, make_client):
        """Mirrors /oauth/token exactly: the rate bucket shares the
        OauthClients keyspace, so an unauthenticated caller must not be able
        to write bucket rows there by naming an id we never issued."""
        app_client = make_client()

        response = app_client.post(
            "/oauth/revoke",
            data={"token": "mrt_x_y", "client_id": "mcpc_neverissued"},
        )

        assert response.status_code == 400
        assert response.json()["error"] == "invalid_client"

    def test_a_missing_token_field_is_a_400(self, client_row, make_client):
        app_client = make_client()

        response = app_client.post("/oauth/revoke", data={"client_id": client_row["client_id"]})

        assert response.status_code == 400
        assert response.json()["error"] == "invalid_request"

    def test_an_access_token_presented_for_revocation_kills_its_family(self, client_row, make_client):
        """RFC 7009 permits a server to accept either token type. Accepting the
        access token here is what lets the SPA log out when its refresh token
        was already rotated away by a concurrent tab."""
        pair = _issue_pair(client_row["client_id"])
        app_client = make_client()

        response = app_client.post(
            "/oauth/revoke",
            data={"token": pair["access_token"], "client_id": client_row["client_id"]},
        )

        assert response.status_code == 200
        assert store.authenticate_refresh_token(pair["refresh_token"]) is None

    def test_a_revoked_refresh_token_replayed_here_does_not_error(self, client_row, make_client):
        """find_revoked_refresh_session is the theft detector; reaching it via
        this endpoint must revoke the family (it is already revoked) and never
        500."""
        pair = _issue_pair(client_row["client_id"])
        app_client = make_client()
        body = {"token": pair["refresh_token"], "client_id": client_row["client_id"]}
        app_client.post("/oauth/revoke", data=body)

        response = app_client.post("/oauth/revoke", data=body)

        assert response.status_code == 200

    def test_a_revoked_refresh_token_replayed_by_its_owning_client_still_kills_the_family(
        self, client_row, make_client
    ):
        """The concurrent-tab logout case: client A's own refresh token was
        already rotated away (e.g. by another tab), and A replays the
        rotated-away token to /oauth/revoke to make sure the family is dead.
        Presented by the OWNING client, this must still revoke -- unchanged
        from the existing behavior above."""
        pair = _issue_pair(client_row["client_id"])
        app_client = make_client()
        rotate = app_client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": pair["refresh_token"],
                "client_id": client_row["client_id"],
            },
        )
        assert rotate.status_code == 200, rotate.text
        rotated = rotate.json()

        # pair["refresh_token"] is now revoked (rotated away) but the family
        # (via the rotated pair) is still live.
        response = app_client.post(
            "/oauth/revoke",
            data={"token": pair["refresh_token"], "client_id": client_row["client_id"]},
        )

        assert response.status_code == 200
        assert store.authenticate_access_token(rotated["access_token"]) is None

    def test_a_revoked_refresh_token_replayed_by_a_different_client_does_not_kill_the_family(
        self, client_row, make_client
    ):
        """A holder of client A's rotated-away refresh token must not be able
        to kill A's still-live session family merely by presenting it under a
        DIFFERENT registered client_id B -- that would make a leaked/rotated
        token a session-kill primitive against a different client's session,
        exactly the reasoning the live-token branch above already applies."""
        other = store.save_client(redirect_uris=["https://other.test/cb"], client_name="Other")
        pair = _issue_pair(client_row["client_id"])
        app_client = make_client()
        rotate = app_client.post(
            "/oauth/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": pair["refresh_token"],
                "client_id": client_row["client_id"],
            },
        )
        assert rotate.status_code == 200, rotate.text
        rotated = rotate.json()

        response = app_client.post(
            "/oauth/revoke",
            data={"token": pair["refresh_token"], "client_id": other["client_id"]},
        )

        assert response.status_code == 200  # still no oracle
        # The family, still live via the rotated pair, must survive.
        assert store.authenticate_access_token(rotated["access_token"]) is not None
