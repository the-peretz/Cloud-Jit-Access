from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from src.api.oauth import store, tokens

NOW = datetime(2026, 8, 13, 12, 0, 0, tzinfo=timezone.utc)


def _bare(wire: str) -> str:
    """The secret half of a "<flow_id>.<secret>" wire code -- the only half
    that is ever hashed. /oauth/token splits it the same way (_split_code)."""
    return wire.rpartition(".")[2]


class TestClients:
    def test_save_and_get_roundtrip(self, oauth_tables):
        record = store.save_client(
            redirect_uris=["https://claude.ai/api/mcp/auth_callback"],
            client_name="Claude",
            now=NOW,
        )
        assert record["client_id"].startswith("mcpc_")
        fetched = store.get_client(record["client_id"])
        assert fetched["redirect_uris"] == ["https://claude.ai/api/mcp/auth_callback"]
        assert fetched["client_name"] == "Claude"

    def test_client_row_carries_a_90_day_ttl(self, oauth_tables):
        record = store.save_client(redirect_uris=["https://x.test/cb"], client_name="c", now=NOW)
        fetched = store.get_client(record["client_id"])
        expected = int(NOW.timestamp()) + tokens.CLIENT_TTL_SECONDS
        assert int(fetched["ttl"]) == expected

    def test_no_client_secret_is_ever_stored(self, oauth_tables):
        record = store.save_client(redirect_uris=["https://x.test/cb"], client_name="c", now=NOW)
        fetched = store.get_client(record["client_id"])
        assert "client_secret" not in fetched
        assert "hashed_secret" not in fetched

    def test_touch_client_extends_the_ttl(self, oauth_tables):
        record = store.save_client(redirect_uris=["https://x.test/cb"], client_name="c", now=NOW)
        later = NOW + timedelta(days=30)
        assert store.touch_client(record["client_id"], now=later) is True
        refreshed = store.get_client(record["client_id"])
        assert int(refreshed["ttl"]) == int(later.timestamp()) + tokens.CLIENT_TTL_SECONDS

    def test_touch_unknown_client_returns_false(self, oauth_tables):
        assert store.touch_client("mcpc_" + "0" * 32, now=NOW) is False

    def test_get_unknown_client_is_none(self, oauth_tables):
        assert store.get_client("mcpc_" + "f" * 32) is None

    def test_a_rate_limit_bucket_row_is_never_returned_as_a_client(self, oauth_tables):
        """Buckets share this table's keyspace by design. A row with no
        redirect_uris is not a client and must not resolve as one."""
        from src.api.oauth import rate_limit

        rate_limit.consume_oauth_token("ip:1.2.3.4", capacity=5, refill_per_second=1.0)
        assert store.get_client("ip:1.2.3.4") is None

    def test_authorize_cannot_name_a_bucket_row_as_its_client(self, oauth_tables):
        """The consequence that matters: because get_client refuses it, a
        caller presenting a bucket key as client_id gets `invalid_client` at
        /oauth/authorize rather than reaching the redirect_uri comparison with
        a row that has no redirect_uris to compare against."""
        from src.api.oauth import rate_limit

        rate_limit.consume_oauth_token("sess:abc", capacity=5, refill_per_second=1.0)
        assert store.get_client("sess:abc") is None

    def test_get_client_with_garbage_id_is_none_without_a_lookup(self, oauth_tables):
        with patch("src.api.oauth.store._oauth_core.get_oauth_client_record") as mock:
            assert store.get_client("") is None
            assert store.get_client(None) is None
            mock.assert_not_called()


class TestFlows:
    def _flow(self, **overrides):
        kwargs = dict(
            client_id="mcpc_" + "a" * 32,
            redirect_uri="https://claude.ai/cb",
            code_challenge="c" * 43,
            client_state="client-state-value",
            jumpcloud_state="jc-state",
            jumpcloud_nonce="jc-nonce",
            resource="https://api.test/Prod/mcp",
            now=NOW,
        )
        kwargs.update(overrides)
        return store.create_flow(**kwargs)

    def test_create_and_get_roundtrip(self, oauth_tables):
        flow = self._flow()
        fetched = store.get_flow(flow["flow_id"])
        assert fetched["client_id"] == "mcpc_" + "a" * 32
        assert fetched["redirect_uri"] == "https://claude.ai/cb"
        assert fetched["code_challenge"] == "c" * 43
        assert fetched["client_state"] == "client-state-value"
        assert fetched["jumpcloud_state"] == "jc-state"
        assert fetched["jumpcloud_nonce"] == "jc-nonce"
        # RFC 8707 indicator, re-checked by /oauth/token (Task 7).
        assert fetched["resource"] == "https://api.test/Prod/mcp"
        assert fetched["code_used"] is False
        assert fetched.get("email") is None

    def test_flow_ttl_is_ten_minutes(self, oauth_tables):
        flow = self._flow()
        fetched = store.get_flow(flow["flow_id"])
        assert int(fetched["ttl"]) == int(NOW.timestamp()) + tokens.FLOW_TTL_SECONDS

    def test_attach_identity_stores_email_and_the_code_digest(self, oauth_tables):
        flow = self._flow()
        wire = store.attach_identity_to_flow(flow["flow_id"], email="alice@acme.example", now=NOW)
        fetched = store.get_flow(flow["flow_id"])
        assert fetched["email"] == "alice@acme.example"
        assert wire not in str(fetched)
        assert fetched["code_hash"]
        assert fetched["code_salt"]

    def test_the_issued_code_is_the_flow_id_then_the_secret(self, oauth_tables):
        """Wire format is "<flow_id>.<secret>" so /oauth/token can resolve the
        flow from RFC 6749's standard `code` parameter alone -- the flows table
        has no index to look one up by anything else."""
        flow = self._flow()
        wire = store.attach_identity_to_flow(flow["flow_id"], email="alice@acme.example", now=NOW)
        assert wire.startswith(flow["flow_id"] + ".")
        assert len(_bare(wire)) >= 40

    def test_consume_flow_code_returns_the_flow_once(self, oauth_tables):
        flow = self._flow()
        wire = store.attach_identity_to_flow(flow["flow_id"], email="alice@acme.example", now=NOW)
        first = store.consume_flow_code(flow["flow_id"], _bare(wire), now=NOW)
        assert first is not None
        assert first["email"] == "alice@acme.example"

    def test_only_the_secret_half_is_hashed(self, oauth_tables):
        """The flow id in front of the dot is a correlation id, not part of the
        secret. Passing the WHOLE wire string must fail -- otherwise the stored
        digest would depend on a value that is not secret."""
        flow = self._flow()
        wire = store.attach_identity_to_flow(flow["flow_id"], email="alice@acme.example", now=NOW)
        assert store.consume_flow_code(flow["flow_id"], wire, now=NOW) is None

    def test_code_reuse_is_denied_and_kills_the_flow(self, oauth_tables):
        flow = self._flow()
        wire = store.attach_identity_to_flow(flow["flow_id"], email="alice@acme.example", now=NOW)
        assert store.consume_flow_code(flow["flow_id"], _bare(wire), now=NOW) is not None
        assert store.consume_flow_code(flow["flow_id"], _bare(wire), now=NOW) is None
        assert store.get_flow(flow["flow_id"])["code_used"] is True

    def test_wrong_code_is_denied(self, oauth_tables):
        flow = self._flow()
        store.attach_identity_to_flow(flow["flow_id"], email="a@acme.example", now=NOW)
        assert store.consume_flow_code(flow["flow_id"], "not-the-code", now=NOW) is None

    def test_expired_flow_code_is_denied(self, oauth_tables):
        flow = self._flow()
        wire = store.attach_identity_to_flow(flow["flow_id"], email="a@acme.example", now=NOW)
        late = NOW + timedelta(seconds=tokens.FLOW_TTL_SECONDS + 1)
        # Prove the code is otherwise GOOD, so this asserts expiry and not a
        # malformed-input denial that would pass for the wrong reason.
        assert store.consume_flow_code(flow["flow_id"], _bare(wire), now=NOW) is not None
        flow2 = self._flow(flow_id="flow-2")
        wire2 = store.attach_identity_to_flow(flow2["flow_id"], email="a@acme.example", now=NOW)
        assert store.consume_flow_code(flow2["flow_id"], _bare(wire2), now=late) is None

    def test_consuming_a_flow_with_no_code_yet_is_denied(self, oauth_tables):
        flow = self._flow()
        assert store.consume_flow_code(flow["flow_id"], "anything", now=NOW) is None

    def test_unknown_flow_is_none(self, oauth_tables):
        assert store.get_flow("nope") is None

    def test_flow_id_may_be_supplied_by_the_caller(self, oauth_tables):
        flow = self._flow(flow_id="explicit-flow-id")
        assert flow["flow_id"] == "explicit-flow-id"
        assert store.get_flow("explicit-flow-id") is not None


class TestTokens:
    def _issue(self, **overrides):
        kwargs = dict(
            kind="access",
            email="alice@acme.example",
            client_id="mcpc_" + "a" * 32,
            session_id="sess-1",
            now=NOW,
            family_expires_at=int((NOW + timedelta(days=30)).timestamp()),
        )
        kwargs.update(overrides)
        return store.issue_token(**kwargs)

    def test_token_logs_do_not_identify_sessions(self, oauth_tables, caplog):
        with caplog.at_level("INFO", logger=store.__name__):
            record, wire = self._issue()
            assert store.revoke_session("sess-1") == 1
        assert "oauth session revoked" in caplog.text
        for value in (wire, record["token_id"], "sess-1", "alice@acme.example"):
            assert value not in caplog.text

    def test_issue_returns_the_wire_value_once(self, oauth_tables):
        record, wire = self._issue()
        assert wire.startswith("mat_")
        assert record["token_id"] == tokens.parse_credential(wire, "mat")[0]
        assert "token_hash" not in record
        assert "salt" not in record

    def test_only_the_digest_is_stored(self, oauth_tables):
        _, wire = self._issue()
        token_id, secret = tokens.parse_credential(wire, "mat")
        raw = store._raw_token(token_id)
        assert secret not in str(raw)
        assert raw["token_hash"]
        assert raw["kind"] == "access"
        assert raw["email"] == "alice@acme.example"
        assert raw["session_id"] == "sess-1"
        assert raw["revoked"] is False

    def test_access_token_expires_in_12_hours(self, oauth_tables):
        _, wire = self._issue()
        token_id, _ = tokens.parse_credential(wire, "mat")
        raw = store._raw_token(token_id)
        assert int(raw["expires_at"]) == int(NOW.timestamp()) + tokens.ACCESS_TOKEN_TTL_SECONDS

    def test_refresh_token_uses_the_mrt_prefix_and_family_ceiling(self, oauth_tables):
        family_end = int((NOW + timedelta(days=30)).timestamp())
        _, wire = self._issue(kind="refresh", family_expires_at=family_end)
        assert wire.startswith("mrt_")
        token_id, _ = tokens.parse_credential(wire, "mrt")
        raw = store._raw_token(token_id)
        assert int(raw["expires_at"]) == family_end

    def test_refresh_expiry_never_exceeds_the_family_ceiling(self, oauth_tables):
        """A rotation late in a family's life must NOT extend it -- 30 days is a
        hard re-login ceiling (spec section 2), not a sliding window."""
        family_end = int((NOW + timedelta(days=2)).timestamp())
        rotated_at = NOW + timedelta(days=1)
        _, wire = self._issue(kind="refresh", now=rotated_at, family_expires_at=family_end)
        token_id, _ = tokens.parse_credential(wire, "mrt")
        assert int(store._raw_token(token_id)["expires_at"]) == family_end

    def test_authenticate_access_token_accepts_a_valid_one(self, oauth_tables):
        _, wire = self._issue()
        record = store.authenticate_access_token(wire, now=NOW)
        assert record is not None
        assert record["email"] == "alice@acme.example"
        assert record["session_id"] == "sess-1"
        assert "token_hash" not in record

    def test_authenticate_rejects_a_tampered_secret(self, oauth_tables):
        _, wire = self._issue()
        token_id, _ = tokens.parse_credential(wire, "mat")
        assert store.authenticate_access_token(f"mat_{token_id}_wrong", now=NOW) is None

    def test_authenticate_rejects_an_expired_token(self, oauth_tables):
        _, wire = self._issue()
        late = NOW + timedelta(seconds=tokens.ACCESS_TOKEN_TTL_SECONDS + 1)
        assert store.authenticate_access_token(wire, now=late) is None

    def test_authenticate_rejects_a_revoked_token(self, oauth_tables):
        _, wire = self._issue()
        token_id, _ = tokens.parse_credential(wire, "mat")
        assert store.revoke_token(token_id) is True
        assert store.authenticate_access_token(wire, now=NOW) is None

    def test_a_refresh_token_is_not_an_access_token(self, oauth_tables):
        """Both halves of the guarantee: the mrt_ prefix does not parse as mat_,
        AND -- were the prefix somehow bypassed -- the stored kind is checked."""
        _, wire = self._issue(kind="refresh")
        assert store.authenticate_access_token(wire, now=NOW) is None
        token_id, secret = tokens.parse_credential(wire, "mrt")
        assert store.authenticate_access_token(f"mat_{token_id}_{secret}", now=NOW) is None

    def test_an_access_token_is_not_a_refresh_token(self, oauth_tables):
        _, wire = self._issue(kind="access")
        assert store.authenticate_refresh_token(wire, now=NOW) is None

    def test_malformed_token_is_denied_without_a_dynamo_call(self, oauth_tables):
        with patch("src.api.oauth.store._oauth_core.get_oauth_token_record") as mock:
            assert store.authenticate_access_token("garbage", now=NOW) is None
            mock.assert_not_called()

    def test_revoke_is_idempotent(self, oauth_tables):
        _, wire = self._issue()
        token_id, _ = tokens.parse_credential(wire, "mat")
        assert store.revoke_token(token_id) is True
        assert store.revoke_token(token_id) is False

    def test_revoke_session_kills_every_token_in_the_family(self, oauth_tables):
        _, access = self._issue(kind="access", session_id="fam")
        _, refresh = self._issue(kind="refresh", session_id="fam")
        _, other = self._issue(kind="access", session_id="other-fam")
        assert store.revoke_session("fam") == 2
        assert store.authenticate_access_token(access, now=NOW) is None
        assert store.authenticate_refresh_token(refresh, now=NOW) is None
        assert store.authenticate_access_token(other, now=NOW) is not None

    def test_revoke_session_is_idempotent(self, oauth_tables):
        self._issue(session_id="fam")
        assert store.revoke_session("fam") == 1
        assert store.revoke_session("fam") == 0

    def test_revoke_tokens_for_email_is_case_insensitive(self, oauth_tables):
        _, mine = self._issue(email="Alice@Acme.Example", session_id="s1")
        _, theirs = self._issue(email="bob@acme.example", session_id="s2")
        assert store.revoke_tokens_for_email("alice@acme.example") == 1
        assert store.authenticate_access_token(mine, now=NOW) is None
        assert store.authenticate_access_token(theirs, now=NOW) is not None

    def test_revoke_tokens_for_a_blank_email_revokes_nothing(self, oauth_tables):
        """Fail-safe in the SAFE direction: a blank email must never become a
        wildcard that logs out the whole platform."""
        self._issue(email="alice@acme.example")
        assert store.revoke_tokens_for_email("") == 0
        assert store.revoke_tokens_for_email(None) == 0

    def test_issue_token_pair_shares_one_session(self, oauth_tables):
        pair = store.issue_token_pair(
            email="alice@acme.example",
            client_id="mcpc_" + "a" * 32,
            session_id="sess-x",
            family_expires_at=store.family_ceiling(NOW),
            now=NOW,
        )
        assert pair["access_token"].startswith("mat_")
        assert pair["refresh_token"].startswith("mrt_")
        assert pair["expires_in"] == tokens.ACCESS_TOKEN_TTL_SECONDS
        access_id, _ = tokens.parse_credential(pair["access_token"], "mat")
        refresh_id, _ = tokens.parse_credential(pair["refresh_token"], "mrt")
        assert store._raw_token(access_id)["session_id"] == "sess-x"
        assert store._raw_token(refresh_id)["session_id"] == "sess-x"

    def test_find_revoked_refresh_session_detects_a_replayed_token(self, oauth_tables):
        _, wire = self._issue(kind="refresh", session_id="sess-y")
        assert store.find_revoked_refresh_session(wire) is None, "not revoked yet"
        token_id, _ = tokens.parse_credential(wire, "mrt")
        store.revoke_token(token_id)
        assert store.find_revoked_refresh_session(wire) == "sess-y"

    def test_find_revoked_refresh_session_ignores_a_wrong_secret(self, oauth_tables):
        _, wire = self._issue(kind="refresh", session_id="sess-y")
        token_id, _ = tokens.parse_credential(wire, "mrt")
        store.revoke_token(token_id)
        assert store.find_revoked_refresh_session(f"mrt_{token_id}_wrong") is None

    def test_find_revoked_refresh_session_ignores_garbage(self, oauth_tables):
        assert store.find_revoked_refresh_session("garbage") is None
        assert store.find_revoked_refresh_session("mrt_" + "0" * 16 + "_x") is None

    def test_find_revoked_refresh_record_carries_the_owning_client_id(self, oauth_tables):
        """/oauth/revoke's replay branch needs the owning client_id to enforce
        client binding on a replayed refresh token -- find_revoked_refresh_session
        alone only ever returns a session_id, which is not enough."""
        _, wire = self._issue(kind="refresh", session_id="sess-y", client_id="mcpc_" + "b" * 32)
        assert store.find_revoked_refresh_record(wire) is None, "not revoked yet"
        token_id, _ = tokens.parse_credential(wire, "mrt")
        store.revoke_token(token_id)

        record = store.find_revoked_refresh_record(wire)

        assert record is not None
        assert record["session_id"] == "sess-y"
        assert record["client_id"] == "mcpc_" + "b" * 32

    def test_find_revoked_refresh_record_ignores_a_wrong_secret(self, oauth_tables):
        _, wire = self._issue(kind="refresh", session_id="sess-y")
        token_id, _ = tokens.parse_credential(wire, "mrt")
        store.revoke_token(token_id)
        assert store.find_revoked_refresh_record(f"mrt_{token_id}_wrong") is None

    def test_find_revoked_refresh_record_ignores_garbage(self, oauth_tables):
        assert store.find_revoked_refresh_record("garbage") is None
        assert store.find_revoked_refresh_record("mrt_" + "0" * 16 + "_x") is None
