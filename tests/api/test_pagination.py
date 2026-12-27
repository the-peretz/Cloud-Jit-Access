import base64
import json
import re
from decimal import Decimal

import pytest


def _b64(payload: str) -> str:
    return base64.urlsafe_b64encode(payload.encode("utf-8")).decode("ascii").rstrip("=")


class TestTokenRoundTrip:
    def test_round_trip_preserves_cursor(self):
        from src.api.pagination import decode_token, encode_token

        cursor = {"request_id": "req-1", "status": "approved"}
        token = encode_token(cursor)
        assert isinstance(token, str)
        assert decode_token(token) == cursor

    def test_none_cursor_encodes_to_none(self):
        from src.api.pagination import encode_token

        assert encode_token(None) is None

    def test_empty_cursor_encodes_to_none(self):
        """A falsy LastEvaluatedKey means 'last page' -- no token in the response."""
        from src.api.pagination import encode_token

        assert encode_token({}) is None

    def test_none_token_decodes_to_none(self):
        from src.api.pagination import decode_token

        assert decode_token(None) is None
        assert decode_token("") is None

    def test_token_is_opaque_base64url_without_padding(self):
        from src.api.pagination import encode_token

        token = encode_token({"request_id": "req-1"})
        assert "=" not in token
        assert "{" not in token and '"' not in token

    def test_token_charset_is_url_safe(self):
        """The token rides in a query string, so '+' and '/' must never appear."""
        from src.api.pagination import encode_token

        # Bytes chosen so standard base64 would emit both '+' and '/'.
        cursor = {"k": "ûÿ¾ï" * 8, "n": "?/+&=# "}
        token = encode_token(cursor)
        assert re.fullmatch(r"[A-Za-z0-9_-]+", token), token

    def test_audit_cursor_carries_date_and_last_key(self):
        """The audit table fans out over date partitions; both must round-trip."""
        from src.api.pagination import decode_token, encode_token

        cursor = {"date": "2026-08-08", "last_key": {"date": "2026-08-08", "timestamp": "t#e1"}}
        assert decode_token(encode_token(cursor)) == cursor

    def test_grants_cursor_shape_round_trips(self):
        """core.grants.list_active_grants takes {"status": str, "key": dict}."""
        from src.api.pagination import decode_token, encode_token

        cursor = {
            "status": "granted",
            "key": {"status": "granted", "request_id": "req-9", "created_at": "2026-08-08T09:00:00+00:00"},
        }
        decoded = decode_token(encode_token(cursor))
        assert decoded == cursor
        assert decoded["status"] == "granted"
        assert isinstance(decoded["key"], dict)

    def test_large_integer_value_round_trips(self):
        """A very long integer is valid JSON, not an attack -- it must decode."""
        from src.api.pagination import decode_token, encode_token

        cursor = {"a": int("1" * 500)}
        assert decode_token(encode_token(cursor)) == cursor

    def test_nested_dict_cursor_round_trips(self):
        from src.api.pagination import decode_token, encode_token

        cursor = {"a": {"b": {"c": ["x", 1, None, True]}}, "z": "end"}
        assert decode_token(encode_token(cursor)) == cursor


class TestDecimalFidelity:
    """boto3.resource deserializes DynamoDB N attributes to Decimal, so a
    LastEvaluatedKey can legitimately contain Decimals."""

    def test_encode_does_not_raise_on_decimal(self):
        from src.api.pagination import encode_token

        assert encode_token({"seq": Decimal("5")}) is not None

    def test_decimal_survives_round_trip_as_decimal(self):
        from src.api.pagination import decode_token, encode_token

        cursor = {"seq": Decimal("0.1")}
        decoded = decode_token(encode_token(cursor))
        assert isinstance(decoded["seq"], Decimal)
        assert decoded["seq"] == Decimal("0.1")
        # Guards against silent float coercion: Decimal("0.1") != 0.1.
        assert decoded["seq"] != 0.1
        assert decoded == cursor

    def test_nested_decimal_survives_round_trip(self):
        from src.api.pagination import decode_token, encode_token

        cursor = {"key": {"shard": Decimal("12345678901234567890"), "id": "a"}}
        decoded = decode_token(encode_token(cursor))
        assert isinstance(decoded["key"]["shard"], Decimal)
        assert decoded == cursor

    def test_decimal_in_list_survives_round_trip(self):
        from src.api.pagination import decode_token, encode_token

        cursor = {"key": {"parts": [Decimal("1.5"), "x"]}}
        decoded = decode_token(encode_token(cursor))
        assert isinstance(decoded["key"]["parts"][0], Decimal)
        assert decoded == cursor

    def test_decimal_tag_collision_is_documented_not_silent(self):
        """The one shape where round-trip is not identity.

        A literal {"__decimal__": "<numeric>"} map decodes back as a Decimal.
        Unreachable for a real LastEvaluatedKey (a flat map of key attributes),
        but pinned so the limitation stays documented rather than surprising.
        """
        from src.api.pagination import decode_token, encode_token

        decoded = decode_token(encode_token({"k": {"__decimal__": "5"}}))
        assert decoded["k"] == Decimal("5")

    def test_binary_cursor_value_is_rejected_at_encode(self):
        """Unserializable key types fail loudly at encode rather than corrupting."""
        from src.api.pagination import encode_token

        with pytest.raises(TypeError):
            encode_token({"k": b"\x00\x01"})


class TestTokenValidation:
    @pytest.mark.parametrize("bad", ["not-base64!!", "YWJj", "eyJhIjog"])
    def test_garbage_token_is_400(self, bad):
        from src.api.errors import ApiError
        from src.api.pagination import decode_token

        with pytest.raises(ApiError) as exc:
            decode_token(bad)
        assert exc.value.status == 400
        assert exc.value.code == "invalid_next_token"

    def test_non_object_payload_is_400(self):
        from src.api.errors import ApiError
        from src.api.pagination import decode_token

        token = base64.urlsafe_b64encode(json.dumps([1, 2]).encode()).decode().rstrip("=")
        with pytest.raises(ApiError) as exc:
            decode_token(token)
        assert exc.value.status == 400

    @pytest.mark.parametrize(
        "bad",
        [
            "eyJhIjoxfQ===",  # '=' is outside the emitted alphabet
            "eyJhIjoxfQ=",  # any padding at all is non-canonical
            "eyJhIjox fQ",  # embedded space
            "eyJhIjox\nfQ",  # embedded newline
            "eyJhIjox+fQ",  # '+' is standard base64, not base64url
            "eyJhIjox/fQ",  # '/' is standard base64, not base64url
            "éèê",  # non-ascii garbage
            "😀😀",  # emoji
            "....",  # punctuation only
            "-",  # single url-safe char, invalid length
            "AAAAA",  # length % 4 == 1: unpaddable
            _b64("null"),  # valid JSON, not an object
            _b64("123"),  # valid JSON number
            _b64('"a string"'),  # valid JSON string
            _b64("true"),  # valid JSON bool
            _b64('{"a": 1'),  # truncated JSON object
            _b64("{'a': 1}"),  # python-repr, not JSON
        ],
    )
    def test_hostile_tokens_are_clean_400(self, bad):
        from src.api.errors import ApiError
        from src.api.pagination import decode_token

        with pytest.raises(ApiError) as exc:
            decode_token(bad)
        assert exc.value.status == 400
        assert exc.value.code == "invalid_next_token"

    def test_token_bytes_that_are_not_utf8_are_400(self):
        from src.api.errors import ApiError
        from src.api.pagination import decode_token

        token = base64.urlsafe_b64encode(b"\xff\xfe\xfd\xfc").decode().rstrip("=")
        with pytest.raises(ApiError) as exc:
            decode_token(token)
        assert exc.value.status == 400

    def test_oversized_token_is_rejected_without_decoding(self, monkeypatch):
        """A giant token must be bounded, not turned into unbounded work.

        Asserts the *ordering* the name claims: the length check runs before any
        base64 or JSON work, so an oversized token costs one comparison.
        """
        import src.api.pagination as pagination
        from src.api.errors import ApiError

        called = []
        monkeypatch.setattr(
            pagination.base64,
            "urlsafe_b64decode",
            lambda *a, **k: called.append("b64") or b"{}",
        )
        monkeypatch.setattr(pagination.json, "loads", lambda *a, **k: called.append("json") or {})

        oversized = "A" * (pagination.MAX_TOKEN_LENGTH + 1)
        with pytest.raises(ApiError) as exc:
            pagination.decode_token(oversized)
        assert exc.value.status == 400
        assert exc.value.code == "invalid_next_token"
        assert called == [], "decode work ran before the length bound"

    def test_deeply_nested_json_is_400_not_recursionerror(self):
        """Nested-array bombs raise RecursionError from json, not ValueError.

        NOTE: this depth is rejected by the *length* bound before json ever
        runs. The tests that actually exercise the decode body's nesting
        handling are in TestNestingWithinTheLengthBound below.
        """
        from src.api.errors import ApiError
        from src.api.pagination import MAX_TOKEN_LENGTH, decode_token

        depth = 100_000
        payload = '{"a":' + "[" * depth + "]" * depth + "}"
        token = base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=")
        # Pin *why* this one is rejected, so the test cannot silently drift into
        # claiming coverage it does not have.
        assert len(token) > MAX_TOKEN_LENGTH
        with pytest.raises(ApiError) as exc:
            decode_token(token)
        assert exc.value.status == 400
        assert exc.value.code == "invalid_next_token"

    def test_decode_never_raises_anything_but_apierror(self):
        from src.api.errors import ApiError
        from src.api.pagination import MAX_TOKEN_LENGTH, decode_token

        hostile = [
            "!" * 50,
            "=" * 12,
            chr(0) + chr(1) + chr(2),
            # Kept deliberately under the length bound so these exercise the
            # decode body rather than being turned away by the size check.
            _b64("[" * 400),
            _b64('{"a": ' + "1" * 500),  # unterminated object
            _b64("[" * 200 + "]" * 200),
            _b64(chr(0) * 4),
            "YQ",
            "_-_-_-_-",
        ]
        for token in hostile:
            assert len(token) <= MAX_TOKEN_LENGTH, token[:32]
            with pytest.raises(ApiError) as exc:
                decode_token(token)
            assert exc.value.status == 400

    def test_error_message_does_not_echo_the_token(self):
        """Never reflect attacker-controlled bytes back into the error body."""
        from src.api.errors import ApiError
        from src.api.pagination import decode_token

        marker = "PWNED<script>"
        token = _b64(json.dumps([marker]))
        with pytest.raises(ApiError) as exc:
            decode_token(token)
        assert marker not in exc.value.message


def _nested_dict_payload(depth: int) -> str:
    return '{"a":' * depth + "1" + "}" * depth


def _dict_in_list_payload(depth: int) -> str:
    return '{"a":[' * depth + "1" + "]}" * depth


class TestNestingWithinTheLengthBound:
    """Nesting deep enough to blow the stack, but SHORT enough to pass the
    length bound.

    MAX_TOKEN_LENGTH caps token *length*, not JSON *depth*: 4096 chars admits
    roughly depth 480 nested-dict or 250 dict-in-list. The post-decode
    Decimal-untag walk recurses ~2 Python frames per level (vs ~1 for json's C
    scanner), so it can overflow on input json.loads itself handles fine. This
    band is the gap that the depth-100,000 test above does NOT cover -- that one
    is rejected by length before decoding ever starts.
    """

    @pytest.mark.parametrize("depth", [250, 300, 400, 480])
    def test_nested_dict_within_bound_is_clean_400(self, depth):
        from src.api.errors import ApiError
        from src.api.pagination import MAX_TOKEN_LENGTH, decode_token

        token = _b64(_nested_dict_payload(depth))
        assert len(token) <= MAX_TOKEN_LENGTH, "must exercise the decode body"
        with pytest.raises(ApiError) as exc:
            decode_token(token)
        assert exc.value.status == 400
        assert exc.value.code == "invalid_next_token"

    @pytest.mark.parametrize("depth", [150, 200, 250, 300])
    def test_dict_in_list_within_bound_is_clean_400(self, depth):
        """The shape that actually escaped: ~2668 chars, 65% of the bound."""
        from src.api.errors import ApiError
        from src.api.pagination import MAX_TOKEN_LENGTH, decode_token

        token = _b64(_dict_in_list_payload(depth))
        assert len(token) <= MAX_TOKEN_LENGTH, "must exercise the decode body"
        with pytest.raises(ApiError) as exc:
            decode_token(token)
        assert exc.value.status == 400
        assert exc.value.code == "invalid_next_token"

    def test_the_exact_reported_token_is_a_clean_400(self):
        """Regression pin: depth 250 dict-in-list == the 2668-char 500."""
        from src.api.errors import ApiError
        from src.api.pagination import decode_token

        token = _b64(_dict_in_list_payload(250))
        assert len(token) == 2668
        with pytest.raises(ApiError) as exc:
            decode_token(token)
        assert exc.value.status == 400

    @pytest.mark.parametrize("depth", [250, 300])
    def test_grants_cursor_entry_point_also_survives(self, depth):
        """decode_grants_cursor calls decode_token, so it inherits the fix."""
        from src.api.errors import ApiError
        from src.api.pagination import decode_grants_cursor

        with pytest.raises(ApiError) as exc:
            decode_grants_cursor(_b64(_dict_in_list_payload(depth)))
        assert exc.value.status == 400

    def test_legitimately_shallow_cursor_still_decodes(self):
        """The depth guard must not reject a realistic DynamoDB key."""
        from src.api.pagination import decode_token, encode_token

        cursor = {
            "status": "granted",
            "key": {"request_id": "req-1", "created_at": "2026-08-08T09:00:00+00:00"},
        }
        assert decode_token(encode_token(cursor)) == cursor

    def test_nesting_returns_400_through_the_real_handler_stack(self):
        """End-to-end: the response body is the 400 envelope, not a 500."""
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        from src.api.errors import install_exception_handlers
        from src.api.pagination import decode_token

        app = FastAPI()
        install_exception_handlers(app)

        @app.get("/items")
        def _items(next_token: str | None = None):
            return {"cursor": decode_token(next_token)}

        client = TestClient(app, raise_server_exceptions=False)

        for payload in (_dict_in_list_payload(250), _nested_dict_payload(480)):
            response = client.get("/items", params={"next_token": _b64(payload)})
            assert response.status_code == 400, response.text
            assert response.json()["code"] == "invalid_next_token"

        # And a valid token still round-trips through the same endpoint.
        ok = client.get("/items", params={"next_token": _b64('{"a":1}')})
        assert ok.status_code == 200
        assert ok.json()["cursor"] == {"a": 1}


class TestNoDeserializationVector:
    def test_module_uses_json_only(self):
        """JSON only -- never pickle, eval, marshal, or yaml.load.

        Scans the parsed AST rather than raw text so the module docstring may
        *name* these vectors while the code never calls them.
        """
        import ast
        import inspect

        import src.api.pagination as pagination

        tree = ast.parse(inspect.getsource(pagination))

        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        for forbidden in ("pickle", "marshal", "yaml", "shelve", "dill"):
            assert forbidden not in imported, forbidden

        called = {
            node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        }
        for forbidden in ("eval", "exec", "compile", "__import__"):
            assert forbidden not in called, forbidden

        # The only deserializer in play is json.loads.
        attribute_calls = {
            f"{node.func.value.id}.{node.func.attr}"
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
        }
        deserializers = {c for c in attribute_calls if c.endswith((".loads", ".load"))}
        assert deserializers == {"json.loads"}, deserializers

    def test_pickle_payload_is_rejected_not_executed(self):
        import pickle

        from src.api.errors import ApiError
        from src.api.pagination import decode_token

        token = base64.urlsafe_b64encode(pickle.dumps({"a": 1})).decode().rstrip("=")
        with pytest.raises(ApiError) as exc:
            decode_token(token)
        assert exc.value.status == 400


class TestLimits:
    def test_limit_constants(self):
        from src.api.pagination import DEFAULT_LIMIT, MAX_LIMIT

        assert DEFAULT_LIMIT == 25
        assert MAX_LIMIT == 100
        assert DEFAULT_LIMIT <= MAX_LIMIT


class TestScopeIsNotCarriedByTheToken:
    """The token is unsigned, so it can never be the authorization boundary.

    These tests pin the contract Tasks 9-11 must honor: decode_token returns the
    cursor verbatim and asserts nothing about who may use it.
    """

    def test_decoded_cursor_is_returned_verbatim_without_trust(self):
        from src.api.pagination import decode_token, encode_token

        # A cursor forged to point at another user's page decodes fine -- the
        # endpoint, not the token, must re-apply the requester filter.
        forged = {"user_email": "victim@acme.example", "request_id": "req-victim"}
        assert decode_token(encode_token(forged)) == forged

    def test_module_documents_the_reapply_filter_contract(self):
        import src.api.pagination as pagination

        doc = (pagination.__doc__ or "").lower()
        assert "unsigned" in doc
        assert "authorization" in doc or "authorisation" in doc

    def test_grants_cursor_with_hostile_status_is_flagged_by_validator(self):
        """A hand-crafted grants cursor must not reach core.grants raw: an
        unknown status there raises ValueError -> unhandled 500 on page 2."""
        from src.api.errors import ApiError
        from src.api.pagination import decode_grants_cursor

        for bad in [
            {"status": "../../etc", "key": {}},
            {"status": None, "key": {}},
            {"key": {}},
            {"status": "granted", "key": "not-a-dict"},
            # An empty key is forwarded verbatim as ExclusiveStartKey (the
            # reader only guards `start_key is not None`) and does not match
            # the table's key schema.
            {"status": "granted", "key": {}},
            {"status": ["granted"], "key": {}},
        ]:
            from src.api.pagination import encode_token

            with pytest.raises(ApiError) as exc:
                decode_grants_cursor(encode_token(bad))
            assert exc.value.status == 400
            assert exc.value.code == "invalid_next_token"

    def test_valid_grants_cursor_passes_the_validator(self):
        from src.api.pagination import decode_grants_cursor, encode_token
        from src.core.grants import ACTIVE_GRANT_STATUSES

        status = list(ACTIVE_GRANT_STATUSES)[0]
        cursor = {"status": status, "key": {"request_id": "req-1"}}
        assert decode_grants_cursor(encode_token(cursor)) == cursor

    def test_grants_cursor_none_is_none(self):
        from src.api.pagination import decode_grants_cursor

        assert decode_grants_cursor(None) is None
        assert decode_grants_cursor("") is None

    def test_every_active_grant_status_round_trips_through_validator(self):
        from src.api.pagination import decode_grants_cursor, encode_token
        from src.core.grants import ACTIVE_GRANT_STATUSES

        for status in ACTIVE_GRANT_STATUSES:
            cursor = {"status": status, "key": {"request_id": "r", "seq": Decimal("3")}}
            decoded = decode_grants_cursor(encode_token(cursor))
            assert decoded == cursor
            assert isinstance(decoded["key"]["seq"], Decimal)
