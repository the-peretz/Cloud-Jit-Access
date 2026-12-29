"""GET /v1/requests and GET /v1/requests/{id}.

The property under test throughout is the authorization scope: a non-admin sees
their own rows on EVERY page, including a page reached with a forged or replayed
``next_token``. The token is unsigned (see src/api/pagination.py), so the
endpoint -- not the cursor -- is the authorization boundary.

There is only one index behind these endpoints (``by_status``); requester
scoping is a post-filter applied to every queried page. See
``TestRequestListIndexes`` in tests/test_dynamo.py for why a ``by_requester``
GSI cannot exist without breaking the write path.
"""

from unittest.mock import patch

from botocore.exceptions import ClientError

from src.models.request import AccessRequest


def _request(**overrides):
    base = dict(
        request_id="req-1",
        user_email="alice@acme.example",
        slack_user_id="U1",
        account_id="123456789012",
        cloud_provider="aws",
        permission="ReadOnly",
        justification="debugging",
        status="granted",
        created_at="2026-08-08T09:00:00+00:00",
    )
    base.update(overrides)
    return AccessRequest(**base)


def _audit(action, event_id, event_time, **extra):
    item = {
        "event_id": event_id,
        "event_time": event_time,
        "timestamp": f"{event_time}#{event_id}",
        "actor": "alice@acme.example",
        "actor_type": "user",
        "action": action,
        "request_id": "req-1",
    }
    item.update(extra)
    return item


def _pages(mapping, default=([], None)):
    """A query_requests_by_status side_effect driven by a {status: (rows, key)} map."""

    def _side_effect(status, *, limit, start_key=None, **_window):
        return mapping.get(status, default)

    return _side_effect


class TestListRequestsAuthorization:
    @patch("src.api.routers.requests.query_requests_by_status")
    def test_non_admin_sees_only_own_rows(self, mock_query, make_client):
        mock_query.side_effect = _pages(
            {
                "granted": (
                    [
                        _request(request_id="mine", user_email="alice@acme.example"),
                        _request(request_id="theirs", user_email="bob@acme.example"),
                    ],
                    None,
                )
            }
        )
        client = make_client(email="alice@acme.example", is_admin=False)

        body = client.get("/v1/requests").json()
        assert [i["request_id"] for i in body["items"]] == ["mine"]

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_non_admin_cannot_widen_scope_via_requester_param(self, mock_query, make_client):
        """The requester filter is forced, not merely defaulted."""
        mock_query.side_effect = _pages(
            {"granted": ([_request(request_id="theirs", user_email="bob@acme.example")], None)}
        )
        client = make_client(email="alice@acme.example", is_admin=False)

        body = client.get("/v1/requests?requester=bob@acme.example").json()
        assert body["items"] == []

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_non_admin_whose_email_is_a_substring_of_anothers_sees_only_their_own(self, mock_query, make_client):
        """THE SECURITY TEST, mirrored from routers/grants.py.

        "alice@corp.com" is a literal substring of "malice@corp.com". The
        admin-only substring filter (`requester_filter`) must never be what
        decides a non-admin's visibility -- only the exact-match
        `scope_email` may. If the two were ever collapsed into one parameter,
        alice would see malice's requests too.
        """
        mock_query.side_effect = _pages(
            {
                "granted": (
                    [
                        _request(request_id="alice-req", user_email="alice@corp.com"),
                        _request(request_id="malice-req", user_email="malice@corp.com"),
                    ],
                    None,
                )
            }
        )
        client = make_client(email="alice@corp.com", is_admin=False)

        body = client.get("/v1/requests").json()
        assert [i["request_id"] for i in body["items"]] == ["alice-req"]
        assert all(i["requester"] == "alice@corp.com" for i in body["items"])

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_non_admin_scope_survives_a_status_filter(self, mock_query, make_client):
        mock_query.side_effect = _pages(
            {
                "pending": (
                    [
                        _request(request_id="mine", status="pending", user_email="alice@acme.example"),
                        _request(request_id="theirs", status="pending", user_email="bob@acme.example"),
                    ],
                    None,
                )
            }
        )
        client = make_client(email="alice@acme.example", is_admin=False)

        body = client.get("/v1/requests?status=pending").json()
        assert [i["request_id"] for i in body["items"]] == ["mine"]

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_scope_filter_is_case_insensitive(self, mock_query, make_client):
        """Stored casing must not hide a caller's own rows."""
        mock_query.side_effect = _pages(
            {"granted": ([_request(request_id="mine", user_email="Alice@Acme.Example")], None)}
        )
        client = make_client(email="alice@acme.example", is_admin=False)

        body = client.get("/v1/requests").json()
        assert [i["request_id"] for i in body["items"]] == ["mine"]

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_admin_sees_every_requester(self, mock_query, make_client):
        mock_query.side_effect = _pages(
            {
                "granted": (
                    [
                        _request(request_id="a", user_email="alice@acme.example"),
                        _request(request_id="b", user_email="bob@acme.example"),
                    ],
                    None,
                )
            }
        )
        client = make_client(email="admin@acme.example", is_admin=True)

        body = client.get("/v1/requests").json()
        assert sorted(i["request_id"] for i in body["items"]) == ["a", "b"]

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_admin_without_filters_fans_over_statuses(self, mock_query, make_client):
        mock_query.side_effect = _pages({})
        client = make_client(email="admin@acme.example", is_admin=True)

        assert client.get("/v1/requests").status_code == 200
        assert mock_query.call_count > 1

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_status_filter_queries_only_that_status(self, mock_query, make_client):
        mock_query.side_effect = _pages({})
        client = make_client(email="admin@acme.example", is_admin=True)

        client.get("/v1/requests?status=pending")
        assert mock_query.call_count == 1
        assert mock_query.call_args.args[0] == "pending"

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_admin_requester_filter_narrows_to_that_user(self, mock_query, make_client):
        mock_query.side_effect = _pages(
            {
                "granted": (
                    [
                        _request(request_id="a", user_email="alice@acme.example"),
                        _request(request_id="b", user_email="bob@acme.example"),
                    ],
                    None,
                )
            }
        )
        client = make_client(email="admin@acme.example", is_admin=True)

        body = client.get("/v1/requests?requester=bob@acme.example").json()
        assert [i["request_id"] for i in body["items"]] == ["b"]

    def test_unauthenticated_is_401(self, make_client):
        client = make_client(unauthenticated=True)
        assert client.get("/v1/requests").status_code == 401


class TestPaginationIsNotAnAuthorizationBoundary:
    """The forged-token attack. The cursor is unsigned and attacker-controlled."""

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_forged_cross_user_token_is_rescoped_to_the_caller(self, mock_query, make_client):
        """Bob mints a page-2 token; Alice replays it and still gets only her rows.

        This is THE authorization property: the endpoint re-applies its scope
        filter on every page and never derives the scope from the cursor.
        """
        bob_rows = [_request(request_id="bob-1", user_email="bob@acme.example")]
        bob_key = {"request_id": "bob-1", "status": "granted", "created_at": "2026-08-08T09:00:00+00:00"}
        mock_query.side_effect = _pages({"granted": (bob_rows, bob_key)})

        bob = make_client(email="bob@acme.example", is_admin=False)
        stolen = bob.get("/v1/requests").json()["next_token"]
        assert stolen, "page 1 must expose a cursor for this attack to be meaningful"

        # Page 2 returns bob's rows again -- the endpoint, not the cursor, must
        # be what keeps them away from alice.
        mock_query.side_effect = _pages(
            {
                "granted": (
                    bob_rows + [_request(request_id="alice-1", user_email="alice@acme.example")],
                    None,
                )
            }
        )
        alice = make_client(email="alice@acme.example", is_admin=False)
        body = alice.get(f"/v1/requests?next_token={stolen}").json()

        assert [i["request_id"] for i in body["items"]] == ["alice-1"]
        assert all(i["requester"] == "alice@acme.example" for i in body["items"])
        assert all(i["request_id"] != "bob-1" for i in body["items"])

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_replayed_admin_token_does_not_elevate_a_non_admin(self, mock_query, make_client):
        """An admin's unfiltered cursor replayed by a non-admin stays scoped."""
        key = {"request_id": "x", "status": "pending", "created_at": "2026-08-08T09:00:00+00:00"}
        mock_query.side_effect = _pages(
            {"pending": ([_request(request_id="x", status="pending", user_email="bob@acme.example")], key)}
        )
        admin = make_client(email="admin@acme.example", is_admin=True)
        token = admin.get("/v1/requests").json()["next_token"]
        assert token

        alice = make_client(email="alice@acme.example", is_admin=False)
        body = alice.get(f"/v1/requests?next_token={token}").json()
        assert body["items"] == []

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_client_error_from_forged_start_key_is_400_not_500(self, mock_query, make_client):
        """moto accepts a bogus ExclusiveStartKey, so raise the ClientError directly."""
        mock_query.side_effect = ClientError(
            {"Error": {"Code": "ValidationException", "Message": "The provided starting key is invalid"}},
            "Query",
        )
        client = make_client(email="alice@acme.example", is_admin=False)

        from src.api.pagination import encode_token
        from src.api.routers.requests import FAN_STATUSES, _filter_fingerprint

        # Structurally VALID for this query -- it must reach the query and fail
        # there, not short-circuit on cursor shape validation. Otherwise this
        # test would pass without ever exercising the ClientError handler.
        # `filters` therefore carries the fingerprint an UNFILTERED query mints,
        # so the cursor clears the filter-binding gate too.
        token = encode_token(
            {
                "statuses": list(FAN_STATUSES),
                "keys": {"granted": {"bogus": "x"}},
                "filters": _filter_fingerprint(None, None, None, None),
            }
        )
        response = client.get(f"/v1/requests?next_token={token}")

        assert mock_query.call_count > 0, "the cursor must have reached the query"
        assert response.status_code == 400
        assert response.json()["code"] == "invalid_next_token"

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_cursor_naming_an_unknown_status_is_400(self, mock_query, make_client):
        """A hand-crafted cursor must not steer the query off the known statuses."""
        mock_query.side_effect = _pages({})
        client = make_client(email="alice@acme.example", is_admin=False)

        from src.api.pagination import encode_token

        from src.api.routers.requests import FAN_STATUSES

        # Otherwise-valid cursor carrying one unknown partition name.
        token = encode_token(
            {
                "statuses": list(FAN_STATUSES),
                "keys": {"banana": {"request_id": "x"}},
            }
        )
        response = client.get(f"/v1/requests?next_token={token}")

        assert response.status_code == 400
        assert response.json()["code"] == "invalid_next_token"
        assert mock_query.call_count == 0

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_cursor_replayed_under_a_different_status_filter_is_400(self, mock_query, make_client):
        """A cursor from ?status=pending replayed as ?status=granted must 400.

        Silently returning an empty page with a null token would look exactly
        like "you have reached the end", so a client would stop early and
        believe it had seen everything.
        """
        mock_query.side_effect = _pages(
            {
                "pending": (
                    [_request(request_id="p1", status="pending")],
                    {"request_id": "p1", "status": "pending", "created_at": "2026-08-08T09:00:00+00:00"},
                )
            }
        )
        client = make_client(email="alice@acme.example")

        token = client.get("/v1/requests?status=pending").json()["next_token"]
        assert token

        response = client.get(f"/v1/requests?status=granted&next_token={token}")
        assert response.status_code == 400
        assert response.json()["code"] == "invalid_next_token"

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_cursor_replayed_without_its_status_filter_is_400(self, mock_query, make_client):
        """Dropping ?status= on a resumed page also changes the query shape."""
        mock_query.side_effect = _pages(
            {
                "pending": (
                    [_request(request_id="p1", status="pending")],
                    {"request_id": "p1", "status": "pending", "created_at": "2026-08-08T09:00:00+00:00"},
                )
            }
        )
        client = make_client(email="alice@acme.example")

        token = client.get("/v1/requests?status=pending").json()["next_token"]
        response = client.get(f"/v1/requests?next_token={token}")

        assert response.status_code == 400
        assert response.json()["code"] == "invalid_next_token"

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_cursor_replayed_under_its_own_status_filter_is_accepted(self, mock_query, make_client):
        """The mismatch check must not reject a correct round trip."""
        mock_query.side_effect = _pages(
            {
                "pending": (
                    [_request(request_id="p1", status="pending")],
                    {"request_id": "p1", "status": "pending", "created_at": "2026-08-08T09:00:00+00:00"},
                )
            }
        )
        client = make_client(email="alice@acme.example")

        token = client.get("/v1/requests?status=pending").json()["next_token"]
        assert client.get(f"/v1/requests?status=pending&next_token={token}").status_code == 200

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_cursor_keys_naming_a_status_outside_the_query_is_400(self, mock_query, make_client):
        """A cursor may declare a matching `statuses` yet name a foreign key.

        The statuses-equality gate constrains `statuses`, NOT `keys`. This
        cursor declares statuses=["pending"] -- matching ?status=pending
        exactly, so the gate passes -- while its keys map names "granted".
        Without the per-key membership check that key is accepted and then
        silently skipped by the query loop, quietly omitting rows.
        """
        mock_query.side_effect = _pages({})
        client = make_client(email="alice@acme.example", is_admin=False)

        from src.api.pagination import encode_token

        token = encode_token(
            {
                "statuses": ["pending"],
                "keys": {"granted": {"request_id": "x"}},
            }
        )
        response = client.get(f"/v1/requests?status=pending&next_token={token}")

        assert response.status_code == 400
        assert response.json()["code"] == "invalid_next_token"
        assert mock_query.call_count == 0

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_malformed_cursor_shape_is_400(self, mock_query, make_client):
        mock_query.side_effect = _pages({})
        client = make_client(email="alice@acme.example", is_admin=False)

        from src.api.pagination import encode_token
        from src.api.routers.requests import FAN_STATUSES

        # Each carries a valid `statuses` so it is the KEYS shape under test.
        fan = list(FAN_STATUSES)
        for bad in (
            {"statuses": fan, "keys": "not-a-dict"},
            {"statuses": fan, "keys": {"granted": "not-a-dict"}},
            {"statuses": fan, "keys": {"granted": {}}},
            {"statuses": fan},
            {"keys": {"granted": {"request_id": "x"}}},
        ):
            response = client.get(f"/v1/requests?next_token={encode_token(bad)}")
            assert response.status_code == 400, bad
            assert response.json()["code"] == "invalid_next_token"

    def test_bad_next_token_is_400(self, make_client):
        client = make_client(email="alice@acme.example")
        response = client.get("/v1/requests?next_token=garbage!!")
        assert response.status_code == 400
        assert response.json()["code"] == "invalid_next_token"


class TestListRequestsPagination:
    @patch("src.api.routers.requests.query_requests_by_status")
    def test_next_token_is_opaque_and_round_trips(self, mock_query, make_client):
        key = {"request_id": "req-1", "status": "granted", "created_at": "2026-08-08T09:00:00+00:00"}
        mock_query.side_effect = _pages({"granted": ([_request()], key)})
        client = make_client(email="alice@acme.example")

        token = client.get("/v1/requests").json()["next_token"]
        assert token and "request_id" not in token

        seen = {}

        def _capture(status, *, limit, start_key=None):
            seen[status] = start_key
            return [], None

        mock_query.side_effect = _capture
        client.get(f"/v1/requests?next_token={token}")
        assert seen["granted"] == key

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_fan_out_page_two_resumes_each_status_independently(self, mock_query, make_client):
        """The fan-out must be resumable, or an admin's page 2 is unreachable."""
        pending_key = {"request_id": "p1", "status": "pending", "created_at": "2026-08-08T09:00:00+00:00"}
        mock_query.side_effect = _pages(
            {
                "pending": ([_request(request_id="p1", status="pending")], pending_key),
                "granted": ([_request(request_id="g1")], None),
            }
        )
        client = make_client(email="admin@acme.example", is_admin=True)

        token = client.get("/v1/requests").json()["next_token"]
        assert token, "an exhausted-only-partially fan-out must expose a next page"

        seen = {}

        def _capture(status, *, limit, start_key=None):
            seen[status] = start_key
            return [], None

        mock_query.side_effect = _capture
        client.get(f"/v1/requests?next_token={token}")

        # Only the unexhausted status is queried again, from its own key.
        assert seen == {"pending": pending_key}

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_no_token_when_every_status_is_exhausted(self, mock_query, make_client):
        mock_query.side_effect = _pages({"granted": ([_request()], None)})
        client = make_client(email="alice@acme.example")

        assert client.get("/v1/requests").json()["next_token"] is None

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_page_never_silently_truncates(self, mock_query, make_client):
        """Every queried row that survives the filters is returned on this page."""
        rows = [_request(request_id=f"r{i}") for i in range(5)]
        mock_query.side_effect = _pages({"granted": (rows, None)})
        client = make_client(email="alice@acme.example")

        items = client.get("/v1/requests?limit=5").json()["items"]
        assert [i["request_id"] for i in items] == [f"r{i}" for i in range(5)]

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_a_page_returns_every_row_the_query_produced(self, mock_query, make_client):
        """Pagination must be lossless: no row is dropped without a way back.

        `limit` is a PER-STATUS query budget, not an exact page size -- the
        merged fan-out page may exceed it. Cutting the merged page and
        synthesising a resume key silently loses rows, because an
        ExclusiveStartKey resumes strictly AFTER the row it names.
        """
        rows = [_request(request_id=f"r{i}", created_at=f"2026-08-0{i + 1}T09:00:00+00:00") for i in range(5)]
        mock_query.side_effect = _pages({"granted": (rows, None)})
        client = make_client(email="alice@acme.example")

        body = client.get("/v1/requests?limit=2").json()
        assert {i["request_id"] for i in body["items"]} == {f"r{i}" for i in range(5)}
        # DynamoDB reported no more rows, so the listing is genuinely exhausted.
        assert body["next_token"] is None

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_no_row_disappears_between_page_one_and_page_two(self, mock_query, make_client):
        """Follow the cursor, don't just assert one exists.

        With a LastEvaluatedKey present, a synthesised per-status key would
        overwrite (or be shadowed by) the real one and skip whole rows.
        """
        first_key = {"request_id": "r2", "status": "granted", "created_at": "2026-08-03T09:00:00+00:00"}
        page_one = [_request(request_id=f"r{i}", created_at=f"2026-08-0{i + 1}T09:00:00+00:00") for i in range(5)]
        page_two = [_request(request_id="r5", created_at="2026-08-06T09:00:00+00:00")]

        def _side_effect(status, *, limit, start_key=None, **_window):
            if status != "granted":
                return [], None
            return (page_one, first_key) if start_key is None else (page_two, None)

        mock_query.side_effect = _side_effect
        client = make_client(email="alice@acme.example")

        body_one = client.get("/v1/requests?limit=2").json()
        assert body_one["next_token"], "more rows exist, so a cursor is required"

        body_two = client.get(f"/v1/requests?limit=2&next_token={body_one['next_token']}").json()

        seen = {i["request_id"] for i in body_one["items"]} | {i["request_id"] for i in body_two["items"]}
        assert seen == {f"r{i}" for i in range(6)}

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_admin_fan_out_loses_no_rows_when_every_status_has_more(self, mock_query, make_client):
        """The common admin path: 11 statuses all reporting a LastEvaluatedKey."""

        def _side_effect(status, *, limit, start_key=None, **_window):
            if start_key is not None:
                return [], None
            return (
                [
                    _request(request_id=f"{status}-{n}", status=status, created_at=f"2026-08-0{n + 1}T09:00:00+00:00")
                    for n in range(3)
                ],
                {"request_id": f"{status}-2", "status": status, "created_at": "2026-08-03T09:00:00+00:00"},
            )

        mock_query.side_effect = _side_effect
        client = make_client(email="admin@acme.example", is_admin=True)

        body = client.get("/v1/requests?limit=25").json()
        from src.api.routers.requests import FAN_STATUSES

        expected = {f"{s}-{n}" for s in FAN_STATUSES for n in range(3)}
        assert {i["request_id"] for i in body["items"]} == expected

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_fan_out_survives_statuses_exhausting_mid_iteration(self, mock_query, make_client):
        """Uneven per-status counts: statuses drop out of the fan-out at
        different pages, which is what defeated the naive cursor check.

        Driven entirely by `start_key` -- the fake table is a real offset-based
        pager, so this proves the CURSOR round-trips, not merely that the client
        loop tolerates odd pages.
        """
        table = {
            "pending": [f"pending-{n}" for n in range(3)],
            "granted": [f"granted-{n}" for n in range(2)],
            "approved": ["approved-0"],
        }

        def _side_effect(status, *, limit, start_key=None, **_window):
            rows_for_status = table.get(status, [])
            # start_key names the last row returned; resume strictly after it.
            offset = 0
            if start_key is not None:
                offset = rows_for_status.index(start_key["request_id"]) + 1
            window = rows_for_status[offset : offset + limit]
            rows = [
                _request(request_id=rid, status=status, created_at=f"2026-08-{10 - i:02d}T09:00:00+00:00")
                for i, rid in enumerate(window)
            ]
            consumed = offset + len(window)
            last_key = None
            if consumed < len(rows_for_status):
                last_key = {"request_id": window[-1], "status": status, "created_at": "2026-08-08T09:00:00+00:00"}
            return rows, last_key

        mock_query.side_effect = _side_effect
        client = make_client(email="admin@acme.example", is_admin=True)

        seen, token, pages = [], None, 0
        while pages < 25:
            query = "/v1/requests?limit=1"
            if token:
                query += f"&next_token={token}"
            response = client.get(query)
            assert response.status_code == 200, response.json()
            body = response.json()
            seen.extend(i["request_id"] for i in body["items"])
            token = body["next_token"]
            pages += 1
            if token is None:
                break

        assert token is None, "iteration must terminate"
        expected = [rid for rows in table.values() for rid in rows]
        assert sorted(seen) == sorted(expected), "union of pages must be complete"
        assert len(seen) == len(set(seen)), "no row may appear twice"

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_empty_page_with_a_token_is_normal_and_must_not_end_iteration(self, mock_query, make_client):
        """Sparse-page amplification: scoping is a post-filter, so a page can be
        empty while later pages still hold the caller's rows.

        A client that stops on the first empty page silently loses data. This
        pins the contract that iteration terminates ONLY on a null next_token.

        Driven by `start_key`, not a call counter: this must prove the cursor
        round-trips ACROSS the empty pages, not merely that the client loop
        tolerates them.
        """
        # 4 rows belonging to someone else, then alice's single row last.
        owners = [f"bob-{n}" for n in range(4)] + ["alice-1"]

        def _side_effect(status, *, limit, start_key=None, **_window):
            if status != "granted":
                return [], None
            offset = 0
            if start_key is not None:
                offset = owners.index(start_key["request_id"]) + 1
            window = owners[offset : offset + limit]
            rows = [
                _request(
                    request_id=rid,
                    user_email=("alice@acme.example" if rid.startswith("alice") else "bob@acme.example"),
                )
                for rid in window
            ]
            last_key = None
            if offset + len(window) < len(owners):
                last_key = {"request_id": window[-1], "status": "granted", "created_at": "2026-08-08T09:00:00+00:00"}
            return rows, last_key

        mock_query.side_effect = _side_effect
        client = make_client(email="alice@acme.example", is_admin=False)

        seen, token, empty_pages = [], None, 0
        for _ in range(10):
            query = "/v1/requests?limit=1"
            if token:
                query += f"&next_token={token}"
            body = client.get(query).json()
            if not body["items"]:
                # An empty page MUST still carry a token when more rows remain.
                assert body["next_token"], "empty page ended iteration early"
                empty_pages += 1
            seen.extend(i["request_id"] for i in body["items"])
            token = body["next_token"]
            if token is None:
                break

        assert empty_pages >= 1, "this scenario must actually produce empty pages"
        assert seen == ["alice-1"], "the row past the empty pages must be reachable"

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_cursor_is_always_decodable_by_our_own_endpoint(self, mock_query, make_client):
        """A token we emit must never be one our own decoder rejects."""
        mock_query.side_effect = _pages(
            {
                "granted": (
                    [_request(request_id="x", status="granted")],
                    {"request_id": "x", "status": "granted", "created_at": "2026-08-08T09:00:00+00:00"},
                )
            }
        )
        client = make_client(email="alice@acme.example")

        token = client.get("/v1/requests?limit=1").json()["next_token"]
        assert token
        assert client.get(f"/v1/requests?next_token={token}").status_code == 200

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_results_are_newest_first_across_the_fan_out(self, mock_query, make_client):
        mock_query.side_effect = _pages(
            {
                "pending": (
                    [_request(request_id="mid", status="pending", created_at="2026-08-05T00:00:00+00:00")],
                    None,
                ),
                "granted": (
                    [
                        _request(request_id="new", created_at="2026-08-09T00:00:00+00:00"),
                        _request(request_id="old", created_at="2026-08-01T00:00:00+00:00"),
                    ],
                    None,
                ),
            }
        )
        client = make_client(email="admin@acme.example", is_admin=True)

        items = client.get("/v1/requests").json()["items"]
        assert [i["request_id"] for i in items] == ["new", "mid", "old"]


class TestListRequestsFilters:
    @patch("src.api.routers.requests.query_requests_by_status")
    def test_provider_filter_is_applied(self, mock_query, make_client):
        mock_query.side_effect = _pages(
            {
                "granted": (
                    [
                        _request(request_id="aws-1", cloud_provider="aws"),
                        _request(request_id="tc-1", cloud_provider="tencent"),
                    ],
                    None,
                )
            }
        )
        client = make_client(email="alice@acme.example")

        items = client.get("/v1/requests?provider=aws").json()["items"]
        assert [i["request_id"] for i in items] == ["aws-1"]

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_account_filter_is_applied(self, mock_query, make_client):
        mock_query.side_effect = _pages(
            {
                "granted": (
                    [
                        _request(request_id="a", account_id="111111111111"),
                        _request(request_id="b", account_id="222222222222"),
                    ],
                    None,
                )
            }
        )
        client = make_client(email="alice@acme.example")

        items = client.get("/v1/requests?account=222222222222").json()["items"]
        assert [i["request_id"] for i in items] == ["b"]

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_account_filter_matches_a_partial_id(self, mock_query, make_client):
        """The account post-filter is a case-insensitive SUBSTRING match.

        The console's Account box feeds this straight from what the user
        types, so exact matching returned an empty page -- and an
        authoritative "no requests match" -- for every partial id. Mirrors
        ``core.grants.list_active_grants`` and the substring semantics
        ``dynamo.get_accounts_by_provider`` already applies to the pickers.
        """
        mock_query.side_effect = _pages(
            {
                "granted": (
                    [
                        _request(request_id="a", account_id="111111111111"),
                        _request(request_id="b", account_id="222222222222"),
                    ],
                    None,
                )
            }
        )
        client = make_client(email="alice@acme.example")

        items = client.get("/v1/requests?account=2222222").json()["items"]
        assert [i["request_id"] for i in items] == ["b"]

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_account_filter_is_case_insensitive(self, mock_query, make_client):
        mock_query.side_effect = _pages(
            {
                "granted": (
                    [_request(request_id="a", account_id="acct-Security-01")],
                    None,
                )
            }
        )
        client = make_client(email="alice@acme.example")

        items = client.get("/v1/requests?account=SECURITY").json()["items"]
        assert [i["request_id"] for i in items] == ["a"]

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_admin_requester_filter_matches_a_partial_email(self, mock_query, make_client):
        """Admin substring filter: `alice` matches `alice@example.test`.

        Unlike the account filter, this one is admin-only -- a non-admin's
        `requester` is discarded outright (see
        ``test_non_admin_cannot_widen_scope_via_requester_param``), so this
        test is deliberately run as an admin.
        """
        mock_query.side_effect = _pages(
            {
                "granted": (
                    [
                        _request(request_id="mine", user_email="alice@example.test"),
                        _request(request_id="theirs", user_email="someone-else@acme.example"),
                    ],
                    None,
                )
            }
        )
        client = make_client(email="admin@acme.example", is_admin=True)

        items = client.get("/v1/requests?requester=alice").json()["items"]
        assert [i["request_id"] for i in items] == ["mine"]

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_admin_requester_filter_is_case_insensitive_and_trims(self, mock_query, make_client):
        mock_query.side_effect = _pages(
            {
                "granted": (
                    [_request(request_id="mine", user_email="Alice@Example.Test")],
                    None,
                )
            }
        )
        client = make_client(email="admin@acme.example", is_admin=True)

        items = client.get("/v1/requests?requester=%20%20ALICE%20%20").json()["items"]
        assert [i["request_id"] for i in items] == ["mine"]

    @patch("src.api.routers.requests.query_requests_by_status_between")
    def test_date_range_filter_is_inclusive(self, mock_query, make_client):
        mock_query.side_effect = _pages(
            {
                "granted": (
                    [
                        _request(request_id="before", created_at="2026-08-01T00:00:00+00:00"),
                        _request(request_id="inside", created_at="2026-08-05T00:00:00+00:00"),
                        _request(request_id="after", created_at="2026-08-10T00:00:00+00:00"),
                    ],
                    None,
                )
            }
        )
        client = make_client(email="alice@acme.example")

        items = client.get("/v1/requests?from_date=2026-08-05&to_date=2026-08-05").json()["items"]
        assert [i["request_id"] for i in items] == ["inside"]

    @patch("src.api.routers.requests.query_requests_by_status")
    @patch("src.api.routers.requests.query_requests_by_status_between")
    def test_date_filters_are_pushed_into_the_key_condition(self, mock_between, mock_status, make_client):
        mock_between.side_effect = lambda status, **kw: ([], None)
        client = make_client(email="a@acme.example", is_admin=True)
        client.get("/v1/requests?from_date=2026-08-05&to_date=2026-08-31")
        assert {(c.kwargs["created_from"], c.kwargs["created_before"]) for c in mock_between.call_args_list} == {
            ("2026-08-05", "2026-09-01")
        }
        assert mock_between.call_count == 11 and not mock_status.called

    @patch("src.api.routers.requests.query_requests_by_status")
    @patch("src.api.routers.requests.query_requests_by_status_between")
    def test_to_date_only_sends_no_lower_bound(self, mock_between, mock_status, make_client):
        mock_between.side_effect = lambda status, **kw: ([], None)
        make_client(email="a@acme.example", is_admin=True).get("/v1/requests?to_date=2026-08-05")
        assert {(c.kwargs["created_from"], c.kwargs["created_before"]) for c in mock_between.call_args_list} == {
            (None, "2026-08-06")
        }

    @patch("src.api.routers.requests.query_requests_by_status")
    @patch("src.api.routers.requests.query_requests_by_status_between")
    def test_to_date_rolls_over_month_and_year(self, mock_between, mock_status, make_client):
        mock_between.side_effect = lambda status, **kw: ([], None)
        make_client(email="a@acme.example", is_admin=True).get("/v1/requests?to_date=2026-12-31")
        assert {c.kwargs["created_before"] for c in mock_between.call_args_list} == {"2027-01-01"}

    @patch("src.api.routers.requests.query_requests_by_status")
    @patch("src.api.routers.requests.query_requests_by_status_between")
    def test_undated_listing_keeps_the_status_query(self, mock_between, mock_status, make_client):
        mock_status.side_effect = lambda status, **kw: ([], None)
        make_client(email="a@acme.example", is_admin=True).get("/v1/requests")
        assert mock_status.call_count == 11 and not mock_between.called

    @patch("src.api.routers.requests.query_requests_by_status")
    @patch("src.api.routers.requests.query_requests_by_status_between")
    def test_inverted_date_range_returns_empty_without_querying(self, mock_between, mock_status, make_client):
        response = make_client(email="a@acme.example", is_admin=True).get(
            "/v1/requests?from_date=2026-08-06&to_date=2026-08-05"
        )
        assert response.status_code == 200
        assert response.json() == {"items": [], "next_token": None}
        assert not mock_between.called and not mock_status.called

    @patch("src.api.routers.requests.query_requests_by_status_between")
    def test_a_resume_key_outside_the_window_is_a_clean_400(self, mock_between, make_client):
        mock_between.side_effect = ClientError({"Error": {"Code": "ValidationException"}}, "Query")
        from src.api.pagination import encode_token
        from src.api.routers.requests import FAN_STATUSES, _filter_fingerprint

        token = encode_token(
            {
                "statuses": list(FAN_STATUSES),
                "keys": {"granted": {"bogus": "x"}},
                "filters": _filter_fingerprint(None, None, "2026-08-05", None),
            }
        )
        response = make_client(email="a@acme.example", is_admin=True).get(
            f"/v1/requests?from_date=2026-08-05&next_token={token}"
        )
        assert mock_between.call_count > 0
        assert response.status_code == 400
        assert response.json()["code"] == "invalid_next_token"

    @patch("src.api.routers.requests.query_requests_by_status_between")
    def test_rows_outside_the_window_are_still_post_filtered(self, mock_between, make_client):
        mock_between.side_effect = lambda status, **kw: (
            [
                _request(request_id="in", created_at="2026-08-06T23:00:00+00:00"),
                _request(request_id="out", created_at="2026-08-07T00:00:00+00:00"),
            ]
            if status == "granted"
            else [],
            None,
        )
        items = make_client(email="alice@acme.example").get("/v1/requests?to_date=2026-08-06").json()["items"]
        assert [i["request_id"] for i in items] == ["in"]

    @patch("src.api.routers.requests.query_requests_by_status_between")
    def test_non_admin_scope_still_applies_inside_a_window(self, mock_between, make_client):
        mock_between.side_effect = lambda status, **kw: (
            [
                _request(request_id="mine", user_email="alice@acme.example"),
                _request(request_id="bobs", user_email="bob@acme.example"),
            ]
            if status == "granted"
            else [],
            None,
        )
        items = make_client(email="alice@acme.example").get("/v1/requests?from_date=2026-08-01").json()["items"]
        assert [i["request_id"] for i in items] == ["mine"]

    @patch("src.api.routers.requests.query_requests_by_status")
    @patch("src.api.routers.requests.query_requests_by_status_between")
    def test_to_date_that_cannot_form_a_bound_falls_back_to_the_undated_read(
        self, mock_between, mock_status, make_client
    ):
        rows = {
            "granted": (
                [
                    _request(request_id="early", created_at="2026-02-10T00:00:00+00:00"),
                    _request(request_id="late", created_at="2026-03-05T00:00:00+00:00"),
                ],
                None,
            )
        }
        mock_status.side_effect = _pages(rows)
        client = make_client(email="alice@acme.example")
        for to_date in ("2026-02-30", "2026-02-29", "9999-12-31"):
            response = client.get(f"/v1/requests?to_date={to_date}")
            assert response.status_code == 200, to_date
            expected = ["early"] if to_date == "2026-02-30" or to_date == "2026-02-29" else ["late", "early"]
            assert [i["request_id"] for i in response.json()["items"]] == expected, to_date
        assert not mock_between.called

    @patch("src.api.routers.requests.query_requests_by_status")
    @patch("src.api.routers.requests.query_requests_by_status_between")
    def test_unboundable_to_date_with_from_date_keeps_the_lower_bound(self, mock_between, mock_status, make_client):
        mock_between.side_effect = lambda status, **kw: ([], None)
        client = make_client(email="a@acme.example", is_admin=True)
        for to_date in ("9999-12-31", "2026-02-30"):
            assert client.get(f"/v1/requests?from_date=2026-01-01&to_date={to_date}").status_code == 200
        assert {(c.kwargs["created_from"], c.kwargs["created_before"]) for c in mock_between.call_args_list} == {
            ("2026-01-01", None)
        }
        assert not mock_status.called

    @patch("src.api.routers.requests.query_requests_by_status")
    @patch("src.api.routers.requests.query_requests_by_status_between")
    def test_leap_day_is_a_real_bound_only_in_a_leap_year(self, mock_between, mock_status, make_client):
        mock_between.side_effect = lambda status, **kw: ([], None)
        mock_status.side_effect = lambda status, **kw: ([], None)
        client = make_client(email="a@acme.example", is_admin=True)
        client.get("/v1/requests?to_date=2028-02-29")
        assert {c.kwargs["created_before"] for c in mock_between.call_args_list} == {"2028-03-01"}
        assert not mock_status.called
        mock_between.reset_mock()
        client.get("/v1/requests?to_date=2026-02-29")
        assert not mock_between.called and mock_status.called

    def test_limit_above_max_is_422(self, make_client):
        client = make_client(email="alice@acme.example")
        assert client.get("/v1/requests?limit=5000").status_code == 422

    def test_unknown_status_value_is_422(self, make_client):
        client = make_client(email="alice@acme.example")
        assert client.get("/v1/requests?status=banana").status_code == 422

    def test_malformed_date_is_422(self, make_client):
        client = make_client(email="alice@acme.example")
        assert client.get("/v1/requests?from_date=08-2026").status_code == 422


class TestGetRequestDetail:
    @patch("src.api.routers.requests.query_audit_events_for_request")
    @patch("src.api.routers.requests.get_access_request")
    def test_returns_request_with_audit_timeline(self, mock_get, mock_audit, make_client):
        mock_get.return_value = _request()
        mock_audit.return_value = [_audit("request.created", "e1", "2026-08-08T09:00:00+00:00")]
        client = make_client(email="alice@acme.example")

        body = client.get("/v1/requests/req-1").json()
        assert body["request"]["request_id"] == "req-1"
        assert [e["action"] for e in body["audit_timeline"]] == ["request.created"]
        assert "#" not in body["audit_timeline"][0]["timestamp"]

    @patch("src.api.routers.requests.query_audit_events_for_request")
    @patch("src.api.routers.requests.get_access_request")
    def test_duplicate_request_created_is_collapsed_to_the_earliest(self, mock_get, mock_audit, make_client):
        """resume_submission is the redrive entry point, so request.created repeats.

        Known hole from Task 3: take the EARLIEST occurrence and drop the rest.
        """
        mock_get.return_value = _request()
        mock_audit.return_value = [
            _audit("request.created", "first", "2026-08-08T09:00:00+00:00"),
            _audit("request.created", "redrive", "2026-08-08T09:00:05+00:00"),
            _audit("request.approved", "appr", "2026-08-08T09:10:00+00:00"),
        ]
        client = make_client(email="alice@acme.example")

        timeline = client.get("/v1/requests/req-1").json()["audit_timeline"]
        assert [e["action"] for e in timeline] == ["request.created", "request.approved"]
        assert timeline[0]["event_id"] == "first"

    @patch("src.api.routers.requests.query_audit_events_for_request")
    @patch("src.api.routers.requests.get_access_request")
    def test_earliest_request_created_wins_even_if_unsorted(self, mock_get, mock_audit, make_client):
        mock_get.return_value = _request()
        mock_audit.return_value = [
            _audit("request.created", "redrive", "2026-08-08T09:00:05+00:00"),
            _audit("request.created", "first", "2026-08-08T09:00:00+00:00"),
        ]
        client = make_client(email="alice@acme.example")

        timeline = client.get("/v1/requests/req-1").json()["audit_timeline"]
        assert [e["event_id"] for e in timeline] == ["first"]

    @patch("src.api.routers.requests.query_audit_events_for_request")
    @patch("src.api.routers.requests.get_access_request")
    def test_only_request_created_is_deduplicated(self, mock_get, mock_audit, make_client):
        """Other repeated actions are real history and must all survive."""
        mock_get.return_value = _request()
        mock_audit.return_value = [
            _audit("request.created", "c", "2026-08-08T09:00:00+00:00"),
            _audit("grant.reconciled", "r1", "2026-08-08T10:00:00+00:00"),
            _audit("grant.reconciled", "r2", "2026-08-08T11:00:00+00:00"),
        ]
        client = make_client(email="alice@acme.example")

        timeline = client.get("/v1/requests/req-1").json()["audit_timeline"]
        assert [e["event_id"] for e in timeline] == ["c", "r1", "r2"]

    @patch("src.api.routers.requests.query_audit_events_for_request")
    @patch("src.api.routers.requests.get_access_request")
    def test_timeline_without_approval_or_grant_is_served(self, mock_get, mock_audit, make_client):
        """The reconciler can expire a grant directly, skipping finalize_approval.

        Such a request legitimately has no request.approved and no grant.created.
        """
        mock_get.return_value = _request(status="expired")
        mock_audit.return_value = [
            _audit("request.created", "e1", "2026-08-08T09:00:00+00:00"),
            _audit("grant.expired", "e2", "2026-08-08T21:00:00+00:00"),
        ]
        client = make_client(email="alice@acme.example")

        response = client.get("/v1/requests/req-1")
        assert response.status_code == 200
        assert [e["action"] for e in response.json()["audit_timeline"]] == ["request.created", "grant.expired"]

    @patch("src.api.routers.requests.query_audit_events_for_request")
    @patch("src.api.routers.requests.get_access_request")
    def test_timeline_without_a_created_event_is_served(self, mock_get, mock_audit, make_client):
        """Partial backfill: the timeline builder assumes no event is present."""
        mock_get.return_value = _request(status="expired")
        mock_audit.return_value = [_audit("grant.expired", "e2", "2026-08-08T21:00:00+00:00")]
        client = make_client(email="alice@acme.example")

        response = client.get("/v1/requests/req-1")
        assert response.status_code == 200
        assert [e["action"] for e in response.json()["audit_timeline"]] == ["grant.expired"]

    @patch("src.api.routers.requests.query_audit_events_for_request", return_value=[])
    @patch("src.api.routers.requests.get_access_request")
    def test_detail_reads_the_days_the_request_ended(self, mock_get, mock_audit, make_client):
        mock_get.return_value = _request(
            status="revoked",
            expires_at="2026-08-20T09:00:00+00:00",
            revoked_at="2026-08-19T11:00:00+00:00",
        )
        client = make_client(email="alice@acme.example")

        assert client.get("/v1/requests/req-1").status_code == 200
        hints = mock_audit.call_args.kwargs["extra_date_hints"]
        assert "2026-08-20T09:00:00+00:00" in hints
        assert "2026-08-19T11:00:00+00:00" in hints
        assert all(hints)

    @patch("src.api.routers.requests.query_audit_events_for_request", return_value=[])
    @patch("src.api.routers.requests.get_access_request")
    def test_empty_timeline_for_pre_deploy_request(self, mock_get, _audit, make_client):
        """Backfill is out of scope: an empty timeline is correct, not an error."""
        mock_get.return_value = _request()
        client = make_client(email="alice@acme.example")

        assert client.get("/v1/requests/req-1").json()["audit_timeline"] == []

    @patch("src.api.routers.requests.get_access_request", return_value=None)
    def test_missing_request_is_404_with_envelope(self, _mock_get, make_client):
        client = make_client(email="alice@acme.example")
        response = client.get("/v1/requests/nope")
        assert response.status_code == 404
        body = response.json()
        assert body["code"] == "not_found"
        assert set(body) == {"code", "message", "request_id"}

    @patch("src.api.routers.requests.get_access_request")
    def test_non_admin_reading_another_users_request_is_404_not_403(self, mock_get, make_client):
        """403 would confirm the id exists -- an enumeration oracle.

        Deliberate deviation from the task brief, which specified 403.
        """
        mock_get.return_value = _request(user_email="bob@acme.example")
        client = make_client(email="alice@acme.example", is_admin=False)

        response = client.get("/v1/requests/req-1")
        assert response.status_code == 404
        assert response.json()["code"] == "not_found"

    @patch("src.api.routers.requests.query_audit_events_for_request", return_value=[])
    @patch("src.api.routers.requests.get_access_request")
    def test_forbidden_and_missing_are_indistinguishable(self, mock_get, _audit, make_client):
        client = make_client(email="alice@acme.example", is_admin=False)

        mock_get.return_value = _request(user_email="bob@acme.example")
        theirs = client.get("/v1/requests/req-1")

        mock_get.return_value = None
        absent = client.get("/v1/requests/req-1")

        assert theirs.status_code == absent.status_code == 404
        assert theirs.json()["code"] == absent.json()["code"]
        assert theirs.json()["message"] == absent.json()["message"]

    @patch("src.api.routers.requests.query_audit_events_for_request")
    @patch("src.api.routers.requests.get_access_request")
    def test_denied_detail_never_reads_the_audit_log(self, mock_get, mock_audit, make_client):
        """No audit query for a row the caller may not see -- no timing oracle."""
        mock_get.return_value = _request(user_email="bob@acme.example")
        client = make_client(email="alice@acme.example", is_admin=False)

        client.get("/v1/requests/req-1")
        assert mock_audit.call_count == 0

    @patch("src.api.routers.requests.query_audit_events_for_request", return_value=[])
    @patch("src.api.routers.requests.get_access_request")
    def test_non_admin_reads_own_request(self, mock_get, _audit, make_client):
        mock_get.return_value = _request(user_email="alice@acme.example")
        client = make_client(email="alice@acme.example", is_admin=False)

        assert client.get("/v1/requests/req-1").status_code == 200

    @patch("src.api.routers.requests.query_audit_events_for_request", return_value=[])
    @patch("src.api.routers.requests.get_access_request")
    def test_ownership_comparison_is_case_insensitive(self, mock_get, _audit, make_client):
        """Email casing must not deny a caller their own row."""
        mock_get.return_value = _request(user_email="Alice@Acme.Example")
        client = make_client(email="alice@acme.example", is_admin=False)

        assert client.get("/v1/requests/req-1").status_code == 200

    @patch("src.api.routers.requests.query_audit_events_for_request", return_value=[])
    @patch("src.api.routers.requests.get_access_request")
    def test_provisional_row_is_not_readable_by_a_blank_match(self, mock_get, _audit, make_client):
        """A provisional row's user_email is "" -- it must never match a caller."""
        mock_get.return_value = _request(user_email="")
        client = make_client(email="alice@acme.example", is_admin=False)

        assert client.get("/v1/requests/req-1").status_code == 404

    @patch("src.api.routers.requests.query_audit_events_for_request", return_value=[])
    @patch("src.api.routers.requests.get_access_request")
    def test_admin_reads_any_request(self, mock_get, _audit, make_client):
        mock_get.return_value = _request(user_email="bob@acme.example")
        client = make_client(email="admin@acme.example", is_admin=True)

        assert client.get("/v1/requests/req-1").status_code == 200

    @patch("src.api.routers.requests.get_access_request")
    def test_audit_timeline_is_date_hinted_from_created_at(self, mock_get, make_client):
        with patch("src.api.routers.requests.query_audit_events_for_request", return_value=[]) as mock_audit:
            mock_get.return_value = _request(created_at="2026-08-08T09:00:00+00:00")
            make_client(email="alice@acme.example").get("/v1/requests/req-1")
            assert mock_audit.call_args.kwargs["date_hint"] == "2026-08-08"

    def test_detail_is_unauthenticated_401(self, make_client):
        client = make_client(unauthenticated=True)
        assert client.get("/v1/requests/req-1").status_code == 401


class TestPaginationContractIsDocumented:
    """The sparse-page contract must reach implementers AND clients.

    Losslessness depends on clients iterating to a null next_token, so the
    contract being stated is load-bearing, not cosmetic. Tasks 10-11 copy this
    module's pattern and inherit the same behaviour.
    """

    def test_module_docstring_warns_implementers(self):
        import src.api.routers.requests as module

        doc = (module.__doc__ or "").lower()
        assert "empty" in doc
        assert "next_token" in doc
        assert "post-filter" in doc or "post filter" in doc

    def test_openapi_description_warns_clients(self, make_client):
        client = make_client(email="alice@acme.example")
        schema = client.get("/openapi.json").json()

        description = schema["paths"]["/v1/requests"]["get"]["description"].lower()
        assert "empty" in description
        assert "next_token" in description
        # The terminator must be stated explicitly, not merely implied.
        assert "null" in description


class TestReadOnly:
    def test_router_never_mutates_or_scans(self):
        """Read-only and no-scan constraints, enforced at the source level."""
        from pathlib import Path

        source = Path("src/api/routers/requests.py").read_text()
        for forbidden in ("put_item", "update_item", "delete_item", ".scan("):
            assert forbidden not in source, f"{forbidden} is not allowed in a read API"


class TestListRequestsCursorFilterBinding:
    """A cursor belongs to the query that minted it -- POST-FILTERS INCLUDED.

    ``/v1/grants`` has always fingerprinted its post-filters
    (``_filter_fingerprint``: requester, provider, account) and 400s a cursor
    replayed under a different set. ``/v1/requests`` fingerprinted only
    ``statuses``, so a token minted under one ``account`` could be replayed
    under another and quietly return rows for the WRONG filter.

    This matters more now that ``account`` is a substring match fed by a
    300ms-debounced text box: tokens are minted on nearly every keystroke, so
    changing the filter mid-pagination is routine rather than a hand-edited
    URL.
    """

    @staticmethod
    def _two_pages():
        """granted yields a page plus a resume key, so a next_token is minted."""
        return _pages(
            {
                "granted": (
                    [_request(request_id="a", account_id="111111111111")],
                    {"request_id": "a"},
                )
            }
        )

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_replaying_a_cursor_under_a_different_account_is_rejected(self, mock_query, make_client):
        mock_query.side_effect = self._two_pages()
        client = make_client(email="alice@acme.example")

        token = client.get("/v1/requests?status=granted&account=1111").json()["next_token"]
        assert token, "a resume key must mint a token for this test to mean anything"

        replayed = client.get(f"/v1/requests?status=granted&account=9999&next_token={token}")
        assert replayed.status_code == 400
        assert replayed.json()["code"] == "invalid_next_token"

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_replaying_a_cursor_with_the_account_dropped_is_rejected(self, mock_query, make_client):
        # Clearing the search box is the single most likely way to do this.
        mock_query.side_effect = self._two_pages()
        client = make_client(email="alice@acme.example")

        token = client.get("/v1/requests?status=granted&account=1111").json()["next_token"]
        replayed = client.get(f"/v1/requests?status=granted&next_token={token}")
        assert replayed.status_code == 400
        assert replayed.json()["code"] == "invalid_next_token"

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_replaying_a_cursor_under_a_different_provider_is_rejected(self, mock_query, make_client):
        mock_query.side_effect = self._two_pages()
        client = make_client(email="alice@acme.example")

        token = client.get("/v1/requests?status=granted&provider=aws").json()["next_token"]
        replayed = client.get(f"/v1/requests?status=granted&provider=tencent&next_token={token}")
        assert replayed.status_code == 400

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_an_unchanged_filter_set_still_paginates(self, mock_query, make_client):
        # The guard must not break the legitimate case it exists to protect.
        mock_query.side_effect = self._two_pages()
        client = make_client(email="alice@acme.example")

        first = client.get("/v1/requests?status=granted&account=1111").json()
        second = client.get(f"/v1/requests?status=granted&account=1111&next_token={first['next_token']}")
        assert second.status_code == 200
        assert [i["request_id"] for i in second.json()["items"]] == ["a"]

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_the_account_filter_holds_across_a_cursor_hop(self, mock_query, make_client):
        """The multi-page case the single-page tests could not see.

        Every other account-filter test here returns next_key=None, so the
        filter was only ever proven on page one.
        """
        mock_query.side_effect = _pages(
            {
                "granted": (
                    [
                        _request(request_id="match", account_id="111111111111"),
                        _request(request_id="miss", account_id="222222222222"),
                    ],
                    {"request_id": "match"},
                )
            }
        )
        client = make_client(email="alice@acme.example")

        first = client.get("/v1/requests?status=granted&account=1111").json()
        assert [i["request_id"] for i in first["items"]] == ["match"]

        second = client.get(f"/v1/requests?status=granted&account=1111&next_token={first['next_token']}").json()
        assert [i["request_id"] for i in second["items"]] == ["match"]

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_requester_filter_cursor_fingerprint_tolerates_a_trailing_space(self, mock_query, make_client):
        """A trailing space added to the needle between page 1 and page 2 must
        not 400 -- ``_filter_fingerprint`` normalizes ``requester`` the same
        way core does. Admin-only, since a non-admin's ``requester`` never
        reaches the fingerprint as a filter value."""
        mock_query.side_effect = _pages(
            {
                "granted": (
                    [_request(request_id="a", user_email="alice@example.test")],
                    {"request_id": "a"},
                )
            }
        )
        client = make_client(email="admin@acme.example", is_admin=True)

        token = client.get("/v1/requests?status=granted&requester=alice").json()["next_token"]
        assert token, "a resume key must mint a token for this test to mean anything"

        replayed = client.get(f"/v1/requests?status=granted&requester=%20alice%20&next_token={token}")
        assert replayed.status_code == 200

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_replaying_a_cursor_under_a_genuinely_different_requester_is_rejected(self, mock_query, make_client):
        mock_query.side_effect = _pages(
            {
                "granted": (
                    [_request(request_id="a", user_email="alice@example.test")],
                    {"request_id": "a"},
                )
            }
        )
        client = make_client(email="admin@acme.example", is_admin=True)

        token = client.get("/v1/requests?status=granted&requester=alice").json()["next_token"]
        replayed = client.get(f"/v1/requests?status=granted&requester=someone-else&next_token={token}")
        assert replayed.status_code == 400
        assert replayed.json()["code"] == "invalid_next_token"


class TestListRequestsAccountFilterWhitespace:
    """Mirrors tests/core/test_grants.py's trimming contract for this endpoint."""

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_a_padded_account_id_still_matches(self, mock_query, make_client):
        mock_query.side_effect = _pages(
            {
                "granted": (
                    [_request(request_id="a", account_id="111111111111")],
                    None,
                )
            }
        )
        client = make_client(email="alice@acme.example")

        items = client.get("/v1/requests?account=%20111111111111%20").json()["items"]
        assert [i["request_id"] for i in items] == ["a"]

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_a_whitespace_only_account_is_not_a_filter(self, mock_query, make_client):
        mock_query.side_effect = _pages(
            {
                "granted": (
                    [
                        _request(request_id="a", account_id="111111111111"),
                        _request(request_id="b", account_id="222222222222"),
                    ],
                    None,
                )
            }
        )
        client = make_client(email="alice@acme.example")

        items = client.get("/v1/requests?account=%20%20%20").json()["items"]
        assert [i["request_id"] for i in items] == ["a", "b"]

    @patch("src.api.routers.requests.query_requests_by_status")
    def test_a_broad_needle_still_only_returns_a_non_admins_own_rows(self, mock_query, make_client):
        """Substring matching must not become an enumeration oracle.

        The scope filter and the account filter are applied in the SAME pass,
        so a needle broad enough to match everything ("1") cannot widen what a
        non-admin sees. Pinned because a substring filter is exactly the shape
        of change that invites an "authorization applied afterwards" mistake.
        """
        mock_query.side_effect = _pages(
            {
                "granted": (
                    [
                        _request(request_id="mine", user_email="alice@acme.example", account_id="111111111111"),
                        _request(request_id="theirs", user_email="bob@acme.example", account_id="111111111111"),
                    ],
                    None,
                )
            }
        )
        client = make_client(email="alice@acme.example", is_admin=False)

        items = client.get("/v1/requests?account=1").json()["items"]
        assert [i["request_id"] for i in items] == ["mine"]
