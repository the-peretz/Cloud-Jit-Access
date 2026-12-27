"""GET /v1/grants?active=true.

Two properties dominate this module.

**Authorization is re-applied on every page.** ``src/api/pagination.py`` tokens
are unsigned and attacker-controlled, so a forged or replayed ``next_token`` can
name a page but never a scope. A non-admin's scope is recomputed from the
principal on page 1 and page 7 alike.

**The cursor shape is core's, not the brief's.**
:func:`src.core.grants.list_active_grants` spans four GSI partitions and its
``start_key`` is ``{"status": <grant status>, "key": <LastEvaluatedKey>}`` --
NOT a bare ``LastEvaluatedKey``. It raises ``ValueError`` on an unknown status,
which would be an unhandled 500 on page 2. ``TestGrantsRealCoreContract`` drives
the endpoint through the REAL ``list_active_grants`` (patching only the dynamo
reader underneath it) precisely so a mock cannot hide a broken cursor.
"""

from unittest.mock import patch

from botocore.exceptions import ClientError

from src.models.request import AccessRequest


def _grant(**overrides):
    base = dict(
        request_id="req-1",
        user_email="alice@acme.example",
        slack_user_id="U1",
        account_id="123456789012",
        cloud_provider="aws",
        permission="ReadOnly",
        justification="j",
        status="granted",
        created_at="2026-08-08T09:00:00+00:00",
        granted_at="2026-08-08T09:05:00+00:00",
        expires_at="2026-08-08T21:05:00+00:00",
    )
    base.update(overrides)
    return AccessRequest(**base)


class TestListGrants:
    @patch("src.api.routers.grants.list_active_grants")
    def test_returns_active_grants_for_admin(self, mock_list, make_client):
        mock_list.return_value = ([_grant()], None)
        client = make_client(email="admin@acme.example", is_admin=True)

        body = client.get("/v1/grants?active=true").json()
        assert [g["request_id"] for g in body["items"]] == ["req-1"]
        assert body["items"][0]["expires_at"] == "2026-08-08T21:05:00+00:00"
        assert mock_list.call_args.kwargs["requester_scope"] is None
        assert mock_list.call_args.kwargs["requester_filter"] is None

    @patch("src.api.routers.grants.list_active_grants")
    def test_defaults_to_active_true(self, mock_list, make_client):
        mock_list.return_value = ([], None)
        client = make_client(email="admin@acme.example", is_admin=True)

        assert client.get("/v1/grants").status_code == 200
        mock_list.assert_called_once()

    @patch("src.api.routers.grants.list_active_grants")
    def test_non_admin_is_scoped_to_own_email(self, mock_list, make_client):
        mock_list.return_value = ([], None)
        client = make_client(email="alice@acme.example", is_admin=False)

        client.get("/v1/grants?requester=bob@acme.example")
        assert mock_list.call_args.kwargs["requester_scope"] == "alice@acme.example"

    @patch("src.api.routers.grants.list_active_grants")
    def test_provider_and_account_filters_are_passed_to_core(self, mock_list, make_client):
        mock_list.return_value = ([], None)
        client = make_client(email="admin@acme.example", is_admin=True)

        client.get("/v1/grants?provider=aws&account=123456789012")
        assert mock_list.call_args.kwargs["provider"] == "aws"
        assert mock_list.call_args.kwargs["account_id"] == "123456789012"

    @patch("src.api.routers.grants.list_active_grants")
    def test_admin_requester_is_passed_as_a_substring_filter_not_a_scope(self, mock_list, make_client):
        """An admin's `?requester=` narrows via `requester_filter`, never `requester_scope`.

        `requester_scope` is core's exact-match authorization parameter; an
        admin has no forced scope, so it must stay None regardless of what
        `?requester=` carries.
        """
        mock_list.return_value = ([], None)
        client = make_client(email="admin@acme.example", is_admin=True)

        client.get("/v1/grants?requester=alexm")
        assert mock_list.call_args.kwargs["requester_filter"] == "alexm"
        assert mock_list.call_args.kwargs["requester_scope"] is None

    def test_active_false_is_422_unsupported_filter(self, make_client):
        client = make_client(email="admin@acme.example", is_admin=True)
        response = client.get("/v1/grants?active=false")
        assert response.status_code == 422
        assert response.json()["code"] == "unsupported_filter"

    def test_unauthenticated_is_401(self, make_client):
        client = make_client(unauthenticated=True)
        assert client.get("/v1/grants").status_code == 401

    def test_limit_above_max_is_422(self, make_client):
        client = make_client(email="alice@acme.example")
        assert client.get("/v1/grants?limit=5000").status_code == 422

    @patch("src.api.routers.grants.list_active_grants")
    def test_grant_rows_serialize_without_a_source(self, mock_list, make_client):
        """``source`` is additive; an absent one means "slack" (phase-2 rule)."""
        mock_list.return_value = ([_grant(source=None)], None)
        client = make_client(email="alice@acme.example")

        items = client.get("/v1/grants").json()["items"]
        assert items[0]["source"] == "slack"


class TestGrantsAuthorizationIsNotInTheCursor:
    """The token is unsigned. The endpoint, not the cursor, is the boundary."""

    @patch("src.api.routers.grants.list_active_grants")
    def test_non_admin_scope_is_forced_not_defaulted(self, mock_list, make_client):
        """A non-admin's ?requester= is discarded outright, on every page."""
        mock_list.return_value = ([], {"status": "granted", "key": {"request_id": "x"}})
        alice = make_client(email="alice@acme.example", is_admin=False)

        token = alice.get("/v1/grants?requester=bob@acme.example").json()["next_token"]
        assert token
        alice.get(f"/v1/grants?requester=bob@acme.example&next_token={token}")
        assert mock_list.call_args.kwargs["requester_scope"] == "alice@acme.example"

    @patch("src.api.routers.grants.list_active_grants")
    def test_replayed_admin_token_does_not_widen_a_non_admin(self, mock_list, make_client):
        """An admin's unscoped cursor replayed by a non-admin stays scoped."""
        mock_list.return_value = (
            [_grant(request_id="bob-1", user_email="bob@acme.example")],
            {"status": "granted", "key": {"request_id": "bob-1"}},
        )
        admin = make_client(email="admin@acme.example", is_admin=True)
        stolen = admin.get("/v1/grants").json()["next_token"]
        assert stolen, "page 1 must expose a cursor for this attack to be meaningful"

        alice = make_client(email="alice@acme.example", is_admin=False)
        alice.get(f"/v1/grants?next_token={stolen}")
        # Core is re-invoked with ALICE's scope, never the minting caller's.
        assert mock_list.call_args.kwargs["requester_scope"] == "alice@acme.example"

    @patch("src.api.routers.grants.list_active_grants")
    def test_non_admin_with_a_blank_email_sees_nothing(self, mock_list, make_client):
        """core treats a falsy requester_email as "no filter" -- an OPEN scope.

        A principal whose email is blank can be scoped to nothing, so it must see
        nothing rather than fall through to every grant in the table. Core is
        never called at all.
        """
        mock_list.return_value = ([_grant(user_email="bob@acme.example")], None)
        client = make_client(email="   ", is_admin=False)

        body = client.get("/v1/grants").json()
        assert body["items"] == []
        assert body["next_token"] is None
        assert mock_list.call_count == 0

    @patch("src.api.routers.grants.list_active_grants")
    def test_non_admin_scope_is_normalized_before_reaching_core(self, mock_list, make_client):
        """core lowercases but never strips, so a padded claim must be stripped here.

        Otherwise a principal whose email claim carries surrounding whitespace
        matches none of their own grants -- fail-closed, but a silent divergence
        from routers/requests.py, which scopes on the normalized address.
        """
        mock_list.return_value = ([], None)
        client = make_client(email="  Alice@Acme.Example  ", is_admin=False)

        client.get("/v1/grants")
        assert mock_list.call_args.kwargs["requester_scope"] == "alice@acme.example"

    @patch("src.core.grants.list_requests_by_status_newest_first")
    def test_scope_matching_agrees_with_cores_own_comparison(self, mock_query, make_client):
        """Both sides of core's filter must be normalized the SAME way.

        core compares ``request.user_email.lower() != requester_email.lower()``.
        ``.lower()`` is not ``.casefold()`` -- they diverge on non-ASCII local
        parts -- so a casefolded needle would chase a merely-lowered haystack
        and the caller would see none of their own grants. Driven through REAL
        core so the two normalizations are compared for real.
        """
        # "ß".casefold() == "ss" but "ß".lower() == "ß", so casefolding the
        # claim yields "strasse@..." which can NEVER equal core's lowered
        # "straße@...". The claim differs from the stored address only in
        # surrounding whitespace and ASCII case, so a correct scope matches it.
        stored = "straße@acme.example"
        claim = "  Straße@Acme.Example  "
        assert claim.strip().casefold() != stored.lower(), "casefold must diverge here"
        assert claim.strip().lower() == stored.lower(), "lower must agree with core"

        mock_query.side_effect = lambda status, *, limit, start_key=None: (
            ([_grant(request_id="mine", status=status, user_email=stored)], None)
            if status == "approved"
            else ([], None)
        )
        client = make_client(email=claim, is_admin=False)

        items = client.get("/v1/grants").json()["items"]
        assert [g["request_id"] for g in items] == ["mine"], (
            "the caller's own grant was hidden by a normalization mismatch"
        )

    def test_bad_next_token_is_400(self, make_client):
        client = make_client(email="alice@acme.example")
        response = client.get("/v1/grants?next_token=garbage!!")
        assert response.status_code == 400
        assert response.json()["code"] == "invalid_next_token"


class TestGrantsCursorShape:
    """The cursor is core's ``{"status", "key"}``, validated before it gets there."""

    @patch("src.api.routers.grants.list_active_grants")
    def test_next_token_round_trips_cores_real_start_key_shape(self, mock_list, make_client):
        """The brief asserted a bare ``{"request_id": ...}``. Core would reject it.

        ``list_active_grants`` reads ``start_key["status"]`` and raises
        ``ValueError`` when it is not a known grant status -- a 500 on page 2.
        """
        core_key = {"status": "granted", "key": {"request_id": "req-1", "status": "granted"}}
        mock_list.return_value = ([_grant()], core_key)
        client = make_client(email="admin@acme.example", is_admin=True)

        token = client.get("/v1/grants").json()["next_token"]
        assert token and "request_id" not in token

        client.get(f"/v1/grants?next_token={token}")
        assert mock_list.call_args.kwargs["start_key"] == core_key

    @patch("src.api.routers.grants.list_active_grants")
    def test_cursor_naming_an_unknown_status_is_400_before_core(self, mock_list, make_client):
        """A hand-crafted status must not reach core's ValueError."""
        mock_list.return_value = ([], None)
        client = make_client(email="alice@acme.example")

        from src.api.pagination import encode_token

        token = encode_token({"status": "banana", "key": {"request_id": "x"}})
        response = client.get(f"/v1/grants?next_token={token}")

        assert response.status_code == 400
        assert response.json()["code"] == "invalid_next_token"
        assert mock_list.call_count == 0

    @patch("src.api.routers.grants.list_active_grants")
    def test_malformed_cursor_shapes_are_400(self, mock_list, make_client):
        mock_list.return_value = ([], None)
        client = make_client(email="alice@acme.example")

        from src.api.pagination import encode_token

        for bad in (
            {"status": "granted"},
            {"status": "granted", "key": {}},
            {"status": "granted", "key": "not-a-dict"},
            {"key": {"request_id": "x"}},
            {"status": 7, "key": {"request_id": "x"}},
        ):
            response = client.get(f"/v1/grants?next_token={encode_token(bad)}")
            assert response.status_code == 400, bad
            assert response.json()["code"] == "invalid_next_token"
        assert mock_list.call_count == 0

    @patch("src.api.routers.grants.list_active_grants")
    def test_cursor_replayed_under_different_filters_is_400(self, mock_list, make_client):
        """The post-filters decide which rows a page discards; changing them
        mid-iteration silently omits rows.

        Core truncates its status fan to ``statuses[index(resume_status):]``, so
        a cursor minted at "grant_pending" makes "approved" unreachable. Every
        "approved" row the new filter would want was already read and discarded
        under the OLD filter on page 1, and the listing still ends with a null
        token -- reading to a client exactly like "you have seen everything".
        """
        mock_list.return_value = ([], {"status": "grant_pending", "key": {"request_id": "x"}})
        admin = make_client(email="admin@acme.example", is_admin=True)

        token = admin.get("/v1/grants?requester=bob@acme.example").json()["next_token"]
        assert token

        for replay in (
            "/v1/grants?next_token=",
            "/v1/grants?requester=carol@acme.example&next_token=",
            "/v1/grants?provider=aws&requester=bob@acme.example&next_token=",
        ):
            response = admin.get(f"{replay}{token}")
            assert response.status_code == 400, replay
            assert response.json()["code"] == "invalid_next_token"

    @patch("src.api.routers.grants.list_active_grants")
    def test_cursor_replayed_under_its_own_filters_is_accepted(self, mock_list, make_client):
        """The mismatch guard must not reject a correct round trip."""
        mock_list.return_value = ([], {"status": "granted", "key": {"request_id": "x"}})
        admin = make_client(email="admin@acme.example", is_admin=True)

        token = admin.get("/v1/grants?requester=bob@acme.example&provider=aws").json()["next_token"]
        assert admin.get(f"/v1/grants?requester=bob@acme.example&provider=aws&next_token={token}").status_code == 200

    @patch("src.api.routers.grants.list_active_grants")
    def test_client_error_from_a_forged_key_is_400_not_500(self, mock_list, make_client):
        """moto accepts a bogus ExclusiveStartKey, so raise the ClientError directly.

        The decoded cursor travels INTO core, so DynamoDB's rejection surfaces
        from ``list_requests_by_status`` inside ``list_active_grants``.
        """
        mock_list.side_effect = ClientError(
            {"Error": {"Code": "ValidationException", "Message": "The provided starting key is invalid"}},
            "Query",
        )
        client = make_client(email="alice@acme.example")

        from src.api.pagination import encode_token

        # Structurally VALID, so it must reach core and fail there rather than
        # short-circuit on shape validation.
        token = encode_token(
            {
                "status": "granted",
                "key": {"bogus": "x"},
                "filters": {"requester": None, "provider": None, "account": None},
            }
        )
        response = client.get(f"/v1/grants?next_token={token}")

        assert mock_list.call_count > 0, "the cursor must have reached core"
        assert response.status_code == 400
        assert response.json()["code"] == "invalid_next_token"

    @patch("src.api.routers.grants.list_active_grants")
    def test_unrelated_core_value_error_is_not_reported_as_a_bad_token(self, mock_list, make_client):
        """A ValueError that is NOT about the cursor must not become a 400.

        core reaches ``list_requests_by_status``, which raises ValueError for
        "limit must be a positive integer" and friends. Reporting one of those
        as ``invalid_next_token`` would send the caller hunting a perfectly good
        token while hiding a real server bug, so it stays a 500.
        """
        mock_list.side_effect = ValueError("limit must be a positive integer")
        client = make_client(email="alice@acme.example")

        response = client.get("/v1/grants")
        assert response.status_code == 500
        assert response.json()["code"] != "invalid_next_token"

    @patch("src.api.routers.grants.list_active_grants")
    def test_value_error_from_core_is_400_not_500(self, mock_list, make_client):
        """Belt and braces: core's cursor ValueError is a 400, not a 500."""
        mock_list.side_effect = ValueError("start_key names an unknown grant status")
        client = make_client(email="alice@acme.example")

        from src.api.pagination import encode_token

        token = encode_token(
            {
                "status": "granted",
                "key": {"request_id": "x"},
                "filters": {"requester": None, "provider": None, "account": None},
            }
        )
        response = client.get(f"/v1/grants?next_token={token}")

        assert response.status_code == 400
        assert response.json()["code"] == "invalid_next_token"


class TestGrantsRealCoreContract:
    """No mock of ``list_active_grants``. The real core function runs.

    A mocked core is exactly how a broken cursor ships green: the brief's own
    test asserted a ``{"request_id": ...}`` start_key that the real function
    rejects with ``ValueError``. Here only the dynamo reader underneath core is
    faked -- as a genuine offset-based pager -- so the cursor is minted by real
    core, decoded by the real endpoint, and fed back into real core.
    """

    @staticmethod
    def _fake_pager(table):
        """A real per-status offset pager over ``{status: [request_id, ...]}``."""

        def _side_effect(status, *, limit, start_key=None):
            ids = table.get(status, [])
            offset = 0
            if start_key is not None:
                # ExclusiveStartKey resumes strictly after the row it names.
                offset = ids.index(start_key["request_id"]) + 1
            window = ids[offset : offset + limit]
            rows = [
                _grant(
                    request_id=rid,
                    status=status,
                    user_email=("alice@acme.example" if rid.startswith("alice") else "bob@acme.example"),
                )
                for rid in window
            ]
            last_key = None
            if offset + len(window) < len(ids):
                last_key = {"request_id": window[-1], "status": status}
            return rows, last_key

        return _side_effect

    @staticmethod
    def _fake_pager_with_emails(table, emails):
        """Like :meth:`_fake_pager`, but ``emails`` maps request_id -> user_email
        directly instead of the alice/bob-prefix convention -- needed for a
        pair like alice@corp.com / malice@corp.com where the SUBSTRING
        relationship between the two addresses is the entire point of the
        test, not something a prefix convention can express.
        """

        def _side_effect(status, *, limit, start_key=None):
            ids = table.get(status, [])
            offset = 0
            if start_key is not None:
                offset = ids.index(start_key["request_id"]) + 1
            window = ids[offset : offset + limit]
            rows = [_grant(request_id=rid, status=status, user_email=emails[rid]) for rid in window]
            last_key = None
            if offset + len(window) < len(ids):
                last_key = {"request_id": window[-1], "status": status}
            return rows, last_key

        return _side_effect

    @patch("src.core.grants.list_requests_by_status_newest_first")
    def test_non_admin_whose_email_is_a_substring_of_anothers_sees_only_their_own(self, mock_query, make_client):
        """THE SECURITY TEST.

        "alice@corp.com" is a literal substring of "malice@corp.com". If the
        non-admin scope parameter ever behaved like the admin substring
        filter, alice would see malice's grants. Driven through the REAL
        ``list_active_grants`` -- only the dynamo reader beneath it is faked --
        so a mock cannot hide a collapsed scope/filter parameter.
        """
        table = {"approved": ["malice-grant", "alice-grant"]}
        emails = {
            "malice-grant": "malice@corp.com",
            "alice-grant": "alice@corp.com",
        }
        mock_query.side_effect = self._fake_pager_with_emails(table, emails)

        alice = make_client(email="alice@corp.com", is_admin=False)
        body = alice.get("/v1/grants").json()

        assert [g["request_id"] for g in body["items"]] == ["alice-grant"]
        assert all(g["requester"] == "alice@corp.com" for g in body["items"])

    @patch("src.core.grants.list_requests_by_status_newest_first")
    def test_admin_substring_filter_matches_partial_email_through_real_core(self, mock_query, make_client):
        """Admin substring filter: `alexm` matches `alexm.smith@acme.example`."""
        table = {"approved": ["alexm-grant", "other-grant"]}
        emails = {
            "alexm-grant": "alexm.smith@acme.example",
            "other-grant": "someone-else@acme.example",
        }
        mock_query.side_effect = self._fake_pager_with_emails(table, emails)

        admin = make_client(email="admin@acme.example", is_admin=True)
        body = admin.get("/v1/grants?requester=alexm").json()

        assert [g["request_id"] for g in body["items"]] == ["alexm-grant"]

    @patch("src.core.grants.list_requests_by_status_newest_first")
    def test_admin_substring_filter_is_case_insensitive_and_trims(self, mock_query, make_client):
        table = {"approved": ["alexm-grant"]}
        emails = {"alexm-grant": "Alexm.Smith@Acme.Example"}
        mock_query.side_effect = self._fake_pager_with_emails(table, emails)

        admin = make_client(email="admin@acme.example", is_admin=True)
        body = admin.get("/v1/grants?requester=%20%20ALEXM%20%20").json()

        assert [g["request_id"] for g in body["items"]] == ["alexm-grant"]

    @patch("src.core.grants.list_requests_by_status_newest_first")
    def test_requester_filter_cursor_fingerprint_tolerates_a_trailing_space(self, mock_query, make_client):
        """A trailing space added to the needle between page 1 and page 2 must
        not 400 -- the fingerprint normalizes `requester` the same way core
        does (see `_filter_fingerprint`'s docstring)."""
        table = {"approved": [f"alexm-{n}" for n in range(3)]}
        emails = {f"alexm-{n}": "alexm.smith@acme.example" for n in range(3)}
        mock_query.side_effect = self._fake_pager_with_emails(table, emails)

        admin = make_client(email="admin@acme.example", is_admin=True)
        token = admin.get("/v1/grants?requester=alexm&limit=1").json()["next_token"]
        assert token

        response = admin.get(f"/v1/grants?requester=%20alexm%20&limit=1&next_token={token}")
        assert response.status_code == 200

    @patch("src.core.grants.list_requests_by_status_newest_first")
    def test_rows_come_back_newest_first_within_a_status_partition(self, mock_query, make_client):
        """Ordering: the endpoint preserves whatever order the sibling reader
        returns -- pinned here as newest-first, matching the reader's own
        contract (see tests/test_dynamo.py)."""
        table = {"approved": ["newest", "middle", "oldest"]}
        emails = {rid: "alice@acme.example" for rid in table["approved"]}
        mock_query.side_effect = self._fake_pager_with_emails(table, emails)

        admin = make_client(email="admin@acme.example", is_admin=True)
        body = admin.get("/v1/grants").json()

        assert [g["request_id"] for g in body["items"]] == ["newest", "middle", "oldest"]

    @patch("src.core.grants.list_requests_by_status_newest_first")
    def test_admin_paginates_the_real_core_fan_out_without_loss(self, mock_query, make_client):
        """Page through real core until the token is null; the union is complete.

        This is the test the brief's mock could not be: it exercises the real
        ``{"status", "key"}`` cursor, real ``decode_grants_cursor`` validation,
        and real ``statuses[index(resume_status):]`` resumption.
        """
        table = {
            "approved": [f"bob-approved-{n}" for n in range(3)],
            "granted": [f"bob-granted-{n}" for n in range(2)],
            "grant_pending": ["bob-pending-0"],
        }
        mock_query.side_effect = self._fake_pager(table)
        admin = make_client(email="admin@acme.example", is_admin=True)

        seen, token, pages = [], None, 0
        while pages < 30:
            query = "/v1/grants?limit=1"
            if token:
                query += f"&next_token={token}"
            response = admin.get(query)
            assert response.status_code == 200, response.json()
            body = response.json()
            seen.extend(g["request_id"] for g in body["items"])
            token = body["next_token"]
            pages += 1
            if token is None:
                break

        assert token is None, "iteration must terminate"
        expected = [rid for ids in table.values() for rid in ids]
        assert sorted(seen) == sorted(expected), "union of pages must be complete"
        assert len(seen) == len(set(seen)), "no grant may appear twice"

    @patch("src.core.grants.list_requests_by_status_newest_first")
    def test_a_token_minted_by_admin_and_replayed_by_a_non_admin_leaks_nothing(self, mock_query, make_client):
        """THE authorization property, against real core: zero foreign rows.

        Alice replays a cursor an admin minted over bob's grants. Real core
        resumes at the same partition, and the scope re-applied on THIS page --
        not anything carried in the cursor -- keeps bob's rows away from her.
        """
        table = {
            "approved": ["bob-approved-0", "bob-approved-1", "alice-approved-0"],
            "granted": ["bob-granted-0"],
        }
        mock_query.side_effect = self._fake_pager(table)

        admin = make_client(email="admin@acme.example", is_admin=True)
        stolen = admin.get("/v1/grants?limit=1").json()["next_token"]
        assert stolen, "page 1 must expose a cursor for this attack to be meaningful"

        alice = make_client(email="alice@acme.example", is_admin=False)
        seen, token, pages = [], stolen, 0
        while pages < 30:
            body = alice.get(f"/v1/grants?limit=1&next_token={token}").json()
            seen.extend(g["request_id"] for g in body["items"])
            token = body["next_token"]
            pages += 1
            if token is None:
                break

        assert all(rid.startswith("alice-") for rid in seen), seen
        assert not any("bob" in rid for rid in seen), "a foreign row leaked"

    @patch("src.core.grants.list_requests_by_status_newest_first")
    def test_forged_status_never_reaches_the_real_core_query(self, mock_query, make_client):
        """The negative twin: a bad status is a 400, not core's ValueError as a 500."""
        mock_query.side_effect = self._fake_pager({})
        client = make_client(email="alice@acme.example")

        from src.api.pagination import encode_token

        token = encode_token(
            {
                "status": "banana",
                "key": {"request_id": "x"},
                "filters": {"requester": None, "provider": None, "account": None},
            }
        )
        response = client.get(f"/v1/grants?next_token={token}")

        assert response.status_code == 400
        assert response.json()["code"] == "invalid_next_token"
        assert mock_query.call_count == 0

    @patch("src.core.grants.list_requests_by_status_newest_first")
    def test_empty_page_with_a_token_is_normal_and_must_not_end_iteration(self, mock_query, make_client):
        """Sparse-page amplification, through real core.

        core's requester filter is a post-filter over each queried page, so a
        page can be empty while later pages still hold the caller's grants.
        """
        table = {"approved": [f"bob-approved-{n}" for n in range(4)] + ["alice-approved-0"]}
        mock_query.side_effect = self._fake_pager(table)
        alice = make_client(email="alice@acme.example", is_admin=False)

        seen, token, empty_pages, pages = [], None, 0, 0
        while pages < 30:
            query = "/v1/grants?limit=1"
            if token:
                query += f"&next_token={token}"
            body = alice.get(query).json()
            if not body["items"]:
                assert body["next_token"], "empty page ended iteration early"
                empty_pages += 1
            seen.extend(g["request_id"] for g in body["items"])
            token = body["next_token"]
            pages += 1
            if token is None:
                break

        assert empty_pages >= 1, "this scenario must actually produce empty pages"
        assert seen == ["alice-approved-0"], "the row past the empty pages must be reachable"


class TestGrantsPaginationContractIsDocumented:
    def test_module_docstring_warns_implementers(self):
        import src.api.routers.grants as module

        doc = (module.__doc__ or "").lower()
        assert "empty" in doc
        assert "next_token" in doc
        assert "post-filter" in doc or "post filter" in doc

    def test_openapi_description_warns_clients(self, make_client):
        client = make_client(email="alice@acme.example")
        schema = client.get("/openapi.json").json()

        description = schema["paths"]["/v1/grants"]["get"]["description"].lower()
        assert "empty" in description
        assert "next_token" in description
        assert "null" in description


class TestReadOnly:
    def test_router_never_mutates_or_scans(self):
        from pathlib import Path

        source = Path("src/api/routers/grants.py").read_text()
        for forbidden in ("put_item", "update_item", "delete_item", ".scan("):
            assert forbidden not in source, f"{forbidden} is not allowed in a read API"


class TestGrantsCursorFingerprintNormalizesAccount:
    """Cosmetic whitespace must not invalidate an otherwise identical query.

    ``core.grants`` trims the account needle, so " 1111 " and "1111" are the
    SAME filter and must paginate as one query. Fingerprinting the raw string
    would 400 a caller whose text box merely gained a trailing space between
    pages -- a spurious failure on the debounced-keystroke path.
    """

    @patch("src.api.routers.grants.list_active_grants")
    def test_padded_and_bare_account_share_one_fingerprint(self, mock_list, make_client):
        mock_list.return_value = ([_grant(request_id="a")], {"status": "granted", "key": {"request_id": "a"}})
        client = make_client(email="admin@acme.example", is_admin=True)

        token = client.get("/v1/grants?account=1111").json()["next_token"]
        assert token

        replayed = client.get(f"/v1/grants?account=%201111%20&next_token={token}")
        assert replayed.status_code == 200

    @patch("src.api.routers.grants.list_active_grants")
    def test_a_genuinely_different_account_is_still_rejected(self, mock_list, make_client):
        mock_list.return_value = ([_grant(request_id="a")], {"status": "granted", "key": {"request_id": "a"}})
        client = make_client(email="admin@acme.example", is_admin=True)

        token = client.get("/v1/grants?account=1111").json()["next_token"]
        replayed = client.get(f"/v1/grants?account=9999&next_token={token}")
        assert replayed.status_code == 400
