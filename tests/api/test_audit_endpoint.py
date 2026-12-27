"""GET /v1/audit -- admin-only.

The audit log holds every user's activity, so a scoping mistake here leaks the
whole organization's history. Audit rows key on ``actor``, not ``requester``, so
there is no sound per-user scope: ``actor == me`` would hide events *about* the
caller performed by an approver, and ``request_id in my requests`` needs a
reverse index that does not exist. 403 for non-admins is the defensible default
and it is pinned below -- including that no query runs before the refusal.

Pagination is a date fan-out (the PK is ``date``), so the cursor names both the
date to resume at and the intra-partition ``LastEvaluatedKey``. Filtering is a
post-filter over each queried page, so the sparse-page contract applies exactly
as it does to ``/v1/requests``.
"""

from unittest.mock import patch

from botocore.exceptions import ClientError


def _event(**overrides):
    base = {
        "date": "2026-08-08",
        "timestamp": "2026-08-08T10:00:00+00:00#e1",
        "event_id": "e1",
        "event_time": "2026-08-08T10:00:00+00:00",
        "actor": "admin@acme.example",
        "actor_type": "user",
        "action": "request.approved",
        "provider": "aws",
        "request_id": "req-1",
    }
    base.update(overrides)
    return base


class TestAuditAuthorization:
    def test_non_admin_is_403(self, make_client):
        """Audit rows key on actor, not requester -- there is no sound user scope."""
        client = make_client(email="alice@acme.example", is_admin=False)
        response = client.get("/v1/audit?from_date=2026-08-08&to_date=2026-08-08")
        assert response.status_code == 403
        assert response.json()["code"] == "not_authorized"

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_non_admin_refusal_precedes_any_query(self, mock_query, make_client):
        """No read of the audit table on the denied path -- no timing oracle."""
        mock_query.return_value = ([_event()], None)
        client = make_client(email="alice@acme.example", is_admin=False)

        assert client.get("/v1/audit?from_date=2026-08-08&to_date=2026-08-08").status_code == 403
        assert mock_query.call_count == 0

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_non_admin_cannot_reach_the_log_with_a_replayed_token(self, mock_query, make_client):
        """A cursor an admin minted grants a non-admin nothing at all."""
        mock_query.return_value = ([_event()], {"date": "2026-08-08", "timestamp": "t#e1"})
        admin = make_client(email="admin@acme.example", is_admin=True)
        token = admin.get("/v1/audit?from_date=2026-08-07&to_date=2026-08-08&limit=1").json()["next_token"]
        assert token, "page 1 must expose a cursor for this replay to be meaningful"

        mock_query.reset_mock()
        alice = make_client(email="alice@acme.example", is_admin=False)
        response = alice.get(f"/v1/audit?from_date=2026-08-07&to_date=2026-08-08&next_token={token}")
        assert response.status_code == 403
        assert mock_query.call_count == 0

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_admin_is_allowed(self, mock_query, make_client):
        mock_query.return_value = ([_event()], None)
        client = make_client(email="admin@acme.example", is_admin=True)

        assert client.get("/v1/audit?from_date=2026-08-08&to_date=2026-08-08").status_code == 200

    def test_unauthenticated_is_401(self, make_client):
        client = make_client(unauthenticated=True)
        assert client.get("/v1/audit?from_date=2026-08-08&to_date=2026-08-08").status_code == 401


class TestAuditQuery:
    def test_missing_date_range_is_422(self, make_client):
        client = make_client(email="admin@acme.example", is_admin=True)
        assert client.get("/v1/audit").status_code == 422

    def test_inverted_date_range_is_422(self, make_client):
        client = make_client(email="admin@acme.example", is_admin=True)
        response = client.get("/v1/audit?from_date=2026-08-09&to_date=2026-08-08")
        assert response.status_code == 422
        assert response.json()["code"] == "invalid_date_range"

    def test_excessive_date_range_is_422(self, make_client):
        client = make_client(email="admin@acme.example", is_admin=True)
        response = client.get("/v1/audit?from_date=2026-01-01&to_date=2026-12-31")
        assert response.status_code == 422
        assert response.json()["code"] == "invalid_date_range"

    def test_impossible_date_is_422(self, make_client):
        """Shape-valid but not a real date: 2026-02-31 matches the regex."""
        client = make_client(email="admin@acme.example", is_admin=True)
        response = client.get("/v1/audit?from_date=2026-02-31&to_date=2026-02-31")
        assert response.status_code == 422
        assert response.json()["code"] == "invalid_date_range"

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_queries_each_date_in_range_newest_first(self, mock_query, make_client):
        mock_query.return_value = ([], None)
        client = make_client(email="admin@acme.example", is_admin=True)

        client.get("/v1/audit?from_date=2026-08-06&to_date=2026-08-08")
        queried = [c.args[0] for c in mock_query.call_args_list]
        assert queried == ["2026-08-08", "2026-08-07", "2026-08-06"]

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_action_filter_is_applied(self, mock_query, make_client):
        mock_query.return_value = (
            [_event(event_id="a", action="request.approved"), _event(event_id="b", action="grant.created")],
            None,
        )
        client = make_client(email="admin@acme.example", is_admin=True)

        items = client.get("/v1/audit?from_date=2026-08-08&to_date=2026-08-08&action=grant.created").json()["items"]
        assert [i["event_id"] for i in items] == ["b"]

    def test_unknown_action_filter_is_422(self, make_client):
        client = make_client(email="admin@acme.example", is_admin=True)
        assert (
            client.get("/v1/audit?from_date=2026-08-08&to_date=2026-08-08&action=request.exploded").status_code == 422
        )

    def test_unknown_actor_type_filter_is_422(self, make_client):
        client = make_client(email="admin@acme.example", is_admin=True)
        assert client.get("/v1/audit?from_date=2026-08-08&to_date=2026-08-08&actor_type=robot").status_code == 422

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_actor_filter_is_case_insensitive(self, mock_query, make_client):
        mock_query.return_value = (
            [_event(event_id="a", actor="Admin@Acme.Example"), _event(event_id="b", actor="bob@acme.example")],
            None,
        )
        client = make_client(email="admin@acme.example", is_admin=True)

        items = client.get("/v1/audit?from_date=2026-08-08&to_date=2026-08-08&actor=admin@acme.example").json()[
            "items"
        ]
        assert [i["event_id"] for i in items] == ["a"]

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_actor_type_and_provider_filters_are_applied(self, mock_query, make_client):
        mock_query.return_value = (
            [
                _event(event_id="a", actor_type="system", provider="aws"),
                _event(event_id="b", actor_type="user", provider="aws"),
                _event(event_id="c", actor_type="system", provider="tencent"),
            ],
            None,
        )
        client = make_client(email="admin@acme.example", is_admin=True)

        items = client.get("/v1/audit?from_date=2026-08-08&to_date=2026-08-08&actor_type=system&provider=aws").json()[
            "items"
        ]
        assert [i["event_id"] for i in items] == ["a"]

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_composite_sort_key_never_reaches_the_client(self, mock_query, make_client):
        """``timestamp`` is "<iso>#<event_id>"; the API exposes ``event_time``."""
        mock_query.return_value = ([_event()], None)
        client = make_client(email="admin@acme.example", is_admin=True)

        items = client.get("/v1/audit?from_date=2026-08-08&to_date=2026-08-08").json()["items"]
        assert items[0]["timestamp"] == "2026-08-08T10:00:00+00:00"
        assert "#" not in items[0]["timestamp"]

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_a_single_page_is_sorted_newest_first(self, mock_query, make_client):
        """WITHIN one page, including across the date fan-out.

        Named for what it actually checks. Ordering is NOT global across pages
        -- see TestAuditOrderingIsPerPageOnly, which pins that and is the test
        this one was previously mis-named to imply.
        """

        def _side_effect(day, *, limit, start_key=None):
            rows = {
                "2026-08-08": [
                    _event(
                        event_id="new",
                        event_time="2026-08-08T10:00:00+00:00",
                        timestamp="2026-08-08T10:00:00+00:00#new",
                    )
                ],
                "2026-08-07": [
                    _event(
                        event_id="old",
                        date="2026-08-07",
                        event_time="2026-08-07T10:00:00+00:00",
                        timestamp="2026-08-07T10:00:00+00:00#old",
                    )
                ],
            }
            return rows.get(day, []), None

        mock_query.side_effect = _side_effect
        client = make_client(email="admin@acme.example", is_admin=True)

        items = client.get("/v1/audit?from_date=2026-08-07&to_date=2026-08-08").json()["items"]
        assert [i["event_id"] for i in items] == ["new", "old"]

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_empty_log_is_200_not_an_error(self, mock_query, make_client):
        """Backfill is out of scope: no rows for pre-deploy activity is correct."""
        mock_query.return_value = ([], None)
        client = make_client(email="admin@acme.example", is_admin=True)

        body = client.get("/v1/audit?from_date=2026-08-08&to_date=2026-08-08").json()
        assert body == {"items": [], "next_token": None}


class TestAuditOrderingIsPerPageOnly:
    """Ordering is newest-first WITHIN a page, never across pages.

    ``query_audit_events_for_date`` hardcodes ``ScanIndexForward=True``, so each
    partition is read OLDEST-first and only the current page is sorted. A
    single-page test cannot see this, which is how an unqualified "newest first"
    promise shipped green in the OpenAPI description.

    Reversing the scan is a Task 1 signature change and out of scope, so the
    contract is scoped honestly instead -- and pinned here.
    """

    @staticmethod
    def _ascending_pager(table):
        """Oldest-first per partition, exactly like the real reader."""

        def _side_effect(day, *, limit, start_key=None):
            hours = table.get(day, [])
            offset = 0
            if start_key is not None:
                resume = start_key["timestamp"].split("#", 1)[1]
                offset = hours.index(int(resume)) + 1
            window = hours[offset : offset + limit]
            rows = [
                _event(
                    event_id=str(hour),
                    date=day,
                    event_time=f"{day}T{hour:02d}:00:00+00:00",
                    timestamp=f"{day}T{hour:02d}:00:00+00:00#{hour}",
                )
                for hour in window
            ]
            last_key = None
            if offset + len(window) < len(hours):
                last_key = {"date": day, "timestamp": f"{day}T{window[-1]:02d}:00:00+00:00#{window[-1]}"}
            return rows, last_key

        return _side_effect

    def _drain(self, client, query):
        pages, token, guard = [], None, 0
        while guard < 30:
            url = query + (f"&next_token={token}" if token else "")
            response = client.get(url)
            assert response.status_code == 200, response.json()
            body = response.json()
            pages.append([i["timestamp"] for i in body["items"]])
            token = body["next_token"]
            guard += 1
            if token is None:
                break
        assert token is None, "iteration must terminate"
        return pages

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_each_page_is_internally_newest_first(self, mock_query, make_client):
        mock_query.side_effect = self._ascending_pager({"2026-08-08": list(range(10, 19))})
        client = make_client(email="admin@acme.example", is_admin=True)

        pages = self._drain(client, "/v1/audit?from_date=2026-08-08&to_date=2026-08-08&limit=2")
        for page in pages:
            assert page == sorted(page, reverse=True), page

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_the_concatenation_of_pages_is_NOT_globally_monotonic(self, mock_query, make_client):
        """The honest contract. If this ever starts failing, the ordering
        guarantee got STRONGER -- update the OpenAPI description to match rather
        than deleting this test.
        """
        mock_query.side_effect = self._ascending_pager({"2026-08-08": list(range(10, 19))})
        client = make_client(email="admin@acme.example", is_admin=True)

        pages = self._drain(client, "/v1/audit?from_date=2026-08-08&to_date=2026-08-08&limit=2")
        assert len(pages) > 1, "this scenario must actually paginate"

        flat = [ts for page in pages for ts in page]
        assert flat != sorted(flat, reverse=True), (
            "pages are no longer interleaved -- ordering became global, so the OpenAPI description must be updated"
        )
        # But nothing is lost or duplicated by the interleaving.
        assert len(flat) == len(set(flat)) == 9

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_a_client_sorting_the_union_recovers_strict_newest_first(self, mock_query, make_client):
        """The documented remedy actually works: collect all pages, then sort."""
        mock_query.side_effect = self._ascending_pager(
            {"2026-08-08": list(range(10, 16)), "2026-08-07": list(range(10, 14))}
        )
        client = make_client(email="admin@acme.example", is_admin=True)

        pages = self._drain(client, "/v1/audit?from_date=2026-08-07&to_date=2026-08-08&limit=2")
        flat = [ts for page in pages for ts in page]
        assert sorted(flat, reverse=True) == [f"2026-08-08T{h:02d}:00:00+00:00" for h in range(15, 9, -1)] + [
            f"2026-08-07T{h:02d}:00:00+00:00" for h in range(13, 9, -1)
        ]

    def test_openapi_description_does_not_promise_global_ordering(self, make_client):
        """The bug this review caught: an unqualified "newest first" promise."""
        client = make_client(email="admin@acme.example", is_admin=True)
        description = client.get("/openapi.json").json()["paths"]["/v1/audit"]["get"]["description"].lower()

        assert "newest-first within a page" in description or (
            "within a page" in description and "not across pages" in description
        ), "the per-page scope of the ordering guarantee must be stated"
        # And the remedy for a client that needs a globally ordered range.
        assert "sort" in description

    def test_module_docstring_records_why_the_scan_is_not_reversed(self):
        import src.api.routers.audit as module

        doc = (module.__doc__ or "").lower()
        assert "scanindexforward" in doc
        assert "per-page" in doc or "per page" in doc


class TestAuditSourceIsOptional:
    """``source`` lives inside ``details`` and is ABSENT on scheduled expiry.

    ``app_revoke.py`` emits ``grant.expired`` with the request record possibly
    ``None``, so no ``source`` key is written. Those rows are real history and
    must serialize and be returned like any other -- never dropped. There is
    deliberately no ``?source=`` query parameter: it is not part of the declared
    interface, and adding one would have to treat absence as a non-match, which
    is exactly how those rows would go missing.
    """

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_scheduled_expiry_row_without_a_source_is_returned(self, mock_query, make_client):
        mock_query.return_value = (
            [
                _event(
                    event_id="sched",
                    action="grant.expired",
                    actor="system",
                    actor_type="system",
                    details={"account_id": "123456789012", "role": "ReadOnly"},
                )
            ],
            None,
        )
        client = make_client(email="admin@acme.example", is_admin=True)

        items = client.get("/v1/audit?from_date=2026-08-08&to_date=2026-08-08").json()["items"]
        assert [i["event_id"] for i in items] == ["sched"]
        assert "source" not in items[0]["details"]

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_row_without_any_details_is_returned(self, mock_query, make_client):
        mock_query.return_value = ([_event(event_id="bare", action="grant.expired")], None)
        client = make_client(email="admin@acme.example", is_admin=True)

        items = client.get("/v1/audit?from_date=2026-08-08&to_date=2026-08-08").json()["items"]
        assert [i["event_id"] for i in items] == ["bare"]
        assert items[0]["details"] is None

    def test_there_is_no_source_query_parameter(self, make_client):
        """Pinning the decision: a source filter would silently hide expiry rows."""
        client = make_client(email="admin@acme.example", is_admin=True)
        schema = client.get("/openapi.json").json()

        names = {p["name"] for p in schema["paths"]["/v1/audit"]["get"]["parameters"]}
        assert "source" not in names


class TestAuditPagination:
    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_next_token_carries_date_and_last_key(self, mock_query, make_client):
        """PK is date, so resuming needs the date cursor AND the intra-partition key."""
        from src.api.pagination import decode_token

        mock_query.return_value = ([_event()], {"date": "2026-08-08", "timestamp": "t#e1"})
        client = make_client(email="admin@acme.example", is_admin=True)

        token = client.get("/v1/audit?from_date=2026-08-07&to_date=2026-08-08&limit=1").json()["next_token"]
        cursor = decode_token(token)
        assert cursor["date"] == "2026-08-08"
        assert cursor["last_key"] == {"date": "2026-08-08", "timestamp": "t#e1"}

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_resuming_from_token_starts_at_the_cursor_date(self, mock_query, make_client):
        mock_query.return_value = ([], None)
        client = make_client(email="admin@acme.example", is_admin=True)

        # Mint the cursor through the endpoint so the filter fingerprint matches.
        mock_query.return_value = ([_event(date="2026-08-07")], {"date": "2026-08-07", "timestamp": "t#e1"})
        token = client.get("/v1/audit?from_date=2026-08-06&to_date=2026-08-08&limit=1").json()["next_token"]
        assert token

        mock_query.reset_mock()
        mock_query.return_value = ([], None)
        client.get(f"/v1/audit?from_date=2026-08-06&to_date=2026-08-08&next_token={token}")
        assert mock_query.call_args_list[0].args[0] == "2026-08-08"
        assert mock_query.call_args_list[0].kwargs["start_key"] == {"date": "2026-08-07", "timestamp": "t#e1"}

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_the_cursor_key_applies_only_to_its_own_partition(self, mock_query, make_client):
        """A LastEvaluatedKey from 08-08 must never be fed to 08-07's query."""
        seen = {}

        def _side_effect(day, *, limit, start_key=None):
            seen[day] = start_key
            return [], None

        client = make_client(email="admin@acme.example", is_admin=True)
        mock_query.side_effect = None
        mock_query.return_value = ([_event()], {"date": "2026-08-08", "timestamp": "t#e1"})
        token = client.get("/v1/audit?from_date=2026-08-06&to_date=2026-08-08&limit=1").json()["next_token"]

        mock_query.return_value = None
        mock_query.side_effect = _side_effect
        client.get(f"/v1/audit?from_date=2026-08-06&to_date=2026-08-08&next_token={token}")

        assert seen["2026-08-08"] == {"date": "2026-08-08", "timestamp": "t#e1"}
        assert seen["2026-08-07"] is None
        assert seen["2026-08-06"] is None

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_no_token_when_every_date_is_exhausted(self, mock_query, make_client):
        mock_query.return_value = ([_event()], None)
        client = make_client(email="admin@acme.example", is_admin=True)

        assert client.get("/v1/audit?from_date=2026-08-08&to_date=2026-08-08").json()["next_token"] is None

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_a_page_returns_every_row_it_read(self, mock_query, make_client):
        """Pagination is lossless: the page is NEVER cut to `limit`.

        Cutting a descending-sorted page discards the OLDEST rows while the
        cursor resumes past everything read -- those rows become unreachable
        forever. `limit` is a per-date read budget, not an exact page size.
        """
        rows = [
            _event(
                event_id=f"e{n}",
                event_time=f"2026-08-08T10:0{n}:00+00:00",
                timestamp=f"2026-08-08T10:0{n}:00+00:00#e{n}",
            )
            for n in range(5)
        ]
        mock_query.return_value = (rows, None)
        client = make_client(email="admin@acme.example", is_admin=True)

        body = client.get("/v1/audit?from_date=2026-08-08&to_date=2026-08-08&limit=2").json()
        assert {i["event_id"] for i in body["items"]} == {f"e{n}" for n in range(5)}
        assert body["next_token"] is None

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_no_event_disappears_across_a_multi_date_iteration(self, mock_query, make_client):
        """Follow the cursor to exhaustion; the union must be complete and unique.

        A genuine offset-based pager per date, so this proves the cursor
        round-trips rather than that the client loop tolerates odd pages.
        """
        table = {
            "2026-08-08": [f"d8-{n}" for n in range(3)],
            "2026-08-07": [f"d7-{n}" for n in range(2)],
            "2026-08-06": ["d6-0"],
        }

        def _side_effect(day, *, limit, start_key=None):
            ids = table.get(day, [])
            offset = 0
            if start_key is not None:
                offset = ids.index(start_key["timestamp"].split("#", 1)[1]) + 1
            window = ids[offset : offset + limit]
            rows = [
                _event(
                    event_id=rid, date=day, event_time=f"{day}T10:00:00+00:00", timestamp=f"{day}T10:00:00+00:00#{rid}"
                )
                for rid in window
            ]
            last_key = None
            if offset + len(window) < len(ids):
                last_key = {"date": day, "timestamp": f"{day}T10:00:00+00:00#{window[-1]}"}
            return rows, last_key

        mock_query.side_effect = _side_effect
        client = make_client(email="admin@acme.example", is_admin=True)

        seen, token, pages = [], None, 0
        while pages < 30:
            query = "/v1/audit?from_date=2026-08-06&to_date=2026-08-08&limit=1"
            if token:
                query += f"&next_token={token}"
            response = client.get(query)
            assert response.status_code == 200, response.json()
            body = response.json()
            seen.extend(i["event_id"] for i in body["items"])
            token = body["next_token"]
            pages += 1
            if token is None:
                break

        assert token is None, "iteration must terminate"
        expected = [rid for ids in table.values() for rid in ids]
        assert sorted(seen) == sorted(expected), "union of pages must be complete"
        assert len(seen) == len(set(seen)), "no event may appear twice"

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_empty_page_with_a_token_is_normal_and_must_not_end_iteration(self, mock_query, make_client):
        """Filtering is a post-filter, so a page can be empty with rows still to come."""
        ids = [f"other-{n}" for n in range(4)] + ["wanted-0"]

        def _side_effect(day, *, limit, start_key=None):
            offset = 0
            if start_key is not None:
                offset = ids.index(start_key["timestamp"].split("#", 1)[1]) + 1
            window = ids[offset : offset + limit]
            rows = [
                _event(
                    event_id=rid,
                    action=("grant.created" if rid.startswith("wanted") else "request.approved"),
                    event_time=f"{day}T10:00:00+00:00",
                    timestamp=f"{day}T10:00:00+00:00#{rid}",
                )
                for rid in window
            ]
            last_key = None
            if offset + len(window) < len(ids):
                last_key = {"date": day, "timestamp": f"{day}T10:00:00+00:00#{window[-1]}"}
            return rows, last_key

        mock_query.side_effect = _side_effect
        client = make_client(email="admin@acme.example", is_admin=True)

        seen, token, empty_pages, pages = [], None, 0, 0
        while pages < 30:
            query = "/v1/audit?from_date=2026-08-08&to_date=2026-08-08&limit=1&action=grant.created"
            if token:
                query += f"&next_token={token}"
            body = client.get(query).json()
            if not body["items"]:
                assert body["next_token"], "empty page ended iteration early"
                empty_pages += 1
            seen.extend(i["event_id"] for i in body["items"])
            token = body["next_token"]
            pages += 1
            if token is None:
                break

        assert empty_pages >= 1, "this scenario must actually produce empty pages"
        assert seen == ["wanted-0"], "the row past the empty pages must be reachable"

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_cursor_is_always_decodable_by_our_own_endpoint(self, mock_query, make_client):
        mock_query.return_value = ([_event()], {"date": "2026-08-08", "timestamp": "t#e1"})
        client = make_client(email="admin@acme.example", is_admin=True)

        token = client.get("/v1/audit?from_date=2026-08-08&to_date=2026-08-08&limit=1").json()["next_token"]
        assert token
        assert client.get(f"/v1/audit?from_date=2026-08-08&to_date=2026-08-08&next_token={token}").status_code == 200


class TestAuditCursorIsValidated:
    def test_bad_next_token_is_400(self, make_client):
        client = make_client(email="admin@acme.example", is_admin=True)
        response = client.get("/v1/audit?from_date=2026-08-08&to_date=2026-08-08&next_token=garbage!!")
        assert response.status_code == 400
        assert response.json()["code"] == "invalid_next_token"

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_cursor_naming_a_date_outside_the_range_is_400(self, mock_query, make_client):
        """Silently ignoring it would restart the range and re-serve page 1."""
        mock_query.return_value = ([], None)
        client = make_client(email="admin@acme.example", is_admin=True)

        from src.api.pagination import encode_token

        token = encode_token(
            {
                "date": "2026-07-01",
                "last_key": {"date": "2026-07-01", "timestamp": "t#e1"},
                "filters": {
                    "from_date": "2026-08-08",
                    "to_date": "2026-08-08",
                    "actor": None,
                    "action": None,
                    "actor_type": None,
                    "provider": None,
                },
            }
        )
        response = client.get(f"/v1/audit?from_date=2026-08-08&to_date=2026-08-08&next_token={token}")
        assert response.status_code == 400
        assert response.json()["code"] == "invalid_next_token"
        assert mock_query.call_count == 0

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_cursor_replayed_under_different_filters_is_400(self, mock_query, make_client):
        """A cursor belongs to the query that minted it.

        Filtering is a post-filter over each queried page, so rows the OLD
        filter discarded are already behind the cursor. Replaying under a new
        filter would silently omit them and still end with a null token.
        """
        mock_query.return_value = ([_event()], {"date": "2026-08-08", "timestamp": "t#e1"})
        client = make_client(email="admin@acme.example", is_admin=True)

        token = client.get("/v1/audit?from_date=2026-08-07&to_date=2026-08-08&action=request.approved&limit=1").json()[
            "next_token"
        ]
        assert token

        for replay in (
            "/v1/audit?from_date=2026-08-07&to_date=2026-08-08&next_token=",
            "/v1/audit?from_date=2026-08-07&to_date=2026-08-08&action=grant.created&next_token=",
            "/v1/audit?from_date=2026-08-06&to_date=2026-08-08&action=request.approved&next_token=",
        ):
            response = client.get(f"{replay}{token}")
            assert response.status_code == 400, replay
            assert response.json()["code"] == "invalid_next_token"

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_malformed_cursor_shapes_are_400(self, mock_query, make_client):
        mock_query.return_value = ([], None)
        client = make_client(email="admin@acme.example", is_admin=True)

        from src.api.pagination import encode_token

        filters = {
            "from_date": "2026-08-08",
            "to_date": "2026-08-08",
            "actor": None,
            "action": None,
            "actor_type": None,
            "provider": None,
        }
        for bad in (
            {"last_key": {"date": "2026-08-08", "timestamp": "t"}, "filters": filters},
            {"date": 7, "filters": filters},
            {"date": "2026-08-08", "last_key": "not-a-dict", "filters": filters},
            {"date": "2026-08-08", "last_key": {}, "filters": filters},
            {"date": "2026-08-08", "last_key": {"date": "2026-08-08", "timestamp": "t"}},
        ):
            response = client.get(f"/v1/audit?from_date=2026-08-08&to_date=2026-08-08&next_token={encode_token(bad)}")
            assert response.status_code == 400, bad
            assert response.json()["code"] == "invalid_next_token"
        assert mock_query.call_count == 0

    @patch("src.api.routers.audit.query_audit_events_for_date")
    def test_client_error_from_a_forged_key_is_400_not_500(self, mock_query, make_client):
        """moto accepts a bogus ExclusiveStartKey, so raise the ClientError directly."""
        mock_query.side_effect = ClientError(
            {"Error": {"Code": "ValidationException", "Message": "The provided starting key is invalid"}},
            "Query",
        )
        client = make_client(email="admin@acme.example", is_admin=True)

        from src.api.pagination import encode_token

        # Structurally VALID for this query -- it must reach the query and fail
        # there, not short-circuit on cursor shape validation.
        token = encode_token(
            {
                "date": "2026-08-08",
                "last_key": {"bogus": "x"},
                "filters": {
                    "from_date": "2026-08-08",
                    "to_date": "2026-08-08",
                    "actor": None,
                    "action": None,
                    "actor_type": None,
                    "provider": None,
                },
            }
        )
        response = client.get(f"/v1/audit?from_date=2026-08-08&to_date=2026-08-08&next_token={token}")

        assert mock_query.call_count > 0, "the cursor must have reached the query"
        assert response.status_code == 400
        assert response.json()["code"] == "invalid_next_token"


class TestAuditPaginationContractIsDocumented:
    def test_module_docstring_warns_implementers(self):
        import src.api.routers.audit as module

        doc = (module.__doc__ or "").lower()
        assert "empty" in doc
        assert "next_token" in doc
        assert "post-filter" in doc or "post filter" in doc

    def test_openapi_description_warns_clients(self, make_client):
        client = make_client(email="admin@acme.example", is_admin=True)
        schema = client.get("/openapi.json").json()

        description = schema["paths"]["/v1/audit"]["get"]["description"].lower()
        assert "empty" in description
        assert "next_token" in description
        assert "null" in description


class TestReadOnly:
    def test_router_never_mutates_or_scans(self):
        from pathlib import Path

        source = Path("src/api/routers/audit.py").read_text()
        for forbidden in ("put_item", "update_item", "delete_item", ".scan("):
            assert forbidden not in source, f"{forbidden} is not allowed in a read API"
