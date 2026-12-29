"""Task 1 feasibility probe (2026-09-05 GitHub JIT access design, section 6).

This is a READ-ONLY feasibility check, not the grant/revoke feature itself.
It must prove two things before any later task is allowed to mutate GitHub:

1. A corporate SSO identity (JumpCloud NameID) can be mapped to an immutable
   GitHub user ID via organization SAML external identities.
2. A user's DIRECT repository role can be observed as distinct from their
   highest EFFECTIVE role (GitHub's collaborator ``role_name`` conflates the
   two -- see design doc section 6). Where the source-specific API cannot
   establish the direct role with certainty, the probe must report a
   distinct UNKNOWN state -- never silently fold into "no access", because
   that collapse would later let a permanent direct grant be deleted at
   expiry as if it were a bot-managed grant that lapsed.

Every test here runs offline: the network seam (``urllib.request.urlopen``)
is patched in every test, and no test reads real credentials.
"""

import json
import logging
from unittest.mock import patch

import pytest

from scripts import github_jit_probe as probe

# ---------------------------------------------------------------------------
# Fixtures: five required shapes (design doc section 6 -- "test fixtures for
# direct, team, organization, and combined access", plus an absent-access and
# an owner case since ownership is itself a form of effective-only access).
# ---------------------------------------------------------------------------


def _permission_source(role_name, source_typename, permission="WRITE"):
    return {
        "permission": permission,
        "roleName": role_name,
        "source": {"__typename": source_typename},
    }


def _collaborator_edge(node_id, database_id, login, permission, sources):
    return {
        "permission": permission,
        "permissionSources": sources,
        "node": {"id": node_id, "databaseId": database_id, "login": login},
    }


def fixture_direct_only():
    """User has a direct repository grant and nothing else."""
    edge = _collaborator_edge(
        "MDQ6VXNlcjE=",
        42,
        "octocat",
        "READ",
        [_permission_source("read", "Repository", permission="READ")],
    )
    return {
        "data": {
            "repository": {
                "collaborators": {
                    "edges": [edge],
                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                }
            }
        }
    }


def fixture_inherited_only():
    """User's only access comes through team membership -- no direct grant."""
    edge = _collaborator_edge(
        "MDQ6VXNlcjE=",
        42,
        "octocat",
        "WRITE",
        [_permission_source("write", "Team")],
    )
    return {
        "data": {
            "repository": {
                "collaborators": {
                    "edges": [edge],
                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                }
            }
        }
    }


def fixture_combined():
    """Direct role (read) is lower than the inherited/effective role (write).

    This is the discriminating case design section 6 calls out: naive use of
    ``role_name`` would report "write" as the baseline and silently promote
    inherited access into a permanent direct grant.
    """
    edge = _collaborator_edge(
        "MDQ6VXNlcjE=",
        42,
        "octocat",
        "WRITE",
        [
            _permission_source("read", "Repository", permission="READ"),
            _permission_source("write", "Team"),
        ],
    )
    return {
        "data": {
            "repository": {
                "collaborators": {
                    "edges": [edge],
                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                }
            }
        }
    }


def fixture_owner():
    """Org owner: effective admin via organization ownership, no direct row."""
    edge = _collaborator_edge(
        "MDQ6VXNlcjE=",
        42,
        "octocat",
        "ADMIN",
        [_permission_source("admin", "Organization", permission="ADMIN")],
    )
    return {
        "data": {
            "repository": {
                "collaborators": {
                    "edges": [edge],
                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                }
            }
        }
    }


def fixture_absent():
    """User is not a collaborator at all -- no edge for them in any page."""
    return {
        "data": {
            "repository": {
                "collaborators": {
                    "edges": [],
                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                }
            }
        }
    }


# ---------------------------------------------------------------------------
# Credential helper
# ---------------------------------------------------------------------------


def _set_credential(monkeypatch, value="ghs_test_token_deadbeef"):
    monkeypatch.setenv("GITHUB_JIT_PROBE_TOKEN", value)
    monkeypatch.delenv("SSM_GITHUB_JIT_PROBE_TOKEN", raising=False)


def _urlopen_json(payload, status=200):
    """Build a fake context-manager response like ``urllib.request.urlopen``."""

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return json.dumps(payload).encode("utf-8")

        status = 200

    _Resp.status = status
    return _Resp()


# ---------------------------------------------------------------------------
# 1. Pagination completion
# ---------------------------------------------------------------------------


class TestPaginationCompletion:
    """An incomplete collaborator scan must never be reported as ABSENT."""

    def test_single_page_direct_only_resolves_present(self, monkeypatch):
        _set_credential(monkeypatch)
        with patch.object(probe._OPENER, "open", return_value=_urlopen_json(fixture_direct_only())):
            result = probe.fetch_direct_baseline(token="x", repository_node_id="R_1", target_login="octocat")
        assert result.state is probe.BaselineState.PRESENT
        assert result.role == "read"

    def test_multi_page_walks_until_has_next_page_is_false(self, monkeypatch):
        _set_credential(monkeypatch)
        page1 = {
            "data": {
                "repository": {
                    "collaborators": {
                        "edges": [
                            _collaborator_edge(
                                "MDQ6VXNlcjI=",
                                99,
                                "someone-else",
                                "READ",
                                [_permission_source("read", "Repository", permission="READ")],
                            )
                        ],
                        "pageInfo": {"hasNextPage": True, "endCursor": "cursor1"},
                    }
                }
            }
        }
        page2 = fixture_direct_only()
        responses = [_urlopen_json(page1), _urlopen_json(page2)]
        with patch.object(probe._OPENER, "open", side_effect=responses):
            result = probe.fetch_direct_baseline(token="x", repository_node_id="R_1", target_login="octocat")
        assert result.state is probe.BaselineState.PRESENT
        assert result.role == "read"

    def test_truncated_pagination_is_unknown_not_absent(self, monkeypatch):
        """If the target user's edge never appears before hasNextPage goes
        false, that is legitimate ABSENT. But if the walk is cut off (e.g. a
        page-count safety cap) while hasNextPage is still true, the correct
        answer is UNKNOWN -- an incomplete scan proves nothing about absence.
        """
        _set_credential(monkeypatch)
        page_always_more = {
            "data": {
                "repository": {
                    "collaborators": {
                        "edges": [],
                        "pageInfo": {"hasNextPage": True, "endCursor": "cursor-forever"},
                    }
                }
            }
        }
        # every page claims more pages exist and never contains the target;
        # the probe must give up after its bounded page cap, not conclude
        # absence.
        with patch.object(
            probe._OPENER,
            "open",
            return_value=_urlopen_json(page_always_more),
        ):
            result = probe.fetch_direct_baseline(token="x", repository_node_id="R_1", target_login="octocat")
        assert result.state is probe.BaselineState.UNKNOWN
        assert result.role is None


# ---------------------------------------------------------------------------
# 2. GraphQL partial errors
# ---------------------------------------------------------------------------


class TestGraphQLPartialErrors:
    """A 200 response carrying ``errors`` alongside partial ``data`` must not
    be treated as a clean, trustworthy result."""

    def test_errors_alongside_data_forces_unknown(self, monkeypatch):
        _set_credential(monkeypatch)
        payload = dict(fixture_direct_only())
        payload["errors"] = [{"message": "Something went wrong while resolving permissionSources"}]
        with patch.object(probe._OPENER, "open", return_value=_urlopen_json(payload)):
            result = probe.fetch_direct_baseline(token="x", repository_node_id="R_1", target_login="octocat")
        assert result.state is probe.BaselineState.UNKNOWN
        assert "graphql_errors" in result.reason

    def test_null_data_with_errors_forces_unknown(self, monkeypatch):
        _set_credential(monkeypatch)
        payload = {"data": None, "errors": [{"message": "not found"}]}
        with patch.object(probe._OPENER, "open", return_value=_urlopen_json(payload)):
            result = probe.fetch_direct_baseline(token="x", repository_node_id="R_1", target_login="octocat")
        assert result.state is probe.BaselineState.UNKNOWN


# ---------------------------------------------------------------------------
# 3. Secret redaction
# ---------------------------------------------------------------------------


class TestSecretRedaction:
    """The token must never appear in logs, exceptions, or emitted JSON."""

    def test_token_absent_from_logged_output_on_transport_failure(self, monkeypatch, caplog):
        _set_credential(monkeypatch, value="ghs_super_secret_value_123")
        with (
            patch.object(probe._OPENER, "open", side_effect=OSError("connection reset")),
            caplog.at_level(logging.DEBUG),
        ):
            result = probe.fetch_direct_baseline(
                token="ghs_super_secret_value_123",
                repository_node_id="R_1",
                target_login="octocat",
            )
        assert result.state is probe.BaselineState.UNKNOWN
        assert "ghs_super_secret_value_123" not in caplog.text

    def test_token_absent_from_request_headers_repr_in_logs(self, monkeypatch, caplog):
        _set_credential(monkeypatch, value="ghs_super_secret_value_123")

        def _boom(request, timeout=None):
            # A buggy caller might str() the request/its headers into a log
            # message; the exception message here actually CONTAINS the
            # token (via the real Authorization header), so this test can
            # only pass if fetch_direct_baseline logs the exception CLASS
            # only -- never str(error) -- which is exactly the regression
            # this test exists to catch.
            raise RuntimeError(f"failed with headers {request.headers!r}")

        with patch.object(probe._OPENER, "open", side_effect=_boom), caplog.at_level(logging.DEBUG):
            probe.fetch_direct_baseline(
                token="ghs_super_secret_value_123",
                repository_node_id="R_1",
                target_login="octocat",
            )
        assert "ghs_super_secret_value_123" not in caplog.text

    def test_missing_credential_output_contains_no_secret_and_is_unverified(self, monkeypatch, capsys):
        monkeypatch.delenv("GITHUB_JIT_PROBE_TOKEN", raising=False)
        monkeypatch.delenv("SSM_GITHUB_JIT_PROBE_TOKEN", raising=False)
        exit_code = probe.main(
            [
                "--organization-id",
                "1",
                "--repository-id",
                "2",
                "--user-id",
                "3",
            ]
        )
        out = capsys.readouterr().out
        assert exit_code != 0
        payload = json.loads(out)
        assert payload["status"] == "unverified"
        assert payload["reason"] == "no_credential"

    def test_redact_helper_masks_token_like_values(self):
        assert probe.redact("ghp_abcdefghijklmnopqrstuvwxyz012345") == "ghp_***REDACTED***"
        assert probe.redact("") == ""
        assert probe.redact(None) is None


# ---------------------------------------------------------------------------
# 4. Unknown direct baseline (the security-critical tri-state)
# ---------------------------------------------------------------------------


class TestUnknownDirectBaseline:
    """UNKNOWN must be a distinct, non-collapsible third state."""

    def test_missing_permission_sources_is_unknown(self, monkeypatch):
        _set_credential(monkeypatch)
        edge = {
            "permission": "WRITE",
            "permissionSources": None,
            "node": {"id": "MDQ6VXNlcjE=", "databaseId": 42, "login": "octocat"},
        }
        payload = {
            "data": {
                "repository": {
                    "collaborators": {
                        "edges": [edge],
                        "pageInfo": {"hasNextPage": False, "endCursor": None},
                    }
                }
            }
        }
        with patch.object(probe._OPENER, "open", return_value=_urlopen_json(payload)):
            result = probe.fetch_direct_baseline(token="x", repository_node_id="R_1", target_login="octocat")
        assert result.state is probe.BaselineState.UNKNOWN

    def test_empty_permission_sources_is_unknown_not_absent(self, monkeypatch):
        """An edge appearing in an affiliation:DIRECT connection with a
        present-but-EMPTY permissionSources list is the API returning a
        collaborator it cannot explain -- malformed, not positive proof of
        absence. A partial field-resolution failure could plausibly surface
        as `[]` rather than `null`; either way this must not collapse to
        ABSENT, which would let Task 15 delete a real permanent grant."""
        _set_credential(monkeypatch)
        edge = {
            "permission": "WRITE",
            "permissionSources": [],
            "node": {"id": "MDQ6VXNlcjE=", "databaseId": 42, "login": "octocat"},
        }
        payload = {
            "data": {
                "repository": {
                    "collaborators": {
                        "edges": [edge],
                        "pageInfo": {"hasNextPage": False, "endCursor": None},
                    }
                }
            }
        }
        with patch.object(probe._OPENER, "open", return_value=_urlopen_json(payload)):
            result = probe.fetch_direct_baseline(token="x", repository_node_id="R_1", target_login="octocat")
        assert result.state is probe.BaselineState.UNKNOWN
        assert result.reason == "permission_sources_empty"

    def test_direct_source_with_unmappable_role_name_is_unknown_not_absent(self, monkeypatch):
        """A Repository-typed source exists (so it is NOT absent) but its
        roleName is null/unrecognized -- the exact role can't be trusted, so
        this must be UNKNOWN, never silently downgraded to ABSENT or to a
        guessed role."""
        _set_credential(monkeypatch)
        edge = _collaborator_edge(
            "MDQ6VXNlcjE=",
            42,
            "octocat",
            "WRITE",
            [_permission_source(None, "Repository", permission="WRITE")],
        )
        payload = {
            "data": {
                "repository": {
                    "collaborators": {
                        "edges": [edge],
                        "pageInfo": {"hasNextPage": False, "endCursor": None},
                    }
                }
            }
        }
        with patch.object(probe._OPENER, "open", return_value=_urlopen_json(payload)):
            result = probe.fetch_direct_baseline(token="x", repository_node_id="R_1", target_login="octocat")
        assert result.state is probe.BaselineState.UNKNOWN
        assert result.state is not probe.BaselineState.ABSENT

    def test_absent_only_when_scan_complete_with_no_repository_source(self, monkeypatch):
        _set_credential(monkeypatch)
        with patch.object(probe._OPENER, "open", return_value=_urlopen_json(fixture_absent())):
            result = probe.fetch_direct_baseline(token="x", repository_node_id="R_1", target_login="octocat")
        assert result.state is probe.BaselineState.ABSENT

    def test_inherited_only_is_absent_direct_not_unknown(self, monkeypatch):
        """Team-only access is a *known* absence of a direct grant -- this
        must be distinguished from UNKNOWN, which means "couldn't tell"."""
        _set_credential(monkeypatch)
        with patch.object(probe._OPENER, "open", return_value=_urlopen_json(fixture_inherited_only())):
            result = probe.fetch_direct_baseline(token="x", repository_node_id="R_1", target_login="octocat")
        assert result.state is probe.BaselineState.ABSENT
        assert result.role is None

    def test_combined_reports_the_lower_direct_role_not_the_effective_role(self, monkeypatch):
        _set_credential(monkeypatch)
        with patch.object(probe._OPENER, "open", return_value=_urlopen_json(fixture_combined())):
            result = probe.fetch_direct_baseline(token="x", repository_node_id="R_1", target_login="octocat")
        assert result.state is probe.BaselineState.PRESENT
        assert result.role == "read"

    def test_owner_has_no_direct_role_despite_effective_admin(self, monkeypatch):
        _set_credential(monkeypatch)
        with patch.object(probe._OPENER, "open", return_value=_urlopen_json(fixture_owner())):
            result = probe.fetch_direct_baseline(token="x", repository_node_id="R_1", target_login="octocat")
        assert result.state is probe.BaselineState.ABSENT
        assert result.role is None

    def test_unknown_never_serializes_as_absent(self, monkeypatch):
        """Belt-and-braces: even at the JSON-emission boundary, UNKNOWN and
        ABSENT must produce different literal strings."""
        unknown = probe.DirectBaseline(state=probe.BaselineState.UNKNOWN, role=None, reason="graphql_errors")
        absent = probe.DirectBaseline(state=probe.BaselineState.ABSENT, role=None, reason=None)
        assert unknown.to_dict()["state"] != absent.to_dict()["state"]
        assert unknown.to_dict()["state"] == "unknown"
        assert absent.to_dict()["state"] == "absent"


# ---------------------------------------------------------------------------
# 5. Refusal of any mutation method
# ---------------------------------------------------------------------------


class TestMutationRefusal:
    """The probe must structurally refuse to issue anything but a read."""

    def test_rest_get_is_the_only_allowed_rest_method(self):
        request = probe.build_rest_request("https://api.github.com/repositories/1", token="x")
        assert request.get_method() == "GET"

    @pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
    def test_rest_mutation_methods_raise(self, method):
        with pytest.raises(probe.MutationRefused):
            probe.build_rest_request("https://api.github.com/repositories/1", token="x", method=method)

    def test_graphql_query_document_is_allowed(self):
        # must not raise
        probe.assert_read_only_document("query { viewer { login } }")

    @pytest.mark.parametrize(
        "document",
        [
            "mutation { addComment(input: {}) { clientMutationId } }",
            "  mutation AddLabel { addLabelsToLabelable(input: {}) { clientMutationId } }",
            "query { viewer { login } } mutation { deleteIssue(input: {}) { clientMutationId } }",
        ],
    )
    def test_graphql_mutation_document_raises(self, document):
        with pytest.raises(probe.MutationRefused):
            probe.assert_read_only_document(document)

    def test_execute_graphql_refuses_mutation_before_any_network_call(self, monkeypatch):
        _set_credential(monkeypatch)
        with patch.object(probe._OPENER, "open") as mock_urlopen:
            with pytest.raises(probe.MutationRefused):
                probe.execute_graphql(
                    token="x",
                    query="mutation { addComment(input: {}) { clientMutationId } }",
                    variables={},
                )
            mock_urlopen.assert_not_called()

    @pytest.mark.parametrize("bad_url", ["http://api.github.com/graphql", "file:///etc/passwd", "ftp://x.test/"])
    def test_execute_graphql_refuses_non_https_url_before_any_network_call(self, monkeypatch, bad_url):
        monkeypatch.setattr(probe, "GITHUB_GRAPHQL_URL", bad_url)
        with patch.object(probe._OPENER, "open") as mock_urlopen:
            with pytest.raises(ValueError, match="https"):
                probe.execute_graphql(token="x", query="query { viewer { login } }", variables={})
            mock_urlopen.assert_not_called()

    @pytest.mark.parametrize("bad_url", ["http://api.github.com/users/1", "file:///etc/passwd", "ftp://x.test/"])
    def test_rest_get_refuses_non_https_url_before_any_network_call(self, bad_url):
        with patch.object(probe._OPENER, "open") as mock_urlopen:
            with pytest.raises(probe.IdResolutionError):
                probe._get_json(bad_url, token="x")
            mock_urlopen.assert_not_called()

    def test_fetch_direct_baseline_never_issues_a_mutation(self, monkeypatch):
        """End-to-end structural guarantee: whatever fetch_direct_baseline
        sends over the wire is provably a query, not a mutation."""
        _set_credential(monkeypatch)
        captured = {}

        def _capture(request, timeout=None):
            # Assertions here would be swallowed by fetch_direct_baseline's
            # broad `except Exception` -- capture instead and assert outside.
            captured["method"] = request.get_method()
            body = json.loads(request.data.decode("utf-8"))
            captured["query"] = body.get("query", "")
            return _urlopen_json(fixture_direct_only())

        with patch.object(probe._OPENER, "open", side_effect=_capture):
            probe.fetch_direct_baseline(token="x", repository_node_id="R_1", target_login="octocat")
        assert captured["method"] == "POST"  # GraphQL is POST-to-query, never mutation
        assert captured["query"].strip().startswith("query")
        assert "mutation" not in captured["query"]


# ---------------------------------------------------------------------------
# Numeric-ID resolution: main() must never feed a raw numeric ID into the
# collaborator/SAML queries. Doing so would silently match nothing and
# misreport a real direct grant as ABSENT -- the exact conflation this task
# exists to prevent, just moved from the parser into the CLI.
# ---------------------------------------------------------------------------


class TestIdResolution:
    def test_resolve_organization_login(self, monkeypatch):
        _set_credential(monkeypatch)
        with patch.object(
            probe._OPENER,
            "open",
            return_value=_urlopen_json({"login": "my-org", "id": 1}),
        ):
            login = probe.resolve_organization_login(token="x", organization_id="1")
        assert login == "my-org"

    def test_resolve_repository_returns_node_id_and_owner(self, monkeypatch):
        _set_credential(monkeypatch)
        payload = {"node_id": "R_kgD0AbCd", "owner": {"login": "my-org"}}
        with patch.object(probe._OPENER, "open", return_value=_urlopen_json(payload)):
            node_id, owner_login = probe.resolve_repository(token="x", repository_id="2")
        assert node_id == "R_kgD0AbCd"
        assert owner_login == "my-org"

    def test_resolve_user_returns_login_and_database_id(self, monkeypatch):
        _set_credential(monkeypatch)
        with patch.object(
            probe._OPENER,
            "open",
            return_value=_urlopen_json({"login": "octocat", "id": 42}),
        ):
            login, database_id = probe.resolve_user(token="x", user_id="42")
        assert login == "octocat"
        assert database_id == 42

    def test_resolve_repository_raises_on_missing_node_id(self, monkeypatch):
        _set_credential(monkeypatch)
        with (
            patch.object(
                probe._OPENER,
                "open",
                return_value=_urlopen_json({"owner": {"login": "my-org"}}),
            ),
            pytest.raises(probe.IdResolutionError),
        ):
            probe.resolve_repository(token="x", repository_id="2")

    def test_id_resolution_transport_failure_raises_not_guesses(self, monkeypatch):
        _set_credential(monkeypatch)
        with (
            patch.object(probe._OPENER, "open", side_effect=OSError("dns failure")),
            pytest.raises(probe.IdResolutionError),
        ):
            probe.resolve_user(token="x", user_id="42")

    def test_main_resolves_numeric_ids_before_any_collaborator_query(self, monkeypatch):
        """A numeric --user-id must become a login before it reaches the
        `query: $login` collaborator filter -- otherwise the filter matches
        nothing and a real direct grant is misreported as ABSENT.

        Captures the actual `login` GraphQL variable sent and asserts on it
        OUTSIDE the dispatcher (fetch_direct_baseline's broad `except
        Exception` would otherwise swallow an assertion raised from inside
        the patched urlopen and silently turn it into an UNKNOWN result --
        same pattern as test_fetch_direct_baseline_never_issues_a_mutation).
        """
        _set_credential(monkeypatch)

        responses_by_path_suffix = {
            "/organizations/1": {"login": "my-org", "id": 1},
            "/repositories/2": {"node_id": "R_1", "owner": {"login": "my-org"}},
            "/user/42": {"login": "octocat", "id": 42},
        }
        captured = {}

        def _dispatch(request, timeout=None):
            url = request.full_url
            for suffix, payload in responses_by_path_suffix.items():
                if url.endswith(suffix):
                    return _urlopen_json(payload)
            # anything else is a GraphQL POST -- return an absent-but-valid
            # collaborator/SAML result so main() completes cleanly.
            body = json.loads(request.data.decode("utf-8"))
            if "collaborators" in body.get("query", ""):
                captured["login"] = body.get("variables", {}).get("login")
                return _urlopen_json(fixture_absent())
            return _urlopen_json({"data": {"organization": {"samlIdentityProvider": None}}})

        with patch.object(probe._OPENER, "open", side_effect=_dispatch):
            exit_code = probe.main(["--organization-id", "1", "--repository-id", "2", "--user-id", "42"])
        assert exit_code == 0
        # The resolved login ("octocat"), never the raw numeric --user-id
        # ("42"), must reach the collaborator query's $login variable.
        assert captured["login"] == "octocat"

    def test_main_refuses_when_repository_owner_is_a_different_organization(self, monkeypatch, capsys):
        _set_credential(monkeypatch)

        def _dispatch(request, timeout=None):
            url = request.full_url
            if url.endswith("/organizations/1"):
                return _urlopen_json({"login": "my-org", "id": 1})
            if url.endswith("/repositories/2"):
                return _urlopen_json({"node_id": "R_1", "owner": {"login": "someone-elses-org"}})
            if url.endswith("/user/42"):
                return _urlopen_json({"login": "octocat", "id": 42})
            raise AssertionError(f"unexpected request to {url}")

        with patch.object(probe._OPENER, "open", side_effect=_dispatch):
            exit_code = probe.main(["--organization-id", "1", "--repository-id", "2", "--user-id", "42"])
        assert exit_code != 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["status"] == "unverified"
        assert payload["reason"] == "repository_not_in_organization"

    def test_main_reports_unverified_not_a_crash_on_id_resolution_failure(self, monkeypatch, capsys):
        _set_credential(monkeypatch)
        with patch.object(probe._OPENER, "open", side_effect=OSError("connection reset")):
            exit_code = probe.main(["--organization-id", "1", "--repository-id", "2", "--user-id", "42"])
        assert exit_code != 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["status"] == "unverified"
        assert payload["reason"] == "id_resolution_failed"


# ---------------------------------------------------------------------------
# Reverse SAML lookup (by verified GitHub user ID -> NameID on file)
# ---------------------------------------------------------------------------


class TestReverseSamlLookup:
    def _identities_payload(self, edges, has_next_page=False, end_cursor=None):
        return {
            "data": {
                "organization": {
                    "samlIdentityProvider": {
                        "externalIdentities": {
                            "edges": edges,
                            "pageInfo": {"hasNextPage": has_next_page, "endCursor": end_cursor},
                        }
                    }
                }
            }
        }

    def test_mapped_when_exactly_one_identity_matches_the_user_id(self, monkeypatch):
        _set_credential(monkeypatch)
        edges = [
            {
                "node": {
                    "guid": "g1",
                    "samlIdentity": {"nameId": "octocat@example.com"},
                    "user": {"id": "MDQ6VXNlcjE=", "databaseId": 42, "login": "octocat"},
                }
            }
        ]
        with patch.object(probe._OPENER, "open", return_value=_urlopen_json(self._identities_payload(edges))):
            result = probe.fetch_saml_name_id_for_user(token="x", organization_login="my-org", user_database_id=42)
        assert result.state is probe.SamlMappingState.MAPPED
        assert result.name_id == "octocat@example.com"

    def test_not_found_when_no_identity_matches(self, monkeypatch):
        _set_credential(monkeypatch)
        with patch.object(probe._OPENER, "open", return_value=_urlopen_json(self._identities_payload([]))):
            result = probe.fetch_saml_name_id_for_user(token="x", organization_login="my-org", user_database_id=42)
        assert result.state is probe.SamlMappingState.NOT_FOUND

    def test_unknown_on_duplicate_identity_for_same_user(self, monkeypatch):
        _set_credential(monkeypatch)
        one_edge = {
            "node": {
                "guid": "g1",
                "samlIdentity": {"nameId": "octocat@example.com"},
                "user": {"id": "MDQ6VXNlcjE=", "databaseId": 42, "login": "octocat"},
            }
        }
        duplicate = {
            "node": {
                "guid": "g2",
                "samlIdentity": {"nameId": "octocat-alt@example.com"},
                "user": {"id": "MDQ6VXNlcjE=", "databaseId": 42, "login": "octocat"},
            }
        }
        with patch.object(
            probe._OPENER,
            "open",
            return_value=_urlopen_json(self._identities_payload([one_edge, duplicate])),
        ):
            result = probe.fetch_saml_name_id_for_user(token="x", organization_login="my-org", user_database_id=42)
        assert result.state is probe.SamlMappingState.UNKNOWN
        assert result.reason == "duplicate_user_identity"

    def test_unknown_never_reported_as_not_found(self, monkeypatch):
        """Belt-and-braces on the reverse lookup's own tri-state: an
        ambiguous result must not collapse into the "clean" not-found state."""
        assert probe.SamlMappingState.UNKNOWN.value != probe.SamlMappingState.NOT_FOUND.value


class TestHttpsOnlyRedirects:
    """A redirect must never carry the bearer token to a non-https target."""

    def _redirect(self, target):
        import urllib.request

        handler = next(h for h in probe._OPENER.handlers if isinstance(h, probe._HttpsOnlyRedirectHandler))
        request = urllib.request.Request("https://api.github.com/x", headers={"Authorization": "Bearer SECRET"})
        return handler.redirect_request(request, None, 302, "Found", {}, target)

    @pytest.mark.parametrize("target", ["http://evil.example.com/x", "ftp://evil.example.com/x"])
    def test_non_https_redirect_target_is_refused(self, target):
        with pytest.raises(ValueError):
            self._redirect(target)

    def test_https_redirect_target_is_followed_with_the_header(self):
        new_request = self._redirect("https://api.github.com/y")
        assert new_request.full_url == "https://api.github.com/y"
        assert new_request.get_header("Authorization") == "Bearer SECRET"

    @pytest.mark.parametrize("url", ["ht\ntps://api.github.com/x", " https://api.github.com/x"])
    def test_guard_refuses_control_characters_and_whitespace(self, url):
        with pytest.raises(ValueError):
            probe._require_https(url)


class TestCredentialPerOrganization:
    """The probe holds no App key: the operator stores a hand-minted installation
    token per org under an org-suffixed name; the unsuffixed name is the fallback."""

    def _clear(self, monkeypatch):
        for name in (
            "SSM_GITHUB_JIT_PROBE_TOKEN",
            "GITHUB_JIT_PROBE_TOKEN",
            "SSM_GITHUB_JIT_PROBE_TOKEN_100000002",
            "GITHUB_JIT_PROBE_TOKEN_100000002",
        ):
            monkeypatch.delenv(name, raising=False)

    def test_an_org_suffixed_token_wins(self, monkeypatch):
        self._clear(monkeypatch)
        monkeypatch.setenv("GITHUB_JIT_PROBE_TOKEN", "unsuffixed")
        monkeypatch.setenv("GITHUB_JIT_PROBE_TOKEN_100000002", "suffixed")
        assert probe._get_credential("100000002") == "suffixed"

    def test_the_unsuffixed_token_is_the_fallback(self, monkeypatch):
        self._clear(monkeypatch)
        monkeypatch.setenv("GITHUB_JIT_PROBE_TOKEN", "unsuffixed")
        assert probe._get_credential("100000002") == "unsuffixed"
        assert probe._get_credential() == "unsuffixed"

    def test_the_ssm_suffixed_name_wins_over_the_direct_suffixed_name(self, monkeypatch):
        self._clear(monkeypatch)
        monkeypatch.setenv("SSM_GITHUB_JIT_PROBE_TOKEN_100000002", "/probe/100000002")
        monkeypatch.setenv("GITHUB_JIT_PROBE_TOKEN_100000002", "direct")
        calls = []

        class FakeSsm:
            def get_parameter(self, **kwargs):
                calls.append(kwargs)
                return {"Parameter": {"Value": "from-ssm"}}

        monkeypatch.setattr("boto3.client", lambda *a, **k: FakeSsm())
        assert probe._get_credential("100000002") == "from-ssm"
        assert calls[0]["Name"] == "/probe/100000002"
