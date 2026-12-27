"""Task 15: the DIRECT-ACCESS BASELINE -- what the user held before this
system touched the repository.

WHY THIS FILE IS WRITTEN THE WAY IT IS. Everything about expiry depends on
the baseline being right: record "no direct role" for a user whose direct
role was merely unobservable and expiry DELETES THEIR PERMANENT ACCESS.
So the discipline here is narrower than "cover the branches":

* The transport is the SAME ``FakeOpener`` seam ``test_client.py`` uses -- a
  callable with urllib's real ``(request, timeout)`` signature, recording the
  actual ``urllib.request.Request`` objects production built. Nothing patches
  ``paginate_graphql``, ``execute_graphql``, or any function under test. The
  GraphQL document that goes over the wire is asserted from the recorded
  request BODY, so a test cannot pass by agreeing with itself about a query
  string it also supplied.
* The effective-role refusal is proven at TWO independent layers, and
  NEITHER makes the other vacuous: (a) behaviourally, a scripted response
  carrying effective-role fields (``edge.permission``, REST-shaped
  ``permission``/``role_name``) and NO ``Repository``-typed source cannot
  produce a PRESENT baseline; (b) structurally, an AST walk over
  ``src/github_jit/baseline.py`` asserts the module never names
  ``get_collaborator_permission`` and never contains the REST permission
  path. Delete either and the other still fails on its own scenario.
* The store cases run against REAL DynamoDB semantics through moto, never a
  hand-rolled double: the two-simultaneous-first-captures case is about
  DynamoDB's ``ConditionalCheckFailedException`` rejecting the second
  writer, which a fake would only prove our own parser agrees with itself.
* The Task 1 fixtures are imported from ``scripts/github_jit_probe.py``'s
  reference implementation ONLY to pin the query text against drift. TESTS
  may import ``scripts/``; ``src/`` may not (tests/github_jit/
  test_src_imports.py commemorates the outage) -- so ``baseline.py`` owns a
  COPY of the document and this file proves the two have not diverged.
"""

from __future__ import annotations

import ast
import json
import pathlib
import re
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws
from src.github_jit.baseline import (
    COLLABORATORS_QUERY,
    REPOSITORY_SOURCE_TYPENAME,
    AdminAttestation,
    BaselineCapture,
    capture_first_baseline,
    import_administrator_baseline,
    observe_direct_baseline,
)
from src.github_jit.catalog import FreshRepository
from src.github_jit.client import GitHubApiClient
from src.github_jit.config import GitHubJitConfig
from src.github_jit.entitlement_store import EntitlementStore
from src.github_jit.identity import FreshIdentityResolution
from src.github_jit.models import DirectBaseline

from tests.github_jit.test_client import FakeOpener, json_response, make_client

NOW = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)

ENTITLEMENT_TABLE = "CloudAccess-GitHubEntitlements"
AUDIT_TABLE = "CloudAccess-GitHubAuthorityAudit"

ORG_ID = "77"
REPO_NODE_ID = "R_kgDOabcdef"
USER_ID = "4242"
USER_LOGIN = "octocat"
ENTITLEMENT_KEY = "org-77/repo-9/user-4242"


# ---------------------------------------------------------------------------
# Response builders -- shaped like GitHub's real GraphQL envelope
# ---------------------------------------------------------------------------


def _source(typename: str, role_name: str | None, permission: str = "ADMIN") -> dict:
    return {"permission": permission, "roleName": role_name, "source": {"__typename": typename}}


#: Sentinel meaning "omit this key entirely". A key that is ABSENT and a key
#: whose value is ``None`` are different wire shapes, and the guards under
#: test must treat both as unresolved, so the builders below have to be able
#: to produce each independently.
_OMIT = object()


def _raw_source(source=_OMIT, *, role_name: str | None = "admin", permission: str = "ADMIN") -> dict:
    """One ``permissionSources`` ELEMENT with an ARBITRARY ``source`` value.

    ``_source`` above always builds a well-formed, fully resolved element, so
    it cannot express an element GitHub returned WITHOUT a usable source --
    which is exactly the shape the production guard has to reject. Pass
    ``source=None``, ``{}``, ``{"__typename": None}``, a non-dict, or leave it
    omitted to build those elements. Whether the live API ever emits any of
    them is unverified here; the point is that the code's answer must not
    depend on that being resolved one way or the other.
    """
    element: dict = {"permission": permission, "roleName": role_name}
    if source is not _OMIT:
        element["source"] = source
    return element


def _edge(
    *,
    login: str = USER_LOGIN,
    database_id: int | str | None = int(USER_ID),
    sources=(),
    effective_permission: str = "ADMIN",
    omit_sources: bool = False,
    omit_database_id: bool = False,
) -> dict:
    node: dict = {"id": "MDQ6VXNlcjQyNDI=", "login": login}
    if not omit_database_id:
        node["databaseId"] = database_id
    edge = {
        "permission": effective_permission,
        "node": node,
    }
    if not omit_sources:
        edge["permissionSources"] = list(sources)
    return edge


def collaborators_page(edges, *, has_next_page: bool = False, end_cursor: str | None = None) -> dict:
    return {
        "data": {
            "repository": {
                "collaborators": {
                    "edges": list(edges),
                    "pageInfo": {"hasNextPage": has_next_page, "endCursor": end_cursor},
                }
            }
        }
    }


def graphql(payload) -> object:
    return json_response(200, payload)


@pytest.fixture
def config() -> GitHubJitConfig:
    return GitHubJitConfig(clock_allowance_seconds=30, ambiguous_call_quarantine_seconds=200)


def client_for(config, *script) -> tuple[GitHubApiClient, FakeOpener]:
    opener = FakeOpener(*script)
    return make_client(config, opener), opener


def observe(config, *script, **kwargs):
    client, opener = client_for(config, *script)
    result = observe_direct_baseline(
        client=client,
        repository_node_id=kwargs.pop("repository_node_id", REPO_NODE_ID),
        github_user_id=kwargs.pop("github_user_id", USER_ID),
        github_login=kwargs.pop("github_login", USER_LOGIN),
        now=kwargs.pop("now", NOW),
        **kwargs,
    )
    return result, opener


# ---------------------------------------------------------------------------
# 1. Task 1's verified fixtures, as regression cases
# ---------------------------------------------------------------------------


class TestTaskOneFixturesAsRegressions:
    """The direct / inherited / combined fixtures from
    ``tests/github_jit/test_probe.py::TestUnknownDirectBaseline``, now
    asserted against the production observation path."""

    def test_direct_only_is_present_with_that_exact_role(self, config):
        result, _ = observe(config, graphql(collaborators_page([_edge(sources=[_source("Repository", "write")])])))
        assert result.state is DirectBaseline.State.PRESENT
        assert result.direct_role == "write"
        assert result.source is DirectBaseline.Source.PERMISSION_SOURCES

    def test_inherited_only_is_a_known_absence_not_unknown(self, config):
        """Team-typed and Organization-typed sources only. The API answered in
        full and named no repository source: a POSITIVE observation that there
        is no direct role to preserve."""
        result, _ = observe(
            config,
            graphql(
                collaborators_page(
                    [_edge(sources=[_source("Team", "admin"), _source("Organization", "write")])],
                )
            ),
        )
        assert result.state is DirectBaseline.State.ABSENT
        assert result.direct_role is None
        assert result.source is DirectBaseline.Source.PERMISSION_SOURCES

    def test_combined_reports_the_direct_role_not_the_higher_effective_role(self, config):
        """THE CENTRAL CASE. Permanent direct Read, inherited team Admin, and
        an effective role of ADMIN on the edge. The baseline is ``read``: if
        this returned ``admin``, expiry would permanently ELEVATE the user."""
        result, _ = observe(
            config,
            graphql(
                collaborators_page(
                    [
                        _edge(
                            effective_permission="ADMIN",
                            sources=[_source("Team", "admin"), _source("Repository", "read", permission="READ")],
                        )
                    ]
                )
            ),
        )
        assert result.state is DirectBaseline.State.PRESENT
        assert result.direct_role == "read"

    def test_owner_with_effective_admin_has_no_direct_role(self, config):
        """An organization owner's effective admin comes from ownership. There
        is no direct grant, so expiry must remove what the bot created and
        nothing else."""
        result, _ = observe(
            config,
            graphql(
                collaborators_page([_edge(effective_permission="ADMIN", sources=[_source("Organization", "admin")])])
            ),
        )
        assert result.state is DirectBaseline.State.ABSENT

    def test_missing_permission_sources_is_unknown(self, config):
        result, _ = observe(config, graphql(collaborators_page([_edge(omit_sources=True)])))
        assert result.state is DirectBaseline.State.UNKNOWN
        assert result.reason == "permission_sources_missing"

    def test_empty_permission_sources_is_unknown_not_absent(self, config):
        """Task 1's Critical fix. A collaborator in the connection at all has
        at least one source; ``[]`` is an unexplained answer, not proof of
        absence."""
        result, _ = observe(config, graphql(collaborators_page([_edge(sources=[])])))
        assert result.state is DirectBaseline.State.UNKNOWN
        assert result.reason == "permission_sources_empty"

    def test_repository_source_with_null_role_name_is_unknown_not_absent(self, config):
        result, _ = observe(config, graphql(collaborators_page([_edge(sources=[_source("Repository", None)])])))
        assert result.state is DirectBaseline.State.UNKNOWN
        assert result.reason == "direct_role_name_unresolved"

    def test_custom_repository_role_is_unknown_never_a_guessed_builtin(self, config):
        """A custom repository role ("Reviewer") is out of this feature's
        scope. A direct grant demonstrably EXISTS, so absence is false, and
        the role is unrepresentable, so a guess would be restored wrongly at
        expiry. Only UNKNOWN is honest."""
        result, _ = observe(config, graphql(collaborators_page([_edge(sources=[_source("Repository", "Reviewer")])])))
        assert result.state is DirectBaseline.State.UNKNOWN
        assert result.reason == "direct_role_name_unresolved"

    def test_role_name_casing_is_not_normalized_into_a_builtin(self, config):
        'Test role name casing is not normalized into a builtin.'
        result, _ = observe(config, graphql(collaborators_page([_edge(sources=[_source("Repository", "Write")])])))
        assert result.state is DirectBaseline.State.UNKNOWN
        assert result.reason == "direct_role_name_unresolved"


# ---------------------------------------------------------------------------
# 1b. "GITHUB SAID NOTHING" IS NOT "GITHUB SAID THERE IS NOTHING"
#
# ABSENT is a POSITIVE observation. Both classes below cover the same root
# confusion in two places: a field the walk could not READ must never be
# scored as a field whose value was OBSERVED to be uninteresting. Whether the
# live API produces any of these shapes is UNVERIFIED here and not the point
# -- the requirement is that the answer fails closed either way, so that no
# future resolution of that question can turn a silence into a proven absence.
# ---------------------------------------------------------------------------


class TestAnUnresolvedSourceElementIsNeverAbsence:
    """``permissionSources`` names a source the response did not resolve.

    The list is non-empty, so ``permission_sources_empty`` does not fire, and
    an unresolved ELEMENT must not fall through to the "sources named, none
    Repository-typed" ABSENT -- the code cannot tell a source it READ and
    found non-Repository from one it never read at all. This is the same
    argument ``permission_sources_empty`` already makes for an unresolvable
    LIST, one level down.
    """

    def test_a_null_source_is_unknown_not_absent(self, config):
        result, _ = observe(config, graphql(collaborators_page([_edge(sources=[_raw_source(None)])])))
        assert result.state is DirectBaseline.State.UNKNOWN
        assert result.reason == "permission_source_unresolved"

    def test_an_omitted_source_key_is_unknown_not_absent(self, config):
        result, _ = observe(config, graphql(collaborators_page([_edge(sources=[_raw_source()])])))
        assert result.state is DirectBaseline.State.UNKNOWN
        assert result.reason == "permission_source_unresolved"

    def test_an_empty_source_object_is_unknown_not_absent(self, config):
        result, _ = observe(config, graphql(collaborators_page([_edge(sources=[_raw_source({})])])))
        assert result.state is DirectBaseline.State.UNKNOWN
        assert result.reason == "permission_source_unresolved"

    def test_a_null_typename_is_unknown_not_absent(self, config):
        result, _ = observe(config, graphql(collaborators_page([_edge(sources=[_raw_source({"__typename": None})])])))
        assert result.state is DirectBaseline.State.UNKNOWN
        assert result.reason == "permission_source_unresolved"

    def test_an_unresolved_element_beside_a_resolved_one_is_unknown(self, config):
        """The list-level verdict cannot depend on element ORDER. A resolved
        Organization source does not license ignoring the element next to it
        that nobody could read."""
        result, _ = observe(
            config,
            graphql(collaborators_page([_edge(sources=[_raw_source(None), _source("Organization", "admin")])])),
        )
        assert result.state is DirectBaseline.State.UNKNOWN
        assert result.reason == "permission_source_unresolved"

    def test_an_unresolved_element_after_a_repository_source_is_still_unknown(self, config):
        """The mirror of the case above, and the reason validation is a
        separate pass: reading left-to-right and returning on the first
        Repository source would make the SAME list resolve differently
        depending on which end the unreadable element sat at."""
        result, _ = observe(
            config,
            graphql(collaborators_page([_edge(sources=[_source("Repository", "write"), _raw_source(None)])])),
        )
        assert result.state is DirectBaseline.State.UNKNOWN
        assert result.reason == "permission_source_unresolved"

    def test_a_wrongly_typed_source_keeps_its_own_malformed_reason(self, config):
        """A source that is present but is not an object at all was already
        rejected, and stays distinguishable from one that is merely
        unresolved -- the two are different diagnoses."""
        result, _ = observe(config, graphql(collaborators_page([_edge(sources=[_raw_source("Repository")])])))
        assert result.state is DirectBaseline.State.UNKNOWN
        assert result.reason == "permission_sources_malformed"

    def test_fully_resolved_non_repository_sources_are_still_absent(self, config):
        """The control. Tightening the unresolved cases must not collapse the
        one ABSENT that permissionSources is entitled to produce, or the
        tests above would pass against a module that never returns ABSENT."""
        result, _ = observe(
            config,
            graphql(collaborators_page([_edge(sources=[_source("Team", "write"), _source("Organization", "read")])])),
        )
        assert result.state is DirectBaseline.State.ABSENT


class TestAnUnreadableCollaboratorIdIsNeverAbsence:
    """``node.databaseId`` is the ONLY key the target edge is matched on.

    An edge whose identifier could not be read is an UNRESOLVED edge, not a
    non-matching one: ``str(None)`` simply never equals the target id, so the
    walk would finish clean, find no match, and record the "complete scan,
    user never appeared" ABSENT -- the strongest absence the module can
    produce -- on the strength of a field it could not read. The blast radius
    is what makes this the systemic one: the unreadable edge need not be the
    target's, so a single unpopulated identifier anywhere in a connection
    would score EVERY user in it as absent.
    """

    def test_a_null_database_id_on_the_target_edge_is_unknown_not_absent(self, config):
        result, _ = observe(
            config,
            graphql(collaborators_page([_edge(database_id=None, sources=[_source("Repository", "admin")])])),
        )
        assert result.state is DirectBaseline.State.UNKNOWN
        assert result.reason == "malformed_response"

    def test_an_omitted_database_id_key_is_unknown_not_absent(self, config):
        result, _ = observe(
            config,
            graphql(collaborators_page([_edge(omit_database_id=True, sources=[_source("Repository", "admin")])])),
        )
        assert result.state is DirectBaseline.State.UNKNOWN
        assert result.reason == "malformed_response"

    def test_an_unreadable_id_on_a_STRANGERS_edge_still_blocks_the_answer(self, config):
        """THE SYSTEMIC CASE. The unreadable identifier belongs to somebody
        else's edge; the walk cannot prove our user is not among the
        collaborators when one of the collaborators could not be identified.
        A per-target-only guard passes every test above and still fails this
        one."""
        # NEITHER edge is the target: both ids belong to somebody else, and
        # one of them could not be read. Were the target's own edge present
        # here the assertion would pass on the target's sources instead and
        # prove nothing about the stranger's unreadable id.
        result, _ = observe(
            config,
            graphql(
                collaborators_page(
                    [
                        _edge(login="someone-else", database_id=None),
                        _edge(login="other", database_id=999, sources=[_source("Team", "write")]),
                    ]
                )
            ),
        )
        assert result.state is DirectBaseline.State.UNKNOWN

    def test_a_non_scalar_database_id_is_unknown_not_absent(self, config):
        """``str()`` accepts ANY object, so a structured value would compare
        unequal and vanish just as quietly as a null one."""
        result, _ = observe(config, graphql(collaborators_page([_edge(database_id={"id": USER_ID})])))
        assert result.state is DirectBaseline.State.UNKNOWN

    def test_a_readable_non_matching_id_is_still_a_clean_absence(self, config):
        """The control that keeps the guard honest. A stranger whose id WAS
        readable and simply did not match must still allow the complete-scan
        ABSENT -- otherwise the fix would have made absence unreachable
        rather than correct."""
        result, _ = observe(config, graphql(collaborators_page([_edge(login="someone-else", database_id=999)])))
        assert result.state is DirectBaseline.State.ABSENT

    def test_a_string_database_id_still_matches_the_target(self, config):
        """GitHub's live type for this field is unverified here, so the
        guard must accept a numeric-string id as readable rather than
        require ``int``."""
        result, _ = observe(
            config,
            graphql(collaborators_page([_edge(database_id=USER_ID, sources=[_source("Repository", "read")])])),
        )
        assert result.state is DirectBaseline.State.PRESENT
        assert result.direct_role == "read"


# ---------------------------------------------------------------------------
# 2. NO NON-SUCCESS READ MAY EVER PRODUCE AN ABSENT BASELINE
# ---------------------------------------------------------------------------


class TestNoNonSuccessReadYieldsAbsent:
    def test_complete_scan_without_the_user_is_the_only_absent_from_no_edge(self, config):
        result, _ = observe(config, graphql(collaborators_page([_edge(login="someone-else", database_id=999)])))
        assert result.state is DirectBaseline.State.ABSENT

    def test_truncated_pagination_is_unknown_not_absent(self, config):
        """``hasNextPage`` true but the walk could not finish. The user might
        be on the page we never read."""
        result, _ = observe(
            config,
            graphql(collaborators_page([], has_next_page=True, end_cursor=None)),
        )
        assert result.state is DirectBaseline.State.UNKNOWN
        assert result.reason == "cursor_missing"

    def test_a_definite_rejection_is_unknown_about_state(self, config):
        """A 403 is DEFINITE about the REQUEST and says NOTHING about state."""
        from tests.github_jit.test_client import http_error

        result, _ = observe(config, http_error(403, {"message": "Forbidden"}))
        assert result.state is DirectBaseline.State.UNKNOWN
        assert result.known is False

    def test_a_401_is_unknown_about_state(self, config):
        from tests.github_jit.test_client import http_error

        result, _ = observe(config, http_error(401, {"message": "Bad credentials"}))
        assert result.state is DirectBaseline.State.UNKNOWN

    def test_a_404_is_unknown_never_absent(self, config):
        from tests.github_jit.test_client import http_error

        result, _ = observe(config, http_error(404, {"message": "Not Found"}))
        assert result.state is DirectBaseline.State.UNKNOWN

    def test_graphql_errors_alongside_data_are_unknown(self, config):
        payload = collaborators_page([_edge(sources=[_source("Repository", "admin")])])
        payload["errors"] = [{"message": "Field unavailable"}]
        result, _ = observe(config, graphql(payload))
        assert result.state is DirectBaseline.State.UNKNOWN
        assert result.reason == "graphql_errors"

    def test_a_malformed_envelope_is_unknown(self, config):
        result, _ = observe(config, graphql({"data": {"repository": None}}))
        assert result.state is DirectBaseline.State.UNKNOWN

    def test_no_scripted_failure_shape_can_ever_produce_absent(self, config):
        """The generalized guard: EVERY non-success transport shape, asserted
        in one place, so a newly-added failure branch that returns ABSENT
        fails here even if no case above names it."""
        from tests.github_jit.test_client import http_error

        failures = [
            http_error(401),
            http_error(403),
            http_error(404),
            http_error(500),
            http_error(502),
            json_response(200, {"data": None}),
            json_response(200, {"errors": [{"message": "x"}]}),
            json_response(200, {"data": {"repository": None}}),
            json_response(200, {"data": {"repository": {"collaborators": None}}}),
        ]
        for failure in failures:
            result, _ = observe(config, failure)
            assert result.state is not DirectBaseline.State.ABSENT, f"{failure!r} produced ABSENT"
            assert result.state is DirectBaseline.State.UNKNOWN
            assert result.reason, "every UNKNOWN carries a reason"


# ---------------------------------------------------------------------------
# 3. The effective-role API cannot fill direct_role -- two layers
# ---------------------------------------------------------------------------


class TestEffectiveRoleCannotFillDirectRole:
    def test_effective_role_fields_alone_cannot_produce_a_present_baseline(self, config):
        """LAYER A, behavioural. The response carries every effective-role
        field GitHub emits -- the edge's own ``permission``, and REST-shaped
        ``permission``/``role_name`` keys smuggled onto the edge -- and NO
        ``Repository``-typed source. A PRESENT baseline here would mean the
        code read an effective role as the direct role."""
        edge = _edge(effective_permission="ADMIN", sources=[_source("Team", "admin")])
        edge["role_name"] = "admin"
        edge["permission"] = "admin"
        result, _ = observe(config, graphql(collaborators_page([edge])))
        assert result.state is DirectBaseline.State.ABSENT
        assert result.direct_role is None

    def test_a_repository_source_role_wins_over_a_conflicting_effective_role(self, config):
        """The direct role is read from the SOURCE, not from the edge, even
        when the two disagree."""
        edge = _edge(effective_permission="ADMIN", sources=[_source("Repository", "triage", permission="TRIAGE")])
        edge["role_name"] = "admin"
        result, _ = observe(config, graphql(collaborators_page([edge])))
        assert result.direct_role == "triage"

    def test_baseline_module_never_names_the_effective_role_reader(self):
        """LAYER B, structural. An AST walk over EXECUTABLE code, so the guard
        covers the whole module rather than the lines a scenario happens to
        reach.

        DOCSTRINGS ARE EXCLUDED DELIBERATELY, and the exclusion is narrow: the
        module docstring must be free to NAME the forbidden endpoint in order
        to explain why it is forbidden, but no expression may call it and no
        runtime string may contain the REST permission path. Stripping
        docstrings and then re-checking the remaining source text is what
        makes this a guard on behaviour rather than on prose."""
        source = (pathlib.Path(__file__).resolve().parents[2] / "src" / "github_jit" / "baseline.py").read_text()
        tree = ast.parse(source)

        named = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)} | {
            node.id for node in ast.walk(tree) if isinstance(node, ast.Name)
        }
        assert "get_collaborator_permission" not in named, "baseline.py must never call the effective-role reader"

        # Every string CONSTANT that is not a docstring. A REST permission URL
        # built at runtime would land here even though no attribute names it.
        docstrings = {
            id(node.body[0].value)
            for node in ast.walk(tree)
            if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef)
            and node.body
            and isinstance(node.body[0], ast.Expr)
            and isinstance(node.body[0].value, ast.Constant)
            and isinstance(node.body[0].value.value, str)
        }
        runtime_strings = [
            node.value
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docstrings
        ]
        for text in runtime_strings:
            # The REST endpoint shape specifically -- ``/collaborators/<x>/permission``.
            # ``github://permission_sources`` (the GraphQL evidence prefix) is
            # the intended provenance marker and must NOT trip this.
            assert not re.search(r"collaborators/[^\s]*/permission", text), (
                f"a runtime string builds the REST effective-role path: {text!r}"
            )
            assert "api.github.com/repos" not in text, f"a runtime string builds a REST repos URL: {text!r}"

    def test_no_rest_permission_request_is_ever_issued(self, config):
        """The recorded REQUESTS, not the module text: whatever the code says,
        the wire must carry only the GraphQL POST."""
        _, opener = observe(config, graphql(collaborators_page([_edge(sources=[_source("Repository", "read")])])))
        assert opener.requests, "the observation must actually call GitHub"
        for request in opener.requests:
            assert request.full_url.endswith("/graphql"), request.full_url
            assert "/permission" not in request.full_url


# ---------------------------------------------------------------------------
# 4. The query that actually goes over the wire
# ---------------------------------------------------------------------------


class TestTheWireQuery:
    def test_the_posted_document_requests_permission_sources_with_source_typename(self, config):
        _, opener = observe(config, graphql(collaborators_page([_edge(sources=[_source("Repository", "read")])])))
        body = json.loads(opener.only_request.data.decode())
        document = body["query"]
        assert "permissionSources" in document
        assert "roleName" in document
        assert "__typename" in document
        assert "affiliation: DIRECT" in document

    def test_the_login_is_the_server_side_filter_and_the_user_id_is_the_match_key(self, config):
        """A login is renameable; ``databaseId`` is not. The login narrows the
        connection server-side, and the EDGE is matched on the immutable id --
        so a renamed login cannot make a real direct grant look absent."""
        body_edges = [_edge(login="renamed-since", database_id=int(USER_ID), sources=[_source("Repository", "admin")])]
        result, opener = observe(config, graphql(collaborators_page(body_edges)))
        body = json.loads(opener.only_request.data.decode())
        assert body["variables"]["login"] == USER_LOGIN
        assert result.state is DirectBaseline.State.PRESENT
        assert result.direct_role == "admin"

    def test_a_different_user_id_under_a_matching_login_is_not_the_target(self, config):
        """The server-side ``query:`` filter is a substring match, so another
        user can legitimately appear. Matching on the login would read a
        STRANGER's direct grant as this user's baseline."""
        result, _ = observe(
            config,
            graphql(
                collaborators_page([_edge(login=USER_LOGIN, database_id=999, sources=[_source("Repository", "admin")])])
            ),
        )
        assert result.state is DirectBaseline.State.ABSENT

    def test_the_src_query_has_not_drifted_from_the_task_1_reference(self):
        """One reference implementation, two copies (``src/`` may not import
        ``scripts/``). This pins them together."""
        from scripts.github_jit_probe import _COLLABORATORS_QUERY, _REPOSITORY_SOURCE_TYPENAME

        assert COLLABORATORS_QUERY.split() == _COLLABORATORS_QUERY.split()
        assert REPOSITORY_SOURCE_TYPENAME == _REPOSITORY_SOURCE_TYPENAME


# ---------------------------------------------------------------------------
# 5. Atomic first capture, and never resetting an existing baseline
# ---------------------------------------------------------------------------


@pytest.fixture
def dynamo():
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=ENTITLEMENT_TABLE,
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
                {"AttributeName": "due_shard", "AttributeType": "S"},
                {"AttributeName": "due_at", "AttributeType": "N"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "due-index",
                    "KeySchema": [
                        {"AttributeName": "due_shard", "KeyType": "HASH"},
                        {"AttributeName": "due_at", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "KEYS_ONLY"},
                }
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        yield client


@pytest.fixture
def entitlements(dynamo) -> EntitlementStore:
    return EntitlementStore(table_name=ENTITLEMENT_TABLE, region_name="us-east-1")


def _items(dynamo) -> list[dict]:
    return dynamo.scan(TableName=ENTITLEMENT_TABLE)["Items"]


def _audit_rows(dynamo) -> list[dict]:
    return [item for item in _items(dynamo) if item["sk"]["S"] == "IMPORT_AUDIT"]


def fresh_repository(**overrides) -> FreshRepository:
    """A repository as ``check_repository_fresh`` would return it. Built from
    the REAL class, so a field the production gate reads but this helper does
    not set is a construction error here rather than a silent None."""
    fields = {
        "exists": True,
        "blocked_reason": None,
        "repository_id": "9",
        "node_id": REPO_NODE_ID,
        "name": "some-repo",
        "archived": False,
        "writable": True,
    }
    fields.update(overrides)
    return FreshRepository(**fields)


def fresh_identity(**overrides) -> FreshIdentityResolution:
    fields = {
        "blocked_reason": None,
        "github_user_id": USER_ID,
        "github_node_id": "MDQ6VXNlcjQyNDI=",
        "github_login": USER_LOGIN,
    }
    fields.update(overrides)
    return FreshIdentityResolution(**fields)


def capture(config, entitlements, *script, **kwargs):
    client, opener = client_for(config, *script)
    result = capture_first_baseline(
        client=client,
        store=entitlements,
        entitlement_key=kwargs.pop("entitlement_key", ENTITLEMENT_KEY),
        repository=kwargs.pop("repository", fresh_repository()),
        identity=kwargs.pop("identity", fresh_identity()),
        now=kwargs.pop("now", NOW),
        **kwargs,
    )
    return result, opener


class TestAtomicFirstCapture:
    def test_the_first_capture_is_saved_with_evidence_timestamp_and_provenance(self, config, entitlements, dynamo):
        result, _ = capture(
            config, entitlements, graphql(collaborators_page([_edge(sources=[_source("Repository", "read")])]))
        )
        assert result.blocked_reason is None
        assert result.baseline.state is DirectBaseline.State.PRESENT
        stored = entitlements.read_baseline_for_action(ENTITLEMENT_KEY)
        assert stored is not None
        assert stored.direct_role == "read"
        assert stored.source is DirectBaseline.Source.PERMISSION_SOURCES
        assert stored.observed_at == NOW
        assert stored.evidence_ref, "a known baseline must cite its evidence"

    def test_an_unresolved_baseline_writes_nothing_at_all(self, config, entitlements, dynamo):
        """The load-bearing negative. UNKNOWN returns ``baseline_unresolved``
        and the table stays EMPTY -- not "an UNKNOWN row was saved"."""
        result, _ = capture(config, entitlements, graphql(collaborators_page([_edge(sources=[])])))
        assert result.blocked_reason == "baseline_unresolved"
        assert result.baseline.state is DirectBaseline.State.UNKNOWN
        assert _items(dynamo) == []
        assert entitlements.read_baseline_for_action(ENTITLEMENT_KEY) is None

    def test_a_rejected_read_writes_nothing_and_blocks(self, config, entitlements, dynamo):
        from tests.github_jit.test_client import http_error

        result, _ = capture(config, entitlements, http_error(403))
        assert result.blocked_reason == "baseline_unresolved"
        assert _items(dynamo) == []

    def test_an_existing_baseline_is_never_re_observed_or_reset(self, config, entitlements, dynamo):
        """THE OVERLAPPING-LEASE RULE. Once a baseline exists, a second grant
        must not look at GitHub again: the bot's own active grant is visible
        as a Repository-typed direct source, and re-observing would record the
        ELEVATED role as the permanent baseline. No request may be issued."""
        first, _ = capture(
            config, entitlements, graphql(collaborators_page([_edge(sources=[_source("Repository", "read")])]))
        )
        assert first.baseline.direct_role == "read"

        # The bot has since granted admin; GitHub would now report a direct
        # admin source. The second capture must not ask.
        second, opener = capture(
            config, entitlements, graphql(collaborators_page([_edge(sources=[_source("Repository", "admin")])]))
        )
        assert opener.requests == [], "an existing baseline must not trigger a live read"
        assert second.blocked_reason is None
        assert second.baseline.direct_role == "read"
        assert second.reused is True
        assert entitlements.read_baseline_for_action(ENTITLEMENT_KEY).direct_role == "read"

    def test_a_stored_absent_baseline_is_reused_not_re_observed(self, config, entitlements, dynamo):
        capture(config, entitlements, graphql(collaborators_page([_edge(sources=[_source("Team", "admin")])])))
        second, opener = capture(
            config, entitlements, graphql(collaborators_page([_edge(sources=[_source("Repository", "admin")])]))
        )
        assert opener.requests == []
        assert second.baseline.state is DirectBaseline.State.ABSENT
        assert second.reused is True

    def test_a_stored_unknown_is_not_quietly_filled_in_by_a_later_read(self, config, entitlements, dynamo):
        """Resolving an UNKNOWN is a deliberate, provenance-carrying import,
        never a side effect of whichever worker ran next."""
        entitlements.save_first_baseline(
            ENTITLEMENT_KEY,
            DirectBaseline(
                state=DirectBaseline.State.UNKNOWN,
                direct_role=None,
                source=None,
                observed_at=NOW,
                evidence_ref=None,
                reason="permission_sources_empty",
            ),
            now=NOW,
        )
        result, opener = capture(
            config, entitlements, graphql(collaborators_page([_edge(sources=[_source("Repository", "read")])]))
        )
        assert opener.requests == []
        assert result.blocked_reason == "baseline_unresolved"
        assert entitlements.read_baseline_for_action(ENTITLEMENT_KEY).state is DirectBaseline.State.UNKNOWN


class TestFreshEvidenceGate:
    """Create-time evidence must be FRESH provider evidence, and the two
    unverifiable repository conditions must BLOCK rather than read as an
    absence."""

    def test_a_moved_repository_blocks_with_no_request_and_no_write(self, config, entitlements, dynamo):
        """A 301 means the repository was renamed or transferred, so the path
        we asked about no longer names it. BLOCKING-UNVERIFIABLE -- never a
        removal, and never a reason to record "no direct role"."""
        result, opener = capture(
            config,
            entitlements,
            graphql(collaborators_page([_edge(sources=[_source("Repository", "read")])])),
            repository=fresh_repository(exists=None, blocked_reason="repository_moved", node_id=None),
        )
        assert result.blocked_reason == "repository_moved"
        assert result.baseline.state is DirectBaseline.State.UNKNOWN
        assert opener.requests == []
        assert _items(dynamo) == []

    def test_an_unverifiable_repository_blocks(self, config, entitlements, dynamo):
        result, opener = capture(
            config,
            entitlements,
            graphql(collaborators_page([_edge(sources=[_source("Repository", "read")])])),
            repository=fresh_repository(exists=None, blocked_reason="repository_unverifiable", node_id=None),
        )
        assert result.blocked_reason == "repository_unverifiable"
        assert opener.requests == []
        assert _items(dynamo) == []

    def test_exists_unknown_is_not_folded_in_with_a_definite_absence(self, config, entitlements, dynamo):
        """THE TRI-STATE. ``exists is None`` (UNKNOWN) must block even when no
        ``blocked_reason`` accompanies it.

        DISCLOSURE: ``check_repository_fresh`` never emits this exact shape --
        every ``exists=None`` it returns carries a reason. This is a defence
        against a hand-built or future ``FreshRepository``, not a scenario
        production currently produces, and it is kept deliberately so the gate
        does not depend on ``blocked_reason`` always being set. Note also that
        ``is not True`` and ``not exists`` are behaviourally IDENTICAL across
        the three values the field can legitimately hold -- no test can
        distinguish them; see the equivalent-mutant note in the task-15
        report, section 6."""
        result, opener = capture(
            config,
            entitlements,
            graphql(collaborators_page([_edge(sources=[_source("Repository", "read")])])),
            repository=fresh_repository(exists=None, blocked_reason=None),
        )
        assert result.blocked_reason == "repository_unverifiable"
        assert opener.requests == []

    def test_a_repository_in_another_organization_blocks(self, config, entitlements, dynamo):
        """``exists=True`` WITH a blocked_reason -- the organization-mismatch
        shape. Existing is not the same as grantable."""
        result, opener = capture(
            config,
            entitlements,
            graphql(collaborators_page([_edge(sources=[_source("Repository", "read")])])),
            repository=fresh_repository(exists=True, blocked_reason="repository_organization_mismatch"),
        )
        assert result.blocked_reason == "repository_organization_mismatch"
        assert opener.requests == []

    def test_a_non_writable_repository_blocks(self, config, entitlements, dynamo):
        result, opener = capture(
            config,
            entitlements,
            graphql(collaborators_page([_edge(sources=[_source("Repository", "read")])])),
            repository=fresh_repository(blocked_reason="repository_not_writable", writable=False),
        )
        assert result.blocked_reason == "repository_not_writable"
        assert opener.requests == []

    def test_a_blocked_identity_blocks_the_capture(self, config, entitlements, dynamo):
        result, opener = capture(
            config,
            entitlements,
            graphql(collaborators_page([_edge(sources=[_source("Repository", "read")])])),
            identity=fresh_identity(
                blocked_reason="identity_enumeration_incomplete", github_user_id=None, github_login=None
            ),
        )
        assert result.blocked_reason == "identity_enumeration_incomplete"
        assert opener.requests == []
        assert _items(dynamo) == []

    def test_the_capture_reads_its_ids_off_the_fresh_objects(self, config, entitlements, dynamo):
        """Not from separate string arguments: the fresh objects ARE the
        source of the node id and user id, so a picker row cannot supply
        them."""
        result, opener = capture(
            config,
            entitlements,
            graphql(collaborators_page([_edge(database_id=777, sources=[_source("Repository", "maintain")])])),
            repository=fresh_repository(node_id="R_otherNode"),
            identity=fresh_identity(github_user_id="777", github_login="other-login"),
        )
        body = json.loads(opener.only_request.data.decode())
        assert body["variables"]["repositoryId"] == "R_otherNode"
        assert body["variables"]["login"] == "other-login"
        assert result.baseline.direct_role == "maintain"

    def test_the_fresh_types_carry_no_published_at(self):
        """The structural separation itself: a snapshot type has an age to
        reason about and these do not. If a ``published_at`` ever appears on
        either, a picker row has become substitutable for fresh evidence."""
        assert not hasattr(fresh_repository(), "published_at")
        assert not hasattr(fresh_identity(), "published_at")
        assert fresh_repository().fresh is True
        assert fresh_identity().fresh is True


class TestTwoSimultaneousFirstCaptures:
    def test_the_loser_of_the_race_adopts_the_stored_baseline(self, config, entitlements, dynamo):
        """Both workers read "no baseline", both observe the SAME state, both
        try to save. DynamoDB's conditional write -- not application code --
        picks the winner; the loser adopts what is stored rather than
        overwriting it."""
        script = [graphql(collaborators_page([_edge(sources=[_source("Repository", "write")])]))]

        # The race is real: this worker's read-before-write sees nothing, and
        # a competitor commits in between.
        competitor = DirectBaseline(
            state=DirectBaseline.State.PRESENT,
            direct_role="write",
            source=DirectBaseline.Source.PERMISSION_SOURCES,
            observed_at=NOW - timedelta(seconds=3),
            evidence_ref="github://permission_sources/competitor",
            reason=None,
        )

        class RacingStore:
            """Delegates everything, but commits the competitor's baseline
            the instant this worker's own read has returned None -- so the
            conditional PUT below fails against a REAL stored row."""

            def __init__(self, inner):
                self._inner = inner
                self._armed = False

            def read_baseline_for_action(self, key):
                stored = self._inner.read_baseline_for_action(key)
                if stored is None and not self._armed:
                    self._armed = True
                    self._inner.save_first_baseline(key, competitor, now=NOW)
                return stored

            def save_first_baseline(self, *args, **kwargs):
                return self._inner.save_first_baseline(*args, **kwargs)

        result, _ = capture(config, RacingStore(entitlements), *script)
        assert result.blocked_reason is None
        assert result.baseline.evidence_ref == "github://permission_sources/competitor"
        assert result.baseline.observed_at == competitor.observed_at
        assert result.raced is True
        stored_rows = [item for item in _items(dynamo) if item["sk"]["S"] == "BASELINE"]
        assert len(stored_rows) == 1, "exactly one baseline row survives the race"

    def test_a_genuinely_different_stored_baseline_blocks_rather_than_overwriting(self, config, entitlements, dynamo):
        competitor = DirectBaseline(
            state=DirectBaseline.State.PRESENT,
            direct_role="admin",
            source=DirectBaseline.Source.PERMISSION_SOURCES,
            observed_at=NOW - timedelta(seconds=3),
            evidence_ref="github://permission_sources/competitor",
            reason=None,
        )

        class RacingStore:
            def __init__(self, inner):
                self._inner = inner
                self._armed = False

            def read_baseline_for_action(self, key):
                stored = self._inner.read_baseline_for_action(key)
                if stored is None and not self._armed:
                    self._armed = True
                    self._inner.save_first_baseline(key, competitor, now=NOW)
                return stored

            def save_first_baseline(self, *args, **kwargs):
                return self._inner.save_first_baseline(*args, **kwargs)

        result, _ = capture(
            config,
            RacingStore(entitlements),
            graphql(collaborators_page([_edge(sources=[_source("Repository", "read")])])),
        )
        assert result.blocked_reason == "baseline_conflict"
        # The STORED baseline is untouched: it is what expiry restores.
        assert entitlements.read_baseline_for_action(ENTITLEMENT_KEY).direct_role == "admin"


# ---------------------------------------------------------------------------
# 6. The administrator import
# ---------------------------------------------------------------------------


def _attestation(**overrides) -> AdminAttestation:
    fields = {
        "attested_state": DirectBaseline.State.PRESENT,
        "attested_role": "read",
        "administrator": "admin@acme.example",
        "observed_at": NOW - timedelta(minutes=5),
        "evidence_ref": "attestation://github-admin/ticket-42",
        "exclusive_direct_assignment_ownership": True,
        "observed_current_state": True,
    }
    fields.update(overrides)
    return AdminAttestation(**fields)


class TestImportCancellationIsNotAVerdict:
    """A ``TransactionCanceledException`` is NOT always a lost conditional
    write: a ``TransactionConflict`` (a concurrent write to the same item) or
    a throttle cancels the transaction too. Reporting either as
    ``baseline_already_proven`` would turn an UNKNOWN outcome into a definite
    verdict -- the exact defect class this whole module exists to prevent, and
    the same reasoning behind the store's existing
    ``_reraise_unexpected_cancellation``.
    """

    def _cancelled(self, code: str) -> ClientError:
        return ClientError(
            {
                "Error": {"Code": "TransactionCanceledException", "Message": "cancelled"},
                "CancellationReasons": [{"Code": code}, {"Code": "None"}],
            },
            "TransactWriteItems",
        )

    def test_a_transaction_conflict_raises_rather_than_claiming_already_proven(self, entitlements, monkeypatch):
        """The seam is the boto3 CLIENT's ``transact_write_items`` -- the real
        boundary the store calls -- not the store method under test."""
        monkeypatch.setattr(
            entitlements._client,
            "transact_write_items",
            lambda **kwargs: (_ for _ in ()).throw(self._cancelled("TransactionConflict")),
        )
        with pytest.raises(ClientError):
            import_administrator_baseline(
                store=entitlements,
                entitlement_key=ENTITLEMENT_KEY,
                attestation=_attestation(),
                approved_by_protected_authority=True,
                now=NOW,
            )

    def test_a_throttle_cancellation_raises_rather_than_claiming_already_proven(self, entitlements, monkeypatch):
        monkeypatch.setattr(
            entitlements._client,
            "transact_write_items",
            lambda **kwargs: (_ for _ in ()).throw(self._cancelled("ThrottlingError")),
        )
        with pytest.raises(ClientError):
            import_administrator_baseline(
                store=entitlements,
                entitlement_key=ENTITLEMENT_KEY,
                attestation=_attestation(),
                approved_by_protected_authority=True,
                now=NOW,
            )

    def test_a_genuine_condition_failure_is_still_a_clean_refusal(self, entitlements, monkeypatch):
        """The other half: a real ``ConditionalCheckFailed`` must NOT be
        re-raised, or every legitimate refusal becomes an exception. Without
        this, the fix above could be "implemented" by re-raising everything."""
        monkeypatch.setattr(
            entitlements._client,
            "transact_write_items",
            lambda **kwargs: (_ for _ in ()).throw(self._cancelled("ConditionalCheckFailed")),
        )
        result = import_administrator_baseline(
            store=entitlements,
            entitlement_key=ENTITLEMENT_KEY,
            attestation=_attestation(),
            approved_by_protected_authority=True,
            now=NOW,
        )
        assert result.blocked_reason == "import_already_recorded"


class TestAdministratorImport:
    def _import(self, entitlements, attestation, **kwargs):
        return import_administrator_baseline(
            store=entitlements,
            entitlement_key=kwargs.pop("entitlement_key", ENTITLEMENT_KEY),
            attestation=attestation,
            approved_by_protected_authority=kwargs.pop("approved_by_protected_authority", True),
            now=kwargs.pop("now", NOW),
            **kwargs,
        )

    def test_an_approved_import_resolves_a_stored_unknown(self, config, entitlements, dynamo):
        entitlements.save_first_baseline(
            ENTITLEMENT_KEY,
            DirectBaseline(
                state=DirectBaseline.State.UNKNOWN,
                direct_role=None,
                source=None,
                observed_at=NOW,
                evidence_ref=None,
                reason="permission_sources_empty",
            ),
            now=NOW,
        )
        result = self._import(entitlements, _attestation())
        assert result.blocked_reason is None
        stored = entitlements.read_baseline_for_action(ENTITLEMENT_KEY)
        assert stored.state is DirectBaseline.State.PRESENT
        assert stored.direct_role == "read"
        assert stored.source is DirectBaseline.Source.ADMIN_IMPORT
        assert stored.evidence_ref == "attestation://github-admin/ticket-42"

    def test_an_import_without_protected_authority_approval_is_refused(self, config, entitlements, dynamo):
        result = self._import(entitlements, _attestation(), approved_by_protected_authority=False)
        assert result.blocked_reason == "import_not_authorized"
        assert _items(dynamo) == []

    def test_an_import_without_observed_current_state_is_refused(self, config, entitlements, dynamo):
        result = self._import(entitlements, _attestation(observed_current_state=False))
        assert result.blocked_reason == "current_state_not_observed"
        assert _items(dynamo) == []

    def test_an_import_without_exclusive_ownership_is_refused(self, config, entitlements, dynamo):
        result = self._import(entitlements, _attestation(exclusive_direct_assignment_ownership=False))
        assert result.blocked_reason == "exclusive_ownership_not_attested"
        assert _items(dynamo) == []

    def test_an_import_cannot_be_unknown(self, config, entitlements, dynamo):
        result = self._import(
            entitlements, _attestation(attested_state=DirectBaseline.State.UNKNOWN, attested_role=None)
        )
        assert result.blocked_reason == "attestation_not_a_known_state"
        assert _items(dynamo) == []

    def test_an_import_never_replaces_a_known_baseline(self, config, entitlements, dynamo):
        """A PRESENT/ABSENT baseline is proven evidence. An import may only
        resolve an UNKNOWN or fill a gap -- DynamoDB, not local code, enforces
        it."""
        entitlements.save_first_baseline(
            ENTITLEMENT_KEY,
            DirectBaseline(
                state=DirectBaseline.State.PRESENT,
                direct_role="write",
                source=DirectBaseline.Source.PERMISSION_SOURCES,
                observed_at=NOW,
                evidence_ref="github://permission_sources/observed",
                reason=None,
            ),
            now=NOW,
        )
        result = self._import(entitlements, _attestation(attested_role="admin"))
        assert result.blocked_reason == "baseline_already_proven"
        assert entitlements.read_baseline_for_action(ENTITLEMENT_KEY).direct_role == "write"

    def test_an_approved_import_is_audited(self, config, entitlements, dynamo):
        self._import(entitlements, _attestation())
        audit = _audit_rows(dynamo)
        assert len(audit) == 1
        recorded = json.dumps(audit[0], default=str)
        assert "admin@acme.example" in recorded
        assert "admin_import" in recorded
        assert "exclusive_direct_assignment_ownership" in recorded

    def test_the_audit_record_and_the_baseline_share_one_atomic_fate(self, config, entitlements, dynamo):
        """Written in ONE transaction: an imported baseline with no audit
        trail, or an audit trail with no baseline, are both unacceptable."""
        entitlements.save_first_baseline(
            ENTITLEMENT_KEY,
            DirectBaseline(
                state=DirectBaseline.State.PRESENT,
                direct_role="write",
                source=DirectBaseline.Source.PERMISSION_SOURCES,
                observed_at=NOW,
                evidence_ref="github://permission_sources/observed",
                reason=None,
            ),
            now=NOW,
        )
        result = self._import(entitlements, _attestation())
        assert result.blocked_reason == "baseline_already_proven"
        # The refused import left NO audit row behind.
        assert _audit_rows(dynamo) == []

    def test_an_attested_absence_is_recorded_as_a_known_absence(self, config, entitlements, dynamo):
        result = self._import(
            entitlements, _attestation(attested_state=DirectBaseline.State.ABSENT, attested_role=None)
        )
        assert result.blocked_reason is None
        stored = entitlements.read_baseline_for_action(ENTITLEMENT_KEY)
        assert stored.state is DirectBaseline.State.ABSENT
        assert stored.source is DirectBaseline.Source.ADMIN_IMPORT

    def test_an_attested_role_outside_the_five_builtins_is_refused(self, config, entitlements, dynamo):
        result = self._import(entitlements, _attestation(attested_role="Reviewer"))
        assert result.blocked_reason == "attested_role_unsupported"
        assert _items(dynamo) == []


# ---------------------------------------------------------------------------
# 7. The capture result type carries no ambiguity
# ---------------------------------------------------------------------------


class TestCaptureResultContract:
    def test_a_blocked_capture_never_exposes_a_role(self, config, entitlements, dynamo):
        result, _ = capture(config, entitlements, graphql(collaborators_page([_edge(sources=[])])))
        assert isinstance(result, BaselineCapture)
        with pytest.raises(ValueError, match="baseline_unresolved"):
            _ = result.baseline.direct_role

    def test_an_unknown_observation_always_carries_a_reason(self, config):
        """``DirectBaseline`` refuses UNKNOWN without one, so a branch that
        forgets the reason raises rather than storing a mute UNKNOWN."""
        from tests.github_jit.test_client import http_error

        result, _ = observe(config, http_error(500))
        assert result.state is DirectBaseline.State.UNKNOWN
        assert result.reason




class TestPostWalkUnknownReasonsAreLogged:
    def _lines(self, caplog):
        return [r.getMessage() for r in caplog.records if "github_jit.baseline.unresolved" in r.getMessage()]

    def test_empty_permission_sources_logs_its_reason(self, config, caplog):
        with caplog.at_level("WARNING", logger="src.github_jit.baseline"):
            result, _ = observe(config, graphql(collaborators_page([_edge(sources=[])])))

        assert result.state is DirectBaseline.State.UNKNOWN
        assert self._lines(caplog) == [
            "github_jit.baseline.unresolved reason=permission_sources_empty outcome=success complete=True"
        ]

    def test_empty_sources_is_still_unknown_never_absent(self, config):
        """The fail-closed contract the diagnostics must not disturb."""
        result, _ = observe(config, graphql(collaborators_page([_edge(sources=[])])))
        assert result.state is DirectBaseline.State.UNKNOWN
        assert result.reason == "permission_sources_empty"

    def test_duplicate_edge_logs_its_reason(self, config, caplog):
        edge = _edge(sources=[_source("Repository", "write")])
        with caplog.at_level("WARNING", logger="src.github_jit.baseline"):
            result, _ = observe(config, graphql(collaborators_page([edge, edge])))

        assert result.reason == "duplicate_collaborator_edge"
        assert self._lines(caplog) == [
            "github_jit.baseline.unresolved reason=duplicate_collaborator_edge outcome=success complete=True"
        ]

    def test_a_resolved_baseline_logs_nothing(self, config, caplog):
        with caplog.at_level("WARNING", logger="src.github_jit.baseline"):
            observe(config, graphql(collaborators_page([_edge(sources=[_source("Repository", "write")])])))
            observe(config, graphql(collaborators_page([])))
        assert self._lines(caplog) == []
