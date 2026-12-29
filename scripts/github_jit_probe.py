"""Task 1 read-only feasibility probe for GitHub JIT access
(2026-09-05-github-jit-access-design.md, sections 5-6).

Proves, without ever mutating GitHub, whether:

1. A corporate SSO identity (JumpCloud NameID) maps to an immutable GitHub
   user ID via organization SAML external identities
   (``organization.samlIdentityProvider.externalIdentities``, GraphQL,
   requires the App's organization Members-read permission).
2. A user's DIRECT repository role can be told apart from their highest
   EFFECTIVE role. GitHub's REST collaborator ``role_name`` and the
   collaborator GraphQL field's plain ``permission`` are both the highest
   EFFECTIVE role across every source (direct grant, team, org ownership)
   and CANNOT serve as a saved baseline before a temporary elevation --
   see design section 6. The source-specific signal this probe reads
   instead is ``permissionSources`` on the collaborators GraphQL connection:
   each entry names a ``source`` (``Repository`` | ``Team`` |
   ``Organization``) and, for a ``Repository``-typed source, a ``roleName``
   naming the exact direct role. Only a ``Repository``-typed source counts
   as a direct grant.

Every network call in this module requires repository Administration
READ, Metadata read, or organization Members read -- never write. Nothing
here can mutate GitHub: ``build_rest_request`` refuses any REST method but
GET, and ``assert_read_only_document``/``execute_graphql`` refuse any
GraphQL document containing a ``mutation`` operation, checked before any
socket is opened.

Design section 6's core requirement: baseline must be a TRI-STATE
(PRESENT / ABSENT / UNKNOWN), not a boolean. UNKNOWN must never collapse
into ABSENT -- an unresolved direct role is refused for mutation, not
treated as "nothing to preserve". See ``BaselineState`` and
``DirectBaseline`` below.

Credentials come from environment/secret retrieval ONLY
(``SSM_GITHUB_JIT_PROBE_TOKEN`` -> SSM Parameter Store, else
``GITHUB_JIT_PROBE_TOKEN`` directly -- mirrors ``src/config.py``'s
``_get_ssm_secret``), never from a CLI argument. A missing credential is a
clean "unverified" exit, not a crash.

HTTP goes through ``urllib.request``, matching this codebase's established
seam (``src/api/auth.py``'s ``fetch_jwks``, ``src/api/oauth/jumpcloud.py``'s
``post_form``) rather than adding a dependency.
"""

from __future__ import annotations

import argparse
import dataclasses
import enum
import json
import logging
import os
import re
import sys
import urllib.parse
import urllib.request

# Repo-root on sys.path so the `from src.github_jit.saml_query import ...`
# below resolves however this file is invoked. CPython puts the SCRIPT's own
# directory (`scripts/`), not the invocation cwd, at sys.path[0] for a direct
# `python scripts/github_jit_probe.py` run -- so `import src...` would raise
# ModuleNotFoundError without this. Mirrors the identical, documented
# bootstrap in scripts/github_jit_policy_inventory.py; idempotent, and a
# no-op under pytest, which already has the repo root on sys.path via
# tests/github_jit/test_probe.py's `from scripts import ...`.
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

# The document itself lives in ``src/github_jit/saml_query.py`` and is IMPORTED
# here rather than defined here. It began life in this file, but
# ``src/github_jit/identity.py`` importing it from ``scripts/`` made the
# deployed Lambda fail at init -- the image copies only ``src/``. Dependencies
# point src -> src, so the deployable owns the document and this dev-tooling
# script reads it. Keeping exactly one copy is what makes drift impossible;
# re-inlining a second copy here fails
# ``test_the_probe_imports_the_saml_query_rather_than_restating_it``.
from src.github_jit.saml_query import SAML_IDENTITIES_QUERY as _SAML_IDENTITIES_QUERY  # noqa: E402  # must follow the sys.path bootstrap above

logger = logging.getLogger(__name__)

GITHUB_API_BASE = "https://api.github.com"
GITHUB_GRAPHQL_URL = "https://api.github.com/graphql"
REQUEST_TIMEOUT_SECONDS = 10
MAX_COLLABORATOR_PAGES = 50  # safety cap -- see fetch_direct_baseline
GITHUB_API_VERSION = "2026-03-10"

# The project's fixed role -> API permission-string mapping (task brief
# decision 5). Task 1 only needs this for parsing/labelling; a later task
# owns the actual grant-time mapping.
ROLE_TO_PERMISSION = {
    "read": "pull",
    "triage": "triage",
    "write": "push",
    "maintain": "maintain",
    "admin": "admin",
}

_REPOSITORY_SOURCE_TYPENAME = "Repository"

_COLLABORATORS_QUERY = """
query($repositoryId: ID!, $login: String!, $after: String) {
  repository: node(id: $repositoryId) {
    ... on Repository {
      collaborators(query: $login, affiliation: DIRECT, first: 25, after: $after) {
        edges {
          permission
          permissionSources {
            permission
            roleName
            source {
              __typename
            }
          }
          node {
            id
            databaseId
            login
          }
        }
        pageInfo {
          hasNextPage
          endCursor
        }
      }
    }
  }
}
"""


class MutationRefused(Exception):
    """Raised when any code path in this probe attempts anything but a
    read. This must never be caught and downgraded -- it is the one
    exception type that should always escape to the operator."""


class BaselineState(str, enum.Enum):
    """Tri-state result for a direct-role lookup.

    PRESENT and ABSENT are both *known* answers. UNKNOWN means the API
    response did not let the probe establish either one with confidence --
    it is not, and must never become, a synonym for ABSENT. Downstream
    (later tasks), UNKNOWN blocks mutation with ``baseline_unresolved``
    (design section 6); ABSENT means "there is genuinely no direct grant to
    preserve, safe to manage the assignment"; PRESENT carries the exact
    role that must be restored at expiry.
    """

    PRESENT = "present"
    ABSENT = "absent"
    UNKNOWN = "unknown"


@dataclasses.dataclass(frozen=True)
class DirectBaseline:
    """Result of a direct-role lookup for one (repository, user) pair."""

    state: BaselineState
    role: str | None
    reason: str | None = None

    def to_dict(self) -> dict:
        return {"state": self.state.value, "role": self.role, "reason": self.reason}


def redact(value: str | None) -> str | None:
    """Mask a token-like secret for safe logging/output.

    Keeps a short recognizable prefix (useful to an operator confirming
    *which* credential was used) and drops everything else -- never the
    literal value, even truncated.
    """
    if not value:
        return value
    prefix = value[:4] if len(value) > 4 else ""
    return f"{prefix}***REDACTED***"


def _get_credential(organization_id: str | None = None) -> str | None:
    """Read the probe's GitHub token from SSM (Lambda-style) or a direct
    env var (local/test), mirroring ``src/config.py::_get_ssm_secret``.

    With an ``organization_id`` the org-suffixed names are tried first
    (``SSM_GITHUB_JIT_PROBE_TOKEN_<ORG_ID>``, then
    ``GITHUB_JIT_PROBE_TOKEN_<ORG_ID>``), then the unsuffixed names. The
    operator mints an installation token by hand per organization; the probe
    holds no App key. Returns ``None`` -- never raises -- when nothing is
    configured, so the caller can produce a clean "unverified" result."""
    suffixes = [f"_{organization_id}"] if organization_id else []
    suffixes.append("")
    for suffix in suffixes:
        ssm_param_name = os.environ.get(f"SSM_GITHUB_JIT_PROBE_TOKEN{suffix}")
        if ssm_param_name:
            import boto3  # deferred: only needed in the Lambda/SSM path

            client = boto3.client("ssm", region_name=os.environ.get("AWS_REGION", "us-east-1"))
            response = client.get_parameter(Name=ssm_param_name, WithDecryption=True)
            return response["Parameter"]["Value"]
        direct = os.environ.get(f"GITHUB_JIT_PROBE_TOKEN{suffix}")
        if direct:
            return direct
    return None


# ---------------------------------------------------------------------------
# Read-only transport
# ---------------------------------------------------------------------------


def _require_https(url: str) -> str:
    """Refuse any URL that is not https with a host before it reaches urllib
    (which would also serve file:/ftp:/http:). The token travels in a header,
    so a downgraded scheme would send it in cleartext. Control characters and
    whitespace are refused too: urlparse strips some, so the guard would
    otherwise check a different string from the one urllib dispatches on.
    Names the scheme only."""
    if any(ord(char) < 0x20 or ord(char) == 0x7F or char.isspace() for char in url):
        raise ValueError("refusing URL containing control or whitespace characters")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError(f"refusing non-https URL (scheme={parsed.scheme!r})")
    return url


class _HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to https: the stdlib default also follows
    https -> http and forwards the Authorization header there."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _require_https(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_HttpsOnlyRedirectHandler)


def build_rest_request(url: str, *, token: str, method: str = "GET") -> urllib.request.Request:
    """Build a REST request. Refuses any method but GET before construction
    even touches ``urllib``, let alone a socket."""
    if method != "GET":
        raise MutationRefused(f"refusing non-GET REST method: {method!r}")
    return urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
        },
        method="GET",
    )


def assert_read_only_document(document: str) -> None:
    """Refuse any GraphQL document containing a mutation operation.

    Checked as a structural gate BEFORE the document is ever sent, not as a
    server-side expectation. Matches on the ``mutation`` keyword introducing
    an operation (bare ``mutation {`` / named ``mutation Name {``) anywhere
    in the document -- a single request body can define multiple operations,
    so a document is refused if any operation in it is a mutation, even
    alongside an otherwise-innocent query.
    """
    if re.search(r"\bmutation\b", document):
        raise MutationRefused("refusing GraphQL document containing a mutation operation")


def execute_graphql(*, token: str, query: str, variables: dict) -> dict:
    """POST one GraphQL query to api.github.com/graphql. Raises
    ``MutationRefused`` before any network call if the document is not a
    pure query."""
    assert_read_only_document(query)
    body = json.dumps({"query": query, "variables": variables}).encode("utf-8")
    request = urllib.request.Request(
        _require_https(GITHUB_GRAPHQL_URL),
        data=body,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/vnd.github+json",
        },
        method="POST",
    )
    with _OPENER.open(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
        return json.loads(response.read().decode("utf-8"))


# ---------------------------------------------------------------------------
# Direct baseline resolution
# ---------------------------------------------------------------------------


def _role_from_permission_sources(sources: list | None) -> DirectBaseline | None:
    """Inspect one collaborator edge's ``permissionSources``.

    Returns:
      * a PRESENT/UNKNOWN ``DirectBaseline`` if a ``Repository``-typed
        source exists (this user HAS a direct grant, or its exact role
        could not be read),
      * ``None`` if no ``Repository``-typed source exists at all -- the
        caller interprets that as "known absence of a direct grant", not
        UNKNOWN, because the API answered in full and simply named other
        source types (Team/Organization) or none.
    """
    if sources is None:
        return DirectBaseline(BaselineState.UNKNOWN, None, "permission_sources_missing")
    if len(sources) == 0:
        return DirectBaseline(BaselineState.UNKNOWN, None, "permission_sources_empty")

    for source in sources:
        source_info = source.get("source") or {}
        if source_info.get("__typename") != _REPOSITORY_SOURCE_TYPENAME:
            continue
        role_name = source.get("roleName")
        if not role_name or role_name not in ROLE_TO_PERMISSION:
            # A direct grant demonstrably exists (Repository-typed source),
            # but its exact role name is missing/unrecognized -- this must
            # NOT collapse to ABSENT or guess a role.
            return DirectBaseline(BaselineState.UNKNOWN, None, "direct_role_name_unresolved")
        return DirectBaseline(BaselineState.PRESENT, role_name, None)

    return None


def fetch_direct_baseline(*, token: str, repository_node_id: str, target_login: str) -> DirectBaseline:
    """Resolve the DIRECT role of ``target_login`` on ``repository_node_id``,
    or a distinct UNKNOWN when it cannot be established with confidence.

    Walks every page of the collaborators connection (design section 6:
    "publish only complete paginated snapshots") looking for the target
    user's edge. ABSENT is only returned once the ENTIRE scan completes
    (``hasNextPage`` reaches ``false``) without finding a ``Repository``-typed
    permission source for that user -- a truncated scan is UNKNOWN, never
    ABSENT, because an incomplete read proves nothing about absence.
    """
    after = None
    for _page in range(MAX_COLLABORATOR_PAGES):
        try:
            response = execute_graphql(
                token=token,
                query=_COLLABORATORS_QUERY,
                variables={"repositoryId": repository_node_id, "login": target_login, "after": after},
            )
        except MutationRefused:
            raise
        except Exception as error:  # noqa: BLE001 -- transport failure of any shape must become UNKNOWN, never propagate as a guess
            # Exception CLASS only in the log -- never str(error), which for
            # an HTTPError can echo request details. Never the token: it is
            # not interpolated into this message at all.
            logger.warning(
                "github_jit_probe: transport failure resolving direct baseline (exception_class=%s)",
                type(error).__name__,
            )
            return DirectBaseline(BaselineState.UNKNOWN, None, "transport_failure")

        if response.get("errors"):
            logger.warning("github_jit_probe: GraphQL response carried errors; treating as UNKNOWN")
            return DirectBaseline(BaselineState.UNKNOWN, None, "graphql_errors")

        data = response.get("data")
        repository = (data or {}).get("repository") if data else None
        collaborators = (repository or {}).get("collaborators") if repository else None
        if collaborators is None:
            return DirectBaseline(BaselineState.UNKNOWN, None, "malformed_response")

        for edge in collaborators.get("edges") or []:
            login = ((edge.get("node") or {}).get("login") or "").lower()
            if login != target_login.lower():
                continue
            result = _role_from_permission_sources(edge.get("permissionSources"))
            if result is not None:
                return result
            # Edge found, but no Repository-typed source: a known,
            # positively-observed absence of a direct grant.
            return DirectBaseline(BaselineState.ABSENT, None, None)

        page_info = collaborators.get("pageInfo") or {}
        if not page_info.get("hasNextPage"):
            # Full scan completed, target never appeared with a direct
            # source (or never appeared at all) -- genuine, positively
            # observed absence.
            return DirectBaseline(BaselineState.ABSENT, None, None)
        after = page_info.get("endCursor")

    logger.warning("github_jit_probe: collaborator pagination exceeded %s pages", MAX_COLLABORATOR_PAGES)
    return DirectBaseline(BaselineState.UNKNOWN, None, "pagination_cap_exceeded")


# ---------------------------------------------------------------------------
# SAML identity mapping (design section 5)
# ---------------------------------------------------------------------------
#
# See the module-level import of ``SAML_IDENTITIES_QUERY`` near the top of
# this file (it must follow the sys.path bootstrap, so it lives there rather
# than here).


class SamlMappingState(str, enum.Enum):
    """Outcome of resolving one corporate identity against a GitHub user ID."""

    MAPPED = "mapped"
    NOT_FOUND = "not_found"
    UNKNOWN = "unknown"


@dataclasses.dataclass(frozen=True)
class SamlNameIdResult:
    """Result of the REVERSE SAML lookup: verified GitHub user database ID
    -> the NameID GitHub has on file for them.

    A dedicated dataclass rather than a generically-named one shared with a
    (deleted) forward NameID-to-user lookup: a field whose meaning depends
    on which function returned it is a trap for the next reader. ``name_id``
    always means exactly one thing here -- the NameID string GitHub has
    linked to the queried user, present only when ``state`` is MAPPED.
    """

    state: SamlMappingState
    name_id: str | None
    reason: str | None = None

    def to_dict(self) -> dict:
        return {"state": self.state.value, "name_id": self.name_id, "reason": self.reason}


def fetch_saml_name_id_for_user(*, token: str, organization_login: str, user_database_id: int) -> SamlNameIdResult:
    """Given a verified GitHub user database ID, find the NameID GitHub has
    on file for them via ``organization.samlIdentityProvider.
    externalIdentities`` (requires the App's organization Members-read
    permission).

    This is the direction the CLI and the live gate actually need: both
    start from a verified GitHub user ID (from inventory), not from a
    JumpCloud NameID typed in by an operator -- guessing a NameID to feed a
    forward (NameID -> user) lookup would reintroduce exactly the "no
    username guessing" hole design section 5 forbids. Walking to find the
    matching ``user.databaseId`` and reporting back its ``samlIdentity.
    nameId`` directly answers the live-gate question "is NameID the
    corporate email for this verified user?" without guessing anything.

    A duplicate identity for the same user database ID is UNKNOWN, not an
    arbitrary pick -- design section 5 requires an actionable
    identity-resolution error for ambiguity, not a guess.
    """
    after = None
    matches: list[dict] = []
    for _page in range(MAX_COLLABORATOR_PAGES):
        try:
            response = execute_graphql(
                token=token,
                query=_SAML_IDENTITIES_QUERY,
                variables={"organizationLogin": organization_login, "after": after},
            )
        except MutationRefused:
            raise
        except Exception as error:  # noqa: BLE001 -- transport failure of any shape must become UNKNOWN, never propagate as a guess
            logger.warning(
                "github_jit_probe: transport failure resolving reverse SAML mapping (exception_class=%s)",
                type(error).__name__,
            )
            return SamlNameIdResult(SamlMappingState.UNKNOWN, None, "transport_failure")

        if response.get("errors"):
            return SamlNameIdResult(SamlMappingState.UNKNOWN, None, "graphql_errors")

        data = response.get("data")
        org = (data or {}).get("organization") if data else None
        provider = (org or {}).get("samlIdentityProvider") if org else None
        if provider is None:
            return SamlNameIdResult(SamlMappingState.NOT_FOUND, None, "no_saml_provider")

        identities = provider.get("externalIdentities") or {}
        for edge in identities.get("edges") or []:
            node = edge.get("node") or {}
            user = node.get("user") or {}
            if user.get("databaseId") == user_database_id:
                matches.append(node)

        page_info = identities.get("pageInfo") or {}
        if not page_info.get("hasNextPage"):
            break
        after = page_info.get("endCursor")
    else:
        return SamlNameIdResult(SamlMappingState.UNKNOWN, None, "pagination_cap_exceeded")

    if len(matches) == 0:
        return SamlNameIdResult(SamlMappingState.NOT_FOUND, None, "no_matching_identity")
    if len(matches) > 1:
        return SamlNameIdResult(SamlMappingState.UNKNOWN, None, "duplicate_user_identity")

    name_id = (matches[0].get("samlIdentity") or {}).get("nameId")
    if not name_id:
        return SamlNameIdResult(SamlMappingState.UNKNOWN, None, "name_id_missing")

    return SamlNameIdResult(SamlMappingState.MAPPED, name_id, None)


# ---------------------------------------------------------------------------
# Numeric-ID resolution (REST, read-only)
# ---------------------------------------------------------------------------


class IdResolutionError(Exception):
    """A numeric ID from the CLI could not be resolved to the node ID /
    login the GraphQL queries need. Always surfaces as a clean unverified
    exit -- never as a guessed value fed into a baseline lookup."""


def _get_json(url: str, *, token: str) -> dict:
    """GET one REST resource and parse its JSON body. Raises
    ``IdResolutionError`` (never returns a guessed/partial value) on any
    transport failure, non-2xx status, or malformed body."""
    request = build_rest_request(url, token=token)
    try:
        _require_https(request.full_url)
        with _OPENER.open(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            return json.loads(response.read().decode("utf-8"))
    except MutationRefused:
        raise
    except Exception as error:
        logger.warning(
            "github_jit_probe: id resolution request failed (exception_class=%s)",
            type(error).__name__,
        )
        raise IdResolutionError(f"failed to resolve {url}") from error


def resolve_organization_login(*, token: str, organization_id: str) -> str:
    """``GET /organizations/{id}`` -> the org's current login.

    Renames retain identity by numeric ID (design section 5); resolving the
    login fresh on every run, rather than trusting an operator-supplied
    login string, is what makes that guarantee real here.
    """
    body = _get_json(f"{GITHUB_API_BASE}/organizations/{organization_id}", token=token)
    login = body.get("login")
    if not login:
        raise IdResolutionError(f"organization {organization_id} has no login in response")
    return login


def resolve_repository(*, token: str, repository_id: str) -> tuple[str, str]:
    """``GET /repositories/{id}`` -> (node_id, owner_organization_login).

    Returns the repository's GraphQL node ID (what the collaborators query
    needs) and its current owner login, so the caller can verify ownership
    before proceeding (design section 5: "verify repository ID, ownership,
    installation coverage, and writable state").
    """
    body = _get_json(f"{GITHUB_API_BASE}/repositories/{repository_id}", token=token)
    node_id = body.get("node_id")
    owner_login = (body.get("owner") or {}).get("login")
    if not node_id or not owner_login:
        raise IdResolutionError(f"repository {repository_id} response missing node_id/owner.login")
    return node_id, owner_login


def resolve_user(*, token: str, user_id: str) -> tuple[str, int]:
    """``GET /user/{id}`` -> (login, database_id) for a verified user ID."""
    body = _get_json(f"{GITHUB_API_BASE}/user/{user_id}", token=token)
    login = body.get("login")
    database_id = body.get("id")
    if not login or database_id is None:
        raise IdResolutionError(f"user {user_id} response missing login/id")
    return login, database_id


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Read-only feasibility probe: proves SAML identity mapping and "
            "direct-vs-effective repository role observation. Never mutates "
            "GitHub. Credentials come from GITHUB_JIT_PROBE_TOKEN or "
            "SSM_GITHUB_JIT_PROBE_TOKEN -- never a CLI argument."
        )
    )
    parser.add_argument("--organization-id", required=True, help="Verified GitHub organization numeric ID")
    parser.add_argument("--repository-id", required=True, help="Verified GitHub repository numeric ID")
    parser.add_argument("--user-id", required=True, help="Verified GitHub user numeric ID")
    parser.add_argument("--output", default=None, help="Optional path to also write the JSON result")
    return parser


def _unverified(reason: str, detail: str) -> int:
    result = {"status": "unverified", "reason": reason, "detail": detail}
    print(json.dumps(result, indent=2))
    return 2


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)

    token = _get_credential(args.organization_id)
    if not token:
        return _unverified(
            "no_credential",
            "Set GITHUB_JIT_PROBE_TOKEN (local) or SSM_GITHUB_JIT_PROBE_TOKEN "
            "(Lambda/SSM parameter name) before running this probe.",
        )

    # Resolve every numeric ID to the node ID / login the GraphQL queries
    # need BEFORE issuing a single collaborator or SAML query. Feeding a raw
    # numeric ID into fetch_direct_baseline's `query: $login` filter would
    # silently match nothing and misreport a real direct grant as ABSENT --
    # exactly the conflation this whole task exists to prevent.
    try:
        organization_login = resolve_organization_login(token=token, organization_id=args.organization_id)
        repository_node_id, repository_owner_login = resolve_repository(token=token, repository_id=args.repository_id)
        user_login, user_database_id = resolve_user(token=token, user_id=args.user_id)
    except IdResolutionError as error:
        return _unverified("id_resolution_failed", str(error))

    if repository_owner_login.lower() != organization_login.lower():
        # Design section 5: "transfers outside the configured organization
        # block grants." A probe that proceeded anyway would validate a
        # baseline for the wrong org's repository.
        return _unverified(
            "repository_not_in_organization",
            f"repository owner {repository_owner_login!r} does not match organization {organization_login!r}",
        )

    baseline = fetch_direct_baseline(
        token=token,
        repository_node_id=repository_node_id,
        target_login=user_login,
    )
    saml = fetch_saml_name_id_for_user(
        token=token,
        organization_login=organization_login,
        user_database_id=user_database_id,
    )
    result = {
        "status": "ok",
        "credential": redact(token),
        "resolved": {
            "organization_login": organization_login,
            "repository_node_id": repository_node_id,
            "user_login": user_login,
            "user_database_id": user_database_id,
        },
        "direct_baseline": baseline.to_dict(),
        "saml_mapping": saml.to_dict(),
    }
    output_json = json.dumps(result, indent=2)
    print(output_json)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(output_json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
