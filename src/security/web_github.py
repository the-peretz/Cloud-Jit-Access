"""The WEB half of the GitHub JIT boundary (Task 23b).

WHY THIS MODULE EXISTS, AND WHY IT LIVES IN ``src/security/``.

Task 22 gave the SLACK surface an authority-owned submission path. The trusted
boundary -- and only the trusted boundary -- holds ``dynamodb:PutItem`` on the
authority table (design section 3; ``github_jit.tf`` pins the writer set), so
``app_identity_boundary.handle_github_jit_submission`` creates the immutable
snapshot in-process rather than forwarding it to the general Slack Lambda.

The WEB surface had no counterpart. ``handle_web_request`` was a classifier with
three outcomes -- oauth, scim, and ``_forward_web`` to the general API Lambda --
and the general API refuses ``provider=github`` permanently, by design:
``core.requests.refuse_github_provider`` is "the boundary itself... must stay in
place after GitHub is fully live". So the console's controls shipped disabled.

This module is the web analogue of ``directory_ingress``/``oauth_boundary``: a
set of paths the boundary serves ITSELF, never forwards, because serving them
needs a capability the general API Lambda deliberately does not have.

THE EVIDENCE PATH IS THE BOUNDARY-MINTED WEB ASSERTION AND NOTHING ELSE.
``web_ingress.WebAssertionSigner`` mints assertions and lives only here; its
role holds ``kms:Sign`` on the boundary key and no general handler role does.
That asymmetry is the entire reason an assertion is worth anything. Every route
in this module takes its principal from ``WebIdentity.email`` -- authenticated
by ``authenticate_human`` against the protected token store -- and reads no
principal claim from the request body at all. A body may carry
``requester_email``; it is never read. NOT READING A FIELD IS STRONGER THAN
VALIDATING ONE, which is the reasoning ``handlers.github_jit.parse_submission``
already applies to the Slack modal.

WHAT THIS MODULE DOES NOT DO.

It does not touch ``POST /v1/requests``, whose github refusal must stand
forever. It adds a door to the AUTHORITY, beside that refusal, exactly as the
Slack path does -- it does not open the general one. A github row still never
enters the general request table.

It also adds no second approval door. ``authority.resolve_entitlement_review``
remains the one door for a review resolution; nothing here resolves anything.
"""

from __future__ import annotations

import json
import logging
from typing import Any

logger = logging.getLogger(__name__)

#: Every path this module serves lives under here. A PREFIX rather than an
#: enumeration so the boundary's route test and the general API's "is this
#: mine?" question have one answer -- and so a path added later cannot be
#: half-registered, served by neither side.
GITHUB_WEB_PREFIX = "/v1/github/"

#: The three routes, named so a reader can enumerate the surface.
SUBMIT_ROUTE = "/v1/github/requests"
REPOSITORIES_ROUTE = "/v1/github/repositories"
ACCESS_ROUTE = "/v1/github/access"


def is_github_web_path(path: Any) -> bool:
    """Whether this web request is one the boundary serves itself.

    Prefix-matched on the NORMALISED path, following the precedent
    ``is_oauth_path`` and ``is_scim_path`` both set in this same surface and for
    the same reason they give: a percent-encoded spelling that slipped past this
    test would be FORWARDED to the general API Lambda, which holds no GitHub
    grant and whose core refuses the provider -- so the caller would get a
    policy violation where a route was intended, and the operator would look for
    a policy bug rather than a routing one.
    """
    from src.security.web_ingress import normalize_route

    if not isinstance(path, str):
        return False
    normalized = normalize_route(path)
    return normalized == GITHUB_WEB_PREFIX.rstrip("/") or normalized.startswith(GITHUB_WEB_PREFIX)


# ---------------------------------------------------------------------------
# Response envelopes
# ---------------------------------------------------------------------------


def _json_response(status: int, payload: dict) -> dict:
    return {
        "statusCode": status,
        "headers": {"content-type": "application/json"},
        "body": json.dumps(payload, default=str),
    }


def _error(status: int, code: str, message: str) -> dict:
    """The platform's own error envelope, matching ``src/api/errors.py``.

    Built with ``error_body`` rather than re-spelled: the console parses this
    shape, and a second spelling of it here would be a second thing to keep in
    step with the first.
    """
    from src.api.errors import error_body

    return {
        "statusCode": status,
        "headers": {"content-type": "application/json"},
        "body": json.dumps(error_body(code, message, "boundary")),
    }


# ---------------------------------------------------------------------------
# The intake kill switch
# ---------------------------------------------------------------------------

#: The registry name of the intake flag (src/core/flags.py). WAS the env var
#: GITHUB_JIT_ACCEPT_REQUESTS read directly here with a one-spelling
#: allowlist; the env var is now FLAG_GITHUB_JIT_ACCEPT_REQUESTS (terraform
#: sets it from ``var.flag_github_jit_accept_requests`` in
#: trusted_authority.tf) and only src.core.flags.is_enabled parses it, which
#: also means a kill switch can pause intake without an apply.
INTAKE_FLAG = "github_jit.accept_requests"

#: The reason code a paused intake returns. Distinct from every principal
#: refusal: "we are not taking requests right now" has a remedy nobody in the
#: request can act on, and a caller told ``github_requires_human`` would go
#: looking for a credential problem that does not exist.
GITHUB_INTAKE_PAUSED = "github_intake_paused"

#: Q3 (spec §0, §12): the console's own reason code for the create route, kept
#: distinct from ``GITHUB_INTAKE_PAUSED`` for the same reason that one is
#: distinct from a principal refusal -- "confirm in Slack" has a remedy (open
#: Slack), not a wait, and a caller that matched on intake-paused text would
#: tell a requester to come back later for a condition that never clears.
GITHUB_CONFIRM_IN_SLACK = "github_confirm_in_slack"
GITHUB_CONFIRM_IN_SLACK_MESSAGE = "GitHub repository access is requested in Slack. Open the Cloud Access app in Slack."


def accepting_requests() -> bool:
    """Whether a NEW GitHub request may be created at all. THE KILL SWITCH.

    IT GATES INTAKE AND NOTHING ELSE, and that separation is the single most
    important functional property of the rollout controls. The revoke worker,
    the revoke broker, the reconciliation sweep, the expiry schedules, the
    catalog sync and the approve/deny decision path all read NEITHER this
    function nor the variable behind it -- so pausing intake during an incident
    cannot end cleanup for the grants already outstanding, and cannot freeze an
    in-flight request into something nobody can approve or deny. A deny is
    itself a cleanup action.

    IT FAILS CLOSED. The registered default is ``False`` and the terraform
    variable defaults to ``false``, so an UNSET environment variable must mean
    "accept nothing" -- a deployment that forgot the variable is not an open
    intake path. That is why the parse is an ALLOWLIST OF ONE accepting
    spelling rather than a denylist of falsey ones: a denylist admits every new
    typo as permission, whereas this cannot be widened by accident.

    THE ONE SPELLING IS EXACTLY ``"true"``, case-SENSITIVE, since Plan 4 Task
    11 moved this reader onto ``src.core.flags.is_enabled``. It was
    casefolded before, so an operator typing ``"True"`` in the Lambda console
    got intake on and now gets it off. That is the deliberate trade for one
    parser across all five flags: terraform emits ``tostring(true)`` ->
    ``"true"`` and nothing else, and every extra accepted spelling is a way to
    turn a lane on that review never saw. A hand edit is not the supported
    path anyway -- ``make kill`` subtracts this flag without an apply.

    READ FRESH ON EVERY CALL, deliberately not cached. Flipping this variable is
    an incident action, and a value memoised at import would keep the old answer
    for the life of every warm container -- which for a function with provisioned
    concurrency means the switch appears not to work at all.
    """
    from src.core.flags import is_enabled

    return is_enabled(INTAKE_FLAG)


# ---------------------------------------------------------------------------
# The principal rule
# ---------------------------------------------------------------------------

#: Distinct reason codes, because they are different refusals with different
#: remedies -- get a human credential, versus this credential is an agent
#: runtime. One shared code would tell a caller nothing about which rule it hit.
GITHUB_REQUIRES_HUMAN = "github_requires_human"


def is_console_human(identity: Any) -> bool:
    """Whether this authenticated identity is a person sitting in the console.

    THE RULE IS POSITIVE -- allow only a first-party, non-agent ``oauth_user``
    -- rather than a denylist of the principal types known today. A denylist
    admits every principal shape added later by default; this admits none. It
    mirrors ``api.routers.write_requests._require_github_human`` deliberately:
    the two doors must agree about who counts as a person, and stating the rule
    the same way in both is what makes a divergence visible.

    Both conjuncts are load-bearing and independent. ``first_party`` excludes a
    DCR/MCP client, which authenticates as an ``oauth_user`` but is an agent
    runtime; ``agent_context`` excludes an agent-marked token held by a real
    person, which is the self-grant hole this repo has already closed once on
    the AWS side.
    """
    return bool(
        getattr(identity, "actor_type", None) == "oauth_user"
        and getattr(identity, "first_party", False)
        and not getattr(identity, "agent_context", False)
    )


# ---------------------------------------------------------------------------
# Payloads
# ---------------------------------------------------------------------------


def repository_payload(record: Any) -> dict:
    """One published catalog row, for the console's repository picker.

    ``writable`` and ``archived`` are CARRIED THROUGH rather than filtered on. A
    collaborator permission cannot be applied to an archived or unwritable
    repository, so offering one as requestable produces a grant that fails at
    the provider -- but dropping it silently tells a requester the repository
    does not exist, which is worse: they cannot tell "not in the catalog" from
    "cannot be granted". The record marks it explicitly for that reason and this
    payload preserves the distinction so the console can render it.

    ``name`` is the catalog's verified ``owner/name``, which is what lets the
    console build a repository LINK without interpolating a caller-supplied
    string.
    """
    return {
        "repository_id": record.repository_id,
        "node_id": record.node_id,
        "name": record.name,
        "organization_id": record.organization_id,
        "organization_login": record.organization_login,
        "private": bool(record.private),
        "archived": bool(record.archived),
        "writable": bool(record.writable),
    }


def baseline_payload(baseline: Any) -> dict:
    """A direct baseline on the wire WITH THE TRI-STATE INTACT.

    ``projection.baseline_display`` is the shared renderer and this is its wire
    form; the reason it exists at all is that UNKNOWN needs a word of its own.
    Without one, the only honest rendering of an unresolved baseline is an empty
    role -- byte-identical to a known absence, which is the exact collapse
    ``DirectBaseline`` was built to prevent, reintroduced at the last step.

    So ``known`` travels as its own field and the two states are
    DISTINGUISHABLE on the wire, not merely differently labelled in Python.
    ``.direct_role`` is never read on the unknown arm: it RAISES
    ``ValueError("baseline_unresolved")`` there, and letting that reach a render
    would turn an unresolved baseline into a 500.
    """
    from src.github_jit.projection import baseline_display

    display = baseline_display(baseline)
    return {
        "known": display.known,
        "direct_role": display.direct_role,
        "label": display.label,
    }


def projection_payload(projection: Any) -> dict:
    """One entitlement projection, for the console's GitHub state.

    ``verified`` is the security-bearing field and ``status`` is for display.
    They travel separately because the public status vocabulary cannot express
    "pending verification", and forcing every screen to re-derive that
    distinction is how a ``granted`` row whose provider call was never confirmed
    gets announced as live access.
    """
    return {
        "entitlement_key": projection.entitlement_key,
        "provider": projection.provider,
        "account_id": projection.account_id,
        "repository_id": projection.repository_id,
        "role": projection.role,
        "status": projection.status,
        "verified": projection.verified,
        "manual_review": projection.manual_review,
        "expires_at": projection.expires_at.isoformat() if projection.expires_at else None,
    }


# ---------------------------------------------------------------------------
# Request parsing
# ---------------------------------------------------------------------------


def parse_submit_body(raw: bytes) -> dict:
    """Parse the console's submission. NO PRINCIPAL IS PARSED.

    A principal is conspicuously absent from what this reads, and that absence
    is the security property. The console renders the signed-in identity, but a
    hand-crafted POST can carry any field it likes -- so this function does not
    read one at all and the caller supplies the ASSERTED email instead.
    ``parse_submission`` applies the same reasoning to the Slack modal: not
    reading a field is a stronger guarantee than validating it.

    Raises ``ValueError`` for anything unusable. Every field is required except
    the duration, which falls back to the role default exactly as the Slack
    path's ``_parse_duration`` does -- rejecting a whole submission over an
    optional field the requester may never have touched is worse than using the
    default, and the authority's ``validate_requested_duration`` is the real
    ceiling either way.
    """
    try:
        document = json.loads(raw.decode("utf-8") or "{}")
    except (UnicodeDecodeError, ValueError) as error:
        raise ValueError("request body is not valid JSON") from error
    if not isinstance(document, dict):
        raise ValueError(  # noqa: TRY004 -- ValueError kept uniform with the parse failure above, matching parse_submission
            "request body is not an object"
        )

    fields: dict[str, Any] = {}
    for name in ("organization_id", "repository_id", "role", "justification"):
        value = document.get(name)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} is required")
        fields[name] = value.strip()

    fields["requested_duration_hours"] = _parse_duration(document.get("requested_duration_hours"))
    return fields


def _parse_duration(value: Any) -> int | None:
    """The requested hours, or ``None`` for the role default.

    Tolerant in exactly the way the Slack path is, and ``bool`` is excluded
    explicitly because ``isinstance(True, int)`` is True in Python and
    ``requested_duration_hours: true`` would otherwise become a one-hour grant.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 1 else None
    if isinstance(value, str):
        try:
            hours = int(value.strip())
        except ValueError:
            return None
        return hours if hours >= 1 else None
    return None


def parse_access_query(query: Any) -> dict:
    """The repository whose state the console is asking about.

    A query string rather than a path segment because a repository id is opaque
    and a path would have to encode it. No principal here either: the
    entitlement key is built from the ASSERTED identity's resolved GitHub user
    id, so a caller cannot ask about someone else's access by editing a
    parameter.
    """
    from urllib.parse import parse_qs

    if not isinstance(query, str):
        query = ""
    parsed = parse_qs(query, keep_blank_values=False)
    repository_id = (parsed.get("repository_id") or [""])[0].strip()
    if not repository_id:
        raise ValueError("repository_id is required")
    organization_id = (parsed.get("organization_id") or [""])[0].strip()
    return {"repository_id": repository_id, "organization_id": organization_id}
