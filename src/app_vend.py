"""Agent-session credential vending worker (design spec 2026-08-25, section
3.7). Private Lambda (``cloud-access-bot-agent-vend``, ``agent_vending.tf``):
only ``api_role`` may invoke it (``src.api.mcp_agent_tools.
get_agent_session_credentials``, Task 18) -- nothing public-facing reaches
this handler directly.

**Interim trust posture (spec section 1.1).** ``event`` is
``{"request_id": str, "caller_email": str}``. This public tier ASSERTS the
caller's identity rather than cryptographically proving it -- the API layer
(``src.api.mcp_agent_tools``) reads ``caller_email`` off the already-
authenticated OAuth principal and passes it through unquestioned; this
handler has no way to independently verify it. A later, deferred tier
replaces this with signed token forwarding. Every actual authorization
decision -- does this request belong to this caller, is it approved, is it
tombstoned, has it expired -- still happens inside ``src.core.vending.vend``'s
guard chain; this handler is a thin, fail-closed adapter over it, not a
second place business logic lives.

**Logging.** ``logging.basicConfig(level=logging.INFO)`` alone is a no-op
here: ``awslambdaric`` pre-attaches its own root handler (at WARNING) before
this module ever imports, so every ``logger.info(...)`` call would be
silently dropped without the explicit ``setLevel`` below. Mirrors
``src.app_revoke``/``src.api.handler``'s identical fix for the identical
awslambdaric gotcha.

**Never credentials, never raw exception text.** This handler's whole
contract is: validate the event shape, call ``vending.vend``, and translate
its outcome into a small closed set of responses -- a credential dict on
success, or ``{"error_code": ...}`` on any refusal/failure. No path here ever
logs or returns a raw exception's ``str(...)`` -- ``vending.vend`` already
enforces that discipline internally (see its own module docstring), and this
handler extends the same rule to its own two failure branches (bad event
shape, unexpected exception): only the exception CLASS name is ever logged.

**The issuance ledger (``CloudAccess-AgentIssuances``, spec 3.7's "append-
only, own keyspace, never credentials").** Written AFTER ``vend`` returns
successfully, never before -- a ledger row exists iff a credential was
actually minted, not merely attempted. Composite key (``request_id`` hash,
``issued_at`` range) so a renewal (calling this handler again for the same
``request_id``, e.g. after the first credential's short TTL expires) gets its
own row rather than overwriting the last one -- the ledger is a growing
audit trail of every issuance, not a single "last issued at" pointer. The
row NEVER carries a credential field, only metadata: ``request_id``,
``issued_at``, ``ttl_seconds``, ``source_label``.

**A ledger-write failure after a successful STS call still returns the
credentials.** The credentials already exist and are already live in AWS by
that point -- refusing to hand them back to the caller because an audit-trail
write failed would not undo the STS call, it would just strand a real,
already-minted credential nobody can use. The response instead carries
``"ledger_write_failed": true`` alongside the credentials, so the failure is
observable to the caller/operator without being fail-closed on a component
(the ledger) that is deliberately NOT part of the authorization decision.
"""

import logging
from datetime import UTC, datetime

import boto3

from src.config import get_table_name
from src.core.manifest import EntrypointManifest
from src.core.readiness import READINESS_ACTION, readiness
from src.core.vending import VendRefused, vend

# Mirrors src/app_revoke.py and src/api/handler.py: basicConfig() alone is a
# no-op whenever root already has a handler, which is exactly awslambdaric's
# bootstrap. Without the explicit setLevel below, every logger.info(...) in
# this module is silently dropped in a live Lambda even though pytest's
# caplog would mask the gap entirely.
logging.basicConfig(level=logging.INFO)
logging.getLogger().setLevel(logging.INFO)

logger = logging.getLogger(__name__)

#: Fixed provenance label for every ledger row this worker writes -- the
#: vending worker is reached exactly one way today (the MCP tool's
#: synchronous lambda.invoke), so there is only ever one value here. A
#: constant rather than something threaded through the event: nothing about
#: this label is caller-controlled.
_LEDGER_SOURCE_LABEL = "connector-egress"

_dynamodb = None


def _get_dynamodb():
    global _dynamodb
    if _dynamodb is None:
        _dynamodb = boto3.resource("dynamodb")
    return _dynamodb


def reset_dynamodb():
    """Drop the cached boto3 resource. Test-only, mirrors src.services.tombstones."""
    global _dynamodb
    _dynamodb = None


def _write_ledger_row(request_id: str, *, ttl_seconds: int) -> None:
    """Append one issuance-ledger row. Never a credential field -- see the
    module docstring. Raises on failure; the caller decides how to respond
    (still return the credentials -- see ``lambda_handler``)."""
    _get_dynamodb().Table(get_table_name("agent_issuances")).put_item(
        Item={
            "request_id": request_id,
            "issued_at": datetime.now(UTC).isoformat(),
            "ttl_seconds": ttl_seconds,
            "source_label": _LEDGER_SOURCE_LABEL,
        }
    )


def _ttl_seconds_from_expiration(expiration_iso: str) -> int:
    """Best-effort TTL derivation for the ledger row from ``vend``'s returned
    ``expiration`` -- never raises; a malformed/unparseable value yields 0
    rather than failing the ledger write (which must not, in turn, fail the
    already-successful credential response -- see the module docstring)."""
    try:
        expiration = datetime.fromisoformat(expiration_iso)
        if expiration.tzinfo is None:
            return 0
        return max(int((expiration - datetime.now(UTC)).total_seconds()), 0)
    except (TypeError, ValueError):
        return 0


MANIFEST = EntrypointManifest(
    required_env=(
        # The sandbox gate (core/sandbox_gate.py) reads the account row before
        # this entrypoint mints access. Set in this function's HCL, with a
        # GetItem grant on the accounts table.
        "ACCOUNTS_TABLE",
        "ACCESS_REQUESTS_TABLE",
        "AGENT_ISSUANCES_TABLE",
        "GRANT_TOMBSTONES_TABLE",
        # Plan 4 Task 5 wired src.core.flags._killed into
        # src.core.kill_switches, which resolves get_table_name("kill_switches")
        # and Scans this table. NOTE, precisely: this entrypoint's closure
        # contains NO is_enabled caller today (verified with import_closure --
        # neither services/grant_execution.py nor security/web_github.py is
        # reachable from here), so unlike main/api/revoke/boundary the read is
        # not on a request path yet -- and this entrypoint's flags_read is empty,
        # so readiness's _flags_ok loop does not reach the seam here either. It
        # is required anyway, by design: the spec puts this table on 14 of the 16
        # functions so a kill is observable EVERYWHERE rather than only where a
        # flag happens to be read today, and Task 12's kill_switch_selftest
        # readiness field reads it on every function regardless of flags_read.
        # Already set in this function's HCL.
        "KILL_SWITCHES_TABLE",
        "SANDBOX_LEASES_TABLE",
        "SSM_AGENT_VENDOR_EXTERNAL_ID",
        "SSM_AWS_GOV_VEND_ACCESS_KEY_ID",
        "SSM_AWS_GOV_VEND_SECRET_ACCESS_KEY",
        "SSM_AWS_GOV_AGENT_VENDOR_EXTERNAL_ID",
        "SSM_ALICLOUD_ACCESS_KEY_ID",
        "SSM_ALICLOUD_ACCESS_KEY_SECRET",
        "SSM_TENCENT_SECRET_ID",
        "SSM_TENCENT_SECRET_KEY",
    ),
    required_protected_docs=(),
    flags_read=(
        "provider.aws_gov",
        "provider.oci",
        "provider.gcp",
        "provider.azure_primary",
        "provider.azure_dev",
        "provider.azure_research",
    ),
)


def lambda_handler(event: dict, context) -> dict:
    """Validate ``event``, vend a credential, ledger it, and respond.

    Never raises: every path returns a dict, either the credential result on
    success or ``{"error_code": ...}`` on refusal/failure. Callers (the MCP
    tool's synchronous ``lambda.invoke``) rely on this -- an unhandled
    exception here would surface as an opaque Lambda invoke-level failure
    instead of a typed, teachable error code.
    """
    if not isinstance(event, dict):
        logger.error("agent.vend.bad_request event is not a dict")
        return {"error_code": "bad_request"}

    if event.get("action") == READINESS_ACTION:
        from src.services.providers.partition_probe import vend_path_probes

        return readiness(MANIFEST, informational=vend_path_probes())

    request_id = event.get("request_id")
    caller_email = event.get("caller_email")
    if not isinstance(request_id, str) or not request_id or not isinstance(caller_email, str) or not caller_email:
        logger.error("agent.vend.bad_request malformed or missing request_id/caller_email")
        return {"error_code": "bad_request"}

    try:
        credentials = vend(request_id, caller_email)
    except VendRefused as refusal:
        # refusal.message is always safe text per VendRefused's own contract
        # (see src.core.vending's module docstring) -- but the brief only
        # requires the code, and omitting the message keeps this handler's
        # own surface minimal. Logging the code (never any exception text)
        # mirrors vending.vend's own logging discipline.
        logger.info("agent.vend.refused request_id=%s code=%s", request_id, refusal.code)
        return {"error_code": refusal.code}
    except Exception as error:  # noqa: BLE001 -- deliberately blind: any
        # unanticipated failure inside vend() must fail closed the same way,
        # never escape as a raw exception (which could carry AWS error text,
        # a policy body, or other unvetted content) out of this handler.
        logger.error(
            "agent.vend.internal_error request_id=%s exception_class=%s",
            request_id,
            type(error).__name__,
        )
        return {"error_code": "internal_error"}

    ttl_seconds = _ttl_seconds_from_expiration(credentials.get("expiration", ""))
    try:
        _write_ledger_row(request_id, ttl_seconds=ttl_seconds)
    except Exception as error:
        # The credential already exists and is already live in AWS -- see
        # the module docstring's "ledger-write failure" section. Never
        # withhold a successfully-minted credential over an audit-trail
        # write failure.
        logger.error(
            "agent.vend.ledger_write_failed request_id=%s exception_class=%s",
            request_id,
            type(error).__name__,
        )
        return {**credentials, "ledger_write_failed": True}

    logger.info("agent.vend.issued request_id=%s", request_id)
    return credentials
