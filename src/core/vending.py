"""Agent-session credential vending core (design spec 2026-08-25, section 3.7).

``vend(request_id, caller_email)`` is the ONLY entry point. It runs a fixed
guard chain -- ordered so that owner/existence secrecy is checked first and
every later guard only runs once earlier ones pass -- then hands off to the
fail-closed STS wrapper (``_assume_with_policy``) to mint real credentials.

Guard chain order (each failure raises a typed ``VendRefused(code)``; codes
are stable and safe to surface to a caller -- they never carry raw AWS text
or any credential material):

1. ``not_found_or_not_owner`` -- row missing OR ``user_email`` (casefolded)
   != ``caller_email`` (casefolded). Deliberately the SAME code for both
   cases: a distinct "not found" vs "not yours" response would let a caller
   binary-search request IDs that belong to someone else.
2. ``wrong_grant_kind`` -- ``grant_kind != "agent_session"``.
3. ``provider_not_vendable`` -- ``row.cloud_provider not in _DISPATCH``.
   Read from the ROW's own top-level ``cloud_provider`` column, not the
   facts blob (its integrity is not yet proven at this point in the chain --
   same reasoning as guard 5 below for ``vending_generation``). Tasks 22/23
   added the Tencent and Alicloud vend paths, so both now dispatch through
   here; any OTHER value (a future/unrecognized provider) still refuses
   honestly with this code rather than falling through into an opaque
   ``malformed_facts``/``sts_failure`` built from a policy shape and
   account-id format this module has no dispatch entry for.
5. ``not_vendable_generation`` -- ``vending_generation != "v1"``. Read from
   the ROW column, not the facts blob: at this point in the chain the facts'
   integrity has not been proven yet (the digest check is guard 7), so
   trusting anything inside ``request_facts_json`` here would let a
   corrupted/forged facts blob talk its way past this guard. Every row this
   codebase writes today (``src.core.agent_grants``) stamps
   ``vending_generation="none"`` in both the row and the facts -- "v1" rows
   do not exist yet outside tests. That is intentional: this task ships the
   vending core, not the writer that mints "v1" rows.
6. ``not_approved`` -- ``status != "approved"``.
7. ``facts_digest_mismatch`` -- ``request_facts_json``/``request_facts_sha256``
   missing, or ``sha256_hex(request_facts_json) != request_facts_sha256``.
   This is the INTERNAL-CONSISTENCY boundary, not a tamper-evidence
   boundary -- see the important caveat under "Facts are the ONLY policy
   source" below before relying on it for anything stronger. Every guard
   AFTER this one may trust the *shape* of ``request_facts_json`` (and only
   that); every guard before it must not.
8. ``malformed_facts`` -- the digest matched, but ``account_id`` does not
   match the ROW's provider-specific shape (``_ACCOUNT_ID_PATTERNS`` --
   12 digits for ``aws``; a broader all-digit range for ``tencent``/
   ``alicloud``, whose numeric account identifiers are not fixed-width),
   or ``compiled_session_policy``/its sha256 are missing or not strings. A
   distinct code from ``facts_digest_mismatch``: the digest can be
   byte-for-byte correct over a row that is simply malformed/incomplete,
   and conflating the two would misleadingly suggest an integrity failure
   that did not occur.
9. ``grant_expired`` -- ``expires_at`` missing, unparseable, or in the past.
10. ``grant_nearly_expired`` -- fewer than 900 seconds remain until
    ``expires_at``. Deliberately checked against the ROW's ``expires_at``,
    not the facts' ``grant_expiry`` -- see the note on ``vend`` below.
11. ``external_id_unavailable`` -- the STS ``ExternalId`` (env var or SSM
    parameter) could not be read. Read HERE, in ``vend``, deliberately
    BEFORE the tombstone check (guard 12) -- see that guard's note for why.
12. ``tombstoned`` -- ``src.services.tombstones.is_grant_tombstoned`` (a
    strongly consistent existence check) reports the request revoked. This
    is the LAST guard that reads EXTERNAL STATE before AssumeRole -- every
    other guard that touches a database row, SSM, or any other outside
    system (including the ExternalId read, guard 11) runs before it, so this
    existence check is genuinely "immediately before AssumeRole" per the
    design spec (3.9) in the sense that matters: no further I/O happens
    that could race past a revocation. It is NOT literally the last guard
    in the function -- ``_assume_with_policy``'s ``_validate_policy`` (guard
    13) still runs after it, but that check is pure local computation
    (string/JSON/hash checks against arguments already in hand), not a read
    of anything that could have changed since. NOTE: this is the GRANT
    tombstone only. Token-FAMILY tombstones (``is_token_family_tombstoned``)
    are deliberately NOT checked here -- this module has no notion of a
    token family; that check belongs in Task 18's handler, which knows the
    family id a renewal call is scoped to.
13. The provider dispatch (``_DISPATCH[row.cloud_provider]``), which routes
    to one of three STS-shaped credential-minting callables, each with its
    own fail-closed guard in front of any SDK/network call, mirroring
    ``_assume_with_policy``'s own ``_validate_policy`` discipline (see the
    note on guard 12 above):
      - ``aws`` -- ``_assume_with_policy`` (this module, unchanged since
        Task 17). ``ClientError`` (server-returned, e.g.
        ``PackedPolicyTooLarge``) and ``BotoCoreError`` (client-side, e.g.
        ``ParamValidationError`` -- whose message embeds the offending
        parameter VALUE, which can be the policy body) are both caught and
        mapped to codes; neither's message text is ever logged or surfaced.
      - ``tencent`` -- ``src.services.providers.tencent_agent_vend.
        vend_tencent`` (Task 22). Tencent STS ``AssumeRole`` against the
        per-account CAM role ``cab-agent-vendor``, ``Policy`` URL-encoded
        per the SDK's own requirement. SDK errors map to
        ``provider_sts_failure`` -- never raw ``TencentCloudSDKException``
        text.
      - ``alicloud`` -- ``src.services.providers.alicloud_agent_vend.
        vend_alicloud`` (Task 23). Alicloud STS ``AssumeRole`` against the
        per-account RAM role ``cab-agent-vendor``, ``Policy`` passed inline
        (RAM, unlike Tencent CAM, takes the policy document as-is). SDK
        errors map to the SAME ``provider_sts_failure`` code -- never raw
        SDK exception text.
    Every dispatch target receives the SAME verified facts (compiled
    policy + its sha256, account_id, duration_seconds, request_id,
    requester_ref) that ``_assume_with_policy`` always has -- the guard
    chain above it is entirely provider-agnostic and produces one
    consistent set of proven inputs regardless of which branch consumes
    them. A provider not in ``_DISPATCH`` never reaches this point (guard
    3 above refuses it as ``provider_not_vendable`` first).

Facts are the ONLY policy source. Once guard 7 has proven
``request_facts_json`` matches its digest, ``vend`` reads
``compiled_session_policy``, its sha256, ``account_id``, and
``credential_ttl_class`` EXCLUSIVELY from the parsed facts blob -- never
from the row's own columns, even where a same-named column exists (e.g. the
row also carries top-level ``account_id`` and ``credential_ttl_class``
attributes, written by ``agent_grants.py`` for display/query purposes).
Reading the facts blob instead of the row's own columns closes an
INTERNAL-CONSISTENCY gap: ``request_facts_json`` and its sibling top-level
columns are written together by the same call but are not atomically
linked, so a bug (or a partial write) could leave them disagreeing --
reading only the digest-matched blob means every field in a vended
credential comes from one self-consistent snapshot.

IMPORTANT CAVEAT (read before assuming more than this buys you): the
``sha256_hex(request_facts_json) == request_facts_sha256`` check is
**NOT** a tamper-evidence or authenticity guarantee. Both values are
ordinary DynamoDB attributes on the SAME row, writable together by anyone
with write access to that row -- an attacker (or a bug) able to overwrite
``request_facts_json`` can trivially recompute and overwrite
``request_facts_sha256`` to match, and this guard would not notice. What
guard 7 actually proves is that the two columns AGREE with each other right
now, i.e. that the row is not caught mid-write or independently corrupted
in just one of the pair -- it says nothing about who wrote them or when. A
real tamper-evidence property requires a MAC or signature keyed on
something the write path doesn't control (a "signed grant"), which the
design spec (section 1.1) explicitly DEFERS to a later phase; this
matching-digest check is that phase's interim posture, not a stand-in for
it. Task 18's author: do not build on this module as if it already provides
authenticity -- it does not, yet.

Logging discipline: this module never logs a credential, a policy body, or
an exception message that might carry either. Only ``request_id`` and
stable refusal/error CODES are logged. See ``tests/core/test_vending.py``'s
caplog scan, which fails the build if that discipline slips.
"""

import json
import logging
import os
import re
from datetime import timedelta
from collections.abc import Callable
from datetime import UTC, datetime
from functools import partial

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from src.core.agent_facts import sha256_hex
from src.core.provider_catalog import (
    agent_vend_hub_role_env_name,
    all_providers,
    direct_env_name,
    get,
    registered_ids,
    ssm_env_name,
)
from src.core.provider_gate import is_provider_enabled
from src.core.sandbox_gate import (
    NOT_LEASED_MESSAGE,
    SANDBOX_NOT_LEASED,
    lease_end_for_grant,
    require_sandbox_access_allowed,
)
from src.config import _get_ssm_secret

#: Re-exported (not defined here) so the per-provider dispatch modules
#: (tencent_agent_vend, alicloud_agent_vend) can raise/import it without
#: importing THIS module -- which itself imports them below to build
#: _DISPATCH, and defining the class here would make that circular. Every
#: existing `from src.core.vending import VendRefused` caller keeps working
#: unchanged: this is the exact same class object, not a copy.
from src.core.errors import PolicyViolation, VendRefused
from src.services import dynamo as dynamo_service
from src.services import tombstones as tombstones_service

# Eager (module-scope), not lazy/deferred like the provisioning scripts'
# SDK imports -- both provider SDKs (tencentcloud.sts, alibabacloud_sts/
# Tea) load unconditionally the moment this module does. Safe here: the
# only real Python-level importer of src.core.vending anywhere in this
# codebase is src.app_vend (grep confirms every other `src.core.vending`
# mention elsewhere is a comment/docstring reference, not an `import`), so
# this cost is paid exactly once, by the vending worker's own Lambda cold
# start -- never by an unrelated Lambda (main/revoke/api) that happens to
# import something adjacent.
from src.services.providers.alicloud_agent_vend import vend_alicloud
from src.services.providers.tencent_agent_vend import vend_tencent

logger = logging.getLogger(__name__)

#: Below this many seconds remaining, a request is refused as
#: "nearly expired" rather than vended for a sliver of a session. Matches
#: the brief's <900s guard exactly.
_NEARLY_EXPIRED_FLOOR_SECONDS = 900

#: Per-ttl-class credential lifetime ceilings (spec 3.7). Identical across
#: providers -- Tencent CAM's own AssumeRole ceiling (43200s) and Alicloud
#: RAM's (role-configured) are both well above these, so neither provider
#: needs a narrower cap than AWS STS already enforces here.
_READ_TTL_SECONDS = 3600
_WRITE_TTL_SECONDS = 1800
_CHAINED_TTL_CEILING_SECONDS = 3600
_HUB_SESSIONS: dict[str, tuple[dict, datetime]] = {}

_VENDOR_ROLE_NAME = "cab-agent-vendor"

_ACCOUNT_ID_PATTERNS: dict[str, re.Pattern] = {
    "tencent": re.compile(r"\d{6,20}"),
    "alicloud": re.compile(r"\d{6,20}"),
}
for _entry_id in registered_ids():
    if get(_entry_id).family == "aws":
        _ACCOUNT_ID_PATTERNS[_entry_id] = re.compile(r"\d{12}")


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _seconds_until(expires_at_raw) -> float:
    """Seconds from now until ``expires_at_raw``; raises on any bad input.

    Callers MUST catch broadly here (``vend`` does): a malformed, missing,
    or naive-datetime ``expires_at`` must fail closed as ``grant_expired``,
    not escape as an unhandled ``TypeError``/``ValueError`` out of ``vend``.
    """
    if not expires_at_raw or not isinstance(expires_at_raw, str):
        raise ValueError("expires_at missing")
    parsed = datetime.fromisoformat(expires_at_raw)
    if parsed.tzinfo is None:
        # Every writer in this codebase stamps tz-aware isoformat() values;
        # a naive value is not a value this module can safely trust the
        # offset of. Treat it as invalid rather than assuming UTC.
        raise ValueError("expires_at is not timezone-aware")
    return (parsed - _utc_now()).total_seconds()


def _casefold_or_empty(value) -> str:
    if not isinstance(value, str):
        return ""
    return value.casefold()


def requester_ref_for(owner_email: str) -> str:
    """Opaque, stable stand-in for an owner's email -- never the email itself.

    Used as the STS ``SourceIdentity``/session tag and everywhere else a log
    line or AWS-side audit trail needs to point at "who this session is for"
    without carrying PII. Casefolded first so the same human always maps to
    the same ref regardless of how their email was cased at request time.
    """
    return sha256_hex(_casefold_or_empty(owner_email))[:32]


def _read_external_id(entry=None) -> str:
    """STS ExternalId for the cab-agent-vendor AssumeRole call.

    Mirrors ``src.config._get_ssm_secret``'s SSM_*-env-var-names-a-param /
    else-direct-env-var convention, but is NOT folded into ``src.config``
    itself: that module's ``get_config()`` is Slack-bot-shaped config read
    once by the main/revoke Lambdas, and this value belongs to the vending
    worker's own Terraform-provisioned env (``agent_vending.tf``'s
    ``SSM_AGENT_VENDOR_EXTERNAL_ID`` -> the SecureString parameter at
    ``/cloud-access-bot/agent-vendor-external-id``), which no other Lambda
    in this stack reads.

    Fail-closed, typed: ANY failure here -- the direct env var absent
    (``KeyError``), the SSM parameter absent/denied/throttled
    (``ClientError``), or any other SSM/boto3 failure -- becomes
    ``VendRefused("external_id_unavailable")`` with a generic message. A raw
    ``KeyError``/``ClientError`` escaping this function would either crash
    ``vend`` uncaught (a fail-OPEN risk in the Task 18 handler that wraps
    it) or, for ``ClientError``, carry AWS-composed text that can embed the
    SSM parameter ARN/path. Only the exception CLASS name and (for
    ``ClientError``) the AWS error CODE are logged -- never ``str(exc)``,
    which is exactly the leak channel this guard closes (mirrors
    ``tests/api/oauth/test_oauth_broker_config.py``'s
    "log the exception class, never the message" pattern for the same
    SSM-secret shape elsewhere in this codebase).
    """
    try:
        if entry is not None:
            return _get_ssm_secret(
                ssm_env_name(entry, "AGENT_VENDOR_EXTERNAL_ID"), direct_env_name(entry, "AGENT_VENDOR_EXTERNAL_ID")
            )
        ssm_param_name = os.environ.get("SSM_AGENT_VENDOR_EXTERNAL_ID")
        if ssm_param_name:
            client = boto3.client("ssm", region_name=os.environ.get("AWS_REGION", "us-east-1"))
            response = client.get_parameter(Name=ssm_param_name, WithDecryption=True)
            return response["Parameter"]["Value"]
        return os.environ["AGENT_VENDOR_EXTERNAL_ID"]
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        logger.error("agent.vend.external_id_error exception_class=%s code=%s", type(exc).__name__, code)
        raise VendRefused("external_id_unavailable") from None
    except Exception as exc:  # noqa: BLE001 -- deliberately blind: ANY failure
        # here (KeyError on a missing env var, a non-ClientError boto3/SSM
        # failure, etc.) must fail closed the same way, not just the
        # anticipated ones. Only the exception CLASS name is logged, never
        # str(exc).
        logger.error("agent.vend.external_id_error exception_class=%s", type(exc).__name__)
        raise VendRefused("external_id_unavailable") from None


def _hub_credentials(entry) -> dict:
    hub_arn = os.environ.get(agent_vend_hub_role_env_name(entry), "")
    if not hub_arn.startswith(f"arn:{entry.partition}:iam::"):
        raise VendRefused("sts_failure")
    try:
        now = _utc_now()
        cached = _HUB_SESSIONS.get(entry.id)
        if cached is not None and cached[1] > now + timedelta(minutes=5):
            return cached[0]
        access_key = _get_ssm_secret(
            ssm_env_name(entry, "VEND_ACCESS_KEY_ID"), direct_env_name(entry, "VEND_ACCESS_KEY_ID")
        )
        secret_key = _get_ssm_secret(
            ssm_env_name(entry, "VEND_SECRET_ACCESS_KEY"), direct_env_name(entry, "VEND_SECRET_ACCESS_KEY")
        )
        if not access_key or not secret_key:
            raise ValueError
        sts = boto3.client(
            "sts", region_name=entry.default_region, aws_access_key_id=access_key, aws_secret_access_key=secret_key
        )
        credentials = sts.assume_role(RoleArn=hub_arn, RoleSessionName="cloud-access-bot", DurationSeconds=3600)[
            "Credentials"
        ]
        expiration = credentials["Expiration"]
        _HUB_SESSIONS[entry.id] = (credentials, expiration)
        return credentials
    except VendRefused:
        raise
    except Exception as exc:  # noqa: BLE001
        logger.error("agent.vend.hub_error provider=%s exception_class=%s", entry.id, type(exc).__name__)
        raise VendRefused("sts_failure") from None


def _validate_policy(policy_json, policy_sha256) -> None:
    """Every check `_assume_with_policy` must pass BEFORE any AWS call.

    Order matters for the "sts/ssm never touched on refusal" test
    guarantee: this function is called first, and it never reaches out to
    SSM or boto3 itself.
    """
    if not policy_json or not isinstance(policy_json, str):
        raise VendRefused("policy_missing_or_empty")
    try:
        parsed = json.loads(policy_json)
    except (TypeError, ValueError):
        raise VendRefused("policy_missing_or_empty") from None
    if not isinstance(parsed, dict) or not parsed.get("Statement"):
        raise VendRefused("policy_missing_or_empty")
    if not policy_sha256 or sha256_hex(policy_json) != policy_sha256:
        raise VendRefused("policy_missing_or_empty")


def _assume_with_policy(
    *,
    account_id: str,
    policy_json: str,
    policy_sha256: str,
    duration_seconds: int,
    request_id: str,
    requester_ref: str,
    external_id: str | None = None,
    entry=None,
) -> dict:
    """Fail-closed STS wrapper: AssumeRole into ``cab-agent-vendor``.

    Refuses (``VendRefused("policy_missing_or_empty")``) unless
    ``policy_json`` is a non-empty string that parses as JSON to a dict with
    a non-empty ``"Statement"`` AND its sha256 matches ``policy_sha256`` --
    ALL checked before any SSM read or boto3 client construction. This is
    deliberate defense in depth: ``vend`` already proved the facts digest
    matches before calling here (guard 7), so in the normal path this check
    is redundant -- but this function must never assume its caller did that,
    because a future caller (a renewal path, a different entry point) could
    call it directly without re-deriving the digest proof.

    ``external_id``: ``vend`` reads this itself, BEFORE its own tombstone
    check (see that function's ordering comment), and passes it through here
    -- so a caller that already has it doesn't pay a second SSM round trip.
    When omitted (a direct call, e.g. from a future renewal path or a test),
    this function reads it itself via ``_read_external_id()``, which is
    already fail-closed/typed on its own.
    """
    _validate_policy(policy_json, policy_sha256)

    access_keys = entry is not None and entry.credentials == "access_key_assume_role"
    if access_keys:
        hub_arn = os.environ.get(agent_vend_hub_role_env_name(entry), "")
        if not hub_arn.startswith(f"arn:{entry.partition}:iam::"):
            raise VendRefused("sts_failure")
        hub_credentials = _HUB_SESSIONS[entry.id][0]
        sts = boto3.client(
            "sts",
            region_name=entry.default_region,
            aws_access_key_id=hub_credentials["AccessKeyId"],
            aws_secret_access_key=hub_credentials["SecretAccessKey"],
            aws_session_token=hub_credentials["SessionToken"],
        )
        role_arn = f"arn:{entry.partition}:iam::{account_id}:role/{_VENDOR_ROLE_NAME}"
    else:
        if external_id is None:
            external_id = _read_external_id()
        sts = boto3.client("sts")
        role_arn = f"arn:aws:iam::{account_id}:role/{_VENDOR_ROLE_NAME}"

    # Truncation collision note: two different request_ids that share their
    # first ~59 characters (after the "cab-" prefix) would produce the SAME
    # truncated RoleSessionName. Request IDs in this codebase are UUIDs
    # (see src.core.agent_grants's `f"agent-{uuid.uuid4()}"`), so a shared
    # 59-character prefix between two distinct requests is not a realistic
    # collision risk in practice.
    session_name = f"cab-{request_id}"[:64]
    try:
        kwargs = dict(
            RoleArn=role_arn,
            RoleSessionName=session_name,
            Policy=policy_json,
            DurationSeconds=duration_seconds,
            ExternalId=external_id,
            Tags=[
                {"Key": "requester_ref", "Value": requester_ref},
                {"Key": "request_id", "Value": request_id},
                {"Key": "agent", "Value": "true"},
            ],
            SourceIdentity=requester_ref,
        )
        if access_keys:
            kwargs["DurationSeconds"] = min(duration_seconds, _CHAINED_TTL_CEILING_SECONDS)
            kwargs["ExternalId"] = external_id
        response = sts.assume_role(**kwargs)
    except (ClientError, BotoCoreError) as exc:
        # BotoCoreError covers ParamValidationError and friends -- these are
        # raised CLIENT-SIDE by botocore before any request leaves the
        # process, and their message text embeds the offending PARAMETER
        # VALUE (which, for this call, can be the policy body or the
        # ExternalId) -- not just a code, unlike ClientError's
        # server-returned shape. So this branch must never log or surface
        # str(exc) either; only the exception CLASS name is safe here (there
        # is no "Code" field to fall back to, since BotoCoreError never
        # carries exc.response).
        code = exc.response.get("Error", {}).get("Code", "") if isinstance(exc, ClientError) else ""
        logger.error(
            "agent.vend.sts_error request_id=%s exception_class=%s code=%s",
            request_id,
            type(exc).__name__,
            code,
        )
        if code == "PackedPolicyTooLarge":
            raise VendRefused("packed_policy_too_large") from None
        raise VendRefused("sts_failure", "credential vending failed") from None

    return response["Credentials"]


def _vend_aws(
    *,
    account_id: str,
    policy_json: str,
    policy_sha256: str,
    duration_seconds: int,
    request_id: str,
    requester_ref: str,
    external_id: str | None,
    entry=None,
    bound_lease_id: str | None = None,
) -> dict:
    """AWS dispatch target: wraps ``_assume_with_policy`` and shapes its raw
    boto3 ``Credentials`` response into the SAME final dict shape every
    dispatch target returns (``access_key_id``/``secret_access_key``/
    ``session_token``/``expiration``/``env_export``). Kept as a thin
    wrapper -- not folded into ``_assume_with_policy`` itself -- so that
    function's own direct-call tests (``TestStsCallShape`` et al, which
    assert on its raw ``{"Credentials": {...}}`` return value) stay
    unaffected by the dispatch refactor.
    """
    # Before anything is minted. The gate only ever refuses provider "aws"; the
    # aws-gov entry bound to this same function passes through unread.
    # PolicyViolation/Transient propagate: app_vend maps any exception out of
    # vend() to internal_error, so this fails closed.
    provider = entry.id if entry is not None else "aws"
    lease_id = require_sandbox_access_allowed(provider, account_id)
    # Same rule as the grant worker (F2): the lease open NOW must be the one the
    # row was stamped with. That refuses an unstamped row on a leased account,
    # a row whose lease has changed, and a stamped row on an account that is no
    # longer leased. Vending cannot stamp (its role has GetItem only on the
    # requests table), so the stamp written at approval is the only binding.
    if lease_id != bound_lease_id:
        raise PolicyViolation(f"{SANDBOX_NOT_LEASED}: {NOT_LEASED_MESSAGE}")
    if lease_id is not None:
        # A pool account: the credentials must die by the lease end. The end is
        # read again against the SAME lease id, so a swap between the two reads
        # raises; a read error raises too and never falls back to the uncapped
        # duration. STS refuses sessions under 900 s, so a lease with less left
        # than that cannot be vended to at all.
        lease_end = lease_end_for_grant(provider, account_id, expected_lease_id=lease_id)
        remaining = int((lease_end - datetime.now(UTC)).total_seconds())
        if remaining < _NEARLY_EXPIRED_FLOOR_SECONDS:
            raise VendRefused("grant_nearly_expired")
        duration_seconds = min(duration_seconds, remaining)
    credentials = _assume_with_policy(
        account_id=account_id,
        policy_json=policy_json,
        policy_sha256=policy_sha256,
        duration_seconds=duration_seconds,
        request_id=request_id,
        requester_ref=requester_ref,
        external_id=external_id,
        entry=entry,
    )
    expiration = credentials["Expiration"]
    expiration_iso = expiration.isoformat() if hasattr(expiration, "isoformat") else str(expiration)
    access_key_id = credentials["AccessKeyId"]
    secret_access_key = credentials["SecretAccessKey"]
    session_token = credentials["SessionToken"]
    result = {
        "access_key_id": access_key_id,
        "secret_access_key": secret_access_key,
        "session_token": session_token,
        "expiration": expiration_iso,
        "env_export": (
            f"export AWS_ACCESS_KEY_ID={access_key_id}\n"
            f"export AWS_SECRET_ACCESS_KEY={secret_access_key}\n"
            f"export AWS_SESSION_TOKEN={session_token}"
        ),
    }
    if entry is not None:
        result["region"] = entry.default_region
        result["partition"] = entry.partition
        if entry.credentials == "access_key_assume_role":
            result["env_export"] += f"\nexport AWS_DEFAULT_REGION={entry.default_region}"
    else:
        result["region"] = None
        result["partition"] = "aws"
    return result


#: Provider -> dispatch callable (module docstring guard 13). Every callable
#: shares the SAME keyword signature (``account_id``, ``policy_json``,
#: ``policy_sha256``, ``duration_seconds``, ``request_id``, ``requester_ref``,
#: ``external_id``) and returns the SAME final credential-dict shape, even
#: though ``external_id`` is an AWS STS/CAM-specific concept the Alicloud
#: dispatch target simply ignores (RAM's AssumeRole has no ExternalId
#: condition in this design) -- kept in every signature anyway so ``vend``
#: can call whichever target it dispatches to uniformly, with no
#: provider-specific branching at the call site itself. A provider not in
#: this map never reaches it: guard 3 in ``vend`` refuses
#: ``provider_not_vendable`` first.
_DISPATCH: dict[str, Callable[..., dict]] = {
    "tencent": vend_tencent,
    "alicloud": vend_alicloud,
}
_DISPATCH.update({entry.id: partial(_vend_aws, entry=entry) for entry in all_providers() if entry.family == "aws"})


def vend(request_id: str, caller_email: str) -> dict:
    """Run the full guard chain and, on success, mint agent-session credentials.

    Returns ``{access_key_id, secret_access_key, session_token, expiration,
    env_export}`` where ``expiration`` is an ISO 8601 string and
    ``env_export`` is the three ``export AWS_...=...`` lines a caller can
    paste/source directly.

    Every failure raises ``VendRefused`` with one of the codes documented on
    the module docstring's guard-chain list. No other exception type is
    expected to escape this function in a well-formed deployment; any that
    does should be treated as a bug (a fail-OPEN risk in Task 18's handler,
    which wraps this call), not as "the request was refused" -- which is
    why guards that touch untrusted/parseable input (``expires_at``,
    ``request_facts_json``) are wrapped defensively below rather than left
    to raise natively.
    """
    caller_email_cf = _casefold_or_empty(caller_email)

    row = dynamo_service.get_access_request(request_id, consistent=True)
    if row is None or _casefold_or_empty(row.user_email) != caller_email_cf or not caller_email_cf:
        # SAME code whether the row is missing or simply owned by someone
        # else -- never let a caller distinguish "doesn't exist" from "not
        # yours" (module docstring, guard 1).
        raise VendRefused("not_found_or_not_owner")

    if row.grant_kind != "agent_session":
        raise VendRefused("wrong_grant_kind")

    # Row column, not the facts blob -- same reasoning as the
    # vending_generation check right below (its integrity is not yet proven
    # at this point in the chain). Any provider with a dispatch target
    # (aws/tencent/alicloud, Tasks 17/22/23) clears this guard; anything else
    # is refused HONESTLY here, not left to fall through into an opaque
    # malformed_facts/sts_failure built against a dispatch target that
    # doesn't exist. See the module docstring's guard 3.
    if row.cloud_provider not in _DISPATCH:
        raise VendRefused("provider_not_vendable")

    if not is_provider_enabled(row.cloud_provider):
        raise VendRefused("provider_disabled")

    # Row column, not the facts blob -- the facts' integrity is not yet
    # proven at this point in the chain. See the module docstring.
    if row.vending_generation != "v1":
        raise VendRefused("not_vendable_generation")

    if row.status == "expired":
        raise VendRefused("grant_expired")

    if row.status != "approved":
        raise VendRefused("not_approved")

    facts_json = row.request_facts_json
    facts_sha256 = row.request_facts_sha256
    if not facts_json or not facts_sha256 or sha256_hex(facts_json) != facts_sha256:
        raise VendRefused("facts_digest_mismatch")

    try:
        facts = json.loads(facts_json)
        if not isinstance(facts, dict):
            raise TypeError("facts is not an object")
    except (TypeError, ValueError):
        # A digest can only prove the bytes are what were hashed, not that
        # the bytes parse -- an attacker (or corruption) that reproduces a
        # non-JSON blob and its own matching digest would otherwise sail
        # through the check above. Fail closed the same way a digest
        # mismatch does.
        raise VendRefused("facts_digest_mismatch") from None

    # From here on, everything policy/account/TTL-shaped comes from the
    # FACTS, never the row's own same-named columns -- see the module
    # docstring's "Facts are the ONLY policy source" section.
    compiled_policy = facts.get("compiled_session_policy")
    compiled_policy_sha256 = facts.get("compiled_session_policy_sha256")
    account_id = facts.get("account_id")
    ttl_class = facts.get("credential_ttl_class")

    # The digest (guard 7) proves these bytes are what a writer produced; it
    # does NOT prove the writer produced something well-formed enough to
    # build an AssumeRole call from -- a provider-shaped account_id, a
    # policy string, and its matching sha256. A malformed/missing value
    # here is a distinct failure mode from a tampered digest, so it gets
    # its own code rather than reusing facts_digest_mismatch (which would
    # misleadingly suggest the integrity check itself failed). Checked
    # BEFORE the expiry guards below (guard 8, ahead of guards 9/10 in the
    # module docstring): a malformed account_id/policy can never be vended
    # regardless of how much time remains, so there is no reason to let a
    # nearly-expired malformed row read as "nearly_expired" instead of
    # "malformed_facts". account_id shape is keyed on the ROW's
    # cloud_provider (already proven to be a valid dispatch key by guard 3
    # above), not the facts' own claim of provider -- there is no
    # "provider" field in the facts blob at all; _ACCOUNT_ID_PATTERNS is
    # indexed by the same trusted row column guard 3 already validated.
    account_id_pattern = _ACCOUNT_ID_PATTERNS[row.cloud_provider]
    if (
        not isinstance(account_id, str)
        or not account_id_pattern.fullmatch(account_id)
        or not isinstance(compiled_policy, str)
        or not compiled_policy
        or not isinstance(compiled_policy_sha256, str)
        or not compiled_policy_sha256
    ):
        raise VendRefused("malformed_facts")

    entry = get(row.cloud_provider)
    if entry.family == "aws":
        resources = []
        try:
            policy_statements = json.loads(compiled_policy).get("Statement", [])
            if isinstance(policy_statements, dict):
                policy_statements = [policy_statements]
            for statement in policy_statements:
                resource = statement.get("Resource")
                resources.extend(resource if isinstance(resource, list) else [resource])
        except (TypeError, ValueError, AttributeError):
            policy_statements = []
        if any(
            isinstance(resource, str)
            and resource.startswith("arn:")
            and not resource.startswith(f"arn:{entry.partition}:")
            for resource in resources
        ):
            raise VendRefused("partition_mismatch")

    try:
        remaining_seconds = _seconds_until(row.expires_at)
    except (TypeError, ValueError):
        raise VendRefused("grant_expired") from None
    if remaining_seconds <= 0:
        raise VendRefused("grant_expired")
    if remaining_seconds < _NEARLY_EXPIRED_FLOOR_SECONDS:
        raise VendRefused("grant_nearly_expired")

    ttl_ceiling = _READ_TTL_SECONDS if ttl_class == "read" else _WRITE_TTL_SECONDS
    if entry.credentials == "access_key_assume_role":
        ttl_ceiling = min(ttl_ceiling, _CHAINED_TTL_CEILING_SECONDS)
    duration_seconds = int(min(ttl_ceiling, remaining_seconds))

    requester_ref = requester_ref_for(row.user_email)

    # The ExternalId read happens HERE, before the tombstone check just
    # below -- not inside _assume_with_policy (which only falls back to
    # reading it itself when a caller doesn't already have it). This keeps
    # the tombstone existence check genuinely the LAST EXTERNAL-STATE read
    # this module does before AssumeRole, matching the design spec's
    # "strongly consistent existence checks immediately before AssumeRole"
    # (3.9): every other check that touches a database row, SSM, or any
    # other outside system (including a bad ExternalId configuration) has
    # already happened by the time the tombstone read runs. Only pure local
    # validation (each dispatch target's own refuse-before-client check)
    # follows it -- nothing that could race a revocation past this check.
    #
    # AWS-only: ExternalId is an AWS STS AssumeRole condition (this
    # deployment's own trust policy on cab-agent-vendor, spec 3.7); Tencent
    # CAM and Alicloud RAM AssumeRole have no equivalent concept, and their
    # dispatch targets don't read this value. Reading it unconditionally
    # for every provider would needlessly require every Tencent/Alicloud
    # deployment to also configure an AWS-shaped SSM parameter it will
    # never use, and would turn a config problem in an AWS-only setting
    # into a spurious external_id_unavailable refusal on a Tencent/Alicloud
    # request that never needed it.
    external_id = (
        _read_external_id(entry if entry.credentials == "access_key_assume_role" else None)
        if entry.family == "aws"
        else None
    )
    if entry.credentials == "access_key_assume_role":
        _hub_credentials(entry)

    if tombstones_service.is_grant_tombstoned(request_id):
        raise VendRefused("tombstoned")

    logger.info(
        "agent.vend.attempt request_id=%s cloud_provider=%s account_id=%s ttl_class=%s duration_seconds=%s",
        request_id,
        row.cloud_provider,
        account_id,
        ttl_class,
        duration_seconds,
    )

    dispatch_target = _DISPATCH[row.cloud_provider]
    # Only the AWS target knows sandbox leases; the others keep the shared signature.
    extra = {"bound_lease_id": row.sandbox_lease_id} if entry.family == "aws" else {}
    result = dispatch_target(
        account_id=account_id,
        policy_json=compiled_policy,
        policy_sha256=compiled_policy_sha256,
        duration_seconds=duration_seconds,
        request_id=request_id,
        requester_ref=requester_ref,
        external_id=external_id,
        **extra,
    )
    if entry.family == "aws":
        result.setdefault("region", None)
        result.setdefault("partition", entry.partition)

    logger.info(
        "agent.vend.success request_id=%s cloud_provider=%s account_id=%s",
        request_id,
        row.cloud_provider,
        account_id,
    )

    return result
