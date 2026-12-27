"""Alicloud RAM credential vending (design spec 2026-08-25, section 3.7,
task-23-brief). ``vend_alicloud`` is the Alicloud dispatch target for
``src.core.vending.vend``'s guard 13 -- same shape and same trust posture as
``src.services.providers.tencent_agent_vend.vend_tencent`` (see that
module's docstring for the full "what this module can and cannot assume
about its caller" discussion, which applies verbatim here). This module is
reached ONLY after ``vend``'s full, provider-agnostic guard chain has
already proven ownership, approval, digest integrity, expiry, and the
tombstone state for this request.

**Refuse-before-client discipline.** ``_validate_ram_policy`` -- this
module's own local, pure check that ``policy_json`` is a non-empty string,
parses as JSON to a dict with a non-empty AWS-cased ``Statement`` list
(RAM's own documented shape: ``{"Version": "1", "Statement": [...]}`` --
see ``src.core.agent_scope_catalog._render_ram``, AWS-cased keys but
``Version: "1"`` rather than a date string), and its sha256 matches
``policy_sha256`` -- runs BEFORE any SDK client is constructed or any
network call is made. Same defense-in-depth reasoning as
``_assume_with_policy``/``vend_tencent``'s equivalents: ``vend`` already
proved the facts digest matches before calling here, so this check is
normally redundant, but this function must never assume its caller did
that.

**RAM role ARN + Policy encoding.** ``acs:ram::<account_id>:role/cab-agent-
vendor``, where ``<account_id>`` is this platform's own Alicloud
``account_id`` (the Aliyun account id string -- see
``src.services.providers.alicloud.AlicloudProvider``'s ``target_id=
account_id`` for the same semantics elsewhere in this codebase; NOT
fixed-width like an AWS account id -- see
``src.core.vending._ACCOUNT_ID_PATTERNS``). Unlike Tencent CAM, RAM's
``AssumeRole`` takes ``Policy`` INLINE, unencoded -- no ``urllib.parse.quote``
step here; passing the already-``quote``d form (as Tencent requires) would
be actively wrong for RAM.

**Error mapping.** Every SDK/network failure -- the alibabacloud SDK family
raises ``Tea.exceptions.TeaException``/``UnretryableException`` for
server- and client-side failures respectively (mirrors
``src.services.providers.alicloud.AlicloudProvider``'s own blanket
``except Exception`` catch for the same SDK family, since neither the
existing Alicloud provider nor this module can assume every failure mode is
a ``TeaException`` specifically) -- maps to
``VendRefused("provider_sts_failure")``, the SAME code
``tencent_agent_vend.py`` uses for its own SDK failures. The exception's
``str(...)`` is NEVER logged or surfaced, mirroring every other dispatch
target's discipline; only the exception class name and, where available
(``TeaException.code``), the SDK's own stable error code are logged.

**Credential shape.** Returns the SAME final dict shape every dispatch
target returns. Alicloud STS's ``AssumeRoleResponseBodyCredentials`` fields
are ``access_key_id``/``access_key_secret``/``security_token``/
``expiration`` (snake_case -- the alibabacloud SDK's own Python binding
convention, distinct from both AWS's PascalCase and Tencent's PascalCase).
``expiration`` is already an ISO 8601 UTC string (RAM's own documented
response shape), same as Tencent's -- no datetime conversion needed, unlike
AWS. ``env_export`` uses ``ALIBABA_CLOUD_ACCESS_KEY_ID``/
``ALIBABA_CLOUD_ACCESS_KEY_SECRET``/``ALIBABA_CLOUD_SECURITY_TOKEN``, the
env var names the Alibaba Cloud SDK/CLI itself reads.

**No SourceIdentity, no session tags.** Alicloud STS AssumeRole DOES accept
an optional ``source_identity`` string field, but unlike Tencent's
CAM AssumeRole it has NO ``Tags``/session-tagging concept at all on this
call. Rather than inconsistently set ``source_identity`` alone with no tag
to carry ``request_id``/``agent=true`` alongside it (a partial, misleading
echo of the AWS/Tencent audit-trail shape), this module logs
``requester_ref`` itself (``agent.vend.alicloud.attempt``, ``requester_ref``
only -- ``request_id``/``account_id``/``duration_seconds`` are already
logged once by ``vend``'s own ``agent.vend.attempt`` line immediately
before it dispatches here, so this module doesn't repeat them) -- the
authoritative audit trail for ``requester_ref`` on an Alicloud vend is this
pair of log lines, not anything recoverable from the vended session's own
STS metadata.
"""

import json
import logging

from alibabacloud_sts20150401 import models as sts_models
from alibabacloud_sts20150401.client import Client as StsClient
from alibabacloud_tea_openapi.models import Config
from Tea.exceptions import TeaException

from src.config import _get_ssm_secret
from src.core.agent_facts import sha256_hex
from src.core.errors import VendRefused

logger = logging.getLogger(__name__)

_VENDOR_ROLE_NAME = "cab-agent-vendor"

#: Alicloud STS's global endpoint -- unlike CloudSSO/ResourceManager
#: (region-pinned to cn-shanghai in src.services.providers.alicloud), STS
#: AssumeRole is served from a single global endpoint for this account
#: shape.
_STS_ENDPOINT = "sts.aliyuncs.com"

#: The ROLE's own provisioned MaxSessionDuration
#: (``scripts/provision_alicloud_agent_role.py``'s
#: ``max_session_duration=3600``) -- mirrors
#: ``tencent_agent_vend._CAM_MAX_DURATION_SECONDS``'s role, clamping
#: whatever ``duration_seconds`` this module is called with defensively at
#: the SDK-call boundary rather than trusting the caller (``vend``'s own
#: 3600/1800 read/write ceilings) never to drift. Unlike Tencent CAM's
#: documented 43200s protocol maximum -- which is genuinely wider than what
#: this deployment's role allows and worth its own distinct constant --
#: Alicloud RAM's own AssumeRole has no such separate protocol-level
#: ceiling; the role's provisioned MaxSessionDuration IS the binding limit,
#: so this constant plays both roles at once.
_RAM_MAX_DURATION_SECONDS = 3600


def _validate_ram_policy(policy_json, policy_sha256) -> None:
    """Every check this module must pass BEFORE constructing an SDK client
    or making any network call -- mirrors
    ``src.core.vending._validate_policy``'s discipline against RAM's own
    AWS-cased-but-``Version: "1"`` policy shape
    (``src.core.agent_scope_catalog._render_ram``).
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


def vend_alicloud(
    *,
    account_id: str,
    policy_json: str,
    policy_sha256: str,
    duration_seconds: int,
    request_id: str,
    requester_ref: str,
    external_id: str | None = None,
) -> dict:
    """Mint Alicloud RAM ``cab-agent-vendor`` session credentials via STS
    ``AssumeRole``. Dispatch target signature matches every other
    provider's (``src.core.vending._DISPATCH``); ``external_id`` is accepted
    for signature uniformity but unused -- this deployment's RAM role trust
    policy (provisioned by ``scripts/provision_alicloud_agent_role.py``)
    does not condition on one.
    """
    _validate_ram_policy(policy_json, policy_sha256)

    capped_duration = min(duration_seconds, _RAM_MAX_DURATION_SECONDS)

    access_key_id = _get_ssm_secret("SSM_ALICLOUD_ACCESS_KEY_ID", "ALICLOUD_ACCESS_KEY_ID")
    access_key_secret = _get_ssm_secret("SSM_ALICLOUD_ACCESS_KEY_SECRET", "ALICLOUD_ACCESS_KEY_SECRET")
    config = Config(
        access_key_id=access_key_id,
        access_key_secret=access_key_secret,
        endpoint=_STS_ENDPOINT,
    )
    client = StsClient(config)

    role_arn = f"acs:ram::{account_id}:role/{_VENDOR_ROLE_NAME}"
    # Truncation collision note identical to _assume_with_policy's / Tencent's.
    session_name = f"cab-{request_id}"[:64]

    request = sts_models.AssumeRoleRequest(
        role_arn=role_arn,
        role_session_name=session_name,
        # Passed INLINE, unencoded -- RAM's own documented shape, unlike
        # CAM (see the module docstring's "RAM role ARN + Policy encoding").
        policy=policy_json,
        duration_seconds=capped_duration,
    )

    # requester_ref only -- request_id/account_id/duration are already
    # logged by src.core.vending.vend's own "agent.vend.attempt" line right
    # before it dispatches here (module docstring's "No SourceIdentity, no
    # session tags" section: requester_ref has nowhere else to land for an
    # Alicloud vend, since RAM's AssumeRole has no session-tag concept to
    # carry it the way AWS/Tencent do).
    logger.info("agent.vend.alicloud.attempt request_id=%s requester_ref=%s", request_id, requester_ref)

    try:
        response = client.assume_role(request)
    except TeaException as exc:
        # Never str(exc) -- see the module docstring's "Error mapping"
        # section. Only the exception class name and the SDK's own code
        # (when present) are safe.
        logger.error(
            "agent.vend.alicloud_sts_error request_id=%s exception_class=%s code=%s",
            request_id,
            type(exc).__name__,
            getattr(exc, "code", None),
        )
        raise VendRefused("provider_sts_failure", "credential vending failed") from None
    except Exception as exc:  # noqa: BLE001 -- deliberately blind: any
        # unanticipated SDK/network failure must fail closed the same way.
        logger.error(
            "agent.vend.alicloud_sts_error request_id=%s exception_class=%s",
            request_id,
            type(exc).__name__,
        )
        raise VendRefused("provider_sts_failure", "credential vending failed") from None

    credentials = response.body.credentials
    vended_access_key_id = credentials.access_key_id
    vended_secret_access_key = credentials.access_key_secret
    vended_session_token = credentials.security_token
    # Already an ISO 8601 UTC string per RAM's own response shape -- same as
    # Tencent, unlike AWS's datetime Expiration.
    expiration_iso = credentials.expiration

    env_export = (
        f"export ALIBABA_CLOUD_ACCESS_KEY_ID={vended_access_key_id}\n"
        f"export ALIBABA_CLOUD_ACCESS_KEY_SECRET={vended_secret_access_key}\n"
        f"export ALIBABA_CLOUD_SECURITY_TOKEN={vended_session_token}"
    )

    return {
        "access_key_id": vended_access_key_id,
        "secret_access_key": vended_secret_access_key,
        "session_token": vended_session_token,
        "expiration": expiration_iso,
        "env_export": env_export,
    }
