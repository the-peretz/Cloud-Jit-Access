"""Tencent CAM credential vending (design spec 2026-08-25, section 3.7,
task-22-brief). ``vend_tencent`` is the Tencent dispatch target for
``src.core.vending.vend``'s guard 13 -- it is reached ONLY after that
module's full, provider-agnostic guard chain has already proven ownership,
approval, digest integrity, expiry, and the tombstone state for this
request. This module never re-derives any of that; it trusts the arguments
it is called with exactly as much as ``src.core.vending._assume_with_policy``
trusts ITS own arguments, and for the same reason -- ``vend`` is the one
place that assembles a set of VERIFIED facts, and every dispatch target
consumes them uniformly.

**Refuse-before-client discipline (mirrors ``_assume_with_policy``).**
``_validate_cam_policy`` -- this module's own local, pure check that
``policy_json`` is a non-empty string, parses as JSON to a dict with a
non-empty CAM-shaped ``statement`` list (lowercase keys -- CAM 2.0's own
documented shape, NOT AWS's ``Statement``), and its sha256 matches
``policy_sha256`` -- runs BEFORE any SDK client is constructed or any
network call is made. Like ``_assume_with_policy``'s own
``_validate_policy``, this is defense in depth: ``vend`` already proved the
facts digest matches before calling here, so in the normal path this check
is redundant, but this function must never assume its caller did that.

**CAM role ARN + Policy encoding.** Tencent STS ``AssumeRole``'s ``RoleArn``
takes the ``roleName/`` variant (a stable role NAME, not an internal numeric
role id) -- ``qcs::cam::uin/<owner-uin>:roleName/cab-agent-vendor``, where
``<owner-uin>`` is this platform's own Tencent ``account_id`` (a numeric
UIN string; see ``src.services.providers.tencent.TencentProvider``'s
``TargetUin = int(account_id)`` for the same semantics elsewhere in this
codebase). ``Policy`` MUST be URL-encoded by the caller -- the SDK does NOT
do this itself (see the request model's own docstring: "该参数需要做urlencode"
-- "this parameter needs urlencoding, the server will urldecode it"). Every
other dispatch target in this codebase (AWS, Alicloud) passes its compiled
policy through unencoded; this quirk is Tencent-CAM-specific.

**Error mapping.** Every ``TencentCloudSDKException`` -- and any other
unexpected exception -- maps to ``VendRefused("provider_sts_failure")``,
the SAME code Alicloud's dispatch target uses (``alicloud_agent_vend.py``)
for its own SDK failures; there is no Tencent-specific STS failure code,
mirroring how AWS's own ``sts_failure`` is a single generic code for every
non-``PackedPolicyTooLarge`` ``ClientError``/``BotoCoreError``. The
exception's ``str(...)`` (which can embed the policy body, the role ARN, or
other request detail depending on the SDK's own error formatting) is NEVER
logged or surfaced -- only the exception class name and, where available,
the SDK's own stable error CODE (``exc.get_code()``), mirroring
``_assume_with_policy``'s identical discipline for AWS ``ClientError``.

**Credential shape.** Returns the SAME final dict shape every dispatch
target returns: ``{access_key_id, secret_access_key, session_token,
expiration, env_export}``. ``expiration`` is Tencent STS's own
``Expiration`` field, which the SDK already returns as an ISO 8601 UTC
string (unlike AWS's ``Expiration``, a ``datetime`` this module would
otherwise need to convert) -- see ``AssumeRoleResponse``'s own docstring.
``env_export`` uses ``TENCENTCLOUD_SECRET_ID``/``TENCENTCLOUD_SECRET_KEY``/
``TENCENTCLOUD_TOKEN``, the env var names the Tencent Cloud SDK/CLI itself
reads (mirrors ``src.services.providers.tencent.TencentProvider.
_get_credentials``'s own ``TENCENTCLOUD_SECRET_ID``/``TENCENTCLOUD_SECRET_KEY``
naming for the bot's own long-lived credentials).

**SourceIdentity is NOT set.** Tencent STS's ``SourceIdentity`` field is
documented as "调用者身份uin" ("the caller's identity UIN") -- a real,
numeric Tencent UIN, structurally unlike AWS's ``SourceIdentity`` (an
arbitrary string this codebase already fills with the opaque
``requester_ref`` hash). Passing a hex hash where Tencent expects a UIN
would either be silently accepted as meaningless data or rejected by the
SDK/API's own validation -- neither is useful, and there is no real UIN to
pass (the request's owner is identified by email, not a Tencent UIN, at
this layer). ``requester_ref`` is instead carried the same way it already
is for logging: as a session ``Tag`` (``Tags`` IS supported on Tencent
STS AssumeRole, unlike Alicloud's), which is the audit-trail mechanism this
module actually has authority to use correctly.
"""

import json
import logging
from urllib.parse import quote

from tencentcloud.common import credential
from tencentcloud.common.exception.tencent_cloud_sdk_exception import TencentCloudSDKException
from tencentcloud.sts.v20180813 import models as sts_models
from tencentcloud.sts.v20180813 import sts_client

from src.config import _get_ssm_secret
from src.core.agent_facts import sha256_hex
from src.core.errors import VendRefused

logger = logging.getLogger(__name__)

_VENDOR_ROLE_NAME = "cab-agent-vendor"

#: Tencent CAM AssumeRole's own documented maximum (spec 3.7 / task-22-brief:
#: "Tencent CAM AssumeRole max is 43200; fine" against this module's shared
#: 3600/1800 caller-supplied ceilings, which are always <= this).
_CAM_MAX_DURATION_SECONDS = 43200


def _validate_cam_policy(policy_json, policy_sha256) -> None:
    """Every check this module must pass BEFORE constructing an SDK client
    or making any network call -- mirrors
    ``src.core.vending._validate_policy``'s discipline exactly, but against
    CAM 2.0's own lowercase-keyed policy shape
    (``src.core.agent_scope_catalog._render_cam``: ``{"version": "2.0",
    "statement": [...]}} ``) rather than AWS's ``Version``/``Statement``.
    """
    if not policy_json or not isinstance(policy_json, str):
        raise VendRefused("policy_missing_or_empty")
    try:
        parsed = json.loads(policy_json)
    except (TypeError, ValueError):
        raise VendRefused("policy_missing_or_empty") from None
    if not isinstance(parsed, dict) or not parsed.get("statement"):
        raise VendRefused("policy_missing_or_empty")
    if not policy_sha256 or sha256_hex(policy_json) != policy_sha256:
        raise VendRefused("policy_missing_or_empty")


def vend_tencent(
    *,
    account_id: str,
    policy_json: str,
    policy_sha256: str,
    duration_seconds: int,
    request_id: str,
    requester_ref: str,
    external_id: str | None = None,
) -> dict:
    """Mint Tencent CAM ``cab-agent-vendor`` session credentials via STS
    ``AssumeRole``. Dispatch target signature matches every other provider's
    (``src.core.vending._DISPATCH``); ``external_id`` is accepted for
    signature uniformity but unused -- Tencent CAM AssumeRole DOES support
    an ``ExternalId`` field, but this deployment's CAM role trust policy
    (provisioned by ``scripts/provision_tencent_agent_role.py``) does not
    condition on one, mirroring the design's AWS ExternalId being a
    per-deployment trust-policy choice rather than an SDK requirement.
    """
    _validate_cam_policy(policy_json, policy_sha256)

    capped_duration = min(duration_seconds, _CAM_MAX_DURATION_SECONDS)

    secret_id = _get_ssm_secret("SSM_TENCENT_SECRET_ID", "TENCENTCLOUD_SECRET_ID")
    secret_key = _get_ssm_secret("SSM_TENCENT_SECRET_KEY", "TENCENTCLOUD_SECRET_KEY")
    cred = credential.Credential(secret_id, secret_key)
    client = sts_client.StsClient(cred, "")

    role_arn = f"qcs::cam::uin/{account_id}:roleName/{_VENDOR_ROLE_NAME}"
    # Truncation collision note identical to _assume_with_policy's: request
    # ids in this codebase are UUIDs, so a shared 59-character prefix
    # between two distinct requests is not a realistic collision risk.
    session_name = f"cab-{request_id}"[:64]

    request = sts_models.AssumeRoleRequest()
    request.RoleArn = role_arn
    request.RoleSessionName = session_name
    # MUST be URL-encoded -- the SDK does not do this itself; see the
    # module docstring's "CAM role ARN + Policy encoding" section.
    request.Policy = quote(policy_json)
    request.DurationSeconds = capped_duration
    tag = sts_models.Tag()
    tag.Key = "requester_ref"
    tag.Value = requester_ref
    request_id_tag = sts_models.Tag()
    request_id_tag.Key = "request_id"
    request_id_tag.Value = request_id
    agent_tag = sts_models.Tag()
    agent_tag.Key = "agent"
    agent_tag.Value = "true"
    request.Tags = [tag, request_id_tag, agent_tag]

    try:
        response = client.AssumeRole(request)
    except TencentCloudSDKException as exc:
        # Never str(exc) -- the SDK's own error message can embed request
        # detail (see the module docstring's "Error mapping" section). Only
        # the exception class name and the SDK's own stable code are safe.
        logger.error(
            "agent.vend.tencent_sts_error request_id=%s exception_class=%s code=%s",
            request_id,
            type(exc).__name__,
            exc.get_code(),
        )
        raise VendRefused("provider_sts_failure", "credential vending failed") from None
    except Exception as exc:  # noqa: BLE001 -- deliberately blind: any
        # unanticipated SDK/network failure must fail closed the same way.
        logger.error(
            "agent.vend.tencent_sts_error request_id=%s exception_class=%s",
            request_id,
            type(exc).__name__,
        )
        raise VendRefused("provider_sts_failure", "credential vending failed") from None

    credentials = response.Credentials
    access_key_id = credentials.TmpSecretId
    secret_access_key = credentials.TmpSecretKey
    session_token = credentials.Token
    # Already an ISO 8601 UTC string per the SDK's own response model --
    # unlike AWS's Expiration (a datetime), no conversion needed here.
    expiration_iso = response.Expiration

    env_export = (
        f"export TENCENTCLOUD_SECRET_ID={access_key_id}\n"
        f"export TENCENTCLOUD_SECRET_KEY={secret_access_key}\n"
        f"export TENCENTCLOUD_TOKEN={session_token}"
    )

    return {
        "access_key_id": access_key_id,
        "secret_access_key": secret_access_key,
        "session_token": session_token,
        "expiration": expiration_iso,
        "env_export": env_export,
    }
