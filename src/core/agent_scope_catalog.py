"""Agent access scope catalog + typed selector compilers (spec v7 §3.4).

Each scope is a pinned, wildcard-free action list, tagged with the cloud
provider it belongs to (`ScopeDefinition.provider`; defaults to "aws").
`compile_session_policy` turns a chosen scope list + optional selectors into
a canonical minified policy JSON string in that provider's OWN native
document shape -- AWS IAM (`{"Version": "2012-10-17", "Statement": [...]}`),
Tencent CAM 2.0 (`{"version": "2.0", "statement": [...]}`), or Alicloud RAM
(`{"Version": "1", "Statement": [...]}`) -- via `agent_facts.canonical_json`,
so the compiled policy is byte-stable for hashing/audit and reproducible
across calls. Every scope in one request must share the same provider
(compile_session_policy raises PolicyViolation otherwise) -- there is no
such thing as a mixed-provider policy document.

This module has NO notion of which cloud account a request targets, so it
cannot and does not check the chosen scopes' provider against a caller's
separately-supplied `provider` argument -- it only proves the scopes agree
with EACH OTHER. That account-vs-scope-provider coherence check is
`src.core.agent_grants.create_agent_request`'s job (it holds both the
account record and the scope list); this module is not the authority on
whether a request's provider claim is honest, only on whether its scopes
compile to one coherent document.
"""

import re
from dataclasses import dataclass

from src.core.agent_facts import canonical_json, sha256_hex
from src.core.errors import PolicyViolation
from src.core.provider_catalog import get as get_provider

CATALOG_VERSION = "v1"
MAX_SCOPES_PER_REQUEST = 5
MAX_SELECTOR_ENTRIES_PER_SCOPE = 5
MAX_SELECTOR_ENTRY_LENGTH = 300
STS_SESSION_POLICY_PLAINTEXT_LIMIT = 2048

#: Compiled-policy plaintext size ceiling, per provider. AWS keeps the
#: pre-existing STS constant (name and value unchanged, for every caller that
#: already imports STS_SESSION_POLICY_PLAINTEXT_LIMIT directly); Tencent CAM
#: allows a materially larger session-policy document than STS does, and
#: Alicloud RAM matches AWS's own 2,048-byte ceiling.
PROVIDER_POLICY_LIMITS: dict[str, int] = {
    "aws": STS_SESSION_POLICY_PLAINTEXT_LIMIT,
    "tencent": 6144,
    "alicloud": 2048,
}

_S3_BUCKET_RE = re.compile(r"[a-z0-9.\-]{3,63}")
#: Tencent COS bucket names carry a mandatory "-<APPID>" suffix (APPID is a
#: numeric account identifier), on top of the same lowercase/digit/hyphen
#: character set S3 allows.
_COS_BUCKET_RE = re.compile(r"[a-z0-9\-]{1,50}-\d{1,20}")
#: Alicloud OSS bucket naming: lowercase letters, digits, hyphens; must start
#: and end with a letter or digit; 3-63 chars.
_OSS_BUCKET_RE = re.compile(r"[a-z0-9][a-z0-9\-]{1,61}[a-z0-9]|[a-z0-9]{3}")


@dataclass(frozen=True)
class ScopeDefinition:
    scope_id: str
    version: str
    description: str
    actions: tuple[str, ...]
    selector_kind: str  # "none" | "s3" | "dynamodb_table" | "log_group" | "cos_bucket" | "oss_bucket"
    selector_required: bool
    destructive: bool
    ttl_class: str  # "read" | "write"
    max_duration_hours: int
    provider: str = "aws"  # Provider family: "aws", "tencent", or "alicloud".

    def as_dict(self) -> dict:
        return {
            "scope_id": self.scope_id,
            "version": self.version,
            "description": self.description,
            "actions": list(self.actions),
            "selector_kind": self.selector_kind,
            "selector_required": self.selector_required,
            "destructive": self.destructive,
            "ttl_class": self.ttl_class,
            "max_duration_hours": self.max_duration_hours,
            "provider": self.provider,
        }


SCOPES: dict[str, ScopeDefinition] = {
    "s3-read": ScopeDefinition(
        scope_id="s3-read",
        version=CATALOG_VERSION,
        description="Read objects and list contents in a selected S3 bucket/prefix.",
        actions=("s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket", "s3:GetBucketLocation"),
        selector_kind="s3",
        selector_required=False,
        destructive=False,
        ttl_class="read",
        max_duration_hours=8,
    ),
    "s3-object-write": ScopeDefinition(
        scope_id="s3-object-write",
        version=CATALOG_VERSION,
        description="Write objects into a selected S3 bucket/prefix.",
        actions=("s3:PutObject",),
        selector_kind="s3",
        selector_required=True,
        destructive=True,
        ttl_class="write",
        max_duration_hours=2,
    ),
    "ec2-inventory-core": ScopeDefinition(
        scope_id="ec2-inventory-core",
        version=CATALOG_VERSION,
        description="Read-only EC2/VPC inventory: instances, volumes, networking.",
        actions=(
            "ec2:DescribeInstances",
            "ec2:DescribeInstanceStatus",
            "ec2:DescribeVolumes",
            "ec2:DescribeVpcs",
            "ec2:DescribeSubnets",
            "ec2:DescribeSecurityGroups",
            "ec2:DescribeNetworkInterfaces",
            "ec2:DescribeTags",
            "ec2:DescribeAvailabilityZones",
        ),
        selector_kind="none",
        selector_required=False,
        destructive=False,
        ttl_class="read",
        max_duration_hours=8,
    ),
    "cloudwatch-read": ScopeDefinition(
        scope_id="cloudwatch-read",
        version=CATALOG_VERSION,
        description="Read CloudWatch metrics, alarms, and logs.",
        actions=(
            "cloudwatch:GetMetricData",
            "cloudwatch:ListMetrics",
            "cloudwatch:DescribeAlarms",
            "logs:GetLogEvents",
            "logs:FilterLogEvents",
            "logs:DescribeLogGroups",
            "logs:DescribeLogStreams",
        ),
        selector_kind="log_group",
        selector_required=False,
        destructive=False,
        ttl_class="read",
        max_duration_hours=8,
    ),
    "dynamodb-item-read": ScopeDefinition(
        scope_id="dynamodb-item-read",
        version=CATALOG_VERSION,
        description="Read items from a selected DynamoDB table.",
        actions=(
            "dynamodb:GetItem",
            "dynamodb:BatchGetItem",
            "dynamodb:Query",
            "dynamodb:Scan",
            "dynamodb:DescribeTable",
        ),
        selector_kind="dynamodb_table",
        selector_required=False,
        destructive=False,
        ttl_class="read",
        max_duration_hours=8,
    ),
    "cos-read": ScopeDefinition(
        scope_id="cos-read",
        version=CATALOG_VERSION,
        description=(
            "Read objects and bucket metadata in Tencent COS. Applies to ALL "
            "buckets unless narrowed to a specific bucket."
        ),
        actions=("cos:GetObject", "cos:GetBucket", "cos:HeadObject"),
        selector_kind="cos_bucket",
        selector_required=False,
        destructive=False,
        ttl_class="read",
        max_duration_hours=8,
        provider="tencent",
    ),
    "cvm-read": ScopeDefinition(
        scope_id="cvm-read",
        version=CATALOG_VERSION,
        description="Read-only Tencent CVM inventory: instances and images.",
        actions=("cvm:DescribeInstances", "cvm:DescribeImages"),
        selector_kind="none",
        selector_required=False,
        destructive=False,
        ttl_class="read",
        max_duration_hours=8,
        provider="tencent",
    ),
    "oss-read": ScopeDefinition(
        scope_id="oss-read",
        version=CATALOG_VERSION,
        description=(
            "Read objects and bucket metadata in Alicloud OSS. Applies to ALL "
            "buckets unless narrowed to a specific bucket."
        ),
        actions=("oss:GetObject", "oss:ListObjects", "oss:GetBucketInfo"),
        selector_kind="oss_bucket",
        selector_required=False,
        destructive=False,
        ttl_class="read",
        max_duration_hours=8,
        provider="alicloud",
    ),
    "ecs-read": ScopeDefinition(
        scope_id="ecs-read",
        version=CATALOG_VERSION,
        description="Read-only Alicloud ECS inventory: instances and disks.",
        actions=("ecs:DescribeInstances", "ecs:DescribeDisks"),
        selector_kind="none",
        selector_required=False,
        destructive=False,
        ttl_class="read",
        max_duration_hours=8,
        provider="alicloud",
    ),
}

#: Every provider the catalog actually has scopes for -- derived, not
#: hardcoded, so a new provider's first catalog entry automatically makes it
#: eligible everywhere this is consulted (e.g. list_agent_scopes' provider
#: filter) without a second edit.
CATALOG_PROVIDERS: frozenset[str] = frozenset(d.provider for d in SCOPES.values())


def definition_sha256(scope_id: str) -> str:
    return sha256_hex(canonical_json(SCOPES[scope_id].as_dict()))


def _compile_none(definition: ScopeDefinition, values: list[str], partition: str | None = None) -> list[dict]:
    sid = definition.scope_id.replace("-", "")
    if definition.provider == "aws":
        return [{"Sid": sid, "Effect": "Allow", "Action": list(definition.actions), "Resource": "*"}]
    # Tencent/Alicloud selector_kind="none" scopes (cvm-read, ecs-read) render
    # through _render_cam/_render_ram, which expect the lowercase-keyed shape
    # every other non-AWS compiler (_compile_cos_bucket, _compile_oss_bucket)
    # produces.
    return [{"sid": sid, "effect": "allow", "action": list(definition.actions), "resource": "*"}]


def _compile_s3(definition: ScopeDefinition, values: list[str], partition: str) -> list[dict]:
    bucket_resources: list[str] = []
    object_resources: list[str] = []
    for value in values:
        if not isinstance(value, str) or not value:
            raise PolicyViolation(f"malformed selector entry for scope {definition.scope_id!r}: {value!r}")
        bucket, _, prefix = value.partition("/")
        if not _S3_BUCKET_RE.fullmatch(bucket):
            raise PolicyViolation(f"malformed s3 selector bucket name: {bucket!r}")
        bucket_resources.append(f"arn:{partition}:s3:::{bucket}")
        object_resources.append(
            f"arn:{partition}:s3:::{bucket}/{prefix}*" if prefix else f"arn:{partition}:s3:::{bucket}/*"
        )

    list_actions = [a for a in definition.actions if a in ("s3:ListBucket", "s3:GetBucketLocation")]
    object_actions = [a for a in definition.actions if a not in ("s3:ListBucket", "s3:GetBucketLocation")]

    # Always split into bucket/object statements (Sid shape stays stable whether
    # or not a selector was supplied) so no downstream consumer can key on a Sid
    # that changes shape depending on selector presence.
    statements = []
    if list_actions:
        statements.append(
            {
                "Sid": definition.scope_id.replace("-", "") + "bucket",
                "Effect": "Allow",
                "Action": list_actions,
                "Resource": bucket_resources or "*",
            }
        )
    if object_actions:
        statements.append(
            {
                "Sid": definition.scope_id.replace("-", "") + "object",
                "Effect": "Allow",
                "Action": object_actions,
                "Resource": object_resources or "*",
            }
        )
    return statements


def _compile_dynamodb_table(definition: ScopeDefinition, values: list[str], partition: str) -> list[dict]:
    resources: list[str] = []
    for value in values:
        pattern = rf"arn:{re.escape(partition)}:dynamodb:[^:]*:[^:]*:table/[\w.\-]+"
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise PolicyViolation(f"malformed dynamodb_table selector: {value!r}")
        resources.append(value)
    return [
        {
            "Sid": definition.scope_id.replace("-", ""),
            "Effect": "Allow",
            "Action": list(definition.actions),
            "Resource": resources or "*",
        }
    ]


_CLOUDWATCH_METRIC_ACTIONS = (
    "cloudwatch:GetMetricData",
    "cloudwatch:ListMetrics",
    "cloudwatch:DescribeAlarms",
    "logs:DescribeLogGroups",
)
_CLOUDWATCH_LOGS_ACTIONS = ("logs:GetLogEvents", "logs:FilterLogEvents", "logs:DescribeLogStreams")


def _compile_log_group(definition: ScopeDefinition, values: list[str], partition: str) -> list[dict]:
    resources: list[str] = []
    for value in values:
        pattern = rf"arn:{re.escape(partition)}:logs:[^:]*:[^:]*:log-group:[^:*]+"
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise PolicyViolation(f"malformed log_group selector: {value!r}")
        resources.append(value)
        resources.append(f"{value}:*")

    # DescribeLogGroups/GetMetricData/etc. are account-level list ops that a
    # log-group selector cannot narrow, so they always stay on "*" — a
    # selector must only ever narrow the log-reading actions it targets, never
    # silently disable actions outside its own resource type (spec finding).
    metric_actions = [a for a in definition.actions if a in _CLOUDWATCH_METRIC_ACTIONS]
    logs_actions = [a for a in definition.actions if a in _CLOUDWATCH_LOGS_ACTIONS]

    statements = []
    if metric_actions:
        statements.append(
            {
                "Sid": definition.scope_id.replace("-", "") + "metrics",
                "Effect": "Allow",
                "Action": metric_actions,
                "Resource": "*",
            }
        )
    if logs_actions:
        statements.append(
            {
                "Sid": definition.scope_id.replace("-", "") + "logs",
                "Effect": "Allow",
                "Action": logs_actions,
                "Resource": resources or "*",
            }
        )
    return statements


def _compile_cos_bucket(definition: ScopeDefinition, values: list[str], partition: str | None = None) -> list[dict]:
    """Tencent COS bucket selector. Emits BOTH the object-prefix form
    (`qcs::cos:*:*:<bucket>/*`) and the bucket-itself form
    (`qcs::cos:*:*:<bucket>`) into a single statement's Resource list, per the
    controller's ruling -- COS's cos:GetBucket (list) action needs the bare
    bucket ARN while cos:GetObject/HeadObject need the `/*` object form, and
    CAM has no separate list/object action split worth a second statement for
    this catalog's three actions."""
    resources: list[str] = []
    for value in values:
        if not isinstance(value, str) or not value:
            raise PolicyViolation(f"malformed selector entry for scope {definition.scope_id!r}: {value!r}")
        if not _COS_BUCKET_RE.fullmatch(value):
            raise PolicyViolation(f"malformed cos_bucket selector bucket name: {value!r}")
        resources.append(f"qcs::cos:*:*:{value}/*")
        resources.append(f"qcs::cos:*:*:{value}")
    return [
        {
            "sid": definition.scope_id.replace("-", ""),
            "effect": "allow",
            "action": list(definition.actions),
            "resource": resources or "*",
        }
    ]


def _compile_oss_bucket(definition: ScopeDefinition, values: list[str], partition: str | None = None) -> list[dict]:
    """Alicloud OSS bucket selector. Emits both the bucket-itself form
    (`acs:oss:*:*:<bucket>`) and the object form (`acs:oss:*:*:<bucket>/*`)
    into a single statement's Resource list -- oss:ListObjects/GetBucketInfo
    need the bare bucket ARN, oss:GetObject needs the `/*` object form, and
    (mirroring the COS ruling above) RAM has no separate list/object action
    split worth a second statement for this catalog's three actions."""
    resources: list[str] = []
    for value in values:
        if not isinstance(value, str) or not value:
            raise PolicyViolation(f"malformed selector entry for scope {definition.scope_id!r}: {value!r}")
        if not _OSS_BUCKET_RE.fullmatch(value):
            raise PolicyViolation(f"malformed oss_bucket selector bucket name: {value!r}")
        resources.append(f"acs:oss:*:*:{value}")
        resources.append(f"acs:oss:*:*:{value}/*")
    return [
        {
            "sid": definition.scope_id.replace("-", ""),
            "effect": "allow",
            "action": list(definition.actions),
            "resource": resources or "*",
        }
    ]


_COMPILERS = {
    "none": _compile_none,
    "s3": _compile_s3,
    "dynamodb_table": _compile_dynamodb_table,
    "log_group": _compile_log_group,
    "cos_bucket": _compile_cos_bucket,
    "oss_bucket": _compile_oss_bucket,
}


def _render_aws(statements: list[dict]) -> str:
    statements = sorted(statements, key=lambda s: s["Sid"])
    policy = {"Version": "2012-10-17", "Statement": statements}
    return canonical_json(policy)


def _render_cam(statements: list[dict]) -> str:
    """Tencent CAM 2.0 policy document. Lowercase top-level and per-statement
    keys are CAM's own documented shape, not a stylistic choice -- CAM does
    not accept the AWS-cased ``Version``/``Statement``/``Effect``/``Action``/
    ``Resource`` keys this catalog's AWS compilers use."""
    statements = sorted(statements, key=lambda s: s["sid"])
    for statement in statements:
        statement.pop("sid", None)
    policy = {"version": "2.0", "statement": statements}
    return canonical_json(policy)


def _render_ram(statements: list[dict]) -> str:
    """Alicloud RAM policy document: AWS-cased keys, but "1" (a string, not a
    number) for ``Version`` -- RAM's own documented shape."""
    statements = sorted(statements, key=lambda s: s["sid"])
    rendered = []
    for statement in statements:
        # Mapped from statement["effect"], never hardcoded -- every compiler
        # in this catalog only ever emits "allow" today, but a hardcoded
        # "Effect": "Allow" here would silently turn a future deny statement
        # into an allow the moment one existed, with no test able to catch
        # it (the input would already say "deny"; only this render step
        # would be lying).
        rendered.append(
            {
                "Effect": statement["effect"].capitalize(),
                "Action": statement["action"],
                "Resource": statement["resource"],
            }
        )
    policy = {"Version": "1", "Statement": rendered}
    return canonical_json(policy)


def compile_session_policy(scopes: list[str], selectors: dict[str, list[str]] | None, *, provider: str) -> str:
    if len(scopes) != len(set(scopes)):
        raise PolicyViolation("duplicate scopes requested")
    if len(scopes) > MAX_SCOPES_PER_REQUEST:
        raise PolicyViolation(f"too many scopes requested (max {MAX_SCOPES_PER_REQUEST})")
    for scope_id in scopes:
        if scope_id not in SCOPES:
            raise PolicyViolation(f"unknown scope: {scope_id!r}")

    # Every scope in one request must belong to the same cloud provider --
    # nothing downstream (vending, the per-provider size limit, the native
    # policy document shape) has a notion of a mixed-provider grant, and
    # silently picking one provider's rendering over another's would compile
    # a policy that looks valid but grants nothing coherent on the "losing"
    # provider's actions.
    provider_entry = get_provider(provider)
    providers = {SCOPES[scope_id].provider for scope_id in scopes}
    if len(providers) > 1:
        raise PolicyViolation("scopes must all belong to one provider")
    if providers and providers != {provider_entry.family}:
        raise PolicyViolation(f"scopes must belong to provider family {provider_entry.family!r}")

    selectors = selectors or {}
    statements: list[dict] = []
    for scope_id in scopes:
        definition = SCOPES[scope_id]
        values = selectors.get(scope_id)

        if definition.selector_kind == "none":
            if scope_id in selectors:
                raise PolicyViolation(f"scope {scope_id!r} does not accept a selector")
            statements.extend(_COMPILERS["none"](definition, [], provider_entry.partition))
            continue

        if definition.selector_required and not values:
            raise PolicyViolation(f"scope {scope_id!r} requires a selector")

        if values is not None and (not isinstance(values, list) or not all(isinstance(v, str) for v in values)):
            raise PolicyViolation(f"malformed selector entries for scope {scope_id!r}")
        if values:
            if len(values) > MAX_SELECTOR_ENTRIES_PER_SCOPE:
                raise PolicyViolation(
                    f"scope {scope_id!r} has too many selector entries (max {MAX_SELECTOR_ENTRIES_PER_SCOPE})"
                )
            for entry in values:
                if len(entry) > MAX_SELECTOR_ENTRY_LENGTH:
                    raise PolicyViolation(
                        f"scope {scope_id!r} has a selector entry longer than {MAX_SELECTOR_ENTRY_LENGTH} characters"
                    )
        statements.extend(_COMPILERS[definition.selector_kind](definition, values or [], provider_entry.partition))

    for extra_scope_id in selectors:
        if extra_scope_id not in scopes:
            raise PolicyViolation(f"selector provided for unrequested scope: {extra_scope_id!r}")

    if provider_entry.family == "aws":
        policy_text = _render_aws(statements)
    elif provider_entry.family == "tencent":
        policy_text = _render_cam(statements)
    elif provider_entry.family == "alicloud":
        policy_text = _render_ram(statements)
    else:
        raise PolicyViolation(f"no policy renderer for provider {provider!r}")

    # Enforced at request time, not discovered as an oversized-policy error at
    # vend time (spec §3.4). Per-scope/per-entry caps above bound each input
    # individually but not the compiled total: several compilers (s3, log
    # group, cos_bucket, oss_bucket) emit each selector entry into more than
    # one statement/resource, so the compiled size can exceed the provider's
    # inline session-policy limit even when every individual cap is
    # respected. The limit itself is provider-specific (PROVIDER_POLICY_LIMITS)
    # -- CAM's ceiling is materially larger than STS's/RAM's.
    policy_limit = PROVIDER_POLICY_LIMITS[provider_entry.family]
    policy_size = len(policy_text.encode("utf-8"))
    if policy_size > policy_limit:
        raise PolicyViolation(
            f"compiled session policy is {policy_size} bytes; the {provider} limit is "
            f"{policy_limit} — request fewer scopes or "
            "fewer/shorter resource selectors"
        )

    return policy_text
