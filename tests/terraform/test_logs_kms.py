"""Customer-managed KMS key on the CloudWatch log groups (Acme finding
"CloudWatch Log Group Not Encrypted with KMS", CWE-311).

Text scans in the house style (tests/terraform/_hcl.py): comments stripped
first, every per-resource search bounded to its own block.
"""

import re

from tests.terraform._hcl import TERRAFORM_DIR, all_tf_text, block, no_comments, policy_statements

KEY_REF = "aws_kms_key.logs.arn"

# Log group -> the aws_lambda_function resource (same name) whose execution
# role writes it. Every group below is written by the Lambda service using
# that function's role credentials.
LAMBDA_WRITERS = {
    "main": "lambda_exec",
    "revoke": "revoke_exec",
    "agent_vend": "agent_vend_exec",
    "grant_worker": "grant_worker_exec",
    "oci_lane": "oci_lane_exec",
    "gcp_lane": "gcp_lane_exec",
    "azure_lane": "azure_lane_exec",
    "slack_boundary": "slack_boundary_exec",
    "api": "api_role",
    "deploy_hook": "deploy_hook_exec",
    "access_reviews": "access_reviews",
    "siem": "siem",
    "github_authority": "github_authority_exec",
    "github_revoke_worker": "github_revoke_worker_exec",
    "github_reconcile": "github_reconciliation_exec",
    "github_sync": "github_sync_exec",
    "github_grant_worker": "github_grant_worker_exec",
    "github_broker_grant": "github_broker_grant_exec",
    "github_broker_revoke": "github_broker_revoke_exec",
    "github_broker_sync": "github_broker_sync_exec",
    "github_team_broker_grant": "github_team_broker_grant_exec",
    "github_team_broker_revoke": "github_team_broker_revoke_exec",
    "github_team_grant_worker": "github_team_grant_worker_exec",
    "github_team_revoke_worker": "github_team_revoke_worker_exec",
}
# slack_access is the REST stage access log, written with the account-level
# API Gateway CloudWatch role (aws_api_gateway_account.main).
APIGW_WRITER_ROLE = "apigateway_cloudwatch"

ENCRYPTED = set(LAMBDA_WRITERS) | {"slack_access"}

# VENDED-LOGS DELIVERY, NOT ENCRYPTED. These three groups are not written by a
# role the key policy can name: WAF (waf_slack, waf_api_edge) and the HTTP API
# v2 stage access log (api_access) are delivered by the vended-logs mechanism
# (logs:CreateLogDelivery plus a CloudWatch Logs resource policy for
# delivery.logs.amazonaws.com; the API Gateway service-linked role carries only
# the *LogDelivery actions). AWS's WAF and API Gateway documentation for the
# CloudWatch Logs destination says nothing about a customer-managed KMS key on
# the target group, so compatibility is UNCONFIRMED and encrypting them could
# silently stop WAF logs / HTTP API access logs. They stay on default
# CloudWatch encryption, their Acme findings stay open as an accepted
# exception, until delivery to an encrypted group is confirmed on a throwaway
# group. When it is, move the names into ENCRYPTED and drop this set.
VENDED_UNCONFIRMED = {"waf_slack", "waf_api_edge", "api_access"}
WAF_GROUPS = {"waf_slack", "waf_api_edge"}


def _clean() -> dict[str, str]:
    return {name: no_comments(text) for name, text in all_tf_text().items()}


def _key_block() -> str:
    return block(_clean()["logs.tf"], "aws_kms_key", "logs")


def _statements() -> list[str]:
    body = _key_block()
    match = re.search(r"policy\s*=\s*jsonencode\(", body)
    assert match, "the logs key carries an inline jsonencode policy (no separate aws_kms_key_policy)"
    return policy_statements(body[match.end() :])


def _root_statement() -> str:
    return next(s for s in _statements() if ":root" in s)


def _service_statement() -> str:
    return next(s for s in _statements() if re.search(r"\bService\s*=", s))


def _writer_statement() -> str:
    return next(s for s in _statements() if "kms:ViaService" in s)


def test_key_is_a_rotating_symmetric_key_with_a_thirty_day_deletion_window():
    body = _key_block()
    assert re.search(r"enable_key_rotation\s*=\s*true", body)
    assert re.search(r"deletion_window_in_days\s*=\s*30", body)
    assert re.search(r"description\s*=\s*\"", body)
    # CloudWatch Logs supports symmetric keys only: neither attribute may be overridden away from the default.
    assert "customer_master_key_spec" not in body
    assert "key_usage" not in body


def test_alias_names_the_key():
    alias = block(_clean()["logs.tf"], "aws_kms_alias", "logs")
    assert re.search(r'name\s*=\s*"alias/cloud-access-bot-logs"', alias)
    assert "target_key_id = aws_kms_key.logs.key_id" in alias


def test_key_policy_is_exactly_root_logs_service_and_the_named_writers():
    statements = _statements()
    assert len(statements) == 3, "root delegation + CloudWatch Logs service + named log writers, nothing else"
    assert len({_root_statement(), _service_statement(), _writer_statement()}) == 3


def test_root_statement_delegates_to_iam():
    root = _root_statement()
    assert 'AWS = "arn:aws:iam::${var.aws_account_id}:root"' in root
    assert '"kms:*"' in root
    assert re.search(r'Resource\s*=\s*"\*"', root)
    assert "Condition" not in root


def test_logs_statement_is_scoped_by_service_region_and_encryption_context():
    service = _service_statement()
    assert 'Service = "logs.${var.aws_region}.amazonaws.com"' in service
    actions = set(re.findall(r'"(kms:[A-Za-z*]+)"', service))
    assert actions == {"kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"}
    assert re.search(r'Resource\s*=\s*"\*"', service)
    # A wildcard log-group pattern on purpose: naming each group in the key
    # policy would make the key depend on the groups that depend on the key.
    condition = re.search(r"Condition\s*=\s*\{(.*)\}", service, re.S)
    assert condition, "the service statement is conditioned"
    assert re.search(
        r'ArnLike\s*=\s*\{\s*"kms:EncryptionContext:aws:logs:arn"\s*=\s*'
        r'"arn:aws:logs:\$\{var\.aws_region\}:\$\{var\.aws_account_id\}:log-group:\*"\s*\}',
        condition.group(1),
    )


def test_writer_statement_names_exactly_the_roles_that_write_encrypted_groups():
    """Current AWS guidance has callers of PutLogEvents on a CMK-encrypted
    group carry KMS permissions through kms:ViaService. Grant it to the exact
    writer roles (never "*"), through the key policy: roles do not depend on
    the key, so there is no cycle."""
    writer = _writer_statement().replace("values(aws_iam_role.siem)[*].arn", "aws_iam_role.siem[*].arn")
    roles = set(re.findall(r"aws_iam_role\.(\w+)(?:\[\*\])?\.arn", writer))
    assert roles == set(LAMBDA_WRITERS.values()) | {APIGW_WRITER_ROLE}
    # Every principal is a named role ARN reference: nothing else under Principal.
    principal = re.search(r"Principal\s*=\s*\{(.*?)\}\s*\n", writer, re.S)
    assert principal, "the writer statement has a Principal"
    assert re.sub(r"aws_iam_role\.\w+(?:\[\*\])?\.arn|AWS|concat|[\s=,\[\]()]", "", principal.group(1)) == ""
    assert not re.search(r'"\*"', principal.group(1))
    assert "NotPrincipal" not in writer
    assert re.search(r'Effect\s*=\s*"Allow"', writer)

    actions = set(re.findall(r'"(kms:[A-Za-z*]+)"', re.search(r"Action\s*=\s*\[(.*?)\]", writer, re.S).group(1)))
    assert actions == {"kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"}
    assert re.search(r'Resource\s*=\s*"\*"', writer)
    assert re.search(
        r'StringEquals\s*=\s*\{\s*"kms:ViaService"\s*=\s*"logs\.\$\{var\.aws_region\}\.amazonaws\.com"\s*\}',
        writer,
    ), "the writer grant is usable only through CloudWatch Logs"


def test_each_lambda_writer_role_really_is_that_functions_execution_role():
    clean = _clean()
    for group, role in LAMBDA_WRITERS.items():
        function = next(
            block(text, "aws_lambda_function", group)
            for text in clean.values()
            if re.search(rf'resource\s+"aws_lambda_function"\s+"{group}"', text)
        )
        assert re.search(rf"\brole\s*=\s*aws_iam_role\.{role}(?:\[0\]|\[each\.key\])?\.arn", function), (
            f"{group} runs as {role}"
        )


def test_slack_access_is_written_with_the_account_apigateway_cloudwatch_role():
    account = block(_clean()["api_gateway.tf"], "aws_api_gateway_account", "main")
    assert f"cloudwatch_role_arn = aws_iam_role.{APIGW_WRITER_ROLE}.arn" in account


def test_key_policy_statements_allow_named_principals_only():
    for statement in _statements():
        assert re.search(r'Effect\s*=\s*"Allow"', statement)
        assert not re.search(r'(AWS|Service)\s*=\s*"\*"', statement)
        assert "NotPrincipal" not in statement


def _iam_kms_statements() -> list[tuple[str, str]]:
    """(filename, statement text) for every policy statement that carries a
    ``kms:`` action, outside the logs key's own (resource) policy. Also
    asserts no ``kms:`` text sits anywhere the scan could not see (a
    ``data "aws_iam_policy_document"`` statement, a template), which would
    otherwise make the checks below pass vacuously."""
    found = []
    for filename, text in _clean().items():
        if filename == "logs.tf":
            text = text.replace(_key_block(), "")
        in_statements = 0
        for marker in re.finditer(r"Statement\s*=\s*\[", text):
            for statement in policy_statements(text[marker.start() :]):
                count = len(re.findall(r'"kms:', statement))
                if count:
                    found.append((filename, statement))
                    in_statements += count
        assert len(re.findall(r'"kms:', text)) == in_statements, (
            f"{filename}: a kms: action sits outside a jsonencode Statement list the scan reads"
        )
    for template in (TERRAFORM_DIR / "templates").iterdir():
        assert "kms:" not in template.read_text(), f"{template.name}: kms: action in a template"
    return found


def test_every_iam_kms_statement_names_specific_keys_never_star():
    """A kms: grant on Resource "*" in an identity policy is itself an Acme
    finding. A scoped grant on a named key (including kms:Decrypt on
    aws_kms_key.logs.arn) is fine."""
    statements = _iam_kms_statements()
    assert statements, "the repo has IAM kms statements (the assertion-key Sign/Verify grants); the scan found none"
    for filename, statement in statements:
        if re.search(r'Effect\s*=\s*"Deny"', statement):
            # A Deny on "*" restricts access, so it is not the finding this test guards against. The only ones are
            # cab-ci-plan's kms:Decrypt Denies (oci_lane.tf, ci_iam.tf), each conditioned on the parameter ARN.
            assert filename in {"oci_lane.tf", "ci_iam.tf"} and "PARAMETER_ARN" in statement, (
                f"{filename}: unexpected kms Deny"
            )
            continue
        resource = re.search(r"Resource\s*=\s*(.*)", statement, re.S)
        assert resource, f"{filename}: kms statement without a Resource"
        assert '"*"' not in resource.group(1), f'{filename}: kms action on Resource "*"'
        assert re.search(r"aws_kms_key\.\w+\.arn", resource.group(1)), f"{filename}: kms action without a named key ARN"
        assert "NotResource" not in statement
        assert not re.search(r'"kms:\*"', statement), f"{filename}: kms:* in an identity policy"


def test_every_log_group_is_encrypted_or_a_pinned_unconfirmed_exception():
    declared: dict[str, str] = {}
    for text in _clean().values():
        for name in re.findall(r'resource\s+"aws_cloudwatch_log_group"\s+"(\w+)"', text):
            declared[name] = block(text, "aws_cloudwatch_log_group", name)

    assert set(declared) == ENCRYPTED | VENDED_UNCONFIRMED, "a new log group must be classified in this test"

    for name in ENCRYPTED:
        assert re.search(rf"kms_key_id\s*=\s*{re.escape(KEY_REF)}\b", declared[name]), f"{name} references the key"
    for name in VENDED_UNCONFIRMED:
        assert "kms_key_id" not in declared[name], f"{name}: vended-logs delivery to a CMK group is unconfirmed"
    for name in WAF_GROUPS:
        assert re.search(r'name\s*=\s*"aws-waf-logs-', declared[name])


def test_only_waf_log_groups_use_the_waf_prefix():
    prefixed = set()
    for text in _clean().values():
        for name in re.findall(r'resource\s+"aws_cloudwatch_log_group"\s+"(\w+)"', text):
            if re.search(r'name\s*=\s*"aws-waf-logs-', block(text, "aws_cloudwatch_log_group", name)):
                prefixed.add(name)
    assert prefixed == WAF_GROUPS


def test_the_key_is_not_count_gated():
    """The count-gated GitHub groups reference the key unconditionally."""
    assert not re.search(r"(?m)^\s*(count|for_each)\s*=", _key_block())


def test_no_module_block_was_added():
    for path in sorted(TERRAFORM_DIR.glob("*.tf")):
        assert not re.search(r"(?m)^\s*module\s+\"", no_comments(path.read_text())), path.name
