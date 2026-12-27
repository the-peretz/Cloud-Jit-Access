"""Terraform/provider contract for access-key provider partitions.

This is an allowlist over house text scans, not a general HCL evaluator. Any
new Terraform expression or placement must be reviewed and added explicitly.
"""

import json
import re

import pytest

from src.config import TABLE_DEFAULTS
from src.core.provider_catalog import (
    access_key_entries,
    agent_vend_hub_role_env_name,
    users_table_logical_name,
)
from src.services.providers.partition_probe import grant_probe_env_names, vend_probe_env_names
from tests.terraform._hcl import (
    TERRAFORM_DIR,
    all_tf_text,
    block,
    env_block,
    env_names,
    function_block,
    no_comments,
    policy_statements,
    tf_text,
    variable_block,
)


PARTITION_ENTRIES = access_key_entries()
FUNCTIONS = {
    "main": ("lambda.tf", "main"),
    "api": ("api_v1.tf", "api"),
    "grant_worker": ("grant_worker.tf", "grant_worker"),
    "revoke": ("lambda.tf", "revoke"),
    "agent_vend": ("agent_vending.tf", "agent_vend"),
}
POLICIES = {
    "grant_worker_aws_partitions": "grant_worker_exec",
    "revoke_aws_partitions": "revoke_exec",
    "agent_vend_aws_partitions": "agent_vend_exec",
    "lambda_exec_aws_partitions": "lambda_exec",
    "api_aws_partitions": "api_role",
}
CATALOG_FLAG_ASSIGNMENTS = tuple((entry, function_key) for entry in PARTITION_ENTRIES for function_key in FUNCTIONS)
CATALOG_ENV_ASSIGNMENTS = tuple(
    (entry, function_key, env_name)
    for entry in PARTITION_ENTRIES
    for function_key, names in (
        ("grant_worker", grant_probe_env_names(entry)),
        ("revoke", grant_probe_env_names(entry)),
        ("agent_vend", vend_probe_env_names(entry)),
    )
    for env_name in names
)


def _flag_env_name(entry):
    return f"FLAG_{entry.flag.upper().replace('.', '_')}" if entry.flag else None


def _flag_variable_name(entry):
    return f"flag_{entry.flag.replace('.', '_')}" if entry.flag else None


def _table_name(entry):
    logical = users_table_logical_name(entry)
    assert logical in TABLE_DEFAULTS, f"checklist: src/config.py TABLE_DEFAULTS names the {entry.id} table {logical}"
    return TABLE_DEFAULTS[logical]


def _users_table_env_name(entry):
    return f"{entry.key.upper()}_USERS_TABLE"


def _parameter_path(entry, env_name):
    prefix = f"SSM_{entry.key.upper()}_"
    suffix = env_name.removeprefix(prefix).lower().replace("_", "-")
    return f"/cloud-access-bot/{entry.id}/{suffix}"


def _parameter_arn(entry, env_name):
    return f"arn:aws:ssm:${{var.aws_region}}:${{var.aws_account_id}}:parameter{_parameter_path(entry, env_name)}"


def _parameter_arns(entry, names):
    return [_parameter_arn(entry, name) for name in names]


def _env_value(function_key, name):
    filename, function = FUNCTIONS[function_key]
    match = re.search(rf"^\s*{re.escape(name)}\s*=\s*(.+?)\s*$", env_block(tf_text(filename), function), re.M)
    assert match, f"checklist: {function_key} environment assigns {name}"
    return match.group(1)


def _balanced(text, start, opening="{", closing="}"):
    depth = 0
    quoted = False
    for index in range(start, len(text)):
        char = text[index]
        if char == '"' and (index == 0 or text[index - 1] != "\\"):
            quoted = not quoted
        elif not quoted and char == opening:
            depth += 1
        elif not quoted and char == closing:
            depth -= 1
            if depth == 0:
                return text[start + 1 : index]
    raise AssertionError(f"checklist: unterminated {opening}{closing} expression")


def _local_blocks(text):
    clean = no_comments(text)
    for match in re.finditer(r"\blocals\s*\{", clean):
        yield _balanced(clean, match.end() - 1)


def _local_body(local_name):
    for filename, text in all_tf_text().items():
        for locals_body in _local_blocks(text):
            match = re.search(rf"(?m)^\s*{re.escape(local_name)}\s*=\s*", locals_body)
            if match:
                expression = locals_body[match.end() :]
                if expression.lstrip().startswith("["):
                    start = expression.index("[")
                    inner = _balanced(expression, start, "[", "]")
                    end = start + len(inner) + 2
                    trailing = expression[end:].split("\n", 1)[0]
                    assert not trailing.strip(), (
                        f"checklist: {filename}:local.{local_name} has no expression after its literal list"
                    )
                    return filename, "[" + inner + "]"
                return filename, expression.split("\n", 1)[0]
    raise AssertionError(f"checklist: local.{local_name} is defined")


def _expected_locals(entry):
    expected = {}
    all_names = []
    for text in all_tf_text().values():
        for locals_body in _local_blocks(text):
            all_names.extend(re.findall(r"(?m)^\s*(aws_partition_[A-Za-z0-9_]+)\s*=", locals_body))
    for kind, probe_names in (
        ("grant", grant_probe_env_names(entry)),
        ("vend", vend_probe_env_names(entry)),
    ):
        target = _parameter_arns(entry, probe_names)
        matching = []
        for local_name in dict.fromkeys(all_names):
            filename, expression = _local_body(local_name)
            values = re.findall(r'"([^"\n]*)"', expression)
            if values == target:
                matching.append(local_name)
        fallback = f"aws_partition_{entry.key.removeprefix('aws_')}_{kind}_ssm_parameter_arns"
        expected[matching[0] if matching else fallback] = probe_names
    return expected


def _local_paths(entry, local_name):
    filename, expression = _local_body(local_name)
    quoted = re.findall(r'"([^"\n]*)"', expression)
    residue = re.sub(r'"[^"\n]*"|[\[\],\s]', "", expression)
    assert not residue and expression.lstrip().startswith("["), (
        f"checklist: {filename}:local.{local_name} is a literal list"
    )
    expected_names = _expected_locals(entry)[local_name]
    expected = _parameter_arns(entry, expected_names)
    assert quoted == expected, f"checklist: {entry.id} local.{local_name} equals its probe parameter ARN list"
    return expected


def _action_list(statement):
    match = re.search(r"\bAction\s*=\s*(.+?)(?=\n\s*[A-Za-z][A-Za-z0-9_]*\s*=|$)", statement, re.S)
    assert match, "checklist: policy statement has an Action"
    expression = match.group(1)
    actions = re.findall(r'"([^"\n]+)"', expression)
    residue = re.sub(r'"[^"\n]*"|[\[\],\s]', "", expression)
    assert actions and not residue, f"checklist: Action is a literal list, unsupported expression {residue!r}"
    return actions


def _resource_list(statement, entry):
    match = re.search(r"\bResource\s*=\s*(.+?)(?=\n\s*[A-Za-z][A-Za-z0-9_]*\s*=|$)", statement, re.S)
    assert match, "checklist: policy statement has a Resource"
    expression = match.group(1).strip()
    local = re.fullmatch(r"local\.([A-Za-z0-9_]+)", expression)
    if local:
        name = local.group(1)
        assert name in _expected_locals(entry), f"checklist: {entry.id} Resource local {name} is its partition local"
        return _local_paths(entry, name)
    table = re.fullmatch(r"\[\s*aws_dynamodb_table\.([A-Za-z0-9_]+)\.arn\s*\]", expression)
    if table:
        expected_name = users_table_logical_name(entry)
        assert table.group(1) == expected_name, f"checklist: Resource targets {entry.id} users table"
        return [f"aws_dynamodb_table.{expected_name}.arn"]
    raise AssertionError(f"checklist: Resource is an exact local or users-table reference: {expression}")


def _policy_body(filename, policy_name):
    text = no_comments(tf_text(filename))
    return block(text, "aws_iam_role_policy", policy_name)


def _role_and_statements(filename, policy_name, expected_role):
    body = _policy_body(filename, policy_name)
    role = re.search(r"\brole\s*=\s*aws_iam_role\.([A-Za-z0-9_]+)\.id\b", body)
    assert role and role.group(1) == expected_role, (
        f"checklist: {filename}:{policy_name} attaches to aws_iam_role.{expected_role}"
    )
    return body, policy_statements(body)


def _expected_policy_shapes(entry, policy_name):
    table = f"aws_dynamodb_table.{users_table_logical_name(entry)}.arn"
    grant_arns = _parameter_arns(entry, grant_probe_env_names(entry))
    vend_arns = _parameter_arns(entry, vend_probe_env_names(entry))
    ssm_actions = [("ssm:GetParameter",), ("ssm:GetParameters",)]
    if policy_name == "grant_worker_aws_partitions":
        return [(actions, grant_arns) for actions in ssm_actions] + [(("dynamodb:GetItem",), [table])]
    if policy_name == "revoke_aws_partitions":
        return [(actions, grant_arns) for actions in ssm_actions] + [
            (
                (
                    "dynamodb:GetItem",
                    "dynamodb:PutItem",
                    "dynamodb:UpdateItem",
                    "dynamodb:DeleteItem",
                    "dynamodb:Query",
                    "dynamodb:Scan",
                    "dynamodb:BatchWriteItem",
                ),
                [table],
            )
        ]
    if policy_name == "agent_vend_aws_partitions":
        return [(actions, vend_arns) for actions in ssm_actions]
    if policy_name == "lambda_exec_aws_partitions":
        return [
            (
                (
                    "dynamodb:GetItem",
                    "dynamodb:PutItem",
                    "dynamodb:UpdateItem",
                    "dynamodb:DeleteItem",
                    "dynamodb:Query",
                    "dynamodb:Scan",
                    "dynamodb:BatchWriteItem",
                ),
                [table],
            )
        ]
    if policy_name == "api_aws_partitions":
        return [(("dynamodb:GetItem",), [table])]
    raise AssertionError(f"checklist: {policy_name} is a named partition policy")


def _assert_exact_policy(entry, filename, policy_name, expected_role):
    _, statements = _role_and_statements(filename, policy_name, expected_role)
    actual = []
    for statement in statements:
        resource_match = re.search(r"\bResource\s*=\s*(.+?)(?=\n\s*[A-Za-z][A-Za-z0-9_]*\s*=|$)", statement, re.S)
        assert resource_match, "checklist: policy statement has a Resource"
        expression = resource_match.group(1).strip()
        owner = None
        local = re.fullmatch(r"local\.([A-Za-z0-9_]+)", expression)
        if local:
            for candidate in PARTITION_ENTRIES:
                if local.group(1) in _expected_locals(candidate):
                    owner = candidate
                    break
        else:
            table = re.fullmatch(r"\[\s*aws_dynamodb_table\.([A-Za-z0-9_]+)\.arn\s*\]", expression)
            if table:
                owner = next(
                    (
                        candidate
                        for candidate in PARTITION_ENTRIES
                        if users_table_logical_name(candidate) == table.group(1)
                    ),
                    None,
                )
        assert owner is not None, f"checklist: {entry.id} {policy_name} Resource resolves to one catalog entry"
        actual.append((owner.id, tuple(sorted(_action_list(statement))), _resource_list(statement, owner)))
    expected = _expected_policy_shapes(entry, policy_name)
    actual_for_entry = [(actions, resources) for provider_id, actions, resources in actual if provider_id == entry.id]
    expected = [(tuple(sorted(actions)), resources) for actions, resources in expected]
    assert sorted(actual_for_entry) == sorted(expected), (
        f"checklist: {entry.id} {filename}:{policy_name} has the exact action and Resource shape for {expected_role}"
    )


def _token_patterns(entry):
    """Material markers for one entry; patterns are intentionally specific."""
    key_upper = entry.key.upper()
    names = set(grant_probe_env_names(entry)) | set(vend_probe_env_names(entry))
    names |= {
        _flag_env_name(entry),
        _users_table_env_name(entry),
        agent_vend_hub_role_env_name(entry),
    }
    names.discard(None)
    exact = {
        entry.id: re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(entry.id)}(?![A-Za-z0-9_-])"),
        entry.key: re.compile(rf"(?<![A-Za-z0-9_]){re.escape(entry.key)}(?![A-Za-z0-9_])"),
        f"/cloud-access-bot/{entry.id}/": re.compile(re.escape(f"/cloud-access-bot/{entry.id}/")),
        f"aws_dynamodb_table.{users_table_logical_name(entry)}": re.compile(
            rf"\baws_dynamodb_table\.{re.escape(users_table_logical_name(entry))}\b"
        ),
        f"arn:{entry.partition}:": re.compile(rf"\barn:{re.escape(entry.partition)}:"),
        _table_name(entry): re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(_table_name(entry))}(?![A-Za-z0-9_-])"),
    }
    for name in names:
        exact[name] = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])")
    exact[f"SSM_{key_upper}_*"] = re.compile(rf"\bSSM_{re.escape(key_upper)}_[A-Z0-9_]+\b")
    exact[f"var.{entry.key}_*"] = re.compile(rf"\bvar\.{re.escape(entry.key)}_[A-Za-z0-9_]+\b")
    exact["local.aws_partition_*"] = re.compile(r"\blocal\.aws_partition_[A-Za-z0-9_]+\b")
    exact[f"var.flag_provider_{entry.key}"] = re.compile(rf"\bvar\.flag_provider_{re.escape(entry.key)}\b")
    return exact


def _allowed_regions(filename, clean, entry):
    """Return exact spans where this entry's derived material is permitted."""
    regions = []

    def add(label, start, end, permitted):
        regions.append((label, start, end, permitted))

    if filename == "seed.tf" and entry.key == "aws_gov":
        body = variable_block(clean, "initial_accounts")
        validation = re.search(r"(?m)^\s*validation\s*\{", body)
        assert validation, "checklist: initial_accounts has ID validation"
        condition = _balanced(body, validation.end() - 1)
        assignment = re.search(r'(?m)^[ \t]*(aws-gov)[ \t]*=[ \t]*"\^\[0-9\]\{12\}\$"[ \t]*$', condition)
        assert assignment, "checklist: initial_accounts requires twelve digits for GovCloud"
        start = clean.index(body) + validation.end() + assignment.start(1)
        add("initial_accounts GovCloud ID validation", start, start + len(assignment.group(1)), True)

    for variable_name in (f"flag_provider_{entry.key}", f"{entry.key}_agent_vend_hub_role_arn"):
        match = re.search(rf'variable\s+"{re.escape(variable_name)}"\s*\{{', clean)
        if match:
            body = variable_block(clean, variable_name)
            add(f'variable "{variable_name}"', match.start(), match.start() + len(body) + len(match.group(0)) + 1, True)
    for local_name in _expected_locals(entry):
        assignment = re.search(rf"(?m)^\s*{re.escape(local_name)}\s*=\s*", clean)
        if assignment:
            value_start = assignment.end()
            list_start = clean.find("[", value_start)
            assert list_start >= value_start, f"checklist: local.{local_name} is defined as a literal list"
            list_end = list_start + len(_balanced(clean, list_start, "[", "]")) + 2
            add(f"locals.{local_name}", assignment.start(), list_end, True)
    table_name = users_table_logical_name(entry)
    match = re.search(rf'resource\s+"aws_dynamodb_table"\s+"{re.escape(table_name)}"\s*\{{', clean)
    if match:
        body = block(clean, "aws_dynamodb_table", table_name)
        add(
            f'resource "aws_dynamodb_table" "{table_name}"',
            match.start(),
            match.start() + len(match.group(0)) + len(body) + 1,
            True,
        )
    for key, (tf_filename, function_name) in FUNCTIONS.items():
        if filename != tf_filename:
            continue
        function = function_block(clean, function_name)
        function_match = re.search(rf'resource\s+"aws_lambda_function"\s+"{re.escape(function_name)}"\s*\{{', clean)
        assert function_match, f"checklist: {filename} has function {function_name}"
        function_start = function_match.end()
        allowed_names = set()
        if entry.flag:
            allowed_names.add(_flag_env_name(entry))
        if key in ("grant_worker", "revoke"):
            allowed_names.update(grant_probe_env_names(entry))
            allowed_names.add(_users_table_env_name(entry))
        elif key == "agent_vend":
            allowed_names.update(vend_probe_env_names(entry))
            allowed_names.add(agent_vend_hub_role_env_name(entry))
        elif key in ("main", "api"):
            allowed_names.add(_users_table_env_name(entry))
        for line_match in re.finditer(r"(?m)^\s*([A-Z][A-Z0-9_]*)\s*=.*$", function):
            if line_match.group(1) in allowed_names:
                add(
                    f"{filename}:{function_name} env {line_match.group(1)}",
                    function_start + line_match.start(),
                    function_start + line_match.end(),
                    True,
                )
    # This pre-existing boundary flag assignment is the sixth environment
    # change pinned by Task 14 ruling 29; its manifest has no partition probe.
    if filename == "trusted_authority.tf" and entry.flag:
        function_name = "slack_boundary"
        function = function_block(clean, function_name)
        function_match = re.search(r'resource\s+"aws_lambda_function"\s+"slack_boundary"\s*\{', clean)
        assert function_match, "checklist: trusted_authority.tf has slack_boundary"
        assignment = re.search(rf"(?m)^\s*{re.escape(_flag_env_name(entry))}\s*=.*$", function)
        if assignment:
            add(
                "trusted_authority.tf:slack_boundary env " + _flag_env_name(entry),
                function_match.end() + assignment.start(),
                function_match.end() + assignment.end(),
                True,
            )
    # F3 account-search projection (spec section 9): the only two aws-gov spans in alarms.tf. The
    # written filter's pattern carries the literal provider token; the heartbeat's count carries the
    # provider's flag. Attribute spans only, so nothing else in those blocks may name the provider.
    if filename == "alarms.tf" and entry.key == "aws_gov":
        for resource_type, resource_name, attribute in (
            ("aws_cloudwatch_log_metric_filter", "picker_projection_written_aws_gov", "pattern"),
            ("aws_cloudwatch_metric_alarm", "picker_projection_heartbeat_aws_gov", "count"),
        ):
            match = re.search(rf'resource\s+"{resource_type}"\s+"{resource_name}"\s*\{{', clean)
            assert match, f"checklist: alarms.tf has {resource_type}.{resource_name}"
            body = block(clean, resource_type, resource_name)
            attr_match = re.search(rf"(?m)^\s*{attribute}\s*=.*$", body)
            assert attr_match, f"checklist: {resource_name} has {attribute}"
            add(
                f"{resource_type}.{resource_name} {attribute}",
                match.end() + attr_match.start(),
                match.end() + attr_match.end(),
                True,
            )
    for policy_name, expected_role in POLICIES.items():
        if filename not in {"grant_worker.tf", "agent_vending.tf", "iam.tf"}:
            continue
        if policy_name == "grant_worker_aws_partitions" or policy_name == "revoke_aws_partitions":
            policy_file = "grant_worker.tf"
        elif policy_name == "agent_vend_aws_partitions":
            policy_file = "agent_vending.tf"
        else:
            policy_file = "iam.tf"
        if filename != policy_file:
            continue
        match = re.search(rf'resource\s+"aws_iam_role_policy"\s+"{re.escape(policy_name)}"\s*\{{', clean)
        if match:
            body = block(clean, "aws_iam_role_policy", policy_name)
            add(
                f'resource "aws_iam_role_policy" "{policy_name}" ({expected_role})',
                match.start(),
                match.start() + len(match.group(0)) + len(body) + 1,
                True,
            )
    return regions


def test_partition_material_appears_only_in_catalog_allowlisted_blocks():
    for filename, raw in all_tf_text().items():
        clean = no_comments(raw)
        for entry in PARTITION_ENTRIES:
            regions = _allowed_regions(filename, clean, entry)
            for token, pattern in _token_patterns(entry).items():
                for match in pattern.finditer(clean):
                    containing = [label for label, start, end, _ in regions if start <= match.start() < end]
                    assert containing, (
                        f"checklist: {filename} partition token {token!r} is outside an allowlisted block"
                    )


@pytest.mark.parametrize("entry", PARTITION_ENTRIES, ids=lambda entry: entry.id)
def test_catalog_entry_has_partition_flag_variable(entry):
    if not entry.flag:
        return
    variable_name = _flag_variable_name(entry)
    body = variable_block(tf_text("variables.tf"), variable_name)
    assert re.search(r"type\s*=\s*bool", body), f"checklist: {entry.id} flag variable {variable_name} is bool"
    assert re.search(r"default\s*=\s*false", body), (
        f"checklist: {entry.id} flag variable {variable_name} defaults false"
    )


@pytest.mark.parametrize(
    "entry,function_key",
    CATALOG_FLAG_ASSIGNMENTS,
    ids=[f"{entry.id}-{function}" for entry, function in CATALOG_FLAG_ASSIGNMENTS],
)
def test_catalog_entry_has_flag_env_line(entry, function_key):
    filename, function = FUNCTIONS[function_key]
    name = _flag_env_name(entry)
    assert name in env_names(tf_text(filename), function), f"checklist: {entry.id} {function_key} assigns {name}"


@pytest.mark.parametrize(
    "entry,function_key,name",
    CATALOG_ENV_ASSIGNMENTS,
    ids=[f"{entry.id}-{function}-{name}" for entry, function, name in CATALOG_ENV_ASSIGNMENTS],
)
def test_catalog_entry_has_each_ssm_env_line(entry, function_key, name):
    assert _env_value(function_key, name) == json.dumps(_parameter_path(entry, name)), (
        f"checklist: {entry.id} {function_key} maps {name} to its catalog SSM path"
    )


@pytest.mark.parametrize("entry", PARTITION_ENTRIES, ids=lambda entry: entry.id)
def test_catalog_entry_has_vend_hub_role_env_line(entry):
    name = agent_vend_hub_role_env_name(entry)
    assert name in env_names(tf_text("agent_vending.tf"), "agent_vend"), (
        f"checklist: {entry.id} vend assigns hub role env {name}"
    )


@pytest.mark.parametrize("entry", PARTITION_ENTRIES, ids=lambda entry: entry.id)
def test_catalog_entry_has_partition_locals(entry):
    for local_name, names in _expected_locals(entry).items():
        actual = _local_paths(entry, local_name)
        assert actual == _parameter_arns(entry, names), f"checklist: {entry.id} local.{local_name} has its probe ARNs"


@pytest.mark.parametrize(
    "entry,policy_name,role",
    [(entry, name, role) for entry in PARTITION_ENTRIES for name, role in POLICIES.items()],
    ids=[f"{entry.id}-{name}" for entry in PARTITION_ENTRIES for name in POLICIES],
)
def test_partition_policy_has_exact_role_action_and_resource_shape(entry, policy_name, role):
    filename = (
        "grant_worker.tf"
        if policy_name.startswith(("grant_worker", "revoke"))
        else "agent_vending.tf"
        if policy_name.startswith("agent_vend")
        else "iam.tf"
    )
    _assert_exact_policy(entry, filename, policy_name, role)


@pytest.mark.parametrize("entry", PARTITION_ENTRIES, ids=lambda entry: entry.id)
def test_catalog_entry_has_users_table(entry):
    logical = users_table_logical_name(entry)
    table_body = ""
    for text in all_tf_text().values():
        if re.search(rf'resource\s+"aws_dynamodb_table"\s+"{re.escape(logical)}"\s*\{{', no_comments(text)):
            table_body = block(no_comments(text), "aws_dynamodb_table", logical)
            break
    expected_name = _table_name(entry)
    assert table_body, f"checklist: {entry.id} users table aws_dynamodb_table.{logical} exists"
    assert re.search(rf'name\s*=\s*"{re.escape(expected_name)}"', table_body), (
        f"checklist: {entry.id} users table name is {expected_name}"
    )
    assert re.search(r'hash_key\s*=\s*"email"', table_body), f"checklist: {entry.id} users table hash key is email"
    commercial_tables = []
    for text in all_tf_text().values():
        clean = no_comments(text)
        for match in re.finditer(r'resource\s+"aws_dynamodb_table"\s+"([^\"]+)"\s*\{', clean):
            if match.group(1).endswith("_users") and match.group(1) != logical:
                commercial_tables.append(block(clean, "aws_dynamodb_table", match.group(1)))
    assert commercial_tables, "checklist: an existing provider users table exposes its billing mode"
    baseline_modes = [re.search(r'billing_mode\s*=\s*"([^"]+)"', body) for body in commercial_tables]
    baseline_modes = [match.group(1) for match in baseline_modes if match]
    actual_mode = re.search(r'billing_mode\s*=\s*"([^"]+)"', table_body)
    assert actual_mode and actual_mode.group(1) in baseline_modes, (
        f"checklist: {entry.id} users table billing matches existing users table"
    )
    assert re.search(r'attribute\s*\{\s*name\s*=\s*"email"\s*type\s*=\s*"S"', table_body), (
        f"checklist: {entry.id} users table has email string attribute"
    )


@pytest.mark.parametrize("entry", PARTITION_ENTRIES, ids=lambda entry: entry.id)
def test_catalog_entry_has_external_id_env_and_hub_variable(entry):
    external_id_name = vend_probe_env_names(entry)[-1]
    assert external_id_name in env_names(tf_text("agent_vending.tf"), "agent_vend"), (
        f"checklist: {entry.id} vend assigns ExternalId probe env {external_id_name}"
    )
    variable_name = f"{entry.key}_agent_vend_hub_role_arn"
    body = variable_block(tf_text("variables.tf"), variable_name)
    assert re.search(r"type\s*=\s*string", body), f"checklist: {entry.id} hub role variable is string"
    assert re.search(r'default\s*=\s*""', body), f"checklist: {entry.id} hub role variable defaults empty string"
    assert re.search(rf"var\.{re.escape(variable_name)}", body), f"checklist: {entry.id} hub variable validates itself"
    assert f"arn:{entry.partition}:" in body, f"checklist: {entry.id} hub variable validates its partition"


@pytest.mark.parametrize("entry", PARTITION_ENTRIES, ids=lambda entry: entry.id)
@pytest.mark.parametrize("function_key", ["main", "api", "grant_worker", "revoke"])
def test_catalog_entry_users_table_env_line(entry, function_key):
    filename, function = FUNCTIONS[function_key]
    name = _users_table_env_name(entry)
    assert name in env_names(tf_text(filename), function), f"checklist: {entry.id} {function_key} assigns {name}"


def test_partition_ssm_arn_never_shares_a_statement_with_another_resource():
    for entry in PARTITION_ENTRIES:
        for policy_name, role in POLICIES.items():
            filename = (
                "grant_worker.tf"
                if policy_name.startswith(("grant_worker", "revoke"))
                else "agent_vending.tf"
                if policy_name.startswith("agent_vend")
                else "iam.tf"
            )
            _assert_exact_policy(entry, filename, policy_name, role)


def test_partition_resources_live_only_in_partition_policies():
    # Ruling 23 is a body-reference check, so interpolated table ARNs count too.
    for entry in PARTITION_ENTRIES:
        tokens = (
            f"aws_dynamodb_table.{users_table_logical_name(entry)}",
            "local.aws_partition_",
            f"/cloud-access-bot/{entry.id}/",
        )
        for filename, raw in all_tf_text().items():
            clean = no_comments(raw)
            for resource_type in ("aws_iam_role_policy", "aws_iam_policy"):
                for match in re.finditer(rf'resource\s+"{resource_type}"\s+"([^"]+)"\s*\{{', clean):
                    name = match.group(1)
                    body = block(clean, resource_type, name)
                    if any(token in body for token in tokens):
                        assert name.endswith("_aws_partitions"), (
                            f"checklist: {filename}:{name} keeps {entry.id} resources in partition policies"
                        )


def test_public_partition_policies_use_only_dynamodb_item_actions_on_users_table():
    for entry in PARTITION_ENTRIES:
        for policy_name, role in (("lambda_exec_aws_partitions", "lambda_exec"), ("api_aws_partitions", "api_role")):
            _assert_exact_policy(entry, "iam.tf", policy_name, role)


def _variable_value(name):
    """A root variable's effective literal value: terraform.tfvars, else its default."""
    tfvars = no_comments(tf_text("terraform.tfvars.example"))
    assigned = re.search(rf'(?m)^\s*{re.escape(name)}\s*=\s*"([^"\n]*)"\s*$', tfvars)
    if assigned:
        return assigned.group(1)
    default = re.search(r'default\s*=\s*"([^"\n]*)"', variable_block(tf_text("variables.tf"), name))
    return default.group(1) if default else None


def _substitute_vars(value):
    """Expand ${var.X}; None when any other interpolation remains."""
    for variable in re.findall(r"\$\{var\.([A-Za-z0-9_]+)\}", value):
        resolved = _variable_value(variable)
        if resolved is None:
            return None
        value = value.replace(f"${{var.{variable}}}", resolved)
    return None if "${" in value else value


def _iam_role_names():
    """Every aws_iam_role resource with each physical name its `name =` can take."""
    names = {}
    for text in all_tf_text().values():
        clean = no_comments(text)
        for match in re.finditer(r'resource\s+"aws_iam_role"\s+"([^"]+)"\s*\{', clean):
            role = match.group(1)
            assignment = re.search(r"(?m)^\s*name\s*=\s*(.+?)\s*$", block(clean, "aws_iam_role", role))
            candidates = set()
            if assignment:
                expression = assignment.group(1)
                local = re.fullmatch(r"local\.([A-Za-z0-9_]+)", expression)
                if local:
                    expression = _local_body(local.group(1))[1]
                # Each quoted string and bare var is one candidate, so every branch of a conditional counts.
                for quoted, variable in re.findall(r'"((?:[^"\\\n]|\\.)*)"|\bvar\.([A-Za-z0-9_]+)', expression):
                    value = _substitute_vars(quoted) if not variable else _variable_value(variable)
                    if value:
                        candidates.add(value)
            names[role] = candidates
    return names


def _attributed_role(label, expression, role_names):
    """The aws_iam_role a `role =` expression names; anything unrecognised fails, never skips."""
    reference = re.fullmatch(r"aws_iam_role\.([A-Za-z0-9_]+)(?:\[[^\]]+\])?\.(?:id|name|arn)", expression)
    if reference:
        assert reference.group(1) in role_names, f"checklist: {label} role = {expression} names a declared aws_iam_role"
        return reference.group(1)
    literal = re.fullmatch(r'"([^"\n]*)"', expression)
    if literal:
        value = _substitute_vars(literal.group(1))
        owners = [role for role, names in role_names.items() if value is not None and value in names]
        assert len(owners) == 1, (
            f"checklist: {label} literal role = {expression} matches the name of exactly one aws_iam_role"
        )
        return owners[0]
    pytest.fail(f"checklist: {label} role = {expression} is attributable to an aws_iam_role")


_STRING = r'"(?:[^"\\\n]|\\.)*"'
_REFERENCE = r"[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*|\[[0-9]+\])+"
_LOCAL_DEPTH_LIMIT = 16
_RESOURCE = re.compile(r"\bResource\s*=\s*(.+?)(?=\n\s*[A-Za-z][A-Za-z0-9_]*\s*=|$)", re.S)


def _expression_at(text, start):
    """One HCL expression from ``start`` through the newline ending it outside brackets, strings and ``${}``."""
    heredoc = re.match(r"<<-?([A-Za-z_][A-Za-z0-9_]*)[^\n]*\n", text[start:])
    if heredoc:
        end = re.search(rf"(?m)^\s*{re.escape(heredoc.group(1))}\s*$", text[start + heredoc.end() :])
        assert end, f"checklist: heredoc {heredoc.group(1)} is terminated"
        return text[start : start + heredoc.end() + end.end()]
    stack = [["code", 0]]
    index = start
    while index < len(text):
        char = text[index]
        context = stack[-1]
        if context[0] == "string":
            if char == "\\":
                index += 1
            elif char == '"':
                stack.pop()
            elif char in "$%" and text[index + 1 : index + 2] == "{":
                stack.append(["interpolation", 0])
                index += 1
        elif char == '"':
            stack.append(["string", 0])
        elif char in "([{":
            context[1] += 1
        elif char in ")]}":
            if context[0] == "interpolation" and context[1] == 0:
                stack.pop()
            else:
                context[1] -= 1
        elif char == "\n" and len(stack) == 1 and context[1] <= 0:
            return text[start:index]
        index += 1
    return text[start:]


def _top_level(body):
    """A block body's depth-0 ``name = expr`` attributes and ``name ... { }`` nested blocks, in source order."""
    attributes = []
    blocks = []
    index = 0
    while index < len(body):
        line_end = body.find("\n", index)
        line_end = len(body) if line_end == -1 else line_end
        attribute = re.match(r"[ \t]*([A-Za-z_][A-Za-z0-9_-]*)[ \t]*=(?!=)[ \t]*", body[index:line_end])
        nested = re.match(
            r'[ \t]*([A-Za-z_][A-Za-z0-9_-]*)(?:[ \t]+(?:"[^"\n]*"|[A-Za-z0-9_-]+))*[ \t]*\{', body[index:]
        )
        if attribute:
            expression = _expression_at(body, index + attribute.end())
            attributes.append((attribute.group(1), expression.strip()))
            index += attribute.end() + len(expression) + 1
        elif nested:
            content = _expression_at(body, index + nested.end() - 1)
            blocks.append((nested.group(1), content.strip()[1:-1]))
            index += nested.end() - 1 + len(content) + 1
        else:
            index = line_end + 1
    return attributes, blocks


def _locals_index():
    """Every ``locals {}`` attribute in the root module: name -> [(file, expression)]."""
    index = {}
    for filename, text in all_tf_text().items():
        for locals_body in _local_blocks(text):
            for name, expression in _top_level(locals_body)[0]:
                index.setdefault(name, []).append((filename, expression))
    return index


def _unresolvable(expression):
    """Why a local is not plain string literals and references, or None when it is."""
    if expression.startswith("<<"):
        return "a heredoc"
    residue = re.sub(_REFERENCE, "", re.sub(_STRING, '""', expression))
    if re.search(r"\bfor\b", residue):
        return "a for expression"
    if "?" in residue:
        return "a conditional"
    if re.search(r"[A-Za-z0-9_]\s*\(", residue):
        return "a function call"
    if re.sub(r'""|[\[\],\s]', "", residue):
        return f"unsupported syntax {residue.strip()!r}"
    for literal in re.findall(_STRING, expression):
        if "%{" in literal:
            return "a template directive"
        for interpolation in re.findall(r"\$\{([^{}]*)\}", literal):
            if not re.fullmatch(rf"\s*{_REFERENCE}\s*", interpolation):
                return f"the interpolation ${{{interpolation}}}"
    return None


def _expand_locals(label, text, seen=()):
    """``text`` with every ``local.X`` replaced by X's resolved contents; an unresolvable local fails by name."""

    def resolve(match):
        name = match.group(1)
        assert name not in seen and len(seen) < _LOCAL_DEPTH_LIMIT, (
            f"checklist: {label} Resource local.{name} resolves without a cycle within {_LOCAL_DEPTH_LIMIT} hops"
        )
        definitions = _locals_index().get(name, [])
        assert len(definitions) == 1, f"checklist: {label} Resource local.{name} is defined exactly once"
        filename, expression = definitions[0]
        reason = _unresolvable(expression)
        assert reason is None, (
            f"checklist: {label} Resource local.{name} ({filename}) must be plain string literals and "
            f"references so this contract can inspect it, not {reason}"
        )
        return _expand_locals(label, expression, (*seen, name))

    def splice(match):
        # "${local.X}" inside a literal: a string-valued X contributes its characters, not a quoted string.
        resolved = resolve(match).strip()
        return resolved[1:-1] if re.fullmatch(_STRING, resolved) else "${" + resolved + "}"

    text = re.sub(r"\$\{\s*local\.([A-Za-z0-9_]+)\s*\}", splice, text)
    return re.sub(r"\blocal\.([A-Za-z0-9_]+)", resolve, text)


def _policy_attribute(label, body):
    policies = [expression for name, expression in _top_level(body)[0] if name == "policy"]
    assert len(policies) == 1, f"checklist: {label} declares exactly one policy ="
    return policies[0]


def _public_policy_statements(label, policy):
    """(Resource as written, Resource with locals resolved, actions) per statement of a jsonencode or heredoc policy."""
    if policy.startswith("jsonencode("):
        statements = []
        for statement in policy_statements(policy):
            resource = _RESOURCE.search(statement)
            assert resource, f"checklist: {label} statement declares a Resource"
            raw = resource.group(1).strip()
            statements.append((raw, _expand_locals(label, raw), _action_list(statement)))
        return statements
    assert policy.startswith("<<"), f"checklist: {label} policy is jsonencode(...) or a heredoc"
    document = policy.split("\n", 1)[1].rsplit("\n", 1)[0]

    document = _expand_locals(label, document)
    document = re.sub(rf"\$\{{\s*({_REFERENCE})\s*\}}", r"\1", document)
    assert "${" not in document and "%{" not in document, f"checklist: {label} heredoc interpolations are references"
    try:
        parsed = json.loads(document)
    except json.JSONDecodeError as error:
        pytest.fail(f"checklist: {label} heredoc policy is JSON ({error})")
    statements = parsed.get("Statement")
    statements = [statements] if isinstance(statements, dict) else statements
    assert isinstance(statements, list) and statements, f"checklist: {label} heredoc policy has statements"
    result = []
    for statement in statements:
        assert "Resource" in statement and "Action" in statement, (
            f"checklist: {label} statement has Action and Resource"
        )
        actions = statement["Action"] if isinstance(statement["Action"], list) else [statement["Action"]]
        result.append(("heredoc Resource", json.dumps(statement["Resource"]), actions))
    return result


def _ssm_parameter_names():
    names = {}
    for text in all_tf_text().values():
        clean = no_comments(text)
        for match in re.finditer(r'resource\s+"aws_ssm_parameter"\s+"([^"]+)"\s*\{', clean):
            names[match.group(1)] = " ".join(re.findall(_STRING, block(clean, "aws_ssm_parameter", match.group(1))))
    return names


def _public_item_actions(entry):
    return {
        action
        for policy_name in ("lambda_exec_aws_partitions", "api_aws_partitions")
        for actions, _ in _expected_policy_shapes(entry, policy_name)
        for action in actions
        if action.startswith("dynamodb:")
    }


def _assert_public_policy(label, role, body, policy):
    assert "cloud-access-bot/" not in body, (
        f"checklist: {label} gives no cloud-access-bot parameter access to public role {role}"
    )
    ssm_parameters = _ssm_parameter_names()
    for raw, resources, actions in _public_policy_statements(label, policy):
        assert not any(action.lower().startswith("ssm:") for action in actions), (
            f"checklist: {label} policy on public role {role} contains no ssm:* actions"
        )
        assert "cloud-access-bot/" not in resources, (
            f"checklist: {label} gives no cloud-access-bot parameter access to public role {role}: {raw} resolves to {resources!r}"
        )
        with_vars = re.sub(
            r"\$\{var\.([A-Za-z0-9_]+)\}", lambda m: _variable_value(m.group(1)) or m.group(0), resources
        )
        assert not re.search(r"parameter/+cloud-access-bot\b", with_vars), (
            f"checklist: {label} gives no cloud-access-bot parameter access to public role {role}: {raw} resolves to {with_vars!r}"
        )
        for parameter in re.findall(r"\baws_ssm_parameter\.([A-Za-z0-9_-]+)", resources):
            assert "cloud-access-bot/" not in ssm_parameters.get(parameter, "cloud-access-bot/"), (
                f"checklist: {label} gives no cloud-access-bot parameter access to public role {role} via "
                f"aws_ssm_parameter.{parameter}"
            )
        for entry in PARTITION_ENTRIES:
            logical = users_table_logical_name(entry)
            if (
                re.search(rf"\baws_dynamodb_table\.{re.escape(logical)}\b", resources)
                or _table_name(entry) in resources
            ):
                assert set(actions) <= _public_item_actions(entry), (
                    f"checklist: {label} gives public role {role} only DynamoDB item actions on {entry.id} {logical}"
                )


def test_public_roles_have_no_cloud_access_bot_parameter_policy():
    public_roles = {"lambda_exec", "api_role"}
    role_names = _iam_role_names()
    managed = {}
    for filename, raw in all_tf_text().items():
        text = no_comments(raw)
        for match in re.finditer(r'resource\s+"aws_iam_policy"\s+"([^\"]+)"\s*\{', text):
            managed[match.group(1)] = (
                f"{filename}:aws_iam_policy.{match.group(1)}",
                block(text, "aws_iam_policy", match.group(1)),
            )
    public_policies = []
    for filename, raw in all_tf_text().items():
        text = no_comments(raw)
        for match in re.finditer(r'resource\s+"aws_iam_role_policy"\s+"([^\"]+)"\s*\{', text):
            name = match.group(1)
            body = block(text, "aws_iam_role_policy", name)
            label = f"{filename}:aws_iam_role_policy.{name}"
            assignment = re.search(r"(?m)^\s*role\s*=\s*(.+?)\s*$", body)
            assert assignment, f"checklist: {label} declares role ="
            role = _attributed_role(label, assignment.group(1), role_names)
            if role in public_roles:
                public_policies.append((label, role, body))
        for resource_type, key in (("aws_iam_role_policy_attachment", "role"), ("aws_iam_policy_attachment", "roles")):
            for match in re.finditer(rf'resource\s+"{resource_type}"\s+"([^\"]+)"\s*\{{', text):
                name = match.group(1)
                body = block(text, resource_type, name)
                label = f"{filename}:{resource_type}.{name}"
                assignment = re.search(rf"(?m)^\s*{key}\s*=\s*", body)
                if key == "role":
                    assert assignment, f"checklist: {label} declares role ="
                    attached = {_attributed_role(label, _expression_at(body, assignment.end()).strip(), role_names)}
                else:
                    attached = set()
                    if assignment:
                        assert body[assignment.end() :].startswith("["), f"checklist: {label} roles = is a literal list"
                        elements = re.findall(r'"[^"\n]*"|[^,\s\[\]]+', _balanced(body, assignment.end(), "[", "]"))
                        attached = {_attributed_role(label, element, role_names) for element in elements}
                policy = re.search(r"policy_arn\s*=\s*aws_iam_policy\.([A-Za-z0-9_]+)\.(?:arn|id)\b", body)
                if policy and attached & public_roles:
                    assert policy.group(1) in managed, f"checklist: {label} attaches a declared aws_iam_policy"
                    managed_label, managed_body = managed[policy.group(1)]
                    for role in attached & public_roles:
                        public_policies.append((f"{label} -> {managed_label}", role, managed_body))
        for match in re.finditer(r'resource\s+"aws_iam_role"\s+"([^\"]+)"\s*\{', text):
            role = match.group(1)
            if role not in public_roles:
                continue
            body = block(text, "aws_iam_role", role)
            assert "cloud-access-bot/" not in body, (
                f"checklist: {filename}:{role} inline policies give no cloud-access-bot parameter access"
            )
            for block_name, inline in _top_level(body)[1]:
                if block_name == "inline_policy":
                    public_policies.append((f"{filename}:aws_iam_role.{role} inline_policy", role, inline))
    for label, role, body in public_policies:
        _assert_public_policy(label, role, body, _policy_attribute(label, body))


def test_no_assume_role_to_noncommercial_partition_anywhere():
    for filename, raw in all_tf_text().items():
        text = no_comments(raw)
        for resource_type in ("aws_iam_role_policy", "aws_iam_policy"):
            for match in re.finditer(rf'resource\s+"{resource_type}"\s+"([^"]+)"\s*\{{', text):
                policy_name = match.group(1)
                body = block(text, resource_type, policy_name)
                for statement in policy_statements(body):
                    actions = [action.lower() for action in _action_list(statement)]
                    if not any(action.startswith("sts:assume") or action == "sts:*" for action in actions):
                        continue
                    resource_match = re.search(
                        r"\bResource\s*=\s*(.+?)(?=\n\s*[A-Za-z][A-Za-z0-9_]*\s*=|$)", statement, re.S
                    )
                    assert resource_match, f"checklist: {filename}:{policy_name} AssumeRole statement has Resource"
                    resources = resource_match.group(1)
                    assert not re.search(
                        r"arn:aws-(?:us-gov|cn):|arn:aws\*:|var\.aws_[a-z0-9_]+_agent_vend_hub_role_arn",
                        resources,
                    ), f"checklist: {filename}:{policy_name} has no AssumeRole target outside commercial AWS"


def test_no_module_block_anywhere_under_terraform():
    # Every scan here reads only root-module .tf files, so a module's own files are invisible to it.
    for path in sorted(TERRAFORM_DIR.rglob("*.tf")):
        if ".terraform" in path.relative_to(TERRAFORM_DIR).parts:
            continue
        match = re.search(r'(?m)^\s*module\s+"?([A-Za-z0-9_-]+)"?\s*\{', no_comments(path.read_text()))
        assert not match, (
            f"checklist: {path.relative_to(TERRAFORM_DIR)} declares module {match.group(1)!r}: a module would hide "
            "partition material from this contract, so extend the contract to scan module sources before adding one"
        )


def test_no_for_expression_or_merge_of_for_in_any_lambda_environment():
    for filename, raw in all_tf_text().items():
        clean = no_comments(raw)
        for match in re.finditer(r'resource\s+"aws_lambda_function"\s+"([^"]+)"\s*\{', clean):
            name = match.group(1)
            body = block(clean, "aws_lambda_function", name)
            environment = re.search(r"environment\s*\{", body)
            if not environment:
                continue
            env_body = _balanced(body, environment.end() - 1)
            assert not re.search(r"\bfor\s+\w+\s+in\s+", env_body), (
                f"checklist: {filename}:{name} environment has no for-expression"
            )
            assert not re.search(r"merge\s*\([^)]*\bfor\s+\w+\s+in\s+", env_body, re.S), (
                f"checklist: {filename}:{name} environment has no merge of for-expression"
            )


@pytest.mark.parametrize("entry", PARTITION_ENTRIES, ids=lambda entry: entry.id)
def test_manifest_required_env_matches_contract(entry):
    from src.api.handler import MANIFEST as api_manifest
    from src.app import MANIFEST as main_manifest
    from src.app_grant_worker import MANIFEST as grant_manifest
    from src.app_revoke import MANIFEST as revoke_manifest
    from src.app_vend import MANIFEST as vend_manifest

    grant_names = set(grant_probe_env_names(entry))
    vend_names = set(vend_probe_env_names(entry))
    table_names = {_users_table_env_name(item) for item in PARTITION_ENTRIES}
    table_name = _users_table_env_name(entry)
    assert set(grant_manifest.required_env) & (grant_names | vend_names | table_names) == grant_names, (
        f"checklist: {entry.id} grant_worker required_env matches ruling 26 exactly"
    )
    assert set(revoke_manifest.required_env) & (grant_names | vend_names | {table_name}) == grant_names | {
        table_name
    }, f"checklist: {entry.id} revoke required_env matches ruling 26 exactly"
    assert set(vend_manifest.required_env) & (grant_names | vend_names | {table_name}) == vend_names, (
        f"checklist: {entry.id} vend required_env matches ruling 26 exactly"
    )
    prefix = f"SSM_{entry.key.upper()}_"
    assert (
        not any(name.startswith(prefix) for name in main_manifest.required_env)
        and table_name not in main_manifest.required_env
    ), f"checklist: main manifest has none of the {entry.id} SSM names or users table env"
    assert (
        not any(name.startswith(prefix) for name in api_manifest.required_env)
        and table_name not in api_manifest.required_env
    ), f"checklist: api manifest has none of the {entry.id} SSM names or users table env"
    assert agent_vend_hub_role_env_name(entry) not in vend_manifest.required_env, (
        f"checklist: {entry.id} optional hub role ARN is not required"
    )


@pytest.mark.parametrize("entry", PARTITION_ENTRIES, ids=lambda entry: entry.id)
def test_main_and_api_use_literal_catalog_table_names(entry):
    for key in ("main", "api"):
        assert _env_value(key, _users_table_env_name(entry)) == json.dumps(_table_name(entry)), (
            f"checklist: {key} pins {entry.id} table name literally"
        )
