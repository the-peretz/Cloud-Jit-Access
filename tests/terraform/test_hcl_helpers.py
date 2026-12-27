"""The two rules every HCL assertion in this package follows, pinned.

Both were bought with defects, recorded in
tests/terraform/test_github_jit_deploy.py's docstring:

  * COMMENTS ARE STRIPPED FIRST. Four occurrences in one build of a test
    passing on the configuration's own prose -- the most recent inside the
    test written to prevent it.
  * EVERY PER-RESOURCE SEARCH IS BOUNDED TO THE RESOURCE BLOCK. An
    unbounded grep finds a neighbouring function's assignment and calls it
    this one's.

These helpers are now shared, so the rules are pinned here once rather than
re-argued in each consumer.
"""

import pytest

from tests.terraform._hcl import block, env_names, no_comments, policy_statements, variable_block

SAMPLE = """
resource "aws_lambda_function" "alpha" {
  function_name = "alpha"
  # This comment mentions BETA_ONLY_VARIABLE at length.
  environment {
    variables = {
      ALPHA_TABLE = aws_dynamodb_table.alpha.name
    }
  }
}

resource "aws_lambda_function" "beta" {
  function_name = "beta"
  environment {
    variables = {
      BETA_ONLY_VARIABLE = "yes"
    }
  }
}
"""

VARIABLE_SAMPLE = """
variable "flag_one" {
  description = <<-EOT
    Mentions the word variable and a brace { in prose, and the next
    variable's name, flag_two, by name -- none of that should confuse
    where this block ends.
  EOT
  type        = bool
  default     = false
}

variable "flag_two" {
  type    = bool
  default = true
}
"""


def test_comments_are_stripped():
    assert "BETA_ONLY_VARIABLE" not in no_comments(SAMPLE.split('resource "aws_lambda_function" "beta"')[0])


def test_a_block_stops_at_the_next_resource():
    alpha = block(SAMPLE, "aws_lambda_function", "alpha")

    assert "ALPHA_TABLE" in alpha
    assert 'function_name = "beta"' not in alpha


def test_a_missing_resource_raises_rather_than_returning_empty():
    """An empty string would make every membership assertion against it
    fail with a confusing message, and every NOT-membership assertion pass
    vacuously. The second is the dangerous one."""
    with pytest.raises(AssertionError, match="not found"):
        block(SAMPLE, "aws_lambda_function", "gamma")


def test_env_names_parses_assignments_not_substrings():
    """A name inside a VALUE (or inside a longer identifier) is not an
    assignment. ALPHA_TABLE is assigned; aws_dynamodb_table.alpha.name is
    not a variable name."""
    names = env_names(SAMPLE, "alpha")

    assert names == {"ALPHA_TABLE"}


def test_variable_block_survives_a_heredoc_description_and_stops_at_the_next_variable():
    """A heredoc description mentioning a brace and the next variable's name
    in prose (which legitimately survives -- heredoc bodies are not
    comments) must not shift where this variable's own block is judged to
    end: flag_one's own default must be found, and flag_two's `default =
    true` (its own, distinct assignment) must not leak into flag_one's
    block -- the same class of defect ``block()``'s own heredoc tests guard
    against for resources."""
    flag_one = variable_block(VARIABLE_SAMPLE, "flag_one")

    assert "default     = false" in flag_one
    assert "default = true" not in flag_one


def test_a_missing_variable_raises_rather_than_returning_empty():
    with pytest.raises(AssertionError, match="not found"):
        variable_block(VARIABLE_SAMPLE, "flag_three")


def test_hash_inside_a_string_literal_survives_comment_stripping():
    """RULE 1's quote-aware form: a '#' inside a double-quoted HCL string is
    not a comment marker. outputs.tf has a real example: description =
    "... (exists only after apply #2)". A quote-blind strip would truncate
    the string at the '#'."""
    hcl = 'description = "a#b"\n'

    assert no_comments(hcl).strip() == 'description = "a#b"'


def test_a_trailing_hash_comment_is_still_removed():
    hcl = "x = 1 # c\n"

    assert no_comments(hcl).strip() == "x = 1"


# ---------------------------------------------------------------------------
# block()'s brace counting is quote- and heredoc-aware. Fix round 1: a
# quote-blind counter closes a resource's block early at a bare '}' that is
# actually string content (e.g. route_key = "ANY /{proxy+}", a real line in
# api_v1.tf, or a regex character class like "{7,}" in variables.tf), and
# every downstream `assert X not in block` then passes VACUOUSLY on a
# silently truncated body -- worse than a crash.
# ---------------------------------------------------------------------------

BRACE_IN_STRING_SAMPLE = """
resource "aws_apigatewayv2_route" "proxy" {
  route_key = "ANY /{proxy+}"
  target    = "integrations/abc"
}

resource "aws_apigatewayv2_route" "next" {
  route_key = "ANY /next"
}
"""

#: A LONE, unmatched '}' inside a string -- the genuinely discriminating case.
#: A balanced "{proxy+}" happens to return the naive counter to the right
#: depth anyway (both braces are seen and cancel out); a lone '}' with no
#: preceding '{' in the same string is what actually drives the counter to
#: depth 0 early and silently truncates the block before "other".
UNMATCHED_BRACE_IN_STRING_SAMPLE = """
resource "aws_iam_role_policy" "y" {
  weird = "a}b"
  other = "ok"
}

resource "aws_iam_role_policy" "z" {
  other = "unrelated"
}
"""

HEREDOC_SAMPLE = """
resource "terraform_data" "guard" {
  lifecycle {
    precondition {
      error_message = <<-EOT
        some text with { and } inside
        more braces }}}{{{
      EOT
    }
  }
}

resource "aws_lambda_function" "other" {
  function_name = "other"
}
"""

#: The plain (non-dash) heredoc form. HCL requires its closing marker at
#: column 0 (only ``<<-EOT`` allows an indented terminator); this is the
#: other of the two forms the coordinator's finding named.
PLAIN_HEREDOC_SAMPLE = """
resource "aws_x" "y" {
  msg = <<EOT
line with { and }
EOT
}

resource "aws_x" "z" {
  other = "unrelated"
}
"""


def test_a_brace_inside_a_string_literal_does_not_truncate_the_block():
    """A balanced '{'/'}' pair fully inside a string (no interpolation) must
    not be counted as HCL structure -- a real case from api_v1.tf."""
    proxy = block(BRACE_IN_STRING_SAMPLE, "aws_apigatewayv2_route", "proxy")

    assert 'route_key = "ANY /{proxy+}"' in proxy
    assert "target" in proxy
    assert "next" not in proxy


def test_an_unbalanced_brace_inside_a_string_literal_does_not_truncate_the_block():
    """THE case a quote-blind counter gets wrong. A balanced in-string pair
    like "{proxy+}" happens to return a naive counter to the right depth
    anyway; a LONE '}' with no preceding '{' in the same string (e.g. a
    stray value like "a}b") drives a naive counter to depth 0 immediately
    and silently truncates the block -- 'other' is dropped, and no
    exception is raised to signal it."""
    y = block(UNMATCHED_BRACE_IN_STRING_SAMPLE, "aws_iam_role_policy", "y")

    assert 'weird = "a}b"' in y
    assert "other" in y
    assert "unrelated" not in y


def test_a_heredoc_containing_braces_is_spanned_correctly():
    """The heredoc body's braces (an unrelated count of '{' and '}') must
    not be read as HCL structure, and the block must still reach its own
    real closing brace -- not the heredoc terminator, and not a brace
    inside the heredoc body."""
    guard = block(HEREDOC_SAMPLE, "terraform_data", "guard")

    assert "precondition" in guard
    assert "some text with { and } inside" in guard
    assert "other" not in guard


def test_a_plain_heredoc_terminator_is_recognised_too():
    """The dash-form (``<<-EOT``) and plain form (``<<EOT``) both appear in
    the HCL spec; only the dash form allows an indented terminator, so this
    fixture's ``EOT`` sits at column 0, as plain heredocs require."""
    y = block(PLAIN_HEREDOC_SAMPLE, "aws_x", "y")

    assert "line with { and }" in y
    assert "unrelated" not in y


def test_an_unterminated_block_raises_rather_than_returning_truncated_text():
    """A block whose closing brace never comes (a malformed fixture, or a
    scanner bug that miscounts) must raise, not silently hand back whatever
    text happened to be seen before running off the end."""
    unterminated = """
resource "aws_x" "y" {
  a = 1
"""
    with pytest.raises(AssertionError, match="unterminated"):
        block(unterminated, "aws_x", "y")


POLICY_SAMPLE = """  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:Scan"]
        Resource = [aws_dynamodb_table.a.arn]
      },
      {
          Effect   = "Allow"
          Action   = ["execute-api:Invoke"]
          Resource = ["${aws_api_gateway_rest_api.x.execution_arn}/*/*"]
      },
    ]
  })
"""


def test_policy_statements_splits_by_brace_depth_not_indentation():
    """The second statement is indented differently from the first on
    purpose: a split on a literal indentation prefix returns one merged chunk
    and every downstream `assert action in statement` then reads a
    NEIGHBOURING statement's actions and passes."""
    statements = policy_statements(POLICY_SAMPLE)

    assert len(statements) == 2, statements
    assert '"dynamodb:Scan"' in statements[0]
    assert '"execute-api:Invoke"' not in statements[0]
    assert '"execute-api:Invoke"' in statements[1]


def test_policy_statements_does_not_close_a_statement_on_a_quoted_brace():
    """The ARN glob's `${...}` interpolation braces are real HCL and balance;
    a quote-blind counter would still end the statement early and hand back a
    truncated body."""
    statements = policy_statements(POLICY_SAMPLE)

    assert "execution_arn}/*/*" in statements[1]


def test_policy_statements_raises_when_there_is_no_statement_list():
    """Returning [] would make every `no statement grants X` assertion in
    this package pass vacuously on a policy shape the scanner cannot read."""
    with pytest.raises(AssertionError, match="Statement"):
        policy_statements('  policy = jsonencode({ Version = "2012-10-17" })')
