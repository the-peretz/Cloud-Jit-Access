"""The web boundary's split, asserted in IAM rather than promised in prose.

The application-level guarantees (no bearer fallback, assertion binding) are
covered in tests/security/. These pin the half that AWS enforces: which role
can reach the JumpCloud secret, which can write the token table, which can
MINT an assertion, and where the gateway actually sends a request.
"""

from pathlib import Path

TERRAFORM_DIR = Path(__file__).parents[2] / "infrastructure" / "terraform"


def _tf(name: str) -> str:
    return (TERRAFORM_DIR / name).read_text()


def _all_tf() -> str:
    return "\n".join(path.read_text() for path in sorted(TERRAFORM_DIR.glob("*.tf")))


def _api_policy() -> str:
    """Just the general API role's inline policy.

    Scoped deliberately: iam.tf also declares the SLACK/revoke worker role,
    which legitimately reaches oauth_tokens for the SCIM de-provision sweep.
    Matching the whole file would either miss the real grant or fail on an
    unrelated one -- and matching prose would pass on a comment.
    """
    iam = _tf("iam.tf")
    start = iam.index('resource "aws_iam_role_policy" "api_policy"')
    end = iam.index('resource "aws_iam_role_policy" "api_worker_invoke"')
    return iam[start:end]


def _statements(policy: str) -> str:
    """A policy with every comment line removed.

    A test that matched raw text would pass on a comment SAYING the grant is
    gone while the grant itself remained -- exactly the shape a reviewer
    mutates to check.
    """
    return "\n".join(line for line in policy.splitlines() if not line.strip().startswith("#"))


# ---------------------------------------------------------------------------
# 1. The gateway sends web traffic to the boundary, not to the general API
# ---------------------------------------------------------------------------


def test_the_http_api_integration_targets_the_boundary():
    """Since the 2026-09-10 recovery (release-engineering Plan 1 Task 4) this
    targets the boundary's OWN `live` alias, not the bare boundary function --
    still the boundary, never the general API's alias. Uses `.arn`, not
    `.invoke_arn`: HTTP API (v2) IntegrationUri on AWS is the bare alias ARN,
    unlike the REST API's apigateway-path invoke form."""
    api = _tf("api_v1.tf")

    assert "integration_uri        = aws_lambda_alias.slack_boundary_live.arn" in api, (
        "the HTTP API must integrate with the boundary, not the general API alias"
    )
    assert "integration_uri        = aws_lambda_alias.api_live.invoke_arn" not in api


def test_every_http_api_route_still_targets_that_one_integration():
    """All five routes share one integration, so repointing it moves them all.

    Pinned explicitly because the brief requires EVERY route accepting a human
    token to move -- including the read routes and MCP. If a future route were
    added with its own integration, this catches it.
    """
    api = _tf("api_v1.tf")
    route_blocks = api.count('resource "aws_apigatewayv2_route"')
    targeted = api.count('target    = "integrations/${aws_apigatewayv2_integration.api_v1.id}"')

    assert route_blocks == 5, f"expected 5 HTTP API routes, found {route_blocks}"
    assert targeted == route_blocks, "a route targets an integration other than api_v1"


def test_the_boundary_may_be_invoked_by_the_http_api():
    """Task 6's permission is REST-only; the HTTP API needs its own."""
    all_tf = _all_tf()

    assert "aws_apigatewayv2_api.api_v1.execution_arn" in all_tf, (
        "no lambda permission lets the HTTP API invoke the boundary"
    )


def test_the_boundary_may_invoke_the_general_api_alias():
    authority = _tf("trusted_authority.tf")

    assert "API_LAMBDA_ALIAS_ARN" in authority
    assert "lambda:InvokeFunction" in authority


# ---------------------------------------------------------------------------
# 2. The JumpCloud secret moved
# ---------------------------------------------------------------------------


def test_the_general_api_no_longer_reads_the_jumpcloud_broker_secret():
    """The credential that completes a login for ANY human.

    A process holding it can be anyone. Denying it in IAM is what makes
    "the general API cannot mint a session" a property AWS enforces rather
    than one the application promises.
    """
    statements = _statements(_api_policy())
    api_env = _statements(_tf("api_v1.tf"))

    assert "local.broker_secret_arn" not in statements, (
        "the general API role can still read the JumpCloud client secret"
    )
    assert "SSM_JUMPCLOUD_BROKER_CLIENT_SECRET" not in api_env, (
        "the general API still has the broker secret wired into its environment"
    )


def test_the_boundary_reads_the_jumpcloud_broker_secret_instead():
    authority = _tf("trusted_authority.tf")

    assert "local.broker_secret_arn" in authority
    assert "SSM_JUMPCLOUD_BROKER_CLIENT_SECRET" in authority


# ---------------------------------------------------------------------------
# 3. The token table moved
# ---------------------------------------------------------------------------


def test_the_general_api_can_no_longer_write_the_oauth_token_table():
    """Writing it means writing a session row naming anyone, then
    authenticating against it. That is a complete identity forgery, and no
    application-level check inside that process can prevent it."""
    oauth_writes = [
        line
        for line in _statements(_api_policy()).splitlines()
        if "aws_dynamodb_table.oauth_tokens.arn" in line or "aws_dynamodb_table.oauth_flows.arn" in line
    ]

    assert oauth_writes == [], f"the general API role still reaches the OAuth tables: {oauth_writes}"


def test_the_boundary_owns_the_oauth_tables():
    authority = _tf("trusted_authority.tf")

    for table in ("oauth_clients", "oauth_flows", "oauth_tokens"):
        assert f"aws_dynamodb_table.{table}.arn" in authority, f"boundary cannot reach {table}"


# ---------------------------------------------------------------------------
# 4. Sign versus verify -- the asymmetry the assertion rests on
# ---------------------------------------------------------------------------


def test_the_web_assertion_key_is_asymmetric_sign_verify():
    """Symmetric would hand verification and forgery to the same role."""
    authority = _tf("trusted_authority.tf")
    block = authority[authority.index('resource "aws_kms_key" "web_assertion"') :][:900]

    assert 'key_usage                = "SIGN_VERIFY"' in block
    assert 'customer_master_key_spec = "ECC_NIST_P256"' in block


def test_the_web_key_is_separate_from_the_slack_key():
    """Different schemas, different audiences, different blast radius. One
    key serving both would make each name lie about what it protects."""
    authority = _tf("trusted_authority.tf")

    assert 'resource "aws_kms_key" "slack_assertion"' in authority
    assert 'resource "aws_kms_key" "web_assertion"' in authority


def test_only_the_boundary_may_sign_a_web_assertion():
    authority = _tf("trusted_authority.tf")
    boundary_policy = authority[authority.index('resource "aws_iam_role_policy" "slack_boundary_exec"') :]

    assert "kms:Sign" in boundary_policy
    assert "aws_kms_key.web_assertion.arn" in boundary_policy


def test_the_general_api_may_verify_a_web_assertion_but_never_sign_one():
    """The whole reason an assertion is worth anything: forging one needs a
    permission AWS refuses this role."""
    statements = _statements(_api_policy())

    assert "aws_kms_key.web_assertion.arn" in statements, "the general API cannot verify the assertion at all"
    signing = [line for line in statements.splitlines() if "kms:Sign" in line]
    assert signing == [], f"the general API role can MINT an assertion: {signing}"


def test_the_general_api_knows_which_key_to_verify_against():
    api = _tf("api_v1.tf")

    assert "WEB_ASSERTION_KEY_ID" in api


# ---------------------------------------------------------------------------
# 5. The timeout envelope, asserted as inequalities rather than magic numbers
# ---------------------------------------------------------------------------


def _lambda_timeout(tf: str, resource: str) -> int:
    import re

    block = tf.split(f'resource "aws_lambda_function" "{resource}"', maxsplit=1)[1].split("\nresource ", maxsplit=1)[0]
    match = re.search(r"^\s*timeout\s*=\s*(\d+)", block, re.MULTILINE)
    assert match, f"no timeout on aws_lambda_function.{resource}"
    return int(match.group(1))


def _gateway_integration_timeout_ms() -> int:
    import re

    block = (
        _tf("api_v1.tf")
        .split('resource "aws_apigatewayv2_integration" "api_v1"', maxsplit=1)[1]
        .split("\nresource ", maxsplit=1)[0]
    )
    match = re.search(r"^\s*timeout_milliseconds\s*=\s*(\d+)", block, re.MULTILINE)
    assert match, "no timeout_milliseconds on the api_v1 integration"
    return int(match.group(1))


def test_the_boundary_outlives_the_api_it_now_wraps():
    """The boundary SYNCHRONOUSLY WRAPS the API, so its ceiling must exceed
    the API's or every slow web request dies at the boundary instead of
    completing -- a regression the moment this is deployed.

    Asserted as an inequality against the values actually in the files, so it
    keeps holding if either number is retuned.
    """
    boundary_timeout = _lambda_timeout(_tf("trusted_authority.tf"), "slack_boundary")
    api_timeout = _lambda_timeout(_tf("api_v1.tf"), "api")

    assert boundary_timeout > api_timeout, (
        f"boundary timeout {boundary_timeout}s must exceed the API's {api_timeout}s: "
        "it now waits on that function synchronously"
    )


def test_the_boundary_answers_before_the_gateway_stops_listening():
    """The boundary's own read budget must expire INSIDE the gateway's window,
    so a slow request gets our 504 rather than a bodyless 502 after Lambda
    killed the function."""
    from src import app_identity_boundary as boundary

    gateway_seconds = _gateway_integration_timeout_ms() / 1000
    web_budget = boundary.INVOKE_CONNECT_TIMEOUT_SECONDS + boundary.WEB_INVOKE_READ_TIMEOUT_SECONDS
    boundary_timeout = _lambda_timeout(_tf("trusted_authority.tf"), "slack_boundary")

    assert web_budget < gateway_seconds, (
        f"web invoke budget {web_budget}s must expire before the gateway's {gateway_seconds}s"
    )
    assert gateway_seconds < boundary_timeout, (
        f"the gateway's {gateway_seconds}s must expire before Lambda kills the boundary at {boundary_timeout}s"
    )


def test_the_slack_path_keeps_the_envelope_the_old_ceiling_enforced():
    """Raising the function ceiling must not widen the Slack budget.

    The old timeout = 10 bounded how long a hung Slack forward held its
    concurrency slot. That property moved to the invoke budget rather than
    being lost when the ceiling rose.
    """
    from src import app_identity_boundary as boundary

    slack_budget = boundary.INVOKE_CONNECT_TIMEOUT_SECONDS + boundary.SLACK_INVOKE_READ_TIMEOUT_SECONDS

    assert slack_budget <= 10, f"Slack invoke budget {slack_budget}s exceeds the previous 10s envelope"
