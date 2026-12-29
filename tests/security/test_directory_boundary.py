"""SCIM provisioning at the trusted boundary, and the deprovision chain intact.

THE REGRESSION THAT WOULD MATTER MOST. Moving SCIM into the boundary changes
which PROCESS runs the provisioning routers. If that move broke deprovisioning,
a departed employee would keep cloud access -- so the tests below drive
``lambda_handler`` end to end and then assert on the thing production actually
consults: ``core.policies``, the eligibility path AWS grants run through.
Asserting that the SCIM row says ``active=false`` would only prove the row was
written; asserting that eligibility DENIES proves the chain still works.

The 28 tests in ``tests/api/scim/test_deprovision_integration.py`` (Task 13)
remain the detailed proof of the sweep itself and pass unchanged. This file
proves the one thing they cannot: that the chain still runs when the request
arrives through the boundary rather than through the general API.

Real objects throughout -- real routers, real store against moto, real token
verification with a real salt+hash credential, real ``core.policies``.
"""

from __future__ import annotations

import json
import urllib.parse

import boto3
import pytest
from moto import mock_aws

USERS_TABLE = "CloudAccess-ScimUsers"
GROUPS_TABLE = "CloudAccess-ScimGroups"
TOKENS_TABLE = "CloudAccess-ScimTokens"
EMAIL_INDEX = "email-index"

EMAIL = "departing@acme.example"


@pytest.fixture
def real_scim_reads(monkeypatch):
    """Undo tests/conftest.py's autouse SCIM stub for this module.

    That fixture patches ``core.policies.get_scim_user_by_email`` to a fixed
    ``{"active": True, "group_ids": []}`` so the thousands of tests that reach
    eligibility incidentally do not each need a directory. Its own docstring
    says tests needing a specific identity should override it -- and these
    tests are exactly that case: the whole point is that a REAL row, written
    by the REAL routers, is what eligibility resolves.

    Without this the deprovision assertions would be vacuous in the worst
    way: eligibility would read empty BEFORE the deactivation too, so
    "access went away" would pass against a boundary that never wrote
    anything.
    """
    from src.core import policies, policy_store

    monkeypatch.setattr(policies, "get_scim_user_by_email", policy_store.get_scim_user_by_email)


@pytest.fixture
def directory(monkeypatch, real_scim_reads):
    """Every SCIM table under moto, plus a REAL provisioning token.

    The token is minted by ``create_scim_token`` rather than hand-built, so
    what the tests present is a credential of exactly the format the IdP
    holds, verified by the real salt+hash path. A hand-built row would let a
    broken verifier pass.
    """
    monkeypatch.setenv("SCIM_USERS_TABLE", USERS_TABLE)
    monkeypatch.setenv("SCIM_GROUPS_TABLE", GROUPS_TABLE)
    monkeypatch.setenv("SCIM_TOKENS_TABLE", TOKENS_TABLE)
    # NOT set here. The whole point of the sweep test below is that this
    # variable must reach the process the way PRODUCTION supplies it -- from
    # the boundary's terraform environment. Injecting it in the fixture is
    # exactly what hid a dead credential sweep for a whole task: 13 tests
    # passed green while terraform omitted the variable entirely.
    monkeypatch.delenv("REVOKE_LAMBDA_NAME", raising=False)

    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")

    from src.services import dynamo

    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=USERS_TABLE,
            KeySchema=[{"AttributeName": "scim_id", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": "scim_id", "AttributeType": "S"},
                {"AttributeName": "email", "AttributeType": "S"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": EMAIL_INDEX,
                    "KeySchema": [{"AttributeName": "email", "KeyType": "HASH"}],
                    "Projection": {"ProjectionType": "ALL"},
                }
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        client.create_table(
            TableName=GROUPS_TABLE,
            KeySchema=[{"AttributeName": "scim_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "scim_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        client.create_table(
            TableName=TOKENS_TABLE,
            KeySchema=[{"AttributeName": "token_id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "token_id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )

        # INSIDE the mock and AFTER the tables exist: dynamo.py caches a
        # module-level boto3 resource, so resetting before entering mock_aws
        # would cache a real-AWS client that every store call then uses. The
        # same ordering tests/api/scim/conftest.py uses, for the same reason.
        dynamo.reset_dynamodb()

        from src.api.scim import store as scim_store
        from src.api.scim.tokens import create_scim_token

        _, wire_token = create_scim_token("alexm")
        # The store generates its own scim_ids, so the group id is READ BACK
        # rather than chosen here -- a hand-picked id would drift from what
        # production writes and the eligibility assertions would compare
        # against a value no code path produces.
        user = scim_store.create_user(user_name=EMAIL, email=EMAIL, active=True)
        group = scim_store.create_group(display_name="Engineering")
        # add_group_member, NOT create_group(member_ids=...): ScimGroup.member_ids
        # is authoritative and ScimUser.group_ids is the derived index the
        # eligibility path reads. Only the membership mutation writes both
        # sides, and seeding just one would leave this fixture describing a
        # state production never produces.
        added = scim_store.add_group_member(group["scim_id"], user["scim_id"])
        assert added is True, "fixture did not establish the membership it asserts on"

        yield {"token": wire_token, "user": user, "group": group}
        dynamo.reset_dynamodb()


def _scim_event(method: str, path: str, *, token: str, body: dict | None = None) -> dict:
    """An HTTP API (payload format 2.0) event, as the gateway delivers one."""
    encoded = json.dumps(body) if body is not None else ""
    return {
        "version": "2.0",
        "rawPath": path,
        "rawQueryString": "",
        "headers": {
            "authorization": f"Bearer {token}",
            "content-type": "application/scim+json",
        },
        "requestContext": {
            # Mangum reads sourceIp/protocol out of requestContext.http, so a
            # minimal stub raises KeyError before any handler runs. Shaped the
            # way API Gateway actually delivers a payload-format-2.0 event.
            "http": {
                "method": method,
                "path": path,
                "protocol": "HTTP/1.1",
                "sourceIp": "203.0.113.10",
                "userAgent": "JumpCloud-SCIM/1.0",
            },
            "requestId": "rq-scim",
            "stage": "$default",
        },
        "body": encoded,
        "isBase64Encoded": False,
    }


def _body(response: dict) -> dict:
    """The decoded response body.

    Mangum base64-encodes any body whose content type it does not consider
    text, and SCIM answers with ``application/scim+json`` -- so a bare
    ``json.loads(response["body"])`` fails on exactly the responses these
    tests care about.
    """
    import base64

    raw = response["body"]
    if response.get("isBase64Encoded"):
        raw = base64.b64decode(raw).decode()
    return json.loads(raw)


def _eligibility_group_ids(email: str):
    """What the AWS eligibility path resolves for this person.

    ``_user_group_ids_strict`` is the function ``core.policies.evaluate_request``
    calls, and ``None`` from it is spec section 4 step 1's DENY: "no active
    SCIM row". This is the production consumer of the ``active`` flag, which
    is why the deprovision assertions below land here rather than on the row.
    """
    from src.core.policies import _user_group_ids_strict

    return _user_group_ids_strict(email)


# ---------------------------------------------------------------------------
# 1. The boundary serves SCIM, authenticating the ORIGINAL credential
# ---------------------------------------------------------------------------


def test_the_boundary_serves_a_scim_read_with_a_valid_token(directory):
    import src.app_identity_boundary as boundary

    response = boundary.lambda_handler(
        _scim_event("GET", f"/scim/v2/Users/{directory['user']['scim_id']}", token=directory["token"]),
        None,
    )

    assert response["statusCode"] == 200
    assert _body(response)["userName"] == EMAIL


def test_a_scim_request_with_no_credential_is_refused_by_the_boundary(directory):
    """Fails CLOSED. ``require_scim_principal`` re-reads the ContextVar, so an
    unauthenticated request never reaches a router's body."""
    import src.app_identity_boundary as boundary

    event = _scim_event("GET", "/scim/v2/Users", token="")
    event["headers"].pop("authorization")

    response = boundary.lambda_handler(event, None)

    assert response["statusCode"] == 401


def test_a_forged_scim_token_is_refused(directory):
    """Real salt+hash verification: a well-shaped guess is not enough."""
    import src.app_identity_boundary as boundary

    token_id = directory["token"].split("_")[1]
    forged = f"scim_{token_id}_{'z' * 43}"

    response = boundary.lambda_handler(_scim_event("GET", "/scim/v2/Users", token=forged), None)

    assert response["statusCode"] == 401


def test_a_revoked_scim_token_stops_provisioning(directory):
    """Token LIFECYCLE, checked at the boundary on every request."""
    import src.app_identity_boundary as boundary

    from src.api.scim.tokens import revoke_scim_token

    token_id = directory["token"].split("_")[1]
    assert revoke_scim_token(token_id, "alexm") is True

    response = boundary.lambda_handler(_scim_event("GET", "/scim/v2/Users", token=directory["token"]), None)

    assert response["statusCode"] == 401


def test_a_human_bearer_cannot_drive_provisioning(directory):
    """A console session is not a provisioning credential.

    ``mat_`` is the human prefix; it must not authenticate here even though
    this process is also the one that authenticates humans for the web surface.
    """
    import src.app_identity_boundary as boundary

    response = boundary.lambda_handler(_scim_event("GET", "/scim/v2/Users", token="mat_deadbeef_secret"), None)

    assert response["statusCode"] == 401


# ---------------------------------------------------------------------------
# 2. DEPROVISIONING STILL WORKS -- asserted on the eligibility path
# ---------------------------------------------------------------------------


def test_deactivating_a_user_through_the_boundary_removes_their_eligibility(directory):
    """The user-facing behaviour, end to end.

    Asserted on ``core.policies``, not on the stored row: the row proves a
    write happened, the eligibility path proves ACCESS actually goes away.
    """
    import src.app_identity_boundary as boundary

    assert _eligibility_group_ids(EMAIL) == {directory["group"]["scim_id"]}

    response = boundary.lambda_handler(
        _scim_event(
            "PATCH",
            f"/scim/v2/Users/{directory['user']['scim_id']}",
            token=directory["token"],
            body={
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{"op": "replace", "path": "active", "value": False}],
            },
        ),
        None,
    )

    assert response["statusCode"] == 200
    assert _body(response)["active"] is False
    assert _eligibility_group_ids(EMAIL) is None, (
        "the user is deactivated but eligibility still resolves -- deprovisioning is broken"
    )


def test_a_deactivated_user_is_denied_by_a_ruleset_that_would_otherwise_allow(directory, monkeypatch):
    """The DENY is reached through the real evaluator, not inferred.

    A ruleset that allows this person's group is installed, so the only reason
    the request can be refused is the deactivation.
    """
    import src.app_identity_boundary as boundary

    from src.core import policies

    ruleset = {
        "version": 1,
        "default_action": "deny",
        "rules": [
            {
                "rule_id": "r1",
                "action": "allow",
                "principal": {"groups": [directory["group"]["scim_id"]]},
                "resource": {"providers": ["aws"], "accounts": ["*"], "permissions": ["*"]},
            }
        ],
    }
    monkeypatch.setattr("src.core.policy_store.get_ruleset", lambda: ruleset)

    allowed = policies.evaluate_request(email=EMAIL, provider="aws", account_id="123456789012", permission="ReadOnly")
    assert allowed.action == "allow", "the fixture ruleset does not allow this person; test is void"

    boundary.lambda_handler(
        _scim_event(
            "PATCH",
            f"/scim/v2/Users/{directory['user']['scim_id']}",
            token=directory["token"],
            body={
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{"op": "replace", "path": "active", "value": False}],
            },
        ),
        None,
    )

    after = policies.evaluate_request(email=EMAIL, provider="aws", account_id="123456789012", permission="ReadOnly")
    assert after.action == "deny"


def test_removing_a_group_membership_through_the_boundary_narrows_eligibility(directory):
    """The other half of the directory: membership, not just activation.

    Driven through the GROUPS endpoint, which is how JumpCloud actually
    removes a member -- ``ScimGroup.member_ids`` is authoritative and
    ``ScimUser.group_ids`` is the derived index. A PATCH of ``groups`` on the
    USER resource is deliberately not supported by the store (it would write
    the derived side without the authoritative one), so driving it that way
    would prove nothing.
    """
    import src.app_identity_boundary as boundary

    assert _eligibility_group_ids(EMAIL) == {directory["group"]["scim_id"]}

    response = boundary.lambda_handler(
        _scim_event(
            "PATCH",
            f"/scim/v2/Groups/{directory['group']['scim_id']}",
            token=directory["token"],
            body={
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [
                    {
                        "op": "remove",
                        "path": f'members[value eq "{directory["user"]["scim_id"]}"]',
                    }
                ],
            },
        ),
        None,
    )

    assert response["statusCode"] == 200
    assert _eligibility_group_ids(EMAIL) == set()


def test_deleting_a_user_through_the_boundary_removes_their_eligibility(directory):
    """JumpCloud's other offboarding shape: DELETE rather than PATCH."""
    import src.app_identity_boundary as boundary

    response = boundary.lambda_handler(
        _scim_event("DELETE", f"/scim/v2/Users/{directory['user']['scim_id']}", token=directory["token"]),
        None,
    )

    assert response["statusCode"] == 204
    assert _eligibility_group_ids(EMAIL) is None


# ---------------------------------------------------------------------------
# 3. The general API no longer serves or authenticates SCIM
# ---------------------------------------------------------------------------


def test_the_general_api_does_not_mount_the_scim_routers():
    """Structural, not a 404 observation.

    Task 7's precedent: the guarantee is that the CODE is not there, so a
    routing change elsewhere cannot quietly re-expose it.

    WALKS THE ROUTERS, not ``app.routes``. FastAPI stores an included router
    as an ``_IncludedRouter`` with no ``.path`` attribute at all, so the
    obvious ``{route.path for route in app.routes}`` sees only the three
    docs routes and ``/mcp`` -- and would report "no SCIM routes" just as
    happily with every SCIM router still mounted. That version of this test
    was written first and passed before the routers were removed, which is
    exactly the class of defect this file's siblings keep finding.
    """
    from src.api.app import create_app

    app = create_app()
    paths: set[str] = set()
    for route in app.routes:
        path = getattr(route, "path", None)
        if isinstance(path, str):
            paths.add(path)
        # FastAPI wraps an included router as _IncludedRouter and keeps the
        # real path operations on .original_router -- that indirection is why
        # the naive walk finds nothing.
        inner = getattr(route, "original_router", None)
        for sub in list(getattr(inner, "routes", ()) or []) + list(getattr(route, "routes", ()) or []):
            sub_path = getattr(sub, "path", None)
            if isinstance(sub_path, str):
                paths.add(sub_path)

    assert len(paths) > 20, (
        f"only found {len(paths)} routes -- the walk is not reaching the included "
        "routers, so any absence it reports is meaningless"
    )
    scim_paths = sorted(path for path in paths if path.startswith("/scim/"))
    assert scim_paths == [], f"the general API still mounts SCIM routes: {scim_paths}"


def test_the_boundary_routes_a_scim_path_to_its_own_app_and_never_forwards(directory):
    """A forwarded provisioning call would reach a process that can no longer
    serve it. Asserted on a SPY, not on the absence of a side effect."""
    from unittest import mock

    import src.app_identity_boundary as boundary

    with mock.patch.object(boundary, "_forward_web") as forward:
        response = boundary.lambda_handler(_scim_event("GET", "/scim/v2/Users", token=directory["token"]), None)

    forward.assert_not_called()
    assert response["statusCode"] == 200


def test_a_scim_lookalike_path_is_not_served_by_the_scim_app():
    """``/scimulator/...`` must not match the prefix."""
    from src.security.directory_ingress import is_scim_path

    assert is_scim_path("/scim/v2/Users") is True
    assert is_scim_path("/scimulator/v2/Users") is False
    assert is_scim_path("/v1/scim/health") is False
    assert is_scim_path(None) is False


def test_a_percent_encoded_scim_path_still_routes_to_the_boundary():
    """An encoded spelling must not slip past into a forward."""
    from src.security.directory_ingress import is_scim_path

    assert is_scim_path("/scim%2Fv2/Users") is True
    assert is_scim_path(urllib.parse.quote("/scim/v2/Users", safe="")) is True


# ---------------------------------------------------------------------------
# 4. THE CREDENTIAL SWEEP MUST ACTUALLY FIRE
# ---------------------------------------------------------------------------


def test_deactivation_enqueues_the_credential_sweep(directory, monkeypatch):
    """Eligibility flipping is only HALF of deprovisioning.

    ``process_scim_deprovision`` is what tears down ALREADY-ISSUED credentials:
    active cloud grants, OAuth tokens, token families, agent-session grants.
    Eligibility going to deny stops NEW access; without this invoke a departing
    employee keeps the live access they already hold.

    THE FAILURE IS SILENT BY DESIGN, which is why it needs its own test.
    ``enqueue_scim_deprovision`` raises ``RuntimeError`` when
    ``REVOKE_LAMBDA_NAME`` is unset, and ``_enqueue_deprovision`` swallows every
    exception so the IdP still sees its 200 -- deliberately, but it means a
    missing env var or a missing IAM grant presents as "everything is fine".

    The fixture deliberately does NOT set REVOKE_LAMBDA_NAME: injecting in
    tests the exact variable terraform omitted is what hid this for a whole
    task. The value has to reach the process the way production supplies it.
    """
    import src.app_identity_boundary as boundary

    # Exactly what the boundary's terraform environment now sets, and pinned
    # to that same string by tests/terraform.
    monkeypatch.setenv("REVOKE_LAMBDA_NAME", "cloud-access-bot-revoke")

    invoked: list[dict] = []

    class _Lambda:
        def invoke(self, **kwargs):
            invoked.append(kwargs)
            return {"StatusCode": 202}

    import boto3 as boto3_module

    real_client = boto3_module.client
    monkeypatch.setattr(
        boto3_module,
        "client",
        lambda service, *a, **kw: _Lambda() if service == "lambda" else real_client(service, *a, **kw),
    )

    response = boundary.lambda_handler(
        _scim_event(
            "PATCH",
            f"/scim/v2/Users/{directory['user']['scim_id']}",
            token=directory["token"],
            body={
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{"op": "replace", "path": "active", "value": False}],
            },
        ),
        None,
    )

    assert response["statusCode"] == 200
    assert invoked, (
        "no credential sweep was enqueued -- eligibility flipped but already-issued "
        "cloud access, OAuth tokens and agent sessions are never torn down"
    )
    payload = json.loads(invoked[0]["Payload"].decode())
    assert payload["action"] == "scim_deprovision"
    assert payload["user_scim_id"] == directory["user"]["scim_id"]


@pytest.mark.parametrize("status", [200, 401, 500])
def test_scim_gateway_hides_mangum_access_and_exception_logs(directory, status, monkeypatch, caplog):
    import logging

    from src import app_identity_boundary as boundary
    from src.security import directory_ingress

    async def broken_app(scope, receive, send):
        raise RuntimeError("Bearer private@example.invalid")

    if status == 500:
        # Escape the app middleware to exercise Mangum's own exception handling.
        monkeypatch.setattr(directory_ingress, "create_scim_app", lambda: broken_app)
    monkeypatch.setattr(boundary, "_scim_handler", None)
    identifier = directory["user"]["scim_id"]
    token = directory["token"] if status != 401 else ""
    event = _scim_event("GET", f"/scim/v2/Users/{identifier}", token=token)
    caplog.clear()
    with caplog.at_level(logging.INFO), caplog.at_level(logging.INFO, logger="mangum.http"):
        response = boundary.lambda_handler(event, None)
        logging.getLogger("mangum.http").info("unrelated request")

    assert response["statusCode"] == status
    assert "unrelated request" in caplog.messages
    assert "private@example.invalid" not in caplog.text
    assert "Bearer" not in caplog.text
    assert identifier not in caplog.text
    assert "/scim/" not in caplog.text
    if status != 500:
        assert f"scim GET Users {status // 100}xx" in caplog.messages


# ---------------------------------------------------------------------------
# SCIM token last_used: recorded hourly from the boundary, never blocking
# ---------------------------------------------------------------------------


def _token_row(directory):
    from src.services import dynamo

    rows = dynamo.scan_scim_token_items()
    assert len(rows) == 1
    return rows[0]


def _get_user(directory, boundary):
    return boundary.lambda_handler(
        _scim_event("GET", f"/scim/v2/Users/{directory['user']['scim_id']}", token=directory["token"]), None
    )


def test_a_scim_request_records_last_used_on_the_token_row(directory):
    import src.app_identity_boundary as boundary
    from datetime import datetime

    assert "last_used" not in _token_row(directory)
    assert _get_user(directory, boundary)["statusCode"] == 200
    stamp = _token_row(directory)["last_used"]
    assert datetime.fromisoformat(stamp).tzinfo is not None


def test_a_second_request_within_the_hour_does_not_rewrite_last_used(directory):
    import src.app_identity_boundary as boundary

    _get_user(directory, boundary)
    first = _token_row(directory)["last_used"]
    assert _get_user(directory, boundary)["statusCode"] == 200
    assert _token_row(directory)["last_used"] == first


def test_a_failing_last_used_write_never_blocks_scim(directory, monkeypatch):
    import src.app_identity_boundary as boundary
    from botocore.exceptions import ClientError
    from src.core import scim_tokens

    def deny(*args, **kwargs):
        raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "no"}}, "UpdateItem")

    monkeypatch.setattr(scim_tokens, "touch_scim_token_record_last_used", deny)
    assert _get_user(directory, boundary)["statusCode"] == 200


# ---------------------------------------------------------------------------
# SCIM liveness token: one INFO line per AUTHENTICATED request, for the alarm
# ---------------------------------------------------------------------------


def test_an_authenticated_scim_request_logs_the_liveness_token(directory, caplog):
    import logging

    import src.app_identity_boundary as boundary

    caplog.set_level(logging.INFO)
    assert _get_user(directory, boundary)["statusCode"] == 200

    token_id = directory["token"].split("_")[1]
    lines = [r for r in caplog.records if r.getMessage().startswith("cloud_access.scim.request_authenticated")]
    assert len(lines) == 1
    assert lines[0].levelno == logging.INFO
    assert lines[0].getMessage() == "cloud_access.scim.request_authenticated token_id=[redacted]"
    assert token_id not in caplog.text
    secret = directory["token"].split("_", 2)[2]
    assert secret not in caplog.text
    assert EMAIL not in "\n".join(r.getMessage() for r in lines)


def test_a_forged_scim_token_logs_no_liveness_token(directory, caplog):
    import logging

    import src.app_identity_boundary as boundary

    caplog.set_level(logging.INFO)
    token_id = directory["token"].split("_")[1]
    forged = f"scim_{token_id}_{'z' * 43}"
    assert boundary.lambda_handler(_scim_event("GET", "/scim/v2/Users", token=forged), None)["statusCode"] == 401
    assert "cloud_access.scim.request_authenticated" not in caplog.text


def test_a_revoked_scim_token_logs_no_liveness_token(directory, caplog):
    import logging

    import src.app_identity_boundary as boundary
    from src.api.scim.tokens import revoke_scim_token

    revoke_scim_token(directory["token"].split("_")[1], "alex")
    caplog.set_level(logging.INFO)
    assert (
        boundary.lambda_handler(_scim_event("GET", "/scim/v2/Users", token=directory["token"]), None)["statusCode"]
        == 401
    )
    assert "cloud_access.scim.request_authenticated" not in caplog.text


def _filter_terms(resource: str) -> str:
    """The quoted term of a metric filter in alarms.tf (a quoted term is a substring match)."""
    import re

    from tests.terraform._hcl import block, no_comments, tf_text

    body = no_comments(block(tf_text("alarms.tf"), "aws_cloudwatch_log_metric_filter", resource))
    return re.search(r'pattern\s*=\s*"\\"(.*?)\\""', body).group(1)


@pytest.mark.parametrize(
    "resource,token",
    [
        ("scim_request_authenticated", "cloud_access.scim.request_authenticated"),
        ("scim_deprovision_lost_boundary", "cloud_access.scim.deprovision_lost"),
    ],
)
def test_an_unauthenticated_request_spelling_a_filter_token_moves_no_metric(directory, caplog, resource, token):
    """Request-controlled text (path, query, header) must not produce a line a filter counts.

    mangum's access log used to echo the path at INFO; with it silenced, and the
    pattern requiring the emitter's field suffix, neither spelling matches.
    """
    import logging

    import src.app_identity_boundary as boundary

    term = _filter_terms(resource)
    assert term.startswith(token + " ")
    caplog.set_level(logging.INFO)
    for spelled in (token, term, term.replace(" ", "%20")):
        event = _scim_event("GET", f"/scim/v2/Users/{spelled}", token="")
        event["headers"].pop("authorization")
        event["rawQueryString"] = f"q={spelled}"
        event["headers"]["x-probe"] = spelled
        assert boundary.lambda_handler(event, None)["statusCode"] == 401
    counted = [r.getMessage() for r in caplog.records if term in r.getMessage()]
    assert counted == []


def test_the_mangum_access_logger_is_silenced_by_the_boundary():
    import logging

    import src.app_identity_boundary  # noqa: F401

    assert not logging.getLogger("mangum.http").isEnabledFor(logging.INFO)


def test_the_filter_term_matches_what_the_helper_emits(directory, caplog):
    import logging

    import src.app_identity_boundary as boundary

    caplog.set_level(logging.INFO)
    _get_user(directory, boundary)
    term = _filter_terms("scim_request_authenticated")
    assert [r for r in caplog.records if term in r.getMessage()]


# ---------------------------------------------------------------------------
# Every anonymous route family: request text can never write an alarm phrase
# ---------------------------------------------------------------------------

_ALARM_PHRASES = (
    "cloud_access.scim.request_authenticated token_id=x",
    "cloud_access.scim.deprovision_lost stage=x",
)


def _crafted_values() -> list[str]:
    out = []
    for phrase in _ALARM_PHRASES:
        out += [phrase, urllib.parse.quote(phrase), urllib.parse.quote(phrase, safe=""), phrase.replace(" ", "+")]
    return out


def _crafted_event(method: str, path: str, value: str, *, rest: bool = False) -> dict:
    """Carry ``value`` in the path tail, the query, a header and a form body."""
    quoted = urllib.parse.quote(value, safe="")
    form = "&".join(f"{k}={quoted}" for k in ("client_id", "error", "flow_id", "grant_type", "code", "state"))
    headers = {
        "content-type": "application/x-www-form-urlencoded",
        "x-probe": value.encode("ascii", "ignore").decode(),
        "user-agent": value.encode("ascii", "ignore").decode(),
    }
    if rest:
        return {
            "httpMethod": method,
            "path": path,
            "headers": {**headers, "x-slack-signature": "v0=" + "0" * 64, "x-slack-request-timestamp": "1"},
            "queryStringParameters": {"q": value},
            "body": form,
            "isBase64Encoded": False,
            "requestContext": {"requestId": "rq-crafted"},
        }
    return {
        "version": "2.0",
        "rawPath": path,
        "rawQueryString": "&".join(f"{k}={quoted}" for k in ("client_id", "error", "flow_id", "q", "state"))
        + "&response_type=code",
        "headers": headers,
        "requestContext": {
            "http": {
                "method": method,
                "path": path,
                "protocol": "HTTP/1.1",
                "sourceIp": "203.0.113.10",
                "userAgent": "probe",
            },
            "requestId": "rq-crafted",
            "stage": "$default",
        },
        "body": form,
        "isBase64Encoded": False,
    }


@pytest.fixture
def guarded_capture():
    """A root handler carrying the guard (installed the way the Lambdas install it)."""
    import logging

    from src.security.log_token_guard import install_token_namespace_guard

    lines: list[str] = []

    class Capture(logging.Handler):
        def emit(self, record):
            lines.append(self.format(record))

    handler = Capture()
    handler.setFormatter(logging.Formatter("%(name)s %(message)s"))
    root = logging.getLogger()
    root.addHandler(handler)
    previous = root.level
    root.setLevel(logging.DEBUG)
    install_token_namespace_guard()
    try:
        yield lines
    finally:
        root.removeHandler(handler)
        root.setLevel(previous)


_ANONYMOUS_ROUTES = [
    ("GET", "/scim/v2/Users/{v}", False),
    ("POST", "/scim/v2/Users", False),
    ("POST", "/oauth/register", False),
    ("GET", "/oauth/authorize", False),
    ("GET", "/oauth/callback", False),
    ("POST", "/oauth/token", False),
    ("POST", "/oauth/revoke", False),
    ("GET", "/oauth/{v}", False),
    ("GET", "/v1/requests/{v}", False),
    ("POST", "/v1/requests", False),
    ("POST", "/slack/events", True),
]


@pytest.mark.parametrize("method,path,rest", _ANONYMOUS_ROUTES)
def test_no_anonymous_route_family_lets_request_text_write_an_alarm_phrase(
    directory, guarded_capture, monkeypatch, method, path, rest
):
    import src.app_identity_boundary as boundary
    from src.api.routers import oauth as oauth_router

    # moto has no OAuth tables: let anonymous requests reach the routers' own log lines.
    monkeypatch.setattr(oauth_router, "consume_oauth_token", lambda *a, **k: True)
    monkeypatch.setattr(oauth_router, "get_client", lambda client_id: None)

    for value in _crafted_values():
        tail = urllib.parse.quote(value, safe="")
        event = _crafted_event(method, path.replace("{v}", tail), value, rest=rest)
        try:
            boundary.lambda_handler(event, None)
        except Exception:  # noqa: BLE001 -- an unhandled error path must not leak either
            pass
    text = "\n".join(guarded_capture)
    for phrase in _ALARM_PHRASES:
        assert phrase not in text, (method, path, phrase)
    # Stronger than the phrases: no request-derived line carries the bare namespace.
    assert "cloud_access.scim." not in text, (method, path)


def test_the_guard_leaves_the_emitters_own_lines_matching_their_filters(directory, guarded_capture):
    import src.app_identity_boundary as boundary

    _get_user(directory, boundary)
    term = _filter_terms("scim_request_authenticated")
    assert any(term in line for line in guarded_capture)
