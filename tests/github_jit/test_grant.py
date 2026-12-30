"""Task 17: THE FIRST CODE IN THIS FEATURE THAT WRITES TO GITHUB.

Everything before this task read, authorized, scheduled or refused. This one
calls ``PUT /repos/{owner}/{repo}/collaborators/{username}`` and changes a
real person's access, so the tests below are organised around ONE question:
**at every point where the worker could call GitHub, is it entitled to?**

WHY REAL MOTO FOR EVERY STORE CASE. The conditional writes under test are
enforced by DYNAMODB, not by our code: ``record_active_grant`` refuses a
grant whose expiry reservation is not ready via a ConditionExpression, and a
hand-rolled double "would only prove our own parser agrees with itself"
(Task 15's phrasing, adopted by Task 16). So the two real tables and the real
``due-index`` GSI are created here and every ordering claim is proven against
them.

WHAT IS FAKED, AND ONLY THIS: the HTTP opener (no socket, no credentials --
there is no GitHub to call) and the broker's Lambda invoke. Both are genuine
process boundaries. NO DECISION IN ``src/github_jit/grant.py`` IS PATCHED --
the function under test runs real, because patching it is the first testing
disease on this feature's list.

The one exception, stated rather than implied: a single test patches
``capture_first_baseline`` to open a TIMING window it could not otherwise
reach. It replaces no verdict -- the baseline it returns is the real one --
and every other test in this file runs the module unpatched. The handler
tests in section 10 additionally freeze ``src/app_github_grant``'s wall
clock and substitute its ``_build_clients`` seam; neither touches
``grant.py``, which receives the time and the clients as parameters.

THE FORGIVING-FIXTURE RULE (Task 12's Critical came from breaking it): a
scripted GitHub response here must be one the code can correctly interpret.
In particular a ``201`` is an INVITATION, never a success, and no fixture in
this file may script a 201 for a test whose subject is something else.
"""

import dataclasses
import io
import json
import logging
import re
import urllib.parse
import uuid
from datetime import UTC, datetime, timedelta

import boto3
import botocore.session
import pytest
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError
from moto import mock_aws
from src.github_jit.authority import consume_authorization
from src.github_jit.authority_store import CANCELLATION_EVIDENCE_SK, AuthorityStore
from src.github_jit.catalog import (
    CATALOG_POINTER_SK,
    IDENTITY_POINTER_SK,
    CatalogStore,
    RepositoryRecord,
    SnapshotLayout,
)
from src.github_jit.config import GitHubJitConfig
from src.github_jit.entitlement_store import EntitlementStore
from src.github_jit.grant import TOKEN_ISSUANCE_AUDIT_EVENT, grant_id_for
from src.github_jit.identity import VerifiedIdentity
from src.github_jit.models import (
    DirectBaseline,
    GrantIntent,
    OperationLifecycleState,
    VerifiedGitHubIdentity,
)

AUTHORITY_TABLE = "CloudAccess-GitHubAuthority"
AUDIT_TABLE = "CloudAccess-GitHubAuthorityAudit"
ENTITLEMENT_TABLE = "CloudAccess-GitHubEntitlements"
CATALOG_TABLE = "CloudAccess-GitHubCatalog"
SCHEDULE_GROUP = "cloud-access-bot"
REVOKE_QUEUE_ARN = "arn:aws:sqs:us-east-1:123456789012:cloud-access-bot-github-revoke"
SCHEDULER_ROLE_ARN = "arn:aws:iam::123456789012:role/cloud-access-bot-github-expiry-scheduler"

NOW = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)
INTENT_ID = "intent-1"
ORG_ID = "5550001"
ORG_LOGIN = "acme"
REPO_ID = "9990001"
REPO_NAME = "payments"
REPO_NODE_ID = "R_repo1"
GH_USER_ID = "77001"
GH_LOGIN = "octocat"
WORKER_ID = "worker-1"
PLAY_ORG_ID = "100000002"
PLAY_ORG_LOGIN = "acme-playground"
ORG_LOGINS = {ORG_ID: ORG_LOGIN, PLAY_ORG_ID: PLAY_ORG_LOGIN}


def _admit_configured(organization_id: str) -> str | None:
    return None if organization_id in ORG_LOGINS else "organization_not_configured"


# ---------------------------------------------------------------------------
# The transport double. STRICT BY CONSTRUCTION -- see the module docstring.
# ---------------------------------------------------------------------------


class _Headers(dict):
    def get(self, key, default=None):  # type: ignore[override]
        for existing, value in self.items():
            if existing.lower() == key.lower():
                return value
        return default


class _Response(io.BytesIO):
    def __init__(self, status: int, body: bytes, headers: dict | None = None):
        super().__init__(body)
        self.status = status
        self.headers = _Headers(headers or {})

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()
        return False


def _json(status: int, payload) -> tuple[int, bytes]:
    return status, json.dumps(payload).encode("utf-8")


class RouteOpener:
    """A urllib opener keyed on ``"<METHOD> <path>"``.

    DELIBERATELY NOT the repeat-last-entry script used in test_client.py. A
    positional script makes every test depend on the exact NUMBER and ORDER of
    calls the worker happens to make, so inserting a step silently shifts
    every later response onto the wrong endpoint -- and an over-long script
    quietly feeds a repeated last entry to an endpoint the test never
    considered. That is the FORGIVING FIXTURE disease.

    Keying on the route means each test states what each ENDPOINT returns, and
    an UNROUTED call RAISES rather than being answered. An unrouted call is
    the single most important signal in this file: it means the worker reached
    GitHub somewhere the test did not authorize, which for a PUT is the whole
    hazard under test.

    ``calls`` records every route in order, so "did the PUT happen at all" is
    answered by membership rather than by a mock's call count.
    """

    def __init__(self, routes: dict, *, graphql=None):
        self.routes = dict(routes)
        self.graphql = list(graphql or [])
        self.calls: list[str] = []
        self.requests: list = []

    def __call__(self, request, timeout):
        parsed = urllib.parse.urlsplit(request.full_url)
        key = f"{request.method} {parsed.path}"
        self.requests.append(request)

        if parsed.path == "/graphql":
            self.calls.append("POST /graphql")
            if not self.graphql:
                raise AssertionError("unrouted GraphQL call -- the test scripted no response for it")
            status, body = self.graphql.pop(0)
            return _Response(status, body)

        self.calls.append(key)
        if key not in self.routes:
            raise AssertionError(
                f"UNROUTED CALL {key!r}. The worker reached GitHub on an endpoint this test did not "
                f"authorize; routed endpoints were {sorted(self.routes)}"
            )
        entry = self.routes[key]
        if isinstance(entry, list):
            if not entry:
                raise AssertionError(f"route {key!r} was called more times than the test scripted")
            entry = entry.pop(0)
        if isinstance(entry, BaseException):
            raise entry
        status, body = entry
        return _Response(status, body)

    def count(self, key: str) -> int:
        return self.calls.count(key)


def _put_route() -> str:
    return f"PUT /repos/{ORG_LOGIN}/{REPO_NAME}/collaborators/{GH_LOGIN}"


def _repo_route() -> str:
    return f"GET /repos/{ORG_LOGIN}/{REPO_NAME}"


def _permission_route() -> str:
    return f"GET /repos/{ORG_LOGIN}/{REPO_NAME}/collaborators/{GH_LOGIN}/permission"


def _repo_payload(**overrides) -> tuple[int, bytes]:
    """The REAL shape ``check_repository_fresh`` reads: ``owner.id`` is an INT
    against a string config value, which is what the live API returns."""
    payload = {
        "id": int(REPO_ID),
        "node_id": REPO_NODE_ID,
        "name": REPO_NAME,
        "owner": {"id": int(ORG_ID), "login": ORG_LOGIN},
        "archived": False,
        "disabled": False,
        "permissions": {"admin": True, "push": True, "pull": True},
    }
    payload.update(overrides)
    return _json(200, payload)


def _saml_page(*, nameid: str = "alice@acme.example", org_id: str = ORG_ID) -> tuple[int, bytes]:
    return _json(
        200,
        {
            "data": {
                "organization": {
                    "databaseId": int(org_id),
                    "samlIdentityProvider": {
                        "externalIdentities": {
                            "edges": [
                                {
                                    "node": {
                                        "guid": "guid-1",
                                        "samlIdentity": {"nameId": nameid},
                                        "user": {
                                            "id": "U_kg1",
                                            "databaseId": int(GH_USER_ID),
                                            "login": GH_LOGIN,
                                        },
                                    }
                                }
                            ],
                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                        }
                    },
                }
            }
        },
    )


def _collaborators_page(edges) -> tuple[int, bytes]:
    return _json(
        200,
        {
            "data": {
                "repository": {
                    "collaborators": {
                        "edges": edges,
                        "pageInfo": {"hasNextPage": False, "endCursor": None},
                    }
                }
            }
        },
    )


def _direct_edge(role: str) -> dict:
    """An edge proving a DIRECT grant of ``role`` -- a Repository-typed
    permission source. This is the only shape that yields PRESENT."""
    return {
        "permission": role.upper(),
        "permissionSources": [{"permission": role.upper(), "roleName": role, "source": {"__typename": "Repository"}}],
        "node": {"id": "U_kg1", "databaseId": int(GH_USER_ID), "login": GH_LOGIN},
    }


def _inherited_edge() -> dict:
    """Organization-typed source only: inherited access, NO direct grant. The
    positively-observed ABSENT."""
    return {
        "permission": "READ",
        "permissionSources": [{"permission": "READ", "roleName": "read", "source": {"__typename": "Organization"}}],
        "node": {"id": "U_kg1", "databaseId": int(GH_USER_ID), "login": GH_LOGIN},
    }


def _baseline_absent() -> tuple[int, bytes]:
    """A COMPLETE walk in which the user never appears -- the one solid
    ABSENT."""
    return _collaborators_page([])


# ---------------------------------------------------------------------------
# The harness. EVERY durable precondition is produced by the REAL production
# path -- save_intent, the real approval decision row, the real
# authorize_execution mint, the real consume_authorization claim. Nothing is
# poked into a table by hand: injecting what production omits is one of the
# ten testing diseases this feature has catalogued, and a hand-built row would
# leave the very conditions under test unexercised.
# ---------------------------------------------------------------------------


class Harness:
    def __init__(self, kms, key_id):
        from src.github_jit.signing import GRANT_AUDIENCE, AuthorizationSigner, AuthorizationVerifier

        self.kms = kms
        self.key_id = key_id
        self.authority = AuthorityStore(
            table_name=AUTHORITY_TABLE, audit_table_name=AUDIT_TABLE, region_name="us-east-1"
        )
        self.entitlements = EntitlementStore(table_name=ENTITLEMENT_TABLE, region_name="us-east-1")
        self.signer = AuthorizationSigner(kms_client=kms, key_id=key_id)
        self.verifier = AuthorizationVerifier(kms_client=kms, key_id=key_id, audience=GRANT_AUDIENCE)
        self.catalog = CatalogStore(table_name=CATALOG_TABLE, region_name="us-east-1")
        self.scheduler = boto3.client("scheduler", region_name="us-east-1")
        self.config = GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180)

    def intent(
        self,
        *,
        role: str = "write",
        duration_hours: int = 4,
        intent_id: str = INTENT_ID,
        organization_id: str = ORG_ID,
    ) -> GrantIntent:
        return GrantIntent(
            intent_id=intent_id,
            identity=VerifiedGitHubIdentity(
                actor_id="U0REQ",
                github_user_id=GH_USER_ID,
                github_login=GH_LOGIN,
                evidence_ref="saml:alice@acme.example",
            ),
            actor_id="U0REQ",
            organization_id=organization_id,
            repository_id=REPO_ID,
            role=role,
            requested_duration_hours=duration_hours,
            justification="incident 4821",
            requested_at=NOW,
        )

    def publish_snapshots(
        self,
        *,
        repositories=None,
        identities=None,
        organization_id: str = ORG_ID,
        pointer_organization_id: str | None = None,
        now=NOW,
    ) -> None:
        """Publish both snapshots through the REAL two-phase store.

        These are LOOKUP KEYS ONLY -- the worker binds the fresh answers back
        to the intent's immutable ids -- but they are still published the way
        production publishes them, because a hand-written pointer would leave
        the reader's own completeness and organization checks unexercised.

        Published under ``organization_id``'s per-org keys. ``pointer_
        organization_id`` makes the pointer NAME another organization (a
        corrupt per-org pointer).
        """
        layout = SnapshotLayout(organization_id)
        if repositories is None:
            repositories = [
                RepositoryRecord(
                    repository_id=REPO_ID,
                    node_id=REPO_NODE_ID,
                    name=REPO_NAME,
                    organization_id=organization_id,
                    organization_login=ORG_LOGIN,
                    private=True,
                    archived=False,
                    writable=True,
                )
            ]
        if identities is None:
            identities = [
                VerifiedIdentity(
                    name_id="alice@acme.example",
                    guid="guid-1",
                    github_user_id=GH_USER_ID,
                    github_node_id="U_kg1",
                    github_login=GH_LOGIN,
                    active=True,
                )
            ]
        # The two pointers are separate rows, but generations are derived
        # from the clock -- so they are offset here rather than colliding at
        # an identical microsecond.
        self._publications = getattr(self, "_publications", 0) + 1
        for offset, (kind, records) in enumerate(
            ((CATALOG_POINTER_SK, repositories), (IDENTITY_POINTER_SK, identities))
        ):
            # A STRICTLY INCREASING generation per publication. The pointer's
            # own ConditionExpression refuses a backwards or equal move, so a
            # test that re-publishes (to override the default fixtures) must
            # advance -- exactly as a real re-sync does.
            generation = self.catalog.next_generation(now=now) + offset + (self._publications * 10)
            assert self.catalog.stage_items(items=[r.to_item(layout=layout, generation=generation) for r in records])
            assert self.catalog.publish_pointer(
                layout=layout,
                kind=kind,
                generation=generation,
                item_count=len(records),
                published_at=now,
            )
            if pointer_organization_id is not None:
                self.catalog.table.update_item(
                    Key={"pk": "CURRENT", "sk": layout.pointer_sk(kind)},
                    UpdateExpression="SET organization_id = :o",
                    ExpressionAttributeValues={":o": pointer_organization_id},
                )

    def authorize(self, intent: GrantIntent, *, now=NOW, ttl_seconds: int = 120) -> str:
        """intent + approval + a REAL signed envelope."""
        from src.github_jit.authority import authorize_execution
        from src.github_jit.signing import GRANT_ACTION, GRANT_AUDIENCE

        self.authority.save_intent(intent, now=now)
        self.authority.save_evidence(
            intent.intent_id,
            evidence_id="decision",
            payload={
                "decision": "approve",
                "approver_id": "U0APPROVER",
                "approved_duration_hours": intent.requested_duration_hours,
            },
            now=now,
        )
        return authorize_execution(
            store=self.authority,
            signer=self.signer,
            intent=intent,
            approved_duration_hours=intent.requested_duration_hours,
            policy_version="8",
            installation_id="82000002",
            action=GRANT_ACTION,
            audience=GRANT_AUDIENCE,
            ttl_seconds=ttl_seconds,
            now=now,
        ).token

    def claim(self, token, *, now=NOW, lease_owner=WORKER_ID, lease_expires_at=None):
        return consume_authorization(
            token,
            verifier=self.verifier,
            authority_store=self.authority,
            entitlement_store=self.entitlements,
            now=now,
            lease_owner=lease_owner,
            lease_expires_at=lease_expires_at if lease_expires_at is not None else now + timedelta(seconds=40),
        )

    def item(self, entitlement_key: str, sk: str):
        return (
            boto3.resource("dynamodb", region_name="us-east-1")
            .Table(ENTITLEMENT_TABLE)
            .get_item(Key={"pk": f"ENT#{entitlement_key}", "sk": sk}, ConsistentRead=True)
            .get("Item")
        )

    def audit_rows_for(self, intent_id: str) -> dict:
        """Every audit-table row for one intent, keyed by sort key.

        Reads the AUDIT table directly, never through ``AuthorityStore``: the
        worker holds no read grant on that table in production (PutItem
        only), so a helper hung off the store would be a false statement
        about what it can actually do. This is a TEST-ONLY back door.
        """
        response = (
            boto3.resource("dynamodb", region_name="us-east-1")
            .Table(AUDIT_TABLE)
            .query(
                KeyConditionExpression=Key("pk").eq(f"INTENT#{intent_id}"),
                ConsistentRead=True,
            )
        )
        return {item["sk"]: item for item in response["Items"]}

    def items(self, entitlement_key: str) -> dict:
        """Every row under one entitlement, keyed by sort key. The
        already-sufficient tests assert on the ABSENCE of specific rows, which
        needs the whole picture rather than one lookup."""
        response = (
            boto3.resource("dynamodb", region_name="us-east-1")
            .Table(ENTITLEMENT_TABLE)
            .query(
                KeyConditionExpression=Key("pk").eq(f"ENT#{entitlement_key}"),
                ConsistentRead=True,
            )
        )
        return {item["sk"]: item for item in response["Items"]}


@pytest.fixture
def harness():
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        for name in (AUTHORITY_TABLE, AUDIT_TABLE, CATALOG_TABLE):
            client.create_table(
                TableName=name,
                BillingMode="PAY_PER_REQUEST",
                KeySchema=[
                    {"AttributeName": "pk", "KeyType": "HASH"},
                    {"AttributeName": "sk", "KeyType": "RANGE"},
                ],
                AttributeDefinitions=[
                    {"AttributeName": "pk", "AttributeType": "S"},
                    {"AttributeName": "sk", "AttributeType": "S"},
                ],
            )
        client.create_table(
            TableName=ENTITLEMENT_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
                {"AttributeName": "due_shard", "AttributeType": "S"},
                {"AttributeName": "due_at", "AttributeType": "N"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "due-index",
                    "KeySchema": [
                        {"AttributeName": "due_shard", "KeyType": "HASH"},
                        {"AttributeName": "due_at", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "KEYS_ONLY"},
                }
            ],
        )
        boto3.client("scheduler", region_name="us-east-1").create_schedule_group(Name=SCHEDULE_GROUP)
        kms = boto3.client("kms", region_name="us-east-1")
        key_id = kms.create_key(KeyUsage="SIGN_VERIFY", KeySpec="RSA_4096")["KeyMetadata"]["KeyId"]
        yield Harness(kms, key_id)


def _broker_issued(**overrides) -> dict:
    payload = {
        "outcome": "issued",
        "token": "ghs_installationtoken",
        "expires_at": (NOW + timedelta(minutes=30)).isoformat(),
        "installation_id": "82000002",
        "repository_ids": [int(REPO_ID)],
        "permissions": {"administration": "write", "metadata": "read", "members": "read"},
    }
    payload.update(overrides)
    return payload


class FakeLambda:
    """The broker invoke boundary. Returns the lane response as a real Lambda
    client does -- a StreamingBody-ish object with ``read()``.

    Records the FunctionName it was asked for: the lane is fixed by WHICH
    ENDPOINT is invoked, never by a payload field, so which function name the
    worker used is a security-relevant assertion rather than a detail.
    """

    def __init__(self, response: dict):
        self.response = response
        self.invocations: list[tuple[str, dict]] = []

    def invoke(self, *, FunctionName, InvocationType, Payload):  # boto3's own kwarg names
        assert InvocationType == "RequestResponse", "a grant must not be fire-and-forget"
        self.invocations.append((FunctionName, json.loads(Payload)))
        return {"StatusCode": 200, "Payload": io.BytesIO(json.dumps(self.response).encode("utf-8"))}


def _run(
    harness,
    opener,
    *,
    lambda_client=None,
    now=NOW,
    remaining_ms=25_000,
    token=None,
    intent_role="write",
    intent_id=INTENT_ID,
    **kwargs,
):
    """Drive the REAL entry point end to end."""
    from src.github_jit.grant import execute_grant

    if token is None:
        harness.publish_snapshots()
        token = harness.authorize(harness.intent(role=intent_role, intent_id=intent_id))

    kwargs.setdefault("organization_logins", ORG_LOGINS)
    kwargs.setdefault("admit_organization", _admit_configured)

    return execute_grant(
        token,
        config=harness.config,
        verifier=harness.verifier,
        authority_store=harness.authority,
        entitlement_store=harness.entitlements,
        catalog_store=harness.catalog,
        scheduler_client=harness.scheduler,
        lambda_client=lambda_client if lambda_client is not None else FakeLambda(_broker_issued()),
        broker_function_name="cloud-access-bot-github-broker-grant",
        revoke_queue_arn=REVOKE_QUEUE_ARN,
        scheduler_role_arn=SCHEDULER_ROLE_ARN,
        opener=opener,
        worker_id=WORKER_ID,
        invocation_deadline=now + timedelta(milliseconds=remaining_ms),
        now=now,
        **kwargs,
    )


def _happy_routes(*, granted_role: str = "write") -> RouteOpener:
    """The full successful path: repository check, PUT (204 = existing
    collaborator updated in place), then the two independent verification
    reads."""
    return RouteOpener(
        {
            _repo_route(): [_repo_payload(), _repo_payload()],
            _put_route(): _json(204, {}),
            _permission_route(): _json(200, {"permission": "write", "role_name": granted_role}),
        },
        graphql=[
            _saml_page(),  # 1. identity resolution
            _baseline_absent(),  # 2. baseline capture: no direct grant to preserve
            _baseline_absent(),  # 3. pre-write expected direct state (still absent)
            _collaborators_page([_direct_edge(granted_role)]),  # 4. post-write DIRECT evidence
        ],
    )


# ---------------------------------------------------------------------------
# 0. THE ORG LOGIN COMES FROM CONFIG, PER REQUEST
# ---------------------------------------------------------------------------


def _playground_routes() -> RouteOpener:
    login = PLAY_ORG_LOGIN
    return RouteOpener(
        {
            f"GET /repos/{login}/{REPO_NAME}": [
                _repo_payload(owner={"id": int(PLAY_ORG_ID), "login": login}),
                _repo_payload(owner={"id": int(PLAY_ORG_ID), "login": login}),
            ],
            f"PUT /repos/{login}/{REPO_NAME}/collaborators/{GH_LOGIN}": _json(204, {}),
            f"GET /repos/{login}/{REPO_NAME}/collaborators/{GH_LOGIN}/permission": _json(
                200, {"permission": "write", "role_name": "write"}
            ),
        },
        graphql=[
            _saml_page(org_id=PLAY_ORG_ID),
            _baseline_absent(),
            _baseline_absent(),
            _collaborators_page([_direct_edge("write")]),
        ],
    )


def test_the_grant_uses_the_intents_org_login_as_owner(harness):
    harness.publish_snapshots(organization_id=PLAY_ORG_ID)
    token = harness.authorize(harness.intent(organization_id=PLAY_ORG_ID))
    opener = _playground_routes()

    result = _run(harness, opener, token=token)

    assert result.outcome == "active", result
    login = PLAY_ORG_LOGIN
    assert f"GET /repos/{login}/{REPO_NAME}" in opener.calls
    assert f"PUT /repos/{login}/{REPO_NAME}/collaborators/{GH_LOGIN}" in opener.calls
    assert f"GET /repos/{login}/{REPO_NAME}/collaborators/{GH_LOGIN}/permission" in opener.calls
    assert not any(f"/{ORG_LOGIN}/" in route for route in opener.calls)


def test_a_grant_for_an_unconfigured_org_is_refused_before_the_claim(harness):
    harness.publish_snapshots(organization_id=PLAY_ORG_ID)
    token = harness.authorize(harness.intent(organization_id=PLAY_ORG_ID))
    lambda_client = FakeLambda(_broker_issued())

    result = _run(
        harness,
        RouteOpener({}),
        token=token,
        lambda_client=lambda_client,
        organization_logins={ORG_ID: ORG_LOGIN},
        admit_organization=lambda org: None if org == ORG_ID else "organization_not_configured",
    )

    assert result.outcome == "refused"
    assert result.reason == "organization_not_configured"
    key = harness.intent(organization_id=PLAY_ORG_ID).entitlement_key()
    assert harness.item(key, "OPERATION") is None
    assert lambda_client.invocations == []


def test_the_fresh_owner_check_still_refuses_a_cross_org_repository(harness):
    harness.publish_snapshots()
    token = harness.authorize(harness.intent())
    opener = RouteOpener(
        {_repo_route(): _repo_payload(owner={"id": int(PLAY_ORG_ID), "login": ORG_LOGIN})},
    )

    result = _run(harness, opener, token=token)

    assert result.outcome == "refused"
    assert result.reason == "repository_organization_mismatch"


# ---------------------------------------------------------------------------
# 1. THE HAPPY PATH, and the ORDER it must happen in
# ---------------------------------------------------------------------------


def test_a_verified_grant_lands_active_with_expiry_already_durable(harness):
    """The whole feature in one test: the grant is ACTIVE, and its expiry was
    durable and VERIFIED before the write."""
    opener = _happy_routes()
    result = _run(harness, opener)

    assert result.outcome == "active"
    key = harness.intent().entitlement_key()

    operation = harness.item(key, "OPERATION")
    assert operation["state"] == OperationLifecycleState.ACTIVE.value

    grant = harness.item(key, f"GRANT#{result.grant_id}")
    assert grant is not None, "no managed grant row was written"
    assert grant["role"] == "write"
    assert grant["revoked"] is False

    # THE ORDERING GUARANTEE, observed rather than assumed: the EventBridge
    # one-shot exists and fires at exactly the anchored deadline.
    schedule = harness.scheduler.get_schedule(Name=f"github-expiry-{result.grant_id}", GroupName=SCHEDULE_GROUP)
    assert schedule["ScheduleExpression"] == f"at({grant['expires_at'][:19]})"
    assert json.loads(schedule["Target"]["Input"])["grant_id"] == result.grant_id


def test_a_production_shaped_intent_id_grants_with_a_schedule_name_scheduler_accepts(harness, monkeypatch):
    'Test a production shaped intent id grants with a schedule name scheduler accepts.'
    member = (
        botocore.session.get_session()
        .get_service_model("scheduler")
        .operation_model("CreateSchedule")
        .input_shape.members["Name"]
    )
    sent: list[str] = []
    real_create = harness.scheduler.create_schedule

    def checked_create(**kwargs):
        name = kwargs["Name"]
        sent.append(name)
        assert member.metadata["min"] <= len(name) <= member.metadata["max"], f"{name!r} is {len(name)} chars"
        assert re.fullmatch(member.metadata["pattern"], name), f"{name!r} is not a valid Scheduler name"
        return real_create(**kwargs)

    monkeypatch.setattr(harness.scheduler, "create_schedule", checked_create)
    intent_id = "gh_" + uuid.uuid4().hex

    result = _run(harness, _happy_routes(), intent_id=intent_id)

    assert result.outcome == "active", result
    assert result.grant_id == grant_id_for(intent_id)
    assert sent == [f"github-expiry-{result.grant_id}"]
    assert harness.scheduler.get_schedule(Name=sent[0], GroupName=SCHEDULE_GROUP)["Name"] == sent[0]


def test_the_expiry_not_ready_warning_names_the_underlying_aws_error_code(harness, monkeypatch, caplog):
    """``reason=expiry_SchedulingError`` alone hid a ValidationException in
    production; the log line must carry the wrapped cause."""

    def refuse(**kwargs):
        raise ClientError({"Error": {"Code": "ValidationException", "Message": "secret-ish detail"}}, "CreateSchedule")

    monkeypatch.setattr(harness.scheduler, "create_schedule", refuse)

    with caplog.at_level(logging.WARNING, logger="src.github_jit.grant"):
        result = _run(harness, _happy_routes())

    assert result.outcome == "refused"
    assert result.reason == "expiry_SchedulingError"
    line = next(r.getMessage() for r in caplog.records if "grant.expiry_not_ready" in r.getMessage())
    assert "error=SchedulingError" in line
    assert "cause=ClientError" in line
    assert "cause_code=ValidationException" in line
    assert "secret-ish detail" not in line


def test_the_put_happens_only_after_the_expiry_schedule_exists(harness, monkeypatch):
    """THE INVARIANT THE WHOLE TASK IS DEFINED AGAINST.

    Not asserted by inspecting the final state -- a successful run cannot
    distinguish "scheduled then wrote" from "wrote then scheduled". The
    scheduler is made to FAIL, and the assertion is that the PUT never
    happened at all.
    """
    from src.github_jit import scheduling

    opener = _happy_routes()

    def refuse(*args, **kwargs):
        # The REAL botocore failure shape, not a bare RuntimeError: the
        # scheduling module classifies ClientError specifically, and a fake
        # that raised something else would take a different branch than
        # production ever does.
        raise ClientError({"Error": {"Code": "InternalServerException", "Message": "unavailable"}}, "CreateSchedule")

    monkeypatch.setattr(harness.scheduler, "create_schedule", refuse)

    result = _run(harness, opener)

    assert result.outcome != "active"
    assert _put_route() not in opener.calls, (
        "A GITHUB WRITE HAPPENED WITHOUT DURABLE EXPIRY. This is the failure the ordering exists to prevent: "
        "the grant would never expire."
    )
    assert scheduling is not None


def test_no_github_call_is_made_before_expiry_delivery_is_marked_ready(harness, monkeypatch):
    """The narrower half of the ordering claim, and the one a reviewer should
    trust least without evidence: it is not enough that the SCHEDULE exists
    before the PUT -- the durable row must be marked ready too, because that
    is what ``record_active_grant`` conditions on.

    Failing ``mark_expiry_delivery_ready`` (the LAST of the three steps, after
    both the reservation AND a real verified schedule exist) is what isolates
    it. Anything earlier would be caught by the previous test.
    """
    opener = _happy_routes()

    def refuse(*args, **kwargs):
        raise ClientError(
            {"Error": {"Code": "ProvisionedThroughputExceededException", "Message": "slow down"}}, "UpdateItem"
        )

    monkeypatch.setattr(harness.entitlements, "mark_expiry_delivery_ready", refuse)

    result = _run(harness, opener)

    assert result.outcome == "refused"
    assert _put_route() not in opener.calls


# ---------------------------------------------------------------------------
# 2. REFUSALS -- every one of these must happen BEFORE any GitHub write
# ---------------------------------------------------------------------------


def test_a_tampered_authorization_never_reaches_github(harness):
    """AUTHORIZATION TAMPERING. The envelope is re-signed by an ATTACKER's key
    with an escalated role -- structurally perfect, genuinely signed, wrong
    key. The signature is checked against the pinned key BEFORE the payload is
    parsed, so this dies as ``invalid_signature``."""
    from src.github_jit.signing import AuthorizationSigner, envelope_from_authorization

    harness.publish_snapshots()
    intent = harness.intent()
    genuine = harness.authorize(intent)
    # Verified with the REAL verifier first, so the envelope being escalated
    # is known-good rather than assumed-good.
    authorization = harness.verifier.verify(genuine, now=NOW)
    assert authorization.role == "write"

    attacker_key = harness.kms.create_key(KeyUsage="SIGN_VERIFY", KeySpec="RSA_4096")["KeyMetadata"]["KeyId"]
    forged = AuthorizationSigner(kms_client=harness.kms, key_id=attacker_key).sign(
        dict(envelope_from_authorization(authorization), role="admin")
    )
    assert forged != genuine

    opener = RouteOpener({})  # ANY call at all raises
    result = _run(harness, opener, token=forged)

    assert result.outcome == "refused"
    assert result.reason == "invalid_signature"
    assert opener.calls == [], "a tampered authorization reached GitHub"


@pytest.mark.parametrize(
    "publish_kwargs, expected",
    [
        # Per-org pointers that name another org: corruption, not "unpublished".
        ({"pointer_organization_id": "999"}, "catalog_organization_mismatch"),
        # Snapshots exist, but only for another organization: no usable pointer.
        ({"organization_id": "999"}, "catalog_unpublished"),
    ],
)
def test_the_catalog_lookup_maps_the_reader_errors_to_the_existing_reasons(harness, publish_kwargs, expected):
    from src.github_jit.grant import _Blocked, _resolve_repository_path

    harness.publish_snapshots(**publish_kwargs)

    with pytest.raises(_Blocked) as blocked:
        _resolve_repository_path(harness.catalog, intent=harness.intent())

    assert blocked.value.reason == expected


@pytest.mark.parametrize(
    "publish_kwargs, expected",
    [
        ({"pointer_organization_id": "999"}, "identity_snapshot_organization_mismatch"),
        ({"organization_id": "999"}, "identity_snapshot_unpublished"),
    ],
)
def test_the_identity_lookup_maps_the_reader_errors_to_the_existing_reasons(harness, publish_kwargs, expected):
    from src.github_jit.grant import _Blocked, _resolve_corporate_identity

    harness.publish_snapshots(**publish_kwargs)

    with pytest.raises(_Blocked) as blocked:
        _resolve_corporate_identity(harness.catalog, intent=harness.intent())

    assert blocked.value.reason == expected


def test_a_cancellation_landing_before_the_claim_refuses_without_touching_github(harness):
    """CANCELLATION BEFORE CREATE, through the channel a REAL denial uses.

    The trusted boundary holds GetItem+PutItem only, so a genuine denial
    writes the append-only ``EVIDENCE#cancellation`` row and never touches
    ``cancelled_at``. A gate checking only the attribute would be blind to
    every cancellation production actually produces.
    """
    harness.publish_snapshots()
    intent = harness.intent()
    token = harness.authorize(intent)

    harness.authority.save_evidence(
        intent.intent_id,
        evidence_id=CANCELLATION_EVIDENCE_SK,
        payload={"reason": "revoked_by_security"},
        now=NOW,
    )

    opener = RouteOpener({})
    result = _run(harness, opener, token=token)

    assert result.outcome == "refused"
    assert result.reason == "intent_cancelled"
    assert opener.calls == []


def test_a_cancellation_landing_DURING_the_operation_still_stops_the_write(harness, monkeypatch):
    """CANCELLATION DURING CREATE -- the cross-table window
    ``consume_authorization`` names explicitly.

    The claim succeeds, then the cancellation lands. It must STILL stop the
    write, and it does because ``reserve_expiry_delivery`` re-reads BOTH
    channels immediately before the first durable write. That re-read is the
    reason this window is bounded rather than open.
    """
    harness.publish_snapshots()
    intent = harness.intent()
    token = harness.authorize(intent)
    opener = _happy_routes()

    # The REAL function, captured before patching -- the seam wraps it rather
    # than replacing it, so the baseline capture under test still runs for
    # real and only the cancellation timing is injected.
    from src.github_jit.grant import capture_first_baseline as real_capture

    def cancel_midway(**kwargs):
        # Land the cancellation after the claim and the fresh checks, but
        # before expiry is reserved.
        harness.authority.save_evidence(
            intent.intent_id,
            evidence_id=CANCELLATION_EVIDENCE_SK,
            payload={"reason": "revoked_mid_flight"},
            now=NOW,
        )
        return real_capture(**kwargs)

    monkeypatch.setattr("src.github_jit.grant.capture_first_baseline", cancel_midway)

    result = _run(harness, opener, token=token)

    assert result.outcome == "refused"
    assert _put_route() not in opener.calls, "a cancelled intent was granted"


def test_membership_loss_refuses_before_any_write(harness):
    """MEMBERSHIP LOSS. A user removed from the organization has no SAML
    external identity left to resolve, so the fresh identity check blocks."""
    harness.publish_snapshots()
    opener = RouteOpener(
        {_repo_route(): _repo_payload()},
        graphql=[
            # A COMPLETE enumeration in which this user simply is not present.
            _json(
                200,
                {
                    "data": {
                        "organization": {
                            "databaseId": int(ORG_ID),
                            "samlIdentityProvider": {
                                "externalIdentities": {
                                    "edges": [],
                                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                                }
                            },
                        }
                    }
                },
            )
        ],
    )

    result = _run(harness, opener)

    assert result.outcome == "refused"
    assert _put_route() not in opener.calls


def test_an_unresolved_baseline_refuses_because_expiry_would_have_nothing_to_restore(harness):
    """BASELINE UNKNOWN. Task 1's Critical: an EMPTY ``permissionSources`` on
    a real collaborator is an unexplained answer, never a proven absence.

    Granting here would mean expiry has no role to restore, so the elevation
    would quietly become permanent.
    """
    harness.publish_snapshots()
    unresolved_edge = {
        "permission": "READ",
        "permissionSources": [],
        "node": {"id": "U_kg1", "databaseId": int(GH_USER_ID), "login": GH_LOGIN},
    }
    opener = RouteOpener(
        {_repo_route(): _repo_payload()},
        graphql=[_saml_page(), _collaborators_page([unresolved_edge])],
    )

    result = _run(harness, opener)

    assert result.outcome == "refused"
    assert result.reason == "baseline_unresolved"
    assert _put_route() not in opener.calls


def test_a_post_claim_refusal_records_its_reason_without_resolving(harness):
    """R6/Ruling P2: ``FAILED``+``NOT_ATTEMPTED`` alone is indistinguishable
    from an operation that was never touched. A post-claim refusal (this one:
    the baseline is unresolved) must record the reason on the row WITHOUT
    resolving the operation -- ``grant_pending``/``not_attempted`` survive
    unchanged, only ``resolution_reason`` is new, so a later definitive
    resolution (or the reconcile sweep) can still see why the last attempt
    stopped."""
    harness.publish_snapshots()
    unresolved_edge = {
        "permission": "READ",
        "permissionSources": [],
        "node": {"id": "U_kg1", "databaseId": int(GH_USER_ID), "login": GH_LOGIN},
    }
    opener = RouteOpener(
        {_repo_route(): _repo_payload()},
        graphql=[_saml_page(), _collaborators_page([unresolved_edge])],
    )

    result = _run(harness, opener)

    assert result.outcome == "refused"
    assert result.reason == "baseline_unresolved"

    key = harness.intent().entitlement_key()
    operation = harness.entitlements.read_operation_for_action(key)
    assert operation.state is OperationLifecycleState.GRANT_PENDING
    assert operation.outcome.value == "not_attempted"
    assert operation.resolution_reason == result.reason


def test_a_throttled_reason_annotation_does_not_escape_the_refusal(harness, monkeypatch):
    """``_refused_after_claim`` must swallow a non-conditional ``ClientError``
    from ``record_refusal_reason`` exactly as the expiry and freeze sites
    already do (both catch ``(EntitlementStoreError, ClientError)``) --
    an escape here would propagate out of ``execute_grant``, get treated as
    a PRE-CLAIM failure by the handler, and get REPORTED for redelivery: the
    exact double-processing hazard post-claim refusals exist to avoid."""
    harness.publish_snapshots()
    unresolved_edge = {
        "permission": "READ",
        "permissionSources": [],
        "node": {"id": "U_kg1", "databaseId": int(GH_USER_ID), "login": GH_LOGIN},
    }
    opener = RouteOpener(
        {_repo_route(): _repo_payload()},
        graphql=[_saml_page(), _collaborators_page([unresolved_edge])],
    )

    def _throttled(*args, **kwargs):
        raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow down"}}, "UpdateItem")

    monkeypatch.setattr(harness.entitlements, "record_refusal_reason", _throttled)

    result = _run(harness, opener)

    assert result.outcome == "refused"
    assert result.reason == "baseline_unresolved"


# ---------------------------------------------------------------------------
# 2b. THE CLAIM TAKES THE WORKER'S LEASE, SO NO EXIT AFTER IT IS INVISIBLE
# ---------------------------------------------------------------------------
#
# ``consume_authorization`` used to leave a lease-less GRANT_PENDING row. The
# reconciliation sweep reaches a row only through the due index, which only a
# lease populates, so every exit between the claim and step 6's own lease
# write stranded the row: nothing reaped it, nothing paged, and
# ``begin_operation`` refused every later operation on the entitlement (grant
# AND revoke) as ``operation_in_flight``.


def _assert_row_is_leased_by_this_invocation(harness, key, *, remaining_ms=25_000, now=NOW):
    operation = harness.item(key, "OPERATION")
    deadline = now + timedelta(milliseconds=remaining_ms)
    assert operation["lease_owner"] == WORKER_ID
    assert operation["lease_expires_at"] == deadline.isoformat()
    assert operation["due_kind"] == "lease"
    assert int(operation["due_at"]) == int(deadline.timestamp())
    return operation


def test_execute_grant_claims_under_its_invocation_deadline(harness):
    """A refusal BEFORE step 6 (here the broker refusing as the pre-fix nonce
    check did in prod: ``broker_operation_superseded``) must leave the row
    leased under this invocation's deadline and findable through the due
    index."""
    from src.github_jit.entitlement_store import DueKind

    harness.publish_snapshots()
    lambda_client = FakeLambda({"outcome": "refused", "reason": "operation_superseded"})

    result = _run(harness, RouteOpener({}), lambda_client=lambda_client)

    assert result.outcome == "refused"
    assert result.reason == "broker_operation_superseded"
    key = harness.intent().entitlement_key()
    operation = _assert_row_is_leased_by_this_invocation(harness, key)
    assert operation["state"] == OperationLifecycleState.GRANT_PENDING.value
    assert operation["outcome"] == "not_attempted"
    assert operation["resolution_reason"] == "broker_operation_superseded"
    deadline = NOW + timedelta(milliseconds=25_000)
    due = harness.entitlements.find_due(DueKind.LEASE, now=deadline + timedelta(seconds=1))
    assert [d.entitlement_key for d in due] == [key]


def test_a_crash_between_claim_and_lease_still_leaves_a_reapable_row(harness, monkeypatch):
    """No refusal site runs on a crash, so a fix that only annotates or
    resolves each refusal cannot cover this: the claim itself has to carry the
    lease."""
    from src.github_jit.entitlement_store import DueKind

    harness.publish_snapshots()

    def throttled(*args, **kwargs):
        raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow down"}}, "Query")

    monkeypatch.setattr(harness.entitlements, "read_active_grants_for_action", throttled)

    with pytest.raises(ClientError):
        _run(harness, _happy_routes())

    key = harness.intent().entitlement_key()
    _assert_row_is_leased_by_this_invocation(harness, key)
    deadline = NOW + timedelta(milliseconds=25_000)
    due = harness.entitlements.find_due(DueKind.LEASE, now=deadline + timedelta(seconds=1))
    assert [d.entitlement_key for d in due] == [key]

    # End to end: the sweep actually reaps it, not merely finds it due.
    from src.github_jit.config import GitHubJitConfig
    from src.github_jit.reconcile import reconcile_due_work

    class _NoQueue:
        def send_message(self, **kwargs):
            raise AssertionError("a never-attempted grant must not enqueue a revoke")

    alerts = []
    swept = reconcile_due_work(
        entitlement_store=harness.entitlements,
        sqs_client=_NoQueue(),
        revoke_queue_url="https://sqs.us-east-1.amazonaws.com/123456789012/cloud-access-bot-github-revoke",
        config=GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180),
        sweep_id="sweep-t8",
        now=deadline + timedelta(seconds=1),
        alert=lambda **fields: alerts.append(fields),
    )
    assert swept.failed_unattempted == 1


def test_a_throttled_step_6_lease_write_is_a_decided_refusal_not_an_escape(harness, monkeypatch):
    """Only ``EntitlementStoreError`` was caught here, so a throttle escaped
    ``execute_grant``: the handler reported a batch failure, and the
    redelivery observed the replay and was ACKed -- a burned attempt for a
    refusal that was already decidable. The claim's own lease keeps the row
    reapable."""
    real = EntitlementStore.advance_generation
    state = {"tripped": False}

    def throttled_once(self, *args, **kwargs):
        if kwargs.get("lease_owner") is not None and not state["tripped"]:
            state["tripped"] = True
            raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow down"}}, "UpdateItem")
        return real(self, *args, **kwargs)

    monkeypatch.setattr(EntitlementStore, "advance_generation", throttled_once)

    result = _run(harness, _happy_routes())

    assert result.outcome == "refused"
    assert result.reason == "lease_write_failed"
    assert state["tripped"]
    key = harness.intent().entitlement_key()
    operation = _assert_row_is_leased_by_this_invocation(harness, key)
    assert operation["state"] == OperationLifecycleState.GRANT_PENDING.value
    assert operation["resolution_reason"] == "lease_write_failed"
    assert harness.item(key, f"GRANT#{grant_id_for(INTENT_ID)}") is None


def test_a_post_lease_refusal_keeps_the_re_stamped_lease_and_bumped_generation(harness, monkeypatch):
    """Step 6 still runs: it re-stamps the same lease while advancing the
    generation, which is the fencing token for steps 7-10. The claim already
    holding a lease must not turn step 6 into a no-op."""

    def refuse(**kwargs):
        raise ClientError({"Error": {"Code": "ValidationException", "Message": "nope"}}, "CreateSchedule")

    monkeypatch.setattr(harness.scheduler, "create_schedule", refuse)

    result = _run(harness, _happy_routes())

    assert result.outcome == "refused"
    assert result.reason == "expiry_SchedulingError"
    key = harness.intent().entitlement_key()
    operation = _assert_row_is_leased_by_this_invocation(harness, key)
    claim_generation = 1  # begin_operation always opens the row at generation 1
    assert int(operation["generation"]) == claim_generation + 1, (
        "step 6 must advance the generation exactly once past the claim's"
    )


# ---------------------------------------------------------------------------
# 3. ALREADY-SUFFICIENT ACCESS CREATES NO MANAGED LEASE
# ---------------------------------------------------------------------------


def test_already_sufficient_access_creates_no_managed_lease_and_writes_nothing(harness):
    """The user ALREADY holds ``write`` directly, independently of us.

    Creating a managed grant here would give expiry a role to "restore" that
    the user held on their own -- so this system would eventually REMOVE
    access it never granted. Hence: no PUT, no grant row, and above all no
    RESERVATION and no schedule.
    """
    harness.publish_snapshots()
    opener = RouteOpener(
        {_repo_route(): _repo_payload()},
        graphql=[_saml_page(), _collaborators_page([_direct_edge("write")])],
    )

    result = _run(harness, opener)

    assert result.outcome == "sufficient"
    assert result.reason == "already_sufficient"
    assert _put_route() not in opener.calls, "GitHub was written to for access that already existed"

    key = harness.intent().entitlement_key()
    rows = harness.items(key)

    # NO MANAGED LEASE. Asserted as the ABSENCE of the two rows that
    # constitute one, not as "nothing was written" -- the BASELINE row is a
    # legitimate write here (it is what expiry would restore, and capturing it
    # is not the same as leasing).
    assert not [sk for sk in rows if sk.startswith("GRANT#")], "a managed grant was created for existing access"
    assert not [sk for sk in rows if sk.startswith("SCHEDULE#")], (
        "an expiry reservation was created for a grant that never happened"
    )
    with pytest.raises(harness.scheduler.exceptions.ResourceNotFoundException):
        harness.scheduler.get_schedule(Name=f"github-expiry-{grant_id_for(INTENT_ID)}", GroupName=SCHEDULE_GROUP)


def test_already_sufficient_records_its_reason_on_the_operation(harness):
    """R6/Ruling P2: ``FAILED``+``NOT_ATTEMPTED`` alone is indistinguishable
    from a refusal. The reason is what lets the authority and F say 'no
    change' instead of 'Not granted' -- Task 9 classifies exactly on this
    field."""
    harness.publish_snapshots()
    opener = RouteOpener(
        {_repo_route(): _repo_payload()},
        graphql=[_saml_page(), _collaborators_page([_direct_edge("admin")])],
    )

    result = _run(harness, opener)

    assert result.outcome == "sufficient"
    key = harness.intent().entitlement_key()
    operation = harness.entitlements.read_operation_for_action(key)
    assert operation.state is OperationLifecycleState.FAILED
    assert operation.resolution_reason == "already_sufficient"


def test_a_throttled_already_sufficient_resolve_does_not_escape(harness, monkeypatch):
    """Fix round 1 (M2, Opus review). ``_resolve_operation`` (the
    already-sufficient / invitation resolve helper) must swallow a
    non-conditional ``ClientError`` from ``advance_generation``, matching
    every other best-effort call site in ``grant.py``. Catching only
    ``EntitlementStoreError`` let a throttle escape ``execute_grant`` on
    exactly the already-sufficient short-circuit -- the operation would then
    stay unresolved with no reason recorded, and the sweep would later fail
    it with nothing to say why."""
    harness.publish_snapshots()
    opener = RouteOpener(
        {_repo_route(): _repo_payload()},
        graphql=[_saml_page(), _collaborators_page([_direct_edge("admin")])],
    )

    def _throttled(*args, **kwargs):
        raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow down"}}, "UpdateItem")

    monkeypatch.setattr(harness.entitlements, "advance_generation", _throttled)

    result = _run(harness, opener)

    assert result.outcome == "sufficient"
    assert result.reason == "already_sufficient"


def test_a_HIGHER_existing_direct_role_is_also_sufficient(harness):
    """``admin`` already held satisfies a ``write`` request. Sufficiency is an
    INEQUALITY on the shared role ordering, not string equality -- an equality
    test would re-grant a lower role to somebody who already has more."""
    harness.publish_snapshots()
    opener = RouteOpener(
        {_repo_route(): _repo_payload()},
        graphql=[_saml_page(), _collaborators_page([_direct_edge("admin")])],
    )

    result = _run(harness, opener)

    assert result.outcome == "sufficient"
    assert _put_route() not in opener.calls


def test_a_LOWER_existing_direct_role_is_NOT_sufficient_and_is_granted(harness):
    """The mirror of the two above, and the reason they are not vacuous: an
    existing ``read`` does NOT satisfy a ``write`` request, so the grant
    proceeds normally.

    Without this, "sufficient" could be returned for every input and both
    tests above would still pass.
    """
    harness.publish_snapshots()
    opener = RouteOpener(
        {
            _repo_route(): [_repo_payload(), _repo_payload()],
            _put_route(): _json(204, {}),
            _permission_route(): _json(200, {"permission": "write", "role_name": "write"}),
        },
        graphql=[
            _saml_page(),
            _collaborators_page([_direct_edge("read")]),  # baseline: read, PRESERVED
            _collaborators_page([_direct_edge("read")]),  # pre-write state
            _collaborators_page([_direct_edge("write")]),  # post-write: elevated
        ],
    )

    result = _run(harness, opener)

    assert result.outcome == "active"
    assert opener.count(_put_route()) == 1

    key = harness.intent().entitlement_key()
    # AND THE BASELINE RECORDS THE ROLE TO GO BACK TO -- not the elevated one.
    baseline = harness.item(key, "BASELINE")
    assert baseline["baseline_direct_role"] == "read"


def _store_baseline(harness, role: str | None) -> str:
    """The baseline an earlier request on this entitlement left behind."""
    from src.github_jit.models import DirectBaseline

    key = harness.intent().entitlement_key()
    state = DirectBaseline.State.ABSENT if role is None else DirectBaseline.State.PRESENT
    harness.entitlements.save_first_baseline(
        key,
        DirectBaseline(
            state=state,
            direct_role=role,
            source=DirectBaseline.Source.PERMISSION_SOURCES,
            observed_at=NOW - timedelta(days=30),
            evidence_ref="earlier",
        ),
        now=NOW - timedelta(days=30),
    )
    return key


def test_a_stored_role_removed_on_github_is_refreshed_and_the_grant_proceeds(harness):
    """The stored ``write`` is gone on GitHub: it must not answer the request,
    and expiry must not put it back."""
    key = _store_baseline(harness, "write")
    harness.publish_snapshots()
    opener = RouteOpener(
        {
            _repo_route(): [_repo_payload(), _repo_payload()],
            _put_route(): _json(204, {}),
            _permission_route(): _json(200, {"permission": "write", "role_name": "write"}),
        },
        graphql=[
            _saml_page(),
            _baseline_absent(),  # the live re-check: the stored write is gone
            _baseline_absent(),  # pre-write state
            _collaborators_page([_direct_edge("write")]),
        ],
    )

    result = _run(harness, opener)

    assert result.outcome == "active", result.reason
    assert opener.count(_put_route()) == 1
    refreshed = harness.entitlements.read_baseline_for_action(key)
    assert refreshed.state.value == "absent"
    assert refreshed.direct_role is None


def test_a_stored_role_lowered_below_the_request_is_refreshed_and_the_grant_proceeds(harness):
    """Stored ``read``, nothing live, ``write`` requested."""
    key = _store_baseline(harness, "read")
    harness.publish_snapshots()
    opener = RouteOpener(
        {
            _repo_route(): [_repo_payload(), _repo_payload()],
            _put_route(): _json(204, {}),
            _permission_route(): _json(200, {"permission": "write", "role_name": "write"}),
        },
        graphql=[_saml_page(), _baseline_absent(), _baseline_absent(), _collaborators_page([_direct_edge("write")])],
    )

    result = _run(harness, opener)

    assert result.outcome == "active", result.reason
    assert harness.entitlements.read_baseline_for_action(key).direct_role is None
    assert not harness.entitlements.read_operation_for_action(key).frozen


def test_a_live_role_stronger_than_the_stored_one_still_freezes(harness):
    key = _store_baseline(harness, "read")
    harness.publish_snapshots()
    opener = RouteOpener(
        {_repo_route(): _repo_payload()},
        graphql=[
            _saml_page(),
            _collaborators_page([_direct_edge("admin")]),
            _collaborators_page([_direct_edge("admin")]),
        ],
    )

    result = _run(harness, opener)

    assert result.reason == "pre_write_state_drifted"
    assert _put_route() not in opener.calls
    assert harness.entitlements.read_operation_for_action(key).frozen
    assert harness.entitlements.read_baseline_for_action(key).direct_role == "read"


def test_a_weaker_live_role_that_still_covers_the_request_becomes_the_baseline(harness):
    key = _store_baseline(harness, "admin")
    harness.publish_snapshots()
    opener = RouteOpener(
        {_repo_route(): _repo_payload()},
        graphql=[_saml_page(), _collaborators_page([_direct_edge("write")])],
    )

    result = _run(harness, opener)

    assert result.outcome == "sufficient"
    assert harness.entitlements.read_baseline_for_action(key).direct_role == "write"


def test_a_stored_role_that_cannot_be_rechecked_is_neither_trusted_nor_replaced(harness):
    key = _store_baseline(harness, "write")
    harness.publish_snapshots()
    opener = RouteOpener(
        {_repo_route(): _repo_payload()},
        graphql=[_saml_page(), _json(200, {"errors": [{"message": "timeout"}], "data": None})],
    )

    result = _run(harness, opener)

    assert result.outcome == "refused"
    assert result.reason == "baseline_recheck_unknown"
    assert _put_route() not in opener.calls
    assert harness.entitlements.read_baseline_for_action(key).direct_role == "write"


def test_a_stored_role_is_not_replaced_beside_an_unrevoked_grant(harness):
    harness.publish_snapshots()
    first = _run(harness, _happy_routes())
    assert first.outcome == "active"
    key = harness.intent().entitlement_key()
    # Make the stored baseline cover the second request on its own.
    harness.entitlements._table.update_item(
        Key={"pk": f"ENT#{key}", "sk": "BASELINE"},
        UpdateExpression="SET baseline_state = :state, baseline_direct_role = :role",
        ExpressionAttributeValues={":state": "present", ":role": "write"},
    )
    second = harness.authorize(dataclasses.replace(harness.intent(role="write"), intent_id="intent-2"))
    opener = RouteOpener({_repo_route(): _repo_payload()}, graphql=[_saml_page(), _baseline_absent()])

    result = _run(harness, opener, token=second)

    assert result.outcome == "sufficient"
    assert harness.entitlements.read_baseline_for_action(key).direct_role == "write"


# ---------------------------------------------------------------------------
# 4. AN INVITATION IS NOT A GRANT
# ---------------------------------------------------------------------------


def _invitation_routes(*, body, delete=None) -> RouteOpener:
    routes = {
        _repo_route(): _repo_payload(),
        _put_route(): body,
    }
    if delete is not None:
        routes[f"DELETE /repos/{ORG_LOGIN}/{REPO_NAME}/invitations/4242"] = delete
    return RouteOpener(
        routes,
        graphql=[_saml_page(), _baseline_absent(), _baseline_absent()],
    )


def test_a_returned_invitation_is_not_success_and_is_cancelled(harness):
    """A ``201`` means GitHub created an INVITATION: the user holds no role
    until they accept. It must not be marked active, and the artefact must be
    cancelled under the same durable intent (spec section 7)."""
    opener = _invitation_routes(
        body=_json(201, {"id": 4242, "invitee": {"login": GH_LOGIN}}),
        delete=_json(204, {}),
    )

    result = _run(harness, opener)

    assert result.outcome == "pending", "an invitation was reported as a granted role"
    assert result.reason == "invitation_created"
    assert result.invitation_id == 4242

    # DURABLY CANCELLED, by a real call to the cancellation endpoint.
    assert opener.count(f"DELETE /repos/{ORG_LOGIN}/{REPO_NAME}/invitations/4242") == 1

    key = harness.intent().entitlement_key()
    assert not [sk for sk in harness.items(key) if sk.startswith("GRANT#")], (
        "an invitation produced a managed grant row"
    )
    operation = harness.item(key, "OPERATION")
    assert operation["state"] == OperationLifecycleState.GRANT_PENDING.value
    assert operation["outcome"] == "unknown"
    assert operation["manual_review"] is True


def _audit_event(rows: dict, evidence_id: str) -> dict:
    """The one audit row whose ``event_id`` starts with ``evidence_id#`` --
    ``_record_evidence`` suffixes it with the write's own timestamp, so an
    exact-key lookup would be a guess at a value the test never controls."""
    matches = [row["event"] for row in rows.values() if row["event_id"].startswith(f"{evidence_id}#")]
    assert len(matches) == 1, (evidence_id, sorted(rows))
    return matches[0]


def test_the_invitation_is_recorded_BEFORE_the_cancel_is_attempted(harness):
    """ORDER, not just outcome. If the cancel fails or the invocation dies
    mid-cleanup, the artefact must already be on record -- cleaning up
    something nobody wrote down is not cleanup.

    Proven by making the CANCEL fail and asserting the record survives.

    M11: read from the AUDIT table, not the authority table -- the worker
    holds PutItem on the audit table only (github_jit.tf), so this is where
    the write actually lands in production.
    """
    opener = _invitation_routes(
        body=_json(201, {"id": 4242, "invitee": {"login": GH_LOGIN}}),
        delete=_json(500, {"message": "boom"}),
    )

    result = _run(harness, opener)

    assert result.outcome == "pending"
    rows = harness.audit_rows_for(INTENT_ID)
    evidence = _audit_event(rows, f"invitation-{grant_id_for(INTENT_ID)}")
    assert evidence is not None, "the invitation was not recorded before cleanup was attempted"
    assert evidence["invitation_id"] == 4242

    cleanup = _audit_event(rows, f"invitation-cleanup-{grant_id_for(INTENT_ID)}")
    assert cleanup["cancelled"] is False, "a failed cancellation was recorded as done"


def test_an_invitation_with_no_addressable_id_is_recorded_rather_than_dropped(harness):
    """``invitation_id`` can be ``None`` on a perfectly VALID invitation: the
    STATUS decides, the body only refines the id (Task 12). An invitation that
    exists and cannot be cancelled automatically is an operator's problem --
    it must never be silently dropped, and no DELETE may be attempted against
    an id we do not have."""
    opener = _invitation_routes(body=_json(201, {"not_an_invitation_body": True}))

    result = _run(harness, opener)

    assert result.outcome == "pending"
    assert result.reason == "invitation_unaddressable"
    assert result.invitation_id is None
    # NO cancellation call was invented from a missing id.
    assert not [call for call in opener.calls if call.startswith("DELETE")]

    evidence = _audit_event(harness.audit_rows_for(INTENT_ID), f"invitation-{grant_id_for(INTENT_ID)}")
    assert evidence is not None
    assert evidence["invitation_id"] is None
    assert evidence["reason"] == "invitation_unaddressable"


def test_invitation_evidence_goes_to_the_audit_table_not_the_authority_table(harness):
    """M11: the worker holds no ``PutItem`` on the authority table (only
    GetItem/Query -- ``test_the_worker_roles_cannot_write_the_authority_table``
    in tests/terraform pins this). The old ``save_evidence`` write was
    ``AccessDenied`` in production and silently swallowed by
    ``_record_evidence``'s best-effort ``except Exception`` -- so the bug
    produced no error anywhere, only a missing row. Proven here by patching
    ``save_evidence`` on the REAL store (never invoked if the fix is right)
    and asserting the evidence landed in the audit table instead."""
    harness.publish_snapshots()
    token = harness.authorize(harness.intent())

    calls = []
    harness.authority.save_evidence = lambda *a, **k: calls.append(("save_evidence", a, k))

    opener = _invitation_routes(
        body=_json(201, {"id": 4242, "invitee": {"login": GH_LOGIN}}),
        delete=_json(204, {}),
    )
    result = _run(harness, opener, token=token)

    assert result.outcome == "pending"
    assert calls == [], "invitation evidence was written through save_evidence -- the authority table"
    rows = harness.audit_rows_for(INTENT_ID)
    assert _audit_event(rows, f"invitation-{grant_id_for(INTENT_ID)}")["invitation_id"] == 4242
    assert _audit_event(rows, f"invitation-cleanup-{grant_id_for(INTENT_ID)}")["cancelled"] is True


# ---------------------------------------------------------------------------
# 5. VERIFICATION IS INDEPENDENT OF THE WRITE'S OWN ANSWER
# ---------------------------------------------------------------------------


def test_a_204_is_not_proof_and_a_mismatched_direct_role_is_never_marked_active(harness):
    """VERIFICATION FAILURE. The PUT returns ``204`` -- success by the
    endpoint's own account -- but the independent direct read shows a
    DIFFERENT role.

    A 204 is idempotency, not proof: the endpoint answers the same way whether
    or not it changed anything. Marking active on the strength of it is
    exactly the mistake this step exists to prevent.
    """
    harness.publish_snapshots()
    opener = RouteOpener(
        {
            _repo_route(): [_repo_payload(), _repo_payload()],
            _put_route(): _json(204, {}),
            _permission_route(): _json(200, {"permission": "write", "role_name": "write"}),
        },
        graphql=[
            _saml_page(),
            _baseline_absent(),
            _baseline_absent(),
            _collaborators_page([_direct_edge("read")]),  # NOT the write we asked for
        ],
    )

    result = _run(harness, opener)

    assert result.outcome == "pending"
    assert result.reason == "verification_mismatch"

    key = harness.intent().entitlement_key()
    assert not [sk for sk in harness.items(key) if sk.startswith("GRANT#")]
    assert harness.item(key, "OPERATION")["state"] == OperationLifecycleState.GRANT_PENDING.value


def test_an_unreadable_verification_leaves_the_operation_pending_not_failed(harness):
    """The post-write read is UNRESOLVED. The role may well be live on GitHub,
    so this is PENDING (something might have happened) and never a refusal
    (nothing happened) -- Task 12's NOT_ATTEMPTED/UNKNOWN split, applied to the
    worker's own verdict. The lease deadline is what Task 19 quarantines on."""
    harness.publish_snapshots()
    opener = RouteOpener(
        {
            _repo_route(): [_repo_payload(), _repo_payload()],
            _put_route(): _json(204, {}),
        },
        graphql=[
            _saml_page(),
            _baseline_absent(),
            _baseline_absent(),
            _json(200, {"errors": [{"message": "timeout"}], "data": None}),  # PARTIAL = UNKNOWN
        ],
    )

    result = _run(harness, opener)

    assert result.outcome == "pending"
    assert result.reason == "verification_unresolved"
    assert result.wrote_to_github is True

    key = harness.intent().entitlement_key()
    operation = harness.item(key, "OPERATION")
    assert operation["state"] == OperationLifecycleState.GRANT_PENDING.value
    # THE INVOCATION DEADLINE IS ON RECORD, so a successor can tell "still
    # running" from "gone, with an unknown call behind it".
    assert operation["lease_owner"] == WORKER_ID
    assert operation["lease_expires_at"] == (NOW + timedelta(milliseconds=25_000)).isoformat()


def test_an_effective_role_below_the_request_is_not_active_either(harness):
    """The DIRECT role verifies, but the EFFECTIVE role does not reach what
    was requested. Both readings must agree before the grant is called active;
    the effective read is corroboration, never a substitute -- it returns the
    HIGHEST role and can never establish a DIRECT one."""
    harness.publish_snapshots()
    opener = RouteOpener(
        {
            _repo_route(): [_repo_payload(), _repo_payload()],
            _put_route(): _json(204, {}),
            _permission_route(): _json(200, {"permission": "pull", "role_name": "read"}),
        },
        graphql=[
            _saml_page(),
            _baseline_absent(),
            _baseline_absent(),
            _collaborators_page([_direct_edge("write")]),
        ],
    )

    result = _run(harness, opener)

    assert result.outcome == "pending"
    assert result.reason == "effective_below_requested"


def test_an_unknown_write_is_never_retried_and_never_undone(harness):
    """The PUT itself is UNKNOWN (a 500). A mutation that timed out may still
    have applied, so it is attempted AT MOST ONCE and is NOT undone from here:
    "fixing" an ambiguous write would be acting on a state nobody has
    established. The expiry schedule already exists, so even an applied-but-
    unrecorded role still expires."""
    harness.publish_snapshots()
    opener = RouteOpener(
        {
            _repo_route(): _repo_payload(),
            _put_route(): _json(500, {"message": "server error"}),
        },
        graphql=[_saml_page(), _baseline_absent(), _baseline_absent()],
    )

    result = _run(harness, opener)

    assert result.outcome == "pending"
    assert opener.count(_put_route()) == 1, "an ambiguous mutation was retried"
    assert not [call for call in opener.calls if call.startswith("DELETE")], "an unknown write was undone"

    # THE SAFETY NET: expiry is already durable, so the possibly-applied role
    # is still revoked on schedule.
    schedule = harness.scheduler.get_schedule(Name=f"github-expiry-{grant_id_for(INTENT_ID)}", GroupName=SCHEDULE_GROUP)
    assert schedule is not None


# ---------------------------------------------------------------------------
# 6. DUPLICATE QUEUE DELIVERY
# ---------------------------------------------------------------------------


def test_a_duplicate_delivery_observes_and_never_grants_twice(harness):
    """The SAME envelope delivered twice. SQS is at-least-once, so this is
    normal traffic, not an attack.

    The second delivery finds the nonce marker already consumed and OBSERVES.
    Re-running the grant on the strength of "my message said grant_pending"
    is the double-grant the nonce exists to prevent -- and the predecessor's
    PUT may still be in flight.
    """
    harness.publish_snapshots()
    token = harness.authorize(harness.intent())

    first = _run(harness, _happy_routes(), token=token)
    assert first.outcome == "active"

    # The redelivery gets an opener that refuses EVERY route: any GitHub call
    # at all is a failure of this test.
    replay_opener = RouteOpener({})
    second = _run(harness, replay_opener, token=token)

    assert second.outcome == "active"
    assert second.reason == "already_active", "a redelivery re-executed the grant"
    assert replay_opener.calls == [], "a redelivery called GitHub"

    key = harness.intent().entitlement_key()
    grants = [sk for sk in harness.items(key) if sk.startswith("GRANT#")]
    assert len(grants) == 1, f"a redelivery produced a second grant row: {grants}"


def test_a_redelivery_while_the_grant_is_still_pending_does_not_act(harness):
    """The redelivery arrives while the predecessor is STILL PENDING (its
    outcome unknown). It must observe, not act: the predecessor's PUT may be
    in flight, and a second one would be a second write."""
    harness.publish_snapshots()
    token = harness.authorize(harness.intent())

    pending_opener = RouteOpener(
        {_repo_route(): _repo_payload(), _put_route(): _json(500, {"message": "boom"})},
        graphql=[_saml_page(), _baseline_absent(), _baseline_absent()],
    )
    first = _run(harness, pending_opener, token=token)
    assert first.outcome == "pending"

    replay_opener = RouteOpener({})
    second = _run(harness, replay_opener, token=token)

    assert second.outcome == "pending"
    assert second.reason == "redelivery_observed"
    assert replay_opener.calls == []


# ---------------------------------------------------------------------------
# 7. THE BROKER BOUNDARY
# ---------------------------------------------------------------------------


def test_a_broker_refusal_stops_the_grant_and_is_branched_on_by_outcome(harness):
    """The broker NEVER raises for a malformed event -- it returns a
    structured refusal. Branching on ``outcome`` is therefore the only correct
    read; treating the response as truthy would proceed with no token."""
    harness.publish_snapshots()
    opener = RouteOpener({})
    lambda_client = FakeLambda({"outcome": "refused", "reason": "api_reserve_exhausted"})

    result = _run(harness, opener, lambda_client=lambda_client)

    assert result.outcome == "refused"
    assert result.reason == "broker_api_reserve_exhausted"
    assert opener.calls == []


def test_the_grant_lane_is_chosen_by_which_function_is_invoked_not_by_a_payload_field(harness):
    """THE LANE IS THE ENDPOINT. The worker invokes the grant broker function
    by name and sends an IDENTIFIER ONLY -- no lane, no repository, no
    installation. Every value that ends up in the token's scope is read from
    durable state inside the broker."""
    harness.publish_snapshots()
    lambda_client = FakeLambda(_broker_issued())

    _run(harness, _happy_routes(), lambda_client=lambda_client)

    assert len(lambda_client.invocations) == 1
    function_name, payload = lambda_client.invocations[0]
    assert function_name == "cloud-access-bot-github-broker-grant"
    assert payload == {"intent_id": INTENT_ID}, (
        "the broker event carried more than an identifier; scope must come from durable state"
    )


def test_the_token_is_never_written_to_durable_state_or_returned(harness):
    """A token in an audit row, an evidence payload or a result object is a
    credential at rest. The audit event records ISSUANCE METADATA only."""
    harness.publish_snapshots()
    result = _run(harness, _happy_routes())

    assert "ghs_" not in json.dumps(dataclasses.asdict(result))

    audit = boto3.resource("dynamodb", region_name="us-east-1").Table(AUDIT_TABLE).scan()["Items"]
    entitlements = boto3.resource("dynamodb", region_name="us-east-1").Table(ENTITLEMENT_TABLE).scan()["Items"]
    authority = boto3.resource("dynamodb", region_name="us-east-1").Table(AUTHORITY_TABLE).scan()["Items"]
    dumped = json.dumps(audit + entitlements + authority, default=str)
    assert "ghs_installationtoken" not in dumped, "the installation token reached durable state"

    # ...and the issuance metadata IS recorded (so the assertion above is not
    # passing merely because nothing was written at all).
    assert any((row.get("event") or {}).get("event") == TOKEN_ISSUANCE_AUDIT_EVENT for row in audit), audit


# ---------------------------------------------------------------------------
# 8. THE BRIEF'S PROHIBITIONS, ASSERTED FROM SOURCE
#
# These are AST/source assertions rather than behavioural ones because the
# property is an ABSENCE. A behavioural test can only show that the forbidden
# path was not taken on the inputs it happened to try; scanning the source
# shows there is no such path to take.
# ---------------------------------------------------------------------------


def _grant_sources() -> dict:
    """The two modules' source with COMMENTS AND DOCSTRINGS STRIPPED.

    Stripping them is load-bearing, not tidiness. Both modules DOCUMENT these
    prohibitions ("no role assumption", "no AWS credential reads"), so a pin
    that could not tell prose from code would forbid explaining the boundary
    it exists to protect -- and the only remedy would be deleting the
    explanation. Task 16 hit exactly this and stripped comments for the same
    reason.
    """
    import ast
    import io
    import tokenize
    from pathlib import Path

    root = Path(__file__).parents[2] / "src"
    sources = {}
    for rel in ("github_jit/grant.py", "app_github_grant.py"):
        raw = (root / rel).read_text()
        # 1. Comments, via the tokenizer (a regex would eat '#' inside strings).
        kept = []
        for token in tokenize.generate_tokens(io.StringIO(raw).readline):
            if token.type != tokenize.COMMENT:
                kept.append(token)
        stripped = tokenize.untokenize(kept)
        # 2. Docstrings, via the AST.
        tree = ast.parse(stripped)
        for node in ast.walk(tree):
            if (
                isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                and node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                node.body.pop(0)
        sources[rel] = ast.unparse(tree)
    return sources


def test_the_grant_path_never_uses_the_shared_provider_factory_or_a_direct_fallback():
    """No provider factory, no direct provider fallback. The GitHub transport
    is reached ONLY through the client built from a brokered token."""
    for rel, source in _grant_sources().items():
        for forbidden in ("get_provider", "provider_factory", "src.services.providers", "from src.providers"):
            assert forbidden not in source, f"{rel} reaches for the shared provider surface via {forbidden!r}"


def test_the_grant_path_reads_no_aws_credentials_and_assumes_no_role():
    """The Lambda's own execution role is the only identity involved."""
    for rel, source in _grant_sources().items():
        for forbidden in (
            "assume_role",
            "AssumeRole",
            "aws_access_key_id",
            "aws_secret_access_key",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "get_credentials",
        ):
            assert forbidden not in source, f"{rel} performs a credential/role operation via {forbidden!r}"


def test_the_business_logic_module_constructs_no_aws_client_at_all():
    """Every AWS client is a PARAMETER of ``execute_grant``.

    Scoped to ``grant.py``: the handler legitimately builds clients (that is
    what an adapter is for), but the module holding the ordering must not, or
    it could reach a service nobody granted it.
    """
    import ast

    source = _grant_sources()["github_jit/grant.py"]
    tree = ast.parse(source)

    calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr in {"client", "resource"}
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "boto3"
    ]
    assert calls == [], "grant.py constructs an AWS client instead of receiving one"
    assert "import boto3" not in source


def test_the_worker_records_its_invocation_deadline_for_successors():
    """Task 19 quarantines unknown calls on this. Asserted at the SIGNATURE,
    so it cannot be dropped to a local default: ``invocation_deadline`` is a
    REQUIRED keyword-only parameter with no default, which is what stops a
    caller silently substituting ``now + worker_timeout_seconds``."""
    import inspect

    from src.github_jit.grant import execute_grant

    parameter = inspect.signature(execute_grant).parameters["invocation_deadline"]
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is inspect.Parameter.empty, (
        "invocation_deadline must have no default -- a defaulted deadline is a guess about when this "
        "invocation stops, and Task 19 quarantines on it"
    )


def test_the_handler_reads_its_deadline_from_the_lambda_context():
    """...and not from the config's worker timeout. The runtime is the only
    thing that knows how much budget this invocation has LEFT."""
    from src.app_github_grant import _invocation_deadline

    class _Context:
        @staticmethod
        def get_remaining_time_in_millis():
            return 12_345

    assert _invocation_deadline(_Context(), now=NOW) == NOW + timedelta(milliseconds=12_345)

    # A context without the method must not produce a LONGER lease than a real
    # invocation would -- an over-long lease delays a successor's quarantine.
    class _Stub:
        pass

    fallback = _invocation_deadline(_Stub(), now=NOW)
    assert fallback < NOW + timedelta(
        seconds=GitHubJitConfig(clock_allowance_seconds=5, ambiguous_call_quarantine_seconds=180).worker_timeout_seconds
    )


def test_the_prohibition_pins_are_not_vacuous_after_stripping_comments():
    """THE GUARD ON THE GUARD. ``_grant_sources`` strips comments and
    docstrings, and a strip that went too far -- or a parse that silently
    returned nothing -- would make every prohibition above pass trivially.

    So: the CODE must survive, and a forbidden token planted in code must
    still be visible while the same token in a comment must not.
    """
    sources = _grant_sources()
    assert set(sources) == {"github_jit/grant.py", "app_github_grant.py"}

    grant = sources["github_jit/grant.py"]
    # Real code survived...
    assert "def execute_grant" in grant
    assert "reserve_expiry_delivery" in grant
    assert len(grant) > 3000, "the strip removed far too much"
    # ...and prose did not.
    assert "THE ORDER, AND WHAT IS DURABLE AT EACH STEP" not in grant

    # And the stripper genuinely distinguishes the two.
    import ast
    import io
    import tokenize

    def strip(text: str) -> str:
        kept = [t for t in tokenize.generate_tokens(io.StringIO(text).readline) if t.type != tokenize.COMMENT]
        return ast.unparse(ast.parse(tokenize.untokenize(kept)))

    assert "assume_role" not in strip("x = 1  # assume_role is never called\n")
    assert "assume_role" in strip("y = client.assume_role()\n")


def test_an_ABSENT_baseline_is_never_treated_as_sufficient(harness):
    """THE OTHER CONJUNCT of the sufficiency test, pinned separately.

    ``current_role is None`` means the user holds NOTHING -- a positively
    observed absence, which is the ordinary first-grant case. Folding that in
    with "has a role" (by defaulting the missing role to anything) would make
    the commonest request of all short-circuit as already-sufficient and
    silently grant nobody anything.

    Written after mutation M5b SURVIVED. THE REQUESTED ROLE HERE IS ``read``
    -- the LOWEST -- and that choice is the whole test. Substituting any
    default for a missing role (``current_role or "read"``) is indistinguishable
    from the real thing while the request is ``write``, because the defaulted
    value still compares BELOW it. Only a request for the lowest role makes a
    defaulted absence compare as SUFFICIENT, which is what isolates this
    conjunct from the comparison M6 pins.
    """
    harness.publish_snapshots()
    opener = RouteOpener(
        {
            _repo_route(): [_repo_payload(), _repo_payload()],
            _put_route(): _json(204, {}),
            _permission_route(): _json(200, {"permission": "pull", "role_name": "read"}),
        },
        graphql=[
            _saml_page(),
            _baseline_absent(),  # NOTHING held: the ordinary first grant
            _baseline_absent(),
            _collaborators_page([_direct_edge("read")]),
        ],
    )

    result = _run(harness, opener, intent_role="read")

    assert result.outcome == "active", "an absent baseline was treated as already-sufficient"
    assert opener.count(_put_route()) == 1, "the commonest case of all made no GitHub write"


# ---------------------------------------------------------------------------
# 9. THE PRE-WRITE DRIFT GATE (review round 1, Critical)
#
# The pre-write read was TAKEN AND DISCARDED: only ``pre.known`` was checked,
# so nothing acted on the role it returned. These tests pin the comparison
# itself.
# ---------------------------------------------------------------------------


def test_a_role_that_appeared_out_of_band_before_the_write_is_never_overwritten(harness):
    """THE HARM THIS PREVENTS, stated concretely.

    Baseline captured as ``read``. Somebody then grants ``admin`` BY HAND.
    A ``write`` request arrives. Without this gate the PUT DOWNGRADES the
    hand-granted admin to write, post-write verification passes (write is
    exactly what was asked for), and at expiry ``desired_direct_role``
    restores the stale ``read`` -- so the system PERMANENTLY REMOVES AN ADMIN
    ROLE IT NEVER GRANTED.

    The window is not seconds. ``capture_first_baseline`` returns the STORED
    baseline with no live read whenever a row exists, so it spans the entire
    lifetime of that row, across every gap between grants.
    """
    harness.publish_snapshots()
    key = harness.intent().entitlement_key()

    # A baseline of ``read``, captured for real by a first grant attempt.
    harness.entitlements.save_first_baseline(
        key,
        DirectBaseline(
            state=DirectBaseline.State.PRESENT,
            direct_role="read",
            source=DirectBaseline.Source.PERMISSION_SOURCES,
            observed_at=NOW,
            evidence_ref="github://permission_sources/R_repo1/77001",
        ),
        now=NOW,
    )

    opener = RouteOpener(
        {
            _repo_route(): _repo_payload(),
            _put_route(): _json(204, {}),
            _permission_route(): _json(200, {"permission": "write", "role_name": "write"}),
        },
        graphql=[
            _saml_page(),
            # THE DRIFT: an admin granted out of band since the baseline, seen
            # by the baseline re-check and again before the write.
            _collaborators_page([_direct_edge("admin")]),
            _collaborators_page([_direct_edge("admin")]),
        ],
    )

    result = _run(harness, opener)

    assert result.outcome == "refused"
    assert result.reason == "pre_write_state_drifted"
    assert _put_route() not in opener.calls, (
        "the PUT downgraded a hand-granted admin role; at expiry the stale baseline would remove it entirely"
    )

    # The stored baseline is UNTOUCHED -- still the role expiry must restore.
    assert harness.item(key, "BASELINE")["baseline_direct_role"] == "read"

    # Fix round 1 (M1): this refusal is recorded AFTER step 6's lease write,
    # so it must annotate with the POST-LEASE generation, not claim.generation
    # -- swapping the two survived mutation because both values were 1 in
    # every test the brief's three named tests exercised.
    operation = harness.entitlements.read_operation_for_action(key)
    assert operation.resolution_reason == "pre_write_state_drifted"


def test_an_overlapping_managed_grant_is_not_mistaken_for_drift(harness):
    """The comparison is against ``current_role`` -- baseline COMBINED WITH
    live managed grants -- and not against ``baseline.direct_role`` alone.

    This is the test that stops the fix from breaking overlapping grants,
    which design section 8 requires to work: a managed ``write`` already
    active over a ``read`` baseline makes the observed direct role ``write``,
    which is EXPECTED, not drift. Comparing against the baseline alone would
    refuse every second overlapping grant.
    """
    harness.publish_snapshots()
    token = harness.authorize(harness.intent(role="write"))

    first = _run(harness, _happy_routes(), token=token)
    assert first.outcome == "active"

    # A SECOND, HIGHER grant on the same entitlement while the first is live.
    second_intent = dataclasses.replace(harness.intent(role="admin"), intent_id="intent-2")
    second_token = harness.authorize(second_intent)

    opener = RouteOpener(
        {
            _repo_route(): [_repo_payload(), _repo_payload()],
            _put_route(): _json(204, {}),
            _permission_route(): _json(200, {"permission": "admin", "role_name": "admin"}),
        },
        graphql=[
            _saml_page(),
            # The managed write from the first grant -- expected, not drift.
            _collaborators_page([_direct_edge("write")]),
            _collaborators_page([_direct_edge("admin")]),
        ],
    )

    result = _run(harness, opener, token=second_token)

    assert result.outcome == "active", f"an overlapping managed grant was misread as drift ({result.reason})"


def test_an_unreadable_pre_write_state_refuses_before_the_write(harness):
    """``pre_write_state_unknown`` -- previously untested.

    Taking ownership of a state we cannot read is how a role gets overwritten
    without anyone knowing what was there.
    """
    harness.publish_snapshots()
    opener = RouteOpener(
        {_repo_route(): _repo_payload()},
        graphql=[
            _saml_page(),
            _baseline_absent(),
            # A PARTIAL GraphQL response: data alongside errors is UNKNOWN.
            _json(200, {"errors": [{"message": "timeout"}], "data": None}),
        ],
    )

    result = _run(harness, opener)

    assert result.outcome == "refused"
    assert result.reason == "pre_write_state_unknown"
    assert _put_route() not in opener.calls

    # Fix round 1 (M1): recorded with the POST-LEASE generation (step 6 has
    # already run by this point), not claim.generation -- the two coincide
    # in every test above, so only an assertion on the reason itself catches
    # the wrong value being threaded through.
    key = harness.intent().entitlement_key()
    operation = harness.entitlements.read_operation_for_action(key)
    assert operation.resolution_reason == "pre_write_state_unknown"


# ---------------------------------------------------------------------------
# 10. THE HANDLER'S BATCH-FAILURE CONTRACT (review round 1, Important)
#
# The mapping declares ReportBatchItemFailures, so an EMPTY list ACKs every
# record. The handler previously never appended, which deleted messages it had
# not processed.
#
# THE DISTINCTION THAT MATTERS IS PRE-CLAIM vs POST-CLAIM:
#   * PRE-CLAIM (KMS throttle, DynamoDB throttle in begin_operation): no
#     operation row exists, nothing is durable, and the authorization is LOST
#     unless the message returns. REPORT IT.
#   * POST-CLAIM: the operation row exists, so a redelivery OBSERVES it and a
#     retry cannot repeat the write. Reporting it would only burn attempts
#     toward the DLQ. ACK, and let the sweep own recovery.
# ---------------------------------------------------------------------------


class _Ctx:
    aws_request_id = "req-1"

    @staticmethod
    def get_remaining_time_in_millis():
        return 20_000


def _sqs_event(*bodies) -> dict:
    return {"Records": [{"messageId": f"m{index}", "body": body} for index, body in enumerate(bodies)]}


class _ThrottlingVerifier:
    """A verifier whose ``verify`` raises, and which exposes NOTHING ELSE.

    Deliberately not a MagicMock: an auto-specced double answers any attribute
    with a benign mock, so a handler that reached past ``verify`` would still
    appear to work. ``consume_authorization`` calls ``verify`` first and
    nothing before it, so a raise here is a genuine PRE-CLAIM escape.
    """

    def __init__(self, verify):
        self.verify = verify


def _stub_clients(harness, *, verify=None, opener=None):
    """Substitute the handler's ``_build_clients`` seam with the harness wiring.

    Returns the ZERO-ARGUMENT callable the seam is, producing the same client
    set ``_run`` passes to ``execute_grant`` -- so these tests exercise the
    REAL ``execute_grant`` against the REAL moto stores, and only the handler's
    client construction is replaced.

    NOT A FORGIVING FIXTURE. The default ``opener`` is an EMPTY ``RouteOpener``,
    which RAISES on any call rather than answering one: a test that does not
    script GitHub must not be able to reach it, and returning a benign default
    would let an unexpected write pass unnoticed. ``None`` is not used as the
    default either -- that is production's value and would fall through to real
    urllib and a live socket.
    """
    clients = {
        "config": harness.config,
        "verifier": _ThrottlingVerifier(verify) if verify is not None else harness.verifier,
        "authority_store": harness.authority,
        "entitlement_store": harness.entitlements,
        "catalog_store": harness.catalog,
        "scheduler_client": harness.scheduler,
        "lambda_client": FakeLambda(_broker_issued()),
        "broker_function_name": "cloud-access-bot-github-broker-grant",
        "organization_logins": ORG_LOGINS,
        "admit_organization": _admit_configured,
        "revoke_queue_arn": REVOKE_QUEUE_ARN,
        "scheduler_role_arn": SCHEDULER_ROLE_ARN,
        "opener": opener if opener is not None else RouteOpener({}),
    }
    return lambda: clients


class _FrozenDatetime(datetime):
    """``datetime.now`` pinned to the fixture clock.

    THE HANDLER READS THE WALL CLOCK (``datetime.now(UTC)``) while every
    envelope here is signed at the fixed ``NOW`` with a 120s TTL. Unfrozen,
    the success test's token is expired by wall-clock time and the delivery
    is REFUSED -- which the handler also ACKs, so the assertion would pass
    for entirely the wrong reason. Patched on the HANDLER module only;
    ``grant.py`` is untouched and receives the time as a parameter.
    """

    @classmethod
    def now(cls, tz=None):
        return NOW


def test_a_malformed_delivery_is_reported_so_it_reaches_the_dead_letter_queue(harness, monkeypatch):
    """A body with no authorization can never succeed, but ACKing it DELETES
    it -- the DLQ never sees it and the failure is invisible.

    Reported instead, so the queue's ``maxReceiveCount`` carries it to the DLQ
    where an operator can find it.
    """
    import src.app_github_grant as handler

    monkeypatch.setattr(handler, "_build_clients", _stub_clients(harness))
    response = handler.lambda_handler(_sqs_event("{not json", '{"no_authorization": true}'), _Ctx())

    assert response["batchItemFailures"] == [
        {"itemIdentifier": "m0"},
        {"itemIdentifier": "m1"},
    ], "a malformed delivery was ACKed and silently deleted rather than reaching the DLQ"


def test_a_PRE_CLAIM_failure_is_reported_so_the_authorization_is_not_lost(harness, monkeypatch):
    """A throttle before the claim leaves NO operation row. ACKing it loses a
    valid authorization until re-authorization after the envelope's TTL."""
    import src.app_github_grant as handler

    monkeypatch.setenv("FLAG_GITHUB_JIT_GRANT_ENABLED", "true")

    def throttle(*args, **kwargs):
        raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow down"}}, "Verify")

    monkeypatch.setattr(handler, "_build_clients", _stub_clients(harness, verify=throttle))
    response = handler.lambda_handler(_sqs_event(json.dumps({"authorization": "tok"})), _Ctx())

    assert response["batchItemFailures"] == [{"itemIdentifier": "m0"}], (
        "a pre-claim failure was ACKed -- the authorization is lost with no operation row behind it"
    )


def test_a_successful_delivery_is_ACKED(harness, monkeypatch):
    """The other direction, so the two above are not passing by reporting
    everything."""
    import src.app_github_grant as handler

    monkeypatch.setenv("FLAG_GITHUB_JIT_GRANT_ENABLED", "true")
    harness.publish_snapshots()
    token = harness.authorize(harness.intent())
    opener = _happy_routes()
    monkeypatch.setattr(handler, "_build_clients", _stub_clients(harness, opener=opener))
    monkeypatch.setattr(handler, "datetime", _FrozenDatetime)

    response = handler.lambda_handler(_sqs_event(json.dumps({"authorization": token})), _Ctx())

    # THE DISCRIMINATING ASSERTION, and it comes first. An empty list ALONE
    # proves nothing here: the handler ACKs a refusal too, so a token that
    # expired against the wall clock would satisfy the emptiness check while
    # never reaching GitHub at all. The PUT is what makes this a SUCCESS being
    # ACKed rather than a refusal being ACKed.
    assert _put_route() in opener.calls, (
        "no write happened -- this delivery was refused, not successful, so the empty "
        "failure list below would be green for the wrong reason"
    )
    assert response["batchItemFailures"] == []


def test_a_REFUSAL_is_ACKED_because_it_is_a_terminal_recorded_decision(harness, monkeypatch):
    """A refusal must NOT be reported.

    It is a decision with durable state behind it, and redelivering it
    re-drives the same refusal until ``maxReceiveCount`` dumps a correctly
    handled message in the DLQ. Distinct from the PRE-CLAIM case above:
    there nothing was recorded, here the outcome IS the record.

    The envelope is real and correctly signed; only its audience is wrong, so
    the REAL verifier refuses it and ``execute_grant`` returns a typed
    refusal rather than raising.
    """
    import src.app_github_grant as handler
    from src.github_jit.signing import REVOKE_AUDIENCE, AuthorizationVerifier

    monkeypatch.setenv("FLAG_GITHUB_JIT_GRANT_ENABLED", "true")
    harness.publish_snapshots()
    # A verifier expecting an audience this envelope was not minted for. The
    # constant is imported, never spelled out: a typo'd literal would refuse
    # for a reason the test did not intend.
    wrong_audience = AuthorizationVerifier(kms_client=harness.kms, key_id=harness.key_id, audience=REVOKE_AUDIENCE)
    token = harness.authorize(harness.intent())

    clients = _stub_clients(harness)()
    clients["verifier"] = wrong_audience
    monkeypatch.setattr(handler, "_build_clients", lambda: clients)
    monkeypatch.setattr(handler, "datetime", _FrozenDatetime)

    response = handler.lambda_handler(_sqs_event(json.dumps({"authorization": token})), _Ctx())

    assert response["batchItemFailures"] == [], (
        "a terminal refusal was reported as a batch failure -- the queue will re-drive a "
        "decision that is already recorded, until maxReceiveCount dumps it in the DLQ"
    )


# ---------------------------------------------------------------------------
# TASK 21: M10 (grant_enabled read at runtime) and the follow-up nudge.
# ---------------------------------------------------------------------------
#
# THE WORKER'S OWN GATE, DISTINCT FROM THE AUTHORITY'S (Task 19b, step 7).
# The authority checks before it ever sends -- this is the SECOND, independent
# check at the OTHER end of the queue: a message already in flight when the
# flag is killed must still be refused, not executed, so killing the lane
# stops an already-queued token within the reconciliation window rather than
# only stopping future ones. PRE-CLAIM: nothing is written, so ACKing is safe
# -- the authority's own sweep re-authorises or lets the envelope expire.
#
# THE NUDGE, KEYED BY THE MESSAGE'S OWN intent_id (the authority's queue
# payload already carries it -- src/app_github_authority.py's
# ``MessageBody``), fires AFTER execute_grant returns (durable state written),
# inside its own try/except so a Slack/Lambda failure can never undo or
# retry a grant.


class _Result:
    """A minimal stand-in for ``GrantResult`` -- only what the handler reads."""

    outcome = "granted"
    reason = None


def test_a_killed_grant_lane_refuses_an_in_queue_delivery_before_the_claim(monkeypatch):
    """M10: the worker itself checks ``grant_enabled`` at RUNTIME, before
    ``execute_grant`` is ever called. Nothing is durable yet, so ACKing is
    safe -- the authority's own sweep re-authorises or expires the intent."""
    import src.app_github_grant as app_github_grant

    monkeypatch.setenv("FLAG_GITHUB_JIT_GRANT_ENABLED", "false")
    called = []
    monkeypatch.setattr(app_github_grant, "_build_clients", lambda: {})
    monkeypatch.setattr("src.github_jit.grant.execute_grant", lambda *a, **k: called.append(1))
    response = app_github_grant.lambda_handler(
        {"Records": [{"messageId": "m1", "body": json.dumps({"authorization": "t", "intent_id": "i1"})}]}, _Ctx()
    )
    assert called == []
    assert response == {"batchItemFailures": []}


def test_a_malformed_body_never_reaches_the_flag_check_and_never_nudges(monkeypatch):
    """A malformed body never reaches the flag check or execute_grant at all,
    and must not nudge -- there is no intent to re-drive."""
    import src.app_github_grant as app_github_grant

    monkeypatch.setenv("FLAG_GITHUB_JIT_GRANT_ENABLED", "true")
    nudged = []
    monkeypatch.setattr(app_github_grant, "_build_clients", lambda: {})
    monkeypatch.setattr("src.github_jit.followup_nudge.nudge", lambda *a, **k: nudged.append(a))

    response = app_github_grant.lambda_handler({"Records": [{"messageId": "m1", "body": "{not json"}]}, _Ctx())

    assert response == {"batchItemFailures": [{"itemIdentifier": "m1"}]}
    assert nudged == []


def test_a_pre_claim_exception_still_reports_the_message_and_never_nudges(monkeypatch):
    """The brief's own wording: an exception escaping execute_grant BEFORE
    any claim is reported (Task 17's lesson), and there is no GrantResult to
    read an outcome from -- so it must not nudge either."""
    import src.app_github_grant as app_github_grant

    monkeypatch.setenv("FLAG_GITHUB_JIT_GRANT_ENABLED", "true")
    nudged = []
    monkeypatch.setattr(app_github_grant, "_build_clients", lambda: {})

    def _boom(*a, **k):
        raise RuntimeError("kms throttled")

    monkeypatch.setattr("src.github_jit.grant.execute_grant", _boom)
    monkeypatch.setattr("src.github_jit.followup_nudge.nudge", lambda *a, **k: nudged.append(a))

    response = app_github_grant.lambda_handler(
        {"Records": [{"messageId": "m1", "body": json.dumps({"authorization": "t", "intent_id": "i1"})}]}, _Ctx()
    )

    assert response == {"batchItemFailures": [{"itemIdentifier": "m1"}]}
    assert nudged == []


def test_the_worker_nudges_once_after_the_durable_write_and_a_failed_nudge_changes_nothing(monkeypatch):
    """The nudge fires ONLY after execute_grant returns -- so it never gates
    or reverses the grant outcome -- and a nudge that raises still leaves the
    batch response and the recorded outcome untouched."""
    import src.app_github_grant as app_github_grant

    monkeypatch.setenv("FLAG_GITHUB_JIT_GRANT_ENABLED", "true")
    order = []
    monkeypatch.setattr(app_github_grant, "_build_clients", lambda: {})
    monkeypatch.setattr("src.github_jit.grant.execute_grant", lambda *a, **k: order.append("grant") or _Result())

    def _nudge(intent_id, **_):
        order.append(("nudge", intent_id))
        raise RuntimeError("lambda down")

    monkeypatch.setattr("src.github_jit.followup_nudge.nudge", _nudge)
    response = app_github_grant.lambda_handler(
        {"Records": [{"messageId": "m1", "body": json.dumps({"authorization": "t", "intent_id": "i1"})}]}, _Ctx()
    )
    assert order == ["grant", ("nudge", "i1")]
    assert response == {"batchItemFailures": []}


def test_a_delivery_with_no_intent_id_in_the_body_never_nudges(monkeypatch):
    """The brief: nudge only when ``body.get("intent_id")`` is a non-empty
    string. A body that (somehow) lacks it must not call the nudge at all."""
    import src.app_github_grant as app_github_grant

    monkeypatch.setenv("FLAG_GITHUB_JIT_GRANT_ENABLED", "true")
    nudged = []
    monkeypatch.setattr(app_github_grant, "_build_clients", lambda: {})
    monkeypatch.setattr("src.github_jit.grant.execute_grant", lambda *a, **k: _Result())
    monkeypatch.setattr("src.github_jit.followup_nudge.nudge", lambda *a, **k: nudged.append(a))

    response = app_github_grant.lambda_handler(
        {"Records": [{"messageId": "m1", "body": json.dumps({"authorization": "t"})}]}, _Ctx()
    )

    assert response == {"batchItemFailures": []}
    assert nudged == []


def test_the_real_handler_wiring_supplies_every_required_parameter_of_execute_grant(monkeypatch):
    """The revoke handler shipped without a required ``execute_revoke``
    argument because every handler test substituted ``_build_clients`` and
    stubbed the worker. Here the REAL clients plus the handler's own arguments
    are bound against the REAL signature, so a parameter nobody supplies is a
    ``TypeError`` in the suite instead of in production."""
    import inspect

    import src.app_github_grant as app_github_grant
    from src.github_jit import grant as grant_module

    for name, value in {
        "AWS_REGION": "us-east-1",
        "FLAG_GITHUB_JIT_GRANT_ENABLED": "true",
        "GITHUB_AUTHORIZATION_KEY_ID": "key-1",
        "GITHUB_GRANT_BROKER_FUNCTION_NAME": "cloud-access-bot-github-broker-grant",
        "GITHUB_ORGANIZATIONS": f"{ORG_ID}:{ORG_LOGIN}",
        "GITHUB_REVOKE_QUEUE_ARN": REVOKE_QUEUE_ARN,
        "GITHUB_EXPIRY_SCHEDULER_ROLE_ARN": SCHEDULER_ROLE_ARN,
    }.items():
        monkeypatch.setenv(name, value)
    real_signature = inspect.signature(grant_module.execute_grant)
    captured: list[dict] = []

    def record(token, **kwargs):
        captured.append({"token": token, **kwargs})
        return _Result()

    monkeypatch.setattr(grant_module, "execute_grant", record)
    monkeypatch.setattr("src.github_jit.followup_nudge.nudge", lambda *a, **k: None)

    response = app_github_grant.lambda_handler(
        {"Records": [{"messageId": "m1", "body": json.dumps({"authorization": "signed-token"})}]}, _Ctx()
    )

    assert response == {"batchItemFailures": []}
    assert len(captured) == 1
    real_signature.bind(**captured[0])


@pytest.mark.parametrize(
    ("payload", "expected"),
    [
        # ``GET .../permission``'s legacy ``permission`` field uses the READ
        # vocabulary admin/write/read/none -- NOT the PUT vocabulary pull/push.
        ({"permission": "admin"}, "admin"),
        ({"permission": "write"}, "write"),
        ({"permission": "read"}, "read"),
        ({"permission": "none"}, None),
        # ``role_name`` is preferred and names the built-in role directly.
        ({"permission": "write", "role_name": "maintain"}, "maintain"),
        ({"permission": "read", "role_name": "triage"}, "triage"),
        # PUT-vocabulary values are not what this endpoint returns.
        ({"permission": "push"}, None),
        ({"permission": "pull"}, None),
        ({}, None),
        ("not-a-dict", None),
    ],
)
def test_the_effective_role_reads_the_get_permission_vocabulary(payload, expected):
    from src.github_jit.grant import _effective_role

    assert _effective_role(payload) == expected


# ---------------------------------------------------------------------------
# DIAGNOSTICS: the baseline reason is logged when grant refuses on an unreadable state
# ---------------------------------------------------------------------------


def _empty_sources_page() -> tuple[int, bytes]:
    return _collaborators_page(
        [
            {
                "permission": "WRITE",
                "permissionSources": [],
                "node": {"id": "U_kg1", "databaseId": int(GH_USER_ID), "login": GH_LOGIN},
            }
        ]
    )


def test_pre_write_state_unknown_logs_the_baseline_reason(harness, caplog):
    harness.publish_snapshots()
    opener = RouteOpener(
        {_repo_route(): _repo_payload()},
        graphql=[_saml_page(), _baseline_absent(), _empty_sources_page()],
    )

    with caplog.at_level(logging.WARNING, logger="src.github_jit.grant"):
        result = _run(harness, opener)

    assert result.reason == "pre_write_state_unknown"
    assert _put_route() not in opener.calls
    key = harness.intent().entitlement_key()
    lines = [r.getMessage() for r in caplog.records if "grant.pre_write_state_unknown" in r.getMessage()]
    assert lines == [f"github_jit.grant.pre_write_state_unknown entitlement_key={key} reason=permission_sources_empty"]


def test_verification_unresolved_logs_the_baseline_reason(harness, caplog):
    harness.publish_snapshots()
    opener = RouteOpener(
        {
            _repo_route(): [_repo_payload(), _repo_payload()],
            _put_route(): _json(204, {}),
        },
        graphql=[_saml_page(), _baseline_absent(), _baseline_absent(), _empty_sources_page()],
    )

    with caplog.at_level(logging.WARNING, logger="src.github_jit.grant"):
        result = _run(harness, opener)

    assert result.reason == "verification_unresolved"
    key = harness.intent().entitlement_key()
    lines = [r.getMessage() for r in caplog.records if "grant.verification_unresolved" in r.getMessage()]
    assert lines == [f"github_jit.grant.verification_unresolved entitlement_key={key} reason=permission_sources_empty"]


# ---------------------------------------------------------------------------
# 2c. THE FIRST BLOCKED REQUEST SAYS SO
# ---------------------------------------------------------------------------
#
# ``begin_operation`` refuses a second operation while one is in flight. That
# is normal serialization UNLESS the blocker has no live lease and nothing will
# release it (the prod row: lease-less, four days old). The refusal itself is
# unchanged; these tests pin only the extra ERROR line the alarm keys on.

_BLOCKED_TOKEN = "github_jit.grant.blocked_by_stale_operation"


def _blocked_by(harness, *, updated_at, lease_expires_at=None, lease_owner=None):
    """A GRANT_PENDING blocker on the entitlement ``_run`` is about to claim."""
    key = harness.intent().entitlement_key()
    harness.entitlements.begin_operation(
        key,
        operation_id="op_n_blocker",
        nonce="blocker",
        state=OperationLifecycleState.GRANT_PENDING,
        now=updated_at,
        lease_owner=lease_owner,
        lease_expires_at=lease_expires_at,
    )
    return key


def test_operation_in_flight_with_no_live_lease_logs_the_stale_blocker_token(harness, caplog):
    key = _blocked_by(harness, updated_at=NOW - timedelta(days=4))

    with caplog.at_level(logging.WARNING, logger="src.github_jit.grant"):
        result = _run(harness, RouteOpener({}))

    assert result.outcome == "refused"
    assert result.reason == "operation_in_flight"
    errors = [r for r in caplog.records if _BLOCKED_TOKEN in r.getMessage()]
    assert len(errors) == 1
    assert errors[0].levelno == logging.ERROR
    line = errors[0].getMessage()
    assert f"entitlement_key={key}" in line
    assert "blocking_operation_id=op_n_blocker" in line
    assert "lease=absent" in line


@pytest.mark.parametrize(
    "blocker",
    [
        pytest.param(
            {
                "updated_at": NOW - timedelta(hours=1),
                "lease_owner": "w",
                "lease_expires_at": NOW + timedelta(seconds=20),
            },
            id="live-lease",
        ),
        pytest.param({"updated_at": NOW - timedelta(seconds=30)}, id="leaseless-old-version-worker-mid-flight"),
        pytest.param(
            {
                "updated_at": NOW - timedelta(minutes=3),
                "lease_owner": "w",
                "lease_expires_at": NOW - timedelta(minutes=2),
            },
            id="lease-just-expired",
        ),
    ],
)
def test_operation_in_flight_behind_a_live_or_recent_holder_does_not_alert(harness, caplog, blocker):
    _blocked_by(harness, **blocker)

    with caplog.at_level(logging.WARNING, logger="src.github_jit.grant"):
        result = _run(harness, RouteOpener({}))

    assert result.outcome == "refused"
    assert result.reason == "operation_in_flight"
    assert not [r for r in caplog.records if _BLOCKED_TOKEN in r.getMessage()]


def test_an_expired_lease_blocker_older_than_the_sweep_window_logs_the_token(harness, caplog):
    _blocked_by(
        harness,
        updated_at=NOW - timedelta(minutes=30),
        lease_owner="w",
        lease_expires_at=NOW - timedelta(minutes=20),
    )

    with caplog.at_level(logging.WARNING, logger="src.github_jit.grant"):
        result = _run(harness, RouteOpener({}))

    assert result.reason == "operation_in_flight"
    (record,) = [r for r in caplog.records if _BLOCKED_TOKEN in r.getMessage()]
    assert "lease=expired" in record.getMessage()


# ---------------------------------------------------------------------------
# github_jit.multi_org_picker: the worker-side stop for a non-primary org.
# ---------------------------------------------------------------------------


def _real_admit_organization(monkeypatch, *, rollout, killed=False):
    """The admit closure ``_build_clients`` really builds, over a two-org
    list, with the flag in the requested state (kill via the ``_killed`` seam,
    never a patched ``is_enabled``)."""
    import src.app_github_grant as handler
    from src.core import flags

    monkeypatch.setenv("GITHUB_ORGANIZATIONS", f"{ORG_ID}:{ORG_LOGIN},{PLAY_ORG_ID}:{PLAY_ORG_LOGIN}")
    monkeypatch.setenv("GITHUB_AUTHORIZATION_KEY_ID", "key-id")
    monkeypatch.setenv("GITHUB_GRANT_BROKER_FUNCTION_NAME", "broker")
    monkeypatch.setenv("GITHUB_REVOKE_QUEUE_ARN", REVOKE_QUEUE_ARN)
    monkeypatch.setenv("GITHUB_EXPIRY_SCHEDULER_ROLE_ARN", SCHEDULER_ROLE_ARN)
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    monkeypatch.setenv("FLAG_GITHUB_JIT_MULTI_ORG_PICKER", rollout)
    monkeypatch.setattr(flags, "_killed", lambda name: killed and name == "github_jit.multi_org_picker")
    return handler._build_clients()["admit_organization"]


@pytest.mark.parametrize(("rollout", "killed"), [("false", False), ("true", True)], ids=["never_enabled", "killed"])
def test_flag_off_a_non_primary_delivery_is_acked_without_a_claim(harness, monkeypatch, rollout, killed):
    import src.app_github_grant as handler

    admit = _real_admit_organization(monkeypatch, rollout=rollout, killed=killed)
    monkeypatch.setenv("FLAG_GITHUB_JIT_GRANT_ENABLED", "true")
    harness.publish_snapshots(organization_id=PLAY_ORG_ID)
    token = harness.authorize(harness.intent(organization_id=PLAY_ORG_ID))
    lambda_client = FakeLambda(_broker_issued())
    clients = _stub_clients(harness, opener=RouteOpener({}))()
    clients.update(admit_organization=admit, lambda_client=lambda_client)
    monkeypatch.setattr(handler, "_build_clients", lambda: clients)
    monkeypatch.setattr(handler, "datetime", _FrozenDatetime)

    response = handler.lambda_handler(_sqs_event(json.dumps({"authorization": token})), _Ctx())

    assert response == {"batchItemFailures": []}
    key = harness.intent(organization_id=PLAY_ORG_ID).entitlement_key()
    assert harness.item(key, "OPERATION") is None
    assert lambda_client.invocations == []


def test_flag_off_the_primary_org_is_still_admitted(monkeypatch):
    admit = _real_admit_organization(monkeypatch, rollout="false")

    assert admit(ORG_ID) is None
    assert admit(PLAY_ORG_ID) == "organization_paused"
    assert admit("999") == "organization_not_configured"


def test_flag_on_a_non_primary_delivery_is_executed(harness, monkeypatch):
    admit = _real_admit_organization(monkeypatch, rollout="true")
    harness.publish_snapshots(organization_id=PLAY_ORG_ID)
    token = harness.authorize(harness.intent(organization_id=PLAY_ORG_ID))
    opener = _playground_routes()

    result = _run(harness, opener, token=token, admit_organization=admit)

    assert result.outcome == "active", result
