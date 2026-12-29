"""Team requests in the authority store and the pending rows: accepted only by a
store that asks for them, and never read or written as anything else.
"""

import dataclasses
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import boto3
import pytest
from moto import mock_aws
from src.github_jit import pending
from src.github_jit.authority_store import AuthorityStore, IntentConflict, UnsupportedTargetKind
from src.github_jit.models import GrantIntent, VerifiedGitHubIdentity
from src.github_jit.team_models import PERMANENT, TEMPORARY, TeamIntent

AUTHORITY_TABLE = "authority"
AUDIT_TABLE = "audit"
NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
IDENTITY = VerifiedGitHubIdentity(actor_id="U1", github_user_id="42", github_login="octo", evidence_ref="saml:one")
PERMANENT_INTENT = TeamIntent(
    intent_id="gh_team",
    identity=IDENTITY,
    actor_id="U1",
    organization_id="10000001",
    team_id="123",
    grant_mode=PERMANENT,
    requested_duration_hours=None,
    justification="need it",
    requested_at=NOW,
)
TEMPORARY_INTENT = dataclasses.replace(PERMANENT_INTENT, grant_mode=TEMPORARY, requested_duration_hours=4)
REPOSITORY_INTENT = GrantIntent(
    intent_id="gh_repo",
    identity=IDENTITY,
    actor_id="U1",
    organization_id="10000001",
    repository_id="123",
    role="read",
    requested_duration_hours=4,
    justification="need it",
    requested_at=NOW,
)
REPOSITORY_KEYS = {
    "pk",
    "sk",
    "intent_id",
    "actor_id",
    "organization_id",
    "repository_id",
    "role",
    "requested_duration_hours",
    "justification",
    "requested_at",
    "entitlement_key",
    "identity_actor_id",
    "identity_github_user_id",
    "identity_github_login",
    "identity_evidence_ref",
    "created_at",
}
TEAM_KEYS = (REPOSITORY_KEYS - {"repository_id", "role", "requested_duration_hours"}) | {
    "target_kind",
    "team_id",
    "grant_mode",
}


@pytest.fixture
def client():
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        for name in (AUTHORITY_TABLE, AUDIT_TABLE):
            client.create_table(
                TableName=name,
                BillingMode="PAY_PER_REQUEST",
                KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
                AttributeDefinitions=[
                    {"AttributeName": "pk", "AttributeType": "S"},
                    {"AttributeName": "sk", "AttributeType": "S"},
                ],
            )
        yield client


def _store(**options) -> AuthorityStore:
    return AuthorityStore(table_name=AUTHORITY_TABLE, audit_table_name=AUDIT_TABLE, region_name="us-east-1", **options)


def _row(intent_id: str, sk: str = "INTENT") -> dict:
    table = boto3.resource("dynamodb", region_name="us-east-1").Table(AUTHORITY_TABLE)
    return table.get_item(Key={"pk": f"INTENT#{intent_id}", "sk": sk}, ConsistentRead=True)["Item"]


def _put_row(item: dict) -> None:
    boto3.resource("dynamodb", region_name="us-east-1").Table(AUTHORITY_TABLE).put_item(Item=item)


def _scan(client) -> list:
    return client.scan(TableName=AUTHORITY_TABLE, ConsistentRead=True)["Items"]


# -- the store ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("intent", "keys"),
    [(PERMANENT_INTENT, TEAM_KEYS), (TEMPORARY_INTENT, TEAM_KEYS | {"requested_duration_hours"})],
    ids=["permanent", "temporary"],
)
def test_a_team_request_round_trips(client, intent, keys):
    store = _store(accept_teams=True)
    store.save_intent(intent, now=NOW)

    item = _row(intent.intent_id)
    assert set(item) == keys
    assert (item["target_kind"], item["team_id"], item["grant_mode"]) == ("team", "123", intent.grant_mode)
    assert item["entitlement_key"] == "team/10000001/123/42"
    stored = store.read_intent_for_action(intent.intent_id)
    assert stored.intent == intent
    assert type(stored.intent.requested_duration_hours) is type(intent.requested_duration_hours)


def test_a_redelivered_team_request_is_idempotent_and_an_altered_one_is_refused(client):
    store = _store(accept_teams=True)
    store.save_intent(TEMPORARY_INTENT, now=NOW)
    store.save_intent(TEMPORARY_INTENT, now=NOW + timedelta(minutes=1))

    with pytest.raises(IntentConflict):
        store.save_intent(PERMANENT_INTENT, now=NOW)


def test_the_default_store_refuses_a_team_row(client):
    _store(accept_teams=True).save_intent(PERMANENT_INTENT, now=NOW)

    with pytest.raises(UnsupportedTargetKind) as refused:
        _store().read_intent_for_action("gh_team")
    assert (refused.value.intent_id, refused.value.target_kind) == ("gh_team", "team")

    before = _scan(client)
    with pytest.raises(UnsupportedTargetKind) as refused:
        _store().save_intent(dataclasses.replace(PERMANENT_INTENT, intent_id="gh_new"), now=NOW)
    assert (refused.value.intent_id, refused.value.target_kind) == ("gh_new", "team")
    assert _scan(client) == before


def test_the_default_store_refuses_a_team_row_before_reading_any_other_field(client):
    _put_row({"pk": "INTENT#gh_bare", "sk": "INTENT", "target_kind": "team"})

    with pytest.raises(UnsupportedTargetKind):
        _store().read_intent_for_action("gh_bare")


@pytest.mark.parametrize("accept_teams", [False, True])
@pytest.mark.parametrize(("kind", "reported"), [("other", "other"), ("", "invalid")])
def test_an_unknown_kind_is_refused_by_both(client, accept_teams, kind, reported):
    _store(accept_teams=True).save_intent(PERMANENT_INTENT, now=NOW)
    _put_row(_row("gh_team") | {"target_kind": kind})

    with pytest.raises(UnsupportedTargetKind) as refused:
        _store(accept_teams=accept_teams).read_intent_for_action("gh_team")
    assert refused.value.target_kind == reported
    # A redelivery colliding with that row is refused too, not compared to it.
    with pytest.raises(UnsupportedTargetKind):
        _store(accept_teams=True).save_intent(PERMANENT_INTENT, now=NOW)


@pytest.mark.parametrize(
    ("intent", "removed", "changed", "error"),
    [
        (PERMANENT_INTENT, "team_id", {}, KeyError),
        (PERMANENT_INTENT, "grant_mode", {}, KeyError),
        (PERMANENT_INTENT, "justification", {}, KeyError),
        (TEMPORARY_INTENT, "requested_duration_hours", {}, ValueError),
        (TEMPORARY_INTENT, None, {"requested_duration_hours": Decimal("4.5")}, ValueError),
        (TEMPORARY_INTENT, None, {"requested_duration_hours": True}, ValueError),
        (TEMPORARY_INTENT, None, {"requested_duration_hours": "4"}, ValueError),
        (PERMANENT_INTENT, None, {"requested_duration_hours": 4}, ValueError),
        (PERMANENT_INTENT, None, {"grant_mode": TEMPORARY}, ValueError),
        (TEMPORARY_INTENT, None, {"grant_mode": PERMANENT}, ValueError),
        (PERMANENT_INTENT, None, {"grant_mode": "forever"}, ValueError),
    ],
)
def test_an_inconsistent_team_row_never_loads(client, intent, removed, changed, error):
    store = _store(accept_teams=True)
    store.save_intent(intent, now=NOW)
    item = _row(intent.intent_id) | changed
    item.pop(removed, None)
    _put_row(item)

    with pytest.raises(error):
        store.read_intent_for_action(intent.intent_id)


@pytest.mark.parametrize("accept_teams", [False, True])
def test_repository_items_are_unchanged(client, accept_teams):
    store = _store(accept_teams=accept_teams)
    store.save_intent(REPOSITORY_INTENT, now=NOW)

    assert set(_row("gh_repo")) == REPOSITORY_KEYS
    assert store.read_intent_for_action("gh_repo").intent == REPOSITORY_INTENT


@pytest.mark.parametrize("accept_teams", [False, True])
def test_a_stored_repository_request_is_unchanged(client, accept_teams):
    _store(accept_teams=accept_teams).save_intent(REPOSITORY_INTENT, now=NOW)

    assert _row("gh_repo") == {
        "pk": "INTENT#gh_repo",
        "sk": "INTENT",
        "intent_id": "gh_repo",
        "actor_id": "U1",
        "organization_id": "10000001",
        "repository_id": "123",
        "role": "read",
        "requested_duration_hours": Decimal(4),
        "justification": "need it",
        "requested_at": "2026-01-02T03:04:05+00:00",
        "entitlement_key": "10000001/123/42",
        "identity_actor_id": "U1",
        "identity_github_user_id": "42",
        "identity_github_login": "octo",
        "identity_evidence_ref": "saml:one",
        "created_at": "2026-01-02T03:04:05+00:00",
    }


# -- the pending rows ---------------------------------------------------------

DEADLINE = pending.iso(NOW + pending.APPROVAL_WINDOW)


def _builders(**kind) -> dict:
    return {
        "approval": pending.approval_put(AUTHORITY_TABLE, "i1", submitted_at=NOW, **kind),
        "submit": pending.dispatch_put_from_submit(AUTHORITY_TABLE, "i1", now=NOW, approved_at=NOW, **kind),
        "approve": pending.dispatch_put_on_approve(AUTHORITY_TABLE, "i1", now=NOW, approval_deadline=DEADLINE, **kind),
        "closed": pending.closed_put(AUTHORITY_TABLE, "i1", now=NOW, closed_reason="denied", condition="deny", **kind),
    }


def test_repository_pending_rows_carry_no_kind():
    assert _builders() == _builders(target_kind="repository")
    keys = {name: set(entry["Put"]["Item"]) for name, entry in _builders().items()}
    indexed = {"pk", "sk", "intent_id", "phase", "pending_shard", "pending_due_at", "attempts"}
    assert keys == {
        "approval": indexed | {"approval_deadline"},
        "submit": indexed | {"approved_at"},
        "approve": indexed | {"approval_deadline", "approved_at"},
        "closed": {"pk", "sk", "intent_id", "phase", "closed_reason", "closed_at"},
    }


def test_team_pending_rows_keep_their_kind(client):
    def write(entry):
        client.transact_write_items(TransactItems=[entry])

    def read(intent_id):
        return _row(intent_id, pending.PENDING_SK)

    write(pending.dispatch_put_from_submit(AUTHORITY_TABLE, "i0", now=NOW, approved_at=NOW, target_kind="team"))
    assert read("i0")["target_kind"] == "team"

    for intent_id in ("i1", "i2", "i3"):
        write(pending.approval_put(AUTHORITY_TABLE, intent_id, submitted_at=NOW, target_kind="team"))
        assert read(intent_id)["target_kind"] == "team"

    later = NOW + timedelta(hours=1)
    write(pending.repush_approval_due(AUTHORITY_TABLE, "i1", row=read("i1"), due_at=later))
    assert (read("i1")["pending_due_at"], read("i1")["target_kind"]) == (pending.iso(later), "team")
    write(
        pending.dispatch_put_on_approve(AUTHORITY_TABLE, "i1", now=NOW, approval_deadline=DEADLINE, target_kind="team")
    )
    write(
        pending.closed_put(AUTHORITY_TABLE, "i2", now=NOW, closed_reason="denied", condition="deny", target_kind="team")
    )
    write(
        pending.closed_put(
            AUTHORITY_TABLE,
            "i3",
            now=NOW + pending.APPROVAL_WINDOW,
            closed_reason="approval_expired",
            condition="expiry",
            target_kind="team",
        )
    )
    assert [(read(i)["phase"], read(i)["target_kind"]) for i in ("i1", "i2", "i3")] == [
        ("dispatch", "team"),
        ("closed", "team"),
        ("closed", "team"),
    ]


@pytest.mark.parametrize("kind", ["other", "", "invalid", None])
def test_a_pending_row_of_an_unknown_kind_is_never_built(kind):
    for build in (
        lambda: pending.approval_put(AUTHORITY_TABLE, "i1", submitted_at=NOW, target_kind=kind),
        lambda: pending.dispatch_put_from_submit(AUTHORITY_TABLE, "i1", now=NOW, approved_at=NOW, target_kind=kind),
        lambda: pending.dispatch_put_on_approve(
            AUTHORITY_TABLE, "i1", now=NOW, approval_deadline=DEADLINE, target_kind=kind
        ),
        lambda: pending.closed_put(
            AUTHORITY_TABLE, "i1", now=NOW, closed_reason="denied", condition="deny", target_kind=kind
        ),
    ):
        with pytest.raises(ValueError, match="target_kind"):
            build()
