"""The per-view claim key for GitHub JIT submit-on-create, and its lease."""

import re
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws
from src.security.store import ClaimInProgress, EvidenceReplayStore
from src.security.view_submission_identity import (
    VIEW_CLAIM_LEASE_SECONDS,
    VIEW_CLAIM_PREFIX,
    view_claim_key,
    view_identity,
)
from src.services.submission_delivery import derive_submission_identity
from tests.terraform._hcl import function_block, tf_text

REPLAY_TABLE = "CloudAccess-EvidenceReplay"
NOW = datetime(2026, 10, 5, 12, 0, tzinfo=UTC)

BODY = {
    "team": {"id": "T1"},
    "api_app_id": "A1",
    "view": {"id": "V1"},
}


def test_the_key_is_deterministic_and_prefixed():
    first = view_claim_key(BODY, actor_id="U1")
    assert first == view_claim_key(BODY, actor_id="U1")
    assert first.startswith(VIEW_CLAIM_PREFIX)
    assert first != view_claim_key(BODY, actor_id="U2")


def test_the_actor_comes_from_the_argument_not_the_body():
    a = view_claim_key({**BODY, "user": {"id": "U_EVIL"}}, actor_id="U1")
    assert a == view_claim_key(BODY, actor_id="U1")


def test_the_view_identity_matches_the_general_submission_identity_shape():
    _, general = derive_submission_identity({**BODY, "user": {"id": "U1"}})
    assert view_identity(BODY, actor_id="U1") == general


def test_the_namespace_never_collides_with_a_general_request_id():
    rid, _ = derive_submission_identity({**BODY, "user": {"id": "U1"}})
    assert view_claim_key(BODY, actor_id="U1").removeprefix("GITHUB_VIEW#") != rid


def test_a_different_view_id_is_a_different_key():
    other = {**BODY, "view": {"id": "V2"}}
    assert view_claim_key(BODY, actor_id="U1") != view_claim_key(other, actor_id="U1")


def test_an_enterprise_only_body_derives_a_key():
    body = {"enterprise": {"id": "E1"}, "api_app_id": "A1", "view": {"id": "V1"}}
    assert view_claim_key(body, actor_id="U1").startswith(VIEW_CLAIM_PREFIX)


def _mutated(mutation: str) -> dict:
    body = {**BODY, "view": dict(BODY["view"])}
    if mutation == "no_scope":
        del body["team"]
    elif mutation == "no_api_app_id":
        del body["api_app_id"]
    elif mutation == "no_view_id":
        body["view"] = {}
    elif mutation == "blank_view_id":
        body["view"] = {"id": "  "}
    return body


@pytest.mark.parametrize("mutation", ["no_scope", "no_api_app_id", "no_view_id", "blank_view_id"])
def test_an_unscoped_body_raises_value_error(mutation):
    with pytest.raises(ValueError):
        view_claim_key(_mutated(mutation), actor_id="U1")


def test_a_blank_actor_raises_value_error():
    with pytest.raises(ValueError):
        view_claim_key(BODY, actor_id="")


def test_the_lease_outlives_the_boundary_timeout():
    text = function_block(tf_text("trusted_authority.tf"), "slack_boundary")
    assert VIEW_CLAIM_LEASE_SECONDS > int(re.search(r"\btimeout\s*=\s*(\d+)", text).group(1))


@pytest.fixture
def replay():
    with mock_aws():
        client = boto3.client("dynamodb", region_name="us-east-1")
        client.create_table(
            TableName=REPLAY_TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "replay_key", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "replay_key", "AttributeType": "S"}],
        )
        yield EvidenceReplayStore(
            table_name=REPLAY_TABLE,
            region_name="us-east-1",
            dynamodb_resource=boto3.resource("dynamodb", region_name="us-east-1"),
            dynamodb_client=client,
            lease_seconds=VIEW_CLAIM_LEASE_SECONDS,
        )


KEY = view_claim_key(BODY, actor_id="U1")


def test_a_second_claim_inside_35s_is_in_progress(replay):
    replay.begin_claim(KEY, claimant="a", now=NOW)
    with pytest.raises(ClaimInProgress):
        replay.begin_claim(KEY, claimant="b", now=NOW + timedelta(seconds=34))


def test_a_crashed_claim_is_taken_over_after_35s(replay):
    replay.begin_claim(KEY, claimant="a", now=NOW)
    outcome = replay.begin_claim(KEY, claimant="b", now=NOW + timedelta(seconds=36))
    assert outcome.replayed is False
    assert outcome.claimant == "b"


def test_a_released_claim_is_taken_over_immediately(replay):
    replay.begin_claim(KEY, claimant="a", now=NOW)
    assert replay.release_claim(KEY, claimant="a", now=NOW, reason="definite_failure") is True
    outcome = replay.begin_claim(KEY, claimant="b", now=NOW + timedelta(seconds=1))
    assert outcome.replayed is False
    assert outcome.claimant == "b"


def test_a_completed_claim_replays_its_result_and_reads_back_complete(replay):
    result = {"route": "execute", "intent_id": "gh_1"}
    replay.begin_claim(KEY, claimant="a", now=NOW)
    replay.complete_claim(KEY, claimant="a", result=result, now=NOW)

    outcome = replay.begin_claim(KEY, claimant="b", now=NOW + timedelta(seconds=5))

    assert outcome.replayed is True
    assert outcome.result == result
    assert replay.read_claim(KEY)["state"] == "complete"


def test_the_module_is_stdlib_only_and_reads_no_environment():
    """The boundary-import pin in tests/terraform/test_trusted_authority.py
    excludes this module from its env-var check on exactly this basis."""
    import ast
    import pathlib

    from src.security import view_submission_identity

    source = pathlib.Path(view_submission_identity.__file__).read_text()
    tree = ast.parse(source)
    allowed = {"json", "uuid", "collections"}
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0
            imported.add((node.module or "").split(".")[0])
    assert imported, "expected at least one import"
    assert imported <= allowed, imported - allowed
    assert "environ" not in source
    assert "getenv" not in source
