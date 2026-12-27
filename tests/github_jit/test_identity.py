"""Task 14: verified SAML identity sync and resolution.

Spec section 5: "Read GitHub organization-linked SAML external identities and
bind the verified corporate identity to immutable GitHub user ID. [...] No
public-profile email matching or username guessing. Missing, duplicate, stale,
inactive, or conflicting mapping blocks grants with an actionable
identity-resolution error. No manual self-service override."

Testing discipline. The GraphQL document has ONE definition,
``src/github_jit/saml_query.py``, which this module and the probe both import
-- so the string-equality "drift test" this header used to describe was
comparing an object with itself and was replaced (b6dd6fb) by the SHAPE check
in ``tests/github_jit/test_src_imports.py``. What is asserted here instead is
the document THIS MODULE ACTUALLY SENDS, read back off the captured POST body.

Fixtures use the real ``externalIdentities`` edge/node shape, including the
``user: null`` form a deprovisioned identity actually returns; a fixture that
always supplied a populated ``user`` would simulate the fixed state. They also
carry ``organization.databaseId``, because the organization binding is part of
what the enumeration checks.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws
from src.github_jit.catalog import CatalogStore
from src.github_jit.client import GitHubApiClient
from src.github_jit.config import GitHubJitConfig
from src.github_jit.identity import (
    SAML_IDENTITIES_QUERY,
    IdentitySyncOutcome,
    VerifiedIdentity,
    enumerate_identities,
    read_identity_snapshot,
    resolve_identity_fresh,
    resolve_identity_from_snapshot,
    sync_identities,
)

from tests.github_jit.test_client import FakeOpener, http_error, json_response

TABLE_NAME = "CloudAccess-GitHubCatalog"
ORG_ID = "1234567"
ORG_LOGIN = "acme-test"
NOW = datetime(2026, 9, 5, 12, 0, tzinfo=UTC)


@pytest.fixture
def config() -> GitHubJitConfig:
    return GitHubJitConfig(clock_allowance_seconds=30, ambiguous_call_quarantine_seconds=200)


def identity_node(name_id: str | None, *, user: dict | None, guid: str = "g1"):
    """One real ``externalIdentities`` edge node.

    ``user=None`` is the shape GitHub actually returns for an identity whose
    GitHub account is no longer linked/active -- it is NOT omitted from the
    connection.
    """
    return {
        "node": {
            "guid": guid,
            "samlIdentity": {"nameId": name_id} if name_id is not None else None,
            "user": user,
        }
    }


def user_node(database_id: int, login: str):
    return {"id": f"U_node{database_id}", "databaseId": database_id, "login": login}


def graphql_page(
    edges,
    *,
    has_next: bool = False,
    cursor: str | None = None,
    organization_database_id: int | None = int(ORG_ID),
):
    """One real response page.

    ``organization.databaseId`` defaults to the CONFIGURED organization, and
    is an ``int`` because that is what GraphQL returns for the type -- the
    comparison must therefore be string-normalised on both sides.
    """
    organization: dict = {
        "samlIdentityProvider": {
            "externalIdentities": {
                "edges": edges,
                "pageInfo": {"hasNextPage": has_next, "endCursor": cursor},
            }
        }
    }
    if organization_database_id is not None:
        organization["databaseId"] = organization_database_id
    return json_response(200, {"data": {"organization": organization}})


def client_for(config, *script) -> tuple[GitHubApiClient, FakeOpener]:
    opener = FakeOpener(*script)
    return (
        GitHubApiClient(config=config, token="ghs_readonly_sync_token", opener=opener, sleep=lambda _s: None),
        opener,
    )


@pytest.fixture
def store():
    with mock_aws():
        dynamodb = boto3.resource("dynamodb", region_name="us-east-1")
        dynamodb.create_table(
            TableName=TABLE_NAME,
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        yield CatalogStore(table_name=TABLE_NAME, region_name="us-east-1")


# ---------------------------------------------------------------------------
# The query is Task 1's, not a second one
# ---------------------------------------------------------------------------


def test_the_probe_and_this_module_bind_the_same_query_object_from_src():
    """The brief: "REUSE Task 1's identity query/mapping. Do not invent a
    second one."

    This assertion is NOT the protection, and saying so is the point. The
    document has exactly one definition -- ``src/github_jit/saml_query.py`` --
    which both this module and the probe import, so the two names below are
    the same object and ``==`` cannot fail. Structural single-definition is
    what forbids drift; the shape of it is pinned by
    ``tests/github_jit/test_src_imports.py::test_the_probe_imports_the_saml_query_rather_than_restating_it``,
    which fails if the probe ever holds a copy again. What this test still
    earns its place for is the direction of the dependency: the probe must
    resolve the SAME object out of src/, so an accidental fork into two
    modules is visible here.
    """
    import scripts.github_jit_probe as probe
    from src.github_jit import saml_query

    assert SAML_IDENTITIES_QUERY is saml_query.SAML_IDENTITIES_QUERY
    assert probe._SAML_IDENTITIES_QUERY is saml_query.SAML_IDENTITIES_QUERY
    assert SAML_IDENTITIES_QUERY == probe._SAML_IDENTITIES_QUERY


def test_the_query_reads_external_identities_and_never_a_public_profile_email(config):
    """No public-profile email matching and no username guessing: the document
    asks for ``externalIdentities`` and does not ask for an account email at
    all.

    ROUTED THROUGH THE WIRE, not asserted against the constant. The audit's
    §4.2 finding was that the previous version made four substring assertions
    about a constant Task 1 owns, ran no Task 14 code, and so could not fail
    for any change to this module -- a Task 1 guard living in a Task 14 file.
    What matters to Task 14 is the document THIS MODULE ACTUALLY SENDS, so the
    assertions are made against the real POST body captured by the transport
    fake: swapping in a different query is now visible here.
    """
    client, opener = client_for(config, graphql_page([]))

    enumerate_identities(client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID)

    assert opener.requests, "no request was made -- this test would assert nothing"
    body = opener.requests[0].data.decode()
    sent = json.loads(body)["query"]
    assert "samlIdentityProvider" in sent
    assert "externalIdentities" in sent
    # No account email requested under any spelling, and no user search.
    assert "email" not in sent.lower()
    assert "searchUsers" not in sent
    assert "search(" not in sent


def test_the_query_is_scoped_to_the_configured_organization_login(config):
    """Scoped to the CONFIGURED organization by the ``organizationLogin``
    variable.

    The login comes from ``GITHUB_ORGANIZATION_LOGIN`` in the handler's
    environment, NOT from the protected installation document (which supplies
    ``organization_id`` only). The login therefore selects what is asked for
    and cannot by itself prove what came back -- that is the numeric binding
    covered further down this file."""
    client, opener = client_for(
        config, graphql_page([identity_node("alice@corp.example", user=user_node(11, "alice"))])
    )

    enumerate_identities(client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID)

    body = opener.only_request.data.decode("utf-8")
    assert '"organizationLogin": "acme-test"' in body


# ---------------------------------------------------------------------------
# Enumeration: all pages
# ---------------------------------------------------------------------------


def test_enumeration_walks_every_page(config):
    client, _ = client_for(
        config,
        graphql_page(
            [identity_node("a@corp.example", user=user_node(11, "alice"), guid="g1")], has_next=True, cursor="c1"
        ),
        graphql_page([identity_node("b@corp.example", user=user_node(22, "bob"), guid="g2")]),
    )

    result = enumerate_identities(client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID)

    assert result.complete is True
    assert {identity.name_id for identity in result.identities} == {"a@corp.example", "b@corp.example"}


def test_a_graphql_partial_response_is_not_a_complete_identity_set(config, store):
    """Task 12's rule: a response carrying ``errors`` is a PARTIAL response,
    not a catalog. It must not publish."""
    partial = json_response(200, {"data": {"organization": {"samlIdentityProvider": {}}}, "errors": [{"message": "x"}]})
    client, _ = client_for(config, partial)

    result = sync_identities(
        client=client, store=store, organization_id=ORG_ID, organization_login=ORG_LOGIN, config=config, now=NOW
    )

    assert result.outcome is IdentitySyncOutcome.FAILED_INCOMPLETE
    with pytest.raises(LookupError):
        read_identity_snapshot(store)


def test_an_interrupted_identity_sync_keeps_the_last_good_snapshot(config, store):
    good, _ = client_for(config, graphql_page([identity_node("a@corp.example", user=user_node(11, "alice"))]))
    first = sync_identities(
        client=good, store=store, organization_id=ORG_ID, organization_login=ORG_LOGIN, config=config, now=NOW
    )
    assert first.outcome is IdentitySyncOutcome.PUBLISHED

    interrupted, _ = client_for(
        config,
        graphql_page([identity_node("a@corp.example", user=user_node(11, "alice"))], has_next=True, cursor="c1"),
        http_error(500),
    )
    second = sync_identities(
        client=interrupted,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW + timedelta(seconds=300),
    )

    assert second.outcome is IdentitySyncOutcome.FAILED_INCOMPLETE
    snapshot = read_identity_snapshot(store)
    assert snapshot.generation == first.generation
    assert {identity.name_id for identity in snapshot.identities} == {"a@corp.example"}


# ---------------------------------------------------------------------------
# The blocking conditions, each with its own actionable reason
# ---------------------------------------------------------------------------


def test_a_mapped_identity_binds_the_corporate_identity_to_an_immutable_user_id(config, store):
    client, _ = client_for(config, graphql_page([identity_node("alice@corp.example", user=user_node(11, "alice"))]))
    sync_identities(
        client=client, store=store, organization_id=ORG_ID, organization_login=ORG_LOGIN, config=config, now=NOW
    )

    resolved = resolve_identity_from_snapshot(
        read_identity_snapshot(store), corporate_identity="alice@corp.example", now=NOW, config=config
    )

    assert resolved.blocked_reason is None
    assert resolved.github_user_id == "11"
    # The login is carried for PRESENTATION; the binding is the numeric ID.
    assert resolved.github_login == "alice"


def test_a_missing_mapping_blocks(config, store):
    client, _ = client_for(config, graphql_page([identity_node("alice@corp.example", user=user_node(11, "alice"))]))
    sync_identities(
        client=client, store=store, organization_id=ORG_ID, organization_login=ORG_LOGIN, config=config, now=NOW
    )

    resolved = resolve_identity_from_snapshot(
        read_identity_snapshot(store), corporate_identity="nobody@corp.example", now=NOW, config=config
    )

    assert resolved.blocked_reason == "identity_not_linked"
    assert resolved.github_user_id is None


def test_a_duplicate_name_id_blocks_both_rather_than_picking_one(config, store):
    """Two identities carrying the same corporate identity is ambiguity, and
    spec section 5 requires an actionable error for ambiguity, not a guess."""
    client, _ = client_for(
        config,
        graphql_page(
            [
                identity_node("alice@corp.example", user=user_node(11, "alice"), guid="g1"),
                identity_node("alice@corp.example", user=user_node(22, "alice-alt"), guid="g2"),
            ]
        ),
    )
    sync_identities(
        client=client, store=store, organization_id=ORG_ID, organization_login=ORG_LOGIN, config=config, now=NOW
    )

    resolved = resolve_identity_from_snapshot(
        read_identity_snapshot(store), corporate_identity="alice@corp.example", now=NOW, config=config
    )

    assert resolved.blocked_reason == "duplicate_name_id"
    assert resolved.github_user_id is None


def test_one_user_id_on_two_identities_blocks_as_a_duplicate_user_identity(config, store):
    """The probe's ``duplicate_user_identity``: the same GitHub user linked
    twice is a conflicting mapping, in the other direction."""
    client, _ = client_for(
        config,
        graphql_page(
            [
                identity_node("alice@corp.example", user=user_node(11, "alice"), guid="g1"),
                identity_node("alice.old@corp.example", user=user_node(11, "alice"), guid="g2"),
            ]
        ),
    )
    sync_identities(
        client=client, store=store, organization_id=ORG_ID, organization_login=ORG_LOGIN, config=config, now=NOW
    )

    resolved = resolve_identity_from_snapshot(
        read_identity_snapshot(store), corporate_identity="alice@corp.example", now=NOW, config=config
    )

    assert resolved.blocked_reason == "duplicate_user_identity"


def test_an_inactive_identity_with_no_linked_user_blocks(config, store):
    """``user: null`` is what GitHub returns for a deprovisioned/unlinked
    identity -- the node is still in the connection. It must block, not be
    silently skipped into "not linked" ambiguity-free absence."""
    client, _ = client_for(config, graphql_page([identity_node("ghost@corp.example", user=None)]))
    sync_identities(
        client=client, store=store, organization_id=ORG_ID, organization_login=ORG_LOGIN, config=config, now=NOW
    )

    resolved = resolve_identity_from_snapshot(
        read_identity_snapshot(store), corporate_identity="ghost@corp.example", now=NOW, config=config
    )

    assert resolved.blocked_reason == "identity_inactive"
    assert resolved.github_user_id is None


def test_an_identity_with_no_name_id_blocks(config, store):
    client, _ = client_for(config, graphql_page([identity_node(None, user=user_node(11, "alice"))]))
    result = sync_identities(
        client=client, store=store, organization_id=ORG_ID, organization_login=ORG_LOGIN, config=config, now=NOW
    )
    assert result.outcome is IdentitySyncOutcome.PUBLISHED

    resolved = resolve_identity_from_snapshot(
        read_identity_snapshot(store), corporate_identity="alice@corp.example", now=NOW, config=config
    )

    assert resolved.blocked_reason == "identity_not_linked"


def test_no_saml_provider_publishes_a_set_that_blocks_everyone_actionably(config, store):
    """``samlIdentityProvider: null`` is a COMPLETE answer -- SSO is not
    configured. Every resolution must then block with a reason an operator can
    act on, rather than the code falling back to a username guess."""
    # Carries the CONFIGURED organization's databaseId: this test is about a
    # null provider, so the organization binding must be satisfied, not the
    # thing that fails.
    no_provider = json_response(
        200, {"data": {"organization": {"databaseId": int(ORG_ID), "samlIdentityProvider": None}}}
    )
    client, _ = client_for(config, no_provider)

    result = sync_identities(
        client=client, store=store, organization_id=ORG_ID, organization_login=ORG_LOGIN, config=config, now=NOW
    )

    assert result.outcome is IdentitySyncOutcome.NO_SAML_PROVIDER
    with pytest.raises(LookupError):
        read_identity_snapshot(store)


def test_a_stale_snapshot_blocks_resolution(config, store):
    """ "Stale [...] mapping blocks grants." Bounded by
    ``picker_cache_max_age_seconds``, read from config."""
    client, _ = client_for(config, graphql_page([identity_node("alice@corp.example", user=user_node(11, "alice"))]))
    sync_identities(
        client=client, store=store, organization_id=ORG_ID, organization_login=ORG_LOGIN, config=config, now=NOW
    )
    snapshot = read_identity_snapshot(store)

    too_old = NOW + timedelta(seconds=config.picker_cache_max_age_seconds + 1)
    resolved = resolve_identity_from_snapshot(
        snapshot, corporate_identity="alice@corp.example", now=too_old, config=config
    )

    assert resolved.blocked_reason == "identity_snapshot_stale"
    assert resolved.github_user_id is None


def test_resolution_is_an_exact_name_id_match_with_no_normalization(config, store):
    """No normalization: whether NameID equals the corporate email is Task
    24's live gate against JumpCloud's actual configuration. Papering over a
    case or domain difference here would answer that question by assumption."""
    client, _ = client_for(config, graphql_page([identity_node("Alice@Corp.Example", user=user_node(11, "alice"))]))
    sync_identities(
        client=client, store=store, organization_id=ORG_ID, organization_login=ORG_LOGIN, config=config, now=NOW
    )

    resolved = resolve_identity_from_snapshot(
        read_identity_snapshot(store), corporate_identity="alice@corp.example", now=NOW, config=config
    )

    assert resolved.blocked_reason == "identity_not_linked"


def test_there_is_no_override_parameter_anywhere_in_resolution():
    """ "No manual self-service override." Asserted on the real signatures, so
    adding one is a visible failure here."""
    import inspect

    for function in (resolve_identity_from_snapshot, resolve_identity_fresh):
        names = set(inspect.signature(function).parameters)
        assert not {"override", "force", "github_login", "github_user_id", "username"} & names, (
            f"{function.__name__} accepts a caller-supplied identity: {sorted(names)}"
        )


# ---------------------------------------------------------------------------
# FRESH evidence at create time, not the 600-second picker cache
# ---------------------------------------------------------------------------


def test_create_time_resolution_makes_a_live_call_rather_than_reading_the_snapshot(config, store):
    """ "Create-time identity/membership uses FRESH provider checks, NOT the
    600-second picker cache." Proven by the request the client actually made:
    a function that consulted the snapshot would issue none."""
    client, _ = client_for(config, graphql_page([identity_node("alice@corp.example", user=user_node(11, "alice"))]))

    resolved = resolve_identity_fresh(
        client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID, corporate_identity="alice@corp.example"
    )

    assert resolved.blocked_reason is None
    assert resolved.github_user_id == "11"


def test_the_fresh_result_carries_no_snapshot_age_so_it_cannot_be_confused_for_picker_data(config):
    client, _ = client_for(config, graphql_page([identity_node("alice@corp.example", user=user_node(11, "alice"))]))

    resolved = resolve_identity_fresh(
        client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID, corporate_identity="alice@corp.example"
    )

    assert resolved.fresh is True
    assert not hasattr(resolved, "published_at")
    assert not isinstance(resolved, VerifiedIdentity)


def test_a_fresh_check_whose_enumeration_is_incomplete_blocks(config):
    """An incomplete live enumeration is not evidence of absence."""
    client, _ = client_for(
        config,
        graphql_page([identity_node("bob@corp.example", user=user_node(22, "bob"))], has_next=True, cursor="c1"),
        http_error(500),
    )

    resolved = resolve_identity_fresh(
        client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID, corporate_identity="alice@corp.example"
    )

    assert resolved.blocked_reason == "identity_enumeration_incomplete"
    assert resolved.github_user_id is None


def test_the_fresh_path_applies_the_same_duplicate_rules_as_the_snapshot_path(config):
    """The blocking rules live in ONE place; the fresh path is not a second,
    laxer implementation."""
    client, _ = client_for(
        config,
        graphql_page(
            [
                identity_node("alice@corp.example", user=user_node(11, "alice"), guid="g1"),
                identity_node("alice@corp.example", user=user_node(22, "alt"), guid="g2"),
            ]
        ),
    )

    resolved = resolve_identity_fresh(
        client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID, corporate_identity="alice@corp.example"
    )

    assert resolved.blocked_reason == "duplicate_name_id"


# ---------------------------------------------------------------------------
# Audit 20, identity side: a staging failure must never reach a pointer flip
# ---------------------------------------------------------------------------


def test_an_identity_staging_failure_keeps_the_last_good_snapshot(config, store):
    """``FAILED_PUBLICATION``/``staging_incomplete`` was entirely dead in this
    suite for identities as well as for the catalog.

    A good snapshot is published first, so what is asserted is RETENTION of
    real identity rows rather than a ``LookupError`` from an absent pointer.
    """
    good_client, _ = client_for(
        config, graphql_page([identity_node("alice@corp.example", user=user_node(11, "alice"))])
    )
    first = sync_identities(
        client=good_client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
    )
    assert first.outcome is IdentitySyncOutcome.PUBLISHED

    calls = []

    def fake_batch_write_item(*, RequestItems):
        calls.append(RequestItems)
        return {"UnprocessedItems": dict(RequestItems)}

    store._dynamodb.meta.client.batch_write_item = fake_batch_write_item

    client, _ = client_for(config, graphql_page([identity_node("bob@corp.example", user=user_node(22, "bob"))]))
    result = sync_identities(
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW + timedelta(minutes=5),
    )

    assert result.outcome is IdentitySyncOutcome.FAILED_PUBLICATION
    assert result.reason == "staging_incomplete"
    assert len(calls) == 5, "the retry budget was not spent before abandoning the staging"
    snapshot = read_identity_snapshot(store)
    assert [identity.name_id for identity in snapshot.identities] == ["alice@corp.example"], (
        "the last good identity snapshot was disturbed by a failed staging"
    )


def test_an_empty_identity_enumeration_does_not_overwrite_a_good_snapshot(config, store):
    """The identity side of audit D3, and the sharper consequence.

    An empty identity set does not merely make the picker thin: every
    resolution then blocks with ``identity_not_linked``, so nobody can be
    granted anything. Publishing that over a good snapshot is an org-wide
    outage that records itself as a successful sync.
    """
    good_client, _ = client_for(
        config, graphql_page([identity_node("alice@corp.example", user=user_node(11, "alice"))])
    )
    first = sync_identities(
        client=good_client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
    )
    assert first.outcome is IdentitySyncOutcome.PUBLISHED

    empty_client, _ = client_for(config, graphql_page([]))
    result = sync_identities(
        client=empty_client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW + timedelta(minutes=5),
    )

    assert result.outcome is IdentitySyncOutcome.FAILED_PUBLICATION
    assert result.reason == "empty_enumeration_would_overwrite"
    assert [identity.name_id for identity in read_identity_snapshot(store).identities] == ["alice@corp.example"]


# ---------------------------------------------------------------------------
# The organization is bound by NUMERIC ID, not by login alone
# ---------------------------------------------------------------------------


def test_a_response_whose_organization_databaseId_differs_from_the_configured_id_is_refused(config):
    """The identity lane must bind the organization the same way the catalog
    lane does: by the numeric id, not by the login the URL/variable was built
    from.

    ``organization_login`` and ``organization_id`` are INDEPENDENT inputs read
    from the environment (``src/app_github_sync.py::_resolve_scope``). If they
    name different organizations -- a typo, or login/id drift after a rename
    -- a login-only scope means whatever the response describes is published
    under the configured organization's pointer, complete and green. The
    catalog lane already compares ``owner.id``
    (``catalog.py::_record_from_payload``); this is the identity lane's
    equivalent.

    Whether an installation token can in fact read another organization's
    ``samlIdentityProvider`` is NOT established here and is not what this test
    claims: the transport is a fake and does not model GitHub token scoping.
    What is pinned is that the response's own organization id is compared
    against the configured one and a mismatch refuses.
    """
    client, opener = client_for(
        config,
        graphql_page(
            [identity_node("alice@corp.example", user=user_node(11, "alice"))],
            organization_database_id=99999999,
        ),
    )

    result = enumerate_identities(client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID)

    assert result.complete is False
    assert result.reason == "organization_login_mismatch"
    assert result.identities == ()
    # The mismatch is decided from the page already in hand: no second page is
    # fetched, and no `_provider_is_absent` re-probe is issued (which would let
    # the OTHER organization's SAML state choose the reason).
    assert len(opener.requests) == 1, f"expected exactly one request, got {len(opener.requests)}"


def test_a_response_with_no_organization_databaseId_at_all_is_refused(config):
    """FAILS CLOSED. An absent ``organization.databaseId`` is an UNKNOWN, and
    an unknown organization is not the configured one.

    Without this the binding would be optional: any response that simply
    omitted the field would satisfy the check by default, which is the exact
    shape every pre-existing fixture in this file had.
    """
    client, _ = client_for(
        config,
        graphql_page(
            [identity_node("alice@corp.example", user=user_node(11, "alice"))],
            organization_database_id=None,
        ),
    )

    result = enumerate_identities(client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID)

    assert result.complete is False
    assert result.reason == "organization_login_mismatch"


def test_the_query_asks_for_the_organizations_own_database_id(config):
    """The comparison needs the field, so the document must request it under
    ``organization`` -- asserted against the body actually sent, not the
    constant."""
    client, opener = client_for(config, graphql_page([]))

    enumerate_identities(client=client, organization_login=ORG_LOGIN, organization_id=ORG_ID)

    sent = json.loads(opener.only_request.data.decode())["query"]
    organization_selection = sent.split("organization(login: $organizationLogin) {", 1)[1].split(
        "samlIdentityProvider", 1
    )[0]
    assert "databaseId" in organization_selection, (
        f"the organization selection does not request databaseId: {organization_selection!r}"
    )


def test_an_absent_and_a_differing_organization_id_are_logged_differently(config, caplog):
    """Same refusal code, DIFFERENT operator advice.

    A differing id means the two configured values disagree -- reconcile them.
    An ABSENT id means the response did not carry the field at all, which is a
    live possibility precisely because the edited query has not been run
    against real GitHub yet. Telling that operator to reconcile env vars that
    are both correct would send them the wrong way, so the two branches log
    distinctly even though they share one reason code.
    """
    caplog.set_level(logging.ERROR)
    differing, _ = client_for(
        config, graphql_page([identity_node("a@corp.example", user=user_node(11, "a"))], organization_database_id=999)
    )
    enumerate_identities(client=differing, organization_login=ORG_LOGIN, organization_id=ORG_ID)
    differing_messages = " ".join(record.getMessage() for record in caplog.records)

    caplog.clear()
    absent, _ = client_for(
        config,
        graphql_page([identity_node("a@corp.example", user=user_node(11, "a"))], organization_database_id=None),
    )
    enumerate_identities(client=absent, organization_login=ORG_LOGIN, organization_id=ORG_ID)
    absent_messages = " ".join(record.getMessage() for record in caplog.records)

    assert "organization_mismatch" in differing_messages
    assert "999" in differing_messages, "the observed id is not reported, so the operator cannot see the drift"
    assert "organization_databaseId_absent" in absent_messages
    assert "reconcile" not in absent_messages, (
        "an absent field told the operator to reconcile env vars that may both be correct"
    )


def test_a_mismatched_organization_does_not_publish_and_keeps_the_last_good_snapshot(config, store):
    """The consequence that matters: a mismatch must not reach the pointer.

    The D3 empty-enumeration guard cannot cover this, because the identity set
    a mismatched response carries is NON-EMPTY -- it would publish, and record
    success, over the last good snapshot.
    """
    good, _ = client_for(config, graphql_page([identity_node("a@corp.example", user=user_node(11, "alice"))]))
    first = sync_identities(
        client=good, store=store, organization_id=ORG_ID, organization_login=ORG_LOGIN, config=config, now=NOW
    )
    assert first.outcome is IdentitySyncOutcome.PUBLISHED
    pointer_before = store.read_pointer("IDENTITY")

    mismatched, _ = client_for(
        config,
        graphql_page(
            [identity_node("intruder@other.example", user=user_node(77, "intruder"))],
            organization_database_id=99999999,
        ),
    )
    second = sync_identities(
        client=mismatched,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW + timedelta(seconds=300),
    )

    assert second.outcome is IdentitySyncOutcome.FAILED_INCOMPLETE
    assert second.reason == "organization_login_mismatch"
    assert store.read_pointer("IDENTITY") == pointer_before, "the pointer moved on a mismatched organization"
    snapshot = read_identity_snapshot(store)
    assert {identity.name_id for identity in snapshot.identities} == {"a@corp.example"}
    status = store.read_status("IDENTITY")
    assert status["last_failure_reason"] == "organization_login_mismatch"
    assert int(status["last_success_generation"]) == first.generation


def test_create_time_resolution_is_bound_to_the_organization_id_too(config):
    """``resolve_identity_fresh`` is the create-time path and must carry the
    same binding as the sync path -- not a laxer second implementation."""
    client, _ = client_for(
        config,
        graphql_page(
            [identity_node("alice@corp.example", user=user_node(11, "alice"))],
            organization_database_id=99999999,
        ),
    )

    resolved = resolve_identity_fresh(
        client=client,
        organization_login=ORG_LOGIN,
        organization_id=ORG_ID,
        corporate_identity="alice@corp.example",
    )

    assert resolved.blocked_reason == "organization_login_mismatch"
    assert resolved.github_user_id is None


def test_the_saml_query_pages_at_100_and_is_read_only():
    """GitHub's max for externalIdentities is 100; a live walk of 325
    identities took 4 pages at 100 vs 13 at 25 with identical results."""
    from src.github_jit import saml_query

    doc = saml_query.SAML_IDENTITIES_QUERY
    assert "first: 100" in doc
    assert "first: 25" not in doc
    assert "mutation" not in doc.lower()
