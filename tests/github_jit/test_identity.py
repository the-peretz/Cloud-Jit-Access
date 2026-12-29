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
import re
from datetime import UTC, datetime, timedelta

import boto3
import pytest
from moto import mock_aws
from src.github_jit.catalog import (
    CatalogStore,
    SnapshotLayout,
    SnapshotNotPublished,
    SnapshotOrganizationMismatch,
    layouts_for,
)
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
PER_ORG = SnapshotLayout(ORG_ID)
LAYOUTS = layouts_for(ORG_ID)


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

    The login comes from the ``GITHUB_ORGANIZATIONS`` entry in the handler's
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
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )

    assert result.outcome is IdentitySyncOutcome.FAILED_INCOMPLETE
    with pytest.raises(LookupError):
        read_identity_snapshot(store, organization_id=ORG_ID)


def test_an_interrupted_identity_sync_keeps_the_last_good_snapshot(config, store):
    good, _ = client_for(config, graphql_page([identity_node("a@corp.example", user=user_node(11, "alice"))]))
    first = sync_identities(
        client=good,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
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
        layouts=LAYOUTS,
    )

    assert second.outcome is IdentitySyncOutcome.FAILED_INCOMPLETE
    snapshot = read_identity_snapshot(store, organization_id=ORG_ID)
    assert snapshot.generation == first.generation
    assert {identity.name_id for identity in snapshot.identities} == {"a@corp.example"}


# ---------------------------------------------------------------------------
# The blocking conditions, each with its own actionable reason
# ---------------------------------------------------------------------------


def test_a_mapped_identity_binds_the_corporate_identity_to_an_immutable_user_id(config, store):
    client, _ = client_for(config, graphql_page([identity_node("alice@corp.example", user=user_node(11, "alice"))]))
    sync_identities(
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )

    resolved = resolve_identity_from_snapshot(
        read_identity_snapshot(store, organization_id=ORG_ID),
        corporate_identity="alice@corp.example",
        now=NOW,
        config=config,
    )

    assert resolved.blocked_reason is None
    assert resolved.github_user_id == "11"
    # The login is carried for PRESENTATION; the binding is the numeric ID.
    assert resolved.github_login == "alice"


def test_a_missing_mapping_blocks(config, store):
    client, _ = client_for(config, graphql_page([identity_node("alice@corp.example", user=user_node(11, "alice"))]))
    sync_identities(
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )

    resolved = resolve_identity_from_snapshot(
        read_identity_snapshot(store, organization_id=ORG_ID),
        corporate_identity="nobody@corp.example",
        now=NOW,
        config=config,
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
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )

    resolved = resolve_identity_from_snapshot(
        read_identity_snapshot(store, organization_id=ORG_ID),
        corporate_identity="alice@corp.example",
        now=NOW,
        config=config,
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
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )

    resolved = resolve_identity_from_snapshot(
        read_identity_snapshot(store, organization_id=ORG_ID),
        corporate_identity="alice@corp.example",
        now=NOW,
        config=config,
    )

    assert resolved.blocked_reason == "duplicate_user_identity"


def test_an_inactive_identity_with_no_linked_user_blocks(config, store):
    """``user: null`` is what GitHub returns for a deprovisioned/unlinked
    identity -- the node is still in the connection. It must block, not be
    silently skipped into "not linked" ambiguity-free absence."""
    client, _ = client_for(config, graphql_page([identity_node("ghost@corp.example", user=None)]))
    sync_identities(
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )

    resolved = resolve_identity_from_snapshot(
        read_identity_snapshot(store, organization_id=ORG_ID),
        corporate_identity="ghost@corp.example",
        now=NOW,
        config=config,
    )

    assert resolved.blocked_reason == "identity_inactive"
    assert resolved.github_user_id is None


def test_an_identity_with_no_name_id_blocks(config, store):
    client, _ = client_for(config, graphql_page([identity_node(None, user=user_node(11, "alice"))]))
    result = sync_identities(
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )
    assert result.outcome is IdentitySyncOutcome.PUBLISHED

    resolved = resolve_identity_from_snapshot(
        read_identity_snapshot(store, organization_id=ORG_ID),
        corporate_identity="alice@corp.example",
        now=NOW,
        config=config,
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
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )

    assert result.outcome is IdentitySyncOutcome.NO_SAML_PROVIDER
    with pytest.raises(LookupError):
        read_identity_snapshot(store, organization_id=ORG_ID)


def test_a_stale_snapshot_blocks_resolution(config, store):
    """ "Stale [...] mapping blocks grants." Bounded by
    ``picker_cache_max_age_seconds``, read from config."""
    client, _ = client_for(config, graphql_page([identity_node("alice@corp.example", user=user_node(11, "alice"))]))
    sync_identities(
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )
    snapshot = read_identity_snapshot(store, organization_id=ORG_ID)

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
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )

    resolved = resolve_identity_from_snapshot(
        read_identity_snapshot(store, organization_id=ORG_ID),
        corporate_identity="alice@corp.example",
        now=NOW,
        config=config,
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
        layouts=LAYOUTS,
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
        layouts=LAYOUTS,
    )

    assert result.outcome is IdentitySyncOutcome.FAILED_PUBLICATION
    assert result.reason == "staging_incomplete"
    # Each layout (per-org, then legacy) spends its own retry budget.
    assert len(calls) == 5 * len(LAYOUTS), "the retry budget was not spent before abandoning the staging"
    snapshot = read_identity_snapshot(store, organization_id=ORG_ID)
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
        layouts=LAYOUTS,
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
        layouts=LAYOUTS,
    )

    assert result.outcome is IdentitySyncOutcome.FAILED_PUBLICATION
    assert result.reason == "empty_enumeration_would_overwrite"
    assert [identity.name_id for identity in read_identity_snapshot(store, organization_id=ORG_ID).identities] == [
        "alice@corp.example"
    ]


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
        client=good,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW,
        layouts=LAYOUTS,
    )
    assert first.outcome is IdentitySyncOutcome.PUBLISHED
    pointer_before = store.read_pointer("IDENTITY", layout=PER_ORG)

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
        layouts=LAYOUTS,
    )

    assert second.outcome is IdentitySyncOutcome.FAILED_INCOMPLETE
    assert second.reason == "organization_login_mismatch"
    assert store.read_pointer("IDENTITY", layout=PER_ORG) == pointer_before, (
        "the pointer moved on a mismatched organization"
    )
    snapshot = read_identity_snapshot(store, organization_id=ORG_ID)
    assert {identity.name_id for identity in snapshot.identities} == {"a@corp.example"}
    status = store.read_status("IDENTITY", layout=PER_ORG)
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


# ---------------------------------------------------------------------------
# Growth fix (2026-12-09): identity snapshots are pruned like catalog ones
# ---------------------------------------------------------------------------


def _identity_sync_n_times(config, store, n: int, *, start=NOW):
    """``n`` successive successful identity syncs five minutes apart, each with
    one distinct identity so every generation is individually identifiable."""
    results = []
    for i in range(n):
        client, _ = client_for(
            config, graphql_page([identity_node(f"user{i + 1}@corp.example", user=user_node(i + 1, f"user{i + 1}"))])
        )
        result = sync_identities(
            client=client,
            store=store,
            organization_id=ORG_ID,
            organization_login=ORG_LOGIN,
            config=config,
            now=start + timedelta(minutes=5 * i),
            layouts=LAYOUTS,
        )
        assert result.outcome is IdentitySyncOutcome.PUBLISHED, result
        results.append(result)
    return results


def _rows_by_prefix(store, generation: int, prefix: str) -> int:
    return len(store.query_generation(layout=PER_ORG, generation=generation, sk_prefix=prefix))


def test_old_identity_generations_are_pruned_after_a_new_snapshot_publishes(config, store):
    results = _identity_sync_n_times(config, store, 4)

    assert _rows_by_prefix(store, results[0].generation, "IDENTITY#") == 0
    for kept in results[1:]:
        assert _rows_by_prefix(store, kept.generation, "IDENTITY#") == 1


def test_the_identity_pointer_carries_its_retained_generations(config, store):
    results = _identity_sync_n_times(config, store, 4)

    pointer = store.read_pointer("IDENTITY", layout=PER_ORG)
    assert int(pointer["generation"]) == results[3].generation
    assert [int(g) for g in pointer["previous_generations"]] == [results[2].generation, results[1].generation]


def test_identity_prune_leaves_catalog_rows_in_a_shared_generation(config, store):
    """Both lanes derive the generation from the same ``now``, so they share a
    ``SNAPSHOT#<gen>`` partition. The identity prune must delete only its own
    ``IDENTITY#`` sort keys."""
    from src.github_jit.catalog import CatalogSyncOutcome, sync_catalog

    from tests.github_jit.test_catalog import repo_payload

    generations = []
    for i in range(4):
        now = NOW + timedelta(minutes=5 * i)
        catalog_client, _ = client_for(config, json_response(200, [repo_payload(i + 1, f"repo{i + 1}")]))
        catalog = sync_catalog(
            token_can_administer=True,
            client=catalog_client,
            store=store,
            organization_id=ORG_ID,
            organization_login=ORG_LOGIN,
            config=config,
            now=now,
            layouts=LAYOUTS,
        )
        assert catalog.outcome is CatalogSyncOutcome.PUBLISHED
        identity_client, _ = client_for(
            config, graphql_page([identity_node(f"u{i}@corp.example", user=user_node(i + 1, f"u{i}"))])
        )
        identity = sync_identities(
            client=identity_client,
            store=store,
            organization_id=ORG_ID,
            organization_login=ORG_LOGIN,
            config=config,
            now=now,
            layouts=LAYOUTS,
        )
        assert identity.outcome is IdentitySyncOutcome.PUBLISHED
        assert identity.generation == catalog.generation
        generations.append(catalog.generation)

    catalog_pointer = store.read_pointer("CATALOG", layout=PER_ORG)
    listed = [int(catalog_pointer["generation"])] + [int(g) for g in catalog_pointer["previous_generations"]]
    assert listed
    for generation in listed:
        assert _rows_by_prefix(store, generation, "REPO#") == 1, f"catalog rows of {generation} were deleted"


def test_a_reader_sees_a_complete_identity_snapshot_after_publish_and_prune(config, store):
    results = _identity_sync_n_times(config, store, 5)

    snapshot = read_identity_snapshot(store, organization_id=ORG_ID)

    assert snapshot.generation == results[-1].generation
    assert [i.name_id for i in snapshot.identities] == ["user5@corp.example"]
    assert _rows_by_prefix(store, results[0].generation, "IDENTITY#") == 0, "nothing was pruned"


def test_an_identity_prune_failure_does_not_fail_the_sync(config, store, caplog, monkeypatch):
    calls = []

    def boom(*, layout, generation, sk_prefix):
        calls.append((generation, sk_prefix))
        raise RuntimeError("boom")

    monkeypatch.setattr(store, "delete_generation_rows", boom)

    with caplog.at_level(logging.ERROR):
        results = _identity_sync_n_times(config, store, 4)

    assert calls, "no prune was attempted -- this test would pass with no prune path"
    assert results[-1].outcome is IdentitySyncOutcome.PUBLISHED
    assert "github_jit.identity.prune_failed" in caplog.text
    assert read_identity_snapshot(store, organization_id=ORG_ID).generation == results[-1].generation


def test_a_pointer_written_before_this_change_prunes_nothing_on_its_first_run(config, store, monkeypatch):
    """Production today: the identity pointer has NO ``previous_generations``.
    The first run must read that as 'nothing to prune yet', never as 'prune
    everything but current'."""
    first = _identity_sync_n_times(config, store, 1)[0]
    # Strip the new attribute to reproduce the pre-change pointer exactly.
    store.table.update_item(
        Key={"pk": "CURRENT", "sk": "IDENTITY#1234567"}, UpdateExpression="REMOVE previous_generations"
    )
    assert "previous_generations" not in store.read_pointer("IDENTITY", layout=PER_ORG)

    deleted = []
    real = store.delete_generation_rows
    monkeypatch.setattr(store, "delete_generation_rows", lambda **kw: deleted.append(kw["generation"]) or real(**kw))
    client, _ = client_for(config, graphql_page([identity_node("next@corp.example", user=user_node(9, "next"))]))
    second = sync_identities(
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW + timedelta(minutes=5),
        layouts=LAYOUTS,
    )

    assert second.outcome is IdentitySyncOutcome.PUBLISHED
    assert deleted == []
    assert _rows_by_prefix(store, first.generation, "IDENTITY#") == 1, "the previous generation was pruned"
    pointer = store.read_pointer("IDENTITY", layout=PER_ORG)
    assert [int(g) for g in pointer["previous_generations"]] == [first.generation]


# ---------------------------------------------------------------------------
# Per-organization keys (second-org task 3)
# ---------------------------------------------------------------------------

OTHER_ID = "100000002"
OTHER_LOGIN = "acme-playground"


def _sync_org_identities(config, store, *, org_id, org_login, nodes, now=NOW):
    client, _ = client_for(config, graphql_page(nodes, organization_database_id=int(org_id)))
    return sync_identities(
        client=client,
        store=store,
        organization_id=org_id,
        organization_login=org_login,
        config=config,
        now=now,
        layouts=layouts_for(org_id),
    )


def _legacy_only_identities(store, org_id=ORG_ID) -> None:
    layout = SnapshotLayout(org_id, legacy=True)
    generation = store.next_generation(now=NOW)
    identity = VerifiedIdentity(
        name_id="a@corp.example",
        guid="g1",
        github_user_id="11",
        github_node_id="U_n",
        github_login="alice",
        active=True,
    )
    assert store.stage_items(items=[identity.to_item(layout=layout, generation=generation)])
    assert store.publish_pointer(layout=layout, kind="IDENTITY", generation=generation, item_count=1, published_at=NOW)


def test_an_identity_sync_publishes_the_per_org_key_shape(config, store):
    result = _sync_org_identities(
        config,
        store,
        org_id=ORG_ID,
        org_login=ORG_LOGIN,
        nodes=[identity_node("a@example.test", user=user_node(11, "alice"))],
    )
    assert result.outcome is IdentitySyncOutcome.PUBLISHED
    table = store.table

    pointer = table.get_item(Key={"pk": "CURRENT", "sk": f"IDENTITY#{ORG_ID}"})["Item"]
    assert pointer["organization_id"] == ORG_ID
    assert int(pointer["generation"]) == result.generation
    assert _rows_by_prefix(store, result.generation, "IDENTITY#") == 1
    assert table.get_item(Key={"pk": "STATUS", "sk": f"IDENTITY#{ORG_ID}"}).get("Item")


def test_a_non_primary_identity_sync_writes_no_legacy_key(config, store):
    result = _sync_org_identities(
        config,
        store,
        org_id=OTHER_ID,
        org_login=OTHER_LOGIN,
        nodes=[identity_node("b@corp.example", user=user_node(22, "bob"))],
    )
    assert result.outcome is IdentitySyncOutcome.PUBLISHED

    assert store.table.get_item(Key={"pk": "CURRENT", "sk": "IDENTITY"}).get("Item") is None
    assert store.table.get_item(Key={"pk": "STATUS", "sk": "IDENTITY"}).get("Item") is None


def test_a_legacy_only_identity_pointer_names_nobody_for_any_org(store):
    _legacy_only_identities(store)

    for org_id in (ORG_ID, OTHER_ID):
        with pytest.raises(SnapshotNotPublished):
            read_identity_snapshot(store, organization_id=org_id)


def test_the_identity_per_org_pointer_wins_over_legacy(config, store):
    _legacy_only_identities(store)
    _sync_org_identities(
        config,
        store,
        org_id=ORG_ID,
        org_login=ORG_LOGIN,
        nodes=[identity_node("new@corp.example", user=user_node(33, "carol"))],
        now=NOW + timedelta(minutes=5),
    )

    snapshot = read_identity_snapshot(store, organization_id=ORG_ID)

    assert [i.name_id for i in snapshot.identities] == ["new@corp.example"]


def test_two_orgs_identities_are_never_unioned(config, store):
    _sync_org_identities(
        config,
        store,
        org_id=ORG_ID,
        org_login=ORG_LOGIN,
        nodes=[identity_node("a@corp.example", user=user_node(11, "alice"))],
    )
    _sync_org_identities(
        config,
        store,
        org_id=OTHER_ID,
        org_login=OTHER_LOGIN,
        nodes=[identity_node("a@corp.example", user=user_node(99, "alice-pg"))],
    )

    first = read_identity_snapshot(store, organization_id=ORG_ID)
    second = read_identity_snapshot(store, organization_id=OTHER_ID)

    assert [i.github_user_id for i in first.identities] == ["11"]
    assert [i.github_user_id for i in second.identities] == ["99"]


def test_a_short_per_org_identity_generation_raises_and_does_not_fall_back(store):
    _legacy_only_identities(store)
    layout = SnapshotLayout(ORG_ID)
    generation = store.next_generation(now=NOW + timedelta(minutes=5))
    assert store.publish_pointer(layout=layout, kind="IDENTITY", generation=generation, item_count=3, published_at=NOW)

    with pytest.raises(LookupError) as raised:
        read_identity_snapshot(store, organization_id=ORG_ID)

    assert not isinstance(raised.value, SnapshotNotPublished)


def test_an_identity_pointer_naming_another_org_raises_mismatch(store):
    store.table.put_item(
        Item={
            "pk": "CURRENT",
            "sk": f"IDENTITY#{ORG_ID}",
            "generation": 1,
            "item_count": 0,
            "organization_id": OTHER_ID,
            "published_at": NOW.isoformat(),
        }
    )

    with pytest.raises(SnapshotOrganizationMismatch):
        read_identity_snapshot(store, organization_id=ORG_ID)


def _empty_identity_sync(config, store):
    client, _ = client_for(config, graphql_page([]))
    return sync_identities(
        client=client,
        store=store,
        organization_id=ORG_ID,
        organization_login=ORG_LOGIN,
        config=config,
        now=NOW + timedelta(minutes=5),
        layouts=layouts_for(ORG_ID),
    )


def test_a_first_empty_identity_sync_publishes_over_a_same_org_legacy_only_pointer(config, store):
    _legacy_only_identities(store)

    result = _empty_identity_sync(config, store)

    assert result.outcome is IdentitySyncOutcome.PUBLISHED
    assert read_identity_snapshot(store, organization_id=ORG_ID).identities == ()


def test_a_legacy_identity_pointer_naming_another_org_does_not_guard(config, store):
    _legacy_only_identities(store, org_id=OTHER_ID)

    result = _empty_identity_sync(config, store)

    assert result.outcome is IdentitySyncOutcome.PUBLISHED


# ---------------------------------------------------------------------------
# Contract release 1: the single-org layout is frozen, never written or read
# ---------------------------------------------------------------------------


def test_a_primary_identity_sync_writes_no_legacy_key(config, store):
    result = _sync_org_identities(
        config,
        store,
        org_id=ORG_ID,
        org_login=ORG_LOGIN,
        nodes=[identity_node("a@corp.example", user=user_node(11, "alice"))],
    )
    assert result.outcome is IdentitySyncOutcome.PUBLISHED

    items = store.table.scan(ConsistentRead=True)["Items"]
    assert [i for i in items if i["pk"] == "CURRENT" and i["sk"] == "IDENTITY"] == []
    assert [i["pk"] for i in items if re.fullmatch(r"SNAPSHOT#\d+", i["pk"])] == []
    assert [i for i in items if i["pk"] == "STATUS" and i["sk"] == "IDENTITY"] == []
    assert store.table.get_item(Key={"pk": "CURRENT", "sk": f"IDENTITY#{ORG_ID}"}).get("Item")


def test_a_legacy_only_identity_pointer_is_not_served(store):
    _legacy_only_identities(store)

    with pytest.raises(SnapshotNotPublished):
        read_identity_snapshot(store, organization_id=ORG_ID)
