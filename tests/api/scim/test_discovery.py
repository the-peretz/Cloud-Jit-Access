"""SCIM discovery endpoint contract tests.

Two things are being pinned here, and only one of them is an RFC requirement.

**RFC 7643 section 5** fixes the *shape*: ``/ServiceProviderConfig`` must carry
``patch``, ``bulk``, ``filter``, ``changePassword``, ``sort``, ``etag`` and
``authenticationSchemes``; ``/ResourceTypes`` and ``/Schemas`` describe the
resources this server actually serves.

**Token-gating is OUR decision**, not the RFC's. The frequently-cited "MAY be
public" line in RFC 7643 section 5 is scoped to the ``authenticationSchemes``
*attribute* -- *"the service provider SHOULD ... make the authenticationSchemes
attribute publicly accessible without prior authentication"* -- and RFC 7644
section 4 adds no broader allowance for the endpoints themselves. JumpCloud's
probing behavior is undocumented, so all three are token-gated: the safe
default, trivially loosened later if a real Test Connection turns out to probe
them anonymously (which would be the one finding that changes this).
"""

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

# TASK 8: SCIM moved to the trusted boundary, so these contract tests drive
# the boundary's app. The ROUTERS and the store are unchanged -- only the
# process that mounts them moved -- so every assertion below still pins the
# same behaviour, now proving the boundary serves it.
from src.security.directory_ingress import create_scim_app as create_app

SCIM_RECORD = {"token_id": "aaaabbbbccccdddd", "revoked": False}
AUTH = {"Authorization": "Bearer scim_aaaabbbbccccdddd_secret"}

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
SPC_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
LIST_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
ERROR_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:Error"

DISCOVERY_PATHS = (
    "/scim/v2/ServiceProviderConfig",
    "/scim/v2/ResourceTypes",
    "/scim/v2/Schemas",
)


@pytest.fixture
def client():
    """An authenticated client. No moto tables: discovery touches no storage."""
    with patch("src.api.auth.authenticate_scim_token", return_value=SCIM_RECORD):
        yield TestClient(create_app())


@pytest.fixture
def anonymous_client():
    """Deliberately does NOT patch authenticate_scim_token -- the 401 assertions
    must exercise the real credential path, not a stubbed-in success."""
    return TestClient(create_app())


class TestTokenGating:
    """The pinned decision: discovery is authenticated, like every other route."""

    @pytest.mark.parametrize("path", DISCOVERY_PATHS)
    def test_no_token_is_401(self, anonymous_client, path):
        assert anonymous_client.get(path).status_code == 401

    @pytest.mark.parametrize("path", DISCOVERY_PATHS)
    def test_the_401_body_is_a_scim_error(self, anonymous_client, path):
        body = anonymous_client.get(path).json()
        assert body["schemas"] == [ERROR_SCHEMA]
        assert body["status"] == "401"  # RFC 7644 3.12: a STRING

    @pytest.mark.parametrize("path", DISCOVERY_PATHS)
    def test_a_v1_api_key_cannot_read_discovery(self, anonymous_client, path):
        """The path binding applies here exactly as it does to /Users."""
        with (
            patch(
                "src.api.auth.key_store.authenticate",
                return_value={
                    "key_id": "aaaabbbbccccdddd",
                    "owner_email": "agent@acme.example",
                    "scopes": ["requests:read"],
                },
            ),
            patch("src.api.auth.key_store.touch_last_used"),
            patch("src.api.auth.rate_limit.consume_token", return_value=True),
        ):
            response = anonymous_client.get(path, headers={"Authorization": "Bearer cab_aaaabbbbccccdddd_secret"})
        assert response.status_code == 401


class TestMediaType:
    @pytest.mark.parametrize("path", DISCOVERY_PATHS)
    def test_all_three_return_scim_json(self, client, path):
        response = client.get(path, headers=AUTH)
        assert response.status_code == 200, response.text
        assert response.headers["content-type"].startswith("application/scim+json")


class TestServiceProviderConfig:
    @pytest.fixture
    def document(self, client):
        response = client.get("/scim/v2/ServiceProviderConfig", headers=AUTH)
        assert response.status_code == 200, response.text
        return response.json()

    def test_schemas_names_the_service_provider_config_urn(self, document):
        assert document["schemas"] == [SPC_SCHEMA]

    def test_patch_is_supported(self, document):
        """It is how JumpCloud deactivates a user and mutates group members."""
        assert document["patch"]["supported"] is True

    def test_bulk_is_unsupported_but_fully_described(self, document):
        """RFC 7643 5 requires maxOperations/maxPayloadSize to be present even
        when bulk is off -- the attribute is a complex type, not a boolean."""
        bulk = document["bulk"]
        assert bulk["supported"] is False
        assert "maxOperations" in bulk
        assert "maxPayloadSize" in bulk

    def test_filter_is_supported_and_declares_max_results(self, document):
        filter_config = document["filter"]
        assert filter_config["supported"] is True
        assert isinstance(filter_config["maxResults"], int)
        assert filter_config["maxResults"] > 0

    def test_change_password_sort_and_etag_are_unsupported(self, document):
        assert document["changePassword"]["supported"] is False
        assert document["sort"]["supported"] is False
        assert document["etag"]["supported"] is False

    def test_authentication_schemes_names_oauth_bearer_token(self, document):
        schemes = document["authenticationSchemes"]
        assert schemes, "authenticationSchemes must not be empty"
        assert any(scheme.get("type") == "oauthbearertoken" for scheme in schemes)

    def test_meta_carries_the_resource_type(self, document):
        assert document["meta"]["resourceType"] == "ServiceProviderConfig"


class TestResourceTypes:
    @pytest.fixture
    def document(self, client):
        response = client.get("/scim/v2/ResourceTypes", headers=AUTH)
        assert response.status_code == 200, response.text
        return response.json()

    def test_it_is_a_list_response(self, document):
        assert document["schemas"] == [LIST_SCHEMA]
        assert document["totalResults"] == 2
        assert document["itemsPerPage"] == 2
        assert document["startIndex"] == 1

    def test_exactly_user_and_group_are_declared(self, document):
        assert {resource["id"] for resource in document["Resources"]} == {"User", "Group"}

    def test_endpoints_match_the_routes_we_actually_serve(self, document):
        endpoints = {resource["id"]: resource["endpoint"] for resource in document["Resources"]}
        assert endpoints == {"User": "/Users", "Group": "/Groups"}

    def test_each_resource_type_names_its_core_schema(self, document):
        schemas = {resource["id"]: resource["schema"] for resource in document["Resources"]}
        assert schemas == {"User": USER_SCHEMA, "Group": GROUP_SCHEMA}

    def test_each_resource_type_carries_meta(self, document):
        for resource in document["Resources"]:
            assert resource["meta"]["resourceType"] == "ResourceType"


class TestSchemas:
    @pytest.fixture
    def document(self, client):
        response = client.get("/scim/v2/Schemas", headers=AUTH)
        assert response.status_code == 200, response.text
        return response.json()

    def test_it_is_a_list_response(self, document):
        assert document["schemas"] == [LIST_SCHEMA]
        assert document["totalResults"] == 2

    def test_both_core_schema_urns_are_returned(self, document):
        assert {schema["id"] for schema in document["Resources"]} == {
            USER_SCHEMA,
            GROUP_SCHEMA,
        }

    def test_the_user_schema_declares_the_attributes_we_actually_map(self, document):
        user = next(s for s in document["Resources"] if s["id"] == USER_SCHEMA)
        declared = {attribute["name"] for attribute in user["attributes"]}
        assert {"userName", "name", "displayName", "emails", "active", "externalId"} <= declared

    def test_the_group_schema_declares_display_name_and_members(self, document):
        group = next(s for s in document["Resources"] if s["id"] == GROUP_SCHEMA)
        declared = {attribute["name"] for attribute in group["attributes"]}
        assert {"displayName", "members"} <= declared

    def test_each_schema_carries_meta(self, document):
        for schema in document["Resources"]:
            assert schema["meta"]["resourceType"] == "Schema"
