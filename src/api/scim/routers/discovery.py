"""SCIM 2.0 discovery: ``/ServiceProviderConfig``, ``/ResourceTypes``, ``/Schemas``.

Three static documents. No storage, no request-derived state -- which is why
they are module-level constants deep-copied on the way out rather than rebuilt
per request.

**Token-gated, and that is OUR decision.** The line everyone cites -- RFC 7643
section 5's *"the service provider SHOULD ... make the authenticationSchemes
attribute publicly accessible without prior authentication"* -- is scoped to
that one ATTRIBUTE, not to the endpoints, and RFC 7644 section 4 adds no broader
allowance. JumpCloud's probing behavior is undocumented by JumpCloud and by
every integrator whose guide was searched, so authenticated is the safe default:
it is trivially loosened later if a real Test Connection turns out to probe
anonymously, whereas an endpoint shipped open cannot be un-shipped. Record the
Task 17 smoke-test outcome in Self-Review Notes -- an anonymous probe is the one
finding that changes this.

Why implement them at all when we do not know whether JumpCloud reads them: they
are RFC-required for any conformant server, they are three constants, and any
FUTURE IdP pointed at this tenant may well probe them. The cost of being wrong
in the other direction is a failed connector activation with no diagnostic.
"""

from __future__ import annotations

import copy

from fastapi import APIRouter, Depends

from src.api.scim.auth import require_scim_principal
from src.api.scim.errors import SCIM_MEDIA_TYPE
from src.api.scim.responses import scim_json
from src.api.scim.schemas import (
    GROUP_SCHEMA,
    GROUPS_ENDPOINT,
    SCIM_BASE_PATH,
    SERVICE_PROVIDER_CONFIG_SCHEMA,
    USER_SCHEMA,
    USERS_ENDPOINT,
    list_response,
)

router = APIRouter(tags=["scim"], include_in_schema=False)

#: The ceiling ``users.py`` enforces on ``count``. Declared once and advertised
#: as ``filter.maxResults`` so the document cannot drift from the behavior.
MAX_FILTER_RESULTS = 200

SERVICE_PROVIDER_CONFIG: dict = {
    "schemas": [SERVICE_PROVIDER_CONFIG_SCHEMA],
    # RFC 7643 section 5 makes these complex types, not booleans -- "bulk" must
    # carry maxOperations/maxPayloadSize even while unsupported, or a strict
    # client's schema validation fails on a document that meant to say "no".
    "patch": {"supported": True},
    "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
    "filter": {"supported": True, "maxResults": MAX_FILTER_RESULTS},
    "changePassword": {"supported": False},
    "sort": {"supported": False},
    "etag": {"supported": False},
    "authenticationSchemes": [
        {
            "type": "oauthbearertoken",
            "name": "OAuth Bearer Token",
            "description": (
                "Authentication scheme using a long-lived SCIM bearer token issued by a platform administrator."
            ),
            "specUri": "http://www.rfc-editor.org/info/rfc6750",
            "primary": True,
        }
    ],
    "meta": {
        "resourceType": "ServiceProviderConfig",
        "location": f"{SCIM_BASE_PATH}/ServiceProviderConfig",
    },
}

_RESOURCE_TYPES: list[dict] = [
    {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
        "id": "User",
        "name": "User",
        "endpoint": USERS_ENDPOINT,
        "description": "User Account",
        "schema": USER_SCHEMA,
        "meta": {
            "resourceType": "ResourceType",
            "location": f"{SCIM_BASE_PATH}/ResourceTypes/User",
        },
    },
    {
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
        "id": "Group",
        "name": "Group",
        "endpoint": GROUPS_ENDPOINT,
        "description": "Group",
        "schema": GROUP_SCHEMA,
        "meta": {
            "resourceType": "ResourceType",
            "location": f"{SCIM_BASE_PATH}/ResourceTypes/Group",
        },
    },
]


def _attribute(
    name: str,
    attribute_type: str,
    *,
    multi_valued: bool = False,
    required: bool = False,
    sub_attributes: list[dict] | None = None,
    case_exact: bool = False,
    uniqueness: str = "none",
) -> dict:
    attribute = {
        "name": name,
        "type": attribute_type,
        "multiValued": multi_valued,
        "required": required,
        "caseExact": case_exact,
        "mutability": "readWrite",
        "returned": "default",
        "uniqueness": uniqueness,
    }
    if sub_attributes is not None:
        attribute["subAttributes"] = sub_attributes
    return attribute


#: Only the attributes this server actually MAPS are declared. Advertising the
#: full RFC 7643 User schema would tell an IdP we honor "phoneNumbers" and
#: "addresses", which we accept and silently ignore -- a schema document that
#: over-promises is worse than a narrow, truthful one.
_SCHEMAS: list[dict] = [
    {
        "id": USER_SCHEMA,
        "name": "User",
        "description": "User Account",
        "attributes": [
            _attribute("userName", "string", required=True, uniqueness="server"),
            _attribute(
                "name",
                "complex",
                sub_attributes=[
                    _attribute("givenName", "string"),
                    _attribute("familyName", "string"),
                ],
            ),
            _attribute("displayName", "string"),
            _attribute(
                "emails",
                "complex",
                multi_valued=True,
                sub_attributes=[
                    _attribute("value", "string"),
                    _attribute("type", "string"),
                    _attribute("primary", "boolean"),
                ],
            ),
            _attribute("active", "boolean"),
            _attribute("externalId", "string"),
        ],
        "meta": {"resourceType": "Schema", "location": f"{SCIM_BASE_PATH}/Schemas/{USER_SCHEMA}"},
    },
    {
        "id": GROUP_SCHEMA,
        "name": "Group",
        "description": "Group",
        "attributes": [
            _attribute("displayName", "string", required=True),
            _attribute(
                "members",
                "complex",
                multi_valued=True,
                sub_attributes=[
                    _attribute("value", "string"),
                    _attribute("$ref", "reference"),
                    _attribute("type", "string"),
                ],
            ),
            _attribute("externalId", "string"),
        ],
        "meta": {
            "resourceType": "Schema",
            "location": f"{SCIM_BASE_PATH}/Schemas/{GROUP_SCHEMA}",
        },
    },
]


@router.get("/scim/v2/ServiceProviderConfig")
def get_service_provider_config(_principal=Depends(require_scim_principal)):
    return scim_json(copy.deepcopy(SERVICE_PROVIDER_CONFIG))


@router.get("/scim/v2/ResourceTypes")
def get_resource_types(_principal=Depends(require_scim_principal)):
    resources = copy.deepcopy(_RESOURCE_TYPES)
    return scim_json(list_response(resources, len(resources), 1, len(resources)))


@router.get("/scim/v2/Schemas")
def get_schemas(_principal=Depends(require_scim_principal)):
    resources = copy.deepcopy(_SCHEMAS)
    return scim_json(list_response(resources, len(resources), 1, len(resources)))


__all__ = ["router", "MAX_FILTER_RESULTS", "SERVICE_PROVIDER_CONFIG", "SCIM_MEDIA_TYPE"]
