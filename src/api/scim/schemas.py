"""Pure mapping between store rows and SCIM resource documents. No I/O.

**``id`` is ALWAYS a JSON string.** This is a hard JumpCloud requirement, not a
stylistic preference: *"We only support the id as type string in adherence with
the SCIM schema definition"*
(https://jumpcloud.com/support/troubleshoot-custom-scim-integrations) -- a
non-string id surfaces at the connector as an opaque unmarshal error. Every
emitter here therefore goes through ``str(...)``, and nothing in this module may
ever coerce an id to a number. ``src/api/scim/store.py`` already guarantees
``scim_id`` is a ``str(uuid4())``; the ``str()`` calls below are the second half
of a belt-and-braces pair, kept deliberately even though today's store rows
cannot violate it.

Everything here is a pure function over dicts, deliberately: the mapping is the
part a reviewer needs to read against RFC 7643 side by side, and keeping storage
and HTTP out of it means the router can be read for its control flow alone.

Absent attributes are OMITTED, never emitted as ``null``. RFC 7643 section 2.5
is explicit that unassigned attributes are not returned, and an IdP that
round-trips a ``null`` back at us on the next PUT would clear a field it never
meant to touch.
"""

from __future__ import annotations

import re

from src.api.scim.errors import ScimError

USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
LIST_RESPONSE_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
PATCH_OP_SCHEMA = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
SERVICE_PROVIDER_CONFIG_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"

#: The route prefix every ``meta.location`` and ``$ref`` is built from. Relative,
#: not absolute: the deployment's public base URL is not knowable in-process
#: (API Gateway stage prefix, custom domain, ...), and a WRONG absolute URL is
#: strictly worse than a relative one -- JumpCloud stores the base URL itself.
SCIM_BASE_PATH = "/scim/v2"

USERS_ENDPOINT = "/Users"
GROUPS_ENDPOINT = "/Groups"


def user_location(scim_id: str) -> str:
    return f"{SCIM_BASE_PATH}{USERS_ENDPOINT}/{scim_id}"


def group_location(scim_id: str) -> str:
    return f"{SCIM_BASE_PATH}{GROUPS_ENDPOINT}/{scim_id}"


def _meta(resource_type: str, row: dict, location: str) -> dict:
    meta = {"resourceType": resource_type, "location": location}
    created = row.get("created_at")
    updated = row.get("updated_at") or created
    if created:
        meta["created"] = created
    if updated:
        meta["lastModified"] = updated
    return meta


def user_to_scim(row: dict) -> dict:
    """One ``CloudAccess-ScimUsers`` row as an RFC 7643 User document.

    An explicit, closed attribute list -- NOT a dump of the row. Two reasons:
    an unknown attribute an IdP sent us is accepted and ignored on input (SCIM
    tolerance) and must therefore not reappear on output, and a row attribute
    that is internal (``group_ids``, the derived eligibility index) must never
    be published as if it were a User resource attribute.
    """
    scim_id = str(row["scim_id"])
    document: dict = {
        "schemas": [USER_SCHEMA],
        "id": scim_id,
        "userName": row.get("user_name") or row.get("email"),
        "active": bool(row.get("active")),
        "meta": _meta("User", row, user_location(scim_id)),
    }

    external_id = row.get("external_id")
    if external_id:
        document["externalId"] = str(external_id)

    display_name = row.get("display_name")
    if display_name:
        document["displayName"] = display_name

    name: dict = {}
    if row.get("given_name"):
        name["givenName"] = row["given_name"]
    if row.get("family_name"):
        name["familyName"] = row["family_name"]
    if name:
        document["name"] = name

    email = row.get("email")
    if email:
        # A single work email, primary. JumpCloud's own toScimEmails() produces
        # exactly this shape, and the store keeps one canonical (lowercased)
        # address because it is the email-index GSI key.
        document["emails"] = [{"value": email, "type": "work", "primary": True}]

    return document


def group_to_scim(row: dict) -> dict:
    """One ``CloudAccess-ScimGroups`` row as an RFC 7643 Group document.

    ``members`` is emitted from the AUTHORITATIVE ``member_ids`` list, never
    from any user's derived ``group_ids`` index -- see the store's docstring for
    why the two are not interchangeable.
    """
    scim_id = str(row["scim_id"])
    document: dict = {
        "schemas": [GROUP_SCHEMA],
        "id": scim_id,
        "displayName": row.get("display_name"),
        "members": [
            {
                "value": str(member_id),
                "$ref": user_location(str(member_id)),
                "type": "User",
            }
            for member_id in (row.get("member_ids") or [])
        ],
        "meta": _meta("Group", row, group_location(scim_id)),
    }

    external_id = row.get("external_id")
    if external_id:
        document["externalId"] = str(external_id)

    return document


def list_response(resources: list[dict], total: int, start_index: int, items_per_page: int) -> dict:
    """An RFC 7644 section 3.4.2 ListResponse.

    ``totalResults`` is the TRUE pre-pagination count, not the page length --
    a client paginates off that number, and reporting the page length would
    make it stop after one page.
    """
    return {
        "schemas": [LIST_RESPONSE_SCHEMA],
        "totalResults": int(total),
        "startIndex": int(start_index),
        "itemsPerPage": int(items_per_page),
        "Resources": list(resources),
    }


_EQ_FILTER = re.compile(r'^\s*(?P<attr>[A-Za-z][\w.$:]*)\s+eq\s+"(?P<value>[^"]*)"\s*$', re.IGNORECASE)


def parse_eq_filter(filter_expr: str, attribute: str) -> str | None:
    """Return the compared value for ``<attribute> eq "..."``, else raise.

    Deliberately the ONLY filter grammar supported (spec section 3: "Minimal
    filter support: userName eq and displayName eq only"). Anything else raises
    ScimError(400, scimType="invalidFilter") rather than being silently ignored
    -- silently ignoring a filter would return the WHOLE user list to a client
    that asked for one row, which for a Test Connection probe reads as "the user
    already exists" and makes JumpCloud take over the wrong account.

    ``None`` is returned only for an absent/blank filter (meaning "list all").
    """
    if filter_expr is None or not filter_expr.strip():
        return None
    match = _EQ_FILTER.match(filter_expr)
    if match is None or match.group("attr").casefold() != attribute.casefold():
        raise ScimError(400, f"unsupported filter; only '{attribute} eq' is supported", "invalidFilter")
    return match.group("value")
