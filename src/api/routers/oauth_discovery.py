"""The two OAuth discovery documents, served UNAUTHENTICATED.

Both are required to be anonymous by the MCP authorization spec: a client that
has no credential yet is precisely the caller that needs them. That is safe
here -- neither document contains a secret, and both only restate URLs and
capability lists that are already public knowledge to anyone who can reach the
API at all.

Reachability with no credential is a property of the existing middleware, not
something these routes assert for themselves: ``PrincipalMiddleware`` leaves
the ContextVar at ``None`` and calls through (see its docstring), and
``enforce_path_binding`` only rejects on ``/scim/*`` paths or for a SCIM
principal outside them -- a ``None`` principal on a ``/.well-known/*`` path
passes both branches untouched (``src/api/scim/auth.py``).
"""

from fastapi import APIRouter

from src.api.oauth.config import (
    AS_METADATA_PATH,
    RESOURCE_METADATA_PATH,
    authorization_server_metadata,
    protected_resource_metadata,
)

router = APIRouter(tags=["oauth"])


@router.get(RESOURCE_METADATA_PATH, include_in_schema=False)
def get_protected_resource_metadata() -> dict:
    """RFC 9728 protected-resource metadata for the /mcp endpoint."""
    return protected_resource_metadata()


@router.get(AS_METADATA_PATH, include_in_schema=False)
def get_authorization_server_metadata() -> dict:
    """RFC 8414 authorization-server metadata for this API."""
    return authorization_server_metadata()
