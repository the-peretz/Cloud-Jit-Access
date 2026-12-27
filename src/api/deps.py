"""Dependency aliases. Routers import these, never auth internals."""

from typing import Annotated

from fastapi import Depends

from src.api.auth import Principal, require_admin, require_principal
from src.services.slack_client import get_slack_client  # noqa: F401  # re-export: routers import get_slack_client from here, never from src.services.slack_client directly

CurrentPrincipal = Annotated[Principal, Depends(require_principal)]
AdminPrincipal = Annotated[Principal, Depends(require_admin)]

# Plain re-export, deliberately NOT an Annotated alias like the two above: a
# Slack client is a per-call resource (built fresh so a test can patch this
# name), not a per-request auth principal, so it doesn't fit the
# Depends(...)-alias shape. Routers must import get_slack_client from here
# rather than from src.services.slack_client directly, and must never import
# slack_sdk itself -- test_api_never_imports_slack_sdk_or_bolt forbids it.
