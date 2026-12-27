"""The console's own origin(s) -- a lean leaf with NO heavy imports.

Split out of ``src/api/app.py`` (which builds the whole general-API FastAPI
app at module scope via ``create_app()``) because the trusted Slack boundary
(``src/security/oauth_boundary.py``) needs only this one function to build
its OWN small OAuth app's CORS list. Importing it from ``src.api.app``
dragged the general API's full ``create_app()`` -- and its
``API_DOCS_ENABLED`` read -- into the boundary's provisioned-concurrency
init, building an app the boundary never serves. See
tests/terraform/test_import_hygiene.py and tests/security/test_boundary_warm.py
for the pins pointing here.

``src/api/app.py`` re-exports both names unchanged so its own existing
importers (``create_app()``'s own use of ``spa_origins()``, plus every test
patching ``src.api.app.spa_origins`` / importing ``DEFAULT_SPA_ORIGIN`` from
there) keep working without modification.
"""

from __future__ import annotations

import os

DEFAULT_SPA_ORIGIN = "https://console.example.invalid"


def spa_origins() -> list[str]:
    """Browser origins allowed to call this API.

    An ENV VAR, not a CloudAccess-Config key: this is read inside
    ``create_app()``, i.e. during Lambda cold-start init, and a DynamoDB round
    trip there would put an init-time network call on the critical path of
    every cold start (see Troubleshooting.md on init-time failures 500ing the
    function before it can serve anything). It is also the only mechanism the
    gateway layer can share -- a static HCL list cannot read DynamoDB.

    ``*`` is filtered out rather than honored: restoring the permissive posture
    by env var would silently undo this control, and a wildcard would break the
    SPA's own token exchange anyway.

    Terraform sets the same origin on the API and identity boundary.
    """
    raw = os.environ.get("SPA_ORIGIN", "")
    origins = [entry.strip() for entry in raw.split(",") if entry.strip() and entry.strip() != "*"]
    return origins or [DEFAULT_SPA_ORIGIN]
