"""A presenter bound to one already-posted Slack approval message.

Relocated out of ``src/services/slack_client.py`` in the 2026-09-22 ops-alerts
fix round: that module is the factory ``src.github_jit.revoke``/``reconcile``
import (function-locally) to post operator alerts, and their terraform env
pins are derived by walking the FULL first-party import closure reachable
from there. ``approval_message_presenter``'s own function-local delegate to
``src.handlers.slack_presenter`` pulled that whole module in -- neither
GitHub worker calls this function, but the AST walk that derives the
closure cannot know that, and ``slack_presenter.py``'s own (unrelated)
function-local import of ``src.handlers.github_jit`` reaches
``src/github_jit/inputs.py``, which reads ``os.environ["POLICY_AUTHORITY_TABLE"]``
-- a table neither worker's terraform function actually needs. Moving this
one function here, with NO import of it left in ``slack_client.py``, cuts
that edge; ``slack_client.py`` keeps everything the entrypoint manifest and
release-contract pins cite it for (``get_slack_client``,
``SLACK_GATEWAY_INVOKE_QUALIFIER``, ``_invoke_via_lambda``) unchanged.

Callers: ``src/api/handler.py``'s ``reconcile_grant`` action
(``approval_message_presenter``), and the console/MCP approve and deny
entry points ``src/api/routers/admin_actions.py`` and ``src/api/mcp_tools.py``
(``stored_copies_presenter``, issue #44). ``src/app.py`` calls
``src.handlers.slack_presenter.approval_message_presenter`` directly and was
never routed through this seam.
"""


def approval_message_presenter(client, channel_id: str, message_ts: str):
    """Delegates to ``src.handlers.slack_presenter``, the render's actual
    owner and the entry point ``src/app.py`` uses -- this is a thin
    delegation, not a second copy.

    Why the delegation exists at all: ``tests/api/test_api_layering.py``
    forbids ``src/api/`` from importing ``src.handlers`` outright (both
    ``test_api_never_imports_slack_handlers_or_app`` and the
    ``ALLOWED_MODULE_PREFIXES`` guard), and the API Lambda is a real caller of
    the reconciliation worker -- it self-invokes ``reconcile_grant`` via
    ``AWS_LAMBDA_FUNCTION_NAME``, so an API-originated grant that resolves on
    the first poll renders from here. This module is allowlisted for exactly
    this kind of access.

    The import is function-local rather than module-level so THIS module's
    own import closure -- which the GitHub JIT workers never reach, since
    nothing here imports it -- carries no cost from it either.
    """
    from src.handlers.slack_presenter import (
        approval_message_presenter as _build_presenter,
    )

    return _build_presenter(client, channel_id, message_ts)


def stored_copies_presenter(client):
    """The presenter for a decision made in the web console or over MCP
    (issue #44): it redraws every stored Slack copy of the approval message
    and messages nobody. Delegates to ``src.handlers.slack_presenter`` for
    the same layering reason as ``approval_message_presenter`` above; the
    import stays function-local for the same closure reason.
    """
    from src.handlers.slack_presenter import StoredCopiesPresenter

    return StoredCopiesPresenter(client)
