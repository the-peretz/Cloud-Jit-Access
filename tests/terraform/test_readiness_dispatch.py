"""Every entrypoint answers `readiness`, and answers it EARLY.

Two properties, both load-bearing:

1. EVERY entrypoint dispatches it. The hook is per function; one that
   silently fell through to its normal handler would return a 400, an
   HTTP response, or a Mangum inference error -- and the hook would read
   that as "not ready" for a function that was fine, blocking every
   release of it.
2. The BOUNDARY answers it without touching Slack configuration. That
   function's keep_warm branch is pinned the same way
   (tests/security/test_slack_boundary.py) because it sits in the 3-second
   ack path and holds the only Slack credential in the system.
"""

import pytest

from src.core.manifest import ENTRYPOINT_MODULES
from src.core.readiness import READINESS_ACTION


@pytest.mark.parametrize("dotted", sorted(ENTRYPOINT_MODULES))
def test_every_entrypoint_answers_the_readiness_action(dotted, monkeypatch):
    import importlib

    monkeypatch.setenv("GIT_SHA", "e4a0b3c")
    module = importlib.import_module(dotted)

    result = module.lambda_handler({"action": READINESS_ACTION}, None)

    assert isinstance(result, dict), dotted
    assert result["handler_imported"] is True, dotted
    assert result["git_sha"] == "e4a0b3c", dotted
    assert "missing_env" in result and "missing_protected_docs" in result, dotted
    assert "protected_store_error" in result, dotted


def test_the_boundary_answers_readiness_without_reading_slack_configuration(monkeypatch):
    """Mirrors test_the_boundary_still_answers_keep_warm_without_touching_slack.
    The boundary holds the signing secret and the bot token; a probe that
    pulled them from SSM on every deployment would widen that surface for
    no benefit."""
    from unittest.mock import patch

    import src.app_identity_boundary as boundary

    monkeypatch.setenv("GIT_SHA", "e4a0b3c")

    with patch("src.config.get_slack_config") as slack_config:
        result = boundary.lambda_handler({"action": READINESS_ACTION}, None)

    slack_config.assert_not_called()
    assert result["handler_imported"] is True
