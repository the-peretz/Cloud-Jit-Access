"""Synthetic privacy checks for untrusted Slack follow-up payloads."""

import pytest

from src import app_identity_boundary as boundary


@pytest.mark.parametrize("value", [{"id": "sample-secret"}, "sample-secret" * 1000])
def test_invalid_followup_never_logs_the_supplied_value(value, caplog):
    result = boundary.handle_github_jit_followup({"intent_id": value})
    assert result == {"statusCode": 400}
    assert "github_jit.followup.malformed_intent_id" in caplog.text
    assert "sample-secret" not in caplog.text
