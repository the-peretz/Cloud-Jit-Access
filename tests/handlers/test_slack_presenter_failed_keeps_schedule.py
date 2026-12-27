from types import SimpleNamespace

import pytest

from src.handlers.slack_presenter import provider_failure_blocks, request_state_view


@pytest.mark.parametrize("state, expected", [("off", True), ("on", False), ("killed", True)])
def test_failed_row_with_schedule_uses_flag_state(monkeypatch, state, expected):
    from src.core import flags, kill_switches

    kill_switches.reset_cache()
    monkeypatch.setenv("FLAG_GRANTS_KEEP_SCHEDULE_ON_DECLINE", "true" if state != "off" else "false")
    monkeypatch.setattr(flags, "_killed", lambda name: state == "killed" and name == "grants.keep_schedule_on_decline")
    try:
        text, blocks = request_state_view(SimpleNamespace(status="failed", request_id="r-1", scheduler_arn="arn:x"))
        rendered = str(blocks)
        assert text == "Access grant failed"
        if expected:
            assert blocks == provider_failure_blocks("r-1")
            assert "cannot be retried" not in rendered
        else:
            assert "cannot be retried" in rendered
            assert "approve_request" not in rendered
    finally:
        kill_switches.reset_cache()


def test_failed_row_without_schedule_keeps_retry_approval():
    _text, blocks = request_state_view(SimpleNamespace(status="failed", request_id="r-1", scheduler_arn=None))
    assert "approve_request" in str(blocks)


@pytest.mark.parametrize("provider, keeps", [("oci", True), ("aws", False)])
def test_flag_off_the_card_follows_the_one_predicate(monkeypatch, provider, keeps):
    """A lane row keeps its schedule whatever the flag says, so its card is the non-retryable one; others retry."""
    from src.core import kill_switches

    kill_switches.reset_cache()
    monkeypatch.setenv("FLAG_GRANTS_KEEP_SCHEDULE_ON_DECLINE", "false")
    text, blocks = request_state_view(
        SimpleNamespace(status="failed", request_id="r-1", scheduler_arn="arn:x", cloud_provider=provider)
    )
    assert text == "Access grant failed"
    if keeps:
        assert "cannot be retried" in str(blocks)
        assert "approve_request" not in str(blocks)
    else:
        assert blocks == provider_failure_blocks("r-1")
