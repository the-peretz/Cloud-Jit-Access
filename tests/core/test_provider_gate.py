import pytest


@pytest.mark.parametrize("rollout,killed", [("false", False), ("true", True)], ids=["never-enabled", "killed"])
def test_gate_refuses_aws_gov_when_off_and_passes_when_on(monkeypatch, rollout, killed):
    from src.core import flags
    from src.core.errors import ProviderDisabled
    from src.core.provider_gate import is_provider_enabled, require_provider_enabled

    monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", rollout)
    monkeypatch.setattr(flags, "_killed", lambda name: killed)
    assert is_provider_enabled("aws-gov") is False
    with pytest.raises(ProviderDisabled) as error:
        require_provider_enabled("aws-gov", "request")
    assert error.value.provider == "aws-gov"
    assert error.value.operation == "request"
    assert error.value.display_name == "AWS GovCloud"
    assert str(error.value) == "AWS GovCloud is currently unavailable"
    monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", "true")
    monkeypatch.setattr(flags, "_killed", lambda name: False)
    assert is_provider_enabled("aws-gov") is True
    require_provider_enabled("aws-gov", "request")


def test_gate_never_reads_a_flag_for_unflagged_providers(monkeypatch):
    from src.core import flags
    from src.core.provider_gate import is_provider_enabled, require_provider_enabled

    def unexpected(name):
        raise AssertionError(name)

    monkeypatch.setattr(flags, "_killed", unexpected)
    for provider in ("aws", "tencent", "alicloud"):
        assert is_provider_enabled(provider) is True
        require_provider_enabled(provider, "request")


def test_gate_is_a_noop_for_github_and_unknown():
    from src.core.provider_gate import is_provider_enabled, require_provider_enabled

    assert is_provider_enabled("github") is True
    assert is_provider_enabled("unknown") is True
    require_provider_enabled("github", "request")
    require_provider_enabled("unknown", "request")


def test_provider_disabled_is_core_error_with_409():
    from src.api.errors import status_for
    from src.core.errors import CoreError, ProviderDisabled

    error = ProviderDisabled("aws-gov", "request", "AWS GovCloud")
    assert isinstance(error, CoreError)
    assert error.code == "provider_disabled"
    assert status_for(error) == 409


@pytest.mark.parametrize("rollout,killed", [("false", False), ("true", True)], ids=["never-enabled", "killed"])
def test_create_request_refuses_before_any_read_or_write(monkeypatch, rollout, killed):
    from src.core import flags, requests
    from src.core.errors import ProviderDisabled

    monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", rollout)
    monkeypatch.setattr(flags, "_killed", lambda name: killed)
    for name in ("check_eligibility", "build_idempotency_identity", "pending_request_for_account"):
        monkeypatch.setattr(requests, name, lambda *args, _n=name, **kwargs: pytest.fail(f"{_n} was called"))
    with pytest.raises(ProviderDisabled):
        requests.create_request(
            requester_email="user@example.com",
            provider="aws-gov",
            account_id="123456789012",
            role="ReadOnly",
            justification="testing",
            source="web",
            idempotency_token="token",
            slack_user_id="U123",
            client=object(),
        )


def test_create_request_reaches_submission_when_provider_enabled(monkeypatch):
    from src.core import flags, requests

    monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", "true")
    monkeypatch.setattr(flags, "_killed", lambda name: False)
    monkeypatch.setattr(requests, "check_eligibility", lambda *args, **kwargs: None)
    monkeypatch.setattr(requests, "pending_request_for_account", lambda *args, **kwargs: None)

    class ReachedSubmission(Exception):
        pass

    monkeypatch.setattr(requests, "begin_submission", lambda **kwargs: (_ for _ in ()).throw(ReachedSubmission()))
    with pytest.raises(ReachedSubmission):
        requests.create_request(
            requester_email="user@example.com",
            provider="aws-gov",
            account_id="123456789012",
            role="ReadOnly",
            justification="testing",
            source="web",
            idempotency_token="token",
            slack_user_id="U123",
            client=object(),
        )


@pytest.mark.parametrize("rollout,killed", [("false", False), ("true", True)], ids=["never-enabled", "killed"])
def test_begin_submission_refuses_before_persist(monkeypatch, rollout, killed):
    from src.core import flags, requests
    from src.core.errors import ProviderDisabled

    monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", rollout)
    monkeypatch.setattr(flags, "_killed", lambda name: killed)

    def persist(request):
        pytest.fail("persist was called")

    with pytest.raises(ProviderDisabled):
        requests.begin_submission(
            request_id="r1",
            submission_identity="i1",
            slack_user_id="U123",
            provider="aws-gov",
            account_id="123456789012",
            role="ReadOnly",
            justification="testing",
            _persist=persist,
        )


def test_begin_submission_persists_when_aws_gov_enabled(monkeypatch):
    from src.core import flags, requests

    monkeypatch.setenv("FLAG_PROVIDER_AWS_GOV", "true")
    monkeypatch.setattr(flags, "_killed", lambda name: False)
    persisted = []
    result = requests.begin_submission(
        request_id="r1",
        submission_identity="i1",
        slack_user_id="U123",
        provider="aws-gov",
        account_id="123456789012",
        role="ReadOnly",
        justification="testing",
        _persist=persisted.append,
    )
    assert len(persisted) == 1
    assert persisted[0].request_id == "r1"
    assert result == persisted[0]
