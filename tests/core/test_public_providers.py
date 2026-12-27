import pytest

from src.core import provider_registry as registry
from src.core.errors import ProviderDisabled
from src.core.provider_gate import OP_GRANT_CREATE, OP_REQUEST, require_provider_enabled


def test_unconfigured_install(monkeypatch):
    monkeypatch.delenv("JIT_PROVIDERS", raising=False)
    assert registry.enabled_ids() == ()


@pytest.mark.parametrize("provider", registry.registered_ids())
def test_disabled_provider_keeps_cleanup_metadata(monkeypatch, provider):
    monkeypatch.setenv("JIT_PROVIDERS", "")
    for op in (OP_REQUEST, OP_GRANT_CREATE):
        with pytest.raises(ProviderDisabled):
            require_provider_enabled(provider, op)
    assert registry.get(provider).id == provider


def test_explicit_selection(monkeypatch):
    monkeypatch.setenv("JIT_PROVIDERS", "aws,tencent")
    assert set(registry.enabled_ids()) == {"aws", "tencent"}
