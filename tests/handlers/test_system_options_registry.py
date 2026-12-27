from unittest.mock import patch
from src.core import provider_registry


def test_system_options_reads_enabled_registry_each_call():
    from src.handlers.commands import system_options

    gov = {"text": {"type": "plain_text", "text": "AWS GovCloud"}, "value": "aws-gov"}
    with patch.dict(provider_registry._FLAG_READERS, {provider_registry.AWS_GOV_FLAG: lambda: False}):
        assert all(option != gov for option in system_options())
    with patch.dict(provider_registry._FLAG_READERS, {provider_registry.AWS_GOV_FLAG: lambda: True}):
        assert system_options()[-1] == gov
