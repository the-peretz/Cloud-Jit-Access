"""Provider availability checks at request-submission boundaries."""

from src.core import provider_registry
from src.core.errors import ProviderDisabled

OP_REQUEST = "request"
OP_APPROVE = "approve"
OP_GRANT_CREATE = "grant_create"
OP_AGENT_REQUEST = "agent_request"
OP_AGENT_APPROVE = "agent_approve"
OP_VEND = "vend"


def is_provider_enabled(provider_id: str) -> bool:
    try:
        entry = provider_registry.get(provider_id)
    except provider_registry.UnknownProvider:
        return True
    return provider_registry.is_enabled_entry(entry)


def require_provider_enabled(provider_id: str, operation: str) -> None:
    try:
        entry = provider_registry.get(provider_id)
    except provider_registry.UnknownProvider:
        return
    if not provider_registry.is_enabled_entry(entry):
        raise ProviderDisabled(provider_id, operation, entry.display_name)
