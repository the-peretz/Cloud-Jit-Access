"""The one place a requester (actor) id's surface prefix is spelled.

Stdlib only, no first-party imports: it is imported by the boundary, the
private authority Lambda and the GitHub JIT handlers, so it must stay a lean
leaf (see ``self_approval`` for the import-closure reason).

A Slack requester's ``actor_id`` is a bare Slack user id. A person who comes
in through the web console or MCP has no Slack id, so the actor is derived
from the verified email and the prefix records WHICH SURFACE proved it.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Mapping
from typing import Literal

WEB_PREFIX = "web:"
MCP_PREFIX = "mcp:"

Surface = Literal["slack", "web", "mcp"]

SURFACE_LABELS: Mapping[Surface, str] = {
    "slack": "Slack",
    "web": "web console",
    "mcp": "MCP",
}


def _reject_control_characters(email: str) -> None:
    """An interior newline could forge a visual line in a Slack message built from the id."""
    if any(unicodedata.category(char) == "Cc" for char in email):
        raise ValueError("email must not contain control characters")


def _actor_id(prefix: str, email: str) -> str:
    if isinstance(email, str):
        _reject_control_characters(email)
    stripped = email.strip() if isinstance(email, str) else ""
    if not stripped:
        raise ValueError("email must not be blank")
    return f"{prefix}{stripped}"


def web_actor_id(email: str) -> str:
    return _actor_id(WEB_PREFIX, email)


def mcp_actor_id(email: str) -> str:
    return _actor_id(MCP_PREFIX, email)


def surface_of(actor_id: str) -> Surface:
    if isinstance(actor_id, str):
        if actor_id.startswith(WEB_PREFIX):
            return "web"
        if actor_id.startswith(MCP_PREFIX):
            return "mcp"
    return "slack"


def email_of(actor_id: str | None) -> str | None:
    """The stripped email of a web/mcp actor id, else None. ``ValueError`` on a control character."""
    if not isinstance(actor_id, str):
        return None
    for prefix in (WEB_PREFIX, MCP_PREFIX):
        if actor_id.startswith(prefix):
            email = actor_id[len(prefix) :]
            _reject_control_characters(email)
            return email.strip()
    return None


def is_email_actor(actor_id: str | None) -> bool:
    return email_of(actor_id) is not None


def requires_manual_approval(actor_id: str | None) -> bool:
    return isinstance(actor_id, str) and actor_id.startswith(MCP_PREFIX)
