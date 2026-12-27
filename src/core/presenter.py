"""Presentation seam for the access-request lifecycle.

The lifecycle engine must not know that its caller is Slack. It talks to a
``Presenter`` instead of juggling ``(body, respond)`` pairs, so the engine can
be driven by a Slack action, a scheduled reconciliation, or an automated
approval without any of them faking a Slack payload.

The protocol is intentionally structural: nothing here may import
``src.handlers`` (see ``tests/core/test_layering.py``). The Slack
implementation lives in ``src.handlers.slack_presenter``.
"""

from typing import Protocol, runtime_checkable


@runtime_checkable
class Presenter(Protocol):
    """Surface the lifecycle engine uses to talk back to a human."""

    def notify_actor(self, actor_id: str, text: str) -> None:
        """Send ``text`` privately to the actor who triggered the operation."""

    def replace_source(self, text: str, blocks: list) -> None:
        """Replace the message the operation was triggered from."""

    def render_status(self, request) -> None:
        """Replace the source message with a rendering of ``request``'s state."""

    # Lifecycle events. The engine names what happened; the presenter decides
    # how (or whether) to draw it. These exist so the engine never has to build
    # Slack blocks itself -- doing so would force ``src.core`` to import
    # ``src.handlers``, which the layering test forbids.

    def show_processing(self, request_id: str, approver_id: str) -> None:
        """An approve attempt has claimed the request and is running."""

    def show_finalizing(self, request_id: str, approver_id: str) -> None:
        """A granted request has entered finalization."""

    def show_provider_failure(self, request_id: str) -> None:
        """The cloud provider declined the grant."""

    def show_granted_pending_finalization(self, request_id: str) -> None:
        """Access is granted but finalization still needs to complete."""

    def show_resolved(self, status: str, approver_id: str) -> None:
        """The request reached a terminal ``approved``/``denied`` state."""

    def sync_copies(self, request) -> None:
        """Re-render ``request``'s state onto every other stored copy of its approval message."""


class NullPresenter:
    """Presenter for headless flows (auto-approve, reconciliation, retries).

    Every method is a no-op. This replaces the previous approach of handing the
    engine a synthetic Slack body whose only job was to make the message helpers
    fail their metadata guards and return.
    """

    def notify_actor(self, actor_id: str, text: str) -> None:
        return None

    def replace_source(self, text: str, blocks: list) -> None:
        return None

    def render_status(self, request) -> None:
        return None

    def show_processing(self, request_id: str, approver_id: str) -> None:
        return None

    def show_finalizing(self, request_id: str, approver_id: str) -> None:
        return None

    def show_provider_failure(self, request_id: str) -> None:
        return None

    def show_granted_pending_finalization(self, request_id: str) -> None:
        return None

    def show_resolved(self, status: str, approver_id: str) -> None:
        return None

    def sync_copies(self, request) -> None:
        return None


NULL_PRESENTER = NullPresenter()
