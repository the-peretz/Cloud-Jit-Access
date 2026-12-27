"""Per-view claim key for GitHub JIT submit-on-create.

Standard library only. The identity string deliberately has the same shape as
``submission_delivery.derive_submission_identity`` (a test pins the parity), but
the actor is passed in by the caller and ``body["user"]`` is never read, and the
uuid namespace differs so a view claim can never equal a general request id.
"""

import json
import uuid
from collections.abc import Mapping

VIEW_CLAIM_PREFIX = "GITHUB_VIEW#"
VIEW_CLAIM_NAMESPACE = "cloud-access-github-view-submission:"
# Must exceed the slack-boundary Lambda timeout so a live holder is never taken over mid-flight.
VIEW_CLAIM_LEASE_SECONDS = 35


def _scope_id(container: object) -> str:
    if not isinstance(container, Mapping):
        return ""
    value = container.get("id")
    if value is None:
        return ""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Slack view identity contains an invalid identifier")
    return value


def _required(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Slack view identity is missing {field_name}")
    return value


def view_identity(body: Mapping, *, actor_id: str) -> str:
    if not isinstance(body, Mapping):
        raise ValueError("Slack view identity is missing")
    team_id = _scope_id(body.get("team"))
    enterprise_id = _scope_id(body.get("enterprise"))
    if not team_id and not enterprise_id:
        raise ValueError("Slack view identity is missing workspace scope")
    api_app_id = _required(body.get("api_app_id"), "api_app_id")
    actor = _required(actor_id, "actor ID")
    view = body.get("view")
    view_id = _required(view.get("id") if isinstance(view, Mapping) else None, "view ID")
    return json.dumps([team_id, enterprise_id, api_app_id, actor, view_id], separators=(",", ":"))


def view_claim_key(body: Mapping, *, actor_id: str) -> str:
    identity = view_identity(body, actor_id=actor_id)
    return VIEW_CLAIM_PREFIX + str(uuid.uuid5(uuid.NAMESPACE_URL, VIEW_CLAIM_NAMESPACE + identity))
