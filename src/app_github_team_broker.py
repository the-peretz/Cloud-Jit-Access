"""The two team broker entry points, one function each, with its own role.

The function that is invoked decides what can be done: nothing in the event
does. Each accepts one exact event shape, naming only a stored request or a
stored grant row, and answers ``{"outcome", "reason"}``. The event is never
logged, and of an exception only its class is.
"""

from __future__ import annotations

import logging
import os

logger = logging.getLogger()
# logging.basicConfig is a no-op in Lambda: awslambdaric pre-installs a
# WARNING-level root handler, so the level must be set explicitly.
logger.setLevel(logging.INFO)

_GRANT_ACTIONS = ("check", "add", "verify")
_GRANT_KEYS = frozenset({"action", "intent_id"})
_REVOKE_ACTIONS = ("remove",)
_REVOKE_KEYS = frozenset({"action", "entitlement_key", "grant_id"})

#: The GitHub client's total time budget, inside the function's 45 s timeout.
_WORKER_TIMEOUT_SECONDS = 35


def _common_wiring() -> dict:
    """What both brokers need. Built afresh per invocation: the client anchors
    its time budget when it is built."""
    import boto3

    from src.config import get_table_name
    from src.github_jit.config import GitHubJitConfig
    from src.github_jit.org_config import parse_apps, parse_organizations
    from src.github_jit.team_entitlement_store import TeamEntitlementStore
    from src.security.policy_authority import PolicyAuthorityStore

    region = os.environ.get("AWS_REGION")
    organizations = parse_organizations(os.environ["GITHUB_ORGANIZATIONS"])
    return {
        "config": GitHubJitConfig(
            clock_allowance_seconds=5,
            ambiguous_call_quarantine_seconds=180,
            worker_timeout_seconds=_WORKER_TIMEOUT_SECONDS,
        ),
        "apps": parse_apps(os.environ["GITHUB_APPS"], organizations=organizations),
        "organizations": organizations,
        "secrets_client": boto3.client("secretsmanager", region_name=region),
        "entitlement_store": TeamEntitlementStore(
            table_name=get_table_name("github_team_entitlements"),
            region_name=region,
        ),
        "policy_store": PolicyAuthorityStore(
            table_name=os.environ["POLICY_AUTHORITY_TABLE"],
            region_name=region,
        ),
    }


def _build_grant_broker():
    from src.config import get_table_name
    from src.github_jit.authority_store import AuthorityStore
    from src.github_jit.team_broker import TeamGrantBroker

    return TeamGrantBroker(
        authority_store=AuthorityStore(
            table_name=get_table_name("github_authority"),
            # Required by the store and never used: the broker writes no audit
            # event, so its role holds nothing on this table.
            audit_table_name=get_table_name("github_authority_audit"),
            region_name=os.environ.get("AWS_REGION"),
            accept_teams=True,
        ),
        **_common_wiring(),
    )


def _build_revoke_broker():
    # No AuthorityStore: the revoke role cannot read the authority table.
    from src.github_jit.team_broker import TeamRevokeBroker

    return TeamRevokeBroker(**_common_wiring())


def _valid(event, *, keys: frozenset[str], actions: tuple[str, ...]) -> bool:
    return (
        isinstance(event, dict)
        and set(event) == keys
        and all(isinstance(value, str) and value for value in event.values())
        and event["action"] in actions
    )


def _refuse_malformed() -> dict:
    logger.warning("github_jit.team_broker_handler.malformed_event")
    return {"outcome": "refused", "reason": "malformed_event"}


def _failed(action: str, outcome: str, error: Exception) -> dict:
    # The class only: exception text can quote stored or returned data.
    logger.error("github_jit.team_broker_handler.failed operation=%s exception_class=%s", action, type(error).__name__)
    return {"outcome": outcome, "reason": "internal_error"}


def grant_lambda_handler(event, context):
    """``cloud-access-bot-github-team-broker-grant``: ``check``, ``add``, ``verify``."""
    if not _valid(event, keys=_GRANT_KEYS, actions=_GRANT_ACTIONS):
        return _refuse_malformed()
    action = event["action"]
    try:
        broker = _build_grant_broker()
    except Exception as error:  # noqa: BLE001 -- see _failed
        # The broker was never called, so an add was not sent.
        return _failed(action, "not_sent" if action == "add" else "unknown", error)
    try:
        return getattr(broker, action)(event["intent_id"])
    except Exception as error:  # noqa: BLE001 -- see _failed
        return _failed(action, "unknown", error)


def revoke_lambda_handler(event, context):
    """``cloud-access-bot-github-team-broker-revoke``: ``remove``."""
    if not _valid(event, keys=_REVOKE_KEYS, actions=_REVOKE_ACTIONS):
        return _refuse_malformed()
    try:
        return _build_revoke_broker().remove(event["entitlement_key"], event["grant_id"])
    except Exception as error:  # noqa: BLE001 -- see _failed
        return _failed("remove", "unknown", error)
