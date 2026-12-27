"""Policy-input fixtures shared by the GitHub JIT end-to-end and submit tests."""

from __future__ import annotations

from datetime import datetime


def allow_all_inputs(
    *,
    policy_store,
    requires_human: bool,
    requester_email: str | None,
    expected_email: str,
    repository_id: str,
    now: datetime,
):
    """The allow-everything policy bundle ``load_policy_inputs`` is faked to return.

    ``auto_approve_enabled`` is the only input that differs between the manual and
    auto routes. ``group_ids`` is email-strict: only ``expected_email`` resolves an
    active identity, mirroring ``core.policies._user_group_ids_strict``, so a caller
    passing the wrong email (``""``, a ``saml:``-prefixed string) is refused rather
    than silently allowed.
    """
    from src.security.policy_authority import DURATION_CATALOG_PREFIX

    catalog_payload = {
        "read": {"maximum_hours": 12, "default_hours": 8},
        "triage": {"maximum_hours": 12, "default_hours": 8},
        "write": {"maximum_hours": 12, "default_hours": 4},
        "maintain": {"maximum_hours": 8, "default_hours": 2},
        "admin": {"maximum_hours": 4, "default_hours": 1},
    }
    existing = policy_store.read_optional(f"{DURATION_CATALOG_PREFIX}github")
    catalog_doc = policy_store.put(
        f"{DURATION_CATALOG_PREFIX}github",
        catalog_payload,
        expected_version=None if existing is None else existing.version,
        updated_by="test-fixture",
        now=now,
    )

    class _Inputs:
        def __init__(self):
            self.ruleset = {
                "policy_id": "ruleset",
                "version": 8,
                "default_action": "deny",
                "rules": [
                    {
                        "rule_id": "r_gh_allow",
                        "action": "allow",
                        "enabled": True,
                        "providers": ["github"],
                        "accounts": [repository_id],
                        "permissions": ["*"],
                        "principal": {"everyone": True},
                    }
                ],
            }
            self.workflows: list = []
            self.auto_approve_enabled = not requires_human
            self.duration_catalog = catalog_doc
            self.group_ids: set | None = {"g1"} if requester_email == expected_email else None
            self.live_group_ids: set = {"g1"}

    return _Inputs()
