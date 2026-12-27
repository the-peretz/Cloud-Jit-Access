"""Unified config readers shared by handlers and services.

Single source of truth for the global auto-approve toggle, the admin user
list, and the approval channel. `src.handlers.actions` and
`src.services.submission_delivery` delegate their legacy readers here so
both call sites always agree on semantics.
"""

import logging

from src.services.dynamo import get_config_value, set_config_value

logger = logging.getLogger(__name__)


def auto_approve_enabled() -> bool:
    """Return True only when the global auto-approve toggle is explicitly enabled."""
    try:
        value = get_config_value("auto_approve", consistent=True)
    except Exception:
        logger.warning("Unable to load auto-approve configuration", exc_info=True)
        return False

    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() == "true"
    return False


def set_auto_approve_enabled(enabled: bool) -> None:
    """Flip the global auto-approve toggle.

    Writes a NATIVE bool via ``set_config_value`` -- ``set_config_value`` puts
    the value straight into the item's ``config_value`` attribute with no JSON
    encoding, so a Python ``bool`` here lands as a DynamoDB ``BOOL``.
    ``auto_approve_enabled`` above (the one reader both ``handlers/actions.py``
    and ``services/submission_delivery.py`` delegate to today) already
    type-discriminates rather than reading the raw value truthily, so it does
    not itself mis-read a stored ``"false"`` string as enabled -- but any
    OTHER consumer of this config item that treats the value as a bare truthy
    (a string is truthy regardless of its content) would. Writing the native
    type, not a string, is what keeps this item's stored representation
    unambiguous for any reader, present or future, without relying on every
    future reader independently reimplementing ``auto_approve_enabled``'s own
    string-parsing branch. ``bool(enabled)`` coerces defensively so a caller
    that got a non-bool value past its own validation still cannot write
    anything but a real ``True``/``False`` into storage.

    Exists so ``src/api/routers/config.py`` (Task 8, PUT /v1/config/auto-approve)
    never imports ``set_config_value`` directly -- that name is on
    ``tests/api/test_api_layering.py``'s ``FORBIDDEN_DYNAMO_WRITERS`` list, so
    every mutation of this table must go through a named core delegate like
    this one instead, the same shape ``src/core/api_keys.py`` already uses for
    the API-key writers.
    """
    set_config_value("auto_approve", bool(enabled))


def load_admin_user_ids(*, dynamodb_resource=None) -> list[str]:
    """The configured administrators, read live. A read failure RAISES, so a caller
    can tell "could not check" from "not an admin"; invalid configuration is []."""
    kwargs = {"consistent": True}
    if dynamodb_resource is not None:
        kwargs["dynamodb_resource"] = dynamodb_resource
    value = get_config_value("admin_users", **kwargs)

    if (
        not isinstance(value, list)
        or not value
        or not all(isinstance(user_id, str) and user_id.strip() for user_id in value)
    ):
        logger.warning("Administrator configuration is missing or invalid")
        return []
    return value


def get_admin_user_ids() -> list[str]:
    try:
        return load_admin_user_ids()
    except Exception:
        logger.warning("Unable to load administrator configuration", exc_info=True)
        return []


def get_admin_emails() -> list[str]:
    """Email-addressed admin allowlist for the read API, normalized.

    Fails CLOSED to ``[]`` on any problem: an unreadable or malformed config
    must never be interpreted as "everyone is an administrator". Entries are
    stripped and casefolded so comparison against a token's ``email`` claim is
    case-insensitive.
    """
    try:
        value = get_config_value("admin_emails", consistent=True)
    except Exception:
        logger.warning("Unable to load admin email configuration", exc_info=True)
        return []

    if not isinstance(value, list):
        if value is not None:
            logger.warning("Admin email configuration is not a list")
        return []
    return [item.strip().casefold() for item in value if isinstance(item, str) and item.strip()]


def get_approval_channel() -> str | None:
    try:
        return get_config_value("approval_channel", consistent=True)
    except Exception:
        logger.warning("Unable to load approval channel configuration", exc_info=True)
        return None


#: Providers whose permission vocabulary is FIXED IN CODE rather than read
#: from the public ``CloudAccess-Config`` table.
#:
#: Every other provider's vocabulary is a config row the general API can
#: write, which is tolerable because those names are only ever a PICKER: the
#: real constraint is the per-account ``available_roles`` catalog. GitHub has
#: no such catalog, so its role names are load-bearing in the ruleset itself
#: -- and a rule naming a permission an attacker can redefine is not a
#: constraint (Task 8's framing of exactly this hazard). GitHub's five
#: built-in repository roles are defined by GitHub, cannot be extended by
#: this deployment, and custom repository roles are out of scope for the
#: feature, so there is nothing a config row could legitimately add.
#:
#: Imported lazily inside the function: ``src.core.config`` is imported on
#: every cold path in the platform, and ``src.core.duration_catalog`` has no
#: business being dragged in to answer a question about tencent.
_FIXED_PERMISSION_VOCABULARIES = frozenset({"github"})


def _permission_names(config_value) -> set[str]:
    """Permission names out of either config shape: a ``{name: id}`` map or a
    ``[{"name": ...}]`` list. Anything else is an empty set, never an error."""
    if isinstance(config_value, dict):
        return {name for name in config_value if isinstance(name, str) and name}
    if isinstance(config_value, list):
        return {
            item["name"]
            for item in config_value
            if isinstance(item, dict) and isinstance(item.get("name"), str) and item["name"]
        }
    return set()


def configured_permission_names(cloud_provider: str, *, fail_soft: bool = True, read_config=None) -> set[str]:
    """Every permission name CONFIG declares for ``cloud_provider``.

    This is the vocabulary the Slack permission dropdown offers, and it is
    distinct from the per-account ``available_roles`` catalog ``GET /v1/roles``
    reads. The distinction is load-bearing for **alicloud**, whose accounts
    carry no ``available_roles`` at all: its permission names exist ONLY under
    ``alicloud_access_config_ids``, so a catalog built from ``available_roles``
    alone is empty for that provider.

    **A DUPLICATE of ``src/handlers/modals.py::_get_configured_permissions``,
    deliberately, not a refactor of it.** ``src/api/`` may import neither
    ``src/handlers/`` nor ``src/services/dynamo`` directly
    (``tests/api/test_api_layering.py``), and ``src/core/`` may not import
    ``src/handlers/`` either (``tests/core/test_layering.py``) -- so an API
    caller needs a reader here regardless. Relocating the modals helper and
    delegating would move the ``get_config_value`` patch seam out from under
    ``tests/test_modals.py``'s existing tests, changing the status of shipped
    tests to save a dozen lines. Agreement between the two is pinned as a TEST
    concern instead (``tests/core/test_config.py::TestConfiguredPermissionNames
    ::test_agrees_with_the_slack_dropdown_vocabulary``) -- the same ruling
    ``src/api/routers/accounts.py::SUPPORTED_PROVIDERS`` already documents for
    its own duplicated provider tuple.

    **Fails SOFT by default, returning an empty set.** Unlike an eligibility
    read, an unavailable vocabulary is not a security question: the DEFAULT
    caller (``GET /v1/admin/permissions``) degrades to the ``available_roles``
    names alone, which is exactly how it would behave for a deployment that
    never populated the key. Raising here would 500 the whole authoring
    catalog over a missing optional config row.

    ``fail_soft=False`` opts OUT of that default for a caller that must tell
    "genuinely no permissions configured" apart from "could not read the
    config table right now" -- ``src/handlers/commands.py``'s
    ``build_request_access_modal``, whose two states need different
    user-facing copy (a false "not configured" claim during a transient
    DynamoDB blip is worse than surfacing the failure). Passing it re-raises
    the read failure instead of swallowing it into ``set()``; the default
    stays unchanged for every existing caller.

    ``read_config`` replaces ``get_config_value`` for this call only. The
    request-access modal passes a budget-gated reader so its reads can run on
    the boundary's bounded DynamoDB and stop once the handler deadline cannot
    cover another one.
    """
    read = read_config if read_config is not None else get_config_value
    if cloud_provider in _FIXED_PERMISSION_VOCABULARIES:
        # Returned BEFORE the try block, so no config read happens at all --
        # not merely "the read is ignored". A read whose result is discarded
        # would still let an unavailable config table turn this into the
        # fail-soft empty set below, which for github would silently empty
        # the permission vocabulary the ruleset is written against.
        from src.core.duration_catalog import PROVIDER_ROLES

        return set(PROVIDER_ROLES[cloud_provider])

    try:
        from src.core.provider_registry import UnknownProvider, get, permission_config_key

        try:
            config_key = permission_config_key(get(cloud_provider))
        except UnknownProvider:
            config_key = None
        if config_key:
            names = _permission_names(read(config_key))
            if names:
                return names
        # The same generic fallback the Slack dropdown applies, so a deployment
        # that only ever populated `available_permissions` sees one vocabulary
        # in both places rather than two that disagree.
        return _permission_names(read("available_permissions"))
    except Exception:
        if not fail_soft:
            raise
        logger.warning(
            "Unable to load the configured permission vocabulary for %s",
            cloud_provider,
            exc_info=True,
        )
        return set()
