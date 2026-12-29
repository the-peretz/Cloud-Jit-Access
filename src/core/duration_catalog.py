"""Provider duration catalog -- how long a temporary grant may last.

One PROTECTED row per provider (``duration_catalog#<provider>`` in the policy
authority table) holds ``{role: {maximum_hours, default_hours}}``. This
module owns the schema and the resolution so that every provider reads its
ceiling the same way; it performs no I/O and imports nothing from a provider
package.

WHY THE CEILING LIVES HERE AND NOT ON A REQUEST OR A PUBLIC TABLE. Whoever
can write this document chooses how long every grant of that role lasts. It
is therefore protected storage, create-only on seed, replaced only through a
version compare-and-swap, and validated identically at seed time and at read
time -- a stored document that fails validation BLOCKS rather than degrading
to any number.
"""

from __future__ import annotations

import dataclasses
from decimal import Decimal

#: Role vocabulary per provider. A provider's roles are EXACTLY these keys:
#: a document missing one is refused (an unmapped role must block, never
#: default) and a document naming another is refused.
PROVIDER_ROLES: dict[str, tuple[str, ...]] = {
    "github": ("read", "triage", "write", "maintain", "admin"),
    "github-team": ("member",),
}

_ENTRY_FIELDS = ("maximum_hours", "default_hours")


class DurationCatalogError(Exception):
    """Base: a STABLE machine ``reason`` plus a human ``message``."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(f"{reason}: {message}")
        self.reason = reason
        self.message = message


class DurationCatalogInvalid(DurationCatalogError):
    """The document's shape is wrong (seed-time and read-time validation)."""


class DurationCatalogBlocked(DurationCatalogError):
    """A resolution cannot proceed (absent row, unknown role, invalid row)."""


@dataclasses.dataclass(frozen=True)
class DurationPolicy:
    """The resolved duration authority for ONE provider role."""

    maximum_hours: int
    default_hours: int
    provider: str
    catalog_version: int


def _as_positive_int(value, *, field: str, role: str) -> int:
    # bool is an int subclass; Decimal is what DynamoDB hands back. Accept an
    # exact integral Decimal, refuse everything else including 12.0 -- a float
    # that happened to round-trip is one of this codebase's logged vacuity
    # mechanisms.
    if isinstance(value, bool):
        raise DurationCatalogInvalid("bad_hours", f"{role}.{field} must be a positive integer, got {value!r}")
    if isinstance(value, Decimal):
        if value != value.to_integral_value():
            raise DurationCatalogInvalid("bad_hours", f"{role}.{field} must be a whole number, got {value!r}")
        value = int(value)
    if not isinstance(value, int):
        raise DurationCatalogInvalid("bad_hours", f"{role}.{field} must be a positive integer, got {value!r}")
    if value < 1:
        raise DurationCatalogInvalid("bad_hours", f"{role}.{field} must be positive, got {value!r}")
    return value


def validate_document(provider: str, value) -> dict:
    """Validate one provider's catalog document; return it with ``int`` values."""
    roles = PROVIDER_ROLES.get(provider)
    if roles is None:
        raise DurationCatalogInvalid("unknown_provider", f"{provider!r} has no registered role vocabulary")
    if not isinstance(value, dict):
        raise DurationCatalogInvalid("not_an_object", "the catalog document must be a JSON object keyed by role")

    unknown = sorted(set(value) - set(roles))
    if unknown:
        raise DurationCatalogInvalid("unknown_role", f"unknown role(s) for {provider}: {unknown!r}")
    missing = [role for role in roles if role not in value]
    if missing:
        raise DurationCatalogInvalid("missing_role", f"missing role(s) for {provider}: {missing!r}")

    validated: dict[str, dict[str, int]] = {}
    for role in roles:
        entry = value[role]
        if not isinstance(entry, dict):
            raise DurationCatalogInvalid("not_an_object", f"entry for {role!r} must be an object")
        extra = sorted(set(entry) - set(_ENTRY_FIELDS))
        if extra:
            raise DurationCatalogInvalid("unexpected_field", f"entry for {role!r} has unexpected field(s) {extra!r}")
        for field in _ENTRY_FIELDS:
            if field not in entry:
                raise DurationCatalogInvalid("bad_hours", f"{role}.{field} is required")
        maximum = _as_positive_int(entry["maximum_hours"], field="maximum_hours", role=role)
        default = _as_positive_int(entry["default_hours"], field="default_hours", role=role)
        if default > maximum:
            raise DurationCatalogInvalid(
                "default_above_ceiling", f"{role}.default_hours ({default}) exceeds maximum_hours ({maximum})"
            )
        validated[role] = {"maximum_hours": maximum, "default_hours": default}
    return validated


def resolve(provider: str, role: str, document) -> DurationPolicy:
    """Resolve one role's duration policy from a protected document, or BLOCK.

    ``document`` is the ``ProtectedDocument`` (anything with ``.value`` and
    ``.version``) or ``None`` when the row does not exist. Absence is a
    rollout gate, not an error in the store, so it has its own reason.
    """
    roles = PROVIDER_ROLES.get(provider, ())
    if role not in roles:
        raise DurationCatalogBlocked("unknown_role", f"{role!r} is not a {provider} role this system grants")
    if document is None:
        raise DurationCatalogBlocked(
            "duration_catalog_unconfigured", f"no duration catalog is seeded for provider {provider!r}"
        )
    try:
        validated = validate_document(provider, document.value)
    except DurationCatalogInvalid as error:
        raise DurationCatalogBlocked(
            "duration_catalog_invalid",
            f"the stored {provider} duration catalog is invalid: {error.reason}: {error.message}",
        ) from error
    entry = validated[role]
    return DurationPolicy(
        maximum_hours=entry["maximum_hours"],
        default_hours=entry["default_hours"],
        provider=provider,
        catalog_version=int(document.version),
    )
