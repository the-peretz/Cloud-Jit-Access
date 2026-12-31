"""Core lifecycle errors. Every error carries a stable machine-readable code."""


class CoreError(Exception):
    """Base for all core lifecycle errors."""

    code: str = "core_error"


class ProviderDisabled(CoreError):
    """A registered provider is unavailable for the requested operation."""

    code = "provider_disabled"

    def __init__(self, provider: str, operation: str, display_name: str) -> None:
        self.provider = provider
        self.operation = operation
        self.display_name = display_name
        super().__init__(f"{display_name} is currently unavailable")


class NotFound(CoreError):
    code = "not_found"


class NotAuthorized(CoreError):
    code = "not_authorized"


class SelfApproval(CoreError):
    """The approver is the requester, or that cannot be ruled out."""

    code = "self_approval"


class InvalidState(CoreError):
    """Request is not in a state that permits this transition."""

    code = "invalid_state"

    def __init__(self, message: str, *, current_status: str | None = None) -> None:
        super().__init__(message)
        self.current_status = current_status


class OffboardedSinceApproval(CoreError):
    """The requester was offboarded after this approval started, so it must not finish."""

    code = "offboarded_since_approval"


class PolicyViolation(CoreError):
    """Role/account validation failed."""

    code = "policy_violation"


class IdempotencyConflict(CoreError):
    """Same idempotency token, different immutable payload."""

    code = "idempotency_conflict"


class Transient(CoreError):
    """Retryable; caller must leave durable state untouched for redrive."""

    code = "transient"

    def __init__(self, message: str, *, reason_code: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


class RulesetVersionConflict(CoreError):
    """A conditional ruleset write lost to a concurrent writer.

    Carries no partial state: the losing write changed NOTHING. The caller
    re-reads the document and re-applies its edit on top of the newer version.
    """

    code = "ruleset_version_conflict"


class SyncCooldown(CoreError):
    """A manual account sync was requested inside the cooldown window.

    ``cooldown_until`` is the ISO-8601 instant the next manual sync is allowed.
    """

    code = "sync_cooldown"

    def __init__(self, message: str, *, cooldown_until: str) -> None:
        super().__init__(message)
        self.cooldown_until = cooldown_until


class VendRefused(Exception):
    """A guard in an agent-session credential vending chain refused the
    request (``src.core.vending.vend``'s guard chain, or one of its
    per-provider dispatch targets' own refuse-before-client checks --
    ``src.services.providers.tencent_agent_vend``/``alicloud_agent_vend``).

    Lives here, not in ``src.core.vending`` itself (where it originated),
    so the per-provider dispatch modules can raise/import it without a
    circular import back into ``vending`` (which itself imports those
    modules to build its dispatch map). ``src.core.vending`` re-exports this
    class under its own name for every existing caller that imports
    ``from src.core.vending import VendRefused`` -- identity is preserved
    (it is the exact same class object either way), so ``except
    vending.VendRefused`` and ``except errors.VendRefused`` catch the same
    exceptions.

    ``code`` is the stable, machine-readable reason -- safe to log and safe
    to return to a caller. ``message`` is a short human-readable string that
    is likewise always safe: never raw SDK/AWS error text, never credential
    material, never anything that would let a caller distinguish "this
    request doesn't exist" from "this request exists but isn't yours".
    """

    def __init__(self, code: str, message: str | None = None) -> None:
        self.code = code
        self.message = message or code
        super().__init__(self.message)


class FinalWriteUnavailable(Transient):
    """The write that records a grant kept conflicting or being throttled: access may be live but unrecorded."""

    def __init__(self, message: str) -> None:
        super().__init__(message, reason_code="final_write_unavailable")
