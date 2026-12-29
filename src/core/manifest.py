"""What one Lambda entrypoint needs in order to serve traffic (design 4.5).

Three consumers read this and must agree about the same entrypoint:

  * the readiness action (src/core/readiness.py), which refuses traffic when
    a required variable or protected document is absent;
  * the terraform contract test, which asserts the function's `environment`
    block declares every `required_env`;
  * the import-hygiene test, which imports the entrypoint with ONLY its
    manifest env set and fails on anything else read at import.

Hence tuples, frozen, and validated at construction: a mutable manifest one
consumer sorted in place would let the three disagree silently.

`all_manifests()` is deliberately import-based rather than a registry
entrypoints must remember to join: a new entrypoint with no MANIFEST fails
the contract test by its absence, which is the failure we want.
"""

from __future__ import annotations

import importlib
from dataclasses import dataclass

from src.core.errors import CoreError

#: Every Lambda entrypoint module, by dotted path.
#:
#: Scope: the six entrypoints in the shared release image that are deployed
#: today, plus the Oracle lane (one `src.app_lane_<lane>` per lane). Excluded by design: the six `src.app_github_*` JIT entrypoints (count-gated by
#: the GitHub JIT rollout flags; they join this tuple when that lane is
#: enabled, per spec 4.2).
ENTRYPOINT_MODULES: tuple[str, ...] = (
    "src.app",
    "src.app_revoke",
    "src.api.handler",
    "src.app_vend",
    "src.app_grant_worker",
    "src.app_identity_boundary",
    "src.app_lane_oci",
    "src.app_lane_gcp",
    "src.app_lane_azure",
)


class ManifestMissing(CoreError):
    """An entrypoint module declares no module-level `MANIFEST` at all.

    Distinct from a `MANIFEST` of the wrong type (a `TypeError`, since that
    is a programmer error at the call site): a module with no attribute is
    the failure Task 4's rollout is expected to produce until every
    entrypoint has one, and it's the domain condition callers (the
    readiness action, the contract test) should be able to catch by name.
    """

    code = "manifest_missing"


def _validate(label: str, values: tuple[str, ...]) -> None:
    if not isinstance(values, tuple):
        raise TypeError(f"{label} must be a tuple, got {type(values).__name__}")
    duplicates = {v for v in values if list(values).count(v) > 1}
    if duplicates:
        raise ValueError(f"{label} has duplicate entries: {sorted(duplicates)}")


@dataclass(frozen=True)
class EntrypointManifest:
    required_env: tuple[str, ...] = ()
    required_protected_docs: tuple[str, ...] = ()
    flags_read: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _validate("required_env", self.required_env)
        _validate("required_protected_docs", self.required_protected_docs)
        _validate("flags_read", self.flags_read)

        # Imported here, not at module scope: src.core.flags is a leaf, but
        # this module is imported at the TOP of every entrypoint, and a
        # module-scope import would put the registry in every cold start's
        # critical path for no benefit.
        from src.core.flags import FLAGS

        unknown = [name for name in self.flags_read if name not in FLAGS]
        if unknown:
            raise ValueError(f"{unknown} is not a registered flag; add it to src/core/flags.py")


def all_manifests() -> dict[str, EntrypointManifest]:
    """Every entrypoint's MANIFEST, by dotted module path.

    Imports each module. Callers are tests and tooling, never a Lambda cold
    start -- importing all six entrypoints into one process is exactly what
    the import-hygiene test exists to keep OUT of production.
    """
    manifests: dict[str, EntrypointManifest] = {}
    for dotted in ENTRYPOINT_MODULES:
        module = importlib.import_module(dotted)
        manifest = getattr(module, "MANIFEST", None)
        if manifest is None:
            raise ManifestMissing(f"{dotted} declares no module-level MANIFEST")
        if not isinstance(manifest, EntrypointManifest):
            raise TypeError(f"{dotted}.MANIFEST is {type(manifest).__name__}, not an EntrypointManifest")
        manifests[dotted] = manifest
    return manifests
