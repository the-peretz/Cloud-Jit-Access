"""Wiring seam for Task 25's Axiom-lease import (plan Tasks 12-24 own the
rest of ``src/github_jit/``; this file is the one exception, added by
explicit agreement between that work and Task 25 -- see
``scripts/github_jit_import.py``'s module docstring for the full context).

``adopt_imported_lease`` is the ONLY function ``scripts/github_jit_import.py``
is allowed to call into ``src/github_jit/`` (besides importing ``models``).
Its body is a deliberate ``NotImplementedError`` stub: the peer session
wires the real implementation in after Task 20 lands (entitlement_store and
authority_store are being actively rewritten under that work right now, so
nothing here anticipates their eventual shape). Task 25 must never stub
this out to "succeed" -- a real caller path from the import script has to
hit this exact raise until the peer wires it, or a live-mode run could
silently believe it adopted a lease it never touched.
"""

from __future__ import annotations

import dataclasses


@dataclasses.dataclass(frozen=True)
class AdoptionResult:
    """Outcome of adopting one imported-manifest row into this system's own
    records. Frozen/typed rather than a dict so a future caller cannot
    silently read a field that was never set (plan interface, Task 25
    brief). Defined here (not in ``models.py``, which is frozen for this
    task) because it is part of THIS seam's contract, not the core domain
    model set.
    """

    manifest_row_id: str
    adopted: bool
    reason: str | None = None


def adopt_imported_lease(manifest_row, *, approver_evidence, expected_generation) -> AdoptionResult:
    """Adopt one reviewed manifest row as a real managed lease.

    NOT IMPLEMENTED: the peer session (Tasks 12-24) wires this after Task 20
    lands, once ``entitlement_store``/``authority_store``/``authority`` have
    settled into their rewritten shape. Task 25 must not guess at that shape
    -- calling this in live mode is expected to raise, and
    ``scripts/github_jit_import.py``'s live path must let that propagate
    rather than catching it.
    """
    raise NotImplementedError(
        "adopt_imported_lease is an unwired seam for Task 25 -- the peer session "
        "(Tasks 12-24) implements this after Task 20 lands entitlement_store/"
        "authority_store's rewritten shape. Live-mode adoption is intentionally "
        "unexecuted until then."
    )
