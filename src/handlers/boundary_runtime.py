"""The seam between ``handlers/github_jit`` and the trusted boundary process (cycle 2a).

``handlers/github_jit`` builds the boundary's GitHub JIT bundles (``boundary_deps``), and those need the
boundary's own process-wide objects: its token-holding ``WebClient``, the protected-message gateway, the bounded
(ack-budget) DynamoDB pair, the decision stores, the details-modal signing key and the Slack config. It used to
import them from ``app_identity_boundary`` function-locally, which made the boundary and every handler it serves
one import cycle, and put the boundary's whole closure into the import closure (and the env-pin derivation) of
every Lambda that imports ``github_jit``: main, revoke and the api.

So ``github_jit`` never imports the boundary. ``app_identity_boundary`` calls :func:`register` when it loads, and
the bundles read the getters through :func:`current` at call time. The boundary registers LATE-BOUND lambdas
(``gateway=lambda: _get_gateway()``), so a test that patches ``src.app_identity_boundary._get_gateway`` still
reaches every GitHub JIT call site.

NOTHING registered means this process is not the boundary, and no boundary-bundle code path may run in it:
:func:`current` raises ``RuntimeError``. There is NO ``importlib`` fallback: importing the boundary on demand
would hide the real reach from the env-pin walkers, which is exactly what this seam removes.

Stdlib only, and it never imports ``app_identity_boundary``.
"""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class BoundaryRuntime:
    """The boundary getters ``handlers/github_jit`` calls. Each is called at use time, never captured."""

    slack_client: Callable[[], Any]
    gateway: Callable[[], Any]
    bounded_dynamodb: Callable[[], Any]
    decision_stores: Callable[..., Any]  # (*, bounded: bool)
    modal_metadata_key: Callable[[], bytes]
    config: Callable[[], Any]


_runtime: BoundaryRuntime | None = None


def register(runtime: BoundaryRuntime) -> None:
    """Install the boundary's getters. Called once, by ``app_identity_boundary`` at module load."""
    global _runtime
    _runtime = runtime


def current() -> BoundaryRuntime:
    """The registered runtime. Raises ``RuntimeError`` when this process never loaded the boundary."""
    runtime = _runtime
    if runtime is None:
        raise RuntimeError("boundary runtime not registered")
    return runtime


def _reset_for_tests() -> None:
    global _runtime
    _runtime = None
