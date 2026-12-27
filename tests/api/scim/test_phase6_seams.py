"""Gate: Phase 6 builds on Phase 5's key-hashing and principal plumbing.

Fail loudly with the EXPECTED name so a mismatch is a rename, not a debugging
session. Do not implement any Phase 5 seam here -- that is Phase 5's job.
"""

import importlib
import inspect
from pathlib import Path

import pytest

REQUIRED_CALLABLES = [
    # (module, attribute, required parameter names)
    ("src.api.keys", "hash_secret", ["secret", "salt"]),
    ("src.api.keys", "verify_secret", ["secret", "salt", "hashed_secret"]),
    ("src.api.keys", "parse_key", ["full_key"]),
    ("src.api.principal", "set_principal", ["principal"]),
    ("src.api.principal", "get_principal", []),
    ("src.api.principal", "principal_from_key_record", ["record"]),
    ("src.api.scopes", "require_scope", ["scope"]),
    ("src.api.auth", "authenticate_request", ["authorization"]),
    ("src.api.key_store", "authenticate", ["full_key"]),
]


@pytest.mark.parametrize("module_name,attr,params", REQUIRED_CALLABLES)
def test_phase5_callable_exists_with_expected_parameters(module_name, attr, params):
    try:
        module = importlib.import_module(module_name)
    except ModuleNotFoundError as exc:
        pytest.fail(f"Phase 6 requires {module_name}.{attr}; module missing: {exc}")
    func = getattr(module, attr, None)
    assert func is not None, f"Phase 6 requires {module_name}.{attr}"
    signature = inspect.signature(func)
    missing = [p for p in params if p not in signature.parameters]
    assert not missing, f"{module_name}.{attr} missing {missing}: got {signature}"


def test_api_principal_carries_actor_type_and_scopes():
    principal_module = importlib.import_module("src.api.principal")
    cls = getattr(principal_module, "ApiPrincipal", None)
    assert cls is not None, "Phase 6 requires src.api.principal.ApiPrincipal"
    fields = set(getattr(cls, "__dataclass_fields__", {}))
    assert {"actor", "actor_type", "email", "scopes", "is_admin"} <= fields, fields


def test_key_prefix_is_hardcoded_so_phase6_must_parameterize_it():
    """Documents WHY Task 2 exists.

    Phase 5's parse_key pins the prefix to "cab" and default-denies anything
    else, so a scim_ token cannot reuse it as-is. If this assertion ever fails,
    Phase 5 already generalized the parse and Task 2 should shrink to reusing
    it rather than adding a parameterized variant.
    """
    keys = importlib.import_module("src.api.keys")
    assert getattr(keys, "KEY_PREFIX", None) == "cab"
    assert keys.parse_key("scim_0000111122223333_secret") is None


def test_settings_page_exists_for_stage_4():
    """Stage 4 mounts two new sections on Phase 5's Settings page."""
    settings = Path(__file__).resolve().parents[3] / "web" / "src" / "pages" / "Settings.tsx"
    assert settings.exists(), "Phase 6 Stage 4 extends web/src/pages/Settings.tsx, created by Phase 5 Task 13"


# REMOVED (Phase 6 Task 3): test_scim_is_not_built_yet asserted that importing
# src.api.scim.store raises ModuleNotFoundError. It was a one-shot ARRIVAL GATE
# -- its whole purpose was to hold until the store existed, and Task 3 creates
# it, making the assertion permanently false by design. Its successor coverage
# is tests/api/scim/test_store.py, which exercises the module the gate was
# waiting for. This is the only test deletion Phase 6 authorizes.
