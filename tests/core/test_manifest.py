"""The manifest is a CONTRACT, so its own invariants are pinned here.

Tuples not lists, and validated at construction: a manifest is read by a
terraform contract test, an import-hygiene test, and the readiness action.
A mutable one that a caller sorted in place would make those three
disagree about the same entrypoint.
"""

import dataclasses
import sys
import types

import pytest

from src.core.manifest import EntrypointManifest, ManifestMissing, all_manifests


def test_a_manifest_holds_the_three_spec_fields():
    manifest = EntrypointManifest(
        required_env=("CONFIG_TABLE",),
        required_protected_docs=("admin_emails",),
        flags_read=("github_jit.accept_requests",),
    )

    assert manifest.required_env == ("CONFIG_TABLE",)
    assert manifest.required_protected_docs == ("admin_emails",)
    assert manifest.flags_read == ("github_jit.accept_requests",)


def test_every_field_defaults_to_empty():
    """A private worker that reads no protected document and no flag should
    not have to spell out two empty tuples."""
    manifest = EntrypointManifest(required_env=("CONFIG_TABLE",))

    assert manifest.required_protected_docs == ()
    assert manifest.flags_read == ()


def test_a_manifest_is_immutable():
    manifest = EntrypointManifest(required_env=("CONFIG_TABLE",))

    with pytest.raises(dataclasses.FrozenInstanceError):
        manifest.required_env = ()  # type: ignore[misc]


def test_a_list_is_refused_rather_than_silently_accepted():
    """`required_env=["A"]` would work everywhere until something hashed or
    compared it against a tuple. Refuse at construction."""
    with pytest.raises(TypeError):
        EntrypointManifest(required_env=["CONFIG_TABLE"])  # type: ignore[arg-type]


def test_an_unregistered_flag_name_is_refused_at_construction():
    """A manifest naming a flag that is not in the registry would make the
    terraform contract test demand a FLAG_ env var for a flag nobody owns."""
    with pytest.raises(ValueError, match="not a registered flag"):
        EntrypointManifest(required_env=(), flags_read=("nope.not.a.flag",))


def test_duplicate_entries_are_refused():
    with pytest.raises(ValueError, match="duplicate"):
        EntrypointManifest(required_env=("CONFIG_TABLE", "CONFIG_TABLE"))


@pytest.fixture
def fake_entrypoint_module(monkeypatch):
    """Register a throwaway module under sys.modules and point
    ENTRYPOINT_MODULES at it alone, so all_manifests() is exercised without
    depending on any real entrypoint's MANIFEST (none exists until Task 4)."""
    dotted = "tests.core._fake_entrypoint_for_manifest_test"

    def _install(*, manifest_attr: object | None) -> str:
        module = types.ModuleType(dotted)
        if manifest_attr is not None:
            module.MANIFEST = manifest_attr  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, dotted, module)
        monkeypatch.setattr("src.core.manifest.ENTRYPOINT_MODULES", (dotted,))
        return dotted

    yield _install

    sys.modules.pop(dotted, None)


def test_a_module_with_no_manifest_is_refused_with_the_domain_error(fake_entrypoint_module):
    dotted = fake_entrypoint_module(manifest_attr=None)

    with pytest.raises(ManifestMissing, match=f"{dotted} declares no module-level MANIFEST"):
        all_manifests()


def test_a_manifest_of_the_wrong_type_is_refused_with_a_type_error(fake_entrypoint_module):
    """A dict is not an EntrypointManifest. This must raise TypeError, with a
    message that says "wrong type" -- never the ManifestMissing message,
    since the attribute IS present here."""
    fake_entrypoint_module(manifest_attr={})

    with pytest.raises(TypeError, match="not an EntrypointManifest") as excinfo:
        all_manifests()

    assert "declares no module-level MANIFEST" not in str(excinfo.value)


def test_a_real_manifest_is_returned_keyed_by_its_dotted_path(fake_entrypoint_module):
    manifest = EntrypointManifest(required_env=("CONFIG_TABLE",))
    dotted = fake_entrypoint_module(manifest_attr=manifest)

    result = all_manifests()

    assert result == {dotted: manifest}
