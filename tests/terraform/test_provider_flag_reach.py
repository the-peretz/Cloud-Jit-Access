from src.core.manifest import ENTRYPOINT_MODULES, all_manifests
from tests.terraform._env_closure import import_closure
from tests.terraform.test_entrypoint_manifests import SCAN_BOUNDARIES


def test_every_entrypoint_reaching_the_registry_reads_the_flag():
    manifests = all_manifests()
    revoke_handler, revoke_prefixes = SCAN_BOUNDARIES["src.app_revoke"]
    revoke_closure, _ = import_closure(revoke_handler, revoke_prefixes)
    assert "services/sync.py" in revoke_closure
    assert "provider.aws_gov" in manifests["src.app_revoke"].flags_read
    assert "provider.oci" in manifests["src.app_revoke"].flags_read
    assert "provider.gcp" in manifests["src.app_revoke"].flags_read
    assert "provider.azure_primary" in manifests["src.app_revoke"].flags_read
    assert "provider.azure_dev" in manifests["src.app_revoke"].flags_read
    assert "provider.azure_research" in manifests["src.app_revoke"].flags_read
    provider_closure, _ = import_closure("services/providers/__init__.py", ())
    assert "core/provider_registry.py" in provider_closure
    for module in ENTRYPOINT_MODULES:
        handler, prefixes = SCAN_BOUNDARIES[module]
        closure, _ = import_closure(handler, prefixes)
        if "core/provider_registry.py" in closure:
            assert "provider.aws_gov" in manifests[module].flags_read
            assert "provider.oci" in manifests[module].flags_read
            assert "provider.gcp" in manifests[module].flags_read
            assert "provider.azure_primary" in manifests[module].flags_read
            assert "provider.azure_dev" in manifests[module].flags_read
            assert "provider.azure_research" in manifests[module].flags_read
