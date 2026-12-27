from src.core.manifest import all_manifests

FLAG = "requests.refuse_recent_identical_grant"


def test_main_and_api_declare_the_recent_identical_flag():
    manifests = all_manifests()
    assert FLAG in manifests["src.app"].flags_read
    assert FLAG in manifests["src.api.handler"].flags_read


def test_functions_that_never_run_the_guard_do_not_declare_it():
    manifests = all_manifests()
    for module in ("src.app_revoke", "src.app_identity_boundary", "src.app_vend", "src.app_grant_worker"):
        assert FLAG not in manifests[module].flags_read, module
