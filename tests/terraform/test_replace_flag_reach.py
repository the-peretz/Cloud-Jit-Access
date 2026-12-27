"""The replace flag is read inside services/submission_delivery.py's seam,
which runs in main and api only. Both must declare it; the four-edit contract
tests then require the env projection."""

from src.core.manifest import all_manifests

FLAG = "requests.replace_automated_pending"


def test_main_and_api_declare_the_replace_flag():
    manifests = all_manifests()
    assert FLAG in manifests["src.app"].flags_read
    assert FLAG in manifests["src.api.handler"].flags_read


def test_functions_that_never_run_the_seam_do_not_declare_it():
    manifests = all_manifests()
    for module in ("src.app_revoke", "src.app_identity_boundary", "src.app_vend", "src.app_grant_worker"):
        assert FLAG not in manifests[module].flags_read, module
