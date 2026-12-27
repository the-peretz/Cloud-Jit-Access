"""What the migration preserved, and the three things it deliberately changed.

WHY THIS MODULE EXISTS AND WHAT IT IS NOT. It is not a test of is_enabled --
tests/core/ covers that. It is the migration's only evidence that renaming a
variable and rerouting a reader did not move a live seam, for the three flags
that have Python readers. Two of them are TRUE in production today, so a
silent regression here turns off a seam in the next apply.

THE PRODUCTION TRUTH TABLES ARE UNCHANGED. Each truth-table test states the
OLD behavior as its expectation, verbatim from the reader that shipped before
this change, and the live combination of each seam is asserted on its own.

THREE THINGS CHANGED ON PURPOSE, each pinned here as a change rather than
left to be rediscovered as a regression. All three narrow what is accepted,
which is the only direction a fail-closed gate may move:

  * the grant seam now needs its rollout flag as well as its function name
    (the name alone used to arm it),
  * the revoke seam no longer accepts "1"/"yes",
  * intake no longer casefolds, so "True" refuses where it used to accept.

The pre-change readers, for reference:

  grant_worker_enabled():  bool(GRANT_WORKER_FUNCTION_NAME.strip())
  revoke_worker_enabled(): PROVIDER_REVOKE_VIA_WORKER.strip().lower() in
                           ("1", "true", "yes")  AND
                           bool(REVOKE_LAMBDA_NAME.strip())
  accepting_requests():    GITHUB_JIT_ACCEPT_REQUESTS.strip().casefold()
                           == "true"

The env var NAMES are derived from the registry constants the readers
themselves use (env_var_name(grant_execution.GRANT_WORKER_FLAG), not a
string literal) -- a literal here would be a second spelling of the same
name, which is the failure mode these constants exist to prevent.
"""

import pytest

from src.core.flags import env_var_name
from src.security import web_github
from src.services import grant_execution

REVOKE_FLAG_ENV = env_var_name(grant_execution.REVOKE_WORKER_FLAG)
GRANT_FLAG_ENV = env_var_name(grant_execution.GRANT_WORKER_FLAG)
INTAKE_FLAG_ENV = env_var_name(web_github.INTAKE_FLAG)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in (
        REVOKE_FLAG_ENV,
        GRANT_FLAG_ENV,
        INTAKE_FLAG_ENV,
        "PROVIDER_REVOKE_VIA_WORKER",
        "GITHUB_JIT_ACCEPT_REQUESTS",
        "REVOKE_LAMBDA_NAME",
        "GRANT_WORKER_FUNCTION_NAME",
    ):
        monkeypatch.delenv(name, raising=False)


class TestRevokeWorkerEnabled:
    """TWO GATES, and the test varies both. REVOKE_LAMBDA_NAME is already set
    on the api Lambda for scim_deprovision's unrelated enqueue, so the name
    alone must never read as 'the seam is live' -- the reason this flag exists
    at all (src/services/grant_execution.py's REVOKE_WORKER_FLAG comment)."""

    @pytest.mark.parametrize(
        ("flag_value", "name_value", "expected"),
        [
            ("true", "cloud-access-bot-revoke", True),
            ("false", "cloud-access-bot-revoke", False),
            (None, "cloud-access-bot-revoke", False),  # unset flag
            ("true", None, False),  # unset name
            ("true", "", False),  # blank name
            ("true", "   ", False),  # whitespace name
            ("false", None, False),
            (None, None, False),
        ],
    )
    def test_the_truth_table_is_unchanged(self, monkeypatch, flag_value, name_value, expected):
        if flag_value is not None:
            monkeypatch.setenv(REVOKE_FLAG_ENV, flag_value)
        if name_value is not None:
            monkeypatch.setenv("REVOKE_LAMBDA_NAME", name_value)

        assert grant_execution.revoke_worker_enabled() is expected

    def test_the_live_production_combination_is_enabled(self, monkeypatch):
        """terraform.tfvars carries flag_provider_revoke_via_worker = true and
        api_v1.tf sets REVOKE_LAMBDA_NAME. If this ever fails, the migration
        turned off a live seam."""
        monkeypatch.setenv(REVOKE_FLAG_ENV, "true")
        monkeypatch.setenv("REVOKE_LAMBDA_NAME", "cloud-access-bot-revoke")

        assert grant_execution.revoke_worker_enabled() is True

    def test_the_old_env_var_name_no_longer_enables_anything(self, monkeypatch):
        """A stale PROVIDER_REVOKE_VIA_WORKER left on a function by an old
        version must not silently keep the seam on after the rename -- a
        half-migrated state that reads as working."""
        monkeypatch.setenv("PROVIDER_REVOKE_VIA_WORKER", "true")
        monkeypatch.setenv("REVOKE_LAMBDA_NAME", "cloud-access-bot-revoke")

        assert grant_execution.revoke_worker_enabled() is False

    @pytest.mark.parametrize("spelling", ["1", "yes", "YES", "Yes", "TRUE", "True", " true "])
    def test_the_1_and_yes_and_capitalised_spellings_are_gone(self, monkeypatch, spelling):
        """The old string allowlist accepted "1"/"true"/"yes" case-insensitively;
        the bool projection emits only "true"/"false" and src.core.flags parses
        exactly that. Pinned here so nobody re-adds a spelling thinking it is a
        bugfix. (" true " is padding, not a spelling -- rollout_value strips,
        so it stays accepted; it is in this list to prove the strip survived.)"""
        monkeypatch.setenv("REVOKE_LAMBDA_NAME", "cloud-access-bot-revoke")
        monkeypatch.setenv(REVOKE_FLAG_ENV, spelling)

        assert grant_execution.revoke_worker_enabled() is (spelling.strip() == "true")


class TestGrantWorkerEnabled:
    """ALSO TWO GATES after the migration, and deliberately so. The old reader
    checked only the function name, which terraform blanked from the flag. The
    new one checks the flag AND the name: the blank name stays a second belt,
    so a flag flipped on before the worker's image exists yields no invoke
    rather than an invoke against nothing."""

    @pytest.mark.parametrize(
        ("flag_value", "name_value", "expected"),
        [
            ("true", "cloud-access-bot-grant-worker:live", True),
            ("false", "cloud-access-bot-grant-worker:live", False),
            (None, "cloud-access-bot-grant-worker:live", False),
            ("true", None, False),
            ("true", "", False),
            ("true", "  ", False),
            (None, None, False),
        ],
    )
    def test_the_truth_table(self, monkeypatch, flag_value, name_value, expected):
        if flag_value is not None:
            monkeypatch.setenv(GRANT_FLAG_ENV, flag_value)
        if name_value is not None:
            monkeypatch.setenv("GRANT_WORKER_FUNCTION_NAME", name_value)

        assert grant_execution.grant_worker_enabled() is expected

    def test_the_live_production_combination_is_enabled(self, monkeypatch):
        monkeypatch.setenv(GRANT_FLAG_ENV, "true")
        monkeypatch.setenv("GRANT_WORKER_FUNCTION_NAME", "cloud-access-bot-grant-worker:live")

        assert grant_execution.grant_worker_enabled() is True

    def test_a_name_without_the_flag_is_not_the_old_presence_gate(self, monkeypatch):
        """The one behavior this migration deliberately TIGHTENS: before Task
        11 a non-blank GRANT_WORKER_FUNCTION_NAME alone armed the seam. Both
        halves are now required, and terraform keeps computing the name from
        the same variable (tests/terraform/test_flag_contracts.py's
        TestTheGrantWorkerTernaryKeepsTheAliasForm pins the `? ... : ""`
        shape), so the flag-off state shuts both gates."""
        monkeypatch.setenv("GRANT_WORKER_FUNCTION_NAME", "cloud-access-bot-grant-worker:live")

        assert grant_execution.grant_worker_enabled() is False


class TestGithubIntake:
    def test_accepting_requests_follows_the_flag(self, monkeypatch):
        monkeypatch.setenv(INTAKE_FLAG_ENV, "true")
        assert web_github.accepting_requests() is True

        monkeypatch.setenv(INTAKE_FLAG_ENV, "false")
        assert web_github.accepting_requests() is False

    def test_an_unset_flag_fails_closed(self):
        """The single most important property of this reader: a deployment
        that forgot the variable is not an open intake path."""
        assert web_github.accepting_requests() is False

    def test_the_old_env_var_no_longer_opens_intake(self, monkeypatch):
        monkeypatch.setenv("GITHUB_JIT_ACCEPT_REQUESTS", "true")

        assert web_github.accepting_requests() is False

    @pytest.mark.parametrize("spelling", ["True", "TRUE", "1", "yes"])
    def test_the_casefolded_spellings_are_gone(self, monkeypatch, spelling):
        """The old reader casefolded, so "True" opened intake. One parser for
        all five flags means exact "true" only -- a tightening, and the only
        direction a parse change may move a fail-closed gate."""
        monkeypatch.setenv(INTAKE_FLAG_ENV, spelling)

        assert web_github.accepting_requests() is False
