"""Spec 8's deliberate-failure drill needs a way to make one readiness probe
report a wrong SHA. This module pins the four properties that keep it out of a
real release: default off, terraform-gated, one function, report-only.

The terraform-facing assertions use tests/terraform/_hcl.py's helpers rather
than a local comment-stripper. An earlier version of this module hand-rolled
one with the non-greedy ``/\\*.*?\\*/`` regex that _hcl.py's docstring
explicitly forbids: it matched from a ``/*`` inside an ARN glob to an
unrelated ``*/`` far later in the file, deleting 131k characters -- eight
spans, EVERY one containing an aws_lambda_function -- so a real second
projection added to api_v1.tf passed this suite 5/5. The house helpers are
quote-aware, do not strip block comments, and bound each search to its block.
"""

from __future__ import annotations

import re

import src.core.readiness as readiness
from src.core.manifest import EntrypointManifest
from tests.terraform._hcl import all_tf_text, env_names, no_comments, tf_text, variable_block


def test_the_drill_variable_defaults_to_false():
    body = variable_block(tf_text("variables.tf"), "readiness_drill_wrong_sha")
    assert re.search(r"default\s*=\s*false", body), "a default of true would make every release of that function fail"
    assert re.search(r"type\s*=\s*bool", body), (
        'a non-bool would let a string like "false" arm it, since the seam '
        'exact-matches the "true" terraform renders for a bool'
    )


def test_the_drill_env_var_reaches_exactly_one_function():
    """Property 2, and the guard Task 16's go/no-go leans on: if any other
    function appears in the drill PR's plan, the seam is wider than designed.
    """
    hits = {
        name: text.count(readiness.DRILL_ENV_VAR)
        for name, text in all_tf_text().items()
        if readiness.DRILL_ENV_VAR in no_comments(text)
    }
    assert hits == {"grant_worker.tf": 1}, (
        f"projected in {sorted(hits)}; the drill must reach only grant-worker, "
        "so an accidental enable cannot touch the Slack path"
    )


def test_the_drill_key_is_absent_from_every_function_while_disarmed():
    """The key is added by a merge() ternary yielding {} when disarmed, so no
    function DECLARES it in the normal state -- it is not rendered "false".

    env_names parses real ``NAME =`` assignments inside one function's
    environment block, so this is bounded per-resource (house RULE 2) rather
    than a file-wide substring scan.
    """
    for filename, text in all_tf_text().items():
        for function in re.findall(r'resource\s+"aws_lambda_function"\s+"([A-Za-z0-9_]+)"', no_comments(text)):
            assert readiness.DRILL_ENV_VAR not in env_names(text, function), (
                f"{function} ({filename}) declares {readiness.DRILL_ENV_VAR} "
                "unconditionally; the disarmed state must have no such key at all"
            )


def test_readiness_reports_the_real_sha_by_default(monkeypatch):
    monkeypatch.delenv(readiness.DRILL_ENV_VAR, raising=False)
    monkeypatch.setenv("GIT_SHA", "abc123")
    assert readiness.reported_git_sha() == "abc123"


def test_readiness_reports_a_wrong_sha_when_the_drill_is_armed(monkeypatch):
    monkeypatch.setenv(readiness.DRILL_ENV_VAR, "true")
    monkeypatch.setenv("GIT_SHA", "abc123")
    reported = readiness.reported_git_sha()
    assert reported != "abc123"
    assert reported == readiness.DRILL_SHA


def test_only_the_exact_string_true_arms_it(monkeypatch):
    monkeypatch.setenv("GIT_SHA", "abc123")
    for value in ("false", "", "TRUE", "1", "yes"):
        monkeypatch.setenv(readiness.DRILL_ENV_VAR, value)
        assert readiness.reported_git_sha() == "abc123", (
            f'{value!r} armed the drill; only the exact terraform-rendered "true" may'
        )


def test_the_drill_is_report_only(monkeypatch):
    """Property 3, the one that bounds the blast radius: armed, ONLY git_sha
    changes.

    `ok` must stay computed from the manifest alone, so an accidental enable
    blocks that function's next release without breaking the function -- and
    so the drill exercises the hook's SHA rung, not its `ok` rung. A drill
    that also failed `ok` would be indistinguishable in the hook log from a
    genuine init failure and would prove the wrong branch.
    """
    manifest = EntrypointManifest(
        required_env=("GIT_SHA",),
        flags_read=("provider.grant_via_worker",),
    )
    monkeypatch.setenv("GIT_SHA", "abc123")

    monkeypatch.delenv(readiness.DRILL_ENV_VAR, raising=False)
    disarmed = readiness.readiness(manifest)

    monkeypatch.setenv(readiness.DRILL_ENV_VAR, "true")
    armed = readiness.readiness(manifest)

    assert disarmed["ok"] is True, "the disarmed baseline must be healthy for this to mean anything"
    assert armed["ok"] is True, "the drill is report-only; it must not fail readiness"
    assert armed["git_sha"] == readiness.DRILL_SHA
    assert disarmed["git_sha"] == "abc123"
    # The strong assertion: git_sha is the ONLY key the drill can move.
    assert {k: v for k, v in armed.items() if k != "git_sha"} == {k: v for k, v in disarmed.items() if k != "git_sha"}


def test_readiness_does_not_raise_when_the_drill_is_armed(monkeypatch):
    """The module's standing rule (its docstring: THIS FUNCTION MUST NEVER
    RAISE) holds with the drill armed too -- a probe that throws is
    indistinguishable from a Lambda that cannot start.
    """
    monkeypatch.setenv(readiness.DRILL_ENV_VAR, "true")
    monkeypatch.delenv("GIT_SHA", raising=False)
    result = readiness.readiness(EntrypointManifest())
    assert result["git_sha"] == readiness.DRILL_SHA
