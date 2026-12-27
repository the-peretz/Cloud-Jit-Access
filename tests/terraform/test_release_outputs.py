"""Spec 4.1 step 3: the deploy workflow reads `terraform output release_versions`
to learn which functions this apply published a new version for.

Tests below are adapted from the brief accordingly:
  * `test_release_versions_output_exists` / `test_release_aliases_output_exists`:
    the brief's versions of these asserted `.version"` / `"live"` literally
    appeared in the block body, which is only true once an entry exists.
    Adapted to check the block exists, has the exact description, and its
    value is an object literal.
  * `test_the_two_maps_have_identical_key_sets` and
    `test_every_key_in_release_versions_is_a_published_version`: kept
    verbatim from the brief. Both were vacuously true on the empty maps
    through Task 4 and are now meaningful with `agent_vend`'s entry present.
  * `test_undeclared_references_helper_would_catch_a_dangling_alias` /
    `test_no_output_references_an_undeclared_resource`: the tripwire the
    ruling asks for. A map entry naming an alias/function/variable that no
    `resource`/`variable` block declares anywhere in
    infrastructure/terraform/*.tf fails loudly, rather than surfacing as a
    silent `terraform validate` error several commits later in Task 5-10.
    Guarded by a synthetic-block test proving the helper actually fires
    today (an empty map would otherwise make the real check pass
    vacuously -- exactly the "test that cannot fail" trap).
  * NEW (Task 5 fix round 1, review finding C1): `local.release_functions`
    and these two outputs are two hand-maintained lists of the same set of
    cut-over functions, joined by `terraform_key`, and nothing compared them
    -- so Task 5 could (and did, on the first pass) add the deployment-group
    entry while leaving both outputs at `{}`, silently skipping the function
    in every future `scripts/release.py` run despite `local.release_functions`
    saying it is cut over. `test_release_functions_and_outputs_agree_on_the_
    cutover_set` ties the three together at test time so this can't recur in
    Tasks 6-10.
"""

from __future__ import annotations

import re

from tests.terraform._hcl import LANE_GROUPS, all_tf_text, no_comments
from tests.terraform.test_codedeploy_groups import _release_functions_map_body, _top_level_entries

# PLAN 3 TASK 8 FIX: this module's own private `_no_comments` (a naive
# `re.sub(r"/\*.*?\*/", "", text, flags=re.S)`) does exactly what
# tests/terraform/_hcl.py's module docstring warns block-comment stripping
# does to THIS configuration -- a `/*` inside prose (api_v1.tf's own
# "/scim/* (tokens, users, groups)" comment) pairs with an UNRELATED later
# `/*` inside an ARN glob string (`"${...execution_arn}/*/*"`) and the greedy
# match between them silently deleted ~20KB of api_v1.tf, including
# `resource "aws_lambda_alias" "api_live" {` itself -- which made
# `test_no_output_references_an_undeclared_resource` below report
# `aws_lambda_alias.api_live` as "not declared anywhere" the moment this
# task's `release_aliases` entry referenced it, even though the resource is
# right there in the file. `_hcl.no_comments` never strips `/* */` block
# comments for exactly this reason (no genuine one exists in this
# configuration) and is quote-aware for line comments, so it does not
# require exempting or excluding parens: import and reuse it instead of
# maintaining a second, unsafe copy in this file.
ALL_TF = "\n".join(no_comments(text) for text in all_tf_text().values())


def _output_block(name: str) -> str:
    m = re.search(rf'output\s+"{name}"\s*\{{', ALL_TF)
    assert m, f'output "{name}" not declared'
    depth, i = 0, m.end() - 1
    while i < len(ALL_TF):
        depth += {"{": 1, "}": -1}.get(ALL_TF[i], 0)
        if depth == 0:
            return ALL_TF[m.start() : i + 1]
        i += 1
    raise AssertionError("unterminated output block")


def _undeclared_refs(block: str, all_tf: str) -> set[str]:
    """Every `aws_lambda_alias.X`/`aws_lambda_function.X`/`var.X` referenced
    in `block` that has no matching `resource "aws_lambda_alias" "X"` /
    `resource "aws_lambda_function" "X"` / `variable "X"` anywhere in
    `all_tf`. This is the tripwire for Tasks 5-10: an entry added for a
    function/alias before its own resource lands fails here instead of
    surfacing only as a `terraform validate` error.
    """
    undeclared: set[str] = set()

    for resource_type in ("aws_lambda_alias", "aws_lambda_function"):
        for name in re.findall(rf"{resource_type}\.(\w+)\.", block):
            if not re.search(rf'resource\s+"{resource_type}"\s+"{re.escape(name)}"\s*\{{', all_tf):
                undeclared.add(f"{resource_type}.{name}")

    for name in re.findall(r"var\.(\w+)", block):
        if not re.search(rf'variable\s+"{re.escape(name)}"\s*\{{', all_tf):
            undeclared.add(f"var.{name}")

    return undeclared


def test_release_versions_output_exists():
    block = _output_block("release_versions")
    assert 'description = "AWS function name => the version published by this apply"' in block


def test_release_aliases_output_exists():
    block = _output_block("release_aliases")
    assert 'description = "AWS function name => the traffic alias CodeDeploy shifts"' in block


def test_both_outputs_are_object_maps():
    for name in ("release_versions", "release_aliases"):
        block = _output_block(name)
        assert re.search(r"value\s*=\s*merge\(\s*\{", block), (
            f"{name}'s value must merge shared and optional function maps"
        )


def test_the_two_maps_have_identical_key_sets():
    """SHAPE, not coverage. scripts/release.py looks a function up in both
    maps; a name in one and not the other is a KeyError mid-release.

    Coverage -- "every function with a live alias has an entry" -- will be
    asserted by tests/terraform/test_codedeploy_groups.py once a later task
    creates it, checking the same set against local.release_functions.
    Asserting it here too would fail from Task 2 until Task 10 for no
    benefit: the maps are grown one cutover at a time, by design.
    """
    versions = _output_block("release_versions")
    aliases = _output_block("release_aliases")
    fn_ref = r"aws_lambda_function\.(\w+)(?:\[0\])?\.function_name"
    assert set(re.findall(fn_ref, versions)) == set(re.findall(fn_ref, aliases)), (
        "a function in one map and not the other is a KeyError mid-release"
    )


def test_every_key_in_release_versions_is_a_published_version():
    versions = _output_block("release_versions")
    fn_keys = re.findall(r"aws_lambda_function\.(\w+)(?:\[0\])?\.function_name", versions)
    for key in fn_keys:
        index = "[0]" if key in LANE_GROUPS else ""
        assert f"aws_lambda_function.{key}{index}.version" in versions, (
            f"{key}'s value is not its published version; the deploy workflow "
            "compares these against the pre-apply alias versions"
        )


def test_undeclared_references_helper_would_catch_a_dangling_alias():
    """Proof the tripwire actually fires today, not just on paper. With both
    maps empty, `test_no_output_references_an_undeclared_resource` below is
    vacuously green -- the exact "test that cannot fail" shape this repo's
    own memory warns about. Feeding the helper a synthetic block naming an
    alias that is NEVER declared anywhere in the tree -- rather than
    `agent_vend_live`, which this same task lands elsewhere in this file
    tree and would make this a moving target instead of a fixed proof --
    shows the helper still catches a premature reference.
    """
    synthetic = "value = { (aws_lambda_function.agent_vend.function_name) = aws_lambda_alias.__never_declared__.name }"
    assert _undeclared_refs(synthetic, ALL_TF) == {"aws_lambda_alias.__never_declared__"}


def test_no_output_references_an_undeclared_resource():
    """The live tripwire. Once Task 5 (and 6-10) add real entries, any
    entry whose alias/function/variable resource has not landed in the same
    apply fails here -- catching the ordering bug before `terraform validate`
    would, and before a reviewer has to notice it by inspection."""
    undeclared: set[str] = set()
    for name in ("release_versions", "release_aliases"):
        undeclared |= _undeclared_refs(_output_block(name), ALL_TF)

    assert not undeclared, f"these outputs reference resources not declared anywhere: {undeclared}"


def test_release_functions_and_outputs_agree_on_the_cutover_set():
    """Review finding C1 (Task 5 fix round 1). `local.release_functions`
    (codedeploy_groups.tf) and these two outputs are three hand-maintained
    lists of the same set of cut-over functions -- nothing compared them,
    which let Task 5's first pass add the deployment-group entry while
    leaving both outputs at `{}`: `local.release_functions` said
    `agent_vend` was cut over, but `scripts/release.py` (reading
    `release_versions`/`release_aliases`) would enumerate zero functions and
    silently never create a CodeDeploy deployment for it.

    Joined on `terraform_key` (the `aws_lambda_function.<key>` address),
    which is already a required field of the release_functions entry shape
    (Task 4) for exactly this kind of downstream lookup, and is the same
    identifier the outputs reference via `aws_lambda_function.<key>.*`.
    """
    functions_body = _release_functions_map_body()
    terraform_keys = set()
    for _map_key, entry_body in _top_level_entries(functions_body):
        match = re.search(r'terraform_key\s*=\s*"(\w+)"', entry_body)
        assert match, f"entry {_map_key!r} has no terraform_key"
        terraform_keys.add(match.group(1))

    versions = _output_block("release_versions")
    aliases = _output_block("release_aliases")
    fn_ref = r"aws_lambda_function\.(\w+)(?:\[0\])?\.function_name"
    version_keys = set(re.findall(fn_ref, versions))
    alias_keys = set(re.findall(fn_ref, aliases))

    # The named exemption: a cloud lane is released through its OWN deployment group (codedeploy_groups.tf), so it is
    # in the outputs without being in the map. Only a lane may be; the set comes from the provider catalog.
    assert version_keys - terraform_keys == LANE_GROUPS == alias_keys - terraform_keys
    version_keys -= LANE_GROUPS
    alias_keys -= LANE_GROUPS
    assert terraform_keys == version_keys, (
        f"local.release_functions {terraform_keys} and release_versions {version_keys} disagree -- "
        "a function cut over in one and missing from the other is silently skipped by scripts/release.py"
    )
    assert terraform_keys == alias_keys, (
        f"local.release_functions {terraform_keys} and release_aliases {alias_keys} disagree -- "
        "a function cut over in one and missing from the other is silently skipped by scripts/release.py"
    )
