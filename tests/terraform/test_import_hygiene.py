"""Import each entrypoint with ONLY its manifest env set (design 4.5).

WHY A SUBPROCESS, and why this test is worthless without one. Two facts
make an in-process version vacuous:

  * tests/conftest.py assigns 13 environment variables at import time
    (SLACK_BOT_TOKEN, CONFIG_TABLE, ...). Anything read at import would
    find them present no matter what the manifest says.
  * pytest has already imported most of src/ by the time this module runs.
    importlib.import_module returns the cached module and executes no
    module-level code at all.

So each entrypoint is imported in a FRESH interpreter with a constructed
environment, and os.environ is replaced with a recording mapping before the
import happens.

WHAT "UNDECLARED" MEANS. A variable read at import that is neither in the
manifest nor set by the Lambda runtime itself. The ALLOWED set below is
deliberately narrow: boto3, botocore and the standard library read a long
tail of AWS_*/PYTHON*/HOME variables during client construction, and those
are the runtime's business, not this application's contract.

ATTRIBUTION, AND EXACTLY WHAT IT DOES AND DOES NOT CATCH. Every recorded
read carries the first stack frame outside this probe that performed it.
Frame-based attribution ALONE would be wrong: `src/` code that reaches an
env var indirectly through a third-party frame -- e.g. a helper library
called at import that reads an app-controlled name on `src/`'s behalf --
would have its read attributed to the library and silently escape a
frame-only filter, while an earlier version of this docstring claimed the
opposite. So there are TWO independent triggers, checked by the single
`_is_undeclared` helper both the real test and its negative control call,
and a read need only match one to be flagged as undeclared:

  1. NAME-BASED BACKSTOP (`APP_CONTRACT_NAMES`), checked FIRST and
     UNCONDITIONALLY: the read is of a name this application has ALREADY
     DECLARED a contract around -- the union of every entrypoint's
     `required_env`, every name any of the six Lambda functions' terraform
     `environment` block sets, and every name in
     test_entrypoint_manifests.py's NOT_DERIVABLE/CONSEQUENCE_A_BACKLOG
     tables -- REGARDLESS of which frame performed the read and BEFORE
     `ALLOWED_PREFIXES`/`ALLOWED_EXACT` are consulted at all. Checking this
     first matters: `AWS_USERS_TABLE` is a real, already-declared contract
     name (`src.app_revoke.MANIFEST.required_env`) that also happens to
     start with the `AWS_` prefix reserved for botocore's own probes: if
     the prefix check ran first, an undeclared eager read of
     `AWS_USERS_TABLE` would be silently swallowed as "just another AWS_*
     runtime variable" and could never be flagged. This is also what
     catches the indirect-through-a-library case: if `CONFIG_TABLE` (a name
     already in some manifest) turns up read from inside a helper library's
     file, that is still this application's contract leaking through a
     third-party frame, not that library's own business.
  2. FRAME-ATTRIBUTED, checked only for names the backstop did not already
     catch: the read's first non-synthetic frame is under `src/`, AND the
     name is not in `ALLOWED_PREFIXES`/`ALLOWED_EXACT` (the runtime/
     interpreter-supplied allowlist, which only applies to this second
     trigger -- see point 1 above for why the backstop must bypass it).

A read that is caught by NEITHER trigger -- slack_bolt's `App()`
constructor always probing `SLACK_BOT_TOKEN`/`SLACK_CLIENT_ID`/
`SLACK_VERIFICATION_TOKEN` even when a `client=` adapter is supplied and no
token is ever used (verified: `src/app.py`'s `App(client=gateway_client,
...)` call passes no `token=` kwarg), or alibabacloud_credentials/
aiohttp-family C-extension probes/opentelemetry/CPython's own sysconfig --
is NOT flagged. Confirmed empirically: none of these names appear in any
manifest's `required_env` or in any of the six functions' terraform
environment blocks, so the backstop does not false-trip on them today.
Widening ALLOWED_EXACT/ALLOWED_PREFIXES to cover such names BY NAME is
exactly what the brief calls "decorative" (the list would have to be
re-derived every time a dependency's lockfile bumps); the backstop plus
frame attribution instead means a NEW third-party probe of a name nobody
has ever declared needs no code change here, while a NEW read inside
`src/` -- including one that goes through a stdlib wrapper like
`os.getenv`, which still attributes to the `src/` caller frame, never to
`os.py` -- OR a read of an already-contracted name through ANY frame,
third-party included, is still caught. The frame walk explicitly skips
synthetic frames (`<string>`, `<frozen ...>`) so a call chain that passes
through `os.getenv` (implemented in frozen `<frozen os>` on this
interpreter) attributes to the real caller one frame further out, not to
the stdlib's own file -- see the negative control below, which calls
`_is_undeclared` directly (not just asserting facts about
`APP_CONTRACT_NAMES` in isolation) so it exercises the SAME code path the
real test runs, for both the frame-attribution case and the name-based
backstop case (a fake third-party helper module reading an app-contract
name, called from a fake `src`-shaped module at import that never reads
the name itself).

`API_DOCS_ENABLED` (see OPTIONAL_AT_IMPORT below) is deliberately NOT in
APP_CONTRACT_NAMES: it has no manifest entry and no terraform assignment
by design, so it is excluded from the backstop the same way it is excluded
from every other declared-contract source.

Test 1 (import must succeed) is unaffected by either trigger: a read of any
variable that is genuinely absent and unhandled still crashes the import,
and that failure is still reported regardless of attribution.

WHAT THIS CATCHES. Consequence A of the outage: `main` read a
variable AT IMPORT that terraform stopped setting, and 500'd at init. The
import is where it matters -- a variable read lazily inside a handler
degrades one request; one read at import kills every invocation on the
version.

KNOWN COVERAGE GAPS (documented, not solved). The recording mapping
instruments `__getitem__`, `.get`, and `__contains__`; it does NOT see
`os.environ.items()`, `dict(os.environ)`, `os.environ.copy()`, or
iteration. None of the six entrypoints are known to read the environment
that way at import; if one starts to, this test will not catch it.

OPTIONAL_AT_IMPORT records the one real finding this test surfaced:
`src/api/app.py`'s module-level `app = create_app()` reads `API_DOCS_ENABLED`
at import (feeds `docs_url=`). It is deliberately absent from terraform in
production (the /docs and /openapi.json bypass must stay off), so it must
NOT be added to any manifest's `required_env` -- readiness would then refuse
traffic on a variable that is supposed to be missing. It is also not a
candidate for ALLOWED_EXACT (that set is for runtime/interpreter-supplied
names, not an application feature flag). Same shape and rationale as
test_entrypoint_manifests.py's NOT_DERIVABLE: a hand-declared exception with
an evidence trail, pinned by a test that the cited read still exists in
source so a refactor that removes it fails a test instead of leaving a
silently-stale exception.

`SPA_ORIGIN` -- the other read on that same line, feeding
`CORSMiddleware(allow_origins=spa_origins())` -- is NOT in OPTIONAL_AT_IMPORT:
terraform DOES set it on the api Lambda (api_v1.tf), so it is declared in
`src.api.handler.MANIFEST.required_env` instead. It was invisible to Task 4's
AST derivation because `spa_origins()` reads it via `os.environ.get("SPA_ORIGIN",
"")` -- a `.get()` WITH a default, which `tests/terraform/_env_closure.py`'s
`direct_env_reads` deliberately treats as optional (a default masks absence at
runtime), but this test's subprocess probe has no such exemption: it sees
every read regardless of whether the call site supplied a default, which is
the whole point of catching what static analysis cannot.
"""

from __future__ import annotations

import functools
import json
import subprocess
import sys
from pathlib import Path

import pytest

from src.core.manifest import ENTRYPOINT_MODULES, all_manifests
from tests.terraform._env_closure import import_closure
from tests.terraform._hcl import env_names, tf_text
from tests.terraform.test_entrypoint_manifests import (
    CONSEQUENCE_A_BACKLOG,
    NOT_DERIVABLE,
    TERRAFORM_FUNCTIONS,
)

#: Dotted entrypoint module -> its own source file, relative to src/ -- the
#: root `import_closure` walks from. Only entrypoints that appear in
#: OPTIONAL_AT_IMPORT need one; kept as a plain dict rather than derived from
#: the dotted name (`src.app_identity_boundary` -> `app_identity_boundary.py`
#: is a simple transform for these six, but `src.api.handler` is not, and a
#: silently-wrong auto-derivation would be worse than a short explicit map).
_ENTRYPOINT_SOURCE_FILE = {
    "src.api.handler": "api/handler.py",
    "src.app": "app.py",
    "src.app_grant_worker": "app_grant_worker.py",
    "src.app_revoke": "app_revoke.py",
    "src.app_identity_boundary": "app_identity_boundary.py",
}

REPO_ROOT = Path(__file__).parents[2]

#: Set by the Lambda runtime, by boto3/botocore, or by the interpreter --
#: never this application's contract. Prefixes, because botocore probes
#: many AWS_* names during client construction.
ALLOWED_PREFIXES = ("AWS_", "PYTHON", "LAMBDA_", "LC_", "LANG")
ALLOWED_EXACT = {
    "GIT_SHA",
    "PATH",
    "HOME",
    "TZ",
    "TMPDIR",
    "PWD",
    "USER",
    "HOSTNAME",
    "_HANDLER",
    "_X_AMZN_TRACE_ID",
    "VIRTUAL_ENV",
    "PYTEST_CURRENT_TEST",
}

#: A read attributed to a file under this prefix is this application's own
#: contract; anything else (site-packages, the interpreter's own stdlib) is
#: a dependency's business -- see the module docstring's ATTRIBUTION section.
_SRC_PREFIX = str(REPO_ROOT / "src")


@functools.cache
def _app_contract_names() -> frozenset[str]:
    """The union of every name this application has ALREADY declared a
    contract around, regardless of which entrypoint or table it came from:

      * every entrypoint's MANIFEST.required_env (Task 3/4),
      * every name any of the six Lambda functions' terraform `environment`
        block sets (fix-round evidence: a name terraform configures for
        ANY function is this application's contract even if a different
        function's manifest omits it),
      * every var name in test_entrypoint_manifests.py's NOT_DERIVABLE and
        CONSEQUENCE_A_BACKLOG tables (both are per-entrypoint dicts keyed
        by the exact variable name).

    This is the name-based backstop the frame-only filter is missing: `src/`
    code that reaches a name indirectly through a third-party frame (e.g. a
    helper library called at import that reads an app-controlled name on
    `src/`'s behalf) has its read attributed to the LIBRARY, not to `src/`
    -- but if the name itself is already this application's declared
    contract, that is still a finding worth surfacing, independent of which
    frame performed the read. `API_DOCS_ENABLED` is deliberately excluded
    from this set (see OPTIONAL_AT_IMPORT) -- it has no manifest entry and
    no terraform assignment, so none of the three sources above contribute
    it.
    """
    names: set[str] = set()
    for manifest in all_manifests().values():
        names.update(manifest.required_env)
    for filename, resource in TERRAFORM_FUNCTIONS.values():
        names.update(env_names(tf_text(filename), resource))
    for table in (NOT_DERIVABLE, CONSEQUENCE_A_BACKLOG):
        for per_entrypoint in table.values():
            names.update(per_entrypoint)
    return frozenset(names)


#: Deliberately NOT computed at module (collection) scope: `all_manifests()`
#: transitively imports every entrypoint module, INCLUDING `src/api/handler.py`
#: (`Mangum(app, lifespan="on")`), whose `__init__` calls `asyncio.
#: get_event_loop()` and permanently arms the process-wide event-loop policy
#: (`_set_called=True`) the moment this module is COLLECTED -- before any test
#: runs. That collection-time side effect combined with an unrelated
#: `anyio.run` elsewhere in the full suite blanking the current loop is what
#: made `tests/api/test_app.py::TestMangumHandler::
#: test_handler_serves_health_through_an_http_api_v2_event` fail only when the
#: whole suite ran (see the fix-round investigation doc). `_app_contract_names`
#: is `functools.cache`d instead: still computed exactly once per process
#: (same guarantee the old module-level assignment gave every consumer below),
#: but on first CALL from a test body rather than at collection time -- no
#: Lambda handler is imported just by pytest discovering this file.


def _is_undeclared(
    name: str,
    files: list[str],
    *,
    declared: tuple[str, ...],
    optional: dict[str, tuple[str, str, str]],
    contract_names: frozenset[str],
) -> bool:
    """The ONE predicate deciding whether a recorded read is a finding.
    Both `test_no_entrypoint_reads_an_undeclared_variable_at_import` (the
    real assertion) and the negative control below call this SAME function
    -- fix round 2's own finding was that a control asserting facts about
    `APP_CONTRACT_NAMES` in isolation never exercises the real predicate at
    all (deleting the whole backstop from the real test left the control
    green). Calling one shared helper from both makes that class of drift
    impossible: any future edit to the predicate is automatically exercised
    by the control too.

    THE BACKSTOP IS CHECKED FIRST, AND UNCONDITIONALLY -- before
    `ALLOWED_PREFIXES`/`ALLOWED_EXACT` are consulted at all. `AWS_USERS_TABLE`
    is a real declared contract name (`src.app_revoke.MANIFEST.required_env`)
    that also starts with the `AWS_` prefix reserved for botocore's own
    probes; checking the prefix allowlist first would let an eager
    undeclared read of `AWS_USERS_TABLE` hide behind "it's just an AWS_*
    variable" and never be flagged. `declared` and `optional` are still
    exemptions from the backstop too -- a name in the entrypoint's OWN
    manifest or its OPTIONAL_AT_IMPORT entry is never a finding regardless
    of which trigger would otherwise fire.
    """
    if name in declared or name in optional:
        return False
    if name in contract_names:
        return True
    if name in ALLOWED_EXACT or name.startswith(ALLOWED_PREFIXES):
        return False
    return any(f.startswith(_SRC_PREFIX) for f in files)


#: Hand-declared exceptions: a read genuinely made at import by `src/` code
#: that must NOT be added to any manifest's `required_env`, with the exact
#: evidence trail (module docstring explains why for each). Each entry is
#: pinned by test_optional_at_import_reads_still_exist below so a refactor
#: that removes the read fails a test instead of leaving a stale exception.
# The shared entrypoints still serve other providers when Azure or team
# access is disabled. Their empty defaults must keep those integrations inert.
_AZURE_SETTINGS = {
    name: ("core/azure.py", "<module>", "Absent Azure bindings disable Azure requests")
    for name in ("AZURE_SOURCE_DOMAINS", "AZURE_TENANT_IDS")
}
_TEAM_SETTINGS = {
    name: ("github_jit/team_policy.py", "<module>", "Team access requires an explicit target and block list")
    for name in (
        "GITHUB_TEAM_ORGANIZATION_ID",
        "GITHUB_BLOCKED_TEAM_IDS",
        "GITHUB_BLOCKED_TEAM_NAMES",
        "GITHUB_BLOCKED_TEAM_NAME_RULES",
    )
}

OPTIONAL_AT_IMPORT: dict[str, dict[str, tuple[str, str, str]]] = {
    "src.app": _AZURE_SETTINGS,
    "src.app_grant_worker": _AZURE_SETTINGS,
    "src.app_revoke": _AZURE_SETTINGS,
    "src.api.handler": {
        **_AZURE_SETTINGS,
        # (file relative to src/, function to find the read in, reason)
        "API_DOCS_ENABLED": (
            "api/app.py",
            "create_app",
            (
                "module-level `app = create_app()` reads API_DOCS_ENABLED to gate "
                "docs_url=/openapi_url=; absent in production BY DESIGN (2026-08-17 "
                "audit G1 closed the /docs anonymous-exposure hole) -- declaring it "
                "would make readiness refuse traffic on a variable that must stay unset"
            ),
        ),
    },
    "src.app_identity_boundary": {
        **_AZURE_SETTINGS,
        **_TEAM_SETTINGS,
        # `_get_oauth_handler()`'s `create_oauth_app()` does
        # `from src.api.spa_origins import spa_origins`
        # (src/security/oauth_boundary.py) to reuse the console's CORS origin
        # helper -- a lean leaf with no heavy imports, so this read no longer
        # drags in src/api/app.py's create_app() (and its API_DOCS_ENABLED
        # read, which is why that entry that used to live here is gone: it is
        # no longer reached by this entrypoint at all).
        "SPA_ORIGIN": (
            "api/spa_origins.py",
            "spa_origins",
            (
                "it is simply unset on the boundary (the api Lambda sets it, via "
                "api_v1.tf), so boundary OAuth CORS uses DEFAULT_SPA_ORIGIN; "
                "declaring it in required_env would make readiness fail on a "
                "variable terraform does not set here"
            ),
        ),
    },
}

PROBE = r"""
import json, os, sys, traceback

_PROBE_FILE = __file__ if "__file__" in dir() else "<probe>"

class _Recording(dict):
    def __init__(self, base):
        super().__init__(base)
        self.reads = {}  # name -> sorted list of attributing filenames

    def _record(self, key):
        frame = None
        for f in reversed(traceback.extract_stack()[:-1]):
            # Skip this probe's own synthetic frames (<string> is the -c
            # script itself) AND any frozen-stdlib frame (<frozen os>,
            # <frozen importlib._bootstrap>, ...) so a call chain that
            # passes through os.getenv/os.environ.get's own frozen
            # implementation attributes to the REAL caller one frame
            # further out, not to the stdlib's synthetic filename.
            if f.filename == _PROBE_FILE or f.filename == "<string>" or f.filename.startswith("<frozen"):
                continue
            frame = f.filename
            break
        self.reads.setdefault(key, set()).add(frame or "<unknown>")

    def __getitem__(self, key):
        self._record(key)
        return super().__getitem__(key)

    def get(self, key, default=None):
        self._record(key)
        return super().get(key, default)

    def __contains__(self, key):
        self._record(key)
        return super().__contains__(key)

recording = _Recording(os.environ)
os.environ = recording  # noqa: B003 -- the whole point of the probe

import importlib

status = "IMPORT_OK"
detail = ""
gateway_methods = []
try:
    # Opt-in: the gateway invoke is the one network hop a PC init makes. Stub
    # it so the probe records which methods init asks for, and never reaches
    # botocore. The stub is installed only when the caller asks for it.
    if len(sys.argv) > 2 and sys.argv[2] == "stub-gateway":
        import src.services.slack_client as _slack_client

        def _stub_gateway_factory(function_name):
            def invoke(method, args):
                gateway_methods.append(method)
                return {"ok": True, "url": "https://probe.slack.test/", "team": "probe",
                        "user": "probe-bot", "team_id": "T1", "user_id": "UBOT", "bot_id": "BBOT"}

            return invoke

        _slack_client._invoke_via_lambda = _stub_gateway_factory
    importlib.import_module(sys.argv[1])
except BaseException as exc:  # noqa: BLE001 -- report every failure mode
    status = "IMPORT_FAILED"
    detail = repr(exc)

reads_out = {name: sorted(files) for name, files in recording.reads.items()}
print("READS_JSON" + json.dumps(reads_out))
print("STATUS_JSON" + json.dumps({"status": status, "detail": detail}))
print("GATEWAY_JSON" + json.dumps(gateway_methods))
"""


def _probe_run(
    dotted: str, env: dict[str, str], *, stub_gateway: bool = False
) -> tuple[dict[str, list[str]], bool, str, list[str]]:
    """Import `dotted` in a fresh interpreter.

    Returns (reads_by_file, imported_ok, stderr, gateway_methods).
    `imported_ok` reflects the probe's own IMPORT_OK/IMPORT_FAILED marker (and
    the subprocess exit code), never the mere presence of stderr output -- a
    module that imports cleanly but logs a warning must not be flagged as
    failed. `gateway_methods` is what the stubbed gateway was asked for, in
    order; empty unless `stub_gateway`.
    """
    argv = [sys.executable, "-c", PROBE, dotted]
    if stub_gateway:
        argv.append("stub-gateway")
    completed = subprocess.run(
        argv,
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    reads: dict[str, list[str]] = {}
    gateway_methods: list[str] = []
    imported_ok = False
    for line in completed.stdout.splitlines():
        if line.startswith("READS_JSON"):
            reads = json.loads(line[len("READS_JSON") :])
        elif line.startswith("STATUS_JSON"):
            status = json.loads(line[len("STATUS_JSON") :])
            imported_ok = completed.returncode == 0 and status["status"] == "IMPORT_OK"
        elif line.startswith("GATEWAY_JSON"):
            gateway_methods = json.loads(line[len("GATEWAY_JSON") :])
    return reads, imported_ok, completed.stderr, gateway_methods


def _import_with(dotted: str, env: dict[str, str]) -> tuple[dict[str, list[str]], bool, str]:
    reads, imported_ok, stderr, _ = _probe_run(dotted, env)
    return reads, imported_ok, stderr


def _manifest_env(dotted: str) -> dict[str, str]:
    """Only what the manifest declares, plus what the runtime always sets."""
    import os

    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
        "AWS_REGION": "us-east-1",
        "AWS_DEFAULT_REGION": "us-east-1",
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_LAMBDA_FUNCTION_NAME": "readiness-probe",
        "GIT_SHA": "e4a0b3c",
        "PYTHONPATH": str(REPO_ROOT),
    }
    if "VIRTUAL_ENV" in os.environ:
        env["VIRTUAL_ENV"] = os.environ["VIRTUAL_ENV"]
    for name in all_manifests()[dotted].required_env:
        env[name] = f"probe-{name.lower()}"
    # A LIST, parsed strictly where a bundle is built (the boundary's PC warm path builds
    # one), so the placeholder must be a well-formed entry rather than "probe-...".
    if "GITHUB_ORGANIZATIONS" in env:
        env["GITHUB_ORGANIZATIONS"] = "1:probe"
    return env


#: One subprocess import per entrypoint, shared by both tests below --
#: halves the subprocess count (6, not 12) and keeps the two assertions
#: (import succeeded / no undeclared reads) checking the exact same run.
_RESULTS_CACHE: dict[str, tuple[dict[str, list[str]], bool, str]] = {}


def _result_for(dotted: str) -> tuple[dict[str, list[str]], bool, str]:
    if dotted not in _RESULTS_CACHE:
        _RESULTS_CACHE[dotted] = _import_with(dotted, _manifest_env(dotted))
    return _RESULTS_CACHE[dotted]


@pytest.mark.parametrize("dotted", sorted(ENTRYPOINT_MODULES))
def test_each_entrypoint_imports_with_only_its_manifest_env(dotted):
    """A module that cannot even IMPORT under its declared environment
    would fail at init in production the moment terraform stopped setting
    something the manifest omits."""
    _, imported_ok, stderr = _result_for(dotted)

    assert imported_ok, f"{dotted} failed to import under its manifest env:\n{stderr}"


@pytest.mark.parametrize("dotted", sorted(ENTRYPOINT_MODULES))
def test_no_entrypoint_reads_an_undeclared_variable_at_import(dotted):
    """A fully lazy entrypoint (zero import-time env reads) is the goal
    state, not a probe failure -- an empty read set passes trivially.

    A read is flagged when EITHER trigger in `_is_undeclared` fires (see
    the module docstring's ATTRIBUTION section): the name is already in
    APP_CONTRACT_NAMES (this application's declared contract, however
    indirectly the read reached it -- checked BEFORE the runtime allowlist,
    so a contract name that happens to share a prefix like `AWS_` is not
    swallowed), OR the read is attributed to a file under `src/` and is not
    in the runtime/interpreter allowlist. A read caught by neither -- a
    dependency probing its own unrelated env var at import -- is not this
    manifest's contract, and chasing every such name by adding it to
    ALLOWED_EXACT is exactly the decorative failure mode the brief warns
    against.
    """
    manifest = all_manifests()[dotted]
    optional = OPTIONAL_AT_IMPORT.get(dotted, {})
    reads, imported_ok, stderr = _result_for(dotted)
    assert imported_ok, f"{dotted} failed to import under its manifest env:\n{stderr}"

    undeclared = {
        name: files
        for name, files in reads.items()
        if _is_undeclared(
            name,
            files,
            declared=manifest.required_env,
            optional=optional,
            contract_names=_app_contract_names(),
        )
    }

    assert not undeclared, (
        f"{dotted} reads {undeclared} AT IMPORT but its MANIFEST does not declare them "
        "(files shown are the attributing frames, so an indirect read through a "
        "third-party library is still traceable back to its call site). "
        "Either add them to the manifest (and to the function's terraform environment), "
        "or make the read lazy so a missing value degrades one request instead of "
        "killing every invocation on the version."
    )


@pytest.mark.parametrize("dotted", sorted(OPTIONAL_AT_IMPORT))
def test_optional_at_import_reads_still_exist(dotted):
    """OPTIONAL_AT_IMPORT hand-declares reads that are real, at import, and
    deliberately excluded from required_env. That is only safe while the
    cited read still exists -- pin it so a refactor that removes it (making
    the exception stale and misleading) fails a test instead of silently
    surviving forever."""
    import ast

    for name, (rel_file, function_name, _reason) in OPTIONAL_AT_IMPORT[dotted].items():
        source = (REPO_ROOT / "src" / rel_file).read_text()
        tree = ast.parse(source, filename=rel_file)
        if function_name == "<module>":
            default = "{}" if name in ("GITHUB_BLOCKED_TEAM_NAMES", "GITHUB_BLOCKED_TEAM_NAME_RULES") else ""
            assert any(
                isinstance(node, ast.Call)
                and ast.unparse(node.func) == "os.getenv"
                and len(node.args) == 2
                and all(isinstance(arg, ast.Constant) for arg in node.args)
                and [arg.value for arg in node.args] == [name, default]
                for statement in tree.body if isinstance(statement, ast.Assign)
                for node in ast.walk(statement)
            ), f"{name} must be an optional module setting with a fail-closed default"
            filename, resource = TERRAFORM_FUNCTIONS[dotted]
            if name != "GITHUB_BLOCKED_TEAM_NAMES":
                assert name in env_names(tf_text(filename), resource)
            continue
        function_node = next(
            (
                node
                for node in ast.walk(tree)
                if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name == function_name
            ),
            None,
        )
        assert function_node is not None, (
            f"{dotted}'s OPTIONAL_AT_IMPORT cites {rel_file}::{function_name}, which no longer exists"
        )
        reads_name = any(
            isinstance(n, ast.Constant) and n.value == name
            for n in ast.walk(function_node)
            if isinstance(n, ast.Constant)
        )
        assert reads_name, (
            f"{dotted}'s OPTIONAL_AT_IMPORT claims {rel_file}::{function_name} reads {name!r}, "
            "but that string literal no longer appears in the function -- update or remove the entry"
        )

    # Beyond "the literal still exists somewhere in the file": the entrypoint
    # must still REACH it. import_closure is a static, whole-tree walk (it
    # also counts a function-local import three modules away, so it is an
    # OVER-approximation -- see tests/terraform/_env_closure.py's own
    # docstring), so this cannot replace the runtime sys.modules pin in
    # test_boundary_warm.py; it only catches the grosser case of an entry
    # left pointing at a file the entrypoint's import graph no longer
    # contains at all (e.g. this task's src.api.app cut, had the boundary's
    # API_DOCS_ENABLED entry not also been deleted).
    source_file = _ENTRYPOINT_SOURCE_FILE.get(dotted)
    if source_file is not None:
        closure, _ = import_closure(source_file, scan_prefixes=())
        for name, (rel_file, _function_name, _reason) in OPTIONAL_AT_IMPORT[dotted].items():
            assert rel_file in closure, (
                f"{dotted}'s OPTIONAL_AT_IMPORT cites {rel_file} for {name!r}, but {dotted}'s own "
                f"static import closure no longer reaches {rel_file} at all -- this entry is stale"
            )


#: The boundary's `_warm()` runs at import when
#: `AWS_LAMBDA_INITIALIZATION_TYPE` is `provisioned-concurrency` (see its own
#: module docstring), so `_manifest_env`'s ordinary env misses everything
#: `_warm()` reads that the lazy, on-demand import path never touches. A
#: hand-curated env (as a unit test's own fixture would use) can be "fixed" by
#: adding a name to it without that name ever being declared anywhere real, so
#: this probe env is built the SAME way `_manifest_env` builds every other
#: entrypoint's -- from `MANIFEST.required_env` alone -- with exactly one
#: documented substitution: `src.config._get_ssm_secret` reads `SSM_*` first
#: and falls back to the direct secret only when the `SSM_*` name is unset, so
#: the two `SSM_SLACK_*` names are dropped (letting `_get_ssm_secret` take the
#: direct-env branch, an SSM `GetParameter` call the boundary env has no
#: profile for) and the two direct `SLACK_*` names are supplied in their
#: place -- the one seam `test_boundary_warm.py`'s own `boundary_env` fixture
#: stubs too (there, via `monkeypatch.setattr(boundary, "_config", ...)`).
_BOUNDARY_ENTRYPOINT = "src.app_identity_boundary"


def _boundary_pc_env() -> dict[str, str]:
    env = _manifest_env(_BOUNDARY_ENTRYPOINT)
    env.pop("SSM_SLACK_BOT_TOKEN", None)
    env.pop("SSM_SLACK_SIGNING_SECRET", None)
    env["SLACK_BOT_TOKEN"] = "probe-slack-bot-token"
    env["SLACK_SIGNING_SECRET"] = "probe-slack-signing-secret"
    env["AWS_LAMBDA_INITIALIZATION_TYPE"] = "provisioned-concurrency"
    return env


def test_the_boundarys_pc_warm_path_reads_only_declared_env():
    """`_warm()` must not read an env var that is not in
    `MANIFEST.required_env` (plus the two direct-secret substitutes above) --
    otherwise a future `_warm()` read of an undeclared name could be "fixed"
    by adding it to a test's own hand-curated env and pass CI while terraform
    was never told to set it, which is exactly the gap this test closes.
    Constructed the same way `test_no_entrypoint_reads_an_undeclared_variable_
    at_import` is, just with `_boundary_pc_env()` (which forces `_warm()` to
    run at import) in place of `_manifest_env`."""
    manifest = all_manifests()[_BOUNDARY_ENTRYPOINT]
    declared = (*manifest.required_env, "SLACK_BOT_TOKEN", "SLACK_SIGNING_SECRET")

    reads, imported_ok, stderr = _import_with(_BOUNDARY_ENTRYPOINT, _boundary_pc_env())
    assert imported_ok, f"{_BOUNDARY_ENTRYPOINT} failed to import under a PC-init env:\n{stderr}"

    undeclared = {
        name: files
        for name, files in reads.items()
        if _is_undeclared(
            name,
            files,
            declared=declared,
            optional=OPTIONAL_AT_IMPORT.get(_BOUNDARY_ENTRYPOINT, {}),
            contract_names=_app_contract_names(),
        )
    }

    assert not undeclared, (
        f"{_BOUNDARY_ENTRYPOINT}'s PC-init _warm() path reads {undeclared} that its MANIFEST "
        "does not declare (files shown are the attributing frames). Either add them to the "
        "manifest (and to the function's terraform environment), hand-declare them in "
        "OPTIONAL_AT_IMPORT with an evidence trail if they are genuinely optional-with-default, "
        "or make the read lazy."
    )


#: Main's provisioned-concurrency init primes the DynamoDB, kill-switch and
#: enqueue clients (src/app.py::_initialize_for_lambda_runtime). Same shape as
#: the boundary probe above: the PC-only branch is only reached when the init
#: type is set, which the ordinary `_manifest_env` never does.
_MAIN_ENTRYPOINT = "src.app"


def _main_pc_env() -> dict[str, str]:
    env = _manifest_env(_MAIN_ENTRYPOINT)
    env["AWS_LAMBDA_INITIALIZATION_TYPE"] = "provisioned-concurrency"
    return env


def test_the_mains_pc_init_path_reads_only_declared_env():
    manifest = all_manifests()[_MAIN_ENTRYPOINT]
    declared = manifest.required_env

    reads, imported_ok, stderr, gateway_methods = _probe_run(_MAIN_ENTRYPOINT, _main_pc_env(), stub_gateway=True)
    assert imported_ok, f"{_MAIN_ENTRYPOINT} failed to import under a PC-init env:\n{stderr}"
    assert gateway_methods == ["auth.test"], (
        f"PC init must spend exactly one auth.test through the gateway, got {gateway_methods}"
    )

    undeclared = {
        name: files
        for name, files in reads.items()
        if _is_undeclared(
            name,
            files,
            declared=declared,
            optional=OPTIONAL_AT_IMPORT.get(_MAIN_ENTRYPOINT, {}),
            contract_names=_app_contract_names(),
        )
    }

    assert not undeclared, (
        f"{_MAIN_ENTRYPOINT}'s PC-init path reads {undeclared} that its MANIFEST does not declare "
        "(files shown are the attributing frames). Declare them, hand-declare them in "
        "OPTIONAL_AT_IMPORT with an evidence trail, or make the read lazy."
    )


_API_ENTRYPOINT = "src.api.handler"


def _api_pc_env() -> dict[str, str]:
    env = _manifest_env(_API_ENTRYPOINT)
    env["AWS_LAMBDA_INITIALIZATION_TYPE"] = "provisioned-concurrency"
    return env


def test_the_api_pc_init_path_reads_only_declared_env():
    manifest = all_manifests()[_API_ENTRYPOINT]
    declared = manifest.required_env

    reads, imported_ok, stderr = _import_with(_API_ENTRYPOINT, _api_pc_env())
    assert imported_ok, f"{_API_ENTRYPOINT} failed to import under a PC-init env:\n{stderr}"

    undeclared = {
        name: files
        for name, files in reads.items()
        if _is_undeclared(
            name,
            files,
            declared=declared,
            optional=OPTIONAL_AT_IMPORT.get(_API_ENTRYPOINT, {}),
            contract_names=_app_contract_names(),
        )
    }

    assert not undeclared, (
        f"{_API_ENTRYPOINT}'s PC-init path reads {undeclared} that its MANIFEST does not declare "
        "(files shown are the attributing frames). Declare them, hand-declare them in "
        "OPTIONAL_AT_IMPORT with an evidence trail, or make the read lazy."
    )


def test_recording_environ_catches_all_three_read_forms(tmp_path):
    """Negative control: proves the probe's detector actually works, rather
    than trusting that six passing entrypoints mean the mechanism is sound.
    A module exercising all three access forms (`os.environ[...]`,
    `os.environ.get`, `os.getenv`) against undeclared names must be caught,
    whether the name is present (A, B, C) or genuinely absent (D) --
    and `os.getenv`'s read (which passes through CPython's frozen stdlib
    implementation) must attribute to the CONTROL MODULE, not to `<frozen
    os>` or any other synthetic frame, or a `src/foo.py` call to
    `os.getenv(...)` would silently escape the src/-scoped assertion above."""
    control_file = tmp_path / "_import_hygiene_negative_control.py"
    control_file.write_text(
        "import os\n"
        "A = os.environ['A_UNDECLARED']\n"
        "B = os.environ.get('B_UNDECLARED')\n"
        "C = os.getenv('C_UNDECLARED')\n"
        "D = os.environ.get('D_ABSENT')\n"
    )

    env = {
        "PATH": __import__("os").environ.get("PATH", ""),
        "HOME": __import__("os").environ.get("HOME", ""),
        "AWS_REGION": "us-east-1",
        "AWS_DEFAULT_REGION": "us-east-1",
        "A_UNDECLARED": "present-but-unrecorded-would-be-a-bug-if-missing-from-reads",
        "B_UNDECLARED": "x",
        "C_UNDECLARED": "x",
        "PYTHONPATH": str(tmp_path),
    }

    reads, imported_ok, stderr = _import_with("_import_hygiene_negative_control", env)

    assert imported_ok, f"negative control failed to import:\n{stderr}"
    assert set(reads) >= {"A_UNDECLARED", "B_UNDECLARED", "C_UNDECLARED", "D_ABSENT"}, (
        f"the recording os.environ shim missed a read form; only saw {sorted(reads)}"
    )
    for name in ("A_UNDECLARED", "B_UNDECLARED", "C_UNDECLARED", "D_ABSENT"):
        assert any(f == str(control_file) for f in reads[name]), (
            f"{name} was not attributed to the control module itself (got {reads[name]}) -- "
            "a frame-skipping bug would let a real src/ read of a stdlib-wrapped var like "
            "os.getenv(...) misattribute to a synthetic stdlib frame and silently escape "
            "the src/-scoped undeclared-read assertion"
        )


def test_backstop_bypasses_the_prefix_allowlist_for_a_contract_name(tmp_path):
    """The predicate ordering bug fix round 2 caught: `AWS_USERS_TABLE` is a
    real, currently-declared contract name
    (`src.app_revoke.MANIFEST.required_env`) that ALSO starts with the
    `AWS_` prefix reserved for botocore's own runtime probes. If the prefix
    allowlist were checked before the backstop, an eager undeclared read of
    `AWS_USERS_TABLE` would be silently swallowed as "just another AWS_*
    variable" and could never be flagged -- regardless of which frame
    performed the read.

    Planted via a throwaway module in `tmp_path`, not in real `src/`: this
    proves the PREDICATE's ordering directly (name-based backstop checked
    first, unconditionally) rather than depending on any real entrypoint
    happening to have this bug today.
    """
    contract_name = "AWS_USERS_TABLE"
    assert contract_name in _app_contract_names(), (
        f"{contract_name!r} is no longer a declared contract name -- pick a different real "
        "contract name that also collides with an ALLOWED_PREFIXES entry"
    )
    assert contract_name.startswith(ALLOWED_PREFIXES), (
        f"{contract_name!r} no longer collides with ALLOWED_PREFIXES -- this fixture needs a contract "
        "name that also matches a reserved prefix to prove the ordering bug is closed"
    )

    control_file = tmp_path / "_import_hygiene_prefix_collision_control.py"
    control_file.write_text(f"import os\nVALUE = os.environ.get({contract_name!r})\n")

    env = {
        "PATH": __import__("os").environ.get("PATH", ""),
        "HOME": __import__("os").environ.get("HOME", ""),
        "AWS_REGION": "us-east-1",
        "AWS_DEFAULT_REGION": "us-east-1",
        contract_name: "x",
        "PYTHONPATH": str(tmp_path),
    }

    reads, imported_ok, stderr = _import_with("_import_hygiene_prefix_collision_control", env)

    assert imported_ok, f"fixture failed to import:\n{stderr}"
    assert contract_name in reads, f"the fixture's read of {contract_name!r} was not recorded at all: {sorted(reads)}"

    assert _is_undeclared(
        contract_name,
        reads[contract_name],
        declared=(),
        optional={},
        contract_names=_app_contract_names(),
    ), (
        f"{contract_name!r} was NOT flagged despite being a declared contract name read outside its "
        "own entrypoint's manifest -- the prefix allowlist is swallowing a real contract name because "
        "it happens to share the AWS_ prefix; the backstop must be checked before ALLOWED_PREFIXES"
    )


def test_recording_environ_catches_contains(tmp_path):
    """`in os.environ` (`__contains__`) must be recorded too, attributed to
    the real caller -- otherwise a `src/` guard like `if "X" in os.environ:`
    ahead of a conditional read would go unseen entirely."""
    control_file = tmp_path / "_import_hygiene_contains_control.py"
    control_file.write_text("import os\nPRESENT = 'E_CONTAINS' in os.environ\n")

    env = {
        "PATH": __import__("os").environ.get("PATH", ""),
        "HOME": __import__("os").environ.get("HOME", ""),
        "AWS_REGION": "us-east-1",
        "AWS_DEFAULT_REGION": "us-east-1",
        "E_CONTAINS": "x",
        "PYTHONPATH": str(tmp_path),
    }

    reads, imported_ok, stderr = _import_with("_import_hygiene_contains_control", env)

    assert imported_ok, f"negative control failed to import:\n{stderr}"
    assert "E_CONTAINS" in reads, f"'in os.environ' (__contains__) was not recorded; saw {sorted(reads)}"
    assert any(f == str(control_file) for f in reads["E_CONTAINS"]), (
        f"E_CONTAINS was not attributed to the control module (got {reads['E_CONTAINS']})"
    )


def test_app_contract_backstop_flags_a_read_through_a_third_party_frame(tmp_path):
    """The finding fix round 1 caught: frame attribution ALONE would let
    `src/` code that reaches an app-contract name THROUGH a third-party
    frame escape entirely -- the read is attributed to the library file,
    not to `src/`, so a frame-only filter never sees it.

    Reproduced here without touching real `src/`: a fake helper module
    (standing in for a third-party library) reads an app-contract name via
    `os.environ.get`, and a fake module NAMED to look like it lives under
    `src/` (its path is asserted to start with a fake src/ prefix below,
    exactly like the real filter would check) calls the helper at import --
    never reading the name itself. The read's own attributed frame is the
    HELPER's file, not the fake src/ caller's.

    Fix round 2: this control now calls `_is_undeclared` -- the SAME
    function the real assertion calls -- directly, both with the real
    `APP_CONTRACT_NAMES` (must return True) and with an EMPTY contract set
    standing in for "the backstop was deleted" (must return False). A
    control that only asserted facts ABOUT `APP_CONTRACT_NAMES` in
    isolation, never actually calling the predicate, would stay green even
    if the backstop were deleted from the real test entirely -- which is
    exactly what happened before this fix (the round-1 reviewer deleted the
    disjunct and all 16 tests still passed). Uses `CONFIG_TABLE`
    deterministically (asserted to be a real, currently-declared contract
    name) rather than `next(iter(APP_CONTRACT_NAMES))`, whose element is
    set-iteration-order-dependent and not obviously meaningful in a
    failure message.
    """
    contract_name = "CONFIG_TABLE"
    assert contract_name in _app_contract_names(), (
        f"{contract_name!r} is no longer a declared contract name (e.g. no manifest requires it and no "
        "terraform environment sets it) -- pick a different, currently-true contract name for this fixture"
    )

    # The helper stands in for a third-party package (e.g. installed in
    # site-packages) -- its own file is deliberately NOT under the fake
    # src/ tree below.
    helper_file = tmp_path / "_import_hygiene_third_party_helper.py"
    helper_file.write_text(
        f"import os\n\ndef read_it():\n    return os.environ.get({contract_name!r})\n",
    )
    # A directory literally named `src`, exactly matching how the real
    # filter's _SRC_PREFIX (`str(REPO_ROOT / "src")`) is a path prefix
    # check, not a package-identity check -- so this fixture proves the
    # SAME startswith("src/") logic the real assertion runs, using a
    # DIFFERENT src/ tree, without colliding with the real repo's `src`
    # package on sys.path (both this dir and the real REPO_ROOT/src would
    # otherwise both satisfy `import src....`).
    fake_src_dir = tmp_path / "fake_repo_root" / "src"
    fake_src_dir.mkdir(parents=True)
    caller_file = fake_src_dir / "_import_hygiene_fake_entrypoint.py"
    caller_file.write_text(
        "import sys\n"
        f"sys.path.insert(0, {str(tmp_path)!r})\n"
        "import _import_hygiene_third_party_helper as helper\n"
        "VALUE = helper.read_it()\n"
    )
    assert str(caller_file).startswith(str(fake_src_dir)), "fixture setup bug: caller path isn't under fake src/"
    assert not str(helper_file).startswith(str(fake_src_dir)), "fixture setup bug: helper path is under fake src/"

    env = {
        "PATH": __import__("os").environ.get("PATH", ""),
        "HOME": __import__("os").environ.get("HOME", ""),
        "AWS_REGION": "us-east-1",
        "AWS_DEFAULT_REGION": "us-east-1",
        contract_name: "x",
        "PYTHONPATH": str(fake_src_dir),
    }

    reads, imported_ok, stderr = _import_with("_import_hygiene_fake_entrypoint", env)

    assert imported_ok, f"fixture failed to import:\n{stderr}"
    assert contract_name in reads, f"the fixture's read of {contract_name!r} was not recorded at all: {sorted(reads)}"
    files = reads[contract_name]
    assert not any(f.startswith(str(fake_src_dir)) for f in files), (
        f"fixture setup bug: the read attributed to {files} unexpectedly reached "
        "the fake src/ caller directly -- the whole point of this fixture is that the read's OWN "
        "frame is the third-party helper's file, not the src/ caller's"
    )

    # THE ACTUAL PREDICATE, called directly -- not re-derived inline. With
    # the real APP_CONTRACT_NAMES, the backstop must fire (frame attribution
    # alone is false by fixture construction, since `files` never starts
    # with the fake src/ prefix). With an EMPTY contract set -- standing in
    # for "the backstop disjunct was deleted" -- neither trigger fires and
    # the same read must NOT be flagged, proving the control actually
    # exercises the backstop rather than asserting around it.
    assert _is_undeclared(
        contract_name,
        files,
        declared=(),
        optional={},
        contract_names=_app_contract_names(),
    ), "the backstop failed to flag an app-contract name read through a third-party frame"
    assert not _is_undeclared(
        contract_name,
        files,
        declared=(),
        optional={},
        contract_names=frozenset(),
    ), (
        "with an empty contract set, this read must NOT be flagged (frame attribution alone is false "
        "here by construction) -- if this assertion fails, the predicate no longer needs the backstop "
        "to catch this case, which means the mutation check (delete the backstop disjunct) would no "
        "longer be provable by this fixture"
    )
