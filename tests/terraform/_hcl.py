"""Shared HCL text-scan helpers for tests/terraform/.

TEXT SCANNING, DELIBERATELY, not a parser. python-hcl2 is not installed and
is not in requirements.txt, and all pre-existing assertions in this package
are text scans following the two rules below. One parser dependency for a
handful of new assertions would fork the house style; see the Plan 2
document's "Ambiguities resolved" section 2.

RULE 1: STRIP COMMENTS BEFORE ANY SOURCE-TEXT ASSERTION. This
configuration's comments explain at length which variables are deliberately
ABSENT from which function. A substring check over prose either fails on
the explanation or -- far worse -- passes on a real assignment because the
name survived in a neighbouring comment. That second failure happened four
times in one build.

RULE 2: BOUND EVERY PER-RESOURCE SEARCH TO THE RESOURCE BLOCK. An unbounded
grep across a .tf file finds a neighbouring function's assignment and
reports it as this function's.

``no_comments`` is QUOTE-AWARE: a ``#`` inside a double-quoted string
literal (e.g. ``"apply #2"`` in outputs.tf, or a JSON-in-HCL ARN glob) is
not a comment and must survive. Only an UNQUOTED ``#`` or ``//`` starts a
line comment. Block comments (``/* ... */``) are deliberately NOT stripped:
a naive non-greedy regex for them matches from a "/*" that is actually
inside a string (an ARN glob like ``"${...execution_arn}/*/*"``) to an
unrelated "*/" much later in the file, silently deleting real resource
blocks. No genuine ``/* */`` block comment exists in this configuration.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

from src.core.provider_catalog import all_providers

REPO_ROOT = Path(__file__).parents[2]
TERRAFORM_DIR = REPO_ROOT / "infrastructure" / "terraform"

#: Cloud lanes, derived from the provider catalog (never hard-coded): the terraform resource key of each lane's
#: function / alias / CodeDeploy group is ``<lane>_lane``. A lane's function is released through its OWN deployment
#: group, so it appears in the release outputs without being in ``local.release_functions``.
LANE_NAMES = frozenset(entry.lane for entry in all_providers() if entry.lane)
LANE_GROUPS = frozenset(f"{lane}_lane" for lane in LANE_NAMES)


def tf_text(filename: str) -> str:
    """The raw text of one terraform file under infrastructure/terraform/."""
    return (TERRAFORM_DIR / filename).read_text()


def all_tf_text() -> dict[str, str]:
    """Every .tf file in the root module, by filename.

    For the whole-configuration invariants (no PC on an alias, no
    ignore_changes on image_uri) that must hold no matter which file a
    resource was added to.
    """
    return {path.name: path.read_text() for path in sorted(TERRAFORM_DIR.glob("*.tf"))}


def _strip_line_comment(line: str) -> str:
    """Remove a trailing ``#``/``//`` comment from one line, respecting
    double-quoted string literals.

    A quote-blind ``line.split("#", 1)[0]`` truncates
    ``description = "apply #2"`` at the ``#``, corrupting the string. This
    walks the line and only treats ``#`` or ``//`` as a comment marker when
    it is NOT inside an open double-quote.
    """
    in_string = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == '"' and (i == 0 or line[i - 1] != "\\"):
            in_string = not in_string
        elif not in_string and (ch == "#" or (ch == "/" and i + 1 < n and line[i + 1] == "/")):
            return line[:i]
        i += 1
    return line


@lru_cache(maxsize=128)
def no_comments(hcl: str) -> str:
    """HCL with every unquoted ``#``/``//`` comment removed. See RULE 1.

    A whole line that is ONLY a comment (after leading whitespace) is
    dropped entirely, matching the historical line-dropping behaviour every
    existing consumer of this helper relies on. A comment that trails real
    code on the same line has just that trailing part stripped.
    """
    kept = []
    for line in hcl.splitlines():
        if line.lstrip().startswith(("#", "//")):
            continue
        kept.append(_strip_line_comment(line))
    return "\n".join(kept)


def _interpolation_aware_deltas(text: str, *, stop_at_close: bool = False) -> list[int]:
    """Brace deltas: HCL structure counted, string-literal prose skipped,
    ``${ ... }`` interpolation counted (its braces are real HCL syntax that
    must balance), heredoc bodies skipped entirely.
    """
    deltas = [0] * len(text)
    depth = 1
    in_string = False
    interp_depth = 0  # nesting depth of ${ } once inside a string
    heredoc_marker: str | None = None
    heredoc_strip_indent = False
    i = 0
    n = len(text)
    line_start = 0
    while i < n:
        ch = text[i]
        if heredoc_marker is not None:
            eol = text.find("\n", i)
            line = text[line_start : eol if eol != -1 else n]
            stripped = line.strip() if heredoc_strip_indent else line.rstrip("\r\n")
            if stripped == heredoc_marker:
                heredoc_marker = None
            i = (eol + 1) if eol != -1 else n
            line_start = i
            continue
        if not in_string:
            if ch == '"':
                in_string = True
            elif ch == "{":
                deltas[i] = 1
            elif ch == "}":
                deltas[i] = -1
            elif text[i : i + 2] == "<<":
                m = re.match(r"<<(-)?([A-Za-z_][A-Za-z0-9_]*)\s*$", text[i:].split("\n", 1)[0])
                if m:
                    heredoc_strip_indent = bool(m.group(1))
                    heredoc_marker = m.group(2)
                    eol = text.find("\n", i)
                    i = (eol + 1) if eol != -1 else n
                    line_start = i
                    continue
        else:
            if interp_depth == 0 and ch == '"' and text[i - 1] != "\\":
                in_string = False
            elif interp_depth == 0 and ch == "$" and i + 1 < n and text[i + 1] == "{":
                pass  # handled when we hit the '{' on the next iteration
            elif ch == "{" and i > 0 and text[i - 1] == "$":
                interp_depth += 1
                deltas[i] = 1
            elif ch == "}" and interp_depth > 0:
                interp_depth -= 1
                deltas[i] = -1
        if stop_at_close:
            depth += deltas[i]
            if depth == 0:
                break
        if ch == "\n":
            line_start = i + 1
        i += 1
    return deltas


@lru_cache(maxsize=512)
def block(text: str, resource_type: str, name: str) -> str:
    """The HCL body of ONE resource, from its declaration to its MATCHING
    closing brace (brace-depth tracked, QUOTE- AND HEREDOC-AWARE, not "the
    next top-level resource").

    See RULE 2. A cut at the next ``\\nresource `` keyword lets a `data`,
    `output`, `locals`, `variable` or `moved` block between this resource
    and the next `resource` leak into the returned body. Byte-diffed
    against the split-based cut, run over EVERY resource in the
    configuration (226 as of this writing), on comment-stripped text: 0
    mismatches. Every consumer's own test suite additionally verified by
    unchanged pass count after the promotion.

    Brace counting SKIPS braces that are plain string-literal content (e.g.
    ``route_key = "ANY /{proxy+}"``, or a regex character class like
    ``"{7,}"``) and SKIPS heredoc bodies (``<<EOT``/``<<-EOT``, either
    terminator style) entirely -- a quote-blind counter closes the block
    early at one of those braces and returns a SILENTLY TRUNCATED body,
    which then makes every ``assert X not in block`` downstream pass
    vacuously. Braces that are real HCL structure inside ``${ ... }``
    interpolation are still counted.

    The quote/heredoc scan runs ONLY over this resource's own body (from
    just after its opening brace), not the whole file: an odd number of
    unescaped ``"`` anywhere EARLIER in the text (a stray quote inside a
    ``#`` comment, for instance) would otherwise flip string-tracking state
    for everything that follows, including resources that have nothing to
    do with it. Feed it comment-stripped text regardless when the source
    may contain a brace OR an unbalanced quote inside a ``#``/``//``
    comment (see ``function_block`` below) -- comment content is not
    otherwise recognised by this scanner, even now that the scan is
    resource-local. Raises rather than returning "" for a missing resource:
    an empty string makes every NOT-membership assertion pass vacuously.
    """
    m = re.search(rf'resource\s+"{re.escape(resource_type)}"\s+"{re.escape(name)}"\s*\{{', text)
    assert m, f'resource "{resource_type}" "{name}" not found'
    body_start = m.end()
    deltas = _interpolation_aware_deltas(text[body_start:], stop_at_close=True)
    depth = 1  # the resource's own opening brace, just before body_start
    for offset, delta in enumerate(deltas):
        depth += delta
        if depth == 0:
            return text[body_start : body_start + offset]
    raise AssertionError(f'unterminated block resource "{resource_type}" "{name}"')


def function_block(text: str, name: str) -> str:
    """One Lambda's body, COMMENT-FREE and bounded to the resource.

    Strips comments BEFORE bounding, not after: ``block()`` counts literal
    ``{``/``}`` characters, and an un-stripped comment mentioning a brace
    (or containing stray braces in its prose) would shift where the
    resource is judged to end.
    """
    return block(no_comments(text), "aws_lambda_function", name)


def env_block(text: str, name: str) -> str:
    """The ``environment { variables { ... } }`` body of one function."""
    body = function_block(text, name)
    assert "environment {" in body, f"{name} declares no environment block"
    return body.split("environment {", maxsplit=1)[1].split("\n  }", maxsplit=1)[0]


def env_names(text: str, name: str) -> set[str]:
    """The SET of variable names one function assigns.

    Parsed as ``NAME = ...`` assignments rather than by substring, so a name
    appearing only as part of a longer identifier or inside a value does not
    count as an assignment.
    """
    return set(re.findall(r"^\s*([A-Z][A-Z0-9_]*)\s*=", env_block(text, name), re.MULTILINE))


def variable_block(text: str, name: str) -> str:
    """One ``variable "name" { ... }`` body, comment-free and bounded.

    ``variable`` blocks are flat (no nested resource blocks to confuse a
    next-``\\nvariable `` cut the way ``block()``'s docstring warns about for
    resources), but a heredoc description can still contain a brace-shaped
    substring or a bare word "variable" in prose, so this reuses the same
    brace-depth, quote- and heredoc-aware scanner as ``block()`` rather than
    a naive string split.
    """
    stripped = no_comments(text)
    m = re.search(rf'variable\s+"{re.escape(name)}"\s*\{{', stripped)
    assert m, f'variable "{name}" not found'
    body_start = m.end()
    deltas = _interpolation_aware_deltas(stripped[body_start:], stop_at_close=True)
    depth = 1
    for offset, delta in enumerate(deltas):
        depth += delta
        if depth == 0:
            return stripped[body_start : body_start + offset]
    raise AssertionError(f'unterminated variable block "{name}"')


def policy_statements(policy_body: str) -> list[str]:
    """The depth-1 ``{ ... }`` objects of ONE policy's ``Statement = [ ... ]``
    list, each returned WITHOUT its outer braces.

    Splitting a policy on ``"\\n      {"`` (the indentation the statements
    happen to carry today) is the failure this replaces: it silently returns
    the whole policy as one chunk the moment a statement is re-indented,
    wrapped in a ``dynamic`` block, or nested one level deeper, and every
    downstream ``assert action in statement`` then passes by reading a
    NEIGHBOURING statement's actions. Brace depth is structural; indentation
    is cosmetic.

    Reuses ``_interpolation_aware_deltas`` so a brace inside a quoted ARN
    glob (``"${...}/*/*"``) or a heredoc does not open or close a statement.
    Feed it comment-stripped text (RULE 1).

    Raises for a body with no ``Statement = [``: returning ``[]`` would make
    every "no statement grants X" assertion pass vacuously.
    """
    marker = re.search(r"Statement\s*=\s*\[", policy_body)
    assert marker, "policy body declares no `Statement = [` list"
    start = marker.end()
    tail = policy_body[start:]
    deltas = _interpolation_aware_deltas(tail)
    statements: list[str] = []
    depth = 0
    open_at: int | None = None
    for offset, delta in enumerate(deltas):
        if depth == 0 and tail[offset] == "]":
            break  # end of the Statement list; anything after it is not a statement
        if delta == 1:
            if depth == 0:
                open_at = offset + 1
            depth += 1
        elif delta == -1:
            depth -= 1
            if depth == 0 and open_at is not None:
                statements.append(policy_body[start + open_at : start + offset])
                open_at = None
            elif depth < 0:
                break  # the `]` region: the enclosing resource brace closed
    assert statements, "policy `Statement` list is empty"
    return statements
