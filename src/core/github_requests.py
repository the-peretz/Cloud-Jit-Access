"""The single GitHub refusal, shared by every door into the general paths.

**Why one module and not a check at each site.** Task 20's Critical finding
was a guard that was correct, well built, and simply never applied to the
second of two entry points. Reviewing each guard alone reads as complete;
what catches a missing one is having exactly ONE guard whose call sites can
be enumerated. So this module owns the predicate, the reason code, and the
message, and every door calls into it rather than re-deriving "is this
github".

**What is being refused, and what is not.** GitHub access is real and
supported -- it is simply owned end to end by the GitHub authority
(``src/github_jit/authority.py``), which creates its own immutable request
snapshot from authenticated submission evidence, binds approval to that
snapshot's digest, and issues KMS-signed execution authorizations its own
workers consume. The general request table, the general approval engine and
the general provider factory are a DIFFERENT system that knows nothing about
any of that. A github row reaching them would be, at best, an orphan nothing
executes; at worst a mutation attempted without ever passing through the
authority. Design section 4 is explicit that "signing an existing request
row or accepting ``approved=true`` is insufficient".

So these refusals are not a feature flag and not a "not yet implemented"
placeholder. They are the boundary itself, and they must stay in place after
GitHub is fully live.

**Read-only browsing is deliberately untouched.** ``GET /v1/roles`` and
``GET /v1/accounts`` still accept ``provider=github`` (see
``src/api/routers/accounts.py``'s ``SUPPORTED_PROVIDERS``). Nothing here
narrows a read; the brief's own wording is "read-only browsing can retain
existing authorization".

**Normalisation is part of the check.** ``_is_github`` casefolds and strips
before comparing. The wire field is a free string and a router that compared
``provider == "github"`` exactly would be bypassed by ``"GitHub"`` -- which
would then flow onward into paths that DO normalise, or into a provider
factory that raises far too late to be a boundary. The normaliser is applied
at every door, not just the outermost one.
"""

from __future__ import annotations

from src.core.errors import PolicyViolation

#: The stable machine reason every refusal carries. Callers and tests match
#: on this substring rather than on prose, so the message can be reworded
#: without breaking the contract.
GITHUB_AUTHORITY_REQUIRED = "github_authority_required"

#: The provider name, canonicalised once.
GITHUB_PROVIDER = "github"

_MESSAGE = (
    "github_authority_required: GitHub access is issued by the GitHub authority, "
    "not by this path. Use the GitHub request flow in Slack or the web console."
)


def is_github_provider(provider) -> bool:
    """True for any spelling of the GitHub provider name.

    Tolerant of case and surrounding whitespace deliberately -- see the
    module docstring. Tolerant of a non-string too (returns False rather
    than raising): this predicate is called on the way INTO validation, so a
    malformed provider must fall through to the caller's own type handling
    rather than turning a 400 into a 500.
    """
    if not isinstance(provider, str):
        return False
    return provider.strip().casefold() == GITHUB_PROVIDER


def refuse_github_provider(provider, *, detail: str = "") -> None:
    """Raise ``PolicyViolation`` iff ``provider`` names GitHub.

    ``PolicyViolation`` and not a bespoke exception: every caller already
    handles ``CoreError`` and maps it to a 4xx, so a new exception type
    would need a translation added at each of them -- and the one that got
    missed would surface as a 500 rather than a refusal. Reusing the type
    every door already routes means the refusal cannot be dropped by
    omission.
    """
    if is_github_provider(provider):
        raise PolicyViolation(f"{_MESSAGE} {detail}".strip())


def refuse_github_request(request, *, detail: str = "") -> None:
    """The same refusal, keyed on a loaded request record's provider.

    Takes the RECORD rather than the string so a call site cannot pick the
    wrong attribute: the durable field is ``cloud_provider``, while the wire
    field is ``provider``, and a guard that read the wire name off a record
    would silently never fire.
    """
    refuse_github_provider(getattr(request, "cloud_provider", None), detail=detail)
