"""The SAML external-identity GraphQL document -- THE single definition, and
the only one this repository is allowed to hold.

**WHY THIS FILE EXISTS AT ALL.** The document was originally defined in
``scripts/github_jit_probe.py`` and imported by ``src/github_jit/identity.py``
as ``from scripts.github_jit_probe import _SAML_IDENTITIES_QUERY``. That import
made the deployed Lambda unable to start: ``Dockerfile`` copies only ``src/``,
so ``scripts/`` is absent from the image and importing
``src.github_jit.identity`` raised ``ModuleNotFoundError: No module named
'scripts'`` at init -- every invocation 500s. The entire test suite was blind
to it, because pytest runs from the repo root where ``scripts/`` happens to be
importable. It is the same class of init-time failure this repo has already
been burned by (CLAUDE.md's 0600-file incident).

**THE RULE THE FIX ENCODES: dependencies point src -> src.** ``scripts/`` is
dev tooling, ``src/`` is the deployable, so ``scripts/`` may depend on ``src/``
and never the reverse. Pinned for every module, not just this one, by
``tests/github_jit/test_src_imports.py``, which AST-walks every ``src/**/*.py``
rather than checking a hand-written list -- so the next such import is caught
automatically instead of at the next deploy.

**WHY A LEAF MODULE AND NOT A CONSTANT IN ``identity.py``.** The probe has to
import the document from wherever it lands, and the probe is deliberately
stdlib-only (zero ``src`` imports, no third-party dependency). Importing
``src.github_jit.identity`` would drag ``catalog.py`` and therefore ``boto3``
into a read-only feasibility script that has never needed either. This module
imports NOTHING, so the probe's dependency surface is unchanged.

**THERE IS EXACTLY ONE COPY, AND THAT IS STRUCTURAL, NOT ASSERTED.** With one
definition and both readers importing it, a string-equality "drift test"
compares the same object against itself and cannot fail. So the invariant is
pinned by SHAPE instead:
``test_the_probe_imports_the_saml_query_rather_than_restating_it`` AST-parses
the probe and asserts the name is bound by an ``ImportFrom`` rooted at
``src.github_jit`` and that no string literal in the probe contains
``externalIdentities(``. Pasting a second copy back into the probe fails that
test; editing the one below cannot desynchronize anything.
"""

from __future__ import annotations

SAML_IDENTITIES_QUERY = """
query($organizationLogin: String!, $after: String) {
  organization(login: $organizationLogin) {
    databaseId
    samlIdentityProvider {
      externalIdentities(first: 100, after: $after) {
        edges {
          node {
            guid
            samlIdentity {
              nameId
            }
            user {
              id
              databaseId
              login
            }
          }
        }
        pageInfo {
          hasNextPage
          endCursor
        }
      }
    }
  }
}
"""
