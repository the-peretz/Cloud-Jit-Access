# Review CodeQL alerts 38–40 implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Review CodeQL alerts 38–40.

**Architecture:** Verify the three reported SHA-256 uses against the current data contracts. Preserve existing credentials, policy identifiers and assertions.

**Tech Stack:** Python, pytest, CodeQL

---

### Task 1 — Review CodeQL alerts 38–40

**Files:** `docs/security-review.md, tests/security/test_digest_contracts.py`

- [ ] Compare the current contracts against the requested behavior. Write focused regression cases first or capture the existing dependency versions and reproduce any incompatibility for upgrades.
- [ ] Run `python -m pytest -q tests/security/test_digest_contracts.py tests/security/test_policy_authority.py tests/security/test_web_ingress.py tests/api/test_keys.py` with a bounded timeout to establish baseline behavior.
- [ ] Trace the existing issuers in src/api/keys.py, src/api/oauth/tokens.py and src/api/scim/tokens.py. Check document_digest in src/security/policy_authority.py and the request binding in src/security/web_ingress.py. Add synthetic regression tests covering minting and compatibility with existing records, deterministic policy identity and request binding. Establish each alert’s actual purpose and document conditions that would reopen the decision.

```
assert document_digest({'a': 1, 'b': 2}) == document_digest({'b': 2, 'a': 1})
```

- [ ] Repeat the targeted checks. Expect passing results with the existing security and test settings. Run `git diff --check` and stage only the files for this change.
- [ ] Commit with `git commit -m "Review CodeQL alerts 38–40"`. Complete independent specification and quality reviews.
- [ ] Reconfirm the three alert numbers, paths and branch. Change status only for individually verified false positives with explicit operator approval. Leave other alerts open. Do not disable scanning.
