# Review of the 43 reported CodeQL alerts

This review covers the supplied alert list. The changes below have local
regression coverage. A fresh CodeQL run on the changed commit is still
needed to confirm which alerts clear. No alerts were suppressed or dismissed
in the original review of alerts 1–43.

| Alerts | Change |
| --- | --- |
| 1 | The read-only web guard parses index.html with DOMParser and inspects inline script elements. |
| 2–10 | Tests match quoted service principals, delimited host fields and complete Slack URL tokens. |
| 11–21 | The reported operator, sandbox, evidence and follow-up logs omit request identifiers, sender fields and payload text. Handlers still receive the original values. |
| 22–29, 32–36 | Credential lifecycle diagnostics use event names and counts. The protected audit records retain their identifiers. |
| 30–31 | Provisioning output summarizes trust scope, including the account-root warning. Review target and trusted identity arguments privately before applying. The actual trust policy still uses those arguments. |
| 37 | Registration returns a fixed invalid_redirect_uri description on validation errors and keeps HTTP 400. |
| 41–42 | Jira references split at the separator before checking ASCII project and number fields. The Terraform test reads the quoted log group name in one pass. |
| 43 | The demo dialog builds nodes and appends text for field values, request details and history. |

## Manual review of retained SHA-256 uses

All three are false positives for the password-hashing rule in the reviewed
paths. Keep the existing formats. This is a local assessment and the alerts
may recur. `tests/security/test_digest_contracts.py` checks compatibility
with synthetic inputs. It cannot establish the origin of deployed records
or verify production KMS configuration.

* **38 — Generated credential verification.** `src/api/keys.py` mints API
  keys, `src/api/oauth/tokens.py` mints access tokens, refresh tokens and
  authorization codes, and `src/api/scim/tokens.py` mints SCIM tokens.
  Each issuer uses `secrets.token_urlsafe(32)` and a separate
  `secrets.token_hex(16)` salt. The shared `hash_secret` returns a hex
  SHA-256 digest of decoded salt bytes followed by the UTF-8 secret.
  `verify_secret` compares the candidate with the stored digest using
  `hmac.compare_digest`. The helper accepts arbitrary strings, so the
  assessment depends on the issuers. Reopen if an issuer changes its
  randomness source or size, imports credentials of unknown origin or
  accepts human-selected secrets. Passwords require a dedicated password
  hashing scheme.
* **39 — Policy provenance.** In `src/security/policy_authority.py`,
  `document_digest` normalizes DynamoDB Decimal values and hashes compact,
  sorted-key JSON for `content_sha256`. The tests pin the same identity
  across key order and numeric representation changes. This fingerprint
  alone cannot authenticate the author. Reopen if serialization, number
  handling or the use of provenance as evidence changes.
* **40 — Signed request binding.** In `src/security/web_ingress.py`,
  `bind_request` hashes the body bytes after transport decoding and the
  UTF-8 raw query string. `WebAssertionSigner` includes both fields in
  the KMS-signed payload. `WebAssertionVerifier` verifies the signature
  before comparing both fields with recomputed digests. The tests pin
  body whitespace, repeated query parameters and their encoding. These
  digests provide no confidentiality or independent authentication.
  Reopen if transport decoding, query normalization, signature coverage
  or verification order changes.

## Follow-up review of alerts 46–49

* **46 — Web submission replay.** Dismissed as a false positive for
  password hashing. `src/app_identity_boundary.py:1592` fingerprints the
  validated request body with SHA-256. After checking the actor,
  `src/security/github_email_submit.py:608` compares that fingerprint with
  the stored submission on replay. `tests/security/test_web_github_submit.py:247–264`
  verifies that identical requests return HTTP 200 with the same request
  ID and that changing the body under the same key returns HTTP 409.
* **47 — Azure lane trust policy.** The role test in
  `tests/terraform/test_azure_lane_terraform.py` matches the entire
  principal assignment, including the quoted Lambda service name.
  A hostname with an extra prefix or suffix fails the assertion.
* **48–49 — Unsupported GitHub follow-up.** Both operator checks and the
  worker in `src/security/github_followup.py` retain the warning event
  and omit the intent ID. `tests/security/test_github_followup_teams.py`
  checks the three warnings and the absence of the ID for both refusal paths.
