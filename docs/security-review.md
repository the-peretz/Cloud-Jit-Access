# Review of the 43 reported CodeQL alerts

This review covers the supplied alert list. The changes below have local
regression coverage. A fresh CodeQL run on the changed commit is still
needed to confirm which alerts clear. No alerts were suppressed or dismissed.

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

* **38** — In `src/api/keys.py`, API keys and OAuth credentials use a
  32-byte random secret, a per-credential 16-byte random salt and a
  constant-time digest comparison. Preserve the existing verifier and
  stored records. Never reuse this format for human-selected passwords.
* **39** — In `src/security/policy_authority.py`, the digest identifies a
  canonical policy document across storage and retrieval. Changing it
  would invalidate existing provenance comparisons.
* **40** — In `src/security/web_ingress.py`, body and query digests bind
  the request to a signed assertion. Signer and verifier must agree on
  the bytes. The digest alone provides no authentication or confidentiality.

These three findings may recur. Revisit the decision if credential sources,
document serialization or the signed assertion format change.
