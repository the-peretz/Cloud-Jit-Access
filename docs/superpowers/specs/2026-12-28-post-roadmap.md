# Post-merge maintenance

1. Verify the three reported SHA-256 uses against the current data contracts. Preserve existing credentials, policy identifiers and assertions. python -m pytest -q tests/security/test_digest_contracts.py tests/security/test_policy_authority.py tests/security/test_web_ingress.py tests/api/test_keys.py

2. Keep the repository pages as the source of truth. Publish native Wiki links pointing to the merged guides on main. python -m pytest -q tests/test_distribution_docs.py tests/test_public_export.py

3. Retain the browser-only dashboard, synthetic data and existing walkthrough. Add simulations for new controls without contacting providers. cd web && npx playwright test public-demo.spec.ts --workers=1 --retries=0

4. Combine the exact changes from PRs 24–32 into one reviewed dependency stack on top of current main. Preserve CI protections, Terraform ownership and all supported runtimes. terraform -chdir=infrastructure/vendors/oci init -backend=false -lockfile=readonly && terraform -chdir=infrastructure/vendors/oci validate

Keep the original private project untouched. No live provider tests, cloud changes or release publication. Verify the independent Wiki and Pages remotes and submit source changes through a protected pull request.
