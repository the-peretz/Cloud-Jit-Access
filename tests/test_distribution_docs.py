"""Offline checks for the public help and distribution paths."""

import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
FORMS = ".github/ISSUE_TEMPLATE"
WIKI = "docs/wiki"
PR = ".github/pull_request_template.md"
HELP_PAGES = [
    "README.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "CHANGELOG.md",
    "docs/setup.md",
    f"{WIKI}/Home.md",
    f"{WIKI}/Architecture.md",
]
DOCS = HELP_PAGES + [
    str(page.relative_to(ROOT))
    for folder in (WIKI, "docs/runbooks")
    for page in sorted((ROOT / folder).glob("*.md"))
    if str(page.relative_to(ROOT)) not in HELP_PAGES
]


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "kind,fields",
    [
        ("bug", {"version", "steps", "expected", "actual"}),
        ("feature", {"problem", "proposal", "impact"}),
    ],
)
def test_issue_form(kind, fields):
    source = read(f"{FORMS}/{kind}.yml")
    form = yaml.safe_load(source)
    assert form["name"] and form["description"]
    items = {}
    for item in form["body"]:
        attrs = item["attributes"]
        if item["type"] == "markdown":
            assert attrs["value"]
            continue
        assert item["id"] not in items
        items[item["id"]] = item
        assert attrs["label"]
        assert item["type"] in {"input", "textarea", "checkboxes"}
    for key in fields:
        assert items[key]["validations"]["required"] is True
    assert items["privacy"]["attributes"]["options"][0]["required"] is True
    for term in ("SECURITY.md", "credentials", "state", "production data"):
        assert term in source


def test_reporting_paths():
    bug_form = read(f"{FORMS}/bug.yml")
    assert "SECURITY.md" in bug_form
    config = yaml.safe_load(read(f"{FORMS}/config.yml"))
    assert config["blank_issues_enabled"] is False
    links = config["contact_links"]
    assert {link["url"].split("/")[-1] for link in links} >= {"SECURITY.md", "Troubleshooting.md"}
    for link in links:
        assert link["name"] and link["about"]
        assert (ROOT / link["url"].split("/blob/main/")[1]).is_file()
    checklist = read(PR)
    assert checklist.count("- [ ]") >= 3
    for term in ("SECURITY.md", "credentials", "production data", "state", "rollback", "tests"):
        assert term in checklist


def test_boundaries():
    architecture = read(f"{WIKI}/Architecture.md")
    assert "mermaid" in architecture
    assert "sequenceDiagram" in architecture
    assert "flowchart" in architecture and "CloudFront" in architecture


def test_distribution():
    guide = read(f"{WIKI}/Distribution.md")
    for term in (
        "mermaid",
        "flowchart",
        "distribution.yml",
        "infrastructure/github",
        "DISTRIBUTION_ENABLED",
        "reviewed_sha",
        "verify-blob",
        'grep -Fx "## $version" "$notes"',
        "skopeo inspect",
        'docker://$image:$version',
        'cosign verify "${identity[@]}" "$image@$digest"',
        "refs/heads/main",
        "https://token.actions.githubusercontent.com",
        "SHA256SUMS.sigstore.json",
        "sbom.spdx.json",
        "project-$version.zip",
        "notes-$version.md",
        "ghcr.io",
        "upgrades.md",
    ):
        assert term in guide


@pytest.mark.parametrize(
    "page,terms",
    [
        ("Home", ("https://the-peretz.github.io/Cloud-Jit-Access/", "make doctor")),
        ("First-install", ("make doctor", "400,000", "vite.config.ts", "npm run build")),
        ("Request-and-review", ("Download aggregate CSV", "coverage,partial", "median_seconds", "automatic")),
        ("Policy-and-identity", ("../risk-approvals.md", "risk_approvals", "max_hours", "GitHub")),
        (
            "Operations",
            (
                "../access-reviews.md",
                "access_review_aliases",
                "flag-for-revocation",
                "POST /v1/grants/{request_id}/revoke",
                "grant_pending",
            ),
        ),
        ("Operations", ("../siem.md", "siem_destinations", "Idempotency-Key", "Secrets Manager")),
        ("Distribution", ("PRODUCTION_EVIDENCE", "report_sha256", "24 hours", "production-evidence.json")),
    ],
)
def test_wiki_operator_guidance(page, terms):
    guide = read(f"{WIKI}/{page}.md")
    for term in terms:
        assert term in guide


def test_diagnostics():
    guide = read(f"{WIKI}/Troubleshooting.md")
    for term in (
        "-lockfile=readonly",
        "terraform",
        "jit_providers",
        "SecureString",
        "slack_events_url",
        "OIDC",
        "SCIM",
        "DISTRIBUTION_ENABLED",
        "Distribution.md",
        "upgrades.md",
    ):
        assert term in guide


@pytest.mark.parametrize("path", DOCS + [PR])
def test_links_and_shell_examples(path):
    page = read(path)
    if path in HELP_PAGES:
        assert "Distribution.md" in page and "Troubleshooting.md" in page
    for url in re.findall(r"\]\(([^)]+)\)", page):
        dest = url.partition("#")[0]
        if dest and "://" not in dest:
            assert (ROOT / path).parent.joinpath(dest).exists(), url
    for script in re.findall(r"```(?:sh|bash)\n(.*?)```", page, re.S):
        subprocess.run(["bash", "-n"], input=script, text=True, check=True, timeout=5)


def test_provider_rollout_and_migration():
    guide = read("docs/wiki/Providers.md")
    variables = read("infrastructure/terraform/variables.tf")
    for flag in re.findall(r'variable "(flag_(?:provider|github_jit)_\w+)"', variables):
        if not flag.endswith("_via_worker"):
            assert flag in guide
    assert "github_organizations" in guide
    for path in DOCS:
        assert "github_installation_id" not in read(path)
    migration = read("docs/runbooks/upgrades.md")
    assert "prevent_destroy" in migration
    for resource in ("initial_authority", "initial_provenance"):
        assert f'aws_dynamodb_table_item.{resource}["github_installation"]' in migration


def test_alarm_runbooks_exist():
    for path in (ROOT / "infrastructure/terraform").glob("*.tf"):
        for relative in re.findall(r"docs/runbooks/[\w-]+\.md", path.read_text()):
            assert (ROOT / relative).is_file(), relative
