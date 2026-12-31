"""Azure removal goes by the tenant user name, so coverage does too."""

from datetime import timedelta
from unittest.mock import patch

import pytest

from src.core import azure, grant_coverage
from tests.support.coverage_store import NOW, CoverageStore, grant_row


@pytest.fixture(autouse=True)
def two_source_domains(monkeypatch):
    monkeypatch.setattr(azure, "SOURCE_EMAIL_DOMAINS", ("a.example", "b.example"))


def _row(request_id, email, cloud, hours, status="approved"):
    return grant_row(
        request_id,
        expires_in=timedelta(hours=hours),
        email=email,
        cloud_provider=cloud,
        principal=email.lower(),
        status=status,
    )


def _coverage(row, other):
    data = CoverageStore(row, other)
    with (
        patch.object(grant_coverage, "query_requests_by_status_created_after", side_effect=data.query),
        patch.object(grant_coverage, "get_access_request", side_effect=data.get),
    ):
        return grant_coverage.classify_coverage(
            request_id=row.request_id,
            user_email=row.user_email,
            account_id=row.account_id,
            permission=row.permission,
            cloud_provider=row.cloud_provider,
            expires_at=row.expires_at,
            provider_principal_id=row.provider_principal_id,
            provider_permission_id=row.provider_permission_id,
            now=NOW,
        ).kind


@pytest.mark.parametrize(
    "cloud, kind", [("azure-primary", "covered"), ("azure-dev", "covered"), ("tencent", "uncovered")]
)
def test_a_later_grant_under_the_same_tenant_user_name_covers(cloud, kind):
    earlier = _row("earlier", "Sam@a.example", cloud, 0)

    assert _coverage(earlier, _row("later", "sam@b.example", cloud, 5)) == kind


def test_a_different_tenant_user_name_does_not_cover():
    earlier = _row("earlier", "sam@a.example", "azure-primary", 0)

    assert _coverage(earlier, _row("later", "sam.lee@a.example", "azure-primary", 5)) == "uncovered"


def test_a_grant_still_being_made_under_the_same_tenant_user_name_is_found():
    failed = _row("failed", "sam@a.example", "azure-primary", 1, status="failed")
    pending = _row("pending", "sam@b.example", "azure-primary", 5, status="grant_pending")

    with patch.object(
        grant_coverage,
        "query_requests_by_status",
        side_effect=lambda status, **_: ([pending] if status == "grant_pending" else [], None),
    ):
        assert grant_coverage.transient_identical_sibling(failed) == pending
