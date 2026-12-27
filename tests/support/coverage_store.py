"""In-memory stand-in for the two DynamoDB reads src.core.grant_coverage makes.

``query`` mimics query_requests_by_status_created_after (status partition,
``created_at > bound``, newest first, offset cursor); ``get`` mimics
get_access_request. ``index_view`` lets a test make the GSI disagree with the
table, which moto cannot do (its GSIs are always consistent).
"""

from datetime import datetime, timedelta, timezone

from src.models.request import AccessRequest

NOW = datetime(2026, 10, 1, 12, 0, tzinfo=timezone.utc)
EMAIL = "joel@acme.example"
ACCOUNT = "900000001003"
PERMISSION = "DevAdministratorAccess"
PRINCIPAL = "906715b2a4-principal"
PERMISSION_SET = "arn:aws:sso:::permissionSet/ssoins-1/ps-devadmin"


def grant_row(
    request_id,
    *,
    expires_in,
    status="approved",
    email=EMAIL,
    account_id=ACCOUNT,
    permission=PERMISSION,
    cloud_provider="aws",
    principal=PRINCIPAL,
    permission_set=PERMISSION_SET,
    scheduled=True,
    grant_kind=None,
    created_ago=timedelta(hours=1),
    now=NOW,
):
    return AccessRequest(
        request_id=request_id,
        user_email=email,
        slack_user_id="U0JOEL",
        account_id=account_id,
        cloud_provider=cloud_provider,
        permission=permission,
        justification="j",
        status=status,
        created_at=(now - created_ago).isoformat(),
        expires_at=(now + expires_in).replace(microsecond=0).isoformat() if expires_in is not None else None,
        scheduler_arn=(
            f"arn:aws:scheduler:us-east-1:900000001001:schedule/cloud-access/revoke-{request_id}" if scheduled else None
        ),
        scheduler_name=f"revoke-{request_id}" if scheduled else None,
        provider_principal_id=principal,
        provider_permission_id=permission_set,
        grant_kind=grant_kind,
    )


class CoverageStore:
    def __init__(self, *rows):
        self.rows = {row.request_id: row for row in rows}
        self.index_view = {}
        self.queries = []
        self.reads = []

    def query(self, status, created_after_iso, *, limit, start_key=None):
        self.queries.append((status, created_after_iso, limit, start_key))
        visible = [self.index_view.get(rid, row) for rid, row in self.rows.items()]
        matches = sorted(
            (row for row in visible if row.status == status and row.created_at > created_after_iso),
            key=lambda row: row.created_at,
            reverse=True,
        )
        offset = start_key["offset"] if start_key else 0
        page = matches[offset : offset + limit]
        cursor = {"offset": offset + limit} if offset + limit < len(matches) else None
        return page, cursor

    def get(self, request_id, *, consistent=False):
        self.reads.append((request_id, consistent))
        return self.rows.get(request_id)
