"""Every provider call on a public role goes through the seam. These are
source-text invariants: a direct provider call reintroduced anywhere here
would silently bypass the flag AND would AccessDeny after the one-way gate
(spec step 4) with nothing surfacing it.
"""

from src.core import grants
from src.services import grant_reconciliation


def test_reconciliation_checks_the_assignment_through_the_seam():
    text = open(grant_reconciliation.__file__).read()

    assert "execute_check_role_assignment" in text
    assert "provider.check_role_assignment(" not in text


def test_reconciliation_expiry_revokes_through_the_seam():
    text = open(grant_reconciliation.__file__).read()

    assert "execute_revoke_role" in text
    assert "provider.revoke_role(" not in text


def test_manual_revocation_revokes_through_the_seam():
    text = open(grants.__file__).read()

    assert "execute_revoke_role" in text
    assert "get_provider(cloud_provider).revoke_role(" not in text
