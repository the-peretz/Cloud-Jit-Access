"""POST /v1/requests carries an optional duration_hours.

The edge validator rejects a structurally impossible value (422). The
ROLE-relative ceiling is checked in core and surfaces as a 422 (PolicyViolation
maps to 422 via src.api.errors.ERROR_STATUS) -- deliberately not at the
Pydantic edge, which would need a DynamoDB read inside a validation layer,
unpatchable per-test and unrelated to input shape. Same split policies.py
already makes for scim-id shape vs directory membership.

Uses the shared ``make_client`` fixture and idioms from
tests/api/conftest.py / tests/api/test_write_requests.py (Ruling 21: there is
no ``admin_principal`` fixture; ``make_client`` is requested and called with
kwargs).
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from src.core.errors import PolicyViolation

BODY = {
    "provider": "aws",
    "account_id": "123456789012",
    "role": "ReadOnly",
    "justification": "investigating alert 4821",
}


def _access_request(**overrides):
    """A MagicMock standing in for the AccessRequest create_request returns.

    Mirrors tests/api/test_write_requests.py::_access_request exactly -- this
    file is not a conftest, so pytest does not share that file's local
    fixtures, and Ruling 21 says to mirror its idioms rather than invent a
    parallel double shape.
    """
    defaults = dict(
        request_id="r-1",
        status="pending",
        source="web",
        user_email="alexm@acme.example",
        cloud_provider="aws",
        permission="ReadOnly",
    )
    defaults.update(overrides)
    mock = MagicMock()
    for key, value in defaults.items():
        setattr(mock, key, value)
    return mock


@pytest.fixture
def core_create():
    with patch("src.api.routers.write_requests.create_request") as mock:
        mock.return_value = _access_request()
        yield mock


@pytest.fixture
def real_audit():
    """Exercise the REAL src.core.audit.emit, stubbing only its DynamoDB write."""
    with patch("src.core.audit.put_audit_event") as mock:
        yield mock


@pytest.fixture(autouse=True)
def slack_client():
    with patch("src.api.routers.write_requests.get_slack_client") as mock:
        yield mock


class TestTheEdgeValidator:
    def test_a_zero_duration_is_a_422(self, make_client, core_create):
        client = make_client(email="alexm@acme.example", is_admin=False)

        response = client.post(
            "/v1/requests",
            json={**BODY, "duration_hours": 0},
            headers={"Idempotency-Key": "k-1"},
        )

        assert response.status_code == 422
        # The Pydantic-edge code, distinct from the core-ceiling "policy_violation"
        # code below -- the two 422s are deliberately distinguishable so a bug
        # that let a 0 leak into core cannot masquerade as the edge validator.
        assert response.json()["code"] == "invalid_request"
        core_create.assert_not_called()

    def test_a_negative_duration_is_a_422(self, make_client, core_create):
        client = make_client(email="alexm@acme.example", is_admin=False)

        response = client.post(
            "/v1/requests",
            json={**BODY, "duration_hours": -4},
            headers={"Idempotency-Key": "k-2"},
        )

        assert response.status_code == 422
        assert response.json()["code"] == "invalid_request"
        core_create.assert_not_called()

    def test_an_absent_duration_is_accepted(self, make_client, core_create, real_audit):
        """Every existing client omits the field entirely. A required field or
        a non-None default here would change what every shipped caller's
        payload MEANS."""
        client = make_client(email="alexm@acme.example", is_admin=False)

        response = client.post(
            "/v1/requests",
            json=BODY,
            headers={"Idempotency-Key": "k-3"},
        )

        assert response.status_code == 201
        assert core_create.call_args.kwargs["requested_duration_hours"] is None


class TestForwarding:
    def test_the_duration_reaches_core(self, make_client, core_create, real_audit):
        client = make_client(email="alexm@acme.example", is_admin=False)

        client.post(
            "/v1/requests",
            json={**BODY, "duration_hours": 12},
            headers={"Idempotency-Key": "k-4"},
        )

        assert core_create.call_args.kwargs["requested_duration_hours"] == 12


class TestTheRoleCeilingIsA422:
    def test_an_over_ask_is_a_422_not_a_500(self, make_client, core_create, real_audit):
        """core raises the structured PolicyViolation (converted from
        RoleCatalogValidationError); the router must map it to the existing
        CoreError handling (422 for policy_violation), never let it surface
        as an unhandled 500."""
        core_create.side_effect = PolicyViolation("requested duration exceeds this permission's maximum of 8 hours")
        client = make_client(email="alexm@acme.example", is_admin=False)

        response = client.post(
            "/v1/requests",
            json={**BODY, "duration_hours": 24},
            headers={"Idempotency-Key": "k-5"},
        )

        assert response.status_code == 422
        payload = response.json()
        assert payload["code"] == "policy_violation"
        assert "8" in payload["message"]
        # Discriminates this test from the router's pre-existing CoreError
        # mapping alone (which would pass identically if Step 4's core check
        # were entirely reverted): the duration genuinely reached core.
        assert core_create.call_args.kwargs["requested_duration_hours"] == 24


class TestIdempotencyKeyStaysReusableAfterAnOverAsk:
    def test_the_same_key_retried_with_a_valid_duration_succeeds(self, make_client, core_create, real_audit):
        """Task 9's design headline: an over-ask costs NO durable write, so the
        Idempotency-Key is never consumed by the rejected attempt and stays
        reusable for a corrected retry. Confirmed by the Task 9 reviewer's
        probe (0 rows stored after the over-ask, 1 row after the corrected
        retry with the SAME key) but previously unpinned -- every shipped
        duration test uses a distinct key per request.

        This pins the ROUTER half of that design: a reused Idempotency-Key is
        forwarded to core unchanged rather than the router silently minting a
        fresh one on retry. The "zero durable rows on the rejected attempt"
        half is core's own contract (create_request's idempotency dedupe) and
        was verified directly by the Task 9 review's probe, not re-verified
        here -- core is mocked in this file, per its module docstring.
        """
        core_create.side_effect = [
            PolicyViolation("requested duration exceeds this permission's maximum of 8 hours"),
            _access_request(),
        ]
        client = make_client(email="alexm@acme.example", is_admin=False)

        first = client.post(
            "/v1/requests",
            json={**BODY, "duration_hours": 24},
            headers={"Idempotency-Key": "k-reuse"},
        )
        assert first.status_code == 422
        assert first.json()["code"] == "policy_violation"

        second = client.post(
            "/v1/requests",
            json={**BODY, "duration_hours": 4},
            headers={"Idempotency-Key": "k-reuse"},
        )
        assert second.status_code == 201

        assert core_create.call_count == 2
        # Both calls carried the SAME token -- the router never rewrote or
        # refused a reused key; if it had minted a fresh one on retry, this
        # set would have more than one element.
        assert {c.kwargs["idempotency_token"] for c in core_create.call_args_list} == {"k-reuse"}
        assert core_create.call_args_list[0].kwargs["requested_duration_hours"] == 24
        assert core_create.call_args_list[1].kwargs["requested_duration_hours"] == 4
