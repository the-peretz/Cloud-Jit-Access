# ruff: noqa: F811
"""Characterisation of explicit-null vs omitted request-body fields.

FastAPI 0.151 changed how a JSON ``null`` is presented for a defaulted field
whose type does not admit ``None``. These tests pin the contract on FastAPI
0.165.2 and it must keep holding: an explicit ``null`` on such a field is a 422
(pydantic rejects it), while omitting the field takes the default. A literal
JSON ``null`` body on POST /v1/grants/{id}/revoke is likewise a 422.

Both routes below validate the body BEFORE their handler refuses with 409
``authoring_moved``, so 409 means "body accepted", 422 means "body rejected".
"""

import pytest

from tests.api.test_admin_actions import REVOKE, cores, real_audit, slack_client  # noqa: F401,F811  # fixtures
from tests.api.test_rules_router import VALID_PUT_BODY

WORKFLOW_BODY = {
    "name": "Fast-track team-dspm",
    "priority": 10,
    "conditions": {"requester_group_ids": ["11111111-1111-4111-8111-111111111111"]},
    "action": {"auto_approve": True},
}


@pytest.fixture
def admin(make_client):
    return make_client(email="admin@acme.example", is_admin=True, actor_type="oauth_user", first_party=True)


def _rules_body(*, rule=None, principal=None):
    body = {**VALID_PUT_BODY, "rules": [dict(VALID_PUT_BODY["rules"][0])]}
    if rule:
        body["rules"][0].update(rule)
    if principal:
        body["rules"][0]["principal"] = {**body["rules"][0]["principal"], **principal}
    return body


class TestRulesPut:
    def test_baseline_valid_body_reaches_the_handler(self, admin):
        assert admin.put("/v1/rules", json=VALID_PUT_BODY).status_code == 409

    def test_rules_enabled_explicit_null_is_422(self, admin):
        assert admin.put("/v1/rules", json=_rules_body(rule={"enabled": None})).status_code == 422

    def test_rules_enabled_omitted_takes_the_default(self, admin):
        body = _rules_body()
        del body["rules"][0]["enabled"]
        assert admin.put("/v1/rules", json=body).status_code == 409

    @pytest.mark.parametrize("field", ["everyone", "groups", "users"])
    def test_rules_principal_field_explicit_null_is_422(self, admin, field):
        assert admin.put("/v1/rules", json=_rules_body(principal={field: None})).status_code == 422

    @pytest.mark.parametrize("field", ["everyone", "groups", "users"])
    def test_rules_principal_field_omitted_takes_the_default(self, admin, field):
        body = _rules_body()
        del body["rules"][0]["principal"][field]
        assert admin.put("/v1/rules", json=body).status_code == 409


class TestWorkflowsCreate:
    def test_baseline_valid_body_reaches_the_handler(self, admin):
        assert admin.post("/v1/workflows", json=WORKFLOW_BODY).status_code == 409

    def test_workflows_enabled_explicit_null_is_422(self, admin):
        assert admin.post("/v1/workflows", json={**WORKFLOW_BODY, "enabled": None}).status_code == 422

    def test_workflows_enabled_omitted_takes_the_default(self, admin):
        assert admin.post("/v1/workflows", json=WORKFLOW_BODY).status_code == 409


class TestRevokeDefaultedBody:
    """``post_revoke(body: RevokeBody = RevokeBody())`` is the one endpoint with
    a defaulted body parameter (the case 0.148 and 0.151 changed)."""

    def test_json_null_body_is_422(self, make_client, cores, real_audit):
        # FastAPI 0.151: JSON null is distinguished from an omitted body.
        client = make_client(email="admin@acme.example", is_admin=True)
        response = client.post(REVOKE, content="null", headers={"content-type": "application/json"})
        assert response.status_code == 422, response.text
        assert response.json()["code"] == "invalid_request"
        cores["revoke"].assert_not_called()

    def test_empty_object_body_is_accepted(self, make_client, cores, real_audit):
        assert make_client(email="admin@acme.example", is_admin=True).post(REVOKE, json={}).status_code == 200

    def test_omitted_body_is_accepted(self, make_client, cores, real_audit):
        assert make_client(email="admin@acme.example", is_admin=True).post(REVOKE).status_code == 200

    def test_reason_explicit_null_is_accepted(self, make_client, cores, real_audit):
        response = make_client(email="admin@acme.example", is_admin=True).post(REVOKE, json={"reason": None})
        assert response.status_code == 200
        assert cores["revoke"].call_args.kwargs["reason"] is None
