import pytest


@pytest.mark.parametrize("aws_gov_flag_state", ["never_enabled", "killed"], indirect=True)
def test_enabled_only_by_default_flag_off(make_client, aws_gov_flag_state):
    response = make_client().get("/v1/providers")
    assert response.status_code == 200
    assert response.json() == {
        "items": [
            {"id": "tencent", "display_name": "Tencent Cloud", "family": "tencent"},
            {"id": "alicloud", "display_name": "Alicloud", "family": "alicloud"},
            {"id": "aws", "display_name": "AWS", "family": "aws"},
        ]
    }


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_flag_on_includes_aws_gov(make_client, aws_gov_flag_state):
    response = make_client().get("/v1/providers")
    assert response.status_code == 200
    assert response.json() == {
        "items": [
            {"id": "tencent", "display_name": "Tencent Cloud", "family": "tencent"},
            {"id": "alicloud", "display_name": "Alicloud", "family": "alicloud"},
            {"id": "aws", "display_name": "AWS", "family": "aws"},
            {"id": "aws-gov", "display_name": "AWS GovCloud", "family": "aws"},
        ]
    }


@pytest.mark.parametrize("aws_gov_flag_state", ["on", "never_enabled", "killed"], indirect=True)
def test_scope_all_requires_admin(make_client, aws_gov_flag_state):
    denied = make_client(actor_type="oauth_user", first_party=True).get("/v1/providers?scope=all")
    assert denied.status_code == 403
    assert denied.json()["code"] == "not_authorized"
    assert denied.json()["message"] == "Administrator privileges are required"
    response = make_client(actor_type="oauth_user", first_party=True, is_admin=True).get("/v1/providers?scope=all")
    assert response.status_code == 200
    assert response.json() == {
        "items": [
            {"id": "tencent", "display_name": "Tencent Cloud", "family": "tencent"},
            {"id": "alicloud", "display_name": "Alicloud", "family": "alicloud"},
            {"id": "aws", "display_name": "AWS", "family": "aws"},
            {"id": "aws-gov", "display_name": "AWS GovCloud", "family": "aws"},
            {"id": "oci", "display_name": "Oracle Cloud", "family": "oci"},
            {"id": "gcp", "display_name": "Google Cloud", "family": "gcp"},
        ]
    }


def test_unknown_scope_is_422(make_client):
    response = make_client().get("/v1/providers?scope=bogus")
    assert response.status_code == 422
    assert response.json()["code"] == "invalid_filter"


def test_unauthenticated_is_401(make_client):
    assert make_client(unauthenticated=True).get("/v1/providers").status_code == 401


def test_github_is_not_listed(make_client):
    admin_response = make_client(actor_type="oauth_user", first_party=True, is_admin=True).get(
        "/v1/providers?scope=all"
    )
    assert "github" not in {item["id"] for item in admin_response.json()["items"]}
