import pytest


def _item(provider_id, display_name, family, group=None, group_label=None):
    return {
        "id": provider_id,
        "display_name": display_name,
        "family": family,
        "group": group,
        "group_label": group_label,
    }


@pytest.mark.parametrize("aws_gov_flag_state", ["never_enabled", "killed"], indirect=True)
def test_enabled_only_by_default_flag_off(make_client, aws_gov_flag_state):
    response = make_client().get("/v1/providers")
    assert response.status_code == 200
    assert response.json() == {
        "items": [
            _item("tencent", "Tencent Cloud", "tencent"),
            _item("alicloud", "Alicloud", "alicloud"),
            _item("aws", "AWS", "aws"),
        ]
    }


@pytest.mark.parametrize("aws_gov_flag_state", ["on"], indirect=True)
def test_flag_on_includes_aws_gov(make_client, aws_gov_flag_state):
    response = make_client().get("/v1/providers")
    assert response.status_code == 200
    assert response.json() == {
        "items": [
            _item("tencent", "Tencent Cloud", "tencent"),
            _item("alicloud", "Alicloud", "alicloud"),
            _item("aws", "AWS", "aws"),
            _item("aws-gov", "AWS GovCloud", "aws"),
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
            _item("tencent", "Tencent Cloud", "tencent"),
            _item("alicloud", "Alicloud", "alicloud"),
            _item("aws", "AWS", "aws"),
            _item("aws-gov", "AWS GovCloud", "aws"),
            _item("oci", "Oracle Cloud", "oci"),
            _item("gcp", "Google Cloud", "gcp"),
            _item("azure-primary", "Azure · Primary", "azure", "Azure", "Primary"),
            _item("azure-dev", "Azure · Dev", "azure", "Azure", "Dev"),
            _item("azure-research", "Azure · Research", "azure", "Azure", "Research"),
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
