mock_provider "aws" {
  mock_data "aws_iam_outbound_web_identity_federation" {
    defaults = { issuer_identifier = "https://existing.tokens.sts.global.api.aws" }
  }
  mock_resource "aws_iam_outbound_web_identity_federation" {
    defaults = { issuer_identifier = "https://new.tokens.sts.global.api.aws" }
  }
}

mock_provider "azuread" {
  mock_data "azuread_application" {
    defaults = {
      id               = "/applications/33333333-3333-3333-3333-333333333333"
      sign_in_audience = "AzureADMyOrg"
    }
  }
  mock_resource "azuread_application_registration" {
    defaults = {
      id        = "/applications/44444444-4444-4444-4444-444444444444"
      client_id = "55555555-5555-5555-5555-555555555555"
    }
  }
}

variables {
  lane_role_arn = "arn:aws:iam::123456789012:role/cloud-jit-azure-lane-role"
  tenant_id     = "11111111-1111-1111-1111-111111111111"
  user_domain   = "members.example.com"
}

run "reuse_account_and_application" {
  command = plan
  variables {
    existing_client_id = "22222222-2222-2222-2222-222222222222"
  }
  assert {
    condition = (
      length(aws_iam_outbound_web_identity_federation.account) == 0 &&
      length(azuread_application_registration.lane) == 0 &&
      length(azuread_service_principal.lane) == 0 &&
      azuread_application_federated_identity_credential.lane.application_id == data.azuread_application.existing[0].id &&
      azuread_application_federated_identity_credential.lane.subject == var.lane_role_arn &&
      azuread_application_federated_identity_credential.lane.issuer == "https://existing.tokens.sts.global.api.aws" &&
      one(azuread_application_federated_identity_credential.lane.audiences) == "api://AzureADTokenExchange" &&
      output.azure_tenant == { tenant_id = var.tenant_id, client_id = var.existing_client_id, user_domain = var.user_domain }
    )
    error_message = "Reuse must bind only the lane role to the existing account issuer and return the platform inputs."
  }
}

run "reject_session_subject" {
  command = plan
  variables {
    lane_role_arn = "arn:aws:sts::123456789012:assumed-role/cloud-jit-azure-lane-role/session"
  }
  expect_failures = [var.lane_role_arn]
}

run "create_registration" {
  command = plan
  variables {
    create_account_issuer = true
  }
  assert {
    condition = (
      length(aws_iam_outbound_web_identity_federation.account) == 1 &&
      length(data.aws_iam_outbound_web_identity_federation.existing) == 0 &&
      azuread_application_registration.lane[0].sign_in_audience == "AzureADMyOrg" &&
      length(azuread_service_principal.lane) == 1
    )
    error_message = "Only explicit issuer creation should manage the account issuer alongside the new single-tenant app."
  }
}
