terraform {
  backend "s3" { encrypt = true }
  required_version = ">= 1.9"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 8.12"
    }
  }
}
variable "project_id" { type = string }
variable "aws_account_id" {
  type = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.aws_account_id))
    error_message = "Supply the hosting account ID."
  }
}
variable "lane_role_id" {
  type = string
  validation {
    condition     = can(regex("^AROA[A-Z0-9]{17}$", var.lane_role_id))
    error_message = "Use the gcp_lane_role_unique_id output from the platform."
  }
}
resource "google_service_account" "executor" {
  project    = var.project_id
  account_id = "cloud-jit-executor"
}
resource "google_iam_workload_identity_pool" "executor" {
  project                   = var.project_id
  workload_identity_pool_id = "cloud-jit-executor"
}
resource "google_iam_workload_identity_pool_provider" "aws" {
  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.executor.workload_identity_pool_id
  workload_identity_pool_provider_id = "aws-lane"
  aws { account_id = var.aws_account_id }
  attribute_mapping = {
    "google.subject"    = "assertion.userid"
    "attribute.role_id" = "assertion.userid.extract('{role_id}:')"
  }
  attribute_condition = "assertion.arn.startsWith('arn:aws:sts::${var.aws_account_id}:assumed-role/') && assertion.userid.startsWith('${var.lane_role_id}:')"
}
resource "google_service_account_iam_member" "executor" {
  service_account_id = google_service_account.executor.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.executor.name}/attribute.role_id/${var.lane_role_id}"
  depends_on         = [google_iam_workload_identity_pool_provider.aws]
}
output "gcp_wif_audience" {
  value = "//iam.googleapis.com/${google_iam_workload_identity_pool_provider.aws.name}"
}
output "gcp_service_account_email" { value = google_service_account.executor.email }
