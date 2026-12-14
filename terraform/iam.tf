resource "google_service_account" "sentinel_runtime" {
  account_id   = "cloudcastle-sentinel-sa"
  display_name = "CloudCastle Sentinel ADK Runtime Service Account"
  description  = "Least-privilege runtime identity for CloudCastle Sentinel multi-agent CSOC."
  project      = var.project_id

  depends_on = [google_project_service.enabled_apis]
}

locals {
  runtime_roles = toset([
    "roles/aiplatform.user",
    "roles/cloudtrace.agent",
    "roles/dlp.user",
    "roles/logging.logWriter",
    "roles/monitoring.metricWriter",
    "roles/cloudsql.client",
  ])
}

resource "google_project_iam_member" "sentinel_runtime_roles" {
  for_each = local.runtime_roles
  project  = var.project_id
  role     = each.value
  member   = "serviceAccount:${google_service_account.sentinel_runtime.email}"
}
