# Secret Manager shells only — secret payloads are NEVER stored in Terraform state or Git.
# Operators populate secret versions out-of-band via `gcloud secrets versions add`.

resource "google_secret_manager_secret" "gemini_api_key" {
  secret_id = var.gemini_api_key_secret_id
  project   = var.project_id
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_secret_manager_secret" "siem_webhook_token" {
  secret_id = var.siem_webhook_secret_id
  project   = var.project_id
  labels    = local.common_labels

  replication {
    auto {}
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_secret_manager_secret_iam_member" "gemini_api_key_accessor" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.gemini_api_key.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.sentinel_runtime.email}"
}

resource "google_secret_manager_secret_iam_member" "siem_webhook_accessor" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.siem_webhook_token.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.sentinel_runtime.email}"
}
