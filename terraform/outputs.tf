output "service_account_email" {
  description = "Least-privilege runtime service account email for CloudCastle Sentinel."
  value       = google_service_account.sentinel_runtime.email
}

output "cloud_run_service_uri" {
  description = "Deployed Cloud Run service URL."
  value       = google_cloud_run_v2_service.sentinel_agent.uri
}

output "artifact_registry_repository" {
  description = "Artifact Registry Docker repository URI."
  value       = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.sentinel_images.repository_id}"
}

output "gemini_api_key_secret_name" {
  description = "Secret Manager resource ID for the Gemini API key."
  value       = google_secret_manager_secret.gemini_api_key.id
}

output "session_store_connection_name" {
  description = "Cloud SQL instance connection name for persistent ADK sessions."
  value       = google_sql_database_instance.session_store.connection_name
}
