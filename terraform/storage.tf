resource "google_artifact_registry_repository" "sentinel_images" {
  location      = var.region
  repository_id = "cloudcastle-sentinel"
  description   = "Container images for CloudCastle Sentinel ADK multi-agent service."
  format        = "DOCKER"
  labels        = local.common_labels

  depends_on = [google_project_service.enabled_apis]
}

resource "google_storage_bucket" "agent_artifacts" {
  name                        = "${var.project_id}-sentinel-artifacts-${var.environment}"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  labels                      = local.common_labels

  versioning {
    enabled = true
  }

  lifecycle_rule {
    condition {
      age = 90
    }
    action {
      type = "Delete"
    }
  }
}

resource "google_sql_database_instance" "session_store" {
  name                = "cloudcastle-sessions-${var.environment}"
  region              = var.region
  database_version    = "POSTGRES_16"
  deletion_protection = true

  settings {
    tier = "db-custom-1-3840"

    ip_configuration {
      ipv4_enabled = false
      ssl_mode     = "ENCRYPTED_ONLY"
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
    }

    user_labels = local.common_labels
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_sql_database" "adk_sessions" {
  name     = "adk_sessions"
  instance = google_sql_database_instance.session_store.name
}
