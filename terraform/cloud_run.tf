resource "google_cloud_run_v2_service" "sentinel_agent" {
  name     = "cloudcastle-sentinel-${var.environment}"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
  labels   = local.common_labels

  template {
    service_account = google_service_account.sentinel_runtime.email
    timeout         = "300s"

    scaling {
      min_instance_count = 1
      max_instance_count = 10
    }

    containers {
      image = var.container_image

      ports {
        container_port = 8080
      }

      env {
        name  = "CLOUDCASTLE_ENV"
        value = var.environment
      }
      env {
        name  = "CLOUDCASTLE_GCP_PROJECT_ID"
        value = var.project_id
      }
      env {
        name  = "CLOUDCASTLE_GCP_LOCATION"
        value = var.region
      }
      env {
        name  = "CLOUDCASTLE_FLASH_MODEL"
        value = var.flash_model
      }
      env {
        name  = "CLOUDCASTLE_PRO_MODEL"
        value = var.pro_model
      }
      env {
        name  = "CLOUDCASTLE_SECRET_BACKEND"
        value = "gcp_secret_manager"
      }
      env {
        name  = "CLOUDCASTLE_ENABLE_CLOUD_DLP"
        value = "true"
      }
      env {
        name  = "CLOUDCASTLE_OTEL_EXPORTER"
        value = "gcp_trace"
      }
      env {
        name = "GOOGLE_API_KEY"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.gemini_api_key.secret_id
            version = "latest"
          }
        }
      }

      resources {
        limits = {
          cpu    = "2"
          memory = "2Gi"
        }
      }
    }
  }

  depends_on = [
    google_project_service.enabled_apis,
    google_secret_manager_secret_iam_member.gemini_api_key_accessor,
  ]
}
