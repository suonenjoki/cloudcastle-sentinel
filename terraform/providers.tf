terraform {
  required_version = ">= 1.6.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }

  # Production deployments should configure a GCS remote state backend:
  # backend "gcs" {
  #   bucket = "nk-citadel-terraform-state"
  #   prefix = "cloudcastle-sentinel/prod"
  # }
}

provider "google" {
  project = var.project_id
  region  = var.region
}
