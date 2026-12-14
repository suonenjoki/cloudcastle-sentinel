variable "project_id" {
  description = "Synthetic GCP project ID hosting CloudCastle Sentinel."
  type        = string
  default     = "nk-citadel-prod-01"
}

variable "region" {
  description = "Primary GCP region for Cloud Run, Artifact Registry, and Vertex AI."
  type        = string
  default     = "us-central1"
}

variable "environment" {
  description = "Deployment environment label (dev, staging, prod)."
  type        = string
  default     = "prod"
}

variable "container_image" {
  description = "Container image URI built from the repository Dockerfile."
  type        = string
  default     = "us-central1-docker.pkg.dev/nk-citadel-prod-01/cloudcastle-sentinel/sentinel-agent:latest"
}

variable "flash_model" {
  description = "Fast-tier Gemini model used for triage, parallel recon, and execution."
  type        = string
  default     = "gemini-2.5-flash"
}

variable "pro_model" {
  description = "Deep-reasoning Gemini model used for coordination, architecture, and self-eval."
  type        = string
  default     = "gemini-2.5-pro"
}

variable "gemini_api_key_secret_id" {
  description = "Secret Manager secret ID holding the Gemini API key (value injected out-of-band)."
  type        = string
  default     = "cloudcastle-gemini-api-key"
}

variable "siem_webhook_secret_id" {
  description = "Secret Manager secret ID holding the SIEM webhook authentication token."
  type        = string
  default     = "cloudcastle-siem-webhook-token"
}
