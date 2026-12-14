resource "google_logging_metric" "hitl_approval_pauses" {
  name        = "cloudcastle_sentinel_hitl_pauses_${var.environment}"
  description = "Counts high-stakes containment tool calls paused for human-in-the-loop approval."
  filter      = "jsonPayload.fields.event_type=\"hitl_approval_requested\""

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_logging_metric" "guardrail_blocks" {
  name        = "cloudcastle_sentinel_guardrail_blocks_${var.environment}"
  description = "Counts prompt-injection or policy guardrail blocks triggered by the SecurityPlugin."
  filter      = "jsonPayload.fields.event_type=\"guardrail_blocked\""

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }

  depends_on = [google_project_service.enabled_apis]
}
