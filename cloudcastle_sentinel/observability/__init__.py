"""Observability: structured JSON logging, intent-vs-outcome, OTel tracing, PII redaction."""

from cloudcastle_sentinel.observability.logging_setup import (
    IntentOutcomeLogger,
    IntentOutcomeRecord,
    PiiSafeJsonFormatter,
    configure_structured_logging,
    log_structured_event,
)
from cloudcastle_sentinel.observability.pii_redactor import (
    DEFAULT_PII_REDACTOR,
    CloudDlpRedactor,
    PiiRedactor,
    RedactionReport,
)
from cloudcastle_sentinel.observability.tracing import (
    SentinelObservabilityPlugin,
    TracingBundle,
    configure_tracing,
)

__all__ = [
    "CloudDlpRedactor",
    "DEFAULT_PII_REDACTOR",
    "IntentOutcomeLogger",
    "IntentOutcomeRecord",
    "PiiRedactor",
    "PiiSafeJsonFormatter",
    "RedactionReport",
    "SentinelObservabilityPlugin",
    "TracingBundle",
    "configure_structured_logging",
    "configure_tracing",
    "log_structured_event",
]
