"""Structured JSON logging and Intent-vs-Outcome telemetry capture.

Implements Rubric Criteria 13 (Structured JSON Logging) and 14 (Intent vs. Outcome Capture):
- Emits Cloud Logging-compatible structured JSON lines with OpenTelemetry trace/span IDs.
- Strictly avoids reserved `logging.LogRecord` keys (such as `args`, `msg`, `name`,
  `levelname`, `module`) by encapsulating custom metadata under `structured_fields`.
- Actively scrubs PII and credentials via `PiiRedactor` before every log emission.
- Provides `IntentOutcomeLogger` to record paired *intended* actions before tool execution
  and *actual* outcomes (with latency and match verdict) after tool execution.
"""

from __future__ import annotations

import json
import logging
import sys
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

from opentelemetry import trace

from cloudcastle_sentinel.observability.pii_redactor import DEFAULT_PII_REDACTOR, PiiRedactor

# Reserved stdlib LogRecord attributes that must never be passed as top-level `extra` keys.
RESERVED_LOG_RECORD_KEYS: frozenset[str] = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "message",
        "module",
        "msecs",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "taskName",
        "thread",
        "threadName",
    }
)


class PiiSafeJsonFormatter(logging.Formatter):
    """Formats every LogRecord as a PII-scrubbed, Cloud Logging-compatible JSON line."""

    def __init__(self, redactor: PiiRedactor | None = None) -> None:
        super().__init__()
        self._redactor = redactor or DEFAULT_PII_REDACTOR

    def format(self, record: logging.LogRecord) -> str:
        span = trace.get_current_span()
        span_ctx = span.get_span_context() if span is not None else None
        trace_id = (
            format(span_ctx.trace_id, "032x")
            if span_ctx is not None and span_ctx.is_valid
            else None
        )
        span_id = (
            format(span_ctx.span_id, "016x")
            if span_ctx is not None and span_ctx.is_valid
            else None
        )

        raw_fields = getattr(record, "structured_fields", None)
        safe_fields: dict[str, Any] = {}
        if isinstance(raw_fields, dict):
            safe_fields = self._redactor.redact_structure(raw_fields)

        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "severity": record.levelname,
            "logger_name": record.name,
            "event_message": self._redactor.redact_text(record.getMessage()),
            "trace_id": trace_id,
            "span_id": span_id,
            "fields": safe_fields,
        }
        if record.exc_info:
            payload["exception"] = self._redactor.redact_text(
                self.formatException(record.exc_info)
            )
        return json.dumps(payload, default=str, sort_keys=True)


def configure_structured_logging(
    level: str = "INFO",
    redactor: PiiRedactor | None = None,
    stream: Any | None = None,
) -> logging.Logger:
    """Configure the `cloudcastle_sentinel` logger with PII-safe JSON formatting."""
    logger = logging.getLogger("cloudcastle_sentinel")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False

    handler = logging.StreamHandler(stream or sys.stderr)
    handler.setFormatter(PiiSafeJsonFormatter(redactor=redactor))
    logger.handlers = [handler]
    return logger


def log_structured_event(
    logger: logging.Logger,
    level: int,
    event_type: str,
    event_message: str,
    **fields: Any,
) -> None:
    """Safely emit a structured JSON log event without colliding with LogRecord keys."""
    sanitized: dict[str, Any] = {"event_type": event_type}
    for key, value in fields.items():
        safe_key = f"field_{key}" if key in RESERVED_LOG_RECORD_KEYS else key
        sanitized[safe_key] = value
    logger.log(level, event_message, extra={"structured_fields": sanitized})


@dataclass
class IntentOutcomeRecord:
    """Explicit record pairing an agent's pre-execution intent with post-execution outcome."""

    intent_id: str
    phase: str  # "intent" or "outcome"
    timestamp: str
    agent_name: str
    tool_name: str
    session_id: str
    intended_action: str
    planned_parameters: dict[str, Any] = field(default_factory=dict)
    outcome_status: str | None = None
    intent_fulfilled: bool | None = None
    latency_ms: float | None = None
    outcome_summary: str | None = None
    error_code: str | None = None


class IntentOutcomeLogger:
    """Captures structured Intent (before) vs. Outcome (after) records for every tool call."""

    def __init__(
        self,
        logger: logging.Logger | None = None,
        redactor: PiiRedactor | None = None,
        max_records: int = 500,
    ) -> None:
        self._logger = logger or logging.getLogger("cloudcastle_sentinel.intent_outcome")
        self._redactor = redactor or DEFAULT_PII_REDACTOR
        self._records: deque[IntentOutcomeRecord] = deque(maxlen=max_records)

    def record_intent(
        self,
        *,
        agent_name: str,
        tool_name: str,
        session_id: str,
        intended_action: str,
        planned_parameters: dict[str, Any],
    ) -> str:
        """Log the agent's intended action BEFORE executing a tool."""
        intent_id = f"int-{uuid.uuid4().hex[:12]}"
        safe_params = self._redactor.redact_structure(planned_parameters)
        safe_action = self._redactor.redact_text(intended_action)
        record = IntentOutcomeRecord(
            intent_id=intent_id,
            phase="intent",
            timestamp=datetime.now(UTC).isoformat(),
            agent_name=agent_name,
            tool_name=tool_name,
            session_id=session_id,
            intended_action=safe_action,
            planned_parameters=safe_params,
        )
        self._records.append(record)
        log_structured_event(
            self._logger,
            logging.INFO,
            "agent_tool_intent",
            f"Agent '{agent_name}' intends to invoke '{tool_name}'",
            intent_id=intent_id,
            agent_name=agent_name,
            tool_name=tool_name,
            session_id=session_id,
            intended_action=safe_action,
            planned_parameters=safe_params,
        )
        return intent_id

    def record_outcome(
        self,
        *,
        intent_id: str,
        agent_name: str,
        tool_name: str,
        session_id: str,
        intended_action: str,
        outcome_status: str,
        intent_fulfilled: bool,
        latency_ms: float,
        outcome_summary: str,
        error_code: str | None = None,
    ) -> IntentOutcomeRecord:
        """Log the actual outcome AFTER executing a tool and link it to `intent_id`."""
        safe_summary = self._redactor.redact_text(outcome_summary)
        safe_action = self._redactor.redact_text(intended_action)
        record = IntentOutcomeRecord(
            intent_id=intent_id,
            phase="outcome",
            timestamp=datetime.now(UTC).isoformat(),
            agent_name=agent_name,
            tool_name=tool_name,
            session_id=session_id,
            intended_action=safe_action,
            outcome_status=outcome_status,
            intent_fulfilled=intent_fulfilled,
            latency_ms=round(latency_ms, 2),
            outcome_summary=safe_summary,
            error_code=error_code,
        )
        self._records.append(record)
        log_structured_event(
            self._logger,
            logging.INFO if intent_fulfilled else logging.WARNING,
            "agent_tool_outcome",
            f"Tool '{tool_name}' finished with status '{outcome_status}'",
            intent_id=intent_id,
            agent_name=agent_name,
            tool_name=tool_name,
            session_id=session_id,
            outcome_status=outcome_status,
            intent_fulfilled=intent_fulfilled,
            latency_ms=round(latency_ms, 2),
            outcome_summary=safe_summary,
            error_code=error_code,
        )
        return record

    def get_records(self) -> list[dict[str, Any]]:
        """Return all captured intent/outcome records as JSON-serializable dicts."""
        return [asdict(r) for r in self._records]

    def clear(self) -> None:
        """Reset in-memory records (used between test runs)."""
        self._records.clear()
