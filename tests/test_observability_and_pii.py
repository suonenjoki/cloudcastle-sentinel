"""Tests for Category 4: Observability & Tracing (Criteria 13, 14, 15, 16)."""

from __future__ import annotations

import io
import json
import logging
from types import SimpleNamespace

import pytest

from cloudcastle_sentinel.observability.logging_setup import (
    IntentOutcomeLogger,
    configure_structured_logging,
    log_structured_event,
)
from cloudcastle_sentinel.observability.pii_redactor import CloudDlpRedactor, PiiRedactor
from cloudcastle_sentinel.observability.tracing import (
    SentinelObservabilityPlugin,
    configure_tracing,
)


def test_structured_json_logging_avoids_reserved_logrecord_keys_and_scrubs_pii() -> None:
    """Criteria 13 & 16: Structured JSON logs safely handle reserved keys like `args` and redact PII."""
    buf = io.StringIO()
    logger = configure_structured_logging(level="INFO", stream=buf)

    # Deliberately pass reserved LogRecord keys (`args`, `name`, `module`) plus raw PII.
    log_structured_event(
        logger,
        logging.INFO,
        "security_audit_test",
        "Checking alert from alice.archer@nebulakeep.example with SSN 123-45-6789",
        args={"project_id": "nk-citadel-prod-01", "token": "ghp_1234567890abcdefghij123456"},
        name="custom-label",
        module="custom-mod",
    )

    line = buf.getvalue().strip()
    parsed = json.loads(line)
    assert parsed["severity"] == "INFO"
    assert parsed["fields"]["event_type"] == "security_audit_test"
    assert "field_args" in parsed["fields"]
    assert "alice.archer@nebulakeep.example" not in line
    assert "123-45-6789" not in line
    assert "ghp_1234567890abcdefghij123456" not in line
    assert "[REDACTED_EMAIL]" in parsed["event_message"]
    assert "[REDACTED_SSN]" in parsed["event_message"]
    assert "[REDACTED_API_KEY]" in parsed["fields"]["field_args"]["token"]


@pytest.mark.asyncio
async def test_intent_vs_outcome_and_distributed_otel_tracing() -> None:
    """Criteria 14 & 15: Paired intent-vs-outcome records and linked OTel spans."""
    tracing = configure_tracing(exporter_mode="memory")
    intent_logger = IntentOutcomeLogger()
    plugin = SentinelObservabilityPlugin(tracer=tracing.tracer, intent_logger=intent_logger)

    fake_agent = SimpleNamespace(name="iam_sentinel_agent")
    fake_session = SimpleNamespace(id="sess-trace-42")
    fake_cb_ctx = SimpleNamespace(invocation_id="inv-42", session=fake_session)
    fake_tool = SimpleNamespace(name="inspect_iam_policy_bindings")
    fake_tool_ctx = SimpleNamespace(
        agent_name="iam_sentinel_agent",
        function_call_id="fc-1",
        invocation_id="inv-42",
        session=fake_session,
    )

    await plugin.before_agent_callback(agent=fake_agent, callback_context=fake_cb_ctx)  # type: ignore[arg-type]
    await plugin.before_tool_callback(
        tool=fake_tool,  # type: ignore[arg-type]
        tool_args={"project_id": "nk-citadel-prod-01"},
        tool_context=fake_tool_ctx,  # type: ignore[arg-type]
    )
    await plugin.after_tool_callback(
        tool=fake_tool,  # type: ignore[arg-type]
        tool_args={"project_id": "nk-citadel-prod-01"},
        tool_context=fake_tool_ctx,  # type: ignore[arg-type]
        result={"status": "ok", "message": "Scanned 3 IAM bindings"},
    )
    await plugin.after_agent_callback(agent=fake_agent, callback_context=fake_cb_ctx)  # type: ignore[arg-type]

    # Verify paired intent and outcome records share the same intent_id.
    records = intent_logger.get_records()
    assert len(records) == 2
    assert records[0]["phase"] == "intent"
    assert records[1]["phase"] == "outcome"
    assert records[0]["intent_id"] == records[1]["intent_id"]
    assert records[1]["intent_fulfilled"] is True
    assert records[1]["latency_ms"] >= 0.0

    # Verify linked OpenTelemetry spans (tool span shares trace_id with parent agent span).
    assert tracing.memory_exporter is not None
    spans = tracing.memory_exporter.get_finished_spans()
    span_names = {s.name for s in spans}
    assert "sentinel.agent.iam_sentinel_agent" in span_names
    assert "sentinel.tool.inspect_iam_policy_bindings" in span_names

    agent_span = next(s for s in spans if s.name == "sentinel.agent.iam_sentinel_agent")
    tool_span = next(s for s in spans if s.name == "sentinel.tool.inspect_iam_policy_bindings")
    assert tool_span.context.trace_id == agent_span.context.trace_id
    assert tool_span.parent is not None
    assert tool_span.parent.span_id == agent_span.context.span_id


def test_pii_redactor_supports_luhn_cards_private_keys_and_cloud_dlp_adapter() -> None:
    """Criterion 16: Active scrubbing covers cards, private keys, tokens, and Cloud DLP."""
    class _FakeDlpClient:
        def deidentify_content(self, request: dict) -> object:
            val = request["item"]["value"].replace("SECRET_BADGE_99", "[CLOUD_DLP_REDACTED]")
            return SimpleNamespace(item=SimpleNamespace(value=val))

    dlp = CloudDlpRedactor(project_id="nk-citadel-prod-01", client=_FakeDlpClient())
    redactor = PiiRedactor(cloud_dlp=dlp)

    raw = (
        "Operator phone (415) 555-0199 card 4532-0151-1283-0366 "
        "token Bearer abcdefghijklmnop12345 badge SECRET_BADGE_99 "
        "-----BEGIN PRIVATE KEY-----\nMIIFAKEKEYDATA\n-----END PRIVATE KEY-----"
    )
    report = redactor.redact_text_with_report(raw)
    assert "[CLOUD_DLP_REDACTED]" in report.redacted_text
    assert "[REDACTED_PHONE]" in report.redacted_text
    assert "[REDACTED_CARD]" in report.redacted_text
    assert "Bearer [REDACTED_TOKEN]" in report.redacted_text
    assert "[REDACTED_PRIVATE_KEY]" in report.redacted_text
    assert "4532-0151-1283-0366" not in report.redacted_text
    assert "MIIFAKEKEYDATA" not in report.redacted_text
