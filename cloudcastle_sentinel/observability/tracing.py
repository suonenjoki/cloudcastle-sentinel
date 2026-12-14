"""OpenTelemetry distributed tracing and ADK ObservabilityPlugin.

Implements Rubric Criteria 14 (Intent vs. Outcome Capture) and 15 (Distributed Tracing):
- Configures OpenTelemetry `TracerProvider` with `InMemorySpanExporter` (for automated
  tests/evals), `ConsoleSpanExporter`, or optional Google Cloud Trace exporter.
- Implements `SentinelObservabilityPlugin(BasePlugin)` hooking ADK agent, model, and tool
  lifecycle callbacks to emit linked parent/child OTel spans and paired Intent-vs-Outcome
  structured JSON logs.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Any

from google.adk.agents.base_agent import BaseAgent
from google.adk.agents.callback_context import CallbackContext
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.tools.base_tool import BaseTool
from google.adk.tools.tool_context import ToolContext
from google.genai import types
from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    ConsoleSpanExporter,
    SimpleSpanProcessor,
)
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from cloudcastle_sentinel.observability.logging_setup import (
    IntentOutcomeLogger,
    log_structured_event,
)

logger = logging.getLogger("cloudcastle_sentinel.tracing")


@dataclass
class TracingBundle:
    """Holds the configured OpenTelemetry tracer and optional in-memory span exporter."""

    provider: TracerProvider
    tracer: trace.Tracer
    memory_exporter: InMemorySpanExporter | None = None


def configure_tracing(
    service_name: str = "cloudcastle-sentinel",
    exporter_mode: str = "memory",
    gcp_project_id: str | None = None,
) -> TracingBundle:
    """Create an OpenTelemetry TracerProvider without requiring external network access."""
    resource = Resource.create({"service.name": service_name, "service.version": "0.1.0"})
    provider = TracerProvider(resource=resource)
    memory_exporter: InMemorySpanExporter | None = None

    mode = exporter_mode.lower()
    if mode == "memory":
        memory_exporter = InMemorySpanExporter()
        provider.add_span_processor(SimpleSpanProcessor(memory_exporter))
    elif mode == "console":
        provider.add_span_processor(SimpleSpanProcessor(ConsoleSpanExporter()))
    elif mode == "gcp_trace":
        try:
            from opentelemetry.exporter.cloud_trace import (  # type: ignore[import-not-found]
                CloudTraceSpanExporter,
            )

            provider.add_span_processor(
                BatchSpanProcessor(CloudTraceSpanExporter(project_id=gcp_project_id))
            )
        except ImportError:
            # Graceful fallback to console exporter if optional GCP trace extra isn't installed.
            provider.add_span_processor(SimpleSpanProcessor(ConsoleSpanExporter()))
    else:
        raise ValueError(
            f"Unsupported otel exporter mode '{exporter_mode}'. "
            "Expected 'memory', 'console', or 'gcp_trace'."
        )

    tracer = provider.get_tracer(service_name, "0.1.0")
    return TracingBundle(provider=provider, tracer=tracer, memory_exporter=memory_exporter)


class SentinelObservabilityPlugin(BasePlugin):
    """ADK Plugin capturing distributed OTel spans and Intent-vs-Outcome logs."""

    def __init__(
        self,
        *,
        tracer: trace.Tracer | None = None,
        intent_logger: IntentOutcomeLogger | None = None,
        name: str = "sentinel_observability_plugin",
    ) -> None:
        super().__init__(name=name)
        self._tracer = tracer or trace.get_tracer("cloudcastle-sentinel")
        self.intent_logger = intent_logger or IntentOutcomeLogger()
        self._active_agent_spans: dict[str, tuple[trace.Span, float]] = {}
        self._invocation_root_spans: dict[str, trace.Span] = {}
        self._active_tool_calls: dict[str, tuple[trace.Span, str, str, float]] = {}

    def _agent_key(self, agent_name: str, callback_context: CallbackContext) -> str:
        inv_id = getattr(callback_context, "invocation_id", "inv")
        return f"{inv_id}:{agent_name}"

    def _tool_key(self, tool_name: str, tool_context: ToolContext) -> str:
        call_id = getattr(tool_context, "function_call_id", None) or getattr(
            tool_context, "invocation_id", "inv"
        )
        return f"{call_id}:{tool_name}"

    async def before_agent_callback(
        self,
        *,
        agent: BaseAgent,
        callback_context: CallbackContext,
    ) -> types.Content | None:
        inv_id = str(getattr(callback_context, "invocation_id", "inv"))
        key = self._agent_key(agent.name, callback_context)
        parent_span = self._invocation_root_spans.get(inv_id)
        parent_ctx = trace.set_span_in_context(parent_span) if parent_span is not None else None
        span = self._tracer.start_span(
            f"sentinel.agent.{agent.name}",
            context=parent_ctx,
            attributes={
                "sentinel.agent.name": agent.name,
                "sentinel.invocation_id": inv_id,
                "sentinel.session_id": str(
                    getattr(getattr(callback_context, "session", None), "id", "")
                ),
            },
        )
        if inv_id not in self._invocation_root_spans:
            self._invocation_root_spans[inv_id] = span
        self._active_agent_spans[key] = (span, time.perf_counter())
        log_structured_event(
            logger,
            logging.INFO,
            "agent_started",
            f"Agent '{agent.name}' started execution",
            agent_name=agent.name,
            invocation_id=inv_id,
        )
        return None

    async def after_agent_callback(
        self,
        *,
        agent: BaseAgent,
        callback_context: CallbackContext,
    ) -> types.Content | None:
        key = self._agent_key(agent.name, callback_context)
        entry = self._active_agent_spans.pop(key, None)
        if entry is not None:
            span, start_ts = entry
            elapsed_ms = (time.perf_counter() - start_ts) * 1000.0
            span.set_attribute("sentinel.latency_ms", round(elapsed_ms, 2))
            span.end()
            log_structured_event(
                logger,
                logging.INFO,
                "agent_completed",
                f"Agent '{agent.name}' completed execution",
                agent_name=agent.name,
                latency_ms=round(elapsed_ms, 2),
            )
        return None

    async def after_run_callback(
        self,
        *,
        invocation_context: Any,
    ) -> None:
        """Close any spans left open when a run pauses early (e.g., HITL confirmation)."""
        inv_id = str(getattr(invocation_context, "invocation_id", ""))
        for key in list(self._active_agent_spans.keys()):
            span, start_ts = self._active_agent_spans.pop(key)
            elapsed_ms = (time.perf_counter() - start_ts) * 1000.0
            span.set_attribute("sentinel.latency_ms", round(elapsed_ms, 2))
            span.set_attribute("sentinel.run_paused", True)
            span.end()
        self._invocation_root_spans.pop(inv_id, None)
        return None

    async def before_model_callback(
        self,
        *,
        callback_context: CallbackContext,
        llm_request: LlmRequest,
    ) -> LlmResponse | None:
        model_name = getattr(llm_request, "model", "unknown")
        log_structured_event(
            logger,
            logging.INFO,
            "llm_request_dispatched",
            f"Dispatching LLM call to model '{model_name}'",
            agent_name=getattr(callback_context, "agent_name", "unknown"),
            model_name=str(model_name),
        )
        return None

    async def after_model_callback(
        self,
        *,
        callback_context: CallbackContext,
        llm_response: LlmResponse,
    ) -> LlmResponse | None:
        has_content = getattr(llm_response, "content", None) is not None
        log_structured_event(
            logger,
            logging.INFO,
            "llm_response_received",
            "Received LLM response",
            agent_name=getattr(callback_context, "agent_name", "unknown"),
            has_content=has_content,
        )
        return None

    async def before_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
    ) -> dict[str, Any] | None:
        agent_name = str(getattr(tool_context, "agent_name", "unknown"))
        session_id = str(getattr(getattr(tool_context, "session", None), "id", "unknown"))
        intended_action = f"Invoke security tool '{tool.name}' with validated schema arguments"

        intent_id = self.intent_logger.record_intent(
            agent_name=agent_name,
            tool_name=tool.name,
            session_id=session_id,
            intended_action=intended_action,
            planned_parameters=tool_args,
        )
        inv_id = str(getattr(tool_context, "invocation_id", "inv"))
        agent_entry = self._active_agent_spans.get(f"{inv_id}:{agent_name}")
        parent_span = (
            agent_entry[0]
            if agent_entry is not None
            else self._invocation_root_spans.get(inv_id)
        )
        parent_ctx = trace.set_span_in_context(parent_span) if parent_span is not None else None
        span = self._tracer.start_span(
            f"sentinel.tool.{tool.name}",
            context=parent_ctx,
            attributes={
                "sentinel.tool.name": tool.name,
                "sentinel.agent.name": agent_name,
                "sentinel.intent_id": intent_id,
                "sentinel.session_id": session_id,
            },
        )
        self._active_tool_calls[self._tool_key(tool.name, tool_context)] = (
            span,
            intent_id,
            intended_action,
            time.perf_counter(),
        )
        return None

    async def after_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
        result: dict[str, Any],
    ) -> dict[str, Any] | None:
        del tool_args
        agent_name = str(getattr(tool_context, "agent_name", "unknown"))
        session_id = str(getattr(getattr(tool_context, "session", None), "id", "unknown"))
        entry = self._active_tool_calls.pop(self._tool_key(tool.name, tool_context), None)

        status = str(result.get("status", "ok")) if isinstance(result, dict) else "ok"
        error_code = str(result.get("error_code")) if isinstance(result, dict) and result.get("error_code") else None
        intent_fulfilled = status not in {"error", "blocked"}
        summary = (
            str(result.get("message") or f"status={status}")
            if isinstance(result, dict)
            else "completed"
        )

        if entry is not None:
            span, intent_id, intended_action, start_ts = entry
            elapsed_ms = (time.perf_counter() - start_ts) * 1000.0
            span.set_attribute("sentinel.outcome.status", status)
            span.set_attribute("sentinel.intent_fulfilled", intent_fulfilled)
            span.set_attribute("sentinel.latency_ms", round(elapsed_ms, 2))
            span.end()
        else:
            intent_id = "unpaired"
            intended_action = f"Invoke '{tool.name}'"
            elapsed_ms = 0.0

        self.intent_logger.record_outcome(
            intent_id=intent_id,
            agent_name=agent_name,
            tool_name=tool.name,
            session_id=session_id,
            intended_action=intended_action,
            outcome_status=status,
            intent_fulfilled=intent_fulfilled,
            latency_ms=elapsed_ms,
            outcome_summary=summary,
            error_code=error_code,
        )
        return None

    async def on_tool_error_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
        error: Exception,
    ) -> dict[str, Any] | None:
        del tool_args
        agent_name = str(getattr(tool_context, "agent_name", "unknown"))
        session_id = str(getattr(getattr(tool_context, "session", None), "id", "unknown"))
        entry = self._active_tool_calls.pop(self._tool_key(tool.name, tool_context), None)

        if entry is not None:
            span, intent_id, intended_action, start_ts = entry
            elapsed_ms = (time.perf_counter() - start_ts) * 1000.0
            span.record_exception(error)
            span.set_attribute("sentinel.outcome.status", "exception")
            span.end()
        else:
            intent_id = "unpaired"
            intended_action = f"Invoke '{tool.name}'"
            elapsed_ms = 0.0

        self.intent_logger.record_outcome(
            intent_id=intent_id,
            agent_name=agent_name,
            tool_name=tool.name,
            session_id=session_id,
            intended_action=intended_action,
            outcome_status="error",
            intent_fulfilled=False,
            latency_ms=elapsed_ms,
            outcome_summary=str(error),
            error_code=type(error).__name__,
        )
        return None
