"""Standard Google ADK entrypoint for `adk web`, `adk run`, and `adk api_server`.

Exports both `root_agent` and `app` (configured with Security Guardrails,
OpenTelemetry Observability, and ADK EventsCompactionConfig).
"""

from __future__ import annotations

from cloudcastle_sentinel.config import SentinelSettings
from cloudcastle_sentinel.observability.logging_setup import configure_structured_logging
from cloudcastle_sentinel.orchestration.agents import build_sentinel_bundle

_settings = SentinelSettings()
configure_structured_logging(level=_settings.log_level)

sentinel_bundle = build_sentinel_bundle(_settings)
app = sentinel_bundle.app
root_agent = sentinel_bundle.root_agent

__all__ = ["app", "root_agent", "sentinel_bundle"]
