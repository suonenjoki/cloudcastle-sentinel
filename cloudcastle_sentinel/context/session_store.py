"""Persistent Session State backends: SQLite (`DatabaseSessionService`) & Vertex AI interface.

Implements Rubric Criterion 7 (Persistent Session State):
- Uses Google ADK's `DatabaseSessionService` backed by SQLite (`sqlite+aiosqlite`)
  for durable local/CI conversational history across process restarts.
- Exposes a clean `VertexAiSessionAdapter` wrapping ADK's `VertexAiSessionService`
  for managed Vertex AI Agent Engine session persistence in production.
- Provides `PersistentIncidentJournal` (async SQLite) for structured cross-session
  incident retrieval.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiosqlite
from google.adk.sessions import (
    BaseSessionService,
    DatabaseSessionService,
    InMemorySessionService,
    VertexAiSessionService,
)

from cloudcastle_sentinel.config import SentinelSettings
from cloudcastle_sentinel.observability.pii_redactor import DEFAULT_PII_REDACTOR, PiiRedactor


@dataclass(frozen=True)
class VertexAiSessionConfig:
    """Configuration for connecting to managed Vertex AI Agent Engine sessions."""

    project_id: str
    location: str
    agent_engine_id: str


class VertexAiSessionAdapter:
    """Thin adapter encapsulating ADK `VertexAiSessionService` construction."""

    def __init__(
        self,
        config: VertexAiSessionConfig,
        service_factory: Any | None = None,
    ) -> None:
        if not config.project_id or not config.location or not config.agent_engine_id:
            raise ValueError(
                "project_id, location, and agent_engine_id are required for Vertex AI sessions."
            )
        self.config = config
        self._service_factory = service_factory or VertexAiSessionService

    @property
    def resource_name(self) -> str:
        """Canonical Vertex AI Agent Engine resource path for session persistence."""
        return (
            f"projects/{self.config.project_id}/locations/{self.config.location}/"
            f"reasoningEngines/{self.config.agent_engine_id}"
        )

    def build_service(self) -> BaseSessionService:
        """Instantiate ADK's `VertexAiSessionService` (requires `google-adk[gcp]` in prod)."""
        try:
            return self._service_factory(
                project=self.config.project_id,
                location=self.config.location,
                agent_engine_id=self.config.agent_engine_id,
            )
        except ImportError as exc:
            raise RuntimeError(
                "VertexAiSessionService requires optional GCP extras: "
                "install with `pip install -e '.[gcp]'`."
            ) from exc


def build_sqlite_db_url(db_path: str | Path) -> str:
    """Build an async SQLAlchemy SQLite connection URL."""
    resolved = Path(db_path).expanduser().resolve()
    resolved.parent.mkdir(parents=True, exist_ok=True)
    return f"sqlite+aiosqlite:///{resolved}"


def create_session_service(
    settings: SentinelSettings,
    *,
    vertex_agent_engine_id: str | None = None,
) -> BaseSessionService:
    """Create the configured persistent ADK session service.

    Supports:
    - `sqlite`: Durable local database via `DatabaseSessionService(sqlite+aiosqlite://...)`
    - `vertex_ai`: Managed Google Cloud Vertex AI via `VertexAiSessionService`
    - `memory`: Ephemeral `InMemorySessionService` (for isolated unit tests only)
    """
    backend = settings.session_backend.lower()
    if backend == "sqlite":
        return DatabaseSessionService(db_url=build_sqlite_db_url(settings.sqlite_db_path))
    if backend == "vertex_ai":
        if not vertex_agent_engine_id:
            raise ValueError(
                "vertex_agent_engine_id must be provided when session_backend='vertex_ai'."
            )
        adapter = VertexAiSessionAdapter(
            VertexAiSessionConfig(
                project_id=settings.gcp_project_id,
                location=settings.gcp_location,
                agent_engine_id=vertex_agent_engine_id,
            )
        )
        return adapter.build_service()
    if backend == "memory":
        return InMemorySessionService()
    raise ValueError(
        f"Unsupported session_backend '{settings.session_backend}'. "
        "Expected 'sqlite', 'vertex_ai', or 'memory'."
    )


class PersistentIncidentJournal:
    """Async SQLite store for durable cross-session security incident records."""

    def __init__(
        self,
        db_path: str | Path,
        redactor: PiiRedactor | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self._redactor = redactor or DEFAULT_PII_REDACTOR

    async def initialize(self) -> None:
        """Ensure the incident journal schema exists."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                """
                CREATE TABLE IF NOT EXISTS incident_journal (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    project_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            await db.commit()

    async def save_incident(
        self,
        *,
        session_id: str,
        user_id: str,
        project_id: str,
        severity: str,
        summary: str,
        metadata: dict[str, Any] | None = None,
    ) -> int:
        """Persist a PII-scrubbed incident record and return its row ID."""
        await self.initialize()
        safe_summary = self._redactor.redact_text(summary)
        safe_meta = self._redactor.redact_structure(metadata or {})
        now = datetime.now(UTC).isoformat()
        async with aiosqlite.connect(self.db_path) as db:
            cursor = await db.execute(
                """
                INSERT INTO incident_journal
                    (session_id, user_id, project_id, severity, summary, metadata_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    user_id,
                    project_id,
                    severity,
                    safe_summary,
                    json.dumps(safe_meta, sort_keys=True),
                    now,
                ),
            )
            await db.commit()
            return int(cursor.lastrowid or 0)

    async def query_incidents(
        self,
        *,
        project_id: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Retrieve persisted incident records across sessions."""
        await self.initialize()
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            if project_id:
                cursor = await db.execute(
                    """
                    SELECT * FROM incident_journal
                    WHERE project_id = ?
                    ORDER BY id DESC LIMIT ?
                    """,
                    (project_id, limit),
                )
            else:
                cursor = await db.execute(
                    "SELECT * FROM incident_journal ORDER BY id DESC LIMIT ?",
                    (limit,),
                )
            rows = await cursor.fetchall()
            return [
                {
                    "id": row["id"],
                    "session_id": row["session_id"],
                    "user_id": row["user_id"],
                    "project_id": row["project_id"],
                    "severity": row["severity"],
                    "summary": row["summary"],
                    "metadata": json.loads(row["metadata_json"]),
                    "created_at": row["created_at"],
                }
                for row in rows
            ]
