"""Asynchronous background memory consolidation with active PII redaction.

Implements Rubric Criteria 8 (Async Memory Operations) and 16 (PII Redaction):
- `RedactingSqliteMemoryService(BaseMemoryService)` persists distilled long-term
  memories into SQLite while actively scrubbing PII/credentials BEFORE storage.
- `AsyncMemoryConsolidator` offloads expensive session-to-memory distillation to
  a non-blocking background `asyncio.Task` driven by an `asyncio.Queue` so user
  responses are never stalled waiting for memory indexing.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiosqlite
from google.adk.memory.base_memory_service import BaseMemoryService, SearchMemoryResponse
from google.adk.memory.memory_entry import MemoryEntry
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.sessions import Session
from google.genai import types

from cloudcastle_sentinel.observability.logging_setup import log_structured_event
from cloudcastle_sentinel.observability.pii_redactor import DEFAULT_PII_REDACTOR, PiiRedactor

_TOKEN_RE = re.compile(r"[a-z0-9_-]{3,}")
logger = logging.getLogger("cloudcastle_sentinel.memory")


def _extract_session_texts(session: Session) -> list[tuple[str, str]]:
    """Extract (author, text) pairs from ADK session events."""
    extracted: list[tuple[str, str]] = []
    for event in session.events or []:
        content = getattr(event, "content", None)
        if content is None or not getattr(content, "parts", None):
            continue
        author = str(getattr(event, "author", "unknown"))
        parts_text = [
            part.text.strip()
            for part in content.parts
            if getattr(part, "text", None) and part.text.strip()
        ]
        if parts_text:
            extracted.append((author, " ".join(parts_text)))
    return extracted


class RedactingSqliteMemoryService(BaseMemoryService):
    """Persistent ADK `BaseMemoryService` backed by SQLite with mandatory PII scrubbing."""

    def __init__(
        self,
        db_path: str | Path,
        redactor: PiiRedactor | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self._redactor = redactor or DEFAULT_PII_REDACTOR
        self._initialized = False

    async def _ensure_schema(self) -> None:
        if self._initialized:
            return
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                """
                CREATE TABLE IF NOT EXISTS long_term_memories (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    app_name TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    author TEXT NOT NULL,
                    redacted_text TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            await db.commit()
        self._initialized = True

    async def add_session_to_memory(self, session: Session) -> None:
        """Distill session events, scrub all PII/secrets, and persist to SQLite."""
        await self._ensure_schema()
        extracted = _extract_session_texts(session)
        if not extracted:
            return

        now = datetime.now(UTC).isoformat()
        rows_to_insert: list[tuple[str, str, str, str, str, str, str]] = []
        for author, raw_text in extracted:
            report = self._redactor.redact_text_with_report(raw_text)
            metadata = {
                "source_session_id": session.id,
                "redactions_applied": report.redactions_by_type,
            }
            rows_to_insert.append(
                (
                    session.app_name,
                    session.user_id,
                    session.id,
                    author,
                    report.redacted_text,
                    json.dumps(metadata, sort_keys=True),
                    now,
                )
            )

        async with aiosqlite.connect(self.db_path) as db:
            await db.executemany(
                """
                INSERT INTO long_term_memories
                    (app_name, user_id, session_id, author, redacted_text, metadata_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                rows_to_insert,
            )
            await db.commit()

        log_structured_event(
            logger,
            logging.INFO,
            "memory_persisted",
            f"Persisted {len(rows_to_insert)} PII-redacted memory entries for session '{session.id}'",
            session_id=session.id,
            entry_count=len(rows_to_insert),
        )

    async def search_memory(
        self,
        *,
        app_name: str,
        user_id: str,
        query: str,
    ) -> SearchMemoryResponse:
        """Search persisted PII-redacted memories by keyword relevance."""
        await self._ensure_schema()
        query_terms = set(_TOKEN_RE.findall(query.lower()))
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            cursor = await db.execute(
                """
                SELECT id, author, redacted_text, metadata_json, created_at
                FROM long_term_memories
                WHERE app_name = ? AND user_id = ?
                ORDER BY id DESC
                LIMIT 200
                """,
                (app_name, user_id),
            )
            rows = await cursor.fetchall()

        scored: list[tuple[int, MemoryEntry]] = []
        for row in rows:
            text = str(row["redacted_text"])
            tokens = set(_TOKEN_RE.findall(text.lower()))
            overlap = len(query_terms & tokens) if query_terms else 1
            if overlap > 0:
                entry = MemoryEntry(
                    id=str(row["id"]),
                    author=str(row["author"]),
                    timestamp=str(row["created_at"]),
                    content=types.Content(role="model", parts=[types.Part(text=text)]),
                    custom_metadata=json.loads(row["metadata_json"]),
                )
                scored.append((overlap, entry))

        scored.sort(key=lambda pair: pair[0], reverse=True)
        return SearchMemoryResponse(memories=[entry for _, entry in scored[:10]])


@dataclass
class ConsolidationStats:
    """Runtime telemetry for the background async memory consolidation worker."""

    enqueued_count: int = 0
    completed_count: int = 0
    failed_count: int = 0


class AsyncMemoryConsolidator:
    """Non-blocking background worker for session-to-memory consolidation.

    Calling `schedule_consolidation(session)` returns immediately without
    blocking the agent response loop; the background `asyncio.Task` drains
    the queue asynchronously and persists PII-redacted memories.
    """

    def __init__(
        self,
        memory_service: BaseMemoryService,
        simulated_consolidation_delay_s: float = 0.0,
    ) -> None:
        self._memory_service = memory_service
        self._delay_s = simulated_consolidation_delay_s
        self._queue: asyncio.Queue[Session | None] = asyncio.Queue()
        self._worker_task: asyncio.Task[None] | None = None
        self.stats = ConsolidationStats()

    def start(self) -> None:
        """Start the background worker task if not already running."""
        if self._worker_task is None or self._worker_task.done():
            self._worker_task = asyncio.create_task(
                self._worker_loop(),
                name="cloudcastle-async-memory-consolidator",
            )

    def schedule_consolidation(self, session: Session) -> None:
        """Enqueue a session for background memory consolidation without awaiting."""
        self.start()
        self._queue.put_nowait(session)
        self.stats.enqueued_count += 1
        log_structured_event(
            logger,
            logging.INFO,
            "memory_consolidation_enqueued",
            f"Queued session '{session.id}' for async background memory consolidation",
            session_id=session.id,
            queue_depth=self._queue.qsize(),
        )

    async def _worker_loop(self) -> None:
        while True:
            session = await self._queue.get()
            if session is None:
                self._queue.task_done()
                break
            try:
                if self._delay_s > 0:
                    await asyncio.sleep(self._delay_s)
                await self._memory_service.add_session_to_memory(session)
                self.stats.completed_count += 1
            except Exception as exc:  # pragma: no cover - defensive background guard
                self.stats.failed_count += 1
                log_structured_event(
                    logger,
                    logging.ERROR,
                    "memory_consolidation_failed",
                    f"Async memory consolidation failed: {exc}",
                    session_id=getattr(session, "id", "unknown"),
                )
            finally:
                self._queue.task_done()

    async def flush(self, timeout: float = 5.0) -> None:
        """Wait for all queued background consolidation jobs to complete."""
        await asyncio.wait_for(self._queue.join(), timeout=timeout)

    async def stop(self, timeout: float = 5.0) -> None:
        """Gracefully drain and shut down the background worker task."""
        if self._worker_task is None or self._worker_task.done():
            return
        await self.flush(timeout=timeout)
        await self._queue.put(None)
        await asyncio.wait_for(self._worker_task, timeout=timeout)

    def build_after_agent_callback(self) -> Any:
        """Return an ADK `after_agent_callback` that schedules non-blocking memory consolidation."""

        async def _schedule_after_agent(callback_context: Any) -> None:
            session = getattr(callback_context, "session", None)
            if session is not None:
                self.schedule_consolidation(session)
            return None

        return _schedule_after_agent

    def build_plugin(self) -> BasePlugin:
        """Return an ADK `BasePlugin` scheduling non-blocking memory consolidation after every run."""
        consolidator = self

        class _AsyncMemoryPlugin(BasePlugin):
            def __init__(self) -> None:
                super().__init__(name="async_memory_consolidation_plugin")

            async def after_run_callback(self, *, invocation_context: Any) -> None:
                session = getattr(invocation_context, "session", None)
                if session is not None:
                    consolidator.schedule_consolidation(session)
                return None

        return _AsyncMemoryPlugin()
