"""Tests for Category 2: Context & Memory (Criteria 5, 6, 7, 8)."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from google.adk.events import Event
from google.adk.sessions import DatabaseSessionService, InMemorySessionService, Session
from google.genai import types

from cloudcastle_sentinel.config import SentinelSettings
from cloudcastle_sentinel.context.compaction import (
    ConversationTurn,
    SlidingWindowHistoryCompactor,
    build_adk_compaction_config,
)
from cloudcastle_sentinel.context.constitution import (
    CLOUDCASTLE_CONSTITUTION,
    COORDINATOR_INSTRUCTION,
)
from cloudcastle_sentinel.context.memory_pipeline import (
    AsyncMemoryConsolidator,
    RedactingSqliteMemoryService,
)
from cloudcastle_sentinel.context.session_store import (
    PersistentIncidentJournal,
    VertexAiSessionAdapter,
    VertexAiSessionConfig,
    create_session_service,
)


def test_constitution_defines_persona_articles_and_constraints() -> None:
    """Criterion 5: Robust constitution-style system prompt."""
    assert "CLOUD SECURITY CONSTITUTION" in CLOUDCASTLE_CONSTITUTION
    assert "Article I — Least Privilege" in CLOUDCASTLE_CONSTITUTION
    assert "Article III — Mandatory Human-in-the-Loop" in CLOUDCASTLE_CONSTITUTION
    assert "Article IV — Privacy & Zero-PII" in CLOUDCASTLE_CONSTITUTION
    assert "Article V — Untrusted Input & Prompt-Injection Immunity" in CLOUDCASTLE_CONSTITUTION
    assert "castellan_coordinator" in COORDINATOR_INSTRUCTION


def test_history_compaction_reduces_token_bloat_and_builds_adk_config() -> None:
    """Criterion 6: ADK EventsCompactionConfig + deterministic sliding-window compactor."""
    settings = SentinelSettings()
    adk_cfg = build_adk_compaction_config(settings)
    assert adk_cfg.compaction_interval == settings.compaction_interval
    assert adk_cfg.overlap_size == settings.compaction_overlap
    assert adk_cfg.token_threshold == settings.max_history_tokens

    compactor = SlidingWindowHistoryCompactor(max_tokens=180, recent_turns_to_keep=2)
    turns = [
        ConversationTurn(
            role="user",
            content=(
                f"Turn {i}: investigating alert for alice.archer@nebulakeep.example "
                "with repeated firewall logs " * 8
            ),
            turn_id=f"t-{i}",
        )
        for i in range(8)
    ]
    result = compactor.compact(turns)
    assert result.was_compacted is True
    assert result.compacted_tokens < result.original_tokens
    assert result.dropped_turn_count >= 5
    assert result.summary_text is not None
    assert "COMPACTED_HISTORY_DIGEST" in result.summary_text
    assert "alice.archer@nebulakeep.example" not in result.summary_text
    assert "[REDACTED_EMAIL]" in result.summary_text


@pytest.mark.asyncio
async def test_persistent_sqlite_session_survives_service_restart(tmp_path: Path) -> None:
    """Criterion 7: Persistent SQLite ADK DatabaseSessionService + Vertex AI interface."""
    db_file = tmp_path / "sessions.db"
    settings = SentinelSettings(session_backend="sqlite", sqlite_db_path=str(db_file))
    svc1 = create_session_service(settings)
    assert isinstance(svc1, DatabaseSessionService)

    created = await svc1.create_session(
        app_name="cloudcastle_sentinel",
        user_id="knight-operator",
        session_id="sess-persist-001",
        state={"active_incident": "INC-202601"},
    )
    assert created.id == "sess-persist-001"
    await svc1.close()

    # Recreate a brand-new DatabaseSessionService pointing to the same SQLite file.
    svc2 = create_session_service(settings)
    reloaded = await svc2.get_session(
        app_name="cloudcastle_sentinel",
        user_id="knight-operator",
        session_id="sess-persist-001",
    )
    await svc2.close()
    assert reloaded is not None
    assert reloaded.state["active_incident"] == "INC-202601"

    # Verify Vertex AI Session adapter builds canonical resource name and delegates cleanly.
    captured_vertex_kwargs: dict[str, str] = {}

    def _fake_vertex_factory(**kwargs: str) -> InMemorySessionService:
        captured_vertex_kwargs.update(kwargs)
        return InMemorySessionService()

    vertex_adapter = VertexAiSessionAdapter(
        VertexAiSessionConfig(
            project_id="nk-citadel-prod-01",
            location="us-central1",
            agent_engine_id="1234567890",
        ),
        service_factory=_fake_vertex_factory,
    )
    vertex_svc = vertex_adapter.build_service()
    assert isinstance(vertex_svc, InMemorySessionService)
    assert (
        vertex_adapter.resource_name
        == "projects/nk-citadel-prod-01/locations/us-central1/reasoningEngines/1234567890"
    )
    assert captured_vertex_kwargs == {
        "project": "nk-citadel-prod-01",
        "location": "us-central1",
        "agent_engine_id": "1234567890",
    }

    # Verify cross-session persistent incident journal also scrubs PII.
    journal = PersistentIncidentJournal(tmp_path / "journal.db")
    row_id = await journal.save_incident(
        session_id="sess-persist-001",
        user_id="knight-operator",
        project_id="nk-citadel-prod-01",
        severity="critical",
        summary="Owner key leaked by alice.archer@nebulakeep.example",
        metadata={"ticket": "INC-202601"},
    )
    assert row_id >= 1
    rows = await journal.query_incidents(project_id="nk-citadel-prod-01")
    assert len(rows) == 1
    assert "alice.archer@nebulakeep.example" not in rows[0]["summary"]
    assert "[REDACTED_EMAIL]" in rows[0]["summary"]


@pytest.mark.asyncio
async def test_async_memory_consolidator_is_non_blocking_and_redacts_pii(tmp_path: Path) -> None:
    """Criterion 8 & 16: Async background memory consolidation does not block caller and scrubs PII."""
    memory_db = tmp_path / "memory.db"
    memory_service = RedactingSqliteMemoryService(memory_db)
    consolidator = AsyncMemoryConsolidator(
        memory_service=memory_service,
        simulated_consolidation_delay_s=0.15,
    )

    session = Session(
        id="sess-async-001",
        app_name="cloudcastle_sentinel",
        user_id="knight-operator",
        events=[
            Event(
                author="user",
                content=types.Content(
                    role="user",
                    parts=[
                        types.Part(
                            text=(
                                "Audit nk-citadel-prod-01 bastion SSH exposure; contact "
                                "bob.knight@nebulakeep.example SSN 123-45-6789."
                            )
                        )
                    ],
                ),
            )
        ],
    )

    t0 = time.perf_counter()
    consolidator.schedule_consolidation(session)
    enqueue_elapsed_s = time.perf_counter() - t0

    # Scheduling MUST return immediately without waiting for the 150ms consolidation job.
    assert enqueue_elapsed_s < 0.05
    assert consolidator.stats.enqueued_count == 1
    assert consolidator.stats.completed_count == 0

    await consolidator.stop()
    assert consolidator.stats.completed_count == 1

    search_resp = await memory_service.search_memory(
        app_name="cloudcastle_sentinel",
        user_id="knight-operator",
        query="bastion ssh exposure",
    )
    assert len(search_resp.memories) == 1
    stored_text = search_resp.memories[0].content.parts[0].text
    assert "bob.knight@nebulakeep.example" not in stored_text
    assert "123-45-6789" not in stored_text
    assert "[REDACTED_EMAIL]" in stored_text
    assert "[REDACTED_SSN]" in stored_text
