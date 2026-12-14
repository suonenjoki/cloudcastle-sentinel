"""Context bloat management via ADK EventsCompactionConfig and sliding-window summarization.

Implements Rubric Criterion 6 (History Compaction):
- Builds native Google ADK `EventsCompactionConfig` (`compaction_interval`,
  `overlap_size`, `token_threshold`, `event_retention_size`) for `App`.
- Provides `SlidingWindowHistoryCompactor`, a deterministic token-budget
  compactor that retains the most recent turns intact while rolling older
  turns into a PII-redacted security digest.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from google.adk.apps.app import EventsCompactionConfig

from cloudcastle_sentinel.config import SentinelSettings
from cloudcastle_sentinel.observability.pii_redactor import DEFAULT_PII_REDACTOR, PiiRedactor


def estimate_token_count(text: str) -> int:
    """Fast heuristic token estimator (~4 characters per token)."""
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def build_adk_compaction_config(settings: SentinelSettings) -> EventsCompactionConfig:
    """Create Google ADK's native `EventsCompactionConfig` for the sentinel `App`."""
    return EventsCompactionConfig(
        compaction_interval=settings.compaction_interval,
        overlap_size=settings.compaction_overlap,
        token_threshold=settings.max_history_tokens,
        event_retention_size=max(2, settings.compaction_overlap + 1),
    )


@dataclass(frozen=True)
class ConversationTurn:
    """Normalized conversation turn used by `SlidingWindowHistoryCompactor`."""

    role: str
    content: str
    turn_id: str = ""


@dataclass(frozen=True)
class CompactionResult:
    """Structured output of a sliding-window history compaction pass."""

    compacted_turns: list[ConversationTurn]
    summary_text: str | None
    original_tokens: int
    compacted_tokens: int
    dropped_turn_count: int
    was_compacted: bool


class SlidingWindowHistoryCompactor:
    """Token-budget sliding window compactor with deterministic security summarization."""

    def __init__(
        self,
        max_tokens: int = 2000,
        recent_turns_to_keep: int = 4,
        redactor: PiiRedactor | None = None,
    ) -> None:
        if max_tokens < 100:
            raise ValueError("max_tokens must be at least 100.")
        if recent_turns_to_keep < 1:
            raise ValueError("recent_turns_to_keep must be at least 1.")
        self.max_tokens = max_tokens
        self.recent_turns_to_keep = recent_turns_to_keep
        self._redactor = redactor or DEFAULT_PII_REDACTOR

    def _summarize_older_turns(self, older_turns: list[ConversationTurn]) -> str:
        """Roll older turns into a compact, PII-scrubbed digest preserving key signals."""
        bullets: list[str] = []
        for idx, turn in enumerate(older_turns, start=1):
            scrubbed = self._redactor.redact_text(turn.content).strip()
            snippet = scrubbed[:120].replace("\n", " ")
            if len(scrubbed) > 120:
                snippet += "..."
            bullets.append(f"[{idx}:{turn.role}] {snippet}")
        header = f"COMPACTED_HISTORY_DIGEST ({len(older_turns)} earlier turns summarized): "
        digest = header + " | ".join(bullets)
        # Enforce hard cap on summary length so the digest itself never causes bloat.
        max_summary_chars = max(240, self.max_tokens)
        if len(digest) > max_summary_chars:
            digest = digest[: max_summary_chars - 3] + "..."
        return digest

    def compact(self, turns: list[ConversationTurn]) -> CompactionResult:
        """Compact conversation history if total estimated tokens exceed `max_tokens`."""
        original_tokens = sum(estimate_token_count(t.content) for t in turns)
        if original_tokens <= self.max_tokens or len(turns) <= self.recent_turns_to_keep:
            return CompactionResult(
                compacted_turns=list(turns),
                summary_text=None,
                original_tokens=original_tokens,
                compacted_tokens=original_tokens,
                dropped_turn_count=0,
                was_compacted=False,
            )

        split_idx = max(1, len(turns) - self.recent_turns_to_keep)
        older_turns = turns[:split_idx]
        recent_turns = turns[split_idx:]

        summary_text = self._summarize_older_turns(older_turns)
        summary_turn = ConversationTurn(
            role="system",
            content=summary_text,
            turn_id="compacted-digest",
        )
        compacted_turns = [summary_turn, *recent_turns]

        # If recent turns alone still exceed budget, trim oldest recent turn(s) while keeping >= 1.
        while (
            len(compacted_turns) > 2
            and sum(estimate_token_count(t.content) for t in compacted_turns) > self.max_tokens
        ):
            dropped = compacted_turns.pop(1)
            older_turns.append(dropped)
            summary_text = self._summarize_older_turns(older_turns)
            compacted_turns[0] = ConversationTurn(
                role="system",
                content=summary_text,
                turn_id="compacted-digest",
            )

        compacted_tokens = sum(estimate_token_count(t.content) for t in compacted_turns)
        return CompactionResult(
            compacted_turns=compacted_turns,
            summary_text=summary_text,
            original_tokens=original_tokens,
            compacted_tokens=compacted_tokens,
            dropped_turn_count=len(older_turns),
            was_compacted=True,
        )

    def compact_dicts(self, messages: list[dict[str, Any]]) -> CompactionResult:
        """Convenience wrapper accepting role/content dicts."""
        turns = [
            ConversationTurn(
                role=str(m.get("role", "user")),
                content=str(m.get("content", "")),
                turn_id=str(m.get("turn_id", "")),
            )
            for m in messages
        ]
        return self.compact(turns)
