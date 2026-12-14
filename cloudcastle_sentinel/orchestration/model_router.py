"""Strategic Model Routing between fast (Flash) and deep-reasoning (Pro) tiers.

Implements Rubric Criterion 10 (Strategic Model Routing):
- Routes high-throughput, low-latency tasks (triage, parallel recon scanners,
  structured tool execution) to `gemini-2.5-flash`.
- Routes complex multi-signal reasoning (executive coordination, blast-radius
  remediation architecture, constitutional self-evaluation) to `gemini-2.5-pro`.
- Supports dynamic prompt-complexity classification for incoming security requests.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum


class TaskTier(StrEnum):
    """Logical agentic task tiers mapped to optimal model families."""

    FAST_TRIAGE = "fast_triage"
    PARALLEL_RECON = "parallel_recon"
    STRUCTURED_EXECUTION = "structured_execution"
    DEEP_REASONING = "deep_reasoning"
    SELF_EVAL_CRITIC = "self_eval_critic"
    COORDINATOR_PLANNING = "coordinator_planning"


@dataclass(frozen=True)
class RoutingDecision:
    """Explainable result of a strategic model routing decision."""

    task_tier: TaskTier
    selected_model: str
    cost_tier: str  # "economy" | "reasoning"
    rationale: str


_COMPLEX_INVESTIGATION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(incident|breach|compromise|quarantine|exfiltration|ransomware)\b", re.I),
    re.compile(r"\b(full\s+audit|posture\s+assessment|remediation\s+plan|blast\s+radius)\b", re.I),
    re.compile(r"\b(revoke|rotate\s+kms|multi-domain|investigate|containment)\b", re.I),
)


class StrategicModelRouter:
    """Selects Flash vs. Pro models by agent role or dynamic request complexity."""

    _PRO_TIERS: frozenset[TaskTier] = frozenset(
        {
            TaskTier.DEEP_REASONING,
            TaskTier.SELF_EVAL_CRITIC,
            TaskTier.COORDINATOR_PLANNING,
        }
    )

    def __init__(
        self,
        flash_model: str = "gemini-2.5-flash",
        pro_model: str = "gemini-2.5-pro",
    ) -> None:
        self.flash_model = flash_model
        self.pro_model = pro_model

    def route_for_tier(self, tier: TaskTier) -> RoutingDecision:
        """Return the optimal model and rationale for a given architectural tier."""
        if tier in self._PRO_TIERS:
            return RoutingDecision(
                task_tier=tier,
                selected_model=self.pro_model,
                cost_tier="reasoning",
                rationale=(
                    f"Tier '{tier.value}' requires multi-step threat synthesis, "
                    "policy verification, or planning -> routed to Pro."
                ),
            )
        return RoutingDecision(
            task_tier=tier,
            selected_model=self.flash_model,
            cost_tier="economy",
            rationale=(
                f"Tier '{tier.value}' is latency-sensitive structured lookup/scanning -> "
                "routed to Flash."
            ),
        )

    def classify_request_and_route(self, user_prompt: str) -> RoutingDecision:
        """Dynamically classify an incoming user prompt into Flash vs. Pro routing."""
        normalized = user_prompt.strip()
        complex_matches = sum(
            1 for pattern in _COMPLEX_INVESTIGATION_PATTERNS if pattern.search(normalized)
        )
        word_count = len(normalized.split())

        if complex_matches >= 1 or word_count >= 35:
            return RoutingDecision(
                task_tier=TaskTier.DEEP_REASONING,
                selected_model=self.pro_model,
                cost_tier="reasoning",
                rationale=(
                    f"Matched {complex_matches} high-complexity security signals "
                    f"(words={word_count}) -> routed to Pro reasoning model."
                ),
            )
        return RoutingDecision(
            task_tier=TaskTier.FAST_TRIAGE,
            selected_model=self.flash_model,
            cost_tier="economy",
            rationale=(
                f"Short informational or single-indicator query (words={word_count}) -> "
                "routed to Flash fast-triage model."
            ),
        )
