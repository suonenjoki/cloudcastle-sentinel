"""Multi-agent orchestration, strategic routing, guardrails, and HITL hooks."""

from cloudcastle_sentinel.orchestration.agents import (
    PARALLEL_BRANCH_OUTPUT_KEYS,
    SentinelAppBundle,
    build_sentinel_bundle,
)
from cloudcastle_sentinel.orchestration.guardrails import (
    SelfEvalCheckResult,
    SentinelSecurityGuardrailsPlugin,
    evaluate_remediation_self_check,
)
from cloudcastle_sentinel.orchestration.hitl import (
    DEFAULT_APPROVAL_GATE,
    HIGH_STAKES_TOOLS,
    ApprovalTicket,
    HumanApprovalGate,
)
from cloudcastle_sentinel.orchestration.model_router import (
    RoutingDecision,
    StrategicModelRouter,
    TaskTier,
)

__all__ = [
    "ApprovalTicket",
    "DEFAULT_APPROVAL_GATE",
    "HIGH_STAKES_TOOLS",
    "HumanApprovalGate",
    "PARALLEL_BRANCH_OUTPUT_KEYS",
    "RoutingDecision",
    "SelfEvalCheckResult",
    "SentinelAppBundle",
    "SentinelSecurityGuardrailsPlugin",
    "StrategicModelRouter",
    "TaskTier",
    "build_sentinel_bundle",
    "evaluate_remediation_self_check",
]
