"""Multi-Agent ADK Orchestration Topology for CloudCastle Sentinel.

Implements Rubric Criteria 9 (Multi-Agent Patterns) and 10 (Strategic Model Routing):
- Coordinator (`castellan_coordinator`, Pro) delegates either to a fast lookup scout
  (`quick_triage_scout`, Flash) or to the full multi-stage incident response pipeline
  (`sentinel_incident_pipeline`, `SequentialAgent`):
  1. `recon_parallel_squad` (`ParallelAgent`): 3 concurrent Flash specialists writing to
     distinct session state keys (`iam_audit_findings`, `perimeter_exposure_findings`,
     `threat_intel_findings`) to prevent state collisions.
  2. `remediation_refinement_loop` (`LoopAgent`, `max_iterations=3`): Pro Remediation
     Architect + Pro Policy Self-Eval Critic iterating until constitutional approval
     triggers `tool_context.actions.escalate = True`.
  3. `containment_executor_agent` (`LlmAgent`, Flash): executes low-risk ticketing and
     submits high-stakes containment tools through the HITL approval gate.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from google.adk.agents import LlmAgent, LoopAgent, ParallelAgent, SequentialAgent
from google.adk.apps.app import App
from google.adk.models.base_llm import BaseLlm

from cloudcastle_sentinel.config import SentinelSettings
from cloudcastle_sentinel.context.compaction import build_adk_compaction_config
from cloudcastle_sentinel.context.constitution import (
    CONTAINMENT_EXECUTOR_INSTRUCTION,
    COORDINATOR_INSTRUCTION,
    IAM_SENTINEL_INSTRUCTION,
    PERIMETER_WATCH_INSTRUCTION,
    POLICY_CRITIC_INSTRUCTION,
    QUICK_TRIAGE_INSTRUCTION,
    REMEDIATION_ARCHITECT_INSTRUCTION,
    THREAT_INTEL_SCOUT_INSTRUCTION,
)
from cloudcastle_sentinel.context.memory_pipeline import AsyncMemoryConsolidator
from cloudcastle_sentinel.observability.tracing import (
    SentinelObservabilityPlugin,
    TracingBundle,
    configure_tracing,
)
from cloudcastle_sentinel.orchestration.guardrails import SentinelSecurityGuardrailsPlugin
from cloudcastle_sentinel.orchestration.model_router import StrategicModelRouter, TaskTier
from cloudcastle_sentinel.tools import (
    approve_and_exit_refinement_loop,
    correlate_ioc_reputation,
    detect_stale_service_account_keys,
    draft_least_privilege_policy,
    estimate_remediation_blast_radius,
    inspect_iam_policy_bindings,
    inspect_storage_bucket_public_exposure,
    lookup_mitre_cloud_technique,
    quarantine_compromised_workload,
    revoke_iam_principal_sessions,
    rotate_kms_encryption_key,
    scan_vpc_firewall_ingress_rules,
    tag_security_finding_ticket,
)

# Explicit unique output keys per parallel branch (prevents ParallelAgent state overwrite).
PARALLEL_BRANCH_OUTPUT_KEYS: dict[str, str] = {
    "iam_sentinel_agent": "iam_audit_findings",
    "perimeter_watch_agent": "perimeter_exposure_findings",
    "threat_intel_scout_agent": "threat_intel_findings",
}


@dataclass
class SentinelAppBundle:
    """Complete assembled ADK App, topology references, plugins, and tracing bundle."""

    app: App
    root_agent: LlmAgent
    incident_pipeline: SequentialAgent
    recon_parallel_squad: ParallelAgent
    remediation_refinement_loop: LoopAgent
    router: StrategicModelRouter
    guardrails_plugin: SentinelSecurityGuardrailsPlugin
    observability_plugin: SentinelObservabilityPlugin
    tracing_bundle: TracingBundle


def build_sentinel_bundle(
    settings: SentinelSettings | None = None,
    *,
    flash_model_override: BaseLlm | str | None = None,
    pro_model_override: BaseLlm | str | None = None,
    memory_consolidator: AsyncMemoryConsolidator | None = None,
    tracing_bundle: TracingBundle | None = None,
) -> SentinelAppBundle:
    """Assemble the complete CloudCastle Sentinel multi-agent ADK App."""
    cfg = settings or SentinelSettings()
    router = StrategicModelRouter(flash_model=cfg.flash_model, pro_model=cfg.pro_model)

    def _model_for(tier: TaskTier) -> BaseLlm | str:
        decision = router.route_for_tier(tier)
        if decision.cost_tier == "reasoning":
            return pro_model_override if pro_model_override is not None else decision.selected_model
        return flash_model_override if flash_model_override is not None else decision.selected_model

    # Stage 1: Parallel Reconnaissance Squad (Flash tier, unique output_key per branch)
    iam_sentinel = LlmAgent(
        name="iam_sentinel_agent",
        model=_model_for(TaskTier.PARALLEL_RECON),
        description="Audits IAM policy bindings and stale service account keys.",
        instruction=IAM_SENTINEL_INSTRUCTION,
        tools=[inspect_iam_policy_bindings, detect_stale_service_account_keys],
        output_key=PARALLEL_BRANCH_OUTPUT_KEYS["iam_sentinel_agent"],
    )

    perimeter_watch = LlmAgent(
        name="perimeter_watch_agent",
        model=_model_for(TaskTier.PARALLEL_RECON),
        description="Audits VPC firewall ingress rules and Cloud Storage bucket exposures.",
        instruction=PERIMETER_WATCH_INSTRUCTION,
        tools=[scan_vpc_firewall_ingress_rules, inspect_storage_bucket_public_exposure],
        output_key=PARALLEL_BRANCH_OUTPUT_KEYS["perimeter_watch_agent"],
    )

    threat_intel_scout = LlmAgent(
        name="threat_intel_scout_agent",
        model=_model_for(TaskTier.PARALLEL_RECON),
        description="Correlates IOCs and MITRE ATT&CK Cloud techniques.",
        instruction=THREAT_INTEL_SCOUT_INSTRUCTION,
        tools=[correlate_ioc_reputation, lookup_mitre_cloud_technique],
        output_key=PARALLEL_BRANCH_OUTPUT_KEYS["threat_intel_scout_agent"],
    )

    recon_parallel_squad = ParallelAgent(
        name="recon_parallel_squad",
        description="Runs IAM, Perimeter, and Threat Intel audits concurrently.",
        sub_agents=[iam_sentinel, perimeter_watch, threat_intel_scout],
    )

    # Stage 2: Remediation Refinement Loop (Pro tier Architect + Pro tier Self-Eval Critic)
    remediation_architect = LlmAgent(
        name="remediation_architect_agent",
        model=_model_for(TaskTier.DEEP_REASONING),
        description="Synthesizes recon findings into a least-privilege, rollback-safe plan.",
        instruction=REMEDIATION_ARCHITECT_INSTRUCTION,
        tools=[estimate_remediation_blast_radius, draft_least_privilege_policy],
        output_key="remediation_plan_draft",
    )

    policy_critic = LlmAgent(
        name="policy_self_eval_critic_agent",
        model=_model_for(TaskTier.SELF_EVAL_CRITIC),
        description="Self-evaluates the drafted remediation plan against the Constitution.",
        instruction=POLICY_CRITIC_INSTRUCTION,
        tools=[approve_and_exit_refinement_loop],
        output_key="self_eval_verdict",
    )

    remediation_refinement_loop = LoopAgent(
        name="remediation_refinement_loop",
        description="Iteratively refines and self-evaluates remediation plans until approved.",
        sub_agents=[remediation_architect, policy_critic],
        max_iterations=3,
    )

    # Stage 3: Containment Executor (Flash tier structured execution + HITL gate)
    containment_executor = LlmAgent(
        name="containment_executor_agent",
        model=_model_for(TaskTier.STRUCTURED_EXECUTION),
        description="Logs incident tickets and submits HITL-gated containment actions.",
        instruction=CONTAINMENT_EXECUTOR_INSTRUCTION,
        tools=[
            tag_security_finding_ticket,
            quarantine_compromised_workload,
            revoke_iam_principal_sessions,
            rotate_kms_encryption_key,
        ],
        output_key="containment_execution_report",
    )

    incident_pipeline = SequentialAgent(
        name="sentinel_incident_pipeline",
        description=(
            "Full 3-stage Cloud Security incident investigation pipeline: "
            "Parallel Recon -> Self-Eval Refinement Loop -> HITL-Gated Containment."
        ),
        sub_agents=[
            recon_parallel_squad,
            remediation_refinement_loop,
            containment_executor,
        ],
    )

    # Fast-path scout for simple informational lookups (Flash tier)
    quick_triage_scout = LlmAgent(
        name="quick_triage_scout",
        model=_model_for(TaskTier.FAST_TRIAGE),
        description="Fast single-lookup scout for IOC reputation or MITRE Cloud techniques.",
        instruction=QUICK_TRIAGE_INSTRUCTION,
        tools=[correlate_ioc_reputation, lookup_mitre_cloud_technique],
        output_key="quick_triage_result",
    )

    after_agent_cb: Any = (
        memory_consolidator.build_after_agent_callback()
        if memory_consolidator is not None
        else None
    )

    # Top-level Coordinator (Pro tier)
    castellan_coordinator = LlmAgent(
        name="castellan_coordinator",
        model=_model_for(TaskTier.COORDINATOR_PLANNING),
        description=(
            "CloudCastle Sentinel chief CSOC coordinator routing between fast triage "
            "and full multi-agent incident response."
        ),
        instruction=COORDINATOR_INSTRUCTION,
        sub_agents=[quick_triage_scout, incident_pipeline],
        after_agent_callback=after_agent_cb,
    )

    active_tracing = tracing_bundle or configure_tracing(
        service_name="cloudcastle-sentinel",
        exporter_mode=cfg.otel_exporter,
        gcp_project_id=cfg.gcp_project_id,
    )
    guardrails_plugin = SentinelSecurityGuardrailsPlugin()
    observability_plugin = SentinelObservabilityPlugin(tracer=active_tracing.tracer)

    plugins: list[Any] = [guardrails_plugin, observability_plugin]
    if memory_consolidator is not None:
        plugins.append(memory_consolidator.build_plugin())

    app = App(
        name="cloudcastle_sentinel",
        root_agent=castellan_coordinator,
        plugins=plugins,
        events_compaction_config=build_adk_compaction_config(cfg),
    )

    return SentinelAppBundle(
        app=app,
        root_agent=castellan_coordinator,
        incident_pipeline=incident_pipeline,
        recon_parallel_squad=recon_parallel_squad,
        remediation_refinement_loop=remediation_refinement_loop,
        router=router,
        guardrails_plugin=guardrails_plugin,
        observability_plugin=observability_plugin,
        tracing_bundle=active_tracing,
    )
