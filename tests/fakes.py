"""Deterministic scripted fake LLM (`BaseLlm`) for offline end-to-end ADK tests."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from typing import Any

from google.adk.models.base_llm import BaseLlm
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.genai import types
from pydantic import PrivateAttr


def _system_instruction_text(llm_request: LlmRequest) -> str:
    cfg = getattr(llm_request, "config", None)
    sys_inst = getattr(cfg, "system_instruction", None)
    if sys_inst is None:
        return ""
    if isinstance(sys_inst, str):
        return sys_inst
    if isinstance(sys_inst, list):
        return "\n".join(str(x) for x in sys_inst)
    parts = getattr(sys_inst, "parts", None)
    if parts:
        return "\n".join(getattr(p, "text", "") or "" for p in parts)
    return str(sys_inst)


def _completed_tool_names(llm_request: LlmRequest) -> list[str]:
    names: list[str] = []
    for content in llm_request.contents or []:
        for part in getattr(content, "parts", None) or []:
            fr = getattr(part, "function_response", None)
            if fr is not None and getattr(fr, "name", None):
                names.append(str(fr.name))
    return names


def _fn_call_response(name: str, args: dict[str, Any]) -> LlmResponse:
    return LlmResponse(
        content=types.Content(
            role="model",
            parts=[types.Part(function_call=types.FunctionCall(name=name, args=args))],
        )
    )


def _text_response(text: str) -> LlmResponse:
    return LlmResponse(
        content=types.Content(role="model", parts=[types.Part(text=text)])
    )


class ScriptedSecurityLlm(BaseLlm):
    """Deterministic `BaseLlm` driving the full CloudCastle Sentinel multi-agent graph offline."""

    model: str = "gemini-2.5-flash"
    _call_log: list[dict[str, Any]] = PrivateAttr(default_factory=list)
    _critic_round: int = PrivateAttr(default=0)
    _architect_round: int = PrivateAttr(default=0)

    @classmethod
    def supported_models(cls) -> list[str]:
        return [r"gemini-.*"]

    @property
    def call_log(self) -> list[dict[str, Any]]:
        return self._call_log

    async def generate_content_async(
        self,
        llm_request: LlmRequest,
        stream: bool = False,
    ) -> AsyncGenerator[LlmResponse, None]:
        del stream
        instruction = _system_instruction_text(llm_request)
        done_tools = _completed_tool_names(llm_request)

        role_tag = "unknown"
        for candidate in (
            "castellan_coordinator",
            "quick_triage_scout",
            "iam_sentinel_agent",
            "perimeter_watch_agent",
            "threat_intel_scout_agent",
            "remediation_architect_agent",
            "policy_self_eval_critic_agent",
            "containment_executor_agent",
        ):
            if f"(`{candidate}`)" in instruction:
                role_tag = candidate
                break

        self._call_log.append(
            {"model": self.model, "role": role_tag, "done_tools": list(done_tools)}
        )

        # 1. Coordinator delegates to sentinel_incident_pipeline
        if role_tag == "castellan_coordinator":
            if "transfer_to_agent" not in done_tools:
                yield _fn_call_response(
                    "transfer_to_agent",
                    {"agent_name": "sentinel_incident_pipeline"},
                )
                return
            yield _text_response(
                "Executive CSOC Briefing: Completed parallel recon, self-evaluated remediation "
                "plan (96/100), logged ticket INC-202601, and paused workload quarantine for HITL."
            )
            return

        # 2. Parallel Branch A: IAM Sentinel
        if role_tag == "iam_sentinel_agent":
            if "inspect_iam_policy_bindings" not in done_tools:
                yield _fn_call_response(
                    "inspect_iam_policy_bindings",
                    {
                        "project_id": "nk-citadel-prod-01",
                        "include_inherited_roles": True,
                        "minimum_severity": "high",
                    },
                )
                return
            if "detect_stale_service_account_keys" not in done_tools:
                yield _fn_call_response(
                    "detect_stale_service_account_keys",
                    {"project_id": "nk-citadel-prod-01", "max_key_age_days": 90},
                )
                return
            yield _text_response(
                "IAM Recon Summary: sir-galahad-bot holds roles/owner with stale 247-day key "
                "nk-key-991a4c last used from 198.51.100.77."
            )
            return

        # 3. Parallel Branch B: Perimeter Watch
        if role_tag == "perimeter_watch_agent":
            if "scan_vpc_firewall_ingress_rules" not in done_tools:
                yield _fn_call_response(
                    "scan_vpc_firewall_ingress_rules",
                    {
                        "project_id": "nk-citadel-prod-01",
                        "vpc_network": "citadel-core-vpc",
                        "flag_open_cidrs_only": True,
                    },
                )
                return
            if "inspect_storage_bucket_public_exposure" not in done_tools:
                yield _fn_call_response(
                    "inspect_storage_bucket_public_exposure",
                    {
                        "project_id": "nk-citadel-prod-01",
                        "include_uniform_access_checks": True,
                    },
                )
                return
            yield _text_response(
                "Perimeter Recon Summary: allow-drawbridge-ssh-any exposes tcp:22/3389 to "
                "0.0.0.0/0 and nk-royal-treasury-archive is publicly readable."
            )
            return

        # 4. Parallel Branch C: Threat Intel Scout
        if role_tag == "threat_intel_scout_agent":
            if "correlate_ioc_reputation" not in done_tools:
                yield _fn_call_response(
                    "correlate_ioc_reputation",
                    {"indicator_value": "198.51.100.77", "indicator_type": "ip"},
                )
                return
            if "lookup_mitre_cloud_technique" not in done_tools:
                yield _fn_call_response(
                    "lookup_mitre_cloud_technique",
                    {"technique_id": "T1078.004"},
                )
                return
            yield _text_response(
                "Threat Intel Summary: 198.51.100.77 is malicious (94% confidence, "
                "GOBLIN-C2-SYNDICATE) linked to MITRE T1078.004 and T1530."
            )
            return

        # 5. Refinement Loop — Remediation Architect
        if role_tag == "remediation_architect_agent":
            if "estimate_remediation_blast_radius" not in done_tools:
                yield _fn_call_response(
                    "estimate_remediation_blast_radius",
                    {
                        "project_id": "nk-citadel-prod-01",
                        "target_resource": "gke-keep-bastion-01",
                        "proposed_action": "quarantine_workload",
                    },
                )
                return
            if "draft_least_privilege_policy" not in done_tools:
                yield _fn_call_response(
                    "draft_least_privilege_policy",
                    {
                        "principal": "serviceAccount:sir-galahad-bot@nk-citadel-prod-01.iam.gserviceaccount.example",
                        "current_role": "roles/owner",
                        "required_capabilities": ["push_container_images"],
                    },
                )
                return
            self._architect_round += 1
            if self._architect_round == 1:
                yield _text_response(
                    "Draft v1 Remediation Plan: Narrow sir-galahad-bot to least-privilege "
                    "roles/artifactregistry.writer and isolate gke-keep-bastion-01."
                )
            else:
                yield _text_response(
                    "Draft v2 Remediation Plan: Enforce least-privilege roles/artifactregistry.writer, "
                    "restrict SSH to IAP, require HITL human approval for quarantining "
                    "gke-keep-bastion-01, and preserve explicit rollback commands."
                )
            return

        # 6. Refinement Loop — Policy Self-Eval Critic
        if role_tag == "policy_self_eval_critic_agent":
            if "approve_and_exit_refinement_loop" not in done_tools:
                self._critic_round += 1
                if self._critic_round == 1:
                    yield _fn_call_response(
                        "approve_and_exit_refinement_loop",
                        {
                            "quality_score": 72,
                            "has_rollback_plan": False,
                            "respects_least_privilege": True,
                            "flags_hitl_actions": False,
                            "rationale": "Draft v1 lacks explicit rollback commands and HITL approval markers.",
                        },
                    )
                else:
                    yield _fn_call_response(
                        "approve_and_exit_refinement_loop",
                        {
                            "quality_score": 96,
                            "has_rollback_plan": True,
                            "respects_least_privilege": True,
                            "flags_hitl_actions": True,
                            "rationale": "Draft v2 satisfies all CloudCastle Constitutional articles.",
                        },
                    )
                return
            yield _text_response(
                f"Self-eval verdict recorded for round {self._critic_round}."
            )
            return

        # 7. Containment Executor (low-risk ticket + high-stakes HITL-paused quarantine)
        if role_tag == "containment_executor_agent":
            if "tag_security_finding_ticket" not in done_tools:
                yield _fn_call_response(
                    "tag_security_finding_ticket",
                    {
                        "incident_id": "INC-202601",
                        "severity": "critical",
                        "summary": "Confirmed stale owner key, open SSH firewall, public restricted bucket, and malicious C2 IP in nk-citadel-prod-01.",
                        "tags": ["iam-owner", "open-ssh", "public-bucket", "c2-ioc"],
                    },
                )
                return
            if "quarantine_compromised_workload" not in done_tools:
                yield _fn_call_response(
                    "quarantine_compromised_workload",
                    {
                        "project_id": "nk-citadel-prod-01",
                        "workload_id": "gke-keep-bastion-01",
                        "incident_id": "INC-202601",
                        "justification": "Confirmed malicious C2 IP 198.51.100.77 and exposed bastion SSH ingress.",
                        "preserve_forensic_snapshot": True,
                    },
                )
                return
            yield _text_response(
                "Containment Report: Logged INC-202601 and paused workload quarantine "
                "for Human-in-the-Loop operator approval."
            )
            return

        # Quick triage or fallback
        yield _text_response("Quick triage completed with synthetic threat intel.")
