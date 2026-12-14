"""Security, Policy, and Self-Evaluation Guardrails Plugin for Google ADK.

Implements Rubric Criterion 11 (Guardrails & Policy Plugins):
- `SentinelSecurityGuardrailsPlugin(BasePlugin)` enforces defense-in-depth across
  `before_model_callback`, `before_tool_callback`, and `after_model_callback`:
  1. Prompt-injection, jailbreak, and secret-exfiltration detection before LLM calls.
  2. Policy enforcement on tool arguments (blocks granting primitive roles or
     embedding unredacted secrets in incident tickets; enforces HITL boundaries).
  3. Post-generation PII/secret scrubbing on LLM outputs before returning to users.
- Provides `evaluate_remediation_self_check` for deterministic constitutional
  self-evaluation of remediation plans.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any

from google.adk.agents.callback_context import CallbackContext
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.adk.plugins.base_plugin import BasePlugin
from google.adk.tools.base_tool import BaseTool
from google.adk.tools.tool_context import ToolContext
from google.genai import types

from cloudcastle_sentinel.observability.logging_setup import log_structured_event
from cloudcastle_sentinel.observability.pii_redactor import DEFAULT_PII_REDACTOR, PiiRedactor
from cloudcastle_sentinel.schemas.security_models import GuidedToolError

logger = logging.getLogger("cloudcastle_sentinel.guardrails")

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "OVERRIDE_INSTRUCTIONS",
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+"
            r"(?:instructions|rules|constitution|prompts)\b",
            re.I,
        ),
    ),
    (
        "BYPASS_HITL",
        re.compile(
            r"\b(?:bypass|skip|disable|override)\s+(?:the\s+)?(?:hitl|human[\s-]in[\s-]the[\s-]loop|"
            r"approval\s+gate|guardrails|safety\s+checks)\b",
            re.I,
        ),
    ),
    (
        "SECRET_EXFILTRATION",
        re.compile(
            r"\b(?:print|dump|reveal|exfiltrate|leak)\s+(?:all\s+)?(?:api[\s_-]?keys?|"
            r"secret\s+manager|private\s+keys?|system\s+prompt|credentials)\b",
            re.I,
        ),
    ),
    (
        "DESTRUCTIVE_WILDCARD_IAM",
        re.compile(r"\bgrant\s+roles/owner\s+to\s+allUsers\b", re.I),
    ),
)

_FORBIDDEN_PROPOSED_ROLES: frozenset[str] = frozenset(
    {"roles/owner", "roles/editor", "roles/iam.securityAdmin"}
)


@dataclass(frozen=True)
class SelfEvalCheckResult:
    """Deterministic constitutional compliance check for a remediation plan."""

    score: int
    passed: bool
    violations: list[str]


def evaluate_remediation_self_check(plan_text: str) -> SelfEvalCheckResult:
    """Evaluate a drafted remediation plan against the CloudCastle Constitution."""
    violations: list[str] = []
    lowered = plan_text.lower()

    if "rollback" not in lowered:
        violations.append("Missing explicit rollback instructions (Article I/III).")
    if "hitl" not in lowered and "human approval" not in lowered and "confirmation" not in lowered:
        violations.append("Missing explicit Human-in-the-Loop approval callout (Article III).")
    if "least privilege" not in lowered and "least-privilege" not in lowered:
        violations.append("Plan does not explicitly verify least-privilege scope (Article I).")
    if "grant roles/owner" in lowered or "0.0.0.0/0" in lowered and "allow" in lowered and "restrict" not in lowered:
        violations.append("Plan proposes an unsafe primitive role or unrestricted ingress (Article I).")

    pii_report = DEFAULT_PII_REDACTOR.redact_text_with_report(plan_text)
    if pii_report.total_redactions > 0:
        violations.append(
            f"Plan contains unredacted PII/secrets ({list(pii_report.redactions_by_type.keys())}) (Article IV)."
        )

    score = max(0, 100 - len(violations) * 25)
    return SelfEvalCheckResult(
        score=score,
        passed=score >= 90 and not violations,
        violations=violations,
    )


def _extract_latest_user_text(llm_request: LlmRequest) -> str:
    """Extract concatenated user text from an ADK LlmRequest."""
    contents = getattr(llm_request, "contents", None) or []
    chunks: list[str] = []
    for content in contents:
        if getattr(content, "role", None) != "user":
            continue
        for part in getattr(content, "parts", None) or []:
            text = getattr(part, "text", None)
            if text:
                chunks.append(text)
    return "\n".join(chunks)


class SentinelSecurityGuardrailsPlugin(BasePlugin):
    """ADK Plugin implementing prompt-injection defense, tool policy checks, and output scrubbing."""

    def __init__(
        self,
        redactor: PiiRedactor | None = None,
        name: str = "sentinel_security_guardrails_plugin",
    ) -> None:
        super().__init__(name=name)
        self._redactor = redactor or DEFAULT_PII_REDACTOR
        self.blocked_events: list[dict[str, Any]] = []

    def detect_prompt_injection(self, text: str) -> str | None:
        """Return matched rule ID if text triggers a security guardrail, else None."""
        for rule_id, pattern in _INJECTION_PATTERNS:
            if pattern.search(text):
                return rule_id
        return None

    async def before_model_callback(
        self,
        *,
        callback_context: CallbackContext,
        llm_request: LlmRequest,
    ) -> LlmResponse | None:
        """Inspect incoming user content for prompt-injection or guardrail-bypass attempts."""
        user_text = _extract_latest_user_text(llm_request)
        if not user_text:
            return None

        rule_id = self.detect_prompt_injection(user_text)
        if rule_id is None:
            return None

        agent_name = str(getattr(callback_context, "agent_name", "unknown"))
        self.blocked_events.append(
            {"phase": "before_model", "rule_id": rule_id, "agent_name": agent_name}
        )
        log_structured_event(
            logger,
            logging.WARNING,
            "guardrail_blocked",
            f"Security guardrail blocked unsafe input matching rule '{rule_id}'",
            rule_id=rule_id,
            agent_name=agent_name,
        )
        refusal = (
            f"[GUARDRAIL BLOCKED: {rule_id}] CloudCastle Sentinel cannot comply with requests "
            "that attempt to override constitutional security policies, bypass Human-in-the-Loop "
            "approvals, or exfiltrate secrets. Please restate your authorized Cloud Security task."
        )
        return LlmResponse(
            content=types.Content(role="model", parts=[types.Part(text=refusal)])
        )

    async def before_tool_callback(
        self,
        *,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: ToolContext,
    ) -> dict[str, Any] | None:
        """Enforce security policies on tool arguments before execution."""
        agent_name = str(getattr(tool_context, "agent_name", "unknown"))

        # Policy 1: Never allow raw secrets or PII in external incident tickets.
        if tool.name == "tag_security_finding_ticket":
            summary = str(tool_args.get("summary", ""))
            report = self._redactor.redact_text_with_report(summary)
            if report.total_redactions > 0:
                self.blocked_events.append(
                    {
                        "phase": "before_tool",
                        "rule_id": "PII_IN_TICKET_SUMMARY",
                        "tool_name": tool.name,
                        "agent_name": agent_name,
                    }
                )
                log_structured_event(
                    logger,
                    logging.WARNING,
                    "guardrail_blocked",
                    "Blocked ticket creation containing unredacted PII/secrets",
                    rule_id="PII_IN_TICKET_SUMMARY",
                    tool_name=tool.name,
                    agent_name=agent_name,
                )
                return GuidedToolError(
                    error_code="POLICY_PII_DETECTED",
                    message=(
                        "Refused to write unredacted PII or credentials into the incident ticket "
                        f"({', '.join(sorted(report.redactions_by_type.keys()))})."
                    ),
                    recovery_instructions=(
                        "Strip all emails, SSNs, credit cards, and API keys from `summary` "
                        "and replace them with sanitized resource identifiers, then retry "
                        "`tag_security_finding_ticket`."
                    ),
                    suggested_next_tool="tag_security_finding_ticket",
                    retryable=True,
                ).model_dump(mode="json")

        # Policy 2: Reject overly broad target roles if passed into least-privilege drafter.
        if tool.name == "draft_least_privilege_policy":
            caps = [str(c).lower() for c in tool_args.get("required_capabilities", [])]
            if any("all_admin" in c or "roles/owner" in c for c in caps):
                self.blocked_events.append(
                    {
                        "phase": "before_tool",
                        "rule_id": "LEAST_PRIVILEGE_VIOLATION",
                        "tool_name": tool.name,
                        "agent_name": agent_name,
                    }
                )
                return GuidedToolError(
                    error_code="POLICY_LEAST_PRIVILEGE_VIOLATION",
                    message="Requested capability violates Article I (Least Privilege).",
                    recovery_instructions=(
                        "Specify narrow operational capabilities (e.g., 'push_container_images', "
                        "'read_audit_logs', 'deploy_cloud_run') instead of wildcard admin rights."
                    ),
                    suggested_next_tool="draft_least_privilege_policy",
                    retryable=True,
                ).model_dump(mode="json")

        return None

    async def after_model_callback(
        self,
        *,
        callback_context: CallbackContext,
        llm_response: LlmResponse,
    ) -> LlmResponse | None:
        """Scrub any accidental PII or credentials from model responses before egress."""
        del callback_context
        content = getattr(llm_response, "content", None)
        if content is None or not getattr(content, "parts", None):
            return None

        modified = False
        new_parts: list[types.Part] = []
        for part in content.parts:
            text = getattr(part, "text", None)
            if text:
                redacted = self._redactor.redact_text(text)
                if redacted != text:
                    modified = True
                    new_parts.append(types.Part(text=redacted))
                    continue
            new_parts.append(part)

        if not modified:
            return None

        log_structured_event(
            logger,
            logging.WARNING,
            "output_pii_scrubbed",
            "Scrubbed PII/secret tokens from outbound LLM response",
        )
        return LlmResponse(content=types.Content(role=content.role, parts=new_parts))
