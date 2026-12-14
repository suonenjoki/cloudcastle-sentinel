"""Strict Pydantic v2 input, output, error-recovery, and evaluation schemas.

Implements Rubric Criteria 3 (Explicit JSON Schemas) and 4 (Guided Error Handling):
- Every tool input and output uses strict Pydantic models with `extra="forbid"`,
  explicit typed fields (never open-ended `dict[str, Enum]`), bounded ranges,
  and human-readable `Field` descriptions to constrain LLM arguments.
- Tool error responses return `GuidedToolError` with actionable recovery steps
  and a suggested follow-up tool so the LLM self-corrects rather than crashing.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class SeverityLevel(StrEnum):
    """Standardized CloudCastle Sentinel severity scale."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EnvironmentTier(StrEnum):
    """Deployment tier of a synthetic NebulaKeep Cloud project."""

    SANDBOX = "sandbox"
    STAGING = "staging"
    PRODUCTION = "production"


class GuidedToolError(BaseModel):
    """Structured error payload returned to the LLM with explicit recovery instructions."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["error"] = Field(default="error", description="Fixed failure marker.")
    error_code: str = Field(
        ...,
        min_length=3,
        max_length=64,
        description="Machine-readable error identifier (e.g., UNKNOWN_PROJECT_ID).",
    )
    message: str = Field(
        ...,
        min_length=5,
        description="Concise human-readable summary of why the tool invocation failed.",
    )
    recovery_instructions: str = Field(
        ...,
        min_length=10,
        description="Actionable step-by-step instructions the LLM should follow to recover.",
    )
    suggested_next_tool: str | None = Field(
        default=None,
        description="Optional name of a safer or discovery tool to call next.",
    )
    valid_options: list[str] = Field(
        default_factory=list,
        description="Allowed enum values, project IDs, or resource IDs to guide retry.",
    )
    retryable: bool = Field(
        default=True,
        description="Whether retrying with corrected arguments is expected to succeed.",
    )


# ---------------------------------------------------------------------------
# IAM Inspection & Least-Privilege Schemas
# ---------------------------------------------------------------------------


class InspectIamPolicyInput(BaseModel):
    """Strict input schema for `inspect_iam_policy_bindings`."""

    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(
        ...,
        pattern=r"^[a-z][a-z0-9-]{4,35}$",
        description="Synthetic NebulaKeep Cloud project ID (e.g., 'nk-citadel-prod-01').",
    )
    include_inherited_roles: bool = Field(
        default=True,
        description="Whether to include folder/organization inherited IAM bindings.",
    )
    minimum_severity: SeverityLevel = Field(
        default=SeverityLevel.MEDIUM,
        description="Filter out bindings ranked below this severity threshold.",
    )


class IamBindingFinding(BaseModel):
    """A single risky IAM policy binding discovered during inspection."""

    model_config = ConfigDict(extra="forbid")

    principal: str = Field(..., description="IAM principal identifier (user or service account).")
    role: str = Field(..., description="Assigned IAM role (e.g., 'roles/owner').")
    risk_reason: str = Field(..., description="Why this binding violates least privilege.")
    severity: SeverityLevel = Field(..., description="Risk severity rating.")
    recommended_role: str = Field(..., description="Narrower least-privilege replacement role.")


class InspectIamPolicyOutput(BaseModel):
    """Strict output schema for `inspect_iam_policy_bindings`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    project_id: str = Field(..., description="Audited project ID.")
    environment_tier: EnvironmentTier = Field(..., description="Project environment tier.")
    total_bindings_scanned: int = Field(..., ge=0, description="Number of bindings inspected.")
    findings: list[IamBindingFinding] = Field(
        default_factory=list, description="Risky IAM bindings matching the severity filter."
    )


class DetectStaleKeysInput(BaseModel):
    """Strict input schema for `detect_stale_service_account_keys`."""

    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(
        ...,
        pattern=r"^[a-z][a-z0-9-]{4,35}$",
        description="Target synthetic project ID to inspect for old user-managed SA keys.",
    )
    max_key_age_days: int = Field(
        default=90,
        ge=1,
        le=3650,
        description="Maximum compliant key age in days before flagging as stale.",
    )


class StaleServiceAccountKey(BaseModel):
    """Metadata describing a stale or unrotated user-managed service account key."""

    model_config = ConfigDict(extra="forbid")

    service_account: str = Field(..., description="Synthetic service account email.")
    key_id: str = Field(..., description="Opaque synthetic key identifier.")
    age_days: int = Field(..., ge=0, description="Age of the key in days.")
    last_used_source_ip: str = Field(..., description="RFC 5737 synthetic IP of last usage.")
    severity: SeverityLevel = Field(..., description="Risk severity rating.")


class DetectStaleKeysOutput(BaseModel):
    """Strict output schema for `detect_stale_service_account_keys`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    project_id: str = Field(..., description="Audited project ID.")
    max_key_age_days: int = Field(..., ge=1, description="Policy threshold applied.")
    stale_keys: list[StaleServiceAccountKey] = Field(
        default_factory=list, description="Service account keys exceeding the age threshold."
    )


class DraftLeastPrivilegePolicyInput(BaseModel):
    """Strict input schema for `draft_least_privilege_policy`."""

    model_config = ConfigDict(extra="forbid")

    principal: str = Field(
        ...,
        min_length=5,
        description="Target IAM principal to narrow permissions for.",
    )
    current_role: str = Field(
        ...,
        pattern=r"^roles/[a-zA-Z0-9._-]+$",
        description="Current overly broad IAM role (e.g., 'roles/owner').",
    )
    required_capabilities: list[str] = Field(
        ...,
        min_length=1,
        max_length=10,
        description="Explicit list of business capabilities the principal actually needs.",
    )


class DraftLeastPrivilegePolicyOutput(BaseModel):
    """Strict output schema for `draft_least_privilege_policy`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    principal: str = Field(..., description="Target IAM principal.")
    previous_role: str = Field(..., description="Original broad role.")
    proposed_roles: list[str] = Field(..., description="Recommended least-privilege roles.")
    removed_high_risk_permissions: list[str] = Field(
        ..., description="High-risk permissions eliminated by the change."
    )
    rollback_command: str = Field(
        ..., description="Explicit rollback command to restore access if needed."
    )


# ---------------------------------------------------------------------------
# Perimeter & Storage Exposure Schemas
# ---------------------------------------------------------------------------


class ScanVpcFirewallInput(BaseModel):
    """Strict input schema for `scan_vpc_firewall_ingress_rules`."""

    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(
        ...,
        pattern=r"^[a-z][a-z0-9-]{4,35}$",
        description="Target synthetic project ID.",
    )
    vpc_network: str = Field(
        default="citadel-core-vpc",
        pattern=r"^[a-z][a-z0-9-]{2,40}$",
        description="VPC network name to audit.",
    )
    flag_open_cidrs_only: bool = Field(
        default=True,
        description="When true, report only ingress rules allowing 0.0.0.0/0 or ::/0.",
    )


class FirewallRuleExposure(BaseModel):
    """A risky VPC firewall ingress rule."""

    model_config = ConfigDict(extra="forbid")

    rule_name: str = Field(..., description="Firewall rule identifier.")
    source_cidr: str = Field(..., description="Permitted ingress CIDR range.")
    allowed_ports: list[str] = Field(..., description="Exposed TCP/UDP ports.")
    target_tag: str = Field(..., description="Workload network tag targeted by the rule.")
    severity: SeverityLevel = Field(..., description="Exposure severity.")
    remediation_hint: str = Field(..., description="Recommended narrowing action.")


class ScanVpcFirewallOutput(BaseModel):
    """Strict output schema for `scan_vpc_firewall_ingress_rules`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    project_id: str = Field(..., description="Audited project ID.")
    vpc_network: str = Field(..., description="Audited VPC network.")
    exposed_rules: list[FirewallRuleExposure] = Field(
        default_factory=list, description="Flagged firewall rules."
    )


class InspectBucketExposureInput(BaseModel):
    """Strict input schema for `inspect_storage_bucket_public_exposure`."""

    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(
        ...,
        pattern=r"^[a-z][a-z0-9-]{4,35}$",
        description="Target synthetic project ID.",
    )
    include_uniform_access_checks: bool = Field(
        default=True,
        description="Also flag buckets missing uniform bucket-level access or CMEK.",
    )


class BucketExposureFinding(BaseModel):
    """Security posture finding for a synthetic Cloud Storage bucket."""

    model_config = ConfigDict(extra="forbid")

    bucket_name: str = Field(..., description="Synthetic storage bucket name.")
    public_access_prevention: Literal["enforced", "inherited"] = Field(
        ..., description="Public access prevention policy state."
    )
    all_users_readable: bool = Field(..., description="True if `allUsers` has read access.")
    cmek_enabled: bool = Field(..., description="True if Customer-Managed Encryption Key is set.")
    data_classification: Literal["public", "internal", "confidential", "restricted"] = Field(
        ..., description="Synthetic data classification label."
    )
    severity: SeverityLevel = Field(..., description="Finding severity.")


class InspectBucketExposureOutput(BaseModel):
    """Strict output schema for `inspect_storage_bucket_public_exposure`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    project_id: str = Field(..., description="Audited project ID.")
    bucket_findings: list[BucketExposureFinding] = Field(
        default_factory=list, description="Storage bucket posture findings."
    )


# ---------------------------------------------------------------------------
# Threat Intelligence & Blast-Radius Schemas
# ---------------------------------------------------------------------------


class CorrelateIocInput(BaseModel):
    """Strict input schema for `correlate_ioc_reputation`."""

    model_config = ConfigDict(extra="forbid")

    indicator_value: str = Field(
        ...,
        min_length=3,
        max_length=128,
        description="Synthetic IP address (RFC 5737), domain (.example), or SHA-256 indicator.",
    )
    indicator_type: Literal["ip", "domain", "sha256"] = Field(
        ..., description="Strict type of the indicator to look up."
    )


class CorrelateIocOutput(BaseModel):
    """Strict output schema for `correlate_ioc_reputation`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    indicator_value: str = Field(..., description="Queried synthetic indicator.")
    indicator_type: Literal["ip", "domain", "sha256"] = Field(..., description="Indicator type.")
    verdict: Literal["benign", "suspicious", "malicious", "unknown"] = Field(
        ..., description="Synthetic threat-intelligence verdict."
    )
    confidence_score: int = Field(..., ge=0, le=100, description="Confidence percentage (0-100).")
    threat_actor_alias: str = Field(..., description="Fictional adversary alias if matched.")
    associated_mitre_techniques: list[str] = Field(
        default_factory=list, description="Associated MITRE ATT&CK Cloud technique IDs."
    )


class LookupMitreTechniqueInput(BaseModel):
    """Strict input schema for `lookup_mitre_cloud_technique`."""

    model_config = ConfigDict(extra="forbid")

    technique_id: str = Field(
        ...,
        pattern=r"^T[0-9]{4}(\.[0-9]{3})?$",
        description="MITRE ATT&CK technique ID (e.g., 'T1078.004' or 'T1530').",
    )


class LookupMitreTechniqueOutput(BaseModel):
    """Strict output schema for `lookup_mitre_cloud_technique`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    technique_id: str = Field(..., description="MITRE ATT&CK technique identifier.")
    name: str = Field(..., description="Technique name.")
    tactic: str = Field(..., description="Primary ATT&CK tactic.")
    cloud_detection_signals: list[str] = Field(
        ..., description="Cloud Audit Log or telemetry signals indicating this technique."
    )
    recommended_mitigations: list[str] = Field(
        ..., description="Defensive mitigations recommended for CloudCastle estates."
    )


class EstimateBlastRadiusInput(BaseModel):
    """Strict input schema for `estimate_remediation_blast_radius`."""

    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(
        ...,
        pattern=r"^[a-z][a-z0-9-]{4,35}$",
        description="Target synthetic project ID.",
    )
    target_resource: str = Field(
        ...,
        min_length=3,
        description="Workload, bucket, KMS key, or service account affected by remediation.",
    )
    proposed_action: Literal[
        "quarantine_workload",
        "revoke_iam_sessions",
        "rotate_kms_key",
        "restrict_firewall_rule",
        "block_bucket_public_access",
    ] = Field(..., description="Remediation action being evaluated.")


class EstimateBlastRadiusOutput(BaseModel):
    """Strict output schema for `estimate_remediation_blast_radius`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    project_id: str = Field(..., description="Target project ID.")
    target_resource: str = Field(..., description="Resource impacted.")
    proposed_action: str = Field(..., description="Evaluated action.")
    impacted_services: list[str] = Field(..., description="Dependent synthetic services impacted.")
    estimated_downtime_risk: Literal["none", "low", "moderate", "high"] = Field(
        ..., description="Expected service disruption level."
    )
    requires_human_approval: bool = Field(
        ..., description="True if policy requires explicit HITL approval before execution."
    )
    rollback_complexity: Literal["trivial", "moderate", "complex"] = Field(
        ..., description="Difficulty of reversing the remediation."
    )


# ---------------------------------------------------------------------------
# Containment, Ticketing & Self-Eval Loop Schemas
# ---------------------------------------------------------------------------


class TagSecurityTicketInput(BaseModel):
    """Strict input schema for `tag_security_finding_ticket` (low-risk automated action)."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(
        ...,
        pattern=r"^INC-[0-9]{4,8}$",
        description="Synthetic incident ticket ID (e.g., 'INC-202601').",
    )
    severity: SeverityLevel = Field(..., description="Assigned incident severity.")
    summary: str = Field(
        ...,
        min_length=10,
        max_length=500,
        description="Sanitized incident summary (PII-free).",
    )
    tags: list[str] = Field(
        ...,
        min_length=1,
        max_length=8,
        description="Structured triage tags (e.g., 'iam-overprivileged', 'public-bucket').",
    )


class TagSecurityTicketOutput(BaseModel):
    """Strict output schema for `tag_security_finding_ticket`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    incident_id: str = Field(..., description="Updated incident ID.")
    severity: SeverityLevel = Field(..., description="Recorded severity.")
    tags_applied: list[str] = Field(..., description="Tags persisted to the ticket ledger.")
    ledger_revision: int = Field(..., ge=1, description="Monotonic revision number.")


class QuarantineWorkloadInput(BaseModel):
    """Strict input schema for `quarantine_compromised_workload` (HIGH-STAKES HITL)."""

    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(
        ...,
        pattern=r"^[a-z][a-z0-9-]{4,35}$",
        description="Target synthetic project ID.",
    )
    workload_id: str = Field(
        ...,
        pattern=r"^[a-z][a-z0-9-]{3,50}$",
        description="Synthetic GKE deployment or Compute Engine instance name.",
    )
    incident_id: str = Field(
        ...,
        pattern=r"^INC-[0-9]{4,8}$",
        description="Incident ticket authorizing containment.",
    )
    justification: str = Field(
        ...,
        min_length=15,
        max_length=400,
        description="Evidence-backed justification presented to the human approver.",
    )
    preserve_forensic_snapshot: bool = Field(
        default=True,
        description="Capture a forensic disk/memory snapshot before isolating egress.",
    )


class QuarantineWorkloadOutput(BaseModel):
    """Strict output schema for `quarantine_compromised_workload`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["quarantined", "pending_human_approval"] = Field(
        ..., description="Execution state of the high-stakes quarantine request."
    )
    project_id: str = Field(..., description="Target project ID.")
    workload_id: str = Field(..., description="Target workload ID.")
    incident_id: str = Field(..., description="Associated incident ID.")
    forensic_snapshot_id: str | None = Field(
        default=None, description="Synthetic snapshot identifier if captured."
    )
    approval_ticket_id: str | None = Field(
        default=None, description="HITL approval ticket ID when paused or approved."
    )
    approved_by: str | None = Field(
        default=None, description="Human operator identifier who confirmed execution."
    )
    message: str = Field(..., description="Outcome summary or HITL pause instructions.")


class RevokeIamSessionsInput(BaseModel):
    """Strict input schema for `revoke_iam_principal_sessions` (HIGH-STAKES HITL)."""

    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(
        ...,
        pattern=r"^[a-z][a-z0-9-]{4,35}$",
        description="Target synthetic project ID.",
    )
    principal: str = Field(
        ...,
        min_length=5,
        description="Synthetic IAM principal whose active tokens/keys will be revoked.",
    )
    incident_id: str = Field(
        ...,
        pattern=r"^INC-[0-9]{4,8}$",
        description="Incident ticket authorizing revocation.",
    )
    disable_user_managed_keys: bool = Field(
        default=True,
        description="Also disable active user-managed service account keys.",
    )
    justification: str = Field(
        ...,
        min_length=15,
        max_length=400,
        description="Evidence-backed reason for revoking credentials.",
    )


class RevokeIamSessionsOutput(BaseModel):
    """Strict output schema for `revoke_iam_principal_sessions`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["revoked", "pending_human_approval"] = Field(
        ..., description="Execution state of the revocation request."
    )
    project_id: str = Field(..., description="Target project ID.")
    principal: str = Field(..., description="Affected IAM principal.")
    revoked_key_count: int = Field(..., ge=0, description="Count of disabled keys.")
    approval_ticket_id: str | None = Field(
        default=None, description="HITL approval ticket identifier."
    )
    approved_by: str | None = Field(
        default=None, description="Human operator who authorized revocation."
    )
    message: str = Field(..., description="Outcome summary.")


class RotateKmsKeyInput(BaseModel):
    """Strict input schema for `rotate_kms_encryption_key` (HIGH-STAKES HITL)."""

    model_config = ConfigDict(extra="forbid")

    project_id: str = Field(
        ...,
        pattern=r"^[a-z][a-z0-9-]{4,35}$",
        description="Target synthetic project ID.",
    )
    key_ring: str = Field(
        ...,
        pattern=r"^[a-z][a-z0-9-]{2,40}$",
        description="Synthetic Cloud KMS key ring name.",
    )
    crypto_key_name: str = Field(
        ...,
        pattern=r"^[a-z][a-z0-9-]{2,40}$",
        description="Synthetic Cloud KMS crypto key name.",
    )
    incident_id: str = Field(
        ...,
        pattern=r"^INC-[0-9]{4,8}$",
        description="Incident ticket authorizing key rotation.",
    )
    justification: str = Field(
        ...,
        min_length=15,
        max_length=400,
        description="Reason for emergency KMS key rotation.",
    )


class RotateKmsKeyOutput(BaseModel):
    """Strict output schema for `rotate_kms_encryption_key`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["rotated", "pending_human_approval"] = Field(
        ..., description="Execution state of the key rotation request."
    )
    project_id: str = Field(..., description="Target project ID.")
    crypto_key_name: str = Field(..., description="Rotated crypto key name.")
    new_primary_version: int | None = Field(
        default=None, ge=1, description="New primary KMS key version number."
    )
    approval_ticket_id: str | None = Field(
        default=None, description="HITL approval ticket identifier."
    )
    approved_by: str | None = Field(
        default=None, description="Human operator who approved rotation."
    )
    message: str = Field(..., description="Outcome summary.")


class SelfEvalVerdictInput(BaseModel):
    """Strict input schema for `approve_and_exit_refinement_loop`."""

    model_config = ConfigDict(extra="forbid")

    quality_score: int = Field(
        ...,
        ge=0,
        le=100,
        description="Self-evaluation score from 0 to 100 against the CloudCastle Constitution.",
    )
    has_rollback_plan: bool = Field(
        ..., description="True if every high-risk remediation includes an explicit rollback step."
    )
    respects_least_privilege: bool = Field(
        ..., description="True if no overly broad IAM roles remain in the proposed plan."
    )
    flags_hitl_actions: bool = Field(
        ..., description="True if all destructive actions explicitly note HITL approval requirements."
    )
    rationale: str = Field(
        ...,
        min_length=10,
        max_length=600,
        description="Concise critic rationale explaining the score and approval decision.",
    )

    @field_validator("rationale")
    @classmethod
    def _strip_rationale(cls, value: str) -> str:
        return value.strip()


class SelfEvalVerdictOutput(BaseModel):
    """Strict output schema for `approve_and_exit_refinement_loop`."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["approved", "needs_revision"] = Field(
        ..., description="Whether the refinement loop should exit or continue."
    )
    quality_score: int = Field(..., ge=0, le=100, description="Recorded critic score.")
    escalated: bool = Field(..., description="True when `tool_context.actions.escalate` was set.")
    feedback: str = Field(..., description="Feedback passed to the next iteration or final stage.")
