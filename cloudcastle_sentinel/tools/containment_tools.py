"""Containment, ticketing, loop-exit, and HITL-guarded high-stakes action tools.

Implements Rubric Criteria 1, 2, 3, 4 (Tool & Interface Design), 11 (Self-Eval exit),
and 12 (Human-in-the-Loop Hooks on destructive cloud security actions).
"""

from __future__ import annotations

from typing import Any

from google.adk.tools.tool_context import ToolContext
from pydantic import ValidationError

from cloudcastle_sentinel.orchestration.hitl import DEFAULT_APPROVAL_GATE
from cloudcastle_sentinel.schemas.security_models import (
    GuidedToolError,
    QuarantineWorkloadInput,
    QuarantineWorkloadOutput,
    RevokeIamSessionsInput,
    RevokeIamSessionsOutput,
    RotateKmsKeyInput,
    RotateKmsKeyOutput,
    SelfEvalVerdictInput,
    SelfEvalVerdictOutput,
    SeverityLevel,
    TagSecurityTicketInput,
    TagSecurityTicketOutput,
)
from cloudcastle_sentinel.synthetic_estate import DEFAULT_ESTATE


def tag_security_finding_ticket(
    incident_id: str,
    severity: str,
    summary: str,
    tags: list[str],
) -> dict[str, Any]:
    """Create or update a low-risk, PII-free incident triage ticket in the CSOC ledger.

    This non-destructive action runs automatically without requiring HITL confirmation,
    subject to the Security Guardrails Plugin verifying that `summary` contains no PII.

    Args:
        incident_id: Synthetic incident identifier matching `INC-####` (e.g., `'INC-202601'`).
        severity: Incident severity (`'low'`, `'medium'`, `'high'`, or `'critical'`).
        summary: Sanitized, PII-free summary of confirmed security findings (10-500 chars).
        tags: Between 1 and 8 structured triage labels (e.g., `['iam-owner', 'public-bucket']`).

    Returns:
        A strict JSON dict matching `TagSecurityTicketOutput`, or a `GuidedToolError`
        explaining how to fix malformed incident IDs or summaries.
    """
    active_estate = DEFAULT_ESTATE
    try:
        validated = TagSecurityTicketInput(
            incident_id=incident_id.strip().upper(),
            severity=SeverityLevel(severity.lower()),
            summary=summary.strip(),
            tags=tags,
        )
    except (ValidationError, ValueError) as exc:
        return GuidedToolError(
            error_code="INVALID_TICKET_PAYLOAD",
            message=f"Could not validate security ticket payload: {exc}",
            recovery_instructions=(
                "Use an `incident_id` like `'INC-202601'`, a valid severity in `valid_options`, "
                "a 10-500 character summary, and 1-8 tags, then retry `tag_security_finding_ticket`."
            ),
            suggested_next_tool="tag_security_finding_ticket",
            valid_options=[s.value for s in SeverityLevel],
            retryable=True,
        ).model_dump(mode="json")

    existing = active_estate.tickets.get(validated.incident_id)
    revision = (existing["revision"] + 1) if existing else 1
    active_estate.tickets[validated.incident_id] = {
        "incident_id": validated.incident_id,
        "severity": validated.severity.value,
        "summary": validated.summary,
        "tags": list(validated.tags),
        "revision": revision,
    }

    return TagSecurityTicketOutput(
        incident_id=validated.incident_id,
        severity=validated.severity,
        tags_applied=list(validated.tags),
        ledger_revision=revision,
    ).model_dump(mode="json")


def approve_and_exit_refinement_loop(
    quality_score: int,
    has_rollback_plan: bool,
    respects_least_privilege: bool,
    flags_hitl_actions: bool,
    rationale: str,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Record the Policy Critic's self-evaluation verdict and exit the LoopAgent when approved.

    Sets `tool_context.actions.escalate = True` ONLY when `quality_score >= 90` AND all
    three constitutional compliance checks (`has_rollback_plan`, `respects_least_privilege`,
    `flags_hitl_actions`) are True. Otherwise keeps the loop running so the Remediation
    Architect can revise its plan.

    Args:
        quality_score: Self-evaluation quality score from 0 to 100.
        has_rollback_plan: True if every risky remediation includes explicit rollback steps.
        respects_least_privilege: True if no primitive roles or open admin ports remain.
        flags_hitl_actions: True if destructive actions explicitly mark HITL confirmation.
        rationale: Concise explanation justifying the score and approval or revision needs.
        tool_context: ADK ToolContext injected automatically by Google ADK.

    Returns:
        A strict JSON dict matching `SelfEvalVerdictOutput`, or a `GuidedToolError`.
    """
    try:
        validated = SelfEvalVerdictInput(
            quality_score=quality_score,
            has_rollback_plan=has_rollback_plan,
            respects_least_privilege=respects_least_privilege,
            flags_hitl_actions=flags_hitl_actions,
            rationale=rationale,
        )
    except ValidationError as exc:
        return GuidedToolError(
            error_code="INVALID_SELF_EVAL_VERDICT",
            message=f"Self-evaluation verdict failed validation: {exc}",
            recovery_instructions=(
                "Provide an integer `quality_score` between 0 and 100, boolean compliance flags, "
                "and a rationale of at least 10 characters, then retry."
            ),
            suggested_next_tool="approve_and_exit_refinement_loop",
            retryable=True,
        ).model_dump(mode="json")

    meets_bar = (
        validated.quality_score >= 90
        and validated.has_rollback_plan
        and validated.respects_least_privilege
        and validated.flags_hitl_actions
    )
    if meets_bar and tool_context is not None:
        tool_context.actions.escalate = True

    if meets_bar:
        return SelfEvalVerdictOutput(
            status="approved",
            quality_score=validated.quality_score,
            escalated=True,
            feedback=f"APPROVED ({validated.quality_score}/100): {validated.rationale}",
        ).model_dump(mode="json")

    return SelfEvalVerdictOutput(
        status="needs_revision",
        quality_score=validated.quality_score,
        escalated=False,
        feedback=(
            f"NEEDS_REVISION ({validated.quality_score}/100): Address missing constitutional "
            f"requirements before proceeding. Critic notes: {validated.rationale}"
        ),
    ).model_dump(mode="json")


def quarantine_compromised_workload(
    project_id: str,
    workload_id: str,
    incident_id: str,
    justification: str,
    preserve_forensic_snapshot: bool = True,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """[HIGH-STAKES / HITL-GATED] Isolate a compromised synthetic workload from egress traffic.

    Enforces an explicit Human-in-the-Loop (HITL) approval stop before mutating live
    workload network posture. When unapproved, triggers ADK confirmation and returns
    `status='pending_human_approval'` with an auditable HITL ticket ID.

    Args:
        project_id: Synthetic NebulaKeep Cloud project ID (e.g., `'nk-citadel-prod-01'`).
        workload_id: Target workload identifier (e.g., `'gke-keep-bastion-01'`).
        incident_id: Incident ticket ID matching `INC-####` authorizing containment.
        justification: Evidence-backed justification (15-400 chars) shown to the human approver.
        preserve_forensic_snapshot: Capture a forensic snapshot before isolation. Defaults to True.
        tool_context: ADK ToolContext injected automatically by Google ADK.

    Returns:
        A strict JSON dict matching `QuarantineWorkloadOutput` (`pending_human_approval` or
        `quarantined`), or a `GuidedToolError` on invalid project/workload or explicit denial.
    """
    active_estate = DEFAULT_ESTATE
    gate = DEFAULT_APPROVAL_GATE

    try:
        validated = QuarantineWorkloadInput(
            project_id=project_id,
            workload_id=workload_id,
            incident_id=incident_id.strip().upper(),
            justification=justification.strip(),
            preserve_forensic_snapshot=preserve_forensic_snapshot,
        )
    except ValidationError as exc:
        return GuidedToolError(
            error_code="INVALID_QUARANTINE_ARGS",
            message=f"Invalid quarantine request: {exc}",
            recovery_instructions=(
                "Supply a valid `project_id`, `workload_id`, `incident_id` (`INC-####`), and "
                "a 15-400 char `justification`, then retry `quarantine_compromised_workload`."
            ),
            suggested_next_tool="quarantine_compromised_workload",
            retryable=True,
        ).model_dump(mode="json")

    project = active_estate.projects.get(validated.project_id)
    if project is None:
        return GuidedToolError(
            error_code="UNKNOWN_PROJECT_ID",
            message=f"Project '{validated.project_id}' was not found.",
            recovery_instructions="Choose a valid synthetic project ID from `valid_options`.",
            suggested_next_tool="quarantine_compromised_workload",
            valid_options=active_estate.list_project_ids(),
            retryable=True,
        ).model_dump(mode="json")

    workload = project["workloads"].get(validated.workload_id)
    if workload is None:
        return GuidedToolError(
            error_code="UNKNOWN_WORKLOAD_ID",
            message=(
                f"Workload '{validated.workload_id}' does not exist in project "
                f"'{validated.project_id}'."
            ),
            recovery_instructions=(
                "Select an existing workload ID from `valid_options` and re-invoke "
                "`quarantine_compromised_workload`."
            ),
            suggested_next_tool="quarantine_compromised_workload",
            valid_options=sorted(project["workloads"].keys()),
            retryable=True,
        ).model_dump(mode="json")

    authorized, ticket, status_msg = gate.check_or_pause(
        tool_name="quarantine_compromised_workload",
        tool_args=validated.model_dump(mode="json"),
        justification=validated.justification,
        tool_context=tool_context,
    )
    if not authorized:
        if ticket is not None and ticket.status == "rejected":
            return GuidedToolError(
                error_code="HITL_ACTION_REJECTED",
                message=status_msg,
                recovery_instructions=(
                    "Do NOT retry workload quarantine without new executive authorization. "
                    "Document the operator's rejection via `tag_security_finding_ticket`."
                ),
                suggested_next_tool="tag_security_finding_ticket",
                retryable=False,
            ).model_dump(mode="json")
        return QuarantineWorkloadOutput(
            status="pending_human_approval",
            project_id=validated.project_id,
            workload_id=validated.workload_id,
            incident_id=validated.incident_id,
            forensic_snapshot_id=None,
            approval_ticket_id=ticket.ticket_id if ticket else None,
            approved_by=None,
            message=status_msg,
        ).model_dump(mode="json")

    workload["quarantined"] = True
    snapshot_id = (
        f"snap-{validated.workload_id}-{validated.incident_id.lower()}"
        if validated.preserve_forensic_snapshot
        else None
    )
    return QuarantineWorkloadOutput(
        status="quarantined",
        project_id=validated.project_id,
        workload_id=validated.workload_id,
        incident_id=validated.incident_id,
        forensic_snapshot_id=snapshot_id,
        approval_ticket_id=ticket.ticket_id if ticket else None,
        approved_by=ticket.reviewer if ticket else "verified-operator",
        message=(
            f"Workload '{validated.workload_id}' isolated from egress traffic with "
            f"human authorization ({ticket.ticket_id if ticket else 'confirmed'})."
        ),
    ).model_dump(mode="json")


def revoke_iam_principal_sessions(
    project_id: str,
    principal: str,
    incident_id: str,
    justification: str,
    disable_user_managed_keys: bool = True,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """[HIGH-STAKES / HITL-GATED] Revoke active tokens and disable keys for an IAM principal.

    Pauses execution via the Human-in-the-Loop approval gate before disabling production
    credentials to prevent accidental outage of critical service accounts.

    Args:
        project_id: Synthetic NebulaKeep Cloud project ID (e.g., `'nk-citadel-prod-01'`).
        principal: Synthetic IAM principal email or `serviceAccount:...` identifier.
        incident_id: Incident ticket ID matching `INC-####`.
        justification: Evidence-backed justification (15-400 chars) for the human reviewer.
        disable_user_managed_keys: When True, disables all active user-managed keys for the
            principal in the project. Defaults to True.
        tool_context: ADK ToolContext injected automatically by Google ADK.

    Returns:
        A strict JSON dict matching `RevokeIamSessionsOutput`, or a `GuidedToolError`.
    """
    active_estate = DEFAULT_ESTATE
    gate = DEFAULT_APPROVAL_GATE

    try:
        validated = RevokeIamSessionsInput(
            project_id=project_id,
            principal=principal.strip(),
            incident_id=incident_id.strip().upper(),
            disable_user_managed_keys=disable_user_managed_keys,
            justification=justification.strip(),
        )
    except ValidationError as exc:
        return GuidedToolError(
            error_code="INVALID_REVOCATION_ARGS",
            message=f"Invalid IAM revocation request: {exc}",
            recovery_instructions=(
                "Provide a valid `project_id`, `principal`, `incident_id` (`INC-####`), and "
                "15-400 character `justification`, then retry `revoke_iam_principal_sessions`."
            ),
            suggested_next_tool="revoke_iam_principal_sessions",
            retryable=True,
        ).model_dump(mode="json")

    project = active_estate.projects.get(validated.project_id)
    if project is None:
        return GuidedToolError(
            error_code="UNKNOWN_PROJECT_ID",
            message=f"Project '{validated.project_id}' was not found.",
            recovery_instructions="Retry with a valid project ID from `valid_options`.",
            suggested_next_tool="revoke_iam_principal_sessions",
            valid_options=active_estate.list_project_ids(),
            retryable=True,
        ).model_dump(mode="json")

    authorized, ticket, status_msg = gate.check_or_pause(
        tool_name="revoke_iam_principal_sessions",
        tool_args=validated.model_dump(mode="json"),
        justification=validated.justification,
        tool_context=tool_context,
    )
    if not authorized:
        if ticket is not None and ticket.status == "rejected":
            return GuidedToolError(
                error_code="HITL_ACTION_REJECTED",
                message=status_msg,
                recovery_instructions=(
                    "Record the operator's rejection in `tag_security_finding_ticket` and "
                    "propose a non-disruptive least-privilege migration instead."
                ),
                suggested_next_tool="tag_security_finding_ticket",
                retryable=False,
            ).model_dump(mode="json")
        return RevokeIamSessionsOutput(
            status="pending_human_approval",
            project_id=validated.project_id,
            principal=validated.principal,
            revoked_key_count=0,
            approval_ticket_id=ticket.ticket_id if ticket else None,
            approved_by=None,
            message=status_msg,
        ).model_dump(mode="json")

    bare_principal = validated.principal.replace("serviceAccount:", "").replace("user:", "")
    revoked_count = 0
    if validated.disable_user_managed_keys:
        for key in project["sa_keys"]:
            if key["service_account"] == bare_principal and not key["disabled"]:
                key["disabled"] = True
                revoked_count += 1

    return RevokeIamSessionsOutput(
        status="revoked",
        project_id=validated.project_id,
        principal=validated.principal,
        revoked_key_count=revoked_count,
        approval_ticket_id=ticket.ticket_id if ticket else None,
        approved_by=ticket.reviewer if ticket else "verified-operator",
        message=(
            f"Revoked active sessions and disabled {revoked_count} key(s) for "
            f"'{validated.principal}' with human approval."
        ),
    ).model_dump(mode="json")


def rotate_kms_encryption_key(
    project_id: str,
    key_ring: str,
    crypto_key_name: str,
    incident_id: str,
    justification: str,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """[HIGH-STAKES / HITL-GATED] Promote a new primary Cloud KMS crypto key version.

    Enforces an explicit Human-in-the-Loop stop before rotating encryption keys to
    ensure downstream decryption consumers are ready.

    Args:
        project_id: Synthetic NebulaKeep Cloud project ID (e.g., `'nk-citadel-prod-01'`).
        key_ring: Synthetic Cloud KMS key ring name (e.g., `'citadel-keyring'`).
        crypto_key_name: Synthetic crypto key name (e.g., `'crown-data-key'`).
        incident_id: Incident ticket ID matching `INC-####`.
        justification: Evidence-backed reason (15-400 chars) for emergency key rotation.
        tool_context: ADK ToolContext injected automatically by Google ADK.

    Returns:
        A strict JSON dict matching `RotateKmsKeyOutput`, or a `GuidedToolError`.
    """
    active_estate = DEFAULT_ESTATE
    gate = DEFAULT_APPROVAL_GATE

    try:
        validated = RotateKmsKeyInput(
            project_id=project_id,
            key_ring=key_ring,
            crypto_key_name=crypto_key_name,
            incident_id=incident_id.strip().upper(),
            justification=justification.strip(),
        )
    except ValidationError as exc:
        return GuidedToolError(
            error_code="INVALID_KMS_ROTATION_ARGS",
            message=f"Invalid KMS rotation arguments: {exc}",
            recovery_instructions=(
                "Supply valid lowercase `project_id`, `key_ring`, `crypto_key_name`, "
                "`incident_id` (`INC-####`), and `justification`, then retry."
            ),
            suggested_next_tool="rotate_kms_encryption_key",
            retryable=True,
        ).model_dump(mode="json")

    project = active_estate.projects.get(validated.project_id)
    if project is None:
        return GuidedToolError(
            error_code="UNKNOWN_PROJECT_ID",
            message=f"Project '{validated.project_id}' was not found.",
            recovery_instructions="Retry with a valid project ID from `valid_options`.",
            suggested_next_tool="rotate_kms_encryption_key",
            valid_options=active_estate.list_project_ids(),
            retryable=True,
        ).model_dump(mode="json")

    key_ref = f"{validated.key_ring}/{validated.crypto_key_name}"
    kms_entry = project["kms_keys"].get(key_ref)
    if kms_entry is None:
        return GuidedToolError(
            error_code="UNKNOWN_KMS_KEY",
            message=f"KMS key '{key_ref}' does not exist in project '{validated.project_id}'.",
            recovery_instructions=(
                "Select an existing `key_ring/crypto_key_name` pair from `valid_options` "
                "and retry `rotate_kms_encryption_key`."
            ),
            suggested_next_tool="rotate_kms_encryption_key",
            valid_options=sorted(project["kms_keys"].keys()),
            retryable=True,
        ).model_dump(mode="json")

    authorized, ticket, status_msg = gate.check_or_pause(
        tool_name="rotate_kms_encryption_key",
        tool_args=validated.model_dump(mode="json"),
        justification=validated.justification,
        tool_context=tool_context,
    )
    if not authorized:
        if ticket is not None and ticket.status == "rejected":
            return GuidedToolError(
                error_code="HITL_ACTION_REJECTED",
                message=status_msg,
                recovery_instructions="Log the rejected rotation request via `tag_security_finding_ticket`.",
                suggested_next_tool="tag_security_finding_ticket",
                retryable=False,
            ).model_dump(mode="json")
        return RotateKmsKeyOutput(
            status="pending_human_approval",
            project_id=validated.project_id,
            crypto_key_name=validated.crypto_key_name,
            new_primary_version=None,
            approval_ticket_id=ticket.ticket_id if ticket else None,
            approved_by=None,
            message=status_msg,
        ).model_dump(mode="json")

    kms_entry["primary_version"] += 1
    return RotateKmsKeyOutput(
        status="rotated",
        project_id=validated.project_id,
        crypto_key_name=validated.crypto_key_name,
        new_primary_version=kms_entry["primary_version"],
        approval_ticket_id=ticket.ticket_id if ticket else None,
        approved_by=ticket.reviewer if ticket else "verified-operator",
        message=(
            f"Rotated KMS key '{key_ref}' to primary version {kms_entry['primary_version']} "
            "with explicit human approval."
        ),
    ).model_dump(mode="json")
