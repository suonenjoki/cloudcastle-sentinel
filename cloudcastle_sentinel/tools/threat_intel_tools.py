"""Threat intelligence correlation and blast-radius estimation tools.

Implements Rubric Criteria 1, 2, 3, and 4 for CloudCastle Sentinel.
"""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError

from cloudcastle_sentinel.schemas.security_models import (
    CorrelateIocInput,
    CorrelateIocOutput,
    EstimateBlastRadiusInput,
    EstimateBlastRadiusOutput,
    GuidedToolError,
    LookupMitreTechniqueInput,
    LookupMitreTechniqueOutput,
)
from cloudcastle_sentinel.synthetic_estate import DEFAULT_ESTATE


def correlate_ioc_reputation(
    indicator_value: str,
    indicator_type: str,
) -> dict[str, Any]:
    """Correlate a synthetic IP, domain, or SHA-256 indicator against NebulaKeep Threat Intel.

    Returns reputation verdict (`benign`, `suspicious`, `malicious`, `unknown`),
    confidence percentage, synthetic adversary alias, and linked MITRE ATT&CK Cloud IDs.

    Args:
        indicator_value: Synthetic IP (RFC 5737 like `'198.51.100.77'`), `.example` domain,
            or SHA-256 hash to evaluate.
        indicator_type: Strict indicator category: `'ip'`, `'domain'`, or `'sha256'`.

    Returns:
        A strict JSON dict matching `CorrelateIocOutput`, or a `GuidedToolError` with
        allowed indicator types if invalid arguments are supplied.
    """
    active_estate = DEFAULT_ESTATE
    try:
        validated = CorrelateIocInput(
            indicator_value=indicator_value.strip(),
            indicator_type=indicator_type.lower(),  # type: ignore[arg-type]
        )
    except ValidationError as exc:
        details = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())
        return GuidedToolError(
            error_code="INVALID_IOC_QUERY",
            message=f"Invalid IOC lookup request: {details}",
            recovery_instructions=(
                "Pass `indicator_type` as one of `valid_options` (`'ip'`, `'domain'`, or `'sha256'`) "
                "with a non-empty `indicator_value`, then retry `correlate_ioc_reputation`."
            ),
            suggested_next_tool="correlate_ioc_reputation",
            valid_options=["ip", "domain", "sha256"],
            retryable=True,
        ).model_dump(mode="json")

    match = active_estate.threat_intel.get((validated.indicator_type, validated.indicator_value))
    if match is None:
        return CorrelateIocOutput(
            indicator_value=validated.indicator_value,
            indicator_type=validated.indicator_type,
            verdict="unknown",
            confidence_score=0,
            threat_actor_alias="unattributed",
            associated_mitre_techniques=[],
        ).model_dump(mode="json")

    return CorrelateIocOutput(
        indicator_value=validated.indicator_value,
        indicator_type=validated.indicator_type,
        verdict=match["verdict"],
        confidence_score=match["confidence_score"],
        threat_actor_alias=match["threat_actor_alias"],
        associated_mitre_techniques=match["associated_mitre_techniques"],
    ).model_dump(mode="json")


def lookup_mitre_cloud_technique(
    technique_id: str,
) -> dict[str, Any]:
    """Look up detection signals and cloud mitigations for a MITRE ATT&CK Cloud technique.

    Args:
        technique_id: Canonical MITRE ATT&CK technique identifier matching `T####` or
            `T####.###` (for example, `'T1078.004'` or `'T1530'`).

    Returns:
        A strict JSON dict matching `LookupMitreTechniqueOutput`, or a `GuidedToolError`
        listing cataloged technique IDs when not found.
    """
    active_estate = DEFAULT_ESTATE
    try:
        validated = LookupMitreTechniqueInput(technique_id=technique_id.strip().upper())
    except ValidationError:
        return GuidedToolError(
            error_code="INVALID_MITRE_TECHNIQUE_FORMAT",
            message=f"'{technique_id}' does not match MITRE ATT&CK format `T####` or `T####.###`.",
            recovery_instructions=(
                "Format `technique_id` as `T####` or `T####.###` (e.g., `'T1078.004'`) "
                "choosing from `valid_options`, then retry `lookup_mitre_cloud_technique`."
            ),
            suggested_next_tool="lookup_mitre_cloud_technique",
            valid_options=sorted(active_estate.mitre_catalog.keys()),
            retryable=True,
        ).model_dump(mode="json")

    entry = active_estate.mitre_catalog.get(validated.technique_id)
    if entry is None:
        return GuidedToolError(
            error_code="UNKNOWN_MITRE_TECHNIQUE",
            message=f"MITRE technique '{validated.technique_id}' is not in the CloudCastle catalog.",
            recovery_instructions=(
                "Query one of the cataloged cloud technique IDs listed in `valid_options`."
            ),
            suggested_next_tool="lookup_mitre_cloud_technique",
            valid_options=sorted(active_estate.mitre_catalog.keys()),
            retryable=True,
        ).model_dump(mode="json")

    return LookupMitreTechniqueOutput(
        technique_id=validated.technique_id,
        name=entry["name"],
        tactic=entry["tactic"],
        cloud_detection_signals=entry["cloud_detection_signals"],
        recommended_mitigations=entry["recommended_mitigations"],
    ).model_dump(mode="json")


def estimate_remediation_blast_radius(
    project_id: str,
    target_resource: str,
    proposed_action: str,
) -> dict[str, Any]:
    """Estimate service blast radius, rollback complexity, and HITL requirements before action.

    Evaluates dependent services in the synthetic estate to prevent accidental outages
    during incident containment and indicates whether Human-in-the-Loop approval is mandatory.

    Args:
        project_id: Synthetic NebulaKeep Cloud project ID (e.g., `'nk-citadel-prod-01'`).
        target_resource: Resource identifier (workload name, bucket, KMS key, or principal).
        proposed_action: One of `'quarantine_workload'`, `'revoke_iam_sessions'`,
            `'rotate_kms_key'`, `'restrict_firewall_rule'`, or `'block_bucket_public_access'`.

    Returns:
        A strict JSON dict matching `EstimateBlastRadiusOutput`, or a `GuidedToolError`
        explaining allowed project IDs and proposed action values.
    """
    active_estate = DEFAULT_ESTATE
    allowed_actions = [
        "quarantine_workload",
        "revoke_iam_sessions",
        "rotate_kms_key",
        "restrict_firewall_rule",
        "block_bucket_public_access",
    ]
    try:
        validated = EstimateBlastRadiusInput(
            project_id=project_id,
            target_resource=target_resource,
            proposed_action=proposed_action,  # type: ignore[arg-type]
        )
    except ValidationError as exc:
        details = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())
        return GuidedToolError(
            error_code="INVALID_BLAST_RADIUS_REQUEST",
            message=f"Invalid blast-radius parameters: {details}",
            recovery_instructions=(
                "Verify `project_id`, `target_resource`, and set `proposed_action` to one of "
                "`valid_options`, then retry `estimate_remediation_blast_radius`."
            ),
            suggested_next_tool="estimate_remediation_blast_radius",
            valid_options=allowed_actions,
            retryable=True,
        ).model_dump(mode="json")

    project = active_estate.projects.get(validated.project_id)
    if project is None:
        return GuidedToolError(
            error_code="UNKNOWN_PROJECT_ID",
            message=f"Project '{validated.project_id}' was not found.",
            recovery_instructions=(
                "Use one of the valid synthetic project IDs in `valid_options` and retry "
                "`estimate_remediation_blast_radius`."
            ),
            suggested_next_tool="estimate_remediation_blast_radius",
            valid_options=active_estate.list_project_ids(),
            retryable=True,
        ).model_dump(mode="json")

    workload = project["workloads"].get(validated.target_resource)
    impacted = workload["dependent_services"] if workload else [f"{validated.target_resource}-dependents"]
    downtime_risk = workload["downtime_risk"] if workload else (
        "moderate" if validated.proposed_action in {"quarantine_workload", "revoke_iam_sessions", "rotate_kms_key"} else "low"
    )
    requires_hitl = validated.proposed_action in {
        "quarantine_workload",
        "revoke_iam_sessions",
        "rotate_kms_key",
    }
    rollback = "moderate" if requires_hitl else "trivial"

    return EstimateBlastRadiusOutput(
        project_id=validated.project_id,
        target_resource=validated.target_resource,
        proposed_action=validated.proposed_action,
        impacted_services=impacted,
        estimated_downtime_risk=downtime_risk,
        requires_human_approval=requires_hitl,
        rollback_complexity=rollback,
    ).model_dump(mode="json")
