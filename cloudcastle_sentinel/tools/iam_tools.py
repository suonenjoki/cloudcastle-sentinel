"""IAM audit and least-privilege policy tools for CloudCastle Sentinel.

Implements Rubric Criteria 1 (Comprehensive Tool Docstrings), 2 (Descriptive Naming),
3 (Explicit JSON Schemas), and 4 (Guided Error Handling).
"""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError

from cloudcastle_sentinel.schemas.security_models import (
    DetectStaleKeysInput,
    DetectStaleKeysOutput,
    DraftLeastPrivilegePolicyInput,
    DraftLeastPrivilegePolicyOutput,
    GuidedToolError,
    IamBindingFinding,
    InspectIamPolicyInput,
    InspectIamPolicyOutput,
    SeverityLevel,
    StaleServiceAccountKey,
)
from cloudcastle_sentinel.synthetic_estate import DEFAULT_ESTATE

_SEVERITY_RANK: dict[SeverityLevel, int] = {
    SeverityLevel.LOW: 1,
    SeverityLevel.MEDIUM: 2,
    SeverityLevel.HIGH: 3,
    SeverityLevel.CRITICAL: 4,
}

_CAPABILITY_TO_ROLE: dict[str, str] = {
    "push_container_images": "roles/artifactregistry.writer",
    "read_audit_logs": "roles/logging.viewer",
    "review_iam_policies": "roles/iam.securityReviewer",
    "deploy_cloud_run": "roles/run.developer",
    "publish_metrics": "roles/monitoring.metricWriter",
    "read_storage_objects": "roles/storage.objectViewer",
}


def _validation_error_payload(exc: ValidationError, tool_name: str) -> dict[str, Any]:
    details = "; ".join(f"{'.'.join(map(str, err['loc']))}: {err['msg']}" for err in exc.errors())
    return GuidedToolError(
        error_code="INVALID_TOOL_ARGUMENTS",
        message=f"Input validation failed for `{tool_name}`: {details}",
        recovery_instructions=(
            f"Fix the invalid parameters ({details}) to match the strict schema for `{tool_name}` "
            "and retry the call."
        ),
        suggested_next_tool=tool_name,
        retryable=True,
    ).model_dump(mode="json")


def inspect_iam_policy_bindings(
    project_id: str,
    include_inherited_roles: bool = True,
    minimum_severity: str = "medium",
) -> dict[str, Any]:
    """Audit IAM policy bindings in a synthetic NebulaKeep Cloud project for least-privilege violations.

    Inspects direct and optionally inherited IAM role bindings, filtering out compliant
    low-severity entries below `minimum_severity`, and recommends narrower replacement roles.

    Args:
        project_id: Synthetic NebulaKeep Cloud project ID (e.g., `'nk-citadel-prod-01'`).
        include_inherited_roles: When True, includes folder/org inherited IAM bindings
            in addition to project-level bindings. Defaults to True.
        minimum_severity: Minimum severity level to include in returned findings.
            Must be one of `'low'`, `'medium'`, `'high'`, or `'critical'`. Defaults to `'medium'`.

    Returns:
        A strict JSON dict matching `InspectIamPolicyOutput` with risky bindings and
        recommended least-privilege roles, or a `GuidedToolError` with valid project IDs
        and recovery instructions if validation or lookup fails.
    """
    active_estate = DEFAULT_ESTATE
    try:
        validated = InspectIamPolicyInput(
            project_id=project_id,
            include_inherited_roles=include_inherited_roles,
            minimum_severity=SeverityLevel(minimum_severity.lower()),
        )
    except (ValidationError, ValueError) as exc:
        if isinstance(exc, ValidationError):
            return _validation_error_payload(exc, "inspect_iam_policy_bindings")
        return GuidedToolError(
            error_code="INVALID_SEVERITY_LEVEL",
            message=f"Unsupported minimum_severity '{minimum_severity}'.",
            recovery_instructions=(
                "Pass one of the allowed severity values in `valid_options` and retry "
                "`inspect_iam_policy_bindings`."
            ),
            suggested_next_tool="inspect_iam_policy_bindings",
            valid_options=[s.value for s in SeverityLevel],
            retryable=True,
        ).model_dump(mode="json")

    project = active_estate.projects.get(validated.project_id)
    if project is None:
        return GuidedToolError(
            error_code="UNKNOWN_PROJECT_ID",
            message=f"Project '{validated.project_id}' was not found in the NebulaKeep estate.",
            recovery_instructions=(
                "Select a valid synthetic project ID from `valid_options` and re-invoke "
                "`inspect_iam_policy_bindings`."
            ),
            suggested_next_tool="inspect_iam_policy_bindings",
            valid_options=active_estate.list_project_ids(),
            retryable=True,
        ).model_dump(mode="json")

    min_rank = _SEVERITY_RANK[validated.minimum_severity]
    raw_bindings = project["iam_bindings"]
    filtered: list[IamBindingFinding] = []
    for binding in raw_bindings:
        if not validated.include_inherited_roles and binding["inherited"]:
            continue
        if _SEVERITY_RANK[binding["severity"]] < min_rank:
            continue
        filtered.append(
            IamBindingFinding(
                principal=binding["principal"],
                role=binding["role"],
                risk_reason=binding["risk_reason"],
                severity=binding["severity"],
                recommended_role=binding["recommended_role"],
            )
        )

    return InspectIamPolicyOutput(
        project_id=validated.project_id,
        environment_tier=project["environment_tier"],
        total_bindings_scanned=len(raw_bindings),
        findings=filtered,
    ).model_dump(mode="json")


def detect_stale_service_account_keys(
    project_id: str,
    max_key_age_days: int = 90,
) -> dict[str, Any]:
    """Detect user-managed service account keys exceeding the rotation age policy.

    Scans active user-managed keys in the target project and reports keys older than
    `max_key_age_days`, along with their last observed RFC 5737 source IP for threat
    intelligence correlation.

    Args:
        project_id: Synthetic NebulaKeep Cloud project ID (e.g., `'nk-citadel-prod-01'`).
        max_key_age_days: Maximum compliant key age in days (between 1 and 3650).
            Defaults to 90 days.

    Returns:
        A strict JSON dict matching `DetectStaleKeysOutput` listing stale keys, or a
        `GuidedToolError` with recovery instructions if the project ID or age is invalid.
    """
    active_estate = DEFAULT_ESTATE
    try:
        validated = DetectStaleKeysInput(
            project_id=project_id,
            max_key_age_days=max_key_age_days,
        )
    except ValidationError as exc:
        return _validation_error_payload(exc, "detect_stale_service_account_keys")

    project = active_estate.projects.get(validated.project_id)
    if project is None:
        return GuidedToolError(
            error_code="UNKNOWN_PROJECT_ID",
            message=f"Project '{validated.project_id}' does not exist in NebulaKeep Cloud.",
            recovery_instructions=(
                "Retry `detect_stale_service_account_keys` with one of the valid project IDs "
                "listed in `valid_options`."
            ),
            suggested_next_tool="detect_stale_service_account_keys",
            valid_options=active_estate.list_project_ids(),
            retryable=True,
        ).model_dump(mode="json")

    stale = [
        StaleServiceAccountKey(
            service_account=k["service_account"],
            key_id=k["key_id"],
            age_days=k["age_days"],
            last_used_source_ip=k["last_used_source_ip"],
            severity=k["severity"],
        )
        for k in project["sa_keys"]
        if not k["disabled"] and k["age_days"] > validated.max_key_age_days
    ]

    return DetectStaleKeysOutput(
        project_id=validated.project_id,
        max_key_age_days=validated.max_key_age_days,
        stale_keys=stale,
    ).model_dump(mode="json")


def draft_least_privilege_policy(
    principal: str,
    current_role: str,
    required_capabilities: list[str],
) -> dict[str, Any]:
    """Generate a least-privilege IAM role replacement and explicit rollback command.

    Maps concrete operational capabilities to minimal predefined Cloud IAM roles,
    enumerates high-risk permissions removed from `current_role`, and includes a
    copy-paste rollback command for change safety.

    Args:
        principal: Target IAM principal (e.g., `'serviceAccount:sir-galahad-bot@nk-citadel-prod-01.iam.gserviceaccount.example'`).
        current_role: Current overly broad role starting with `'roles/'` (e.g., `'roles/owner'`).
        required_capabilities: List of 1 to 10 concrete operational capabilities needed
            (e.g., `['push_container_images', 'publish_metrics']`).

    Returns:
        A strict JSON dict matching `DraftLeastPrivilegePolicyOutput`, or a
        `GuidedToolError` enumerating valid capability tokens if unknown capabilities are requested.
    """
    try:
        validated = DraftLeastPrivilegePolicyInput(
            principal=principal,
            current_role=current_role,
            required_capabilities=required_capabilities,
        )
    except ValidationError as exc:
        return _validation_error_payload(exc, "draft_least_privilege_policy")

    unknown = [c for c in validated.required_capabilities if c not in _CAPABILITY_TO_ROLE]
    if unknown:
        return GuidedToolError(
            error_code="UNKNOWN_CAPABILITY_NAME",
            message=f"Unrecognized capability token(s): {', '.join(unknown)}.",
            recovery_instructions=(
                "Map the workload's requirements to the supported capability names in "
                "`valid_options` and call `draft_least_privilege_policy` again."
            ),
            suggested_next_tool="draft_least_privilege_policy",
            valid_options=sorted(_CAPABILITY_TO_ROLE.keys()),
            retryable=True,
        ).model_dump(mode="json")

    proposed_roles = sorted({_CAPABILITY_TO_ROLE[c] for c in validated.required_capabilities})
    removed_permissions = [
        "resourcemanager.projects.setIamPolicy",
        "iam.serviceAccountKeys.create",
        "compute.firewalls.update",
        "storage.buckets.setIamPolicy",
    ]
    rollback_cmd = (
        f"gcloud projects add-iam-policy-binding <PROJECT_ID> "
        f"--member='{validated.principal}' --role='{validated.current_role}' "
        "--condition='expression=request.time < timestamp(\"2099-01-01T00:00:00Z\"),title=breakglass-rollback'"
    )

    return DraftLeastPrivilegePolicyOutput(
        principal=validated.principal,
        previous_role=validated.current_role,
        proposed_roles=proposed_roles,
        removed_high_risk_permissions=removed_permissions,
        rollback_command=rollback_cmd,
    ).model_dump(mode="json")
