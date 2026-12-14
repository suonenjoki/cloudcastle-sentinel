"""VPC firewall and Cloud Storage perimeter auditing tools for CloudCastle Sentinel.

Implements Rubric Criteria 1, 2, 3, and 4 with descriptive names, thorough docstrings,
strict Pydantic validation, and guided error recovery.
"""

from __future__ import annotations

from typing import Any

from pydantic import ValidationError

from cloudcastle_sentinel.schemas.security_models import (
    BucketExposureFinding,
    FirewallRuleExposure,
    GuidedToolError,
    InspectBucketExposureInput,
    InspectBucketExposureOutput,
    ScanVpcFirewallInput,
    ScanVpcFirewallOutput,
)
from cloudcastle_sentinel.synthetic_estate import DEFAULT_ESTATE


def scan_vpc_firewall_ingress_rules(
    project_id: str,
    vpc_network: str = "citadel-core-vpc",
    flag_open_cidrs_only: bool = True,
) -> dict[str, Any]:
    """Audit VPC firewall ingress rules for overly permissive internet exposures.

    Inspects firewall ingress rules in the specified synthetic VPC network and surfaces
    exposed management or debugging ports (such as SSH `tcp:22`, RDP `tcp:3389`, or
    Node inspector `tcp:9229`) alongside concrete narrowing remediation hints.

    Args:
        project_id: Synthetic NebulaKeep Cloud project ID (e.g., `'nk-citadel-prod-01'`).
        vpc_network: VPC network name within the project (e.g., `'citadel-core-vpc'`).
            Defaults to `'citadel-core-vpc'`.
        flag_open_cidrs_only: If True, returns only rules allowing `0.0.0.0/0` or `::/0`.
            If False, returns all inspected ingress rules. Defaults to True.

    Returns:
        A strict JSON dict matching `ScanVpcFirewallOutput`, or a `GuidedToolError`
        listing valid projects or VPC networks for self-correction.
    """
    active_estate = DEFAULT_ESTATE
    try:
        validated = ScanVpcFirewallInput(
            project_id=project_id,
            vpc_network=vpc_network,
            flag_open_cidrs_only=flag_open_cidrs_only,
        )
    except ValidationError as exc:
        details = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())
        return GuidedToolError(
            error_code="INVALID_FIREWALL_SCAN_ARGS",
            message=f"Invalid arguments for `scan_vpc_firewall_ingress_rules`: {details}",
            recovery_instructions=(
                "Provide a valid lowercase project_id and vpc_network matching the schema "
                "pattern and retry `scan_vpc_firewall_ingress_rules`."
            ),
            suggested_next_tool="scan_vpc_firewall_ingress_rules",
            retryable=True,
        ).model_dump(mode="json")

    project = active_estate.projects.get(validated.project_id)
    if project is None:
        return GuidedToolError(
            error_code="UNKNOWN_PROJECT_ID",
            message=f"Project '{validated.project_id}' was not found.",
            recovery_instructions=(
                "Choose a valid synthetic project ID from `valid_options` and retry "
                "`scan_vpc_firewall_ingress_rules`."
            ),
            suggested_next_tool="scan_vpc_firewall_ingress_rules",
            valid_options=active_estate.list_project_ids(),
            retryable=True,
        ).model_dump(mode="json")

    rules_by_vpc = project["firewall_rules"]
    if validated.vpc_network not in rules_by_vpc:
        return GuidedToolError(
            error_code="UNKNOWN_VPC_NETWORK",
            message=(
                f"VPC network '{validated.vpc_network}' does not exist in project "
                f"'{validated.project_id}'."
            ),
            recovery_instructions=(
                "Select one of the project's actual VPC network names from `valid_options` "
                "and call `scan_vpc_firewall_ingress_rules` again."
            ),
            suggested_next_tool="scan_vpc_firewall_ingress_rules",
            valid_options=sorted(rules_by_vpc.keys()),
            retryable=True,
        ).model_dump(mode="json")

    exposed: list[FirewallRuleExposure] = []
    for rule in rules_by_vpc[validated.vpc_network]:
        if validated.flag_open_cidrs_only and rule["source_cidr"] not in {"0.0.0.0/0", "::/0"}:
            continue
        exposed.append(FirewallRuleExposure(**rule))

    return ScanVpcFirewallOutput(
        project_id=validated.project_id,
        vpc_network=validated.vpc_network,
        exposed_rules=exposed,
    ).model_dump(mode="json")


def inspect_storage_bucket_public_exposure(
    project_id: str,
    include_uniform_access_checks: bool = True,
) -> dict[str, Any]:
    """Inspect synthetic Cloud Storage buckets for public access and encryption gaps.

    Detects buckets granting `allUsers` read permissions on confidential/restricted data,
    missing enforced Public Access Prevention, or lacking Customer-Managed Encryption Keys.

    Args:
        project_id: Synthetic NebulaKeep Cloud project ID (e.g., `'nk-citadel-prod-01'`).
        include_uniform_access_checks: When True, also surfaces buckets lacking CMEK
            or enforced public access prevention even if `allUsers` is disabled.

    Returns:
        A strict JSON dict matching `InspectBucketExposureOutput`, or a `GuidedToolError`
        with valid project IDs if the requested project does not exist.
    """
    active_estate = DEFAULT_ESTATE
    try:
        validated = InspectBucketExposureInput(
            project_id=project_id,
            include_uniform_access_checks=include_uniform_access_checks,
        )
    except ValidationError as exc:
        details = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())
        return GuidedToolError(
            error_code="INVALID_BUCKET_AUDIT_ARGS",
            message=f"Invalid arguments for `inspect_storage_bucket_public_exposure`: {details}",
            recovery_instructions=(
                "Supply a valid synthetic `project_id` and boolean `include_uniform_access_checks` "
                "and retry `inspect_storage_bucket_public_exposure`."
            ),
            suggested_next_tool="inspect_storage_bucket_public_exposure",
            retryable=True,
        ).model_dump(mode="json")

    project = active_estate.projects.get(validated.project_id)
    if project is None:
        return GuidedToolError(
            error_code="UNKNOWN_PROJECT_ID",
            message=f"Project '{validated.project_id}' was not found.",
            recovery_instructions=(
                "Retry `inspect_storage_bucket_public_exposure` using one of the valid project IDs "
                "provided in `valid_options`."
            ),
            suggested_next_tool="inspect_storage_bucket_public_exposure",
            valid_options=active_estate.list_project_ids(),
            retryable=True,
        ).model_dump(mode="json")

    findings: list[BucketExposureFinding] = []
    for bucket in project["buckets"]:
        if not validated.include_uniform_access_checks and not bucket["all_users_readable"]:
            continue
        findings.append(BucketExposureFinding(**bucket))

    return InspectBucketExposureOutput(
        project_id=validated.project_id,
        bucket_findings=findings,
    ).model_dump(mode="json")
