"""Descriptive, strictly validated Cloud Security tools for CloudCastle Sentinel."""

from cloudcastle_sentinel.tools.containment_tools import (
    approve_and_exit_refinement_loop,
    quarantine_compromised_workload,
    revoke_iam_principal_sessions,
    rotate_kms_encryption_key,
    tag_security_finding_ticket,
)
from cloudcastle_sentinel.tools.iam_tools import (
    detect_stale_service_account_keys,
    draft_least_privilege_policy,
    inspect_iam_policy_bindings,
)
from cloudcastle_sentinel.tools.perimeter_tools import (
    inspect_storage_bucket_public_exposure,
    scan_vpc_firewall_ingress_rules,
)
from cloudcastle_sentinel.tools.threat_intel_tools import (
    correlate_ioc_reputation,
    estimate_remediation_blast_radius,
    lookup_mitre_cloud_technique,
)

ALL_SENTINEL_TOOLS = [
    inspect_iam_policy_bindings,
    detect_stale_service_account_keys,
    draft_least_privilege_policy,
    scan_vpc_firewall_ingress_rules,
    inspect_storage_bucket_public_exposure,
    correlate_ioc_reputation,
    lookup_mitre_cloud_technique,
    estimate_remediation_blast_radius,
    tag_security_finding_ticket,
    approve_and_exit_refinement_loop,
    quarantine_compromised_workload,
    revoke_iam_principal_sessions,
    rotate_kms_encryption_key,
]

__all__ = [
    "ALL_SENTINEL_TOOLS",
    "approve_and_exit_refinement_loop",
    "correlate_ioc_reputation",
    "detect_stale_service_account_keys",
    "draft_least_privilege_policy",
    "estimate_remediation_blast_radius",
    "inspect_iam_policy_bindings",
    "inspect_storage_bucket_public_exposure",
    "lookup_mitre_cloud_technique",
    "quarantine_compromised_workload",
    "revoke_iam_principal_sessions",
    "rotate_kms_encryption_key",
    "scan_vpc_firewall_ingress_rules",
    "tag_security_finding_ticket",
]
