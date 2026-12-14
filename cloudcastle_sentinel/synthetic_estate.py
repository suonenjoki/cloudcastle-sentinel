"""100%-synthetic Cloud Security Estate for NebulaKeep Toyworks Inc.

All projects, principals, RFC 5737 IP addresses, storage buckets, workloads,
KMS keys, and threat indicators are strictly fictional and self-contained.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any

from cloudcastle_sentinel.schemas.security_models import EnvironmentTier, SeverityLevel

_INITIAL_PROJECTS: dict[str, dict[str, Any]] = {
    "nk-citadel-prod-01": {
        "environment_tier": EnvironmentTier.PRODUCTION,
        "vpc_networks": ["citadel-core-vpc", "citadel-dmz-vpc"],
        "iam_bindings": [
            {
                "principal": "serviceAccount:sir-galahad-bot@nk-citadel-prod-01.iam.gserviceaccount.example",
                "role": "roles/owner",
                "inherited": False,
                "risk_reason": "Workload CI/CD service account holds project-wide roles/owner.",
                "severity": SeverityLevel.CRITICAL,
                "recommended_role": "roles/artifactregistry.writer",
            },
            {
                "principal": "user:merlin.ops@nebulakeep.example",
                "role": "roles/iam.securityAdmin",
                "inherited": True,
                "risk_reason": "Standing securityAdmin grant without just-in-time expiry.",
                "severity": SeverityLevel.HIGH,
                "recommended_role": "roles/iam.securityReviewer",
            },
            {
                "principal": "serviceAccount:drawbridge-metrics@nk-citadel-prod-01.iam.gserviceaccount.example",
                "role": "roles/monitoring.metricWriter",
                "inherited": False,
                "risk_reason": "Compliant least-privilege telemetry writer.",
                "severity": SeverityLevel.LOW,
                "recommended_role": "roles/monitoring.metricWriter",
            },
        ],
        "sa_keys": [
            {
                "service_account": "sir-galahad-bot@nk-citadel-prod-01.iam.gserviceaccount.example",
                "key_id": "nk-key-991a4c",
                "age_days": 247,
                "last_used_source_ip": "198.51.100.77",
                "severity": SeverityLevel.CRITICAL,
                "disabled": False,
            },
            {
                "service_account": "drawbridge-metrics@nk-citadel-prod-01.iam.gserviceaccount.example",
                "key_id": "nk-key-442b10",
                "age_days": 18,
                "last_used_source_ip": "203.0.113.14",
                "severity": SeverityLevel.LOW,
                "disabled": False,
            },
        ],
        "firewall_rules": {
            "citadel-core-vpc": [
                {
                    "rule_name": "allow-drawbridge-ssh-any",
                    "source_cidr": "0.0.0.0/0",
                    "allowed_ports": ["tcp:22", "tcp:3389"],
                    "target_tag": "gke-keep-bastion",
                    "severity": SeverityLevel.CRITICAL,
                    "remediation_hint": "Restrict ingress to IAP range 35.235.240.0/20 and remove tcp:3389.",
                },
                {
                    "rule_name": "allow-internal-grpc",
                    "source_cidr": "10.42.0.0/16",
                    "allowed_ports": ["tcp:8443"],
                    "target_tag": "keep-api",
                    "severity": SeverityLevel.LOW,
                    "remediation_hint": "Internal RFC 1918 mesh traffic; verify mTLS enforcement.",
                },
            ],
            "citadel-dmz-vpc": [
                {
                    "rule_name": "allow-public-https-lb",
                    "source_cidr": "0.0.0.0/0",
                    "allowed_ports": ["tcp:443"],
                    "target_tag": "edge-gateway",
                    "severity": SeverityLevel.LOW,
                    "remediation_hint": "Intentional HTTPS front door; ensure Cloud Armor WAF stays attached.",
                }
            ],
        },
        "buckets": [
            {
                "bucket_name": "nk-royal-treasury-archive",
                "public_access_prevention": "inherited",
                "all_users_readable": True,
                "cmek_enabled": False,
                "data_classification": "restricted",
                "severity": SeverityLevel.CRITICAL,
            },
            {
                "bucket_name": "nk-public-banner-assets",
                "public_access_prevention": "inherited",
                "all_users_readable": True,
                "cmek_enabled": False,
                "data_classification": "public",
                "severity": SeverityLevel.LOW,
            },
        ],
        "workloads": {
            "gke-keep-bastion-01": {
                "quarantined": False,
                "dependent_services": ["admin-ssh-jumpbox", "breakglass-console"],
                "downtime_risk": "moderate",
            },
            "payment-treasury-api": {
                "quarantined": False,
                "dependent_services": ["checkout-gateway", "invoice-ledger", "partner-webhook"],
                "downtime_risk": "high",
            },
        },
        "kms_keys": {
            "citadel-keyring/crown-data-key": {"primary_version": 4},
        },
    },
    "nk-moat-staging-02": {
        "environment_tier": EnvironmentTier.STAGING,
        "vpc_networks": ["moat-stage-vpc"],
        "iam_bindings": [
            {
                "principal": "serviceAccount:jester-ci@nk-moat-staging-02.iam.gserviceaccount.example",
                "role": "roles/editor",
                "inherited": False,
                "risk_reason": "Staging deployer uses broad legacy roles/editor.",
                "severity": SeverityLevel.HIGH,
                "recommended_role": "roles/run.developer",
            }
        ],
        "sa_keys": [
            {
                "service_account": "jester-ci@nk-moat-staging-02.iam.gserviceaccount.example",
                "key_id": "nk-key-773c02",
                "age_days": 135,
                "last_used_source_ip": "192.0.2.55",
                "severity": SeverityLevel.HIGH,
                "disabled": False,
            }
        ],
        "firewall_rules": {
            "moat-stage-vpc": [
                {
                    "rule_name": "allow-staging-debug-port",
                    "source_cidr": "0.0.0.0/0",
                    "allowed_ports": ["tcp:9229"],
                    "target_tag": "stage-api",
                    "severity": SeverityLevel.HIGH,
                    "remediation_hint": "Remove public debugger ingress; tunnel via Identity-Aware Proxy.",
                }
            ]
        },
        "buckets": [
            {
                "bucket_name": "nk-moat-test-fixtures",
                "public_access_prevention": "enforced",
                "all_users_readable": False,
                "cmek_enabled": True,
                "data_classification": "internal",
                "severity": SeverityLevel.LOW,
            }
        ],
        "workloads": {
            "moat-stage-worker-01": {
                "quarantined": False,
                "dependent_services": ["nightly-qa-runner"],
                "downtime_risk": "low",
            }
        },
        "kms_keys": {
            "moat-keyring/stage-data-key": {"primary_version": 2},
        },
    },
    "nk-vault-sandbox-03": {
        "environment_tier": EnvironmentTier.SANDBOX,
        "vpc_networks": ["vault-sandbox-vpc"],
        "iam_bindings": [],
        "sa_keys": [],
        "firewall_rules": {"vault-sandbox-vpc": []},
        "buckets": [],
        "workloads": {
            "sandbox-echo-pod": {
                "quarantined": False,
                "dependent_services": [],
                "downtime_risk": "none",
            }
        },
        "kms_keys": {
            "sandbox-keyring/demo-key": {"primary_version": 1},
        },
    },
}

_THREAT_INTEL_LEDGER: dict[tuple[str, str], dict[str, Any]] = {
    ("ip", "198.51.100.77"): {
        "verdict": "malicious",
        "confidence_score": 94,
        "threat_actor_alias": "GOBLIN-C2-SYNDICATE (Synthetic)",
        "associated_mitre_techniques": ["T1078.004", "T1530"],
    },
    ("ip", "203.0.113.14"): {
        "verdict": "benign",
        "confidence_score": 98,
        "threat_actor_alias": "none",
        "associated_mitre_techniques": [],
    },
    ("domain", "exfil-dragon.malicious.example"): {
        "verdict": "malicious",
        "confidence_score": 91,
        "threat_actor_alias": "DRAGON-EXFIL-SIM (Synthetic)",
        "associated_mitre_techniques": ["T1530", "T1537"],
    },
    ("sha256", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"): {
        "verdict": "benign",
        "confidence_score": 99,
        "threat_actor_alias": "none",
        "associated_mitre_techniques": [],
    },
}

_MITRE_CLOUD_CATALOG: dict[str, dict[str, Any]] = {
    "T1078.004": {
        "name": "Valid Accounts: Cloud Accounts",
        "tactic": "Initial Access / Persistence",
        "cloud_detection_signals": [
            "Service account key used from anomalous ASN or non-corporate IP range",
            "Spike in IAM policy read/write calls outside CI/CD maintenance window",
        ],
        "recommended_mitigations": [
            "Replace long-lived service account JSON keys with Workload Identity Federation",
            "Enforce least-privilege IAM roles and short-lived OAuth tokens",
        ],
    },
    "T1530": {
        "name": "Data from Cloud Storage",
        "tactic": "Collection",
        "cloud_detection_signals": [
            "Anonymous `allUsers` storage.objects.get requests in Data Access Audit Logs",
            "Unusual cross-region bulk download volume from restricted buckets",
        ],
        "recommended_mitigations": [
            "Enforce Public Access Prevention (`enforced`) and Uniform Bucket-Level Access",
            "Enable VPC Service Controls perimeter and CMEK encryption",
        ],
    },
    "T1537": {
        "name": "Transfer Data to Cloud Account",
        "tactic": "Exfiltration",
        "cloud_detection_signals": [
            "Cross-project storage transfer job targeting untrusted external project",
            "Snapshot sharing IAM update outside approved backup pipeline",
        ],
        "recommended_mitigations": [
            "Apply Organization Policy `constraints/storage.uniformBucketLevelAccess`",
            "Require VPC-SC egress rules for any cross-project data movement",
        ],
    },
}


@dataclass
class SyntheticCloudEstate:
    """Mutable in-memory synthetic cloud estate with deterministic reset support."""

    projects: dict[str, dict[str, Any]] = field(default_factory=lambda: deepcopy(_INITIAL_PROJECTS))
    threat_intel: dict[tuple[str, str], dict[str, Any]] = field(
        default_factory=lambda: deepcopy(_THREAT_INTEL_LEDGER)
    )
    mitre_catalog: dict[str, dict[str, Any]] = field(
        default_factory=lambda: deepcopy(_MITRE_CLOUD_CATALOG)
    )
    tickets: dict[str, dict[str, Any]] = field(default_factory=dict)

    def reset(self) -> None:
        """Reset synthetic state back to its deterministic initial snapshot."""
        self.projects = deepcopy(_INITIAL_PROJECTS)
        self.threat_intel = deepcopy(_THREAT_INTEL_LEDGER)
        self.mitre_catalog = deepcopy(_MITRE_CLOUD_CATALOG)
        self.tickets = {}

    def list_project_ids(self) -> list[str]:
        """Return sorted valid synthetic project IDs."""
        return sorted(self.projects.keys())


# Process-wide default synthetic estate (easily reset between tests).
DEFAULT_ESTATE = SyntheticCloudEstate()
