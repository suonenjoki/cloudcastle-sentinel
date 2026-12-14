"""Tests for Category 1: Tool & Interface Design (Criteria 1, 2, 3, 4)."""

from __future__ import annotations

import inspect

import pytest
from google.adk.tools.function_tool import FunctionTool
from pydantic import ValidationError

from cloudcastle_sentinel.schemas.security_models import (
    GuidedToolError,
    InspectIamPolicyInput,
    InspectIamPolicyOutput,
    QuarantineWorkloadInput,
    TagSecurityTicketInput,
)
from cloudcastle_sentinel.tools import (
    ALL_SENTINEL_TOOLS,
    correlate_ioc_reputation,
    detect_stale_service_account_keys,
    draft_least_privilege_policy,
    estimate_remediation_blast_radius,
    inspect_iam_policy_bindings,
    inspect_storage_bucket_public_exposure,
    lookup_mitre_cloud_technique,
    scan_vpc_firewall_ingress_rules,
    tag_security_finding_ticket,
)


def test_all_tools_have_comprehensive_docstrings_and_parameter_docs() -> None:
    """Criterion 1: Every tool docstring describes purpose, Args, and Returns."""
    for tool_fn in ALL_SENTINEL_TOOLS:
        doc = inspect.getdoc(tool_fn)
        assert doc is not None and len(doc) >= 120, f"{tool_fn.__name__} docstring too short"
        assert "Args:" in doc, f"{tool_fn.__name__} missing Args section"
        assert "Returns:" in doc, f"{tool_fn.__name__} missing Returns section"

        sig = inspect.signature(tool_fn)
        for param_name in sig.parameters:
            assert f"{param_name}:" in doc, (
                f"{tool_fn.__name__} docstring missing description for '{param_name}'"
            )


def test_all_tools_have_descriptive_specific_names_and_valid_adk_declarations() -> None:
    """Criterion 2: Descriptive snake_case verb-object names and clean ADK FunctionTool schemas."""
    generic_names = {"run", "query", "update", "get_data", "do_action", "check"}
    for tool_fn in ALL_SENTINEL_TOOLS:
        name = tool_fn.__name__
        assert name not in generic_names
        assert len(name.split("_")) >= 3, f"Tool name '{name}' is not sufficiently descriptive"
        adk_tool = FunctionTool(tool_fn)
        declaration = adk_tool._get_declaration()
        assert declaration is not None
        assert declaration.name == name


def test_strict_pydantic_schemas_reject_extra_or_malformed_fields() -> None:
    """Criterion 3: Explicit Pydantic schemas forbid undeclared fields and invalid patterns."""
    with pytest.raises(ValidationError):
        InspectIamPolicyInput(project_id="nk-citadel-prod-01", unexpected_field="nope")  # type: ignore[call-arg]

    with pytest.raises(ValidationError):
        InspectIamPolicyInput(project_id="INVALID UPPERCASE")

    with pytest.raises(ValidationError):
        TagSecurityTicketInput(
            incident_id="BAD-ID",
            severity="critical",  # type: ignore[arg-type]
            summary="Too short",
            tags=[],
        )

    with pytest.raises(ValidationError):
        QuarantineWorkloadInput(
            project_id="nk-citadel-prod-01",
            workload_id="gke-keep-bastion-01",
            incident_id="INC-202601",
            justification="short",
        )


def test_tools_validate_and_return_strict_output_models() -> None:
    """Criterion 3: Tool outputs conform strictly to their Pydantic output schemas."""
    iam_result = inspect_iam_policy_bindings("nk-citadel-prod-01", minimum_severity="high")
    parsed = InspectIamPolicyOutput.model_validate(iam_result)
    assert parsed.status == "ok"
    assert len(parsed.findings) == 2

    stale = detect_stale_service_account_keys("nk-citadel-prod-01", max_key_age_days=90)
    assert stale["status"] == "ok"
    assert stale["stale_keys"][0]["key_id"] == "nk-key-991a4c"

    fw = scan_vpc_firewall_ingress_rules("nk-citadel-prod-01", vpc_network="citadel-core-vpc")
    assert fw["status"] == "ok"
    assert fw["exposed_rules"][0]["rule_name"] == "allow-drawbridge-ssh-any"

    buckets = inspect_storage_bucket_public_exposure("nk-citadel-prod-01")
    assert buckets["status"] == "ok"
    assert any(b["bucket_name"] == "nk-royal-treasury-archive" for b in buckets["bucket_findings"])

    ioc = correlate_ioc_reputation("198.51.100.77", "ip")
    assert ioc["verdict"] == "malicious"

    mitre = lookup_mitre_cloud_technique("T1078.004")
    assert mitre["status"] == "ok"
    assert "Cloud Accounts" in mitre["name"]

    blast = estimate_remediation_blast_radius(
        "nk-citadel-prod-01", "gke-keep-bastion-01", "quarantine_workload"
    )
    assert blast["requires_human_approval"] is True

    policy = draft_least_privilege_policy(
        "serviceAccount:sir-galahad-bot@nk-citadel-prod-01.iam.gserviceaccount.example",
        "roles/owner",
        ["push_container_images"],
    )
    assert policy["proposed_roles"] == ["roles/artifactregistry.writer"]
    assert "gcloud" in policy["rollback_command"]

    ticket = tag_security_finding_ticket(
        "INC-202601", "critical", "Sanitized finding summary for citadel prod.", ["iam-owner"]
    )
    assert ticket["ledger_revision"] == 1


def test_guided_error_handling_provides_actionable_recovery_instructions() -> None:
    """Criterion 4: Errors return GuidedToolError with recovery instructions instead of crashing."""
    err_project = inspect_iam_policy_bindings("nk-unknown-project")
    parsed_err = GuidedToolError.model_validate(err_project)
    assert parsed_err.error_code == "UNKNOWN_PROJECT_ID"
    assert "nk-citadel-prod-01" in parsed_err.valid_options
    assert len(parsed_err.recovery_instructions) >= 20
    assert parsed_err.suggested_next_tool == "inspect_iam_policy_bindings"

    err_vpc = scan_vpc_firewall_ingress_rules("nk-citadel-prod-01", vpc_network="wrong-vpc")
    assert err_vpc["status"] == "error"
    assert err_vpc["error_code"] == "UNKNOWN_VPC_NETWORK"
    assert "citadel-core-vpc" in err_vpc["valid_options"]

    err_cap = draft_least_privilege_policy(
        "serviceAccount:sir-galahad-bot@nk-citadel-prod-01.iam.gserviceaccount.example",
        "roles/owner",
        ["fly_spaceship"],
    )
    assert err_cap["error_code"] == "UNKNOWN_CAPABILITY_NAME"
    assert "push_container_images" in err_cap["valid_options"]

    err_mitre = lookup_mitre_cloud_technique("not-a-technique")
    assert err_mitre["error_code"] == "INVALID_MITRE_TECHNIQUE_FORMAT"
    assert "T1078.004" in err_mitre["valid_options"]
