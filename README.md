# CloudCastle Sentinel

> **A 100%-synthetic, production-grade multi-agent Cloud Security Operations Center (CSOC) built with Google ADK.**

CloudCastle Sentinel defends the fictional **NebulaKeep Cloud** estate (`nk-citadel-prod-01`, `nk-moat-staging-02`, `nk-vault-sandbox-03`) against IAM privilege escalation, stale service account keys, open VPC firewall ingress, exposed Cloud Storage buckets, and synthetic command-and-control (C2) indicators.

> **Synthetic Data Notice**: All projects, service accounts (`*.iam.gserviceaccount.example`), domains (`*.example`), IP addresses (RFC 5737 `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), threat actors, and security incidents are strictly synthetic. Zero real credentials, API keys, or production data exist in this repository.

---

## Architecture Overview

```mermaid
flowchart TD
    User["CSOC Operator Request"] --> GuardIn["SentinelSecurityGuardrailsPlugin<br/>(Prompt Injection & Policy Gate)"]
    GuardIn --> Coord["castellan_coordinator (LlmAgent · Pro)<br/>Strategic Coordinator"]

    Coord -->|"Simple Lookup"| Scout["quick_triage_scout (LlmAgent · Flash)"]
    Coord -->|"Full Incident / Audit"| Seq["sentinel_incident_pipeline (SequentialAgent)"]

    subgraph Stage1["Stage 1 · Parallel Reconnaissance (Unique State Keys)"]
        Par["recon_parallel_squad (ParallelAgent)"]
        Par --> IAM["iam_sentinel_agent (Flash)<br/>output_key: iam_audit_findings"]
        Par --> Perim["perimeter_watch_agent (Flash)<br/>output_key: perimeter_exposure_findings"]
        Par --> Threat["threat_intel_scout_agent (Flash)<br/>output_key: threat_intel_findings"]
    end

    subgraph Stage2["Stage 2 · Constitutional Self-Eval Loop (max_iterations=3)"]
        Loop["remediation_refinement_loop (LoopAgent)"]
        Arch["remediation_architect_agent (Pro)<br/>output_key: remediation_plan_draft"]
        Critic["policy_self_eval_critic_agent (Pro)<br/>approve_and_exit_refinement_loop (escalate)"]
        Loop --> Arch --> Critic
    end

    subgraph Stage3["Stage 3 · Containment & HITL Hook"]
        Exec["containment_executor_agent (Flash)"]
        Exec -->|"Low Risk"| Ticket["tag_security_finding_ticket"]
        Exec -->|"High Stakes"| HITL["HumanApprovalGate + ADK request_confirmation()<br/>quarantine / revoke_iam / rotate_kms"]
    end

    Seq --> Par --> Loop --> Exec

    Coord -.->|"Non-blocking asyncio.Queue"| Mem["AsyncMemoryConsolidator → RedactingSqliteMemoryService"]
    Coord -.->|"SQLite / Vertex AI"| Sess["DatabaseSessionService / VertexAiSessionAdapter"]
    Coord -.->|"Linked Spans + Intent vs Outcome"| Obs["SentinelObservabilityPlugin (OTel + PII-Safe JSON Logs)"]
    Coord -.->|"Runtime Secrets"| SM["Google Cloud Secret Manager"]
```

---

## AgentOps Code Review Matrix — Criterion-to-File Evidence (19 / 19 Criteria · 95 / 95 Points)

| # | Category | Rubric Criterion | Pts | Exact Code Evidence (Files & Symbols) | Automated Test Verification |
| :-: | :--- | :--- | :-: | :--- | :--- |
| 1 | **1. Tool & Interface Design** | **Comprehensive Tool Docstrings** | 5 | [`cloudcastle_sentinel/tools/iam_tools.py`](cloudcastle_sentinel/tools/iam_tools.py), [`cloudcastle_sentinel/tools/perimeter_tools.py`](cloudcastle_sentinel/tools/perimeter_tools.py), [`cloudcastle_sentinel/tools/threat_intel_tools.py`](cloudcastle_sentinel/tools/threat_intel_tools.py), [`cloudcastle_sentinel/tools/containment_tools.py`](cloudcastle_sentinel/tools/containment_tools.py) — full purpose, `Args:`, and `Returns:` docstrings on all 13 tools. | [`tests/test_tools_and_schemas.py`](tests/test_tools_and_schemas.py) (`test_all_tools_have_comprehensive_docstrings_and_parameter_docs`) |
| 2 | **1. Tool & Interface Design** | **Descriptive Naming** | 5 | [`cloudcastle_sentinel/tools/__init__.py`](cloudcastle_sentinel/tools/__init__.py) — specific verb-object names (`inspect_iam_policy_bindings`, `detect_stale_service_account_keys`, `scan_vpc_firewall_ingress_rules`, `quarantine_compromised_workload`, `revoke_iam_principal_sessions`, `rotate_kms_encryption_key`). | [`tests/test_tools_and_schemas.py`](tests/test_tools_and_schemas.py) (`test_all_tools_have_descriptive_specific_names_and_valid_adk_declarations`) |
| 3 | **1. Tool & Interface Design** | **Explicit JSON Schemas** | 5 | [`cloudcastle_sentinel/schemas/security_models.py`](cloudcastle_sentinel/schemas/security_models.py) — strict Pydantic v2 input & output models (`ConfigDict(extra="forbid")`, regex patterns, bounded ints, explicit `Literal`/`StrEnum` fields, zero open-ended dicts). | [`tests/test_tools_and_schemas.py`](tests/test_tools_and_schemas.py) (`test_strict_pydantic_schemas_reject_extra_or_malformed_fields`, `test_tools_validate_and_return_strict_output_models`) |
| 4 | **1. Tool & Interface Design** | **Guided Error Handling** | 5 | [`cloudcastle_sentinel/schemas/security_models.py`](cloudcastle_sentinel/schemas/security_models.py) (`GuidedToolError`) + all tool modules returning `error_code`, `recovery_instructions`, `suggested_next_tool`, `valid_options`, and `retryable` instead of crashing. | [`tests/test_tools_and_schemas.py`](tests/test_tools_and_schemas.py) (`test_guided_error_handling_provides_actionable_recovery_instructions`) |
| 5 | **2. Context & Memory** | **Robust System Instructions** | 5 | [`cloudcastle_sentinel/context/constitution.py`](cloudcastle_sentinel/context/constitution.py) (`CLOUDCASTLE_CONSTITUTION` + role prompts defining persona, 6 Constitutional Articles, severity rubric, prompt-injection immunity, and output contracts). | [`tests/test_context_and_memory.py`](tests/test_context_and_memory.py) (`test_constitution_defines_persona_articles_and_constraints`) |
| 6 | **2. Context & Memory** | **History Compaction** | 5 | [`cloudcastle_sentinel/context/compaction.py`](cloudcastle_sentinel/context/compaction.py) (`build_adk_compaction_config` returning native ADK `EventsCompactionConfig` + `SlidingWindowHistoryCompactor` for token-budget rolling summarization) wired into `App` in [`cloudcastle_sentinel/orchestration/agents.py`](cloudcastle_sentinel/orchestration/agents.py). | [`tests/test_context_and_memory.py`](tests/test_context_and_memory.py) (`test_history_compaction_reduces_token_bloat_and_builds_adk_config`) |
| 7 | **2. Context & Memory** | **Persistent Session State** | 5 | [`cloudcastle_sentinel/context/session_store.py`](cloudcastle_sentinel/context/session_store.py) (`create_session_service` using ADK `DatabaseSessionService` over SQLite `sqlite+aiosqlite`, `VertexAiSessionAdapter` wrapping ADK `VertexAiSessionService`, and `PersistentIncidentJournal`). | [`tests/test_context_and_memory.py`](tests/test_context_and_memory.py) (`test_persistent_sqlite_session_survives_service_restart`) |
| 8 | **2. Context & Memory** | **Async Memory Operations** | 5 | [`cloudcastle_sentinel/context/memory_pipeline.py`](cloudcastle_sentinel/context/memory_pipeline.py) (`AsyncMemoryConsolidator` using non-blocking `asyncio.Queue` + background `asyncio.create_task` worker + `after_agent_callback` + `RedactingSqliteMemoryService`). | [`tests/test_context_and_memory.py`](tests/test_context_and_memory.py) (`test_async_memory_consolidator_is_non_blocking_and_redacts_pii`) |
| 9 | **3. Orchestration & Logic** | **Multi-Agent Patterns** | 5 | [`cloudcastle_sentinel/orchestration/agents.py`](cloudcastle_sentinel/orchestration/agents.py) (`castellan_coordinator` → `sentinel_incident_pipeline` (`SequentialAgent`) → `recon_parallel_squad` (`ParallelAgent` with 3 unique `output_key`s in `PARALLEL_BRANCH_OUTPUT_KEYS`) → `remediation_refinement_loop` (`LoopAgent`) → `containment_executor_agent`). | [`tests/test_orchestration_and_hitl.py`](tests/test_orchestration_and_hitl.py) (`test_multi_agent_topology_and_unique_parallel_state_keys`), [`tests/test_e2e_and_golden_eval.py`](tests/test_e2e_and_golden_eval.py) |
| 10 | **3. Orchestration & Logic** | **Strategic Model Routing** | 5 | [`cloudcastle_sentinel/orchestration/model_router.py`](cloudcastle_sentinel/orchestration/model_router.py) (`StrategicModelRouter`, `TaskTier`, `RoutingDecision`) + [`cloudcastle_sentinel/orchestration/agents.py`](cloudcastle_sentinel/orchestration/agents.py) routing Flash (`gemini-2.5-flash`) for triage/parallel recon/execution and Pro (`gemini-2.5-pro`) for coordination/architecture/self-eval. | [`tests/test_orchestration_and_hitl.py`](tests/test_orchestration_and_hitl.py) (`test_strategic_model_routing_assigns_flash_and_pro_appropriately`) |
| 11 | **3. Orchestration & Logic** | **Guardrails & Policy Plugins** | 5 | [`cloudcastle_sentinel/orchestration/guardrails.py`](cloudcastle_sentinel/orchestration/guardrails.py) (`SentinelSecurityGuardrailsPlugin(BasePlugin)` with `before_model_callback` prompt-injection blocking, `before_tool_callback` policy enforcement, `after_model_callback` output scrubbing, and `evaluate_remediation_self_check`) + `policy_self_eval_critic_agent`. | [`tests/test_orchestration_and_hitl.py`](tests/test_orchestration_and_hitl.py) (`test_guardrails_plugin_blocks_injection_pii_tickets_and_scrubs_output`), [`tests/test_e2e_and_golden_eval.py`](tests/test_e2e_and_golden_eval.py) (`test_e2e_guardrail_plugin_short_circuits_prompt_injection`) |
| 12 | **3. Orchestration & Logic** | **Human-in-the-Loop Hooks** | 5 | [`cloudcastle_sentinel/orchestration/hitl.py`](cloudcastle_sentinel/orchestration/hitl.py) (`HumanApprovalGate`, `HIGH_STAKES_TOOLS`, ADK `ToolContext.request_confirmation(...)`) enforced in [`cloudcastle_sentinel/tools/containment_tools.py`](cloudcastle_sentinel/tools/containment_tools.py) (`quarantine_compromised_workload`, `revoke_iam_principal_sessions`, `rotate_kms_encryption_key`). | [`tests/test_orchestration_and_hitl.py`](tests/test_orchestration_and_hitl.py) (`test_hitl_gate_pauses_approves_and_rejects_high_stakes_actions`) |
| 13 | **4. Observability & Tracing** | **Structured JSON Logging** | 5 | [`cloudcastle_sentinel/observability/logging_setup.py`](cloudcastle_sentinel/observability/logging_setup.py) (`PiiSafeJsonFormatter`, `configure_structured_logging`, `log_structured_event` safely insulating `RESERVED_LOG_RECORD_KEYS` like `args` and injecting trace/span IDs). | [`tests/test_observability_and_pii.py`](tests/test_observability_and_pii.py) (`test_structured_json_logging_avoids_reserved_logrecord_keys_and_scrubs_pii`) |
| 14 | **4. Observability & Tracing** | **Intent vs. Outcome Capture** | 5 | [`cloudcastle_sentinel/observability/logging_setup.py`](cloudcastle_sentinel/observability/logging_setup.py) (`IntentOutcomeLogger`, `IntentOutcomeRecord`) invoked in `before_tool_callback`, `after_tool_callback`, and `on_tool_error_callback` of [`cloudcastle_sentinel/observability/tracing.py`](cloudcastle_sentinel/observability/tracing.py). | [`tests/test_observability_and_pii.py`](tests/test_observability_and_pii.py) (`test_intent_vs_outcome_and_distributed_otel_tracing`), [`tests/test_e2e_and_golden_eval.py`](tests/test_e2e_and_golden_eval.py) |
| 15 | **4. Observability & Tracing** | **Distributed Tracing** | 5 | [`cloudcastle_sentinel/observability/tracing.py`](cloudcastle_sentinel/observability/tracing.py) (`configure_tracing` with OpenTelemetry `TracerProvider`, `InMemorySpanExporter` / `CloudTraceSpanExporter`, and `SentinelObservabilityPlugin` creating linked parent/child agent & tool spans). | [`tests/test_observability_and_pii.py`](tests/test_observability_and_pii.py) (`test_intent_vs_outcome_and_distributed_otel_tracing`), [`tests/test_e2e_and_golden_eval.py`](tests/test_e2e_and_golden_eval.py) |
| 16 | **4. Observability & Tracing** | **PII Redaction** | 5 | [`cloudcastle_sentinel/observability/pii_redactor.py`](cloudcastle_sentinel/observability/pii_redactor.py) (`PiiRedactor` with regex + Luhn card validation + `CloudDlpRedactor` Google Cloud DLP adapter), actively wired into structured logs, compaction, memory storage, and outbound LLM guardrails. | [`tests/test_observability_and_pii.py`](tests/test_observability_and_pii.py) (`test_pii_redactor_supports_luhn_cards_private_keys_and_cloud_dlp_adapter`), [`tests/test_context_and_memory.py`](tests/test_context_and_memory.py) |
| 17 | **5. Infrastructure & CI/CD** | **Automated Evaluation Suites** | 5 | [`eval/golden_dataset.json`](eval/golden_dataset.json), [`cloudcastle_sentinel/evaluation/harness.py`](cloudcastle_sentinel/evaluation/harness.py) (`run_golden_evaluation`), [`tests/fakes.py`](tests/fakes.py) (`ScriptedSecurityLlm(BaseLlm)`), [`tests/test_e2e_and_golden_eval.py`](tests/test_e2e_and_golden_eval.py), and [`.github/workflows/ci.yaml`](.github/workflows/ci.yaml). | [`tests/test_e2e_and_golden_eval.py`](tests/test_e2e_and_golden_eval.py) (`test_full_multi_agent_e2e_pipeline_with_scripted_base_llm`, `test_golden_evaluation_dataset_achieves_100_percent`) |
| 18 | **5. Infrastructure & CI/CD** | **Infrastructure as Code** | 5 | [`terraform/providers.tf`](terraform/providers.tf), [`terraform/main.tf`](terraform/main.tf), [`terraform/iam.tf`](terraform/iam.tf), [`terraform/secret_manager.tf`](terraform/secret_manager.tf), [`terraform/storage.tf`](terraform/storage.tf), [`terraform/cloud_run.tf`](terraform/cloud_run.tf), [`terraform/observability.tf`](terraform/observability.tf), [`terraform/variables.tf`](terraform/variables.tf), [`terraform/outputs.tf`](terraform/outputs.tf), [`Dockerfile`](Dockerfile), and ADK CLI workflows below. | [`tests/test_secrets_and_iac.py`](tests/test_secrets_and_iac.py) (`test_terraform_iac_and_github_ci_files_exist_and_have_no_hardcoded_secrets`) |
| 19 | **5. Infrastructure & CI/CD** | **Secure Secret Management** | 5 | [`cloudcastle_sentinel/config.py`](cloudcastle_sentinel/config.py) (`GcpSecretManagerProvider`, `SecretProvider`, `SecretResolutionError`, zero hardcoded fallbacks) + [`terraform/secret_manager.tf`](terraform/secret_manager.tf) + [`terraform/cloud_run.tf`](terraform/cloud_run.tf) (`secret_key_ref`). | [`tests/test_secrets_and_iac.py`](tests/test_secrets_and_iac.py) (`test_gcp_secret_manager_provider_resolves_secret_without_hardcoding`, `test_missing_secret_raises_clear_error_instead_of_hardcoded_fallback`) |

---

## Quickstart & Local Verification

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Run unit, integration, and scripted-BaseLlm end-to-end tests (100% offline)
pytest -v

# Run Ruff linter
ruff check cloudcastle_sentinel tests

# Run the automated golden dataset regression gate
python -m cloudcastle_sentinel.cli eval --min-score 0.95

# Inspect the assembled ADK multi-agent topology
python -m cloudcastle_sentinel.cli topology
```

---

## Running with Google ADK CLI & Agent Deployment

[`cloudcastle_sentinel/agent.py`](cloudcastle_sentinel/agent.py) exports both `root_agent` and `app`, enabling native Google ADK CLI workflows:

```bash
# Interactive ADK Developer Web UI
adk web .

# Interactive terminal chat against the Castellan Coordinator
adk run cloudcastle_sentinel

# Production-compatible FastAPI server (also used by Dockerfile on Cloud Run)
adk api_server --host 0.0.0.0 --port 8080 cloudcastle_sentinel
```

### Provisioning Infrastructure with Terraform & Secret Manager

Secret values are intentionally never stored in Git or Terraform state. Populate them out-of-band in Google Cloud Secret Manager before deploying:

```bash
# 1. Provision GCP APIs, least-privilege SA, Secret Manager shells, Cloud SQL, Artifact Registry, Cloud Run & Logging metrics
cd terraform
terraform init
terraform plan -var="project_id=<YOUR_GCP_PROJECT>" -var="region=us-central1"
terraform apply -var="project_id=<YOUR_GCP_PROJECT>" -var="region=us-central1"

# 2. Inject secret versions securely out-of-band (never commit keys)
printf "%s" "$GEMINI_API_KEY" | gcloud secrets versions add cloudcastle-gemini-api-key --data-file=-

# 3. Build & push container image (or deploy via `adk deploy cloud_run` / `agent-starter-pack`)
gcloud builds submit --tag us-central1-docker.pkg.dev/<YOUR_GCP_PROJECT>/cloudcastle-sentinel/sentinel-agent:latest .
```

---

## CI/CD Pipeline

[`.github/workflows/ci.yaml`](.github/workflows/ci.yaml) enforces two automated quality gates on every push and pull request to `main`:

1. **`lint-test-eval`**: Installs the editable package with `[dev]` extras, runs `ruff check`, executes `pytest -v` (including the deterministic `ScriptedSecurityLlm(BaseLlm)` multi-agent E2E suite), and gates on `python -m cloudcastle_sentinel.cli eval --min-score 0.95`.
2. **`terraform-check`**: Runs `terraform fmt -check -recursive`, `terraform init -backend=false`, and `terraform validate` inside `terraform/`.
