"""Tests for Category 5: Infrastructure, IaC, CI/CD & Secret Management (Criteria 18, 19)."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from cloudcastle_sentinel.config import (
    EnvSecretProvider,
    GcpSecretManagerProvider,
    InMemorySecretProvider,
    SecretResolutionError,
    SentinelSettings,
)


def test_gcp_secret_manager_provider_resolves_secret_without_hardcoding() -> None:
    """Criterion 19: Fetches secret versions from Google Cloud Secret Manager."""
    captured_requests: list[dict] = []

    class _FakeSecretManagerClient:
        def access_secret_version(self, request: dict) -> object:
            captured_requests.append(request)
            return SimpleNamespace(
                payload=SimpleNamespace(data=b"synthetic-runtime-api-key-value")
            )

    provider = GcpSecretManagerProvider(
        project_id="nk-citadel-prod-01",
        client=_FakeSecretManagerClient(),
    )
    value = provider.access_secret("cloudcastle-gemini-api-key", version="latest")
    assert value == "synthetic-runtime-api-key-value"
    assert captured_requests == [
        {"name": "projects/nk-citadel-prod-01/secrets/cloudcastle-gemini-api-key/versions/latest"}
    ]


def test_missing_secret_raises_clear_error_instead_of_hardcoded_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Criterion 19: Never falls back to hardcoded keys when secret is absent."""
    monkeypatch.delenv("CLOUDCASTLE_SECRET_CLOUDCASTLE_GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("CLOUDCASTLE_GEMINI_API_KEY", raising=False)

    provider = EnvSecretProvider()
    with pytest.raises(SecretResolutionError) as exc_info:
        provider.access_secret("cloudcastle-gemini-api-key")
    assert "cloudcastle-gemini-api-key" in str(exc_info.value)

    settings = SentinelSettings()
    resolved = settings.resolve_gemini_api_key(
        provider=InMemorySecretProvider({"cloudcastle-gemini-api-key": "test-injected-key"})
    )
    assert resolved == "test-injected-key"


def test_terraform_iac_and_github_ci_files_exist_and_have_no_hardcoded_secrets() -> None:
    """Criteria 18 & 19: Verify Terraform IaC, Dockerfile, and GitHub Actions CI are present."""
    repo_root = Path(__file__).resolve().parents[1]
    expected_files = [
        repo_root / "terraform" / "providers.tf",
        repo_root / "terraform" / "variables.tf",
        repo_root / "terraform" / "main.tf",
        repo_root / "terraform" / "iam.tf",
        repo_root / "terraform" / "secret_manager.tf",
        repo_root / "terraform" / "storage.tf",
        repo_root / "terraform" / "cloud_run.tf",
        repo_root / "terraform" / "observability.tf",
        repo_root / "terraform" / "outputs.tf",
        repo_root / ".github" / "workflows" / "ci.yaml",
        repo_root / "Dockerfile",
    ]
    for f in expected_files:
        assert f.is_file(), f"Missing required infrastructure file: {f}"

    cloud_run_tf = (repo_root / "terraform" / "cloud_run.tf").read_text(encoding="utf-8")
    assert "secret_key_ref" in cloud_run_tf
    assert "google_secret_manager_secret.gemini_api_key" in cloud_run_tf

    secret_tf = (repo_root / "terraform" / "secret_manager.tf").read_text(encoding="utf-8")
    assert "google_secret_manager_secret_version" not in secret_tf  # No secret values in TF!
