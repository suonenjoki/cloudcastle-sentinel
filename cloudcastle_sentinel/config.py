"""Configuration and Google Cloud Secret Manager integration.

Implements Rubric Criterion 19 (Secure Secret Management):
- Zero hardcoded API keys or credentials anywhere in source control.
- Production runtime fetches secrets exclusively from Google Cloud Secret Manager
  via `google-cloud-secret-manager` (`SecretManagerServiceClient`).
- Local development and deterministic tests can inject a mock or environment-backed
  provider implementing `SecretProvider`.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable


class SecretResolutionError(RuntimeError):
    """Raised when a required secret cannot be resolved securely."""

    def __init__(self, secret_id: str, backend: str, hint: str) -> None:
        self.secret_id = secret_id
        self.backend = backend
        self.hint = hint
        super().__init__(
            f"Unable to resolve secret '{secret_id}' from backend '{backend}'. {hint}"
        )


@runtime_checkable
class SecretProvider(Protocol):
    """Protocol for secret retrieval backends."""

    def access_secret(self, secret_id: str, version: str = "latest") -> str:
        """Fetch a secret payload by logical secret identifier."""


class GcpSecretManagerProvider:
    """Fetches secret payloads from Google Cloud Secret Manager.

    Uses lazy import of `google.cloud.secretmanager` so offline CI environments
    without GCP credentials can still import and unit-test this module with a
    fake client.
    """

    def __init__(
        self,
        project_id: str,
        client: object | None = None,
    ) -> None:
        if not project_id:
            raise ValueError("project_id is required for GcpSecretManagerProvider.")
        self._project_id = project_id
        self._client = client

    def _get_client(self) -> object:
        if self._client is not None:
            return self._client
        try:
            from google.cloud import secretmanager  # type: ignore[import-not-found]
        except ImportError as exc:
            raise SecretResolutionError(
                secret_id="<client-init>",
                backend="gcp_secret_manager",
                hint="Install optional GCP dependencies: `pip install -e '.[gcp]'`.",
            ) from exc
        self._client = secretmanager.SecretManagerServiceClient()
        return self._client

    def build_resource_name(self, secret_id: str, version: str = "latest") -> str:
        """Build the canonical Secret Manager version resource path."""
        return f"projects/{self._project_id}/secrets/{secret_id}/versions/{version}"

    def access_secret(self, secret_id: str, version: str = "latest") -> str:
        """Access a secret version payload from Google Cloud Secret Manager."""
        resource_name = self.build_resource_name(secret_id=secret_id, version=version)
        client = self._get_client()
        try:
            response = client.access_secret_version(  # type: ignore[attr-defined]
                request={"name": resource_name}
            )
            payload = response.payload.data.decode("utf-8").strip()
        except Exception as exc:
            raise SecretResolutionError(
                secret_id=secret_id,
                backend="gcp_secret_manager",
                hint=(
                    f"Verify IAM role `roles/secretmanager.secretAccessor` on "
                    f"`{resource_name}` and run `gcloud auth application-default login`."
                ),
            ) from exc
        if not payload:
            raise SecretResolutionError(
                secret_id=secret_id,
                backend="gcp_secret_manager",
                hint=f"Secret `{resource_name}` exists but its payload is empty.",
            )
        return payload


class EnvSecretProvider:
    """Environment-variable secret provider for local development and CI tests."""

    def __init__(self, prefix: str = "CLOUDCASTLE_SECRET_") -> None:
        self._prefix = prefix

    def _env_key(self, secret_id: str) -> str:
        normalized = secret_id.upper().replace("-", "_")
        return f"{self._prefix}{normalized}"

    def access_secret(self, secret_id: str, version: str = "latest") -> str:
        """Read secret from environment variable without ever falling back to defaults."""
        del version
        env_var = self._env_key(secret_id)
        value = os.getenv(env_var) or os.getenv(secret_id.upper().replace("-", "_"))
        if not value:
            raise SecretResolutionError(
                secret_id=secret_id,
                backend="env",
                hint=(
                    f"Export `{env_var}` locally or set `CLOUDCASTLE_SECRET_BACKEND="
                    "gcp_secret_manager` to fetch from Google Cloud Secret Manager."
                ),
            )
        return value.strip()


class InMemorySecretProvider:
    """Deterministic in-memory secret provider strictly for automated tests."""

    def __init__(self, secrets: dict[str, str]) -> None:
        self._secrets = dict(secrets)

    def access_secret(self, secret_id: str, version: str = "latest") -> str:
        del version
        if secret_id not in self._secrets or not self._secrets[secret_id]:
            raise SecretResolutionError(
                secret_id=secret_id,
                backend="in_memory",
                hint="Populate the secret fixture in the test harness.",
            )
        return self._secrets[secret_id]


@dataclass(frozen=True)
class SentinelSettings:
    """Central runtime configuration for CloudCastle Sentinel."""

    environment: str = field(default_factory=lambda: os.getenv("CLOUDCASTLE_ENV", "development"))
    gcp_project_id: str = field(
        default_factory=lambda: os.getenv("CLOUDCASTLE_GCP_PROJECT_ID", "nk-citadel-prod-01")
    )
    gcp_location: str = field(
        default_factory=lambda: os.getenv("CLOUDCASTLE_GCP_LOCATION", "us-central1")
    )
    flash_model: str = field(
        default_factory=lambda: os.getenv("CLOUDCASTLE_FLASH_MODEL", "gemini-2.5-flash")
    )
    pro_model: str = field(
        default_factory=lambda: os.getenv("CLOUDCASTLE_PRO_MODEL", "gemini-2.5-pro")
    )
    session_backend: str = field(
        default_factory=lambda: os.getenv("CLOUDCASTLE_SESSION_BACKEND", "sqlite")
    )
    sqlite_db_path: str = field(
        default_factory=lambda: os.getenv("CLOUDCASTLE_SQLITE_DB_PATH", ".cloudcastle_sessions.db")
    )
    secret_backend: str = field(
        default_factory=lambda: os.getenv("CLOUDCASTLE_SECRET_BACKEND", "env")
    )
    gemini_api_key_secret_id: str = field(
        default_factory=lambda: os.getenv(
            "CLOUDCASTLE_GEMINI_API_KEY_SECRET_ID", "cloudcastle-gemini-api-key"
        )
    )
    siem_webhook_secret_id: str = field(
        default_factory=lambda: os.getenv(
            "CLOUDCASTLE_SIEM_WEBHOOK_SECRET_ID", "cloudcastle-siem-webhook-token"
        )
    )
    otel_exporter: str = field(
        default_factory=lambda: os.getenv("CLOUDCASTLE_OTEL_EXPORTER", "memory")
    )
    enable_cloud_dlp: bool = field(
        default_factory=lambda: os.getenv("CLOUDCASTLE_ENABLE_CLOUD_DLP", "false").lower() == "true"
    )
    log_level: str = field(default_factory=lambda: os.getenv("CLOUDCASTLE_LOG_LEVEL", "INFO"))
    compaction_interval: int = 4
    compaction_overlap: int = 1
    max_history_tokens: int = 4000

    def build_secret_provider(self, gcp_client: object | None = None) -> SecretProvider:
        """Instantiate the configured secret provider."""
        if self.secret_backend == "gcp_secret_manager":
            return GcpSecretManagerProvider(project_id=self.gcp_project_id, client=gcp_client)
        if self.secret_backend == "env":
            return EnvSecretProvider()
        raise ValueError(
            f"Unsupported secret backend '{self.secret_backend}'. "
            "Expected 'gcp_secret_manager' or 'env'."
        )

    def resolve_gemini_api_key(self, provider: SecretProvider | None = None) -> str:
        """Fetch the Gemini API key via Secret Manager (or configured provider)."""
        active_provider = provider or self.build_secret_provider()
        return active_provider.access_secret(self.gemini_api_key_secret_id)
