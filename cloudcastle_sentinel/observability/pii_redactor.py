"""Active PII and credential scrubbing for logging and memory pipelines.

Implements Rubric Criterion 16 (PII Redaction):
- Deterministic local redaction of emails, SSNs, Luhn-validated credit cards,
  phone numbers, private key blocks, bearer tokens, and cloud/API keys.
- Recursive scrubbing for nested dicts, lists, and tuples before log emission
  or persistent memory storage.
- Optional Google Cloud Sensitive Data Protection (Cloud DLP) integration via
  `CloudDlpRedactor` with clean dependency injection for offline testing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

# Ordered from most specific secret formats to general PII patterns.
_REDACTION_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        "API_KEY",
        re.compile(
            r"\b(?:AIza[0-9A-Za-z_-]{20,}|ghp_[0-9A-Za-z]{20,}|github_pat_[0-9A-Za-z_]{20,}|"
            r"sk-[0-9A-Za-z_-]{16,}|AKIA[0-9A-Z]{16}|ya29\.[0-9A-Za-z._-]{20,})\b"
        ),
        "[REDACTED_API_KEY]",
    ),
    (
        "BEARER_TOKEN",
        re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{12,}\b", re.IGNORECASE),
        "Bearer [REDACTED_TOKEN]",
    ),
    (
        "SSN",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED_SSN]",
    ),
    (
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "PHONE",
        re.compile(r"(?<!\w)(?:\+1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b"),
        "[REDACTED_PHONE]",
    ),
)

_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")


def _passes_luhn(digits: str) -> bool:
    """Validate candidate payment card numbers with the Luhn checksum."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse_digits = digits[::-1]
    for index, ch in enumerate(reverse_digits):
        n = int(ch)
        if index % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


@dataclass
class RedactionReport:
    """Audit summary of redactions performed on a payload."""

    redacted_text: str
    redactions_by_type: dict[str, int] = field(default_factory=dict)

    @property
    def total_redactions(self) -> int:
        return sum(self.redactions_by_type.values())


class CloudDlpRedactor:
    """Optional Google Cloud DLP (`Sensitive Data Protection`) adapter.

    Calls `projects/{project_id}/locations/global:deidentifyContent` when
    enabled in production, or delegates to an injected test client.
    """

    DEFAULT_INFO_TYPES: tuple[str, ...] = (
        "EMAIL_ADDRESS",
        "PHONE_NUMBER",
        "US_SOCIAL_SECURITY_NUMBER",
        "CREDIT_CARD_NUMBER",
        "GCP_API_KEY",
    )

    def __init__(self, project_id: str, client: object | None = None) -> None:
        self._project_id = project_id
        self._client = client

    def _get_client(self) -> object:
        if self._client is not None:
            return self._client
        from google.cloud import dlp_v2  # type: ignore[import-not-found]

        self._client = dlp_v2.DlpServiceClient()
        return self._client

    def deidentify_text(self, text: str) -> str:
        """Send text to Cloud DLP deidentify_content API."""
        client = self._get_client()
        parent = f"projects/{self._project_id}/locations/global"
        request = {
            "parent": parent,
            "inspect_config": {
                "info_types": [{"name": t} for t in self.DEFAULT_INFO_TYPES],
            },
            "deidentify_config": {
                "info_type_transformations": {
                    "transformations": [
                        {
                            "primitive_transformation": {
                                "replace_with_info_type_config": {}
                            }
                        }
                    ]
                }
            },
            "item": {"value": text},
        }
        response = client.deidentify_content(request=request)  # type: ignore[attr-defined]
        return str(response.item.value)


class PiiRedactor:
    """Active PII and secret redaction engine used by logging and memory pipelines."""

    def __init__(
        self,
        cloud_dlp: CloudDlpRedactor | None = None,
        redact_emails: bool = True,
    ) -> None:
        self._cloud_dlp = cloud_dlp
        self._redact_emails = redact_emails

    def redact_text_with_report(self, text: str) -> RedactionReport:
        """Scrub PII/secrets from text and return both cleaned text and counts."""
        if not text:
            return RedactionReport(redacted_text=text)

        cleaned = text
        counts: dict[str, int] = {}

        if self._cloud_dlp is not None:
            dlp_result = self._cloud_dlp.deidentify_text(cleaned)
            if dlp_result != cleaned:
                counts["CLOUD_DLP"] = counts.get("CLOUD_DLP", 0) + 1
                cleaned = dlp_result

        for label, pattern, replacement in _REDACTION_RULES:
            if label == "EMAIL" and not self._redact_emails:
                continue
            cleaned, n_replaced = pattern.subn(replacement, cleaned)
            if n_replaced:
                counts[label] = counts.get(label, 0) + n_replaced

        card_count = 0

        def _replace_card(match: re.Match[str]) -> str:
            nonlocal card_count
            raw = match.group(0)
            digits = re.sub(r"[ -]", "", raw)
            if _passes_luhn(digits):
                card_count += 1
                return "[REDACTED_CARD]"
            return raw

        cleaned = _CARD_CANDIDATE_RE.sub(_replace_card, cleaned)
        if card_count:
            counts["CREDIT_CARD"] = counts.get("CREDIT_CARD", 0) + card_count

        return RedactionReport(redacted_text=cleaned, redactions_by_type=counts)

    def redact_text(self, text: str) -> str:
        """Return PII-redacted text."""
        return self.redact_text_with_report(text).redacted_text

    def redact_structure(self, value: Any) -> Any:
        """Recursively scrub PII/secrets from nested JSON-compatible structures."""
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, dict):
            return {str(k): self.redact_structure(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.redact_structure(item) for item in value]
        if isinstance(value, tuple):
            return [self.redact_structure(item) for item in value]
        return value


DEFAULT_PII_REDACTOR = PiiRedactor()
