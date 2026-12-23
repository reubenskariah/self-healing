"""Deterministic secret and PII redactor applied before LLM calls and before artifact writes."""
from __future__ import annotations

import re
from collections import Counter


class SecretRedactor:
    """Two-pass regex-based masker for credentials, tokens, keys, and PII."""

    _RULES: list[tuple[str, re.Pattern[str], str]] = [
        (
            "private_key_block",
            re.compile(
                r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                re.DOTALL,
            ),
            "[REDACTED_PRIVATE_KEY]",
        ),
        (
            "gcp_api_key",
            re.compile(r"\bAIza[0-9A-Za-z\-_]{20,}\b"),
            "[REDACTED_GCP_API_KEY]",
        ),
        (
            "aws_access_key",
            re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
            "[REDACTED_AWS_KEY]",
        ),
        (
            "github_token",
            re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
            "[REDACTED_GITHUB_TOKEN]",
        ),
        (
            "api_key_token",
            re.compile(r"\b(?:sk|pk|xoxb|xoxp|ya29)[-_][A-Za-z0-9\-_\.]{16,}\b"),
            "[REDACTED_API_KEY]",
        ),
        (
            "jwt_token",
            re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
            "[REDACTED_JWT]",
        ),
        (
            "bearer_token",
            re.compile(r"(?i)(Bearer\s+)(?!\[REDACTED_)([A-Za-z0-9\-_\.~+/=]{16,})"),
            r"\1[REDACTED_BEARER_TOKEN]",
        ),
        (
            "credential_kv",
            re.compile(
                r"(?i)\b(password|passwd|pwd|secret|api_key|apikey|access_token|auth_token|"
                r"client_secret|refresh_token|db_password|connection_secret|token)\b"
                r"(\s*[:=]\s*['\"]?)(?!\[REDACTED_)([^\s'\",;}{]{6,})"
            ),
            r"\1\2[REDACTED_SECRET]",
        ),
        (
            "connection_string_password",
            re.compile(r"(?i)(://[^:\s/@]+:)(?!\[REDACTED_)([^@\s/]{4,})(@)"),
            r"\1[REDACTED_SECRET]\3",
        ),
        (
            "email",
            re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b"),
            "[REDACTED_EMAIL]",
        ),
        (
            "ssn",
            re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
            "[REDACTED_SSN]",
        ),
        (
            "phone",
            re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s\-])?(?:\(?\d{3}\)?[\s\-])\d{3}[\s\-]\d{4}(?!\w)"),
            "[REDACTED_PHONE]",
        ),
    ]

    def redact(self, text: str) -> tuple[str, dict[str, int]]:
        """Return (redacted_text, counts_by_rule_kind)."""
        if not text:
            return text, {}
        counts: Counter[str] = Counter()
        current = text
        for kind, pattern, replacement in self._RULES:
            current, n = pattern.subn(replacement, current)
            if n:
                counts[kind] += n
        return current, dict(counts)
