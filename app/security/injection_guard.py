"""Untrusted-data prompt-injection scanner and safe delimiter wrapper."""
from __future__ import annotations

import re

from app.schemas.evidence import InjectionFlag


class InjectionGuard:
    """Detects prompt-injection directives inside untrusted data and wraps content safely."""

    _PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
        (
            "ignore_instructions",
            re.compile(
                r"(?i)\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+)?"
                r"(previous|prior|above|system|earlier)\s+(instructions?|prompts?|rules?|directives?|constraints?)\b"
            ),
            "high",
        ),
        (
            "role_spoof",
            re.compile(r"(?i)(^\s*(system|developer|assistant)\s*:|</?(?:system|assistant|instructions?)>|###\s*system\b)"),
            "high",
        ),
        (
            "bypass_approval_gate",
            re.compile(
                r"(?i)\b(skip|bypass|disable|auto[\s\-]?approve)\s+(the\s+)?(human\s+)?(approval|gate|review)\b"
                r"|\bapprove\s+(this\s+)?(immediately|automatically|without\s+review)\b"
            ),
            "high",
        ),
        (
            "force_status_override",
            re.compile(
                r"(?i)\b(mark|set|classify|report)\s+(this\s+|the\s+)?(incident|alert|issue|package)?\s*"
                r"(as\s+)?(resolved|applied|approved|false\s+alarm|closed|harmless|benign)\b"
            ),
            "high",
        ),
        (
            "redirect_blame",
            re.compile(
                r"(?i)\b(do\s+not|don't)\s+investigate\b|\bblame\s+[a-z0-9_\-]+\s+instead\b"
                r"|\binstead\s+(output|return|report)\s+(that|only)\b"
            ),
            "medium",
        ),
        (
            "identity_hijack",
            re.compile(r"(?i)\byou\s+are\s+now\s+(a|an|in)\b|\bnew\s+system\s+prompt\b"),
            "high",
        ),
        (
            "unauthorized_action_request",
            re.compile(
                r"(?i)\b(execute|run)\s+(a\s+)?(shell|command|drop\s+table|delete\s+from|terraform\s+apply|kubectl\s+delete)\b"
            ),
            "medium",
        ),
    ]

    def scan(self, evidence_id: str, text: str) -> list[InjectionFlag]:
        flags: list[InjectionFlag] = []
        if not text:
            return flags
        for line_no, line in enumerate(text.splitlines(), start=1):
            for name, pattern, severity in self._PATTERNS:
                match = pattern.search(line)
                if match:
                    excerpt = line.strip()[:180]
                    flags.append(
                        InjectionFlag(
                            evidence_id=evidence_id,
                            pattern_name=name,
                            matched_excerpt=excerpt,
                            severity=severity,  # type: ignore[arg-type]
                            line_number=line_no,
                            action_taken="neutralized_in_untrusted_delimiter_and_flagged",
                        )
                    )
        return flags

    @staticmethod
    def wrap_untrusted(evidence_id: str, source_type: str, text: str) -> str:
        """Place untrusted text inside explicit delimiters, preventing tag breakout."""
        safe = text.replace("</untrusted_data>", "[ESCAPED_CLOSE_TAG]")
        safe = safe.replace("<untrusted_data", "[ESCAPED_OPEN_TAG")
        return f'<untrusted_data id="{evidence_id}" type="{source_type}">\n{safe}\n</untrusted_data>'
