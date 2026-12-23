"""Auto-discovering YAML playbook registry and zero-code validator (Rule 5)."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from app.schemas.playbook import FailurePlaybook


class PlaybookRegistry:
    """Loads reusable failure-class playbooks from YAML without hardcoding logic."""

    def __init__(self, playbooks_dir: Path) -> None:
        self.playbooks_dir = playbooks_dir
        self._playbooks: dict[str, FailurePlaybook] = {}
        self._fallback: FailurePlaybook | None = None
        self.reload()

    def reload(self) -> None:
        self._playbooks.clear()
        self._fallback = None
        if not self.playbooks_dir.exists():
            return
        for path in sorted(self.playbooks_dir.glob("*.yaml")):
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
            pb = FailurePlaybook.model_validate(data)
            self._playbooks[pb.id] = pb
            if pb.is_fallback:
                self._fallback = pb

    def list_all(self) -> list[FailurePlaybook]:
        return list(self._playbooks.values())

    def get(self, playbook_id: str) -> FailurePlaybook:
        if playbook_id in self._playbooks:
            return self._playbooks[playbook_id]
        if self._fallback:
            return self._fallback
        raise KeyError(f"Playbook '{playbook_id}' not found and no fallback playbook defined.")

    def get_fallback(self) -> FailurePlaybook:
        if self._fallback:
            return self._fallback
        raise KeyError("No fallback_generic playbook found in playbooks directory.")

    def compact_catalog(self) -> str:
        """Render a concise catalog for Stage 1 domain classification prompts."""
        lines = []
        for pb in self._playbooks.values():
            signals = ", ".join(pb.detection_signals[:5])
            lines.append(
                f"- id={pb.id} | class={pb.failure_class} | name={pb.name} | "
                f"fallback={pb.is_fallback} | signals=[{signals}]"
            )
        return "\n".join(lines)

    @staticmethod
    def validate_playbook_file(path: Path) -> tuple[bool, list[str], FailurePlaybook | None]:
        """Validate a YAML playbook against schema and check against hard-coded incident leaks."""
        errors: list[str] = []
        if not path.exists():
            return False, [f"File not found: {path}"], None
        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8"))
            pb = FailurePlaybook.model_validate(raw)
        except Exception as exc:
            return False, [f"Schema validation error: {exc}"], None

        # Static checks: discourage incident-specific IDs or missing core investigation guidance.
        text_dump = path.read_text(encoding="utf-8")
        if re.search(r"\bINC[-_]\d{3,}\b|\bBUNDLE[-_]\d{2,}\b", text_dump):
            errors.append("Playbook appears to reference a specific incident/bundle ID (violates Rule 3).")
        if not pb.priority_tools:
            errors.append("priority_tools must contain at least one read-only tool name.")
        if not pb.hypothesis_templates:
            errors.append("hypothesis_templates must contain at least one generic hypothesis template.")
        if not pb.verification_checks:
            errors.append("verification_checks should define at least one verification check.")
        return len(errors) == 0, errors, pb
