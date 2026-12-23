"""Pydantic schema for reusable, YAML-driven failure-class playbooks."""
from __future__ import annotations

from pydantic import BaseModel, Field


class FailurePlaybook(BaseModel):
    id: str
    name: str
    failure_class: str
    version: str = "1.0.0"
    description: str
    is_fallback: bool = False
    detection_signals: list[str] = Field(default_factory=list)
    component_types: list[str] = Field(default_factory=list)
    priority_tools: list[str] = Field(default_factory=list)
    hypothesis_templates: list[str] = Field(default_factory=list)
    lineage_focus: str = "upstream_and_downstream"
    verification_checks: list[str] = Field(default_factory=list)
    remediation_patterns: list[str] = Field(default_factory=list)
    risk_checklist: list[str] = Field(default_factory=list)
