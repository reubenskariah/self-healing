"""Pydantic schemas for immutable evidence, citations, redactions, and injection alerts."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

SourceType = Literal[
    "alert",
    "log",
    "metric",
    "pipeline_run",
    "schema",
    "lineage",
    "config",
    "git_commit",
    "repo_file",
    "past_incident",
    "ticket",
    "source_sample",
    "security",
]


class RedactionRecord(BaseModel):
    evidence_id: str
    kind: str
    count: int


class InjectionFlag(BaseModel):
    evidence_id: str
    pattern_name: str
    matched_excerpt: str
    severity: Literal["low", "medium", "high"] = "high"
    line_number: int | None = None
    action_taken: str = "neutralized_and_flagged"


class EvidenceRecord(BaseModel):
    evidence_id: str
    source_type: SourceType
    source_ref: str
    timestamp: str = ""
    component: str = ""
    content: str  # Always redacted before storage or LLM exposure
    line_count: int = 1
    redactions_applied: int = 0
    injection_flagged: bool = False
    sha256: str = ""


class Citation(BaseModel):
    evidence_id: str
    line_start: int | None = None
    line_end: int | None = None
    excerpt: str = ""
    verified: bool = False
