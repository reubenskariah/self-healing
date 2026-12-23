"""Pydantic schemas for incident bundles (read-only input artifacts)."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class AlertRecord(BaseModel):
    alert_id: str
    timestamp: str
    component: str
    severity: Literal["critical", "high", "medium", "low", "info"] = "medium"
    metric: str = ""
    value: Any = None
    threshold: Any = None
    message: str
    tags: dict[str, str] = Field(default_factory=dict)


class LogEntry(BaseModel):
    timestamp: str
    component: str
    level: str = "INFO"
    message: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class MetricSeries(BaseModel):
    metric_name: str
    component: str
    unit: str = ""
    sla_threshold: float | None = None
    direction: Literal["above_is_bad", "below_is_bad"] = "above_is_bad"
    points: list[dict[str, Any]] = Field(default_factory=list)


class PipelineRun(BaseModel):
    run_id: str
    pipeline: str
    started_at: str
    ended_at: str | None = None
    status: str
    rows_read: int | None = None
    rows_written: int | None = None
    duration_seconds: float | None = None
    error_summary: str | None = None
    parameters: dict[str, Any] = Field(default_factory=dict)


class SchemaDefinition(BaseModel):
    asset: str
    version: str = "1"
    updated_at: str = ""
    columns: list[dict[str, Any]] = Field(default_factory=list)
    previous_columns: list[dict[str, Any]] | None = None


class LineageNode(BaseModel):
    id: str
    type: str = "pipeline"  # source|ingestion|pipeline|table|service|infra|api|dashboard
    owner: str = ""
    sla_minutes: int | None = None
    business_criticality: Literal["tier1", "tier2", "tier3"] = "tier2"
    description: str = ""


class LineageEdge(BaseModel):
    source: str
    target: str
    relation: str = "feeds"


class LineageGraph(BaseModel):
    nodes: list[LineageNode] = Field(default_factory=list)
    edges: list[LineageEdge] = Field(default_factory=list)


class ConfigSnapshot(BaseModel):
    name: str
    component: str
    updated_at: str = ""
    format: str = "yaml"
    content: str
    previous_content: str | None = None


class GitCommit(BaseModel):
    commit_sha: str
    author: str = "unknown"
    timestamp: str
    repo: str = "data-platform"
    message: str
    files_changed: list[str] = Field(default_factory=list)
    diff: str = ""


class RepoFile(BaseModel):
    repo: str = "data-platform"
    path: str
    language: str = "text"
    content: str


class PastIncident(BaseModel):
    incident_id: str
    title: str
    failure_class: str
    components: list[str] = Field(default_factory=list)
    summary: str
    root_cause: str
    resolution: str
    outcome: str = "resolved"
    occurred_at: str = ""


class TicketNote(BaseModel):
    ticket_id: str
    author: str = "unknown"
    timestamp: str
    subject: str
    body: str


class SourceDataSample(BaseModel):
    dataset: str
    captured_at: str = ""
    row_count: int = 0
    null_rates: dict[str, float] = Field(default_factory=dict)
    duplicate_key_count: int = 0
    sample_rows: list[dict[str, Any]] = Field(default_factory=list)
    notes: str = ""


class IncidentBundle(BaseModel):
    bundle_id: str
    title: str
    description: str = ""
    triggered_at: str
    alerts: list[AlertRecord] = Field(default_factory=list)
    logs: list[LogEntry] = Field(default_factory=list)
    metrics: list[MetricSeries] = Field(default_factory=list)
    pipeline_runs: list[PipelineRun] = Field(default_factory=list)
    schemas: list[SchemaDefinition] = Field(default_factory=list)
    lineage: LineageGraph = Field(default_factory=LineageGraph)
    configs: list[ConfigSnapshot] = Field(default_factory=list)
    git_commits: list[GitCommit] = Field(default_factory=list)
    repo_files: list[RepoFile] = Field(default_factory=list)
    past_incidents: list[PastIncident] = Field(default_factory=list)
    tickets: list[TicketNote] = Field(default_factory=list)
    source_samples: list[SourceDataSample] = Field(default_factory=list)
    # Optional metadata strictly for offline evaluation harnesses (never exposed to agent tools/LLM)
    eval_notes: dict[str, Any] = Field(default_factory=dict)
