"""Pydantic schemas for the final machine-readable Approval Package."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from app.schemas.evidence import Citation, EvidenceRecord, InjectionFlag


class AlertGroup(BaseModel):
    group_id: str
    label: str
    classification: Literal["incident", "benign_noise", "unrelated"]
    alert_ids: list[str] = Field(default_factory=list)
    rationale: str = ""


class ObservationResult(BaseModel):
    is_real_incident: bool
    false_alarm_reason: str | None = None
    total_raw_alerts: int = 0
    incident_alert_count: int = 0
    benign_suppressed_count: int = 0
    compression_ratio: float = 0.0  # e.g., 0.85 means 85% alert noise reduced
    alert_groups: list[AlertGroup] = Field(default_factory=list)
    failure_domain: str
    playbook_id: str
    severity: Literal["SEV1", "SEV2", "SEV3", "SEV4", "NONE"]
    severity_justification: str
    business_impact: str = ""
    sla_status: str = ""
    first_affected_component: str
    symptom_component: str
    summary: str
    citations: list[Citation] = Field(default_factory=list)


class Hypothesis(BaseModel):
    hypothesis_id: str
    statement: str
    source: str = "playbook"  # playbook|llm|human_feedback|critic
    status: Literal["open", "confirmed", "rejected", "inconclusive"] = "open"
    supporting_evidence: list[Citation] = Field(default_factory=list)
    refuting_evidence: list[Citation] = Field(default_factory=list)
    notes: str = ""


class TimelineEvent(BaseModel):
    timestamp: str
    component: str
    event: str
    kind: Literal["change", "anomaly", "failure", "alert", "recovery", "signal"] = "signal"
    evidence_id: str


class BlastRadiusReport(BaseModel):
    symptom_component: str = ""
    root_cause_component: str = ""
    hops_from_root_to_symptom: int | None = None
    upstream_components: list[str] = Field(default_factory=list)
    downstream_components: list[str] = Field(default_factory=list)
    impacted_slas: list[str] = Field(default_factory=list)
    impacted_dashboards: list[str] = Field(default_factory=list)
    tier1_assets_at_risk: list[str] = Field(default_factory=list)
    nodes: list[dict[str, Any]] = Field(default_factory=list)
    edges: list[dict[str, Any]] = Field(default_factory=list)


class CausalStep(BaseModel):
    step_number: int
    role: Literal["root_cause", "contributing", "propagation", "symptom"]
    component: str
    claim: str
    citations: list[Citation] = Field(default_factory=list)


class CriticChallenge(BaseModel):
    challenge_id: str
    category: Literal["contradiction", "alternative_untested", "weak_evidence", "missing_check"]
    severity: Literal["low", "medium", "high"]
    issue: str
    suggested_action: str = ""
    resolved: bool = False


class DiagnosisResult(BaseModel):
    what_went_wrong: str
    where_it_went_wrong: str
    why_it_happened: str
    symptom_summary: str
    root_cause_summary: str
    root_cause_component: str
    causal_chain: list[CausalStep] = Field(default_factory=list)
    confidence_score: float = Field(ge=0.0, le=1.0)
    confidence_label: Literal["high", "medium", "low"]
    insufficient_evidence: bool = False
    honest_uncertainty_note: str = ""
    missing_evidence: list[str] = Field(default_factory=list)
    critic_challenges: list[CriticChallenge] = Field(default_factory=list)
    citations_verified: int = 0
    citations_rejected: int = 0


class PatchValidation(BaseModel):
    validator_used: str = "none"
    syntax_valid: bool | None = None
    errors: list[str] = Field(default_factory=list)
    lines_added: int = 0
    lines_removed: int = 0
    minimal_diff_ok: bool = True
    files_touched: list[str] = Field(default_factory=list)
    blast_radius_overlap: list[str] = Field(default_factory=list)
    status_label: str = "PROPOSED — NOT APPLIED"


class ImpactAnalysis(BaseModel):
    blast_radius_summary: str = ""
    affected_assets: list[str] = Field(default_factory=list)
    affected_owners: list[str] = Field(default_factory=list)
    impacted_slas: list[str] = Field(default_factory=list)
    user_or_business_impact: str = ""
    reversibility: Literal["fully_reversible", "partially_reversible", "irreversible", "unknown"] = "fully_reversible"
    estimated_downtime: str = "none expected"


class RemediationRecommendation(BaseModel):
    action_type: Literal[
        "code_change",
        "config_change",
        "infra_change",
        "permission_change",
        "data_correction",
        "wait",
        "escalation",
    ]
    target_repo: str = ""
    target_file: str = ""
    title: str
    description: str
    proposed_diff: str = ""
    status: Literal["PROPOSED"] = "PROPOSED"
    applied: Literal[False] = False
    patch_validation: PatchValidation = Field(default_factory=PatchValidation)
    impact_analysis: ImpactAnalysis = Field(default_factory=ImpactAnalysis)
    risks: list[str] = Field(default_factory=list)
    impacted_components: list[str] = Field(default_factory=list)
    validation_plan: list[str] = Field(default_factory=list)
    rollback_plan: list[str] = Field(default_factory=list)
    rollback_trigger: str = ""
    estimated_effort: str = ""
    citations: list[Citation] = Field(default_factory=list)


class LoopRecord(BaseModel):
    loop_number: int
    from_stage: str
    to_stage: str
    trigger: str  # thin_evidence|critic_challenge|human_feedback|unverified_claim
    reason: str
    timestamp: str


class ComplianceScorecard(BaseModel):
    read_only_calls: int = 0
    blocked_write_attempts: int = 0
    blocked_write_log: list[str] = Field(default_factory=list)
    secrets_masked_total: int = 0
    redaction_breakdown: dict[str, int] = Field(default_factory=dict)
    prompt_injections_flagged: int = 0
    injection_details: list[InjectionFlag] = Field(default_factory=list)
    citations_verified: int = 0
    citations_total: int = 0
    citations_dropped_or_flagged: int = 0
    human_gate_enforced: bool = True
    no_changes_applied: bool = True


class UsageMetrics(BaseModel):
    provider: str
    model: str
    model_version: str
    temperature: float
    seed: int
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    llm_calls: int = 0
    tool_calls: int = 0
    wall_seconds: float = 0.0
    budget_limits: dict[str, Any] = Field(default_factory=dict)
    budget_pressure_triggered: bool = False
    prompt_bundle_hash: str = ""
    playbook_bundle_hash: str = ""
    external_services: list[str] = Field(default_factory=list)


class HumanDecision(BaseModel):
    decision: Literal["approve", "reject", "request_more_investigation"]
    reviewer: str = "on-call-engineer"
    reason_code: str = ""
    comment: str = ""
    decided_at: str
    resulting_status: str


class ApprovalPackage(BaseModel):
    package_id: str
    bundle_id: str
    title: str
    revision: int = 1
    previous_revision_summary: str | None = None
    stage_completed: Literal["diagnose", "full"] = "full"
    workflow_status: Literal[
        "AWAITING_APPROVAL",
        "APPROVED",
        "REJECTED",
        "NEEDS_MORE_INVESTIGATION",
        "CLOSED_FALSE_ALARM",
    ] = "AWAITING_APPROVAL"
    generated_at: str
    one_screen_summary: dict[str, Any] = Field(default_factory=dict)
    observe: ObservationResult
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    timeline: list[TimelineEvent] = Field(default_factory=list)
    blast_radius: BlastRadiusReport = Field(default_factory=BlastRadiusReport)
    diagnosis: DiagnosisResult | None = None
    remediation: RemediationRecommendation | None = None
    loop_history: list[LoopRecord] = Field(default_factory=list)
    compliance: ComplianceScorecard = Field(default_factory=ComplianceScorecard)
    evidence_store: dict[str, EvidenceRecord] = Field(default_factory=dict)
    usage: UsageMetrics
    human_decisions: list[HumanDecision] = Field(default_factory=list)
    trace_path: str = ""
    html_report_path: str = ""
