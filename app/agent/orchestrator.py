"""Core 5-stage Incident Intelligence orchestrator with bounded loopbacks, critic, and human gate."""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from app.agent.llm import LLMClient
from app.agent.verifier import CitationVerifier
from app.config import Settings, hash_directory
from app.playbooks.registry import PlaybookRegistry
from app.reporting.html_renderer import render_html_report
from app.schemas.bundle import IncidentBundle
from app.schemas.evidence import Citation, EvidenceRecord
from app.schemas.package import (
    AlertGroup,
    ApprovalPackage,
    CausalStep,
    ComplianceScorecard,
    CriticChallenge,
    DiagnosisResult,
    HumanDecision,
    Hypothesis,
    ImpactAnalysis,
    LoopRecord,
    ObservationResult,
    RemediationRecommendation,
    TimelineEvent,
    UsageMetrics,
)
from app.schemas.playbook import FailurePlaybook
from app.security.injection_guard import InjectionGuard
from app.security.redactor import SecretRedactor
from app.tools.bundle_tools import BundleToolkit
from app.tools.lineage_analyzer import analyze_blast_radius
from app.tools.patch_validator import validate_proposed_patch


class IncidentOrchestrator:
    """Runs Observe -> Investigate -> Diagnose (+Critic/Loopback) -> Recommend -> Approval Package."""

    def __init__(
        self,
        settings: Settings,
        trace_callback: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.settings = settings
        self.playbooks = PlaybookRegistry(settings.playbooks_dir)
        self.llm = LLMClient(settings)
        self.redactor = SecretRedactor()
        self.trace_callback = trace_callback

    def _load_prompt(self, name: str) -> str:
        path = self.settings.prompts_dir / f"{name}.txt"
        return path.read_text(encoding="utf-8")

    @staticmethod
    def _format_evidence_block(records: list[EvidenceRecord], max_chars_each: int = 1800, max_total: int = 18000) -> str:
        parts: list[str] = []
        used = 0
        for rec in records:
            body_lines = rec.content.splitlines()
            numbered = "\n".join(f"{i}: {line}" for i, line in enumerate(body_lines, start=1))
            if len(numbered) > max_chars_each:
                numbered = numbered[:max_chars_each] + "\n... [truncated]"
            header = f"--- {rec.evidence_id} | type={rec.source_type} | ref={rec.source_ref} | component={rec.component} | ts={rec.timestamp}"
            if rec.injection_flagged:
                header += " | WARNING=PROMPT_INJECTION_DETECTED"
            block = header + "\n" + InjectionGuard.wrap_untrusted(rec.evidence_id, rec.source_type, numbered)
            if used + len(block) > max_total:
                break
            parts.append(block)
            used += len(block)
        return "\n\n".join(parts) if parts else "(no evidence collected)"

    @staticmethod
    def _parse_citations(raw: Any) -> list[Citation]:
        if not isinstance(raw, list):
            return []
        out: list[Citation] = []
        for item in raw:
            if isinstance(item, dict) and item.get("evidence_id"):
                out.append(
                    Citation(
                        evidence_id=str(item["evidence_id"]),
                        line_start=int(item["line_start"]) if item.get("line_start") else None,
                        line_end=int(item["line_end"]) if item.get("line_end") else None,
                        excerpt=str(item.get("excerpt", "")),
                    )
                )
            elif isinstance(item, str) and item.startswith("EV-"):
                out.append(Citation(evidence_id=item))
        return out

    def _dispatch_read_tool(self, toolkit: BundleToolkit, tool_name: str, args: dict[str, Any], stage: str) -> list[EvidenceRecord]:
        """Safely execute a read-only tool call requested by a playbook or LLM."""
        mapping = {
            "list_alerts": lambda: toolkit.list_alerts(stage=stage),
            "query_logs": lambda: toolkit.query_logs(
                component=args.get("component"),
                level=args.get("level"),
                keyword=args.get("keyword"),
                limit=int(args.get("limit", 40)),
                stage=stage,
            ),
            "get_metrics": lambda: toolkit.get_metrics(
                component=args.get("component"), metric_name=args.get("metric_name"), stage=stage
            ),
            "list_pipeline_runs": lambda: toolkit.list_pipeline_runs(
                pipeline=args.get("pipeline"), status=args.get("status"), stage=stage
            ),
            "get_schemas": lambda: toolkit.get_schemas(asset=args.get("asset"), stage=stage),
            "get_lineage": lambda: toolkit.get_lineage(component=args.get("component"), stage=stage),
            "get_configs": lambda: toolkit.get_configs(component=args.get("component"), stage=stage),
            "list_git_commits": lambda: toolkit.list_git_commits(
                repo=args.get("repo"), keyword=args.get("keyword"), stage=stage
            ),
            "read_repo_file": lambda: toolkit.read_repo_file(path=args.get("path"), stage=stage),
            "search_past_incidents": lambda: toolkit.search_past_incidents(
                query=args.get("query"), failure_class=args.get("failure_class"), stage=stage
            ),
            "list_tickets": lambda: toolkit.list_tickets(keyword=args.get("keyword"), stage=stage),
            "get_source_samples": lambda: toolkit.get_source_samples(dataset=args.get("dataset"), stage=stage),
        }
        fn = mapping.get(tool_name)
        if fn is None:
            # Delegate to ReadOnlyGuard so any mutating/unknown tool is blocked and logged.
            toolkit.attempt_write(tool_name, str(args), stage=stage)
            return []
        return fn()

    def _within_budget(self, toolkit: BundleToolkit, start_time: float) -> tuple[bool, bool]:
        """Return (can_continue, pressure_triggered)."""
        elapsed = time.monotonic() - start_time
        tc = toolkit.read_only_calls
        toks = self.llm.total_tokens
        can_go = (
            elapsed < self.settings.max_wall_seconds
            and tc < self.settings.max_tool_calls
            and toks < self.settings.max_tokens
        )
        pressure = (
            elapsed >= 0.7 * self.settings.max_wall_seconds
            or tc >= 0.7 * self.settings.max_tool_calls
            or toks >= 0.7 * self.settings.max_tokens
        )
        return can_go, pressure

    # ---------- Main Entrypoint ----------
    def run_bundle(
        self,
        bundle: IncidentBundle,
        stage: str = "full",
        revision: int = 1,
        human_feedback: dict[str, str] | None = None,
        previous_revision_summary: str | None = None,
    ) -> ApprovalPackage:
        start_time = time.monotonic()
        toolkit = BundleToolkit(bundle, trace_callback=self.trace_callback)
        loop_history: list[LoopRecord] = []
        budget_pressure = False

        toolkit.record_trace(
            "run_started",
            "system",
            {
                "bundle_id": bundle.bundle_id,
                "title": bundle.title,
                "stage": stage,
                "revision": revision,
                "provider": self.llm.provider,
                "model": self.llm.resolved_model,
            },
        )

        # ---- STAGE 1: Observe & Detect ----
        toolkit.record_trace("stage_started", "observe", {"message": "Ingesting alerts and initial signals"})
        alert_recs = toolkit.list_alerts(stage="observe")
        metric_recs = toolkit.get_metrics(stage="observe")
        lineage_recs = toolkit.get_lineage(stage="observe")
        initial_logs = toolkit.query_logs(level="ERROR", limit=20, stage="observe")
        observe_evidence = alert_recs + metric_recs + lineage_recs + initial_logs

        observe = self._run_observe(bundle, toolkit, observe_evidence)
        verifier = CitationVerifier(toolkit.evidence_store)
        observe = verifier.verify_observation(observe)

        # Compute alert compression metric deterministically from grouped alerts.
        observe.total_raw_alerts = len(bundle.alerts)
        incident_ids: set[str] = set()
        benign_ids: set[str] = set()
        for grp in observe.alert_groups:
            if grp.classification == "incident":
                incident_ids.update(grp.alert_ids)
            else:
                benign_ids.update(grp.alert_ids)
        observe.incident_alert_count = len(incident_ids) if incident_ids else (observe.total_raw_alerts if observe.is_real_incident else 0)
        observe.benign_suppressed_count = len(benign_ids)
        if observe.total_raw_alerts > 0:
            group_count = max(1, len([g for g in observe.alert_groups if g.classification == "incident"])) if observe.is_real_incident else 0
            observe.compression_ratio = round(max(0.0, 1.0 - (group_count / observe.total_raw_alerts)), 2)

        playbook = self.playbooks.get(observe.playbook_id)
        toolkit.record_trace(
            "stage_completed",
            "observe",
            {
                "is_real_incident": observe.is_real_incident,
                "severity": observe.severity,
                "playbook_id": playbook.id,
                "failure_domain": observe.failure_domain,
                "compression_ratio": observe.compression_ratio,
                "symptom_component": observe.symptom_component,
            },
        )

        # Early exit for verified false alarms
        alias_map = self._build_lineage_alias_map(bundle)
        if not observe.is_real_incident:
            blast = analyze_blast_radius(
                toolkit.raw_lineage(), observe.first_affected_component, observe.symptom_component, alias_to_node=alias_map
            )
            return self._finalize_package(
                bundle=bundle,
                toolkit=toolkit,
                verifier=verifier,
                observe=observe,
                hypotheses=[],
                timeline=[],
                blast=blast,
                diagnosis=None,
                remediation=None,
                loop_history=loop_history,
                start_time=start_time,
                stage_completed="diagnose" if stage == "diagnose" else "full",
                workflow_status="CLOSED_FALSE_ALARM",
                budget_pressure=budget_pressure,
                revision=revision,
                previous_revision_summary=previous_revision_summary,
            )

        # ---- STAGE 2: Investigate (Playbook-driven) ----
        toolkit.record_trace("stage_started", "investigate", {"playbook": playbook.id, "version": playbook.version})
        self._run_playbook_tools(toolkit, playbook, start_time, pressure_only=False)
        inv_note = ""
        if human_feedback:
            loop_history.append(
                LoopRecord(
                    loop_number=len(loop_history) + 1,
                    from_stage="human_gate",
                    to_stage="investigate",
                    trigger="human_feedback",
                    reason=f"[{human_feedback.get('reason_code', 'feedback')}] {human_feedback.get('comment', '')}",
                    timestamp=datetime.now(timezone.utc).isoformat(),
                )
            )
            inv_note = f"HUMAN REVIEWER FEEDBACK (Revision {revision}): reason={human_feedback.get('reason_code')} note={human_feedback.get('comment')}"

        hypotheses, timeline, follow_ups = self._run_investigate(bundle, toolkit, observe, playbook, inv_note)
        for req in follow_ups[:3]:
            can_go, pressure = self._within_budget(toolkit, start_time)
            budget_pressure = budget_pressure or pressure
            if not can_go:
                break
            try:
                self._dispatch_read_tool(toolkit, str(req.get("tool", "")), dict(req.get("args", {})), stage="investigate")
            except Exception:
                pass
        hypotheses = verifier.verify_hypotheses(hypotheses)
        toolkit.record_trace(
            "stage_completed",
            "investigate",
            {"hypotheses_count": len(hypotheses), "timeline_events": len(timeline), "evidence_count": len(toolkit.evidence_store)},
        )

        # ---- STAGE 3: Diagnose (RCA) + Devil's Advocate Critic + Bounded Loopback ----
        diagnosis: DiagnosisResult | None = None
        for loop_idx in range(self.settings.max_loops + 1):
            toolkit.record_trace("stage_started", "diagnose", {"attempt": loop_idx + 1})
            draft = self._run_diagnose(bundle, toolkit, observe, playbook, hypotheses, timeline, inv_note)
            challenges, needs_more, critic_tools = self._run_critic(bundle, toolkit, observe, draft, hypotheses)
            draft.critic_challenges = challenges
            draft = verifier.verify_diagnosis(draft)
            diagnosis = draft

            can_go, pressure = self._within_budget(toolkit, start_time)
            budget_pressure = budget_pressure or pressure
            should_loop = (
                loop_idx < self.settings.max_loops
                and can_go
                and (needs_more or (draft.citations_rejected > 0 and draft.confidence_label == "low"))
            )
            if not should_loop:
                break

            trigger = "critic_challenge" if needs_more else "unverified_claim"
            reason = (
                "; ".join(c.issue for c in challenges[:2])
                if challenges
                else "Verifier dropped ungrounded citations; gathering additional evidence."
            )
            loop_history.append(
                LoopRecord(
                    loop_number=len(loop_history) + 1,
                    from_stage="diagnose",
                    to_stage="investigate",
                    trigger=trigger,
                    reason=reason[:260],
                    timestamp=datetime.now(timezone.utc).isoformat(),
                )
            )
            toolkit.record_trace("loopback", "diagnose", {"to_stage": "investigate", "trigger": trigger, "reason": reason[:260]})
            # Run targeted follow-up tools (or remaining unused bundle sources)
            ran_any = False
            for req in critic_tools[:3]:
                try:
                    self._dispatch_read_tool(toolkit, str(req.get("tool", "")), dict(req.get("args", {})), stage="investigate")
                    ran_any = True
                except Exception:
                    pass
            if not ran_any:
                self._run_remaining_sources(toolkit, start_time)
            hypotheses, timeline, _ = self._run_investigate(bundle, toolkit, observe, playbook, f"LOOPBACK REASON: {reason}")
            hypotheses = verifier.verify_hypotheses(hypotheses)

        assert diagnosis is not None
        blast = analyze_blast_radius(
            toolkit.raw_lineage(), diagnosis.root_cause_component, observe.symptom_component, alias_to_node=alias_map
        )
        # Keep root_cause_component aligned with the resolved lineage node when matched.
        if blast.root_cause_component and any(n.id == blast.root_cause_component for n in bundle.lineage.nodes):
            diagnosis.root_cause_component = blast.root_cause_component
        toolkit.record_trace(
            "stage_completed",
            "diagnose",
            {
                "root_cause_component": diagnosis.root_cause_component,
                "confidence_score": diagnosis.confidence_score,
                "confidence_label": diagnosis.confidence_label,
                "hops_from_root_to_symptom": blast.hops_from_root_to_symptom,
                "citations_verified": diagnosis.citations_verified,
                "citations_rejected": diagnosis.citations_rejected,
            },
        )

        # ---- STAGE 4: Recommend Remediation (Deliverable 02 only) ----
        remediation: RemediationRecommendation | None = None
        if stage == "full":
            toolkit.record_trace("stage_started", "recommend", {"message": "Drafting minimal non-applied remediation"})
            remediation = self._run_recommend(bundle, toolkit, observe, playbook, diagnosis, blast)
            remediation = verifier.verify_remediation(remediation)
            # Redact any accidental secret pattern from proposed patch/description.
            remediation.description, _ = self.redactor.redact(remediation.description)
            remediation.proposed_diff, _ = self.redactor.redact(remediation.proposed_diff)
            # Local offline syntax & minimal-diff validation in memory (never applied).
            orig_pair = toolkit.get_repo_file_content(remediation.target_file) if remediation.target_file else None
            orig_content = orig_pair[1] if orig_pair else None
            remediation.patch_validation = validate_proposed_patch(
                remediation.proposed_diff,
                remediation.target_file,
                blast.downstream_components,
                original_content=orig_content,
            )
            # Ensure structured impact_analysis is always populated deterministically from blast radius.
            remediation.impact_analysis = self._enrich_impact_analysis(remediation.impact_analysis, bundle, blast, observe)
            toolkit.record_trace(
                "stage_completed",
                "recommend",
                {
                    "action_type": remediation.action_type,
                    "target_file": remediation.target_file,
                    "syntax_valid": remediation.patch_validation.syntax_valid,
                    "applied": remediation.applied,
                },
            )

        # ---- STAGE 5: Prepare Approval Package (Hard Human Gate) ----
        pkg = self._finalize_package(
            bundle=bundle,
            toolkit=toolkit,
            verifier=verifier,
            observe=observe,
            hypotheses=hypotheses,
            timeline=timeline,
            blast=blast,
            diagnosis=diagnosis,
            remediation=remediation,
            loop_history=loop_history,
            start_time=start_time,
            stage_completed="diagnose" if stage == "diagnose" else "full",
            workflow_status="AWAITING_APPROVAL",
            budget_pressure=budget_pressure,
            revision=revision,
            previous_revision_summary=previous_revision_summary,
        )
        return pkg

    @staticmethod
    def _build_lineage_alias_map(bundle: IncidentBundle) -> dict[str, str]:
        """Map config names, git repos, and changed file paths back to lineage node IDs."""
        node_ids = {n.id for n in bundle.lineage.nodes}
        aliases: dict[str, str] = {}
        config_by_name: dict[str, str] = {}
        for cfg in bundle.configs:
            if cfg.component in node_ids:
                aliases[cfg.name] = cfg.component
                config_by_name[cfg.name] = cfg.component
        for gc in bundle.git_commits:
            matched_node = ""
            for f in gc.files_changed:
                if f in config_by_name:
                    matched_node = config_by_name[f]
                    break
                f_low = f.lower()
                for nid in node_ids:
                    if nid.lower() in f_low:
                        matched_node = nid
                        break
                if matched_node:
                    break
            if matched_node:
                aliases[gc.repo] = matched_node
                for f in gc.files_changed:
                    aliases[f] = matched_node
        for rf in bundle.repo_files:
            rf_low = rf.path.lower()
            for nid in node_ids:
                if nid.lower() in rf_low:
                    aliases[rf.path] = nid
                    aliases.setdefault(rf.repo, nid)
                    break
        return aliases

    @staticmethod
    def _enrich_impact_analysis(
        impact: ImpactAnalysis,
        bundle: IncidentBundle,
        blast: Any,
        observe: ObservationResult,
    ) -> ImpactAnalysis:
        affected = list(dict.fromkeys(([blast.root_cause_component] if blast.root_cause_component else []) + list(blast.downstream_components)))
        node_map = {n.id: n for n in bundle.lineage.nodes}
        owners = sorted({node_map[nid].owner for nid in affected if nid in node_map and node_map[nid].owner})
        slas = list(blast.impacted_slas)
        summary = impact.blast_radius_summary or (
            f"Root '{blast.root_cause_component}' impacts {len(blast.downstream_components)} downstream asset(s)"
            + (f" ({blast.hops_from_root_to_symptom} hop(s) to symptom '{blast.symptom_component}')." if blast.hops_from_root_to_symptom is not None else ".")
        )
        return ImpactAnalysis(
            blast_radius_summary=summary,
            affected_assets=impact.affected_assets or affected,
            affected_owners=impact.affected_owners or owners,
            impacted_slas=impact.impacted_slas or slas,
            user_or_business_impact=impact.user_or_business_impact or observe.business_impact or "Downstream data freshness/accuracy risk.",
            reversibility=impact.reversibility,
            estimated_downtime=impact.estimated_downtime or "none expected",
        )

    # ---------- Playbook Tool Execution ----------
    def _run_playbook_tools(self, toolkit: BundleToolkit, playbook: FailurePlaybook, start_time: float, pressure_only: bool) -> None:
        tools = playbook.priority_tools[:4] if pressure_only else playbook.priority_tools
        for tool_name in tools:
            can_go, pressure = self._within_budget(toolkit, start_time)
            if not can_go:
                toolkit.record_trace("budget_limit_reached", "investigate", {"stopped_before_tool": tool_name})
                break
            if pressure and tool_name not in playbook.priority_tools[:4]:
                toolkit.record_trace("budget_pressure_skip", "investigate", {"skipped_tool": tool_name})
                continue
            try:
                if tool_name == "search_past_incidents":
                    self._dispatch_read_tool(toolkit, tool_name, {"failure_class": playbook.name, "query": playbook.name}, stage="investigate")
                else:
                    self._dispatch_read_tool(toolkit, tool_name, {}, stage="investigate")
            except Exception:
                pass
        # Always include repo files & tickets if small and not yet pulled
        for extra in ("query_logs", "list_git_commits", "get_configs", "get_schemas", "get_source_samples", "read_repo_file", "list_tickets"):
            if extra not in tools:
                can_go, pressure = self._within_budget(toolkit, start_time)
                if not can_go or pressure:
                    break
                try:
                    self._dispatch_read_tool(toolkit, extra, {}, stage="investigate")
                except Exception:
                    pass

    def _run_remaining_sources(self, toolkit: BundleToolkit, start_time: float) -> None:
        for t in ("query_logs", "get_configs", "list_git_commits", "read_repo_file", "get_schemas", "get_source_samples", "list_tickets", "search_past_incidents"):
            can_go, _ = self._within_budget(toolkit, start_time)
            if not can_go:
                break
            try:
                self._dispatch_read_tool(toolkit, t, {}, stage="investigate")
            except Exception:
                pass

    # ---------- Stage 1: Observe ----------
    def _run_observe(self, bundle: IncidentBundle, toolkit: BundleToolkit, evidence: list[EvidenceRecord]) -> ObservationResult:
        if self.llm.provider == "mock":
            return self._mock_observe(bundle, toolkit, evidence)

        system = self._load_prompt("observe")
        user = (
            f"INCIDENT BUNDLE: {bundle.bundle_id} — {bundle.title}\n"
            f"Triggered at: {bundle.triggered_at}\n"
            f"Description: {self.redactor.redact(bundle.description)[0]}\n\n"
            f"PLAYBOOK CATALOG:\n{self.playbooks.compact_catalog()}\n\n"
            f"ALERTS INVENTORY ({len(bundle.alerts)} raw alerts):\n"
            f"{json.dumps(toolkit.raw_alerts_meta(), indent=2)}\n\n"
            f"INITIAL EVIDENCE:\n{self._format_evidence_block(evidence, max_total=14000)}"
        )
        data = self.llm.generate_json(system, user, stage="observe")
        groups = [
            AlertGroup(
                group_id=str(g.get("group_id", f"G{i+1}")),
                label=str(g.get("label", "Alert group")),
                classification=g.get("classification", "incident") if g.get("classification") in {"incident", "benign_noise", "unrelated"} else "incident",
                alert_ids=[str(a) for a in g.get("alert_ids", [])],
                rationale=str(g.get("rationale", "")),
            )
            for i, g in enumerate(data.get("alert_groups", []))
        ]
        sev = str(data.get("severity", "SEV2")).upper()
        if sev not in {"SEV1", "SEV2", "SEV3", "SEV4", "NONE"}:
            sev = "SEV2"
        pb_id = str(data.get("playbook_id", "fallback_generic"))
        if pb_id not in {p.id for p in self.playbooks.list_all()}:
            pb_id = "fallback_generic"
        canonical_domain = self.playbooks.get(pb_id).failure_class

        return ObservationResult(
            is_real_incident=bool(data.get("is_real_incident", True)),
            false_alarm_reason=data.get("false_alarm_reason"),
            alert_groups=groups,
            failure_domain=canonical_domain,
            playbook_id=pb_id,
            severity=sev,  # type: ignore[arg-type]
            severity_justification=str(data.get("severity_justification", "")),
            business_impact=str(data.get("business_impact", "")),
            sla_status=str(data.get("sla_status", "unknown")),
            first_affected_component=str(data.get("first_affected_component", "")),
            symptom_component=str(data.get("symptom_component", "")),
            summary=str(data.get("summary", bundle.title)),
            citations=self._parse_citations(data.get("citations")),
        )

    # ---------- Stage 2: Investigate ----------
    def _run_investigate(
        self,
        bundle: IncidentBundle,
        toolkit: BundleToolkit,
        observe: ObservationResult,
        playbook: FailurePlaybook,
        extra_context: str = "",
    ) -> tuple[list[Hypothesis], list[TimelineEvent], list[dict[str, Any]]]:
        if self.llm.provider == "mock":
            return self._mock_investigate(toolkit, observe, playbook)

        all_ev = list(toolkit.evidence_store.values())
        system = self._load_prompt("investigate")
        user = (
            f"OBSERVATION SUMMARY:\n{observe.model_dump_json(indent=2)}\n\n"
            f"ACTIVE PLAYBOOK ({playbook.id} v{playbook.version}):\n"
            f"Hypothesis templates:\n" + "\n".join(f"- {h}" for h in playbook.hypothesis_templates) + "\n"
            f"Verification checks:\n" + "\n".join(f"- {v}" for v in playbook.verification_checks) + "\n\n"
            f"AVAILABLE BUNDLE INVENTORY: {json.dumps(toolkit.bundle_summary_inventory())}\n"
            f"{extra_context}\n\n"
            f"COLLECTED EVIDENCE:\n{self._format_evidence_block(all_ev, max_total=18000)}"
        )
        data = self.llm.generate_json(system, user, stage="investigate")
        hyps = [
            Hypothesis(
                hypothesis_id=str(h.get("hypothesis_id", f"H{i+1}")),
                statement=str(h.get("statement", "")),
                source=str(h.get("source", "playbook")),
                status=h.get("status", "inconclusive") if h.get("status") in {"open", "confirmed", "rejected", "inconclusive"} else "inconclusive",
                supporting_evidence=self._parse_citations(h.get("supporting_evidence")),
                refuting_evidence=self._parse_citations(h.get("refuting_evidence")),
                notes=str(h.get("notes", "")),
            )
            for i, h in enumerate(data.get("hypotheses", []))
        ]
        allowed_kinds = {"change", "anomaly", "failure", "alert", "recovery", "signal"}
        timeline = []
        for ev in data.get("timeline", []):
            eid = str(ev.get("evidence_id", ""))
            if eid in toolkit.evidence_store:
                kind = str(ev.get("kind", "signal"))
                timeline.append(
                    TimelineEvent(
                        timestamp=str(ev.get("timestamp", "")),
                        component=str(ev.get("component", "")),
                        event=str(ev.get("event", "")),
                        kind=kind if kind in allowed_kinds else "signal",  # type: ignore[arg-type]
                        evidence_id=eid,
                    )
                )
        timeline.sort(key=lambda t: t.timestamp)
        follow_ups = data.get("follow_up_tools", []) if isinstance(data.get("follow_up_tools"), list) else []
        return hyps, timeline, follow_ups

    # ---------- Stage 3: Diagnose + Critic ----------
    def _run_diagnose(
        self,
        bundle: IncidentBundle,
        toolkit: BundleToolkit,
        observe: ObservationResult,
        playbook: FailurePlaybook,
        hypotheses: list[Hypothesis],
        timeline: list[TimelineEvent],
        extra_context: str = "",
    ) -> DiagnosisResult:
        if self.llm.provider == "mock":
            return self._mock_diagnose(toolkit, observe, hypotheses)

        all_ev = list(toolkit.evidence_store.values())
        system = self._load_prompt("diagnose")
        user = (
            f"OBSERVATION:\n{observe.model_dump_json(indent=2)}\n\n"
            f"HYPOTHESES:\n{json.dumps([h.model_dump() for h in hypotheses], indent=2)}\n\n"
            f"TIMELINE:\n{json.dumps([t.model_dump() for t in timeline], indent=2)}\n\n"
            f"LINEAGE NODES: {[n.id for n in bundle.lineage.nodes]}\n"
            f"{extra_context}\n\n"
            f"EVIDENCE:\n{self._format_evidence_block(all_ev, max_total=18000)}"
        )
        data = self.llm.generate_json(system, user, stage="diagnose")
        allowed_roles = {"root_cause", "contributing", "propagation", "symptom"}
        chain = [
            CausalStep(
                step_number=int(s.get("step_number", i + 1)),
                role=s.get("role", "propagation") if s.get("role") in allowed_roles else "propagation",
                component=str(s.get("component", "")),
                claim=str(s.get("claim", "")),
                citations=self._parse_citations(s.get("citations")),
            )
            for i, s in enumerate(data.get("causal_chain", []))
        ]
        conf = float(data.get("confidence_score", 0.5))
        conf = max(0.0, min(1.0, conf))
        label = str(data.get("confidence_label", "medium"))
        if label not in {"high", "medium", "low"}:
            label = "high" if conf >= 0.75 else ("medium" if conf >= 0.5 else "low")
        return DiagnosisResult(
            what_went_wrong=str(data.get("what_went_wrong", "")),
            where_it_went_wrong=str(data.get("where_it_went_wrong", "")),
            why_it_happened=str(data.get("why_it_happened", "")),
            symptom_summary=str(data.get("symptom_summary", observe.summary)),
            root_cause_summary=str(data.get("root_cause_summary", "")),
            root_cause_component=str(data.get("root_cause_component", observe.first_affected_component)),
            causal_chain=chain,
            confidence_score=round(conf, 2),
            confidence_label=label,  # type: ignore[arg-type]
            insufficient_evidence=bool(data.get("insufficient_evidence", False)),
            honest_uncertainty_note=str(data.get("honest_uncertainty_note", "")),
            missing_evidence=[str(m) for m in data.get("missing_evidence", [])],
        )

    def _run_critic(
        self,
        bundle: IncidentBundle,
        toolkit: BundleToolkit,
        observe: ObservationResult,
        draft: DiagnosisResult,
        hypotheses: list[Hypothesis],
    ) -> tuple[list[CriticChallenge], bool, list[dict[str, Any]]]:
        if self.llm.provider == "mock":
            return [], False, []

        all_ev = list(toolkit.evidence_store.values())
        system = self._load_prompt("critic")
        user = (
            f"DRAFT DIAGNOSIS:\n{draft.model_dump_json(indent=2)}\n\n"
            f"HYPOTHESES:\n{json.dumps([h.model_dump() for h in hypotheses], indent=2)}\n\n"
            f"BUNDLE INVENTORY: {json.dumps(toolkit.bundle_summary_inventory())}\n\n"
            f"EVIDENCE:\n{self._format_evidence_block(all_ev, max_total=15000)}"
        )
        data = self.llm.generate_json(system, user, stage="critic")
        allowed_cat = {"contradiction", "alternative_untested", "weak_evidence", "missing_check"}
        allowed_sev = {"low", "medium", "high"}
        challenges = [
            CriticChallenge(
                challenge_id=str(c.get("challenge_id", f"C{i+1}")),
                category=c.get("category", "weak_evidence") if c.get("category") in allowed_cat else "weak_evidence",
                severity=c.get("severity", "medium") if c.get("severity") in allowed_sev else "medium",
                issue=str(c.get("issue", "")),
                suggested_action=str(c.get("suggested_action", "")),
                resolved=bool(c.get("resolved", False)),
            )
            for i, c in enumerate(data.get("challenges", []))
        ]
        needs_more = bool(data.get("needs_more_investigation", False))
        tools = data.get("recommended_tools", []) if isinstance(data.get("recommended_tools"), list) else []
        return challenges, needs_more, tools

    # ---------- Stage 4: Recommend Remediation ----------
    def _run_recommend(
        self,
        bundle: IncidentBundle,
        toolkit: BundleToolkit,
        observe: ObservationResult,
        playbook: FailurePlaybook,
        diagnosis: DiagnosisResult,
        blast: Any,
    ) -> RemediationRecommendation:
        if self.llm.provider == "mock":
            return self._mock_recommend(toolkit, diagnosis, blast)

        relevant_ev = [
            r
            for r in toolkit.evidence_store.values()
            if r.source_type in {"repo_file", "git_commit", "config", "schema", "log", "ticket", "source_sample", "past_incident"}
        ]
        system = self._load_prompt("recommend")
        user = (
            f"DIAGNOSIS:\n{diagnosis.model_dump_json(indent=2)}\n\n"
            f"PLAYBOOK REMEDIATION PATTERNS:\n" + "\n".join(f"- {p}" for p in playbook.remediation_patterns) + "\n"
            f"PLAYBOOK RISK CHECKLIST:\n" + "\n".join(f"- {r}" for r in playbook.risk_checklist) + "\n\n"
            f"BLAST RADIUS DOWNSTREAM: {blast.downstream_components}\n"
            f"REPO FILES AVAILABLE: {json.dumps(toolkit.raw_repo_files())}\n\n"
            f"EVIDENCE:\n{self._format_evidence_block(relevant_ev, max_total=16000)}"
        )
        data = self.llm.generate_json(system, user, stage="recommend")
        allowed_actions = {
            "code_change",
            "config_change",
            "infra_change",
            "permission_change",
            "data_correction",
            "wait",
            "escalation",
        }
        action = str(data.get("action_type", "escalation"))
        if action not in allowed_actions:
            action = "escalation"
        raw_impact = data.get("impact_analysis") if isinstance(data.get("impact_analysis"), dict) else {}
        rev_val = str(raw_impact.get("reversibility", "fully_reversible"))
        if rev_val not in {"fully_reversible", "partially_reversible", "irreversible", "unknown"}:
            rev_val = "fully_reversible"
        impact_obj = ImpactAnalysis(
            blast_radius_summary=str(raw_impact.get("blast_radius_summary", "")),
            affected_assets=[str(x) for x in raw_impact.get("affected_assets", [])],
            affected_owners=[str(x) for x in raw_impact.get("affected_owners", [])],
            impacted_slas=[str(x) for x in raw_impact.get("impacted_slas", [])],
            user_or_business_impact=str(raw_impact.get("user_or_business_impact", "")),
            reversibility=rev_val,  # type: ignore[arg-type]
            estimated_downtime=str(raw_impact.get("estimated_downtime", "none expected")),
        )
        return RemediationRecommendation(
            action_type=action,  # type: ignore[arg-type]
            target_repo=str(data.get("target_repo", "")),
            target_file=str(data.get("target_file", "")),
            title=str(data.get("title", "Proposed Remediation")),
            description=str(data.get("description", "")),
            proposed_diff=str(data.get("proposed_diff", "")),
            status="PROPOSED",
            applied=False,
            impact_analysis=impact_obj,
            risks=[str(r) for r in data.get("risks", [])],
            impacted_components=[str(c) for c in data.get("impacted_components", blast.downstream_components)],
            validation_plan=[str(v) for v in data.get("validation_plan", [])],
            rollback_plan=[str(r) for r in data.get("rollback_plan", [])],
            rollback_trigger=str(data.get("rollback_trigger", "")),
            estimated_effort=str(data.get("estimated_effort", "TBD")),
            citations=self._parse_citations(data.get("citations")),
        )

    # ---------- Final Package & Artifact Writer ----------
    def _finalize_package(
        self,
        bundle: IncidentBundle,
        toolkit: BundleToolkit,
        verifier: CitationVerifier,
        observe: ObservationResult,
        hypotheses: list[Hypothesis],
        timeline: list[TimelineEvent],
        blast: Any,
        diagnosis: DiagnosisResult | None,
        remediation: RemediationRecommendation | None,
        loop_history: list[LoopRecord],
        start_time: float,
        stage_completed: str,
        workflow_status: str,
        budget_pressure: bool,
        revision: int,
        previous_revision_summary: str | None,
    ) -> ApprovalPackage:
        wall = round(time.monotonic() - start_time, 2)
        now = datetime.now(timezone.utc).isoformat()
        pkg_id = f"PKG-{bundle.bundle_id}-R{revision}"

        compliance = ComplianceScorecard(
            read_only_calls=toolkit.read_only_calls,
            blocked_write_attempts=len(toolkit.blocked_writes),
            blocked_write_log=toolkit.blocked_writes,
            secrets_masked_total=toolkit.secrets_masked_total,
            redaction_breakdown=dict(toolkit.redaction_totals),
            prompt_injections_flagged=len(toolkit.injection_flags),
            injection_details=toolkit.injection_flags,
            citations_verified=verifier.total_verified,
            citations_total=verifier.total_checked,
            citations_dropped_or_flagged=verifier.total_dropped,
            human_gate_enforced=True,
            no_changes_applied=True,
        )

        usage = UsageMetrics(
            provider=self.llm.provider,
            model=self.llm.model,
            model_version=self.llm.resolved_model,
            temperature=self.settings.temperature,
            seed=self.settings.seed,
            prompt_tokens=self.llm.prompt_tokens,
            completion_tokens=self.llm.completion_tokens,
            total_tokens=self.llm.total_tokens,
            llm_calls=self.llm.llm_calls,
            tool_calls=toolkit.read_only_calls,
            wall_seconds=wall,
            budget_limits={
                "max_wall_seconds": self.settings.max_wall_seconds,
                "max_tool_calls": self.settings.max_tool_calls,
                "max_loops": self.settings.max_loops,
                "max_tokens": self.settings.max_tokens,
            },
            budget_pressure_triggered=budget_pressure,
            prompt_bundle_hash=hash_directory(self.settings.prompts_dir, "*.txt"),
            playbook_bundle_hash=hash_directory(self.settings.playbooks_dir, "*.yaml"),
            external_services=self.llm.external_services,
        )

        one_screen = {
            "what_broke": diagnosis.what_went_wrong if diagnosis else (observe.false_alarm_reason or observe.summary),
            "where": diagnosis.where_it_went_wrong if diagnosis else observe.symptom_component,
            "why": diagnosis.why_it_happened if diagnosis else "Closed as benign/false alarm.",
            "what_to_change": remediation.title if remediation else ("Deliverable 01 mode — remediation skipped" if stage_completed == "diagnose" else "No change required"),
            "confidence": f"{diagnosis.confidence_label.upper()} ({int(diagnosis.confidence_score * 100)}%)" if diagnosis else "N/A",
            "severity": observe.severity,
            "hops_from_root_to_symptom": blast.hops_from_root_to_symptom,
            "alert_compression": f"{observe.total_raw_alerts} raw → {max(1, len([g for g in observe.alert_groups if g.classification == 'incident'])) if observe.is_real_incident else 0} incident ({int(observe.compression_ratio * 100)}% noise reduced)",
            "status": workflow_status,
        }

        out_dir = self.settings.outputs_dir / f"{bundle.bundle_id}_r{revision}"
        out_dir.mkdir(parents=True, exist_ok=True)
        trace_path = out_dir / "trace.jsonl"
        pkg_path = out_dir / "approval_package.json"
        html_path = out_dir / "report.html"
        usage_path = out_dir / "usage.json"

        pkg = ApprovalPackage(
            package_id=pkg_id,
            bundle_id=bundle.bundle_id,
            title=bundle.title,
            revision=revision,
            previous_revision_summary=previous_revision_summary,
            stage_completed=stage_completed,  # type: ignore[arg-type]
            workflow_status=workflow_status,  # type: ignore[arg-type]
            generated_at=now,
            one_screen_summary=one_screen,
            observe=observe,
            hypotheses=hypotheses,
            timeline=timeline,
            blast_radius=blast,
            diagnosis=diagnosis,
            remediation=remediation,
            loop_history=loop_history,
            compliance=compliance,
            evidence_store=toolkit.evidence_store,
            usage=usage,
            human_decisions=[],
            trace_path=str(trace_path),
            html_report_path=str(html_path),
        )

        # Final second-pass redaction before persisting JSON/trace/usage/HTML (Rule 7).
        pkg_json_str, extra_red = self.redactor.redact(pkg.model_dump_json(indent=2))
        if extra_red:
            pkg = ApprovalPackage.model_validate_json(pkg_json_str)

        toolkit.record_trace(
            "package_ready",
            "package",
            {"package_id": pkg_id, "workflow_status": workflow_status, "human_gate_enforced": True},
        )
        with trace_path.open("w", encoding="utf-8") as f:
            for evt in toolkit.trace_events:
                line, _ = self.redactor.redact(json.dumps(evt))
                f.write(line + "\n")

        pkg_path.write_text(pkg.model_dump_json(indent=2), encoding="utf-8")
        usage_path.write_text(pkg.usage.model_dump_json(indent=2), encoding="utf-8")
        html_path.write_text(render_html_report(pkg), encoding="utf-8")
        return pkg

    # ---------- Record Human Gate Decision (outside agent logic) ----------
    def record_human_decision(
        self,
        pkg_dir: Path,
        decision: str,
        reviewer: str = "on-call-engineer",
        reason_code: str = "",
        comment: str = "",
    ) -> ApprovalPackage:
        pkg_path = pkg_dir / "approval_package.json"
        pkg = ApprovalPackage.model_validate_json(pkg_path.read_text(encoding="utf-8"))
        status_map = {
            "approve": "APPROVED",
            "reject": "REJECTED",
            "request_more_investigation": "NEEDS_MORE_INVESTIGATION",
        }
        if decision not in status_map:
            raise ValueError(f"Invalid decision: {decision}")
        new_status = status_map[decision]
        pkg.human_decisions.append(
            HumanDecision(
                decision=decision,  # type: ignore[arg-type]
                reviewer=reviewer,
                reason_code=reason_code,
                comment=self.redactor.redact(comment)[0],
                decided_at=datetime.now(timezone.utc).isoformat(),
                resulting_status=new_status,
            )
        )
        pkg.workflow_status = new_status  # type: ignore[assignment]
        pkg.one_screen_summary["status"] = new_status
        pkg_path.write_text(pkg.model_dump_json(indent=2), encoding="utf-8")
        (pkg_dir / "report.html").write_text(render_html_report(pkg), encoding="utf-8")
        return pkg

    # ---------- Generic Deterministic Offline Mock (STRICTLY for CI/unit tests — zero bundle hardcoding) ----------
    def _mock_observe(self, bundle: IncidentBundle, toolkit: BundleToolkit, evidence: list[EvidenceRecord]) -> ObservationResult:
        alerts = toolkit.raw_alerts_meta()
        text_blob = " ".join(a["message"] + " " + a["metric"] for a in alerts).lower()
        log_blob = " ".join(r.content.lower() for r in evidence if r.source_type == "log")
        combined = text_blob + " " + log_blob

        # Detect clear benign-only signals generically from alert severities.
        severities = {a["severity"] for a in alerts}
        is_real = not (severities <= {"info", "low"} and "error" not in log_blob and "fail" not in log_blob and "breach" not in combined)

        # Match playbook generically using playbook YAML detection keywords (zero incident IDs).
        best_pb = self.playbooks.get_fallback()
        best_score = 0
        for pb in self.playbooks.list_all():
            if pb.is_fallback:
                continue
            words = set(re.findall(r"[a-z0-9]{4,}", " ".join(pb.detection_signals).lower()))
            score = sum(1 for w in words if w in combined)
            if score > best_score:
                best_score = score
                best_pb = pb

        primary_alerts = [a["alert_id"] for a in alerts if a["severity"] in {"critical", "high", "medium"}] or [a["alert_id"] for a in alerts]
        benign_alerts = [a["alert_id"] for a in alerts if a["alert_id"] not in primary_alerts]
        groups = []
        if is_real:
            groups.append(
                AlertGroup(
                    group_id="G1",
                    label="Primary incident signals",
                    classification="incident",
                    alert_ids=primary_alerts,
                    rationale="Grouped actionable alerts sharing correlated incident window.",
                )
            )
        if benign_alerts:
            groups.append(
                AlertGroup(
                    group_id="G2",
                    label="Low-priority informational alerts",
                    classification="benign_noise",
                    alert_ids=benign_alerts,
                    rationale="Informational/low alerts without independent failure evidence.",
                )
            )

        symp = alerts[0]["component"] if alerts else "unknown"
        for a in alerts:
            if a["severity"] == "critical":
                symp = a["component"]
                break

        first_comp = symp
        if bundle.lineage.edges:
            # Generic topological root heuristic if symptom is downstream.
            sources = {e.source for e in bundle.lineage.edges}
            targets = {e.target for e in bundle.lineage.edges}
            roots = sorted(sources - targets)
            if roots:
                first_comp = roots[0]

        cite = [Citation(evidence_id=r.evidence_id, line_start=1, line_end=2) for r in evidence[:2]]
        sev = "NONE" if not is_real else ("SEV1" if "critical" in severities else ("SEV2" if "high" in severities else "SEV3"))
        return ObservationResult(
            is_real_incident=is_real,
            false_alarm_reason="All signals are low/informational with no correlated errors or SLA breaches." if not is_real else None,
            alert_groups=groups,
            failure_domain=best_pb.failure_class,
            playbook_id=best_pb.id,
            severity=sev,  # type: ignore[arg-type]
            severity_justification=f"Derived from highest alert severity ({sev}) and lineage criticality.",
            business_impact="Downstream analytics and SLA-bound consumers affected." if is_real else "No business impact detected.",
            sla_status="breached" if is_real and sev == "SEV1" else ("at_risk" if is_real else "normal"),
            first_affected_component=first_comp,
            symptom_component=symp,
            summary=f"[MOCK MODE] Classified as {best_pb.name} based on {len(alerts)} alert(s)." if is_real else "[MOCK MODE] Classified as benign/false alarm.",
            citations=cite,
        )

    def _mock_investigate(
        self, toolkit: BundleToolkit, observe: ObservationResult, playbook: FailurePlaybook
    ) -> tuple[list[Hypothesis], list[TimelineEvent], list[dict[str, Any]]]:
        recs = list(toolkit.evidence_store.values())
        hyps = []
        for idx, tmpl in enumerate(playbook.hypothesis_templates[:3], start=1):
            ev_ref = recs[min(idx - 1, len(recs) - 1)].evidence_id if recs else ""
            hyps.append(
                Hypothesis(
                    hypothesis_id=f"H{idx}",
                    statement=tmpl,
                    source="playbook",
                    status="confirmed" if idx == 1 and ev_ref else "inconclusive",
                    supporting_evidence=[Citation(evidence_id=ev_ref, line_start=1, line_end=2)] if idx == 1 and ev_ref else [],
                    notes="Evaluated in offline mock mode.",
                )
            )
        timeline = [
            TimelineEvent(
                timestamp=r.timestamp or "unknown",
                component=r.component or "platform",
                event=f"Observed {r.source_type} ({r.source_ref})",
                kind="change" if r.source_type in {"git_commit", "config", "schema"} else ("alert" if r.source_type == "alert" else "signal"),
                evidence_id=r.evidence_id,
            )
            for r in sorted(recs, key=lambda x: x.timestamp)[:8]
        ]
        return hyps, timeline, []

    def _mock_diagnose(
        self, toolkit: BundleToolkit, observe: ObservationResult, hypotheses: list[Hypothesis]
    ) -> DiagnosisResult:
        recs = list(toolkit.evidence_store.values())
        change_recs = [r for r in recs if r.source_type in {"git_commit", "config", "schema", "source_sample"}]
        log_recs = [r for r in recs if r.source_type == "log"]
        alert_recs = [r for r in recs if r.source_type == "alert"]

        has_root_evidence = bool(change_recs and log_recs)
        root_rec = change_recs[0] if change_recs else (log_recs[0] if log_recs else (recs[0] if recs else None))
        root_comp = root_rec.component if root_rec and root_rec.component else observe.first_affected_component

        chain = []
        if root_rec:
            chain.append(
                CausalStep(
                    step_number=1,
                    role="root_cause",
                    component=root_comp,
                    claim=f"Earliest causal signal observed in {root_rec.source_type} ({root_rec.source_ref}).",
                    citations=[Citation(evidence_id=root_rec.evidence_id, line_start=1, line_end=3)],
                )
            )
        if log_recs:
            chain.append(
                CausalStep(
                    step_number=len(chain) + 1,
                    role="propagation",
                    component=log_recs[0].component,
                    claim=f"Execution failure recorded in logs ({log_recs[0].source_ref}).",
                    citations=[Citation(evidence_id=log_recs[0].evidence_id, line_start=1, line_end=2)],
                )
            )
        if alert_recs:
            chain.append(
                CausalStep(
                    step_number=len(chain) + 1,
                    role="symptom",
                    component=observe.symptom_component,
                    claim=f"Downstream alert fired on {observe.symptom_component}.",
                    citations=[Citation(evidence_id=alert_recs[0].evidence_id, line_start=1, line_end=2)],
                )
            )

        return DiagnosisResult(
            what_went_wrong=f"[MOCK MODE] Incident detected in domain '{observe.failure_domain}'.",
            where_it_went_wrong=root_comp,
            why_it_happened="Offline mock correlation between earliest change/source evidence and downstream alert (switch to Ollama qwen3.5:4b or Gemini for deep LLM reasoning).",
            symptom_summary=f"Alert fired on {observe.symptom_component}.",
            root_cause_summary=f"Leading evidence points to {root_comp}." if has_root_evidence else "Insufficient change/log evidence to confirm root cause.",
            root_cause_component=root_comp,
            causal_chain=chain,
            confidence_score=0.68 if has_root_evidence else 0.35,
            confidence_label="medium" if has_root_evidence else "low",
            insufficient_evidence=not has_root_evidence,
            honest_uncertainty_note="Running in offline mock mode; connect local Ollama (qwen3.5:4b) or Gemini for full semantic RCA.",
            missing_evidence=[] if has_root_evidence else ["Missing corroborating change history or detailed error logs."],
        )

    def _mock_recommend(self, toolkit: BundleToolkit, diagnosis: DiagnosisResult, blast: Any) -> RemediationRecommendation:
        repo_files = toolkit.raw_repo_files()
        target = repo_files[0]["path"] if repo_files else diagnosis.where_it_went_wrong
        repo = repo_files[0]["repo"] if repo_files else "data-platform"
        ev = next(iter(toolkit.evidence_store.keys()), "")
        action = "escalation" if diagnosis.insufficient_evidence else "config_change"
        return RemediationRecommendation(
            action_type=action,  # type: ignore[arg-type]
            target_repo=repo,
            target_file=target,
            title=f"Review and validate proposed fix for {diagnosis.root_cause_component}" if action != "escalation" else "Escalate with collected evidence (low confidence)",
            description="Offline mock recommendation (NOT APPLIED). Switch LLM_PROVIDER=ollama (qwen3.5:4b) or gemini to generate targeted unified diffs.",
            proposed_diff="",
            status="PROPOSED",
            applied=False,
            impact_analysis=ImpactAnalysis(
                reversibility="fully_reversible",
                estimated_downtime="none expected",
            ),
            risks=["Verify downstream impact before applying any change.", "Ensure change is reversible."],
            impacted_components=blast.downstream_components or [diagnosis.root_cause_component],
            validation_plan=[
                "Confirm syntax/schema checks pass in staging before production apply.",
                "Verify pipeline runs cleanly on a canary partition.",
                "Confirm downstream SLA metric returns within threshold.",
            ],
            rollback_plan=[
                "Revert the approved commit/config change via version control.",
                "Re-check pipeline error rate and downstream freshness SLA.",
            ],
            rollback_trigger="Any increase in error rate, row-count drop >5%, or renewed SLA breach after applying the approved change.",
            estimated_effort="15-30 minutes",
            citations=[Citation(evidence_id=ev, line_start=1, line_end=2)] if ev else [],
        )
